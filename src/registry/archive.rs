use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

use anyhow::{Result, ensure};
use axum::http::{HeaderMap, header::CONTENT_TYPE};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Path, Query, State},
    routing::{post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use svod_kernel::{
    AppState,
    error::{ApiResult, AppError},
    session::CurrentUser,
    storage::internal,
};
use svod_plugin_rbac::PermissionDefinition;
use tempfile::TempDir;
use tokio::sync::Semaphore;
use utoipa::{IntoParams, OpenApi, ToSchema};

use super::Registry;
use crate::{
    api::admin,
    blobs::BlobBytes,
    manifest::{Activation, Manifest},
    settings::Config,
};

const MAX_ARCHIVE: usize = 128 * 1024 * 1024;
const MAX_PLUGIN: u64 = 256 * 1024 * 1024;
const MAX_JSON: u64 = 256 * 1024;
static UPLOADS: Semaphore = Semaphore::const_new(2);

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/plugin-host/archives/inspect", post(inspect))
        .route("/plugin-host/archives/{digest}", put(install))
        .route(
            "/plugin-host/packages/{package}/{version}/approval",
            axum::routing::get(receipt),
        )
}

#[derive(OpenApi)]
#[openapi(
    paths(inspect, install, receipt),
    components(schemas(ArchivePreview, Approval, InstallationReceipt))
)]
pub(crate) struct Doc;

#[derive(Serialize, ToSchema)]
struct ArchivePreview {
    package: String,
    version: String,
    sha256: String,
    trusted: bool,
    required: BTreeSet<String>,
    permissions: Vec<PermissionDefinition>,
    operations: BTreeMap<String, Vec<String>>,
    config: Config,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    sha256: String,
    approved: BTreeSet<String>,
    operator: String,
}

#[derive(Serialize, ToSchema)]
struct InstallationReceipt {
    package_digest: String,
    installation: Option<Approval>,
}

fn required(manifest: &Manifest) -> BTreeSet<String> {
    let services = &manifest.services;
    let mut keys: BTreeSet<_> = [
        (true, "host.native"),
        (manifest.object_store, "host.object_store"),
        (manifest.package == "oidc", "host.oidc"),
        (manifest.package == "mail", "host.mail"),
        (services.storage.is_some(), "host.storage"),
        (services.workflow, "host.workflow"),
        (services.dashboard, "host.dashboard"),
        (services.snapshot_sink, "host.snapshot_sink"),
        (services.notification_sink, "host.notification_sink"),
        (!services.jobs.is_empty(), "host.jobs"),
        (
            !services.consumes.is_empty() || !services.imports.is_empty(),
            "host.invoke",
        ),
        (!services.events.is_empty(), "host.events"),
        (services.on_commit.is_some(), "host.commit_events"),
    ]
    .into_iter()
    .filter(|(requested, _)| *requested)
    .map(|(_, key)| key.to_owned())
    .collect();
    keys.extend(manifest.ui_permissions.iter().cloned());
    for (command, permissions) in &manifest.command_permissions {
        if manifest.ingest_command.as_ref() == Some(command)
            || (services.snapshot_sink
                && matches!(command.as_str(), "begin" | "ingest" | "publish" | "abort"))
        {
            keys.extend(permissions.iter().cloned());
        }
    }
    keys
}

impl Approval {
    pub(crate) fn apply(&self, manifest: &mut Manifest) -> Result<()> {
        let mandatory = required(manifest);
        ensure!(
            mandatory.is_subset(&self.approved),
            "Required package capabilities not confirmed"
        );
        ensure!(
            self.approved
                .iter()
                .all(|key| mandatory.contains(key)
                    || manifest.permissions.iter().any(|p| p.key == *key)),
            "Unknown package permission"
        );
        let enabled = |keys: &[String]| keys.iter().all(|k| self.approved.contains(k));
        // Remove the operation, never its authorization requirement. An empty requirement grants wider access.
        manifest
            .queries
            .retain(|q| enabled(&q.required_permissions));
        manifest.services.commands.retain(|name| {
            manifest
                .command_permissions
                .get(name)
                .is_none_or(|keys| enabled(keys))
        });
        manifest
            .services
            .command_contracts
            .retain(|name, _| manifest.services.commands.contains(name));
        manifest.command_permissions.retain(|_, keys| enabled(keys));
        let exports = &mut manifest.services.exports;
        exports.queries.retain(|key| {
            crate::services::query_key(key).is_some_and(|(name, variant)| {
                manifest
                    .queries
                    .iter()
                    .any(|q| q.name == name && q.variant == variant)
            })
        });
        exports
            .commands
            .retain(|name| manifest.services.commands.contains(name));
        exports
            .confirm
            .retain(|name| exports.commands.contains(name));
        manifest
            .permissions
            .retain(|p| self.approved.contains(&p.key));
        // Structural checks ran against the original manifest. A read-only installation can have no commands.
        Ok(())
    }
}

struct Staged {
    dir: TempDir,
    request: Activation,
    raw: Value,
    manifest: Manifest,
    sha256: String,
    trusted: bool,
}

fn extract(root: &std::path::Path, body: Bytes) -> Result<(TempDir, String)> {
    let digest = format!("{:x}", Sha256::digest(&body));
    let mut zip = zip::ZipArchive::new(Cursor::new(body))?;
    ensure!(
        (2..=66).contains(&zip.len()),
        "Expected manifest.json, plugin, and event schemas"
    );
    let dir = tempfile::Builder::new()
        .prefix(".incoming-")
        .tempdir_in(root)?;
    let mut metadata = 2 * MAX_JSON;
    let mut names = BTreeSet::new();
    for index in 0..zip.len() {
        let entry = zip.by_index(index)?;
        let name = entry.name()?;
        let binary = name == "plugin";
        ensure!(
            names.insert(name.to_ascii_lowercase()),
            "Duplicate ZIP file"
        );
        ensure!(
            entry.is_file()
                && entry
                    .unix_mode()
                    .is_none_or(|mode| matches!(mode & 0o170000, 0 | 0o100000))
                && !name.starts_with('.')
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                && (binary || name.ends_with(".json")),
            "Invalid file in ZIP"
        );
        let limit = if binary {
            MAX_PLUGIN
        } else {
            metadata.min(MAX_JSON)
        };
        let expected = entry.size();
        ensure!((1..=limit).contains(&expected), "Invalid ZIP file size");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(if binary { 0o700 } else { 0o600 })
            .open(dir.path().join(name.as_ref()))?;
        let bytes = std::io::copy(&mut entry.take(expected + 1), &mut file)?;
        ensure!(bytes == expected, "Corrupt ZIP entry");
        file.sync_all()?;
        if !binary {
            metadata -= bytes;
        }
    }
    ensure!(
        names.contains("plugin") && dir.path().join("plugin").is_file(),
        "Missing plugin file"
    );
    Ok((dir, digest))
}

fn trusted(digest: &str) -> bool {
    let Some(path) = std::env::var_os("SVOD_PLUGIN_TRUST_FILE") else {
        return false;
    };
    fs::read_to_string(path).is_ok_and(|list| {
        list.lines()
            .any(|line| line.split_whitespace().next() == Some(digest))
    })
}

async fn stage(root: PathBuf, body: Bytes) -> Result<Staged> {
    tokio::fs::create_dir_all(&root).await?;
    let (dir, sha256, trusted) = tokio::task::spawn_blocking(move || {
        let (dir, sha256) = extract(&root, body)?;
        let trusted = trusted(&sha256);
        Ok::<_, anyhow::Error>((dir, sha256, trusted))
    })
    .await??;
    let data = crate::manifest::read_manifest(dir.path()).await?;
    let mut manifest: Manifest = serde_json::from_slice(&data)?;
    let raw: Value = serde_json::from_slice(&data)?;
    let mut accepted = BTreeSet::from(["manifest.json", "plugin"]);
    if let Some(topics) = raw.pointer("/events/publishes").and_then(Value::as_array) {
        accepted.extend(
            topics
                .iter()
                .filter_map(|topic| topic.get("schema")?.as_str()),
        );
    }
    let mut files = tokio::fs::read_dir(dir.path()).await?;
    while let Some(file) = files.next_entry().await? {
        ensure!(
            file.file_name()
                .to_str()
                .is_some_and(|name| accepted.contains(name)),
            "File not declared in manifest"
        );
    }
    ensure!(
        raw.get("installation").is_none(),
        "ZIP must not contain install permission"
    );
    let request = Activation {
        package: manifest.package.clone(),
        version: manifest.version.clone(),
        settings: BTreeMap::new(),
    };
    ensure!(request.valid_path(), "Invalid package name or version");
    manifest.prepare(&request, dir.path()).await?;
    manifest.config.compile()?;
    Ok(Staged {
        dir,
        request,
        raw,
        manifest,
        sha256,
        trusted,
    })
}

fn preview(stage: Staged) -> ArchivePreview {
    let Staged {
        manifest,
        sha256,
        trusted,
        ..
    } = stage;
    let mut operations = BTreeMap::new();
    for query in &manifest.queries {
        operations.insert(
            format!("query.{}.{}", query.name, query.variant),
            query.required_permissions.clone(),
        );
    }
    for name in &manifest.services.commands {
        operations.insert(
            format!("command.{name}"),
            manifest
                .command_permissions
                .get(name)
                .cloned()
                .unwrap_or_default(),
        );
    }
    let mandatory = required(&manifest);
    for (operation, keys) in manifest.blob_permissions {
        operations.insert(format!("object_store.{operation}"), keys);
    }
    ArchivePreview {
        package: manifest.package,
        version: manifest.version,
        sha256,
        trusted,
        required: mandatory,
        permissions: manifest.permissions,
        operations,
        config: manifest.config,
    }
}

async fn upload(state: &AppState, headers: &HeaderMap, body: Body) -> ApiResult<Staged> {
    if !headers
        .get(CONTENT_TYPE)
        .is_some_and(|v| v == "application/octet-stream")
    {
        return Err(AppError::BadRequest(
            "Expected application/octet-stream".into(),
        ));
    }
    let root = state.require::<Registry>().root.clone();
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        to_bytes(body, MAX_ARCHIVE),
    )
    .await
    .map_err(|_| AppError::BadRequest("Archive upload timed out".into()))?
    .map_err(|_| AppError::BadRequest("Failed to read ZIP up to 128 MiB".into()))?;
    stage(root, bytes)
        .await
        .map_err(|error| AppError::BadRequest(format!("Invalid archive: {error}")))
}

#[utoipa::path(post,path="/api/v1/plugin-host/archives/inspect",operation_id="inspectPluginArchive",tag="PluginHost",
    request_body(content=inline(BlobBytes),content_type="application/octet-stream"),
    responses((status=200,body=ArchivePreview),(status=400),(status=401),(status=403),(status=429),(status=500)))]
async fn inspect(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<ArchivePreview>> {
    admin(&user)?;
    let _slot = UPLOADS
        .try_acquire()
        .map_err(|_| AppError::RateLimited(2))?;
    Ok(Json(preview(upload(&state, &headers, body).await?)))
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in=Query)]
struct Selection {
    /// Comma-separated required capabilities and selected operation permissions from inspect.
    approve: String,
}

fn commit_install(mut stage: Staged, approval: &Approval) -> ApiResult<()> {
    if approval.sha256 != stage.sha256 {
        return Err(AppError::Conflict(
            "Archive does not match the verified one".into(),
        ));
    }
    if !stage.trusted {
        return Err(AppError::Forbidden);
    }
    approval
        .apply(&mut stage.manifest)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    stage.raw["installation"] = serde_json::to_value(approval).map_err(internal)?;
    let data = serde_json::to_vec(&stage.raw).map_err(internal)?;
    if data.len() as u64 > MAX_JSON {
        return Err(AppError::BadRequest("Permission manifest too large".into()));
    }
    File::open(stage.dir.path())
        .and_then(|d| d.sync_all())
        .map_err(internal)?;
    let mut file = File::create(stage.dir.path().join("manifest.json")).map_err(internal)?;
    file.write_all(&data).map_err(internal)?;
    file.sync_all().map_err(internal)?;
    let root = stage
        .dir
        .path()
        .parent()
        .ok_or_else(|| internal("missing package root"))?;
    let parent = root.join(&stage.request.package);
    if let Err(e) = fs::create_dir(&parent)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(internal(e));
    }
    if !fs::symlink_metadata(&parent).map_err(internal)?.is_dir() {
        return Err(AppError::Conflict("Invalid package directory".into()));
    }
    let destination = parent.join(&stage.request.version);
    if destination.try_exists().map_err(internal)? {
        return Err(AppError::Conflict("Version already installed".into()));
    }
    fs::rename(stage.dir.path(), destination).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty => {
            AppError::Conflict("Version installation conflict".into())
        }
        _ => internal(e),
    })?;
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(internal)?;
    Ok(())
}

#[utoipa::path(put,path="/api/v1/plugin-host/archives/{digest}",operation_id="installPluginArchive",tag="PluginHost",
    params(("digest"=String,Path),Selection), request_body(content=inline(BlobBytes),content_type="application/octet-stream"),
    responses((status=200,body=Approval),(status=400),(status=401),(status=403),(status=409),(status=429),(status=500)))]
async fn install(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(digest): Path<String>,
    Query(input): Query<Selection>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Approval>> {
    admin(&user)?;
    let _slot = UPLOADS
        .try_acquire()
        .map_err(|_| AppError::RateLimited(2))?;
    let approved: BTreeSet<_> = input.approve.split(',').map(str::to_owned).collect();
    if approved.len() != input.approve.split(',').count() || approved.contains("") {
        return Err(AppError::BadRequest(
            "Duplicate or empty permission key".into(),
        ));
    }
    let stage = upload(&state, &headers, body).await?;
    let approval = Approval {
        sha256: digest,
        approved,
        operator: user.uid().to_owned(),
    };
    let registry = state.require::<Registry>();
    let _guard = registry.writer.lock().await;
    tokio::task::spawn_blocking(move || {
        commit_install(stage, &approval)?;
        Ok(Json(approval))
    })
    .await
    .map_err(internal)?
}

#[utoipa::path(get,path="/api/v1/plugin-host/packages/{package}/{version}/approval",operation_id="pluginInstallationApproval",tag="PluginHost",
    params(("package"=String,Path),("version"=String,Path)), responses((status=200,body=InstallationReceipt),(status=401),(status=403),(status=404),(status=429),(status=500)))]
async fn receipt(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((package, version)): Path<(String, String)>,
) -> ApiResult<Json<InstallationReceipt>> {
    admin(&user)?;
    let registry = state.require::<Registry>();
    let request = Activation {
        package,
        version,
        settings: BTreeMap::new(),
    };
    let _slot = UPLOADS
        .try_acquire()
        .map_err(|_| AppError::RateLimited(2))?;
    let package = registry
        .package(&request)
        .await
        .map_err(|_| AppError::NotFound)?;
    let package_digest = super::package_digest(
        &package.directory.join("plugin"),
        &package.data,
        package.schema_hash,
    )
    .await
    .map_err(internal)?;
    Ok(Json(InstallationReceipt {
        package_digest,
        installation: package.manifest.installation,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use zip::write::SimpleFileOptions;

    fn package(entry: &str) -> Result<Bytes> {
        let manifest = json!({
            "package":"demo", "version":"1.0.0", "protocol":svod_plugin_protocol::PROTOCOL_VERSION,
            "permissions":[{"key":"integrations.demo.read","description":"Read demo"},
                {"key":"integrations.demo.edit","description":"Update demo"}],
            "queries":[{"name":"demo","variant":"read","version":1,"fields":{"name":"string"},
                "publish":true,"required_permissions":["integrations.demo.read"]}],
            "services":{
                "imports":{"upstream":{"package":"source","version":"^1","queries":["demo.read"]}},
                "exports":{"queries":["demo.read"],"commands":["edit"],"confirm":["edit"]},
                "commands":["edit"],"command_contracts":{"edit":{
                    "version":1,"input":{"type":"object"},"output":{"type":"object"}
                }}
            },
            "command_permissions":{"edit":["integrations.demo.edit"]}
        });
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file("manifest.json", SimpleFileOptions::default())?;
        writer.write_all(&serde_json::to_vec(&manifest)?)?;
        writer.start_file(entry, SimpleFileOptions::default())?;
        writer.write_all(b"not executable during inspection")?;
        Ok(Bytes::from(writer.finish()?.into_inner()))
    }

    #[tokio::test]
    async fn archive_grants_are_enforced_after_reloading_from_disk() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path().canonicalize()?;
        let bytes = package("plugin")?;
        let inspect = preview(stage(root.clone(), bytes.clone()).await?);
        assert!(!root.join("demo").exists());
        assert!(inspect.required.contains("host.invoke"));
        assert_eq!(
            inspect.operations["command.edit"],
            ["integrations.demo.edit"]
        );
        let mut approval = Approval {
            sha256: inspect.sha256,
            operator: "installer".into(),
            approved: BTreeSet::from([
                "host.native".into(),
                "host.invoke".into(),
                "integrations.demo.read".into(),
            ]),
        };
        let request = Activation {
            package: "demo".into(),
            version: "1.0.0".into(),
            settings: BTreeMap::new(),
        };
        let mut staged = stage(root.clone(), bytes.clone()).await?;
        staged.trusted = false;
        assert!(matches!(
            commit_install(staged, &approval),
            Err(AppError::Forbidden)
        ));
        let mut staged = stage(root.clone(), bytes.clone()).await?;
        staged.trusted = true;
        commit_install(staged, &approval).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let installed = Registry::package_at(&root, &request).await?.manifest;
        assert_eq!(installed.installation.as_ref(), Some(&approval));
        assert_eq!(
            installed.queries[0].required_permissions,
            ["integrations.demo.read"]
        );
        assert!(installed.services.commands.is_empty());
        assert!(installed.services.command_contracts.is_empty());
        assert!(installed.services.exports.commands.is_empty());
        assert!(installed.services.exports.confirm.is_empty());
        assert!(installed.services.exports.queries.contains("demo.read"));
        assert!(
            !installed
                .permissions
                .iter()
                .any(|p| p.key == "integrations.demo.edit")
        );
        let mut staged = stage(root.clone(), bytes).await?;
        staged.trusted = true;
        approval.approved.insert("integrations.demo.edit".into());
        assert!(matches!(
            commit_install(staged, &approval),
            Err(AppError::Conflict(_))
        ));
        assert!(
            Registry::package_at(&root, &request)
                .await?
                .manifest
                .services
                .commands
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn archives_reject_wrong_digest_paths_and_unapproved_capabilities() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path().to_owned();
        for path in [
            "../plugin",
            "nested/plugin",
            "ui/index.html",
            ".secrets",
            "innocent.txt",
        ] {
            assert!(stage(root.clone(), package(path)?).await.is_err());
        }
        let bytes = package("plugin")?;
        for grants in [
            vec!["host.native"],
            vec!["host.native", "host.invoke", "integrations.demo.unrelated"],
        ] {
            let mut item = stage(root.clone(), bytes.clone()).await?;
            item.trusted = true;
            let approval = Approval {
                sha256: item.sha256.clone(),
                operator: "admin".into(),
                approved: grants.into_iter().map(String::from).collect(),
            };
            assert!(matches!(
                commit_install(item, &approval),
                Err(AppError::BadRequest(_))
            ));
        }
        let item = stage(root.clone(), bytes).await?;
        let stale = Approval {
            sha256: "0".repeat(64),
            operator: "admin".into(),
            approved: BTreeSet::new(),
        };
        assert!(matches!(
            commit_install(item, &stale),
            Err(AppError::Conflict(_))
        ));
        assert_eq!(fs::read_dir(root)?.count(), 0);
        Ok(())
    }
}
