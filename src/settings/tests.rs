use diesel_async::{
    AsyncPgConnection, SimpleAsyncConnection, pooled_connection::AsyncDieselConnectionManager,
};

use super::*;
use crate::{
    Connection, MIGRATIONS, Registry,
    manifest::Activation,
    registry::{Action, Update},
};
use svod_kernel::storage::PgPool;

async fn test_pool() -> Result<PgPool> {
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
        std::env::var("TEST_DATABASE_URL").or_else(|_| std::env::var("SVOD_TEST_DATABASE_URL"))?,
    );
    let pool = PgPool::builder(manager).max_size(1).build()?;
    {
        let mut db = pool.get().await?;
        for migration in MIGRATIONS {
            db.batch_execute(&migration.sql.replace("CREATE TABLE", "CREATE TEMP TABLE"))
                .await?;
        }
    }
    Ok(pool)
}

fn plugin_root() -> Result<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os("SVOD_PLUGIN_ROOT").context("set SVOD_PLUGIN_ROOT")?,
    ))
}

#[test]
fn defaults_do_not_replace_explicit_values_or_store_secrets() -> Result<()> {
    let mut config: Config = serde_json::from_value(json!({
        "schema":{"type":"object", "properties":{
            "mode":{"enum":["public","private"]}, "retries":{"type":"integer","maximum":3},
            "token":{"type":"string"}},
            "if":{"properties":{"mode":{"const":"private"}}},"then":{"required":["token"]}},
        "defaults":{"mode":"public","retries":1,"token":""},"secrets":["token"],
        "ui_form":{"fields":[{"id":"mode","type":"select"},{"id":"token","type":"password",
            "condition":{"fieldId":"mode","operator":"equals","value":"private"}}]}
    }))?;
    let schema = config.compile()?;
    let input = |value| config.resolve(BTreeMap::from([("retries".into(), value)]));
    let public = input(json!(0))?;
    assert_eq!(public, json!({"mode":"public","retries":0}));
    assert!(schema.is_valid(&public));
    assert!(!schema.is_valid(&input(json!(null))?));
    assert!(!schema.is_valid(&input(json!(4))?));
    assert!(!schema.is_valid(&json!({"mode":"private"})));
    assert!(
        config
            .resolve(BTreeMap::from([("token".into(), json!("bad"))]))
            .is_err()
    );
    let form = config.ui_form.as_mut().context("missing form")?;
    form["fields"][1]["condition"]["fieldId"] = json!("missing");
    assert!(config.compile().is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires SVOD_TEST_DATABASE_URL and make runtime-info in SVOD_PLUGIN_ROOT"]
async fn live_settings_survive_reconnect_and_rollback_on_write_failure() -> Result<()> {
    let root = plugin_root()?;
    let pool = test_pool().await?;
    let registry = Registry::load(root.clone(), pool.clone()).await?;
    let id = "live";
    registry
        .transition(id.into(), activate("runtime-info"))
        .await?;
    let snapshot = registry.snapshot();
    let conn = snapshot.connections.get(id).context("inactive process")?;
    let instance = conn.instance;
    let initial = runtime(conn).await?;
    let view = conn.settings.view(&conn.client).await?;
    let patch = |revision, settings| SettingsPatch {
        revision,
        settings,
        reset: vec![],
    };
    let revision = registry
        .patch(
            id.into(),
            patch(
                view.revision,
                BTreeMap::from([
                    ("label".into(), json!("alpha")),
                    ("compact".into(), json!(true)),
                ]),
            ),
        )
        .await?;
    let updated_snapshot = registry.snapshot();
    let updated = updated_snapshot
        .connections
        .get(id)
        .context("settings were not published")?;
    assert_eq!(runtime(updated).await?["label"], "alpha");
    let still_running = runtime(conn).await?;
    assert_eq!(still_running["pid"], initial["pid"]);
    assert_eq!(still_running["label"], initial["label"]);
    assert!(matches!(
        registry
            .patch(id.into(), patch(view.revision, BTreeMap::new()))
            .await,
        Err(AppError::Conflict(_))
    ));
    let label = |text| patch(revision, BTreeMap::from([("label".into(), json!(text))]));
    assert!(matches!(
        registry.patch(id.into(), label("12345678901234567")).await,
        Err(AppError::BadRequest(_))
    ));
    pool.get().await?.batch_execute("ALTER TABLE pg_temp.plugin_host_connections ADD CONSTRAINT reject_bad CHECK (settings->>'label' <> 'bad')").await?;
    assert!(matches!(
        registry.patch(id.into(), label("bad")).await,
        Err(AppError::Internal(_))
    ));
    let after_failed_write = registry.snapshot();
    let unchanged = after_failed_write
        .connections
        .get(id)
        .context("settings were lost")?;
    assert_eq!(runtime(unchanged).await?["label"], "alpha");
    assert_eq!(
        unchanged.settings.view(&unchanged.client).await?.revision,
        revision
    );
    drop(snapshot);
    drop(registry);
    let restarted = Registry::load(root, pool).await?.snapshot();
    let new = restarted.connections.get(id).context("failed to restore")?;
    assert_eq!(runtime(new).await?["label"], "alpha");
    assert_eq!(new.instance, instance);
    assert_eq!(new.settings.view(&new.client).await?.revision, revision);
    assert_eq!(restarted.revision, updated_snapshot.revision);
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and make runtime-info in SVOD_PLUGIN_ROOT"]
async fn replica_refresh_keeps_unchanged_processes_and_rejects_stale_connections() -> Result<()> {
    use std::sync::Arc;

    let root = plugin_root()?;
    let pool = test_pool().await?;
    let first = Registry::load(root.clone(), pool.clone()).await?;
    first.transition("live".into(), activate("one")).await?;
    first.transition("other".into(), activate("other")).await?;
    let second = Registry::load(root, pool.clone()).await?;
    let old = second.snapshot();
    let live = old
        .connections
        .get("live")
        .context("missing live connection")?;
    let other = old
        .connections
        .get("other")
        .context("missing unchanged connection")?;
    assert_eq!(first.snapshot().revision, old.revision);
    second.ensure_current(live).await?;
    let revision = live.settings.view(&live.client).await?.revision;
    let patch = |label| SettingsPatch {
        revision,
        settings: fields(label),
        reset: vec![],
    };
    let updated_revision = first.patch("live".into(), patch("two")).await?;
    assert_ne!(updated_revision, revision);
    assert!(matches!(
        second.ensure_current(live).await,
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        second.patch("live".into(), patch("stale")).await,
        Err(AppError::Conflict(_))
    ));

    second.refresh().await?;
    let refreshed = second.snapshot();
    let updated = refreshed
        .connections
        .get("live")
        .context("missing updated connection")?;
    assert_eq!(refreshed.revision, first.snapshot().revision);
    assert_ne!(refreshed.revision, old.revision);
    assert!(Arc::ptr_eq(
        refreshed
            .connections
            .get("other")
            .context("lost unchanged connection")?,
        other
    ));
    second.ensure_current(updated).await?;
    assert_eq!(
        updated.settings.view(&updated.client).await?.revision,
        updated_revision
    );
    assert_eq!(runtime(updated).await?["label"], "two");
    assert_eq!(runtime(live).await?["label"], "one");

    first.transition("live".into(), Action::Restart).await?;
    assert!(matches!(
        second.ensure_current(updated).await,
        Err(AppError::Conflict(_))
    ));
    second.refresh().await?;
    let restarted = second.snapshot();
    let running = restarted
        .connections
        .get("live")
        .context("missing restarted connection")?;
    let after_restart = running.settings.view(&running.client).await?.revision;
    assert_ne!(after_restart, updated_revision);
    assert_eq!(restarted.revision, first.snapshot().revision);

    first.transition("live".into(), Action::Stop).await?;
    assert!(matches!(
        second.ensure_current(running).await,
        Err(AppError::Conflict(_))
    ));
    second.refresh().await?;
    assert!(!second.snapshot().connections.contains_key("live"));
    assert_eq!(second.snapshot().revision, first.snapshot().revision);

    pool.get()
        .await?
        .batch_execute(
            "INSERT INTO plugin_host_connections (id, package, version, settings, digest)
         VALUES ('unavailable', 'missing', '1.0.0', '{}', 'missing')",
        )
        .await?;
    assert!(matches!(
        second.transition("other".into(), Action::Stop).await,
        Err(AppError::Conflict(_))
    ));
    second.ensure_current(other).await?;
    Ok(())
}

fn fields(label: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("label".into(), json!(label)),
        ("compact".into(), json!(true)),
    ])
}

fn activate(label: &str) -> Action {
    Action::Put(Activation {
        package: "runtime_info".into(),
        version: "0.2.0".into(),
        settings: fields(label),
    })
}

#[tokio::test]
#[ignore = "requires SVOD_TEST_DATABASE_URL and make runtime-info in SVOD_PLUGIN_ROOT"]
async fn dependency_changes_cannot_break_active_consumers() -> Result<()> {
    let source = PackageTree::new().await?;
    let pool = test_pool().await?;
    let registry = Registry::load(source.0.clone(), pool.clone()).await?;
    registry
        .transition("provider".into(), activate("one"))
        .await?;
    let provider = registry.snapshot();
    let mut manifest: Value = serde_json::from_slice(
        &fs::read(source.0.join("runtime_info/0.2.0/manifest.json")).await?,
    )?;
    let path = source.0.join("runtime_info/0.2.0/manifest.json");
    manifest["services"] = json!({
        "requires":{"provider":{"package":"runtime_info","version":"^0.2"}},
        "consumes":[{"connection":"provider","name":"runtime","variant":"by_label","version":2}]
    });
    fs::write(&path, serde_json::to_vec(&manifest)?).await?;
    assert!(matches!(
        registry
            .transition("consumer".into(), activate("two"))
            .await,
        Err(AppError::Conflict(_))
    ));
    assert_eq!(registry.snapshot().revision, provider.revision);
    manifest["services"]["consumes"][0]["version"] = json!(1);
    fs::write(&path, serde_json::to_vec(&manifest)?).await?;
    registry
        .transition("consumer".into(), activate("two"))
        .await?;
    for action in [Action::Stop, Action::Delete, Action::Reinstall] {
        assert!(matches!(
            registry.transition("provider".into(), action).await,
            Err(AppError::Conflict(_))
        ));
    }
    assert_eq!(
        runtime(provider.connections.get("provider").context("provider")?).await?["label"],
        "one"
    );
    registry.transition("consumer".into(), Action::Stop).await?;
    registry.transition("provider".into(), Action::Stop).await?;
    assert!(matches!(
        registry.transition("consumer".into(), Action::Start).await,
        Err(AppError::Conflict(_))
    ));
    assert!(registry.snapshot().connections.is_empty());
    Ok(())
}

#[tokio::test]
#[ignore = "requires SVOD_TEST_DATABASE_URL and make runtime-info in SVOD_PLUGIN_ROOT"]
async fn inactive_package_keeps_pinned_contracts_without_starting_the_old_protocol() -> Result<()> {
    let tree = PackageTree::new().await?;
    let registry = Registry::load(tree.0.clone(), test_pool().await?).await?;
    let request = Activation {
        package: "runtime_info".into(),
        version: "0.2.0".into(),
        settings: BTreeMap::new(),
    };
    let folder = tree.0.join("runtime_info/0.2.0");
    let path = folder.join("manifest.json");
    let data = serde_json::to_vec(&json!({
        "package":"runtime_info", "version":"0.2.0", "protocol":1,
        "services":{"publishes":["changed"]},
        "events":{"publishes":[{"type":"item.added", "version":1, "schema":{"type":"integer"}}]}
    }))?;
    fs::write(&path, &data).await?;
    let digest = crate::registry::package_digest(&folder.join("plugin"), &data, None).await?;
    assert!(
        registry
            .transition("old".into(), activate("one"))
            .await
            .is_err()
    );
    let previous = registry.pinned_events(&request, &digest).await?;
    let mut next = previous.clone();
    next.events.publishes[0].schema = json!({"type":"string"});
    assert!(next.compatible_event_contracts(&previous).is_err());
    fs::write(&path, b"{}").await?;
    assert!(registry.pinned_events(&request, &digest).await.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires SVOD_TEST_DATABASE_URL and make runtime-info in SVOD_PLUGIN_ROOT"]
async fn handlers_and_read_scopes_are_checked_before_side_effects() -> Result<()> {
    use std::sync::Arc;
    use svod_kernel::platform::Platform;
    use svod_plugin_protocol::v3::{SubmitRequest, host_server::Host};
    use tonic::{Code, Request};

    let tree = PackageTree::new().await?;
    let registry = Arc::new(Registry::load(tree.0.clone(), test_pool().await?).await?);
    let path = tree.0.join("runtime_info/0.2.0/manifest.json");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&path).await?)?;
    manifest["services"] = json!({"commands":["missing"],"command_contracts":{"missing":{
        "version":1,"input":{"type":"object"},"output":{"type":"object"}
    }}});
    fs::write(&path, serde_json::to_vec(&manifest)?).await?;
    assert!(matches!(
        registry.transition("demo".into(), activate("one")).await,
        Err(AppError::BadGateway(_))
    ));
    assert!(registry.status().await?.is_empty());

    manifest["services"] = json!({});
    fs::write(&path, serde_json::to_vec(&manifest)?).await?;
    registry.transition("demo".into(), activate("one")).await?;
    let mut platform = Platform::new();
    platform.provide(registry.clone());
    let state = Arc::new(platform);
    let snapshot = registry.snapshot();
    let source = snapshot.connections.get("demo").context("missing demo")?;
    let scope = source.begin(&state, None, None, Default::default())?;
    let submit = |token: &str| -> Result<_> {
        let mut req = Request::new(SubmitRequest {
            name: "record.changed".into(),
            version: 1,
            idempotency_key: "test".into(),
            payload_json: b"invalid json".to_vec(),
        });
        req.metadata_mut().insert("x-svod-call", token.parse()?);
        Ok(req)
    };
    assert_eq!(
        source
            .bridge
            .publish(submit(&scope.token)?)
            .await
            .err()
            .map(|e| e.code()),
        Some(Code::PermissionDenied)
    );

    // Only a live command reaches payload validation.
    let command = source.begin(
        &state,
        None,
        Some(svod_plugin_protocol::v3::delivery::Kind::Command),
        Default::default(),
    )?;
    let expired = submit(&command.token)?;
    assert_eq!(
        source
            .bridge
            .publish(submit(&command.token)?)
            .await
            .err()
            .map(|e| e.code()),
        Some(Code::InvalidArgument)
    );
    drop(command);
    assert_eq!(
        source.bridge.publish(expired).await.err().map(|e| e.code()),
        Some(Code::PermissionDenied)
    );
    Ok(())
}

async fn runtime(conn: &Connection) -> Result<Value> {
    conn.client
        .query("runtime", "current", 1, &json!({}))
        .await?
        .pop()
        .context("expected a row")
}

struct PackageTree(PathBuf);

impl PackageTree {
    async fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("svod-lifecycle-{}", Uuid::new_v4()));
        fs::create_dir(&path).await?;
        let tree = Self(path);
        tree.copy(&plugin_root()?.join("runtime_info/0.2.0"), "0.2.0")
            .await?;
        Ok(tree)
    }

    async fn copy(&self, from: &std::path::Path, version: &str) -> Result<PathBuf> {
        let dest = self.0.join("runtime_info").join(version);
        fs::create_dir_all(&dest).await?;
        for file in ["manifest.json", "plugin"] {
            fs::copy(from.join(file), dest.join(file)).await?;
        }
        Ok(dest.join("manifest.json"))
    }
}

impl Drop for PackageTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[ignore = "requires SVOD_TEST_DATABASE_URL and make runtime-info in SVOD_PLUGIN_ROOT"]
async fn lifecycle_stop_reinstall_and_delete_preserve_pins_and_snapshot_readers() -> Result<()> {
    let tree = PackageTree::new().await?;
    use svod_plugin_rbac::{PermissionSnapshot, PermissionSource};
    let manifest = tree.0.join("runtime_info/0.2.0/manifest.json");
    let mut raw: Value = serde_json::from_slice(&fs::read(&manifest).await?)?;
    let key = "integrations.runtime_info.read";
    raw["permissions"] = json!([{"key":key, "description":"Read runtime"}]);
    raw["queries"][0]["required_permissions"] = json!([key]);
    fs::write(&manifest, serde_json::to_vec(&raw)?).await?;
    let pool = test_pool().await?;
    let registry = Registry::load(tree.0.clone(), pool.clone()).await?;
    let id = "live";
    let transition = |action| registry.transition(id.into(), action);
    transition(activate("alpha")).await?;
    let first = registry.snapshot();
    let old = first.connections.get(id).context("inactive process")?;
    assert_eq!(first.scopes_for(key), [id.to_owned()].into());
    let mut external = old.queries.first().context("missing query")?.clone();
    external.required_permissions.clear();
    assert_eq!(old.registered(&external)?.required_permissions, [key]);
    let pinned = old.digest.clone();
    let instance = old.instance;

    transition(activate("beta")).await?;
    assert_eq!(runtime(old).await?["label"], "alpha");
    transition(Action::Stop).await?;
    assert!(!registry.snapshot().connections.contains_key(id));
    assert!(registry.permissions().scopes_for(key).is_empty());
    assert!(matches!(registry.catalog().await?.as_slice(), [p] if !p.active && p.key == key));
    assert_eq!(runtime(old).await?["label"], "alpha");
    transition(activate("gamma")).await?;
    let reloaded = Registry::load(tree.0.clone(), pool.clone()).await?;
    assert!(!reloaded.snapshot().connections.contains_key(id));
    let status = serde_json::to_value(reloaded.status().await?)?;
    assert_eq!(status[0]["state"], "stopped");
    assert_eq!(status[0]["instance"], json!(instance));

    let transition = |action| reloaded.transition(id.into(), action);
    transition(Action::Start).await?;
    let before_restart = reloaded.snapshot();
    transition(Action::Restart).await?;
    let restarted = reloaded.snapshot();
    let new = restarted
        .connections
        .get(id)
        .context("missing restarted process")?;
    let before = before_restart
        .connections
        .get(id)
        .context("missing started process")?;
    assert_eq!(new.instance, instance);
    assert_eq!(runtime(new).await?["label"], "gamma");
    assert_ne!(runtime(new).await?["pid"], runtime(before).await?["pid"]);

    assert!(matches!(reloaded.catalog().await?.as_slice(), [p] if p.active));
    let mut bytes = fs::read(&manifest).await?;
    bytes.push(b'\n');
    fs::write(&manifest, bytes).await?;
    assert!(matches!(
        transition(Action::Restart).await,
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        transition(activate("replace")).await,
        Err(AppError::Conflict(_))
    ));
    let failed = Registry::load(tree.0.clone(), pool.clone()).await?;
    let transition_failed = |action| failed.transition(id.into(), action);
    assert!(matches!(failed.catalog().await?.as_slice(), [p] if !p.active));
    assert_eq!(
        serde_json::to_value(failed.status().await?)?[0]["state"],
        "failed"
    );
    assert!(matches!(
        transition_failed(activate("replace")).await,
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        transition_failed(Action::Start).await,
        Err(AppError::Conflict(_))
    ));
    transition_failed(Action::Reinstall).await?;
    let reinstalled = failed.snapshot();
    let conn = reinstalled
        .connections
        .get(id)
        .context("missing reinstalled process")?;
    assert_ne!(conn.digest, pinned);
    assert_eq!(conn.instance, instance);
    assert_eq!(runtime(conn).await?["label"], "gamma");
    assert_eq!(runtime(new).await?["label"], "gamma");

    transition_failed(Action::Delete).await?;
    assert!(matches!(failed.catalog().await?.as_slice(), [p] if !p.active));
    assert!(failed.status().await?.is_empty());
    assert!(fs::try_exists(manifest).await?);
    assert_eq!(
        serde_json::to_value(failed.installed().await?)?,
        json!([{"package":"runtime_info","version":"0.2.0"}])
    );
    transition_failed(activate("new")).await?;
    let recreated = failed.snapshot();
    assert_ne!(
        recreated
            .connections
            .get(id)
            .context("missing new process")?
            .instance,
        instance
    );
    Ok(())
}

#[tokio::test]
#[ignore = "also requires SVOD_TEST_RUNTIME_INFO_UPGRADE pointing to a provisioned newer runtime_info version directory"]
async fn lifecycle_upgrade_and_rollback_commit_only_verified_releases() -> Result<()> {
    let tree = PackageTree::new().await?;
    let upgrade = PathBuf::from(
        std::env::var_os("SVOD_TEST_RUNTIME_INFO_UPGRADE")
            .context("set SVOD_TEST_RUNTIME_INFO_UPGRADE")?,
    );
    let parsed: Value = serde_json::from_slice(&fs::read(upgrade.join("manifest.json")).await?)?;
    let version = parsed["version"]
        .as_str()
        .context("missing upgrade version")?;
    assert!(
        crate::manifest::Activation {
            package: "runtime_info".into(),
            version: version.into(),
            settings: BTreeMap::new()
        }
        .valid_path()
    );
    tree.copy(&upgrade, version).await?;
    let pool = test_pool().await?;
    let registry = Registry::load(tree.0.clone(), pool.clone()).await?;
    let id = "live";
    let transition = |action| registry.transition(id.into(), action);
    transition(activate("alpha")).await?;
    let first = registry.snapshot();
    let original = first.connections.get(id).context("missing first process")?;
    let original_ui = original
        .embedded_ui()
        .context("missing original interface")?;
    let update = |version: &str| {
        Action::Update(Update {
            version: version.into(),
            settings: Some(fields("beta")),
        })
    };
    assert!(matches!(
        transition(update("0.2.0+rebuild")).await,
        Err(AppError::Conflict(_))
    ));
    let invalid = Action::Update(Update {
        version: version.into(),
        settings: Some(fields("")),
    });
    assert!(matches!(
        transition(invalid).await,
        Err(AppError::BadRequest(_))
    ));

    let wrong = tree
        .copy(&tree.0.join("runtime_info/0.2.0"), "999.0.0")
        .await?;
    let mut wrong_manifest: Value = serde_json::from_slice(&fs::read(&wrong).await?)?;
    wrong_manifest["version"] = json!("999.0.0");
    fs::write(&wrong, serde_json::to_vec(&wrong_manifest)?).await?;
    assert!(matches!(
        transition(update("999.0.0")).await,
        Err(AppError::BadGateway(_))
    ));
    assert_eq!(registry.snapshot().revision, first.revision);

    pool.get().await?.batch_execute(
        "ALTER TABLE plugin_host_connections ADD CONSTRAINT reject_upgrade CHECK (rollback IS NULL)",
    ).await?;
    assert!(matches!(
        transition(update(version)).await,
        Err(AppError::Internal(_))
    ));
    assert_eq!(registry.snapshot().revision, first.revision);
    assert_eq!(runtime(original).await?["label"], "alpha");
    pool.get()
        .await?
        .batch_execute("ALTER TABLE plugin_host_connections DROP CONSTRAINT reject_upgrade")
        .await?;
    transition(update(version)).await?;
    let upgraded = registry.snapshot();
    let current = upgraded
        .connections
        .get(id)
        .context("missing upgraded process")?;
    assert_eq!(current.version, version);
    assert_eq!(current.instance, original.instance);
    let current_ui = current.embedded_ui().context("missing updated interface")?;
    assert_eq!(original.embedded_ui(), Some(original_ui));
    assert_eq!(runtime(current).await?["label"], "beta");
    assert_eq!(runtime(original).await?["label"], "alpha");
    let reloaded = Registry::load(tree.0.clone(), pool).await?;
    assert_eq!(
        serde_json::to_value(reloaded.status().await?)?[0]["rollback_version"],
        "0.2.0"
    );
    let transition = |action| reloaded.transition(id.into(), action);
    let revision = reloaded.snapshot().revision;
    assert_eq!(
        reloaded
            .snapshot()
            .connections
            .get(id)
            .and_then(|c| c.embedded_ui()),
        Some(current_ui)
    );

    let manifest = tree.0.join("runtime_info/0.2.0/manifest.json");
    let mut old_manifest = fs::read(&manifest).await?;
    let original_len = old_manifest.len();
    old_manifest.push(b'\n');
    fs::write(&manifest, &old_manifest).await?;
    assert!(matches!(
        transition(Action::Rollback).await,
        Err(AppError::Conflict(_))
    ));
    assert_eq!(reloaded.snapshot().revision, revision);
    old_manifest.truncate(original_len);
    fs::write(&manifest, old_manifest).await?;
    transition(Action::Rollback).await?;
    let rolled_back = reloaded.snapshot();
    let previous = rolled_back
        .connections
        .get(id)
        .context("missing rollback process")?;
    assert_eq!(previous.instance, original.instance);
    assert_eq!(previous.digest, original.digest);
    assert_eq!(previous.embedded_ui(), Some(original_ui));
    assert_eq!(runtime(previous).await?["label"], "alpha");
    assert!(matches!(
        transition(Action::Rollback).await,
        Err(AppError::Conflict(_))
    ));
    Ok(())
}
