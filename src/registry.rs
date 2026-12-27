use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
};

use anyhow::{Context, Result, ensure};
use diesel::{
    QueryResult, QueryableByName, sql_query,
    sql_types::{Array, Uuid as SqlUuid},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::Value;
use sha2::{Digest, Sha256};
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    storage::PgPool,
    telemetry::{self, trace},
};
use svod_plugin_rbac::{PermissionDefinition, authorize};
use svod_plugin_sdk::Client;
use tokio::{fs, sync::Mutex};

use crate::{
    HistoryAccess, Query,
    bridge::{Bridge, Budget, rpc_error},
    manifest::{self, Activation, Manifest},
    openapi,
    services::Services,
    settings::{Config, Settings},
};

pub(crate) mod archive;
mod lifecycle;
mod supervisor;
mod sync;
pub(crate) use lifecycle::{Action, InstalledPackage, Status, Update};

pub struct Connection {
    pub id: String,
    pub instance: uuid::Uuid,
    pub package: String,
    pub version: String,
    pub queries: Vec<Query>,
    pub permissions: Vec<PermissionDefinition>,
    pub ui_permissions: Vec<String>,
    pub(crate) ingest_command: Option<String>,
    pub(crate) command_permissions: BTreeMap<String, Vec<String>>,
    pub(crate) blob_permissions: BTreeMap<String, Vec<String>>,
    pub(crate) document: utoipa::openapi::OpenApi,
    pub(crate) contract_fingerprint: String,
    pub(crate) client: Client,
    pub(crate) services: Services,
    pub(crate) bridge: Bridge,
    pub(crate) digest: String,
    pub(crate) launch_id: uuid::Uuid,
    pub(crate) settings: Settings,
    #[cfg(feature = "providers")]
    pub(crate) channel_key: std::sync::OnceLock<[u8; 32]>,
    pub(crate) object_store: bool,
    query_batch: bool,
    probe: supervisor::Probe,
}

pub(crate) fn contract_revision(revision: u64, launch_id: uuid::Uuid) -> String {
    format!("{launch_id}:{revision:016x}")
}

impl Connection {
    pub fn embedded_ui(&self) -> Option<&str> {
        self.client.embedded_ui()
    }

    pub(crate) fn contract_revision(&self, revision: u64) -> String {
        contract_revision(revision, self.launch_id)
    }

    pub(crate) fn limited<T>(
        &self,
        state: &AppState,
        user: Option<&AuthUser>,
        call: impl Future<Output = ApiResult<T>>,
    ) -> impl Future<Output = ApiResult<T>> {
        // Keep the tonic future out of the nested quota, trace and timeout state machines.
        self.run_limited(state, user, false, Box::pin(call))
    }

    /// This fallback is only for local, authorized SQL reads that do not call a plugin.
    pub(crate) async fn limited_local_read<T>(
        &self,
        state: &AppState,
        user: Option<&AuthUser>,
        call: impl Future<Output = ApiResult<T>>,
    ) -> ApiResult<T> {
        self.run_limited(state, user, true, call).await
    }

    async fn run_limited<T>(
        &self,
        state: &AppState,
        user: Option<&AuthUser>,
        local: bool,
        call: impl Future<Output = ApiResult<T>>,
    ) -> ApiResult<T> {
        use std::time::{Duration, Instant};
        use svod_kernel::cache::{QuotaOutcome, Quotas};

        let registry = state.require::<Registry>();
        registry.accepting()?;
        if !local && self.probe.failure().is_some() {
            return Err(AppError::NotConfigured("Plugin is restarting".into()));
        }
        let quotas = state.require::<dyn Quotas>();
        let (permit, deadline) = match async {
            let limits = quotas.limits(&self.id).await?;
            let permit = quotas
                .acquire(&self.id, user.map_or("system", AuthUser::uid), &limits)
                .await?;
            Ok::<_, AppError>((permit, Duration::from_millis(limits.timeout_ms.into())))
        }
        .await
        {
            Ok(admission) => admission,
            Err(error @ AppError::NotConfigured(_)) if local && user.is_some() => {
                static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
                let until = tokio::time::Instant::now() + Duration::from_secs(2);
                let _slot = tokio::time::timeout_at(until, SLOTS.acquire())
                    .await
                    .map_err(|_| AppError::RateLimited(1))?
                    .map_err(|_| error)?;
                let started = Instant::now();
                let result = tokio::time::timeout_at(until, async {
                    registry.ensure_runnable(self, true).await?;
                    call.await
                })
                .await
                .unwrap_or_else(|_| Err(AppError::BadGateway("Read timed out".into())));
                telemetry::observe("sql.local", &self.id, started.elapsed(), result.is_ok());
                return result;
            }
            Err(error) => return Err(error),
        };
        let started = Instant::now();
        let invoke = async {
            registry.ensure_runnable(self, local).await?;
            tokio::time::timeout(deadline, svod_plugin_sdk::with_rpc_timeout(deadline, call))
                .await
                .unwrap_or_else(|_| Err(AppError::BadGateway("Integration timed out".into())))
        };
        let result = if local {
            invoke.await
        } else {
            trace::TraceContext::start(trace::current())
                .run("plugin.call", invoke, trace::result_outcome)
                .await
        };
        if !local {
            self.probe.record_call(&result);
        }
        telemetry::observe(
            if local { "sql.local" } else { "grpc" },
            &self.id,
            started.elapsed(),
            result.is_ok(),
        );
        permit
            .finish(match &result {
                Ok(_) => QuotaOutcome::Success,
                Err(AppError::UpstreamRateLimited(delay)) => QuotaOutcome::Throttled(*delay),
                Err(AppError::BadGateway(_) | AppError::NotConfigured(_)) if !local => {
                    // Local process loss must not open the upstream circuit on healthy replicas.
                    if self.client.process_exited() {
                        self.probe.record(svod_plugin_sdk::ProcessHealth::Exited);
                        QuotaOutcome::Ignored
                    } else if self.probe.failure().is_some() {
                        QuotaOutcome::Ignored
                    } else {
                        QuotaOutcome::Failed
                    }
                }
                Err(_) => QuotaOutcome::Ignored,
            })
            .await;
        result
    }

    pub async fn call(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: Value,
    ) -> ApiResult<Vec<Value>> {
        self.call_with_budget(state, user, query, &args, None).await
    }

    pub(crate) async fn call_with_budget(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: &Value,
        budget: Option<Budget>,
    ) -> ApiResult<Vec<Value>> {
        let query = self.authorize_query(state, user, query).await?;
        let observation = self.history_observation(state, user, query).await;
        let rows = self.execute(state, Some(user), query, args, budget).await?;
        self.observe(state, observation.as_ref(), query, args, &rows)
            .await?;
        Ok(rows)
    }

    pub const MAX_BATCH_SIZE: usize = svod_plugin_protocol::MAX_QUERY_BATCH_SIZE;

    pub fn supports_query_batch(&self) -> bool {
        self.query_batch
    }

    /// Runs one authorized read batch. Argument, row and history failures are per key.
    pub async fn call_batch(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: &[Value],
    ) -> ApiResult<Vec<ApiResult<Vec<Value>>>> {
        let query = self.authorize_query(state, user, query).await?;
        if !self.query_batch {
            return Err(AppError::NotConfigured(
                "Plugin does not support batch requests".into(),
            ));
        }
        if args.len() > Self::MAX_BATCH_SIZE {
            return Err(AppError::BadRequest("Batch request size exceeded".into()));
        }
        let checks: Vec<_> = args
            .iter()
            .map(|arg| query.validate_args(arg).map(|()| arg))
            .collect();
        let keys: Vec<_> = checks
            .iter()
            .filter_map(|check| check.as_ref().ok().copied())
            .collect();
        let observation = if keys.is_empty() {
            None
        } else {
            self.history_observation(state, user, query).await
        };
        let mut replies = if keys.is_empty() {
            Vec::new()
        } else {
            self.limited(state, Some(user), async {
                let replies = if self.services.callbacks() {
                    let call = self.begin(state, Some(user), None, Budget::default())?;
                    self.client
                        .query_batch_scoped(
                            &query.name,
                            &query.variant,
                            query.version,
                            &keys,
                            &call.token,
                        )
                        .await
                } else {
                    self.client
                        .query_batch(&query.name, &query.variant, query.version, &keys)
                        .await
                }
                .map_err(rpc_error)?;
                if let Some(wait) = replies
                    .iter()
                    .filter_map(|reply| {
                        reply
                            .as_ref()
                            .err()?
                            .downcast_ref::<tonic::Status>()
                            .and_then(svod_plugin_sdk::retry_after)
                    })
                    .max()
                {
                    return Err(AppError::UpstreamRateLimited(wait));
                }
                if replies.iter().all(Result::is_err)
                    && replies.iter().any(|reply| {
                        reply.as_ref().err().is_some_and(|err| {
                            err.downcast_ref::<tonic::Status>().is_none_or(|s| {
                                matches!(
                                    s.code(),
                                    tonic::Code::Unavailable
                                        | tonic::Code::Internal
                                        | tonic::Code::DeadlineExceeded
                                )
                            })
                        })
                    })
                {
                    return Err(AppError::BadGateway("Batch request failed".into()));
                }
                Ok(replies)
            })
            .await?
        }
        .into_iter();
        let mut results = Vec::with_capacity(args.len());
        for check in checks {
            results.push(
                async {
                    let arg = check?;
                    let rows = replies
                        .next()
                        .ok_or_else(|| AppError::BadGateway("Incomplete plugin response".into()))?
                        .map_err(rpc_error)?;
                    query.validate_rows(&rows)?;
                    self.observe(state, observation.as_ref(), query, arg, &rows)
                        .await?;
                    Ok(rows)
                }
                .await,
            );
        }
        Ok(results)
    }

    pub fn snapshot_sink(&self) -> bool {
        self.services.snapshot_sink
    }

    pub fn personal(&self) -> bool {
        self.services.dashboard || self.services.workflow
    }

    pub fn allows_history(&self, query: &Query) -> bool {
        // History streams share results across callers.
        query.publish && self.shareable_history()
    }

    async fn history_observation(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
    ) -> Option<(Arc<dyn crate::QueryHistory>, Arc<Snapshot>, HistoryAccess)> {
        if !self.allows_history(query) {
            return None;
        }
        let history = state.get::<dyn crate::QueryHistory>()?;
        let snapshot = state.require::<Registry>().snapshot();
        let access = self
            .history_access(state, &snapshot, query, Some(user))
            .await
            .ok()?;
        Some((history, snapshot, access))
    }

    async fn observe(
        &self,
        state: &AppState,
        observation: Option<&(Arc<dyn crate::QueryHistory>, Arc<Snapshot>, HistoryAccess)>,
        query: &Query,
        args: &Value,
        rows: &[Value],
    ) -> ApiResult<()> {
        // Callbacks resolve dependencies live; a result may span different access contracts.
        if let Some((history, snapshot, access)) = observation
            && access.is_current(state, snapshot).await?
        {
            history.observe(access, self, query, args, rows).await?;
        }
        Ok(())
    }

    pub(super) fn registered(&self, query: &Query) -> ApiResult<&Query> {
        self.queries
            .iter()
            .find(|q| {
                q.name == query.name && q.variant == query.variant && q.version == query.version
            })
            .ok_or(AppError::NotFound)
    }

    /// For administrator-configured samplers only. Interactive requests must use `call`.
    pub async fn sample(
        &self,
        state: &AppState,
        user: Option<&AuthUser>,
        query: &Query,
        args: &Value,
    ) -> ApiResult<Vec<Value>> {
        let query = match user {
            Some(user) => self.authorize_query(state, user, query).await?,
            None => self.registered(query)?,
        };
        if !self.allows_history(query) {
            return Err(AppError::NotFound);
        }
        self.execute(state, user, query, args, None).await
    }

    async fn execute(
        &self,
        state: &AppState,
        user: Option<&AuthUser>,
        query: &Query,
        args: &Value,
        budget: Option<Budget>,
    ) -> ApiResult<Vec<Value>> {
        query.validate_args(args)?;
        self.limited(state, user, async {
            let rows = if self.services.callbacks() {
                let call = self.begin(state, user, None, budget.unwrap_or_default())?;
                self.client
                    .query_scoped(
                        &query.name,
                        &query.variant,
                        query.version,
                        args,
                        &call.token,
                    )
                    .await
            } else {
                self.client
                    .query(&query.name, &query.variant, query.version, args)
                    .await
            }
            .map_err(rpc_error)?;
            query.validate_rows(&rows)?;
            Ok(rows)
        })
        .await
    }

    pub(crate) async fn healthy(&self) -> bool {
        self.probe.failure().is_none() && self.client.healthy().await
    }
}

#[derive(Default, Clone)]
pub struct Snapshot {
    pub revision: u64,
    pub connections: BTreeMap<String, Arc<Connection>>,
}

impl Snapshot {
    pub fn check_revision(&self, requested: u64) -> ApiResult<()> {
        if self.revision != requested {
            return Err(AppError::Conflict("connection registry changed".into()));
        }
        Ok(())
    }
}

type SystemTopics = Vec<(String, String, u32)>;

pub struct Registry {
    root: PathBuf,
    pub(crate) pool: PgPool,
    pub(super) writer: Mutex<()>,
    active: RwLock<Arc<Snapshot>>,
    system_topics: std::sync::OnceLock<SystemTopics>,
    pub(crate) sync_started: std::sync::Once,
    supervisor: supervisor::Supervisor,
}
svod_kernel::port!(Registry, "QueryRegistry");

struct Package {
    manifest: Manifest,
    directory: PathBuf,
    data: Vec<u8>,
    schema_hash: Option<[u8; 32]>,
    root: PathBuf,
}

impl Package {
    async fn digest(&self) -> Result<String> {
        package_digest(&self.directory.join("plugin"), &self.data, self.schema_hash).await
    }
}

pub(crate) async fn package_digest(
    binary: &Path,
    manifest: &[u8],
    schema_hash: Option<[u8; 32]>,
) -> Result<String> {
    let path = binary.to_owned();
    let mut hash = Sha256::new();
    hash.update(Sha256::digest(manifest));
    if let Some(schemas) = schema_hash {
        hash.update(schemas);
    }
    tokio::task::spawn_blocking(move || {
        std::io::copy(&mut std::fs::File::open(path)?, &mut hash)?;
        Ok(format!("{:x}", hash.finalize()))
    })
    .await?
}

impl Registry {
    pub async fn authorize_query_scope(
        state: &AppState,
        user: &AuthUser,
        scope: &str,
    ) -> ApiResult<()> {
        authorize(state, user, "queries.execute", scope).await
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub async fn authorized_connection(
        state: &AppState,
        user: &AuthUser,
        id: &str,
        action: &str,
        revision: Option<u64>,
    ) -> ApiResult<(Arc<Self>, Arc<Connection>)> {
        authorize(state, user, action, id).await?;
        let registry = state.require::<Self>();
        let snapshot = registry.snapshot();
        if let Some(revision) = revision {
            snapshot.check_revision(revision)?;
        }
        let connection = snapshot.connections.get(id).ok_or(AppError::NotFound)?;
        Ok((registry, connection.clone()))
    }

    pub async fn enabled_instances(
        db: &mut AsyncPgConnection,
        candidates: &[uuid::Uuid],
    ) -> QueryResult<Vec<uuid::Uuid>> {
        Self::select_enabled(db, candidates, false).await
    }

    /// Keep these instances enabled until the caller's transaction commits.
    pub async fn lock_enabled_instances(
        db: &mut AsyncPgConnection,
        candidates: &[uuid::Uuid],
    ) -> QueryResult<Vec<uuid::Uuid>> {
        Self::select_enabled(db, candidates, true).await
    }

    async fn select_enabled(
        db: &mut AsyncPgConnection,
        candidates: &[uuid::Uuid],
        lock: bool,
    ) -> QueryResult<Vec<uuid::Uuid>> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        #[derive(QueryableByName)]
        struct Enabled {
            #[diesel(sql_type = SqlUuid)]
            instance: uuid::Uuid,
        }
        let query =
            "SELECT instance FROM plugin_host_connections WHERE enabled AND instance=ANY($1)";
        let query = if lock {
            sql_query(query).sql(" FOR SHARE")
        } else {
            sql_query(query)
        };
        Ok(query
            .bind::<Array<SqlUuid>, _>(candidates)
            .load::<Enabled>(db)
            .await?
            .into_iter()
            .map(|row| row.instance)
            .collect())
    }

    fn publish(&self, snapshot: Snapshot) {
        // Only complete immutable snapshots enter the lock.
        let mut active = self.active.write().unwrap_or_else(PoisonError::into_inner);
        self.supervisor.retire(&active, &snapshot);
        let old = std::mem::replace(&mut *active, Arc::new(snapshot));
        drop(active);
        drop(old);
    }

    pub(crate) async fn config(&self, package: String, version: String) -> Result<Config> {
        let request = Activation {
            package,
            version,
            settings: BTreeMap::new(),
        };
        let package = self.package(&request).await?;
        package.manifest.config.compile()?;
        Ok(package.manifest.config)
    }

    async fn package(&self, request: &Activation) -> Result<Package> {
        let root = fs::canonicalize(&self.root)
            .await
            .context("Package directory not found")?;
        Self::package_at(&root, request).await
    }

    async fn package_files(root: &Path, request: &Activation) -> Result<(PathBuf, Vec<u8>)> {
        ensure!(request.valid_path(), "Invalid package name or version");
        let directory = root.join(&request.package).join(&request.version);
        ensure!(
            fs::canonicalize(&directory)
                .await
                .context("Package version is not installed")?
                == directory,
            "Package path must be direct"
        );
        manifest::regular_file(&directory.join("plugin")).await?;
        let data = manifest::read_manifest(&directory).await?;
        Ok((directory, data))
    }

    // Only the pinned event contracts matter for an inactive release. Never launch its executable.
    pub(crate) async fn pinned_events(
        &self,
        request: &Activation,
        pinned: &str,
    ) -> Result<Services> {
        #[derive(serde::Deserialize)]
        struct Contracts {
            #[serde(default)]
            events: crate::services::Events,
        }
        let root = fs::canonicalize(&self.root).await?;
        let (directory, data) = Self::package_files(&root, request).await?;
        let Contracts { mut events } = serde_json::from_slice(&data)?;
        let schemas = events.resolve_schemas(&directory).await?;
        ensure!(
            package_digest(&directory.join("plugin"), &data, schemas).await? == pinned,
            "Previous package contents have changed"
        );
        Ok(Services {
            events,
            ..Default::default()
        })
    }

    async fn package_at(root: &Path, request: &Activation) -> Result<Package> {
        let (directory, data) = Self::package_files(root, request).await?;
        let mut manifest: Manifest = serde_json::from_slice(&data).context("Invalid manifest")?;
        let schema_hash = manifest.prepare(request, &directory).await?;
        Ok(Package {
            manifest,
            directory,
            data,
            schema_hash,
            root: root.into(),
        })
    }

    async fn launch(
        id: &str,
        instance: uuid::Uuid,
        launch_id: uuid::Uuid,
        input: BTreeMap<String, Value>,
        package: Package,
        digest: String,
        validated: Option<&Value>,
    ) -> ApiResult<Connection> {
        let Package {
            manifest,
            directory,
            root,
            ..
        } = package;
        let binary = directory.join("plugin");
        let secret_dir = root.join(".secrets").join(&manifest.package).join(id);
        let document = openapi::connection_document(id, &manifest);
        let settings = Settings::new(manifest.config, secret_dir, input, launch_id)
            .await
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
        if validated.is_some_and(|values| values != settings.initial()) {
            return Err(AppError::Conflict("Connection secrets have changed".into()));
        }
        let bridge = Bridge::default();
        let client = if manifest.services.callbacks() {
            Client::launch_with_host(
                &binary,
                &manifest.package,
                &manifest.version,
                id,
                settings.initial(),
                bridge.clone(),
            )
            .await
        } else {
            Client::launch(
                &binary,
                &manifest.package,
                &manifest.version,
                id,
                settings.initial(),
            )
            .await
        }
        .map_err(|_| AppError::BadGateway("Plugin did not confirm readiness".into()))?;
        if settings.hot_reload() && !client.hot_reload() {
            return Err(AppError::BadGateway(
                "Plugin does not support hot updates".into(),
            ));
        }
        settings.check_initial(&client).await?;
        manifest.services.check_handlers(&client).await?;
        Ok(Connection {
            id: id.into(),
            #[cfg(feature = "providers")]
            channel_key: std::sync::OnceLock::new(),
            instance,
            package: manifest.package,
            version: manifest.version,
            queries: manifest.queries,
            permissions: manifest.permissions,
            ui_permissions: manifest.ui_permissions,
            ingest_command: manifest.ingest_command,
            command_permissions: manifest.command_permissions,
            blob_permissions: manifest.blob_permissions,
            services: manifest.services,
            bridge,
            object_store: manifest.object_store,
            query_batch: manifest.query_batch,
            document,
            contract_fingerprint: manifest.contract_fingerprint,
            client,
            settings,
            digest,
            launch_id,
            probe: supervisor::Probe::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn package_event_schemas_are_resolved_pinned_and_confined() -> Result<()> {
        struct TempDirectory(PathBuf);

        impl Drop for TempDirectory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let root = TempDirectory(
            std::env::temp_dir()
                .canonicalize()?
                .join(uuid::Uuid::new_v4().to_string()),
        );
        let request = Activation {
            package: "analysis".into(),
            version: "1.0.0".into(),
            settings: BTreeMap::new(),
        };
        let package = root.0.join(&request.package).join(&request.version);
        fs::create_dir_all(&package).await?;
        fs::write(package.join("plugin"), b"binary").await?;

        let mut manifest = json!({
            "package": request.package,
            "version": request.version,
            "protocol": svod_plugin_protocol::PROTOCOL_VERSION,
            "events": {
                "publishes": [{"type": "analysis.completed", "version": 1, "schema": "event.json"}],
                "subscribes": [{
                    "source": "svod.auth", "type": "user.created", "version": 1, "handler": "on_user_created"
                }]
            }
        });
        let manifest_path = package.join("manifest.json");
        fs::write(&manifest_path, serde_json::to_vec(&manifest)?).await?;
        let schema = package.join("event.json");
        fs::write(&schema, br#"{"type":"object"}"#).await?;
        let first = Registry::package_at(&root.0, &request).await?;
        let services = &first.manifest.services;
        assert!(services.callbacks());
        assert_eq!(
            serde_json::to_value(services)?["events"]["publishes"][0]["schema"],
            json!({"type": "object"}),
        );

        fs::write(&schema, br#"{"type":"string"}"#).await?;
        let changed = Registry::package_at(&root.0, &request).await?;
        assert_ne!(first.digest().await?, changed.digest().await?);

        fs::write(&schema, vec![b' '; 256 * 1024 + 1]).await?;
        assert!(Registry::package_at(&root.0, &request).await.is_err());

        #[cfg(unix)]
        {
            fs::remove_file(&schema).await?;
            let outside = root.0.join("outside.json");
            fs::write(&outside, b"true").await?;
            std::os::unix::fs::symlink(outside, &schema)?;
            assert!(Registry::package_at(&root.0, &request).await.is_err());
        }

        fs::write(
            package
                .parent()
                .context("missing package parent")?
                .join("event.json"),
            b"true",
        )
        .await?;
        manifest["events"]["publishes"][0]["schema"] = json!("../event.json");
        fs::write(manifest_path, serde_json::to_vec(&manifest)?).await?;
        assert!(Registry::package_at(&root.0, &request).await.is_err());
        Ok(())
    }
}
