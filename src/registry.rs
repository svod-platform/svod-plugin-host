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
};
use svod_plugin_rbac::{PermissionDefinition, authorize};
use svod_plugin_sdk::Client;
use tokio::{
    fs,
    sync::{Mutex, Semaphore},
};

use crate::{
    Query,
    bridge::{Bridge, Budget, rpc_error},
    manifest::{self, Activation, Manifest},
    openapi,
    services::Services,
    settings::{Config, Settings},
};

mod lifecycle;
pub(crate) use lifecycle::{Action, InstalledPackage, Status, Update};

pub struct Connection {
    pub id: String,
    pub instance: uuid::Uuid,
    pub package: String,
    pub version: String,
    pub directory: PathBuf,
    pub queries: Vec<Query>,
    pub permissions: Vec<PermissionDefinition>,
    pub ui_permissions: Vec<String>,
    pub(crate) command_permissions: BTreeMap<String, Vec<String>>,
    pub(crate) blob_permissions: BTreeMap<String, Vec<String>>,
    pub(crate) document: utoipa::openapi::OpenApi,
    pub(crate) client: Client,
    pub(crate) services: Services,
    pub(crate) bridge: Bridge,
    pub(crate) digest: String,
    pub(crate) settings: Settings,
    slots: Slots,
    pub(crate) object_store: bool,
    query_batch: bool,
}

struct Slots {
    running: Semaphore,
    waiting: Semaphore,
}

impl Slots {
    async fn acquire(&self) -> ApiResult<tokio::sync::SemaphorePermit<'_>> {
        if let Ok(permit) = self.running.try_acquire() {
            return Ok(permit);
        }
        let busy = || AppError::NotConfigured("Подключение занято".into());
        let _waiting = self.waiting.try_acquire().map_err(|_| busy())?;
        tokio::time::timeout(std::time::Duration::from_secs(2), self.running.acquire())
            .await
            .map_err(|_| busy())?
            .map_err(|_| busy())
    }
}

impl Connection {
    pub(crate) async fn acquire(&self) -> ApiResult<tokio::sync::SemaphorePermit<'_>> {
        self.slots.acquire().await
    }

    pub async fn call(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: Value,
    ) -> ApiResult<Vec<Value>> {
        self.call_with_budget(state, user, query, args, None).await
    }

    pub(crate) async fn call_with_budget(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: Value,
        budget: Option<Budget>,
    ) -> ApiResult<Vec<Value>> {
        let query = self.authorize_query(state, user, query).await?;
        let observation = self.history_observation(state, query);
        let rows = self
            .execute(state, Some(user), query, &args, budget)
            .await?;
        self.observe(state, observation.as_ref(), query, &args, &rows)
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
                "Плагин не поддерживает пакетные запросы".into(),
            ));
        }
        if args.len() > Self::MAX_BATCH_SIZE {
            return Err(AppError::BadRequest(
                "Превышен размер пакета запросов".into(),
            ));
        }
        let checks: Vec<_> = args
            .iter()
            .map(|arg| query.validate_args(arg).map(|()| arg))
            .collect();
        let keys: Vec<_> = checks
            .iter()
            .filter_map(|check| check.as_ref().ok().copied())
            .collect();
        let observation = self.history_observation(state, query);
        let mut replies = if keys.is_empty() {
            Vec::new()
        } else {
            let _permit = self.acquire().await?;
            let _applied = self.settings.ready().await?;
            if self.services.callbacks() {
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
            .map_err(rpc_error)?
        }
        .into_iter();
        let mut results = Vec::with_capacity(args.len());
        for check in checks {
            results.push(
                async {
                    let arg = check?;
                    let rows = replies
                        .next()
                        .ok_or_else(|| AppError::BadGateway("Неполный ответ плагина".into()))?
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

    fn history_observation(
        &self,
        state: &AppState,
        query: &Query,
    ) -> Option<(Arc<dyn crate::QueryHistory>, Arc<Snapshot>)> {
        if !query.publish {
            return None;
        }
        let history = state.get::<dyn crate::QueryHistory>()?;
        let snapshot = state.require::<Registry>().snapshot();
        let active = snapshot.connections.get(&self.id)?;
        std::ptr::eq(active.as_ref(), self).then_some((history, snapshot))
    }

    async fn observe(
        &self,
        state: &AppState,
        observation: Option<&(Arc<dyn crate::QueryHistory>, Arc<Snapshot>)>,
        query: &Query,
        args: &Value,
        rows: &[Value],
    ) -> ApiResult<()> {
        // Callbacks resolve dependencies live; a result may span different access contracts.
        if let Some((history, snapshot)) = observation
            && Arc::ptr_eq(snapshot, &state.require::<Registry>().snapshot())
        {
            history.observe(snapshot, self, query, args, rows).await?;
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
        if !query.publish {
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
        let _permit = self.acquire().await?;
        let _applied = self.settings.ready().await?;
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
    }

    pub(crate) async fn healthy(&self) -> bool {
        self.settings.ready().await.is_ok() && self.client.healthy().await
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
            return Err(AppError::Conflict("реестр подключений изменился".into()));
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
            .context("Каталог пакетов не найден")?;
        Self::package_at(&root, request).await
    }

    async fn package_files(root: &Path, request: &Activation) -> Result<(PathBuf, Vec<u8>)> {
        ensure!(request.valid_path(), "Некорректное имя пакета или версия");
        let directory = root.join(&request.package).join(&request.version);
        ensure!(
            fs::canonicalize(&directory)
                .await
                .context("Версия пакета не установлена")?
                == directory,
            "Путь пакета должен быть прямым"
        );
        let path = directory.join("manifest.json");
        let binary = directory.join("plugin");
        manifest::regular_file(&path).await?;
        manifest::regular_file(&binary).await?;
        ensure!(
            fs::metadata(&path).await?.len() <= 256 * 1024,
            "Слишком большой манифест"
        );
        Ok((directory, fs::read(path).await?))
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
            "Содержимое предыдущего пакета изменилось"
        );
        Ok(Services {
            events,
            ..Default::default()
        })
    }

    async fn package_at(root: &Path, request: &Activation) -> Result<Package> {
        let (directory, data) = Self::package_files(root, request).await?;
        let mut manifest: Manifest =
            serde_json::from_slice(&data).context("Некорректный манифест")?;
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
        input: BTreeMap<String, Value>,
        package: Package,
        digest: String,
    ) -> ApiResult<Connection> {
        let Package {
            manifest,
            directory,
            root,
            ..
        } = package;
        let binary = directory.join("plugin");
        let secret_dir = root.join(".secrets").join(&manifest.package).join(id);
        let mut settings = Settings::new(manifest.config, secret_dir, input)
            .await
            .map_err(|error| AppError::BadRequest(error.to_string()))?;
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
        .map_err(|_| AppError::BadGateway("Плагин не подтвердил готовность".into()))?;
        if settings.hot_reload() && !client.hot_reload() {
            return Err(AppError::BadGateway(
                "Плагин не поддерживает горячее обновление".into(),
            ));
        }
        settings.check_initial(&client).await?;
        manifest.services.check_handlers(&client).await?;
        let document = openapi::document(id, &manifest.version, &manifest.queries);
        Ok(Connection {
            id: id.into(),
            instance,
            package: manifest.package,
            version: manifest.version,
            directory,
            queries: manifest.queries,
            permissions: manifest.permissions,
            ui_permissions: manifest.ui_permissions,
            command_permissions: manifest.command_permissions,
            blob_permissions: manifest.blob_permissions,
            services: manifest.services,
            bridge,
            object_store: manifest.object_store,
            query_batch: manifest.query_batch,
            document,
            client,
            settings,
            digest,
            slots: Slots {
                running: Semaphore::new(8),
                waiting: Semaphore::new(16),
            },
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

    #[tokio::test]
    async fn queue_backpressure_and_cancellation() -> Result<()> {
        let slots = Slots {
            running: Semaphore::new(1),
            waiting: Semaphore::new(1),
        };
        let first = slots.acquire().await?;
        {
            let queued = slots.acquire();
            tokio::pin!(queued);
            tokio::select! {
                biased;
                _ = &mut queued => anyhow::bail!("busy slot reused"),
                _ = std::future::ready(()) => {}
            }
            assert!(matches!(
                slots.acquire().await,
                Err(AppError::NotConfigured(_))
            ));
        }
        let next = slots.acquire();
        tokio::pin!(next);
        tokio::select! {
            biased;
            _ = &mut next => anyhow::bail!("cancelled waiter did not release its place"),
            _ = std::future::ready(()) => {}
        }
        drop(first);
        let _permit = next.await?;
        Ok(())
    }
}
