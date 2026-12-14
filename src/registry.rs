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
use svod_plugin_rbac::{allowed_scopes, authorize};
use svod_plugin_sdk::Client;
use tokio::{
    fs,
    sync::{Mutex, Semaphore},
};

use crate::{
    Query,
    manifest::{self, Activation, Manifest},
    openapi,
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
    pub(crate) document: utoipa::openapi::OpenApi,
    pub(crate) client: Client,
    pub(crate) digest: String,
    pub(crate) settings: Settings,
    pub(crate) permits: Semaphore,
    pub(crate) object_store: bool,
}

impl Connection {
    pub async fn call(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: Value,
    ) -> ApiResult<Vec<Value>> {
        authorize(state, user, "queries.execute", &self.id).await?;
        let query = self.registered(query)?;
        let rows = self.execute(query, &args).await?;
        if query.publish
            && let Some(history) = state.get::<dyn crate::QueryHistory>()
        {
            history.observe(self, query, &args, &rows).await?;
        }
        Ok(rows)
    }

    fn registered(&self, query: &Query) -> ApiResult<&Query> {
        self.queries
            .iter()
            .find(|q| {
                q.name == query.name && q.variant == query.variant && q.version == query.version
            })
            .ok_or(AppError::NotFound)
    }

    /// For administrator-configured samplers only. Interactive requests must use `call`.
    pub async fn sample(&self, query: &Query, args: &Value) -> ApiResult<Vec<Value>> {
        let query = self.registered(query)?;
        if !query.publish {
            return Err(AppError::NotFound);
        }
        self.execute(query, args).await
    }

    async fn execute(&self, query: &Query, args: &Value) -> ApiResult<Vec<Value>> {
        query.validate_args(args)?;
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| AppError::NotConfigured("Подключение занято".into()))?;
        let _applied = self.settings.ready().await?;
        let rows = self
            .client
            .query(&query.name, &query.variant, query.version, args)
            .await
            .map_err(|_| AppError::BadGateway("Плагин не выполнил запрос".into()))?;
        if !rows.iter().all(|row| manifest::matches(&query.fields, row)) {
            return Err(AppError::BadGateway(
                "Результат не соответствует контракту плагина".into(),
            ));
        }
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
    pub async fn visible_connections<'a>(
        &'a self,
        state: &AppState,
        user: &AuthUser,
        action: &str,
        include: impl Fn(&Connection) -> bool + 'a,
    ) -> ApiResult<impl Iterator<Item = &'a Arc<Connection>>> {
        let scopes = if self.connections.values().any(|c| include(c)) {
            allowed_scopes(state, user, action).await?
        } else {
            Some(Default::default())
        };
        Ok(self.connections.values().filter(move |c| {
            include(c) && scopes.as_ref().is_none_or(|scopes| scopes.contains(&c.id))
        }))
    }

    pub fn check_revision(&self, requested: u64) -> ApiResult<()> {
        if self.revision != requested {
            return Err(AppError::Conflict("реестр подключений изменился".into()));
        }
        Ok(())
    }
}

pub struct Registry {
    root: PathBuf,
    pool: PgPool,
    writer: Mutex<()>,
    active: RwLock<Arc<Snapshot>>,
}
svod_kernel::port!(Registry, "QueryRegistry");

struct Package {
    manifest: Manifest,
    directory: PathBuf,
    data: Vec<u8>,
    root: PathBuf,
}

impl Package {
    async fn digest(&self) -> Result<String> {
        package_digest(&self.directory.join("plugin"), &self.data).await
    }
}

async fn package_digest(binary: &Path, manifest: &[u8]) -> Result<String> {
    let path = binary.to_owned();
    let mut hash = Sha256::new();
    hash.update(Sha256::digest(manifest));
    tokio::task::spawn_blocking(move || {
        std::io::copy(&mut std::fs::File::open(path)?, &mut hash)?;
        Ok(format!("{:x}", hash.finalize()))
    })
    .await?
}

impl Registry {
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

    async fn package_at(root: &Path, request: &Activation) -> Result<Package> {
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
        let data = fs::read(path).await?;
        let manifest: Manifest = serde_json::from_slice(&data).context("Некорректный манифест")?;
        manifest.validate(request)?;
        Ok(Package {
            manifest,
            directory,
            data,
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
        let client = Client::launch(
            &binary,
            &manifest.package,
            &manifest.version,
            id,
            settings.initial(),
        )
        .await
        .map_err(|_| AppError::BadGateway("Плагин не подтвердил готовность".into()))?;
        if settings.hot_reload() && !client.hot_reload() {
            return Err(AppError::BadGateway(
                "Плагин не поддерживает горячее обновление".into(),
            ));
        }
        settings.check_initial(&client).await?;
        let document = openapi::document(id, &manifest.version, &manifest.queries);
        Ok(Connection {
            id: id.into(),
            instance,
            package: manifest.package,
            version: manifest.version,
            directory,
            queries: manifest.queries,
            object_store: manifest.object_store,
            document,
            client,
            settings,
            digest,
            permits: Semaphore::new(8),
        })
    }
}
