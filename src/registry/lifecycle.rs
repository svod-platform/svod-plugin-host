use diesel::{
    OptionalExtension, QueryableByName, sql_query,
    sql_types::{Bool, Jsonb, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::{AsyncConnection, RunQueryDsl};
use semver::Version;
use serde::{Deserialize, Serialize};
use svod_kernel::storage::internal;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    Activation, ApiResult, AppError, Arc, BTreeMap, Mutex, Package, PathBuf, PgPool, Registry,
    Result, Snapshot, Value, fs, manifest,
};
use crate::settings::SettingsPatch;

pub(crate) enum Action {
    Put(Activation),
    Delete,
    Start,
    Stop,
    Restart,
    Reinstall,
    Update(Update),
    Rollback,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    pub version: String,
    pub settings: Option<BTreeMap<String, Value>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum State {
    Enabled,
    Failed,
    Stopped,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct Status {
    id: String,
    instance: Uuid,
    package: String,
    version: String,
    healthy: bool,
    enabled: bool,
    state: State,
    rollback_version: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct InstalledPackage {
    package: String,
    version: String,
}

#[derive(QueryableByName, Deserialize, Serialize)]
struct Release {
    #[diesel(sql_type = Text)]
    version: String,
    #[diesel(sql_type = Jsonb)]
    settings: Value,
    #[diesel(sql_type = Text)]
    digest: String,
}

impl Release {
    fn activation(&self, package: String) -> ApiResult<Activation> {
        Ok(Activation {
            package,
            version: self.version.clone(),
            settings: serde_json::from_value(self.settings.clone()).map_err(internal)?,
        })
    }
}

#[derive(QueryableByName)]
struct Stored {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = SqlUuid)]
    instance: Uuid,
    #[diesel(sql_type = Text)]
    package: String,
    #[diesel(sql_type = Bool)]
    enabled: bool,
    #[diesel(embed)]
    current: Release,
    #[diesel(sql_type = Nullable<Jsonb>)]
    rollback: Option<Value>,
}

fn changed() -> AppError {
    AppError::Conflict("Подключение изменилось".into())
}

fn invalid(error: anyhow::Error) -> AppError {
    AppError::BadRequest(error.to_string())
}

impl Registry {
    pub(crate) async fn load(root: PathBuf, pool: PgPool) -> Result<Self> {
        let registry = Self {
            root,
            pool,
            writer: Mutex::new(()),
            active: Default::default(),
            system_topics: Default::default(),
        };
        let saved = sql_query(
            "SELECT id, instance, package, enabled, version, settings, digest, rollback
             FROM plugin_host_connections WHERE enabled ORDER BY id",
        )
        .load::<Stored>(&mut registry.pool.get().await?)
        .await?;
        let mut snapshot = Snapshot {
            revision: 1,
            ..Default::default()
        };
        for row in saved {
            let restored = async {
                if !manifest::identifier(&row.id) {
                    return Err(AppError::BadRequest("Некорректный идентификатор".into()));
                }
                let request = row.current.activation(row.package)?;
                let (package, digest) = registry
                    .prepare(&request, Some(&row.current.digest))
                    .await?;
                let conn =
                    Self::launch(&row.id, row.instance, request.settings, package, digest).await?;
                if conn.services.storage.is_some() || !conn.permissions.is_empty() {
                    let mut db = registry.pool.get().await.map_err(internal)?;
                    db.transaction::<_, anyhow::Error, _>(async |db| {
                        if let Some(plan) = &conn.services.storage {
                            plan.migrate(db, conn.instance).await?;
                        }
                        conn.record_permissions(db).await
                    })
                    .await
                    .map_err(internal)?;
                }
                Ok::<_, AppError>(conn)
            }
            .await;
            match restored {
                Ok(conn) => {
                    snapshot.connections.insert(row.id, Arc::new(conn));
                }
                Err(err) => {
                    tracing::error!(connection = %row.id, error = %err, "Плагин не активирован")
                }
            }
        }
        Self::prune_dependencies(&mut snapshot);
        registry.publish(snapshot);
        Ok(registry)
    }

    fn prune_dependencies(snapshot: &mut Snapshot) {
        // Dependencies may sort after their consumers. Publish only the complete graph.
        while let Some((id, error)) = snapshot.connections.iter().find_map(|(id, c)| {
            c.check_dependencies(snapshot)
                .err()
                .map(|error| (id.clone(), error))
        }) {
            tracing::error!(connection = %id, %error, "Зависимость плагина недоступна");
            snapshot.connections.remove(&id);
        }
    }

    pub(crate) fn configure_events(&self, state: &svod_kernel::AppState) {
        // configure follows wire for all static modules and may run again on settings changes.
        if self.system_topics.get().is_some() {
            return;
        }
        let topics = state
            .require::<dyn svod_kernel::events::EventBus>()
            .router()
            .definitions(state)
            .into_iter()
            .filter(|d| d.instance.is_none())
            .map(|d| (d.source, d.topic, d.version))
            .collect();
        if self.system_topics.set(topics).is_err() {
            return;
        }
        let mut snapshot = self.snapshot().as_ref().clone();
        let size = snapshot.connections.len();
        snapshot
            .connections
            .retain(|id, conn| match self.check_topics(&conn.services) {
                Ok(()) => true,
                Err(error) => {
                    tracing::error!(connection = %id, %error, "Недоступен контракт события");
                    false
                }
            });
        if size != snapshot.connections.len() {
            Self::prune_dependencies(&mut snapshot);
            self.publish(snapshot);
        }
    }

    fn check_topics(&self, services: &crate::services::Services) -> ApiResult<()> {
        if services.events.is_empty() {
            return Ok(());
        }
        let topics = self
            .system_topics
            .get()
            .ok_or_else(|| AppError::NotConfigured("Реестр событий не инициализирован".into()))?;
        for sub in services.events.subscribes.iter().filter(|s| s.is_static()) {
            if !topics.iter().any(|(source, topic, version)| {
                sub.source == *source && sub.topic == *topic && sub.version == *version
            }) {
                return Err(AppError::Conflict(format!(
                    "{} не публикует {} v{}",
                    sub.source, sub.topic, sub.version
                )));
            }
        }
        Ok(())
    }

    async fn prepare(
        &self,
        request: &Activation,
        expected: Option<&str>,
    ) -> ApiResult<(Package, String)> {
        let package = self.package(request).await.map_err(invalid)?;
        let digest = package.digest().await.map_err(internal)?;
        if expected.is_some_and(|pinned| pinned != digest) {
            return Err(AppError::Conflict("Содержимое пакета изменилось".into()));
        }
        Ok((package, digest))
    }

    pub(crate) async fn installed(&self) -> ApiResult<Vec<InstalledPackage>> {
        let root = match fs::canonicalize(&self.root).await {
            Ok(root) => root,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(internal(err)),
        };
        let mut packages = fs::read_dir(&root).await.map_err(internal)?;
        let mut result = Vec::new();
        while let Some(entry) = packages.next_entry().await.map_err(internal)? {
            let Ok(package) = entry.file_name().into_string() else {
                continue;
            };
            if !manifest::identifier(&package)
                || !entry.file_type().await.map_err(internal)?.is_dir()
            {
                continue;
            }
            let mut versions = match fs::read_dir(entry.path()).await {
                Ok(versions) => versions,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(internal(err)),
            };
            while let Some(entry) = versions.next_entry().await.map_err(internal)? {
                let Ok(version) = entry.file_name().into_string() else {
                    continue;
                };
                let Ok(order) = Version::parse(&version) else {
                    continue;
                };
                let request = Activation {
                    package: package.clone(),
                    version,
                    settings: BTreeMap::new(),
                };
                if let Ok(installed) = Self::package_at(&root, &request).await
                    && installed.manifest.config.compile().is_ok()
                {
                    result.push((request.package, order, request.version));
                }
            }
        }
        result.sort_unstable();
        Ok(result
            .into_iter()
            .map(|(package, _, version)| InstalledPackage { package, version })
            .collect())
    }

    pub(crate) async fn patch(&self, id: String, patch: SettingsPatch) -> ApiResult<Uuid> {
        let _guard = self.writer.lock().await;
        let current = self.snapshot();
        let conn = current.connections.get(&id).ok_or(AppError::NotFound)?;
        conn.settings.update(conn, &self.pool, patch).await
    }

    pub(crate) async fn status(&self) -> ApiResult<Vec<Status>> {
        #[derive(QueryableByName)]
        struct Target {
            #[diesel(sql_type = Text)]
            id: String,
            #[diesel(sql_type = SqlUuid)]
            instance: Uuid,
            #[diesel(sql_type = Text)]
            package: String,
            #[diesel(sql_type = Text)]
            version: String,
            #[diesel(sql_type = Bool)]
            enabled: bool,
            #[diesel(sql_type = Nullable<Text>)]
            rollback_version: Option<String>,
        }
        let (snapshot, targets) = {
            let _guard = self.writer.lock().await;
            let targets = sql_query(
                "SELECT id, instance, package, version, enabled, rollback->>'version' AS rollback_version
                 FROM plugin_host_connections ORDER BY id",
            )
            .load::<Target>(&mut self.pool.get().await.map_err(internal)?)
            .await
            .map_err(internal)?;
            (self.snapshot(), targets)
        };
        let mut result = Vec::with_capacity(targets.len());
        for target in targets {
            let healthy = match snapshot.connections.get(&target.id) {
                Some(conn) if target.enabled && conn.instance == target.instance => {
                    conn.healthy().await
                }
                _ => false,
            };
            result.push(Status {
                id: target.id,
                instance: target.instance,
                package: target.package,
                version: target.version,
                healthy,
                enabled: target.enabled,
                state: if !target.enabled {
                    State::Stopped
                } else if healthy {
                    State::Enabled
                } else {
                    State::Failed
                },
                rollback_version: target.rollback_version,
            });
        }
        Ok(result)
    }

    pub(crate) async fn transition(&self, id: String, action: Action) -> ApiResult<u64> {
        if !manifest::identifier(&id) {
            return Err(AppError::BadRequest("Некорректный идентификатор".into()));
        }
        let _guard = self.writer.lock().await;
        let snapshot = self.snapshot();
        let saved = sql_query(
            "SELECT id, instance, package, enabled, version, settings, digest, rollback
             FROM plugin_host_connections WHERE id=$1",
        )
        .bind::<Text, _>(&id)
        .get_result::<Stored>(&mut self.pool.get().await.map_err(internal)?)
        .await
        .optional()
        .map_err(internal)?;

        let mut enabled = saved.as_ref().is_none_or(|row| row.enabled);
        let instance = saved.as_ref().map_or_else(Uuid::new_v4, |row| row.instance);
        let is_start = matches!(&action, Action::Start);
        let allow_hot_reload = matches!(&action, Action::Put(_));
        let is_reinstall = matches!(&action, Action::Reinstall);
        let inactive_release = if !snapshot.connections.contains_key(&id)
            && matches!(
                &action,
                Action::Update(_) | Action::Rollback | Action::Reinstall
            ) {
            saved.as_ref().map(|row| {
                (
                    Activation {
                        package: row.package.clone(),
                        version: row.current.version.clone(),
                        settings: BTreeMap::new(),
                    },
                    row.current.digest.clone(),
                )
            })
        } else {
            None
        };
        let exists = saved.is_some();
        let (request, expected, rollback) = match (action, saved) {
            (Action::Put(request), None) => (request, None, None),
            (_, None) => return Err(AppError::NotFound),
            (action, Some(row)) => match action {
                Action::Delete | Action::Stop => {
                    let mut next = snapshot.as_ref().clone();
                    next.connections.remove(&id);
                    next.validate_change(&id)?;
                    let sql = match action {
                        Action::Delete => "DELETE FROM plugin_host_connections WHERE instance=$1",
                        _ if !enabled => return Ok(snapshot.revision),
                        _ => "UPDATE plugin_host_connections SET enabled=false WHERE instance=$1",
                    };
                    let count = sql_query(sql)
                        .bind::<SqlUuid, _>(instance)
                        .execute(&mut self.pool.get().await.map_err(internal)?)
                        .await
                        .map_err(internal)?;
                    if count != 1 {
                        return Err(changed());
                    }
                    return Ok(self.publish_connection(next));
                }
                Action::Put(request) => {
                    if request.package != row.package || request.version != row.current.version {
                        return Err(AppError::Conflict(
                            "Пакет подключения неизменяем; версию меняют обновление и откат".into(),
                        ));
                    }
                    (request, Some(row.current.digest), row.rollback)
                }
                Action::Start | Action::Restart | Action::Reinstall => {
                    if !enabled && matches!(action, Action::Restart) {
                        return Err(AppError::Conflict("Подключение остановлено".into()));
                    }
                    if is_start {
                        enabled = true;
                    }
                    (
                        row.current.activation(row.package)?,
                        (!matches!(action, Action::Reinstall)).then_some(row.current.digest),
                        row.rollback,
                    )
                }
                Action::Update(update) => {
                    let current = Version::parse(&row.current.version).map_err(internal)?;
                    let selected = Version::parse(&update.version)
                        .map_err(|_| AppError::BadRequest("Некорректная версия пакета".into()))?;
                    if !selected.cmp_precedence(&current).is_gt() {
                        return Err(AppError::Conflict(
                            "Выберите более новую версию пакета".into(),
                        ));
                    }
                    let settings = match update.settings {
                        Some(settings) => settings,
                        None => serde_json::from_value(row.current.settings.clone())
                            .map_err(internal)?,
                    };
                    let request = Activation {
                        package: row.package,
                        version: update.version,
                        settings,
                    };
                    (
                        request,
                        None,
                        Some(serde_json::to_value(row.current).map_err(internal)?),
                    )
                }
                Action::Rollback => {
                    let previous: Release =
                        serde_json::from_value(row.rollback.ok_or_else(|| {
                            AppError::Conflict("Нет сохранённой версии для отката".into())
                        })?)
                        .map_err(internal)?;
                    (
                        previous.activation(row.package)?,
                        Some(previous.digest),
                        None,
                    )
                }
            },
        };
        let (package, digest) = self.prepare(&request, expected.as_deref()).await?;
        self.check_topics(&package.manifest.services)?;
        if let Some((previous, pinned)) = inactive_release
            && !package.manifest.services.events.publishes.is_empty()
            && digest != pinned
        {
            if is_reinstall {
                return Err(AppError::Conflict(
                    "Нельзя проверить версии контрактов событий изменённого пакета".into(),
                ));
            }
            let previous = self
                .pinned_events(&previous, &pinned)
                .await
                .map_err(|error| AppError::Conflict(error.to_string()))?;
            package
                .manifest
                .services
                .compatible_event_contracts(&previous)?;
        }
        if (allow_hot_reload || is_start)
            && let Some(conn) = snapshot.connections.get(&id)
            && conn.instance == instance
            && conn.digest == digest
            && (is_start || conn.settings.hot_reload())
            && conn.healthy().await
        {
            if allow_hot_reload {
                conn.settings
                    .replace(conn, &self.pool, request.settings)
                    .await?;
            }
            return Ok(snapshot.revision);
        }
        let conn = Arc::new(Self::launch(&id, instance, request.settings, package, digest).await?);
        let mut next = snapshot.as_ref().clone();
        if enabled {
            if let Some(old) = next.connections.insert(id.clone(), conn.clone()) {
                conn.compatible_with(&old)?;
            }
            next.validate_change(&id)?;
        }
        let settings =
            serde_json::to_value(conn.settings.public_values().await).map_err(internal)?;
        let mut db = self.pool.get().await.map_err(internal)?;
        let changed_row = db.transaction::<_, anyhow::Error, _>(async |db| {
            let count = if exists {
                sql_query(
                    "UPDATE plugin_host_connections SET version=$1, settings=$2, digest=$3, enabled=$4, rollback=$5
                     WHERE instance=$6",
                )
                .bind::<Text, _>(&conn.version)
                .bind::<Jsonb, _>(settings)
                .bind::<Text, _>(&conn.digest)
                .bind::<Bool, _>(enabled)
                .bind::<Nullable<Jsonb>, _>(rollback)
                .bind::<SqlUuid, _>(instance)
                .execute(db)
                .await?
            } else {
                sql_query(
                    "INSERT INTO plugin_host_connections (id, instance, package, version, settings, digest)
                     VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING",
                )
                .bind::<Text, _>(&id)
                .bind::<SqlUuid, _>(instance)
                .bind::<Text, _>(&conn.package)
                .bind::<Text, _>(&conn.version)
                .bind::<Jsonb, _>(settings)
                .bind::<Text, _>(&conn.digest)
                .execute(db)
                .await?
            };
            if count == 1 {
                if let Some(plan) = &conn.services.storage {
                    plan.migrate(db, instance).await?;
                }
                conn.record_permissions(db).await?;
            }
            Ok(count == 1)
        }).await.map_err(internal)?;
        if !changed_row {
            return Err(changed());
        }
        Ok(self.publish_connection(next))
    }

    fn publish_connection(&self, mut next: Snapshot) -> u64 {
        next.revision += 1;
        let revision = next.revision;
        // Requests holding the previous snapshot can finish on the old process.
        self.publish(next);
        revision
    }
}
