use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    Activation, ApiResult, AppError, Arc, BTreeMap, Connection, Mutex, Package, PathBuf, PgPool,
    Registry, Result, Settings, Snapshot, Value, fs, manifest,
    supervisor::Failure,
    sync::{active_revisions, lock_graph},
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
    AutomaticRollback(Uuid),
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
    quarantined: bool,
    failure: Option<Failure>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct InstalledPackage {
    package: String,
    version: String,
}

#[derive(QueryableByName, Deserialize, Serialize)]
pub(super) struct Release {
    #[diesel(sql_type = Text)]
    version: String,
    #[diesel(sql_type = Jsonb)]
    settings: Value,
    #[diesel(sql_type = Text)]
    pub(super) digest: String,
}

impl Release {
    pub(super) fn activation(&self, package: String) -> ApiResult<Activation> {
        Ok(Activation {
            package,
            version: self.version.clone(),
            settings: serde_json::from_value(self.settings.clone()).map_err(internal)?,
        })
    }
}

#[derive(QueryableByName)]
pub(super) struct Stored {
    #[diesel(sql_type = Text)]
    pub(super) id: String,
    #[diesel(sql_type = SqlUuid)]
    pub(super) instance: Uuid,
    #[diesel(sql_type = SqlUuid)]
    pub(super) revision: Uuid,
    #[diesel(sql_type = Text)]
    pub(super) package: String,
    #[diesel(sql_type = Bool)]
    enabled: bool,
    #[diesel(embed)]
    pub(super) current: Release,
    #[diesel(sql_type = Nullable<Jsonb>)]
    rollback: Option<Value>,
}

pub(super) fn changed() -> AppError {
    AppError::Conflict("Connection changed".into())
}

fn invalid(error: anyhow::Error) -> AppError {
    AppError::BadRequest(error.to_string())
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn automatic_allowed(previous: Option<&Value>, revision: Uuid) -> bool {
    previous.is_some_and(|previous| {
        previous["automatic_revision"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            == Some(revision)
            && previous["automatic_until"]
                .as_u64()
                .is_some_and(|until| unix_time() < until)
    })
}

fn same_contract<T: Serialize>(left: &T, right: &T) -> bool {
    matches!((serde_json::to_value(left), serde_json::to_value(right)), (Ok(a), Ok(b)) if a == b)
}

fn automatic_compatible(current: &Connection, previous: &Connection) -> bool {
    let (Ok(current_version), Ok(previous_version)) = (
        Version::parse(&current.version),
        Version::parse(&previous.version),
    ) else {
        return false;
    };
    // A package can change external state beyond the host's schema checks.
    current_version.major == previous_version.major
        && (current_version.major != 0 || current_version.minor == previous_version.minor)
        && !current.object_store
        && !previous.object_store
        && current.services.storage.is_none()
        && previous.services.storage.is_none()
        && same_contract(&current.services, &previous.services)
        && same_contract(&current.queries, &previous.queries)
        && same_contract(&current.permissions, &previous.permissions)
        && current.ingest_command == previous.ingest_command
        && current.command_permissions == previous.command_permissions
        && current.blob_permissions == previous.blob_permissions
        && current.ui_permissions == previous.ui_permissions
        && current.supports_query_batch() == previous.supports_query_batch()
}

#[async_trait::async_trait]
impl svod_kernel::diagnostics::Probe for Registry {
    async fn check(&self, max_age: i64) -> Result<Vec<svod_kernel::diagnostics::Check>> {
        use svod_kernel::diagnostics::{Check, Status};
        let statuses = self.status().await?;
        let current = self.snapshot();
        let mut checks = Vec::new();
        let mut datasets = Vec::new();
        for row in statuses {
            let process = if !row.enabled {
                Status::Stopped
            } else if row.quarantined {
                Status::Quarantined
            } else if row.healthy {
                Status::Healthy
            } else {
                Status::Down
            };
            checks.push(Check::new(format!("process:{}", row.id), process));
            if let Some(conn) = current.connections.get(&row.id)
                && conn.instance == row.instance
                && row.enabled
            {
                checks.push(conn.probe.call_check(&row.id, max_age));
                if row.package == "dataset" && conn.snapshot_sink() {
                    datasets.push((row.id, row.instance));
                }
            }
        }
        crate::storage::plan::snapshot_ages(&self.pool, &datasets, max_age, &mut checks).await?;
        Ok(checks)
    }
}

impl Registry {
    pub(crate) async fn load(root: PathBuf, pool: PgPool) -> Result<Self> {
        let registry = Self {
            root,
            pool,
            writer: Mutex::new(()),
            active: Default::default(),
            system_topics: Default::default(),
            sync_started: Default::default(),
            supervisor: Default::default(),
        };
        registry.refresh_locked(None).await?;
        Ok(registry)
    }

    pub(super) fn prune_dependencies(snapshot: &mut Snapshot) {
        // Dependencies may sort after their consumers. Publish only the complete graph.
        while let Some((id, error)) = snapshot.connections.iter().find_map(|(id, c)| {
            c.check_dependencies(snapshot)
                .err()
                .map(|error| (id.clone(), error))
        }) {
            tracing::error!(connection = %id, %error, "Plugin dependency unavailable");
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
                    tracing::error!(connection = %id, %error, "Event contract unavailable");
                    false
                }
            });
        if size != snapshot.connections.len() {
            Self::prune_dependencies(&mut snapshot);
            self.publish_connection(snapshot);
        }
    }

    pub(super) fn check_topics(&self, services: &crate::services::Services) -> ApiResult<()> {
        if services.events.is_empty() {
            return Ok(());
        }
        let topics = self
            .system_topics
            .get()
            .ok_or_else(|| AppError::NotConfigured("Event registry not initialized".into()))?;
        for sub in services.events.subscribes.iter().filter(|s| s.is_static()) {
            if !topics.iter().any(|(source, topic, version)| {
                sub.source == *source && sub.topic == *topic && sub.version == *version
            }) {
                return Err(AppError::Conflict(format!(
                    "{} does not publish {} v{}",
                    sub.source, sub.topic, sub.version
                )));
            }
        }
        Ok(())
    }

    pub(super) async fn prepare(
        &self,
        request: &Activation,
        expected: Option<&str>,
    ) -> ApiResult<(Package, String)> {
        let package = self.package(request).await.map_err(invalid)?;
        let digest = package.digest().await.map_err(internal)?;
        if expected.is_some_and(|pinned| pinned != digest) {
            return Err(AppError::Conflict("Package contents have changed".into()));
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
        self.accepting()?;
        let _guard = self.writer.lock().await;
        self.accepting()?;
        let current = self.snapshot();
        if let Some(conn) = current.connections.get(&id) {
            self.ensure_current(conn).await?;
            let request = Activation {
                package: conn.package.clone(),
                version: conn.version.clone(),
                settings: conn.settings.patch_fields(patch)?,
            };
            return self
                .replace_settings(&current, conn, request, None)
                .await
                .map(|(revision, _)| revision);
        }
        let row = self
            .stored(&id)
            .await?
            .filter(|row| row.enabled)
            .ok_or(AppError::NotFound)?;
        if patch.revision != row.revision {
            return Err(changed());
        }
        let request = row.current.activation(row.package)?;
        let (package, digest) = self.prepare(&request, Some(&row.current.digest)).await?;
        self.check_topics(&package.manifest.services)?;
        let fields = Settings::new(
            package.manifest.config.clone(),
            package
                .root
                .join(".secrets")
                .join(&request.package)
                .join(&id),
            request.settings,
            row.revision,
        )
        .await
        .map_err(invalid)?
        .patch_fields(patch)?;
        let revision = Uuid::new_v4();
        let candidate =
            Self::launch(&id, row.instance, revision, fields, package, digest, None).await?;
        self.commit_settings(&current, candidate, row.revision)
            .await?;
        Ok(revision)
    }

    async fn replace_settings(
        &self,
        snapshot: &Snapshot,
        conn: &Connection,
        request: Activation,
        prepared: Option<(Package, String)>,
    ) -> ApiResult<(Uuid, u64)> {
        let validated = match conn
            .settings
            .prepare_reload(&conn.client, request.settings.clone())
            .await
        {
            Ok(Some(values)) => Some(values),
            Ok(None) => {
                self.ensure_current(conn).await?;
                return Ok((conn.launch_id, snapshot.revision));
            }
            Err(AppError::BadGateway(_)) if !conn.healthy().await => None,
            Err(error) => return Err(error),
        };
        let (mut package, mut digest) = match prepared {
            Some(prepared) => prepared,
            None => self.prepare(&request, Some(&conn.digest)).await?,
        };
        let revision = Uuid::new_v4();
        if let Some(values) = &validated
            && conn.healthy().await
        {
            let replacement = Settings::new(
                package.manifest.config.clone(),
                package
                    .root
                    .join(".secrets")
                    .join(&request.package)
                    .join(&conn.id),
                request.settings.clone(),
                revision,
            )
            .await
            .map_err(invalid)?;
            if replacement.initial() != values {
                return Err(AppError::Conflict("Connection secrets have changed".into()));
            }
            // Reconfigure an unpublished process so in-flight snapshots keep their old settings.
            match Self::launch(
                &conn.id,
                conn.instance,
                revision,
                conn.settings.public_values(),
                package,
                digest,
                None,
            )
            .await
            {
                Ok(mut candidate) => match candidate
                    .settings
                    .apply_reload(&candidate.client, &candidate.id, values.clone())
                    .await
                {
                    Ok(()) => {
                        return Ok((
                            revision,
                            self.commit_settings(snapshot, candidate, conn.launch_id)
                                .await?,
                        ));
                    }
                    Err(AppError::BadGateway(_)) => {}
                    Err(error) => return Err(error),
                },
                Err(AppError::BadGateway(_) | AppError::BadRequest(_)) => {}
                Err(error) => return Err(error),
            }
            (package, digest) = self.prepare(&request, Some(&conn.digest)).await?;
        }
        // Recovery must not depend on booting with the settings that caused the failure.
        let candidate = Self::launch(
            &conn.id,
            conn.instance,
            revision,
            request.settings,
            package,
            digest,
            validated.as_ref(),
        )
        .await?;
        Ok((
            revision,
            self.commit_settings(snapshot, candidate, conn.launch_id)
                .await?,
        ))
    }

    async fn commit_settings(
        &self,
        snapshot: &Snapshot,
        candidate: Connection,
        expected: Uuid,
    ) -> ApiResult<u64> {
        self.accepting()?;
        let mut next = snapshot.clone();
        let candidate = Arc::new(candidate);
        next.connections
            .insert(candidate.id.clone(), Arc::clone(&candidate));
        next.validate_change(&candidate.id)?;
        let settings =
            serde_json::to_value(candidate.settings.public_values()).map_err(internal)?;
        let count = sql_query(
            "UPDATE plugin_host_connections SET settings=$1, revision=$2
             WHERE instance=$3 AND revision=$4 AND enabled",
        )
        .bind::<Jsonb, _>(settings)
        .bind::<SqlUuid, _>(candidate.launch_id)
        .bind::<SqlUuid, _>(candidate.instance)
        .bind::<SqlUuid, _>(expected)
        .execute(&mut self.pool.get().await.map_err(internal)?)
        .await
        .map_err(internal)?;
        if count != 1 {
            return Err(changed());
        }
        Ok(self.publish_connection(next))
    }

    pub(crate) async fn status(&self) -> ApiResult<Vec<Status>> {
        #[derive(QueryableByName)]
        struct Target {
            #[diesel(sql_type = Text)]
            id: String,
            #[diesel(sql_type = SqlUuid)]
            instance: Uuid,
            #[diesel(sql_type = SqlUuid)]
            revision: Uuid,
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
                "SELECT id, instance, revision, package, version, enabled, rollback->>'version' AS rollback_version
                 FROM plugin_host_connections ORDER BY id",
            )
            .load::<Target>(&mut self.pool.get().await.map_err(internal)?)
            .await
            .map_err(internal)?;
            (self.snapshot(), targets)
        };
        let mut result = Vec::with_capacity(targets.len());
        for target in targets {
            let (quarantined, retry_failure) =
                self.supervisor.diagnostic(&target.id, target.revision);
            let process = snapshot
                .connections
                .get(&target.id)
                .filter(|conn| target.enabled && conn.launch_id == target.revision);
            let failure = process.and_then(|conn| conn.probe.failure());
            let healthy = process.is_some() && failure.is_none();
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
                quarantined,
                failure: if healthy || !target.enabled {
                    None
                } else {
                    retry_failure.or(failure)
                },
            });
        }
        Ok(result)
    }

    async fn stored(&self, id: &str) -> ApiResult<Option<Stored>> {
        sql_query(
            "SELECT id, instance, revision, package, enabled, version, settings, digest, rollback
             FROM plugin_host_connections WHERE id=$1",
        )
        .bind::<Text, _>(id)
        .get_result::<Stored>(&mut self.pool.get().await.map_err(internal)?)
        .await
        .optional()
        .map_err(internal)
    }

    pub(crate) async fn transition(&self, id: String, action: Action) -> ApiResult<u64> {
        self.accepting()?;
        if !manifest::identifier(&id) {
            return Err(AppError::BadRequest("Invalid identifier".into()));
        }
        let _guard = self.writer.lock().await;
        self.accepting()?;
        let auto_revision = match &action {
            Action::AutomaticRollback(revision) => Some(*revision),
            _ => None,
        };
        let observed = if auto_revision.is_some() {
            active_revisions(&mut *self.pool.get().await.map_err(internal)?)
                .await
                .map_err(internal)?
        } else {
            self.refresh_locked(Some(&id)).await.map_err(internal)?
        };
        let snapshot = self.snapshot();
        let saved = self.stored(&id).await?;
        if let Some(revision) = auto_revision
            && !saved.as_ref().is_some_and(|row| {
                row.enabled
                    && row.revision == revision
                    && automatic_allowed(row.rollback.as_ref(), revision)
            })
        {
            return Err(changed());
        }

        let saved_revision = saved.as_ref().map(|row| row.revision);
        if observed
            .iter()
            .find(|row| row.id == id)
            .map(|row| row.revision)
            != saved
                .as_ref()
                .filter(|row| row.enabled)
                .map(|row| row.revision)
        {
            return Err(changed());
        }
        let validate_graph = || {
            // An unhydrated connection may depend on the target.
            if observed.iter().any(|row| {
                row.id != id
                    && !snapshot
                        .connections
                        .get(&row.id)
                        .is_some_and(|conn| conn.launch_id == row.revision)
            }) {
                return Err(AppError::Conflict(
                    "Not all registry connections are available".into(),
                ));
            }
            Ok(())
        };
        let revision = Uuid::new_v4();
        let mut enabled = saved.as_ref().is_none_or(|row| row.enabled);
        let instance = saved.as_ref().map_or_else(Uuid::new_v4, |row| row.instance);
        let is_start = matches!(&action, Action::Start);
        let allow_hot_reload = matches!(&action, Action::Put(_));
        let is_reinstall = matches!(&action, Action::Reinstall);
        let is_update = matches!(&action, Action::Update(_));
        let inactive_release = if !snapshot.connections.contains_key(&id)
            && matches!(
                &action,
                Action::Update(_)
                    | Action::Rollback
                    | Action::AutomaticRollback(_)
                    | Action::Reinstall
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
        let (request, expected, mut rollback) = match (action, saved) {
            (Action::Put(request), None) => (request, None, None),
            (_, None) => return Err(AppError::NotFound),
            (action, Some(row)) => match action {
                Action::Delete | Action::Stop => {
                    if matches!(action, Action::Stop) && !enabled {
                        return Ok(snapshot.revision);
                    }
                    let mut next = snapshot.as_ref().clone();
                    next.connections.remove(&id);
                    if enabled {
                        validate_graph()?;
                        next.validate_change(&id)?;
                    }
                    self.accepting()?;
                    let mut db = self.pool.get().await.map_err(internal)?;
                    let committed = db.transaction::<_, anyhow::Error, _>(async |db| {
                        lock_graph(db).await?;
                        if active_revisions(db).await? != observed {
                            return Ok(false);
                        }
                        let count = if matches!(action, Action::Delete) {
                            sql_query("DELETE FROM plugin_host_connections WHERE instance=$1 AND revision=$2")
                                .bind::<SqlUuid, _>(instance)
                                .bind::<SqlUuid, _>(row.revision)
                                .execute(db)
                                .await?
                        } else {
                            sql_query("UPDATE plugin_host_connections SET enabled=false, revision=$1 WHERE instance=$2 AND revision=$3")
                                .bind::<SqlUuid, _>(revision)
                                .bind::<SqlUuid, _>(instance)
                                .bind::<SqlUuid, _>(row.revision)
                                .execute(db)
                                .await?
                        };
                        Ok(count == 1)
                    }).await.map_err(internal)?;
                    if !committed {
                        return Err(changed());
                    }
                    // Existing readers release their process with the last old snapshot.
                    return Ok(self.publish_connection(next));
                }
                Action::Put(request) => {
                    if request.package != row.package || request.version != row.current.version {
                        return Err(AppError::Conflict(
                            "Connection package is immutable; change the version by updating or rolling back".into(),
                        ));
                    }
                    (request, Some(row.current.digest), row.rollback)
                }
                Action::Start | Action::Restart | Action::Reinstall => {
                    if !enabled && matches!(action, Action::Restart) {
                        return Err(AppError::Conflict("Connection stopped".into()));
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
                        .map_err(|_| AppError::BadRequest("Invalid package version".into()))?;
                    if !selected.cmp_precedence(&current).is_gt() {
                        return Err(AppError::Conflict("Select a newer package version".into()));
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
                Action::Rollback | Action::AutomaticRollback(_) => {
                    let previous: Release =
                        serde_json::from_value(row.rollback.ok_or_else(|| {
                            AppError::Conflict("No saved version to roll back to".into())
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
                    "Cannot verify event contract versions for the changed package".into(),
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
            && Some(conn.launch_id) == saved_revision
            && conn.digest == digest
            && (is_start || conn.settings.hot_reload())
            && conn.healthy().await
        {
            if allow_hot_reload {
                return self
                    .replace_settings(&snapshot, conn, request, Some((package, digest)))
                    .await
                    .map(|(_, revision)| revision);
            }
            self.ensure_current(conn).await?;
            return Ok(snapshot.revision);
        }
        if enabled {
            validate_graph()?;
        }
        let conn = Arc::new(
            Self::launch(
                &id,
                instance,
                revision,
                request.settings,
                package,
                digest,
                None,
            )
            .await?,
        );
        let mut next = snapshot.as_ref().clone();
        if enabled {
            if let Some(old) = next.connections.insert(id.clone(), conn.clone()) {
                conn.compatible_with(&old)?;
                if auto_revision.is_some() && !automatic_compatible(&old, &conn) {
                    return Err(changed());
                }
                if is_update
                    && automatic_compatible(&conn, &old)
                    && old.healthy().await
                    && let Some(previous) = &mut rollback
                {
                    previous["automatic_revision"] = serde_json::json!(revision);
                    previous["automatic_until"] = serde_json::json!(
                        unix_time().saturating_add(Duration::from_secs(300).as_secs())
                    );
                }
            }
            next.validate_change(&id)?;
        }
        self.accepting()?;
        let settings = serde_json::to_value(conn.settings.public_values()).map_err(internal)?;
        let mut db = self.pool.get().await.map_err(internal)?;
        let changed_row = db.transaction::<_, anyhow::Error, _>(async |db| {
            lock_graph(db).await?;
            if active_revisions(db).await? != observed {
                return Ok(false);
            }
            if enabled && crate::bindings::lifecycle_cycle(db, &next, &id).await? {
                return Err(AppError::Conflict("Cyclic connection dependency".into()).into());
            }
            let count = if let Some(saved_revision) = saved_revision {
                sql_query(
                    "UPDATE plugin_host_connections SET version=$1, settings=$2, digest=$3, enabled=$4, rollback=$5, revision=$6
                     WHERE instance=$7 AND revision=$8",
                )
                .bind::<Text, _>(&conn.version)
                .bind::<Jsonb, _>(settings)
                .bind::<Text, _>(&conn.digest)
                .bind::<Bool, _>(enabled)
                .bind::<Nullable<Jsonb>, _>(rollback)
                .bind::<SqlUuid, _>(revision)
                .bind::<SqlUuid, _>(instance)
                .bind::<SqlUuid, _>(saved_revision)
                .execute(db)
                .await?
            } else {
                sql_query(
                    "INSERT INTO plugin_host_connections (id, instance, package, version, settings, digest, revision)
                     VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING",
                )
                .bind::<Text, _>(&id)
                .bind::<SqlUuid, _>(instance)
                .bind::<Text, _>(&conn.package)
                .bind::<Text, _>(&conn.version)
                .bind::<Jsonb, _>(settings)
                .bind::<Text, _>(&conn.digest)
                .bind::<SqlUuid, _>(revision)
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
        }).await.map_err(|error| error.downcast::<AppError>().unwrap_or_else(internal))?;
        if !changed_row {
            return Err(changed());
        }
        Ok(self.publish_connection(next))
    }

    pub(super) fn publish_connection(&self, mut next: Snapshot) -> u64 {
        next.refresh_revision();
        let revision = next.revision;
        // Requests holding the previous snapshot can finish on the old process.
        self.publish(next);
        revision
    }
}
