use std::time::Instant;

use diesel::{
    OptionalExtension, QueryableByName, sql_query,
    sql_types::{Array, BigInt, Text, Uuid as SqlUuid},
};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use svod_kernel::storage::internal;
use uuid::Uuid;

use super::{
    ApiResult, AppError, Arc, Connection, Registry, Result, Snapshot,
    lifecycle::{Stored, changed},
    manifest,
    supervisor::CONCURRENT,
};

#[derive(QueryableByName, PartialEq, Eq)]
pub(super) struct ActiveRevision {
    #[diesel(sql_type = Text)]
    pub(super) id: String,
    #[diesel(sql_type = SqlUuid)]
    pub(super) revision: Uuid,
}

pub(super) async fn active_revisions(
    db: &mut AsyncPgConnection,
) -> diesel::result::QueryResult<Vec<ActiveRevision>> {
    sql_query("SELECT id, revision FROM plugin_host_connections WHERE enabled ORDER BY id")
        .load(db)
        .await
}

pub(super) async fn lock_graph(db: &mut AsyncPgConnection) -> diesel::result::QueryResult<()> {
    // Serialize graph validation and lifecycle writes without blocking dispatch reads.
    sql_query("LOCK TABLE plugin_host_connections IN SHARE ROW EXCLUSIVE MODE")
        .execute(db)
        .await?;
    Ok(())
}

impl Snapshot {
    pub(super) fn refresh_revision(&mut self) {
        if self.connections.is_empty() {
            self.revision = 0;
            return;
        }
        let mut hash = Sha256::new();
        for (id, conn) in &self.connections {
            hash.update(id.as_bytes());
            hash.update([0]);
            hash.update(conn.launch_id.as_bytes());
        }
        let digest = hash.finalize();
        self.revision = digest[..7]
            .iter()
            .fold(0_u64, |bits, &byte| (bits << 8) | u64::from(byte))
            & ((1_u64 << 53) - 1);
    }
}

impl Registry {
    pub(crate) async fn lock_bindings_graph(
        db: &mut AsyncPgConnection,
        snapshot: &Snapshot,
    ) -> ApiResult<()> {
        lock_graph(db).await.map_err(internal)?;
        let observed = active_revisions(db).await.map_err(internal)?;
        if observed.len() != snapshot.connections.len()
            || observed.iter().any(|row| {
                !snapshot
                    .connections
                    .get(&row.id)
                    .is_some_and(|conn| conn.launch_id == row.revision)
            })
        {
            return Err(changed());
        }
        Ok(())
    }

    pub async fn access_key(
        &self,
        state: &svod_kernel::AppState,
        user: &svod_kernel::domain::access::AuthUser,
        snapshot: &Snapshot,
    ) -> ApiResult<String> {
        let grants = svod_plugin_rbac::PermissionSet::load(state, user).await?;
        let mut hash = Sha256::new();
        hash.update(
            serde_json::to_vec(&(user.uid(), user.role.key(), grants.effective_grants()))
                .map_err(internal)?,
        );
        // A replica may not yet have seen a stop or a new connection revision.
        #[derive(QueryableByName)]
        struct AccessRevision {
            #[diesel(embed)]
            connection: ActiveRevision,
            #[diesel(sql_type = BigInt)]
            bindings_revision: i64,
        }
        let observed = sql_query(
            "SELECT c.id, c.revision, COALESCE(b.revision, 0) AS bindings_revision
             FROM plugin_host_connections c LEFT JOIN plugin_host_bindings b ON b.source = c.instance
             WHERE c.enabled ORDER BY c.id",
        )
        .load::<AccessRevision>(&mut *self.pool.get().await.map_err(internal)?)
        .await
        .map_err(internal)?;
        if observed.len() != snapshot.connections.len() {
            return Err(changed());
        }
        let mut binding_revisions = None;
        for row in observed {
            if !snapshot
                .connections
                .get(&row.connection.id)
                .is_some_and(|conn| conn.launch_id == row.connection.revision)
            {
                return Err(changed());
            }
            hash.update(row.connection.revision.as_bytes());
            if row.bindings_revision != 0 {
                let revisions = binding_revisions.get_or_insert_with(Sha256::new);
                revisions.update(row.connection.revision.as_bytes());
                revisions.update(row.bindings_revision.to_be_bytes());
            }
        }
        if let Some(revisions) = binding_revisions {
            hash.update(revisions.finalize());
        }
        Ok(format!("{:x}", hash.finalize()))
    }

    pub async fn ensure_current(&self, connection: &Connection) -> ApiResult<()> {
        let mut db = self.pool.get().await.map_err(internal)?;
        if !current(&mut db, connection, false)
            .await
            .map_err(internal)?
        {
            return Err(changed());
        }
        Ok(())
    }

    pub(crate) async fn refresh(&self) -> Result<()> {
        let _guard = self.writer.lock().await;
        self.accepting()?;
        self.refresh_locked(None).await?;
        Ok(())
    }

    /// The caller holds the writer lock. Lifecycle actions stage their own target.
    pub(super) async fn refresh_locked(&self, skip: Option<&str>) -> Result<Vec<ActiveRevision>> {
        let snapshot = self.snapshot();
        let (observed, saved, mut next) = {
            let mut db = self.pool.get().await?;
            let observed = active_revisions(&mut db).await?;
            self.supervisor.prune(&observed);
            let mut unchanged = 0;
            let mut ids = Vec::new();
            let mut revisions = Vec::new();
            for row in &observed {
                let current = snapshot
                    .connections
                    .get(&row.id)
                    .filter(|conn| conn.launch_id == row.revision);
                unchanged += usize::from(current.is_some());
                if skip != Some(row.id.as_str())
                    && self.supervisor.due(row, current.map(Arc::as_ref))
                {
                    ids.push(row.id.as_str());
                    revisions.push(row.revision);
                }
            }
            if ids.is_empty()
                && unchanged == observed.len()
                && unchanged == snapshot.connections.len()
            {
                return Ok(observed);
            }
            let mut next = Snapshot::default();
            for row in &observed {
                if let Some(conn) = snapshot.connections.get(&row.id)
                    && conn.launch_id == row.revision
                {
                    next.connections.insert(row.id.clone(), Arc::clone(conn));
                }
            }
            let saved = if ids.is_empty() {
                Vec::new()
            } else {
                sql_query(
                    "SELECT id, instance, revision, package, enabled, version, settings, digest, rollback
                     FROM plugin_host_connections
                     JOIN unnest($1::text[], $2::uuid[]) AS wanted(id, revision) USING (id, revision)
                     WHERE enabled",
                )
                .bind::<Array<Text>, _>(ids)
                .bind::<Array<SqlUuid>, _>(revisions)
                .load::<Stored>(&mut db)
                .await?
            };
            (observed, saved, next)
        };
        let launched = !saved.is_empty();
        let mut results = stream::iter(saved)
            .map(|row| async move {
                let started = Instant::now();
                let result = self.restore(&row).await;
                svod_kernel::telemetry::observe(
                    "supervisor.restart",
                    &row.id,
                    started.elapsed(),
                    result.is_ok(),
                );
                (row.id, row.revision, result)
            })
            .buffer_unordered(CONCURRENT);
        while let Some((id, revision, result)) = results.next().await {
            match result {
                Ok(conn) => {
                    next.connections.insert(id, Arc::new(conn));
                }
                Err(_) => {
                    self.supervisor.launch_failed(&id, revision);
                    tracing::warn!(connection = %id, %revision, "Plugin restoration failed");
                }
            }
        }
        self.accepting()?;
        if launched && active_revisions(&mut *self.pool.get().await?).await? != observed {
            return Err(changed().into());
        }
        Self::prune_dependencies(&mut next);
        if next.connections.len() != snapshot.connections.len()
            || next.connections.iter().any(|(id, conn)| {
                !snapshot
                    .connections
                    .get(id)
                    .is_some_and(|old| Arc::ptr_eq(old, conn))
            })
        {
            self.publish_connection(next);
        }
        Ok(observed)
    }

    async fn restore(&self, row: &Stored) -> ApiResult<Connection> {
        if !manifest::identifier(&row.id) {
            return Err(AppError::BadRequest("Invalid identifier".into()));
        }
        let request = row.current.activation(row.package.clone())?;
        let (package, digest) = self.prepare(&request, Some(&row.current.digest)).await?;
        if self.system_topics.get().is_some() {
            self.check_topics(&package.manifest.services)?;
        }
        let conn = Self::launch(
            &row.id,
            row.instance,
            row.revision,
            request.settings,
            package,
            digest,
            None,
        )
        .await?;
        let mut db = self.pool.get().await.map_err(internal)?;
        let verified = db
            .transaction::<_, anyhow::Error, _>(async |db| {
                // A stale candidate must never migrate storage or restore old permissions.
                if !current(db, &conn, true).await? {
                    return Ok(false);
                }
                if let Some(plan) = &conn.services.storage {
                    plan.migrate(db, conn.instance).await?;
                }
                if !conn.permissions.is_empty() {
                    conn.record_permissions(db).await?;
                }
                Ok(true)
            })
            .await
            .map_err(internal)?;
        if !verified {
            return Err(changed());
        }
        Ok(conn)
    }
}

async fn current(
    db: &mut AsyncPgConnection,
    conn: &Connection,
    lock: bool,
) -> diesel::result::QueryResult<bool> {
    let sql = if lock {
        "SELECT id, revision FROM plugin_host_connections
         WHERE id=$1 AND instance=$2 AND revision=$3 AND enabled FOR SHARE"
    } else {
        "SELECT id, revision FROM plugin_host_connections
         WHERE id=$1 AND instance=$2 AND revision=$3 AND enabled"
    };
    Ok(sql_query(sql)
        .bind::<Text, _>(&conn.id)
        .bind::<SqlUuid, _>(conn.instance)
        .bind::<SqlUuid, _>(conn.launch_id)
        .get_result::<ActiveRevision>(db)
        .await
        .optional()?
        .is_some())
}
