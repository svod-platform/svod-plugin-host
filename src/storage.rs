mod delta;
pub mod plan;

use std::collections::{BTreeMap, BTreeSet};

use delta::{Tables, bulk_action, lock_actions};

use anyhow::{Context, Result, ensure};
use diesel::{
    QueryableByName, sql_query,
    sql_types::{Array, BigInt, Binary, Bool, Integer, Jsonb, Text},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use svod_kernel::{AppState, events::Publication, jobs::JobQueue, storage::PgPool};
use svod_plugin_protocol::{
    JsonWrite, MAX_MESSAGE_BYTES,
    v3::{StoreRecord, StoreRequest, StoreResponse, store_request::Action},
};
use tonic::Status;
use uuid::Uuid;

const MAX_COLLECTION_BYTES: usize = 48;
const MAX_KEY_BYTES: usize = 256;
const MAX_BUCKET_BYTES: usize = 128;
const MAX_VALUE_BYTES: usize = 32 * 1024;
const MAX_JSON_ACTIONS: usize = 512;
const DEFAULT_PAGE_SIZE: u32 = 50;
const MAX_PAGE_SIZE: u32 = 100;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoragePlan {
    migrations: Vec<Migration>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CommitEvent {
    collection: String,
    bucket: String,
    key: String,
    topic: String,
    version: u32,
}

impl CommitEvent {
    pub fn validate(&self, services: &crate::services::Services) -> Result<()> {
        let storage = services
            .storage
            .as_ref()
            .context("commit event requires storage")?;
        storage.table_for(&self.collection, true)?;
        ensure!(
            valid_key(&self.key) && valid_bucket(&self.bucket),
            "invalid commit event key"
        );
        let event = services
            .events
            .publishes
            .iter()
            .find(|e| e.topic == self.topic && e.version == self.version)
            .context("commit event must be declared in events.publishes")?;
        ensure!(
            event.schema == serde_json::json!({"type":"object", "additionalProperties": false}),
            "commit events carry only an empty invalidation hint"
        );
        Ok(())
    }

    fn matches(&self, action: &JsonWrite) -> bool {
        matches!(action, JsonWrite::Put { collection, bucket, key, .. }
            if *collection == self.collection && *bucket == self.bucket && *key == self.key)
    }
}

// Keep the serialized form of existing operations stable: it is the ledger's hash input.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    version: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    create: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rename: Vec<Rename>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    create_json: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    from: String,
    to: String,
}

#[derive(QueryableByName)]
struct AppliedMigration {
    #[diesel(sql_type = Integer)]
    version: i32,
    #[diesel(sql_type = Binary)]
    digest: Vec<u8>,
}

#[derive(QueryableByName)]
struct Record {
    #[diesel(sql_type = Text)]
    key: String,
    #[diesel(sql_type = Binary)]
    value: Vec<u8>,
}

#[derive(QueryableByName)]
struct JsonRecord {
    #[diesel(sql_type = Text)]
    key: String,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName)]
struct Match {
    #[diesel(sql_type = Bool)]
    matched: bool,
}

fn schema_name(instance: Uuid) -> String {
    format!("plugin_store_{}", instance.simple())
}

fn valid_collection(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= MAX_COLLECTION_BYTES
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_BYTES && !key.as_bytes().contains(&0)
}

fn valid_bucket(bucket: &str) -> bool {
    !bucket.is_empty() && bucket.len() <= MAX_BUCKET_BYTES && !bucket.as_bytes().contains(&0)
}

fn jsonb_compatible(value: &Value) -> bool {
    match value {
        Value::String(value) => !value.as_bytes().contains(&0),
        Value::Array(values) => values.iter().all(jsonb_compatible),
        Value::Object(object) => object
            .iter()
            .all(|(key, value)| !key.as_bytes().contains(&0) && jsonb_compatible(value)),
        _ => true,
    }
}

fn validate_json(value: &Value) -> Result<(), Status> {
    if !jsonb_compatible(value) {
        return Err(Status::invalid_argument("storage JSON cannot contain NUL"));
    }
    struct Budget(usize);
    impl std::io::Write for Budget {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| std::io::Error::other("storage JSON exceeds 32 KiB"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Budget(MAX_VALUE_BYTES), value)
        .map_err(|_| Status::invalid_argument("storage JSON exceeds 32 KiB"))
}

async fn lock_instance(
    db: &mut AsyncPgConnection,
    schema: &str,
) -> diesel::result::QueryResult<()> {
    sql_query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
        .bind::<Text, _>(schema)
        .execute(db)
        .await?;
    Ok(())
}

impl StoragePlan {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(!self.migrations.is_empty(), "storage migrations are empty");
        let mut active = BTreeSet::new();
        let mut used = BTreeSet::new();
        for (index, migration) in self.migrations.iter().enumerate() {
            ensure!(
                i32::try_from(index + 1)? == migration.version,
                "storage migration versions must be consecutive, starting at 1"
            );
            ensure!(
                !migration.create.is_empty()
                    || !migration.create_json.is_empty()
                    || !migration.rename.is_empty(),
                "storage migration {} has no operations",
                migration.version
            );
            for name in migration.create.iter().chain(&migration.create_json) {
                ensure!(
                    valid_collection(name),
                    "invalid storage collection {name:?}"
                );
                ensure!(
                    used.insert(name.as_str()),
                    "storage collection {name:?} already used"
                );
                active.insert(name.as_str());
            }
            for Rename { from, to } in &migration.rename {
                ensure!(
                    active.remove(from.as_str()),
                    "unknown storage collection {from:?}"
                );
                ensure!(valid_collection(to), "invalid storage collection {to:?}");
                ensure!(
                    used.insert(to.as_str()),
                    "storage collection {to:?} already used"
                );
                active.insert(to.as_str());
            }
        }
        Ok(())
    }

    fn collection_table(&self, name: &str) -> Option<(&str, bool)> {
        let mut name = name;
        // A logical rename keeps the same table for both upgraded plans and verified rollbacks.
        for migration in self.migrations.iter().rev() {
            for Rename { from, to } in migration.rename.iter().rev() {
                if name == to {
                    name = from;
                } else if name == from {
                    return None;
                }
            }
            if let Some(created) = migration
                .create
                .iter()
                .find(|created| created.as_str() == name)
            {
                return Some((created, false));
            }
            if let Some(created) = migration
                .create_json
                .iter()
                .find(|created| created.as_str() == name)
            {
                return Some((created, true));
            }
        }
        None
    }

    fn table_for(&self, collection: &str, json: bool) -> Result<&str, Status> {
        if !valid_collection(collection) {
            return Err(Status::invalid_argument("invalid storage collection"));
        }
        let (table, is_json) = self
            .collection_table(collection)
            .ok_or_else(|| Status::not_found("storage collection is not declared"))?;
        if json != is_json {
            return Err(Status::invalid_argument(
                "storage action does not match collection type",
            ));
        }
        Ok(table)
    }

    /// The caller includes this in the activation transaction.
    pub(crate) async fn migrate(&self, db: &mut AsyncPgConnection, instance: Uuid) -> Result<()> {
        self.validate()?;
        let schema = schema_name(instance);
        lock_instance(db, &schema).await?;
        sql_query(format!("CREATE SCHEMA IF NOT EXISTS {schema}"))
            .execute(db)
            .await?;
        sql_query(format!(
            "CREATE TABLE IF NOT EXISTS {schema}._migrations (version integer PRIMARY KEY, digest bytea NOT NULL)"
        ))
        .execute(db)
        .await?;
        let applied = sql_query(format!(
            "SELECT version, digest FROM {schema}._migrations ORDER BY version"
        ))
        .load::<AppliedMigration>(db)
        .await?;
        for (index, migration) in self.migrations.iter().enumerate() {
            let version = migration.version;
            let digest = Sha256::digest(serde_json::to_vec(migration)?);
            if let Some(saved) = applied.get(index) {
                ensure!(
                    saved.version == version && saved.digest.as_slice() == &digest[..],
                    "applied storage migration {version} differs from the manifest"
                );
                continue;
            }
            for name in &migration.create {
                sql_query(format!(
                    "CREATE TABLE {schema}.record_{name} (
                        key text COLLATE pg_catalog.\"C\" PRIMARY KEY
                            CHECK (pg_catalog.octet_length(key) BETWEEN 1 AND {MAX_KEY_BYTES}),
                        value bytea NOT NULL
                            CHECK (pg_catalog.octet_length(value) BETWEEN 1 AND {MAX_VALUE_BYTES})
                    )"
                ))
                .execute(db)
                .await
                .with_context(|| format!("storage migration {version}: create {name}"))?;
            }
            for name in &migration.create_json {
                let table = format!("{schema}.record_{name}");
                sql_query(format!(
                    "CREATE TABLE {table} (
                        bucket text COLLATE pg_catalog.\"C\" NOT NULL
                            CHECK (pg_catalog.octet_length(bucket) BETWEEN 1 AND {MAX_BUCKET_BYTES}),
                        key text COLLATE pg_catalog.\"C\" NOT NULL
                            CHECK (pg_catalog.octet_length(key) BETWEEN 1 AND {MAX_KEY_BYTES}),
                        value jsonb NOT NULL,
                        projection jsonb NOT NULL
                            CHECK (pg_catalog.jsonb_typeof(projection) = 'object'),
                        PRIMARY KEY (bucket, key)
                    )"
                ))
                .execute(db)
                .await
                .with_context(|| format!("storage migration {version}: create JSON collection {name}"))?;
                sql_query(format!(
                    "CREATE INDEX ON {table} USING gin (projection pg_catalog.jsonb_path_ops)"
                ))
                .execute(db)
                .await
                .with_context(|| {
                    format!("storage migration {version}: index JSON collection {name}")
                })?;
            }
            sql_query(format!(
                "INSERT INTO {schema}._migrations (version, digest) VALUES ($1, $2)"
            ))
            .bind::<Integer, _>(version)
            .bind::<Binary, _>(&digest[..])
            .execute(db)
            .await?;
        }
        // Side tables are host-owned storage internals, including for previously activated v1 plans.
        for collection in self
            .migrations
            .iter()
            .flat_map(|migration| &migration.create_json)
        {
            Tables::new(&schema, collection).migrate(db).await?;
            if collection == "dataset" {
                sql_query(format!(
                    "CREATE INDEX IF NOT EXISTS dataset_expiration ON {schema}.record_dataset
                     ((projection ->> 'expiry_kind'), (projection -> 'expires_at'), key)
                     WHERE bucket = 'meta' AND projection ? 'expiry_kind'"
                ))
                .execute(db)
                .await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn execute(
        &self,
        pool: &PgPool,
        instance: Uuid,
        request: StoreRequest,
    ) -> Result<StoreResponse, Status> {
        let action = Action::try_from(request.action)
            .map_err(|_| Status::invalid_argument("unknown storage action"))?;
        match action {
            Action::ReadJson => return self.read_json(pool, instance, request).await,
            Action::WriteJson => return self.write_json(pool, instance, request, None).await,
            _ => {}
        }
        let collection = self.table_for(&request.collection, false)?;
        let limit = if action == Action::List {
            if !request.after.is_empty() && !valid_key(&request.after) {
                return Err(Status::invalid_argument("invalid storage cursor"));
            }
            match request.limit {
                0 => DEFAULT_PAGE_SIZE,
                limit @ 1..=MAX_PAGE_SIZE => limit,
                _ => return Err(Status::invalid_argument("storage page limit exceeds 100")),
            }
        } else {
            if !valid_key(&request.key) {
                return Err(Status::invalid_argument("invalid storage key"));
            }
            if action == Action::Put {
                if request.value_json.len() > MAX_VALUE_BYTES {
                    return Err(Status::invalid_argument("storage value exceeds 32 KiB"));
                }
                serde_json::from_slice::<serde_json::Value>(&request.value_json)
                    .map_err(|_| Status::invalid_argument("invalid storage JSON value"))?;
            }
            0
        };
        let table = format!("{}.record_{collection}", schema_name(instance));
        let mut db = pool
            .get()
            .await
            .map_err(|_| Status::unavailable("storage is unavailable"))?;
        let db_error = |_| Status::internal("storage operation failed");
        let mut next_after = String::new();
        let rows = match action {
            Action::Get => sql_query(format!("SELECT key, value FROM {table} WHERE key = $1"))
                .bind::<Text, _>(&request.key)
                .load::<Record>(&mut db)
                .await
                .map_err(db_error)?,
            Action::Put => {
                sql_query(format!(
                    "INSERT INTO {table} (key, value) VALUES ($1, $2)
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
                ))
                .bind::<Text, _>(&request.key)
                .bind::<Binary, _>(&request.value_json)
                .execute(&mut db)
                .await
                .map_err(db_error)?;
                Vec::new()
            }
            Action::Delete => {
                sql_query(format!("DELETE FROM {table} WHERE key = $1"))
                    .bind::<Text, _>(&request.key)
                    .execute(&mut db)
                    .await
                    .map_err(db_error)?;
                Vec::new()
            }
            Action::List => {
                let mut rows = sql_query(format!(
                    "SELECT key, value FROM {table} WHERE key > $1 ORDER BY key LIMIT $2"
                ))
                .bind::<Text, _>(&request.after)
                .bind::<BigInt, _>(i64::from(limit) + 1)
                .load::<Record>(&mut db)
                .await
                .map_err(db_error)?;
                // Reserve the cursor and tag/length prefixes before sending a page over gRPC.
                let mut bytes = MAX_KEY_BYTES + 4;
                let count = rows
                    .iter()
                    .take(limit as usize)
                    .take_while(|row| {
                        bytes += row.key.len() + row.value.len() + 12;
                        bytes <= MAX_MESSAGE_BYTES
                    })
                    .count();
                if count < rows.len() {
                    rows.truncate(count);
                    if let Some(last) = rows.last() {
                        next_after.clone_from(&last.key);
                    }
                }
                rows
            }
            Action::ReadJson | Action::WriteJson => unreachable!(),
        };
        Ok(StoreResponse {
            records: rows
                .into_iter()
                .map(|row| StoreRecord {
                    key: row.key,
                    value_json: row.value,
                })
                .collect(),
            next_after,
        })
    }

    async fn read_json(
        &self,
        pool: &PgPool,
        instance: Uuid,
        request: StoreRequest,
    ) -> Result<StoreResponse, Status> {
        let collection = self.table_for(&request.collection, true)?;
        if !valid_bucket(&request.bucket) {
            return Err(Status::invalid_argument("invalid storage bucket"));
        }
        // NUL is outside the public scan-cursor alphabet; legacy projection keys keep their meaning.
        let internal = (collection == "dataset" && request.key.is_empty())
            .then(|| request.after.strip_prefix('\0'))
            .flatten();
        let cursor = internal.unwrap_or(&request.after);
        let mut filter = None;
        if request.key.is_empty() {
            if !cursor.is_empty() && !valid_key(cursor) {
                return Err(Status::invalid_argument("invalid storage cursor"));
            }
            if !(1..=MAX_PAGE_SIZE).contains(&request.limit) {
                return Err(Status::invalid_argument(
                    "storage page limit must be 1..=100",
                ));
            }
            if request.value_json.len() > MAX_VALUE_BYTES {
                return Err(Status::invalid_argument(
                    "storage JSON filter exceeds 32 KiB",
                ));
            }
            let value: Value = serde_json::from_slice(&request.value_json)
                .map_err(|_| Status::invalid_argument("invalid storage JSON filter"))?;
            if !value.is_object() || !jsonb_compatible(&value) {
                return Err(Status::invalid_argument(
                    "storage JSON filter must be a JSONB object",
                ));
            }
            if value.as_object().is_some_and(|object| !object.is_empty()) {
                filter = Some(value);
            }
        } else if !valid_key(&request.key)
            || !request.value_json.is_empty()
            || !request.after.is_empty()
            || request.limit != 0
        {
            return Err(Status::invalid_argument("invalid storage point read"));
        }

        let tables = Tables::new(&schema_name(instance), collection);
        let mut db = pool
            .get()
            .await
            .map_err(|_| Status::unavailable("storage is unavailable"))?;
        let (rows, limit) = if !request.key.is_empty() {
            let effective = tables.effective("$1", "r.key = $2");
            (
                sql_query(format!("{effective} SELECT key, value FROM effective"))
                    .bind::<Text, _>(&request.bucket)
                    .bind::<Text, _>(&request.key)
                    .load::<JsonRecord>(&mut db)
                    .await,
                1,
            )
        } else {
            let limit = request.limit;
            let order = "ORDER BY key LIMIT $3";
            let keys = filter.as_ref().and_then(|f| f.get("$dataset_keys"));
            let expired = filter.as_ref().and_then(|f| f.get("$dataset_expired"));
            let compact = filter
                .as_ref()
                .is_some_and(|f| f == &serde_json::json!({"$dataset_compaction_pending":true}));
            let prune = filter
                .as_ref()
                .is_some_and(|f| f == &serde_json::json!({"$dataset_prune_pending":true}));
            let query = if prune && internal.is_some() {
                sql_query(tables.prune_pending())
                    .bind::<Text, _>(&request.bucket)
                    .load::<JsonRecord>(&mut db)
                    .await
            } else if compact && internal.is_some() {
                sql_query(tables.compaction_pending())
                    .bind::<Text, _>(&request.bucket)
                    .load::<JsonRecord>(&mut db)
                    .await
            } else if let Some(keys) = keys.filter(|_| internal.is_some()) {
                if filter
                    .as_ref()
                    .and_then(Value::as_object)
                    .map_or(0, |f| f.len())
                    != 1
                {
                    return Err(Status::invalid_argument("invalid dataset key filter"));
                }
                let keys = keys
                    .as_array()
                    .filter(|keys| keys.len() <= MAX_PAGE_SIZE as usize)
                    .ok_or_else(|| Status::invalid_argument("invalid dataset key filter"))?
                    .iter()
                    .map(|key| {
                        key.as_str()
                            .filter(|key| valid_key(key))
                            .ok_or_else(|| Status::invalid_argument("invalid dataset key filter"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let effective = tables.effective("$1", "r.key > $2 AND r.key = ANY($4)");
                sql_query(format!(
                    "{effective} SELECT key, value FROM effective {order}"
                ))
                .bind::<Text, _>(&request.bucket)
                .bind::<Text, _>(cursor)
                .bind::<BigInt, _>(i64::from(limit) + 1)
                .bind::<Array<Text>, _>(keys)
                .load::<JsonRecord>(&mut db)
                .await
            } else if let Some(expired) =
                expired.filter(|_| internal.is_some() && request.bucket == "meta")
            {
                let before = expired
                    .get("before")
                    .filter(|value| value.as_i64().is_some())
                    .ok_or_else(|| Status::invalid_argument("invalid dataset expiration cutoff"))?;
                let kinds = expired
                    .get("kinds")
                    .and_then(Value::as_array)
                    .filter(|kinds| kinds.len() <= 3)
                    .ok_or_else(|| Status::invalid_argument("invalid dataset expiration kinds"))?
                    .iter()
                    .map(|kind| {
                        kind.as_str()
                            .filter(|kind| matches!(*kind, "abandoned" | "cleanup" | "journal"))
                            .ok_or_else(|| {
                                Status::invalid_argument("invalid dataset expiration kind")
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                // Maintenance metadata never inherits; keep expiration scans on the base table.
                let table = &tables.rows;
                sql_query(format!(
                    "SELECT key, value FROM {table} WHERE bucket = $1 AND bucket = 'meta' AND key > $2
                     AND projection ? 'expiry_kind' AND projection ->> 'expiry_kind' = ANY($5)
                     AND pg_catalog.jsonb_typeof(projection -> 'expires_at') = 'number'
                     AND projection -> 'expires_at' <= $4 {order}"
                ))
                .bind::<Text, _>(&request.bucket)
                .bind::<Text, _>(cursor)
                .bind::<BigInt, _>(i64::from(limit) + 1)
                .bind::<Jsonb, _>(before)
                .bind::<Array<Text>, _>(kinds)
                .load::<JsonRecord>(&mut db)
                .await
            } else if internal.is_some() {
                return Err(Status::invalid_argument(
                    "invalid dataset storage operation",
                ));
            } else if let Some(filter) = filter {
                let effective = tables.effective("$1", "r.key > $2");
                sql_query(format!(
                    "{effective} SELECT key, value FROM effective WHERE projection @> $4 AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.jsonb_each($4) AS field
                        WHERE projection -> field.key IS DISTINCT FROM field.value
                    ) {order}"
                ))
                .bind::<Text, _>(&request.bucket)
                .bind::<Text, _>(&request.after)
                .bind::<BigInt, _>(i64::from(limit) + 1)
                .bind::<Jsonb, _>(filter)
                .load::<JsonRecord>(&mut db)
                .await
            } else {
                let effective = tables.effective("$1", "r.key > $2");
                sql_query(format!(
                    "{effective} SELECT key, value FROM effective {order}"
                ))
                .bind::<Text, _>(&request.bucket)
                .bind::<Text, _>(&request.after)
                .bind::<BigInt, _>(i64::from(limit) + 1)
                .load::<JsonRecord>(&mut db)
                .await
            };
            (query, limit)
        };
        let rows = rows.map_err(|_| Status::internal("storage operation failed"))?;
        let row_count = rows.len();
        let mut records = Vec::with_capacity(row_count.min(limit as usize));
        let mut bytes = MAX_KEY_BYTES + 4;
        for row in rows.into_iter().take(limit as usize) {
            let value_json = serde_json::to_vec(&row.value)
                .map_err(|_| Status::internal("storage JSON serialization failed"))?;
            bytes += row.key.len() + value_json.len() + 12;
            if bytes > MAX_MESSAGE_BYTES {
                if records.is_empty() {
                    return Err(Status::resource_exhausted(
                        "storage record exceeds message limit",
                    ));
                }
                break;
            }
            records.push(StoreRecord {
                key: row.key,
                value_json,
            });
        }
        let next_after = if records.len() < row_count {
            records
                .last()
                .map_or_else(String::new, |record| record.key.clone())
        } else {
            String::new()
        };
        Ok(StoreResponse {
            records,
            next_after,
        })
    }

    pub(crate) async fn write_json(
        &self,
        pool: &PgPool,
        instance: Uuid,
        request: StoreRequest,
        publisher: Option<(&AppState, &crate::Connection)>,
    ) -> Result<StoreResponse, Status> {
        // Action tag/value and bytes tag/length consume six bytes at the size limit.
        if request.value_json.len() > MAX_MESSAGE_BYTES - 6 {
            return Err(Status::resource_exhausted(
                "storage write exceeds message limit",
            ));
        }
        if !request.collection.is_empty()
            || !request.bucket.is_empty()
            || !request.key.is_empty()
            || !request.after.is_empty()
            || request.limit != 0
        {
            return Err(Status::invalid_argument(
                "storage write must contain only JSON actions",
            ));
        }
        let actions: Vec<JsonWrite> = serde_json::from_slice(&request.value_json)
            .map_err(|_| Status::invalid_argument("invalid storage JSON actions"))?;
        if actions.len() > MAX_JSON_ACTIONS {
            return Err(Status::invalid_argument(
                "storage write exceeds 512 actions",
            ));
        }
        let mut actions = self.validate_actions(&actions)?;
        if actions.is_empty() {
            return Ok(StoreResponse::default());
        }
        let schema = schema_name(instance);
        let mut db = pool
            .get()
            .await
            .map_err(|_| Status::unavailable("storage is unavailable"))?;
        let event = publisher.and_then(|(state, conn)| {
            let trigger = conn.services.on_commit.as_ref()?;
            actions.iter().any(|(_, op)| trigger.matches(op)).then(|| {
                let event = Publication {
                    source: conn.id.clone(),
                    instance: Some(instance),
                    topic: trigger.topic.clone(),
                    version: trigger.version,
                    payload: serde_json::json!({}),
                    key: Some(Uuid::new_v4().to_string()),
                    depth: 0,
                };
                (state.require::<dyn JobQueue>(), event)
            })
        });
        // The new head and the outbox entry must survive or roll back together.
        db.build_transaction()
            .read_committed()
            .run(async |db| -> anyhow::Result<()> {
                apply_json_actions(db, &schema, &mut actions).await?;
                if let Some((queue, hint)) = &event {
                    queue
                        .enqueue_in_transaction(
                            db,
                            crate::dispatch::COMMIT_JOB,
                            serde_json::to_vec(hint)?,
                        )
                        .await?;
                }
                Ok(())
            })
            .await
            .map_err(|error: anyhow::Error| {
                error
                    .downcast::<Status>()
                    .unwrap_or_else(|_| Status::internal("storage operation failed"))
            })?;
        if let Some((queue, _)) = event {
            queue.wake_after_commit();
        }
        Ok(StoreResponse::default())
    }

    fn validate_actions<'a>(
        &'a self,
        actions: &'a [JsonWrite],
    ) -> Result<Vec<(&'a str, &'a JsonWrite)>, Status> {
        let mut checks = BTreeSet::new();
        let mut mutations = BTreeSet::new();
        let mut validated = Vec::with_capacity(actions.len());
        for action in actions {
            let (collection, bucket, key) = match action {
                JsonWrite::Check {
                    collection,
                    bucket,
                    key,
                    expected,
                } => {
                    if let Some(expected) = expected {
                        validate_json(expected)?;
                    }
                    (collection, bucket, Some((key, &mut checks)))
                }
                JsonWrite::Put {
                    collection,
                    bucket,
                    key,
                    value,
                    index,
                }
                | JsonWrite::PutSnapshot {
                    collection,
                    bucket,
                    key,
                    value,
                    index,
                } => {
                    validate_json(value)?;
                    if !index.is_object() {
                        return Err(Status::invalid_argument(
                            "storage JSON index must be an object",
                        ));
                    }
                    validate_json(index)?;
                    if matches!(action, JsonWrite::PutSnapshot { .. })
                        && (!value.get("last_seen_run").is_some_and(Value::is_string)
                            || value.get("last_seen_run") != index.get("run"))
                    {
                        return Err(Status::invalid_argument("invalid snapshot observation"));
                    }
                    (collection, bucket, Some((key, &mut mutations)))
                }
                JsonWrite::Delete {
                    collection,
                    bucket,
                    key,
                } => (collection, bucket, Some((key, &mut mutations))),
                JsonWrite::Copy {
                    collection,
                    from,
                    to,
                }
                | JsonWrite::Fork {
                    collection,
                    from,
                    to,
                } => {
                    if from == to || !valid_bucket(from) {
                        return Err(Status::invalid_argument("invalid storage copy source"));
                    }
                    (collection, to, None)
                }
                JsonWrite::Clear { collection, bucket }
                | JsonWrite::Compact { collection, bucket }
                | JsonWrite::Prune { collection, bucket } => (collection, bucket, None),
                JsonWrite::AssertUnique {
                    collection,
                    bucket,
                    field,
                } => {
                    if !valid_key(field) {
                        return Err(Status::invalid_argument(
                            "invalid snapshot cardinality assertion",
                        ));
                    }
                    (collection, bucket, None)
                }
            };
            let table = self.table_for(collection, true)?;
            if !valid_bucket(bucket) {
                return Err(Status::invalid_argument("invalid storage bucket"));
            }
            if let Some((key, seen)) = key {
                if !valid_key(key) {
                    return Err(Status::invalid_argument("invalid storage key"));
                }
                if !seen.insert((table, bucket, key)) {
                    return Err(Status::invalid_argument(
                        "duplicate storage key in JSON actions",
                    ));
                }
            }
            validated.push((table, action));
        }
        Ok(validated)
    }
}

async fn apply_json_actions(
    db: &mut AsyncPgConnection,
    schema: &str,
    actions: &mut Vec<(&str, &JsonWrite)>,
) -> Result<()> {
    lock_actions(db, schema, actions).await?;
    let mut checks: BTreeMap<_, (Vec<_>, Vec<_>, Vec<_>)> = BTreeMap::new();
    actions.retain(|(table, action)| {
        if let JsonWrite::Check {
            bucket,
            key,
            expected,
            ..
        } = action
        {
            let (buckets, keys, values) = checks.entry(*table).or_default();
            buckets.push(bucket.as_str());
            keys.push(key.as_str());
            values.push(expected.as_ref());
            false
        } else {
            true
        }
    });
    for (table, (buckets, keys, values)) in checks {
        Tables::new(schema, table)
            .check_batch(db, buckets, keys, values)
            .await?;
    }
    // Preserve action order across bulk operations; distinct row mutations otherwise commute.
    fn kind(action: &JsonWrite) -> u8 {
        match action {
            JsonWrite::Put { .. } => 0,
            JsonWrite::PutSnapshot { .. } => 1,
            _ => 2,
        }
    }
    for rows in actions.split_mut(|(_, action)| bulk_action(action)) {
        rows.sort_unstable_by_key(|(table, action)| (*table, kind(action)));
    }
    for group in actions.chunk_by(|(table, left), (next, right)| {
        table == next && !bulk_action(left) && !bulk_action(right) && kind(left) == kind(right)
    }) {
        let Some((collection, first)) = group.first() else {
            continue;
        };
        let tables = Tables::new(schema, collection);
        match first {
            JsonWrite::Put { .. } | JsonWrite::PutSnapshot { .. } => {
                tables
                    .put_batch(db, group, matches!(first, JsonWrite::PutSnapshot { .. }))
                    .await?;
            }
            JsonWrite::Delete { .. } => tables.delete_batch(db, group).await?,
            _ => tables.bulk(db, first).await?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use diesel_async::{AsyncConnection, pooled_connection::AsyncDieselConnectionManager};
    use serde_json::{Value, json};
    use tonic::Code;

    use super::*;

    fn initial() -> Result<StoragePlan> {
        Ok(serde_json::from_value(
            json!({"migrations":[{"version":1,"create":["records"]}]}),
        )?)
    }

    fn request(action: Action, collection: &str, key: &str) -> StoreRequest {
        StoreRequest {
            action: action as i32,
            collection: collection.into(),
            key: key.into(),
            ..Default::default()
        }
    }

    fn put(collection: &str, key: &str, value: &Value) -> Result<StoreRequest> {
        Ok(StoreRequest {
            value_json: serde_json::to_vec(value)?,
            ..request(Action::Put, collection, key)
        })
    }

    fn list(collection: &str, after: &str, limit: u32) -> StoreRequest {
        StoreRequest {
            after: after.into(),
            limit,
            ..request(Action::List, collection, "")
        }
    }

    fn json_plan() -> Result<StoragePlan> {
        Ok(serde_json::from_value(json!({"migrations": [
            {"version":1,"create":["legacy"],"create_json":["records","metadata"]},
            {"version":2,"rename":[{"from":"records","to":"entries"}]}
        ]}))?)
    }

    fn json_put(
        collection: &str,
        bucket: &str,
        key: &str,
        value: Value,
        index: Value,
    ) -> JsonWrite {
        JsonWrite::Put {
            collection: collection.into(),
            bucket: bucket.into(),
            key: key.into(),
            value,
            index,
        }
    }

    fn json_write(actions: &[JsonWrite]) -> Result<StoreRequest> {
        Ok(StoreRequest {
            value_json: serde_json::to_vec(actions)?,
            ..request(Action::WriteJson, "", "")
        })
    }

    fn json_read(collection: &str, bucket: &str, key: &str) -> StoreRequest {
        StoreRequest {
            bucket: bucket.into(),
            ..request(Action::ReadJson, collection, key)
        }
    }

    fn json_scan(bucket: &str, filter: &Value, after: &str, limit: u32) -> Result<StoreRequest> {
        Ok(StoreRequest {
            value_json: serde_json::to_vec(filter)?,
            after: after.into(),
            limit,
            ..json_read("entries", bucket, "")
        })
    }

    async fn apply(pool: &PgPool, plan: &StoragePlan, instance: Uuid) -> Result<()> {
        let mut db = pool.get().await?;
        db.transaction(async |db| plan.migrate(db, instance).await)
            .await
    }

    async fn with_db(test: impl AsyncFnOnce(&PgPool, Uuid, Uuid) -> Result<()>) -> Result<()> {
        let url = std::env::var("SVOD_TEST_DATABASE_URL")?;
        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
        let pool = PgPool::builder(manager).max_size(4).build()?;
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let result = test(&pool, a, b).await;
        let mut db = pool.get().await?;
        let cleanup = sql_query(format!(
            "DROP SCHEMA IF EXISTS {}, {} CASCADE",
            schema_name(a),
            schema_name(b)
        ))
        .execute(&mut db)
        .await;
        result?;
        cleanup?;
        Ok(())
    }

    #[test]
    fn manifest_rejects_unsafe_operations() -> Result<()> {
        for migrations in [
            json!([]),
            json!([{"version":1}]),
            json!([{"version":2,"create":["records"]}]),
            json!([{"version":1,"create":["x; DROP SCHEMA public"]}]),
            json!([{"version":1,"create":["r".repeat(MAX_COLLECTION_BYTES + 1)]}]),
            json!([{"version":1,"create":["records","records"]}]),
            json!([{"version":1,"create":["records"],"create_json":["records"]}]),
            json!([{"version":1,"create_json":["records;drop"]}]),
            json!([{"version":1,"rename":[{"from":"records","to":"entries"}]}]),
            json!([
                {"version":1,"create":["records"]},
                {"version":2,"rename":[{"from":"records","to":"entries"}]},
                {"version":3,"create":["records"]}
            ]),
        ] {
            let plan: StoragePlan = serde_json::from_value(json!({"migrations":migrations}))?;
            assert!(plan.validate().is_err(), "accepted {plan:?}");
        }
        assert!(
            serde_json::from_value::<StoragePlan>(json!({"migrations":[
                {"version":1,"create":["records"],"sql":"DROP SCHEMA public"}
            ]}))
            .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn postgres_isolation_and_keyset_pagination() -> Result<()> {
        with_db(async |pool, a, b| {
            let plan = initial()?;
            tokio::try_join!(apply(pool, &plan, a), apply(pool, &plan, b))?;
            let quoted = "a'; DROP SCHEMA public;--";
            for key in ["é", quoted, "z", "A"] {
                plan.execute(pool, a, put("records", key, &json!(key))?).await?;
            }
            plan.execute(pool, b, put("records", quoted, &json!("other"))?).await?;
            let first = plan.execute(pool, a, list("records", "", 2)).await?;
            ensure!(
                first.records.iter().map(|row| row.key.as_str()).eq(["A", quoted])
                    && first.next_after == quoted,
                "incorrect first page"
            );
            plan.execute(pool, a, request(Action::Delete, "records", quoted)).await?;
            let last = plan.execute(pool, a, list("records", &first.next_after, 2)).await?;
            ensure!(
                last.records.iter().map(|row| row.key.as_str()).eq(["z", "é"])
                    && last.next_after.is_empty(),
                "incorrect page after deleting the cursor key"
            );
            let other = plan.execute(pool, b, list("records", "", 0)).await?;
            ensure!(
                matches!(other.records.as_slice(), [row] if row.key == quoted && row.value_json == b"\"other\"")
                    && other.next_after.is_empty(),
                "data crossed instance schemas"
            );
            Ok(())
        }).await
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn large_pages_resume_at_the_last_record_that_fits_on_the_wire() -> Result<()> {
        with_db(async |pool, instance, _| {
            let plan = initial()?;
            apply(pool, &plan, instance).await?;
            let payload = json!("x".repeat(MAX_VALUE_BYTES - 2));
            for i in 0..33 {
                plan.execute(
                    pool,
                    instance,
                    put("records", &format!("{i:02}"), &payload)?,
                )
                .await?;
            }
            let first = plan
                .execute(pool, instance, list("records", "", 100))
                .await?;
            ensure!(
                first.records.len() == 31 && first.next_after == "30",
                "oversized page"
            );
            let last = plan
                .execute(pool, instance, list("records", &first.next_after, 100))
                .await?;
            ensure!(
                last.records.iter().map(|r| r.key.as_str()).eq(["31", "32"])
                    && last.next_after.is_empty()
            );
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn postgres_immutable_and_atomic_upgrades() -> Result<()> {
        with_db(async |pool, instance, _| {
            let base = initial()?;
            tokio::try_join!(apply(pool, &base, instance), apply(pool, &base, instance))?;
            let original = json!({"value":42});
            base.execute(pool, instance, put("records", "keep", &original)?).await?;
            let schema = schema_name(instance);
            sql_query(format!("CREATE TABLE {schema}.record_conflict (dummy integer)"))
                .execute(&mut *pool.get().await?)
                .await?;
            let upgraded: StoragePlan = serde_json::from_value(json!({"migrations":[
                {"version":1,"create":["records"]},
                {"version":2,"create":["added"],"rename":[{"from":"records","to":"entries"}]},
                {"version":3,"create":["conflict"]}
            ]}))?;
            ensure!(apply(pool, &upgraded, instance).await.is_err(), "conflicting DDL succeeded");
            let existing = base.execute(pool, instance, request(Action::Get, "records", "keep")).await?;
            ensure!(
                matches!(existing.records.as_slice(), [row] if row.value_json == serde_json::to_vec(&original)?),
                "failed upgrade changed a stored record"
            );
            ensure!(
                matches!(upgraded.execute(pool, instance, list("added", "", 0)).await,
                    Err(status) if status.code() == Code::Internal),
                "failed upgrade left a table behind"
            );
            sql_query(format!("DROP TABLE {schema}.record_conflict"))
                .execute(&mut *pool.get().await?)
                .await?;
            apply(pool, &upgraded, instance).await?;
            apply(pool, &upgraded, instance).await?;
            let renamed = upgraded.execute(pool, instance, request(Action::Get, "entries", "keep")).await?;
            ensure!(renamed == existing, "rename changed the stored record");
            ensure!(
                matches!(upgraded.execute(pool, instance, request(Action::Get, "records", "keep")).await,
                    Err(status) if status.code() == Code::NotFound),
                "retired collection remains accessible"
            );

            upgraded.execute(pool, instance, put("added", "retained", &json!(true))?).await?;
            apply(pool, &base, instance).await?;
            ensure!(
                matches!(base.execute(pool, instance, list("added", "", 0)).await,
                    Err(status) if status.code() == Code::NotFound),
                "rollback exposed a newer collection"
            );
            let rewritten: StoragePlan = serde_json::from_value(json!({"migrations":[
                {"version":1,"create":["records"]},
                {"version":2,"create":["divergent"]}
            ]}))?;
            ensure!(apply(pool, &rewritten, instance).await.is_err(), "rollback allowed rewriting history");
            base.execute(pool, instance, put("records", "keep", &json!("updated"))?).await?;
            apply(pool, &upgraded, instance).await?;
            let updated = upgraded.execute(pool, instance, request(Action::Get, "entries", "keep")).await?;
            ensure!(
                matches!(updated.records.as_slice(), [row] if row.value_json == b"\"updated\""),
                "rename forked the data across plans"
            );
            let retained = upgraded.execute(pool, instance, request(Action::Get, "added", "retained")).await?;
            ensure!(
                matches!(retained.records.as_slice(), [row] if row.value_json == b"true"),
                "rollback lost data from newer migrations"
            );
            Ok(())
        }).await
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn postgres_atomic_writes_and_bounded_requests() -> Result<()> {
        with_db(async |pool, instance, _| {
            let plan = initial()?;
            apply(pool, &plan, instance).await?;
            let left = put("records", "same", &json!({"a":1,"b":2}))?;
            let right = put("records", "same", &json!({"c":3,"d":4}))?;
            tokio::try_join!(
                plan.execute(pool, instance, left.clone()),
                plan.execute(pool, instance, right.clone()),
            )?;
            let before = plan
                .execute(pool, instance, list("records", "", MAX_PAGE_SIZE))
                .await?;
            ensure!(
                matches!(before.records.as_slice(), [row] if row.key == "same"
                    && (row.value_json == left.value_json || row.value_json == right.value_json)),
                "concurrent upserts did not leave exactly one whole value"
            );
            for invalid in [
                StoreRequest {
                    value_json: b"{invalid}".to_vec(),
                    ..left.clone()
                },
                put("records", "same", &json!("x".repeat(MAX_VALUE_BYTES)))?,
                request(Action::Delete, "records", "\0"),
                request(Action::Get, "records", &"é".repeat(MAX_KEY_BYTES / 2 + 1)),
                request(Action::Get, "records;drop", "same"),
                list("records", "\0", 1),
                list("records", "", MAX_PAGE_SIZE + 1),
                StoreRequest {
                    action: i32::MAX,
                    ..left
                },
            ] {
                ensure!(
                    matches!(plan.execute(pool, instance, invalid).await,
                        Err(status) if status.code() == Code::InvalidArgument),
                    "invalid storage request reached the database"
                );
            }
            let after = plan
                .execute(pool, instance, list("records", "", MAX_PAGE_SIZE))
                .await?;
            ensure!(
                after == before,
                "rejected requests changed the stored record"
            );
            for _ in 0..2 {
                plan.execute(pool, instance, request(Action::Delete, "records", "same"))
                    .await?;
            }
            let absent = plan
                .execute(pool, instance, request(Action::Get, "records", "same"))
                .await?;
            ensure!(absent.records.is_empty(), "deleted record is still visible");
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn postgres_json_cas_race_and_atomic_snapshot_changes() -> Result<()> {
        with_db(async |pool, instance, _| {
            let plan = json_plan()?;
            apply(pool, &plan, instance).await?;

            let check = |expected| JsonWrite::Check {
                collection: "metadata".into(),
                bucket: "state".into(),
                key: "head".into(),
                expected,
            };
            let bootstrap = json_write(&[
                check(None),
                json_put("metadata", "state", "head", Value::Null, json!({})),
                json_put("entries", "snapshot", "a", json!(1), json!({"active": true})),
                json_put("entries", "snapshot", "b", json!(2), json!({"active": true})),
            ])?;
            let (left, right) = tokio::join!(
                plan.execute(pool, instance, bootstrap.clone()),
                plan.execute(pool, instance, bootstrap),
            );
            ensure!(matches!((left, right), (Ok(_), Err(error)) | (Err(error), Ok(_))
                if error.code() == Code::AlreadyExists));

            let copy = JsonWrite::Copy {
                collection: "entries".into(),
                from: "snapshot".into(),
                to: "draft".into(),
            };
            plan.execute(pool, instance, json_write(&[
                check(Some(Value::Null)),
                copy.clone(),
                json_put("entries", "draft", "a", json!(3), json!({"active": false})),
                JsonWrite::Delete { collection: "entries".into(), bucket: "draft".into(), key: "b".into() },
            ])?).await?;

            let rejected = plan.execute(pool, instance, json_write(&[
                json_put("metadata", "state", "head", json!("draft"), json!({})),
                copy,
            ])?).await;
            ensure!(matches!(rejected, Err(error) if error.code() == Code::AlreadyExists));
            let head = plan.execute(pool, instance, json_read("metadata", "state", "head")).await?;
            ensure!(matches!(head.records.as_slice(), [row] if row.value_json.as_slice() == b"null"));

            let snapshot = plan.execute(pool, instance, json_scan("snapshot", &json!({"active": true}), "", 100)?).await?;
            ensure!(snapshot.records.iter().map(|row| row.key.as_str()).eq(["a", "b"]));
            let draft = plan.execute(pool, instance, json_scan("draft", &json!({"active": false}), "", 100)?).await?;
            ensure!(matches!(draft.records.as_slice(), [row] if row.key == "a" && row.value_json.as_slice() == b"3"));

            plan.execute(pool, instance, json_write(&[
                JsonWrite::Clear { collection: "entries".into(), bucket: "draft".into() },
                JsonWrite::Copy { collection: "entries".into(), from: "snapshot".into(), to: "draft".into() },
            ])?).await?;
            let copied = plan.execute(pool, instance, json_scan("draft", &json!({"active": true}), "", 100)?).await?;
            ensure!(copied == snapshot, "copy did not preserve projected indexes");
            Ok(())
        }).await
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn postgres_json_isolation_filter_and_bounded_cursor() -> Result<()> {
        with_db(async |pool, instance, other| {
            let plan = json_plan()?;
            apply(pool, &plan, instance).await?;
            apply(pool, &plan, other).await?;
            for keys in [0..16, 16..32, 32..34] {
                let actions: Vec<_> = keys.map(|i| json_put(
                    "entries", "snapshot", &format!("{i:02}"), json!("x".repeat(MAX_VALUE_BYTES - 2)),
                    json!({"kind": "k", "parts": if i == 33 { vec![1, 2] } else { vec![1] }}),
                )).collect();
                plan.execute(pool, instance, json_write(&actions)?).await?;
            }
            plan.execute(pool, instance, json_write(&[
                json_put("entries", "draft", "00", json!("draft"), json!({"parts":[1]})),
            ])?).await?;

            let filter = json!({"parts":[1]});
            let first = plan.execute(pool, instance, json_scan("snapshot", &filter, "", 100)?).await?;
            ensure!(first.records.len() == 31 && first.next_after == "30");
            let second = plan.execute(pool, instance, json_scan("snapshot", &filter, &first.next_after, 1)?).await?;
            ensure!(matches!(second.records.as_slice(), [row] if row.key == "31") && second.next_after == "31");
            let last = plan.execute(pool, instance, json_scan("snapshot", &filter, &second.next_after, 100)?).await?;
            ensure!(matches!(last.records.as_slice(), [row] if row.key == "32") && last.next_after.is_empty());
            let draft = plan.execute(pool, instance, json_read("entries", "draft", "00")).await?;
            ensure!(matches!(draft.records.as_slice(), [row] if row.value_json.as_slice() == br#""draft""#));
            let isolated = plan.execute(pool, other, json_scan("snapshot", &json!({}), "", 100)?).await?;
            ensure!(isolated.records.is_empty());
            Ok(())
        }).await
    }

    #[tokio::test]
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
    async fn postgres_json_rejects_duplicate_keys_and_invalid_boundaries() -> Result<()> {
        with_db(async |pool, instance, _| {
            let plan = json_plan()?;
            apply(pool, &plan, instance).await?;
            let put_row = json_put("entries", "draft", "same", json!("data"), json!({}));
            for invalid in [
                json_write(&[
                    put_row.clone(),
                    JsonWrite::Delete {
                        collection: "entries".into(),
                        bucket: "draft".into(),
                        key: "same".into(),
                    },
                ])?,
                json_write(&[json_put(
                    "legacy",
                    "draft",
                    "same",
                    json!("data"),
                    json!({}),
                )])?,
                json_write(&[json_put(
                    "entries",
                    "draft",
                    "same",
                    json!("data"),
                    json!([]),
                )])?,
                json_write(&[json_put(
                    "entries",
                    "draft",
                    "same",
                    json!("x".repeat(MAX_VALUE_BYTES)),
                    json!({}),
                )])?,
                json_write(&[json_put(
                    "entries",
                    &"é".repeat(MAX_BUCKET_BYTES / 2 + 1),
                    "same",
                    json!(0),
                    json!({}),
                )])?,
                json_write(&[json_put("entries", "draft", "\0", json!(0), json!({}))])?,
                json_write(&vec![put_row; MAX_JSON_ACTIONS + 1])?,
                put("entries", "same", &json!("legacy"))?,
                json_read("legacy", "draft", "same"),
                json_scan("draft", &json!({}), "", 0)?,
                json_scan("draft", &json!(["not an object"]), "", 1)?,
            ] {
                ensure!(matches!(plan.execute(pool, instance, invalid).await,
                    Err(error) if error.code() == Code::InvalidArgument));
            }
            let oversized = StoreRequest {
                value_json: vec![b' '; MAX_MESSAGE_BYTES],
                ..request(Action::WriteJson, "", "")
            };
            ensure!(matches!(plan.execute(pool, instance, oversized).await,
                Err(error) if error.code() == Code::ResourceExhausted));
            let page = plan
                .execute(pool, instance, json_scan("draft", &json!({}), "", 100)?)
                .await?;
            ensure!(page.records.is_empty());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    #[ignore = "requires SVOD_TEST_DATABASE_URL"]
    async fn postgres_sparse_snapshots_compact_without_changing_legacy_reads() -> Result<()> {
        with_db(async |pool, instance, _| {
            let plan = json_plan()?;
            apply(pool, &plan, instance).await?;
            let schema = schema_name(instance);
            let mut db = pool.get().await?;
            sql_query(format!(
                "INSERT INTO {schema}.record_records
                 SELECT 'base', lpad(i::text, 4, '0'), jsonb_build_object('n',i,'last_seen_run','base'),
                        jsonb_build_object('active',true,'run','base')
                 FROM generate_series(1,258) i"
            )).execute(&mut db).await?;
            drop(db);
            let value = |n, seen| json!({"n":n,"last_seen_run":seen});
            let projection = |seen| json!({"active":true,"run":seen});
            let mut parent = "base".to_owned();
            for index in 1..=16 {
                let child = format!("delta{index}");
                let mut actions = vec![JsonWrite::Fork { collection: "entries".into(), from: parent, to: child.clone() }];
                if index == 1 {
                    actions.push(JsonWrite::PutSnapshot {
                        collection: "entries".into(), bucket: child.clone(), key: "0001".into(),
                        value: value(1, "delta1"), index: projection("delta1"),
                    });
                    actions.push(JsonWrite::Delete {
                        collection: "entries".into(), bucket: child.clone(), key: "0002".into(),
                    });
                }
                plan.execute(pool, instance, json_write(&actions)?).await?;
                parent = child;
            }
            let read = |bucket: &str, key: &str| json_read("entries", bucket, key);
            let snapshot_row = plan.execute(pool, instance, read(&parent, "0001")).await?;
            ensure!(serde_json::from_slice::<Value>(&snapshot_row.records[0].value_json)? == value(1, "delta1"));
            ensure!(plan.execute(pool, instance, read(&parent, "0002")).await?.records.is_empty());
            let mut db = pool.get().await?;
            let sparse = sql_query(format!("SELECT NOT EXISTS (
                 SELECT 1 FROM {schema}.record_records WHERE bucket <> 'base'
            ) AS matched")).get_result::<Match>(&mut db).await?;
            ensure!(sparse.matched, "an unchanged row must only create a marker");
            drop(db);
            let wrong_cas = JsonWrite::Check {
                collection: "entries".into(), bucket: parent.clone(), key: "0001".into(),
                expected: Some(value(1, "base")),
            };
            let compact = JsonWrite::Compact { collection: "entries".into(), bucket: parent.clone() };
            ensure!(matches!(plan.execute(pool, instance, json_write(&[
                compact.clone(), wrong_cas, json_put("entries", "meta", "head", json!(&parent), json!({}))
            ])?).await, Err(status) if status.code() == Code::AlreadyExists));
            ensure!(plan.execute(pool, instance, read("meta", "head")).await?.records.is_empty());
            ensure!(matches!(plan.execute(pool, instance, json_write(&[
                json_put("entries", "meta", "head", json!(&parent), json!({})),
                JsonWrite::Fork { collection: "entries".into(), from: "base".into(), to: parent.clone() },
            ])?).await, Err(status) if status.code() == Code::AlreadyExists));
            ensure!(plan.execute(pool, instance, read("meta", "head")).await?.records.is_empty());
            for _ in 0..3 {
                plan.execute(pool, instance, json_write(std::slice::from_ref(&compact))?).await?;
                let row = plan.execute(pool, instance, read(&parent, "0001")).await?;
                ensure!(row.records == snapshot_row.records);
                ensure!(plan.execute(pool, instance, read(&parent, "0002")).await?.records.is_empty());
            }
            let mut db = pool.get().await?;
            ensure!(sql_query(format!("SELECT NOT EXISTS (
                SELECT 1 FROM {schema}.parent_records WHERE bucket = 'delta16'
            ) AS matched")).get_result::<Match>(&mut db).await?.matched);
            drop(db);
            // Old plugins still issue full Copy and query old snapshot buckets through the same protocol.
            let legacy: StoragePlan = serde_json::from_value(json!({"migrations": [
                {"version":1,"create":["legacy"],"create_json":["records","metadata"]}
            ]}))?;
            apply(pool, &legacy, instance).await?;
            legacy.execute(pool, instance, json_write(&[JsonWrite::Copy {
                collection: "records".into(), from: "delta15".into(), to: "legacy_draft".into(),
            }])?).await?;
            let copied = legacy.execute(pool, instance, json_read("records", "legacy_draft", "0001")).await?;
            ensure!(copied.records == snapshot_row.records);
            let base_row = legacy.execute(pool, instance, json_read("records", "base", "0002")).await?;
            ensure!(serde_json::from_slice::<Value>(&base_row.records[0].value_json)? == value(2, "base"));
            let prune = json_write(&[JsonWrite::Prune { collection: "entries".into(), bucket: "legacy_draft".into() }])?;
            plan.execute(pool, instance, prune.clone()).await?;
            ensure!(plan.execute(pool, instance, read("legacy_draft", "0001")).await?.records.is_empty());
            ensure!(!plan.execute(pool, instance, read("legacy_draft", "0258")).await?.records.is_empty());
            plan.execute(pool, instance, prune).await?;
            ensure!(plan.execute(pool, instance, read("legacy_draft", "0258")).await?.records.is_empty());
            ensure!(!plan.execute(pool, instance, read(&parent, "0258")).await?.records.is_empty());
            Ok(())
        }).await
    }

    #[tokio::test]
    #[ignore = "requires SVOD_TEST_DATABASE_URL"]
    async fn postgres_dataset_plan_filters_orders_groups_and_pages_5001_rows() -> Result<()> {
        use super::plan::{DatasetKind, DatasetSource, SnapshotQuery, query_dataset_snapshot};

        with_db(async |pool, instance, snapshot| {
            let plan: StoragePlan = serde_json::from_value(json!({"migrations":[{"version":1,"create_json":["dataset"]}]}))?;
            apply(pool, &plan, instance).await?;
            let bucket = format!("data:{snapshot}:items:1");
            let schema = schema_name(instance);
            let root = Uuid::new_v4();
            let root_bucket = format!("data:{root}:items:1");
            let mut db = pool.get().await?;
            sql_query(format!(
                "INSERT INTO {schema}.record_dataset SELECT $1, lpad(to_hex(i),64,'0'),
                   jsonb_build_object('key',i,'attributes',jsonb_build_object('n',i,'even',i%2=0),
                                      'disappeared',false,'last_seen_run',$2::text),
                   jsonb_build_object('active',true,'run',$2::text) FROM generate_series(1,5001) i"
            )).bind::<Text,_>(&root_bucket).bind::<Text,_>(root.to_string()).execute(&mut db).await?;
            drop(db);
            plan.execute(pool, instance, json_write(&[
                JsonWrite::Fork { collection: "dataset".into(), from: root_bucket, to: bucket.clone() },
                JsonWrite::Delete { collection: "dataset".into(), bucket, key: format!("{:064x}", 5001) },
                json_put("dataset","meta","head",json!(snapshot),json!({})),
                json_put("dataset","meta",&format!("run:{snapshot}"),json!({"phase":"published","catalog":[{"name":"items","version":1}]}),json!({})),
                json_put("dataset","meta","definition:items:1",json!({
                    "kind":"entity","key":["n"],"fields":{"n":{"type":"integer"},"even":{"type":"boolean"}}
                }),json!({})),
            ])?).await?;
            let source = DatasetSource { snapshot: None, definition: "items".into(), definition_version: None,
                kind: DatasetKind::Entity, include_disappeared: false, filter: Default::default(), left: None, right: None };
            let mut query = SnapshotQuery { algebra: json!({"filter":{"field":"attributes.n","op":"gte","value":4995},
                "orderBy":[{"field":"attributes.even"},{"field":"attributes.n","desc":true}]}), after: None, limit: 3 };
            let estimate = super::plan::evaluate(pool, instance, &source, &query, true).await?;
            ensure!(matches!(&estimate, Some(super::plan::Evaluation::Estimate(e))
                if (1..=3).contains(&e.output_rows) && e.output_bytes > 0 && e.planner_cost > 0.0));
            ensure!(super::plan::head_matches(pool, instance, snapshot).await);
            let mut checks = vec![];
            let datasets = [("fixture".to_owned(), instance)];
            super::plan::snapshot_ages(pool, &datasets, 30, &mut checks).await?;
            ensure!(checks[0].status == svod_kernel::diagnostics::Status::Unknown);
            plan.execute(pool, instance, json_write(&[
                json_put("dataset","meta",&format!("run:{root}"),json!({"phase":"published","published_at":1}),json!({})),
            ])?).await?;
            let first = query_dataset_snapshot(pool, instance, &source, &query).await?.context("expected SQL plan")?;
            ensure!(first.rows.into_iter().map(|r| r["key"].clone()).collect::<Vec<_>>() == [json!(4999),json!(4997),json!(4995)]);
            query.after = Some(first.next.context("expected next keyset cursor")?);
            // Head can move between requests; the cursor must stay on the original revision.
            plan.execute(pool, instance, json_write(&[json_put("dataset","meta","head",json!(root),json!({}))])?).await?;
            ensure!(!super::plan::head_matches(pool, instance, snapshot).await);
            checks.clear();
            super::plan::snapshot_ages(pool, &datasets, 30, &mut checks).await?;
            ensure!(checks[0].status == svod_kernel::diagnostics::Status::Stale);
            let second = query_dataset_snapshot(pool, instance, &source, &query).await?.context("expected SQL plan")?;
            ensure!(second.snapshot == snapshot && second.next.is_none());
            ensure!(second.rows.into_iter().map(|r| r["key"].clone()).collect::<Vec<_>>() == [json!(5000),json!(4998),json!(4996)]);
            let source = DatasetSource { snapshot: Some(snapshot), ..source };
            let grouped = SnapshotQuery { algebra: json!({"groupBy":["attributes.even"],"aggregates":[
                {"op":"COUNT","as":"n"},{"op":"SUM","field":"attributes.n","as":"total"},
                {"op":"MAX","field":"attributes.n","as":"top"}],"orderBy":[{"field":"attributes.even"}]}), after:None, limit:5 };
            let page = query_dataset_snapshot(pool, instance, &source, &grouped).await?.context("expected SQL plan")?;
            ensure!(page.rows == [
                json!({"attributes":{"even":false},"n":2500,"total":6250000,"top":4999}),
                json!({"attributes":{"even":true},"n":2500,"total":6252500,"top":5000}),
            ]);
            Ok(())
        }).await
    }
}
