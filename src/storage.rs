use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use diesel::{
    QueryableByName, sql_query,
    sql_types::{BigInt, Binary, Integer, Text},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use svod_kernel::storage::PgPool;
use svod_plugin_protocol::v2::{StoreRecord, StoreRequest, StoreResponse, store_request::Action};
use tonic::Status;
use uuid::Uuid;

const MAX_COLLECTION_BYTES: usize = 48;
const MAX_KEY_BYTES: usize = 256;
const MAX_VALUE_BYTES: usize = 32 * 1024;
const DEFAULT_PAGE_SIZE: u32 = 50;
const MAX_PAGE_SIZE: u32 = 100;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoragePlan {
    migrations: Vec<Migration>,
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
                !migration.create.is_empty() || !migration.rename.is_empty(),
                "storage migration {} has no operations",
                migration.version
            );
            for name in &migration.create {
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

    fn collection_table<'a>(&'a self, mut name: &'a str) -> Option<&'a str> {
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
                return Some(created);
            }
        }
        None
    }

    /// The caller includes this in the activation transaction.
    pub(crate) async fn migrate(&self, db: &mut AsyncPgConnection, instance: Uuid) -> Result<()> {
        self.validate()?;
        let schema = schema_name(instance);
        sql_query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
            .bind::<Text, _>(&schema)
            .execute(db)
            .await?;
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
            sql_query(format!(
                "INSERT INTO {schema}._migrations (version, digest) VALUES ($1, $2)"
            ))
            .bind::<Integer, _>(version)
            .bind::<Binary, _>(&digest[..])
            .execute(db)
            .await?;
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
        if !valid_collection(&request.collection) {
            return Err(Status::invalid_argument("invalid storage collection"));
        }
        let collection = self
            .collection_table(&request.collection)
            .ok_or_else(|| Status::not_found("storage collection is not declared"))?;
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
                        bytes <= svod_plugin_protocol::MAX_MESSAGE_BYTES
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

    async fn apply(pool: &PgPool, plan: &StoragePlan, instance: Uuid) -> Result<()> {
        let mut db = pool.get().await?;
        db.transaction(async |db| plan.migrate(db, instance).await)
            .await
    }

    async fn with_db(test: impl AsyncFnOnce(&PgPool, Uuid, Uuid) -> Result<()>) -> Result<()> {
        let url = std::env::var("SVOD_TEST_DATABASE_URL")
            .or_else(|_| std::env::var("ASOC_TEST_DATABASE_URL"))?;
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
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL or ASOC_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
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
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL or ASOC_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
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
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL or ASOC_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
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
    #[ignore = "requires PostgreSQL (SVOD_TEST_DATABASE_URL or ASOC_TEST_DATABASE_URL) and CREATE SCHEMA permission"]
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
}
