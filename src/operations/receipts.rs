use diesel::{
    QueryableByName, sql_query,
    sql_types::{Jsonb, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::RunQueryDsl;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use svod_kernel::{
    error::{ApiResult, AppError},
    migrations::Migration,
    storage::{PgPool, internal},
};
use uuid::Uuid;

pub(crate) const MIGRATION: Migration = Migration::new(
    "007_operations",
    "
CREATE TABLE plugin_operation_previews (
    token uuid PRIMARY KEY, digest text NOT NULL, expires_at timestamptz NOT NULL
);
CREATE INDEX plugin_operation_expiry ON plugin_operation_previews(expires_at);
CREATE TABLE plugin_operation_receipts (
    scope text PRIMARY KEY, digest text NOT NULL, delivery uuid NOT NULL DEFAULT gen_random_uuid(),
    queued boolean NOT NULL, claimed_at timestamptz, result jsonb
);",
);

pub(super) fn digest(value: &impl Serialize) -> ApiResult<String> {
    let mut hasher = Sha256::new();
    serde_json::to_writer(&mut hasher, value).map_err(internal)?;
    Ok(format!("{:x}", hasher.finalize()))
}

pub(super) async fn preview(pool: &PgPool, digest: &str) -> ApiResult<Uuid> {
    let token = Uuid::new_v4();
    let mut db = pool.get().await.map_err(internal)?;
    sql_query(
        "WITH expired AS (DELETE FROM plugin_operation_previews WHERE token IN
          (SELECT token FROM plugin_operation_previews WHERE expires_at <= now() LIMIT 128))
        INSERT INTO plugin_operation_previews VALUES ($1,$2,now()+interval '5 minutes')",
    )
    .bind::<SqlUuid, _>(token)
    .bind::<Text, _>(digest)
    .execute(&mut db)
    .await
    .map_err(internal)?;
    Ok(token)
}

pub(super) async fn reserve(
    pool: &PgPool,
    scope: &str,
    fingerprint: &str,
    confirmation: Option<Uuid>,
    require: bool,
    queued: bool,
) -> ApiResult<()> {
    let mut db = pool.get().await.map_err(internal)?;
    let inserted = sql_query(
        "INSERT INTO plugin_operation_receipts(scope,digest,queued)
        SELECT $1,$2,$5 WHERE NOT $3 OR EXISTS (
            SELECT FROM plugin_operation_previews WHERE token=$4 AND digest=$2 AND expires_at>now())
        ON CONFLICT (scope) DO NOTHING",
    )
    .bind::<Text, _>(scope)
    .bind::<Text, _>(fingerprint)
    .bind::<diesel::sql_types::Bool, _>(require)
    .bind::<Nullable<SqlUuid>, _>(confirmation)
    .bind::<diesel::sql_types::Bool, _>(queued)
    .execute(&mut db)
    .await
    .map_err(internal)?;
    if inserted == 0 {
        #[derive(QueryableByName)]
        struct Existing {
            #[diesel(sql_type=Text)]
            digest: String,
            #[diesel(sql_type=diesel::sql_types::Bool)]
            queued: bool,
        }
        let prior =
            sql_query("SELECT digest, queued FROM plugin_operation_receipts WHERE scope=$1")
                .bind::<Text, _>(scope)
                .get_results::<Existing>(&mut db)
                .await
                .map_err(internal)?;
        match prior.first() {
            Some(row) if row.digest == fingerprint && row.queued == queued => (),
            Some(_) => {
                return Err(AppError::Conflict(
                    "Idempotency key already used for a different operation".into(),
                ));
            }
            None => {
                return Err(AppError::Conflict(
                    "A matching, unexpired confirmation is required".into(),
                ));
            }
        }
    }
    Ok(())
}

pub(super) enum Claim {
    Dispatch(Uuid),
    Replay(Value),
}

pub(super) async fn claim(pool: &PgPool, scope: &str, fingerprint: &str) -> ApiResult<Claim> {
    #[derive(QueryableByName)]
    struct Id {
        #[diesel(sql_type=SqlUuid)]
        delivery: Uuid,
    }
    #[derive(QueryableByName)]
    struct Record {
        #[diesel(sql_type=Nullable<Jsonb>)]
        result: Option<Value>,
    }
    let mut db = pool.get().await.map_err(internal)?;
    let claimed = sql_query(
        "UPDATE plugin_operation_receipts SET claimed_at=now()
        WHERE scope=$1 AND digest=$2 AND claimed_at IS NULL RETURNING delivery",
    )
    .bind::<Text, _>(scope)
    .bind::<Text, _>(fingerprint)
    .get_results::<Id>(&mut db)
    .await
    .map_err(internal)?;
    if let Some(row) = claimed.first() {
        return Ok(Claim::Dispatch(row.delivery));
    }
    // A lost response after dispatch does not prove that the external mutation failed.
    let row =
        sql_query("SELECT result FROM plugin_operation_receipts WHERE scope=$1 AND digest=$2")
            .bind::<Text, _>(scope)
            .bind::<Text, _>(fingerprint)
            .get_result::<Record>(&mut db)
            .await
            .map_err(internal)?;
    row.result.map(Claim::Replay).ok_or_else(|| {
        AppError::Conflict(
            "Operation in progress or result unknown; reconcile before retrying".into(),
        )
    })
}

pub(super) async fn finish(pool: &PgPool, scope: &str, id: Uuid, result: &Value) -> ApiResult<()> {
    sql_query("UPDATE plugin_operation_receipts SET result=$3 WHERE scope=$1 AND delivery=$2")
        .bind::<Text, _>(scope)
        .bind::<SqlUuid, _>(id)
        .bind::<Jsonb, _>(result)
        .execute(&mut pool.get().await.map_err(internal)?)
        .await
        .map_err(internal)?;
    Ok(())
}

pub(super) async fn release(pool: &PgPool, scope: &str, id: Uuid) -> ApiResult<()> {
    sql_query("UPDATE plugin_operation_receipts SET claimed_at=NULL WHERE scope=$1 AND delivery=$2 AND result IS NULL")
        .bind::<Text,_>(scope).bind::<SqlUuid,_>(id)
        .execute(&mut pool.get().await.map_err(internal)?).await.map_err(internal)?;
    Ok(())
}
