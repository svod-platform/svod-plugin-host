use diesel::{
    OptionalExtension, QueryableByName, sql_query,
    sql_types::{BigInt, Jsonb, Nullable, Text, Uuid as SqlUuid},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl, pooled_connection::deadpool::Object};
use serde_json::Value;
use svod_kernel::{
    AppState,
    error::{ApiResult, AppError},
    events::{EventTarget, Publication},
    storage::internal,
};
use uuid::Uuid;

use super::{Automation, AutomationInput};
use crate::Registry;

#[derive(QueryableByName)]
struct Stored {
    #[diesel(sql_type = Text)]
    owner: String,
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
    #[diesel(sql_type = SqlUuid)]
    generation: Uuid,
    #[diesel(sql_type = Jsonb)]
    input: Value,
    #[diesel(sql_type = SqlUuid)]
    revision: Uuid,
    #[diesel(sql_type = Nullable<SqlUuid>)]
    source_instance: Option<Uuid>,
    #[diesel(sql_type = SqlUuid)]
    run_slot: Uuid,
    #[diesel(sql_type = Nullable<SqlUuid>)]
    last_job_id: Option<Uuid>,
    #[diesel(sql_type = Nullable<SqlUuid>)]
    last_run_id: Option<Uuid>,
}

pub(super) struct Row {
    pub owner: String,
    pub generation: Uuid,
    pub source_instance: Option<Uuid>,
    pub run_slot: Uuid,
    pub automation: Automation,
}

impl Stored {
    fn decode(self) -> ApiResult<Row> {
        Ok(Row {
            owner: self.owner,
            generation: self.generation,
            source_instance: self.source_instance,
            run_slot: self.run_slot,
            automation: Automation {
                id: self.id,
                input: serde_json::from_value(self.input).map_err(internal)?,
                revision: self.revision,
                last_job_id: self.last_job_id,
                last_run_id: self.last_run_id,
            },
        })
    }
}

async fn db(state: &AppState) -> ApiResult<Object<AsyncPgConnection>> {
    state
        .require::<Registry>()
        .pool
        .get()
        .await
        .map_err(internal)
}

pub(super) async fn list(
    state: &AppState,
    owner: &str,
    after: Option<Uuid>,
) -> ApiResult<Vec<Automation>> {
    sql_query("SELECT * FROM plugin_host_automations WHERE owner = $1 AND ($2 IS NULL OR id > $2) ORDER BY id LIMIT 100")
        .bind::<Text, _>(owner)
        .bind::<Nullable<SqlUuid>, _>(after)
        .load::<Stored>(&mut *db(state).await?)
        .await.map_err(internal)?
        .into_iter().map(|row| row.decode().map(|row| row.automation)).collect()
}

pub(super) async fn read(state: &AppState, owner: &str, id: Uuid) -> ApiResult<Automation> {
    Ok(by_owner(&mut *db(state).await?, owner, id)
        .await?
        .automation)
}

async fn by_owner(db: &mut AsyncPgConnection, owner: &str, id: Uuid) -> ApiResult<Row> {
    sql_query("SELECT * FROM plugin_host_automations WHERE owner = $1 AND id = $2")
        .bind::<Text, _>(owner)
        .bind::<SqlUuid, _>(id)
        .get_result::<Stored>(db)
        .await
        .optional()
        .map_err(internal)?
        .ok_or(AppError::NotFound)?
        .decode()
}

pub(super) async fn put(
    state: &AppState,
    owner: &str,
    id: Uuid,
    input: AutomationInput,
    revision: Uuid,
    source_instance: Option<Uuid>,
) -> ApiResult<Automation> {
    let mut db = db(state).await?;
    let row = sql_query(
        "INSERT INTO plugin_host_automations AS a (owner, id, input, revision, source_instance, next_at)
         VALUES ($1, $2, $3, $4, $5, now() + $6 * interval '1 second')
         ON CONFLICT (owner, id) DO UPDATE
         SET input = excluded.input, revision = excluded.revision, source_instance = excluded.source_instance,
             next_at = excluded.next_at, generation = excluded.generation, run_slot = excluded.run_slot,
             last_job_id = NULL, last_run_id = NULL
         WHERE ROW(a.input, a.revision, a.source_instance) IS DISTINCT FROM
               ROW(excluded.input, excluded.revision, excluded.source_instance)
         RETURNING *",
    )
    .bind::<Text, _>(owner)
    .bind::<SqlUuid, _>(id)
    .bind::<Jsonb, _>(serde_json::to_value(&input).map_err(internal)?)
    .bind::<SqlUuid, _>(revision)
    .bind::<Nullable<SqlUuid>, _>(source_instance)
    .bind::<Nullable<BigInt>, _>(input.trigger.interval())
    .get_result::<Stored>(&mut *db)
    .await.optional().map_err(internal)?;
    if let Some(row) = row {
        return Ok(row.decode()?.automation);
    }
    let row = by_owner(&mut db, owner, id).await?;
    if row.automation.input != input
        || row.automation.revision != revision
        || row.source_instance != source_instance
    {
        return Err(AppError::Conflict("Automation changed".into()));
    }
    Ok(row.automation)
}

pub(super) async fn delete(state: &AppState, owner: &str, id: Uuid) -> ApiResult<()> {
    sql_query("DELETE FROM plugin_host_automations WHERE owner = $1 AND id = $2")
        .bind::<Text, _>(owner)
        .bind::<SqlUuid, _>(id)
        .execute(&mut *db(state).await?)
        .await
        .map_err(internal)?;
    Ok(())
}

pub(super) async fn generation(state: &AppState, generation: Uuid) -> ApiResult<Option<Row>> {
    sql_query("SELECT * FROM plugin_host_automations WHERE generation = $1")
        .bind::<SqlUuid, _>(generation)
        .get_result::<Stored>(&mut *db(state).await?)
        .await
        .optional()
        .map_err(internal)?
        .map(Stored::decode)
        .transpose()
}

pub(super) async fn targets(state: &AppState, event: &Publication) -> ApiResult<Vec<EventTarget>> {
    #[derive(QueryableByName)]
    struct Target {
        #[diesel(sql_type = SqlUuid)]
        id: Uuid,
        #[diesel(sql_type = SqlUuid)]
        generation: Uuid,
    }
    let rows = sql_query(
        "SELECT id, generation FROM plugin_host_automations
         WHERE next_at IS NULL AND input->'trigger'->>'source' = $1
           AND input->'trigger'->>'topic' = $2 AND input->'trigger'->>'version' = $3
           AND source_instance IS NOT DISTINCT FROM $4",
    )
    .bind::<Text, _>(&event.source)
    .bind::<Text, _>(&event.topic)
    .bind::<Text, _>(event.version.to_string())
    .bind::<Nullable<SqlUuid>, _>(event.instance)
    .load::<Target>(&mut *db(state).await?)
    .await
    .map_err(internal)?;
    Ok(rows
        .into_iter()
        .map(|row| EventTarget {
            id: row.id.to_string(),
            instance: Some(row.generation),
            handler: "workflow".into(),
        })
        .collect())
}

pub(super) async fn due(state: &AppState) -> ApiResult<Vec<Row>> {
    sql_query("SELECT * FROM plugin_host_automations WHERE next_at <= now() ORDER BY next_at, generation LIMIT 32")
        .load::<Stored>(&mut *db(state).await?)
        .await.map_err(internal)?.into_iter().map(Stored::decode).collect()
}

pub(super) async fn record_event(
    state: &AppState,
    generation: Uuid,
    job: Uuid,
    run: Uuid,
) -> ApiResult<()> {
    sql_query("UPDATE plugin_host_automations SET last_job_id = $2, last_run_id = $3 WHERE generation = $1")
        .bind::<SqlUuid, _>(generation)
        .bind::<SqlUuid, _>(job)
        .bind::<SqlUuid, _>(run)
        .execute(&mut *db(state).await?).await.map_err(internal)?;
    Ok(())
}

pub(super) async fn advance(
    state: &AppState,
    row: &Row,
    interval: i64,
    run: Option<(Uuid, Uuid)>,
) -> ApiResult<()> {
    // Rotate the slot only after enqueue; a retry after a crash reuses the tracked-job key.
    let (job, run) = run.unzip();
    sql_query(
        "UPDATE plugin_host_automations
         SET next_at = now() + $3 * interval '1 second', run_slot = gen_random_uuid(),
             last_job_id = COALESCE($4, last_job_id), last_run_id = COALESCE($5, last_run_id)
         WHERE generation = $1 AND run_slot = $2",
    )
    .bind::<SqlUuid, _>(row.generation)
    .bind::<SqlUuid, _>(row.run_slot)
    .bind::<BigInt, _>(interval)
    .bind::<Nullable<SqlUuid>, _>(job)
    .bind::<Nullable<SqlUuid>, _>(run)
    .execute(&mut *db(state).await?)
    .await
    .map_err(internal)?;
    Ok(())
}

pub(super) async fn defer(state: &AppState, row: &Row, delay: i64) -> ApiResult<()> {
    sql_query("UPDATE plugin_host_automations SET next_at = now() + $3 * interval '1 second' WHERE generation = $1 AND run_slot = $2")
        .bind::<SqlUuid, _>(row.generation)
        .bind::<SqlUuid, _>(row.run_slot)
        .bind::<BigInt, _>(delay)
        .execute(&mut *db(state).await?).await.map_err(internal)?;
    Ok(())
}
