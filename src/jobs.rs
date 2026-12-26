use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svod_kernel::{
    AppState,
    cache::{Limits, Quotas},
    directory::Directory,
    domain::access::{AuthUser, Role},
    error::{ApiResult, AppError},
    jobs::{
        JobOutcome, JobPolicy, Submission, TrackedHandler, TrackedJobs, TrackedRun, TrackedStatus,
    },
    session::CurrentUser,
    storage::internal,
};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::{
    Connection, Query, Registry, Scalar,
    api::{admin, signed_in},
    manifest::identifier,
};

const KIND: &str = "plugin-host.query.v1";
const IMPORT_KIND: &str = "plugin-host.import.v1";
const EXPORT_KIND: &str = "plugin-host.export.v1";
const MAX_INPUTS: usize = 256;
const MAX_PAGES: u64 = 100_000;

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct IngestTarget {
    connection: String,
    context: Value,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct QueryJob {
    connection: String,
    name: String,
    variant: String,
    version: u32,
    /// One object per input. The output preserves input order, including empty groups.
    #[schema(min_items = 1, max_items = 256, value_type = Vec<std::collections::BTreeMap<String, Value>>)]
    arguments: Vec<Value>,
    /// Follow the provider's optional string cursor until `next` is explicitly null.
    #[serde(default)]
    paginate: bool,
    #[serde(default)]
    background: bool,
    sink: Option<IngestTarget>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct JobReceipt {
    pub id: Uuid,
}

#[derive(Serialize, Deserialize)]
struct Work {
    query: QueryJob,
    revision: Uuid,
    sink_revision: Option<Uuid>,
    offset: usize,
    rows: u64,
}

struct Target {
    conn: Arc<Connection>,
    index: usize,
    sink: Option<Arc<Connection>>,
}

impl Target {
    fn revisions(&self) -> (Uuid, Option<Uuid>) {
        (
            self.conn.launch_id,
            self.sink.as_ref().map(|conn| conn.launch_id),
        )
    }
}

fn invalid(message: &str) -> AppError {
    AppError::BadRequest(message.into())
}

impl QueryJob {
    async fn resolve(
        &self,
        state: &AppState,
        user: &AuthUser,
        snapshot: &crate::Snapshot,
    ) -> ApiResult<Target> {
        signed_in(user)?;
        let conn = snapshot
            .connections
            .get(&self.connection)
            .ok_or(AppError::NotFound)?;
        let index = conn
            .queries
            .iter()
            .position(|q| {
                q.publish
                    && q.name == self.name
                    && q.variant == self.variant
                    && q.version == self.version
            })
            .ok_or(AppError::NotFound)?;
        conn.authorize_query(state, user, &conn.queries[index])
            .await?;
        let sink = if let Some(target) = &self.sink {
            let dest = snapshot
                .connections
                .get(&target.connection)
                .ok_or(AppError::NotFound)?;
            let name = dest
                .ingest_command
                .as_deref()
                .ok_or_else(|| invalid("Connection does not accept pages"))?;
            crate::api::authorize_command(state, user, dest, name).await?;
            Some(dest.clone())
        } else {
            None
        };
        Ok(Target {
            conn: conn.clone(),
            index,
            sink,
        })
    }

    fn validate(&self, contract: &Query) -> ApiResult<()> {
        if !(1..=MAX_INPUTS).contains(&self.arguments.len()) {
            return Err(invalid("Requires 1 to 256 argument sets"));
        }
        for input in &self.arguments {
            contract.validate_args(input)?;
        }
        if self.paginate
            && (self.arguments.len() != 1
                || self.arguments[0].get("cursor").is_some()
                || !matches!(contract.inputs.get("cursor"), Some(Scalar::Optional(inner)) if **inner == Scalar::String)
                || !matches!(contract.fields.get("items"), Some(Scalar::List(_)))
                || !matches!(contract.fields.get("next"), Some(Scalar::Nullable(inner)) if **inner == Scalar::String))
        {
            return Err(invalid(
                "Paginated request requires one initial set without cursor, input cursor?, and response items, next",
            ));
        }
        Ok(())
    }
}

impl Work {
    async fn target(&self, state: &AppState, user: &AuthUser) -> ApiResult<Target> {
        let registry = state.require::<Registry>();
        let mut snapshot = registry.snapshot();
        if snapshot
            .connections
            .get(&self.query.connection)
            .map(|conn| conn.launch_id)
            != Some(self.revision)
            || self
                .query
                .sink
                .as_ref()
                .and_then(|sink| snapshot.connections.get(&sink.connection))
                .map(|conn| conn.launch_id)
                != self.sink_revision
        {
            registry.refresh().await.map_err(internal)?;
            snapshot = registry.snapshot();
        }
        let target = self.query.resolve(state, user, &snapshot).await?;
        let (source, sink) = target.revisions();
        if source != self.revision || sink != self.sink_revision {
            return Err(AppError::Conflict("Job revision changed".into()));
        }
        registry.ensure_current(&target.conn).await?;
        if let Some(sink) = &target.sink {
            registry.ensure_current(sink).await?;
        }
        Ok(target)
    }

    async fn step(
        mut self,
        state: &AppState,
        user: &AuthUser,
        id: Uuid,
        progress: u64,
    ) -> ApiResult<JobOutcome> {
        let target = self.target(state, user).await?;
        let contract = &target.conn.queries[target.index];
        if self.offset == self.query.arguments.len() {
            return Ok(JobOutcome::Complete(
                json!({"pages":progress,"rows":self.rows}),
            ));
        }
        if progress >= MAX_PAGES {
            return Err(invalid("Page limit exhausted"));
        }
        let size = if target.conn.supports_query_batch() && self.query.sink.is_none() {
            Connection::MAX_BATCH_SIZE
        } else {
            1
        };
        let end = (self.offset + size).min(self.query.arguments.len());
        let args = &self.query.arguments[self.offset..end];
        let mut groups = if args.len() > 1 {
            target
                .conn
                .call_batch(state, user, contract, args)
                .await?
                .into_iter()
                .collect::<ApiResult<Vec<_>>>()?
        } else {
            vec![
                target
                    .conn
                    .call_with_budget(state, user, contract, &args[0], None)
                    .await?,
            ]
        };
        self.offset = end;
        if self.query.paginate {
            let input = &mut self.query.arguments[0];
            let (items, next) = unpack(
                groups.pop().ok_or_else(|| invalid("No query result"))?,
                input.get("cursor"),
            )?;
            if let Some(next) = next {
                input["cursor"] = next;
                self.offset = 0;
            }
            groups.push(items);
        }
        let last = self.offset == self.query.arguments.len();
        self.rows += groups.iter().map(|rows| rows.len() as u64).sum::<u64>();
        if let (Some(sink), Some(config)) = (target.sink, &self.query.sink) {
            let status = state
                .require::<dyn TrackedJobs>()
                .tracked(id, user.uid())
                .await?;
            if status.state != "running" || status.progress != progress {
                return Err(AppError::Conflict(
                    "Page is no longer assigned to the executor".into(),
                ));
            }
            let command = sink.ingest_command.as_deref().ok_or(AppError::NotFound)?;
            crate::api::authorize_command(state, user, &sink, command).await?;
            let page = json!({
                "context":config.context,"job":id,"page":progress,"last":last,
                "source":{"connection":target.conn.id,"name":contract.name,"variant":contract.variant,"version":contract.version},
                "rows":groups.iter().flatten().collect::<Vec<_>>()
            });
            crate::api::run_command(state, user, &sink, command, &page).await?;
        }
        let rows = Value::Array(groups.into_iter().map(Value::Array).collect());
        Ok(JobOutcome::Page {
            payload: serde_json::to_vec(&self).map_err(internal)?,
            progress: progress + 1,
            rows,
        })
    }
}

fn unpack(
    mut rows: Vec<Value>,
    previous: Option<&Value>,
) -> ApiResult<(Vec<Value>, Option<Value>)> {
    let bad = || invalid("Expected a page with items and a new non-empty next or null");
    if rows.len() != 1 {
        return Err(bad());
    }
    let mut page = rows.pop().ok_or_else(bad)?;
    let next = match page.get("next").ok_or_else(bad)? {
        Value::Null => None,
        value @ Value::String(token)
            if !token.is_empty() && token.len() <= 8192 && Some(value) != previous =>
        {
            Some(value.clone())
        }
        _ => return Err(bad()),
    };
    let Value::Array(items) = page.get_mut("items").ok_or_else(bad)?.take() else {
        return Err(bad());
    };
    Ok((items, next))
}

async fn run(state: &AppState, job: TrackedRun) -> ApiResult<JobOutcome> {
    let actor = state
        .require::<dyn Directory>()
        .entry_by_uid(&job.owner)
        .await
        .filter(|entry| entry.uid == job.owner)
        .ok_or(AppError::Forbidden)?;
    let user = AuthUser {
        uid: actor.uid,
        sub: actor.username,
        name: actor.name,
        role: Role::new(actor.role),
        model: state.get(),
    };
    let work: Work = serde_json::from_slice(&job.payload).map_err(internal)?;
    work.step(state, &user, job.id, job.progress).await
}

pub(crate) fn wire(state: &AppState) {
    let queue = state.require::<dyn TrackedJobs>();
    let weak = Arc::downgrade(state);
    let handler: TrackedHandler = Arc::new(move |job| {
        let weak = weak.clone();
        Box::pin(async move {
            let Some(state) = weak.upgrade() else {
                return JobOutcome::Defer(1);
            };
            let backoff = 1u32 << job.attempts.clamp(0, 6);
            match run(&state, job).await {
                Ok(result) => result,
                Err(AppError::RateLimited(delay)) => JobOutcome::Defer(delay),
                Err(AppError::UpstreamRateLimited(delay)) => JobOutcome::Retry {
                    delay_secs: delay.max(backoff),
                    error: "upstream 429".into(),
                },
                Err(
                    AppError::NotConfigured(_) | AppError::Internal(_) | AppError::BadGateway(_),
                ) => JobOutcome::Retry {
                    delay_secs: backoff,
                    error: "integration unavailable".into(),
                },
                Err(error) => JobOutcome::Fail(error.to_string()),
            }
        })
    });
    for kind in [KIND, IMPORT_KIND, EXPORT_KIND] {
        queue.register_tracked(kind, handler.clone());
    }
}

fn policy(limits: &Limits) -> JobPolicy {
    JobPolicy {
        capacity: limits.queue,
        max_attempts: limits.attempts,
        timeout_secs: limits.job_timeout_secs,
    }
}

async fn enqueue(
    state: &AppState,
    user: &AuthUser,
    query: QueryJob,
    expected: Option<&str>,
) -> ApiResult<JobReceipt> {
    let registry = state.require::<Registry>();
    let snapshot = registry.snapshot();
    let target = query.resolve(state, user, &snapshot).await?;
    query.validate(&target.conn.queries[target.index])?;
    let (revision, sink_revision) = target.revisions();
    if expected.is_some_and(|token| token != target.conn.contract_revision(snapshot.revision)) {
        return Err(AppError::Conflict("Query revision changed".into()));
    }
    registry.ensure_current(&target.conn).await?;
    if let Some(sink) = &target.sink {
        registry.ensure_current(sink).await?;
    }
    let limits = state
        .require::<dyn Quotas>()
        .limits(&query.connection)
        .await?;
    let kind = if query.sink.is_some() {
        IMPORT_KIND
    } else if query.paginate {
        EXPORT_KIND
    } else {
        KIND
    };
    let interactive = kind == KIND && !query.background && query.arguments.len() == 1;
    let work = Work {
        query,
        revision,
        sink_revision,
        offset: 0,
        rows: 0,
    };
    let payload = serde_json::to_vec(&work).map_err(internal)?;
    if payload.len() > svod_plugin_protocol::MAX_MESSAGE_BYTES - 8192 {
        return Err(invalid("Request too large"));
    }
    let id = state
        .require::<dyn TrackedJobs>()
        .submit(Submission {
            kind,
            owner: user.uid.clone(),
            connection: work.query.connection,
            interactive,
            payload,
            policy: policy(&limits),
        })
        .await?;
    Ok(JobReceipt { id })
}

pub(super) async fn defer_query(
    state: &AppState,
    user: &AuthUser,
    conn: &Connection,
    query: &Query,
    args: Value,
    revision: u64,
) -> ApiResult<JobReceipt> {
    let request = QueryJob {
        connection: conn.id.clone(),
        name: query.name.clone(),
        variant: query.variant.clone(),
        version: query.version,
        arguments: vec![args],
        paginate: false,
        background: false,
        sink: None,
    };
    enqueue(
        state,
        user,
        request,
        Some(&conn.contract_revision(revision)),
    )
    .await
}

impl Connection {
    pub async fn submit_query(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: Value,
        revision: u64,
    ) -> ApiResult<Uuid> {
        Ok(defer_query(state, user, self, query, args, revision)
            .await?
            .id)
    }

    pub async fn cancel_query(&self, state: &AppState, user: &AuthUser, id: Uuid) -> ApiResult<()> {
        let work = authorize_read(state, user, id).await?;
        if work.query.connection != self.id
            || work.revision != self.launch_id
            || work.query.sink.is_some()
        {
            return Err(AppError::Forbidden);
        }
        state
            .require::<dyn TrackedJobs>()
            .cancel_tracked(id, user.uid())
            .await?;
        Ok(())
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/plugin-host/jobs", post(submit_query_job))
        .route("/plugin-host/jobs/{id}", get(query_job))
        .route("/plugin-host/jobs/{id}/pages/{page}", get(query_job_page))
        .route("/plugin-host/jobs/{id}/cancel", post(cancel_query_job))
        .route("/plugin-host/jobs/{id}/retry", post(retry_query_job))
        .route(
            "/plugin-host/limits/{connection}",
            get(get_query_limits).put(set_query_limits),
        )
}

#[derive(OpenApi)]
#[openapi(
    paths(
        submit_query_job,
        query_job,
        query_job_page,
        cancel_query_job,
        retry_query_job,
        get_query_limits,
        set_query_limits
    ),
    components(schemas(JobReceipt, QueryJob, IngestTarget, TrackedStatus, Limits))
)]
pub(super) struct Doc;

#[utoipa::path(post,path="/api/v1/plugin-host/jobs",tag="PluginHost",request_body=QueryJob,
    responses((status=202,body=JobReceipt),(status=400),(status=401),(status=403),(status=404),(status=409),
    (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),(status=500),(status=503)))]
async fn submit_query_job(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Json(query): Json<QueryJob>,
) -> ApiResult<(StatusCode, Json<JobReceipt>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(enqueue(&state, &user, query, None).await?),
    ))
}

async fn authorize_read(state: &AppState, user: &AuthUser, id: Uuid) -> ApiResult<Work> {
    signed_in(user)?;
    let payload = state
        .require::<dyn TrackedJobs>()
        .tracked_input(id, user.uid())
        .await?;
    let work: Work = serde_json::from_slice(&payload).map_err(internal)?;
    work.target(state, user).await?;
    Ok(work)
}

#[utoipa::path(get,path="/api/v1/plugin-host/jobs/{id}",tag="PluginHost",params(("id"=Uuid,Path)),responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=500)))]
async fn query_job(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    authorize_read(&state, &user, id).await?;
    state
        .require::<dyn TrackedJobs>()
        .tracked(id, user.uid())
        .await
        .map(Json)
}

#[utoipa::path(get,path="/api/v1/plugin-host/jobs/{id}/pages/{page}",tag="PluginHost",params(("id"=Uuid,Path),("page"=u64,Path)),responses((status=200,body=Vec<Vec<Object>>,content_type="application/json"),(status=401),(status=403),(status=404),(status=409),(status=500)))]
async fn query_job_page(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, page)): Path<(Uuid, u64)>,
) -> ApiResult<Json<Value>> {
    authorize_read(&state, &user, id).await?;
    state
        .require::<dyn TrackedJobs>()
        .page(id, user.uid(), page)
        .await
        .map(Json)
}

#[utoipa::path(post,path="/api/v1/plugin-host/jobs/{id}/cancel",tag="PluginHost",params(("id"=Uuid,Path)),responses((status=200,body=TrackedStatus),(status=401),(status=404),(status=409),(status=500)))]
async fn cancel_query_job(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    authorize_read(&state, &user, id).await?;
    state
        .require::<dyn TrackedJobs>()
        .cancel_tracked(id, user.uid())
        .await
        .map(Json)
}

#[utoipa::path(post,path="/api/v1/plugin-host/jobs/{id}/retry",tag="PluginHost",params(("id"=Uuid,Path)),responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=409),(status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),(status=500),(status=503)))]
async fn retry_query_job(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    let work = authorize_read(&state, &user, id).await?;
    let limits = state
        .require::<dyn Quotas>()
        .limits(&work.query.connection)
        .await?;
    state
        .require::<dyn TrackedJobs>()
        .retry_tracked(id, user.uid(), policy(&limits))
        .await
        .map(Json)
}

fn check_scope(user: &AuthUser, connection: &str) -> ApiResult<()> {
    admin(user)?;
    if connection != "*" && !identifier(connection) {
        return Err(invalid("Invalid connection key"));
    }
    Ok(())
}

#[utoipa::path(get,path="/api/v1/plugin-host/limits/{connection}",tag="PluginHost",params(("connection"=String,Path)),responses((status=200,body=Limits),(status=400),(status=401),(status=403),(status=503)))]
async fn get_query_limits(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(connection): Path<String>,
) -> ApiResult<Json<Limits>> {
    check_scope(&user, &connection)?;
    state
        .require::<dyn Quotas>()
        .limits(&connection)
        .await
        .map(Json)
}

#[utoipa::path(put,path="/api/v1/plugin-host/limits/{connection}",tag="PluginHost",params(("connection"=String,Path)),request_body=Limits,responses((status=204),(status=400),(status=401),(status=403),(status=503)))]
async fn set_query_limits(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(connection): Path<String>,
    Json(limits): Json<Limits>,
) -> ApiResult<StatusCode> {
    check_scope(&user, &connection)?;
    limits.validate()?;
    state
        .require::<dyn Quotas>()
        .set_limits(&connection, &limits)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_page_is_not_completion_and_missing_or_repeated_cursors_are_errors() -> ApiResult<()> {
        let (items, next) = unpack(vec![json!({"items":[],"next":"abc"})], None)?;
        assert!(items.is_empty());
        assert_eq!(next, Some(json!("abc")));
        for bad in [
            json!({"items":[]}),
            json!({"items":[],"next":"abc"}),
            json!({"items":[],"next":""}),
            json!({"next":null}),
        ] {
            assert!(unpack(vec![bad], next.as_ref()).is_err());
        }
        assert_eq!(
            unpack(vec![json!({"items":[{"n":1}],"next":null})], next.as_ref())?,
            (vec![json!({"n":1})], None)
        );
        Ok(())
    }
}
