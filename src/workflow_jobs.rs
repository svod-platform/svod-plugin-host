use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use svod_kernel::{
    AppState,
    cache::Quotas,
    directory::Directory,
    domain::access::{AuthUser, Role},
    error::{ApiResult, AppError},
    jobs::{JobOutcome, JobPolicy, Submission, TrackedJobs, TrackedRun, TrackedStatus},
    session::CurrentUser,
    storage::internal,
};
use svod_plugin_protocol::{
    JsonWrite,
    v3::{StoreRequest, store_request::Action},
};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::{
    Connection, Registry,
    api::{authorize_command, run_command_with_depth, signed_in},
    automation,
    jobs::JobReceipt,
};

const KIND: &str = "plugin-host.workflow.v1";

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct WorkflowJob {
    connection: String,
    name: String,
    version: u32,
    run: Uuid,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Work {
    workflow: WorkflowJob,
    revision: Uuid,
    access: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automation: Option<Uuid>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fence {
    id: Uuid,
    run: Uuid,
    name: String,
    version: u32,
    progress: u64,
    attempts: i32,
    epoch: Option<Uuid>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlState {
    Active,
    Paused,
    Cancelled,
}

#[derive(Deserialize, Serialize)]
struct Control {
    state: ControlState,
    epoch: Option<Uuid>,
}

impl Default for Control {
    fn default() -> Self {
        Self {
            state: ControlState::Active,
            epoch: None,
        }
    }
}

fn supports_jobs(conn: &Connection) -> bool {
    conn.services.workflow
        && conn.services.storage.is_some()
        && conn
            .queries
            .iter()
            .any(|q| q.name == "outputs" && q.variant == "by_chunk" && q.version == 1)
}

fn control_key(user: &AuthUser, id: Uuid) -> String {
    format!("{:x}:{id}", Sha256::digest(user.uid()))
}

async fn store(
    state: &AppState,
    conn: &Connection,
    request: StoreRequest,
) -> ApiResult<svod_plugin_protocol::v3::StoreResponse> {
    let registry = state.require::<Registry>();
    let storage = conn.services.storage.as_ref().ok_or(AppError::NotFound)?;
    storage
        .execute(&registry.pool, conn.instance, request)
        .await
        .map_err(|error| crate::bridge::rpc_error(error.into()))
}

async fn current_control(
    state: &AppState,
    user: &AuthUser,
    conn: &Connection,
    id: Uuid,
) -> ApiResult<(Control, Option<Value>)> {
    let response = store(
        state,
        conn,
        StoreRequest {
            action: Action::ReadJson as i32,
            collection: "workflow".into(),
            bucket: "controls".into(),
            key: control_key(user, id),
            ..Default::default()
        },
    )
    .await?;
    let raw = response
        .records
        .first()
        .map(|record| serde_json::from_slice::<Value>(&record.value_json).map_err(internal))
        .transpose()?;
    let value = raw
        .clone()
        .map(serde_json::from_value)
        .transpose()
        .map_err(internal)?
        .unwrap_or_default();
    Ok((value, raw))
}

async fn set_control(
    state: &AppState,
    user: &AuthUser,
    conn: &Connection,
    id: Uuid,
    prior: Option<Value>,
    next: ControlState,
) -> ApiResult<()> {
    let key = control_key(user, id);
    let actions = [
        JsonWrite::Check {
            collection: "workflow".into(),
            bucket: "controls".into(),
            key: key.clone(),
            expected: prior,
        },
        JsonWrite::Put {
            collection: "workflow".into(),
            bucket: "controls".into(),
            key,
            value: json!(Control {
                state: next,
                epoch: Some(Uuid::new_v4())
            }),
            index: json!({}),
        },
    ];
    store(
        state,
        conn,
        StoreRequest {
            action: Action::WriteJson as i32,
            value_json: serde_json::to_vec(&actions).map_err(internal)?,
            ..Default::default()
        },
    )
    .await?;
    Ok(())
}

impl Work {
    async fn target(&self, state: &AppState, user: &AuthUser) -> ApiResult<Arc<Connection>> {
        let registry = state.require::<Registry>();
        let mut snapshot = registry.snapshot();
        if snapshot
            .connections
            .get(&self.workflow.connection)
            .map(|conn| conn.launch_id)
            != Some(self.revision)
        {
            registry.refresh().await.map_err(internal)?;
            snapshot = registry.snapshot();
        }
        let conn = snapshot
            .connections
            .get(&self.workflow.connection)
            .filter(|conn| conn.launch_id == self.revision && supports_jobs(conn))
            .ok_or(AppError::NotFound)?;
        authorize_command(state, user, conn, "run").await?;
        let access = match registry.access_key(state, user, &snapshot).await {
            Err(AppError::Conflict(_)) => {
                registry.refresh().await.map_err(internal)?;
                registry
                    .access_key(state, user, &registry.snapshot())
                    .await?
            }
            result => result?,
        };
        if self.access != access {
            return Err(AppError::Forbidden);
        }
        registry.ensure_current(conn).await?;
        Ok(conn.clone())
    }
}

impl Fence {
    fn matches(&self, status: &TrackedStatus, owner: &str, connection: &str) -> bool {
        status.id == self.id
            && status.owner == owner
            && status.connection == connection
            && status.state == "running"
            && status.progress == self.progress
            && status.attempts == self.attempts
    }

    pub(super) async fn authorize(
        &self,
        state: &AppState,
        user: &AuthUser,
        connection: &Connection,
        access: &str,
    ) -> ApiResult<()> {
        let queue = state.require::<dyn TrackedJobs>();
        let status = queue.tracked(self.id, user.uid()).await?;
        if !self.matches(&status, user.uid(), &connection.id) {
            return Err(AppError::Forbidden);
        }
        let work: Work = serde_json::from_slice(&queue.tracked_input(self.id, user.uid()).await?)
            .map_err(|_| AppError::Forbidden)?;
        if work.workflow.run != self.run
            || work.workflow.name != self.name
            || work.workflow.version != self.version
            || work.workflow.connection != connection.id
            || work.revision != connection.launch_id
            || work.access != access
        {
            return Err(AppError::Forbidden);
        }
        if let Some(generation) = work.automation {
            let actor = directory_owner(state, user.uid()).await?;
            automation::authorize_continuation(state, &actor, generation).await?;
            work.target(state, &actor).await?;
        }
        let (control, _) = current_control(state, user, connection, self.id).await?;
        if control.state != ControlState::Active || control.epoch != self.epoch {
            return Err(AppError::Forbidden);
        }
        Ok(())
    }
}

pub(super) async fn directory_owner(state: &AppState, owner: &str) -> ApiResult<AuthUser> {
    let actor = state
        .require::<dyn Directory>()
        .entry_by_uid(owner)
        .await
        .filter(|actor| actor.uid == owner)
        .ok_or(AppError::Forbidden)?;
    Ok(AuthUser {
        uid: actor.uid,
        sub: actor.username,
        name: actor.name,
        role: Role::new(actor.role),
        model: state.get(),
    })
}

async fn advance(state: &AppState, job: TrackedRun) -> ApiResult<JobOutcome> {
    let user = directory_owner(state, &job.owner).await?;
    let work: Work = serde_json::from_slice(&job.payload).map_err(internal)?;
    if let Some(generation) = work.automation {
        automation::authorize_continuation(state, &user, generation).await?;
    }
    let conn = work.target(state, &user).await?;
    let (control, _) = current_control(state, &user, &conn, job.id).await?;
    match control.state {
        ControlState::Active => (),
        ControlState::Paused => return Ok(JobOutcome::Defer(3)),
        ControlState::Cancelled => {
            return Ok(JobOutcome::Fail("Workflow job was cancelled".into()));
        }
    }
    let fence = Fence {
        id: job.id,
        run: work.workflow.run,
        name: work.workflow.name,
        version: work.workflow.version,
        progress: job.progress,
        attempts: job.attempts,
        epoch: control.epoch,
    };
    let payload = json!({"name":fence.name,"version":fence.version,"run":fence.run,"job":fence});
    let depth = work.automation.is_some() as u32;
    let result = run_command_with_depth(state, &user, &conn, "run", &payload, depth).await?;
    let expected_run = result.get("run").and_then(Value::as_str) == payload["run"].as_str();
    match result.get("status").and_then(Value::as_str) {
        Some("busy") => Ok(JobOutcome::Defer(3)),
        Some("completed") if expected_run => Ok(JobOutcome::Complete(result)),
        Some("pending") if expected_run => Ok(JobOutcome::Page {
            payload: job.payload,
            progress: job.progress + 1,
            rows: result,
        }),
        _ => Err(AppError::BadGateway(
            "Invalid workflow continuation response".into(),
        )),
    }
}

pub(super) fn wire(state: &AppState) {
    let queue = state.require::<dyn TrackedJobs>();
    let weak = Arc::downgrade(state);
    queue.register_tracked(
        KIND,
        Arc::new(move |job| {
            let weak = weak.clone();
            Box::pin(async move {
                let Some(state) = weak.upgrade() else {
                    return JobOutcome::Defer(1);
                };
                let backoff = 1u32 << job.attempts.clamp(0, 6);
                match advance(&state, job).await {
                    Ok(outcome) => outcome,
                    Err(AppError::RateLimited(delay)) => JobOutcome::Defer(delay),
                    Err(AppError::UpstreamRateLimited(delay)) => JobOutcome::Retry {
                        delay_secs: delay.max(backoff),
                        error: "Upstream rate limited".into(),
                    },
                    Err(
                        AppError::NotConfigured(_)
                        | AppError::Internal(_)
                        | AppError::BadGateway(_),
                    ) => JobOutcome::Retry {
                        delay_secs: backoff,
                        error: "Workflow integration unavailable".into(),
                    },
                    Err(error) => JobOutcome::Fail(error.to_string()),
                }
            })
        }),
    );
}

async fn policy(state: &AppState, connection: &str) -> ApiResult<JobPolicy> {
    let limits = state.require::<dyn Quotas>().limits(connection).await?;
    Ok(JobPolicy {
        capacity: limits.queue,
        max_attempts: limits.attempts,
        timeout_secs: limits.job_timeout_secs,
    })
}

pub(super) fn valid_ref(name: &str, version: u32) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && !name.starts_with("__")
        && name
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
        && (1..=i32::MAX as u32).contains(&version)
}

pub(super) async fn automation_target(
    state: &AppState,
    user: &AuthUser,
    connection: &str,
    name: &str,
    version: u32,
    revision: Option<Uuid>,
) -> ApiResult<Arc<Connection>> {
    let registry = state.require::<Registry>();
    let mut snapshot = registry.snapshot();
    if let Some(revision) = revision
        && snapshot
            .connections
            .get(connection)
            .map(|conn| conn.launch_id)
            != Some(revision)
    {
        registry.refresh().await.map_err(internal)?;
        snapshot = registry.snapshot();
    }
    let conn = snapshot
        .connections
        .get(connection)
        .filter(|conn| supports_jobs(conn) && revision.is_none_or(|rev| conn.launch_id == rev))
        .ok_or(AppError::NotFound)?;
    authorize_command(state, user, conn, "run").await?;
    registry.ensure_current(conn).await?;
    let query = conn
        .queries
        .iter()
        .find(|q| q.name == "definitions" && q.variant == "by_version" && q.version == 1)
        .ok_or(AppError::NotFound)?;
    let rows = conn
        .call(
            state,
            user,
            query,
            json!({"name": name, "version": version}),
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err(AppError::NotFound);
    };
    if row["definition"]["name"].as_str() != Some(name)
        || row["definition"]["version"].as_u64() != Some(u64::from(version))
    {
        return Err(AppError::NotFound);
    }
    authorize_command(state, user, conn, "run").await?;
    conn.authorize_query(state, user, query).await?;
    registry.ensure_current(conn).await?;
    Ok(conn.clone())
}

pub(super) async fn submit_automation(
    state: &AppState,
    owner: &str,
    conn: &Connection,
    name: &str,
    version: u32,
    run: Uuid,
    (generation, occurrence): (Uuid, Uuid),
) -> ApiResult<Uuid> {
    let user = directory_owner(state, owner).await?;
    authorize_command(state, &user, conn, "run").await?;
    let registry = state.require::<Registry>();
    let work = Work {
        workflow: WorkflowJob {
            connection: conn.id.clone(),
            name: name.into(),
            version,
            run,
        },
        revision: conn.launch_id,
        access: registry
            .access_key(state, &user, &registry.snapshot())
            .await?,
        automation: Some(generation),
    };
    let job = submission(state, &user, conn, &work).await?;
    automation::authorize_continuation(state, &user, generation).await?;
    let key = format!("automation:{generation}:{occurrence}");
    // Keep retries keyed to the occurrence, not to the current access snapshot.
    let fingerprint = format!("{run}:{}", conn.launch_id);
    state
        .require::<dyn TrackedJobs>()
        .submit_once(job, &key, &fingerprint)
        .await
}

async fn submission(
    state: &AppState,
    user: &AuthUser,
    conn: &Connection,
    work: &Work,
) -> ApiResult<Submission> {
    Ok(Submission {
        kind: KIND,
        owner: user.uid.clone(),
        connection: conn.id.clone(),
        payload: serde_json::to_vec(work).map_err(internal)?,
        interactive: false,
        policy: policy(state, &conn.id).await?,
    })
}

async fn owned(
    state: &AppState,
    user: &AuthUser,
    id: Uuid,
) -> ApiResult<(Arc<Connection>, TrackedStatus, Work)> {
    signed_in(user)?;
    let queue = state.require::<dyn TrackedJobs>();
    let work: Work = serde_json::from_slice(&queue.tracked_input(id, user.uid()).await?)
        .map_err(|_| AppError::NotFound)?;
    let conn = work.target(state, user).await?;
    let job = queue.tracked(id, user.uid()).await?;
    if conn.id != job.connection {
        return Err(AppError::NotFound);
    }
    Ok((conn, job, work))
}

fn present(mut job: TrackedStatus, control: ControlState) -> TrackedStatus {
    if job.state != "completed" {
        match control {
            ControlState::Active => (),
            ControlState::Paused => job.state = "paused".into(),
            ControlState::Cancelled => job.state = "cancelled".into(),
        }
    }
    job
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/plugin-host/workflow-jobs", post(submit))
        .route("/plugin-host/workflow-jobs/{id}", get(status))
        .route("/plugin-host/workflow-jobs/{id}/pause", post(pause))
        .route("/plugin-host/workflow-jobs/{id}/resume", post(resume))
        .route("/plugin-host/workflow-jobs/{id}/cancel", post(cancel))
}

#[derive(OpenApi)]
#[openapi(
    paths(submit, status, pause, resume, cancel),
    components(schemas(WorkflowJob, JobReceipt, TrackedStatus))
)]
pub(super) struct Doc;

#[utoipa::path(post, path="/api/v1/plugin-host/workflow-jobs", operation_id="submitWorkflowJob", tag="PluginHost", request_body=WorkflowJob,
    responses((status=202,body=JobReceipt),(status=400),(status=401),(status=403),(status=404),(status=409),(status=429),(status=503)))]
async fn submit(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Json(workflow): Json<WorkflowJob>,
) -> ApiResult<(StatusCode, Json<JobReceipt>)> {
    signed_in(&user)?;
    if !valid_ref(&workflow.name, workflow.version)
        || workflow.run.get_variant() != uuid::Variant::RFC4122
    {
        return Err(AppError::BadRequest(
            "Invalid workflow name, version or run UUID".into(),
        ));
    }
    let registry = state.require::<Registry>();
    let snapshot = registry.snapshot();
    let conn = snapshot
        .connections
        .get(&workflow.connection)
        .filter(|conn| supports_jobs(conn))
        .ok_or(AppError::NotFound)?;
    authorize_command(&state, &user, conn, "run").await?;
    registry.ensure_current(conn).await?;
    let work = Work {
        workflow,
        revision: conn.launch_id,
        access: registry.access_key(&state, &user, &snapshot).await?,
        automation: None,
    };
    let job = submission(&state, &user, conn, &work).await?;
    let id = state.require::<dyn TrackedJobs>().submit(job).await?;
    Ok((StatusCode::ACCEPTED, Json(JobReceipt { id })))
}

#[utoipa::path(get, path="/api/v1/plugin-host/workflow-jobs/{id}", operation_id="workflowJobStatus", tag="PluginHost", params(("id"=Uuid,Path)),
    responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404)))]
async fn status(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    let (conn, job, _) = owned(&state, &user, id).await?;
    let (control, _) = current_control(&state, &user, &conn, id).await?;
    Ok(Json(present(job, control.state)))
}

#[utoipa::path(post, path="/api/v1/plugin-host/workflow-jobs/{id}/pause", operation_id="pauseWorkflowJob", tag="PluginHost", params(("id"=Uuid,Path)),
    responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=409)))]
async fn pause(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    stop(&state, &user, id, ControlState::Paused)
        .await
        .map(Json)
}

#[utoipa::path(post, path="/api/v1/plugin-host/workflow-jobs/{id}/cancel", operation_id="cancelWorkflowJob", tag="PluginHost", params(("id"=Uuid,Path)),
    responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=409)))]
async fn cancel(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    stop(&state, &user, id, ControlState::Cancelled)
        .await
        .map(Json)
}

async fn stop(
    state: &AppState,
    user: &AuthUser,
    id: Uuid,
    action: ControlState,
) -> ApiResult<TrackedStatus> {
    let (conn, job, _) = owned(state, user, id).await?;
    if job.state == "completed" {
        return Ok(job);
    }
    let (control, raw) = current_control(state, user, &conn, id).await?;
    if control.state == ControlState::Cancelled && action != ControlState::Cancelled {
        return Err(AppError::Conflict("Workflow job is cancelled".into()));
    }
    if control.state != action {
        set_control(state, user, &conn, id, raw, action).await?;
    }
    let job = state
        .require::<dyn TrackedJobs>()
        .cancel_tracked(id, user.uid())
        .await?;
    Ok(present(job, action))
}

#[utoipa::path(post, path="/api/v1/plugin-host/workflow-jobs/{id}/resume", operation_id="resumeWorkflowJob", tag="PluginHost", params(("id"=Uuid,Path)),
    responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=409),(status=429)))]
async fn resume(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    let (conn, mut job, work) = owned(&state, &user, id).await?;
    if let Some(generation) = work.automation {
        let actor = directory_owner(&state, user.uid()).await?;
        automation::authorize_continuation(&state, &actor, generation).await?;
    }
    let (control, raw) = current_control(&state, &user, &conn, id).await?;
    match (control.state, job.state.as_str()) {
        (ControlState::Cancelled, _) => {
            return Err(AppError::Conflict(
                "Cancelled workflow jobs cannot be resumed".into(),
            ));
        }
        (_, "failed" | "cancelled") => {
            if control.state == ControlState::Active {
                // TrackedJobs resets attempt/progress on retry. Do not reuse the old fence.
                set_control(&state, &user, &conn, id, raw.clone(), ControlState::Active).await?;
            }
            job = state
                .require::<dyn TrackedJobs>()
                .retry_tracked(id, user.uid(), policy(&state, &conn.id).await?)
                .await?;
        }
        (_, "running" | "queued" | "completed") => (),
        _ => return Err(AppError::Conflict("Workflow job cannot be resumed".into())),
    }
    if control.state == ControlState::Paused && job.state != "completed" {
        set_control(&state, &user, &conn, id, raw, ControlState::Active).await?;
    }
    Ok(Json(job))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_job_fence_cannot_authorize_another_claim_or_owner() {
        let mut status = TrackedStatus {
            id: Uuid::new_v4(),
            owner: "alice".into(),
            connection: "workflow".into(),
            state: "running".into(),
            attempts: 2,
            progress: 10,
            result: None,
            error: None,
        };
        let fence = Fence {
            id: status.id,
            run: Uuid::new_v4(),
            name: "items".into(),
            version: 1,
            progress: 10,
            attempts: 2,
            epoch: None,
        };
        assert!(fence.matches(&status, "alice", "workflow"));
        assert!(!fence.matches(&status, "bob", "workflow"));
        assert!(!fence.matches(&status, "alice", "dashboard"));
        status.progress += 1;
        assert!(!fence.matches(&status, "alice", "workflow"));
        status.progress -= 1;
        status.attempts += 1;
        assert!(!fence.matches(&status, "alice", "workflow"));
        status.attempts -= 1;
        status.state = "cancelled".into();
        assert!(!fence.matches(&status, "alice", "workflow"));
    }
}
