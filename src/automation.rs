use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    events::{EventBus, EventModule, EventOrigin, EventTarget, Publication},
    jobs::JobQueue,
    migrations::Migration,
    session::CurrentUser,
};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::{Registry, api::admin, workflow_jobs};

mod store;

pub(super) const MIGRATION: Migration = Migration::new(
    "006_automation",
    include_str!("automation/006_automation.sql"),
);
const TICK: &str = "plugin-host.automation.tick.v1";

#[derive(Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum AutomationTrigger {
    Event {
        source: String,
        topic: String,
        version: u32,
    },
    Interval {
        #[schema(minimum = 5, maximum = 86400)]
        every_seconds: u32,
    },
}

impl AutomationTrigger {
    fn interval(&self) -> Option<i64> {
        match self {
            Self::Interval { every_seconds } => Some(i64::from(*every_seconds)),
            Self::Event { .. } => None,
        }
    }

    fn accepts(&self, instance: Option<Uuid>, event: &Publication) -> bool {
        event.depth == 0
            && instance == event.instance
            && matches!(self, Self::Event { source, topic, version }
                if source == &event.source && topic == &event.topic && *version == event.version)
    }
}

#[derive(Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AutomationInput {
    connection: String,
    name: String,
    version: u32,
    opt_in: bool,
    trigger: AutomationTrigger,
}

#[derive(Serialize, ToSchema)]
struct Automation {
    id: Uuid,
    #[serde(flatten)]
    input: AutomationInput,
    revision: Uuid,
    last_job_id: Option<Uuid>,
    last_run_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct Page {
    after: Option<Uuid>,
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/plugin-host/automations", get(list))
        .route(
            "/plugin-host/automations/{id}",
            get(read).put(put).delete(delete),
        )
}

#[derive(OpenApi)]
#[openapi(
    paths(list, read, put, delete),
    components(schemas(Automation, AutomationInput, AutomationTrigger))
)]
pub(super) struct Doc;

#[utoipa::path(get, path="/api/v1/plugin-host/automations", operation_id="listWorkflowAutomations", tag="PluginHost",
    params(("after"=Option<Uuid>,Query,description="Last automation ID from the previous page")),
    responses((status=200,body=[Automation]),(status=401),(status=403)))]
async fn list(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Query(page): Query<Page>,
) -> ApiResult<Json<Vec<Automation>>> {
    admin(&user)?;
    store::list(&state, user.uid(), page.after).await.map(Json)
}

#[utoipa::path(get, path="/api/v1/plugin-host/automations/{id}", operation_id="getWorkflowAutomation", tag="PluginHost",
    params(("id"=Uuid,Path)), responses((status=200,body=Automation),(status=401),(status=403),(status=404)))]
async fn read(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Automation>> {
    admin(&user)?;
    store::read(&state, user.uid(), id).await.map(Json)
}

#[utoipa::path(put, path="/api/v1/plugin-host/automations/{id}", operation_id="putWorkflowAutomation", tag="PluginHost",
    params(("id"=Uuid,Path)), request_body=AutomationInput,
    responses((status=200,body=Automation),(status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=429),(status=503)))]
async fn put(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
    Json(input): Json<AutomationInput>,
) -> ApiResult<Json<Automation>> {
    admin(&user)?;
    let user = workflow_jobs::directory_owner(&state, user.uid()).await?;
    admin(&user)?;
    if !input.opt_in
        || !workflow_jobs::valid_ref(&input.name, input.version)
        || id.get_variant() != uuid::Variant::RFC4122
    {
        return Err(AppError::BadRequest(
            "Opt in and provide a valid workflow name, version and automation UUID".into(),
        ));
    }
    let source_instance = match &input.trigger {
        AutomationTrigger::Interval { every_seconds } if (5..=86400).contains(every_seconds) => {
            None
        }
        AutomationTrigger::Interval { .. } => {
            return Err(AppError::BadRequest(
                "Interval must be 5–86400 seconds".into(),
            ));
        }
        AutomationTrigger::Event {
            source,
            topic,
            version,
        } => {
            let definitions = state.require::<dyn EventBus>().router().definitions(&state);
            let mut matching = definitions
                .iter()
                .filter(|d| d.source == *source && d.topic == *topic && d.version == *version);
            let definition = matching.next().ok_or(AppError::NotFound)?;
            if matching.next().is_some() {
                return Err(AppError::Conflict("Ambiguous event source".into()));
            }
            authorize_source(&state, &user, &input.trigger, definition.instance).await?;
            definition.instance
        }
    };
    let target = workflow_jobs::automation_target(
        &state,
        &user,
        &input.connection,
        &input.name,
        input.version,
        None,
    )
    .await?;
    store::put(
        &state,
        user.uid(),
        id,
        input,
        target.launch_id,
        source_instance,
    )
    .await
    .map(Json)
}

#[utoipa::path(delete, path="/api/v1/plugin-host/automations/{id}", operation_id="deleteWorkflowAutomation", tag="PluginHost",
    params(("id"=Uuid,Path)), responses((status=204),(status=401),(status=403)))]
async fn delete(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    admin(&user)?;
    store::delete(&state, user.uid(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn authorize_source(
    state: &AppState,
    user: &AuthUser,
    trigger: &AutomationTrigger,
    instance: Option<Uuid>,
) -> ApiResult<()> {
    let AutomationTrigger::Event {
        source,
        topic,
        version,
    } = trigger
    else {
        return Ok(());
    };
    let origin = EventOrigin {
        source: source.clone(),
        instance,
        topic: topic.clone(),
        version: *version,
        recipient_uid: None,
        recipient_group: None,
    };
    let bus = state.require::<dyn EventBus>();
    if !bus.router().has_origin(state, &origin) {
        if instance.is_some() {
            state
                .require::<Registry>()
                .refresh()
                .await
                .map_err(svod_kernel::storage::internal)?;
        }
        if !bus.router().has_origin(state, &origin) {
            return Err(AppError::NotFound);
        }
    }
    svod_plugin_rbac::authorize(state, user, "events.subscribe", source).await?;
    if let Some(instance) = instance {
        let registry = state.require::<Registry>();
        let snapshot = registry.snapshot();
        let conn = snapshot
            .connections
            .get(source)
            .filter(|conn| conn.instance == instance)
            .ok_or(AppError::NotFound)?;
        registry.ensure_current(conn).await?;
    }
    Ok(())
}

async fn authorize(state: &AppState, user: &AuthUser, row: &store::Row) -> ApiResult<()> {
    admin(user)?;
    if !row.automation.input.opt_in || row.owner != user.uid() {
        return Err(AppError::Forbidden);
    }
    authorize_source(
        state,
        user,
        &row.automation.input.trigger,
        row.source_instance,
    )
    .await
}

pub(super) async fn authorize_continuation(
    state: &AppState,
    user: &AuthUser,
    generation: Uuid,
) -> ApiResult<()> {
    let row = store::generation(state, generation)
        .await?
        .ok_or(AppError::Forbidden)?;
    authorize(state, user, &row).await
}

fn run_id(generation: Uuid, occurrence: Uuid) -> Uuid {
    let mut hash = Sha256::new();
    hash.update(generation.as_bytes());
    hash.update(occurrence.as_bytes());
    let bytes = hash.finalize();
    let mut run = [0; 16];
    run.copy_from_slice(&bytes[..16]);
    run[6] = (run[6] & 0x0f) | 0x80;
    run[8] = (run[8] & 0x3f) | 0x80;
    Uuid::from_bytes(run)
}

async fn fire(state: &AppState, row: &store::Row, occurrence: Uuid) -> ApiResult<(Uuid, Uuid)> {
    let user = workflow_jobs::directory_owner(state, &row.owner).await?;
    authorize(state, &user, row).await?;
    let input = &row.automation.input;
    let target = workflow_jobs::automation_target(
        state,
        &user,
        &input.connection,
        &input.name,
        input.version,
        Some(row.automation.revision),
    )
    .await?;
    let run = run_id(row.generation, occurrence);
    let job = workflow_jobs::submit_automation(
        state,
        &row.owner,
        &target,
        &input.name,
        input.version,
        run,
        (row.generation, occurrence),
    )
    .await?;
    Ok((job, run))
}

fn revoked(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Forbidden | AppError::Unauthorized | AppError::NotFound
    )
}

struct AutomationEvents;

#[async_trait::async_trait]
impl EventModule for AutomationEvents {
    fn name(&self) -> &'static str {
        "plugin-host-automation"
    }

    async fn targets(&self, state: &AppState, event: &Publication) -> ApiResult<Vec<EventTarget>> {
        if event.depth != 0 {
            return Ok(Vec::new());
        }
        store::targets(state, event).await
    }

    async fn deliver(
        &self,
        state: &AppState,
        id: Uuid,
        event: &Publication,
        target: &EventTarget,
    ) -> anyhow::Result<()> {
        let Some(generation) = target.instance else {
            return Ok(());
        };
        let Some(row) = store::generation(state, generation).await? else {
            return Ok(());
        };
        if row.automation.id.to_string() != target.id
            || !row
                .automation
                .input
                .trigger
                .accepts(row.source_instance, event)
        {
            return Ok(());
        }
        match fire(state, &row, id).await {
            Ok((job, run)) => store::record_event(state, generation, job, run).await?,
            Err(error) if revoked(&error) => (),
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

async fn tick(state: &AppState) -> anyhow::Result<()> {
    for row in store::due(state).await? {
        let interval = row
            .automation
            .input
            .trigger
            .interval()
            .ok_or_else(|| anyhow::anyhow!("Not an interval automation"))?;
        match fire(state, &row, row.run_slot).await {
            Ok(result) => store::advance(state, &row, interval, Some(result)).await?,
            Err(error) if revoked(&error) => store::advance(state, &row, interval, None).await?,
            Err(error) => {
                tracing::warn!(id = %row.automation.id, %error, "Interval automation could not enqueue a workflow");
                let delay = match error {
                    AppError::RateLimited(delay) | AppError::UpstreamRateLimited(delay) => {
                        i64::from(delay.max(5))
                    }
                    _ => 30,
                };
                store::defer(state, &row, delay).await?;
            }
        }
    }
    Ok(())
}

pub(super) fn wire(state: &AppState) {
    state
        .require::<dyn EventBus>()
        .router()
        .register(Arc::new(AutomationEvents));
    let weak = Arc::downgrade(state);
    state.require::<dyn JobQueue>().register(
        TICK,
        Arc::new(move |_| {
            let weak = weak.clone();
            Box::pin(async move {
                if let Some(state) = weak.upgrade() {
                    tick(&state).await?;
                }
                Ok(())
            })
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_requires_the_exact_root_publication() {
        let trigger = AutomationTrigger::Event {
            source: "demo".into(),
            topic: "record.changed".into(),
            version: 1,
        };
        let instance = Some(Uuid::from_u128(1));
        let mut event = Publication {
            source: "demo".into(),
            instance,
            topic: "record.changed".into(),
            version: 1,
            payload: serde_json::Value::Null,
            key: None,
            depth: 0,
        };
        assert!(trigger.accepts(instance, &event));
        assert!(!trigger.accepts(Some(Uuid::from_u128(2)), &event));
        event.depth = 1;
        assert!(!trigger.accepts(instance, &event));
        event.depth = 0;
        event.version = 2;
        assert!(!trigger.accepts(instance, &event));
        event.version = 1;
        event.topic = "user.indexed".into();
        assert!(!trigger.accepts(instance, &event));
    }

    #[test]
    fn request_does_not_accept_an_actor() {
        let mut input = serde_json::json!({"connection":"workflow","name":"items","version":1,"opt_in":true,"trigger":{"type":"interval","every_seconds":5}});
        let parsed = serde_json::from_value::<AutomationInput>(input.clone());
        assert!(matches!(parsed, Ok(input) if input.opt_in && input.trigger.interval() == Some(5)));
        input["owner"] = serde_json::json!("alice");
        assert!(serde_json::from_value::<AutomationInput>(input).is_err());
    }

    #[test]
    fn distinct_automations_or_occurrences_cannot_share_a_workflow_run() {
        let generation = Uuid::from_u128(1);
        let occurrence = Uuid::from_u128(2);
        let run = run_id(generation, occurrence);
        assert_eq!(run, run_id(generation, occurrence));
        assert_eq!(run.get_variant(), uuid::Variant::RFC4122);
        assert_ne!(run, run_id(Uuid::from_u128(3), occurrence));
        assert_ne!(run, run_id(generation, Uuid::from_u128(3)));
    }
}
