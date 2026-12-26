mod http;
mod receipts;
pub(super) use http::{Doc, routes};
pub(super) use receipts::MIGRATION;

use crate::{
    Connection, Registry, api, bindings, bridge::Budget, jobs::JobReceipt, workflow_jobs::Fence,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};
use svod_kernel::{
    AppState,
    cache::Quotas,
    directory::Directory,
    domain::access::{AuthUser, Role},
    error::{ApiResult, AppError},
    jobs::{JobOutcome, JobPolicy, Submission, TrackedJobs, TrackedRun, TrackedStatus},
    storage::internal,
};
use svod_plugin_protocol::v3::operation_request::Action;
use svod_plugin_rbac::{PermissionSet, service_actor};
use utoipa::ToSchema;
use uuid::Uuid;

const KIND: &str = "plugin-host.operation.v1";

#[derive(Serialize, ToSchema)]
struct OperationInfo {
    connection: String,
    name: String,
    version: u32,
    revision: Uuid,
    input: Value,
    output: Value,
    requires_confirmation: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct OperationInput {
    payload: Value,
    idempotency_key: String,
    confirmation: Option<Uuid>,
    revision: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
struct OperationPreview {
    valid: bool,
    requires_confirmation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmation: Option<Uuid>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    id: String,
    revision: Uuid,
    instance: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Work {
    origin: Option<Origin>,
    connection: String,
    name: String,
    version: u32,
    revision: Uuid,
    payload: Value,
    scope: String,
    fingerprint: String,
    depth: u32,
}

fn invalid(reason: &str) -> AppError {
    AppError::BadRequest(reason.into())
}
fn changed() -> AppError {
    AppError::Conflict("Operation or connection changed".into())
}

struct Caller<'a> {
    state: &'a AppState,
    actor: &'a AuthUser,
    source: Option<&'a Connection>,
}

impl<'a> Caller<'a> {
    fn direct(state: &'a AppState, actor: &'a AuthUser) -> Self {
        Self {
            state,
            actor,
            source: None,
        }
    }

    async fn target(&self, alias: &str, name: &str) -> ApiResult<Arc<Connection>> {
        let registry = self.state.require::<Registry>();
        match self.source {
            Some(source) => bindings::resolve(self.state, source, alias, name, None).await,
            None => registry
                .snapshot()
                .connections
                .get(alias)
                .cloned()
                .ok_or(AppError::NotFound),
        }
    }

    async fn lookup(&self, alias: &str, name: &str, version: u32) -> ApiResult<Resolved> {
        api::signed_in(self.actor)?;
        let target = self.target(alias, name).await?;
        if !bindings::exported(&target, name, None) {
            return Err(AppError::NotFound);
        }
        api::authorize_command(self.state, self.actor, &target, name).await?;
        if let Some(source) = self.source {
            api::authorize_command(self.state, &service_actor(source.instance), &target, name)
                .await?;
        }
        let contract = target
            .services
            .command_contracts
            .get(name)
            .ok_or(AppError::NotFound)?;
        if contract.version != version {
            return Err(changed());
        }
        self.state
            .require::<Registry>()
            .ensure_current(&target)
            .await?;
        Ok(Resolved {
            alias: alias.into(),
            name: name.into(),
            target,
        })
    }

    async fn list(&self) -> ApiResult<Vec<OperationInfo>> {
        let allowed = PermissionSet::load(self.state, self.actor).await?;
        let service = match self.source {
            Some(source) => {
                Some(PermissionSet::load(self.state, &service_actor(source.instance)).await?)
            }
            None => None,
        };
        let snapshot = self.state.require::<Registry>().snapshot();
        let aliases = match self.source {
            Some(source) => bindings::aliases(self.state, source).await?,
            None => snapshot.connections.keys().cloned().collect(),
        };
        let mut out = Vec::new();
        for alias in aliases {
            let names = if let Some(source) = self.source {
                bindings::imported_commands(source, &alias)
            } else {
                snapshot.connections[&alias]
                    .services
                    .commands
                    .iter()
                    .cloned()
                    .collect()
            };
            for name in names {
                let target = match self.target(&alias, &name).await {
                    Ok(t) => t,
                    Err(
                        AppError::Forbidden
                        | AppError::NotFound
                        | AppError::Conflict(_)
                        | AppError::NotConfigured(_),
                    ) => continue,
                    Err(error) => return Err(error),
                };
                let Some(required) = target.command_permissions.get(&name) else {
                    continue;
                };
                let permits = |p: &PermissionSet| {
                    p.allows("commands.execute", &target.id) && p.allows_all(required, &target.id)
                };
                if bindings::exported(&target, &name, None)
                    && permits(&allowed)
                    && service.as_ref().is_none_or(permits)
                {
                    out.push(
                        Resolved {
                            alias: alias.clone(),
                            name,
                            target,
                        }
                        .describe()?,
                    );
                }
            }
        }
        Ok(out)
    }

    async fn origin(&self) -> ApiResult<Option<Origin>> {
        let Some(source) = self.source else {
            return Ok(None);
        };
        self.state
            .require::<Registry>()
            .ensure_current(source)
            .await?;
        Ok(Some(Origin {
            id: source.id.clone(),
            instance: source.instance,
            revision: source.launch_id,
        }))
    }
}

fn providers(operations: Vec<OperationInfo>) -> BTreeSet<String> {
    operations.into_iter().map(|op| op.connection).collect()
}

struct Resolved {
    alias: String,
    name: String,
    target: Arc<Connection>,
}

impl Resolved {
    fn contract(&self) -> ApiResult<&crate::services::CommandContract> {
        self.target
            .services
            .command_contracts
            .get(&self.name)
            .ok_or(AppError::NotFound)
    }
    fn describe(&self) -> ApiResult<OperationInfo> {
        let contract = self.contract()?;
        Ok(OperationInfo {
            connection: self.alias.clone(),
            name: self.name.clone(),
            revision: self.target.launch_id,
            version: contract.version,
            input: contract.input.clone(),
            output: contract.output.clone(),
            requires_confirmation: bindings::requires_confirmation(&self.target, &self.name),
        })
    }
    fn validate(&self, payload: &Value) -> ApiResult<()> {
        self.contract()?.validate_input(payload)?;
        if serde_json::to_vec(payload).map_err(internal)?.len()
            > svod_plugin_protocol::MAX_MESSAGE_BYTES - 8192
        {
            return Err(invalid("Operation payload too large"));
        }
        Ok(())
    }
    async fn prepare(
        &self,
        caller: &Caller<'_>,
        mut body: OperationInput,
        depth: u32,
    ) -> ApiResult<Work> {
        if body.revision.is_some_and(|r| r != self.target.launch_id) {
            return Err(changed());
        }
        validate_key(&body.idempotency_key)?;
        self.validate(&body.payload)?;
        let origin = caller.origin().await?;
        let scope = receipts::digest(&(
            caller.actor.uid(),
            origin.as_ref().map(|s| s.instance),
            body.idempotency_key,
        ))?;
        body.payload.sort_all_objects();
        let version = self.contract()?.version;
        let fingerprint = receipts::digest(&(
            &scope,
            &origin,
            &self.alias,
            self.target.launch_id,
            &self.name,
            version,
            &body.payload,
        ))?;
        Ok(Work {
            origin,
            connection: self.alias.clone(),
            name: self.name.clone(),
            version,
            revision: self.target.launch_id,
            payload: body.payload,
            scope,
            fingerprint,
            depth,
        })
    }
    async fn preview(
        &self,
        caller: &Caller<'_>,
        input: OperationInput,
    ) -> ApiResult<OperationPreview> {
        let work = self.prepare(caller, input, 0).await?;
        let required = bindings::requires_confirmation(&self.target, &self.name);
        let confirmation = if required && caller.source.is_none() {
            Some(
                receipts::preview(&caller.state.require::<Registry>().pool, &work.fingerprint)
                    .await?,
            )
        } else {
            None
        };
        Ok(OperationPreview {
            valid: true,
            requires_confirmation: required,
            confirmation,
        })
    }
    async fn start(
        &self,
        caller: &Caller<'_>,
        input: OperationInput,
        budget: Budget,
        queued: bool,
    ) -> ApiResult<Value> {
        let required = bindings::requires_confirmation(&self.target, &self.name);
        if required && caller.source.is_some() {
            return Err(AppError::Forbidden);
        }
        let confirmation = input.confirmation;
        let work = self.prepare(caller, input, budget.depth()).await?;
        let state = caller.state;
        let registry = state.require::<Registry>();
        receipts::reserve(
            &registry.pool,
            &work.scope,
            &work.fingerprint,
            confirmation,
            required,
            queued,
        )
        .await?;
        if !queued {
            return self.dispatch(state, caller.actor, &work, budget).await;
        }
        let limits = state
            .require::<dyn Quotas>()
            .limits(&self.target.id)
            .await?;
        let id = state
            .require::<dyn TrackedJobs>()
            .submit_once(
                Submission {
                    kind: KIND,
                    owner: caller.actor.uid.clone(),
                    connection: self.target.id.clone(),
                    interactive: caller.source.is_none(),
                    payload: serde_json::to_vec(&work).map_err(internal)?,
                    policy: JobPolicy {
                        capacity: limits.queue,
                        max_attempts: limits.attempts,
                        timeout_secs: limits.job_timeout_secs,
                    },
                },
                &work.scope,
                &work.fingerprint,
            )
            .await?;
        Ok(json!(JobReceipt { id }))
    }
    async fn dispatch(
        &self,
        state: &AppState,
        user: &AuthUser,
        work: &Work,
        budget: Budget,
    ) -> ApiResult<Value> {
        let registry = state.require::<Registry>();
        let pool = &registry.pool;
        let id = match receipts::claim(pool, &work.scope, &work.fingerprint).await? {
            receipts::Claim::Dispatch(id) => id,
            receipts::Claim::Replay(value) => return Ok(value),
        };
        let result = api::dispatch_command(
            state,
            user,
            &self.target,
            &self.name,
            &work.payload,
            id,
            budget,
        )
        .await;
        match &result {
            Ok(value) => receipts::finish(pool, &work.scope, id, value).await?,
            Err(AppError::RateLimited(_) | AppError::UpstreamRateLimited(_)) => {
                receipts::release(pool, &work.scope, id).await?
            }
            Err(_) => (),
        }
        result
    }
}

fn validate_key(key: &str) -> ApiResult<()> {
    if key.is_empty() || key.len() > 256 || key.trim() != key || key.chars().any(char::is_control) {
        return Err(invalid("Invalid operation idempotency key"));
    }
    Ok(())
}

impl Work {
    async fn resolve(&self, caller: &Caller<'_>) -> ApiResult<Resolved> {
        if self.origin.as_ref().map(|p| (p.instance, p.revision))
            != caller.source.map(|c| (c.instance, c.launch_id))
        {
            return Err(AppError::Forbidden);
        }
        let target = caller
            .lookup(&self.connection, &self.name, self.version)
            .await?;
        if target.target.launch_id != self.revision {
            return Err(changed());
        }
        Ok(target)
    }
}

async fn run_job(state: &AppState, job: TrackedRun) -> ApiResult<Value> {
    let work: Work = serde_json::from_slice(&job.payload).map_err(internal)?;
    let registry = state.require::<Registry>();
    let snapshot = registry.snapshot();
    let source = match &work.origin {
        Some(origin) => Some(
            snapshot
                .connections
                .get(&origin.id)
                .ok_or_else(changed)?
                .as_ref(),
        ),
        None => None,
    };
    let actor = if let Some(conn) = source.filter(|s| job.owner == format!("plugin:{}", s.instance))
    {
        service_actor(conn.instance)
    } else {
        let entry = state
            .require::<dyn Directory>()
            .entry_by_uid(&job.owner)
            .await
            .filter(|e| e.uid == job.owner)
            .ok_or(AppError::Forbidden)?;
        AuthUser {
            uid: entry.uid,
            sub: entry.username,
            name: entry.name,
            role: Role::new(entry.role),
            model: state.get(),
        }
    };
    let caller = Caller {
        state,
        actor: &actor,
        source,
    };
    let op = work.resolve(&caller).await?;
    let tracked = state
        .require::<dyn TrackedJobs>()
        .tracked(job.id, actor.uid())
        .await?;
    if tracked.state != "running"
        || tracked.attempts != job.attempts
        || tracked.connection != op.target.id
    {
        return Err(changed());
    }
    op.dispatch(state, &actor, &work, Budget::for_event(work.depth))
        .await
}

pub(super) fn wire(state: &AppState) {
    let weak = Arc::downgrade(state);
    state.require::<dyn TrackedJobs>().register_tracked(
        KIND,
        Arc::new(move |job| {
            let weak = weak.clone();
            Box::pin(async move {
                let Some(state) = weak.upgrade() else {
                    return JobOutcome::Defer(1);
                };
                match run_job(&state, job).await {
                    Ok(result) => JobOutcome::Complete(result),
                    Err(AppError::RateLimited(delay)) => JobOutcome::Defer(delay),
                    Err(AppError::UpstreamRateLimited(delay)) => JobOutcome::Retry {
                        delay_secs: delay,
                        error: "Upstream rate limited".into(),
                    },
                    Err(error) => JobOutcome::Fail(error.to_string()),
                }
            })
        }),
    );
}

async fn status(caller: &Caller<'_>, id: Uuid, cancel: bool) -> ApiResult<TrackedStatus> {
    api::signed_in(caller.actor)?;
    let queue = caller.state.require::<dyn TrackedJobs>();
    let owner = caller.actor.uid();
    let input = queue.tracked_input(id, owner).await?;
    let work: Work = serde_json::from_slice(&input).map_err(|_| AppError::NotFound)?;
    work.resolve(caller).await?;
    if cancel {
        queue.cancel_tracked(id, owner).await
    } else {
        queue.tracked(id, owner).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    connection: String,
    name: String,
    version: u32,
    #[serde(default)]
    payload: Value,
    #[serde(default)]
    idempotency_key: String,
    revision: Option<Uuid>,
    access: Option<String>,
    job: Option<Fence>,
}

pub(super) async fn callback(
    state: &AppState,
    actor: &AuthUser,
    source: &Connection,
    budget: Budget,
    action: Action,
    input: &[u8],
) -> ApiResult<Value> {
    let caller = Caller {
        state,
        actor,
        source: Some(source),
    };
    let registry = state.require::<Registry>();
    registry.ensure_current(source).await?;
    let bad = |_| invalid("Invalid operation parameters");
    match action {
        Action::ListProviders | Action::ListOperations => {
            if serde_json::from_slice::<Value>(input).map_err(bad)? != json!({}) {
                return Err(invalid("Expected empty operation filter"));
            }
            let list = caller.list().await?;
            if action == Action::ListProviders {
                Ok(json!(providers(list)))
            } else {
                Ok(json!(list))
            }
        }
        Action::GetRun | Action::Cancel => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Run {
                id: Uuid,
            }
            let Run { id } = serde_json::from_slice(input).map_err(bad)?;
            Ok(json!(status(&caller, id, action == Action::Cancel).await?))
        }
        Action::Unspecified => Err(invalid("Missing operation")),
        _ => {
            let cmd: Command = serde_json::from_slice(input).map_err(bad)?;
            let op = caller
                .lookup(&cmd.connection, &cmd.name, cmd.version)
                .await?;
            if source.services.workflow && matches!(action, Action::Execute | Action::Submit) {
                let access = registry
                    .access_key(state, actor, &registry.snapshot())
                    .await?;
                if cmd.access.as_ref() != Some(&access) || cmd.revision != Some(op.target.launch_id)
                {
                    return Err(changed());
                }
                if let Some(job) = cmd.job {
                    job.authorize(state, actor, source, &access).await?;
                }
            }
            if action == Action::Describe {
                return Ok(json!(op.describe()?));
            }
            if action == Action::Validate {
                op.validate(&cmd.payload)?;
                return Ok(json!({"valid":true}));
            }
            let body = OperationInput {
                payload: cmd.payload,
                idempotency_key: cmd.idempotency_key,
                confirmation: None,
                revision: cmd.revision,
            };
            if action == Action::DryRun {
                return Ok(json!(op.preview(&caller, body).await?));
            }
            op.start(&caller, body, budget, action == Action::Submit)
                .await
        }
    }
}
