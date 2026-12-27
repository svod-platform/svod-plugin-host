use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use svod_plugin_protocol::v3::{WorkflowRequest, delivery::Kind, workflow_request::Action};
use tonic::Status;

use super::{Context, Registry, denied, status};
use crate::{GraphqlExecutor, api, workflow_jobs::Fence};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    connection: String,
    name: String,
    variant: String,
    version: u32,
    #[serde(default)]
    args: serde_json::Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Write {
    connection: String,
    command: String,
    payload: Value,
    access: String,
    job: Option<Fence>,
}

#[derive(Deserialize)]
struct Scope {
    job: Option<Fence>,
}

const SNAPSHOT_COMMANDS: [&str; 4] = ["begin", "ingest", "publish", "abort"];

pub(super) async fn dispatch(ctx: &Context, request: WorkflowRequest) -> Result<Value, Status> {
    let action = request.action();
    let user = ctx.user.as_ref().ok_or_else(denied)?;
    if !ctx.source.services.workflow
        || user.is_guest()
        || user.uid().is_empty()
        || !(ctx.kind == Some(Kind::Command) || (ctx.kind.is_none() && action == Action::Scope))
    {
        return Err(denied());
    }
    let state = &ctx.state;
    let registry = state.require::<Registry>();
    let snapshot = registry.snapshot();
    if !snapshot
        .connections
        .get(&ctx.source.id)
        .is_some_and(|c| std::sync::Arc::ptr_eq(c, &ctx.source))
    {
        return Err(denied());
    }
    let invalid = |_| Status::invalid_argument("invalid workflow operation");
    match action {
        Action::Scope => {
            let scope: Scope = if request.input_json.is_empty() {
                Scope { job: None }
            } else {
                serde_json::from_slice(&request.input_json).map_err(invalid)?
            };
            let access = registry
                .access_key(state, user, &snapshot)
                .await
                .map_err(status)?;
            if let Some(job) = scope.job {
                job.authorize(state, user, &ctx.source, &access)
                    .await
                    .map_err(status)?;
            }
            Ok(json!({"owner":format!("{:x}", Sha256::digest(user.uid())), "access": access}))
        }
        Action::ValidateGraphql | Action::Graphql => {
            let executor = state
                .get::<dyn GraphqlExecutor>()
                .ok_or_else(|| Status::unavailable("GraphQL is not enabled"))?;
            let body = serde_json::from_slice(&request.input_json).map_err(invalid)?;
            executor
                .execute(state, user, body, action == Action::ValidateGraphql)
                .await
                .map_err(status)
        }
        Action::Describe | Action::Query => {
            let op: Read = serde_json::from_slice(&request.input_json).map_err(invalid)?;
            Registry::authorize_query_scope(state, user, &op.connection)
                .await
                .map_err(status)?;
            let target = snapshot
                .connections
                .get(&op.connection)
                .ok_or_else(|| Status::not_found("connection unavailable"))?;
            let query = target
                .queries
                .iter()
                .find(|q| q.name == op.name && q.variant == op.variant && q.version == op.version)
                .ok_or_else(|| Status::failed_precondition("contract changed"))?;
            if action == Action::Describe {
                target
                    .authorize_query(state, user, query)
                    .await
                    .map_err(status)?;
                registry.ensure_current(target).await.map_err(status)?;
                return serde_json::to_value(query)
                    .map_err(|_| Status::internal("invalid query schema"));
            }
            target
                .call_with_budget(
                    state,
                    user,
                    query,
                    &Value::Object(op.args),
                    Some(ctx.budget.nested()?),
                )
                .await
                .map(Value::Array)
                .map_err(status)
        }
        Action::CheckSink | Action::Write => {
            let input: Value = serde_json::from_slice(&request.input_json).map_err(invalid)?;
            let target = input
                .get("connection")
                .and_then(Value::as_str)
                .and_then(|id| snapshot.connections.get(id))
                .filter(|target| target.services.snapshot_sink)
                .ok_or_else(denied)?;
            if action == Action::CheckSink {
                for name in SNAPSHOT_COMMANDS {
                    api::authorize_command(state, user, target, name)
                        .await
                        .map_err(status)?;
                }
                registry.ensure_current(target).await.map_err(status)?;
                return Ok(Value::Bool(true));
            }
            let op: Write = serde_json::from_value(input).map_err(invalid)?;
            if target.id != op.connection
                || !SNAPSHOT_COMMANDS.contains(&op.command.as_str())
                || registry
                    .access_key(state, user, &snapshot)
                    .await
                    .map_err(status)?
                    != op.access
            {
                return Err(denied());
            }
            api::authorize_command(state, user, target, &op.command)
                .await
                .map_err(status)?;
            if let Some(job) = op.job {
                job.authorize(state, user, &ctx.source, &op.access)
                    .await
                    .map_err(status)?;
            }
            api::run_command_with_depth(
                state,
                user,
                target,
                &op.command,
                &op.payload,
                ctx.budget.depth(),
            )
            .await
            .map_err(status)
        }
        Action::Invalidate => Err(denied()),
        Action::Unspecified => Err(Status::invalid_argument("missing workflow action")),
    }
}
