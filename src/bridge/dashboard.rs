use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use svod_plugin_protocol::v3::{WorkflowRequest, delivery::Kind, workflow_request::Action};
use tonic::Status;

use super::{Context, Registry, denied, status};
use crate::GraphqlExecutor;
use svod_kernel::events::{Event, EventBus, EventOrigin};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Audience {
    Personal,
    Group { group: String },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Graphql {
    Template {
        name: String,
        copy_saved_variables: bool,
    },
    Execute {
        body: Operation,
    },
}

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Operation {
    query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_name: Option<String>,
    variables: Map<String, Value>,
}

pub(super) async fn dispatch(ctx: &Context, request: WorkflowRequest) -> Result<Value, Status> {
    let action = request.action();
    let user = ctx.user.as_ref().ok_or_else(denied)?;
    if !ctx.source.services.dashboard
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
        .is_some_and(|connection| std::sync::Arc::ptr_eq(connection, &ctx.source))
    {
        return Err(denied());
    }
    match action {
        Action::Scope => {
            let access = registry
                .access_key(state, user, &snapshot)
                .await
                .map_err(status)?;
            let groups = svod_plugin_rbac::groups(state, user)
                .await
                .map_err(status)?;
            Ok(
                json!({"owner":format!("{:x}", Sha256::digest(user.uid())), "access":access, "groups":groups}),
            )
        }
        Action::Invalidate => {
            const TOPIC: &str = "dashboard.changed";
            if !ctx.source.services.publishes_event(TOPIC, 1) {
                return Err(denied());
            }
            svod_plugin_rbac::authorize(state, user, "events.publish", &ctx.source.id)
                .await
                .map_err(status)?;
            let audience: Audience = serde_json::from_slice(&request.input_json)
                .map_err(|_| Status::invalid_argument("invalid refresh audience"))?;
            let (recipient_uid, recipient_group) = match audience {
                Audience::Personal => (Some(user.uid().to_owned()), None),
                Audience::Group { group } => {
                    if !svod_plugin_rbac::groups(state, user)
                        .await
                        .map_err(status)?
                        .contains(&group)
                    {
                        return Err(denied());
                    }
                    (None, Some(group))
                }
            };
            let mut hint = Event::broadcast(
                "plugin-host.published",
                uuid::Uuid::nil(),
                String::new(),
                String::new(),
                String::new(),
                svod_kernel::datetime::now_str(),
            );
            hint.origin = Some(EventOrigin {
                source: ctx.source.id.clone(),
                instance: Some(ctx.source.instance),
                topic: TOPIC.to_owned(),
                version: 1,
                recipient_uid,
                recipient_group,
            });
            registry.ensure_current(&ctx.source).await.map_err(status)?;
            state
                .get::<dyn EventBus>()
                .ok_or_else(|| Status::unavailable("event bus unavailable"))?
                .publish(hint);
            Ok(Value::Bool(true))
        }
        Action::Graphql => {
            let operation: Graphql = serde_json::from_slice(&request.input_json)
                .map_err(|_| Status::invalid_argument("invalid dashboard GraphQL operation"))?;
            let executor = state
                .get::<dyn GraphqlExecutor>()
                .ok_or_else(|| Status::unavailable("GraphQL is not enabled"))?;
            match operation {
                Graphql::Template {
                    name,
                    copy_saved_variables,
                } => {
                    let mut template = executor
                        .saved_template(state, user, &name)
                        .await
                        .map_err(status)?;
                    if !copy_saved_variables {
                        template
                            .as_object_mut()
                            .ok_or_else(|| Status::internal("invalid saved template"))?
                            .remove("variables");
                    }
                    Ok(template)
                }
                Graphql::Execute { body } => {
                    let body = serde_json::to_value(body)
                        .map_err(|_| Status::internal("invalid GraphQL operation"))?;
                    executor
                        .execute(state, user, body, false)
                        .await
                        .map_err(status)
                }
            }
        }
        _ => Err(denied()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_rejects_identity_and_cache_overrides() {
        let mut input = json!({"kind":"execute","body":{"query":"{ revision }","variables":{}}});
        assert!(serde_json::from_value::<Graphql>(input.clone()).is_ok());
        input["body"]["cacheSeconds"] = json!(60);
        assert!(serde_json::from_value::<Graphql>(input.clone()).is_err());
        input["body"]
            .as_object_mut()
            .map(|body| body.remove("cacheSeconds"));
        input["user"] = json!("author");
        assert!(serde_json::from_value::<Graphql>(input).is_err());
    }
}
