use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::Value;
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
};
use svod_plugin_protocol::v2::{
    Delivery, InvokeRequest, QueryResponse, Receipt, StoreRequest, StoreResponse, SubmitRequest,
    delivery::Kind, host_server::Host, store_request::Action,
};
use tonic::{Code, Request, Response, Status};
use uuid::Uuid;

use crate::{Connection, Registry, dispatch};

const MAX_CALLBACKS: usize = 64;
const MAX_HOPS: usize = 8;

#[derive(Clone, Default)]
pub(crate) struct Budget {
    calls: Arc<AtomicUsize>,
    hops: usize,
    event_depth: u32,
}

impl Budget {
    fn spend(&self) -> Result<(), Status> {
        if self.calls.fetch_add(1, Ordering::Relaxed) >= MAX_CALLBACKS {
            return Err(Status::resource_exhausted("callback budget exhausted"));
        }
        Ok(())
    }

    fn nested(&self) -> Result<Self, Status> {
        if self.hops >= MAX_HOPS {
            return Err(Status::resource_exhausted("plugin call chain too deep"));
        }
        Ok(Self {
            calls: self.calls.clone(),
            hops: self.hops + 1,
            event_depth: self.event_depth,
        })
    }
}

struct Context {
    state: AppState,
    source: Arc<Connection>,
    user: Option<AuthUser>,
    kind: Option<Kind>,
    budget: Budget,
}

// The table belongs to one process, not to an ID reusable after a reinstall.
#[derive(Clone, Default)]
pub(crate) struct Bridge(Arc<Mutex<HashMap<String, Arc<Context>>>>);

pub(crate) struct Invocation<'a> {
    bridge: &'a Bridge,
    pub token: String,
}

impl Drop for Invocation<'_> {
    fn drop(&mut self) {
        self.bridge
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.token);
    }
}

fn denied() -> Status {
    Status::permission_denied("operation outside invocation scope")
}

pub(super) fn status(error: AppError) -> Status {
    match error {
        AppError::Forbidden | AppError::Unauthorized => denied(),
        AppError::NotFound => Status::not_found("unknown query"),
        AppError::BadRequest(_) => Status::invalid_argument("invalid arguments"),
        AppError::Conflict(_) => Status::already_exists("conflicting publication"),
        AppError::NotConfigured(_) => Status::unavailable("connection unavailable"),
        _ => Status::internal("query failed"),
    }
}

pub(crate) fn rpc_error(error: anyhow::Error) -> AppError {
    match error.downcast_ref::<Status>().map(Status::code) {
        Some(Code::PermissionDenied | Code::Unauthenticated) => AppError::Forbidden,
        Some(Code::InvalidArgument) => AppError::BadRequest("Плагин отклонил параметры".into()),
        Some(Code::AlreadyExists) => AppError::Conflict("Конфликт ключа публикации".into()),
        Some(Code::ResourceExhausted | Code::Unavailable) => {
            AppError::NotConfigured("Плагин занят".into())
        }
        _ => AppError::BadGateway("Плагин не выполнил запрос".into()),
    }
}

impl Connection {
    pub(crate) fn begin(
        &self,
        state: &AppState,
        user: Option<&AuthUser>,
        kind: Option<Kind>,
        budget: Budget,
    ) -> ApiResult<Invocation<'_>> {
        let source = state
            .require::<Registry>()
            .snapshot()
            .connections
            .get(&self.id)
            .filter(|c| std::ptr::eq(c.as_ref(), self))
            .cloned()
            .ok_or_else(|| AppError::Conflict("Подключение изменилось".into()))?;
        let token = Uuid::new_v4().to_string();
        let context = Context {
            state: state.clone(),
            source,
            user: user.cloned(),
            kind,
            budget,
        };
        self.bridge
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token.clone(), Arc::new(context));
        Ok(Invocation {
            bridge: &self.bridge,
            token,
        })
    }

    pub(crate) async fn deliver(
        &self,
        state: &AppState,
        delivery: Delivery,
        user: Option<&AuthUser>,
    ) -> ApiResult<Value> {
        let kind = Kind::try_from(delivery.kind).map_err(|_| AppError::NotFound)?;
        let scope = self.begin(
            state,
            user,
            Some(kind),
            Budget {
                event_depth: delivery.depth,
                ..Default::default()
            },
        )?;
        self.client
            .deliver(delivery, &scope.token)
            .await
            .map_err(rpc_error)
    }
}

impl Bridge {
    fn resolve<T>(&self, request: &Request<T>) -> Result<Arc<Context>, Status> {
        let token = request
            .metadata()
            .get("x-asoc-call")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(denied)?;
        let context = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .cloned()
            .ok_or_else(denied)?;
        context.budget.spend()?;
        Ok(context)
    }

    async fn submit(
        &self,
        request: Request<SubmitRequest>,
        publish: bool,
    ) -> Result<Response<Receipt>, Status> {
        let ctx = self.resolve(&request)?;
        let follow_on = publish && ctx.kind == Some(Kind::Event);
        if ctx.kind != Some(Kind::Command) && !follow_on {
            return Err(denied());
        }
        let submit = request.into_inner();
        let payload = serde_json::from_slice(&submit.payload_json)
            .map_err(|_| Status::invalid_argument("invalid JSON payload"))?;
        let id = if publish {
            let depth = if follow_on {
                if submit.idempotency_key.is_empty() || ctx.budget.event_depth >= 8 {
                    return Err(Status::failed_precondition(
                        "follow-on event requires a key and remaining depth",
                    ));
                }
                svod_plugin_rbac::authorize_service(
                    &ctx.state,
                    &format!("plugin:{}", ctx.source.instance),
                    "events.publish",
                    &ctx.source.id,
                )
                .await
                .map_err(status)?;
                ctx.budget.event_depth + 1
            } else {
                let actor = ctx.user.as_ref().ok_or_else(denied)?;
                svod_plugin_rbac::authorize(&ctx.state, actor, "events.publish", &ctx.source.id)
                    .await
                    .map_err(status)?;
                0
            };
            dispatch::publish(&ctx.state, &ctx.source, submit, payload, depth as u8).await?
        } else {
            if submit.version != 0 || !submit.idempotency_key.is_empty() {
                return Err(Status::invalid_argument(
                    "event metadata is not valid for a job",
                ));
            }
            dispatch::enqueue(&ctx.state, &ctx.source, &submit.name, payload).await?
        };
        Ok(Response::new(Receipt { id }))
    }
}

#[tonic::async_trait]
impl Host for Bridge {
    async fn invoke(
        &self,
        request: Request<InvokeRequest>,
    ) -> Result<Response<QueryResponse>, Status> {
        let ctx = self.resolve(&request)?;
        let user = ctx.user.as_ref().ok_or_else(denied)?;
        let request = request.into_inner();
        let query = request
            .query
            .ok_or_else(|| Status::invalid_argument("missing query"))?;
        if !ctx.source.services.consumes.iter().any(|op| {
            op.connection == request.connection
                && op.name == query.name
                && op.variant == query.variant
                && op.version == query.version
        }) {
            return Err(denied());
        }
        let snapshot = ctx.state.require::<Registry>().snapshot();
        let target = snapshot
            .connections
            .get(&request.connection)
            .ok_or_else(|| Status::unavailable("dependency stopped"))?;
        let contract = target
            .queries
            .iter()
            .find(|q| {
                q.name == query.name && q.variant == query.variant && q.version == query.version
            })
            .ok_or_else(|| Status::failed_precondition("contract changed"))?;
        let args = serde_json::from_slice(&query.args_json)
            .map_err(|_| Status::invalid_argument("invalid JSON arguments"))?;
        let rows = target
            .call_with_budget(&ctx.state, user, contract, args, Some(ctx.budget.nested()?))
            .await
            .map_err(status)?;
        let rows_json =
            serde_json::to_vec(&rows).map_err(|_| Status::internal("cannot encode rows"))?;
        Ok(Response::new(QueryResponse { rows_json }))
    }

    async fn store(
        &self,
        request: Request<StoreRequest>,
    ) -> Result<Response<StoreResponse>, Status> {
        let ctx = self.resolve(&request)?;
        let plan = ctx.source.services.storage.as_ref().ok_or_else(denied)?;
        let request = request.into_inner();
        let action = Action::try_from(request.action)
            .map_err(|_| Status::invalid_argument("invalid storage operation"))?;
        if ctx.kind.is_none() && !matches!(action, Action::Get | Action::List) {
            return Err(denied());
        }
        let registry = ctx.state.require::<Registry>();
        plan.execute(&registry.pool, ctx.source.instance, request)
            .await
            .map(Response::new)
    }

    async fn enqueue(&self, request: Request<SubmitRequest>) -> Result<Response<Receipt>, Status> {
        self.submit(request, false).await
    }

    async fn publish(&self, request: Request<SubmitRequest>) -> Result<Response<Receipt>, Status> {
        self.submit(request, true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_requests_share_their_parents_budget() -> Result<(), Status> {
        let root = Budget::default();
        let mut branch = root.clone();
        for _ in 0..MAX_HOPS {
            branch = branch.nested()?;
        }
        assert!(branch.nested().is_err());
        for _ in 0..MAX_CALLBACKS {
            branch.spend()?;
        }
        assert_eq!(
            root.spend().err().map(|s| s.code()),
            Some(Code::ResourceExhausted)
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_calls_outside_the_originating_rpc() {
        let bridge = Bridge::default();
        let mut request = Request::new(StoreRequest::default());
        request.metadata_mut().insert(
            "x-asoc-call",
            tonic::metadata::MetadataValue::from_static("expired"),
        );
        assert_eq!(
            bridge.store(request).await.err().map(|s| s.code()),
            Some(Code::PermissionDenied)
        );
        assert_eq!(
            bridge
                .publish(Request::new(SubmitRequest::default()))
                .await
                .err()
                .map(|s| s.code()),
            Some(Code::PermissionDenied)
        );
    }
}
