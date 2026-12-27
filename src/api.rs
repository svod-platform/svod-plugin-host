use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Serialize;
use serde_json::Value;
use svod_kernel::{
    AppState,
    authz::caps,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    session::CurrentUser,
};
use svod_plugin_protocol::v3::{Delivery, delivery::Kind};
use utoipa::{OpenApi, ToSchema};

use crate::{
    Query, Registry, Scalar,
    manifest::Activation,
    registry::{Action, InstalledPackage, Status, Update},
    settings::{Config, SettingsPatch, SettingsView},
};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/plugin-host/connections", get(connections))
        .route("/events/definitions", get(event_definitions))
        .route("/plugin-host/packages", get(packages))
        .route("/plugin-host/connections/{id}/start", post(start))
        .route("/plugin-host/connections/{id}/services", get(services))
        .route(
            "/plugin-host/connections/{id}/commands/{name}",
            post(command),
        )
        .route("/plugin-host/connections/{id}/stop", post(stop))
        .route("/plugin-host/connections/{id}/restart", post(restart))
        .route("/plugin-host/connections/{id}/reinstall", post(reinstall))
        .route("/plugin-host/connections/{id}/update", post(update))
        .route("/plugin-host/connections/{id}/rollback", post(rollback))
        .route(
            "/plugin-host/packages/{package}/{version}/config",
            get(package_config),
        )
        .route(
            "/plugin-host/connections/{id}/settings",
            get(settings).patch(update_settings),
        )
        .route(
            "/plugin-host/connections/{id}",
            put(activate).delete(deactivate),
        )
        .route("/plugin-host/connections/{id}/openapi.json", get(spec))
        .route("/queries", get(queries))
        .route("/extensions/{id}/{name}/{variant}", post(execute))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        connections,
        event_definitions,
        services,
        command,
        activate,
        deactivate,
        start,
        stop,
        restart,
        reinstall,
        update,
        rollback,
        packages,
        package_config,
        settings,
        update_settings,
        spec,
        queries,
        execute
    ),
    components(schemas(
        Activation,
        Status,
        Update,
        InstalledPackage,
        Discovery,
        ConnectionContract,
        Query,
        Scalar,
        Config,
        SettingsPatch,
        SettingsView
    ))
)]
pub(crate) struct Doc;

pub(super) fn signed_in(user: &AuthUser) -> ApiResult<()> {
    if user.is_guest() || user.uid().is_empty() {
        return Err(AppError::Unauthorized);
    }
    Ok(())
}

pub(super) fn admin(user: &AuthUser) -> ApiResult<()> {
    signed_in(user)?;
    if !user.can(caps::ADMIN) {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

#[utoipa::path(get, path="/api/v1/events/definitions", tag="Events",
    responses((status=200,body=[svod_kernel::events::EventDefinition]),(status=401),(status=503)))]
async fn event_definitions(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<svod_kernel::events::EventDefinition>>> {
    let scopes = svod_plugin_rbac::allowed_scopes(&state, &user, "events.subscribe").await?;
    let bus = state.require::<dyn svod_kernel::events::EventBus>();
    let mut definitions = bus.router().definitions(&state);
    if let Some(scopes) = scopes {
        definitions.retain(|d| scopes.contains(&d.source));
    }
    Ok(Json(definitions))
}

#[utoipa::path(get, path="/api/v1/plugin-host/connections", operation_id="pluginHostConnections", tag="PluginHost",
    responses((status=200, body=[Status]),(status=401),(status=403)))]
async fn connections(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<Status>>> {
    admin(&user)?;
    let registry = state.require::<Registry>();
    Ok(Json(registry.status().await?))
}

#[utoipa::path(get, path="/api/v1/plugin-host/connections/{id}/services", tag="PluginHost",
    params(("id"=String,Path)), responses((status=200,body=Object),(status=401),(status=403),(status=404)))]
async fn services(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    admin(&user)?;
    let snapshot = state.require::<Registry>().snapshot();
    let conn = snapshot.connections.get(&id).ok_or(AppError::NotFound)?;
    let mut services =
        serde_json::to_value(&conn.services).map_err(svod_kernel::storage::internal)?;
    services["command_permissions"] = serde_json::json!(&conn.command_permissions);
    services["ingest_command"] = serde_json::json!(&conn.ingest_command);
    services["ui_permissions"] = serde_json::json!(&conn.ui_permissions);
    services["blob_permissions"] = serde_json::json!(&conn.blob_permissions);
    Ok(Json(services))
}

#[utoipa::path(post, path="/api/v1/plugin-host/connections/{id}/commands/{name}", tag="PluginHost",
    params(("id"=String,Path),("name"=String,Path),
        ("X-Svod-Revision"=Option<String>,Header,nullable=false,description="Connection revision from GET /api/v1/queries")),
    request_body(content=Value,content_type="application/json"),
    responses((status=200,body=Value,content_type="application/json"),(status=400),(status=401),(status=403),(status=404),
        (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),
        (status=409),(status=413,body=String,content_type="text/plain"),
        (status=415,body=String,content_type="text/plain"),
        (status=422,body=String,content_type="text/plain"),(status=500),(status=502),(status=503)))]
async fn command(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> ApiResult<Json<Value>> {
    signed_in(&user)?;
    let snapshot = state.require::<Registry>().snapshot();
    let connection = snapshot.connections.get(&id).ok_or(AppError::NotFound)?;
    with_revision(
        &headers,
        || connection.contract_revision(snapshot.revision),
        connection.execute_command(&state, &user, &name, &payload),
    )
    .await
    .map(Json)
}

pub(super) async fn authorize_command(
    state: &AppState,
    user: &AuthUser,
    connection: &crate::Connection,
    name: &str,
) -> ApiResult<()> {
    let (_, active) =
        Registry::authorized_connection(state, user, &connection.id, "commands.execute", None)
            .await?;
    if !std::ptr::eq(active.as_ref(), connection) || !connection.services.commands.contains(name) {
        return Err(AppError::NotFound);
    }
    match connection.command_permissions.get(name) {
        Some(required) => {
            svod_plugin_rbac::authorize_all(state, user, &connection.id, required).await
        }
        None => admin(user),
    }
}

pub(super) async fn run_command(
    state: &AppState,
    user: &AuthUser,
    connection: &crate::Connection,
    name: &str,
    payload: &Value,
) -> ApiResult<Value> {
    run_command_with_depth(state, user, connection, name, payload, 0).await
}

pub(super) async fn run_command_with_depth(
    state: &AppState,
    user: &AuthUser,
    connection: &crate::Connection,
    name: &str,
    payload: &Value,
    depth: u32,
) -> ApiResult<Value> {
    if crate::bindings::requires_confirmation(connection, name) {
        return Err(AppError::Conflict(
            "Use the operation registry to confirm this command".into(),
        ));
    }
    dispatch_command(
        state,
        user,
        connection,
        name,
        payload,
        uuid::Uuid::new_v4(),
        crate::bridge::Budget::for_event(depth),
    )
    .await
}

pub(super) async fn dispatch_command(
    state: &AppState,
    user: &AuthUser,
    connection: &crate::Connection,
    name: &str,
    payload: &Value,
    id: uuid::Uuid,
    budget: crate::bridge::Budget,
) -> ApiResult<Value> {
    let contract = connection
        .services
        .command_contracts
        .get(name)
        .ok_or(AppError::NotFound)?;
    contract.validate_input(payload)?;
    let delivery = Delivery {
        kind: Kind::Command.into(),
        id: id.to_string(),
        source: connection.id.clone(),
        name: name.into(),
        payload_json: serde_json::to_vec(payload).map_err(svod_kernel::storage::internal)?,
        ..Default::default()
    };
    if delivery.payload_json.len() > svod_plugin_protocol::MAX_MESSAGE_BYTES - 1024 {
        return Err(AppError::BadRequest("Reduce the page size".into()));
    }
    let start = std::time::Instant::now();
    let result = connection
        .deliver_scoped(state, delivery, Some(user), budget)
        .await
        .and_then(|value| {
            contract.validate_output(&value)?;
            Ok(value)
        });
    if connection.services.workflow && name == "run" {
        svod_kernel::telemetry::observe("workflow", "step", start.elapsed(), result.is_ok());
    } else if connection.ingest_command.as_deref() == Some(name) {
        svod_kernel::telemetry::observe("import", "page", start.elapsed(), result.is_ok());
        if result.is_ok()
            && let Some(rows) = payload.get("rows").and_then(Value::as_array)
        {
            svod_kernel::telemetry::count("import.rows", "processed", rows.len() as u64);
        }
    }
    result
}

#[utoipa::path(get, path="/api/v1/plugin-host/packages", tag="PluginHost",
    responses((status=200, body=[InstalledPackage]),(status=401),(status=403)))]
async fn packages(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<InstalledPackage>>> {
    admin(&user)?;
    state.require::<Registry>().installed().await.map(Json)
}

#[utoipa::path(get, path="/api/v1/plugin-host/packages/{package}/{version}/config", tag="PluginHost",
    params(("package"=String,Path),("version"=String,Path)),
    responses((status=200, body=Config),(status=400),(status=401),(status=403)))]
async fn package_config(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((package, version)): Path<(String, String)>,
) -> ApiResult<Json<Config>> {
    admin(&user)?;
    state
        .require::<Registry>()
        .config(package, version)
        .await
        .map(Json)
        .map_err(|error| AppError::BadRequest(error.to_string()))
}

#[utoipa::path(get, path="/api/v1/plugin-host/connections/{id}/settings", tag="PluginHost",
    params(("id"=String,Path)), responses((status=200,body=SettingsView),(status=401),(status=403),(status=404),(status=502),(status=503)))]
async fn settings(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    admin(&user)?;
    let snapshot = state.require::<Registry>().snapshot();
    let conn = snapshot.connections.get(&id).ok_or(AppError::NotFound)?;
    let view = conn.settings.view(&conn.client).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(view)))
}

#[utoipa::path(patch, path="/api/v1/plugin-host/connections/{id}/settings", tag="PluginHost",
    params(("id"=String,Path)), request_body=SettingsPatch,
    responses((status=200,description="New connection settings revision",body=uuid::Uuid,content_type="application/json"),
        (status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=502),(status=503)))]
async fn update_settings(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    Json(patch): Json<SettingsPatch>,
) -> ApiResult<Json<uuid::Uuid>> {
    admin(&user)?;
    let registry = state.require::<Registry>();
    tokio::spawn(async move { registry.patch(id, patch).await })
        .await
        .map_err(svod_kernel::storage::internal)?
        .map(Json)
}

#[utoipa::path(put, path="/api/v1/plugin-host/connections/{id}", tag="PluginHost",
    params(("id"=String,Path)), request_body=Activation,
    responses((status=200, description="Registry revision", body=u64, content_type="application/json"),
        (status=400),(status=401),(status=403),(status=409),(status=502)))]
async fn activate(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    Json(request): Json<Activation>,
) -> ApiResult<Json<u64>> {
    admin(&user)?;
    change(&state, id, Action::Put(request)).await
}

#[utoipa::path(delete, path="/api/v1/plugin-host/connections/{id}", tag="PluginHost",
    params(("id"=String,Path)), responses((status=200, description="Registry revision", body=u64, content_type="application/json"),
        (status=400),(status=401),(status=403),(status=404),(status=409)))]
async fn deactivate(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<Json<u64>> {
    admin(&user)?;
    change(&state, id, Action::Delete).await
}

macro_rules! lifecycle_action {
    ($handler:ident, $action:ident, $path:literal) => {
        #[utoipa::path(post, path=$path, tag="PluginHost", params(("id"=String,Path)),
            responses((status=200, description="Registry revision", body=u64, content_type="application/json"),
                (status=400),(status=401),(status=403),(status=404),(status=409),(status=502)))]
        async fn $handler(
            State(state): State<AppState>,
            CurrentUser(user): CurrentUser,
            Path(id): Path<String>,
        ) -> ApiResult<Json<u64>> {
            admin(&user)?;
            change(&state, id, Action::$action).await
        }
    };
}

lifecycle_action!(start, Start, "/api/v1/plugin-host/connections/{id}/start");
lifecycle_action!(stop, Stop, "/api/v1/plugin-host/connections/{id}/stop");
lifecycle_action!(
    restart,
    Restart,
    "/api/v1/plugin-host/connections/{id}/restart"
);
lifecycle_action!(
    reinstall,
    Reinstall,
    "/api/v1/plugin-host/connections/{id}/reinstall"
);
lifecycle_action!(
    rollback,
    Rollback,
    "/api/v1/plugin-host/connections/{id}/rollback"
);

#[utoipa::path(post, path="/api/v1/plugin-host/connections/{id}/update", tag="PluginHost",
    params(("id"=String,Path)), request_body=Update,
    responses((status=200, description="Registry revision", body=u64, content_type="application/json"),
        (status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=502)))]
async fn update(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    Json(request): Json<Update>,
) -> ApiResult<Json<u64>> {
    admin(&user)?;
    change(&state, id, Action::Update(request)).await
}

async fn change(state: &AppState, id: String, action: Action) -> ApiResult<Json<u64>> {
    let registry = state.require::<Registry>();
    // The client may disconnect between the database commit and publication.
    tokio::spawn(async move { registry.transition(id, action).await })
        .await
        .map_err(svod_kernel::storage::internal)?
        .map(Json)
}

#[utoipa::path(get, path="/api/v1/plugin-host/connections/{id}/openapi.json", tag="PluginHost",
    params(("id"=String,Path)), responses((status=200,description="Connection OpenAPI",body=Object),
        (status=401),(status=403),(status=404),(status=500)))]
async fn spec(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let access = svod_plugin_rbac::PermissionSet::load(&state, &user).await?;
    let snapshot = state.require::<Registry>().snapshot();
    let can_query = access.allows("queries.execute", &id);
    let is_admin = user.can(caps::ADMIN);
    let connection = snapshot.connections.get(&id);
    if !can_query && !connection.is_some_and(|c| c.has_visible_commands(&access, is_admin)) {
        return Err(AppError::Forbidden);
    }
    let connection = connection.ok_or(AppError::NotFound)?;
    Ok((
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(connection.visible_document(&access, is_admin)),
    )
        .into_response())
}

#[derive(Serialize, ToSchema)]
struct ConnectionContract {
    package: String,
    version: String,
    /// Opaque value for the X-Svod-Revision request header.
    revision: String,
    fingerprint: String,
}

#[derive(Serialize, ToSchema)]
struct Discovery {
    revision: u64,
    connections: BTreeMap<String, Vec<Query>>,
    contracts: BTreeMap<String, ConnectionContract>,
}

#[utoipa::path(get, path="/api/v1/queries", operation_id="queries", tag="PluginHost",
    responses((status=200, body=Discovery),(status=401),(status=500)))]
async fn queries(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Discovery>> {
    signed_in(&user)?;
    let current = state.require::<Registry>().snapshot();
    let access = svod_plugin_rbac::PermissionSet::load(&state, &user).await?;
    let mut connections = BTreeMap::new();
    let mut contracts = BTreeMap::new();
    let is_admin = user.can(caps::ADMIN);
    for connection in current.connections.values() {
        let can_query = access.allows("queries.execute", &connection.id);
        let mut queries = Vec::new();
        for contract in connection
            .queries
            .iter()
            .filter(|q| can_query && access.allows_all(&q.required_permissions, &connection.id))
        {
            let mut query = contract.clone();
            query.relations.retain(|_, link| {
                access.allows("queries.execute", &link.connection)
                    && current
                        .connections
                        .get(&link.connection)
                        .is_some_and(|target| {
                            target.queries.iter().any(|q| {
                                link.matches_target(contract, q)
                                    && access.allows_all(&q.required_permissions, &link.connection)
                            })
                        })
            });
            queries.push(query);
        }
        if !queries.is_empty() || connection.has_visible_commands(&access, is_admin) {
            contracts.insert(
                connection.id.clone(),
                ConnectionContract {
                    package: connection.package.clone(),
                    version: connection.version.clone(),
                    revision: connection.contract_revision(current.revision),
                    fingerprint: connection.ui_fingerprint(),
                },
            );
            connections.insert(connection.id.clone(), queries);
        }
    }
    Ok(Json(Discovery {
        revision: current.revision,
        connections,
        contracts,
    }))
}

pub(crate) const REVISION_HEADER: &str = "X-Svod-Revision";

pub(crate) fn execution_operation() -> utoipa::openapi::path::Operation {
    <__path_execute as utoipa::Path>::operation()
}

pub(crate) fn command_operation() -> utoipa::openapi::path::Operation {
    <__path_command as utoipa::Path>::operation()
}

#[utoipa::path(post, path="/api/v1/extensions/{id}/{name}/{variant}", operation_id="executeExtension", tag="PluginHost",
    params(("id"=String,Path),("name"=String,Path),("variant"=String,Path),
        ("X-Svod-Revision"=Option<String>,Header,nullable=false,description="Connection revision from GET /api/v1/queries")),
    request_body=Object,
    responses((status=200,description="Result rows",body=[Object]),
        (status=202,description="Query queued",body=inline(crate::jobs::JobReceipt)),
        (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),
        (status=400),(status=401),(status=403),(status=404),(status=409,description="Connection changed or a conflict occurred during execution"),
        (status=413,body=String,content_type="text/plain"),
        (status=415,body=String,content_type="text/plain"),
        (status=422,body=String,content_type="text/plain"),(status=500),(status=502),(status=503)))]
async fn execute(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, variant)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(args): Json<Value>,
) -> ApiResult<Response> {
    signed_in(&user)?;
    let current = state.require::<Registry>().snapshot();
    let connection = current.connections.get(&id).ok_or(AppError::NotFound)?;
    with_revision(
        &headers,
        || connection.contract_revision(current.revision),
        async {
            let query = connection
                .queries
                .iter()
                .find(|q| q.publish && q.name == name && q.variant == variant)
                .ok_or(AppError::NotFound)?;
            match connection
                .call_with_budget(&state, &user, query, &args, None)
                .await
            {
                Ok(rows) => Ok(Json(rows).into_response()),
                Err(AppError::RateLimited(_)) => {
                    let receipt = crate::jobs::defer_query(
                        &state,
                        &user,
                        connection,
                        query,
                        args,
                        current.revision,
                    )
                    .await?;
                    Ok((StatusCode::ACCEPTED, Json(receipt)).into_response())
                }
                Err(error) => Err(error),
            }
        },
    )
    .await
}

async fn with_revision<T>(
    headers: &HeaderMap,
    expected: impl FnOnce() -> String,
    execute: impl Future<Output = ApiResult<T>>,
) -> ApiResult<T> {
    let supplied = headers.get_all(REVISION_HEADER);
    let mut supplied = supplied.iter();
    if let Some(token) = supplied.next()
        && (supplied.next().is_some() || token.as_bytes() != expected().as_bytes())
    {
        return Err(AppError::Conflict("connection registry changed".into()));
    }
    execute.await
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use axum::http::{HeaderName, HeaderValue};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::registry::contract_revision;

    #[tokio::test]
    async fn stale_or_duplicate_revision_never_executes() -> anyhow::Result<()> {
        let header = HeaderName::from_bytes(REVISION_HEADER.as_bytes())?;
        let launch_id = Uuid::from_u128(1);
        let revision = u64::MAX;
        let expected = || contract_revision(revision, launch_id);
        let calls = Cell::new(0);
        let execute = || async {
            calls.set(calls.get() + 1);
            Ok(())
        };

        // These adjacent revisions round to the same JavaScript number.
        for stale in [
            contract_revision(revision - 1, launch_id),
            contract_revision(revision, Uuid::from_u128(2)),
            String::new(),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header.clone(), HeaderValue::from_str(&stale)?);
            assert!(matches!(
                with_revision(&headers, expected, execute()).await,
                Err(AppError::Conflict(_))
            ));
        }

        let mut headers = HeaderMap::new();
        let token = HeaderValue::from_str(&expected())?;
        headers.insert(header.clone(), token.clone());
        headers.append(header.clone(), token.clone());
        assert!(matches!(
            with_revision(&headers, expected, execute()).await,
            Err(AppError::Conflict(_))
        ));
        assert_eq!(calls.get(), 0);

        headers.insert(header, token);
        with_revision(&headers, expected, execute()).await?;
        with_revision(&HeaderMap::new(), expected, execute()).await?;
        assert_eq!(calls.get(), 2);
        Ok(())
    }

    #[test]
    fn static_plugin_contracts_describe_the_existing_routes() -> anyhow::Result<()> {
        let doc = serde_json::to_value(Doc::openapi())?;
        let command = &doc["paths"]["/api/v1/plugin-host/connections/{id}/commands/{name}"]["post"];
        let revision = command["parameters"]
            .as_array()
            .and_then(|params| params.iter().find(|param| param["name"] == REVISION_HEADER))
            .ok_or_else(|| anyhow::anyhow!("Missing command revision parameter"))?;
        assert_eq!(revision["in"], "header");
        assert_ne!(revision["required"], true);
        assert!(command["responses"].get("409").is_some());

        let contracts = &doc["components"]["schemas"]["ConnectionContract"]["properties"];
        assert_eq!(contracts["fingerprint"]["type"], "string");
        let extension = &doc["paths"]["/api/v1/extensions/{id}/{name}/{variant}"]["post"];
        assert_eq!(extension["operationId"], "executeExtension");
        assert_eq!(
            extension["requestBody"]["content"]["application/json"]["schema"]["type"],
            "object"
        );
        let rows = &extension["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(rows["type"], "array");
        assert_eq!(rows["items"]["type"], "object");
        assert!(extension["responses"].get("409").is_some());

        let queries = &doc["paths"]["/api/v1/queries"]["get"];
        assert_eq!(queries["operationId"], "queries");
        let schemas = &doc["components"]["schemas"];
        let required = schemas["Discovery"]["required"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing required discovery fields"))?;
        assert!(
            ["revision", "connections", "contracts"]
                .iter()
                .all(|name| required.contains(&json!(name)))
        );
        assert_eq!(
            schemas["ConnectionContract"]["properties"]["revision"]["type"],
            "string"
        );
        assert_eq!(
            schemas["Query"]["properties"]["inputs"]["additionalProperties"]["$ref"],
            "#/components/schemas/Scalar"
        );
        assert!(schemas.get("Scalar").is_some());
        Ok(())
    }
}
