use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::header,
    response::IntoResponse,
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
use svod_plugin_protocol::v2::{Delivery, delivery::Kind};
use utoipa::{OpenApi, ToSchema};

use crate::{
    Query, Registry,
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
        queries
    ),
    components(schemas(
        Activation,
        Status,
        Update,
        InstalledPackage,
        Discovery,
        Query,
        Config,
        SettingsPatch,
        SettingsView
    ))
)]
pub(crate) struct Doc;

fn signed_in(user: &AuthUser) -> ApiResult<()> {
    if user.is_guest() || user.uid().is_empty() {
        return Err(AppError::Unauthorized);
    }
    Ok(())
}

fn admin(user: &AuthUser) -> ApiResult<()> {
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
    services["ui_permissions"] = serde_json::json!(&conn.ui_permissions);
    services["blob_permissions"] = serde_json::json!(&conn.blob_permissions);
    Ok(Json(services))
}

#[utoipa::path(post, path="/api/v1/plugin-host/connections/{id}/commands/{name}", tag="PluginHost",
    params(("id"=String,Path),("name"=String,Path)), request_body=Object,
    responses((status=200,body=Object),(status=400),(status=401),(status=403),(status=404),(status=409),(status=502),(status=503)))]
async fn command(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name)): Path<(String, String)>,
    Json(payload): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (_, connection) =
        Registry::authorized_connection(&state, &user, &id, "commands.execute", None).await?;
    if !connection.services.commands.contains(&name) {
        return Err(AppError::NotFound);
    }
    match connection.command_permissions.get(&name) {
        Some(required) => svod_plugin_rbac::authorize_all(&state, &user, &id, required).await?,
        None => admin(&user)?,
    }
    let delivery = Delivery {
        kind: Kind::Command.into(),
        id: uuid::Uuid::new_v4().to_string(),
        source: id,
        name,
        payload_json: serde_json::to_vec(&payload).map_err(svod_kernel::storage::internal)?,
        ..Default::default()
    };
    let _permit = connection.acquire().await?;
    let _settings = connection.settings.ready().await?;
    connection
        .deliver(&state, delivery, Some(&user))
        .await
        .map(Json)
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
    responses((status=200,description="Новая ревизия настроек подключения",body=uuid::Uuid),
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
    responses((status=200, description="Ревизия реестра", body=u64),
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
    params(("id"=String,Path)), responses((status=200, description="Ревизия реестра", body=u64),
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
            responses((status=200, description="Ревизия реестра", body=u64),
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
    responses((status=200, description="Ревизия реестра", body=u64),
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
    params(("id"=String,Path)), responses((status=200, description="OpenAPI подключения"),(status=401),(status=403),(status=404)))]
async fn spec(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let access = svod_plugin_rbac::PermissionSet::load(&state, &user).await?;
    if !access.allows("queries.execute", &id) {
        return Err(AppError::Forbidden);
    }
    let snapshot = state.require::<Registry>().snapshot();
    let connection = snapshot.connections.get(&id).ok_or(AppError::NotFound)?;
    Ok((
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(connection.visible_document(&access)),
    )
        .into_response())
}

#[derive(Serialize, ToSchema)]
struct Discovery {
    revision: u64,
    connections: BTreeMap<String, Vec<Query>>,
}

#[utoipa::path(get, path="/api/v1/queries", tag="PluginHost",
    responses((status=200, body=Discovery),(status=401)))]
async fn queries(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Discovery>> {
    signed_in(&user)?;
    let current = state.require::<Registry>().snapshot();
    let access = svod_plugin_rbac::PermissionSet::load(&state, &user).await?;
    let mut connections = BTreeMap::new();
    for connection in current
        .connections
        .values()
        .filter(|c| access.allows("queries.execute", &c.id))
    {
        let mut queries = Vec::new();
        for contract in connection
            .queries
            .iter()
            .filter(|q| access.allows_all(&q.required_permissions, &connection.id))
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
        if !queries.is_empty() {
            connections.insert(connection.id.clone(), queries);
        }
    }
    Ok(Json(Discovery {
        revision: current.revision,
        connections,
    }))
}

async fn execute(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, variant)): Path<(String, String, String)>,
    Json(args): Json<Value>,
) -> ApiResult<Json<Vec<Value>>> {
    signed_in(&user)?;
    let current = state.require::<Registry>().snapshot();
    let connection = current.connections.get(&id).ok_or(AppError::NotFound)?;
    let query = connection
        .queries
        .iter()
        .find(|q| q.publish && q.name == name && q.variant == variant)
        .ok_or(AppError::NotFound)?;
    connection.call(&state, &user, query, args).await.map(Json)
}
