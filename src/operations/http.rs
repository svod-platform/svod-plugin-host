use super::*;
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use svod_kernel::session::CurrentUser;
use utoipa::OpenApi;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/operations", get(list))
        .route("/operations/providers", get(list_providers))
        .route("/operations/{connection}/{name}/{version}", get(describe))
        .route(
            "/operations/{connection}/{name}/{version}/validate",
            post(validate),
        )
        .route(
            "/operations/{connection}/{name}/{version}/dry-run",
            post(dry_run),
        )
        .route(
            "/operations/{connection}/{name}/{version}/execute",
            post(execute),
        )
        .route(
            "/operations/{connection}/{name}/{version}/submit",
            post(submit),
        )
        .route("/operations/runs/{id}", get(get_run))
        .route("/operations/runs/{id}/cancel", post(cancel))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list,
        list_providers,
        describe,
        validate,
        dry_run,
        execute,
        submit,
        get_run,
        cancel
    ),
    components(schemas(
        OperationInfo,
        OperationInput,
        OperationValidation,
        OperationCheck,
        OperationPreview,
        JobReceipt,
        TrackedStatus
    ))
)]
pub(crate) struct Doc;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct OperationCheck {
    payload: Value,
}

#[derive(Serialize, ToSchema)]
struct OperationValidation {
    valid: bool,
}

#[utoipa::path(get,path="/api/v1/operations",operation_id="listOperations",tag="Operations",
    responses((status=200,body=[OperationInfo]),(status=401),(status=403),(status=500)))]
async fn list(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<Vec<OperationInfo>>> {
    Ok(Json(Caller::direct(&state, &user).list().await?))
}

#[utoipa::path(get,path="/api/v1/operations/providers",operation_id="listOperationProviders",tag="Operations",
    responses((status=200,body=[String]),(status=401),(status=403),(status=500)))]
async fn list_providers(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> ApiResult<Json<BTreeSet<String>>> {
    Ok(Json(providers(Caller::direct(&state, &user).list().await?)))
}

#[utoipa::path(get,path="/api/v1/operations/{connection}/{name}/{version}",operation_id="describeOperation",tag="Operations",
    params(("connection"=String,Path),("name"=String,Path),("version"=u32,Path)),
    responses((status=200,body=OperationInfo),(status=401),(status=403),(status=404),(status=409),(status=503)))]
async fn describe(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, version)): Path<(String, String, u32)>,
) -> ApiResult<Json<OperationInfo>> {
    Ok(Json(
        Caller::direct(&state, &user)
            .lookup(&id, &name, version)
            .await?
            .describe()?,
    ))
}

#[utoipa::path(post,path="/api/v1/operations/{connection}/{name}/{version}/validate",operation_id="validateOperation",tag="Operations",
    params(("connection"=String,Path),("name"=String,Path),("version"=u32,Path)),request_body=OperationCheck,
    responses((status=200,body=OperationValidation),(status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=503)))]
async fn validate(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, version)): Path<(String, String, u32)>,
    Json(body): Json<OperationCheck>,
) -> ApiResult<Json<OperationValidation>> {
    Caller::direct(&state, &user)
        .lookup(&id, &name, version)
        .await?
        .validate(&body.payload)?;
    Ok(Json(OperationValidation { valid: true }))
}

#[utoipa::path(post,path="/api/v1/operations/{connection}/{name}/{version}/dry-run",operation_id="previewOperation",tag="Operations",
    params(("connection"=String,Path),("name"=String,Path),("version"=u32,Path)),request_body=OperationInput,
    responses((status=200,body=OperationPreview),(status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=503)))]
async fn dry_run(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, version)): Path<(String, String, u32)>,
    Json(body): Json<OperationInput>,
) -> ApiResult<Json<OperationPreview>> {
    let caller = Caller::direct(&state, &user);
    Ok(Json(
        caller
            .lookup(&id, &name, version)
            .await?
            .preview(&caller, body)
            .await?,
    ))
}

#[utoipa::path(post,path="/api/v1/operations/{connection}/{name}/{version}/execute",operation_id="executeOperation",tag="Operations",
    params(("connection"=String,Path),("name"=String,Path),("version"=u32,Path)),request_body=OperationInput,
    responses((status=200,body=Value,content_type="application/json"),(status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=429),(status=502),(status=503)))]
async fn execute(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, version)): Path<(String, String, u32)>,
    Json(body): Json<OperationInput>,
) -> ApiResult<Json<Value>> {
    let caller = Caller::direct(&state, &user);
    Ok(Json(
        caller
            .lookup(&id, &name, version)
            .await?
            .start(&caller, body, Budget::default(), false)
            .await?,
    ))
}

#[utoipa::path(post,path="/api/v1/operations/{connection}/{name}/{version}/submit",operation_id="submitOperation",tag="Operations",
    params(("connection"=String,Path),("name"=String,Path),("version"=u32,Path)),request_body=OperationInput,
    responses((status=202,body=JobReceipt),(status=400),(status=401),(status=403),(status=404),(status=409),(status=422),(status=429),(status=503)))]
async fn submit(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path((id, name, version)): Path<(String, String, u32)>,
    Json(body): Json<OperationInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let caller = Caller::direct(&state, &user);
    Ok((
        StatusCode::ACCEPTED,
        Json(
            caller
                .lookup(&id, &name, version)
                .await?
                .start(&caller, body, Budget::default(), true)
                .await?,
        ),
    ))
}

#[utoipa::path(get,path="/api/v1/operations/runs/{id}",operation_id="getOperationRun",tag="Operations",params(("id"=Uuid,Path)),
    responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=409),(status=503)))]
async fn get_run(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    status(&Caller::direct(&state, &user), id, false)
        .await
        .map(Json)
}

#[utoipa::path(post,path="/api/v1/operations/runs/{id}/cancel",operation_id="cancelOperation",tag="Operations",params(("id"=Uuid,Path)),
    responses((status=200,body=TrackedStatus),(status=401),(status=403),(status=404),(status=409),(status=503)))]
async fn cancel(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TrackedStatus>> {
    status(&Caller::direct(&state, &user), id, true)
        .await
        .map(Json)
}
