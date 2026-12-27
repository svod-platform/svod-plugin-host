use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing,
};
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    session::CurrentUser,
};
use svod_plugin_protocol::{
    MAX_MESSAGE_BYTES,
    v3::{BlobKey, BlobPut, object_store_client::ObjectStoreClient},
};
use tonic::{Code, Request, Status, transport::Channel};

use crate::Registry;
use svod_kernel::{
    platform::{Platform, Port},
    plugin::{Plugin, PluginDep, PluginManifest},
};
use utoipa::{
    OpenApi, PartialSchema, ToSchema,
    openapi::{KnownFormat, ObjectBuilder, RefOr, Schema, SchemaFormat, Type},
};

pub struct ObjectStoreGateway;
svod_kernel::port!(ObjectStoreGateway, "ObjectStoreGateway");

#[derive(OpenApi)]
#[openapi(paths(put, get, head, delete))]
pub(super) struct Doc;

#[async_trait::async_trait]
impl Plugin for ObjectStoreGateway {
    fn permissions(&self) -> &'static [svod_kernel::plugin::Permission] {
        use svod_kernel::plugin::Permission;
        const ACTIONS: &[Permission] = &[
            Permission::new("blobs.read", "Read files and their metadata"),
            Permission::new("blobs.write", "Upload and replace files"),
            Permission::new("blobs.delete", "Delete files"),
        ];
        ACTIONS
    }

    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "object-store-gateway",
            name: "Object Store Gateway",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            deps: &[PluginDep {
                id: "plugin-host",
                version: "0.1",
            }],
            default_enabled: true,
            requires: &[Registry::NAME],
            provides: &[Self::NAME],
            features: &["object-store"],
        }
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        platform.provide(std::sync::Arc::new(Self));
        Ok(())
    }

    fn routes(&self) -> Router<AppState> {
        routes()
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        Some(Doc::openapi())
    }
}

const MAX_BYTES: usize = MAX_MESSAGE_BYTES - 2048;

pub(crate) struct BlobBytes;

impl PartialSchema for BlobBytes {
    fn schema() -> RefOr<Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Binary)))
            .into()
    }
}

impl ToSchema for BlobBytes {}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/plugin-host/connections/{id}/blobs/{*key}",
            routing::get(get).head(head).put(put).delete(delete),
        )
        .layer(DefaultBodyLimit::max(MAX_BYTES))
}

async fn call<T, F>(
    state: &AppState,
    user: &AuthUser,
    (id, key): (String, String),
    action: &str,
    run: impl FnOnce(ObjectStoreClient<Channel>, String) -> F,
) -> ApiResult<T>
where
    F: Future<Output = Result<tonic::Response<T>, Status>>,
{
    svod_plugin_rbac::authorize(state, user, action, &id).await?;
    if key.len() > 1024
        || key.contains(['\\', '\0'])
        || key.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(AppError::BadRequest("Invalid object key".into()));
    }
    let conn = state
        .require::<Registry>()
        .snapshot()
        .connections
        .get(&id)
        .filter(|c| c.object_store)
        .cloned()
        .ok_or(AppError::NotFound)?;
    if let Some(required) = conn.blob_permissions.get(action) {
        if required.iter().any(|key| {
            !conn
                .permissions
                .iter()
                .any(|permission| permission.key == *key)
        }) {
            return Err(AppError::Forbidden);
        }
        svod_plugin_rbac::authorize_all(state, user, &id, required).await?;
    }
    conn.limited(state, Some(user), async {
        run(conn.client.object_store(), key)
            .await
            .map(tonic::Response::into_inner)
            .map_err(|status| match status.code() {
                Code::ResourceExhausted => match svod_plugin_sdk::retry_after(&status) {
                    Some(wait) => AppError::UpstreamRateLimited(wait),
                    None => AppError::BadRequest("Object exceeds gRPC limit".into()),
                },
                Code::NotFound => AppError::NotFound,
                Code::InvalidArgument => AppError::BadRequest("Invalid key or content".into()),
                Code::OutOfRange => AppError::BadRequest("Object exceeds gRPC limit".into()),
                _ => AppError::BadGateway("Storage did not perform the operation".into()),
            })
    })
    .await
}

fn metadata(content_type: &str, size: u64) -> ApiResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .map_err(|_| AppError::BadGateway("Invalid object type".into()))?,
    );
    headers.insert(header::CONTENT_LENGTH, size.into());
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(headers)
}

#[utoipa::path(put,path="/api/v1/plugin-host/connections/{id}/blobs/{key}",tag="ObjectStore",
    params(("id"=String,Path),("key"=String,Path,description="Object key; may contain /")),
    request_body(content=inline(BlobBytes),content_type="application/octet-stream",
        description="Object bytes. Content-Type is preserved; defaults to application/octet-stream."),
    responses((status=204,description="Object written"),(status=400),(status=401),(status=403),(status=404),
        (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),
        (status=413,body=String,content_type="text/plain"),(status=500),(status=502),(status=503)))]
pub(super) async fn put(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let content_type = match headers.get(header::CONTENT_TYPE) {
        Some(value) => value
            .to_str()
            .ok()
            .filter(|v| !v.is_empty() && v.len() <= 255)
            .ok_or_else(|| AppError::BadRequest("Invalid Content-Type".into()))?,
        None => "application/octet-stream",
    };
    call(
        &state,
        &user,
        path,
        "blobs.write",
        |mut store, key| async move {
            store
                .put(Request::new(BlobPut {
                    key,
                    content_type: content_type.into(),
                    data: body.into(),
                }))
                .await
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get,path="/api/v1/plugin-host/connections/{id}/blobs/{key}",tag="ObjectStore",
    params(("id"=String,Path),("key"=String,Path,description="Object key; may contain /")),
    responses((status=200,description="Object contents",body=inline(BlobBytes),content_type="*/*",
        headers(("Content-Type"=String),("Content-Length"=u64))),
        (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),
        (status=400),(status=401),(status=403),(status=404),(status=500),(status=502),(status=503)))]
pub(super) async fn get(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(path): Path<(String, String)>,
) -> ApiResult<Response> {
    let data = call(
        &state,
        &user,
        path,
        "blobs.read",
        |mut store, key| async move { store.get(Request::new(BlobKey { key })).await },
    )
    .await?;
    let headers = metadata(&data.content_type, data.data.len() as u64)?;
    let mut response = data.data.into_response();
    *response.headers_mut() = headers;
    Ok(response)
}

#[utoipa::path(head,path="/api/v1/plugin-host/connections/{id}/blobs/{key}",tag="ObjectStore",
    params(("id"=String,Path),("key"=String,Path,description="Object key; may contain /")),
    responses((status=200,description="Object size and type, without the body",
        headers(("Content-Type"=String),("Content-Length"=u64))),
        (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),
        (status=400),(status=401),(status=403),(status=404),(status=500),(status=502),(status=503)))]
pub(super) async fn head(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(path): Path<(String, String)>,
) -> ApiResult<HeaderMap> {
    let info = call(
        &state,
        &user,
        path,
        "blobs.read",
        |mut store, key| async move { store.head(Request::new(BlobKey { key })).await },
    )
    .await?;
    metadata(&info.content_type, info.size)
}

#[utoipa::path(delete,path="/api/v1/plugin-host/connections/{id}/blobs/{key}",tag="ObjectStore",
    params(("id"=String,Path),("key"=String,Path,description="Object key; may contain /")),
    responses((status=204,description="Object deleted"),(status=400),(status=401),(status=403),(status=404),
        (status=429,body=svod_kernel::error::ErrorBody,headers(("Retry-After"=u32))),
        (status=500),(status=502),(status=503)))]
pub(super) async fn delete(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(path): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let result = call(
        &state,
        &user,
        path,
        "blobs.delete",
        |mut store, key| async move { store.delete(Request::new(BlobKey { key })).await },
    )
    .await?;
    if !result.deleted {
        return Err(AppError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PluginHost;
    use svod_kernel::plugin::PluginRegistry;

    #[test]
    fn only_gateway_publishes_blob_operations() -> anyhow::Result<()> {
        let path = "/api/v1/plugin-host/connections/{id}/blobs/{key}";
        let mut registry = PluginRegistry::new([]);
        registry.register(Box::new(PluginHost::core("packages")));
        let core = registry.enabled_openapi();
        assert!(!core.paths.paths.contains_key(path));
        assert!(core.paths.paths.contains_key("/api/v1/queries"));
        assert!(
            core.paths
                .paths
                .contains_key("/api/v1/plugin-host/connections/{id}/rollback")
        );
        registry.register(Box::new(ObjectStoreGateway));
        let full = registry.enabled_openapi();
        let blob = &full.paths.paths[path];
        assert!(
            blob.put.is_some()
                && blob.get.is_some()
                && blob.head.is_some()
                && blob.delete.is_some()
        );
        Ok(())
    }
}
