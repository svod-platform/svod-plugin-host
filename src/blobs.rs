use std::{future::Future, time::Duration};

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
    v2::{BlobKey, BlobPut, object_store_client::ObjectStoreClient},
};
use tonic::{Code, Request, Status, transport::Channel};

use crate::Registry;
use svod_kernel::{
    platform::{Platform, Port},
    plugin::{Plugin, PluginDep, PluginManifest},
};
use utoipa::OpenApi;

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
            Permission::new("blobs.read", "Читать файлы и их метаданные"),
            Permission::new("blobs.write", "Загружать и заменять файлы"),
            Permission::new("blobs.delete", "Удалять файлы"),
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

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BYTES: usize = MAX_MESSAGE_BYTES - 2048;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/plugin-host/connections/{id}/blobs/{*key}",
            routing::get(get).head(head).put(put).delete(delete),
        )
        .layer(DefaultBodyLimit::max(MAX_BYTES))
}

fn request<T>(value: T) -> Request<T> {
    let mut request = Request::new(value);
    request.set_timeout(TIMEOUT);
    request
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
        return Err(AppError::BadRequest("Недопустимый ключ объекта".into()));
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
        svod_plugin_rbac::authorize_all(state, user, &id, required).await?;
    }
    let _permit = conn.acquire().await?;
    let _applied = conn.settings.ready().await?;
    tokio::time::timeout(TIMEOUT, run(conn.client.object_store(), key))
        .await
        .map_err(|_| AppError::BadGateway("Хранилище не ответило вовремя".into()))?
        .map(tonic::Response::into_inner)
        .map_err(|status| match status.code() {
            Code::NotFound => AppError::NotFound,
            Code::InvalidArgument => {
                AppError::BadRequest("Некорректный ключ или содержимое".into())
            }
            Code::ResourceExhausted | Code::OutOfRange => {
                AppError::BadRequest("Объект превышает лимит gRPC".into())
            }
            _ => AppError::BadGateway("Хранилище не выполнило операцию".into()),
        })
}

fn metadata(content_type: &str, size: u64) -> ApiResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .map_err(|_| AppError::BadGateway("Недопустимый тип объекта".into()))?,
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
    params(("id"=String,Path),("key"=String,Path)), request_body(content=Vec<u8>,content_type="application/octet-stream"),
    responses((status=204,description="Объект записан"),(status=400),(status=401),(status=403),(status=404),(status=413),(status=502),(status=503)))]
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
            .ok_or_else(|| AppError::BadRequest("Некорректный Content-Type".into()))?,
        None => "application/octet-stream",
    };
    call(
        &state,
        &user,
        path,
        "blobs.write",
        |mut store, key| async move {
            store
                .put(request(BlobPut {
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
    params(("id"=String,Path),("key"=String,Path)),
    responses((status=200,description="Содержимое объекта",body=Vec<u8>,content_type="application/octet-stream"),(status=400),(status=401),(status=403),(status=404),(status=502),(status=503)))]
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
        |mut store, key| async move { store.get(request(BlobKey { key })).await },
    )
    .await?;
    let headers = metadata(&data.content_type, data.data.len() as u64)?;
    let mut response = data.data.into_response();
    *response.headers_mut() = headers;
    Ok(response)
}

#[utoipa::path(head,path="/api/v1/plugin-host/connections/{id}/blobs/{key}",tag="ObjectStore",
    params(("id"=String,Path),("key"=String,Path)),
    responses((status=200,description="Размер и тип объекта"),(status=400),(status=401),(status=403),(status=404),(status=502),(status=503)))]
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
        |mut store, key| async move { store.head(request(BlobKey { key })).await },
    )
    .await?;
    metadata(&info.content_type, info.size)
}

#[utoipa::path(delete,path="/api/v1/plugin-host/connections/{id}/blobs/{key}",tag="ObjectStore",
    params(("id"=String,Path),("key"=String,Path)),
    responses((status=204,description="Объект удалён"),(status=400),(status=401),(status=403),(status=404),(status=502),(status=503)))]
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
        |mut store, key| async move { store.delete(request(BlobKey { key })).await },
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
