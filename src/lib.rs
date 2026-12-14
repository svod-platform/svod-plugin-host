mod api;
mod blobs;
mod bridge;
mod dispatch;
mod events;
mod manifest;
mod openapi;
mod registry;
mod services;
mod settings;
mod storage;

use std::{path::PathBuf, sync::Arc};

use svod_kernel::{
    AppState,
    migrations::Migration,
    platform::Platform,
    plugin::{Plugin, PluginDep, PluginManifest},
    storage::Storage,
};
use utoipa::OpenApi;

pub use manifest::{Query, Relation, Scalar};
pub use registry::{Connection, Registry, Snapshot};

#[async_trait::async_trait]
pub trait QueryHistory: Send + Sync {
    async fn observe(
        &self,
        connection: &Connection,
        query: &Query,
        args: &serde_json::Value,
        rows: &[serde_json::Value],
    ) -> svod_kernel::error::ApiResult<()>;
}

svod_kernel::port!(dyn QueryHistory, "QueryHistory");

pub struct PluginHost {
    root: PathBuf,
}

pub use blobs::ObjectStoreGateway;

impl PluginHost {
    pub fn core(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

const MIGRATIONS: &[Migration] = &[
    Migration::new(
        "001_connections",
        "CREATE TABLE plugin_host_connections (
    id text PRIMARY KEY, package text NOT NULL, version text NOT NULL,
    settings jsonb NOT NULL, digest text NOT NULL
);",
    ),
    Migration::new(
        "002_connection_lifecycle",
        "ALTER TABLE plugin_host_connections
    ADD COLUMN instance uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    ADD COLUMN enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN rollback jsonb;",
    ),
];

#[async_trait::async_trait]
impl Plugin for PluginHost {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "plugin-host",
            name: "PluginHost",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            default_enabled: true,
            deps: &[PluginDep {
                id: "rbac",
                version: "0.1",
            }],
            requires: &["HostStorage", "Session", "JobQueue", "EventBus"],
            provides: &["QueryRegistry"],
            features: &["plugins", "query-registry"],
        }
    }

    fn migrations(&self) -> &'static [Migration] {
        MIGRATIONS
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        let storage = platform.require::<Storage>();
        let pool = storage
            .pool()
            .ok_or_else(|| anyhow::anyhow!("PluginHost требует PostgreSQL"))?;
        let registry = Arc::new(Registry::load(self.root.clone(), pool.clone()).await?);
        platform.provide(registry);
        Ok(())
    }

    fn wire(&self, state: &AppState) {
        dispatch::wire(state);
        events::wire(state);
    }

    fn configure(&self, state: &AppState, _: &svod_kernel::domain::settings::Settings) {
        state.require::<Registry>().configure_events(state);
    }

    fn routes(&self) -> axum::Router<AppState> {
        api::routes()
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        Some(api::Doc::openapi())
    }
}
