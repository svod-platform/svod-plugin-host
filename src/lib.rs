mod api;
mod blobs;
mod bridge;
mod dispatch;
mod events;
mod manifest;
mod openapi;
mod permissions;
mod registry;
mod services;
mod settings;
mod storage;

use std::{path::PathBuf, sync::Arc};

use svod_kernel::{
    AppState,
    migrations::Migration,
    platform::{Platform, Port},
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
        snapshot: &Snapshot,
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
    Migration::new(
        "003_permission_catalog",
        "CREATE TABLE plugin_host_permissions (
            scope text NOT NULL, action text NOT NULL, package text NOT NULL,
            description text NOT NULL, PRIMARY KEY (scope, action)
        );",
    ),
];

#[async_trait::async_trait]
impl Plugin for PluginHost {
    fn permissions(&self) -> &'static [svod_kernel::plugin::Permission] {
        use svod_kernel::plugin::Permission;
        const ACTIONS: &[Permission] = &[
            Permission::new("queries.execute", "Запускать запросы подключения"),
            Permission::new(
                "commands.execute",
                "Запускать команды с объявленными разрешениями",
            ),
        ];
        ACTIONS
    }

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
            provides: &[
                Registry::NAME,
                <dyn svod_plugin_rbac::PermissionSource>::NAME,
                <dyn svod_kernel::plugin::LiveOpenApi>::NAME,
            ],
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
        platform.provide::<dyn svod_plugin_rbac::PermissionSource>(registry.clone());
        platform.provide::<dyn svod_kernel::plugin::LiveOpenApi>(registry.clone());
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
