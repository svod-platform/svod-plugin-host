mod api;
mod automation;
mod bindings;
mod blobs;
mod bridge;
mod dispatch;
mod events;
mod graph_plan;
mod jobs;
mod manifest;
mod openapi;
mod operations;
mod permissions;
#[cfg(feature = "providers")]
pub mod providers;
mod registry;
mod services;
mod settings;
mod storage;
mod workflow_jobs;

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
pub use openapi::package_openapi;
pub use svod_plugin_protocol::PROTOCOL_VERSION;
pub const UI_SDK_VERSION: u32 = 1;
pub use registry::{Connection, Registry, Snapshot};
pub use services::HistoryAccess;
pub use storage::plan::{
    DatasetKind, DatasetSource, SnapshotCursor, SnapshotEstimate, SnapshotPage, SnapshotQuery,
    supports_snapshot_algebra,
};

#[async_trait::async_trait]
pub trait QueryHistory: Send + Sync {
    async fn read_sample(
        &self,
        state: &AppState,
        user: &svod_kernel::domain::access::AuthUser,
        snapshot: &Snapshot,
        connection: &Connection,
        query: &Query,
        args: &serde_json::Value,
        id: i64,
    ) -> svod_kernel::error::ApiResult<Option<HistorySample>>;

    async fn observe(
        &self,
        access: &HistoryAccess,
        connection: &Connection,
        query: &Query,
        args: &serde_json::Value,
        rows: &[serde_json::Value],
    ) -> svod_kernel::error::ApiResult<()>;
}

svod_kernel::port!(dyn QueryHistory, "QueryHistory");

pub struct HistorySample {
    pub captured_ms: i64,
    pub rows: Vec<serde_json::Value>,
}

#[async_trait::async_trait]
pub trait GraphqlExecutor: Send + Sync {
    async fn saved_template(
        &self,
        state: &AppState,
        user: &svod_kernel::domain::access::AuthUser,
        name: &str,
    ) -> svod_kernel::error::ApiResult<serde_json::Value>;

    async fn execute(
        &self,
        state: &AppState,
        user: &svod_kernel::domain::access::AuthUser,
        operation: serde_json::Value,
        validate_only: bool,
    ) -> svod_kernel::error::ApiResult<serde_json::Value>;
}

svod_kernel::port!(dyn GraphqlExecutor, "GraphqlExecutor");

impl Connection {
    pub fn publishes_event(&self, topic: &str, version: u32) -> bool {
        self.services.publishes_event(topic, version)
    }

    pub async fn execute_command(
        &self,
        state: &AppState,
        user: &svod_kernel::domain::access::AuthUser,
        name: &str,
        payload: &serde_json::Value,
    ) -> svod_kernel::error::ApiResult<serde_json::Value> {
        api::authorize_command(state, user, self, name).await?;
        api::run_command(state, user, self, name, payload).await
    }

    pub fn public_settings(
        &self,
        user: &svod_kernel::domain::access::AuthUser,
    ) -> svod_kernel::error::ApiResult<serde_json::Value> {
        api::admin(user)?;
        Ok(serde_json::json!({"revision": self.launch_id, "values": self.settings.public_values()}))
    }

    pub async fn update_settings(
        &self,
        state: &AppState,
        user: &svod_kernel::domain::access::AuthUser,
        revision: uuid::Uuid,
        values: std::collections::BTreeMap<String, serde_json::Value>,
    ) -> svod_kernel::error::ApiResult<uuid::Uuid> {
        api::admin(user)?;
        if revision != self.launch_id {
            return Err(svod_kernel::error::AppError::Conflict(
                "Settings changed".into(),
            ));
        }
        let registry = state.require::<Registry>();
        let id = self.id.clone();
        let patch = settings::SettingsPatch {
            revision,
            settings: values,
            reset: vec![],
        };
        tokio::spawn(async move { registry.patch(id, patch).await })
            .await
            .map_err(svod_kernel::storage::internal)?
    }
}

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
    Migration::new(
        "004_replica_revision",
        "ALTER TABLE plugin_host_connections ADD COLUMN revision uuid NOT NULL DEFAULT gen_random_uuid();",
    ),
    bindings::MIGRATION,
    automation::MIGRATION,
    operations::MIGRATION,
];

#[async_trait::async_trait]
impl Plugin for PluginHost {
    fn permissions(&self) -> &'static [svod_kernel::plugin::Permission] {
        use svod_kernel::plugin::Permission;
        const ACTIONS: &[Permission] = &[
            Permission::new("queries.execute", "Run connection queries"),
            Permission::new("commands.execute", "Run commands with declared permissions"),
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
            requires: &[
                "HostStorage",
                "Session",
                "JobQueue",
                "EventBus",
                <dyn svod_kernel::jobs::TrackedJobs>::NAME,
                <dyn svod_kernel::cache::Quotas>::NAME,
                <dyn svod_kernel::directory::Directory>::NAME,
            ],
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
            .ok_or_else(|| anyhow::anyhow!("PluginHost requires PostgreSQL"))?;
        let registry = Arc::new(Registry::load(self.root.clone(), pool.clone()).await?);
        platform.provide::<dyn svod_plugin_rbac::PermissionSource>(registry.clone());
        platform.provide::<dyn svod_kernel::plugin::LiveOpenApi>(registry.clone());
        platform.provide_named::<dyn svod_kernel::diagnostics::Probe>(
            "plugin-host",
            registry.clone(),
        )?;
        platform.provide(registry);
        Ok(())
    }

    fn wire(&self, state: &AppState) {
        dispatch::wire(state);
        jobs::wire(state);
        workflow_jobs::wire(state);
        operations::wire(state);
        automation::wire(state);
        events::wire(state);
    }

    fn configure(&self, state: &AppState, _: &svod_kernel::domain::settings::Settings) {
        let registry = state.require::<Registry>();
        registry.configure_events(state);
        registry.sync_started.call_once(|| registry.start_sync());
    }

    fn routes(&self) -> axum::Router<AppState> {
        api::routes()
            .merge(jobs::routes())
            .merge(workflow_jobs::routes())
            .merge(operations::routes())
            .merge(bindings::routes())
            .merge(automation::routes())
            .merge(registry::archive::routes())
    }

    fn openapi(&self) -> Option<utoipa::openapi::OpenApi> {
        let mut doc = api::Doc::openapi();
        doc.merge(jobs::Doc::openapi());
        doc.merge(workflow_jobs::Doc::openapi());
        doc.merge(operations::Doc::openapi());
        doc.merge(bindings::Doc::openapi());
        doc.merge(automation::Doc::openapi());
        doc.merge(registry::archive::Doc::openapi());
        Some(doc)
    }
}
