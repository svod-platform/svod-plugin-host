use serde::Deserialize;
use serde_json::{Map, Value};
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
};
use uuid::Uuid;

use crate::{
    Connection, DatasetKind, DatasetSource, Query, Registry, SnapshotPage, SnapshotQuery,
    bridge::rpc_error,
    storage::plan::{self, Evaluation, SnapshotEstimate},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatasetPageArgs {
    definition: String,
    definition_version: Option<u32>,
    snapshot: Option<Uuid>,
    #[serde(default)]
    filter: Map<String, Value>,
    #[serde(default)]
    include_disappeared: bool,
    limit: Option<u32>,
    left: Option<Value>,
    right: Option<Value>,
}

impl Connection {
    pub fn graph_result_cache_safe(&self) -> bool {
        !self.personal()
            && !self.snapshot_sink()
            && self.services.storage.is_none()
            && self.services.consumes.is_empty()
    }

    fn graph_dataset_kind(&self, query: &Query) -> Option<DatasetKind> {
        if self.package != "dataset"
            || !self.snapshot_sink()
            || self.personal()
            || query.version != 1
            || query.variant != "page"
        {
            return None;
        }
        match query.name.as_str() {
            "records" => Some(DatasetKind::Entity),
            "links" => Some(DatasetKind::Relation),
            _ => None,
        }
    }

    pub fn supports_graph_dataset(&self, query: &Query) -> bool {
        self.graph_dataset_kind(query).is_some()
    }

    pub async fn query_published_snapshot(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: &Value,
        plan: &SnapshotQuery,
    ) -> ApiResult<Option<SnapshotPage>> {
        match self
            .snapshot_operation(state, user, query, args, plan, false)
            .await?
        {
            Some(Evaluation::Page(page)) => Ok(Some(page)),
            Some(Evaluation::Estimate(_)) => {
                Err(AppError::Internal("expected snapshot page".into()))
            }
            None => Ok(None),
        }
    }

    pub async fn explain_published_snapshot(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: &Value,
        plan: &SnapshotQuery,
    ) -> ApiResult<Option<SnapshotEstimate>> {
        match self
            .snapshot_operation(state, user, query, args, plan, true)
            .await?
        {
            Some(Evaluation::Estimate(estimate)) => Ok(Some(estimate)),
            Some(Evaluation::Page(_)) => {
                Err(AppError::Internal("expected snapshot estimate".into()))
            }
            None => Ok(None),
        }
    }

    async fn snapshot_operation(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
        args: &Value,
        plan: &SnapshotQuery,
        explain: bool,
    ) -> ApiResult<Option<Evaluation>> {
        let contract = self.authorize_query(state, user, query).await?;
        let Some(kind) = self.graph_dataset_kind(contract) else {
            return Ok(None);
        };
        contract.validate_args(args)?;
        let input: DatasetPageArgs = serde_json::from_value(args.clone())
            .map_err(|_| AppError::BadRequest("Invalid dataset page arguments".into()))?;
        if input.limit.is_some_and(|limit| !(1..=24).contains(&limit)) {
            return Err(AppError::BadRequest(
                "Dataset source page limit must be 1..=24".into(),
            ));
        }
        let source = DatasetSource {
            definition: input.definition,
            definition_version: input.definition_version,
            snapshot: input.snapshot,
            kind,
            filter: input.filter,
            include_disappeared: input.include_disappeared,
            left: input.left,
            right: input.right,
        };
        let registry = state.require::<Registry>();
        let page = self
            .limited_local_read(state, Some(user), async {
                plan::evaluate(&registry.pool, self.instance, &source, plan, explain)
                    .await
                    .map_err(|error| rpc_error(error.into()))
            })
            .await?;
        self.authorize_query(state, user, contract).await?;
        registry.ensure_current(self).await?;
        Ok(page)
    }
}

impl Registry {
    pub async fn snapshot_dependencies_current(
        &self,
        dependencies: &std::collections::BTreeMap<String, Uuid>,
    ) -> bool {
        if dependencies.is_empty() {
            return true;
        }
        let current = self.snapshot();
        for (id, &expected) in dependencies {
            let Some(connection) = current.connections.get(id) else {
                return false;
            };
            if connection.package != "dataset"
                || !connection.snapshot_sink()
                || !plan::head_matches(&self.pool, connection.instance, expected).await
            {
                return false;
            }
        }
        true
    }
}
