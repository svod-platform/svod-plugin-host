use std::{collections::HashSet, sync::Arc};

use diesel::{
    QueryableByName, sql_query,
    sql_types::{Jsonb, Text},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    storage::internal,
};
use svod_plugin_rbac::{
    PermissionDefinition, PermissionInfo, PermissionOwner, PermissionSet, PermissionSnapshot,
    PermissionSource,
};

use crate::{Connection, Query, Registry, Snapshot};

impl PermissionSnapshot for Snapshot {
    fn definitions(&self, scope: &str) -> &[PermissionDefinition] {
        self.connections
            .get(scope)
            .map_or(&[], |c| c.permissions.as_slice())
    }

    fn scopes_for(&self, key: &str) -> HashSet<String> {
        self.connections
            .values()
            .filter(|c| c.permissions.iter().any(|d| d.key == key))
            .map(|c| c.id.clone())
            .collect()
    }
}

impl Connection {
    /// Keep retired keys visible for administration. Only the live snapshot grants access.
    pub(crate) async fn record_permissions(
        &self,
        db: &mut AsyncPgConnection,
    ) -> anyhow::Result<()> {
        if !self.permissions.is_empty() {
            sql_query("INSERT INTO plugin_host_permissions (scope, action, package, description)
                SELECT $1, p.key, $2, p.description FROM jsonb_to_recordset($3) AS p(key text, description text)
                ON CONFLICT (scope, action) DO UPDATE SET description = EXCLUDED.description
                WHERE plugin_host_permissions.description IS DISTINCT FROM EXCLUDED.description")
                .bind::<Text, _>(&self.id).bind::<Text, _>(&self.package)
                .bind::<Jsonb, _>(serde_json::to_value(&self.permissions)?)
                .execute(db).await?;
        }
        Ok(())
    }

    pub async fn authorize_query(
        &self,
        state: &AppState,
        user: &AuthUser,
        query: &Query,
    ) -> ApiResult<&Query> {
        // The caller supplies an identity, not an authoritative permission list.
        let contract = self.registered(query)?;
        if contract.required_permissions.is_empty() {
            Registry::authorize_query_scope(state, user, &self.id).await?;
        } else {
            let access = PermissionSet::load(state, user).await?;
            if !access.allows("queries.execute", &self.id)
                || !access.allows_all(&contract.required_permissions, &self.id)
            {
                return Err(AppError::Forbidden);
            }
        }
        if !state
            .require::<Registry>()
            .snapshot()
            .connections
            .get(&self.id)
            .is_some_and(|active| std::ptr::eq(active.as_ref(), self))
        {
            return Err(AppError::Conflict("Подключение изменилось".into()));
        }
        Ok(contract)
    }
}

#[async_trait::async_trait]
impl PermissionSource for Registry {
    fn permissions(&self) -> Arc<dyn PermissionSnapshot> {
        self.snapshot()
    }

    async fn catalog(&self) -> ApiResult<Vec<PermissionInfo>> {
        #[derive(QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            scope: String,
            #[diesel(sql_type = Text)]
            action: String,
            #[diesel(sql_type = Text)]
            package: String,
            #[diesel(sql_type = Text)]
            description: String,
        }
        let _guard = self.writer.lock().await;
        let rows =
            sql_query("SELECT scope, action, package, description FROM plugin_host_permissions")
                .load::<Row>(&mut self.pool.get().await.map_err(internal)?)
                .await
                .map_err(internal)?;
        let active = self.snapshot();
        Ok(rows
            .into_iter()
            .map(|row| PermissionInfo {
                active: active
                    .definitions(&row.scope)
                    .iter()
                    .any(|p| p.key == row.action),
                key: row.action,
                plugin_id: row.package,
                scope: row.scope,
                description: row.description,
                source: PermissionOwner::Plugin,
            })
            .collect())
    }
}
