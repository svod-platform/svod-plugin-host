use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Connection, Query, Registry, Snapshot, bindings, manifest::identifier, storage::StoragePlan,
};
use anyhow::{Result, ensure};
use semver::{Version, VersionReq};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use svod_kernel::{
    AppState,
    domain::access::AuthUser,
    error::{ApiResult, AppError},
    events::EventDefinition,
    storage::internal,
};
use uuid::Uuid;

pub(crate) const NOTIFICATION_HANDLER: &str = "deliver_notification";

mod commands;
mod events;
pub(crate) use commands::{CommandContract, SCHEMA_ARRAYS, SCHEMA_FIELDS, SCHEMA_MAPS};
pub(crate) use events::Events;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Services {
    pub requires: BTreeMap<String, Dependency>,
    pub consumes: Vec<Consumption>,
    #[serde(
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub imports: BTreeMap<String, Import>,
    pub exports: Exports,
    pub commands: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub command_contracts: BTreeMap<String, CommandContract>,
    pub jobs: BTreeSet<String>,
    pub storage: Option<StoragePlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_commit: Option<crate::storage::CommitEvent>,
    pub workflow: bool,
    pub dashboard: bool,
    pub snapshot_sink: bool,
    pub notification_sink: bool,
    #[serde(skip_deserializing, skip_serializing_if = "Events::is_empty")]
    pub events: Events,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dependency {
    package: String,
    version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Import {
    package: String,
    version: String,
    #[serde(default, deserialize_with = "unique_names")]
    pub(crate) queries: BTreeSet<String>,
    #[serde(default, deserialize_with = "unique_names")]
    pub(crate) commands: BTreeSet<String>,
}

impl Import {
    pub(crate) fn matches(&self, target: &Connection) -> bool {
        target.package == self.package
            && VersionReq::parse(&self.version).is_ok_and(|constraint| {
                Version::parse(&target.version).is_ok_and(|v| constraint.matches(&v))
            })
            && self.queries.is_subset(&target.services.exports.queries)
            && self.commands.is_subset(&target.services.exports.commands)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Exports {
    #[serde(deserialize_with = "unique_names")]
    pub(crate) queries: BTreeSet<String>,
    #[serde(deserialize_with = "unique_names")]
    pub(crate) commands: BTreeSet<String>,
    #[serde(deserialize_with = "unique_names")]
    pub(crate) confirm: BTreeSet<String>,
}

fn unique_names<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BTreeSet<String>, D::Error> {
    let names = Vec::<String>::deserialize(deserializer)?;
    let len = names.len();
    let names: BTreeSet<_> = names.into_iter().collect();
    if names.len() != len {
        return Err(de::Error::custom("Duplicate operation name"));
    }
    Ok(names)
}

pub(crate) fn unique_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct UniqueMap<V>(std::marker::PhantomData<V>);

    impl<'de, V: Deserialize<'de>> de::Visitor<'de> for UniqueMap<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a mapping with unique service aliases")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut values = BTreeMap::new();
            while let Some((alias, value)) = map.next_entry::<String, V>()? {
                use std::collections::btree_map::Entry;
                match values.entry(alias) {
                    Entry::Vacant(entry) => {
                        entry.insert(value);
                    }
                    Entry::Occupied(entry) => {
                        return Err(de::Error::custom(format_args!(
                            "Duplicate service alias {}",
                            entry.key()
                        )));
                    }
                }
            }
            Ok(values)
        }
    }

    deserializer.deserialize_map(UniqueMap(std::marker::PhantomData))
}

pub(crate) fn query_key(key: &str) -> Option<(&str, &str)> {
    let (name, variant) = key.split_once('.')?;
    (identifier(name) && identifier(variant)).then_some((name, variant))
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub(crate) struct Consumption {
    pub connection: String,
    pub name: String,
    pub variant: String,
    pub version: u32,
}

impl Services {
    pub fn callbacks(&self) -> bool {
        self.storage.is_some()
            || !self.consumes.is_empty()
            || !self.imports.is_empty()
            || !self.jobs.is_empty()
            || !self.commands.is_empty()
            || !self.events.is_empty()
    }

    pub fn publications(&self, id: &str, instance: Uuid) -> Vec<EventDefinition> {
        self.events
            .publishes
            .iter()
            .map(|event| EventDefinition {
                source: id.into(),
                instance: Some(instance),
                topic: event.topic.clone(),
                version: event.version,
                schema: event.schema.clone(),
            })
            .collect()
    }

    pub fn handler(&self, source: &str, topic: &str, version: u32) -> Option<&str> {
        self.events
            .subscribes
            .iter()
            .find(|event| {
                event.source == source && event.topic == topic && event.version == version
            })
            .map(|event| event.handler.as_str())
    }

    pub fn publishes_event(&self, topic: &str, version: u32) -> bool {
        self.events
            .publishes
            .iter()
            .any(|event| event.topic == topic && event.version == version)
    }

    pub(crate) fn compatible_event_contracts(&self, previous: &Self) -> ApiResult<()> {
        for event in &self.events.publishes {
            if previous.events.publishes.iter().any(|old| {
                old.topic == event.topic
                    && old.version == event.version
                    && old.schema != event.schema
            }) {
                return Err(conflict(format!(
                    "Event contract {} v{} changed without a version change",
                    event.topic, event.version
                )));
            }
        }
        Ok(())
    }

    pub async fn check_handlers(&self, client: &svod_plugin_sdk::Client) -> ApiResult<()> {
        if !self.notification_sink
            && self.commands.is_empty()
            && self.jobs.is_empty()
            && self.events.subscribes.is_empty()
        {
            return Ok(());
        }
        let supported = client
            .describe_handlers()
            .await
            .map_err(|_| AppError::BadGateway("Plugin did not confirm the handler list".into()))?;
        if (self.notification_sink
            && !supported
                .commands
                .iter()
                .any(|name| name == NOTIFICATION_HANDLER))
            || !self.commands.iter().all(|n| supported.commands.contains(n))
            || !self.jobs.iter().all(|n| supported.jobs.contains(n))
            || !self
                .events
                .subscribes
                .iter()
                .all(|s| supported.topics.contains(&s.handler))
        {
            return Err(conflict(
                "Manifest requires a handler missing from the plugin",
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (id, dep) in &self.requires {
            ensure!(
                identifier(id) && identifier(&dep.package),
                "Invalid dependency"
            );
            VersionReq::parse(&dep.version)?;
        }
        for (alias, import) in &self.imports {
            ensure!(
                identifier(alias)
                    && identifier(&import.package)
                    && !self.requires.contains_key(alias)
                    && !self.consumes.iter().any(|op| &op.connection == alias)
                    && !(import.queries.is_empty() && import.commands.is_empty())
                    && import.queries.iter().all(|key| query_key(key).is_some())
                    && import.commands.iter().all(|name| identifier(name)),
                "Invalid service import {alias}"
            );
            VersionReq::parse(&import.version)?;
        }
        ensure!(
            self.exports.confirm.is_subset(&self.exports.commands),
            "Confirmation requires an exported command"
        );
        ensure!(
            self.commands
                .iter()
                .chain(&self.jobs)
                .all(|s| identifier(s)),
            "Invalid command or job name"
        );
        ensure!(
            self.commands.iter().eq(self.command_contracts.keys()),
            "Command capabilities and contracts must declare the same names"
        );
        let mut operations = BTreeSet::new();
        for op in &self.consumes {
            ensure!(
                identifier(&op.connection)
                    && identifier(&op.name)
                    && identifier(&op.variant)
                    && op.version > 0
                    && operations.insert(op),
                "Invalid or duplicate request dependency"
            );
        }
        if let Some(plan) = &self.storage {
            plan.validate()?;
        }
        if self.dashboard {
            ensure!(
                self.storage.is_some()
                    && !self.commands.is_empty()
                    && !self.workflow
                    && !self.snapshot_sink,
                "Dashboard requires storage and commands without snapshot publishing access"
            );
        }
        if self.workflow {
            ensure!(
                self.storage.is_some() && !self.commands.is_empty() && !self.snapshot_sink,
                "Workflow requires its own storage and commands without snapshot ingestion"
            );
        }
        if self.snapshot_sink {
            ensure!(
                ["begin", "ingest", "publish", "abort"]
                    .iter()
                    .all(|&op| self.commands.contains(op)),
                "Snapshot receiver must support the full import lifecycle"
            );
        }
        Ok(())
    }

    pub(crate) fn dependencies<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a str> {
        self.requires
            .keys()
            .map(String::as_str)
            .chain(self.consumes.iter().map(|op| op.connection.as_str()))
            .chain(
                self.events
                    .subscribes
                    .iter()
                    .filter(move |s| !s.is_static() && s.source != id)
                    .map(|s| s.source.as_str()),
            )
    }
}

fn conflict(message: impl Into<String>) -> AppError {
    AppError::Conflict(message.into())
}

fn operation<'a>(
    queries: &'a [Query],
    name: &str,
    variant: &str,
    version: u32,
) -> ApiResult<&'a Query> {
    queries
        .iter()
        .find(|q| q.name == name && q.variant == variant && q.version == version)
        .ok_or_else(|| conflict(format!("Contract {name}.{variant} v{version} not found")))
}

/// Effective access rules for a shared historical sample, captured before reading or invoking it.
pub struct HistoryAccess {
    scope: Value,
    bindings: Vec<(Uuid, i64)>,
}

impl HistoryAccess {
    pub fn scope(&self) -> &Value {
        &self.scope
    }

    pub async fn is_current(&self, state: &AppState, snapshot: &Snapshot) -> ApiResult<bool> {
        let registry = state.require::<Registry>();
        for &(instance, revision) in &self.bindings {
            if bindings::history_revision(&registry, instance).await? != revision {
                return Ok(false);
            }
        }
        Ok(std::ptr::eq(snapshot, registry.snapshot().as_ref()))
    }
}

impl Connection {
    pub async fn authorize_history_dependencies(
        &self,
        state: &AppState,
        user: &AuthUser,
        snapshot: &Snapshot,
    ) -> ApiResult<()> {
        let access = self
            .history_access_for(state, snapshot, None, Some(user))
            .await?;
        if !access.is_current(state, snapshot).await? {
            return Err(conflict("Connections or bindings changed"));
        }
        Ok(())
    }

    pub async fn history_access(
        &self,
        state: &AppState,
        snapshot: &Snapshot,
        query: &Query,
        user: Option<&AuthUser>,
    ) -> ApiResult<HistoryAccess> {
        let query = self.registered(query)?;
        if !self.allows_history(query) {
            return Err(AppError::NotFound);
        }
        let access = self
            .history_access_for(state, snapshot, Some(query), user)
            .await?;
        if !access.is_current(state, snapshot).await? {
            return Err(conflict("Connections or bindings changed"));
        }
        Ok(access)
    }

    pub(crate) fn shareable_history(&self) -> bool {
        // Command discovery is filtered per caller, so its results cannot be shared.
        !self.personal()
            && self
                .services
                .imports
                .values()
                .all(|import| import.commands.is_empty())
    }

    async fn history_access_for(
        &self,
        state: &AppState,
        snapshot: &Snapshot,
        query: Option<&Query>,
        user: Option<&AuthUser>,
    ) -> ApiResult<HistoryAccess> {
        if !snapshot
            .connections
            .get(&self.id)
            .is_some_and(|active| std::ptr::eq(active.as_ref(), self))
        {
            return Err(conflict("Connection changed"));
        }
        let registry = state.require::<Registry>();
        let mut revisions = Vec::new();
        let mut dependencies = Vec::new();
        let mut checked = BTreeSet::from([self.id.as_str()]);
        let mut pending = vec![self];
        while let Some(connection) = pending.pop() {
            if !connection.shareable_history() {
                return Err(AppError::NotFound);
            }
            for op in &connection.services.consumes {
                let dependency = snapshot
                    .connections
                    .get(&op.connection)
                    .ok_or(AppError::NotFound)?
                    .as_ref();
                let target = operation(&dependency.queries, &op.name, &op.variant, op.version)?;
                dependencies.push((dependency, target));
                if checked.insert(dependency.id.as_str()) {
                    pending.push(dependency);
                }
            }
            if !connection.services.imports.is_empty() {
                let (revision, targets) =
                    bindings::history_targets(&registry, snapshot, connection).await?;
                revisions.push((connection.instance, revision));
                let service = svod_plugin_rbac::service_actor(connection.instance);
                for (import, dependency) in targets {
                    for target in &dependency.queries {
                        if import
                            .queries
                            .contains(&format!("{}.{}", target.name, target.variant))
                        {
                            if user.is_some() {
                                dependency.authorize_query(state, &service, target).await?;
                            }
                            dependencies.push((dependency, target));
                        }
                    }
                    if checked.insert(dependency.id.as_str()) {
                        pending.push(dependency);
                    }
                }
            }
        }
        let queries = query
            .map(|query| (self, query))
            .into_iter()
            .chain(dependencies);
        let mut scopes = BTreeMap::<_, (_, BTreeSet<_>)>::new();
        for (connection, operation) in queries {
            if let Some(user) = user {
                connection.authorize_query(state, user, operation).await?;
            }
            if query.is_some() {
                scopes
                    .entry(connection.id.as_str())
                    .or_insert_with(|| (connection.instance, BTreeSet::new()))
                    .1
                    .extend(operation.required_permissions.iter().map(String::as_str));
            }
        }
        Ok(HistoryAccess {
            scope: serde_json::to_value(scopes).map_err(internal)?,
            bindings: revisions,
        })
    }

    pub(crate) fn compatible_with(&self, previous: &Self) -> ApiResult<()> {
        self.services
            .compatible_event_contracts(&previous.services)?;
        for query in &self.queries {
            if let Ok(old) = operation(
                &previous.queries,
                &query.name,
                &query.variant,
                query.version,
            ) && (old.inputs != query.inputs
                || old.fields != query.fields
                || old.relations != query.relations)
            {
                return Err(conflict(format!(
                    "Contract {}.{} changed without a version change",
                    query.name, query.variant
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn check_dependencies(&self, snapshot: &Snapshot) -> ApiResult<()> {
        let active = |id: &str| {
            snapshot
                .connections
                .get(id)
                .ok_or_else(|| conflict(format!("{} requires active connection {id}", self.id)))
        };
        for (id, req) in &self.services.requires {
            let target = active(id)?;
            if target.package != req.package
                || !VersionReq::parse(&req.version).is_ok_and(|constraint| {
                    Version::parse(&target.version).is_ok_and(|v| constraint.matches(&v))
                })
            {
                return Err(conflict(format!(
                    "{id} does not match {} {}",
                    req.package, req.version
                )));
            }
        }
        for op in &self.services.consumes {
            operation(
                &active(&op.connection)?.queries,
                &op.name,
                &op.variant,
                op.version,
            )?;
        }
        for sub in self
            .services
            .events
            .subscribes
            .iter()
            .filter(|s| !s.is_static())
        {
            if !active(&sub.source)?
                .services
                .publishes_event(&sub.topic, sub.version)
            {
                return Err(conflict(format!(
                    "{} does not publish {} v{}",
                    sub.source, sub.topic, sub.version
                )));
            }
        }
        for query in &self.queries {
            for (name, link) in &query.relations {
                // Optional links can point back to a source installed later.
                let Some(target) = snapshot.connections.get(&link.connection) else {
                    continue;
                };
                let remote = operation(&target.queries, &link.name, &link.variant, link.version)?;
                if !link.matches_target(query, remote) {
                    return Err(conflict(format!("Incompatible link keys {name}")));
                }
            }
        }
        Ok(())
    }
}

impl Snapshot {
    pub(crate) fn validate_change(&self, id: &str) -> ApiResult<()> {
        for connection in self.connections.values() {
            connection.check_dependencies(self)?;
        }
        // Only the changed vertex can introduce a hard cycle in a valid snapshot.
        let mut pending = vec![id];
        let mut seen = BTreeSet::new();
        while let Some(next) = pending.pop() {
            if !seen.insert(next) {
                continue;
            }
            if let Some(c) = self.connections.get(next) {
                for dependency in c.services.dependencies(&c.id) {
                    if dependency == id {
                        return Err(conflict("Cyclic connection dependency"));
                    }
                    pending.push(dependency);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    #[ignore = "requires SVOD_TEST_DATABASE_URL (session-local temporary tables)"]
    async fn history_access_is_fenced_even_when_a_binding_is_restored() -> Result<()> {
        use diesel::{sql_query, sql_types::Uuid as SqlUuid};
        use diesel_async::{
            AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection,
            pooled_connection::AsyncDieselConnectionManager,
        };
        use std::{path::PathBuf, sync::Arc};
        use svod_kernel::{platform::Platform, storage::PgPool};

        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(std::env::var(
            "SVOD_TEST_DATABASE_URL",
        )?);
        let pool = PgPool::builder(manager).max_size(1).build()?;
        let source = Uuid::new_v4();
        {
            let mut db = pool.get().await?;
            db.batch_execute("SET search_path = pg_temp").await?;
            for migration in crate::MIGRATIONS {
                db.batch_execute(&migration.sql.replace("CREATE TABLE", "CREATE TEMP TABLE"))
                    .await?;
            }
            sql_query(
                "INSERT INTO plugin_host_connections
                (id,package,version,settings,digest,instance,enabled)
                VALUES ('source','test','1.0.0','{}','',$1,false)",
            )
            .bind::<SqlUuid, _>(source)
            .execute(&mut db)
            .await?;
            sql_query("INSERT INTO plugin_host_bindings (source,bindings) VALUES ($1,'{}')")
                .bind::<SqlUuid, _>(source)
                .execute(&mut db)
                .await?;
        }
        let registry = Arc::new(Registry::load(PathBuf::new(), pool.clone()).await?);
        let mut platform = Platform::new();
        platform.provide(registry.clone());
        let state = Arc::new(platform);
        let snapshot = registry.snapshot();
        let access = HistoryAccess {
            scope: json!({}),
            bindings: vec![(source, bindings::history_revision(&registry, source).await?)],
        };
        assert!(access.is_current(&state, &snapshot).await?);
        {
            let mut db = pool.get().await?;
            db.batch_execute("UPDATE plugin_host_bindings SET bindings = '{\"alias\": null}', revision = DEFAULT;
                UPDATE plugin_host_bindings SET bindings = '{}', revision = DEFAULT;").await?;
        }
        assert!(!access.is_current(&state, &snapshot).await?);
        Ok(())
    }

    #[test]
    fn event_routes_reject_unversioned_declarations_and_require_exact_version() -> Result<()> {
        for old in [
            json!({"publishes": ["changed"]}),
            json!({"subscribes": [{"connection": "upstream", "topic": "changed"}]}),
        ] {
            assert!(serde_json::from_value::<Services>(old).is_err());
        }
        let services = Services {
            events: serde_json::from_value(json!({
                "publishes": [{"type": "analysis.completed", "version": 2, "schema": true}],
                "subscribes": [
                    {"source": "backlog", "type": "item.added", "version": 2, "handler": "on_item"},
                    {"source": "svod.auth", "type": "user.created", "version": 1, "handler": "on_user_created"}
                ]
            }))?,
            ..Default::default()
        };
        services.events.validate()?;
        assert_eq!(
            services.handler("svod.auth", "user.created", 1),
            Some("on_user_created")
        );
        assert_eq!(services.handler("svod.auth", "user.created", 2), None);
        assert_eq!(
            services.handler("backlog", "item.added", 2),
            Some("on_item")
        );
        assert_eq!(services.handler("other", "item.added", 2), None);
        assert!(services.publishes_event("analysis.completed", 2));
        assert!(!services.publishes_event("analysis.completed", 1));
        assert_eq!(
            services.dependencies("consumer").collect::<Vec<_>>(),
            ["backlog"],
        );
        let instance = Uuid::from_u128(42);
        assert!(
            services
                .publications("consumer", instance)
                .contains(&EventDefinition {
                    source: "consumer".into(),
                    instance: Some(instance),
                    topic: "analysis.completed".into(),
                    version: 2,
                    schema: json!(true),
                })
        );
        Ok(())
    }

    #[test]
    fn event_contract_schema_cannot_change_without_a_version_change() -> Result<()> {
        let previous = Services {
            events: serde_json::from_value(json!({
                "publishes": [{"type": "item.added", "version": 1, "schema": {"type": "integer"}}]
            }))?,
            ..Default::default()
        };
        let mut next = previous.clone();
        let event = &mut next.events.publishes[0];
        event.schema = json!({"type": "string"});
        assert!(next.compatible_event_contracts(&previous).is_err());
        next.events.publishes[0].version += 1;
        next.compatible_event_contracts(&previous)?;
        Ok(())
    }

    #[test]
    fn command_contracts_validate_both_sides_of_the_rpc() -> Result<()> {
        let services: Services = serde_json::from_value(json!({
            "commands": ["submit"],
            "command_contracts": {"submit": {
                "version": 1,
                "input": {"type":"object","properties":{"id":{"type":"integer"}},"required":["id"]},
                "output": {"type":"array","items":{"type":"string"}}
            }}
        }))?;
        services.validate()?;
        let contract = &services.command_contracts["submit"];
        assert!(contract.validate_input(&json!({"id": 1})).is_ok());
        assert!(matches!(
            contract.validate_input(&json!({"id": "1"})),
            Err(AppError::BadRequest(_))
        ));
        assert!(contract.validate_output(&json!(["accepted"])).is_ok());
        assert!(matches!(
            contract.validate_output(&json!({"accepted": true})),
            Err(AppError::BadGateway(_))
        ));
        Ok(())
    }

    #[test]
    fn recursion_validates_nested_values_without_same_instance_cycles() -> Result<()> {
        let contract: CommandContract = serde_json::from_value(json!({
            "version":1,
            "input":{
                "$ref":"#/$defs/Node",
                "$defs":{"Node":{
                    "type":"object",
                    "properties":{
                        "name":{"type":"string"},
                        "children":{"type":"array","items":{"$ref":"#/$defs/Node"}}
                    },
                    "required":["name","children"]
                }}
            },
            "output":true
        }))?;
        contract.validate_input(
            &json!({"name":"parent","children":[{"name":"child","children":[]}]}),
        )?;
        assert!(
            contract
                .validate_input(&json!({"name":"parent","children":[{"name":1,"children":[]}]}))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn nonlocal_malformed_and_oversized_command_schemas_are_rejected() {
        let mut deep = json!({"type": "string"});
        for _ in 0..40 {
            deep = json!({"items": deep});
        }
        for schema in [
            json!({"allOf":[{"$ref":"https://example.invalid/schema"}]}),
            json!({"$ref":"#"}),
            json!({"$ref":"#/$defs/unknown","$defs":{}}),
            json!({"$ref":"#/$defs/Node","$defs":{"Node":{"anyOf":[{"$ref":"#/$defs/Node"}]}}}),
            json!({"type":"no_such_type"}),
            json!({"enum":(0..4096).collect::<Vec<_>>()}),
            deep,
        ] {
            let contract = json!({"version":1,"input":schema,"output":true});
            assert!(serde_json::from_value::<CommandContract>(contract).is_err());
        }
    }

    #[test]
    fn repeated_permissions_and_aliases_do_not_get_silently_overwritten() {
        for invalid in [
            r#"{"imports":{"p":{"package":"one","version":"*","commands":["run"]},"p":{"package":"two","version":"*","commands":["run"]}}}"#,
            r#"{"exports":{"commands":["run","run"]}}"#,
        ] {
            assert!(serde_json::from_str::<Services>(invalid).is_err());
        }
    }

    #[test]
    fn invalid_contracts_are_rejected_before_launch() -> Result<()> {
        let op = json!({"connection":"a","name":"list","variant":"by_id","version":1});
        for value in [
            json!({"requires":{"a":{"package":"catalog","version":"not_semver"}}}),
            json!({"consumes":[op,op]}),
            json!({"commands":["a/b"]}),
            json!({"commands":["submit"]}),
            json!({"command_contracts":{"submit":{"version":1,"input":true,"output":true}}}),
            json!({"imports":{"alias":{"package":"upstream","version":"^0.1","queries":["foo.bar.baz"]}}}),
            json!({"imports":{"alias":{"package":"upstream","version":"broken","commands":["run"]}}}),
            json!({"imports":{"alias":{"package":"upstream","version":"^0.1","commands":["run/v1"]}}}),
            json!({"exports":{"confirm":["unexported"]}}),
        ] {
            assert!(
                serde_json::from_value::<Services>(value)?
                    .validate()
                    .is_err()
            );
        }
        Ok(())
    }
}
