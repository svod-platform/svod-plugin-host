use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use svod_kernel::{
    error::{ApiResult, AppError},
    events::EventDefinition,
};
use uuid::Uuid;

use crate::{Connection, Query, Snapshot, manifest::identifier, storage::StoragePlan};

mod events;
pub(crate) use events::Events;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Services {
    pub requires: BTreeMap<String, Dependency>,
    pub consumes: Vec<Consumption>,
    pub commands: BTreeSet<String>,
    pub jobs: BTreeSet<String>,
    pub storage: Option<StoragePlan>,
    #[serde(skip_deserializing, skip_serializing_if = "Events::is_empty")]
    pub events: Events,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dependency {
    package: String,
    version: String,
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
                    "Изменён контракт события {} v{} без смены версии",
                    event.topic, event.version
                )));
            }
        }
        Ok(())
    }

    pub async fn check_handlers(&self, client: &svod_plugin_sdk::Client) -> ApiResult<()> {
        if self.commands.is_empty() && self.jobs.is_empty() && self.events.subscribes.is_empty() {
            return Ok(());
        }
        let supported = client
            .describe_handlers()
            .await
            .map_err(|_| AppError::BadGateway("Плагин не подтвердил список обработчиков".into()))?;
        if !self.commands.iter().all(|n| supported.commands.contains(n))
            || !self.jobs.iter().all(|n| supported.jobs.contains(n))
            || !self
                .events
                .subscribes
                .iter()
                .all(|s| supported.topics.contains(&s.handler))
        {
            return Err(conflict(
                "Манифест требует обработчик, которого нет в плагине",
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (id, dep) in &self.requires {
            ensure!(
                identifier(id) && identifier(&dep.package),
                "Недопустимая зависимость"
            );
            VersionReq::parse(&dep.version)?;
        }
        ensure!(
            self.commands
                .iter()
                .chain(&self.jobs)
                .all(|s| identifier(s)),
            "Недопустимое имя команды или задания"
        );
        let mut operations = BTreeSet::new();
        for op in &self.consumes {
            ensure!(
                identifier(&op.connection)
                    && identifier(&op.name)
                    && identifier(&op.variant)
                    && op.version > 0
                    && operations.insert(op),
                "Некорректная или повторная зависимость запроса"
            );
        }
        if let Some(plan) = &self.storage {
            plan.validate()?;
        }
        Ok(())
    }

    fn dependencies<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a str> {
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
        .ok_or_else(|| conflict(format!("Не найден контракт {name}.{variant} v{version}")))
}

impl Connection {
    /// All query dependencies that history readers must be authorized to access.
    pub fn history_dependencies<'a>(
        &'a self,
        snapshot: &'a Snapshot,
    ) -> ApiResult<Vec<(&'a Self, &'a Query)>> {
        let mut dependencies = Vec::new();
        if self.services.consumes.is_empty() {
            return Ok(dependencies);
        }
        let mut checked = BTreeSet::from([self.id.as_str()]);
        let mut pending = vec![self];
        while let Some(connection) = pending.pop() {
            for op in &connection.services.consumes {
                let dependency = snapshot
                    .connections
                    .get(&op.connection)
                    .ok_or(AppError::NotFound)?
                    .as_ref();
                let target = operation(&dependency.queries, &op.name, &op.variant, op.version)?;
                dependencies.push((dependency, target));
                if checked.insert(op.connection.as_str()) {
                    pending.push(dependency);
                }
            }
        }
        Ok(dependencies)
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
                    "Изменён контракт {}.{} без смены версии",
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
                .ok_or_else(|| conflict(format!("{} требует активного подключения {id}", self.id)))
        };
        for (id, req) in &self.services.requires {
            let target = active(id)?;
            if target.package != req.package
                || !VersionReq::parse(&req.version).is_ok_and(|constraint| {
                    Version::parse(&target.version).is_ok_and(|v| constraint.matches(&v))
                })
            {
                return Err(conflict(format!(
                    "{id} не соответствует {} {}",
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
                    "{} не публикует {} v{}",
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
                    return Err(conflict(format!("Несовместимые ключи связи {name}")));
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
                        return Err(conflict("Циклическая зависимость подключений"));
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
    fn invalid_contracts_are_rejected_before_launch() -> Result<()> {
        let op = json!({"connection":"a","name":"list","variant":"by_id","version":1});
        for value in [
            json!({"requires":{"a":{"package":"catalog","version":"not_semver"}}}),
            json!({"consumes":[op,op]}),
            json!({"commands":["a/b"]}),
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
