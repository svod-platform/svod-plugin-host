use std::sync::Arc;

use anyhow::{Context, ensure};
use svod_kernel::{
    AppState,
    error::{ApiResult, AppError},
    events::{EventBus, EventDefinition, EventModule, EventOrigin, EventTarget, Publication},
};
use svod_plugin_protocol::v3::{Delivery, delivery::Kind};
use uuid::Uuid;

use crate::{Connection, Registry, Snapshot, dispatch};

struct PluginEvents;

pub(crate) fn wire(state: &AppState) {
    state
        .require::<dyn EventBus>()
        .router()
        .register(Arc::new(PluginEvents));
}

fn publisher<'a>(snapshot: &'a Snapshot, event: &Publication) -> Option<&'a Connection> {
    let source = snapshot.connections.get(&event.source)?;
    (Some(source.instance) == event.instance
        && source.services.publishes_event(&event.topic, event.version))
    .then_some(source)
}

async fn authorized(state: &AppState, target: &Connection, event: &Publication) -> ApiResult<bool> {
    match svod_plugin_rbac::authorize_service(
        state,
        &format!("plugin:{}", target.instance),
        "events.subscribe",
        &event.source,
    )
    .await
    {
        Ok(()) => Ok(true),
        Err(AppError::Forbidden) => Ok(false),
        Err(error) => Err(error),
    }
}

fn check_source(snapshot: &Snapshot, event: &Publication) -> ApiResult<()> {
    if event.instance.is_some() && publisher(snapshot, event).is_none() {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

#[async_trait::async_trait]
impl EventModule for PluginEvents {
    fn name(&self) -> &'static str {
        "plugin-host"
    }

    fn has_origin(&self, state: &AppState, origin: &EventOrigin) -> bool {
        state
            .require::<Registry>()
            .snapshot()
            .connections
            .get(&origin.source)
            .is_some_and(|conn| {
                Some(conn.instance) == origin.instance
                    && conn.services.publishes_event(&origin.topic, origin.version)
            })
    }

    fn definitions(&self, state: &AppState) -> Vec<EventDefinition> {
        state
            .require::<Registry>()
            .snapshot()
            .connections
            .values()
            .flat_map(|conn| conn.services.publications(&conn.id, conn.instance))
            .collect()
    }

    fn definition(&self, state: &AppState, event: &Publication) -> Option<EventDefinition> {
        let snapshot = state.require::<Registry>().snapshot();
        let conn = publisher(&snapshot, event)?;
        let schema = conn
            .services
            .events
            .publishes
            .iter()
            .find(|p| p.topic == event.topic && p.version == event.version)
            .map(|p| p.schema.clone())?;
        Some(EventDefinition {
            source: conn.id.clone(),
            instance: event.instance,
            topic: event.topic.clone(),
            version: event.version,
            schema,
        })
    }

    async fn targets(&self, state: &AppState, event: &Publication) -> ApiResult<Vec<EventTarget>> {
        let snapshot = state.require::<Registry>().snapshot();
        check_source(&snapshot, event)?;
        let mut targets = Vec::new();
        for conn in snapshot.connections.values() {
            let Some(handler) = conn
                .services
                .handler(&event.source, &event.topic, event.version)
            else {
                continue;
            };
            if authorized(state, conn, event).await? {
                targets.push(EventTarget {
                    id: conn.id.clone(),
                    instance: Some(conn.instance),
                    handler: handler.into(),
                });
            }
        }
        if !targets.is_empty()
            && serde_json::to_vec(&event.payload)
                .map_err(svod_kernel::storage::internal)?
                .len()
                > svod_plugin_protocol::MAX_MESSAGE_BYTES - 512
        {
            return Err(AppError::BadRequest("Event exceeds gRPC limit".into()));
        }
        Ok(targets)
    }

    async fn deliver(
        &self,
        state: &AppState,
        id: Uuid,
        event: &Publication,
        target: &EventTarget,
    ) -> anyhow::Result<()> {
        let registry = state.require::<Registry>();
        let conn = registry
            .snapshot()
            .connections
            .get(&target.id)
            .filter(|c| Some(c.instance) == target.instance)
            .cloned()
            .context("event recipient unavailable")?;
        let instances = [conn.instance, event.instance.unwrap_or(conn.instance)];
        let enabled = dispatch::enabled(&registry, &instances).await?;
        ensure!(
            instances.iter().all(|i| enabled.contains(i)),
            "installation stopped"
        );
        let snapshot = registry.snapshot();
        ensure!(
            snapshot
                .connections
                .get(&target.id)
                .is_some_and(|active| Arc::ptr_eq(active, &conn)),
            "event recipient changed"
        );
        check_source(&snapshot, event)?;
        ensure!(
            conn.services
                .handler(&event.source, &event.topic, event.version)
                == Some(target.handler.as_str()),
            "subscription changed"
        );
        ensure!(
            authorized(state, &conn, event).await?,
            "subscription no longer authorized"
        );
        conn.deliver(
            state,
            Delivery {
                kind: Kind::Event.into(),
                id: id.to_string(),
                source: event.source.clone(),
                topic: event.topic.clone(),
                name: target.handler.clone(),
                version: event.version,
                depth: event.depth.into(),
                payload_json: serde_json::to_vec(&event.payload)?,
            },
            None,
        )
        .await?;
        Ok(())
    }
}
