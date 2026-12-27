use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use svod_kernel::{
    AppState,
    events::{EventBus, Publication},
    jobs::JobQueue,
};
use svod_plugin_protocol::v3::{Delivery, SubmitRequest, delivery::Kind};
use tonic::Status;
use uuid::Uuid;

use crate::{Connection, Registry, Snapshot};

const DISPATCH_JOB: &str = "plugin-host.dispatch";
pub(super) const COMMIT_JOB: &str = "plugin-host.commit-event.v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    id: String,
    instance: Uuid,
}

impl Endpoint {
    fn resolve<'a>(&self, snapshot: &'a Snapshot) -> Option<&'a Arc<Connection>> {
        snapshot
            .connections
            .get(&self.id)
            .filter(|conn| self.instance == conn.instance)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Work {
    id: Uuid,
    source: Endpoint,
    name: String,
    payload_json: String,
}

impl Work {
    fn into_delivery(self) -> Delivery {
        Delivery {
            kind: Kind::Job.into(),
            id: self.id.to_string(),
            source: self.source.id,
            name: self.name,
            payload_json: self.payload_json.into_bytes(),
            ..Default::default()
        }
    }

    async fn deliver(self, state: &AppState) -> anyhow::Result<()> {
        let registry = state.require::<Registry>();
        let target = self
            .source
            .resolve(&registry.snapshot())
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("plugin job target unavailable"))?;
        // Recheck the installation after waiting for a worker slot.
        anyhow::ensure!(
            enabled(&registry, &[self.source.instance])
                .await?
                .contains(&self.source.instance)
                && self
                    .source
                    .resolve(&registry.snapshot())
                    .is_some_and(|active| Arc::ptr_eq(active, &target)),
            "plugin job target stopped or changed"
        );
        anyhow::ensure!(
            target.services.jobs.contains(&self.name),
            "plugin job no longer declared"
        );
        target.deliver(state, self.into_delivery(), None).await?;
        Ok(())
    }
}

pub(crate) fn wire(state: &AppState) {
    let queue = state.require::<dyn JobQueue>();
    let publisher = Arc::downgrade(state);
    queue.register(
        COMMIT_JOB,
        Arc::new(move |bytes| {
            let publisher = publisher.clone();
            Box::pin(async move {
                let state = publisher
                    .upgrade()
                    .ok_or_else(|| anyhow::anyhow!("plugin host stopped"))?;
                let event: Publication = serde_json::from_slice(&bytes)?;
                let registry = state.require::<Registry>();
                // A replica may claim the job before its next configuration sync.
                registry.refresh().await?;
                let snapshot = registry.snapshot();
                let source = snapshot
                    .connections
                    .get(&event.source)
                    .filter(|c| {
                        Some(c.instance) == event.instance
                            && c.services.publishes_event(&event.topic, event.version)
                    })
                    .ok_or_else(|| anyhow::anyhow!("commit event source unavailable"))?;
                registry.ensure_current(source).await?;
                state
                    .require::<dyn EventBus>()
                    .router()
                    .publish(&state, event)
                    .await?;
                Ok(())
            })
        }),
    );
    let state = Arc::downgrade(state);
    queue.register(
        DISPATCH_JOB,
        Arc::new(move |bytes| {
            let state = state.clone();
            Box::pin(async move {
                let state = state
                    .upgrade()
                    .ok_or_else(|| anyhow::anyhow!("plugin host stopped"))?;
                serde_json::from_slice::<Work>(&bytes)?
                    .deliver(&state)
                    .await
            })
        }),
    );
}

pub(crate) async fn enqueue(
    state: &AppState,
    source: &Connection,
    name: &str,
    payload: Value,
) -> Result<String, Status> {
    if !source.services.jobs.contains(name) {
        return Err(Status::permission_denied("job not declared in manifest"));
    }
    check_submission(state, source).await?;
    let payload_json = serde_json::to_string(&payload)
        .map_err(|_| Status::invalid_argument("cannot encode plugin payload"))?;
    if payload_json.len() > svod_plugin_protocol::MAX_MESSAGE_BYTES - 256 {
        return Err(Status::invalid_argument("payload exceeds delivery limit"));
    }
    let work = Work {
        id: Uuid::new_v4(),
        source: Endpoint {
            id: source.id.clone(),
            instance: source.instance,
        },
        name: name.into(),
        payload_json,
    };
    let bytes =
        serde_json::to_vec(&work).map_err(|_| Status::internal("cannot encode plugin delivery"))?;
    state
        .require::<dyn JobQueue>()
        .enqueue(DISPATCH_JOB, bytes)
        .await
        .map_err(|_| Status::unavailable("could not enqueue plugin delivery"))?;
    Ok(work.id.to_string())
}

pub(crate) async fn publish(
    state: &AppState,
    source: &Connection,
    request: SubmitRequest,
    payload: Value,
    depth: u8,
) -> Result<String, Status> {
    if request.version == 0 || request.idempotency_key.is_empty() {
        return Err(Status::invalid_argument(
            "invalid event version or idempotency key",
        ));
    }
    if !source
        .services
        .publishes_event(&request.name, request.version)
    {
        return Err(Status::permission_denied("event not declared in manifest"));
    }
    check_submission(state, source).await?;
    let bus = state.require::<dyn EventBus>();
    let event = Publication {
        source: source.id.clone(),
        instance: Some(source.instance),
        topic: request.name,
        version: request.version,
        key: Some(request.idempotency_key),
        payload,
        depth,
    };
    let (id, _) = bus
        .router()
        .publish(state, event)
        .await
        .map_err(super::bridge::status)?;
    Ok(id.to_string())
}

async fn check_submission(state: &AppState, source: &Connection) -> Result<(), Status> {
    let registry = state.require::<Registry>();
    let enabled = enabled(&registry, &[source.instance])
        .await
        .map_err(|_| Status::unavailable("cannot check connection state"))?;
    if !enabled.contains(&source.instance)
        || !registry
            .snapshot()
            .connections
            .get(&source.id)
            .is_some_and(|active| std::ptr::eq(active.as_ref(), source))
    {
        return Err(Status::failed_precondition("source connection changed"));
    }
    Ok(())
}

pub(super) async fn enabled(registry: &Registry, instances: &[Uuid]) -> anyhow::Result<Vec<Uuid>> {
    let mut db = registry.pool.get().await?;
    Ok(Registry::enabled_instances(&mut db, instances).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_retries_keep_the_receipt_and_cannot_replay_legacy_events() -> anyhow::Result<()> {
        let id = Uuid::from_u128(42);
        let mut job = serde_json::json!({"id": id, "source":{"id":"demo", "instance":Uuid::from_u128(1)},
            "name":"index", "payload_json":"{\"key\":1}"});
        let delivery = serde_json::from_value::<Work>(job.clone())?.into_delivery();
        assert_eq!(delivery.kind, Kind::Job as i32);
        assert_eq!(delivery.id, id.to_string());
        assert_eq!(delivery.payload_json, br#"{"key":1}"#);
        job["route"] = serde_json::json!({"Event": []});
        assert!(serde_json::from_value::<Work>(job).is_err());
        Ok(())
    }
}
