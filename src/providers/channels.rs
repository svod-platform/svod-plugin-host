use std::{borrow::Cow, collections::BTreeMap, sync::Arc};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use svod_kernel::{AppState, jobs::JobQueue};
use svod_plugin_notifications::DeliveryChannels;
use uuid::Uuid;

use super::{Binding, send_private};
use crate::{Connection, Registry, bridge::rpc_error, services::NOTIFICATION_HANDLER};

const JOB: &str = "plugin-host.notification.v1";

#[derive(Default)]
pub(super) struct Channels(pub(super) BTreeMap<String, Binding>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message<'a> {
    #[serde(borrow)]
    recipient: Cow<'a, str>,
    #[serde(borrow)]
    text: Cow<'a, str>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatch<'a> {
    connection: &'a str,
    instance: Uuid,
    revision: Uuid,
    settings: [u8; 32],
    #[serde(borrow)]
    message: Message<'a>,
}

impl Channels {
    pub(super) fn parse(value: &str) -> Result<Self> {
        let mut channels = BTreeMap::new();
        for raw in value.split(',') {
            let binding = Binding::parse(raw.trim())?;
            ensure!(
                channels.insert(binding.id.clone(), binding).is_none(),
                "duplicate notification binding"
            );
        }
        Ok(Self(channels))
    }

    pub(super) fn wire(self: &Arc<Self>, state: &AppState) {
        let channels = self.clone();
        let weak = Arc::downgrade(state);
        state.require::<dyn JobQueue>().register(
            JOB,
            Arc::new(move |bytes| {
                let channels = channels.clone();
                let state = weak.upgrade();
                Box::pin(async move {
                    let state = state.context("host stopped")?;
                    channels
                        .deliver(&state, serde_json::from_slice(&bytes)?)
                        .await
                })
            }),
        );
    }

    async fn deliver(&self, state: &AppState, job: Dispatch<'_>) -> Result<()> {
        let registry = state.require::<Registry>();
        let connection = self
            .0
            .get(job.connection)
            .and_then(|binding| binding.resolve(&registry))
            .context("notification provider not available")?;
        ensure!(
            connection.services.notification_sink
                && job.instance == connection.instance
                && job.revision == connection.launch_id
                && job.settings == channel_key(&connection)?,
            "notification binding changed"
        );
        connection
            .limited(state, None, async {
                send_private(&connection, NOTIFICATION_HANDLER, job.message)
                    .await
                    .map_err(rpc_error)
            })
            .await?;
        Ok(())
    }
}

// Replicas can load different file secrets for the same database revision. Never
// forward an old notification to a newly mapped device or chat.
fn channel_key(connection: &Connection) -> Result<[u8; 32]> {
    if let Some(key) = connection.channel_key.get() {
        return Ok(*key);
    }
    let mut digest = Sha256::new();
    digest.update(connection.launch_id.as_bytes());
    serde_json::to_writer(&mut digest, connection.settings.initial())?;
    Ok(*connection
        .channel_key
        .get_or_init(|| digest.finalize().into()))
}

#[async_trait::async_trait]
impl DeliveryChannels for Channels {
    async fn notify(&self, state: &AppState, recipients: &[String], message: &str) {
        let registry = state.require::<Registry>();
        let queue = state.require::<dyn JobQueue>();
        for binding in self.0.values() {
            let Some(connection) = binding
                .resolve(&registry)
                .filter(|c| c.services.notification_sink)
            else {
                tracing::warn!(
                    id = binding.id,
                    "Notification provider unavailable or untrusted"
                );
                continue;
            };
            let Ok(settings) = channel_key(&connection) else {
                tracing::warn!(id = binding.id, "Cannot bind notification settings");
                continue;
            };
            for recipient in recipients {
                let job = Dispatch {
                    connection: &connection.id,
                    instance: connection.instance,
                    revision: connection.launch_id,
                    settings,
                    message: Message {
                        recipient: Cow::Borrowed(recipient),
                        text: Cow::Borrowed(message),
                    },
                };
                let Ok(payload) = serde_json::to_vec(&job) else {
                    tracing::warn!(id = binding.id, "Failed to serialize notification");
                    continue;
                };
                if queue.enqueue(JOB, payload).await.is_err() {
                    tracing::warn!(id = binding.id, "Failed to queue notification");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_text_preserves_escaped_characters() -> Result<()> {
        let message: Message<'_> =
            serde_json::from_slice(br#"{"recipient":"bob","text":"\"review\"\nready"}"#)?;
        assert_eq!(message.text, "\"review\"\nready");
        Ok(())
    }

    #[test]
    fn invalid_or_duplicate_binding_rejects_the_whole_list() -> Result<()> {
        let digest = "ab".repeat(32);
        let pin = format!("alerts@{digest}");
        assert!(Channels::parse(&format!("{pin},alerts@{}", "cd".repeat(32))).is_err());
        assert!(Channels::parse(&format!("{pin},untrusted")).is_err());
        let bindings = Channels::parse(&format!("{pin}, mobile@{digest}"))?;
        assert!(bindings.0["mobile"].accepts("mobile", &digest));
        Ok(())
    }
}
