use std::{
    collections::BTreeSet,
    ffi::OsStr,
    path::{Component, Path},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{fs::File, io::AsyncReadExt};

use crate::manifest::{identifier, regular_file};

const MAX_SCHEMA_FILE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Events {
    pub publishes: Vec<EventPublication>,
    pub subscribes: Vec<EventSubscription>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventPublication {
    #[serde(rename = "type")]
    pub topic: String,
    pub version: u32,
    pub schema: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventSubscription {
    pub source: String,
    #[serde(rename = "type")]
    pub topic: String,
    pub version: u32,
    pub handler: String,
}

fn dotted_name(name: &str) -> bool {
    name.len() <= 128 && name.contains('.') && name.split('.').all(identifier)
}

impl EventSubscription {
    pub fn is_static(&self) -> bool {
        self.source.starts_with("svod.")
    }
}

struct NoExternalSchemas;

impl jsonschema::Retrieve for NoExternalSchemas {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(format!("External event schema reference: {uri}").into())
    }
}

fn schema_file_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(parts.next(), Some(Component::Normal(file)) if file == OsStr::new(name))
        && parts.next().is_none()
        && name.ends_with(".json")
        && !name.contains('\\')
}

impl Events {
    pub fn is_empty(&self) -> bool {
        self.publishes.is_empty() && self.subscribes.is_empty()
    }

    pub async fn resolve_schemas(&mut self, directory: &Path) -> Result<Option<[u8; 32]>> {
        let mut remaining = MAX_SCHEMA_FILE_BYTES;
        let mut hashes = None;
        for publication in &mut self.publishes {
            let Some(name) = publication.schema.as_str() else {
                continue;
            };
            ensure!(
                schema_file_name(name),
                "Event schema must be a JSON file in the package root"
            );
            let path = directory.join(name);
            regular_file(&path).await?;
            let mut data = Vec::new();
            File::open(path)
                .await?
                .take((remaining + 1) as u64)
                .read_to_end(&mut data)
                .await?;
            ensure!(data.len() <= remaining, "Event schema files are too large");
            remaining -= data.len();
            publication.schema =
                serde_json::from_slice(&data).context("Invalid event schema JSON")?;
            hashes
                .get_or_insert_with(Sha256::new)
                .update(Sha256::digest(data));
        }
        Ok(hashes.map(|hash| hash.finalize().into()))
    }

    pub fn validate(&self) -> Result<()> {
        let mut publications = BTreeSet::new();
        for event in &self.publishes {
            ensure!(
                event.version > 0
                    && dotted_name(&event.topic)
                    && publications.insert((&event.topic, event.version)),
                "Invalid or duplicate event publication: {} v{}",
                event.topic,
                event.version
            );
            jsonschema::options()
                .with_retriever(NoExternalSchemas)
                .build(&event.schema)
                .map_err(|error| {
                    anyhow::anyhow!(
                        "Invalid schema for {} v{}: {error}",
                        event.topic,
                        event.version
                    )
                })?;
        }
        let mut subscriptions = BTreeSet::new();
        for event in &self.subscribes {
            ensure!(
                event.version > 0
                    && dotted_name(&event.topic)
                    && identifier(&event.handler)
                    && (identifier(&event.source)
                        || (event.is_static() && dotted_name(&event.source)))
                    && subscriptions.insert((&event.source, &event.topic, event.version)),
                "Invalid or duplicate event subscription: {} {} v{}",
                event.source,
                event.topic,
                event.version
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn event_manifests_allow_local_refs_but_reject_invalid_contracts() -> Result<()> {
        fn publication(topic: &str, version: u32, schema: Value) -> Value {
            json!({"publishes": [{"type": topic, "version": version, "schema": schema}]})
        }

        let events: Events = serde_json::from_value(publication(
            "analysis.completed",
            1,
            json!({"$defs": {"payload": {"type": "object"}}, "$ref": "#/$defs/payload"}),
        ))?;
        events.validate()?;

        let subscription = json!({
            "source": "svod.auth",
            "type": "user.created",
            "version": 1,
            "handler": "on_user_created"
        });
        for invalid in [
            publication("analysis.completed", 0, json!(true)),
            publication("analysis..completed", 1, json!(true)),
            publication("analysis.completed", 1, json!({"type": "objectt"})),
            publication(
                "analysis.completed",
                1,
                json!({"$ref": "file:///tmp/schema.json"}),
            ),
            json!({"subscribes": [subscription, subscription]}),
            json!({"subscribes": [{
                "source": "some.auth", "type": "user.created", "version": 1, "handler": "on_user_created"
            }]}),
        ] {
            assert!(
                serde_json::from_value::<Events>(invalid)?
                    .validate()
                    .is_err()
            );
        }
        Ok(())
    }
}
