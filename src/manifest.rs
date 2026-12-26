use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, ensure};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use svod_plugin_rbac::PermissionDefinition;
use utoipa::ToSchema;

use crate::settings::Config;

mod permissions;

const MAX_TYPE_DEPTH: usize = 8;
const MAX_TYPE_NODES: usize = 512;
const MAX_FIELDS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scalar {
    String,
    Json,
    Int,
    Float,
    Boolean,
    Object(Fields),
    List(Box<Scalar>),
    Nullable(Box<Scalar>),
    Optional(Box<Scalar>),
}

pub type Fields = BTreeMap<String, Scalar>;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Relation {
    pub connection: String,
    pub name: String,
    pub variant: String,
    pub version: u32,
    /// Target argument name to local row field name.
    pub keys: BTreeMap<String, String>,
}

impl Relation {
    pub fn matches_target(&self, source: &Query, target: &Query) -> bool {
        target.name == self.name
            && target.variant == self.variant
            && target.version == self.version
            && target.inputs.len() == self.keys.len()
            && self.keys.iter().all(|(input, field)| {
                source
                    .fields
                    .get(field)
                    .is_some_and(|ty| target.inputs.get(input) == Some(ty))
            })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub name: String,
    pub variant: String,
    pub version: u32,
    #[serde(default)]
    #[schema(value_type = BTreeMap<String, Scalar>, required = true)]
    pub inputs: Fields,
    #[schema(value_type = BTreeMap<String, Scalar>)]
    pub fields: Fields,
    #[serde(default)]
    #[schema(required = true)]
    pub publish: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub required_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schema(required = false)]
    pub relations: BTreeMap<String, Relation>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub package: String,
    pub version: String,
    pub protocol: u32,
    #[serde(default)]
    pub object_store: bool,
    #[serde(default)]
    pub query_batch: bool,
    #[serde(default)]
    pub ingest_command: Option<String>,
    #[serde(default)]
    pub queries: Vec<Query>,
    #[serde(default)]
    pub permissions: Vec<PermissionDefinition>,
    #[serde(default)]
    pub installation: Option<crate::registry::archive::Approval>,
    #[serde(default, deserialize_with = "permissions::operation_permissions")]
    pub command_permissions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub ui_permissions: Vec<String>,
    #[serde(default, deserialize_with = "permissions::operation_permissions")]
    pub blob_permissions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub config: Config,
    #[serde(default)]
    pub services: crate::services::Services,
    #[serde(skip)]
    pub(crate) contract_fingerprint: String,
    #[serde(default)]
    events: crate::services::Events,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Activation {
    pub package: String,
    pub version: String,
    #[serde(default)]
    pub settings: BTreeMap<String, Value>,
}

pub(crate) fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with("__")
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

pub(crate) fn matches(fields: &Fields, data: &Value) -> bool {
    let Some(map) = data.as_object() else {
        return false;
    };
    map.keys().all(|key| fields.contains_key(key))
        && fields.iter().all(|(key, ty)| match map.get(key) {
            Some(value) => ty.matches(value),
            None => matches!(ty, Scalar::Optional(_)),
        })
}

impl Scalar {
    fn matches(&self, value: &Value) -> bool {
        match self {
            Self::Boolean => value.is_boolean(),
            Self::String => value.is_string(),
            Self::Json => !value.is_null(),
            Self::Int => value.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
            Self::Float => value.is_number(),
            Self::Object(fields) => matches(fields, value),
            Self::List(item) => value
                .as_array()
                .is_some_and(|values| values.iter().all(|value| item.matches(value))),
            Self::Nullable(inner) => value.is_null() || inner.matches(value),
            Self::Optional(inner) => inner.matches(value),
        }
    }

    fn valid(&self, depth: usize, property: bool, remaining: &mut usize) -> bool {
        if depth > MAX_TYPE_DEPTH || *remaining == 0 {
            return false;
        }
        *remaining -= 1;
        match self {
            Self::Object(fields) => {
                !fields.is_empty() && valid_fields(fields, depth + 1, remaining)
            }
            Self::List(inner) | Self::Nullable(inner) => inner.valid(depth + 1, false, remaining),
            Self::Optional(inner) => property && inner.valid(depth + 1, false, remaining),
            _ => true,
        }
    }
}

fn valid_fields(fields: &Fields, depth: usize, remaining: &mut usize) -> bool {
    fields.len() <= MAX_FIELDS
        && fields
            .iter()
            .all(|(name, ty)| identifier(name) && ty.valid(depth, true, remaining))
}

impl Query {
    pub fn validate_rows(&self, rows: &[Value]) -> svod_kernel::error::ApiResult<()> {
        if !rows.iter().all(|row| matches(&self.fields, row)) {
            return Err(svod_kernel::error::AppError::BadGateway(
                "Result does not conform to the plugin contract".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_catalog(id: &str, queries: &[Self]) -> Result<()> {
        ensure!(identifier(id), "Invalid connection identifier");
        let mut variants = BTreeSet::new();
        for q in queries {
            ensure!(
                q.version > 0 && identifier(&q.name) && identifier(&q.variant),
                "Invalid query identifier or version"
            );
            ensure!(
                variants.insert((&q.name, &q.variant)),
                "Query variant conflict"
            );
            permissions::validate_required(&q.required_permissions)?;
            let mut remaining = MAX_TYPE_NODES;
            ensure!(
                !q.fields.is_empty()
                    && valid_fields(&q.inputs, 1, &mut remaining)
                    && valid_fields(&q.fields, 1, &mut remaining),
                "Invalid field composition"
            );
            ensure!(q.relations.len() <= MAX_FIELDS, "Too many relationships");
            for (name, relation) in &q.relations {
                ensure!(
                    identifier(name)
                        && name != "_join"
                        && !q.fields.contains_key(name)
                        && identifier(&relation.connection)
                        && identifier(&relation.name)
                        && identifier(&relation.variant)
                        && relation.version > 0
                        && !relation.keys.is_empty()
                        && relation.keys.len() <= MAX_FIELDS
                        && relation.keys.iter().all(|(key, local)| {
                            identifier(key) && q.fields.contains_key(local)
                        }),
                    "Invalid relationship {name}"
                );
            }
        }
        Ok(())
    }

    pub fn validate_args(&self, args: &Value) -> svod_kernel::error::ApiResult<()> {
        if !matches(&self.inputs, args) {
            return Err(svod_kernel::error::AppError::BadRequest(
                "Parameters do not conform to the query schema".into(),
            ));
        }
        Ok(())
    }
}

impl Activation {
    pub fn valid_path(&self) -> bool {
        identifier(&self.package)
            && self.version.len() <= 96
            && Version::parse(&self.version).is_ok()
    }
}

impl Manifest {
    pub(crate) fn validate(&self, request: &Activation) -> Result<()> {
        ensure!(
            self.package == request.package && self.version == request.version,
            "Package does not conform to the selected version"
        );
        ensure!(
            self.protocol == svod_plugin_protocol::PROTOCOL_VERSION,
            "Unsupported protocol version"
        );
        Query::validate_catalog(&self.package, &self.queries)?;
        if let Some(name) = &self.ingest_command {
            ensure!(
                self.services.commands.contains(name),
                "Page handler is not declared in commands"
            );
        }
        self.services.validate()?;
        self.validate_exports()?;
        ensure!(
            !self.services.notification_sink
                || (self.queries.is_empty()
                    && !self.object_store
                    && !self.services.callbacks()
                    && self.events.is_empty()
                    && self.services.requires.is_empty()),
            "Notification providers must not expose public operations or use host callbacks"
        );
        ensure!(
            self.queries
                .iter()
                .filter(|query| query.publish && query.name == "command")
                .all(|query| self
                    .services
                    .command_contracts
                    .get(&query.variant)
                    .is_none_or(|command| command.version != query.version)),
            "A query and command cannot share an OpenAPI operation ID"
        );
        ensure!(
            !self.services.snapshot_sink || self.ingest_command.as_deref() == Some("ingest"),
            "Snapshot receiver must declare ingest_command = ingest"
        );
        self.validate_permissions()?;
        self.events.validate()
    }

    fn validate_exports(&self) -> Result<()> {
        let services = &self.services;
        for key in &services.exports.queries {
            let Some((name, variant)) = crate::services::query_key(key) else {
                anyhow::bail!("Invalid query export {key}");
            };
            ensure!(
                self.queries
                    .iter()
                    .any(|q| q.publish && q.name == name && q.variant == variant),
                "Query export {key} is not a public query"
            );
        }
        for name in &services.exports.commands {
            ensure!(
                services.command_contracts.contains_key(name)
                    && name != crate::services::NOTIFICATION_HANDLER
                    && !services.jobs.contains(name)
                    && !self
                        .events
                        .subscribes
                        .iter()
                        .any(|sub| sub.handler == *name),
                "Command export {name} is not a public typed command"
            );
            ensure!(
                self.command_permissions
                    .get(name)
                    .is_some_and(|permissions| !permissions.is_empty()),
                "Command export {name} requires explicit permissions"
            );
        }
        for name in &services.exports.confirm {
            ensure!(
                self.ingest_command.as_ref() != Some(name)
                    && !(services.snapshot_sink
                        && matches!(name.as_str(), "begin" | "ingest" | "publish" | "abort"))
                    && !(services.workflow && name == "run")
                    && !(services.dashboard && name == "render"),
                "Host-internal command {name} cannot require confirmation"
            );
        }
        Ok(())
    }

    pub(crate) async fn prepare(
        &mut self,
        request: &Activation,
        directory: &Path,
    ) -> Result<Option<[u8; 32]>> {
        let schema_hash = self.events.resolve_schemas(directory).await?;
        self.validate(request)?;
        self.services.events = std::mem::take(&mut self.events);
        if let Some(trigger) = &self.services.on_commit {
            trigger.validate(&self.services)?;
        }
        self.contract_fingerprint = crate::openapi::fingerprint(self);
        if let Some(approval) = self.installation.take() {
            approval.apply(self)?;
            self.installation = Some(approval);
        }
        Ok(schema_hash)
    }
}

pub(crate) async fn read_manifest(directory: &Path) -> Result<Vec<u8>> {
    use tokio::{fs::File, io::AsyncReadExt};

    const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
    let path = directory.join("manifest.json");
    regular_file(&path).await?;
    let mut bytes = Vec::new();
    File::open(path)
        .await?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST_BYTES,
        "Manifest too large"
    );
    Ok(bytes)
}

pub(crate) async fn regular_file(path: &Path) -> Result<()> {
    ensure!(
        tokio::fs::symlink_metadata(path).await?.is_file(),
        "Expected a regular file"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_path_components_and_conflicting_variants() -> Result<()> {
        let mut m: Manifest = serde_json::from_value(json!({
            "package":"stats","version":"1.0.0","protocol":2,
            "queries":[{"name":"stats","variant":"daily","version":1,"fields":{"count":"int"}}]
        }))?;
        let req = Activation {
            package: m.package.clone(),
            version: m.version.clone(),
            settings: BTreeMap::new(),
        };
        assert!(!identifier("../bin"));
        assert!(!identifier("__schema"));
        assert!(m.validate(&req).is_err());
        m.protocol = svod_plugin_protocol::PROTOCOL_VERSION;
        m.validate(&req)?;
        let first = m
            .queries
            .first()
            .ok_or_else(|| anyhow::anyhow!("No query in example"))?
            .clone();
        m.queries.push(first);
        assert!(m.validate(&req).is_err());
        Ok(())
    }

    #[test]
    fn exports_require_public_contracts_and_explicit_command_permissions() -> Result<()> {
        let mut manifest: Manifest = serde_json::from_value(json!({
            "package":"demo","version":"1.0.0","protocol":svod_plugin_protocol::PROTOCOL_VERSION,
            "queries":[{"name":"stats","variant":"daily","version":1,"fields":{"count":"int"},"publish":true}],
            "permissions":[{"key":"integrations.demo.edit","description":"Update demo"}],
            "command_permissions":{"edit":["integrations.demo.edit"]},
            "services":{
                "exports":{"queries":["stats.daily"],"commands":["edit"],"confirm":["edit"]},
                "commands":["edit"],
                "command_contracts":{"edit":{"version":1,"input":{"type":"object"},"output":{"type":"object"}}}
            }
        }))?;
        let req = Activation {
            package: manifest.package.clone(),
            version: manifest.version.clone(),
            settings: BTreeMap::new(),
        };
        manifest.validate(&req)?;

        let mut missing_permission = manifest.clone();
        missing_permission.command_permissions.clear();
        assert!(missing_permission.validate(&req).is_err());

        let mut private_query = manifest.clone();
        if let Some(query) = private_query.queries.first_mut() {
            query.publish = false;
        }
        assert!(private_query.validate(&req).is_err());

        let mut undeclared = manifest.clone();
        undeclared
            .services
            .exports
            .commands
            .insert("missing".into());
        assert!(undeclared.validate(&req).is_err());

        manifest.ingest_command = Some("edit".into());
        assert!(manifest.validate(&req).is_err());
        Ok(())
    }

    #[test]
    fn notification_delivery_cannot_be_exposed_as_a_public_command() -> Result<()> {
        let mut manifest: Manifest = serde_json::from_value(json!({
            "package":"alerts","version":"1.0.0","protocol":svod_plugin_protocol::PROTOCOL_VERSION,
            "services":{"notification_sink":true}
        }))?;
        let req = Activation {
            package: manifest.package.clone(),
            version: manifest.version.clone(),
            settings: BTreeMap::new(),
        };
        manifest.validate(&req)?;
        manifest
            .services
            .commands
            .insert(crate::services::NOTIFICATION_HANDLER.into());
        assert!(manifest.validate(&req).is_err());
        Ok(())
    }

    #[test]
    fn nested_fields_distinguish_omission_from_null() -> Result<()> {
        let query: Query = serde_json::from_value(json!({
            "name":"lookup","variant":"by_key","version":1,
            "inputs":{"details":{"object":{"items":{"list":{"nullable":{"object":{
                "count":"int", "note":{"optional":"string"}, "ready":{"nullable":"boolean"}
            }}}}}}},
            "fields":{"result":{"optional":{"nullable":"string"}}}
        }))?;
        Query::validate_catalog("test", std::slice::from_ref(&query))?;
        query.validate_args(&json!({"details":{"items":[null,{"count":1,"ready":null}]}}))?;
        for item in [
            json!({"count":1}),
            json!({"count":1,"ready":true,"note":null}),
            json!({"count":1,"ready":true,"other":0}),
            json!({"count":2147483648i64,"ready":false}),
        ] {
            assert!(
                query
                    .validate_args(&json!({"details":{"items":[item]}}))
                    .is_err()
            );
        }
        query.validate_rows(&[json!({}), json!({"result":null})])?;
        assert!(query.validate_rows(&[json!({"result":false})]).is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_shapes_and_relation_collisions() -> Result<()> {
        let query: Query = serde_json::from_value(json!({
            "name":"source","variant":"all","version":1,"fields":{"localKey":"string"},
            "relations":{"linked":{
                "connection":"other","name":"target","variant":"lookup","version":1,
                "keys":{"key":"localKey"}
            }}
        }))?;
        let mut target: Query = serde_json::from_value(json!({
            "name":"target","variant":"lookup","version":1,"fields":{"label":"string"},
            "inputs":{"key":"string"}
        }))?;
        let check = |q: &Query| Query::validate_catalog("test", std::slice::from_ref(q));
        check(&query)?;
        assert!(query.relations["linked"].matches_target(&query, &target));
        target.inputs.insert("key".into(), Scalar::Int);
        assert!(!query.relations["linked"].matches_target(&query, &target));
        for name in ["_join", "localKey", "__private", "bad-name"] {
            let mut invalid = query.clone();
            invalid
                .relations
                .insert(name.into(), query.relations["linked"].clone());
            assert!(check(&invalid).is_err());
        }
        let mut invalid = query.clone();
        invalid
            .relations
            .get_mut("linked")
            .ok_or_else(|| anyhow::anyhow!("missing link"))?
            .keys
            .insert("key".into(), "missing".into());
        assert!(check(&invalid).is_err());
        let deep =
            (0..MAX_TYPE_DEPTH).fold(Scalar::String, |inner, _| Scalar::List(Box::new(inner)));
        for ty in [
            deep,
            Scalar::List(Box::new(Scalar::Optional(Box::new(Scalar::String)))),
        ] {
            let mut invalid = query.clone();
            invalid.fields.insert("invalid".into(), ty);
            assert!(check(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn typed_rows_reject_surplus_keys_and_out_of_range_integers() {
        let fields = Fields::from([("n".to_owned(), Scalar::Int)]);
        assert!(matches(&fields, &json!({"n":0})));
        for row in [
            json!({"n":null}),
            json!({"n":2147483648i64}),
            json!({"n":0,"other":"x"}),
            json!({}),
        ] {
            assert!(!matches(&fields, &row));
        }
    }
}
