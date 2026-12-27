use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use jsonschema::{Draft, Validator};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use svod_kernel::error::{ApiResult, AppError};

use crate::manifest::identifier;

const MAX_SCHEMA_DEPTH: usize = 32;
const MAX_SCHEMA_NODES: usize = 4096;

// The flag marks applicators that validate a child instance, not the current value.
pub(crate) const SCHEMA_MAPS: &[(&str, bool)] = &[
    ("properties", true),
    ("patternProperties", true),
    ("dependentSchemas", false),
];
pub(crate) const SCHEMA_ARRAYS: &[(&str, bool)] = &[
    ("prefixItems", true),
    ("allOf", false),
    ("anyOf", false),
    ("oneOf", false),
];
pub(crate) const SCHEMA_FIELDS: &[(&str, bool)] = &[
    ("items", true),
    ("contains", true),
    ("additionalProperties", true),
    ("unevaluatedItems", true),
    ("unevaluatedProperties", true),
    ("not", false),
    ("if", false),
    ("then", false),
    ("else", false),
    ("propertyNames", false),
    ("contentSchema", false),
];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "ContractSchema")]
pub(crate) struct CommandContract {
    pub version: u32,
    pub input: Value,
    pub output: Value,
    #[serde(skip)]
    validators: Arc<Validators>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractSchema {
    version: u32,
    input: Value,
    output: Value,
}

#[derive(Debug)]
struct Validators {
    input: Validator,
    output: Validator,
}

fn bounded(value: &Value, depth: usize, remaining: &mut usize) -> bool {
    if depth > MAX_SCHEMA_DEPTH || *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    match value {
        Value::Array(values) => values.iter().all(|v| bounded(v, depth + 1, remaining)),
        Value::Object(values) => values.values().all(|v| bounded(v, depth + 1, remaining)),
        _ => true,
    }
}

struct References<'a> {
    definitions: Option<&'a Map<String, Value>>,
    same_instance: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

impl<'a> References<'a> {
    fn visit(&mut self, schema: &'a Value, owner: Option<&'a str>, root: bool) -> Result<()> {
        let Some(object) = schema.as_object() else {
            return Ok(());
        };
        ensure!(
            [
                "$id",
                "$anchor",
                "$dynamicAnchor",
                "$recursiveAnchor",
                "$dynamicRef",
                "$recursiveRef",
                "definitions",
            ]
            .iter()
            .all(|key| !object.contains_key(*key)),
            "Command schema references must use root $defs"
        );
        ensure!(
            root || !object.contains_key("$defs"),
            "Command schema definitions must be declared at the root"
        );
        ensure!(
            object
                .get("$schema")
                .is_none_or(|dialect| dialect == "https://json-schema.org/draft/2020-12/schema"),
            "Command schemas must use JSON Schema 2020-12"
        );
        if let Some(reference) = object.get("$ref") {
            let name = reference
                .as_str()
                .and_then(|reference| reference.strip_prefix("#/$defs/"))
                .filter(|name| {
                    self.definitions
                        .is_some_and(|defs| defs.contains_key(*name))
                })
                .context("Command schema reference must target a local $defs entry")?;
            if let Some(owner) = owner {
                self.same_instance.entry(owner).or_default().insert(name);
            }
        }
        let child_owner = |descends: bool| if descends { None } else { owner };
        for &(key, descends) in SCHEMA_MAPS {
            if let Some(children) = object.get(key).and_then(Value::as_object) {
                for child in children.values() {
                    self.visit(child, child_owner(descends), false)?;
                }
            }
        }
        for &(key, descends) in SCHEMA_ARRAYS {
            if let Some(children) = object.get(key).and_then(Value::as_array) {
                for child in children {
                    self.visit(child, child_owner(descends), false)?;
                }
            }
        }
        for &(key, descends) in SCHEMA_FIELDS {
            if let Some(child) = object.get(key) {
                self.visit(child, child_owner(descends), false)?;
            }
        }
        Ok(())
    }

    fn validate(mut self, schema: &'a Value) -> Result<()> {
        if let Some(definitions) = self.definitions {
            for (name, definition) in definitions {
                ensure!(
                    identifier(name),
                    "Invalid command schema definition name: {name}"
                );
                self.visit(definition, Some(name), false)?;
            }
        }
        self.visit(schema, None, true)?;

        // A recursive cycle must consume part of the instance on at least one edge.
        for _ in 0..MAX_SCHEMA_DEPTH {
            if self.same_instance.is_empty() {
                return Ok(());
            }
            let pending = self.same_instance.len();
            let names: BTreeSet<_> = self.same_instance.keys().copied().collect();
            self.same_instance.retain(|_, targets| {
                targets.retain(|name| names.contains(name));
                !targets.is_empty()
            });
            ensure!(
                self.same_instance.len() < pending,
                "Recursive command references must traverse properties or items"
            );
        }
        ensure!(
            self.same_instance.is_empty(),
            "Command schema reference chain is too deep"
        );
        Ok(())
    }
}

struct LocalOnly;

impl jsonschema::Retrieve for LocalOnly {
    fn retrieve(
        &self,
        _: &jsonschema::Uri<String>,
    ) -> std::result::Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("External command schema references are not allowed".into())
    }
}

fn compile(schema: &Value) -> Result<Validator> {
    let mut remaining = MAX_SCHEMA_NODES;
    ensure!(
        bounded(schema, 0, &mut remaining),
        "Command schema exceeds its structural limits"
    );
    References {
        definitions: schema.get("$defs").and_then(Value::as_object),
        same_instance: BTreeMap::new(),
    }
    .validate(schema)?;
    jsonschema::options()
        .with_draft(Draft::Draft202012)
        .should_validate_formats(true)
        .with_retriever(LocalOnly)
        .build(schema)
        .map_err(|error| anyhow::anyhow!("Invalid JSON Schema: {error}"))
}

impl TryFrom<ContractSchema> for CommandContract {
    type Error = anyhow::Error;

    fn try_from(schema: ContractSchema) -> Result<Self> {
        ensure!(schema.version > 0, "Command version must be positive");
        let validators = Arc::new(Validators {
            input: compile(&schema.input).context("Invalid command input schema")?,
            output: compile(&schema.output).context("Invalid command output schema")?,
        });
        Ok(Self {
            version: schema.version,
            input: schema.input,
            output: schema.output,
            validators,
        })
    }
}

impl CommandContract {
    pub(crate) fn validate_input(&self, value: &Value) -> ApiResult<()> {
        if !self.validators.input.is_valid(value) {
            return Err(AppError::BadRequest("Plugin rejected parameters".into()));
        }
        Ok(())
    }

    pub(crate) fn validate_output(&self, value: &Value) -> ApiResult<()> {
        if !self.validators.output.is_valid(value) {
            return Err(AppError::BadGateway(
                "Plugin returned an invalid command result".into(),
            ));
        }
        Ok(())
    }
}
