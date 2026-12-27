use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svod_kernel::error::{ApiResult, AppError};
use svod_plugin_sdk::{Client, ReloadError};
use tokio::fs;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::manifest::{identifier, regular_file};

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub schema: Value,
    #[serde(default)]
    defaults: BTreeMap<String, Value>,
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ui_form: Option<Value>,
    #[serde(default)]
    pub hot_reload: bool,
    #[serde(default)]
    runtime_schema: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: json!({"type":"object", "properties":{}, "additionalProperties":false}),
            defaults: BTreeMap::new(),
            secrets: vec![],
            ui_form: None,
            hot_reload: false,
            runtime_schema: false,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SettingsPatch {
    pub revision: Uuid,
    pub settings: BTreeMap<String, Value>,
    #[serde(default)]
    pub reset: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct SettingsView {
    revision: Uuid,
    settings: BTreeMap<String, Value>,
    config: Config,
    runtime_schema: Option<Value>,
}

fn validator(schema: &Value) -> Result<Validator> {
    jsonschema::options()
        .should_validate_formats(true)
        .build(schema)
        .map_err(|_| anyhow::anyhow!("Invalid settings JSON Schema"))
}

impl Config {
    pub(crate) fn ui_schema(&self) -> Value {
        fn remove_defaults(schema: &mut Value) {
            if let Some(items) = schema.as_array_mut() {
                items.iter_mut().for_each(remove_defaults);
                return;
            }
            let Some(obj) = schema.as_object_mut() else {
                return;
            };
            obj.remove("default");
            for key in [
                "$defs",
                "definitions",
                "properties",
                "patternProperties",
                "dependentSchemas",
                "dependencies",
            ] {
                if let Some(children) = obj.get_mut(key).and_then(Value::as_object_mut) {
                    children.values_mut().for_each(remove_defaults);
                }
            }
            for key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
                if let Some(children) = obj.get_mut(key).and_then(Value::as_array_mut) {
                    children.iter_mut().for_each(remove_defaults);
                }
            }
            for key in [
                "additionalItems",
                "additionalProperties",
                "contains",
                "contentSchema",
                "else",
                "if",
                "items",
                "not",
                "propertyNames",
                "then",
                "unevaluatedItems",
                "unevaluatedProperties",
            ] {
                if let Some(child) = obj.get_mut(key) {
                    remove_defaults(child);
                }
            }
        }

        // Root constraints can depend on secrets; publish only the editable fields.
        let properties: serde_json::Map<_, _> = self.schema["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, _)| !self.secrets.contains(name))
            .map(|(name, schema)| {
                let mut schema = schema.clone();
                remove_defaults(&mut schema);
                (name.clone(), schema)
            })
            .collect();
        let required: Vec<_> = self.schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|name| properties.contains_key(*name))
            .collect();
        let mut schema = json!({
            "type": "object",
            "properties": properties,
            "additionalProperties": false,
        });
        if !required.is_empty() {
            schema["required"] = json!(required);
        }
        schema
    }

    pub fn compile(&self) -> Result<Validator> {
        ensure!(
            self.schema["type"] == "object",
            "Settings must be an object"
        );
        let fields = self.schema["properties"]
            .as_object()
            .context("config.schema.properties is required")?;
        let mut keys = BTreeSet::new();
        for name in &self.secrets {
            ensure!(
                identifier(name) && keys.insert(name) && fields.contains_key(name),
                "Invalid secret"
            );
            ensure!(
                self.defaults.get(name).is_none_or(|v| v == "")
                    && fields[name].get("default").is_none(),
                "Secret cannot have a default value"
            );
        }
        ensure!(
            self.defaults.keys().all(|k| fields.contains_key(k)),
            "Unknown parameter in config.defaults"
        );
        if let Some(form) = &self.ui_form {
            let widgets = form["fields"]
                .as_array()
                .context("Expected config.ui_form.fields array")?;
            let mut ids = BTreeSet::new();
            for field in widgets {
                let id = field["id"].as_str().context("Field id is missing")?;
                let kind = field["type"].as_str().context("Field type is missing")?;
                ensure!(
                    !id.is_empty() && !kind.is_empty() && ids.insert(id),
                    "Empty or duplicate form field"
                );
                ensure!(
                    matches!(kind, "button" | "info") || fields.contains_key(id),
                    "Form field is not in the schema"
                );
                ensure!(
                    !self.secrets.iter().any(|key| key == id)
                        || field.get("defaultValue").is_none(),
                    "Form secret must be empty"
                );
            }
            for condition in widgets.iter().filter_map(|field| field.get("condition")) {
                let key = condition["fieldId"]
                    .as_str()
                    .context("Condition field is missing")?;
                ensure!(
                    ids.contains(key) && condition.get("value").is_some(),
                    "Invalid form condition reference"
                );
                ensure!(
                    match condition["operator"].as_str() {
                        Some("equals" | "notEquals" | "contains") => true,
                        Some("greaterThan" | "lessThan") => condition["value"].is_number(),
                        _ => false,
                    },
                    "Invalid form condition"
                );
            }
        }
        validator(&self.schema)
    }

    fn editable(&self, name: &str) -> bool {
        self.schema["properties"].get(name).is_some() && !self.secrets.iter().any(|key| key == name)
    }

    fn resolve(&self, settings: BTreeMap<String, Value>) -> Result<Value> {
        ensure!(
            settings.keys().all(|key| self.editable(key)),
            "Unknown or secret parameter"
        );
        let mut values: serde_json::Map<_, _> = settings.into_iter().collect();
        for (key, value) in &self.defaults {
            if self.editable(key) && !values.contains_key(key) {
                values.insert(key.clone(), value.clone());
            }
        }
        Ok(Value::Object(values))
    }
}

pub(crate) struct Settings {
    spec: Config,
    validator: Validator,
    secret_dir: PathBuf,
    revision: Uuid,
    values: Value,
}

impl Settings {
    pub async fn new(
        spec: Config,
        secret_dir: PathBuf,
        values: BTreeMap<String, Value>,
        revision: Uuid,
    ) -> Result<Self> {
        let validator = spec.compile()?;
        let mut values = spec.resolve(values)?;
        Self::validate(&spec, &validator, &secret_dir, &mut values).await?;
        Ok(Self {
            spec,
            validator,
            secret_dir,
            revision,
            values,
        })
    }

    async fn validate(
        spec: &Config,
        validator: &Validator,
        dir: &std::path::Path,
        values: &mut Value,
    ) -> Result<()> {
        for name in &spec.secrets {
            let path = dir.join(name);
            if !fs::try_exists(&path).await? {
                continue;
            }
            regular_file(&path)
                .await
                .context("Connection secret must be a regular file")?;
            ensure!(
                fs::canonicalize(&path).await? == path,
                "Invalid secret path"
            );
            let value = fs::read_to_string(path)
                .await
                .context("Connection secret was not read")?;
            ensure!(!value.is_empty(), "Connection secret is empty");
            values[name] = Value::String(value);
        }
        ensure!(
            validator.is_valid(values),
            "Settings do not match config.schema"
        );
        Ok(())
    }

    pub fn initial(&self) -> &Value {
        &self.values
    }

    pub fn hot_reload(&self) -> bool {
        self.spec.hot_reload
    }

    fn public(&self, values: &Value) -> BTreeMap<String, Value> {
        values
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| self.spec.editable(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub(crate) fn public_values(&self) -> BTreeMap<String, Value> {
        self.public(&self.values)
    }

    pub async fn check_initial(&self, client: &Client) -> ApiResult<()> {
        self.check_runtime(client, &self.values).await
    }

    async fn runtime(&self, client: &Client) -> ApiResult<Option<(Value, Validator)>> {
        if !self.spec.runtime_schema {
            return Ok(None);
        }
        let schema = client
            .settings_schema()
            .await
            .map_err(|_| AppError::BadGateway("Plugin did not return a settings schema".into()))?;
        let check = validator(&schema).map_err(|_| {
            AppError::BadGateway("Plugin returned an invalid settings schema".into())
        })?;
        Ok(Some((schema, check)))
    }

    async fn check_runtime(&self, client: &Client, values: &Value) -> ApiResult<()> {
        if let Some((_, check)) = self.runtime(client).await?
            && !check.is_valid(values)
        {
            return Err(AppError::BadRequest(
                "Settings do not comply with the plugin's current constraints".into(),
            ));
        }
        Ok(())
    }

    pub async fn view(&self, client: &Client) -> ApiResult<SettingsView> {
        Ok(SettingsView {
            revision: self.revision,
            settings: self.public_values(),
            config: self.spec.clone(),
            runtime_schema: self.runtime(client).await?.map(|(schema, _)| schema),
        })
    }

    pub(crate) fn patch_fields(&self, patch: SettingsPatch) -> ApiResult<BTreeMap<String, Value>> {
        if !self.spec.hot_reload {
            return Err(AppError::Conflict("Package requires reactivation".into()));
        }
        if patch.revision != self.revision {
            return Err(AppError::Conflict("Reload connection settings".into()));
        }
        let mut fields = self.public_values();
        for name in patch.reset {
            if !self.spec.editable(&name) || patch.settings.contains_key(&name) {
                return Err(AppError::BadRequest("Invalid parameter reset".into()));
            }
            fields.remove(&name);
        }
        fields.extend(patch.settings);
        Ok(fields)
    }

    pub(crate) async fn prepare_reload(
        &self,
        client: &Client,
        fields: BTreeMap<String, Value>,
    ) -> ApiResult<Option<Value>> {
        let mut values = self
            .spec
            .resolve(fields)
            .map_err(|err| AppError::BadRequest(err.to_string()))?;
        Self::validate(&self.spec, &self.validator, &self.secret_dir, &mut values)
            .await
            .map_err(|err| AppError::BadRequest(err.to_string()))?;
        self.check_runtime(client, &values).await?;
        Ok((values != self.values).then_some(values))
    }

    pub(crate) async fn apply_reload(
        &mut self,
        client: &Client,
        id: &str,
        values: Value,
    ) -> ApiResult<()> {
        client.reconfigure(id, &values).await.map_err(|error| {
            if error == ReloadError::Rejected {
                AppError::BadRequest("Plugin rejected the settings".into())
            } else {
                AppError::BadGateway("No confirmation from plugin".into())
            }
        })?;
        self.check_runtime(client, &values).await?;
        self.values = values;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
