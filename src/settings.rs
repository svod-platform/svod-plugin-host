use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use diesel::{
    sql_query,
    sql_types::{Jsonb, Text},
};
use diesel_async::RunQueryDsl;
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svod_kernel::{
    error::{ApiResult, AppError},
    storage::{PgPool, internal},
};
use svod_plugin_sdk::{Client, ReloadError};
use tokio::{
    fs,
    sync::{RwLock, RwLockReadGuard},
};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    Connection,
    manifest::{identifier, regular_file},
};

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
        .map_err(|_| anyhow::anyhow!("Некорректная JSON Schema настроек"))
}

impl Config {
    pub fn compile(&self) -> Result<Validator> {
        ensure!(
            self.schema["type"] == "object",
            "Настройки должны быть объектом"
        );
        let fields = self.schema["properties"]
            .as_object()
            .context("Нужны config.schema.properties")?;
        let mut keys = BTreeSet::new();
        for name in &self.secrets {
            ensure!(
                identifier(name) && keys.insert(name) && fields.contains_key(name),
                "Недопустимый секрет"
            );
            ensure!(
                self.defaults.get(name).is_none_or(|v| v == "")
                    && fields[name].get("default").is_none(),
                "Секрету нельзя задать значение по умолчанию"
            );
        }
        ensure!(
            self.defaults.keys().all(|k| fields.contains_key(k)),
            "Неизвестный параметр в config.defaults"
        );
        if let Some(form) = &self.ui_form {
            let widgets = form["fields"]
                .as_array()
                .context("Ожидается массив config.ui_form.fields")?;
            let mut ids = BTreeSet::new();
            for field in widgets {
                let id = field["id"].as_str().context("Не задан id поля")?;
                let kind = field["type"].as_str().context("Не задан тип поля")?;
                ensure!(
                    !id.is_empty() && !kind.is_empty() && ids.insert(id),
                    "Пустое или повторное поле формы"
                );
                ensure!(
                    matches!(kind, "button" | "info") || fields.contains_key(id),
                    "Поля формы нет в схеме"
                );
                ensure!(
                    !self.secrets.iter().any(|key| key == id)
                        || field.get("defaultValue").is_none(),
                    "Секрет в форме должен быть пустым"
                );
            }
            for condition in widgets.iter().filter_map(|field| field.get("condition")) {
                let key = condition["fieldId"]
                    .as_str()
                    .context("Не задано поле условия")?;
                ensure!(
                    ids.contains(key) && condition.get("value").is_some(),
                    "Некорректная ссылка в условии формы"
                );
                ensure!(
                    match condition["operator"].as_str() {
                        Some("equals" | "notEquals" | "contains") => true,
                        Some("greaterThan" | "lessThan") => condition["value"].is_number(),
                        _ => false,
                    },
                    "Некорректное условие формы"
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
            "Неизвестный или секретный параметр"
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

pub(crate) struct Applied {
    revision: Uuid,
    values: Value,
    usable: bool,
}

impl Applied {
    fn new(values: Value) -> Self {
        Self {
            revision: Uuid::new_v4(),
            values,
            usable: true,
        }
    }
}

pub(crate) struct Settings {
    spec: Config,
    validator: Validator,
    secret_dir: PathBuf,
    applied: RwLock<Applied>,
}

impl Settings {
    pub async fn new(
        spec: Config,
        secret_dir: PathBuf,
        values: BTreeMap<String, Value>,
    ) -> Result<Self> {
        let validator = spec.compile()?;
        let mut applied = Applied::new(spec.resolve(values)?);
        Self::validate(&spec, &validator, &secret_dir, &mut applied.values).await?;
        Ok(Self {
            spec,
            validator,
            secret_dir,
            applied: RwLock::new(applied),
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
                .context("Секрет подключения должен быть обычным файлом")?;
            ensure!(
                fs::canonicalize(&path).await? == path,
                "Недопустимый путь к секрету"
            );
            let value = fs::read_to_string(path)
                .await
                .context("Секрет подключения не прочитан")?;
            ensure!(!value.is_empty(), "Пустой секрет подключения");
            values[name] = Value::String(value);
        }
        ensure!(
            validator.is_valid(values),
            "Настройки не соответствуют config.schema"
        );
        Ok(())
    }

    pub fn initial(&mut self) -> &Value {
        &self.applied.get_mut().values
    }

    pub fn hot_reload(&self) -> bool {
        self.spec.hot_reload
    }

    pub async fn ready(&self) -> ApiResult<RwLockReadGuard<'_, Applied>> {
        let guard = self.applied.read().await;
        if !guard.usable {
            return Err(AppError::NotConfigured(
                "Повторно активируйте подключение".into(),
            ));
        }
        Ok(guard)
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

    pub(crate) async fn public_values(&self) -> BTreeMap<String, Value> {
        let applied = self.applied.read().await;
        self.public(&applied.values)
    }

    pub async fn check_initial(&self, client: &Client) -> ApiResult<()> {
        self.check_runtime(client, &self.applied.read().await.values)
            .await
    }

    async fn runtime(&self, client: &Client) -> ApiResult<Option<(Value, Validator)>> {
        if !self.spec.runtime_schema {
            return Ok(None);
        }
        let schema = client
            .settings_schema()
            .await
            .map_err(|_| AppError::BadGateway("Плагин не вернул схему настроек".into()))?;
        let check = validator(&schema).map_err(|_| {
            AppError::BadGateway("Плагин вернул некорректную схему настроек".into())
        })?;
        Ok(Some((schema, check)))
    }

    async fn check_runtime(&self, client: &Client, values: &Value) -> ApiResult<()> {
        if let Some((_, check)) = self.runtime(client).await?
            && !check.is_valid(values)
        {
            return Err(AppError::BadRequest(
                "Настройки не соответствуют текущим ограничениям плагина".into(),
            ));
        }
        Ok(())
    }

    pub async fn view(&self, client: &Client) -> ApiResult<SettingsView> {
        let active = self.ready().await?;
        Ok(SettingsView {
            revision: active.revision,
            settings: self.public(&active.values),
            config: self.spec.clone(),
            runtime_schema: self.runtime(client).await?.map(|(schema, _)| schema),
        })
    }

    pub async fn replace(
        &self,
        conn: &Connection,
        pool: &PgPool,
        settings: BTreeMap<String, Value>,
    ) -> ApiResult<Uuid> {
        let mut active = self.applied.write().await;
        self.apply(conn, pool, &mut active, settings).await
    }

    pub async fn update(
        &self,
        conn: &Connection,
        pool: &PgPool,
        patch: SettingsPatch,
    ) -> ApiResult<Uuid> {
        if !self.spec.hot_reload {
            return Err(AppError::Conflict(
                "Пакет требует повторной активации".into(),
            ));
        }
        let mut active = self.applied.write().await;
        if !active.usable || patch.revision != active.revision {
            return Err(AppError::Conflict(
                "Загрузите настройки подключения заново".into(),
            ));
        }
        let mut fields = self.public(&active.values);
        for name in patch.reset {
            if !self.spec.editable(&name) || patch.settings.contains_key(&name) {
                return Err(AppError::BadRequest("Некорректный сброс параметра".into()));
            }
            fields.remove(&name);
        }
        fields.extend(patch.settings);
        self.apply(conn, pool, &mut active, fields).await
    }

    async fn apply(
        &self,
        conn: &Connection,
        pool: &PgPool,
        active: &mut Applied,
        fields: BTreeMap<String, Value>,
    ) -> ApiResult<Uuid> {
        let mut values = self
            .spec
            .resolve(fields)
            .map_err(|err| AppError::BadRequest(err.to_string()))?;
        let stored = values.clone();
        Self::validate(&self.spec, &self.validator, &self.secret_dir, &mut values)
            .await
            .map_err(|err| AppError::BadRequest(err.to_string()))?;
        self.check_runtime(&conn.client, &values).await?;
        if values == active.values {
            return Ok(active.revision);
        }
        let mut db = pool.get().await.map_err(internal)?;
        let applied = conn.client.reconfigure(&conn.id, &values).await;
        if applied == Err(ReloadError::Rejected) {
            return Err(AppError::BadRequest("Плагин отклонил настройки".into()));
        }
        let result = async {
            applied.map_err(|_| AppError::BadGateway("Нет подтверждения от плагина".into()))?;
            self.check_runtime(&conn.client, &values).await?;
            let count = sql_query(
                "UPDATE plugin_host_connections SET settings=$1
                 WHERE instance=$2 AND digest=$3 AND enabled",
            )
            .bind::<Jsonb, _>(stored)
            .bind::<diesel::sql_types::Uuid, _>(conn.instance)
            .bind::<Text, _>(&conn.digest)
            .execute(&mut db)
            .await
            .map_err(internal)?;
            if count != 1 {
                return Err(AppError::Conflict("Подключение изменилось".into()));
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            // No query can observe a candidate before both the RPC and the SQL write succeed.
            if conn
                .client
                .reconfigure(&conn.id, &active.values)
                .await
                .is_err()
            {
                active.usable = false;
                return Err(AppError::NotConfigured(
                    "Не удалось подтвердить откат. Повторно активируйте подключение".into(),
                ));
            }
            return Err(error);
        }
        *active = Applied::new(values);
        Ok(active.revision)
    }
}

#[cfg(test)]
mod tests;
