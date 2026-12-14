use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, ensure};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::settings::Config;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scalar {
    String,
    Int,
    Float,
    Boolean,
}

pub type Fields = BTreeMap<String, Scalar>;

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub name: String,
    pub variant: String,
    pub version: u32,
    #[serde(default)]
    pub inputs: Fields,
    pub fields: Fields,
    #[serde(default)]
    pub publish: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub package: String,
    pub version: String,
    pub protocol: u32,
    #[serde(default)]
    pub object_store: bool,
    #[serde(default)]
    pub queries: Vec<Query>,
    #[serde(default)]
    pub config: Config,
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
    map.len() == fields.len()
        && fields.iter().all(|(k, t)| {
            map.get(k).is_some_and(|v| match t {
                Scalar::Boolean => v.is_boolean(),
                Scalar::String => v.is_string(),
                Scalar::Int => v.as_i64().is_some_and(|v| i32::try_from(v).is_ok()),
                Scalar::Float => v.is_number(),
            })
        })
}

impl Query {
    pub fn validate_args(&self, args: &Value) -> svod_kernel::error::ApiResult<()> {
        if !matches(&self.inputs, args) {
            return Err(svod_kernel::error::AppError::BadRequest(
                "Параметры не соответствуют схеме запроса".into(),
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
            "Пакет не соответствует выбранной версии"
        );
        ensure!(
            self.protocol == svod_plugin_protocol::PROTOCOL_VERSION,
            "Неподдерживаемая версия протокола"
        );
        let mut variants = BTreeSet::new();
        for q in &self.queries {
            ensure!(
                q.version > 0 && identifier(&q.name) && identifier(&q.variant),
                "Недопустимый идентификатор или версия запроса"
            );
            ensure!(
                variants.insert((&q.name, &q.variant)),
                "Конфликт вариантов запроса"
            );
            ensure!(
                !q.fields.is_empty()
                    && q.inputs
                        .keys()
                        .chain(q.fields.keys())
                        .all(|s| identifier(s)),
                "Недопустимый состав полей"
            );
        }
        Ok(())
    }
}

pub(crate) async fn regular_file(path: &Path) -> Result<()> {
    ensure!(
        tokio::fs::symlink_metadata(path).await?.is_file(),
        "Ожидается обычный файл"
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
            "package":"stats","version":"1.0.0","protocol":1,
            "queries":[{"name":"stats","variant":"daily","version":1,"fields":{"count":"int"}}]
        }))?;
        let req = Activation {
            package: m.package.clone(),
            version: m.version.clone(),
            settings: BTreeMap::new(),
        };
        assert!(!identifier("../bin"));
        assert!(!identifier("__schema"));
        m.validate(&req)?;
        let first = m
            .queries
            .first()
            .ok_or_else(|| anyhow::anyhow!("Нет запроса в примере"))?
            .clone();
        m.queries.push(first);
        assert!(m.validate(&req).is_err());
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
