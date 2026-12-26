use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fmt;

use anyhow::{Result, ensure};
use serde::Deserializer;
use serde::de::{Error, MapAccess, Visitor};

use super::Manifest;

const MAX_PERMISSIONS: usize = 128;
const MAX_REQUIRED: usize = 32;
const MAX_KEY_BYTES: usize = 128;
const MAX_DESCRIPTION_BYTES: usize = 512;

fn valid_key(key: &str) -> bool {
    key.len() <= MAX_KEY_BYTES
        && key.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

pub(super) fn validate_required(required: &[String]) -> Result<()> {
    ensure!(
        required.len() <= MAX_REQUIRED,
        "Too many required permissions"
    );
    let mut keys = BTreeSet::new();
    for key in required {
        ensure!(valid_key(key), "Invalid permission key: {key}");
        ensure!(keys.insert(key), "Duplicate permission key: {key}");
    }
    Ok(())
}

impl Manifest {
    pub(super) fn validate_permissions(&self) -> Result<()> {
        ensure!(
            self.permissions.len() <= MAX_PERMISSIONS,
            "Too many permissions"
        );
        let mut keys = BTreeSet::new();
        for permission in &self.permissions {
            let key = permission.key.as_str();
            ensure!(
                valid_key(key)
                    && key
                        .strip_prefix("integrations.")
                        .and_then(|name| name.strip_prefix(self.package.as_str()))
                        .is_some_and(|suffix| suffix.starts_with('.')),
                "Permission key does not match package: {key}"
            );
            let description = &permission.description;
            ensure!(
                !description.is_empty()
                    && description.len() <= MAX_DESCRIPTION_BYTES
                    && description.trim() == description.as_str()
                    && !description.chars().any(char::is_control),
                "Invalid permission description: {key}"
            );
            ensure!(keys.insert(key), "Duplicate permission key: {key}");
        }
        let declared = |required: &[String]| -> Result<()> {
            for key in required {
                ensure!(keys.contains(key.as_str()), "Undeclared permission: {key}");
            }
            Ok(())
        };
        for query in &self.queries {
            declared(&query.required_permissions)?;
        }
        validate_required(&self.ui_permissions)?;
        declared(&self.ui_permissions)?;
        for (command, required) in &self.command_permissions {
            ensure!(
                self.services.commands.contains(command),
                "Unknown command: {command}"
            );
            ensure!(
                !required.is_empty(),
                "Command permissions not specified: {command}"
            );
            validate_required(required)?;
            declared(required)?;
        }
        ensure!(
            self.object_store || self.blob_permissions.is_empty(),
            "object_store is required for object-related permissions"
        );
        for (operation, required) in &self.blob_permissions {
            ensure!(
                matches!(
                    operation.as_str(),
                    "blobs.read" | "blobs.write" | "blobs.delete"
                ),
                "Unknown object operation: {operation}"
            );
            ensure!(
                !required.is_empty(),
                "Operation permissions not specified: {operation}"
            );
            validate_required(required)?;
            declared(required)?;
        }
        Ok(())
    }
}

pub(super) fn operation_permissions<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OperationPermissions;

    impl<'de> Visitor<'de> for OperationPermissions {
        type Value = BTreeMap<String, Vec<String>>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map of operations to required permissions")
        }

        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut permissions = BTreeMap::new();
            while let Some((name, required)) = map.next_entry()? {
                match permissions.entry(name) {
                    Entry::Vacant(entry) => {
                        entry.insert(required);
                    }
                    Entry::Occupied(entry) => {
                        return Err(A::Error::custom(format_args!(
                            "duplicate permission mapping for {}",
                            entry.key()
                        )));
                    }
                }
            }
            Ok(permissions)
        }
    }

    deserializer.deserialize_map(OperationPermissions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Activation, Query};
    use serde_json::{Value, json};

    const READ: &str = "integrations.stats.rows.read";
    const WRITE: &str = "integrations.stats.write-back";

    fn manifest() -> Value {
        json!({
            "package": "stats", "version": "1.0.0",
            "protocol": svod_plugin_protocol::PROTOCOL_VERSION,
            "object_store": true,
            "services": {"commands": ["refresh"], "command_contracts": {"refresh": {
                "version": 1, "input": {"type":"object"}, "output": {"type":"object"}
            }}},
            "queries": [{"name": "rows", "variant": "all", "version": 1,
                "fields": {"count": "int"}, "required_permissions": [READ, WRITE]}],
            "permissions": [
                {"key": READ, "description": "Read rows"},
                {"key": WRITE, "description": "Write rows"},
                {"key": "integrations.stats.spare", "description": "Not yet required"},
            ],
            "command_permissions": {"refresh": [WRITE]},
            "ui_permissions": [READ, WRITE],
            "blob_permissions": {"blobs.read": [READ], "blobs.write": [WRITE], "blobs.delete": [WRITE]},
        })
    }

    fn validate(raw: Value) -> Result<()> {
        let activation = Activation {
            package: "stats".into(),
            version: "1.0.0".into(),
            settings: BTreeMap::new(),
        };
        serde_json::from_value::<Manifest>(raw)?.validate(&activation)
    }

    #[test]
    fn accepts_permissions_and_legacy_manifests() -> Result<()> {
        let mut raw = manifest();
        validate(raw.clone())?;
        raw["queries"][0]["required_permissions"] = json!([]);
        raw["ui_permissions"] = json!([]);
        validate(raw.clone())?;

        let legacy = json!({
            "package": "stats", "version": "1.0.0",
            "protocol": svod_plugin_protocol::PROTOCOL_VERSION,
            "queries": [{"name": "rows", "variant": "all", "version": 1, "fields": {"count": "int"}}],
        });
        let query: Query = serde_json::from_value(legacy["queries"][0].clone())?;
        assert!(
            serde_json::to_value(query)?
                .get("required_permissions")
                .is_none()
        );
        validate(legacy)
    }

    #[test]
    fn rejects_invalid_permission_definitions() -> Result<()> {
        let prefix = "integrations.stats.";
        let longest_key = format!("{prefix}{}", "x".repeat(128 - prefix.len()));
        let mut raw = manifest();
        raw["permissions"][2] = json!({"key": longest_key, "description": "x".repeat(512)});
        validate(raw)?;
        let too_long = format!("{longest_key}x");
        for key in [
            "blobs.delete",
            "integrations.other.read",
            "integrations.stats_extra.read",
            "integrations.stats",
            "integrations.stats.",
            "integrations.stats..read",
            "integrations.stats.rows.*",
            "integrations.stats.rows.",
            "integrations.stats.résumé",
            WRITE,
            &too_long,
        ] {
            let mut raw = manifest();
            raw["permissions"][2]["key"] = json!(key);
            assert!(validate(raw).is_err(), "accepted key {key:?}");
        }
        let too_long = "x".repeat(513);
        for description in ["", " ", " padded", "padded ", "a\nb", "a\u{7f}b", &too_long] {
            let mut raw = manifest();
            raw["permissions"][2]["description"] = json!(description);
            assert!(
                validate(raw).is_err(),
                "accepted description {description:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn caps_number_of_permission_definitions() -> Result<()> {
        let mut raw = manifest();
        let mut definitions = vec![raw["permissions"][0].clone(), raw["permissions"][1].clone()];
        definitions.extend(
            (2..128).map(
                |i| json!({"key": format!("integrations.stats.p{i}"), "description": "Extra"}),
            ),
        );
        raw["permissions"] = json!(&definitions);
        validate(raw.clone())?;
        definitions.push(json!({"key": "integrations.stats.over_limit", "description": "Extra"}));
        raw["permissions"] = json!(definitions);
        assert!(validate(raw).is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_permission_references() {
        for required in [json!(["integrations.stats.unknown"]), json!([READ, READ])] {
            for (field, operation) in [
                ("command_permissions", "refresh"),
                ("blob_permissions", "blobs.read"),
            ] {
                let mut raw = manifest();
                raw[field][operation] = required.clone();
                assert!(validate(raw).is_err(), "accepted invalid {field}");
            }
            let mut raw = manifest();
            raw["queries"][0]["required_permissions"] = required.clone();
            assert!(validate(raw).is_err());
            let mut raw = manifest();
            raw["ui_permissions"] = required;
            assert!(validate(raw).is_err());
        }

        for (field, invalid) in [
            ("command_permissions", json!({"unknown": [READ]})),
            ("command_permissions", json!({"refresh": []})),
            ("blob_permissions", json!({"blobs.list": [READ]})),
            ("blob_permissions", json!({"blobs.read": []})),
            ("object_store", json!(false)),
        ] {
            let mut raw = manifest();
            raw[field] = invalid;
            assert!(validate(raw).is_err(), "accepted invalid {field}");
        }
    }

    #[test]
    fn rejects_duplicate_operation_keys() {
        for (field, operation) in [
            ("command_permissions", "refresh"),
            ("blob_permissions", "blobs.read"),
        ] {
            let raw = format!(
                r#"{{"package":"stats","version":"1.0.0","protocol":1,"{field}":{{"{operation}":["{READ}"],"{operation}":["{WRITE}"]}}}}"#
            );
            assert!(
                serde_json::from_str::<Manifest>(&raw).is_err(),
                "accepted duplicate {field}"
            );
        }
    }

    #[test]
    fn static_queries_accept_core_keys_but_validate_requirement_syntax() -> Result<()> {
        let mut query: Query = serde_json::from_value(manifest()["queries"][0].clone())?;
        query.required_permissions = (0..32).map(|i| format!("core.read_{i}")).collect();
        let check = |query: &Query| Query::validate_catalog("stats", std::slice::from_ref(query));
        check(&query)?;
        query.required_permissions.push("core.extra".into());
        assert!(check(&query).is_err());

        for key in [
            "",
            "*",
            "core.*",
            "core..read",
            ".core",
            "core.",
            "core read",
            "core.é",
        ] {
            query.required_permissions = vec![key.into()];
            assert!(check(&query).is_err(), "accepted {key:?}");
        }
        query.required_permissions = vec!["x".repeat(129)];
        assert!(check(&query).is_err());
        query.required_permissions = vec!["core.read".into(); 2];
        assert!(check(&query).is_err());
        Ok(())
    }
}
