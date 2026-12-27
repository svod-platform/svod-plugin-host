use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use svod_kernel::{authz::caps, session::COOKIE};
use utoipa::openapi::{
    Array, Components, Content, HttpMethod, Info, KnownFormat, Object, ObjectBuilder, OpenApi,
    Paths, Ref, RefOr, Required, ResponseBuilder, Schema, SchemaFormat, SecurityRequirement, Type,
    extensions::ExtensionsBuilder,
    request_body::RequestBodyBuilder,
    schema::{AdditionalProperties, AnyOfBuilder, ArrayBuilder, SchemaType},
    security::{ApiKey, ApiKeyValue, SecurityScheme},
};
use utoipa::{PartialSchema, ToSchema};

use crate::{
    Connection, Query, Registry, Scalar,
    api::{REVISION_HEADER, command_operation, execution_operation},
    manifest::{Activation, Fields, Manifest, read_manifest},
    services::{CommandContract, SCHEMA_ARRAYS, SCHEMA_FIELDS, SCHEMA_MAPS},
};
use svod_plugin_rbac::PermissionSet;

impl PartialSchema for Scalar {
    fn schema() -> RefOr<Schema> {
        let reference = Ref::from_schema_name(Self::name());
        let properties: RefOr<Schema> = ObjectBuilder::new()
            .additional_properties(Some(reference.clone()))
            .into();
        let mut schema = AnyOfBuilder::new().item(
            ObjectBuilder::new()
                .schema_type(Type::String)
                .enum_values(Some(["string", "int", "float", "boolean", "json"])),
        );
        for (tag, inner) in [
            ("object", properties),
            ("list", reference.clone().into()),
            ("nullable", reference.clone().into()),
            ("optional", reference.into()),
        ] {
            schema = schema.item(
                ObjectBuilder::new()
                    .additional_properties(Some(AdditionalProperties::FreeForm(false)))
                    .required(tag)
                    .property(tag, inner),
            );
        }
        schema.into()
    }
}

impl ToSchema for Scalar {}

fn nullable(kind: Type, allows_null: bool) -> SchemaType {
    if allows_null {
        [kind, Type::Null].into_iter().collect()
    } else {
        kind.into()
    }
}

fn object(fields: &Fields, allows_null: bool) -> Object {
    let mut row = ObjectBuilder::new()
        .schema_type(nullable(Type::Object, allows_null))
        .additional_properties(Some(AdditionalProperties::FreeForm(false)));
    for (key, ty) in fields {
        row = row.property(key, field(ty, false));
        if !matches!(ty, Scalar::Optional(_)) {
            row = row.required(key);
        }
    }
    row.build()
}

fn field(ty: &Scalar, allows_null: bool) -> RefOr<Schema> {
    let kind = match ty {
        Scalar::String => Type::String,
        Scalar::Int => Type::Integer,
        Scalar::Float => Type::Number,
        Scalar::Boolean => Type::Boolean,
        Scalar::Json => {
            let mut types = vec![
                Type::Object,
                Type::Array,
                Type::String,
                Type::Number,
                Type::Boolean,
            ];
            if allows_null {
                types.push(Type::Null);
            }
            return ObjectBuilder::new()
                .schema_type(types.into_iter().collect::<SchemaType>())
                .into();
        }
        Scalar::Object(fields) => return object(fields, allows_null).into(),
        Scalar::List(item) => {
            return ArrayBuilder::new()
                .schema_type(nullable(Type::Array, allows_null))
                .items(field(item, false))
                .into();
        }
        Scalar::Nullable(inner) => return field(inner, true),
        Scalar::Optional(inner) => return field(inner, allows_null),
    };
    let mut schema = ObjectBuilder::new().schema_type(nullable(kind, allows_null));
    if matches!(ty, Scalar::Int) {
        schema = schema
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::Int32)))
            .minimum(Some(i32::MIN))
            .maximum(Some(i32::MAX));
    }
    schema.into()
}

/// Exports the package contract without launching the plugin.
pub async fn package_openapi(directory: &Path) -> Result<OpenApi> {
    let data = read_manifest(directory).await?;
    let mut manifest: Manifest = serde_json::from_slice(&data).context("Invalid manifest")?;
    let request = Activation {
        package: manifest.package.clone(),
        version: manifest.version.clone(),
        settings: Default::default(),
    };
    ensure!(request.valid_path(), "Invalid package name or version");
    manifest.prepare(&request, directory).await?;
    manifest.config.compile()?;
    Ok(manifest_document(&manifest.package, &manifest, true))
}

fn metadata(manifest: &Manifest) -> Value {
    let permissions: BTreeSet<_> = manifest
        .permissions
        .iter()
        .map(|permission| permission.key.as_str())
        .chain(manifest.ui_permissions.iter().map(String::as_str))
        .collect();
    let mut publications: Vec<_> = manifest.services.events.publishes.iter().collect();
    publications.sort_unstable_by_key(|&event| (&event.topic, event.version));
    let events: Vec<_> = publications
        .into_iter()
        .map(
            |event| json!({"topic": event.topic, "version": event.version, "schema": event.schema}),
        )
        .collect();
    json!({
        "protocol": manifest.protocol,
        "sdk": crate::UI_SDK_VERSION,
        "settings": manifest.config.ui_schema(),
        "permissions": permissions,
        "events": events,
    })
}

pub(crate) fn fingerprint(manifest: &Manifest) -> String {
    let mut queries: Vec<_> = manifest
        .queries
        .iter()
        .filter(|query| query.publish)
        .collect();
    queries.sort_unstable_by_key(|&query| (&query.name, &query.variant, query.version));
    let mut contract = json!({
        "package": manifest.package,
        "version": manifest.version,
        "plugin": metadata(manifest),
        "queries": queries,
        "commands": manifest.services.command_contracts,
        "exports": manifest.services.exports,
        "imports": manifest.services.imports,
        "command_permissions": manifest.command_permissions,
        "ui_permissions": manifest.ui_permissions.iter().collect::<BTreeSet<_>>(),
        "jobs": manifest.services.jobs,
    });
    contract.sort_all_objects();
    format!("{:x}", Sha256::digest(contract.to_string()))
}

pub(crate) fn connection_document(id: &str, manifest: &Manifest) -> OpenApi {
    manifest_document(id, manifest, false)
}

fn manifest_document(id: &str, manifest: &Manifest, parameterized_id: bool) -> OpenApi {
    let mut doc = document(id, &manifest.version, &manifest.queries, parameterized_id);
    add_commands(
        &mut doc,
        id,
        &manifest.services.command_contracts,
        &manifest.command_permissions,
        parameterized_id,
    );
    let mut plugin = metadata(manifest);
    plugin["fingerprint"] = json!(manifest.contract_fingerprint);
    doc.extensions = Some(
        ExtensionsBuilder::new()
            .add("x-svod-plugin", plugin)
            .build(),
    );
    svod_kernel::plugin::complete_responses(&mut doc);
    doc
}

fn document<'a>(
    id: &str,
    version: &str,
    queries: impl IntoIterator<Item = &'a Query>,
    parameterized_id: bool,
) -> OpenApi {
    let mut doc = OpenApi::new(Info::new(id, version), Paths::new());
    let mut components = Components::new();
    components.add_security_scheme(
        "pluginSession",
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(COOKIE))),
    );
    for q in queries.into_iter().filter(|q| q.publish) {
        let key = format!("plugin.{id}.{}.{}.v{}", q.name, q.variant, q.version);
        let input = format!("{key}.Input");
        let row = format!("{key}.Row");
        components
            .schemas
            .insert(input.clone(), object(&q.inputs, false).into());
        components
            .schemas
            .insert(row.clone(), object(&q.fields, false).into());
        let request = RequestBodyBuilder::new()
            .required(Some(Required::True))
            .content(
                "application/json",
                Content::new(Some(Ref::from_schema_name(input))),
            )
            .build();
        let response = ResponseBuilder::new().description("Result rows").content(
            "application/json",
            Content::new(Some(Array::new(Ref::from_schema_name(row)))),
        );
        let required = std::iter::once("queries.execute")
            .chain(q.required_permissions.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ");
        let mut operation = execution_operation();
        operation.description = Some(format!(
            "All connection permissions are required: {required}"
        ));
        operation.tags = Some(vec![id.into()]);
        operation.operation_id = Some(key);
        operation.security = Some(vec![SecurityRequirement::new(
            "pluginSession",
            Vec::<String>::new(),
        )]);
        operation.request_body = Some(request.into());
        operation
            .responses
            .responses
            .insert("200".into(), response.build().into());
        if let Some(params) = &mut operation.parameters {
            params.retain(|param| {
                matches!(param, RefOr::T(param)
                    if param.name == REVISION_HEADER || (parameterized_id && param.name == "id"))
            });
        }
        let path_id = if parameterized_id {
            operation.extensions = Some(
                ExtensionsBuilder::new()
                    .add(
                        "x-svod-query",
                        json!({
                            "name": q.name,
                            "variant": q.variant,
                            "version": q.version,
                            "inputs": q.inputs,
                            "fields": q.fields,
                        }),
                    )
                    .build(),
            );
            "{id}"
        } else {
            id
        };
        let path = format!("/api/v1/extensions/{path_id}/{}/{}", q.name, q.variant);
        doc.paths
            .add_path_operation(path, vec![HttpMethod::Post], operation);
    }
    doc.components = Some(components);
    doc
}

fn add_commands<'a>(
    doc: &mut OpenApi,
    id: &str,
    commands: impl IntoIterator<Item = (&'a String, &'a CommandContract)>,
    command_permissions: &BTreeMap<String, Vec<String>>,
    parameterized_id: bool,
) {
    for (name, contract) in commands {
        let key = format!("plugin.{id}.command.{name}.v{}", contract.version);
        let components = doc.components.get_or_insert_default();
        let input = command_schema(&contract.input, &format!("{key}.Input"), components);
        let output = command_schema(&contract.output, &format!("{key}.Output"), components);
        let mut operation = command_operation();
        operation.operation_id = Some(key);
        operation.tags = Some(vec![id.into()]);
        operation.security = Some(vec![SecurityRequirement::new(
            "pluginSession",
            Vec::<String>::new(),
        )]);
        operation.description = Some(match command_permissions.get(name) {
            Some(required) => format!(
                "All connection permissions are required: commands.execute, {}",
                required.join(", ")
            ),
            None => "Only administrators can execute this command".into(),
        });
        operation.extensions = Some(
            ExtensionsBuilder::new()
                .add(
                    "x-svod-command",
                    json!({"name": name, "version": contract.version}),
                )
                .build(),
        );
        if let Some(params) = &mut operation.parameters {
            params.retain(|param| {
                matches!(param, RefOr::T(param)
                    if param.name == REVISION_HEADER || (parameterized_id && param.name == "id"))
            });
        }
        operation.request_body = Some(
            RequestBodyBuilder::new()
                .required(Some(Required::True))
                .content("application/json", Content::new(Some(input)))
                .build()
                .into(),
        );
        operation.responses.responses.insert(
            "200".into(),
            ResponseBuilder::new()
                .description("Command result")
                .content("application/json", Content::new(Some(output)))
                .build()
                .into(),
        );
        let path_id = if parameterized_id { "{id}" } else { id };
        doc.paths.add_path_operation(
            format!("/api/v1/plugin-host/connections/{path_id}/commands/{name}"),
            vec![HttpMethod::Post],
            operation,
        );
    }
}

fn command_schema(schema: &Value, key: &str, components: &mut Components) -> RefOr<Schema> {
    fn rewrite_refs(schema: &mut Value, key: &str) {
        let Some(object) = schema.as_object_mut() else {
            return;
        };
        if let Some(reference) = object.get_mut("$ref")
            && let Some(name) = reference.as_str().and_then(|r| r.strip_prefix("#/$defs/"))
        {
            *reference = json!(format!("#/components/schemas/{key}.{name}"));
        }
        for &(field, _) in SCHEMA_MAPS {
            if let Some(children) = object.get_mut(field).and_then(Value::as_object_mut) {
                children
                    .values_mut()
                    .for_each(|child| rewrite_refs(child, key));
            }
        }
        for &(field, _) in SCHEMA_ARRAYS {
            if let Some(children) = object.get_mut(field).and_then(Value::as_array_mut) {
                children
                    .iter_mut()
                    .for_each(|child| rewrite_refs(child, key));
            }
        }
        for &(field, _) in SCHEMA_FIELDS {
            if let Some(child) = object.get_mut(field) {
                rewrite_refs(child, key);
            }
        }
    }

    fn inline(value: Value) -> RefOr<Schema> {
        // Keep all JSON Schema keywords; Utoipa's typed schema only models a subset.
        let fields = match value {
            Value::Object(fields) => fields.into_iter().collect(),
            Value::Bool(false) => [("not", json!({}))].into_iter().collect(),
            _ => Default::default(),
        };
        ObjectBuilder::new()
            .schema_type(SchemaType::AnyValue)
            .extensions(Some(fields))
            .into()
    }

    let mut root = schema.clone();
    if let Some(Value::Object(definitions)) =
        root.as_object_mut().and_then(|obj| obj.remove("$defs"))
    {
        for (name, mut schema) in definitions {
            rewrite_refs(&mut schema, key);
            components
                .schemas
                .insert(format!("{key}.{name}"), inline(schema));
        }
    }
    rewrite_refs(&mut root, key);
    if root.get("$ref").is_some() {
        root = json!({"allOf": [root]});
    }
    inline(root)
}

impl Connection {
    pub fn ui_fingerprint(&self) -> String {
        self.contract_fingerprint.clone()
    }

    fn command_allowed(&self, name: &str, access: &PermissionSet, is_admin: bool) -> bool {
        self.command_permissions
            .get(name)
            .map_or(is_admin, |required| access.allows_all(required, &self.id))
    }

    pub(crate) fn has_visible_commands(&self, access: &PermissionSet, is_admin: bool) -> bool {
        access.allows("commands.execute", &self.id)
            && self
                .services
                .command_contracts
                .keys()
                .any(|name| self.command_allowed(name, access, is_admin))
    }

    pub(crate) fn visible_document(&self, access: &PermissionSet, is_admin: bool) -> OpenApi {
        let can_query = access.allows("queries.execute", &self.id);
        let can_command = access.allows("commands.execute", &self.id);
        let query_allowed =
            |q: &Query| can_query && access.allows_all(&q.required_permissions, &self.id);
        let command_allowed =
            |name: &String| can_command && self.command_allowed(name, access, is_admin);
        if self.queries.iter().filter(|q| q.publish).all(query_allowed)
            && self.services.command_contracts.keys().all(command_allowed)
        {
            return self.document.clone();
        }
        let mut doc = document(
            &self.id,
            &self.version,
            self.queries.iter().filter(|q| query_allowed(q)),
            false,
        );
        add_commands(
            &mut doc,
            &self.id,
            self.services
                .command_contracts
                .iter()
                .filter(|(name, _)| command_allowed(name)),
            &self.command_permissions,
            false,
        );
        doc.extensions.clone_from(&self.document.extensions);
        svod_kernel::plugin::complete_responses(&mut doc);
        doc
    }
}

#[async_trait::async_trait]
impl svod_kernel::plugin::LiveOpenApi for Registry {
    async fn extend(
        &self,
        state: &svod_kernel::AppState,
        user: &svod_kernel::domain::access::AuthUser,
        document: &mut OpenApi,
    ) -> svod_kernel::error::ApiResult<()> {
        if user.is_guest() || user.uid().is_empty() {
            return Ok(());
        }
        let access = PermissionSet::load(state, user).await?;
        let is_admin = user.can(caps::ADMIN);
        for connection in self.snapshot().connections.values() {
            if access.allows("queries.execute", &connection.id)
                || connection.has_visible_commands(&access, is_admin)
            {
                document.merge(connection.visible_document(&access, is_admin));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use utoipa::OpenApi as _;

    #[tokio::test]
    async fn exports_published_package_contract_without_binary() -> Result<()> {
        struct TempDirectory(std::path::PathBuf);

        impl Drop for TempDirectory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let directory = TempDirectory(std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()));
        tokio::fs::create_dir(&directory.0).await?;
        let path = directory.0.join("manifest.json");
        let inputs = json!({
            "key": {"nullable": "int"},
            "options": {"optional": {"object": {"flags": {"list": "boolean"}}}}
        });
        let fields = json!({"value": {"optional": {"nullable": "string"}}});
        let mut manifest = json!({
            "package": "example",
            "version": "2.0.1",
            "protocol": svod_plugin_protocol::PROTOCOL_VERSION,
            "config": {
                "schema": {
                    "type":"object",
                    "properties":{
                        "token":{"type":"string"},
                        "options":{"type":"object","properties":{
                            "default":{"type":"integer","default":8}
                        }}
                    },
                    "required":["token","options"]
                },
                "defaults":{"options":{"default":5}},
                "secrets":["token"]
            },
            "permissions":[
                {"key":"integrations.example.execute","description":"Execute sample command"},
                {"key":"integrations.example.ui","description":"Use sample UI"}
            ],
            "ui_permissions":["integrations.example.ui"],
            "command_permissions":{"submit":["integrations.example.execute"]},
            "services":{
                "commands":["submit"],
                "command_contracts":{"submit":{
                    "version":1,
                    "input":{
                        "$defs":{"Node":{"type":"object","properties":{
                            "children":{"type":"array","items":{"$ref":"#/$defs/Node"}}
                        }}},
                        "type":"object",
                        "properties":{"$ref":{"$ref":"#/$defs/Node"}},
                        "required":["$ref"],
                        "additionalProperties":false
                    },
                    "output":{"type":"string","const":"accepted"}
                }}
            },
            "events":{"publishes":[{"type":"work.done","version":1,"schema":{"type":"integer"}}]},
            "queries": [
                {"name":"read","variant":"by_key","version":2,"publish":true,"inputs":inputs,"fields":fields},
                {"name":"read","variant":"private","version":1,"fields":{"value":"int"}}
            ]
        });
        tokio::fs::write(&path, serde_json::to_vec(&manifest)?).await?;

        let doc = serde_json::to_value(package_openapi(&directory.0).await?)?;
        assert_eq!(doc["info"]["title"], "example");
        assert_eq!(doc["info"]["version"], "2.0.1");
        assert_eq!(doc["paths"].as_object().map(|paths| paths.len()), Some(2));
        let plugin = &doc["x-svod-plugin"];
        assert_eq!(
            plugin["settings"],
            json!({"type":"object","properties":{"options":{
                "type":"object","properties":{"default":{"type":"integer"}}
            }},"required":["options"],"additionalProperties":false})
        );
        assert_eq!(plugin["protocol"], svod_plugin_protocol::PROTOCOL_VERSION);
        assert_eq!(plugin["sdk"], crate::UI_SDK_VERSION);
        assert_eq!(
            plugin["permissions"],
            json!(["integrations.example.execute", "integrations.example.ui"])
        );
        assert_eq!(
            plugin["events"],
            json!([{"topic":"work.done","version":1,"schema":{"type":"integer"}}])
        );
        let command = &doc["paths"]["/api/v1/plugin-host/connections/{id}/commands/submit"]["post"];
        assert_eq!(command["operationId"], "plugin.example.command.submit.v1");
        assert_eq!(
            command["x-svod-command"],
            json!({"name":"submit","version":1})
        );
        let request = &command["requestBody"]["content"]["application/json"]["schema"];
        let node = "plugin.example.command.submit.v1.Input.Node";
        let reference = format!("#/components/schemas/{node}");
        assert_eq!(request["properties"]["$ref"]["$ref"], reference);
        assert!(request.get("$defs").is_none());
        assert_eq!(
            doc["components"]["schemas"][node]["properties"]["children"]["items"]["$ref"],
            reference
        );
        assert_eq!(
            command["responses"]["200"]["content"]["application/json"]["schema"],
            json!({"type":"string","const":"accepted"})
        );
        assert_eq!(
            command["responses"]["400"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ErrorBody"
        );
        let post = &doc["paths"]["/api/v1/extensions/{id}/read/by_key"]["post"];
        assert_eq!(post["operationId"], "plugin.example.read.by_key.v2");
        assert_eq!(
            post["x-svod-query"],
            json!({"name":"read","variant":"by_key","version":2,"inputs":inputs,"fields":fields})
        );
        let params = post["parameters"]
            .as_array()
            .context("missing parameters")?;
        assert_eq!(params.len(), 2);
        for (name, location, required) in
            [("id", "path", true), ("X-Svod-Revision", "header", false)]
        {
            let param = params
                .iter()
                .find(|param| param["name"] == name)
                .with_context(|| format!("missing {name} parameter"))?;
            assert_eq!(param["in"], location);
            assert_eq!(param["required"].as_bool().unwrap_or(false), required);
            assert_eq!(param["schema"]["type"], "string");
        }
        let schemas = &doc["components"]["schemas"];
        let input = jsonschema::validator_for(&schemas["plugin.example.read.by_key.v2.Input"])?;
        let row = jsonschema::validator_for(&schemas["plugin.example.read.by_key.v2.Row"])?;
        let query: Query = serde_json::from_value(manifest["queries"][0].clone())?;
        for (data, valid) in [
            (json!({"key":null}), true),
            (json!({"key":i32::MIN,"options":{"flags":[true]}}), true),
            (json!({"key":i64::from(i32::MAX) + 1}), false),
            (json!({"key":1,"options":null}), false),
            (json!({"key":1,"options":{"flags":[null]}}), false),
            (json!({"key":1,"extra":false}), false),
            (json!({}), false),
        ] {
            assert_eq!(query.validate_args(&data).is_ok(), valid, "{data}");
            assert_eq!(input.is_valid(&data), valid, "{data}");
        }
        for (data, valid) in [
            (json!({}), true),
            (json!({"value":null}), true),
            (json!({"value":3}), false),
            (json!({"extra":false}), false),
        ] {
            assert_eq!(
                query.validate_rows(std::slice::from_ref(&data)).is_ok(),
                valid,
                "{data}"
            );
            assert_eq!(row.is_valid(&data), valid, "{data}");
        }

        manifest["installation"] = json!({
            "sha256":"",
            "operator":"admin",
            "approved":["host.native","host.events","integrations.example.ui"]
        });
        tokio::fs::write(&path, serde_json::to_vec(&manifest)?).await?;
        let reduced = serde_json::to_value(package_openapi(&directory.0).await?)?;
        assert_eq!(
            reduced["x-svod-plugin"]["fingerprint"],
            plugin["fingerprint"]
        );
        assert!(
            reduced["paths"]
                .get("/api/v1/plugin-host/connections/{id}/commands/submit")
                .is_none()
        );
        assert!(reduced["components"]["schemas"].get(node).is_none());
        manifest
            .as_object_mut()
            .context("manifest object")?
            .remove("installation");

        manifest["services"]["command_contracts"]["submit"]["output"]["const"] = json!("queued");
        tokio::fs::write(&path, serde_json::to_vec(&manifest)?).await?;
        let changed = serde_json::to_value(package_openapi(&directory.0).await?)?;
        assert_ne!(
            changed["x-svod-plugin"]["fingerprint"],
            plugin["fingerprint"]
        );

        manifest["version"] = json!("2.0");
        tokio::fs::write(&path, serde_json::to_vec(&manifest)?).await?;
        assert!(package_openapi(&directory.0).await.is_err());
        manifest["version"] = json!("2.0.1");
        manifest["queries"][1]["fields"] = json!({"value":{"list":{"optional":"int"}}});
        tokio::fs::write(path, serde_json::to_vec(&manifest)?).await?;
        assert!(package_openapi(&directory.0).await.is_err());
        Ok(())
    }

    #[test]
    fn nested_swagger_shapes_preserve_required_and_nullable() -> anyhow::Result<()> {
        let query: Query = serde_json::from_value(json!({
            "name":"lookup","variant":"by_key","version":1,"publish":true,
            "inputs":{"details":{"object":{"items":{"list":{"nullable":"int"}},
                "note":{"optional":"string"}, "ready":{"nullable":"boolean"}}}},
            "fields":{"value":{"optional":{"nullable":{"list":"string"}}}}
        }))?;
        let doc = serde_json::to_value(document("test", "1.0.0", &[query], false))?;
        let schemas = &doc["components"]["schemas"];
        let details = &schemas["plugin.test.lookup.by_key.v1.Input"]["properties"]["details"];
        assert_eq!(details["required"], json!(["items", "ready"]));
        assert_eq!(details["additionalProperties"], false);
        assert_eq!(details["properties"]["note"]["type"], "string");
        assert_eq!(
            details["properties"]["ready"]["type"],
            json!(["boolean", "null"])
        );
        assert_eq!(
            details["properties"]["items"]["items"],
            json!({
                "type":["integer","null"], "format":"int32",
                "minimum": i32::MIN, "maximum": i32::MAX
            })
        );
        let row = &schemas["plugin.test.lookup.by_key.v1.Row"];
        assert!(row.get("required").is_none());
        assert_eq!(row["properties"]["value"]["type"], json!(["array", "null"]));
        Ok(())
    }

    #[test]
    fn publication_is_explicit_and_component_names_are_scoped() -> anyhow::Result<()> {
        let queries: Vec<Query> = serde_json::from_value(json!([
            {"name":"stats","variant":"day","version":2,"inputs":{"active":"boolean"},"fields":{"n":"int"},"publish":true},
            {"name":"stats","variant":"internal","version":1,"fields":{"private":"string"}}
        ]))?;
        let mut spec = crate::api::Doc::openapi();
        spec.merge(document("red", "1.0.0", &queries, false));
        spec.merge(document("blue", "1.0.0", &queries, false));
        let doc = serde_json::to_value(spec)?;
        assert_eq!(
            doc["paths"]["/api/v1/extensions/{id}/{name}/{variant}"]["post"]["operationId"],
            "executeExtension"
        );
        for id in ["red", "blue"] {
            assert!(
                doc["paths"]
                    .get(format!("/api/v1/extensions/{id}/stats/internal"))
                    .is_none()
            );
            let post = &doc["paths"][format!("/api/v1/extensions/{id}/stats/day")]["post"];
            assert_eq!(post["parameters"][0]["name"], "X-Svod-Revision");
            assert!(post["parameters"].get(1).is_none());
            let reference =
                &post["responses"]["200"]["content"]["application/json"]["schema"]["items"]["$ref"];
            assert_eq!(
                reference,
                &format!("#/components/schemas/plugin.{id}.stats.day.v2.Row")
            );
            let input = &doc["components"]["schemas"][format!("plugin.{id}.stats.day.v2.Input")];
            assert_eq!(input["properties"]["active"]["type"], "boolean");
            assert_eq!(input["additionalProperties"], false);
        }
        Ok(())
    }
}
