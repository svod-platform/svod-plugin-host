use svod_kernel::session::COOKIE;
use utoipa::openapi::{
    Array, Components, Content, HttpMethod, Info, KnownFormat, Object, ObjectBuilder, OpenApi,
    Paths, Ref, RefOr, Required, Response, ResponseBuilder, Schema, SchemaFormat,
    SecurityRequirement, Type,
    path::OperationBuilder,
    request_body::RequestBodyBuilder,
    schema::{AdditionalProperties, AnyOfBuilder, ArrayBuilder, SchemaType},
    security::{ApiKey, ApiKeyValue, SecurityScheme},
};
use utoipa::{PartialSchema, ToSchema};

use crate::{Connection, Query, Registry, Scalar, manifest::Fields};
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
                .enum_values(Some(["string", "int", "float", "boolean"])),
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
        schema = schema.format(Some(SchemaFormat::KnownFormat(KnownFormat::Int32)));
    }
    schema.into()
}

pub(crate) fn document<'a>(
    id: &str,
    version: &str,
    queries: impl IntoIterator<Item = &'a Query>,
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
        let response = ResponseBuilder::new()
            .description("Строки результата")
            .content(
                "application/json",
                Content::new(Some(Array::new(Ref::from_schema_name(row)))),
            );
        let required = std::iter::once("queries.execute")
            .chain(q.required_permissions.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ");
        let operation = OperationBuilder::new()
            .description(Some(format!("Требуются все права на {id}: {required}")))
            .tag(id)
            .operation_id(Some(key))
            .security(SecurityRequirement::new(
                "pluginSession",
                Vec::<String>::new(),
            ))
            .request_body(Some(request))
            .response("200", response)
            .response("400", Response::new("Параметры не соответствуют запросу"))
            .response("401", Response::new("Требуется вход"))
            .response("403", Response::new("Нет доступа к подключению"))
            .response("502", Response::new("Некорректный ответ плагина"))
            .response("503", Response::new("Подключение занято"));
        let path = format!("/api/v1/extensions/{id}/{}/{}", q.name, q.variant);
        doc.paths
            .add_path_operation(path, vec![HttpMethod::Post], operation);
    }
    doc.components = Some(components);
    doc
}

impl Connection {
    pub(crate) fn visible_document(&self, access: &PermissionSet) -> OpenApi {
        let allowed = |query: &Query| access.allows_all(&query.required_permissions, &self.id);
        if self.queries.iter().filter(|q| q.publish).all(allowed) {
            return self.document.clone();
        }
        document(
            &self.id,
            &self.version,
            self.queries.iter().filter(|q| allowed(q)),
        )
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
        for connection in self.snapshot().connections.values() {
            if access.allows("queries.execute", &connection.id) {
                document.merge(connection.visible_document(&access));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nested_swagger_shapes_preserve_required_and_nullable() -> anyhow::Result<()> {
        let query: Query = serde_json::from_value(json!({
            "name":"lookup","variant":"by_key","version":1,"publish":true,
            "inputs":{"details":{"object":{"items":{"list":{"nullable":"int"}},
                "note":{"optional":"string"}, "ready":{"nullable":"boolean"}}}},
            "fields":{"value":{"optional":{"nullable":{"list":"string"}}}}
        }))?;
        let doc = serde_json::to_value(document("test", "1.0.0", &[query]))?;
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
                "type":["integer","null"], "format":"int32"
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
        let mut spec = document("red", "1.0.0", &queries);
        spec.merge(document("blue", "1.0.0", &queries));
        let doc = serde_json::to_value(spec)?;
        assert_eq!(doc["paths"].as_object().map(|paths| paths.len()), Some(2));
        assert!(!doc.to_string().contains("internal"));
        for id in ["red", "blue"] {
            let post = &doc["paths"][format!("/api/v1/extensions/{id}/stats/day")]["post"];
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
