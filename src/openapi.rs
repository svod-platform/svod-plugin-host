use svod_kernel::session::COOKIE;
use utoipa::openapi::{
    Array, Components, Content, HttpMethod, Info, KnownFormat, Object, ObjectBuilder, OpenApi,
    Paths, Ref, Required, Response, ResponseBuilder, SchemaFormat, SecurityRequirement, Type,
    path::OperationBuilder,
    request_body::RequestBodyBuilder,
    schema::AdditionalProperties,
    security::{ApiKey, ApiKeyValue, SecurityScheme},
};

use crate::{Query, Registry, Scalar, manifest::Fields};

fn object(fields: &Fields) -> Object {
    let mut row =
        ObjectBuilder::new().additional_properties(Some(AdditionalProperties::FreeForm(false)));
    for (key, ty) in fields {
        let field = match ty {
            Scalar::String => Object::with_type(Type::String),
            Scalar::Int => ObjectBuilder::new()
                .schema_type(Type::Integer)
                .format(Some(SchemaFormat::KnownFormat(KnownFormat::Int32)))
                .build(),
            Scalar::Float => Object::with_type(Type::Number),
            Scalar::Boolean => Object::with_type(Type::Boolean),
        };
        row = row.property(key, field).required(key);
    }
    row.build()
}

pub(crate) fn document(id: &str, version: &str, queries: &[Query]) -> OpenApi {
    let mut doc = OpenApi::new(Info::new(id, version), Paths::new());
    let mut components = Components::new();
    components.add_security_scheme(
        "pluginSession",
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(COOKIE))),
    );
    for q in queries.iter().filter(|q| q.publish) {
        let key = format!("plugin.{id}.{}.{}.v{}", q.name, q.variant, q.version);
        let input = format!("{key}.Input");
        let row = format!("{key}.Row");
        components
            .schemas
            .insert(input.clone(), object(&q.inputs).into());
        components
            .schemas
            .insert(row.clone(), object(&q.fields).into());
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
        let operation = OperationBuilder::new()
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

impl Registry {
    pub fn extend_openapi(&self, document: &mut OpenApi) {
        let snapshot = self.snapshot();
        for connection in snapshot.connections.values() {
            document.merge(connection.document.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
