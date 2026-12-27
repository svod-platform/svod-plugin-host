use std::collections::{BTreeMap, BTreeSet};

use diesel::{
    QueryableByName, sql_query,
    sql_types::{BigInt, Jsonb, Nullable, Text},
};
use diesel_async::RunQueryDsl;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use svod_kernel::storage::PgPool;
use svod_plugin_protocol::MAX_MESSAGE_BYTES;
use tonic::Status;
use uuid::Uuid;

use super::{JsonRecord, delta::Tables, jsonb_compatible, schema_name, validate_json};

const MAX_PLAN_TERMS: usize = 96;
const MAX_KEYS: usize = 12;
const MAX_LIMIT: u32 = 10_000;
const MAX_ALGEBRA_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetKind {
    Entity,
    Relation,
}

#[derive(Clone, Serialize)]
pub struct DatasetSource {
    pub snapshot: Option<Uuid>,
    pub definition: String,
    pub definition_version: Option<u32>,
    pub kind: DatasetKind,
    pub include_disappeared: bool,
    pub filter: Map<String, Value>,
    pub left: Option<Value>,
    pub right: Option<Value>,
}

pub struct SnapshotQuery {
    pub algebra: Value,
    pub after: Option<SnapshotCursor>,
    pub limit: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCursor {
    snapshot: Uuid,
    binding: String,
    key: String,
}

impl SnapshotCursor {
    pub fn snapshot(&self) -> Uuid {
        self.snapshot
    }
}

pub struct SnapshotPage {
    pub rows: Vec<Value>,
    pub next: Option<SnapshotCursor>,
    pub snapshot: Uuid,
    pub definition_version: u32,
}

#[derive(Deserialize)]
struct Run {
    phase: String,
    catalog: Vec<DefinitionId>,
}

#[derive(Deserialize)]
struct DefinitionId {
    name: String,
    version: u32,
}

#[derive(Deserialize)]
struct Definition {
    kind: DatasetKind,
    #[serde(default)]
    fields: BTreeMap<String, Field>,
    key: Option<Vec<String>>,
    left: Option<DefinitionId>,
    right: Option<DefinitionId>,
}

impl Definition {
    fn accepts_key(&self, value: &Value) -> bool {
        let Some(fields) = &self.key else {
            return false;
        };
        if let [field] = fields.as_slice() {
            return self
                .fields
                .get(field)
                .is_some_and(|field| field.scalar(value));
        }
        value.as_object().is_some_and(|object| {
            object.len() == fields.len()
                && fields.iter().all(|key| {
                    self.fields
                        .get(key)
                        .zip(object.get(key))
                        .is_some_and(|(field, value)| field.scalar(value))
                })
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Type {
    String,
    Integer,
    Number,
    Boolean,
    Json,
}

#[derive(Deserialize)]
struct Field {
    #[serde(rename = "type")]
    ty: Type,
    #[serde(default)]
    nullable: bool,
    #[serde(default)]
    indexed: bool,
    #[serde(default)]
    list: bool,
}

impl Field {
    fn scalar(&self, value: &Value) -> bool {
        match self.ty {
            Type::String => value.is_string(),
            Type::Integer => value.as_i64().is_some(),
            Type::Number => value.is_number(),
            Type::Boolean => value.is_boolean(),
            Type::Json => !value.is_null(),
        }
    }

    fn accepts(&self, value: &Value) -> bool {
        if value.is_null() {
            self.nullable
        } else if self.list {
            value
                .as_array()
                .is_some_and(|items| items.iter().all(|value| self.scalar(value)))
        } else {
            self.scalar(value)
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
#[derive(Default)]
struct Algebra {
    filter: Option<Value>,
    group_by: Vec<String>,
    aggregates: Vec<Aggregate>,
    order_by: Vec<Order>,
    distinct: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    field: String,
    #[serde(default)]
    desc: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Op {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    Distinct,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Aggregate {
    op: Op,
    field: Option<String>,
    #[serde(rename = "as")]
    alias: String,
    #[serde(default)]
    distinct: bool,
}

fn path_ok(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 128
        && path.split('.').count() <= 8
        && path.split('.').all(|segment| {
            !segment.is_empty()
                && !segment.starts_with('$')
                && !segment.chars().any(|c| c.is_whitespace() || c.is_control())
        })
}

fn predicate_ok(value: &Value, remaining: &mut usize, depth: usize) -> Option<()> {
    *remaining = remaining.checked_sub(1)?;
    if depth >= 12 {
        return None;
    }
    let map = value.as_object()?;
    if map.len() == 1 {
        for key in ["and", "or"] {
            if let Some(children) = map.get(key) {
                let children = children.as_array()?;
                if children.is_empty() {
                    return None;
                }
                return children
                    .iter()
                    .try_for_each(|child| predicate_ok(child, remaining, depth + 1));
            }
        }
        if let Some(child) = map.get("not") {
            return predicate_ok(child, remaining, depth + 1);
        }
    }
    if !path_ok(map.get("field")?.as_str()?) {
        return None;
    }
    match map.get("op")?.as_str()? {
        "isNull" if map.len() == 2 => Some(()),
        "eq" | "ne" | "gt" | "gte" | "lt" | "lte" if map.len() == 3 => {
            if let Some(field) = map.get("otherField") {
                path_ok(field.as_str()?).then_some(())
            } else {
                map.get("value")
                    .filter(|v| !v.is_object() && !v.is_array())?;
                Some(())
            }
        }
        _ => None,
    }
}

impl Algebra {
    fn parse(value: &Value) -> Option<Self> {
        let encoded = serde_json::to_vec(value).ok()?;
        if encoded.len() > MAX_ALGEBRA_BYTES || !jsonb_compatible(value) {
            return None;
        }
        let algebra: Self = serde_json::from_slice(&encoded).ok()?;
        let keys = algebra
            .group_by
            .iter()
            .chain(&algebra.distinct)
            .chain(algebra.order_by.iter().map(|order| &order.field));
        if keys.clone().count() > MAX_KEYS
            || !keys.clone().all(|key| path_ok(key))
            || algebra.aggregates.len() > MAX_KEYS
        {
            return None;
        }
        let mut group = algebra
            .group_by
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        group.sort_unstable();
        if group.windows(2).any(|p| {
            p[0] == p[1]
                || p[1]
                    .strip_prefix(p[0])
                    .is_some_and(|rest| rest.starts_with('.'))
        }) {
            return None;
        }
        let mut aliases = BTreeSet::new();
        for agg in &algebra.aggregates {
            if matches!(agg.op, Op::Distinct)
                || !path_ok(&agg.alias)
                || agg.alias.contains('.')
                || !aliases.insert(agg.alias.as_str())
                || group
                    .iter()
                    .any(|key| key.split('.').next() == Some(agg.alias.as_str()))
                || !agg
                    .field
                    .as_ref()
                    .map_or(matches!(agg.op, Op::Count) && !agg.distinct, |field| {
                        path_ok(field)
                    })
            {
                return None;
            }
        }
        if let Some(filter) = &algebra.filter {
            let mut budget = MAX_PLAN_TERMS;
            predicate_ok(filter, &mut budget, 0)?;
        }
        Some(algebra)
    }
}

/// Classifies the algebra without querying a deployment. Column types are checked against the pinned definition at execution.
pub fn supports_snapshot_algebra(algebra: &Value) -> bool {
    Algebra::parse(algebra).is_some()
}

fn digest(mut value: Value) -> Result<String, Status> {
    value.sort_all_objects();
    let bytes = serde_json::to_vec(&value)
        .map_err(|_| Status::invalid_argument("invalid dataset query"))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn definition_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
}

fn row_type(definition: &Definition, path: &str) -> Option<Type> {
    match path {
        "disappeared" => Some(Type::Boolean),
        "last_seen_run" | "source.connection" | "source.name" | "source.variant" => {
            Some(Type::String)
        }
        "source.version" => Some(Type::Integer),
        "key" if definition.kind == DatasetKind::Entity => {
            let [field] = definition.key.as_deref()? else {
                return Some(Type::Json);
            };
            Some(definition.fields.get(field)?.ty)
        }
        "key" | "left" | "right" | "source" | "attributes" => Some(Type::Json),
        _ => {
            let key = path.strip_prefix("attributes.")?;
            let field = definition.fields.get(key)?;
            Some(if field.list { Type::Json } else { field.ty })
        }
    }
}

fn orderable(ty: Type) -> Option<Type> {
    matches!(ty, Type::String | Type::Boolean | Type::Integer).then_some(ty)
}

#[derive(Default)]
struct Compiler {
    binds: Vec<Value>,
}

impl Compiler {
    // All dynamic SQL fragments below are fixed templates, generated aliases, or parameter indexes.
    fn param(&mut self, value: Value) -> String {
        let index = self.binds.len();
        self.binds.push(value);
        format!("($3::jsonb -> {index})")
    }

    fn field(&mut self, path: &str) -> String {
        let path = path
            .split('.')
            .map(|part| format!("({} #>> '{{}}')", self.param(json!(part))))
            .collect::<Vec<_>>()
            .join(", ");
        format!("pg_catalog.jsonb_extract_path(value, {path})")
    }

    fn filter(&mut self, definition: &Definition, filter: &Value) -> Option<String> {
        for (name, sql) in [("and", " AND "), ("or", " OR ")] {
            if let Some(children) = filter.get(name) {
                let children = children
                    .as_array()?
                    .iter()
                    .map(|child| self.filter(definition, child))
                    .collect::<Option<Vec<_>>>()?;
                return Some(format!("({})", children.join(sql)));
            }
        }
        if let Some(child) = filter.get("not") {
            return Some(format!("NOT ({})", self.filter(definition, child)?));
        }
        let path = filter.get("field")?.as_str()?;
        let ty = row_type(definition, path)?;
        let left = self.field(path);
        let op = filter.get("op")?.as_str()?;
        if op == "isNull" {
            return Some(format!("({left} = 'null'::jsonb)"));
        }
        let (right, right_type) = if let Some(field) = filter.get("otherField") {
            let path = field.as_str()?;
            (
                self.field(path),
                Some(orderable(row_type(definition, path)?)?),
            )
        } else {
            let value = filter.get("value")?;
            (
                self.param(value.clone()),
                match value {
                    Value::Null => None,
                    Value::Bool(_) => Some(Type::Boolean),
                    Value::String(_) => Some(Type::String),
                    Value::Number(n) if n.as_i64().is_some() || n.as_u64().is_some() => {
                        Some(Type::Integer)
                    }
                    _ => return None,
                },
            )
        };
        let ty = orderable(ty)?;
        match op {
            "eq" => return Some(format!("({left} = {right})")),
            "ne" => return Some(format!("({left} <> {right})")),
            _ => {}
        }
        if right_type != Some(ty) {
            return Some("NULL::boolean".into());
        }
        let op = match op {
            "gt" => ">",
            "gte" => ">=",
            "lt" => "<",
            "lte" => "<=",
            _ => return None,
        };
        let left_order = scalar(&left, ty);
        let right_order = scalar(&right, ty);
        Some(format!(
            "(CASE WHEN {left} <> 'null'::jsonb AND {right} <> 'null'::jsonb THEN {left_order} {op} {right_order} END)"
        ))
    }
}

fn scalar(expr: &str, ty: Type) -> String {
    if ty == Type::String {
        format!("({expr} #>> '{{}}') COLLATE pg_catalog.\"C\"")
    } else {
        expr.to_owned()
    }
}

fn rank(expr: &str) -> String {
    format!("CASE WHEN {expr} IS NULL THEN 0 WHEN {expr} = 'null'::jsonb THEN 1 ELSE 2 END")
}

fn aggregate(agg: &Aggregate, field: Option<(&str, Type)>) -> Option<(String, Type)> {
    let Some((field, ty)) = field else {
        return Some(("pg_catalog.to_jsonb(count(*))".into(), Type::Integer));
    };
    let val = format!("NULLIF({field}, 'null'::jsonb)");
    let distinct = if agg.distinct { "DISTINCT " } else { "" };
    Some(match agg.op {
        Op::Count if !agg.distinct || orderable(ty).is_some() => (
            format!("pg_catalog.to_jsonb(count({distinct}{val}))"),
            Type::Integer,
        ),
        Op::Sum | Op::Avg if ty == Type::Integer => {
            let num = format!("({val} #>> '{{}}')::numeric");
            let sum = format!("sum({distinct}{num})");
            if matches!(agg.op, Op::Sum) {
                // Out-of-range integers are an error in the residual evaluator, not rounded floats.
                (
                    format!(
                        "CASE WHEN {sum} BETWEEN -9223372036854775808 AND 18446744073709551615
                         THEN to_jsonb({sum}) ELSE to_jsonb({sum}::bigint) END"
                    ),
                    Type::Integer,
                )
            } else {
                let count = format!("NULLIF(count({distinct}{num}), 0)");
                (
                    format!(
                        "CASE WHEN mod({sum}, {count}) = 0 THEN to_jsonb(div({sum}, {count}))
                          ELSE to_jsonb({sum}::double precision / {count}::double precision) END"
                    ),
                    Type::Number,
                )
            }
        }
        Op::Min | Op::Max => {
            orderable(ty)?;
            let min = matches!(agg.op, Op::Min);
            let op = if min { "min" } else { "max" };
            let expr = match ty {
                Type::String => format!("{op}((({val}) #>> '{{}}') COLLATE pg_catalog.\"C\")"),
                Type::Integer => format!("{op}(({val} #>> '{{}}')::bigint)"),
                Type::Boolean => {
                    let op = if min { "bool_and" } else { "bool_or" };
                    format!("{op}(({val} #>> '{{}}')::boolean)")
                }
                _ => return None,
            };
            (format!("to_jsonb({expr})"), ty)
        }
        _ => return None,
    })
}

struct Compiled {
    sql: String,
    params: Value,
}

fn compile(
    tables: &Tables,
    definition: &Definition,
    projection: Value,
    algebra: &Algebra,
) -> Option<Compiled> {
    let mut compiler = Compiler {
        binds: vec![projection],
    };
    let mut query = tables.effective(
        "$1",
        if algebra.group_by.is_empty()
            && algebra.aggregates.is_empty()
            && algebra.distinct.is_empty()
            && algebra.order_by.is_empty()
        {
            "($2::text IS NULL OR r.key > $2)"
        } else {
            "TRUE"
        },
    );
    let predicate = match &algebra.filter {
        Some(filter) => compiler.filter(definition, filter)?,
        None => "TRUE".into(),
    };
    query.push_str(&format!(", selected AS (SELECT key, value FROM effective WHERE projection @> ($3::jsonb -> 0)
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.jsonb_each($3::jsonb -> 0) p WHERE projection -> p.key IS DISTINCT FROM p.value)
        AND ({predicate}))"));
    let grouped = !algebra.group_by.is_empty() || !algebra.aggregates.is_empty();
    let mut groups = Vec::new();
    let mut fields = BTreeMap::new();
    let source = if grouped {
        let mut projections = Vec::new();
        for (i, path) in algebra.group_by.iter().enumerate() {
            let ty = orderable(row_type(definition, path)?)?;
            let expr = compiler.field(path);
            let column = format!("g{i}");
            groups.push(column.clone());
            projections.push(format!("{expr} AS {column}"));
            fields.insert(path.as_str(), (column, ty));
        }
        for (i, agg) in algebra.aggregates.iter().enumerate() {
            if let Some(path) = &agg.field {
                let _ = row_type(definition, path)?;
                projections.push(format!("{} AS v{i}", compiler.field(path)));
            }
        }
        let suffix = if projections.is_empty() {
            String::new()
        } else {
            format!(", {}", projections.join(", "))
        };
        query.push_str(&format!(", input AS (SELECT key{suffix} FROM selected)"));
        let mut output = groups.clone();
        for (i, agg) in algebra.aggregates.iter().enumerate() {
            let alias = format!("a{i}");
            let field = format!("v{i}");
            let field = match &agg.field {
                Some(path) => Some((field.as_str(), row_type(definition, path)?)),
                None => None,
            };
            let (expr, ty) = aggregate(agg, field)?;
            output.push(format!("{expr} AS {alias}"));
            fields.insert(&agg.alias, (alias, ty));
        }
        let by = if groups.is_empty() {
            String::new()
        } else {
            format!(" GROUP BY {}", groups.join(", "))
        };
        query.push_str(&format!(
            ", grouped AS (SELECT coalesce(min(key), '') AS key, {} FROM input{by})",
            output.join(", ")
        ));
        "grouped"
    } else {
        "selected"
    };
    let mut output_field = |path: &str| {
        if grouped {
            fields.get(path).cloned()
        } else {
            Some((compiler.field(path), row_type(definition, path)?))
        }
    };
    let distinct = algebra
        .distinct
        .iter()
        .map(|path| output_field(path).and_then(|(expr, ty)| orderable(ty).map(|_| expr)))
        .collect::<Option<Vec<_>>>()?;
    let order = algebra
        .order_by
        .iter()
        .map(|order| {
            let (expr, ty) = output_field(&order.field)?;
            Some((expr, orderable(ty)?, order.desc))
        })
        .collect::<Option<Vec<_>>>()?;
    let source = if distinct.is_empty() {
        source
    } else {
        let exprs = distinct.join(", ");
        query.push_str(&format!(
            ", dedup AS (SELECT DISTINCT ON ({exprs}) * FROM {source} ORDER BY {exprs}, key)"
        ));
        "dedup"
    };
    let output = if grouped {
        let packed = groups
            .iter()
            .map(|col| format!("jsonb_build_array({col} IS NOT NULL, {col})"))
            .chain((0..algebra.aggregates.len()).map(|i| format!("a{i}")))
            .collect::<Vec<_>>()
            .join(", ");
        format!("jsonb_build_array({packed})")
    } else {
        "value".into()
    };
    let order_columns = order
        .iter()
        .enumerate()
        .map(|(i, (expr, _, _))| format!(", {expr} AS s{i}"))
        .collect::<String>();
    query.push_str(&format!(
        ", ordered AS (SELECT key, {output} AS value{order_columns} FROM {source})"
    ));
    if order.is_empty() {
        query.push_str(
            ", page AS (SELECT key, value, row_number() OVER (ORDER BY key) AS position
            FROM ordered WHERE ($2::text IS NULL OR key > $2) ORDER BY key LIMIT $4)",
        );
    } else {
        let mut sort = Vec::new();
        let mut matches = Vec::new();
        let mut gt = Vec::new();
        for (i, (_, ty, desc)) in order.into_iter().enumerate() {
            let expr = format!("r.s{i}");
            let anchor = format!("a.s{i}");
            let dir = if desc { "DESC" } else { "ASC" };
            let op = if desc { "<" } else { ">" };
            let a = rank(&expr);
            let b = rank(&anchor);
            let left = scalar(&expr, ty);
            let right = scalar(&anchor, ty);
            sort.push(format!("{a} {dir}, {left} {dir}"));
            let prefix = if matches.is_empty() {
                String::new()
            } else {
                format!("{} AND ", matches.join(" AND "))
            };
            gt.push(format!(
                "({prefix}({a} {op} {b} OR ({a} = {b} AND {left} {op} {right})))"
            ));
            matches.push(format!("({expr} IS NOT DISTINCT FROM {anchor})"));
        }
        gt.push(format!("({} AND r.key > a.key)", matches.join(" AND ")));
        let sort = sort.join(", ");
        query.push_str(&format!(", page AS (SELECT r.key, r.value, row_number() OVER (ORDER BY {sort}, r.key) AS position
            FROM ordered r LEFT JOIN ordered a ON a.key = $2
            WHERE $2::text IS NULL OR ({}) ORDER BY {sort}, r.key LIMIT $4)", gt.join(" OR ")));
    }
    query.push_str(&format!(", sized AS (
        SELECT key, value, position, sum(octet_length(value::text) + 1) OVER (ORDER BY position) AS bytes,
               octet_length(value::text) + 1 AS size FROM page)
        SELECT key, CASE WHEN bytes <= {MAX_MESSAGE_BYTES} THEN value END AS value
        FROM sized WHERE bytes - size <= {MAX_MESSAGE_BYTES} ORDER BY position"));
    Some(Compiled {
        sql: query,
        params: Value::Array(compiler.binds),
    })
}

fn group_row(algebra: &Algebra, row: Value) -> Result<Value, Status> {
    let Value::Array(fields) = row else {
        return Err(Status::data_loss("invalid grouped dataset row"));
    };
    let mut out = Map::new();
    let mut fields = fields.into_iter();
    for key in &algebra.group_by {
        let Some(Value::Array(mut pair)) = fields.next() else {
            return Err(Status::data_loss("invalid dataset grouping key"));
        };
        let Some(value) = pair.pop() else {
            return Err(Status::data_loss("invalid dataset grouping value"));
        };
        if pair.pop() != Some(Value::Bool(true)) {
            continue;
        }
        let mut path = key.rsplitn(2, '.');
        let leaf = path
            .next()
            .ok_or_else(|| Status::data_loss("invalid dataset grouping path"))?;
        let mut parent = &mut out;
        if let Some(prefix) = path.next() {
            for part in prefix.split('.') {
                parent = parent
                    .entry(part)
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .ok_or_else(|| Status::data_loss("overlapping dataset grouping paths"))?;
            }
        }
        parent.insert(leaf.into(), value);
    }
    for aggregate in &algebra.aggregates {
        out.insert(
            aggregate.alias.clone(),
            fields
                .next()
                .ok_or_else(|| Status::data_loss("invalid dataset aggregate"))?,
        );
    }
    Ok(Value::Object(out))
}

fn db_error(error: diesel::result::Error) -> Status {
    if let diesel::result::Error::DatabaseError(_, info) = &error
        && info.message().contains("statement timeout")
    {
        return Status::resource_exhausted("dataset query exceeded its database budget");
    }
    if let diesel::result::Error::DatabaseError(_, info) = &error
        && info.message().contains("bigint out of range")
    {
        return Status::invalid_argument("integer aggregate result is outside JSON integer range");
    }
    tracing::warn!(%error, "dataset snapshot query failed");
    Status::internal("dataset snapshot query failed")
}

#[derive(QueryableByName)]
struct PageRecord {
    #[diesel(sql_type = Text)]
    key: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    value: Option<Value>,
}

#[derive(QueryableByName)]
struct Resolved {
    #[diesel(sql_type = Text)]
    snapshot: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    run: Option<Value>,
}

pub struct SnapshotEstimate {
    pub output_rows: u64,
    pub output_bytes: u64,
    pub planner_cost: f64,
}

pub(crate) enum Evaluation {
    Page(SnapshotPage),
    Estimate(SnapshotEstimate),
}

#[derive(QueryableByName)]
struct Explain {
    #[diesel(column_name = "QUERY PLAN", sql_type = diesel::sql_types::Json)]
    tree: Value,
}

impl Explain {
    fn estimate(self, limit: u32) -> Result<SnapshotEstimate, Status> {
        let invalid = || Status::internal("unexpected PostgreSQL plan");
        let plan = self.tree.pointer("/0/Plan").ok_or_else(invalid)?;
        let rows = plan["Plan Rows"]
            .as_u64()
            .ok_or_else(invalid)?
            .min(u64::from(limit));
        let width = plan["Plan Width"].as_u64().ok_or_else(invalid)?;
        Ok(SnapshotEstimate {
            output_rows: rows,
            output_bytes: rows.saturating_mul(width),
            planner_cost: plan["Total Cost"].as_f64().ok_or_else(invalid)?,
        })
    }
}

/// Read the immutable run time, not the last update of the pointer (which can roll back).
pub(crate) async fn snapshot_ages(
    pool: &PgPool,
    datasets: &[(String, Uuid)],
    max_age: i64,
    checks: &mut Vec<svod_kernel::diagnostics::Check>,
) -> anyhow::Result<()> {
    use svod_kernel::diagnostics::{Check, Status as Health};

    #[derive(QueryableByName)]
    struct Age {
        #[diesel(sql_type = diesel::sql_types::Integer)]
        idx: i32,
        #[diesel(sql_type = Nullable<Text>)]
        head: Option<String>,
        #[diesel(sql_type = Nullable<BigInt>)]
        age: Option<i64>,
    }

    for batch in datasets.chunks(32) {
        let statement = batch
            .iter()
            .enumerate()
            .map(|(i, (_, instance))| {
                let schema = schema_name(*instance);
                format!(
                "SELECT {i} AS idx, h.head, floor(extract(epoch FROM statement_timestamp()))::bigint
                    - (r.value->>'published_at')::bigint AS age
                 FROM (SELECT (SELECT value #>> '{{}}' FROM {schema}.record_dataset
                        WHERE bucket='meta' AND key='head') AS head) h
                 LEFT JOIN {schema}.record_dataset r ON r.bucket='meta' AND r.key='run:' || h.head
                        AND r.value->>'phase'='published'"
            )
            })
            .collect::<Vec<_>>()
            .join(" UNION ALL ");
        let mut db = pool.get().await?;
        match sql_query(statement).load::<Age>(&mut *db).await {
            Ok(rows) => {
                for row in rows {
                    let name = format!("snapshot:{}", batch[row.idx as usize].0);
                    checks.push(match (row.head, row.age) {
                        (None, _) => Check::new(name, Health::NotLoaded),
                        (Some(_), None) => Check::new(name, Health::Unknown),
                        (Some(_), Some(age)) => Check::freshness(name, age, max_age),
                    });
                }
            }
            Err(_) => checks.extend(
                batch
                    .iter()
                    .map(|(id, _)| Check::new(format!("snapshot:{id}"), Health::Unknown)),
            ),
        }
    }
    Ok(())
}

pub(crate) async fn head_matches(pool: &PgPool, instance: Uuid, expected: Uuid) -> bool {
    let Ok(mut db) = pool.get().await else {
        return false;
    };
    let schema = schema_name(instance);
    let row = sql_query(format!(
        "SELECT key, value FROM {schema}.record_dataset WHERE bucket = 'meta' AND key = 'head'"
    ))
    .get_result::<JsonRecord>(&mut db)
    .await;
    row.is_ok_and(|r| r.value == json!(expected))
}

#[cfg(test)]
pub(crate) async fn query_dataset_snapshot(
    pool: &PgPool,
    instance: Uuid,
    source: &DatasetSource,
    query: &SnapshotQuery,
) -> Result<Option<SnapshotPage>, Status> {
    match evaluate(pool, instance, source, query, false).await? {
        Some(Evaluation::Page(page)) => Ok(Some(page)),
        Some(Evaluation::Estimate(_)) => Err(Status::internal("unexpected estimate")),
        None => Ok(None),
    }
}

/// The host must authorize the published Dataset query and active instance before calling this.
pub(crate) async fn evaluate(
    pool: &PgPool,
    instance: Uuid,
    source: &DatasetSource,
    query: &SnapshotQuery,
    explain: bool,
) -> Result<Option<Evaluation>, Status> {
    let Some(algebra) = Algebra::parse(&query.algebra) else {
        return Ok(None);
    };
    if !definition_name(&source.definition)
        || source
            .definition_version
            .is_some_and(|v| v == 0 || v > i32::MAX as u32)
        || source.snapshot.is_some_and(|snapshot| snapshot.is_nil())
        || !(1..=MAX_LIMIT).contains(&query.limit)
    {
        return Err(Status::invalid_argument("invalid dataset query input"));
    }
    let mut deployment = source.clone();
    deployment.snapshot = None;
    let binding = digest(json!([instance, deployment, query.algebra]))?;
    if let Some(after) = &query.after
        && (after.binding != binding
            || source
                .snapshot
                .is_some_and(|snapshot| snapshot != after.snapshot)
            || after.snapshot.is_nil()
            || after.key.len() != 64
            || !after
                .key
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(Status::invalid_argument("invalid dataset query cursor"));
    }
    let pinned = query
        .after
        .as_ref()
        .map(SnapshotCursor::snapshot)
        .or(source.snapshot)
        .map(|id| id.to_string());
    let tables = Tables::new(&schema_name(instance), "dataset");
    let table = &tables.rows;
    let mut db = pool
        .get()
        .await
        .map_err(|_| Status::unavailable("dataset storage unavailable"))?;
    let page = db.build_transaction().read_only().repeatable_read().run(async |db| -> anyhow::Result<_> {
        sql_query("SET LOCAL statement_timeout = '3000ms'").execute(db).await.map_err(db_error)?;
        sql_query("SET LOCAL work_mem = '8MB'").execute(db).await.map_err(db_error)?;
        let resolved = sql_query(format!("SELECT pin.snapshot, r.value AS run FROM (
            SELECT coalesce($1::text, (SELECT value #>> '{{}}' FROM {table} WHERE bucket = 'meta' AND key = 'head')) AS snapshot
            ) pin LEFT JOIN {table} r ON r.bucket = 'meta' AND r.key = 'run:' || pin.snapshot
            WHERE pin.snapshot IS NOT NULL"))
            .bind::<Nullable<Text>, _>(pinned.as_deref()).load::<Resolved>(db).await.map_err(db_error)?;
        let resolved = resolved.into_iter().next().ok_or_else(|| Status::not_found("no published dataset snapshot"))?;
        let snapshot: Uuid = resolved.snapshot.parse().map_err(|_| Status::data_loss("invalid dataset snapshot"))?;
        let run: Run = serde_json::from_value(resolved.run.ok_or_else(|| Status::not_found("published snapshot not found"))?)
            .map_err(|_| Status::data_loss("invalid dataset snapshot metadata"))?;
        if run.phase != "published" { return Err(Status::not_found("published snapshot not found").into()); }
        let selected = run.catalog.into_iter().filter(|id| id.name == source.definition
            && source.definition_version.is_none_or(|version| id.version == version)).max_by_key(|id| id.version)
            .ok_or_else(|| Status::not_found("definition is not in this published snapshot"))?;
        let version = selected.version;
        let key = format!("definition:{}:{version}", selected.name);
        let schema = sql_query(format!("SELECT key, value FROM {table} WHERE bucket = 'meta' AND key = $1"))
            .bind::<Text,_>(key).get_result::<JsonRecord>(db).await.map_err(db_error)?;
        let definition: Definition = serde_json::from_value(schema.value).map_err(|_| Status::data_loss("invalid dataset definition"))?;
        if definition.kind != source.kind { return Err(Status::invalid_argument("definition kind does not match the query").into()); }
        let mut projection = Map::new();
        for (key, value) in &source.filter {
            validate_json(value)?;
            if !definition.fields.get(key).is_some_and(|field| field.indexed && field.accepts(value)) {
                return Err(Status::invalid_argument(format!("invalid filter for indexed attribute {key}")).into());
            }
            projection.insert(format!("field:{key}"), json!(digest(value.clone())?));
        }
        for (side, endpoint, value) in [("left", definition.left.as_ref(), source.left.as_ref()),
                                        ("right", definition.right.as_ref(), source.right.as_ref())] {
            if let Some(value) = value {
                validate_json(value)?;
                let endpoint = endpoint.ok_or_else(|| Status::invalid_argument("endpoint filter requires a relation definition"))?;
                let key = format!("definition:{}:{}", endpoint.name, endpoint.version);
                let schema = sql_query(format!("SELECT key, value FROM {table} WHERE bucket = 'meta' AND key = $1"))
                    .bind::<Text,_>(key).get_result::<JsonRecord>(db).await.map_err(db_error)?;
                let schema: Definition = serde_json::from_value(schema.value).map_err(|_| Status::data_loss("invalid dataset endpoint definition"))?;
                if !schema.accepts_key(value) { return Err(Status::invalid_argument("key does not match the definition").into()); }
                projection.insert(side.into(), json!(digest(value.clone())?));
            }
        }
        if !source.include_disappeared { projection.insert("active".into(), Value::Bool(true)); }
        let Some(plan) = compile(&tables, &definition, Value::Object(projection), &algebra) else { return Ok(None); };
        let bucket = format!("data:{snapshot}:{}:{version}", selected.name);
        if explain {
            let estimate = sql_query(format!("EXPLAIN (FORMAT JSON) {}", plan.sql))
                .bind::<Text,_>(bucket)
                .bind::<Nullable<Text>,_>(query.after.as_ref().map(|cursor| cursor.key.as_str()))
                .bind::<Jsonb,_>(plan.params).bind::<BigInt,_>(i64::from(query.limit) + 1)
                .get_result::<Explain>(db).await.map_err(db_error)?.estimate(query.limit)?;
            return Ok(Some(Evaluation::Estimate(estimate)));
        }
        let rows = sql_query(plan.sql).bind::<Text,_>(bucket)
            .bind::<Nullable<Text>,_>(query.after.as_ref().map(|cursor| cursor.key.as_str()))
            .bind::<Jsonb,_>(plan.params).bind::<BigInt,_>(i64::from(query.limit) + 1)
            .load::<PageRecord>(db).await.map_err(db_error)?;
        let mut output = Vec::new();
        let mut last = String::new();
        let mut more = false;
        for row in rows {
            if output.len() == query.limit as usize { more = true; break; }
            let Some(value) = row.value else {
                if output.is_empty() { return Err(Status::resource_exhausted("dataset row exceeds the result budget").into()); }
                more = true; break;
            };
            let row_value = if !algebra.group_by.is_empty() || !algebra.aggregates.is_empty() { group_row(&algebra, value)? } else { value };
            last = row.key;
            output.push(row_value);
        }
        let next = more.then_some(SnapshotCursor { snapshot, binding, key: last });
        Ok(Some(Evaluation::Page(SnapshotPage { rows: output, next, snapshot, definition_version: version })))
    }).await;
    page.map_err(|error| {
        error
            .downcast::<Status>()
            .unwrap_or_else(|_| Status::internal("dataset snapshot transaction failed"))
    })
}
