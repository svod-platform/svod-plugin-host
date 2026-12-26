use std::collections::{BTreeMap, BTreeSet};

use diesel::{
    sql_query,
    sql_types::{Array, BigInt, Bool, Jsonb, Nullable, Text},
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::Value;
use svod_plugin_protocol::JsonWrite;
use tonic::Status;

use super::Match;

const COMPACT_DEPTH: i64 = 16;
const MAX_CHAIN_DEPTH: i64 = 32;
const COMPACT_BATCH: i64 = 256;

pub(super) struct Tables {
    pub rows: String,
    parents: String,
    markers: String,
    reverse: String,
}

impl Tables {
    pub fn new(schema: &str, collection: &str) -> Self {
        Self {
            rows: format!("{schema}.record_{collection}"),
            parents: format!("{schema}.parent_{collection}"),
            markers: format!("{schema}.marker_{collection}"),
            reverse: format!("reverse_{collection}"),
        }
    }

    pub async fn migrate(&self, db: &mut AsyncPgConnection) -> anyhow::Result<()> {
        let Self {
            parents,
            markers,
            reverse,
            ..
        } = self;
        sql_query(format!(
            "CREATE TABLE IF NOT EXISTS {parents} (
                bucket text COLLATE pg_catalog.\"C\" PRIMARY KEY,
                parent text COLLATE pg_catalog.\"C\" NOT NULL CHECK (bucket <> parent),
                compact_after text COLLATE pg_catalog.\"C\" NOT NULL DEFAULT ''
            )"
        ))
        .execute(db)
        .await?;
        sql_query(format!(
            "CREATE INDEX IF NOT EXISTS {reverse} ON {parents} (parent)"
        ))
        .execute(db)
        .await?;
        sql_query(format!(
            "CREATE TABLE IF NOT EXISTS {markers} (
                bucket text COLLATE pg_catalog.\"C\" NOT NULL,
                key text COLLATE pg_catalog.\"C\" NOT NULL,
                seen jsonb,
                PRIMARY KEY (bucket, key)
            )"
        ))
        .execute(db)
        .await?;
        Ok(())
    }

    fn ancestry(&self, bucket: &str) -> String {
        let parents = &self.parents;
        format!(
            "ancestry(bucket, depth) AS (
            SELECT {bucket}::text COLLATE pg_catalog.\"C\", 0::bigint
            UNION ALL
            SELECT p.parent, a.depth + 1 FROM ancestry a JOIN {parents} p USING (bucket)
        )"
        )
    }

    /// `key_constraint` contains only caller-owned SQL and is safe to apply before shadow resolution.
    pub fn effective(&self, bucket: &str, key_constraint: &str) -> String {
        let Self { rows, markers, .. } = self;
        let ancestry = self.ancestry(bucket);
        format!("WITH RECURSIVE {ancestry}, nearest AS (
            SELECT DISTINCT ON (r.key) r.key, r.value, r.projection, a.depth
            FROM ancestry a JOIN {rows} r USING (bucket)
            WHERE {key_constraint}
            ORDER BY r.key, a.depth
        ), effective AS (
            SELECT r.key,
                CASE WHEN m.seen IS NULL THEN r.value
                     ELSE r.value || pg_catalog.jsonb_build_object('last_seen_run', m.seen) END AS value,
                CASE WHEN m.seen IS NULL THEN r.projection
                     ELSE r.projection || pg_catalog.jsonb_build_object('run', m.seen) END AS projection
            FROM nearest r LEFT JOIN LATERAL (
                SELECT m.key, m.seen FROM ancestry a JOIN {markers} m USING (bucket)
                WHERE m.key = r.key AND a.depth <= r.depth ORDER BY a.depth LIMIT 1
            ) m ON TRUE
            WHERE (m.key IS NULL OR m.seen IS NOT NULL)
        )")
    }

    pub fn prune_pending(&self) -> String {
        let Self {
            rows,
            parents,
            markers,
            ..
        } = self;
        format!("SELECT 'pending' AS key, 'true'::jsonb AS value WHERE EXISTS (
            SELECT 1 FROM {rows} WHERE bucket = $1 UNION ALL SELECT 1 FROM {parents} WHERE bucket = $1
            UNION ALL SELECT 1 FROM {markers} WHERE bucket = $1)")
    }

    pub fn compaction_pending(&self) -> String {
        let ancestry = self.ancestry("$1");
        format!(
            "WITH RECURSIVE {ancestry} SELECT 'pending' AS key, 'true'::jsonb AS value
                 WHERE EXISTS (SELECT 1 FROM ancestry WHERE depth >= {COMPACT_DEPTH})"
        )
    }

    pub async fn check_batch(
        &self,
        db: &mut AsyncPgConnection,
        buckets: Vec<&str>,
        keys: Vec<&str>,
        expected: Vec<Option<&Value>>,
    ) -> anyhow::Result<()> {
        // CAS is for physically independent metadata/receipt buckets as well as effective rows.
        let effective = self.effective("i.bucket", "r.key = i.key");
        let matched = sql_query(format!(
            "SELECT NOT EXISTS (
                SELECT 1 FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[]),
                    pg_catalog.unnest($3::jsonb[])) AS i(bucket, key, expected)
                WHERE ({effective} SELECT value FROM effective) IS DISTINCT FROM i.expected
            ) AS matched"
        ))
        .bind::<Array<Text>, _>(buckets)
        .bind::<Array<Text>, _>(keys)
        .bind::<Array<Nullable<Jsonb>>, _>(expected)
        .get_result::<Match>(db).await?;
        if !matched.matched {
            return Err(Status::already_exists("storage check failed").into());
        }
        Ok(())
    }

    async fn assert_writable(
        &self,
        db: &mut AsyncPgConnection,
        buckets: &[&str],
    ) -> anyhow::Result<()> {
        let Self { parents, .. } = self;
        let has_children = sql_query(format!(
            "SELECT EXISTS (SELECT 1 FROM {parents} WHERE parent = ANY($1)) AS matched"
        ))
        .bind::<Array<Text>, _>(buckets)
        .get_result::<Match>(db)
        .await?;
        if has_children.matched {
            return Err(Status::failed_precondition("snapshot parent is immutable").into());
        }
        Ok(())
    }

    pub async fn put_batch(
        &self,
        db: &mut AsyncPgConnection,
        group: &[(&str, &JsonWrite)],
        snapshot: bool,
    ) -> anyhow::Result<()> {
        let mut buckets = Vec::with_capacity(group.len());
        let mut keys = Vec::with_capacity(group.len());
        let mut values = Vec::with_capacity(group.len());
        let mut indexes = Vec::with_capacity(group.len());
        for (_, action) in group {
            if let JsonWrite::Put {
                bucket,
                key,
                value,
                index,
                ..
            }
            | JsonWrite::PutSnapshot {
                bucket,
                key,
                value,
                index,
                ..
            } = action
            {
                buckets.push(bucket.as_str());
                keys.push(key.as_str());
                values.push(value);
                indexes.push(index);
            }
        }
        self.assert_writable(db, &buckets).await?;
        let Self {
            rows,
            parents,
            markers,
            ..
        } = self;
        let unchanged = if snapshot {
            let effective = self.effective("p.parent", "r.key = i.key");
            format!(
                "SELECT i.* FROM items i JOIN {parents} p USING (bucket)
                WHERE EXISTS ({effective} SELECT 1 FROM effective
                    WHERE (value - 'last_seen_run')::text COLLATE pg_catalog.\"C\" =
                          (i.value - 'last_seen_run')::text COLLATE pg_catalog.\"C\"
                      AND projection - 'run' = i.projection - 'run')"
            )
        } else {
            "SELECT * FROM items WHERE FALSE".into()
        };
        sql_query(format!(
            "WITH items AS MATERIALIZED (
                 SELECT bucket COLLATE pg_catalog.\"C\" AS bucket, key COLLATE pg_catalog.\"C\" AS key, value, projection
                 FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[]),
                     pg_catalog.unnest($3::jsonb[]), pg_catalog.unnest($4::jsonb[])) AS i(bucket, key, value, projection)
             ), unchanged AS MATERIALIZED ({unchanged}), changed AS MATERIALIZED (
                 SELECT i.* FROM items i WHERE NOT EXISTS (SELECT 1 FROM unchanged u WHERE (u.bucket,u.key) = (i.bucket,i.key))
             ), clear_markers AS (
                 DELETE FROM {markers} m USING changed c WHERE (m.bucket,m.key) = (c.bucket,c.key)
             ), clear_rows AS (
                 DELETE FROM {rows} r USING unchanged u WHERE (r.bucket,r.key) = (u.bucket,u.key)
             ), touch AS (
                 INSERT INTO {markers} AS m (bucket, key, seen)
                 SELECT bucket, key, value -> 'last_seen_run' FROM unchanged WHERE TRUE
                 ON CONFLICT (bucket, key) DO UPDATE SET seen = EXCLUDED.seen
                 WHERE m.seen IS DISTINCT FROM EXCLUDED.seen
             ) INSERT INTO {rows} AS r (bucket, key, value, projection)
                 SELECT bucket, key, value, projection FROM changed WHERE TRUE
                 ON CONFLICT (bucket, key) DO UPDATE SET value = EXCLUDED.value, projection = EXCLUDED.projection
                 WHERE (r.value::text COLLATE pg_catalog.\"C\", r.projection) IS DISTINCT FROM
                       (EXCLUDED.value::text COLLATE pg_catalog.\"C\", EXCLUDED.projection)"
        )).bind::<Array<Text>, _>(buckets).bind::<Array<Text>, _>(keys)
          .bind::<Array<Jsonb>, _>(values).bind::<Array<Jsonb>, _>(indexes).execute(db).await?;
        Ok(())
    }

    pub async fn delete_batch(
        &self,
        db: &mut AsyncPgConnection,
        group: &[(&str, &JsonWrite)],
    ) -> anyhow::Result<()> {
        let mut buckets = Vec::with_capacity(group.len());
        let mut keys = Vec::with_capacity(group.len());
        for (_, action) in group {
            if let JsonWrite::Delete { bucket, key, .. } = action {
                buckets.push(bucket.as_str());
                keys.push(key.as_str());
            }
        }
        self.assert_writable(db, &buckets).await?;
        let Self {
            rows,
            parents,
            markers,
            ..
        } = self;
        sql_query(format!(
            "WITH items AS (
                SELECT bucket COLLATE pg_catalog.\"C\" AS bucket, key COLLATE pg_catalog.\"C\" AS key
                FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[])) AS i(bucket, key)
            ), removed AS (
                DELETE FROM {rows} r USING items i WHERE (r.bucket,r.key) = (i.bucket,i.key)
            ) INSERT INTO {markers} AS m (bucket, key, seen)
                SELECT i.bucket, i.key, NULL FROM items i JOIN {parents} p USING (bucket)
                ON CONFLICT (bucket, key) DO UPDATE SET seen = NULL WHERE m.seen IS NOT NULL"
        )).bind::<Array<Text>, _>(buckets).bind::<Array<Text>, _>(keys).execute(db).await?;
        Ok(())
    }

    pub async fn bulk(&self, db: &mut AsyncPgConnection, action: &JsonWrite) -> anyhow::Result<()> {
        let Self {
            rows,
            parents,
            markers,
            ..
        } = self;
        match action {
            JsonWrite::Fork { from, to, .. } | JsonWrite::Copy { from, to, .. } => {
                self.assert_writable(db, &[to]).await?;
                let occupied = sql_query(format!(
                    "SELECT EXISTS (SELECT 1 FROM {rows} WHERE bucket = $1 UNION ALL
                                    SELECT 1 FROM {parents} WHERE bucket = $1) AS matched"
                ))
                .bind::<Text, _>(to)
                .get_result::<Match>(db)
                .await?;
                if occupied.matched {
                    return Err(
                        Status::already_exists("storage copy destination is occupied").into(),
                    );
                }
                if matches!(action, JsonWrite::Fork { .. }) {
                    let ancestry = self.ancestry("$1");
                    let invalid = sql_query(format!(
                        "WITH RECURSIVE {ancestry}
                         SELECT EXISTS (SELECT 1 FROM ancestry WHERE bucket = $2 OR depth >= $3) AS matched"
                    )).bind::<Text, _>(from).bind::<Text, _>(to).bind::<BigInt, _>(MAX_CHAIN_DEPTH)
                        .get_result::<Match>(db).await?;
                    if invalid.matched {
                        return Err(Status::failed_precondition("invalid snapshot ancestry").into());
                    }
                    sql_query(format!(
                        "INSERT INTO {parents} (bucket,parent) VALUES ($2,$1)"
                    ))
                    .bind::<Text, _>(from)
                    .bind::<Text, _>(to)
                    .execute(db)
                    .await?;
                } else {
                    let effective = self.effective("$1", "TRUE");
                    sql_query(format!(
                        "{effective} INSERT INTO {rows} (bucket, key, value, projection)
                        SELECT $2, key, value, projection FROM effective"
                    ))
                    .bind::<Text, _>(from)
                    .bind::<Text, _>(to)
                    .execute(db)
                    .await?;
                }
            }
            JsonWrite::Clear { bucket, .. } => {
                self.assert_writable(db, &[bucket]).await?;
                sql_query(format!("DELETE FROM {rows} WHERE bucket = $1"))
                    .bind::<Text, _>(bucket)
                    .execute(db)
                    .await?;
                self.unlink(db, bucket).await?;
            }
            JsonWrite::Prune { bucket, .. } => {
                self.assert_writable(db, &[bucket]).await?;
                for table in [rows, markers] {
                    sql_query(format!(
                        "DELETE FROM {table} AS target WHERE bucket = $1 AND key IN (
                        SELECT key FROM {table} WHERE bucket = $1 ORDER BY key LIMIT {COMPACT_BATCH}
                    )"
                    ))
                    .bind::<Text, _>(bucket)
                    .execute(db)
                    .await?;
                }
                // Do not unlink until both local tables are drained.
                sql_query(format!(
                    "DELETE FROM {parents} WHERE bucket = $1
                    AND NOT EXISTS (SELECT 1 FROM {rows} WHERE bucket = $1)
                    AND NOT EXISTS (SELECT 1 FROM {markers} WHERE bucket = $1)"
                ))
                .bind::<Text, _>(bucket)
                .execute(db)
                .await?;
            }
            JsonWrite::Compact { bucket, .. } => {
                let ancestry = self.ancestry("$1");
                let deep = sql_query(format!(
                    "WITH RECURSIVE {ancestry}
                    SELECT EXISTS (SELECT 1 FROM ancestry WHERE depth >= $2) AS matched"
                ))
                .bind::<Text, _>(bucket)
                .bind::<BigInt, _>(COMPACT_DEPTH)
                .get_result::<Match>(db)
                .await?;
                if deep.matched {
                    let effective =
                        self.effective("$1", "r.key = ANY(ARRAY(SELECT key FROM page))");
                    let ancestry = self.ancestry("$1");
                    let step = sql_query(format!("WITH RECURSIVE {ancestry}, progress AS (
                            SELECT compact_after FROM {parents} WHERE bucket = $1
                        ), candidates AS (
                            SELECT r.key FROM ancestry a CROSS JOIN LATERAL (
                                SELECT key FROM {rows} WHERE bucket = a.bucket
                                AND key > (SELECT compact_after FROM progress)
                                ORDER BY key LIMIT {COMPACT_BATCH}
                            ) r
                            UNION (SELECT key FROM {markers} WHERE bucket = $1 AND key > (SELECT compact_after FROM progress)
                                ORDER BY key LIMIT {COMPACT_BATCH})
                        ), page AS MATERIALIZED (SELECT key FROM candidates ORDER BY key LIMIT {COMPACT_BATCH}),
                        copied AS (
                            INSERT INTO {rows} AS r (bucket, key, value, projection)
                            {effective} SELECT $1, key, value, projection FROM effective WHERE TRUE
                            ON CONFLICT (bucket, key) DO UPDATE SET value = EXCLUDED.value, projection = EXCLUDED.projection
                            WHERE (r.value, r.projection) IS DISTINCT FROM (EXCLUDED.value, EXCLUDED.projection)
                        ), cleared AS (
                            DELETE FROM {markers} m USING page p WHERE m.bucket = $1 AND m.key = p.key AND m.seen IS NOT NULL
                        ), advanced AS (
                            UPDATE {parents} SET compact_after = (SELECT max(key) FROM page)
                            WHERE bucket = $1 AND EXISTS (SELECT 1 FROM page)
                        ) SELECT NOT EXISTS (SELECT 1 FROM page) AS matched"))
                        .bind::<Text, _>(bucket).get_result::<Match>(db).await?;
                    if step.matched {
                        self.unlink(db, bucket).await?;
                    }
                }
            }
            JsonWrite::AssertUnique { bucket, field, .. } => {
                let effective = self.effective("$1", "TRUE");
                let duplicate = sql_query(format!(
                    "{effective} SELECT EXISTS (
                    SELECT 1 FROM effective WHERE projection -> 'active' = 'true'::jsonb
                    AND projection ->> $2 IS NOT NULL
                    GROUP BY projection ->> $2 HAVING count(*) > 1
                ) AS matched"
                ))
                .bind::<Text, _>(bucket)
                .bind::<Text, _>(field)
                .get_result::<Match>(db)
                .await?;
                if duplicate.matched {
                    return Err(Status::failed_precondition(format!(
                        "relation violates cardinality on its {field} endpoint"
                    ))
                    .into());
                }
            }
            _ => unreachable!("row actions are dispatched in batches"),
        }
        Ok(())
    }

    async fn unlink(&self, db: &mut AsyncPgConnection, bucket: &str) -> anyhow::Result<()> {
        let Self {
            parents, markers, ..
        } = self;
        sql_query(format!("DELETE FROM {markers} WHERE bucket = $1"))
            .bind::<Text, _>(bucket)
            .execute(db)
            .await?;
        sql_query(format!("DELETE FROM {parents} WHERE bucket = $1"))
            .bind::<Text, _>(bucket)
            .execute(db)
            .await?;
        Ok(())
    }
}

pub(super) fn bulk_action(action: &JsonWrite) -> bool {
    !matches!(
        action,
        JsonWrite::Check { .. }
            | JsonWrite::Put { .. }
            | JsonWrite::PutSnapshot { .. }
            | JsonWrite::Delete { .. }
    )
}

pub(super) async fn lock_actions(
    db: &mut AsyncPgConnection,
    schema: &str,
    actions: &[(&str, &JsonWrite)],
) -> anyhow::Result<()> {
    sql_query("SELECT pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended($1, 0))")
        .bind::<Text, _>(schema)
        .execute(db)
        .await?;
    // Bulk operations must conflict with every point writer in the bucket, without serializing unrelated keys.
    let mut buckets: BTreeMap<(&str, &str), (bool, BTreeSet<&str>)> = BTreeMap::new();
    for (table, action) in actions {
        match action {
            JsonWrite::Check { bucket, key, .. }
            | JsonWrite::Put { bucket, key, .. }
            | JsonWrite::PutSnapshot { bucket, key, .. }
            | JsonWrite::Delete { bucket, key, .. } => {
                buckets.entry((table, bucket)).or_default().1.insert(key);
            }
            JsonWrite::Copy { from, to, .. } | JsonWrite::Fork { from, to, .. } => {
                for bucket in [from, to] {
                    buckets.entry((table, bucket)).or_default().0 = true;
                }
            }
            JsonWrite::Clear { bucket, .. }
            | JsonWrite::Compact { bucket, .. }
            | JsonWrite::Prune { bucket, .. }
            | JsonWrite::AssertUnique { bucket, .. } => {
                buckets.entry((table, bucket)).or_default().0 = true;
            }
        }
    }
    // Take locks in explicit ORDER BY subqueries before any checks or mutations.
    let mut names = Vec::new();
    let mut exclusive = Vec::new();
    for ((table, bucket), (bulk, keys)) in buckets {
        let prefix = format!("{schema}/{table}/{}:{bucket}", bucket.len());
        if !bulk {
            for key in keys {
                names.push(format!("{prefix}/{key}"));
                exclusive.push(true);
            }
        }
        names.push(prefix);
        exclusive.push(bulk);
    }
    sql_query("SELECT CASE WHEN whole_bucket THEN pg_catalog.pg_advisory_xact_lock(lock_id)
                           ELSE pg_catalog.pg_advisory_xact_lock_shared(lock_id) END
               FROM (SELECT lock_id, bool_or(whole_bucket) AS whole_bucket FROM (
                   SELECT pg_catalog.hashtextextended(name, 1) AS lock_id, whole_bucket
                   FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::bool[])) AS locks(name, whole_bucket)
               ) AS hashed GROUP BY lock_id ORDER BY lock_id) AS ordered")
        .bind::<Array<Text>, _>(names).bind::<Array<Bool>, _>(exclusive).execute(db).await?;
    Ok(())
}
