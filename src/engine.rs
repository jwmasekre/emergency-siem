//! Query engine over a case. All interfaces go through here.

use crate::case::{BUILTIN, Case, Commit};
use crate::index::Matcher;
use crate::ioc;
use crate::like::LikeAny;
use crate::query::{self, ident};
use crate::scan::Events;
use crate::timeparse;
use anyhow::{Result, anyhow, bail};
use datafusion::arrow::array::{Array, ArrayRef, AsArray, BooleanBuilder, RecordBatch, StringViewArray};
use datafusion::arrow::datatypes::{DataType, Field, Int64Type, Schema, SchemaRef, TimeUnit, TimestampMicrosecondType};
use datafusion::arrow::util::display::{ArrayFormatter, FormatOptions};
use datafusion::common::ScalarValue;
use datafusion::datasource::empty::EmptyTable;
use datafusion::error::DataFusionError;
use datafusion::execution::context::SQLOptions;
use datafusion::execution::runtime_env::RuntimeEnvBuilder;
use datafusion::logical_expr::{ColumnarValue, Volatility, create_udf};
use datafusion::prelude::{SessionConfig, SessionContext};
use futures::StreamExt;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// What the case held when the table was last registered.
pub struct Snapshot {
    pub commits: Vec<Commit>,
    /// Built-in columns, then extracted fields, most common first.
    pub columns: Vec<String>,
    pub field_counts: Vec<(String, u64)>,
    pub parsers: BTreeMap<String, u64>,
    pub events: u64,
    pub undated: u64,
    pub min_time: Option<i64>,
    pub max_time: Option<i64>,
}

pub struct Engine {
    pub case: Case,
    ctx: SessionContext,
    snap: RwLock<Arc<Snapshot>>,
    /// Segments in the first stretch a limited search reads.
    pub first_window: usize,
}

/// A stretch of time, as SQL conditions.
struct Window {
    only: String,
    /// This one and all later ones.
    onwards: String,
    /// Share of the case read once this one is done.
    done: f64,
}

pub type Batches = futures::stream::BoxStream<'static, Result<RecordBatch>>;

async fn start(ctx: &SessionContext, sql: &str) -> Result<(SchemaRef, Batches)> {
    let opts = SQLOptions::new().with_allow_ddl(false).with_allow_dml(false).with_allow_statements(false);
    let df = ctx.sql_with_options(sql, opts).await.map_err(tidy)?;
    let schema: SchemaRef = Arc::new(df.schema().as_arrow().clone());
    let s = df.execute_stream().await.map_err(tidy)?;
    Ok((schema, s.map(|b| b.map_err(tidy)).boxed()))
}

/// A search and its time range, as every interface passes it in.
#[derive(Clone, Default, Debug)]
pub struct Filter {
    pub q: String,
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// A detection rule, already turned into SQL. Never taken from outside as it is.
    pub rule: Option<String>,
    /// Key of the indicators to look for (see `ioc`).
    pub ioc: Option<String>,
}

impl Filter {
    pub fn new(q: &str, from: Option<&str>, to: Option<&str>) -> Result<Self> {
        let time = |s: Option<&str>| match s.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => timeparse::user_input(s)
                .map(Some)
                .ok_or_else(|| anyhow!("can't read '{s}' as a time; try \"2026-07-04 12:55\"")),
            None => Ok(None),
        };
        Ok(Self { q: q.to_string(), from: time(from)?, to: time(to)?, rule: None, ioc: None })
    }
}

#[derive(Serialize)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// More rows existed than were returned.
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct Histogram {
    pub bucket_us: i64,
    pub start: i64,
    pub counts: Vec<u64>,
    pub total: u64,
    pub undated: u64,
}

impl Engine {
    pub fn open(case: Case) -> Result<Self> {
        let mut sys = sysinfo::System::new();
        sys.refresh_memory();
        let spill = case.dir.join("tmp"); // keep evidence out of the system temp folder
        std::fs::create_dir_all(&spill)?;
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_limit((sys.total_memory() / 2) as usize, 1.0)
            .with_temp_file_path(spill)
            .build_arc()?;
        let mut cfg = SessionConfig::new().with_information_schema(true);
        let o = cfg.options_mut();
        o.sql_parser.enable_ident_normalization = false; // field names are case-sensitive
        o.execution.parquet.pushdown_filters = true;
        o.execution.parquet.reorder_filters = true;
        let ctx = SessionContext::new_with_config_rt(cfg, runtime);
        ctx.register_udf(create_udf(
            "cidr_match",
            vec![DataType::Utf8View, DataType::Utf8],
            DataType::Boolean,
            Volatility::Immutable,
            Arc::new(cidr_match),
        ));
        ctx.register_udf(create_udf(
            "has_term",
            vec![DataType::Utf8View, DataType::Utf8],
            DataType::Boolean,
            Volatility::Immutable,
            Arc::new(has_term),
        ));
        ctx.register_udf(create_udf(
            "like_any",
            vec![DataType::Utf8View, DataType::Utf8],
            DataType::Boolean,
            Volatility::Immutable,
            Arc::new(like_any),
        ));
        let (a, text) = (vec![DataType::Utf8View, DataType::Utf8], DataType::Utf8View);
        ctx.register_udf(create_udf("ioc_match", a.clone(), DataType::Boolean, Volatility::Immutable, Arc::new(ioc_match)));
        ctx.register_udf(create_udf("ioc_ids", a.clone(), text.clone(), Volatility::Immutable, Arc::new(|a: &[_]| ioc_text(a, ioc::Set::ids))));
        ctx.register_udf(create_udf("ioc_names", a, text, Volatility::Immutable, Arc::new(|a: &[_]| ioc_text(a, ioc::Set::names))));
        let snap = load(&case, &ctx)?;
        let first_window = std::thread::available_parallelism().map_or(8, |n| n.get()).max(8) * 2;
        Ok(Self { case, ctx, snap: RwLock::new(Arc::new(snap)), first_window })
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snap.read().unwrap().clone()
    }

    /// Pick up anything ingested since we last looked.
    pub fn refresh(&self) -> Result<()> {
        if self.case.commit_count()? != self.snapshot().commits.len() {
            let mut guard = self.snap.write().unwrap();
            *guard = Arc::new(load(&self.case, &self.ctx)?);
        }
        Ok(())
    }

    pub fn condition(&self, f: &Filter) -> Result<String> {
        let c = query::compile(&f.q, f.from, f.to, &self.snapshot().columns)?;
        let c = match &f.rule {
            Some(r) => format!("{c} AND ({r})"),
            None => c,
        };
        Ok(match &f.ioc {
            Some(k) => {
                ioc::get(k)?;
                format!("{c} AND ioc_match(\"_raw\", {})", query::literal(k))
            }
            None => c,
        })
    }

    /// Start read-only SQL. DDL, DML (including COPY) and SET are refused by the planner.
    pub async fn open_stream(&self, sql: &str) -> Result<(SchemaRef, Batches)> {
        start(&self.ctx, sql).await
    }

    pub async fn sql(&self, sql: &str, limit: usize) -> Result<Table> {
        let (schema, stream) = self.open_stream(sql).await?;
        Self::collect(schema, stream, limit).await
    }

    async fn collect(schema: SchemaRef, mut stream: Batches, limit: usize) -> Result<Table> {
        let columns = schema.fields().iter().map(|f| f.name().clone()).collect();
        let mut t = Table { columns, rows: vec![], truncated: false };
        while let Some(b) = stream.next().await {
            let b = b?;
            let take = b.num_rows().min(limit - t.rows.len());
            t.rows.extend(rows(&b.slice(0, take))?);
            if take < b.num_rows() {
                t.truncated = true;
                break;
            }
        }
        Ok(t)
    }

    pub fn search_sql(&self, f: &Filter, fields: &[String], limit: Option<usize>, offset: usize, oldest: bool) -> Result<String> {
        self.window_sql(f, fields, limit, offset, oldest, "TRUE")
    }

    /// Matching events in time order. With a limit, reads the case a stretch of time at a time,
    /// so it can stop without looking at the rest. Same results as running `search_sql`.
    pub async fn search_stream(&self, f: &Filter, fields: &[String], limit: Option<usize>, offset: usize, oldest: bool) -> Result<(SchemaRef, Batches)> {
        let windows = match limit {
            Some(_) => self.windows(f, oldest),
            None => vec![],
        };
        let Some(limit) = limit.filter(|_| windows.len() > 1) else {
            return self.open_stream(&self.search_sql(f, fields, limit, offset, oldest)?).await;
        };
        // each window holds events strictly after (in output order) those of the one before
        let want = offset.saturating_add(limit);
        let sql = |w: &str| self.window_sql(f, fields, Some(want), 0, oldest, w);
        let sqls = windows.iter().map(|w| Ok((sql(&w.only)?, sql(&w.onwards)?, w.done))).collect::<Result<Vec<_>>>()?;
        let (schema, first) = self.open_stream(&sqls[0].0).await?;
        let state = (Some(first), 0, sqls, self.ctx.clone(), 0, 0);
        let s = futures::stream::try_unfold(state, move |(mut now, mut at, sqls, ctx, mut seen, mut given)| async move {
            loop {
                let Some(stream) = now.as_mut().filter(|_| given < limit) else { return Ok(None) };
                if let Some(b) = stream.next().await {
                    let b = b?;
                    let skip = offset.saturating_sub(seen).min(b.num_rows());
                    let take = (limit - given).min(b.num_rows() - skip);
                    seen += b.num_rows();
                    given += take;
                    if take > 0 {
                        return Ok(Some((b.slice(skip, take), (now, at, sqls, ctx, seen, given))));
                    }
                    continue;
                }
                // at this rate, is stopping early likely? If not, read everything left in one go,
                // which is quicker than doing it in stretches
                at += 1;
                now = match sqls.get(at) {
                    Some((only, onwards, _)) => {
                        let likely = seen as f64 / sqls[at - 1].2 >= want as f64 * 2.0;
                        let sql = if likely { only } else { onwards };
                        let next = start(&ctx, sql).await?.1;
                        if !likely {
                            at = sqls.len();
                        }
                        Some(next)
                    }
                    None => None,
                };
            }
        });
        Ok((schema, s.boxed()))
    }

    /// Conditions splitting time into stretches, in output order: the first covers about
    /// `first_window` segments, each later one four times more, and the last everything else.
    /// Cores run idle at the end of each stretch, so a case has to be big enough to be worth it.
    fn windows(&self, f: &Filter, oldest: bool) -> Vec<Window> {
        let snap = self.snapshot();
        let mut edges: Vec<i64> = snap
            .commits
            .iter()
            .flat_map(|c| &c.segments)
            .filter(|s| f.from.is_none_or(|t| s.max_time >= Some(t)) && f.to.is_none_or(|t| s.min_time < Some(t)))
            .filter_map(|s| if oldest { s.min_time } else { s.max_time })
            .collect();
        edges.sort_unstable();
        if !oldest {
            edges.reverse();
        }
        let mut step = self.first_window;
        let mut at = step;
        let mut cuts = vec![];
        while at + step * 3 < edges.len() {
            cuts.push((edges[at], at as f64 / edges.len() as f64));
            step *= 4;
            at += step;
        }
        cuts.dedup_by_key(|c| c.0);
        // `cut` itself belongs to the later window
        let (before, after) = if oldest { ("<", ">=") } else { (">", "<=") };
        let mut out = vec![];
        let mut onwards = "TRUE".to_string();
        for (cut, done) in cuts {
            let cut = query::timestamp(cut);
            out.push(Window { only: format!("{onwards} AND \"_time\" {before} {cut}"), onwards, done });
            // undated events sort last either way
            onwards = format!("(\"_time\" {after} {cut} OR \"_time\" IS NULL)");
        }
        out.push(Window { only: onwards.clone(), onwards, done: 1.0 });
        out
    }

    fn window_sql(&self, f: &Filter, fields: &[String], limit: Option<usize>, offset: usize, oldest: bool, window: &str) -> Result<String> {
        let snap = self.snapshot();
        let cols = if fields.is_empty() {
            "*".to_string()
        } else {
            let v = fields.iter().map(|x| query::resolve(x, &snap.columns).map(ident)).collect::<Result<Vec<_>>>()?;
            v.join(", ")
        };
        // say what was found in each event, except in raw output
        let cols = match &f.ioc {
            Some(k) if fields != ["_raw"] => {
                let name = if snap.columns.iter().any(|c| c == "_ioc") { "_ioc_found" } else { "_ioc" };
                let found = format!("ioc_names(\"_raw\", {}) AS {}", query::literal(k), ident(name));
                if fields.is_empty() { format!("{cols}, {found}") } else { format!("{found}, {cols}") }
            }
            _ => cols,
        };
        let dir = if oldest { "ASC" } else { "DESC" };
        let mut sql = format!(
            "SELECT {cols} FROM events WHERE {}{} ORDER BY \"_time\" {dir} NULLS LAST, \"_file\" {dir}, \"_offset\" {dir}",
            self.condition(f)?,
            if window == "TRUE" { String::new() } else { format!(" AND {window}") }
        );
        if let Some(l) = limit {
            sql += &format!(" LIMIT {l}");
        }
        if offset > 0 {
            sql += &format!(" OFFSET {offset}");
        }
        Ok(sql)
    }

    /// Matching events as a table without the extracted fields that none of them have.
    /// Reads the case once, but holds the rows in memory.
    pub async fn search_table(&self, f: &Filter, limit: usize, oldest: bool) -> Result<Table> {
        let (schema, s) = self.search_stream(f, &[], Some(limit), 0, oldest).await?;
        let t = Self::collect(schema, s, limit).await?;
        // built-in columns first, then fields, most common first
        let mut keep: Vec<(usize, usize)> = vec![];
        for (i, c) in t.columns.iter().enumerate() {
            let used = t.rows.iter().filter(|r| !r[i].is_null()).count();
            if let Some(b) = crate::case::BUILTIN.iter().position(|b| b == c) {
                keep.push((b, i));
            } else if used > 0 {
                keep.push((crate::case::BUILTIN.len() + t.rows.len() - used, i));
            }
        }
        keep.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| t.columns[a.1].cmp(&t.columns[b.1])));
        let columns = keep.iter().map(|(_, i)| t.columns[*i].clone()).collect();
        let rows = t.rows.into_iter().map(|mut r| keep.iter().map(|(_, i)| r[*i].take()).collect()).collect();
        Ok(Table { columns, rows, truncated: t.truncated })
    }

    /// Matching events as a table of the given fields. `limit` 0 means all.
    pub async fn search_table_of(&self, f: &Filter, fields: &[String], limit: usize, oldest: bool) -> Result<Table> {
        let (schema, s) = self.search_stream(f, fields, (limit > 0).then_some(limit), 0, oldest).await?;
        Self::collect(schema, s, if limit == 0 { usize::MAX } else { limit }).await
    }

    /// Matching events as objects holding only the fields each event has.
    pub async fn search(&self, f: &Filter, fields: &[String], limit: usize, offset: usize, oldest: bool) -> Result<Vec<Map<String, Value>>> {
        let (schema, s) = self.search_stream(f, fields, Some(limit), offset, oldest).await?;
        let t = Self::collect(schema, s, limit).await?;
        Ok(t.rows
            .into_iter()
            .map(|r| t.columns.iter().cloned().zip(r).filter(|(_, v)| !v.is_null()).collect())
            .collect())
    }

    pub async fn top(&self, f: &Filter, fields: &[String], limit: usize) -> Result<Table> {
        if fields.is_empty() {
            bail!("name at least one field");
        }
        let snap = self.snapshot();
        let cols: Vec<String> =
            fields.iter().map(|x| query::resolve(x, &snap.columns).map(ident)).collect::<Result<_>>()?;
        let present = cols.iter().map(|c| format!("{c} IS NOT NULL")).collect::<Vec<_>>().join(" AND ");
        let c = cols.join(", ");
        // no aliases: a log can contain fields called "events" or anything else
        let sql = format!(
            "SELECT {c}, count(*), min(\"_time\"), max(\"_time\") \
             FROM events WHERE {} AND {present} GROUP BY {c} ORDER BY count(*) DESC, {c} LIMIT {}",
            self.condition(f)?,
            limit.saturating_add(1)
        );
        let mut t = self.sql(&sql, limit).await?;
        t.columns.truncate(fields.len());
        t.columns.extend(["events", "first_seen", "last_seen"].map(String::from));
        Ok(t)
    }

    /// How many matching events carry each extracted field, most common first.
    pub async fn fields(&self, f: &Filter) -> Result<Vec<(String, u64)>> {
        let snap = self.snapshot();
        if f.rule.is_none() && f.ioc.is_none() && f.q.trim().is_empty() && f.from.is_none() && f.to.is_none() {
            return Ok(snap.field_counts.clone()); // counted at ingest
        }
        if snap.field_counts.is_empty() {
            return Ok(vec![]);
        }
        let cols = snap.field_counts.iter().map(|(c, _)| format!("count({0}) AS {0}", ident(c))).collect::<Vec<_>>();
        let t = self.sql(&format!("SELECT {} FROM events WHERE {}", cols.join(", "), self.condition(f)?), 1).await?;
        let row = t.rows.into_iter().next().unwrap_or_default();
        let mut v: Vec<(String, u64)> =
            t.columns.into_iter().zip(row).filter_map(|(c, n)| Some((c, n.as_u64().filter(|n| *n > 0)?))).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Ok(v)
    }

    pub async fn histogram(&self, f: &Filter, buckets: usize) -> Result<Histogram> {
        let snap = self.snapshot();
        let cond = self.condition(f)?;
        let clamp = |t: i64| match (snap.min_time, snap.max_time) {
            (Some(a), Some(b)) => t.clamp(a, b + 1),
            _ => t,
        };
        // the range bounds the buckets; the condition alone decides what is counted
        let start = clamp(f.from.or(snap.min_time).unwrap_or(0));
        let end = clamp(f.to.or(snap.max_time.map(|t| t + 1)).unwrap_or(1)).max(start + 1);
        let bucket_us = nice_bucket((end - start) / buckets.clamp(1, 2000) as i64);
        let first = start.div_euclid(bucket_us) * bucket_us;
        let n = ((end - 1 - first) / bucket_us + 1) as usize;
        let sql = format!(
            "SELECT CAST(floor((arrow_cast(\"_time\", 'Int64') - {first}) / {bucket_us}) AS BIGINT), count(*) \
             FROM events WHERE {cond} GROUP BY 1"
        );
        let mut h = Histogram { bucket_us, start: first, counts: vec![0; n], total: 0, undated: 0 };
        let (_, mut stream) = self.open_stream(&sql).await?;
        while let Some(b) = stream.next().await {
            let b = b?;
            let (k, c) = (b.column(0).as_primitive::<Int64Type>(), b.column(1).as_primitive::<Int64Type>());
            for i in 0..b.num_rows() {
                let count = c.value(i) as u64;
                h.total += count;
                if k.is_null(i) {
                    h.undated += count;
                } else if let Some(slot) = h.counts.get_mut(k.value(i) as usize) {
                    *slot += count;
                }
            }
        }
        Ok(h)
    }
}

fn nice_bucket(us: i64) -> i64 {
    const S: i64 = 1_000_000;
    const D: i64 = 86_400;
    [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, D, 2 * D, 7 * D, 14 * D, 30 * D, 90 * D, 365 * D]
        .into_iter()
        .map(|s| s * S)
        .find(|b| *b >= us)
        .unwrap_or_else(|| us / (365 * D * S) * 365 * D * S + 365 * D * S)
}

/// DataFusion errors carry internal prefixes that don't help an analyst.
fn tidy(e: DataFusionError) -> anyhow::Error {
    let s = e.strip_backtrace();
    let mut s = s.as_str();
    for p in ["Error during planning: ", "Schema error: ", "SQL error: ", "This feature is not implemented: "] {
        s = s.strip_prefix(p).unwrap_or(s);
    }
    anyhow!("{s}")
}

fn load(case: &Case, ctx: &SessionContext) -> Result<Snapshot> {
    let commits = case.commits()?;
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut parsers: BTreeMap<String, u64> = BTreeMap::new();
    let (mut events, mut undated, mut min_time, mut max_time) = (0, 0, None, None);
    for s in commits.iter().flat_map(|c| &c.segments) {
        events += s.rows;
        undated += s.undated;
        min_time = [min_time, s.min_time].into_iter().flatten().min();
        max_time = [max_time, s.max_time].into_iter().flatten().max();
        for (k, n) in &s.fields {
            *counts.entry(k).or_default() += n;
        }
        for (k, n) in &s.parsers {
            *parsers.entry(k.clone()).or_default() += n;
        }
    }
    let mut field_counts: Vec<(String, u64)> = counts.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
    field_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let columns: Vec<String> =
        BUILTIN.iter().map(|s| s.to_string()).chain(field_counts.iter().map(|f| f.0.clone())).collect();

    let schema = Arc::new(Schema::new(
        columns
            .iter()
            .map(|c| {
                let t = match c.as_str() {
                    "_time" => DataType::Timestamp(TimeUnit::Microsecond, None),
                    "_level" => DataType::Int8,
                    "_offset" => DataType::Int64,
                    _ => DataType::Utf8View,
                };
                Field::new(c, t, true)
            })
            .collect::<Vec<_>>(),
    ));
    ctx.deregister_table("events")?;
    if commits.iter().all(|c| c.segments.is_empty()) {
        ctx.register_table("events", Arc::new(EmptyTable::new(schema)))?;
    } else {
        let segments = commits.iter().flat_map(|c| &c.segments);
        ctx.register_table("events", Arc::new(Events::try_new(case, segments, schema, &ctx.copied_config())?))?;
    }
    Ok(Snapshot { commits, columns, field_counts, parsers, events, undated, min_time, max_time })
}

/// Reads one column as JSON-ish cells: numbers stay numbers, times become readable, the rest is text.
pub struct Column<'a> {
    array: &'a ArrayRef,
    text: Option<&'a StringViewArray>,
    format: ArrayFormatter<'a>,
}

impl<'a> Column<'a> {
    pub fn all(b: &'a RecordBatch) -> Result<Vec<Self>> {
        const FORMAT: FormatOptions = FormatOptions::new();
        b.columns()
            .iter()
            .map(|array| {
                Ok(Self { array, text: array.as_string_view_opt(), format: ArrayFormatter::try_new(array.as_ref(), &FORMAT)? })
            })
            .collect()
    }

    pub fn is_null(&self, i: usize) -> bool {
        self.array.is_null(i)
    }

    /// The cell without copying, if this is a plain text column and it isn't null.
    pub fn text(&self, i: usize) -> Option<&'a str> {
        self.text.filter(|_| !self.is_null(i)).map(|t| t.value(i))
    }

    pub fn value(&self, i: usize) -> Value {
        if self.is_null(i) {
            return Value::Null;
        }
        if let Some(t) = self.text(i) {
            return t.into();
        }
        match self.array.data_type() {
            DataType::Timestamp(TimeUnit::Microsecond, None) => {
                timeparse::display(self.array.as_primitive::<TimestampMicrosecondType>().value(i)).into()
            }
            t if t.is_integer() || t.is_floating() => {
                let s = self.format.value(i).to_string();
                s.parse::<serde_json::Number>().map(Value::Number).unwrap_or_else(|_| json!(s))
            }
            DataType::Boolean => json!(self.array.as_boolean().value(i)),
            _ => self.format.value(i).to_string().into(),
        }
    }
}

pub fn rows(b: &RecordBatch) -> Result<Vec<Vec<Value>>> {
    let cols = Column::all(b)?;
    Ok((0..b.num_rows()).map(|i| cols.iter().map(|c| c.value(i)).collect()).collect())
}

pub fn cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

// ---------------------------------------------------------------- cidr_match(text, 'network')

fn to_bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u32::from(v) as u128, 32),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => (u32::from(v4) as u128, 32),
            None => (u128::from(v), 128),
        },
    }
}

/// The address at the start of `ip`, `ip:port:iface` or `[v6]:port`.
pub fn leading_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('[') {
        return r.split(']').next()?.parse().ok();
    }
    match s.split_once(':') {
        Some((head, _)) if head.contains('.') => head.parse().ok(),
        _ => s.parse().ok(),
    }
}

/// (address bits, address width, prefix length)
pub fn parse_cidr(s: &str) -> Option<(u128, u8, u8)> {
    let (ip, len) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    let (bits, width) = to_bits(ip.trim().parse().ok()?);
    let len = len.map_or(Some(width), |l| l.trim().parse().ok()).filter(|l| *l <= width)?;
    Some((bits, width, len))
}

fn cidr_match(args: &[ColumnarValue]) -> datafusion::error::Result<ColumnarValue> {
    let net = constant(args, "cidr_match: the network must be a constant, like '10.0.0.0/8'")?;
    let (bits, width, len) = parse_cidr(net)
        .ok_or_else(|| DataFusionError::Plan(format!("cidr_match: '{net}' isn't a network like 10.0.0.0/8")))?;
    let shift = (width - len) as u32;
    let top = |x: u128| x.checked_shr(shift).unwrap_or(0);
    let want = top(bits);
    test_each(&args[0], |v| leading_ip(v).map(to_bits).is_some_and(|(b, w)| w == width && top(b) == want))
}

// ---------------------------------------------------------------- has_term(text, 'phrase')

fn has_term(args: &[ColumnarValue]) -> datafusion::error::Result<ColumnarValue> {
    let phrase = constant(args, "has_term: the phrase must be a constant")?;
    let phrase = Matcher::new(phrase).map_err(|e| DataFusionError::Plan(e.to_string()))?;
    test_each(&args[0], |v| phrase.is_match(v))
}

// ---------------------------------------------------------------- like_any(text, '["%a%", ...]')

fn like_any(args: &[ColumnarValue]) -> datafusion::error::Result<ColumnarValue> {
    let list = constant(args, "like_any: the patterns must be a constant")?;
    let list = LikeAny::get(list).map_err(|e| DataFusionError::Plan(e.to_string()))?;
    test_each(&args[0], |v| list.is_match(v))
}

// ---------------------------------------------------------------- ioc_match(text, 'key')

fn ioc_set(args: &[ColumnarValue]) -> datafusion::error::Result<Arc<ioc::Set>> {
    ioc::get(constant(args, "the list of indicators must be a constant")?).map_err(|e| DataFusionError::Plan(e.to_string()))
}

fn ioc_match(args: &[ColumnarValue]) -> datafusion::error::Result<ColumnarValue> {
    let set = ioc_set(args)?;
    test_each(&args[0], |v| set.is_match(v))
}

fn ioc_text(args: &[ColumnarValue], f: impl Fn(&ioc::Set, &str) -> Option<String>) -> datafusion::error::Result<ColumnarValue> {
    let set = ioc_set(args)?;
    let col: ArrayRef = args[0].clone().into_array(1)?;
    let out: StringViewArray = col.as_string_view().iter().map(|v| f(&set, v?)).collect();
    Ok(match &args[0] {
        ColumnarValue::Scalar(_) => ColumnarValue::Scalar(ScalarValue::try_from_array(&out, 0)?),
        ColumnarValue::Array(_) => ColumnarValue::Array(Arc::new(out)),
    })
}

fn constant<'a>(args: &'a [ColumnarValue], or: &str) -> datafusion::error::Result<&'a str> {
    match &args[1] {
        ColumnarValue::Scalar(ScalarValue::Utf8(Some(s))) => Ok(s),
        _ => Err(DataFusionError::Plan(or.into())),
    }
}

fn test_each(arg: &ColumnarValue, f: impl Fn(&str) -> bool) -> datafusion::error::Result<ColumnarValue> {
    let col: ArrayRef = arg.clone().into_array(1)?;
    let col = col.as_string_view();
    let mut out = BooleanBuilder::with_capacity(col.len());
    col.iter().for_each(|v| out.append_option(v.map(&f)));
    let out = out.finish();
    Ok(match arg {
        ColumnarValue::Scalar(_) => ColumnarValue::Scalar(ScalarValue::try_from_array(&out, 0)?),
        ColumnarValue::Array(_) => ColumnarValue::Array(Arc::new(out)),
    })
}
