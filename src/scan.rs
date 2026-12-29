//! The `events` table: a Parquet listing that first asks segment time ranges and the term
//! index which segments, and which rows in them, are worth reading.

use crate::case::{Case, Segment};
use crate::addr::Target;
use crate::engine::parse_cidr;
use crate::index::{BLOCK_ROWS, Index, Need};
use async_trait::async_trait;
use datafusion::arrow::datatypes::SchemaRef;
use datafusion::catalog::{ScanArgs, ScanResult, Session, TableProvider};
use datafusion::common::{ScalarValue, project_schema};
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl};
use datafusion::datasource::physical_plan::parquet::ParquetAccessPlan;
use datafusion::datasource::physical_plan::{FileGroup, FileScanConfig, FileScanConfigBuilder};
use datafusion::datasource::source::DataSourceExec;
use datafusion::error::{DataFusionError, Result};
use datafusion::logical_expr::{BinaryExpr, Expr, Operator, TableProviderFilterPushDown, TableType};
use datafusion::parquet::arrow::arrow_reader::{RowSelection, RowSelector};
use datafusion::physical_plan::ExecutionPlan;
use datafusion::physical_plan::empty::EmptyExec;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

#[derive(Debug)]
struct Entry {
    segment: Segment,
    path: PathBuf,
    url: ListingTableUrl,
}

#[derive(Debug)]
pub struct Events {
    schema: SchemaRef,
    entries: Arc<Vec<Entry>>,
    options: ListingOptions,
    everything: ListingTable,
}

impl Events {
    pub fn try_new<'a>(case: &Case, segments: impl Iterator<Item = &'a Segment>, schema: SchemaRef, cfg: &datafusion::prelude::SessionConfig) -> anyhow::Result<Self> {
        let entries = segments
            .map(|s| {
                let path = case.segment_path(&s.file);
                let url = url::Url::from_file_path(&path).map_err(|_| anyhow::anyhow!("bad path {}", path.display()))?;
                Ok(Entry { segment: s.clone(), path, url: ListingTableUrl::try_new(url, None)? })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let options = ListingOptions::new(Arc::new(ParquetFormat::default()))
            .with_session_config_options(cfg)
            .with_file_extension(".parquet");
        let everything = listing(entries.iter().map(|e| e.url.clone()).collect(), &options, &schema)?;
        Ok(Self { schema, entries: Arc::new(entries), options, everything })
    }
}

fn listing(urls: Vec<ListingTableUrl>, options: &ListingOptions, schema: &SchemaRef) -> Result<ListingTable> {
    ListingTable::try_new(
        ListingTableConfig::new_with_multi_paths(urls).with_listing_options(options.clone()).with_schema(schema.clone()),
    )
}

/// What to read of one segment.
enum Read {
    Nothing,
    Everything,
    Some(ParquetAccessPlan),
}

fn consult(e: &Entry, need: &Need) -> Read {
    if !need.segment_time(&e.segment) {
        return Read::Nothing;
    }
    if !need.uses_terms() {
        return Read::Everything;
    }
    let found = Index::open(&e.path, e.segment.rows).and_then(|i| match i {
        Some(i) => Ok(Some((i.find(need)?, i))),
        None => Ok(None),
    });
    match found {
        Ok(Some((blocks, index))) => match blocks.count() {
            0 => Read::Nothing,
            // jumping around only pays off if most of the segment is skipped
            n if n * 2 > index.blocks => Read::Everything,
            _ => Read::Some(plan(&index.row_groups, |b| blocks.has(b))),
        },
        // no index, or not a trustworthy one: read it all
        Ok(None) | Err(_) => Read::Everything,
    }
}

/// Translate wanted blocks (numbered across the file) into row selections per row group.
fn plan(row_groups: &[usize], wanted: impl Fn(usize) -> bool) -> ParquetAccessPlan {
    let mut plan = ParquetAccessPlan::new_all(row_groups.len());
    let mut first = 0;
    for (g, &rows) in row_groups.iter().enumerate() {
        let (mut at, end) = (first, first + rows);
        let mut selectors = Vec::new();
        while at < end {
            let next = ((at / BLOCK_ROWS + 1) * BLOCK_ROWS).min(end);
            let n = next - at;
            selectors.push(if wanted(at / BLOCK_ROWS) { RowSelector::select(n) } else { RowSelector::skip(n) });
            at = next;
        }
        first = end;
        if selectors.iter().all(|s| s.skip) {
            plan.skip(g);
        } else if selectors.iter().any(|s| s.skip) {
            plan.scan_selection(g, RowSelection::from(selectors)); // merges neighbours
        }
    }
    plan
}

#[async_trait]
impl TableProvider for Events {
    fn schema(&self) -> SchemaRef {
        self.schema.clone()
    }

    fn table_type(&self) -> TableType {
        TableType::Base
    }

    fn supports_filters_pushdown(&self, filters: &[&Expr]) -> Result<Vec<TableProviderFilterPushDown>> {
        self.everything.supports_filters_pushdown(filters)
    }

    async fn scan(&self, state: &dyn Session, projection: Option<&Vec<usize>>, filters: &[Expr], limit: Option<usize>) -> Result<Arc<dyn ExecutionPlan>> {
        let args = ScanArgs::default()
            .with_projection(projection.map(|p| p.as_slice()))
            .with_filters(Some(filters))
            .with_limit(limit);
        Ok(self.scan_with_args(state, args).await?.into_inner())
    }

    async fn scan_with_args<'a>(&self, state: &dyn Session, args: ScanArgs<'a>) -> Result<ScanResult> {
        let need = Need::all(args.filters().unwrap_or(&[]).iter().map(need));
        if need == Need::Anything {
            return self.everything.scan_with_args(state, args).await;
        }
        let entries = self.entries.clone();
        let reads = tokio::task::spawn_blocking(move || {
            let next = AtomicUsize::new(0);
            let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(entries.len());
            let mut out: Vec<(usize, Read)> = std::thread::scope(|s| {
                let work = || {
                    let mut v = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Relaxed);
                        let Some(e) = entries.get(i) else { return v };
                        v.push((i, consult(e, &need)));
                    }
                };
                let handles: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
                handles.into_iter().flat_map(|h| h.join().expect("index lookup panicked")).collect()
            });
            out.sort_by_key(|(i, _)| *i);
            out
        })
        .await
        .map_err(|e| DataFusionError::External(Box::new(e)))?;

        let mut urls = Vec::new();
        let mut plans: HashMap<String, Arc<ParquetAccessPlan>> = HashMap::new();
        for (i, r) in reads {
            let e = &self.entries[i];
            match r {
                Read::Nothing => continue,
                Read::Everything => {}
                Read::Some(p) => drop(plans.insert(e.segment.file.clone(), Arc::new(p))),
            }
            urls.push(e.url.clone());
        }
        if urls.is_empty() {
            let p = args.projection().map(|p| p.to_vec());
            return Ok(ScanResult::new(Arc::new(EmptyExec::new(project_schema(&self.schema, p.as_ref())?))));
        }
        if urls.len() == self.entries.len() && plans.is_empty() {
            return self.everything.scan_with_args(state, args).await;
        }
        let exec = listing(urls, &self.options, &self.schema)?.scan_with_args(state, args).await?.into_inner();
        Ok(ScanResult::new(if plans.is_empty() { exec } else { attach(exec, &plans) }))
    }
}

/// Hand each file its access plan. If the plan has an unexpected shape, leave it: slower, still right.
fn attach(exec: Arc<dyn ExecutionPlan>, plans: &HashMap<String, Arc<ParquetAccessPlan>>) -> Arc<dyn ExecutionPlan> {
    let Some(config) = exec.downcast_ref::<DataSourceExec>().and_then(|d| d.data_source().downcast_ref::<FileScanConfig>()) else {
        return exec;
    };
    let groups = config
        .file_groups
        .iter()
        .map(|g| {
            FileGroup::new(
                g.iter()
                    .map(|f| match f.object_meta.location.filename().and_then(|n| plans.get(n)) {
                        Some(p) => f.clone().with_extension(ParquetAccessPlan::clone(p)),
                        None => f.clone(),
                    })
                    .collect(),
            )
        })
        .collect();
    DataSourceExec::from_data_source(FileScanConfigBuilder::from(config.clone()).with_file_groups(groups).build())
}

// ---------------------------------------------------------------- reading filters

fn text(e: &Expr) -> Option<&str> {
    match e {
        Expr::Literal(ScalarValue::Utf8(Some(s)) | ScalarValue::Utf8View(Some(s)) | ScalarValue::LargeUtf8(Some(s)), _) => Some(s),
        _ => None,
    }
}

/// A plain text column. Anything computed from one could contain terms the index has never seen.
fn is_text_column(e: &Expr) -> bool {
    matches!(e, Expr::Column(c) if !matches!(c.name.as_str(), "_time" | "_level" | "_offset"))
}

/// What must be true of a block for `e` to be true of some row in it. When in doubt, `Anything`.
fn need(e: &Expr) -> Need {
    match e {
        Expr::Alias(a) => need(&a.expr),
        Expr::IsNull(e) if matches!(&**e, Expr::Column(c) if c.name == "_time") => Need::Undated,
        Expr::BinaryExpr(BinaryExpr { left, op, right }) => match op {
            Operator::And => Need::all([need(left), need(right)]),
            Operator::Or => Need::any([need(left), need(right)]),
            _ => compare(left, *op, right).or_else(|| compare(right, op.swap()?, left)).unwrap_or(Need::Anything),
        },
        Expr::InList(l) if !l.negated && is_text_column(&l.expr) => {
            Need::any(l.list.iter().map(|v| text(v).map_or(Need::Anything, |v| Need::text(v, true, true))))
        }
        Expr::Like(l) if !l.negated && l.escape_char.is_none_or(|c| c == '\\') && is_text_column(&l.expr) => {
            text(&l.pattern).map_or(Need::Anything, like)
        }
        Expr::ScalarFunction(f) => match (f.name(), f.args.as_slice()) {
            ("has_term", [col, v]) if is_text_column(col) => text(v).map_or(Need::Anything, |v| Need::has(v)),
            ("contains", [col, v]) if is_text_column(col) => text(v).map_or(Need::Anything, |v| Need::text(v, false, false)),
            ("starts_with", [col, v]) if is_text_column(col) => text(v).map_or(Need::Anything, |v| Need::text(v, true, false)),
            ("cidr_match", [col, v]) if is_text_column(col) => match text(v).and_then(parse_cidr) {
                Some((bits, width, len)) => Need::Addr(Target::net(bits, width, len)),
                None => Need::Anything,
            },
            ("like_any", [col, v]) if is_text_column(col) => match text(v).map(crate::like::patterns) {
                Some(Ok(p)) => Need::any(p.iter().map(|p| like(p))),
                _ => Need::Anything,
            },
            ("ioc_match", [Expr::Column(c), v]) if c.name == "_raw" => {
                text(v).and_then(|k| crate::ioc::get(k).ok()).map_or(Need::Anything, |s| s.need())
            }
            _ => Need::Anything,
        },
        _ => Need::Anything,
    }
}

fn compare(col: &Expr, op: Operator, value: &Expr) -> Option<Need> {
    if op == Operator::Eq && is_text_column(col) {
        return Some(Need::text(text(value)?, true, true));
    }
    if let (Expr::Column(c), Expr::Literal(ScalarValue::TimestampMicrosecond(Some(t), None), _)) = (col, value) {
        if c.name == "_time" {
            return Some(match op {
                Operator::Eq => Need::Time(*t, *t),
                Operator::Gt => Need::Time(t.saturating_add(1), i64::MAX),
                Operator::GtEq => Need::Time(*t, i64::MAX),
                Operator::Lt => Need::Time(i64::MIN, t.saturating_sub(1)),
                Operator::LtEq => Need::Time(i64::MIN, *t),
                _ => return None,
            });
        }
    }
    None
}

/// The literal pieces of a LIKE pattern. Only the outer ends of the pattern are value boundaries.
fn like(pattern: &str) -> Need {
    let mut pieces = vec![(String::new(), true)];
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '%' | '_' => pieces.push((String::new(), false)),
            '\\' => match chars.next() {
                Some(c @ ('%' | '_' | '\\')) => pieces.last_mut().unwrap().0.push(c),
                // engines disagree on what this means, so don't guess
                _ => return Need::Anything,
            },
            c => pieces.last_mut().unwrap().0.push(c),
        }
    }
    let last = pieces.len() - 1;
    Need::all(pieces.iter().enumerate().map(|(i, (s, left))| Need::text(s, *left, i == last)))
}
