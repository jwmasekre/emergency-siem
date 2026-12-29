//! Runs Sigma rules over a case.
//!
//! Many rules share each pass: a row is first tested for anything any of them could want, and
//! only the few that get through are tested against each rule properly.

use crate::engine::{Column, Engine, Filter, Table};
use crate::query::ident;
use crate::sigma::{Correlate, Correlation, Expr, Kind, Level, Problem, Rule, Rules, and, or};
use crate::timeparse;
use anyhow::{Result, anyhow, bail};
use datafusion::arrow::array::{Array, AsArray};
use datafusion::arrow::datatypes::TimestampMicrosecondType;
use futures::StreamExt;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};

/// Rules per pass over the case.
const TOGETHER: usize = 200;
/// Groups listed for a correlation.
const GROUPS: usize = 20;

#[derive(Serialize, Clone)]
pub struct Hit {
    /// Position among the loaded rules.
    pub rule: usize,
    pub title: String,
    pub level: Option<Level>,
    /// Matching events, or alerts for a correlation.
    pub count: u64,
    pub correlation: bool,
    pub first: Option<String>,
    pub last: Option<String>,
    /// Reasons to read the result with care.
    pub notes: Vec<String>,
    /// For a correlation: who or what it was about, and how many alerts each.
    pub groups: Vec<(String, u64)>,
    pub file: String,
    pub id: String,
    pub description: String,
    pub false_positives: Vec<String>,
    pub tags: Vec<String>,
}

#[derive(Serialize, Default)]
pub struct Report {
    /// Worst first.
    pub hits: Vec<Hit>,
    /// Rules that were run, whether or not they found anything.
    pub ran: usize,
    /// Rules that couldn't match anything here: title and why.
    pub not_applicable: Vec<(String, String)>,
    /// Rules that couldn't be used: file and why.
    pub problems: Vec<(String, String)>,
}

#[derive(Default, Clone)]
struct Tally {
    count: u64,
    first: Option<i64>,
    last: Option<i64>,
}

impl Tally {
    fn add(&mut self, time: Option<i64>) {
        self.count += 1;
        if let Some(t) = time {
            self.first = Some(self.first.map_or(t, |f| f.min(t)));
            self.last = Some(self.last.map_or(t, |f| f.max(t)));
        }
    }
}

struct Ready {
    index: usize,
    when: Expr,
    notes: Vec<String>,
}

fn prepare(rules: &Rules, index: usize, columns: &[String]) -> Result<Ready, String> {
    let r = &rules.rules[index];
    let Kind::Detection { source, when } = &r.kind else { return Err("correlations of correlations aren't supported".into()) };
    let b = rules.bind(source, when, columns)?;
    let mut notes = vec![];
    if !b.missing.is_empty() {
        let v: Vec<String> = b.missing.into_iter().collect();
        notes.push(format!("this case has no {}, so exclusions may not have applied", v.join(", ")));
    }
    if b.any_source {
        let s = source.to_string();
        notes.push(if s.is_empty() { "tried on all events".into() } else { format!("tried on all events, not only {s}") });
    }
    Ok(Ready { index, when: b.when, notes })
}

fn called(r: &Rule, name: &str) -> bool {
    r.name == name || r.id.eq_ignore_ascii_case(name)
}

fn find(rules: &Rules, name: &str) -> Result<usize, String> {
    rules.rules.iter().position(|r| called(r, name)).ok_or_else(|| format!("it refers to a rule that isn't loaded: {name}"))
}

/// SQL for the events a rule is about. For a correlation, those of the rules it refers to.
pub fn events_of(rules: &Rules, index: usize, columns: &[String]) -> Result<String> {
    let r = rules.rules.get(index).ok_or_else(|| anyhow!("no such rule; reload the page"))?;
    let parts = match &r.kind {
        Kind::Detection { .. } => vec![prepare(rules, index, columns)],
        Kind::Correlation(c) => c.rules.iter().map(|n| prepare(rules, find(rules, n)?, columns)).collect(),
    };
    let usable: Vec<Expr> = parts.iter().filter_map(|p| p.as_ref().ok()).map(|r| r.when.clone()).collect();
    if usable.is_empty() {
        let why = parts.into_iter().find_map(|p| p.err()).unwrap_or_default();
        bail!("{}: {why}", r.title);
    }
    Ok(or(usable).sql())
}

pub fn events_of_all(rules: &Rules, columns: &[String]) -> Result<String> {
    let mut v: Vec<Result<String>> = (0..rules.rules.len()).map(|i| events_of(rules, i, columns)).collect();
    if v.iter().all(|r| r.is_err()) {
        return v.swap_remove(0);
    }
    let mut sql: Vec<String> = v.into_iter().flatten().collect();
    sql.sort();
    sql.dedup();
    Ok(crate::sigma::tree(&sql, "OR"))
}

pub async fn run(e: &Engine, rules: &Rules, filter: &Filter, least: Option<Level>, progress: impl Fn(usize, usize)) -> Result<Report> {
    e.refresh()?;
    let snap = e.snapshot();
    let wanted = |r: &Rule| r.level.is_none() || r.level >= least;
    // rules that exist to feed a correlation aren't findings themselves
    let mut inner = HashSet::new();
    for r in &rules.rules {
        if let Kind::Correlation(c) = &r.kind {
            if !c.generate {
                inner.extend((0..rules.rules.len()).filter(|i| c.rules.iter().any(|n| called(&rules.rules[*i], n))));
            }
        }
    }

    let mut report = Report {
        problems: rules.problems.iter().map(|Problem { file, why }| (file.clone(), why.clone())).collect(),
        ..Default::default()
    };
    let (mut single, mut correlations) = (vec![], vec![]);
    for (i, r) in rules.rules.iter().enumerate().filter(|(_, r)| wanted(r)) {
        match &r.kind {
            Kind::Correlation(c) => correlations.push((i, c)),
            Kind::Detection { .. } if inner.contains(&i) => {}
            Kind::Detection { .. } => match prepare(rules, i, &snap.columns) {
                Ok(r) => single.push(r),
                Err(why) => report.not_applicable.push((r.title.clone(), why)),
            },
        }
    }

    let mut batches = share(e, single).await?;
    let passes = batches.len() + correlations.len();
    let mut done = 0;
    let mut tick = || {
        progress(done, passes);
        done += 1;
    };
    let hit = |i: usize, t: &Tally, notes: Vec<String>, groups: Vec<(String, u64)>| {
        let r = &rules.rules[i];
        Hit {
            rule: i,
            title: r.title.clone(),
            level: r.level,
            count: t.count,
            correlation: matches!(r.kind, Kind::Correlation(_)),
            first: t.first.map(timeparse::display),
            last: t.last.map(timeparse::display),
            notes,
            groups,
            file: r.file.clone(),
            id: r.id.clone(),
            description: r.description.clone(),
            false_positives: r.false_positives.clone(),
            tags: r.tags.clone(),
        }
    };
    for batch in &mut batches {
        tick();
        let tallies = match count(e, filter, batch).await {
            Ok(t) => t.into_iter().map(Ok).collect(),
            Err(e) if batch.len() == 1 => vec![Err(e)],
            // one of them is bad: find out which
            Err(_) => {
                let mut v = vec![];
                for r in batch.chunks(1) {
                    v.push(count(e, filter, r).await.map(|t| t[0].clone()));
                }
                // or it's not the rules' fault
                if let Some(Err(_)) = v.first().filter(|_| v.iter().all(Result::is_err)) {
                    v.swap_remove(0)?;
                }
                v
            }
        };
        for (r, t) in batch.iter_mut().zip(tallies) {
            match t {
                Ok(t) => {
                    report.ran += 1;
                    if t.count > 0 {
                        report.hits.push(hit(r.index, &t, std::mem::take(&mut r.notes), vec![]));
                    }
                }
                Err(e) => {
                    let r = &rules.rules[r.index];
                    report.problems.push((r.file.clone(), format!("{}: {e:#}", r.title)));
                }
            }
        }
    }
    for (i, c) in correlations {
        tick();
        let parts: Result<Vec<Ready>, String> = c.rules.iter().map(|n| prepare(rules, find(rules, n)?, &snap.columns)).collect();
        let query = parts.and_then(|p| Ok((correlation_sql(rules, filter, e, c, &p, &snap.columns)?, p)));
        match query {
            Ok((sql, parts)) => {
                let (t, groups) = correlate(e, c, &sql).await?;
                report.ran += 1;
                if t.count > 0 {
                    let mut notes: Vec<String> = parts.into_iter().flat_map(|p| p.notes).collect();
                    notes.sort();
                    notes.dedup();
                    report.hits.push(hit(i, &t, notes, groups));
                }
            }
            Err(why) => report.not_applicable.push((rules.rules[i].title.clone(), why)),
        }
    }
    report.hits.sort_by(|a, b| b.level.cmp(&a.level).then(a.count.cmp(&b.count)).then_with(|| a.title.cmp(&b.title)));
    Ok(report)
}

/// Split rules into passes. Every rule in a pass is tested on each row that any of them might
/// want, so rules that want a lot of rows, going by a sample, are kept away from the others.
async fn share(e: &Engine, rules: Vec<Ready>) -> Result<Vec<Vec<Ready>>> {
    const SAMPLE: usize = 20_000;
    let mut wants = vec![0; rules.len()];
    if rules.len() > 10 && e.snapshot().events > if cfg!(debug_assertions) { 1000 } else { 2_000_000 } {
        for (at, some) in rules.chunks(TOGETHER).enumerate() {
            let cols: Vec<String> = some.iter().enumerate().map(|(i, r)| format!("count(*) FILTER (WHERE {}) AS n{i}", r.when.quick().sql())).collect();
            // only a matter of speed, so a failure here can wait for the real thing
            let t = e.sql(&format!("SELECT {} FROM (SELECT * FROM events LIMIT {SAMPLE})", cols.join(", ")), 1).await;
            debug_assert!(t.is_ok(), "{:?}", t.err());
            for (i, n) in t.ok().and_then(|mut t| t.rows.pop()).unwrap_or_default().iter().enumerate() {
                wants[at * TOGETHER + i] = n.as_u64().unwrap_or(0) as usize;
            }
        }
    }
    let (mut busy, mut quiet) = (vec![], vec![]);
    for (r, n) in rules.into_iter().zip(wants) {
        if n > SAMPLE / 500 { busy.push((n, r)) } else { quiet.push(r) }
    }
    busy.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    let busy: Vec<Ready> = busy.into_iter().map(|(_, r)| r).collect();
    let mut out: Vec<Vec<Ready>> = vec![];
    for (rules, size) in [(busy, 25), (quiet, TOGETHER)] {
        let mut rules = rules.into_iter().peekable();
        while rules.peek().is_some() {
            out.push(rules.by_ref().take(size).collect());
        }
    }
    Ok(out)
}

async fn count(e: &Engine, filter: &Filter, batch: &[Ready]) -> Result<Vec<Tally>> {
    let flags: Vec<String> = batch.iter().enumerate().map(|(i, r)| format!("({}) IS TRUE AS r{i}", r.when.sql())).collect();
    let quick = or(batch.iter().map(|r| r.when.quick()).collect());
    let sql = format!("SELECT \"_time\" AS t, {} FROM events WHERE {} AND {}", flags.join(", "), e.condition(filter)?, quick.sql());
    let mut out = vec![Tally::default(); batch.len()];
    let (_, mut s) = e.open_stream(&sql).await?;
    while let Some(b) = s.next().await {
        let b = b?;
        let times = b.column(0).as_primitive::<TimestampMicrosecondType>();
        for (i, t) in out.iter_mut().enumerate() {
            let flags = b.column(i + 1).as_boolean();
            for row in flags.values().set_indices() {
                t.add(times.is_valid(row).then(|| times.value(row)));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- correlations

/// Events of all the rules involved in time order: time, a flag per rule, the value to count, the group.
fn correlation_sql(rules: &Rules, filter: &Filter, e: &Engine, c: &Correlation, parts: &[Ready], columns: &[String]) -> Result<String, String> {
    let mut cols: Vec<String> = parts.iter().enumerate().map(|(i, p)| format!("({}) IS TRUE AS r{i}", p.when.sql())).collect();
    let need = |f: &str| rules.value(f, columns).ok_or_else(|| format!("this case doesn't have the field it groups or counts by ({f})"));
    cols.push(match &c.field {
        Some(f) => format!("{} AS v", need(f)?),
        None => "CAST(NULL AS VARCHAR) AS v".into(),
    });
    for (i, g) in c.group_by.iter().enumerate() {
        let sql = match c.aliases.get(g) {
            None => need(g)?,
            // called something else in each rule's events
            Some(a) => {
                let mut cases = String::new();
                for ((name, p), r) in c.rules.iter().zip(parts).zip(parts.iter().map(|p| &rules.rules[p.index])) {
                    let f = a.get(name).or_else(|| a.get(&r.name)).or_else(|| a.get(&r.id));
                    let f = f.ok_or_else(|| format!("the alias {g} doesn't cover the rule {name}"))?;
                    cases += &format!(" WHEN {} THEN {}", p.when.sql(), need(f)?);
                }
                format!("CASE{cases} END")
            }
        };
        cols.push(format!("{sql} AS g{i}"));
    }
    let any = or(parts.iter().map(|p| p.when.clone()).collect());
    // the quick test first: it spares most rows the full one
    let when = and(vec![any.quick(), any.clone()]);
    let cond = e.condition(filter).map_err(|e| e.to_string())?;
    Ok(format!(
        "SELECT {time} AS t, {} FROM events WHERE {cond} AND {time} IS NOT NULL AND {} ORDER BY {time}",
        cols.join(", "),
        when.sql(),
        time = ident("_time"),
    ))
}

/// What has happened lately in one group.
#[derive(Default)]
struct Window {
    recent: VecDeque<(i64, String)>,
    values: HashMap<String, u32>,
    /// Per rule: when it last matched, or for ordered ones, the latest start of a sequence up to it.
    last: Vec<Option<i64>>,
    alerts: u64,
}

impl Window {
    /// Is this event the one that completes an alert? If so, start afresh.
    fn event(&mut self, c: &Correlation, t: i64, flags: &[bool], value: Option<&str>) -> bool {
        let since = t - c.span_us;
        let fire = match c.kind {
            Correlate::EventCount | Correlate::ValueCount => {
                let counting = c.kind == Correlate::ValueCount;
                if counting && value.is_none() {
                    return false;
                }
                let v = value.filter(|_| counting).unwrap_or("").to_string();
                if counting {
                    *self.values.entry(v.clone()).or_default() += 1;
                }
                self.recent.push_back((t, v));
                while self.recent.front().is_some_and(|(at, _)| *at < since) {
                    let (_, v) = self.recent.pop_front().unwrap_or_default();
                    if let Some(n) = self.values.get_mut(&v) {
                        *n -= 1;
                        if *n == 0 {
                            self.values.remove(&v);
                        }
                    }
                }
                let n = if counting { self.values.len() } else { self.recent.len() };
                n as u64 >= c.at_least
            }
            Correlate::Temporal => {
                self.last.resize(flags.len(), None);
                for (l, _) in self.last.iter_mut().zip(flags).filter(|(_, f)| **f) {
                    *l = Some(t);
                }
                self.last.iter().flatten().filter(|l| **l >= since).count() as u64 >= c.at_least
            }
            Correlate::Ordered => {
                self.last.resize(flags.len(), None);
                // backwards, so that one event isn't two steps
                for i in (0..flags.len()).rev().filter(|i| flags[*i]) {
                    self.last[i] = if i == 0 { Some(t) } else { self.last[i - 1] };
                }
                flags.last() == Some(&true) && self.last.last().copied().flatten().is_some_and(|l| l >= since)
            }
        };
        if fire {
            *self = Self { alerts: self.alerts + 1, ..Default::default() };
        }
        fire
    }
}

async fn correlate(e: &Engine, c: &Correlation, sql: &str) -> Result<(Tally, Vec<(String, u64)>)> {
    let n = c.rules.len();
    let mut tally = Tally::default();
    let mut groups: HashMap<Vec<String>, Window, ahash::RandomState> = HashMap::default();
    let (_, mut s) = e.open_stream(sql).await?;
    let mut key = Vec::new();
    while let Some(b) = s.next().await {
        let b = b?;
        let times = b.column(0).as_primitive::<TimestampMicrosecondType>();
        let cols = Column::all(&b)?;
        let text = |c: usize, row: usize| match &cols[c].value(row) {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            v => Some(v.to_string()),
        };
        for row in 0..b.num_rows() {
            key.clear();
            key.extend((n + 2..cols.len()).map_while(|c| text(c, row)));
            // events without the field belong to no group
            if key.len() < cols.len() - n - 2 {
                continue;
            }
            let flags: Vec<bool> = (1..=n).map(|c| b.column(c).as_boolean().value(row)).collect();
            if !groups.contains_key(&key) {
                groups.insert(key.clone(), Window::default());
            }
            let w = groups.get_mut(&key).expect("just inserted");
            let t = times.value(row);
            if w.event(c, t, &flags, text(n + 1, row).as_deref()) {
                tally.add(Some(t));
            }
        }
    }
    let mut v: Vec<(String, u64)> = groups
        .into_iter()
        .filter(|(_, w)| w.alerts > 0 && !c.group_by.is_empty())
        .map(|(k, w)| (c.group_by.iter().zip(k).map(|(g, v)| format!("{g}={}", crate::query::quote(&v))).collect::<Vec<_>>().join(" "), w.alerts))
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if v.len() > GROUPS {
        let more = v.len() - GROUPS;
        v.truncate(GROUPS);
        v.push((format!("and {more} more"), 0));
    }
    Ok((tally, v))
}

impl Report {
    pub fn table(&self) -> Table {
        let columns = ["level", "count", "first_seen", "last_seen", "title", "groups", "notes", "file"];
        let rows = self
            .hits
            .iter()
            .map(|h| {
                let groups = h.groups.iter().map(|(g, n)| if *n > 1 { format!("{g} ({n})") } else { g.clone() }).collect::<Vec<_>>();
                vec![json!(Level::name(h.level)), json!(h.count), json!(h.first), json!(h.last), json!(h.title), json!(groups.join("; ")), json!(h.notes.join("; ")), json!(h.file)]
            })
            .collect();
        Table { columns: columns.map(String::from).to_vec(), rows, truncated: false }
    }
}
