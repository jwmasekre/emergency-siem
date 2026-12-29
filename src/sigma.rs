//! Sigma detection rules: reading them, and turning them into SQL conditions for a case.
//!
//! A rule is checked as far as possible when loaded, then *bound* to the fields a case actually
//! has. A test of a field the case lacks can never be true, and that's worked out up front:
//! most of a big rule collection falls away before any log is read.

use crate::engine::parse_cidr;
use crate::like;
use crate::query::{ident, literal};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAP_EXAMPLE: &str = include_str!("../sigma-map.example.yml");
/// No sensible rule is bigger.
const MAX_FILE: u64 = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[value(alias = "info")]
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn name(l: Option<Self>) -> &'static str {
        match l {
            None => "",
            Some(Level::Informational) => "informational",
            Some(Level::Low) => "low",
            Some(Level::Medium) => "medium",
            Some(Level::High) => "high",
            Some(Level::Critical) => "critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub title: String,
    pub id: String,
    pub name: String,
    pub level: Option<Level>,
    pub description: String,
    pub false_positives: Vec<String>,
    pub tags: Vec<String>,
    pub file: String,
    pub kind: Kind,
}

#[derive(Debug, Clone)]
pub enum Kind {
    Detection { source: Source, when: Node },
    Correlation(Correlation),
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize)]
pub struct Source {
    category: Option<String>,
    product: Option<String>,
    service: Option<String>,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let v: Vec<&str> = [&self.product, &self.category, &self.service].into_iter().flatten().map(String::as_str).collect();
        f.write_str(&v.join("/"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Correlate {
    EventCount,
    ValueCount,
    Temporal,
    Ordered,
}

#[derive(Debug, Clone)]
pub struct Correlation {
    pub kind: Correlate,
    pub rules: Vec<String>,
    pub group_by: Vec<String>,
    /// Alias, then rule, then what the field is called there.
    pub aliases: BTreeMap<String, BTreeMap<String, String>>,
    pub span_us: i64,
    /// Alert at this many events, values or different rules.
    pub at_least: u64,
    pub field: Option<String>,
    /// Report the rules it refers to as well.
    pub generate: bool,
}

#[derive(Clone)]
pub struct Problem {
    pub file: String,
    pub why: String,
}

#[derive(Default, Clone)]
pub struct Rules {
    pub rules: Vec<Rule>,
    pub problems: Vec<Problem>,
    pub map: Mapping,
}

// ---------------------------------------------------------------- what a rule asks for

/// A rule's condition, in terms of Sigma's field names.
#[derive(Debug, Clone)]
pub enum Node {
    /// The field, or None for the whole line.
    Test(Option<String>, Test),
    All(Vec<Node>),
    Any(Vec<Node>),
    Not(Box<Node>),
}

#[derive(Debug, Clone)]
pub enum Test {
    /// LIKE patterns, any of which will do.
    Like(Vec<String>),
    Cased(Vec<String>),
    Regex(Vec<String>),
    Cidr(Vec<String>),
    /// Any of these numbers, compared this way.
    Compare(&'static str, Vec<f64>),
    Exists,
    /// Equal to another field, or a function saying how it relates to one.
    Same(Option<&'static str>, String),
}

// ---------------------------------------------------------------- text with wildcards

#[derive(Debug, Clone, PartialEq)]
enum Part {
    Text(String),
    One,
    Any,
}

fn wildcards(s: &str) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut text = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let special = match c {
            '*' => Part::Any,
            '?' => Part::One,
            // a backslash is only special before a wildcard or another backslash
            '\\' => {
                text.push(chars.next_if(|c| matches!(c, '*' | '?' | '\\')).unwrap_or('\\'));
                continue;
            }
            c => {
                text.push(c);
                continue;
            }
        };
        if !text.is_empty() {
            out.push(Part::Text(std::mem::take(&mut text)));
        }
        out.push(special);
    }
    if !text.is_empty() {
        out.push(Part::Text(text));
    }
    out
}

fn plain(p: &[Part]) -> Result<String> {
    match p {
        [] => Ok(String::new()),
        [Part::Text(t)] => Ok(t.clone()),
        _ => bail!("wildcards can't be encoded"),
    }
}

fn like_pattern(p: &[Part]) -> String {
    p.iter()
        .map(|p| match p {
            Part::Text(t) => t.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"),
            Part::One => "_".into(),
            Part::Any => "%".into(),
        })
        .collect()
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | *b as u32) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

/// The parts of its encoding that don't depend on what surrounds the text, for each alignment.
fn base64_offsets(b: &[u8]) -> Vec<String> {
    (0..3)
        .map(|shift| {
            let e = base64(&[&vec![b' '; shift][..], b].concat());
            let start = [0, 2, 3][shift];
            let end = e.len() - [0, 3, 2][(b.len() + shift) % 3];
            e.get(start..end).unwrap_or("").to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// Every way of writing command-line switches: `-a`, `/a`, or with a dash pasted from a document.
fn dashes(p: &[Part]) -> Result<Vec<Vec<Part>>> {
    const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];
    let word = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric() || *c == '_');
    let mut out = vec![vec![]];
    for part in p {
        let options = match part {
            Part::Text(t) => {
                let c: Vec<char> = t.chars().collect();
                let mut v = vec![String::new()];
                for i in 0..c.len() {
                    let switch = matches!(c[i], '-' | '/') && (i == 0 || !word(c.get(i - 1))) && word(c.get(i + 1));
                    let choices = if switch { &DASHES[..] } else { &c[i..=i] };
                    v = v.iter().flat_map(|s| choices.iter().map(move |c| format!("{s}{c}"))).collect();
                    ensure!(v.len() <= 3125, "too many switches in one value for windash");
                }
                v.into_iter().map(Part::Text).collect()
            }
            p => vec![p.clone()],
        };
        out = out.iter().flat_map(|a: &Vec<Part>| options.iter().map(move |o| [&a[..], &[o.clone()]].concat())).collect();
        ensure!(out.len() <= 3125, "too many switches in one value for windash");
    }
    Ok(out)
}

// ---------------------------------------------------------------- reading a selection

fn scalar(v: &Value) -> Result<String> {
    Ok(match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => bail!("expected a plain value"),
    })
}

fn any(mut v: Vec<Node>) -> Node {
    if v.len() == 1 { v.remove(0) } else { Node::Any(v) }
}

/// `field|modifier|...: value(s)`. An empty field means the whole line.
fn item(key: &str, value: &Value, lists: &BTreeMap<String, Vec<String>>) -> Result<Node> {
    let mut mods = key.split('|').map(str::trim);
    let field = Some(mods.next().unwrap_or("")).filter(|f| !f.is_empty()).map(String::from);
    let mods: Vec<&str> = mods.collect();
    read_item(&field, &mods, value, lists).with_context(|| format!("in {key}"))
}

fn read_item(field: &Option<String>, mods: &[&str], value: &Value, lists: &BTreeMap<String, Vec<String>>) -> Result<Node> {
    let has = |m: &str| mods.contains(&m);
    let test = |t: Test| Node::Test(field.clone(), t);
    let values: Vec<&Value> = match value {
        Value::Array(v) => v.iter().collect(),
        v => vec![v],
    };
    ensure!(!values.is_empty(), "the list is empty");

    const KNOWN: [&str; 27] = [
        "all", "contains", "startswith", "endswith", "exists", "cased", "neq", "windash", "re", "i", "m", "s", "base64",
        "base64offset", "wide", "utf16le", "utf16be", "utf16", "lt", "lte", "gt", "gte", "cidr", "expand", "fieldref",
        "ignorecase", "multiline",
    ];
    if let Some(m) = mods.iter().find(|m| !KNOWN.contains(m)) {
        bail!("the modifier '{m}' isn't supported");
    }

    if has("exists") {
        let [Value::Bool(want)] = values[..] else { bail!("exists needs true or false") };
        let e = test(Test::Exists);
        return Ok(if *want { e } else { Node::Not(Box::new(e)) });
    }

    let mut each: Vec<Node> = Vec::new();
    let absent = || Node::Not(Box::new(test(Test::Exists)));
    let compare = [("lt", "<"), ("lte", "<="), ("gt", ">"), ("gte", ">=")].into_iter().find(|(m, _)| has(m));
    // 1.10 has become 1.1 by now, and 5e10 a different text altogether
    let decimal = values.iter().find(|v| v.is_f64()).filter(|_| compare.is_none());
    ensure!(decimal.is_none(), "put quotes around decimal numbers, so that they're compared as written");
    let texts = values.iter().filter(|v| !v.is_null()).map(|v| scalar(v)).collect::<Result<Vec<_>>>()?;
    if texts.len() < values.len() {
        ensure!(field.is_some(), "null needs a field");
        each.push(absent());
    }
    if texts.is_empty() {
        // only null
    } else if let Some((_, op)) = compare {
        let n = texts.iter().map(|t| t.trim().parse::<f64>().ok().filter(|n| n.is_finite()).ok_or_else(|| anyhow!("'{t}' isn't a number")));
        for n in n.collect::<Result<Vec<_>>>()? {
            each.push(test(Test::Compare(op, vec![n])));
        }
    } else if has("re") {
        let flags: String = [("i", 'i'), ("ignorecase", 'i'), ("m", 'm'), ("multiline", 'm'), ("s", 's')].iter().filter(|(m, _)| has(m)).map(|(_, c)| *c).collect();
        for t in texts {
            let re = if flags.is_empty() { t } else { format!("(?{flags}){t}") };
            regex::Regex::new(&re).map_err(|e| {
                let e = e.to_string();
                let why = e.lines().last().unwrap_or("").trim_start_matches("error: ").to_string();
                anyhow!("this regular expression isn't supported ({why})")
            })?;
            each.push(test(Test::Regex(vec![re])));
        }
    } else if has("cidr") {
        for t in texts {
            parse_cidr(&t).ok_or_else(|| anyhow!("'{t}' isn't a network"))?;
            each.push(test(Test::Cidr(vec![t])));
        }
    } else if has("fieldref") {
        let how = [("contains", "contains"), ("startswith", "starts_with"), ("endswith", "ends_with")].into_iter().find(|(m, _)| has(m)).map(|(_, f)| f);
        ensure!(field.is_some(), "fieldref needs a field");
        each.extend(texts.into_iter().map(|t| test(Test::Same(how, t))));
    } else {
        for t in texts {
            for t in if has("expand") { expand(&t, lists)? } else { vec![t] } {
                let p = patterns(&t, mods, field.is_none())?;
                each.push(test(if has("cased") { Test::Cased(p) } else { Test::Like(p) }));
            }
        }
    }

    let node = if has("all") {
        if each.len() == 1 { each.remove(0) } else { Node::All(each) }
    } else {
        merge(field, each)
    };
    Ok(if has("neq") {
        // different from these, not absent
        Node::All(vec![test(Test::Exists), Node::Not(Box::new(node))])
    } else {
        node
    })
}

/// Alternatives for one field, with their patterns gathered into one test.
fn merge(field: &Option<String>, each: Vec<Node>) -> Node {
    let mut likes = vec![];
    let mut out = vec![];
    for n in each {
        match n {
            Node::Test(_, Test::Like(p)) => likes.extend(p),
            n => out.push(n),
        }
    }
    if !likes.is_empty() {
        out.push(Node::Test(field.clone(), Test::Like(likes)));
    }
    any(out)
}

/// Fill in `%name%` from the map file.
fn expand(t: &str, lists: &BTreeMap<String, Vec<String>>) -> Result<Vec<String>> {
    let mut parts = t.splitn(3, '%');
    let (Some(a), Some(name), Some(b)) = (parts.next(), parts.next(), parts.next()) else { return Ok(vec![t.into()]) };
    let list = lists.get(name).ok_or_else(|| anyhow!("no values for the placeholder %{name}%: list them under `placeholders` in the map file"))?;
    ensure!(!b.contains('%'), "only one placeholder per value is supported");
    Ok(list.iter().map(|v| format!("{a}{v}{b}")).collect())
}

/// LIKE patterns for one value.
fn patterns(value: &str, mods: &[&str], whole_line: bool) -> Result<Vec<String>> {
    let mut v = vec![wildcards(value)];
    let mut bytes: Option<Vec<u8>> = None;
    let mut contains = whole_line;
    for m in mods {
        let encode = |p: &[Part]| Ok::<_, anyhow::Error>(plain(p)?);
        match *m {
            "wide" | "utf16le" | "utf16be" | "utf16" => {
                let text = encode(&v[0])?;
                let be = *m == "utf16be";
                let mut b: Vec<u8> = if *m == "utf16" { vec![0xff, 0xfe] } else { vec![] };
                b.extend(text.encode_utf16().flat_map(|c| if be { c.to_be_bytes() } else { c.to_le_bytes() }));
                bytes = Some(b);
            }
            "base64" | "base64offset" => {
                let b = match bytes.take() {
                    Some(b) => b,
                    None => encode(&v[0])?.into_bytes(),
                };
                let e = if *m == "base64" { vec![base64(&b)] } else { base64_offsets(&b) };
                v = e.into_iter().map(|e| vec![Part::Text(e)]).collect();
            }
            "windash" => v = v.iter().map(|p| dashes(p)).collect::<Result<Vec<_>>>()?.concat(),
            "contains" => contains = true,
            "startswith" => v.iter_mut().for_each(|p| p.push(Part::Any)),
            "endswith" => v.iter_mut().for_each(|p| p.insert(0, Part::Any)),
            _ => {}
        }
    }
    ensure!(bytes.is_none(), "UTF-16 only makes sense before base64");
    if contains {
        for p in &mut v {
            p.insert(0, Part::Any);
            p.push(Part::Any);
        }
    }
    if whole_line {
        // JSON logs write a backslash as two
        let doubled: Vec<Vec<Part>> = v
            .iter()
            .filter(|p| p.iter().any(|p| matches!(p, Part::Text(t) if t.contains('\\'))))
            .map(|p| p.iter().map(|p| if let Part::Text(t) = p { Part::Text(t.replace('\\', "\\\\")) } else { p.clone() }).collect())
            .collect();
        v.extend(doubled);
    }
    Ok(v.iter().map(|p| like_pattern(p)).collect())
}

/// One named entry under `detection`: a map (all of), or a list (any of) of maps and keywords.
fn selection(v: &Value, lists: &BTreeMap<String, Vec<String>>) -> Result<Node> {
    match v {
        Value::Object(m) => {
            ensure!(!m.is_empty(), "it's empty");
            let mut v = m.iter().map(|(k, v)| item(k, v, lists)).collect::<Result<Vec<_>>>()?;
            Ok(if v.len() == 1 { v.remove(0) } else { Node::All(v) })
        }
        Value::Array(a) => {
            ensure!(!a.is_empty(), "it's empty");
            let v = a.iter().map(|v| if v.is_object() { selection(v, lists) } else { item("", v, lists) }).collect::<Result<Vec<_>>>()?;
            // keywords become one test
            let (keywords, mut other): (Vec<_>, Vec<_>) = v.into_iter().partition(|n| matches!(n, Node::Test(None, Test::Like(_))));
            if !keywords.is_empty() {
                other.push(merge(&None, keywords));
            }
            Ok(any(other))
        }
        Value::Null => bail!("it's empty"),
        v => item("", v, lists),
    }
}

// ---------------------------------------------------------------- the condition

struct Condition<'a> {
    toks: Vec<String>,
    at: usize,
    depth: usize,
    names: &'a [(String, Node)],
}

fn condition(text: &str, names: &[(String, Node)]) -> Result<Node> {
    let old = "it uses the old '| count()' style, which correlation rules have replaced";
    ensure!(!text.contains('|'), "{old}");
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let toks = spaced.split_whitespace().map(String::from).collect();
    let mut c = Condition { toks, at: 0, depth: 0, names };
    let n = c.or()?;
    match c.toks.get(c.at) {
        None => Ok(n),
        Some(t) => bail!("unexpected '{t}' in the condition"),
    }
}

impl Condition<'_> {
    fn eat(&mut self, word: &str) -> bool {
        let yes = self.toks.get(self.at).is_some_and(|t| t.eq_ignore_ascii_case(word));
        self.at += yes as usize;
        yes
    }

    fn or(&mut self) -> Result<Node> {
        let mut v = vec![self.and()?];
        while self.eat("or") {
            v.push(self.and()?);
        }
        Ok(any(v))
    }

    fn and(&mut self) -> Result<Node> {
        let mut v = vec![self.not()?];
        while self.eat("and") {
            v.push(self.not()?);
        }
        Ok(if v.len() == 1 { v.remove(0) } else { Node::All(v) })
    }

    fn not(&mut self) -> Result<Node> {
        self.depth += 1;
        ensure!(self.depth < 50, "the condition is nested too deeply");
        let n = if self.eat("not") {
            Node::Not(Box::new(self.not()?))
        } else if self.eat("(") {
            let n = self.or()?;
            ensure!(self.eat(")"), "missing ) in the condition");
            n
        } else {
            let t = self.toks.get(self.at).cloned().ok_or_else(|| anyhow!("the condition ends unexpectedly"))?;
            self.at += 1;
            let some = matches!(t.to_ascii_lowercase().as_str(), "1" | "any");
            if (some || t.eq_ignore_ascii_case("all")) && self.eat("of") {
                let which = self.toks.get(self.at).cloned().ok_or_else(|| anyhow!("the condition ends unexpectedly"))?;
                self.at += 1;
                let v: Vec<Node> = self.names.iter().filter(|(n, _)| chosen(&which, n)).map(|(_, x)| x.clone()).collect();
                ensure!(!v.is_empty(), "the condition refers to '{which}', but nothing is called that");
                if some { any(v) } else { Node::All(v) }
            } else {
                let found = self.names.iter().find(|(n, _)| *n == t);
                found.ok_or_else(|| anyhow!("the condition refers to '{t}', which isn't defined"))?.1.clone()
            }
        };
        self.depth -= 1;
        Ok(n)
    }
}

/// `them` means everything that isn't marked private with an underscore.
fn chosen(which: &str, name: &str) -> bool {
    if which.eq_ignore_ascii_case("them") {
        return !name.starts_with('_');
    }
    let p = which.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_").replace('*', "%");
    like::LikeAny::get(&serde_json::json!([p]).to_string()).is_ok_and(|l| l.is_match(name))
}

// ---------------------------------------------------------------- the map file

#[derive(Debug, Default, Clone)]
pub struct Mapping {
    fields: BTreeMap<String, Vec<String>>,
    prefixes: Vec<String>,
    /// Least important first.
    sources: Vec<(Source, Node)>,
    lists: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MapFile {
    #[serde(default)]
    fields: BTreeMap<String, OneOrMany>,
    #[serde(default)]
    prefixes: Vec<String>,
    #[serde(default)]
    logsources: Vec<MapSource>,
    #[serde(default)]
    placeholders: BTreeMap<String, OneOrMany>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MapSource {
    category: Option<String>,
    product: Option<String>,
    service: Option<String>,
    r#where: Value,
}

impl Mapping {
    /// The defaults, plus the user's file if there is one.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut m = Self::default();
        m.add(MAP_EXAMPLE).context("in the built-in map")?;
        if let Some(p) = path {
            let text = std::fs::read_to_string(p).with_context(|| format!("reading map file {}", p.display()))?;
            m.add(&text).with_context(|| format!("in map file {}", p.display()))?;
        }
        Ok(m)
    }

    fn add(&mut self, text: &str) -> Result<()> {
        let f: MapFile = serde_saphyr::from_str_with_options(text, yaml_options()).map_err(yaml_error)?;
        let many = |v| match v {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        };
        self.fields.extend(f.fields.into_iter().map(|(k, v)| (k.to_lowercase(), many(v))));
        self.lists.extend(f.placeholders.into_iter().map(|(k, v)| (k, many(v))));
        self.prefixes.extend(f.prefixes);
        for s in f.logsources {
            let source = Source { category: s.category, product: s.product, service: s.service };
            ensure!(source != Source::default(), "a logsource entry needs a category, product or service");
            let node = selection(&s.r#where, &self.lists).with_context(|| format!("in the logsource entry for {source}"))?;
            self.sources.push((source, node));
        }
        Ok(())
    }

    fn source(&self, s: &Source) -> Option<&Node> {
        let fits = |want: &Option<String>, have: &Option<String>| want.is_none() || want == have;
        self.sources
            .iter()
            .filter(|(m, _)| fits(&m.category, &s.category) && fits(&m.product, &s.product) && fits(&m.service, &s.service))
            .max_by_key(|(m, _)| [&m.category, &m.product, &m.service].iter().filter(|x| x.is_some()).count())
            .map(|(_, n)| n)
    }

    /// The case's columns that hold a Sigma field.
    fn columns<'a>(&self, field: &str, columns: &'a [String]) -> Vec<&'a str> {
        let mut out: Vec<&str> = Vec::new();
        let mapped = self.fields.get(&field.to_lowercase()).into_iter().flatten().map(String::as_str);
        for name in std::iter::once(field).chain(mapped) {
            let prefixed = |c: &str| {
                self.prefixes.iter().any(|p| c.len() == p.len() + name.len() && c.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p)) && c[p.len()..].eq_ignore_ascii_case(name))
            };
            for c in columns {
                if (c.eq_ignore_ascii_case(name) || prefixed(c)) && !out.contains(&c.as_str()) {
                    out.push(c);
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------- loading rules

/// Rules compare text, so keep what was typed where YAML would tidy it up: `no` isn't false,
/// and 00429 isn't 429.
pub fn yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! { strict_booleans: true, leading_zero_numbers_as_strings: true, allow_numeric_underscores: false }
}

pub fn yaml_error(e: serde_saphyr::Error) -> anyhow::Error {
    let s = e.to_string();
    anyhow!("{}", s.lines().next().unwrap_or("not valid YAML").trim_start_matches("error: "))
}

fn is_yaml(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
}

fn text(m: &Map<String, Value>, k: &str) -> String {
    m.get(k).and_then(|v| scalar(v).ok()).unwrap_or_default().trim().to_string()
}

fn list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(|v| scalar(v).ok()).collect(),
        Some(v) => scalar(v).into_iter().collect(),
        None => vec![],
    }
}

impl Rules {
    /// Read rules from files, folders and .zip files.
    pub fn load(paths: &[PathBuf], map: Option<&Path>) -> Result<Self> {
        let mut r = Self { map: Mapping::load(map)?, ..Default::default() };
        for p in paths {
            r.add_path(p).with_context(|| format!("reading rules from {}", p.display()))?;
        }
        if !paths.is_empty() && r.rules.is_empty() {
            match r.problems.first() {
                Some(p) => bail!("no usable Sigma rules. {}: {}", p.file, p.why),
                None => bail!("no Sigma rules found there"),
            }
        }
        Ok(r)
    }

    fn add_path(&mut self, path: &Path) -> Result<()> {
        if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip")) {
            let mut z = zip::ZipArchive::new(std::io::BufReader::new(std::fs::File::open(path)?))?;
            for i in 0..z.len() {
                let f = z.by_index(i)?;
                let name = f.name()?.into_owned();
                if f.is_file() && is_yaml(Path::new(&name)) {
                    self.add_reader(&name, f);
                }
            }
            return Ok(());
        }
        std::fs::metadata(path)?;
        for e in walkdir::WalkDir::new(path).sort_by_file_name() {
            let e = e?;
            let given = e.depth() == 0;
            if e.file_type().is_file() && (given || is_yaml(e.path())) {
                let name = if given { path } else { e.path().strip_prefix(path).unwrap_or(e.path()) };
                self.add_reader(&name.to_string_lossy(), std::fs::File::open(e.path())?);
            }
        }
        Ok(())
    }

    fn add_reader(&mut self, name: &str, r: impl Read) {
        let mut text = String::new();
        let r = match r.take(MAX_FILE + 1).read_to_string(&mut text) {
            Ok(n) if n as u64 > MAX_FILE => Err("too big to be a rule".to_string()),
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        match r {
            Ok(()) => self.add_text(name, &text),
            Err(why) => self.problems.push(Problem { file: name.into(), why }),
        }
    }

    /// Add the rules in one file's text. What can't be used ends up in `problems`.
    pub fn add_text(&mut self, file: &str, yaml: &str) {
        let docs: Vec<Value> = match serde_saphyr::from_multiple_with_options(yaml.trim_start_matches('\u{feff}'), yaml_options()) {
            Ok(d) => d,
            Err(e) => {
                self.problems.push(Problem { file: file.into(), why: yaml_error(e).to_string() });
                return;
            }
        };
        for d in docs {
            let Value::Object(m) = d else { continue };
            match self.read(file, &m) {
                Ok(Some(r)) => self.rules.push(r),
                Ok(None) => {} // some other kind of YAML
                Err(e) => {
                    let title = text(&m, "title");
                    let why = if title.is_empty() { format!("{e:#}") } else { format!("{title}: {e:#}") };
                    self.problems.push(Problem { file: file.into(), why });
                }
            }
        }
    }

    fn read(&self, file: &str, m: &Map<String, Value>) -> Result<Option<Rule>> {
        ensure!(m.get("action").is_none_or(|a| m.contains_key("title") && a.is_null()), "the old 'action: global' style isn't supported");
        let kind = if let Some(c) = m.get("correlation") {
            Kind::Correlation(correlation(c)?)
        } else if m.contains_key("filter") && m.contains_key("logsource") {
            bail!("Sigma filters, which adjust other rules, aren't supported");
        } else if let Some(d) = m.get("detection") {
            let d = d.as_object().ok_or_else(|| anyhow!("detection should be a map"))?;
            let source = match m.get("logsource") {
                Some(s) => Source::deserialize(s).context("in logsource")?,
                None => Source::default(),
            };
            Kind::Detection { source, when: self.detection(d)? }
        } else {
            return Ok(None);
        };
        let status = text(m, "status");
        ensure!(!matches!(status.as_str(), "deprecated" | "unsupported"), "its status is {status}");
        let level = match text(m, "level").to_lowercase().as_str() {
            "" => None,
            l => Some(<Level as clap::ValueEnum>::from_str(l, true).map_err(|_| anyhow!("unknown level '{l}'"))?),
        };
        Ok(Some(Rule {
            title: Some(text(m, "title")).filter(|t| !t.is_empty()).unwrap_or_else(|| file.to_string()),
            id: text(m, "id"),
            name: text(m, "name"),
            level,
            description: text(m, "description"),
            false_positives: list(m.get("falsepositives")),
            tags: list(m.get("tags")),
            file: file.into(),
            kind,
        }))
    }

    fn detection(&self, d: &Map<String, Value>) -> Result<Node> {
        let names = d
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "condition" | "timeframe"))
            .map(|(k, v)| Ok((k.clone(), selection(v, &self.map.lists).with_context(|| format!("in {k}"))?)))
            .collect::<Result<Vec<_>>>()?;
        let conditions = list(d.get("condition"));
        ensure!(!conditions.is_empty(), "it has no condition");
        Ok(any(conditions.iter().map(|c| condition(c, &names)).collect::<Result<_>>()?))
    }
}

fn correlation(v: &Value) -> Result<Correlation> {
    let m = v.as_object().ok_or_else(|| anyhow!("correlation should be a map"))?;
    let kind = match text(m, "type").as_str() {
        "event_count" => Correlate::EventCount,
        "value_count" => Correlate::ValueCount,
        "temporal" => Correlate::Temporal,
        "temporal_ordered" | "ordered_temporal" => Correlate::Ordered,
        t => bail!("the correlation type '{t}' isn't supported"),
    };
    let rules = list(m.get("rules"));
    ensure!((1..=32).contains(&rules.len()), "a correlation needs between 1 and 32 rules");
    let span = text(m, "timespan");
    let unit = span.chars().last().and_then(|u| Some([('s', 1), ('m', 60), ('h', 3600), ('d', 86_400)].iter().find(|x| x.0 == u)?.1));
    let n = span.get(..span.len().saturating_sub(1)).and_then(|n| n.parse::<i64>().ok());
    let span_us = unit.zip(n).and_then(|(u, n)| n.checked_mul(u * 1_000_000)).filter(|n| *n > 0);
    let span_us = span_us.ok_or_else(|| anyhow!("can't read the timespan '{span}'; it should look like 5m"))?;

    let temporal = matches!(kind, Correlate::Temporal | Correlate::Ordered);
    let (mut at_least, mut field) = (rules.len() as u64, None);
    match m.get("condition").and_then(Value::as_object) {
        None if temporal => {}
        None => bail!("the correlation has no condition"),
        Some(c) => {
            let mut limits = c.iter().filter(|(k, _)| *k != "field");
            let limit = limits.next().ok_or_else(|| anyhow!("the correlation's condition has no limit"))?;
            ensure!(limits.next().is_none(), "correlations with a range of counts aren't supported");
            let n = limit.1.as_u64();
            at_least = match (limit.0.as_str(), n) {
                ("gte", Some(n)) => n.max(1),
                ("gt", Some(n)) => n + 1,
                (op, _) => bail!("correlations only support gte and gt with a whole number, not {op}"),
            };
            let f = list(c.get("field"));
            ensure!(f.len() <= 1, "counting several fields together isn't supported");
            field = f.into_iter().next();
        }
    }
    ensure!(kind != Correlate::ValueCount || field.is_some(), "value_count needs a field to count");
    ensure!(kind != Correlate::Ordered || at_least == rules.len() as u64, "temporal_ordered needs all of its rules");
    ensure!(!temporal || at_least <= rules.len() as u64, "it needs more rules than it has");
    let aliases = m.get("aliases").map(BTreeMap::deserialize).transpose().context("in aliases")?.unwrap_or_default();
    let generate = m.get("generate").and_then(Value::as_bool).unwrap_or(false);
    Ok(Correlation { kind, rules, group_by: list(m.get("group-by")), aliases, span_us, at_least, field, generate })
}

// ---------------------------------------------------------------- binding to a case

/// A condition on this case's columns. No constants inside, only at the top.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Const(bool),
    /// SQL for the text, and LIKE patterns.
    Like(String, Vec<String>),
    Sql(String),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
}

pub struct Bound {
    pub when: Expr,
    /// Fields the rule mentions and the case doesn't have.
    pub missing: BTreeSet<String>,
    /// The map file doesn't say which events the rule is for.
    pub any_source: bool,
}

impl Rules {
    /// What a detection rule means for a case with these columns, or why it can't match there.
    pub fn bind(&self, source: &Source, when: &Node, columns: &[String]) -> std::result::Result<Bound, String> {
        let mut missing = BTreeSet::new();
        let place = match self.map.source(source) {
            Some(n) => self.expr(n, columns, &mut BTreeSet::new()),
            None => Expr::Const(true),
        };
        if place == Expr::Const(false) {
            return Err(format!("this case has no {source} events"));
        }
        match self.expr(when, columns, &mut missing) {
            Expr::Const(false) => {
                let v: Vec<String> = missing.into_iter().collect();
                Err(format!("this case doesn't have the fields it needs ({})", v.join(", ")))
            }
            Expr::Const(true) => Err("without the fields this case lacks, it would match everything".into()),
            when => Ok(Bound { when: and(vec![place, when]), missing, any_source: self.map.source(source).is_none() }),
        }
    }

    fn expr(&self, n: &Node, columns: &[String], missing: &mut BTreeSet<String>) -> Expr {
        match n {
            Node::All(v) => and(v.iter().map(|n| self.expr(n, columns, missing)).collect()),
            Node::Any(v) => or(v.iter().map(|n| self.expr(n, columns, missing)).collect()),
            Node::Not(n) => not(self.expr(n, columns, missing)),
            Node::Test(None, t) => test("_raw", t, &[]),
            Node::Test(Some(f), t) => {
                let cols = self.map.columns(f, columns);
                if cols.is_empty() {
                    missing.insert(f.clone());
                }
                let others = match t {
                    Test::Same(_, other) => {
                        let o = self.map.columns(other, columns);
                        if o.is_empty() {
                            missing.insert(other.clone());
                        }
                        o
                    }
                    _ => vec![],
                };
                or(cols.iter().map(|c| test(c, t, &others)).collect())
            }
        }
    }

    /// SQL for a field's text, for grouping. None if the case doesn't have it.
    pub fn value(&self, field: &str, columns: &[String]) -> Option<String> {
        let v: Vec<String> = self.map.columns(field, columns).into_iter().map(as_text).collect();
        match v.len() {
            0 => None,
            1 => Some(v[0].clone()),
            _ => Some(format!("coalesce({})", v.join(", "))),
        }
    }
}

fn as_text(col: &str) -> String {
    match col {
        "_time" | "_level" | "_offset" => format!("CAST({} AS VARCHAR)", ident(col)),
        c => ident(c),
    }
}

fn test(col: &str, t: &Test, others: &[&str]) -> Expr {
    let c = as_text(col);
    let each = |v: &[String], f: &dyn Fn(&str) -> String| or(v.iter().map(|x| Expr::Sql(f(x))).collect());
    match t {
        Test::Like(p) => Expr::Like(c, p.clone()),
        Test::Cased(p) => each(p, &|p| format!("{c} LIKE {}", literal(p))),
        Test::Regex(p) => each(p, &|p| format!("{c} ~ {}", literal(p))),
        Test::Cidr(p) => each(p, &|p| format!("cidr_match({c}, {})", literal(p))),
        Test::Compare(op, n) => or(n.iter().map(|n| Expr::Sql(format!("TRY_CAST({c} AS DOUBLE) {op} {n}"))).collect()),
        Test::Exists => Expr::Sql(format!("{c} IS NOT NULL")),
        Test::Same(how, _) => {
            let relate = |o: &str| match how {
                Some(f) => format!("{f}(lower({c}), lower({o}))"),
                None => format!("lower({c}) = lower({o})"),
            };
            or(others.iter().filter(|o| **o != col).map(|o| Expr::Sql(relate(&as_text(o)))).collect())
        }
    }
}

pub fn and(v: Vec<Expr>) -> Expr {
    let mut out = vec![];
    for e in v {
        match e {
            Expr::Const(true) => {}
            Expr::Const(false) => return Expr::Const(false),
            Expr::And(v) => out.extend(v),
            e => out.push(e),
        }
    }
    match out.len() {
        0 => Expr::Const(true),
        1 => out.remove(0),
        _ => Expr::And(out),
    }
}

pub fn or(v: Vec<Expr>) -> Expr {
    let mut out: Vec<Expr> = vec![];
    for e in v {
        for e in if let Expr::Or(v) = e { v } else { vec![e] } {
            match e {
                Expr::Const(false) => {}
                Expr::Const(true) => return Expr::Const(true),
                Expr::Like(c, p) => match out.iter_mut().find_map(|o| match o {
                    Expr::Like(d, q) if *d == c => Some(q),
                    _ => None,
                }) {
                    Some(q) => q.extend(p),
                    None => out.push(Expr::Like(c, p)),
                },
                e => out.push(e),
            }
        }
    }
    match out.len() {
        0 => Expr::Const(false),
        1 => out.remove(0),
        _ => Expr::Or(out),
    }
}

pub fn not(e: Expr) -> Expr {
    match e {
        Expr::Const(b) => Expr::Const(!b),
        e => Expr::Not(Box::new(e)),
    }
}

/// Join as a balanced tree: the SQL planner recurses, and a long chain would overflow its stack.
pub fn tree(v: &[String], op: &str) -> String {
    match v {
        [one] => one.clone(),
        v => {
            let (a, b) = v.split_at(v.len() / 2);
            format!("({} {op} {})", tree(a, op), tree(b, op))
        }
    }
}

impl Expr {
    pub fn sql(&self) -> String {
        let all = |v: &[Expr]| v.iter().map(Expr::sql).collect::<Vec<_>>();
        match self {
            Expr::Const(b) => b.to_string(),
            Expr::Like(c, p) => format!("like_any({c}, {})", literal(&serde_json::json!(p).to_string())),
            Expr::Sql(s) => format!("({s})"),
            Expr::And(v) => tree(&all(v), "AND"),
            Expr::Or(v) => tree(&all(v), "OR"),
            Expr::Not(e) => format!("(({}) IS NOT TRUE)", e.sql()),
        }
    }

    /// Something quick to test that holds wherever this does, and how selective it looks.
    /// Boiling each rule down to a few text searches lets one pass look for hundreds of rules.
    fn hint(&self) -> Option<(Expr, usize)> {
        match self {
            Expr::Like(_, p) => Some((self.clone(), p.iter().map(|p| like::strength(p)).min().unwrap_or(0))),
            Expr::Sql(s) => Some((self.clone(), if s.ends_with("IS NOT NULL") { 0 } else { 2 })),
            Expr::And(v) => v.iter().filter_map(Expr::hint).max_by_key(|(_, n)| *n),
            Expr::Or(v) => {
                let v = v.iter().map(Expr::hint).collect::<Option<Vec<_>>>()?;
                let n = v.iter().map(|(_, n)| *n).min()?;
                Some((or(v.into_iter().map(|(e, _)| e).collect()), n))
            }
            Expr::Const(_) | Expr::Not(_) => None,
        }
    }

    pub fn quick(&self) -> Expr {
        self.hint().map_or_else(|| self.clone(), |(e, _)| e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(yaml: &str) -> Rules {
        let mut r = Rules { map: Mapping::load(None).unwrap(), ..Default::default() };
        r.add_text("t.yml", yaml);
        r
    }
    fn bind(detection: &str) -> std::result::Result<Bound, String> {
        let r = rules(&format!("title: t\ndetection:\n{detection}"));
        if let Some(p) = r.problems.first() {
            return Err(p.why.clone());
        }
        let cols: Vec<String> = ["_time", "_app", "_raw", "_level", "a", "b", "NewProcessName", "winlog.event_data.X"].map(String::from).to_vec();
        let Kind::Detection { source, when } = &r.rules[0].kind else { panic!() };
        r.bind(source, when, &cols)
    }
    fn sql(detection: &str) -> String {
        bind(detection).map(|b| b.when.sql()).unwrap_or_else(|e| format!("! {e}"))
    }

    #[test]
    fn selections() {
        for (d, want) in [
            ("  s: {a: x}\n  condition: s", r#"like_any("a", '["x"]')"#),
            ("  s: {a: [x, 5]}\n  condition: s", r#"like_any("a", '["x","5"]')"#),
            ("  s: {a|contains|all: [x, y]}\n  condition: s", r#"(like_any("a", '["%x%"]') AND like_any("a", '["%y%"]'))"#),
            ("  s: {A|endswith: '\\x_*.exe'}\n  condition: s", r#"like_any("a", '["%\\\\x\\_%.exe"]')"#),
            ("  s: {a: [y, no, On, 010, 00050429, 1_0]}\n  condition: s", r#"like_any("a", '["y","no","On","010","00050429","1\\_0"]')"#),
            ("  s: {a: null}\n  condition: s", r#"((("a" IS NOT NULL)) IS NOT TRUE)"#),
            ("  s: {a: ''}\n  condition: s", r#"like_any("a", '[""]')"#),
            ("  s: [k1, k2]\n  condition: s", r#"like_any("_raw", '["%k1%","%k2%"]')"#),
            ("  s: {'|all': [k1, k2]}\n  condition: s", r#"(like_any("_raw", '["%k1%"]') AND like_any("_raw", '["%k2%"]'))"#),
            ("  s: [{a: x}, {b: y}]\n  condition: s", r#"(like_any("a", '["x"]') OR like_any("b", '["y"]'))"#),
            ("  s: {a: x}\n  f: {b: y}\n  condition: s and not f", r#"(like_any("a", '["x"]') AND ((like_any("b", '["y"]')) IS NOT TRUE))"#),
            ("  s: {a: x}\n  f: {gone: y}\n  condition: s and not f", r#"like_any("a", '["x"]')"#),
            ("  s1: {a: x}\n  s2: {a: y}\n  _p: {a: z}\n  condition: 1 of them", r#"like_any("a", '["x","y"]')"#),
            ("  s1: {a: x}\n  s2: {b: y}\n  o: {a: z}\n  condition: all of s*", r#"(like_any("a", '["x"]') AND like_any("b", '["y"]'))"#),
            ("  s: {Image|endswith: x}\n  condition: s", r#"like_any("NewProcessName", '["%x"]')"#),
            ("  s: {X: x}\n  condition: s", r#"like_any("winlog.event_data.X", '["x"]')"#),
            ("  s: {a|cidr: 10.0.0.0/8}\n  condition: s", r#"(cidr_match("a", '10.0.0.0/8'))"#),
            ("  s: {a|gte: 5}\n  condition: s", r#"(TRY_CAST("a" AS DOUBLE) >= 5)"#),
            ("  s: {a|re|i: 'x''y'}\n  condition: s", r#"("a" ~ '(?i)x''y')"#),
            ("  s: {a|cased|contains: X}\n  condition: s", r#"("a" LIKE '%X%')"#),
            ("  s: {a|fieldref: b}\n  condition: s", r#"(lower("a") = lower("b"))"#),
            ("  s: {a|fieldref|endswith: b}\n  condition: s", r#"(ends_with(lower("a"), lower("b")))"#),
            ("  s: {a|neq: x}\n  condition: s", r#"(("a" IS NOT NULL) AND ((like_any("a", '["x"]')) IS NOT TRUE))"#),
            ("  s: ['a\\b']\n  condition: s", r#"like_any("_raw", '["%a\\\\b%","%a\\\\\\\\b%"]')"#),
            ("  a: {a: x}\n  b: {b: y}\n  c: {_app: z}\n  condition: a or b and not (c)", r#"(like_any("a", '["x"]') OR (like_any("b", '["y"]') AND ((like_any("_app", '["z"]')) IS NOT TRUE)))"#),
        ] {
            assert_eq!(sql(d), want, "{d}");
        }
    }

    #[test]
    fn encodings() {
        assert_eq!(["", "f", "fo", "foo", "foobar"].map(|s| base64(s.as_bytes())), ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYmFy"]);
        // wherever the text sits, one of the variants is in the encoding
        for text in ["http://", "cmd", "IEX (", "ab"] {
            for before in 0..4 {
                for after in 0..4 {
                    let all = base64(&[&vec![b'~'; before][..], text.as_bytes(), &vec![b'Q'; after]].concat());
                    assert!(base64_offsets(text.as_bytes()).iter().any(|o| all.contains(o.as_str())), "{text} {before} {after}");
                }
            }
        }
        assert_eq!(patterns("ab", &["wide", "base64offset", "contains"], false).unwrap()[0], "%YQBiA%");
        let d = patterns("x -enc a-b", &["windash", "contains"], false).unwrap();
        assert_eq!(d.len(), 5);
        assert!(d.contains(&"%x /enc a-b%".to_string()));
        // escapes, as the specification describes them
        for (s, like) in [(r"\*", "*"), (r"\\*", r"\\%"), (r"\\\*", r"\\*"), (r"a\b", r"a\\b"), (r"a\\b", r"a\\b"), (r"\\\\", r"\\\\"), ("a?", "a_")] {
            assert_eq!(like_pattern(&wildcards(s)), like, "{s}");
        }
    }

    #[test]
    fn problems_are_explained() {
        for (d, want) in [
            ("  s: {gone: x}\n  condition: s", "doesn't have the fields it needs (gone)"),
            ("  s: {gone: x}\n  condition: not s", "match everything"),
            ("  s: {a: x}\n  condition: t", "'t', which isn't defined"),
            ("  s: {a: x}\n  condition: 1 of t*", "nothing is called that"),
            ("  s: {a: x}\n  condition: s and", "ends unexpectedly"),
            ("  s: {a: x}\n  condition: (s", "missing )"),
            ("  s: {a: x}\n  condition: s s", "unexpected 's'"),
            ("  s: {a: x}\n  condition: s | count() > 5", "old '| count()'"),
            ("  s: {a: x}", "no condition"),
            ("  s: {a|re: '(?=x)'}\n  condition: s", "isn't supported"),
            ("  s: {a|frob: x}\n  condition: s", "'frob' isn't supported"),
            ("  s: {a|expand: '%Admins%'}\n  condition: s", "%Admins%"),
            ("  s: {a: 5e10}\n  condition: s", "quotes around decimal"),
            ("  s: {a|gt: x}\n  condition: s", "isn't a number"),
            ("  s: {a: {b: c}}\n  condition: s", "plain value"),
            ("  s: []\n  condition: s", "empty"),
        ] {
            let e = bind(d).map(|b| b.when.sql()).unwrap_err();
            assert!(e.contains(want), "{d}: {e}");
        }
        assert!(bind(&format!("  s: {{a: x}}\n  condition: {}s", "(".repeat(5000))).is_err());
        let r = rules("a: [\n");
        assert_eq!((r.rules.len(), r.problems.len()), (0, 1));
        let r = rules("hello: world\n---\njust text\n");
        assert_eq!((r.rules.len(), r.problems.len()), (0, 0));
    }

    #[test]
    fn sources() {
        let r = rules("title: t\nlogsource: {product: windows, category: process_creation}\ndetection: {s: {a: x}, condition: s}");
        let Kind::Detection { source, when } = &r.rules[0].kind else { panic!() };
        let cols = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(r.bind(source, when, &cols(&["a"])).is_err_and(|e| e.contains("no windows/process_creation events")));
        // no Channel in this case: fine
        let b = r.bind(source, when, &cols(&["a", "EventID"])).unwrap();
        assert_eq!(b.when.sql(), r#"(like_any("EventID", '["4688","1"]') AND like_any("a", '["x"]'))"#);
        assert!(!b.any_source);
        let b = r.bind(&Source { product: Some("toaster".into()), ..Default::default() }, when, &cols(&["a"])).unwrap();
        assert!(b.any_source);
    }

    #[test]
    fn hints() {
        let e = bind("  s: {a: x, b|contains: longer}\n  f: {a: y}\n  condition: s and not f").unwrap().when;
        assert_eq!(e.quick().sql(), r#"like_any("b", '["%longer%"]')"#);
        let e = bind("  s: {a: x}\n  f: {a: y}\n  condition: s or not f").unwrap().when;
        assert_eq!(e.quick(), e);
    }
}
