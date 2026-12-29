//! Lists of indicators: addresses, networks and domains, each with an optional label.
//!
//! A whole list is looked for in one pass over the case. Loaded lists get a key ("3"), and one
//! indicator of a list another ("3:17"), so queries can name them instead of spelling them out.

use crate::addr::{self, Addr, Target};
use crate::engine::{Engine, Filter, Table, leading_ip, parse_cidr};
use crate::index::{Keys, Need};
use crate::{query, timeparse};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{Context, Result, anyhow, bail};
use datafusion::arrow::array::{Array, AsArray};
use datafusion::arrow::datatypes::{Int64Type, TimestampMicrosecondType};
use futures::StreamExt;
use regex::Regex;
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, OnceLock, RwLock};

#[derive(Debug, Clone, PartialEq)]
pub enum What {
    Addr(Target),
    /// Lower case; subdomains count too.
    Domain(String),
}

#[derive(Debug, Clone)]
pub struct Ioc {
    pub what: What,
    /// Refanged, in its usual spelling.
    pub name: String,
    /// Empty if there is none.
    pub label: String,
    pub file: String,
}

#[derive(Default, Clone)]
pub struct List {
    /// Only ever added to.
    pub iocs: Vec<Ioc>,
    /// Lines that couldn't be used: where and why.
    pub problems: Vec<(String, String)>,
    seen: HashMap<String, usize>,
}

// ---------------------------------------------------------------- reading lists

/// Undo the usual ways of making an address or link harmless.
fn refang(s: &str) -> String {
    static MARK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i) *[\[({] *(dot|\.|://|::|:|/) *[\])}] *").unwrap());
    MARK.replace_all(s, |c: &regex::Captures| if c[1].eq_ignore_ascii_case("dot") { ".".to_string() } else { c[1].to_string() })
        .replace("\\.", ".")
}

/// Usual spelling of an address or network.
fn spell(bits: u128, width: u8, len: u8) -> String {
    let t = Target::net(bits, width, len);
    let ip = match t.lo {
        Addr::V4(x) => Ipv4Addr::from(x).to_string(),
        Addr::V6(x) => Ipv6Addr::from(x).to_string(),
        Addr::Mac(_) => unreachable!("networks aren't MACs"),
    };
    if len == width { ip } else { format!("{ip}/{len}") }
}

fn domain(s: &str) -> Option<String> {
    let s = s.strip_prefix("*.").unwrap_or(s).trim_start_matches('.').trim_end_matches('.').to_lowercase();
    let part = |p: &str| (1..=63).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || (!c.is_ascii() && c.is_alphanumeric()));
    let (rest, last) = s.rsplit_once('.')?;
    let tld = last.starts_with("xn--") || (last.chars().count() >= 2 && last.chars().all(char::is_alphabetic));
    (tld && s.len() <= 253 && part(last) && rest.split('.').all(part)).then_some(s)
}

/// One indicator, already refanged, and its usual spelling.
fn indicator(cell: &str) -> Result<(What, String), &'static str> {
    const NEITHER: &str = "not an IP address, network or domain";
    static SCHEME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://").unwrap());
    let s = cell.trim().trim_matches(['"', '\'', '`', '<', '>', ',', ';']).trim();
    let s = SCHEME.replace(s, "");
    let net = |s: &str| parse_cidr(s).map(|(b, w, l)| (What::Addr(Target::net(b, w, l)), spell(b, w, l)));
    // [2001:db8::1]:443
    if s.starts_with('[') {
        if let Some(ip) = leading_ip(&s) {
            return net(&ip.to_string()).ok_or(NEITHER);
        }
    }
    let s: String = s.chars().filter(|c| !"[](){}".contains(*c)).collect();
    if let Some(n) = net(&s) {
        return Ok(n);
    }
    let (host, path) = s.split_at(s.find(['/', '?', '#']).unwrap_or(s.len()));
    if path.len() > 1 {
        if leading_ip(host).is_some() && path[1..].bytes().all(|c| c.is_ascii_digit()) {
            return Err("not a valid network");
        }
        let known = domain(host.split(':').next().unwrap_or("")).is_some() || leading_ip(host).is_some();
        return Err(if known { "a link to one page; list only its host name or address to look for that" } else { NEITHER });
    }
    let host = match host.rsplit_once(':') {
        Some((h, port)) if port.parse::<u16>().is_ok() => h,
        _ => host,
    };
    if let Some(n) = net(host) {
        return Ok(n);
    }
    let d = domain(host).ok_or(NEITHER)?;
    Ok((What::Domain(d.clone()), d))
}

/// The indicators on a line, and their label.
fn read_line(line: &str) -> Result<(Vec<(What, String)>, String), &'static str> {
    let line = refang(line);
    let cells = |d: char| -> Vec<String> {
        let cells: Vec<String> = match d {
            ' ' => line.split_whitespace().map(String::from).collect(),
            _ if line.contains('"') => {
                let mut r = csv::ReaderBuilder::new().has_headers(false).flexible(true).delimiter(d as u8).from_reader(line.as_bytes());
                r.records().flatten().flat_map(|r| r.iter().map(String::from).collect::<Vec<_>>()).collect()
            }
            _ => line.split(d).map(String::from).collect(),
        };
        cells.into_iter().map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect()
    };
    let tidy = |s: &str| s.trim_matches(|c: char| c.is_whitespace() || "#,;|\"".contains(c)).to_string();
    let mut why = None;
    // the indicator is normally first; failing that, whichever column has one
    for anywhere in [false, true] {
        for d in ['\t', ',', ';', '|', ' '] {
            let cells = cells(d);
            let mut read: Vec<_> = cells.iter().map(|c| indicator(c)).collect();
            if d != '\t' && read.len() > 1 && read.iter().all(Result::is_ok) {
                return Ok((read.into_iter().flatten().collect(), String::new()));
            }
            let at = match read.first() {
                Some(Ok(_)) => Some(0),
                Some(Err(e)) => {
                    if why.is_none() || e.starts_with("a link") {
                        why = Some(*e);
                    }
                    if anywhere && d != ' ' { read.iter().position(Result::is_ok) } else { None }
                }
                None => None,
            };
            let Some(at) = at else { continue };
            // a line about a link stays that, whatever its other columns hold
            if at > 0 && read[..at].iter().any(|r| r.as_ref().is_err_and(|e| e.starts_with("a link"))) {
                continue;
            }
            let label = if d == ' ' {
                line.trim_start().split_once(char::is_whitespace).map_or(String::new(), |(_, l)| tidy(l))
            } else {
                let others: Vec<String> = cells.iter().enumerate().filter(|(i, _)| *i != at).map(|(_, c)| tidy(c)).filter(|c| !c.is_empty()).collect();
                others.join(", ")
            };
            return Ok((vec![read.swap_remove(at)?], label));
        }
    }
    Err(why.unwrap_or("nothing to look for"))
}

impl List {
    pub fn load(paths: &[PathBuf]) -> Result<Self> {
        let mut list = Self::default();
        for p in paths {
            let f = std::fs::File::open(p).with_context(|| format!("opening {}", p.display()))?;
            let mut bytes = Vec::new();
            // notices UTF-16, which PowerShell and Excel like to write
            encoding_rs_io::DecodeReaderBytes::new(f).read_to_end(&mut bytes).with_context(|| format!("reading {}", p.display()))?;
            list.add_text(&p.display().to_string(), &String::from_utf8_lossy(&bytes));
        }
        if !paths.is_empty() && list.iocs.is_empty() {
            let why = list.problems.first().map_or(String::new(), |(at, why)| format!("; {at}: {why}"));
            bail!("no IP addresses, networks or domains in {}{why}", paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
        }
        Ok(list)
    }

    /// Returns how many indicators were new.
    pub fn add_text(&mut self, file: &str, text: &str) -> usize {
        let had = self.iocs.len();
        for (n, line) in text.lines().enumerate() {
            let line = line.replace(['\u{feff}', '\u{200b}'], "");
            if line.trim().is_empty() || line.trim_start().starts_with('#') || line.trim_start().starts_with("//") {
                continue;
            }
            match read_line(&line) {
                Ok((found, label)) => {
                    for (what, name) in found {
                        self.add(what, name, &label, file);
                    }
                }
                Err(why) => {
                    let short: String = line.trim().chars().take(60).collect();
                    self.problems.push((format!("{file}, line {}", n + 1), format!("\"{short}\": {why}")));
                }
            }
        }
        self.iocs.len() - had
    }

    /// The same indicator again only adds its label.
    fn add(&mut self, what: What, name: String, label: &str, file: &str) {
        match self.seen.get(&name) {
            Some(&i) => {
                let have = &mut self.iocs[i].label;
                if !label.is_empty() && !have.split(", ").any(|l| l == label) && have != label {
                    *have = if have.is_empty() { label.into() } else { format!("{have}, {label}") };
                }
            }
            None => {
                self.seen.insert(name.clone(), self.iocs.len());
                self.iocs.push(Ioc { what, name, label: label.into(), file: file.into() });
            }
        }
    }
}

// ---------------------------------------------------------------- finding them

/// Escapes that can sit right before an indicator, as in `url=http%3A%2F%2Fevil.example` or
/// `"\tevil.example"`, where the last character would otherwise look like part of the name.
const ESCAPES: [&str; 13] = ["%2f", "%40", "%3d", "%3a", "%20", "%22", "%27", "%2c", "%09", "%0a", "\\n", "\\r", "\\t"];

/// The text with those turned into spaces, if there are any.
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Option<Vec<u8>> = None;
    let mut from = 0;
    while let Some(i) = memchr::memchr2(b'%', b'\\', &b[from..]).map(|i| i + from) {
        from = i + 1;
        let hit = ESCAPES.iter().find(|e| b.len() >= i + e.len() && b[i..i + e.len()].eq_ignore_ascii_case(e.as_bytes()));
        if let Some(e) = hit {
            out.get_or_insert_with(|| b.to_vec())[i..i + e.len()].fill(b' ');
            from = i + e.len();
        }
    }
    out.and_then(|v| String::from_utf8(v).ok())
}

/// Networks of one size.
struct Size {
    v4: bool,
    shift: u32,
    nets: HashMap<u128, u32, ahash::RandomState>,
}

/// Something that finds any number of indicators in one go.
pub struct Set {
    list: Arc<List>,
    /// Which of the list to look for; in the order of the numbers used below.
    pub members: Vec<usize>,
    sizes: Vec<Size>,
    domains: Option<AhoCorasick>,
    /// For each pattern in `domains`: which member, and whether it's a whole DNS debug log name.
    owner: Vec<(u32, bool)>,
    /// Text that every line with a match has some of, whatever the spelling. Only for lists short
    /// enough that a regex finds it with SIMD.
    quick: Option<Regex>,
    need: OnceLock<Need>,
}

/// Measured: with more patterns than this, looking for them this way first costs more than it saves.
const SHORT: usize = 40;

/// Text found in every way of writing the addresses in `t`, if there is any.
fn hint(t: &Target) -> Option<String> {
    let (v4, lo, hi) = bits(t);
    let same = (lo ^ hi).leading_zeros();
    if v4 {
        // or else "ffff", when written as IPv6
        let parts: Vec<String> = (lo as u32).to_be_bytes().iter().take((same as usize - 96) / 8).map(u8::to_string).collect();
        match parts.len() {
            0 => None,
            4 => Some(parts.join(".")),
            _ => Some(parts.join(".") + "."),
        }
    } else {
        // a zero in front might be written as ::
        let first = lo >> 112;
        (same >= 16 && first != 0).then(|| format!("{first:x}:"))
    }
}

fn host_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || c == '_'
}

/// Is `s[a..z]` a whole domain name, or the end of one?
fn stands_alone(s: &str, a: usize, z: usize) -> bool {
    let mut after = s[z..].chars();
    let ends = match after.next() {
        Some('.') => !after.next().is_some_and(host_char),
        Some(c) => !host_char(c),
        None => true,
    };
    ends && !s[..a].chars().next_back().is_some_and(host_char)
}

impl Set {
    fn new(list: Arc<List>, members: Vec<usize>) -> Result<Self> {
        let mut sizes: Vec<Size> = vec![];
        let (mut names, mut owner) = (vec![], vec![]);
        for (n, i) in members.iter().enumerate() {
            let n = n as u32;
            match &list.iocs[*i].what {
                What::Addr(t) => {
                    let (v4, lo, hi) = bits(t);
                    let shift = 128 - (lo ^ hi).leading_zeros();
                    let at = sizes.iter().position(|s| s.v4 == v4 && s.shift == shift).unwrap_or_else(|| {
                        sizes.push(Size { v4, shift, nets: Default::default() });
                        sizes.len() - 1
                    });
                    sizes[at].nets.insert(lo.checked_shr(shift).unwrap_or(0), n);
                }
                What::Domain(d) => {
                    let mut forms = vec![d.clone()];
                    // logs mostly have the ASCII form of an international name
                    if !d.is_ascii() {
                        if let Ok(url::Host::Domain(a)) = url::Host::parse(d) {
                            forms.push(a);
                        }
                    }
                    for f in forms {
                        // Windows DNS debug logs: (4)evil(7)example(0)
                        let dns: String = f.split('.').map(|p| format!("({}){p}", p.len())).collect();
                        names.extend([f, dns + "(0)"]);
                        owner.extend([(n, false), (n, true)]);
                    }
                }
            }
        }
        let hints: Option<Vec<String>> = members.iter().filter_map(|i| if let What::Addr(t) = &list.iocs[*i].what { Some(hint(t)) } else { None }).collect();
        let hints = hints.map(|h| names.iter().cloned().chain(h).chain(sizes.iter().any(|s| s.v4).then(|| "ffff".into())).collect::<Vec<_>>());
        let quick = hints.filter(|h| (1..=SHORT).contains(&h.len())).map(|h| {
            let any = h.iter().map(|h| if h.contains(char::is_alphabetic) { format!("(?i:{})", regex::escape(h)) } else { regex::escape(h) });
            Regex::new(&any.collect::<Vec<_>>().join("|"))
        });
        let quick = quick.transpose()?;
        let domains = if names.is_empty() {
            None
        } else {
            // a DFA is several times quicker, but takes memory for every byte of every pattern
            let small = names.iter().map(String::len).sum::<usize>() < 60_000;
            Some(AhoCorasick::builder().ascii_case_insensitive(true).kind(small.then_some(AhoCorasickKind::DFA)).build(&names)?)
        };
        Ok(Self { list, members, sizes, domains, owner, quick, need: OnceLock::new() })
    }

    /// Calls `f` for each find, maybe more than once for the same one, until it returns true.
    fn scan(&self, text: &str, unescaped: bool, f: &mut impl FnMut(u32) -> bool) -> bool {
        if let Some(d) = &self.domains {
            for m in d.find_overlapping_iter(text) {
                let (n, whole) = self.owner[m.pattern().as_usize()];
                if (whole || stands_alone(text, m.start(), m.end())) && f(n) {
                    return true;
                }
            }
        }
        if self.sizes.is_empty() {
            return false;
        }
        let mut done = false;
        addr::find(text, |a| {
            let (v4, x) = match a {
                Addr::V4(x) => (true, x as u128),
                Addr::V6(x) => (false, x),
                Addr::Mac(_) => return,
            };
            // the index can only vouch for whole IPv4 addresses after an escape
            for s in self.sizes.iter().filter(|s| s.v4 == v4 && (!unescaped || (v4 && s.shift == 0))) {
                if let Some(n) = s.nets.get(&x.checked_shr(s.shift).unwrap_or(0)) {
                    done = done || f(*n);
                }
            }
        });
        done
    }

    fn each(&self, text: &str, mut f: impl FnMut(u32) -> bool) -> bool {
        if self.quick.as_ref().is_some_and(|q| !q.is_match(text)) {
            return false;
        }
        self.scan(text, false, &mut f) || unescape(text).is_some_and(|t| self.scan(&t, true, &mut f))
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.each(text, |_| true)
    }

    /// Everything found, each once, in list order.
    fn found(&self, text: &str) -> Vec<u32> {
        let mut v = vec![];
        self.each(text, |n| {
            v.push(n);
            false
        });
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Positions in `members`: "3,17".
    pub fn ids(&self, text: &str) -> Option<String> {
        let v: Vec<String> = self.found(text).iter().map(u32::to_string).collect();
        (!v.is_empty()).then(|| v.join(","))
    }

    /// For people: "192.0.2.4 (c2); evil.example".
    pub fn names(&self, text: &str) -> Option<String> {
        let v: Vec<String> = self.found(text).iter().map(|n| self.name(*n as usize)).collect();
        (!v.is_empty()).then(|| v.join("; "))
    }

    fn name(&self, n: usize) -> String {
        let i = &self.list.iocs[self.members[n]];
        if i.label.is_empty() { i.name.clone() } else { format!("{} ({})", i.name, i.label) }
    }

    /// What it's looking for, in a few words.
    pub fn title(&self) -> String {
        match self.members.len() {
            1 => self.name(0),
            n => format!("any of {n} indicators"),
        }
    }

    /// What the index can say about where matches may be.
    pub fn need(&self) -> Need {
        self.need.get_or_init(|| self.work_out_need()).clone()
    }

    fn work_out_need(&self) -> Need {
        let mut keys = Keys::default();
        let mut nets = vec![];
        for i in &self.members {
            let texts = match &self.list.iocs[*i].what {
                What::Addr(t) if t.lo != t.hi => {
                    nets.push(*t);
                    continue;
                }
                What::Addr(t) => {
                    keys.address(t.lo);
                    if !matches!(t.lo, Addr::V4(_)) {
                        continue;
                    }
                    vec![self.list.iocs[*i].name.clone()]
                }
                What::Domain(d) => match url::Host::parse(d) {
                    Ok(url::Host::Domain(a)) if a != *d => vec![d.clone(), a],
                    _ => vec![d.clone()],
                },
            };
            let numbers = matches!(self.list.iocs[*i].what, What::Addr(_));
            for t in texts {
                for e in [""].iter().chain(&ESCAPES) {
                    // % and \ separate words, so only the rest of the escape sticks to the name
                    if !keys.text(&format!("{}{t}", e.get(1..).unwrap_or("")), numbers) {
                        return Need::Anything;
                    }
                }
            }
        }
        Need::any([Need::keys(keys), Need::nets(nets)])
    }
}

fn bits(t: &Target) -> (bool, u128, u128) {
    match (t.lo, t.hi) {
        (Addr::V4(a), Addr::V4(b)) => (true, a as u128, b as u128),
        (Addr::V6(a), Addr::V6(b)) => (false, a, b),
        _ => unreachable!("lists hold only IP addresses"),
    }
}

// ---------------------------------------------------------------- keys

type Known = RwLock<HashMap<String, Arc<Set>, ahash::RandomState>>;
static KNOWN: LazyLock<Known> = LazyLock::new(Default::default);

/// Make a list usable in queries, and return its key.
pub fn register(list: Arc<List>) -> Result<String> {
    let members = (0..list.iocs.len()).collect();
    let set = Arc::new(Set::new(list, members)?);
    let mut known = KNOWN.write().unwrap();
    let key = (1..).map(|n: usize| n.to_string()).find(|k| !known.contains_key(k)).expect("endless");
    known.insert(key.clone(), set);
    Ok(key)
}

/// The key for one indicator.
pub fn one(key: &str, index: usize) -> String {
    format!("{key}:{index}")
}

pub fn get(key: &str) -> Result<Arc<Set>> {
    if let Some(s) = KNOWN.read().unwrap().get(key) {
        return Ok(s.clone());
    }
    let gone = || anyhow!("that list of indicators isn't loaded any more");
    let (list, i) = key.split_once(':').ok_or_else(gone)?;
    let whole = KNOWN.read().unwrap().get(list).cloned().ok_or_else(gone)?;
    let i: usize = i.parse().ok().filter(|i| *i < whole.list.iocs.len()).ok_or_else(gone)?;
    let set = Arc::new(Set::new(whole.list.clone(), vec![i])?);
    KNOWN.write().unwrap().insert(one(list, i), set.clone());
    Ok(set)
}

// ---------------------------------------------------------------- running

#[derive(Serialize, Clone)]
pub struct Hit {
    /// For `Filter::ioc`.
    pub key: String,
    pub name: String,
    pub label: String,
    pub count: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    pub file: String,
}

#[derive(Serialize)]
pub struct Report {
    /// Key of the whole list.
    pub key: String,
    /// In list order.
    pub hits: Vec<Hit>,
    /// Indicators that no event has.
    pub unseen: Vec<Hit>,
    /// Events with at least one of them.
    pub events: u64,
}

/// How often, and when, each indicator of a registered list occurs.
pub async fn run(e: &Engine, key: &str, filter: &Filter) -> Result<Report> {
    e.refresh()?;
    let set = get(key)?;
    let f = Filter { ioc: Some(key.to_string()), ..filter.clone() };
    let sql = format!(
        "SELECT ioc_ids(\"_raw\", {}), count(*), min(\"_time\"), max(\"_time\") FROM events WHERE {} GROUP BY 1",
        query::literal(key),
        e.condition(&f)?
    );
    let mut tally = vec![(0u64, None::<i64>, None::<i64>); set.members.len()];
    let mut events = 0;
    let (_, mut s) = e.open_stream(&sql).await?;
    while let Some(b) = s.next().await {
        let b = b?;
        let (ids, counts) = (b.column(0).as_string_view(), b.column(1).as_primitive::<Int64Type>());
        let time = |c: usize, row: usize| {
            let t = b.column(c).as_primitive::<TimestampMicrosecondType>();
            t.is_valid(row).then(|| t.value(row))
        };
        for row in 0..b.num_rows() {
            let n = counts.value(row) as u64;
            events += n;
            for id in ids.value(row).split(',').filter_map(|i| i.parse::<usize>().ok()) {
                let t = &mut tally[id];
                t.0 += n;
                t.1 = [t.1, time(2, row)].into_iter().flatten().min();
                t.2 = [t.2, time(3, row)].into_iter().flatten().max();
            }
        }
    }
    let all = tally.into_iter().enumerate().map(|(n, (count, first, last))| {
        let i = &set.list.iocs[set.members[n]];
        Hit {
            key: one(key, n),
            name: i.name.clone(),
            label: i.label.clone(),
            count,
            first: first.map(timeparse::display),
            last: last.map(timeparse::display),
            file: i.file.clone(),
        }
    });
    let (hits, unseen) = all.partition(|h| h.count > 0);
    Ok(Report { key: key.into(), hits, unseen, events })
}

impl Report {
    pub fn table(&self, unseen: bool) -> Table {
        let columns = ["indicator", "label", "events", "first_seen", "last_seen", "list"].map(String::from).to_vec();
        let rows = self.hits.iter().chain(self.unseen.iter().filter(|_| unseen));
        let rows = rows.map(|h| vec![json!(h.name), json!(h.label), json!(h.count), json!(h.first), json!(h.last), json!(h.file)]).collect();
        Table { columns, rows, truncated: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(text: &str) -> List {
        let mut l = List::default();
        l.add_text("t", text);
        l
    }

    #[test]
    fn reads_lines() {
        for (line, want) in [
            ("1.2.3[.]4\tc2", "1.2.3.4=c2"),
            ("cybercrime[.]net\tloader, stage 2", "cybercrime.net=loader, stage 2"),
            ("1.2.3.4", "1.2.3.4="),
            ("evil.com", "evil.com="),
            ("1(.)2{.}3[dot]4 ; c2", "1.2.3.4=c2"),
            ("1.2.3[.4", "1.2.3.4="),
            ("1\\.2\\.3\\.4", "1.2.3.4="),
            ("evil [DOT] com\tx y", "evil.com=x y"),
            ("hxxps[:]//www[.]Evil[.]com/", "www.evil.com="),
            ("hxxp://evil[.]com:8080\tc2", "evil.com=c2"),
            ("http[://]1.2.3.4", "1.2.3.4="),
            ("1.2.3.4:443 c2 server # note", "1.2.3.4=c2 server # note"),
            ("1.2.3.4 # c2", "1.2.3.4=c2"),
            ("*.evil.com.", "evil.com="),
            ("10.1.2.3/8\tlan", "10.0.0.0/8=lan"),
            ("10.1.2[.]3/32", "10.1.2.3="),
            ("2001[:]0DB8[:]0:0:0:0:0:1", "2001:db8::1="),
            ("2001:db8[::]1\tc2", "2001:db8::1=c2"),
            ("[2001:db8::1]:443", "2001:db8::1="),
            ("[2001[:]db8::1]", "2001:db8::1="),
            ("2001:db8::/32", "2001:db8::/32="),
            ("::ffff:1.2.3.4", "1.2.3.4="),
            ("\"1.2.3.4\",\"c2, main\"", "1.2.3.4=c2, main"),
            ("ipv4,1.2.3[.]4,c2", "1.2.3.4=ipv4, c2"),
            ("1.2.3.4, 5.6.7.8", "1.2.3.4= 5.6.7.8="),
            ("1.2.3.4\tasp.net", "1.2.3.4=asp.net"),
            ("evil.com loader,foo.com", "evil.com=loader,foo.com"),
            ("\u{feff}xn--bcher-kva.example", "xn--bcher-kva.example="),
            ("B\u{dc}CHER.example\tc2", "b\u{fc}cher.example=c2"),
            ("_dmarc.a-b.co.uk", "_dmarc.a-b.co.uk="),
            ("# comment", ""), ("  ", ""), ("// x", ""),
        ] {
            let l = list(line);
            assert!(l.problems.is_empty(), "{line}: {:?}", l.problems);
            let got: Vec<String> = l.iocs.iter().map(|i| format!("{}={}", i.name, i.label)).collect();
            assert_eq!(got.join(" "), want, "{line}");
        }
        for (line, why) in [
            ("hxxp://evil[.]com/a.php\tc2", "a link"),
            ("hxxp://evil.com/a,other.com", "a link"),
            ("d41d8cd98f00b204e9800998ecf8427e", "not an"),
            ("bob@evil.com", "not an"),
            ("1.2.3", "not an"), ("1.2.3.400", "not an"), ("10.0.0.0/33", "not a valid"), ("1.2.3.4/a", "a link"),
            ("indicator\tlabel", "not an"), ("com", "not an"), ("a..b.com", "not an"),
        ] {
            let l = list(line);
            assert!(l.iocs.is_empty() && l.problems.len() == 1 && l.problems[0].1.contains(why), "{line}: {:?} {:?}", l.iocs, l.problems);
        }
        let l = list("1.2.3.4\tc2\nevil.com\n1.2.3[.]4\tloader\n1.2.3.4\tc2\nEVIL.com\tx");
        let got: Vec<_> = l.iocs.iter().map(|i| (i.name.as_str(), i.label.as_str())).collect();
        assert_eq!(got, [("1.2.3.4", "c2, loader"), ("evil.com", "x")]);
    }

    #[test]
    fn finds() {
        let l = "1.2.3.4\n10.5.0.0/16\n2001:db8::1\n2001:db8:7::/48\nevil.com\nwww.evil.com\nb\u{fc}cher.example\nt.co\n4.3.2.1.in-addr.arpa\n0.0.0.0/1";
        let mut l = list(l);
        l.iocs.pop();
        let set = Set::new(Arc::new(l.clone()), (0..l.iocs.len()).collect()).unwrap();
        for (text, want) in [
            ("src=1.2.3.4:443", "0"), ("1.2.3.45 11.2.3.4 1.2.3.4.5", ""), ("::ffff:1.2.3.4", "0"),
            ("to 10.5.9.9 and 10.6.1.1", "1"), ("[2001:0DB8::0:1]:80 2001:db8:7:1::9", "2,3"),
            ("evil.com", "4"), ("query EVIL.COM.", "4"), ("a.evil.com:443", "4"), ("https://www.evil.com/x", "4,5"),
            ("bob@evil.com", "4"), ("\"evil.com\"", "4"), ("at evil.com. Next", "4"),
            ("notevil.com not-evil.com evil.com.au evil.community evil.com-x _evil.com xevil.com \u{e9}evil.com evil.com\u{e9}", ""),
            ("notevil.com then evil.com", "4"),
            ("(3)www(4)evil(3)com(0)", "4,5"), ("(7)notevil(3)com(0) (4)evil(3)com(2)au(0)", ""),
            ("u=http%3A%2F%2Fevil.com%2Fa", "4"), ("u=http%3a%2f%2f1.2.3.4%2f", "0"), ("q=%201.2.3.4", "0"), ("x\\tevil.com\\n1.2.3.4", "0,4"),
            ("http%3A%2F%2F10.5.1.1", ""), // only whole IPv4 addresses after an escape
            ("B\u{fc}cher.example XN--BCHER-KVA.example", "6"), ("t.co", "7"), ("x4.3.2.1.in-addr.arpa 9.4.3.2.1.in-addr.arpa", "8"),
            ("", ""), ("%", ""), ("%2", ""), ("\\", ""), ("\u{e9}%2f\u{e9}", ""),
        ] {
            assert_eq!(set.ids(text).unwrap_or_default(), want, "{text}");
            assert_eq!(set.is_match(text), !want.is_empty(), "{text}");
        }
        // the quick look first must not rule out any spelling
        for (t, texts) in [
            ("10.1.2.3", ["10.1.2.3", "::ffff:10.1.2.3", "::FFFF:0a01:0203", "0:0:0:0:0:ffff:a01:203"]),
            ("10.1.0.0/17", ["10.1.2.3", "x 10.1.127.1:4", "::FFFF:0a01:0203", "0:0:0:0:0:ffff:a01:203"]),
            ("2001:db8::1", ["2001:db8::1", "2001:0DB8:0:0:0:0:0:1", "2001:db8::0.0.0.1", "[2001:db8:0::1]:5"]),
            ("fe80::/10", ["fe80::1", "FE80:0::1%eth0", "febf::1", "fe80:0:0:0:1:2:3:4"]),
            ("::1", ["::1", "0:0:0:0:0:0:0:1", "0::1", "[::1]:80"]),
            ("db8::/16", ["db8::1", "0db8::1", "DB8:1::", "0DB8:0:0:0:0:0:0:1"]),
        ] {
            let set = Set::new(Arc::new(list(t)), vec![0]).unwrap();
            for text in texts {
                assert!(set.is_match(text), "{t} in {text}");
            }
        }
        let all = Set::new(Arc::new(list("0.0.0.0/0\n::/0")), vec![0, 1]).unwrap();
        assert_eq!(all.ids("1.1.1.1 fe80::1").unwrap(), "0,1");
    }
}
