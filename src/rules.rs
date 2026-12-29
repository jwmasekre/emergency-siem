//! User-supplied parsing rules (TOML or YAML) for formats the built-in parser doesn't know.

use crate::parse::{self, Event, Fields};
use crate::timeparse::{self, TimeCtx};
use anyhow::{Context, Result, bail, ensure};
use chrono_tz::Tz;
use regex::Regex;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

pub const EXAMPLE: &str = include_str!("../rules.example.toml");

#[derive(Default, Debug)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, alias = "rules")]
    rule: Vec<Def>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Def {
    name: String,
    /// Only consider files whose name matches (`*` wildcard).
    files: Option<String>,
    /// Cheap literal check before anything expensive runs.
    contains: Option<String>,
    /// Match against the text after the syslog header (default) or the entire line.
    #[serde(default)]
    scope: Scope,

    regex: Option<String>,
    delimiter: Option<String>,
    columns: Option<Vec<String>>,
    #[serde(default)]
    json: bool,
    #[serde(default)]
    kv: bool,
    /// Additionally run key=value extraction over this field.
    kv_from: Option<String>,

    #[serde(default = "auto")]
    time_format: String,
    timezone: Option<String>,
    #[serde(default)]
    rename: BTreeMap<String, String>,
    #[serde(default)]
    set: BTreeMap<String, String>,
}

fn auto() -> String {
    "auto".into()
}

#[derive(Deserialize, Default, Debug, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Scope {
    #[default]
    Message,
    Line,
}

#[derive(Debug)]
enum Matcher {
    Regex(Regex),
    Delimited(u8, Vec<String>),
    Json,
    Kv,
}

#[derive(Debug)]
struct Rule {
    def: Def,
    matcher: Matcher,
    tz: Option<Tz>,
}

impl RuleSet {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading rules file {}", path.display()))?;
        let yaml = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
        let rules = if yaml { Self::parse_yaml(&text) } else { Self::parse(&text) };
        rules.with_context(|| format!("in rules file {}", path.display()))
    }

    pub fn parse_yaml(text: &str) -> Result<Self> {
        let file: File = serde_saphyr::from_str_with_options(text, crate::sigma::yaml_options()).map_err(|e| {
            let sigma = text.lines().any(|l| l.starts_with("detection:") || l.starts_with("logsource:"));
            let hint = if sigma { "this looks like a Sigma rule: those are for `detect`, after ingesting. " } else { "" };
            anyhow::anyhow!("{hint}{}", crate::sigma::yaml_error(e))
        })?;
        Self::new(file)
    }

    pub fn parse(text: &str) -> Result<Self> {
        Self::new(toml::from_str(text)?)
    }

    fn new(file: File) -> Result<Self> {
        ensure!(!file.rule.is_empty(), "there are no rules in it");
        let rules = file.rule.into_iter().map(Rule::compile).collect::<Result<Vec<_>>>()?;
        for (i, r) in rules.iter().enumerate() {
            if rules[..i].iter().any(|o| o.def.name == r.def.name) {
                bail!("two rules are named '{}'", r.def.name);
            }
        }
        Ok(Self { rules })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// First matching rule wins. Returns false (leaving `ev` untouched) if none match.
    pub fn apply<'a>(&'a self, line: &'a str, body: &'a str, file: &str, ev: &mut Event<'a>, ctx: &TimeCtx) -> bool {
        self.rules.iter().any(|r| r.apply(line, body, file, ev, ctx))
    }
}

impl Rule {
    fn compile(def: Def) -> Result<Self> {
        let name = def.name.clone();
        let kinds = [def.regex.is_some(), def.delimiter.is_some(), def.json, def.kv].iter().filter(|x| **x).count();
        if kinds != 1 {
            bail!("rule '{name}' needs exactly one of: regex, delimiter, json = true, kv = true");
        }
        if def.columns.is_some() != def.delimiter.is_some() {
            bail!("rule '{name}': delimiter and columns go together");
        }
        let matcher = if let Some(r) = &def.regex {
            let re = Regex::new(r).with_context(|| format!("rule '{name}' has an invalid regex"))?;
            if re.capture_names().flatten().next().is_none() {
                bail!("rule '{name}': regex has no named groups; use (?<field>...) to name what you want to keep");
            }
            Matcher::Regex(re)
        } else if let Some(d) = &def.delimiter {
            let [d] = d.as_bytes() else { bail!("rule '{name}': delimiter must be a single ASCII character") };
            Matcher::Delimited(*d, def.columns.clone().unwrap_or_default())
        } else if def.json {
            Matcher::Json
        } else {
            Matcher::Kv
        };
        let tz = match &def.timezone {
            Some(z) => Some(z.parse().map_err(|_| anyhow::anyhow!("rule '{name}': unknown timezone '{z}'"))?),
            None => None,
        };
        Ok(Self { def, matcher, tz })
    }

    fn apply<'a>(&'a self, line: &'a str, body: &'a str, file: &str, ev: &mut Event<'a>, ctx: &TimeCtx) -> bool {
        if self.def.files.as_ref().is_some_and(|p| !wildcard(p, file)) {
            return false;
        }
        let text = if self.def.scope == Scope::Line { line } else { body };
        if self.def.contains.as_ref().is_some_and(|c| !text.contains(c.as_str())) {
            return false;
        }

        let mut fields: Fields<'a> = Vec::new();
        match &self.matcher {
            Matcher::Regex(re) => {
                let Some(caps) = re.captures(text) else { return false };
                for name in re.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        fields.push((name.into(), m.as_str().into()));
                    }
                }
            }
            Matcher::Delimited(d, columns) => {
                let values = split_delimited(text, *d);
                // fewer than two values means the delimiter isn't there: not this format
                if values.len() < 2.min(columns.len()) {
                    return false;
                }
                let extra = values.len() > columns.len();
                for (i, v) in values.into_iter().enumerate() {
                    match columns.get(i) {
                        // "" or "-" skips a column
                        Some(c) if c.is_empty() || c == "-" => {}
                        Some(c) => fields.push((c.as_str().into(), v)),
                        None => fields.push((format!("column_{}", i + 1).into(), v)),
                    }
                }
                if extra {
                    fields.push(("_extra_columns".into(), "true".into()));
                }
            }
            Matcher::Json => {
                if !parse::json_fields(text.trim_start(), &mut fields) {
                    return false;
                }
            }
            Matcher::Kv => {
                if parse::key_values(text, &mut fields) == 0 {
                    return false;
                }
            }
        }
        if let Some(from) = &self.def.kv_from {
            if let Some(v) = fields.iter().find(|(k, _)| k == from).map(|(_, v)| v.clone()) {
                let mut nested: Fields = Vec::new();
                parse::key_values(&v, &mut nested);
                fields.extend(nested.into_iter().map(|(k, v)| (k.into_owned().into(), v.into_owned().into())));
            }
        }

        let ctx = TimeCtx { tz: self.tz.unwrap_or(ctx.tz), ..*ctx };
        ev.rule = self.def.name.as_str().into();
        let set = self.def.set.iter().map(|(k, v)| (Cow::from(k.as_str()), Cow::from(v.as_str())));
        for (key, value) in fields.into_iter().chain(set) {
            let key = match self.def.rename.get(key.as_ref()) {
                Some(new) => Cow::from(new.as_str()),
                None => key,
            };
            match key.as_ref() {
                "_time" => match timeparse::with_format(&value, &self.def.time_format, &ctx) {
                    Some(t) => ev.time = Some(t),
                    // keep what we couldn't read, so a wrong time_format is visible
                    None => ev.fields.push(("_time_unparsed".into(), value)),
                },
                "_host" => ev.host = Some(value),
                "_app" => ev.app = Some(value),
                "_pid" => ev.pid = Some(value),
                "_msg" => ev.msg = value,
                "_severity" => match parse::severity_level(&value) {
                    Some(l) => ev.level = Some(l),
                    None => ev.fields.push(("severity".into(), value)),
                },
                _ => ev.fields.push((key, value)),
            }
        }
        true
    }
}

/// CSV-style splitting: a value may be wrapped in double quotes, with `""` as a literal quote.
fn split_delimited(s: &str, d: u8) -> Vec<Cow<'_, str>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        if b.get(i) == Some(&b'"') {
            let mut end = i + 1;
            let mut doubled = false;
            while end < b.len() {
                if b[end] == b'"' {
                    if b.get(end + 1) != Some(&b'"') {
                        break;
                    }
                    doubled = true;
                    end += 1;
                }
                end += 1;
            }
            let end = end.min(b.len());
            let v = &s[i + 1..end];
            out.push(if doubled { v.replace("\"\"", "\"").into() } else { v.into() });
            match memchr::memchr(d, &b[end..]) {
                Some(n) => i = end + n + 1,
                None => return out,
            }
        } else {
            match memchr::memchr(d, &b[i..]) {
                Some(n) => {
                    out.push(s[i..i + n].into());
                    i += n + 1;
                }
                None => {
                    out.push(s[i..].into());
                    return out;
                }
            }
        }
    }
}

/// `*` wildcard, ASCII case-insensitive (Windows file names).
fn wildcard(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.to_ascii_lowercase(), text.to_ascii_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    let [first, .., last] = parts.as_slice() else { return p == t };
    let Some(mut rest) = t.strip_prefix(first) else { return false };
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rules: &str, line: &str, file: &str) -> Event<'static> {
        let rules: &'static RuleSet = Box::leak(Box::new(RuleSet::parse(rules).unwrap()));
        let line: &'static str = Box::leak(line.to_string().into_boxed_str());
        parse::parse_line(line, file, rules, &TimeCtx::new(Tz::UTC, None, "2026-07-10T00:00:00Z".parse().unwrap()))
    }
    fn time(e: &Event) -> String {
        e.time.map(timeparse::display).unwrap_or_default()
    }

    #[test]
    fn regex_rule_with_time_and_rename() {
        let r = r#"
[[rule]]
name = "acme"
regex = '^\[(?<_time>[^\]]+)\] (?<_severity>\w+) (?<who>\S+)@(?<ip>\S+) (?<_msg>.*)$'
time_format = "%d.%m.%Y %H:%M:%S"
timezone = "America/Chicago"
rename = { ip = "src" }
set = { vendor = "acme" }
"#;
        let e = run(r, "[04.07.2026 10:00:00] ERROR bob@10.1.1.1 login failed", "x");
        assert_eq!(e.rule, "acme");
        assert_eq!(time(&e), "2026-07-04 15:00:00");
        assert_eq!(e.level, Some(3));
        assert_eq!(e.field("src_ip"), Some("10.1.1.1"));
        assert_eq!(e.field("vendor"), Some("acme"));
        assert_eq!(e.msg, "login failed");
        // non-matching lines fall through to the built-in parser
        assert_eq!(run(r, "a=1 b=2", "x").rule, "kv");
    }

    #[test]
    fn delimited_rule_runs_after_the_syslog_header() {
        let r = r#"
[[rule]]
name = "pan"
contains = ",TRAFFIC,"
delimiter = ","
columns = ["-", "_time", "serial", "type", "note"]
"#;
        let e = run(r, "<14>Jul  4 12:00:00 pa-fw 1,2026/07/04 11:59:58,00123,TRAFFIC,\"a, \"\"b\"\"\"", "x");
        assert_eq!(e.host.as_deref(), Some("pa-fw"));
        assert_eq!(time(&e), "2026-07-04 11:59:58");
        assert_eq!(e.field("note"), Some("a, \"b\""));
    }

    #[test]
    fn yaml_rules_mean_the_same() {
        let r = RuleSet::parse_yaml("rules:\n  - name: acme\n    scope: line\n    delimiter: '|'\n    columns: [_time, who, _msg]\n    time_format: '%d.%m.%Y %H:%M:%S'\n    set: {vendor: acme}\n").unwrap();
        let ctx = TimeCtx::new(Tz::UTC, None, "2026-07-10T00:00:00Z".parse().unwrap());
        let e = parse::parse_line("04.07.2026 10:00:00|bob|hi", "x", &r, &ctx);
        assert_eq!((time(&e).as_str(), e.field("who"), e.field("vendor"), e.msg.as_ref()), ("2026-07-04 10:00:00", Some("bob"), Some("acme"), "hi"));
        let e = RuleSet::parse_yaml("title: x\ndetection:\n  a: b\n").unwrap_err().to_string();
        assert!(e.contains("looks like a Sigma rule"), "{e}");
        assert!(RuleSet::parse_yaml("rule: []").is_err());
    }

    #[test]
    fn file_filter_and_nested_kv() {
        let r = "[[rule]]\nname='n'\nfiles='vpn-*.log'\nregex='^X (?<rest>.*)'\nkv_from='rest'\n";
        assert_eq!(run(r, "X a=1", "VPN-3.log").field("a"), Some("1"));
        assert_eq!(run(r, "X a=1", "other.log").rule, "raw");
    }

    #[test]
    fn bad_rules_explain_themselves() {
        for (toml, want) in [
            ("[[rule]]\nname='a'", "exactly one of"),
            ("[[rule]]\nname='a'\nregex='('", "invalid regex"),
            ("[[rule]]\nname='a'\nregex='x'", "named groups"),
            ("[[rule]]\nname='a'\nregx='x'", "unknown field"),
            ("[[rule]]\nname='a'\nkv=true\ntimezone='Mars'", "unknown timezone"),
        ] {
            let e = format!("{:#}", RuleSet::parse(toml).unwrap_err());
            assert!(e.contains(want), "{e}");
        }
        assert!(RuleSet::parse(EXAMPLE).unwrap().len() >= 3);
    }
}
