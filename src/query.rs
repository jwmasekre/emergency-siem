//! The search language shared by every interface, compiled to a SQL condition.
//!
//!   action=deny dst_port=(22,3389) -src=10.0.0.0/8 "login failed" (usr=bob* OR usr=alice)

use crate::addr::{Addr, Target};
use crate::case::BUILTIN;
use crate::timeparse;
use anyhow::{Result, anyhow, bail};
use std::net::IpAddr;

pub const HELP: &str = r#"SEARCH LANGUAGE
  word  "a phrase"        text anywhere in the raw line (case-insensitive)
  field=value             exact match (case-sensitive); quote values with spaces
  field=val*              * is a wildcard, unless the value is quoted
  field=(a,b,c)           any of these
  field=10.0.0.0/8        IP in network; also matches ip:port values
  field=2001:db8::1       IPv6 and MAC addresses match in any spelling
  field=@private          RFC 1918, loopback and link-local addresses
  field=*                 field is present
  field!=...              negates any of the above; also keeps events without the field
  field>5  >=  <  <=      numeric comparison (text if the value isn't a number)
  has word  field has word      whole words, any case: fastest with an index (see `index`)
                          has fail doesn't match "failed"; lists work: has (a,b)
  10.1.2.3  10.1.0.0/16  2001:db8::1  00:11:22:33:44:55
                          that address or network anywhere, however it's written
                          (quote it to search for exactly that text instead)
  field~regex  field!~regex     regular expression; (?i) ignores case
  A B    A OR B    NOT A    -A    ( ... )     AND is implied and binds tighter than OR

STANDARD FIELDS (extracted fields use their own names)
  _time _host _app _pid _facility _severity _level(0=emerg..7=debug) _msg _raw
  _rule(which parser) _file _offset(byte position in _file)

EXAMPLES
  action=deny dst_port=(22,3389) src_ip!=@private
  _level<=3 -_app=cron "authentication failure"
  has mimikatz OR msg has ("access denied",lockout)
  usr=* (msg~"(?i)vpn|ssl" OR rcvd>10000000)
"#;

const PRIVATE: [&str; 7] =
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10"];

pub fn ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

pub fn literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

pub fn timestamp(us: i64) -> String {
    format!("arrow_cast({us}, 'Timestamp(Microsecond, None)')")
}

/// Find a column by exact name, then `_name`, then ignoring case.
pub fn resolve<'a>(name: &str, columns: &'a [String]) -> Result<&'a str> {
    if let Some(c) = columns.iter().find(|c| *c == name).or_else(|| columns.iter().find(|c| c.strip_prefix('_') == Some(name))) {
        return Ok(c);
    }
    let ci: Vec<&String> = columns.iter().filter(|c| c.eq_ignore_ascii_case(name)).collect();
    if let [one] = ci.as_slice() {
        return Ok(one);
    }
    let lower = name.to_ascii_lowercase();
    let near: Vec<&str> = columns
        .iter()
        .filter(|c| {
            let c = c.to_ascii_lowercase();
            let shared = c.bytes().zip(lower.bytes()).take_while(|(a, b)| a == b).count();
            c.contains(&lower) || (c.len() > 2 && lower.contains(c.as_str())) || shared >= 3
        })
        .take(6)
        .map(String::as_str)
        .collect();
    let hint = if near.is_empty() { String::new() } else { format!("; similar: {}", near.join(", ")) };
    bail!("no field named '{name}'{hint}. To search for it as text, put it in quotes")
}

#[derive(Debug, PartialEq, Clone)]
enum Tok {
    Open,
    Close,
    Or,
    And,
    Not,
    Text(String),
    Term { field: String, op: &'static str, value: Value },
}

#[derive(Debug, PartialEq, Clone)]
enum Value {
    Bare(String),
    Quoted(String),
    List(Vec<Value>),
}

const OPS: [&str; 9] = ["!=", "!~", ">=", "<=", "==", "=", ">", "<", "~"];

struct Lexer<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Lexer<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn quoted(&mut self) -> Result<String> {
        let mut out = String::new();
        let mut chars = self.rest().char_indices().skip(1);
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    self.i += i + 1;
                    return Ok(out);
                }
                // only \" is special, so regexes and Windows paths can be typed as they are
                '\\' if self.rest()[i + 1..].starts_with('"') => {
                    out.push('"');
                    chars.next();
                }
                c => out.push(c),
            }
        }
        bail!("missing closing quote")
    }

    fn until(&mut self, stop: impl Fn(char) -> bool) -> &'a str {
        let r = self.rest();
        let end = r.find(stop).unwrap_or(r.len());
        self.i += end;
        &r[..end]
    }

    /// Bare text up to whitespace or an unbalanced `)`, so regexes with groups work unquoted.
    fn bare(&mut self) -> &'a str {
        let r = self.rest();
        let mut depth = 0;
        let mut end = r.len();
        for (i, c) in r.char_indices() {
            match c {
                c if c.is_whitespace() => {
                    end = i;
                    break;
                }
                '(' => depth += 1,
                ')' if depth == 0 => {
                    end = i;
                    break;
                }
                ')' => depth -= 1,
                _ => {}
            }
        }
        self.i += end;
        &r[..end]
    }

    fn value(&mut self, op: &str) -> Result<Value> {
        if self.rest().starts_with('"') {
            return Ok(Value::Quoted(self.quoted()?));
        }
        if self.rest().starts_with('(') && matches!(op, "=" | "==" | "!=" | "has") {
            self.i += 1;
            let mut items = Vec::new();
            loop {
                self.until(|c| !c.is_whitespace() && c != ',');
                if self.rest().is_empty() {
                    bail!("missing ) after list");
                }
                if self.rest().starts_with(')') {
                    self.i += 1;
                    break;
                }
                items.push(if self.rest().starts_with('"') {
                    Value::Quoted(self.quoted()?)
                } else {
                    Value::Bare(self.until(|c| c == ',' || c == ')' || c.is_whitespace()).to_string())
                });
            }
            if items.is_empty() {
                bail!("empty list");
            }
            return Ok(Value::List(items));
        }
        let v = self.bare();
        if v.is_empty() {
            bail!("missing value after {op} (use \"\" for an empty value)");
        }
        Ok(Value::Bare(v.to_string()))
    }

    fn tokens(mut self) -> Result<Vec<Tok>> {
        let mut out = Vec::new();
        // a bare word just read: it's a field name if `has` comes next
        let mut word: Option<&str> = None;
        loop {
            let before = word.take();
            self.until(|c| !c.is_whitespace());
            let r = self.rest();
            let Some(c) = r.chars().next() else { return Ok(out) };
            match c {
                '(' => out.push(Tok::Open),
                ')' => out.push(Tok::Close),
                '-' | '!' if r[1..].starts_with(|c: char| !c.is_whitespace()) => out.push(Tok::Not),
                '"' => {
                    let t = self.quoted()?;
                    out.push(Tok::Text(t));
                    continue;
                }
                _ => {
                    let end = r.find(|c: char| !(c.is_alphanumeric() || "_.@-".contains(c))).unwrap_or(r.len());
                    if let (true, Some(op)) = (end > 0, OPS.iter().find(|o| r[end..].starts_with(**o))) {
                        self.i += end + op.len();
                        let value = self.value(op)?;
                        out.push(Tok::Term { field: r[..end].to_string(), op, value });
                        continue;
                    }
                    let w = self.bare();
                    if matches!(w, "has" | "HAS") {
                        self.until(|c| !c.is_whitespace());
                        let value = self.value("has")?;
                        let field = before.unwrap_or("_raw").to_string();
                        if before.is_some() {
                            out.pop();
                        }
                        out.push(Tok::Term { field, op: "has", value });
                        continue;
                    }
                    if !matches!(w, "OR" | "||" | "AND" | "&&" | "NOT") {
                        word = Some(w);
                    }
                    out.push(match w {
                        "OR" | "||" => Tok::Or,
                        "AND" | "&&" => Tok::And,
                        "NOT" => Tok::Not,
                        // an address on its own means that address, not text that happens to contain it
                        w if Target::parse(w).is_some() => {
                            Tok::Term { field: "_raw".into(), op: "has", value: Value::Bare(w.to_string()) }
                        }
                        w => Tok::Text(w.to_string()),
                    });
                    continue;
                }
            }
            self.i += 1;
        }
    }
}

struct Parser<'a> {
    toks: std::iter::Peekable<std::vec::IntoIter<Tok>>,
    columns: &'a [String],
    depth: usize,
}

impl Parser<'_> {
    fn or(&mut self) -> Result<String> {
        let mut parts = vec![self.and()?];
        while self.toks.next_if_eq(&Tok::Or).is_some() {
            parts.push(self.and()?);
        }
        Ok(join(parts, " OR "))
    }

    fn and(&mut self) -> Result<String> {
        let mut parts = vec![self.unary()?];
        loop {
            if self.toks.next_if_eq(&Tok::And).is_none() && matches!(self.toks.peek(), None | Some(Tok::Or | Tok::Close)) {
                return Ok(join(parts, " AND "));
            }
            parts.push(self.unary()?);
        }
    }

    fn unary(&mut self) -> Result<String> {
        self.depth += 1;
        if self.depth > 100 {
            bail!("query is nested too deeply");
        }
        let r = match self.toks.next() {
            Some(Tok::Not) => format!("({}) IS NOT TRUE", self.unary()?),
            Some(Tok::Open) => {
                let inner = self.or()?;
                if self.toks.next() != Some(Tok::Close) {
                    bail!("missing )");
                }
                inner
            }
            Some(Tok::Text(t)) => format!("\"_raw\" ILIKE {}", literal(&format!("%{}%", like_escape(&t)))),
            Some(Tok::Term { field, op, value }) => term(resolve(&field, self.columns)?, op, &value)?,
            Some(Tok::Close) => bail!("unexpected )"),
            Some(Tok::And | Tok::Or) => bail!("AND/OR needs something on both sides"),
            None => bail!("query ends unexpectedly"),
        };
        self.depth -= 1;
        Ok(r)
    }
}

fn join(mut parts: Vec<String>, sep: &str) -> String {
    if parts.len() == 1 { parts.remove(0) } else { format!("({})", parts.join(sep)) }
}

fn parse_net(s: &str) -> Option<()> {
    let (ip, bits) = s.split_once('/')?;
    let max = if ip.parse::<IpAddr>().ok()?.is_ipv4() { 32 } else { 128 };
    bits.parse::<u8>().ok().filter(|b| *b <= max).map(|_| ())
}

fn time_value(s: &str) -> Result<String> {
    timeparse::user_input(s).map(timestamp).ok_or_else(|| anyhow!("can't read '{s}' as a time; try \"2026-07-04 12:55\""))
}

fn term(col: &str, op: &str, value: &Value) -> Result<String> {
    let c = ident(col);
    let builtin = BUILTIN.contains(&col);
    let is_int = builtin && matches!(col, "_level" | "_offset");
    let is_time = col == "_time";
    let scalar = |v: &Value| match v {
        Value::Bare(s) | Value::Quoted(s) => Ok(s.clone()),
        Value::List(_) => Err(anyhow!("a list only works with =, != and has")),
    };
    Ok(match op {
        "=" | "==" => equals(&c, value, is_int, is_time)?,
        "!=" => format!("({}) IS NOT TRUE", equals(&c, value, is_int, is_time)?),
        "has" if is_int || is_time => bail!("{col} isn't text, so has can't search it"),
        "has" => {
            let one = |v: &Value| {
                let v = scalar(v)?;
                if v.contains('*') && matches!(value, Value::Bare(_)) {
                    bail!("has matches whole words, so * doesn't work with it; use {col}={v} or just the text");
                }
                crate::index::Matcher::new(&v)?;
                Ok(format!("has_term({c}, {})", literal(&v)))
            };
            match value {
                Value::List(items) => join(items.iter().map(one).collect::<Result<_>>()?, " OR "),
                v => one(v)?,
            }
        }
        "~" | "!~" => {
            let re = scalar(value)?;
            regex::Regex::new(&re).map_err(|e| anyhow!("bad regex: {e}"))?;
            let text = if is_int || is_time { format!("CAST({c} AS VARCHAR)") } else { c };
            let m = format!("{text} ~ {}", literal(&re));
            if op == "~" { m } else { format!("({m}) IS NOT TRUE") }
        }
        _ => {
            let v = scalar(value)?;
            if is_time {
                format!("{c} {op} {}", time_value(&v)?)
            } else if let Some(n) = v.parse::<f64>().ok().filter(|n| n.is_finite()) {
                if is_int { format!("{c} {op} {n}") } else { format!("TRY_CAST({c} AS DOUBLE) {op} {n}") }
            } else if is_int {
                bail!("{col} is a number; '{v}' isn't")
            } else {
                format!("{c} {op} {}", literal(&v))
            }
        }
    })
}

fn equals(c: &str, value: &Value, is_int: bool, is_time: bool) -> Result<String> {
    let (s, quoted) = match value {
        Value::List(items) => {
            let parts = items.iter().map(|i| equals(c, i, is_int, is_time)).collect::<Result<Vec<_>>>()?;
            return Ok(join(parts, " OR "));
        }
        Value::Bare(s) => (s.as_str(), false),
        Value::Quoted(s) => (s.as_str(), true),
    };
    if s == "*" && !quoted {
        return Ok(format!("{c} IS NOT NULL"));
    }
    if is_time {
        return Ok(format!("{c} = {}", time_value(s)?));
    }
    if is_int {
        let n: i64 = s.parse().map_err(|_| anyhow!("{c} is a number; '{s}' isn't"))?;
        return Ok(format!("{c} = {n}"));
    }
    if !quoted {
        if s == "@private" {
            return Ok(join(PRIVATE.iter().map(|n| format!("cidr_match({c}, '{n}')")).collect(), " OR "));
        }
        if parse_net(s).is_some() {
            return Ok(format!("cidr_match({c}, {})", literal(s)));
        }
        // IPv6 and MAC addresses have many spellings
        match Target::parse(s).map(|t| t.lo) {
            Some(Addr::Mac(_)) => return Ok(format!("has_term({c}, {})", literal(s))),
            Some(_) if s.contains(':') => return Ok(format!("cidr_match({c}, {})", literal(s))),
            _ => {}
        }
        if s.contains('*') {
            let pattern = s.split('*').map(like_escape).collect::<Vec<_>>().join("%");
            return Ok(format!("{c} LIKE {}", literal(&pattern)));
        }
        if s.parse::<std::net::Ipv4Addr>().is_ok() {
            // SonicWall and friends write ip:port:interface
            return Ok(format!("({c} = {} OR {c} LIKE {})", literal(s), literal(&format!("{s}:%"))));
        }
    }
    Ok(format!("{c} = {}", literal(s)))
}

/// Write a value so the search language reads it back literally.
pub fn quote(v: &str) -> String {
    if !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c)) {
        v.to_string()
    } else {
        format!("\"{}\"", v.replace('"', "\\\""))
    }
}

/// Compile a search (plus optional time range, `from` inclusive and `to` exclusive) to a SQL condition.
pub fn compile(q: &str, from: Option<i64>, to: Option<i64>, columns: &[String]) -> Result<String> {
    let toks = Lexer { s: q, i: 0 }.tokens()?;
    let mut parts = Vec::new();
    if let Some(t) = from {
        parts.push(format!("\"_time\" >= {}", timestamp(t)));
    }
    if let Some(t) = to {
        parts.push(format!("\"_time\" < {}", timestamp(t)));
    }
    if !toks.is_empty() {
        let mut p = Parser { toks: toks.into_iter().peekable(), columns, depth: 0 };
        parts.push(p.or()?);
        if p.toks.next().is_some() {
            bail!("unexpected )");
        }
    }
    Ok(if parts.is_empty() { "TRUE".into() } else { parts.join(" AND ") })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(q: &str) -> Result<String> {
        let mut cols: Vec<String> = BUILTIN.iter().map(|s| s.to_string()).collect();
        cols.extend(["src", "action", "srcMac", "n", "we\"ird"].map(String::from));
        compile(q, None, None, &cols)
    }

    #[test]
    fn compiles() {
        for (q, sql) in [
            ("", "TRUE"),
            ("foo", r#""_raw" ILIKE '%foo%'"#),
            ("50%_x", r#""_raw" ILIKE '%50\%\_x%'"#),
            ("action=deny host=a", r#"("action" = 'deny' AND "_host" = 'a')"#),
            ("-action=a*", r#"("action" LIKE 'a%') IS NOT TRUE"#),
            (r#"action="a*""#, r#""action" = 'a*'"#),
            ("action=(a,\"b c\")", r#"("action" = 'a' OR "action" = 'b c')"#),
            ("srcmac=x OR n>5 foo", r#"("srcMac" = 'x' OR (TRY_CAST("n" AS DOUBLE) > 5 AND "_raw" ILIKE '%foo%'))"#),
            ("src=10.0.0.0/8", r#"cidr_match("src", '10.0.0.0/8')"#),
            ("src=1.2.3.4", r#"("src" = '1.2.3.4' OR "src" LIKE '1.2.3.4:%')"#),
            ("(action~(a|b)c)", r#""action" ~ '(a|b)c'"#),
            ("_level<=3", r#""_level" <= 3"#),
            ("12:55:02", r#""_raw" ILIKE '%12:55:02%'"#),
            ("action!=*", r#"("action" IS NOT NULL) IS NOT TRUE"#),
            ("10.1.2.3 \"10.1.2.3\"", r#"(has_term("_raw", '10.1.2.3') AND "_raw" ILIKE '%10.1.2.3%')"#),
            ("10.0.0.0/8 OR 2001:db8::1", r#"(has_term("_raw", '10.0.0.0/8') OR has_term("_raw", '2001:db8::1'))"#),
            ("srcMac=00-11-22-33-44-55", r#"has_term("srcMac", '00-11-22-33-44-55')"#),
            ("src=2001:db8::1", r#"cidr_match("src", '2001:db8::1')"#),
            ("has bob", r#"has_term("_raw", 'bob')"#),
            ("foo action has \"a b\" n>5", r#"("_raw" ILIKE '%foo%' AND has_term("action", 'a b') AND TRY_CAST("n" AS DOUBLE) > 5)"#),
            ("action=deny HAS (a1,b2)", r#"("action" = 'deny' AND (has_term("_raw", 'a1') OR has_term("_raw", 'b2')))"#),
            ("NOT has bob", r#"(has_term("_raw", 'bob')) IS NOT TRUE"#),
            ("\"has\" bob", r#"("_raw" ILIKE '%has%' AND "_raw" ILIKE '%bob%')"#),
        ] {
            assert_eq!(c(q).unwrap(), sql, "query: {q}");
        }
    }

    #[test]
    fn quoting_cannot_be_escaped() {
        assert_eq!(c("action=x'--").unwrap(), r#""action" = 'x''--'"#);
        assert_eq!(c(r#""'; DROP""#).unwrap(), r#""_raw" ILIKE '%''; DROP%'"#);
        assert_eq!(c(r#""say \"hi\"""#).unwrap(), r#""_raw" ILIKE '%say "hi"%'"#);
    }

    #[test]
    fn errors_are_helpful() {
        for (q, want) in [
            ("(a", "missing )"),
            ("a)", "unexpected )"),
            ("\"a", "closing quote"),
            ("a OR", "ends unexpectedly"),
            ("actoin=1", "similar: action"),
            ("mac=1", "similar: srcMac"),
            ("action~(", "bad regex"),
            ("has", "missing value"),
            ("has --", "at least one letter"),
            ("has bo*", "whole words"),
            ("nope has x", "no field named"),
            ("_level has 3", "isn't text"),
            ("_time>banana", "as a time"),
        ] {
            let e = c(q).unwrap_err().to_string();
            assert!(e.contains(want), "{q}: {e}");
        }
        assert!(c(&"(".repeat(100_000)).is_err());
    }
}
