//! Turns one log line into an event: syslog header first, then custom rules, then
//! automatic JSON / key=value extraction. A line that matches nothing is still an event.

use crate::rules::RuleSet;
use crate::timeparse::{self, TimeCtx};
use std::borrow::Cow;

pub const SEVERITIES: [&str; 8] = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
    "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
];

pub type Fields<'a> = Vec<(Cow<'a, str>, Cow<'a, str>)>;

#[derive(Default, Debug)]
pub struct Event<'a> {
    pub time: Option<i64>,
    pub host: Option<Cow<'a, str>>,
    pub app: Option<Cow<'a, str>>,
    pub pid: Option<Cow<'a, str>>,
    pub facility: Option<&'static str>,
    pub level: Option<u8>,
    pub msg: Cow<'a, str>,
    pub rule: Cow<'a, str>,
    pub fields: Fields<'a>,
}

impl<'a> Event<'a> {
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_ref())
    }

    /// Like `field`, but values that point into the line stay borrowed instead of being copied.
    fn shared(&self, name: &str) -> Option<Cow<'a, str>> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }
}

pub fn severity_level(s: &str) -> Option<u8> {
    let s = s.trim().to_ascii_lowercase();
    Some(match s.as_str() {
        "emerg" | "emergency" | "panic" | "0" => 0,
        "alert" | "1" => 1,
        "crit" | "critical" | "fatal" | "2" => 2,
        "err" | "error" | "3" => 3,
        "warning" | "warn" | "4" => 4,
        "notice" | "5" => 5,
        "info" | "information" | "informational" | "6" => 6,
        "debug" | "trace" | "7" => 7,
        _ => return None,
    })
}

pub fn parse_line<'a>(line: &'a str, file_name: &str, rules: &'a RuleSet, ctx: &TimeCtx) -> Event<'a> {
    let mut ev = Event { fields: Vec::with_capacity(48), ..Default::default() };
    let had_header = header(line, &mut ev, ctx);
    let body = match &ev.msg {
        Cow::Borrowed(b) => *b,
        Cow::Owned(_) => line,
    };

    if !rules.apply(line, body, file_name, &mut ev, ctx) {
        let trimmed = body.trim_start();
        let from_header = ev.fields.len(); // RFC 5424 structured data
        if trimmed.starts_with('{') && json_fields(trimmed, &mut ev.fields) {
            ev.rule = "json".into();
        } else if key_values(body, &mut ev.fields) >= 2 {
            ev.rule = "kv".into();
        } else {
            // a lone "x=y" in prose is noise more often than it's data
            ev.fields.truncate(from_header);
            ev.rule = if had_header { "syslog" } else { "raw" }.into();
        }
    }
    normalise(&mut ev, ctx);
    ev
}

/// Fill standard columns from well-known fields, and split `ip:port:interface` endpoints.
fn normalise(ev: &mut Event<'_>, ctx: &TimeCtx) {
    if ev.time.is_none() {
        let t = match (ev.field("date"), ev.field("time")) {
            (Some(d), Some(t)) if d.len() == 10 => timeparse::auto(&format!("{d} {t}"), ctx),
            _ => None,
        };
        ev.time = t.or_else(|| {
            ["time", "timestamp", "@timestamp", "ts", "eventtime", "datetime", "date"]
                .iter()
                .find_map(|k| ev.field(k).and_then(|v| timeparse::auto(v, ctx)))
        });
    }
    if ev.level.is_none() {
        ev.level = ["pri", "severity", "level"].iter().find_map(|k| ev.field(k).and_then(severity_level));
    }
    if ev.host.is_none() {
        ev.host = ["fw", "devname", "hostname", "host"]
            .iter()
            .find_map(|k| ev.shared(k).filter(|v| !v.is_empty()));
    }
    if ev.rule == "kv" || ev.rule == "json" {
        if let Some(m) = ev.shared("msg").or_else(|| ev.shared("message")) {
            ev.msg = m;
        }
    }
    for (key, ip_key, port_key, if_key) in
        [("src", "src_ip", "src_port", "src_if"), ("dst", "dst_ip", "dst_port", "dst_if")]
    {
        if ev.field(ip_key).is_some() {
            continue;
        }
        let (ip, port, iface) = match ev.shared(key) {
            Some(Cow::Borrowed(v)) => match endpoint(v) {
                Some((ip, port, iface)) => (Cow::Borrowed(ip), port.map(Cow::Borrowed), iface.map(Cow::Borrowed)),
                None => continue,
            },
            Some(Cow::Owned(v)) => match endpoint(&v) {
                Some((ip, port, iface)) => {
                    let own = |s: &str| Cow::Owned(s.to_string());
                    (own(ip), port.map(own), iface.map(own))
                }
                None => continue,
            },
            None => continue,
        };
        ev.fields.push((ip_key.into(), ip));
        for (k, v) in [(port_key, port), (if_key, iface)] {
            if let Some(v) = v {
                if ev.field(k).is_none() {
                    ev.fields.push((k.into(), v));
                }
            }
        }
    }
}

/// SonicWall-style `ip[:port[:interface[:name]]]`, or a bare IPv4/IPv6 address.
fn endpoint(v: &str) -> Option<(&str, Option<&str>, Option<&str>)> {
    // most values are ip:port:..., where a full parse can only fail: skip it
    let v4_with_port = v.split_once(':').is_some_and(|(head, _)| head.contains('.'));
    if !v4_with_port && v.parse::<std::net::IpAddr>().is_ok() {
        return Some((v, None, None));
    }
    let mut parts = v.splitn(4, ':');
    let ip = parts.next()?;
    ip.parse::<std::net::Ipv4Addr>().ok()?;
    let port = parts.next().filter(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
    Some((ip, port, parts.next().filter(|i| !i.is_empty())))
}

fn set_pri(ev: &mut Event, pri: u32) {
    ev.facility = FACILITIES.get((pri >> 3) as usize).copied();
    ev.level = Some((pri & 7) as u8);
}

/// Strip whatever syslog header is present; `ev.msg` becomes the remainder.
fn header<'a>(line: &'a str, ev: &mut Event<'a>, ctx: &TimeCtx) -> bool {
    let mut s = line;
    let mut found = false;
    if let Some((pri, rest)) = s.strip_prefix('<').and_then(|r| r.split_once('>')) {
        if let Some(p) = pri.parse::<u32>().ok().filter(|p| *p <= 191 && pri.len() <= 3) {
            set_pri(ev, p);
            s = rest;
            found = true;
        }
    }
    if found && s.starts_with("1 ") && rfc5424(&s[2..], ev, ctx) {
        return true;
    }
    if let Some((t, used)) = timeparse::iso_prefix(s, ctx) {
        ev.time = Some(t);
        if let Some(rest) = s[used..].strip_prefix('\t') {
            kiwi(rest, ev);
            return true;
        }
        if s[used..].starts_with(' ') {
            host_tag(&s[used + 1..], ev);
        } else {
            ev.msg = s[used..].trim_start().into();
        }
        return true;
    }
    if let Some((t, used)) = timeparse::bsd_prefix(s, ctx) {
        ev.time = Some(t);
        // Cisco writes "Jul  4 12:00:00: %ASA..." or "... UTC: "; those have no host
        match s[used..].strip_prefix(' ') {
            Some(rest) => host_tag(rest, ev),
            None => ev.msg = s[used..].trim_start_matches([':', ' ']).into(),
        }
        return true;
    }
    ev.msg = s.into();
    found
}

/// After a Kiwi timestamp: `Facility.Level \t host \t message` (the first part is optional).
fn kiwi<'a>(rest: &'a str, ev: &mut Event<'a>) {
    let mut s = rest;
    if let Some((fl, r)) = s.split_once('\t') {
        if let Some((f, l)) = fl.split_once('.') {
            if let Some(level) = severity_level(l) {
                ev.level = Some(level);
                ev.facility = FACILITIES.iter().find(|x| x.eq_ignore_ascii_case(f.trim())).copied();
                s = r;
            }
        }
    }
    if let Some((host, msg)) = s.split_once('\t') {
        if !host.contains(' ') && !host.is_empty() {
            ev.host = Some(host.into());
            ev.msg = msg.into();
            return;
        }
    }
    ev.msg = s.into();
}

/// `HOST TAG[pid]: message`. Only takes what actually looks like a host and a tag.
fn host_tag<'a>(s: &'a str, ev: &mut Event<'a>) {
    ev.msg = s.into();
    let Some((host, rest)) = s.split_once(' ') else { return };
    let host_ok = !host.is_empty()
        && host.len() <= 255
        && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':'))
        && !host.ends_with(':');
    if !host_ok {
        // "TIME app[pid]: message" with no host
        tag(s, ev);
        return;
    }
    ev.host = Some(host.into());
    ev.msg = rest.into();
    tag(rest, ev);
}

fn tag<'a>(s: &'a str, ev: &mut Event<'a>) {
    // a tag ends at the first ": " or trailing ":" and holds no spaces
    let end = s.find([' ', '\t']).unwrap_or(s.len());
    let Some(t) = s[..end].strip_suffix(':') else { return };
    let (app, pid) = match t.strip_suffix(']').and_then(|x| x.rsplit_once('[')) {
        Some((app, pid)) => (app, Some(pid)),
        None => (t, None),
    };
    if app.is_empty() || app.len() > 128 || app.contains('=') || app.starts_with(['{', '"', '%']) {
        return;
    }
    ev.app = Some(app.into());
    ev.pid = pid.map(Into::into);
    ev.msg = s[end..].trim_start().into();
}

fn rfc5424<'a>(s: &'a str, ev: &mut Event<'a>, ctx: &TimeCtx) -> bool {
    let mut parts = s.splitn(6, ' ');
    let mut next = || parts.next();
    let (Some(ts), Some(host), Some(app), Some(pid), Some(msgid)) = (next(), next(), next(), next(), next()) else {
        return false;
    };
    let rest = next().unwrap_or("");
    let time = timeparse::iso_prefix(ts, ctx);
    if ts != "-" && time.is_none() {
        return false;
    }
    let nil = |v: &'a str| (v != "-").then_some(Cow::Borrowed(v));
    ev.time = time.map(|(t, _)| t);
    ev.host = nil(host);
    ev.app = nil(app);
    ev.pid = nil(pid);
    if let Some(m) = nil(msgid) {
        ev.fields.push(("msgid".into(), m));
    }
    let rest = structured_data(rest, &mut ev.fields);
    ev.msg = rest.strip_prefix('\u{feff}').unwrap_or(rest).into();
    true
}

/// `[id k="v" ...][...]` -> fields named `k`; returns what follows.
fn structured_data<'a>(s: &'a str, out: &mut Fields<'a>) -> &'a str {
    if let Some(r) = s.strip_prefix('-') {
        return r.strip_prefix(' ').unwrap_or(r);
    }
    let mut s = s;
    while let Some(inner) = s.strip_prefix('[') {
        let b = inner.as_bytes();
        let (mut i, mut quoted) = (0, false);
        while i < b.len() && (quoted || b[i] != b']') {
            match b[i] {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                _ => {}
            }
            i += 1;
        }
        if i >= b.len() {
            return s; // unterminated: leave it in the message
        }
        if let Some((_, params)) = inner[..i].split_once(' ') {
            key_values(params, out);
        }
        s = &inner[i + 1..];
    }
    s.strip_prefix(' ').unwrap_or(s)
}

/// Nothing left, or ` key=` follows.
fn ends_or_next_key(b: &[u8]) -> bool {
    let rest = b.trim_ascii_start();
    let key = rest.iter().take_while(|c| key_char(**c)).count();
    rest.is_empty() || (rest.len() < b.len() && key > 0 && rest.get(key) == Some(&b'='))
}

fn key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'@')
}

/// Quote-aware key=value scan. Returns how many pairs were found.
///
/// Values are consumed whole, so `arg=/login?user=x&next=y` is one field, not three.
pub fn key_values<'a>(s: &'a str, out: &mut Fields<'a>) -> usize {
    let b = s.as_bytes();
    let mut pos = 0;
    let mut found = 0;
    while let Some(rel) = memchr::memchr(b'=', &b[pos..]) {
        let eq = pos + rel;
        let mut start = eq;
        while start > pos && key_char(b[start - 1]) {
            start -= 1;
        }
        while start < eq && !(b[start].is_ascii_alphabetic() || b[start] == b'_') {
            start += 1;
        }
        let boundary = start == 0 || !matches!(b[start - 1], b'/' | b'?' | b'&' | b'%' | b'=' | b'+' | b'\\');
        if start == eq || eq - start > 64 || !boundary {
            pos = eq + 1;
            continue;
        }
        let key = &s[start..eq];
        let vs = eq + 1;
        let (value, next): (Cow<str>, usize) = match b.get(vs) {
            Some(&q @ (b'"' | b'\'')) => {
                let mut end = vs + 1;
                let mut escaped = false;
                while end < b.len() && b[end] != q {
                    if b[end] == b'\\' && matches!(b.get(end + 1), Some(b'"' | b'\\')) {
                        // `path="C:\" next=1`: this quote closes the value, it isn't an escaped one
                        let closes = b[end + 1] == q && ends_or_next_key(&b[end + 2..]);
                        if !closes {
                            escaped = true;
                            end += 1;
                        }
                    }
                    end += 1;
                }
                let end = end.min(b.len());
                let raw = &s[vs + 1..end];
                let v = if escaped { raw.replace("\\\"", "\"").replace("\\\\", "\\").into() } else { raw.into() };
                (v, (end + 1).min(b.len()))
            }
            _ => {
                let end = b[vs..].iter().position(|c| matches!(c, b' ' | b'\t')).map_or(b.len(), |n| vs + n);
                (s[vs..end].trim_end_matches([',', ';']).into(), end)
            }
        };
        out.push((key.into(), value));
        found += 1;
        pos = next;
    }
    found
}

/// Flatten a JSON object to dotted field names. Arrays are kept as JSON text.
pub fn json_fields(s: &str, out: &mut Fields) -> bool {
    fn walk(prefix: &str, v: serde_json::Value, out: &mut Fields) {
        use serde_json::Value::*;
        let text = match v {
            Null => return,
            Object(m) => {
                for (k, v) in m {
                    let name = if prefix.is_empty() { k } else { format!("{prefix}.{k}") };
                    walk(&name, v, out);
                }
                return;
            }
            String(s) => s,
            other => other.to_string(),
        };
        out.push((prefix.to_string().into(), text.into()));
    }
    match serde_json::from_str::<serde_json::Value>(s) {
        Ok(v @ serde_json::Value::Object(_)) => {
            walk("", v, out);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono_tz::Tz;

    fn parse(line: &str) -> Event<'static> {
        let rules: &'static RuleSet = Box::leak(Box::default());
        let line: &'static str = Box::leak(line.to_string().into_boxed_str());
        parse_line(line, "t.log", rules, &TimeCtx::new(Tz::UTC, None, "2026-07-10T00:00:00Z".parse().unwrap()))
    }
    fn time(e: &Event) -> String {
        e.time.map(timeparse::display).unwrap_or_default()
    }

    #[test]
    fn kiwi_sonicwall() {
        let e = parse(
            "2026-07-04 12:55:02\tLocal0.Notice\t192.0.2.7\tid=firewall sn=ABC time=\"2026-07-04 12:55:01 UTC\" fw=1.2.3.4 pri=6 c=1024 m=97 msg=\"Web site hit\" n=5 src=10.0.0.5:51234:X0:PC-1 dst=8.8.8.8:443:X1 proto=tcp/https arg=/a?FORM=1&region=us usr=\"bob smith\"",
        );
        assert_eq!(time(&e), "2026-07-04 12:55:02");
        assert_eq!(e.host.as_deref(), Some("192.0.2.7"));
        assert_eq!((e.facility, e.level), (Some("local0"), Some(5)));
        assert_eq!(e.rule, "kv");
        assert_eq!(e.msg, "Web site hit");
        assert_eq!(e.field("src_ip"), Some("10.0.0.5"));
        assert_eq!(e.field("src_port"), Some("51234"));
        assert_eq!(e.field("src_if"), Some("X0"));
        assert_eq!(e.field("arg"), Some("/a?FORM=1&region=us"));
        assert_eq!(e.field("FORM"), None);
        assert_eq!(e.field("region"), None);
        assert_eq!(e.field("usr"), Some("bob smith"));
    }

    #[test]
    fn endpoints() {
        for (v, want) in [
            ("10.0.0.1", Some(("10.0.0.1", None, None))),
            ("10.0.0.1:80", Some(("10.0.0.1", Some("80"), None))),
            ("10.0.0.1:80:X0:name", Some(("10.0.0.1", Some("80"), Some("X0")))),
            ("10.0.0.1::X0", Some(("10.0.0.1", None, Some("X0")))),
            ("fe80::1", Some(("fe80::1", None, None))),
            ("::ffff:1.2.3.4", Some(("::ffff:1.2.3.4", None, None))),
            ("1:2:3:4:5:6:1.2.3.4", Some(("1:2:3:4:5:6:1.2.3.4", None, None))),
            ("web1.example.com", None),
            ("web1.example.com:80", None),
            ("", None),
        ] {
            assert_eq!(endpoint(v), want, "{v}");
        }
        // values built by unescaping aren't slices of the line, and must work too
        let e = parse(r#"x=1 src="10.0.0.1:80:X\"0" msg="a \"b\" c""#);
        assert_eq!((e.field("src_ip"), e.field("src_if"), &*e.msg), (Some("10.0.0.1"), Some("X\"0"), "a \"b\" c"));
    }

    #[test]
    fn rfc3164() {
        let e = parse("<34>Jul  4 22:14:15 mymachine su[123]: 'su root' failed for lonvick on /dev/pts/8");
        assert_eq!(time(&e), "2026-07-04 22:14:15");
        assert_eq!((e.facility, e.level), (Some("auth"), Some(2)));
        assert_eq!((e.host.as_deref(), e.app.as_deref(), e.pid.as_deref()), (Some("mymachine"), Some("su"), Some("123")));
        assert_eq!(e.msg, "'su root' failed for lonvick on /dev/pts/8");
        assert_eq!(e.rule, "syslog");
    }

    #[test]
    fn rfc5424_with_structured_data() {
        let e = parse(
            r#"<165>1 2026-07-04T22:14:15.003Z web1.example.com evntslog - ID47 [ex@32473 iut="3" src="App \"x\" ]"][b c="d"] An event"#,
        );
        assert_eq!(e.app.as_deref(), Some("evntslog"));
        assert_eq!(e.pid, None);
        assert_eq!(e.field("iut"), Some("3"));
        assert_eq!(e.field("src"), Some("App \"x\" ]"));
        assert_eq!(e.field("c"), Some("d"));
        assert_eq!(e.msg, "An event");
    }

    #[test]
    fn iso_header_and_linux_kv() {
        let e = parse("2026-07-04T01:02:03.5+02:00 gw kernel: DROP IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP");
        assert_eq!(time(&e), "2026-07-03 23:02:03.500000");
        assert_eq!(e.app.as_deref(), Some("kernel"));
        assert_eq!(e.field("OUT"), Some(""));
        assert_eq!(e.field("SRC"), Some("1.2.3.4"));
    }

    #[test]
    fn headerless_uses_time_field() {
        let e = parse(r#"date=2026-07-04 time=10:00:00 devname="FG" action="deny" msg="a \"b\" c""#);
        assert_eq!(time(&e), "2026-07-04 10:00:00");
        assert_eq!(e.host.as_deref(), Some("FG"));
        assert_eq!(e.field("msg"), Some("a \"b\" c"));
        let e = parse(r#"path="C:\tmp\" next=1"#);
        assert_eq!((e.field("path"), e.field("next")), (Some("C:\\tmp\\"), Some("1")));
        let e = parse(r#"{"timestamp":"2026-07-04T10:00:00Z","level":"error","user":{"name":"bob"},"tags":["a"]}"#);
        assert_eq!(time(&e), "2026-07-04 10:00:00");
        assert_eq!(e.level, Some(3));
        assert_eq!(e.field("user.name"), Some("bob"));
        assert_eq!(e.field("tags"), Some("[\"a\"]"));
    }

    #[test]
    fn hostile_input_never_panics() {
        for s in [
            "", "<", "<>", "<999>x", "<13>1 ", "<13>1 - - - - - [", "=", "==", "a=\"", "a='\\", "é=é ü=\"é",
            "Jul", "Jul  4 12:00:00", "2026-07-04 12:55:02", "2026-07-04 12:55:02é", "Jul 4é12:00:00 xxxxx",
            "日本語日本語日本語日本語", "{", "{}", "2026-07-04 12:55:02\t\t\t", "a=\\\" b=\"\\",
        ] {
            let _ = parse(s);
        }
        assert_eq!(parse("just some words, x=1").rule, "raw");
    }
}
