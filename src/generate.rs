//! Makes synthetic syslog of any size, for stress tests and practice.
//!
//! Output is built from 4 MB chunks, each seeded by its own position, so any number of
//! threads produces the same bytes for the same options. Addresses and domains come from
//! ranges reserved for testing and documentation, so nothing here can be mistaken for a real host.

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Datelike, NaiveDate, SecondsFormat, Utc};
use clap::ValueEnum;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::sync_channel;

const CHUNK: u64 = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Kind {
    /// SonicWall firewall, as saved by Kiwi Syslog
    Sonicwall,
    /// Cisco ASA firewall
    Asa,
    /// FortiGate firewall
    Fortigate,
    /// Palo Alto firewall (comma-separated)
    Paloalto,
    /// Linux: sshd, sudo, cron, systemd, iptables
    Linux,
    /// RFC 5424 application logs with structured data
    App,
    /// JSON application logs
    Json,
    /// Web server access logs
    Web,
    /// DNS and DHCP servers
    Dns,
    /// Windows security events
    Windows,
}

pub struct Options {
    pub size: u64,
    pub files: u32,
    pub start: DateTime<Utc>,
    pub days: f64,
    pub seed: u64,
    /// Empty means all.
    pub sources: Vec<Kind>,
    /// Percentage of lines that are broken in some way.
    pub messy: f64,
    pub plant: Option<String>,
    pub plant_count: u64,
    pub workers: Option<usize>,
}

/// "500MB", "50 GB", "1.5TiB" or plain bytes.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim().to_ascii_lowercase();
    let split = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let unit = match s[split..].trim() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "m" | "mb" => 1e6,
        "g" | "gb" => 1e9,
        "t" | "tb" => 1e12,
        "kib" => 1024.0,
        "mib" => 1048576.0,
        "gib" => 1073741824.0,
        "tib" => 1099511627776.0,
        _ => return Err("use a size like 500MB, 50GB or 1.5TB".into()),
    };
    match s[..split].parse::<f64>() {
        Ok(n) if n * unit >= 1.0 => Ok((n * unit) as u64),
        _ => Err("use a size like 500MB, 50GB or 1.5TB".into()),
    }
}

// ---------------------------------------------------------------- randomness

/// SplitMix64: tiny, fast, and the same everywhere.
struct Rng(u64);

impl Rng {
    fn seeded(parts: &[u64]) -> Self {
        let mut r = Rng(0);
        for p in parts {
            r.0 = r.next() ^ p;
        }
        r
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn below(&mut self, n: u64) -> u64 {
        ((self.next() as u128 * n as u128) >> 64) as u64
    }
    fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }
    /// Uneven, like real traffic: low numbers come up far more often.
    fn skewed(&mut self, n: u64) -> u64 {
        let u = self.unit();
        ((u * u * u * n as f64) as u64).min(n - 1)
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
    fn often<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.skewed(items.len() as u64) as usize]
    }
    fn port(&mut self) -> u64 {
        32768 + self.below(28000)
    }
    fn inside(&mut self) -> Ip {
        let n = self.skewed(6000);
        Ip([10, 20 + (n / 1500) as u8, (n / 250 % 6) as u8, (n % 250) as u8 + 2])
    }
    /// 198.18.0.0/15 is set aside for benchmarks; the other two for documentation.
    fn outside(&mut self) -> Ip {
        match self.below(20) {
            0 => Ip([203, 0, 113, self.below(254) as u8 + 1]),
            1 => Ip([198, 51, 100, self.below(254) as u8 + 1]),
            _ => {
                let n = self.skewed(131_072);
                Ip([198, 18 + (n >> 16) as u8, (n >> 8) as u8, n as u8])
            }
        }
    }
    fn user(&mut self) -> User {
        User(self.skewed(FIRST.len() as u64 * LAST.len() as u64) as usize)
    }
}

struct Ip([u8; 4]);
impl std::fmt::Display for Ip {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

struct User(usize);
impl std::fmt::Display for User {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}.{}", FIRST[self.0 * 7 % FIRST.len()], LAST[self.0 / FIRST.len()])
    }
}

const FIRST: [&str; 20] = [
    "alex", "sam", "maria", "chen", "priya", "jordan", "omar", "elena", "tomas", "grace", "yuki", "dana", "ivan", "noor", "luis",
    "fatima", "kofi", "ingrid", "pat", "wei",
];
const LAST: [&str; 25] = [
    "smith", "garcia", "nguyen", "patel", "kim", "okafor", "rossi", "novak", "silva", "haddad", "larsen", "tanaka", "murphy",
    "dubois", "weber", "costa", "ali", "jones", "kowalski", "singh", "lopez", "baker", "reyes", "moreau", "chan",
];
const SERVERS: [&str; 16] = [
    "web01", "web02", "db01", "app01", "mail01", "files01", "app02", "build01", "vpn01", "db02", "proxy01", "backup01", "dev01",
    "monitor01", "jump01", "hr01",
];
const SITES: [&str; 12] = [
    "www.example.com", "mail.example.com", "cdn.example.net", "api.example.com", "updates.example.org", "chat.example.net",
    "files.example.com", "maps.example.org", "news.example.net", "shop.example.com", "ads.example.net", "video.example.org",
];
const PORTS: [u16; 12] = [443, 443, 53, 80, 443, 22, 3389, 123, 445, 25, 8080, 5060];
const AGENTS: [&str; 5] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "curl/8.7.1",
    "python-requests/2.32.3",
];

// ---------------------------------------------------------------- lines

/// A moment, with the text forms log lines need.
struct Clock {
    second: i64,
    micros: u32,
    /// 2026-07-04 12:00:05
    iso: String,
    /// Jul  4 12:00:05
    bsd: String,
}

impl Clock {
    fn set(&mut self, t: i64) {
        self.micros = t.rem_euclid(1_000_000) as u32;
        let s = t.div_euclid(1_000_000);
        if s != self.second {
            let d = DateTime::from_timestamp(s, 0).expect("checked range");
            self.second = s;
            self.iso = d.format("%Y-%m-%d %H:%M:%S").to_string();
            self.bsd = d.format("%b %e %H:%M:%S").to_string();
        }
    }
    fn date(&self) -> &str {
        &self.iso[..10]
    }
    fn time(&self) -> &str {
        &self.iso[11..]
    }
}

fn line(o: &mut Vec<u8>, kind: Kind, r: &mut Rng, t: &Clock) -> std::io::Result<()> {
    match kind {
        Kind::Sonicwall => {
            let deny = r.chance(0.07);
            let (sev, pri, action) = if deny { ("Notice", 5, "deny") } else { ("Info", 6, "allow") };
            let msg = if deny { "TCP connection dropped" } else { r.pick(&["Connection Opened", "Connection Closed", "Web site hit"]) };
            write!(
                o,
                "{}\tLocal0.{sev}\t192.0.2.{}\tid=firewall sn=0017C5{:06X} time=\"{} UTC\" fw=203.0.113.9 pri={pri} c={} m={} msg=\"{msg}\" n={} usr=\"{}\" src={}:{}:X0 dst={}:{}:X1 srcMac=02:00:5e:{:02x}:{:02x}:{:02x} proto=tcp/https sent={} rcvd={} rule=\"{} (LAN->WAN)\" action={action}",
                t.iso, r.below(3) + 1, r.below(3) + 0x18B0, t.iso, r.pick(&[64, 1024, 262144]), r.pick(&[36, 97, 98, 537]),
                r.below(100_000_000), r.user(), r.inside(), r.port(), r.outside(), r.often(&PORTS),
                r.below(256), r.below(256), r.below(256), r.below(99_999), r.skewed(9_999_999), r.below(60),
            )?;
            if !deny && r.chance(0.15) {
                write!(o, " dstname={} arg=/{} code=200 Category=\"{}\"", r.often(&SITES), r.below(99_999), r.pick(&["Information Technology", "News", "Shopping", "Business"]))?;
            }
        }
        Kind::Asa => {
            write!(o, "<{}>{} asa{:02} : ", if r.chance(0.1) { 164 } else { 166 }, t.bsd, r.below(4) + 1)?;
            let (a, ap, b, bp) = (r.inside(), r.port(), r.outside(), r.often(&PORTS));
            match r.below(10) {
                0..=3 => write!(o, "%ASA-6-302013: Built outbound TCP connection {} for outside:{b}/{bp} ({b}/{bp}) to inside:{a}/{ap} (203.0.113.10/{ap})", r.below(1 << 31))?,
                4..=7 => write!(o, "%ASA-6-302014: Teardown TCP connection {} for outside:{b}/{bp} to inside:{a}/{ap} duration 0:{:02}:{:02} bytes {} {}", r.below(1 << 31), r.skewed(60), r.below(60), r.skewed(50_000_000), r.pick(&["TCP FINs", "TCP Reset-I", "SYN Timeout"]))?,
                8 => write!(o, "%ASA-4-106023: Deny tcp src outside:{b}/{ap} dst inside:{a}/{bp} by access-group \"outside_in\" [0x{:x}, 0x0]", r.below(1 << 32))?,
                _ => write!(o, "%ASA-6-113004: AAA user authentication Successful : server = 10.20.0.5 : user = {}", r.user())?,
            }
        }
        Kind::Fortigate => {
            let deny = r.chance(0.1);
            write!(
                o,
                "<{}>date={} time={} devname=\"FGT-{}\" devid=\"FG100F{:08}\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"{}\" vd=\"root\" eventtime={}{:06}000 srcip={} srcport={} srcintf=\"lan\" dstip={} dstport={} dstintf=\"wan1\" policyid={} sessionid={} proto=6 action=\"{}\" user=\"{}\" service=\"{}\" dstcountry=\"Reserved\" duration={} sentbyte={} rcvdbyte={}",
                if deny { 188 } else { 189 }, t.date(), t.time(), r.pick(&["HQ", "BRANCH1", "BRANCH2"]), r.below(3) + 1,
                if deny { "warning" } else { "notice" }, t.second, t.micros, r.inside(), r.port(), r.outside(), r.often(&PORTS),
                r.skewed(80), r.below(1 << 31), if deny { "deny" } else { r.pick(&["accept", "close", "timeout"]) }, r.user(),
                r.pick(&["HTTPS", "DNS", "HTTP", "SSH", "RDP"]), r.skewed(3600), r.skewed(999_999), r.skewed(99_999_999),
            )?;
        }
        Kind::Paloalto => {
            let deny = r.chance(0.08);
            let stamp = format!("{}/{}/{} {}", &t.iso[..4], &t.iso[5..7], &t.iso[8..10], t.time());
            write!(
                o,
                "<14>{} pa-{} 1,{stamp},00790100{:04},TRAFFIC,{},2561,{stamp},{},{},0.0.0.0,0.0.0.0,{},{},,{},vsys1,trust,untrust,ethernet1/2,ethernet1/1,Forward,{stamp},{},1,{},{},0,0,0x19,tcp,{},{},{},{}",
                t.bsd, r.pick(&["edge", "dc"]), r.below(3) + 1, if deny { "drop" } else { "end" }, r.inside(), r.outside(),
                r.pick(&["Allow-Web", "Allow-DNS", "Guest-Out", "Default"]), r.user(), r.often(&["ssl", "web-browsing", "dns", "ms-teams", "ssh", "smtp"]),
                r.below(1 << 24), r.port(), r.often(&PORTS), if deny { "deny" } else { "allow" }, r.skewed(9_999_999), r.skewed(99_999), r.skewed(9_999_999),
            )?;
        }
        Kind::Linux => {
            let host = r.often(&SERVERS);
            let pid = r.below(60_000) + 300;
            match r.below(12) {
                0..=2 => write!(o, "<86>{} {host} sshd[{pid}]: Accepted {} for {} from {} port {} ssh2", t.bsd, r.pick(&["publickey", "password"]), r.user(), r.inside(), r.port())?,
                3 | 4 => write!(o, "<86>{} {host} sshd[{pid}]: Failed password for {}{} from {} port {} ssh2", t.bsd, r.pick(&["", "invalid user "]), r.pick(&["root", "admin", "oracle", "test", "ubuntu", "postgres"]), r.outside(), r.port())?,
                5 => write!(o, "<85>{} {host} sudo: {} : TTY=pts/{} ; PWD=/home ; USER=root ; COMMAND=/usr/bin/{}", t.bsd, r.user(), r.below(9), r.pick(&["systemctl restart nginx", "apt-get update", "less /var/log/syslog", "tail -f /var/log/auth.log"]))?,
                6 | 7 => write!(o, "<78>{} {host} CRON[{pid}]: (root) CMD (/usr/local/bin/{} >/dev/null 2>&1)", t.bsd, r.pick(&["backup.sh", "rotate.sh", "sync-users", "check-disk"]))?,
                8 | 9 => write!(o, "<30>{} {host} systemd[1]: {} {}.service.", t.bsd, r.pick(&["Started", "Stopped", "Reloaded"]), r.pick(&["nginx", "docker", "postgresql", "session-41", "logrotate", "chronyd"]))?,
                _ => write!(o, "<4>{} {host} kernel: [{}.{:06}] [UFW BLOCK] IN=eth0 OUT= MAC=02:00:5e:00:00:01 SRC={} DST={} LEN={} TTL={} ID={} PROTO=TCP SPT={} DPT={} WINDOW=1024 SYN URGP=0", t.bsd, r.below(9_999_999), t.micros, r.outside(), r.inside(), r.below(1400) + 40, r.below(200) + 40, r.below(65_536), r.port(), r.often(&PORTS))?,
            }
        }
        Kind::App => {
            let (pri, word) = r.often(&[(134, "completed"), (134, "started"), (135, "cache miss"), (132, "slow response"), (131, "failed: connection refused")]);
            write!(
                o,
                "<{pri}>1 {}T{}.{:06}Z {} {} {} REQ [request@32473 id=\"{:016x}\" user=\"{}\" tenant=\"t{}\" ms=\"{}\"] order {} {word}",
                t.date(), t.time(), t.micros, r.often(&SERVERS), r.pick(&["billing", "orders", "auth-api", "inventory"]), r.below(30_000) + 100,
                r.next(), r.user(), r.skewed(300), r.skewed(9_000), r.below(100_000_000),
            )?;
        }
        Kind::Json => {
            let level = r.often(&["info", "debug", "warn", "error"]);
            write!(
                o,
                "{{\"timestamp\":\"{}T{}.{:03}Z\",\"level\":\"{level}\",\"service\":\"{}\",\"host\":\"{}\",\"message\":\"{}\",\"trace_id\":\"{:016x}{:016x}\",\"user\":\"{}\",\"client\":{{\"ip\":\"{}\",\"port\":{}}},\"status\":{},\"duration_ms\":{}.{}}}",
                t.date(), t.time(), t.micros / 1000, r.pick(&["gateway", "payments", "search", "notifications"]), r.often(&SERVERS),
                r.pick(&["request handled", "token refreshed", "queue drained", "user said \\\"hello\\\"", "path C:\\\\data\\\\in"]),
                r.next(), r.next(), r.user(), r.inside(), r.port(), r.often(&[200, 204, 304, 404, 500, 503]), r.skewed(4000), r.below(10),
            )?;
        }
        Kind::Web => {
            let d = &t.iso;
            write!(
                o,
                "<190>{} {} nginx: {} - {} [{}/{}/{}:{} +0000] \"{} /{}/{} HTTP/1.1\" {} {} \"https://{}/\" \"{}\"",
                t.bsd, r.pick(&["web01", "web02"]), r.outside(), if r.chance(0.8) { "-".into() } else { r.user().to_string() },
                &d[8..10], &t.bsd[..3], &d[..4], t.time(), r.often(&["GET", "POST", "HEAD", "PUT"]),
                r.pick(&["index", "api/v2/items", "login", "static/app.js", "search", "images"]), r.skewed(1_000_000),
                r.often(&[200, 304, 302, 404, 403, 500]), r.skewed(900_000), r.often(&SITES), r.often(&AGENTS),
            )?;
        }
        Kind::Dns => {
            let ip = r.inside();
            write!(o, "<30>{} ns{:02} ", t.bsd, r.below(2) + 1)?;
            match r.below(8) {
                0..=2 => write!(o, "named[812]: client @0x7f{:010x} {ip}#{} ({}): query: {} IN {} +E(0)K (10.20.0.53)", r.below(1 << 40), r.port(), "www.example.com", r.often(&SITES), r.often(&["A", "AAAA", "PTR", "MX", "TXT"]))?,
                3..=5 => write!(o, "dnsmasq[655]: query[{}] h{}.{} from {ip}", r.often(&["A", "AAAA"]), r.skewed(50_000), r.often(&SITES))?,
                _ => write!(o, "dhcpd[701]: {} {} {ip} {} 02:00:5e:{:02x}:{:02x}:{:02x} via eth1", r.pick(&["DHCPACK", "DHCPOFFER"]), "on", "to", r.below(256), r.below(256), r.below(256))?,
            }
        }
        Kind::Windows => {
            let (id, what) = r.often(&[
                (4624, "An account was successfully logged on."),
                (4634, "An account was logged off."),
                (4688, "A new process has been created."),
                (4625, "An account failed to log on."),
                (4672, "Special privileges assigned to new logon."),
                (4720, "A user account was created."),
                (7045, "A service was installed in the system."),
            ]);
            write!(
                o,
                "<{}>{} WS{:04} Microsoft-Windows-Security-Auditing[{}]: EventID={id} Channel=Security RecordNumber={} TargetUserName=\"{}\" TargetDomainName=\"CORP\" LogonType={} IpAddress={} ProcessName=\"C:\\Windows\\System32\\{}\" Message=\"{what}\"",
                if id == 4625 { 108 } else { 110 }, t.bsd, r.skewed(3000) + 1, r.below(9000) + 500, r.below(1 << 31), r.user(),
                r.often(&[3, 2, 10, 5, 7]), r.inside(), r.pick(&["svchost.exe", "lsass.exe", "cmd.exe", "powershell.exe", "winlogon.exe"]),
            )?;
        }
    }
    Ok(())
}

/// Damage a finished line the ways real collections do. Always leaves one non-empty line.
fn mess_up(l: &mut Vec<u8>, r: &mut Rng) {
    match r.below(6) {
        // cut off in transit
        0 => l.truncate(1 + r.below(l.len() as u64 - 1) as usize),
        // not UTF-8
        1 => {
            let at = r.below(l.len() as u64) as usize;
            l.splice(at..at, [0xff, 0xfe, 0x80, 0xc3]);
        }
        // part of a stack trace, with no header
        2 => *l = format!("    at com.example.orders.Handler.run(Handler.java:{})", r.below(900)).into_bytes(),
        // very long
        3 => {
            l.extend_from_slice(b" payload=");
            let n = 2_000 + r.skewed(60_000) as usize;
            l.extend((0..n).map(|i| b"0123456789abcdef"[(i * 7 + n) % 16]));
        }
        // header missing
        4 => {
            let cut = (l.len() / 3).max(1);
            l.drain(..cut);
        }
        // control characters
        _ => l.extend_from_slice(b"\x00\x07\x1b[31m tail"),
    }
}

// ---------------------------------------------------------------- driving it

struct Plan<'a> {
    o: &'a Options,
    kinds: Vec<Kind>,
    /// Microseconds.
    start: i64,
    span: f64,
}

impl Plan<'_> {
    /// Time at a fraction of the way through: always forward, busier by day than by night.
    fn time(&self, at: f64) -> i64 {
        use std::f64::consts::TAU;
        let days = self.o.days;
        let wave = if days >= 1.0 { 0.6 * (TAU * at * days).sin() / (TAU * days) } else { 0.0 };
        self.start + ((at + wave) * self.span) as i64
    }

    /// How many planted lines fall before `byte` of the whole output.
    fn planted(&self, byte: u64) -> u64 {
        if self.o.plant.is_none() {
            return 0;
        }
        (byte as u128 * self.o.plant_count as u128 / self.o.size as u128) as u64
    }

    /// The lines for bytes `from..to` of the output: exactly that many bytes.
    fn chunk(&self, from: u64, to: u64) -> Result<(Vec<u8>, BTreeMap<&'static str, u64>)> {
        let mut r = Rng::seeded(&[self.o.seed, from]);
        let want = (to - from) as usize;
        let mut out = Vec::with_capacity(want + 512);
        let mut counts = [0u64; KINDS];
        let (mut messy, mut planted) = (0, 0);
        let plants = self.planted(to) - self.planted(from);
        let mut clock = Clock { second: i64::MIN, micros: 0, iso: String::new(), bsd: String::new() };
        let mut l = Vec::with_capacity(1024);
        while out.len() < want {
            let done = out.len() as f64 / want as f64;
            clock.set(self.time((from as f64 + out.len() as f64) / self.o.size as f64));
            l.clear();
            let kind = r.pick(&self.kinds);
            line(&mut l, kind, &mut r, &clock)?;
            // evenly through the chunk, and all of them before the last tenth
            let due = planted < plants && done >= planted as f64 / plants as f64 * 0.9;
            let mess = !due && r.chance(self.o.messy / 100.0);
            if due {
                write!(l, " {}", self.o.plant.as_deref().unwrap_or(""))?;
            } else if mess {
                mess_up(&mut l, &mut r);
            }
            l.push(b'\n');
            let left = want - out.len();
            if l.len() > left || left - l.len() < 2 {
                // doesn't fit exactly: end on a line cut short (or padded by one) to the right length
                ensure!(planted == plants, "too many planted lines for this size");
                l.pop();
                l.resize(left - 1, b'.');
                out.extend_from_slice(&l);
                out.push(b'\n');
                messy += 1;
                break;
            }
            out.extend_from_slice(&l);
            counts[kind as usize] += 1;
            messy += u64::from(mess);
            planted += u64::from(due);
        }
        let mut by_name: BTreeMap<&'static str, u64> = BTreeMap::new();
        for k in Kind::value_variants() {
            if counts[*k as usize] > 0 {
                by_name.insert(NAMES[*k as usize], counts[*k as usize]);
            }
        }
        by_name.insert("messy", messy);
        by_name.insert("planted", planted);
        by_name.insert("lines", out.iter().filter(|b| **b == b'\n').count() as u64);
        Ok((out, by_name))
    }
}

const KINDS: usize = 10;
const NAMES: [&str; KINDS] = ["sonicwall", "asa", "fortigate", "paloalto", "linux", "app", "json", "web", "dns", "windows"];

/// What was made. `counts` has lines per source, plus "lines", "messy" and "planted".
#[derive(Debug, PartialEq)]
pub struct Made {
    pub files: Vec<PathBuf>,
    pub counts: BTreeMap<&'static str, u64>,
    pub summary: PathBuf,
}

fn free_space(dir: &Path) -> Option<u64> {
    let dir = std::path::absolute(dir).ok()?;
    let disks = sysinfo::Disks::new_with_refreshed_list();
    // the disk mounted closest to the folder
    disks.iter().filter(|d| dir.starts_with(d.mount_point())).max_by_key(|d| d.mount_point().as_os_str().len()).map(|d| d.available_space())
}

pub fn run(out: &Path, o: &Options, quiet: bool) -> Result<Made> {
    ensure!(o.files >= 1 && o.size / o.files as u64 >= 1000, "that's too small: allow at least 1 KB per file");
    ensure!((0.0..=100.0).contains(&o.messy), "--messy is a percentage, 0 to 100");
    ensure!(o.days > 0.0 && o.days <= 36_500.0, "--days must be more than 0 and at most 36500");
    ensure!((1971..=2100).contains(&o.start.year()), "--start must be between 1971 and 2100");
    if let Some(p) = &o.plant {
        ensure!(!p.trim().is_empty() && !p.contains(['\n', '\r']), "--plant needs text on one line");
        ensure!(o.plant_count.saturating_mul(2000 + p.len() as u64) <= o.size, "too many planted lines for this size");
    }
    if let Some(free) = free_space(out) {
        // never fill the disk
        if o.size.saturating_add(1 << 30) > free {
            bail!("{} has {:.1} GB free; {:.1} GB of logs would leave less than 1 GB", out.display(), free as f64 / 1e9, o.size as f64 / 1e9);
        }
    }
    let digits = o.files.to_string().len().max(3);
    let files: Vec<PathBuf> = (1..=o.files).map(|i| out.join(format!("syslog-{i:0digits$}.log"))).collect();
    // beside the folder, so that ingesting the folder doesn't pick it up
    let mut summary = std::path::absolute(out)?.into_os_string();
    summary.push(".summary.json");
    let summary = PathBuf::from(summary);
    if let Some(f) = files.iter().chain([&summary]).find(|f| f.exists()) {
        bail!("{} already exists; choose a new folder", f.display());
    }

    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;

    let mut kinds = if o.sources.is_empty() { Kind::value_variants().to_vec() } else { o.sources.clone() };
    kinds.sort();
    kinds.dedup();
    let plan = &Plan { o, kinds, start: o.start.timestamp_micros(), span: o.days * 86_400e6 };
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let workers = o.workers.unwrap_or(cores).clamp(1, 256);
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let began = std::time::Instant::now();
    let mut told = began;

    for (i, path) in files.iter().enumerate() {
        let edge = |i: usize| (o.size as u128 * i as u128 / o.files as u128) as u64;
        let (first, end) = (edge(i), edge(i + 1));
        let mut chunks: Vec<(u64, u64)> = (first..end).step_by(CHUNK as usize).map(|a| (a, (a + CHUNK).min(end))).collect();
        // a tiny leftover joins the chunk before it
        if let [.., a, b] = chunks.as_mut_slice() {
            if b.1 - b.0 < CHUNK / 4 {
                a.1 = b.1;
                chunks.pop();
            }
        }
        let mut w = BufWriter::with_capacity(1 << 20, File::create_new(path).with_context(|| format!("creating {}", path.display()))?);
        let chunks = &chunks;
        std::thread::scope(|s| -> Result<()> {
            // worker n makes chunks n, n+workers, ...; reading them round-robin keeps the order
            let lanes: Vec<_> = (0..workers.min(chunks.len()))
                .map(|n| {
                    let (tx, rx) = sync_channel(1);
                    s.spawn(move || {
                        for &(a, b) in chunks.iter().skip(n).step_by(workers.min(chunks.len())) {
                            if tx.send(plan.chunk(a, b)).is_err() {
                                return;
                            }
                        }
                    });
                    rx
                })
                .collect();
            for (n, c) in chunks.iter().enumerate() {
                let (bytes, made) = lanes[n % lanes.len()].recv().context("a generator thread stopped")??;
                w.write_all(&bytes).with_context(|| format!("writing {}", path.display()))?;
                made.into_iter().for_each(|(k, v)| *counts.entry(k).or_default() += v);
                if !quiet && told.elapsed().as_secs() >= 2 {
                    told = std::time::Instant::now();
                    eprintln!("{:.1} of {:.1} GB, {:.0} MB/s", c.1 as f64 / 1e9, o.size as f64 / 1e9, c.1 as f64 / 1e6 / began.elapsed().as_secs_f64());
                }
            }
            Ok(())
        })?;
        w.flush().with_context(|| format!("writing {}", path.display()))?;
    }

    let s = serde_json::json!({
        "program": concat!("emergency-siem ", env!("CARGO_PKG_VERSION")),
        "synthetic": true,
        "bytes": o.size, "files": o.files, "seed": o.seed, "days": o.days, "messy_percent": o.messy,
        "start": o.start.to_rfc3339_opts(SecondsFormat::Secs, true),
        "sources": plan.kinds.iter().map(|k| NAMES[*k as usize]).collect::<Vec<_>>(),
        "plant": o.plant,
        "counts": counts,
    });
    std::fs::write(&summary, serde_json::to_string_pretty(&s)? + "\n")?;
    Ok(Made { files, counts, summary })
}

pub fn parse_start(s: &str) -> Result<DateTime<Utc>, String> {
    let d = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| "use a date like 2026-07-04".to_string())?;
    Ok(d.and_hms_opt(0, 0, 0).unwrap().and_utc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("500MB"), Ok(500_000_000));
        assert_eq!(parse_size("1.5 tb"), Ok(1_500_000_000_000));
        assert_eq!(parse_size("2GiB"), Ok(2 << 30));
        assert_eq!(parse_size("1234"), Ok(1234));
        for bad in ["", "GB", "0", "5 parsecs", "-1GB", "1.2.3GB"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_match() {
        for k in Kind::value_variants() {
            assert_eq!(k.to_possible_value().unwrap().get_name(), NAMES[*k as usize]);
        }
    }

    #[test]
    fn time_only_moves_forward() {
        let o = Options {
            size: 1, files: 1, start: parse_start("2026-07-01").unwrap(), days: 7.0, seed: 1, sources: vec![], messy: 0.0,
            plant: None, plant_count: 0, workers: None,
        };
        let p = Plan { o: &o, kinds: vec![], start: 0, span: 7.0 * 86_400e6 };
        let t: Vec<i64> = (0..=10_000).map(|i| p.time(i as f64 / 1e4)).collect();
        assert!(t.is_sorted() && t[0] == 0 && (t[10_000] - 7 * 86_400_000_000).abs() < 1000);
    }
}
