//! End-to-end: real files in, queries out.

use crate::case::Case;
use crate::engine::{Engine, Filter};
use crate::ingest::{self, Options, Summary};
use crate::rules::RuleSet;
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub struct Dir(PathBuf);
impl Dir {
    pub fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        // brackets, spaces and % would trip up any URL or glob handling of the case path
        let p = std::env::temp_dir()
            .join(format!("slp test [{}] 50% {}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(p.join("logs")).unwrap();
        Dir(p)
    }
    pub fn write(&self, name: &str, data: impl AsRef<[u8]>) -> PathBuf {
        let p = self.0.join("logs").join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
    fn case(&self) -> Case {
        Case::open_or_create(&self.0.join("case")).unwrap()
    }
    pub fn ingest(&self) -> Summary {
        self.ingest_with(|_| {})
    }
    fn ingest_with(&self, f: impl FnOnce(&mut Options)) -> Summary {
        let mut o = Options {
            tz: chrono_tz::Tz::UTC,
            year: Some(2026),
            rules: RuleSet::default(),
            rules_name: None,
            force: false,
            workers: Some(3),
            chunk_mb: 1,
            quiet: true,
        };
        f(&mut o);
        ingest::run(&self.case(), &[self.0.join("logs")], &o).unwrap()
    }
    fn index(&self) -> usize {
        let c = self.case();
        crate::index::update(&c, &c.lock().unwrap(), Some(4), true, true).unwrap()
    }
    pub fn engine(&self) -> Engine {
        Engine::open(self.case()).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn line(i: usize) -> String {
    format!(
        "2026-07-04 12:{:02}:{:02}\tLocal0.Info\t192.0.2.7\tid=firewall n={i} src=10.0.{}.{}:{}:X0 dst=8.8.8.8:443:X1 action={} msg=\"hit {i}\"\n",
        i / 60 % 60, i % 60, i / 256 % 256, i % 256, 1024 + i, if i % 10 == 0 { "deny" } else { "allow" }
    )
}
pub fn lines(r: std::ops::Range<usize>) -> String {
    r.map(line).collect()
}
fn q(s: &str) -> Filter {
    Filter { q: s.into(), ..Default::default() }
}
async fn count(e: &Engine, s: &str) -> u64 {
    e.histogram(&q(s), 10).await.unwrap_or_else(|x| panic!("{s}: {x}")).total
}
fn gz(data: &[u8]) -> Vec<u8> {
    let mut w = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn search_language_against_real_data() {
    let d = Dir::new();
    d.write("a.log", lines(0..1000));
    d.write("b.log", "<13>Jul  4 13:00:00 web sshd[5]: Failed password for root 100%_sure\nno structure at all\n");
    let s = d.ingest();
    assert_eq!((s.events, s.files, s.undated), (1002, 2, 1));
    let e = d.engine();
    for (query, want) in [
        ("", 1002),
        ("action=deny", 100),
        ("action!=deny", 902), // includes events with no action
        ("action=* -action=deny", 900),
        ("action=d*", 100),
        ("ACTION=deny", 100),
        ("action=(deny,allow)", 1000),
        ("src=10.0.0.5", 1),
        ("src=10.0.0.0/24", 256),
        ("src=@private", 1000),
        ("dst=@private", 0),
        ("src_ip=10.0.3.*", 232),
        ("src_port>=2023", 1),
        ("n<10", 10),
        ("\"HIT 99\"", 11),
        ("100%_sure", 1),
        ("100%xsure", 0),
        ("msg~^HIT.9$", 0),
        ("msg~^hit\\s9$", 1),
        ("host=web app=sshd _pid=5", 1),
        ("_level=5", 1),
        ("_level<=5", 1),
        ("_time>=\"2026-07-04 13:00\"", 1),
        ("action=deny OR host=web", 101),
        ("NOT (action=deny OR action=allow)", 2),
        ("_rule=raw", 1),
    ] {
        assert_eq!(count(&e, query).await, want, "query: {query}");
    }
    let f = Filter::new("", Some("2026-07-04 12:01"), Some("2026-07-04 12:02")).unwrap();
    assert_eq!(e.histogram(&f, 10).await.unwrap().total, 60);
}

#[tokio::test(flavor = "multi_thread")]
async fn results_and_provenance() {
    let d = Dir::new();
    let text = lines(0..20_000); // several 1 MB chunks
    d.write("a.log", &text);
    d.ingest();
    let e = d.engine();
    assert!(e.snapshot().commits[0].segments.len() > 1);
    let r = e.search(&q("n=17171"), &[], 10, 0, false).await.unwrap();
    assert_eq!(r.len(), 1);
    let raw = r[0]["_raw"].as_str().unwrap();
    assert_eq!(format!("{raw}\n"), line(17171));
    // _offset points at the exact bytes in the source
    let off = r[0]["_offset"].as_u64().unwrap() as usize;
    assert_eq!(&text[off..off + raw.len()], raw);
    assert!(!r[0].contains_key("_extra"));

    let t = e.top(&q(""), &["action".into()], 1).await.unwrap();
    assert_eq!((t.rows[0][0].as_str(), t.rows[0][1].as_u64(), t.truncated), (Some("allow"), Some(18_000), true));
    let h = e.histogram(&q("action=deny"), 60).await.unwrap();
    assert_eq!(h.counts.iter().sum::<u64>(), 2000);
    let all = Filter::default();
    let page = |o| e.search(&all, &[], 5, o, true);
    let (a, b) = (page(0).await.unwrap(), page(5).await.unwrap());
    assert!(a.iter().all(|x| !b.contains(x)));
    let f = e.fields(&q("n=5")).await.unwrap();
    assert!(f.contains(&("action".into(), 1)));
}

#[tokio::test(flavor = "multi_thread")]
async fn sql_is_read_only() {
    let d = Dir::new();
    let secret = d.write("a.log", lines(0..10));
    d.ingest();
    let e = d.engine();
    let t = e.sql("SELECT _host, COUNT(*) AS n FROM events WHERE cidr_match(src, '10.0.0.0/8') GROUP BY _host", 10).await.unwrap();
    assert_eq!(t.rows, vec![vec![Value::from("192.0.2.7"), Value::from(10)]]);
    let out = d.0.join("out.csv").display().to_string();
    for sql in [
        format!("COPY events TO '{out}'"),
        format!("CREATE EXTERNAL TABLE x STORED AS CSV LOCATION '{}'", secret.display()),
        format!("SELECT * FROM '{}'", secret.display()),
        "DROP TABLE events".into(),
        "CREATE TABLE x AS SELECT 1".into(),
        "INSERT INTO events (_msg) VALUES ('x')".into(),
        "SET datafusion.execution.batch_size = 1".into(),
        "SELECT 1; DROP TABLE events".into(),
        format!("EXPLAIN ANALYZE COPY events TO '{out}'"),
    ] {
        assert!(e.sql(&sql, 10).await.is_err(), "should be refused: {sql}");
    }
    assert!(!Path::new(&out).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn compressed_encoded_and_broken_files() {
    let d = Dir::new();
    d.write("a.gz", gz(lines(0..10).as_bytes()));
    d.write("b.zst", zstd::encode_all(lines(10..20).as_bytes(), 1).unwrap());
    let mut bz = bzip2::write::BzEncoder::new(Vec::new(), Default::default());
    bz.write_all(lines(20..30).as_bytes()).unwrap();
    d.write("c.bz2", bz.finish().unwrap());
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default();
    for (n, r) in [("x/1.log", 30..40), ("x/2.log", 40..50)] {
        z.start_file(n, o).unwrap();
        z.write_all(lines(r).as_bytes()).unwrap();
    }
    d.write("d.zip", z.finish().unwrap().into_inner());
    let mut u16le = vec![0xff, 0xfe];
    u16le.extend(lines(50..60).encode_utf16().flat_map(u16::to_le_bytes));
    d.write("e.txt", u16le);
    d.write("f.log", [b"\xef\xbb\xbf", lines(60..70).trim_end().as_bytes()].concat()); // BOM, no final newline
    let mut cut = gz(lines(100..5000).as_bytes());
    cut.truncate(cut.len() / 2);
    d.write("g.gz", cut);
    d.write("h.exe", b"MZ\0\0\0\0");
    d.write("i.log", "");
    d.write("j.log", b"caf\xe9 latin1\r\n\r\n");

    let s = d.ingest();
    assert_eq!(s.skipped.len(), 2, "{:?}", s.skipped);
    assert_eq!(s.warnings.len(), 1, "{:?}", s.warnings);
    assert!(s.warnings[0].contains("g.gz") && s.warnings[0].contains("partly"));
    let e = d.engine();
    assert_eq!(count(&e, "n<100 _file!=*g.gz").await, 70);
    assert_eq!(count(&e, "_file=*d.zip!x/1.log").await, 10);
    assert!(count(&e, "n>=100").await > 100); // salvaged from the truncated archive
    assert_eq!(count(&e, "latin1").await, 1);
    // hashes are of the files as they sit on disk
    let snap = e.snapshot();
    for s in snap.commits.iter().flat_map(|c| &c.sources) {
        use sha2::{Digest, Sha256};
        let want: String = Sha256::digest(std::fs::read(&s.path).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(s.sha256, want, "{}", s.path);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rerun_skips_resumes_and_warns() {
    let d = Dir::new();
    d.write("a.log", lines(0..100));
    d.write("copy.log", lines(0..100));
    let s = d.ingest();
    assert_eq!((s.events, s.skipped.len()), (100, 1));
    let s = d.ingest();
    assert_eq!((s.events, s.skipped.len()), (0, 2));

    // log rotated to a new name, and the live one kept growing
    d.write("a.log.1", lines(0..100));
    d.write("a.log", lines(0..150));
    let s = d.ingest();
    assert_eq!((s.events, s.warnings.len()), (50, 0));
    let e = d.engine();
    let r = e.search(&q("n=120"), &[], 5, 0, false).await.unwrap();
    assert_eq!(r[0]["_offset"].as_u64().unwrap() as usize, lines(0..120).len());

    // same path, unrelated content
    d.write("a.log", lines(500..510));
    let s = d.ingest();
    assert_eq!((s.events, s.warnings.len()), (10, 1));
    assert_eq!(count(&e, "").await, 150);
    e.refresh().unwrap();
    assert_eq!(count(&e, "").await, 160);

    // leftovers of a crash are invisible, then cleaned up
    let orphan = d.case().segment_path("seg-dead-00000.parquet");
    std::fs::write(&orphan, "junk").unwrap();
    assert_eq!(count(&d.engine(), "").await, 160);
    d.ingest();
    assert!(!orphan.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn junk_field_names_cannot_blow_up_the_schema() {
    let d = Dir::new();
    let mut text = lines(0..1);
    for i in 0..2000 {
        text += &format!("junk{i}=1 other{i}=2\n");
    }
    text += "_raw=evil _time=evil x=1\n";
    d.write("a.log", text);
    d.ingest();
    let e = d.engine();
    assert!(e.snapshot().columns.len() < 600);
    assert_eq!(count(&e, "").await, 2002);
    assert_eq!(count(&e, "_extra~other1999").await, 1);
    let r = e.search(&q("evil"), &[], 5, 0, false).await.unwrap();
    assert_eq!(r[0]["_raw"], "_raw=evil _time=evil x=1");
}

#[tokio::test(flavor = "multi_thread")]
async fn long_lines_and_empty_case() {
    let d = Dir::new();
    let e = d.engine();
    assert_eq!(count(&e, "").await, 0);
    assert!(e.search(&q("x"), &[], 5, 0, false).await.unwrap().is_empty());
    d.write("a.log", format!("{}\nshort\n", "x".repeat(3 << 20)));
    d.write("b.log", format!("{}{}", lines(0..5), "y".repeat(2 << 20)));
    d.ingest();
    e.refresh().unwrap();
    assert_eq!(count(&e, "_raw=short").await, 1);
    let t = e.sql("SELECT sum(length(_raw)) FROM events", 1).await.unwrap();
    assert_eq!(t.rows[0][0].as_u64().unwrap() as usize, (3 << 20) + 5 + (2 << 20) + lines(0..5).trim_end().len() - 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn field_names_cannot_collide_with_internal_queries() {
    let d = Dir::new();
    d.write("a.log", "2026-07-04 12:00:00 h app: b=1 n=2 events=3 first_seen=4 count=5 select=6 1=7 count(*)=8 a.b=9\n");
    d.ingest();
    let e = d.engine();
    assert_eq!(count(&e, "b=1 a.b=9 select=6").await, 1);
    for f in ["b", "n", "events", "first_seen", "count", "select", "a.b"] {
        let t = e.top(&q(""), &[f.into()], 5).await.unwrap();
        assert_eq!((t.rows.len(), t.rows[0][1].as_u64()), (1, Some(1)), "{f}");
    }
    assert!(e.fields(&q("b=1")).await.unwrap().len() >= 7);
    assert_eq!(e.search(&q("events=3"), &["events".into(), "a.b".into()], 5, 0, false).await.unwrap().len(), 1);
}

fn long_term() -> String {
    (0..600).map(|i| format!("q{i}")).collect()
}

/// Terms at every awkward position the index has to get right.
fn awkward() -> String {
    let mut t = lines(0..30_000);
    let odd = [
        "needle-one at start",
        "prefixneedleone glued",
        "Needle_One \u{212a}elvin gla\u{17f}s fook\u{212a}",
        r#"{"msg":"esc\u0041ped \"quoted\" value","path":"C:\\temp\\new","n":7}"#,
        r#"a=1 path="C:\temp\" who="o\"brien x""#,
        "from 110.1.2.34 to 10.1.2.3. via 5.10.1.2.3 oid 1.3.6.1.4.1",
        "src=::ffff:10.9.8.7 dst=[::ffff:0a09:0807]:80 a=1",
        "src=[10.77.1.1] dst=10.77.1.2:80:X1 b=2",
        "100%_sure under_score back\\slash caf\u{e9}s",
        "ab cd ef 12",
        "peer 2001:0DB8:0:0:0:0:0:1 up, src:2001:db8::2:443 x=2001:db8::1:51234:X0 a=1",
        "mac 02-00-5E-aa-bb-cc then 0200.5eaa.bbcc and 02005eaabbcc",
        "IN=eth0 MAC=02:00:5e:aa:bb:cd:02:00:5e:aa:bb:cc:08:00 SRC=172.31.9.9 DST=2001:db8:7::9 smac=02:00:5e:aa:bb:cc",
        "ver 10.1.2.3.4 x10.1.2.3 210.1.2.3 10.1.2.35 999.1.2.3",
        "std::string 12:00:05 dead::beef fe80::1%eth0",
    ];
    for (i, o) in odd.iter().enumerate() {
        // spread them through the segment, between blocks of ordinary lines
        t += &lines(30_000 + i * 3000..33_000 + i * 3000);
        t += o;
        t.push('\n');
    }
    t += &format!("{} longterm tail\n", "z".repeat(5000));
    t += &format!("{} blob\n{}\n", long_term(), lines(70_000..73_000));
    t
}

#[tokio::test(flavor = "multi_thread")]
async fn index_never_changes_answers() {
    let d = Dir::new();
    d.write("a.log", awkward());
    d.write("b.log", "2026-08-01 00:00:00 later sshd[9]: session opened for bob\n");
    d.ingest_with(|o| {
        o.rules = RuleSet::parse(
            "[[rule]]\nname='cut'\ncontains='glued'\nregex='prefix(?<inner>needle)one'\nset={vendor='zebra corp'}\n",
        )
        .unwrap()
    });
    let queries = [
        "needle", "eedle-on", "needle-one", "NEEDLE", "has needle", "has needle-one", "has prefixneedleone", "inner=needle",
        "inner has needle", "vendor=\"zebra corp\"", "vendor has zebra", "vendor=zeb*", "kelvin", "has kelvin", "glass",
        "fook", "has fook", "escAped", "msg=\"escAped \\\"quoted\\\" value\"", "path=\"C:\\temp\\new\"", "new", "who=*brien*",
        "10.1.2.3", "\"10.1.2.3\"", "\"0.1.2.3\"", "\"10.1.2.3.\"", "\"10.1.2.3 \"", "\".1.2.3\"", "\"10.1.2.3.4\"", "\"99.1.2.3\"",
        "\"to 10.1.2.3\"", "has \"to 10.1.2.3\"", "\"SRC=172.31.9.9\"", "\"2.31.9.9 \"", "\"72.31.9\"", "\"0.0.3.7\"", "\"10.0.3.\"",
        "10.0.3.7", "10.0.3.0/24", "172.31.0.0/16", "0.0.0.0/0", "::/0", "2001:db8::1", "2001:db8::2", "has 2001:DB8:0::1", "2001:db8::/32",
        "2001:db8:7::/48", "x=2001:db8::1", "dst=2001:db8:7::9", "dst=2001:db8::/32", "dead::beef", "fe80::1", "\"2001:db8::2\"",
        "02:00:5e:aa:bb:cc", "02-00-5e-aa-bb-cc", "0200.5eaa.bbcc", "has 02005eaabbcc", "mac=02:00:5e:aa:bb:cd", "smac=0200.5eaa.bbcc",
        "smac!=0200.5eaa.bbcc", "\"02:00:5e:aa:bb:cc\"", "-10.0.3.0/24 n=12345", "10.9.8.7", "has (10.9.8.7,2001:db8::1,needle)",
        "has 10.1.2.3", "has 110.1.2.34", "10.1.2", "0.1.2.3", "has 1.3.6.1.4.1", "1.3.6.1",
        "src=10.9.8.7", "src=10.9.0.0/16", "dst=10.9.0.0/16", "src=10.77.0.0/16", "src=10.77.1.1", "dst=10.77.1.2",
        "dst=10.77.1.2/32", "src_ip=10.0.3.7", "src=10.0.3.7", "src=10.0.3.0/24", "src=@private", "src=10.0.0.0/8",
        "100%_sure", "under_score", "back\\slash", "caf\u{e9}s", "ab", "ef 12", "has ab", "zzzz", "longterm", "has longterm",
        "n=12345", "n=(12345,54321,5)", "n=1234*", "n=*2345", "n=1*45", "n>59990", "msg=\"hit 777\"", "msg has 777",
        "msg has (777,888)", "msg~^hit.777$", "action=deny n=12340", "action=deny -n=12340", "action!=deny", "NOT has hit",
        "n=5 OR n=6 OR has needle", "n=5 OR ab", "has bob", "host=later", "_app=sshd has opened", "_severity=info n=77",
        "(n=5 OR n=6) (msg has 5 OR msg has 6)", "nosuchthinganywhere", "has nosuchthinganywhere", "_file=*b.log", "_rule=cut",
        "_time>=\"2026-07-31\"", "_time>=\"2026-07-31\" has bob", "_time<\"2026-07-04 12:00:10\"", "_time=\"2026-07-04 12:00:05\" n=5",
    ];
    let long = long_term();
    let pieces = [
        long.clone(), format!("has {long}"), format!("{long} blob"), format!("has {}", &long[..200]), long[..130].into(), long[90..140].into(),
        long[777..1300].into(), long[1500..].into(), format!("{}*", &long[..150]), format!("{} blob", &long[1000..]), "zzzzzzzzzz".into(),
        format!("_msg={long}"), format!("_msg=*{}*", &long[300..500]), format!("_msg={}*", &long[..300]),
    ];
    let queries: Vec<&str> = queries.into_iter().chain(pieces.iter().map(String::as_str)).collect();
    let sql = [
        "contains(_raw, 'eedle')", "starts_with(_msg, 'hit 77')", "_msg LIKE 'hit 7_7'", "_msg NOT LIKE 'hit%'", "has_term(_raw, 'needle') IS NOT TRUE",
        "'12345' = n", "n IN ('5','77')", "n NOT IN ('5','77')", "upper(n) = '5'", "concat(n, 'x') = '5x'", "_raw LIKE '%a\\bc%'",
        "n = '5' AND n IS NOT NULL", "CASE WHEN n = '5' THEN true ELSE action = 'deny' END", "n BETWEEN '777' AND '778'",
    ];
    async fn all(e: &Engine, queries: &[&str], sql: &[&str]) -> Vec<(String, String)> {
        let mut out = vec![];
        for s in queries {
            let rows = e.search(&q(s), &[], 40, 0, true).await.unwrap_or_else(|x| panic!("{s}: {x}"));
            out.push((s.to_string(), format!("{} {}", count(e, s).await, serde_json::to_string(&rows).unwrap())));
        }
        for s in sql {
            let t = e.sql(&format!("SELECT count(*), min(_offset), sum(_offset) FROM events WHERE {s}"), 9).await.unwrap();
            out.push((s.to_string(), format!("{:?}", t.rows)));
        }
        out
    }
    let plain = all(&d.engine(), &queries, &sql).await;
    let hits = |s: &str| plain.iter().find(|p| p.0 == s).unwrap().1.split(' ').next().unwrap().parse::<u64>().unwrap();
    for (s, n) in [
        ("has needle", 2), ("needle", 3), ("inner=needle", 1), ("has kelvin", 1), ("has fook", 0), ("fook", 1), ("has 10.1.2.3", 1),
        ("10.1.2.3", 1), ("\"10.1.2.3\"", 2), ("2001:db8::1", 1), ("0200.5eaa.bbcc", 2), ("mac=02:00:5e:aa:bb:cd", 1),
        ("2001:db8::/32", 2), ("172.31.0.0/16", 1), ("src=10.9.0.0/16", 1), ("dst=10.9.0.0/16", 1), ("n=12345", 1), ("has bob", 1), ("msg has (777,888)", 2), (&long, 1), (&pieces[1], 1), (&pieces[3], 0), (&pieces[6], 1), (&pieces[9], 1),
    ] {
        assert_eq!(hits(s), n, "{s}");
    }
    let built = d.index();
    assert!(built >= 2 && d.index() == 0, "rebuilds only what's missing");
    let same = |a: &[(String, String)], b: &[(String, String)]| {
        for (a, b) in a.iter().zip(b) {
            assert_eq!(a, b);
        }
    };
    same(&plain, &all(&d.engine(), &queries, &sql).await);

    // damage every index file in turn: answers must not change, and nothing may panic
    let files: Vec<PathBuf> = std::fs::read_dir(d.0.join("case/segments")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "idx")).collect();
    assert_eq!(files.len(), built);
    let some = ["needle", "has needle", "n=12345", "src=10.0.3.0/24", "has bob"];
    let want: Vec<_> = plain.iter().filter(|p| some.contains(&p.0.as_str())).cloned().collect();
    let mut order = some.to_vec();
    order.sort_by_key(|s| plain.iter().position(|p| p.0 == *s));
    for damage in 0..5 {
        let goods: Vec<_> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
        for (i, f) in files.iter().enumerate() {
            let good = &goods[i];
            let mut bad = good.clone();
            match damage {
                0 => bad.truncate(good.len() / 2),
                1 => bad.clear(),
                2 => bad.iter_mut().skip(8).step_by(97).for_each(|b| *b ^= 0x55),
                3 => { let n = bad.len(); bad[n - 12] ^= 1 }
                _ => bad = goods[(i + 1) % goods.len()].clone(), // another segment's
            }
            std::fs::write(f, &bad).unwrap();
        }
        same(&want, &all(&d.engine(), &order, &[]).await);
        assert_eq!(d.index(), built, "damage {damage}");
        for f in &files {
            std::fs::remove_file(f).unwrap();
        }
        d.index();
    }
    let c = d.case();
    assert_eq!(crate::index::remove(&c, &c.lock().unwrap()).unwrap(), built);
    same(&want, &all(&d.engine(), &order, &[]).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn generated_logs_are_exact_repeatable_and_searchable() {
    use crate::generate::{Kind, Options, parse_start, run};
    let d = Dir::new();
    let opts = |workers| Options {
        size: 12_345_678,
        files: 2,
        start: parse_start("2026-07-01").unwrap(),
        days: 3.0,
        seed: 5,
        sources: vec![],
        messy: 1.0,
        plant: Some("planted-marker 203.0.113.77".into()),
        plant_count: 13,
        workers: Some(workers),
    };
    let a = run(&d.0.join("logs"), &opts(8), true).unwrap();
    let b = run(&d.0.join("again"), &opts(1), true).unwrap();
    assert_eq!(a.counts, b.counts);
    let read = |m: &crate::generate::Made| m.files.iter().map(|f| std::fs::read(f).unwrap()).collect::<Vec<_>>();
    let (x, y) = (read(&a), read(&b));
    assert!(x == y, "same options, same bytes, whatever the thread count");
    assert_eq!(x.iter().map(Vec::len).sum::<usize>(), 12_345_678);
    assert!(run(&d.0.join("logs"), &opts(1), true).is_err(), "never overwrites");
    let other = run(&d.0.join("other"), &Options { seed: 6, ..opts(4) }, true).unwrap();
    assert!(read(&other) != x);

    d.ingest_with(|_| {});
    d.index();
    let e = d.engine();
    assert_eq!(count(&e, "").await, a.counts["lines"]);
    assert_eq!(count(&e, "has planted-marker").await, 13);
    assert_eq!(count(&e, "has 203.0.113.77 planted-marker").await, 13);
    // every source is understood: undamaged lines have the right time
    for k in <Kind as clap::ValueEnum>::value_variants() {
        let dir = Dir::new();
        let o = Options { size: 300_000, files: 1, sources: vec![*k], messy: 0.0, plant: None, plant_count: 0, ..opts(2) };
        let m = run(&dir.0.join("logs"), &o, true).unwrap();
        dir.ingest_with(|o| o.year = Some(2026));
        let e = dir.engine();
        let good = count(&e, "_time>=2026-07-01 _time<\"2026-07-04 00:00:01\"").await;
        let (lines, messy) = (m.counts["lines"], m.counts["messy"]);
        assert!(good >= lines - messy && good <= lines && messy <= 1, "{k:?}: {good} of {lines}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn limited_export_keeps_only_used_columns() {
    let d = Dir::new();
    d.write("a.log", "2026-07-04 12:00:00 h app[1]: aa=1 bb=2\n2026-07-04 12:00:01 h app[1]: bb=3 cc=4\n2026-07-04 12:00:02 h app[1]: dd=5 ee=6\n");
    d.ingest_with(|_| {});
    let e = d.engine();
    let extra = |t: &crate::engine::Table| t.columns[crate::case::BUILTIN.len()..].join(",");
    let t = e.search_table(&q("bb=*"), 10, true).await.unwrap();
    assert_eq!(t.columns[..crate::case::BUILTIN.len()], crate::case::BUILTIN);
    assert_eq!(extra(&t), "bb,aa,cc");
    let bb: Vec<_> = t.rows.iter().map(|r| r[crate::case::BUILTIN.len()].as_str().unwrap()).collect();
    assert_eq!(bb, ["2", "3"]);
    assert_eq!(extra(&e.search_table(&q(""), 1, false).await.unwrap()), "dd,ee");
    let none = e.search_table(&q("nosuchtext"), 5, true).await.unwrap();
    assert_eq!((none.rows.len(), extra(&none).as_str()), (0, ""));
}

/// Limited searches read time in stretches. They must return exactly what one big query does.
#[tokio::test(flavor = "multi_thread")]
async fn newest_first_returns_the_same_events() {
    let d = Dir::new();
    d.write("a.log", lines(0..60_000));
    d.write("b.log", lines(20_000..50_000)); // overlaps in time, so there are ties
    d.write("c.log", format!("no time here n=1 x=2\n2031-01-01 00:00:00 h app[1]: n=2 x=3\n{}", lines(100..20_000)));
    d.write("d.log", "nothing dated n=5 x=2\nor here n=6 x=2\n");
    d.ingest_with(|_| {});
    let mut e = d.engine();
    assert!(e.snapshot().commits.iter().map(|c| c.segments.len()).sum::<usize>() > 8);
    let day = |s| Some(crate::timeparse::user_input(s).unwrap());
    let filters = [
        q(""), q("n=777"), q("action=deny"), q("n=(1,2,5,6)"), q("nosuchthing"), q("x=*"), q("_time>=2031-01-01"),
        Filter { q: "action=deny".into(), from: day("2026-07-04 12:10:00"), to: day("2026-07-04 14:00:00"), ..q("") },
        Filter { q: "".into(), from: day("2030-01-01"), ..q("") },
    ];
    for index in [false, true] {
        if index {
            d.index();
        }
        for (i, f) in filters.iter().enumerate() {
            for oldest in [false, true] {
                for (limit, offset) in [(1, 0), (100, 0), (100, 37), (5000, 0), (7, 9000), (usize::MAX >> 1, 0)] {
                    if limit > 1_000_000 && i != 3 {
                        continue; // everything: once is enough
                    }
                    let plain = e.sql(&e.search_sql(f, &[], Some(limit), offset, oldest).unwrap(), limit).await.unwrap();
                    for first in [1, 3, 1000] {
                        e.first_window = first;
                        let (schema, mut s) = e.search_stream(f, &[], Some(limit), offset, oldest).await.unwrap();
                        assert_eq!(schema.fields().len(), plain.columns.len());
                        let mut got = vec![];
                        while let Some(b) = futures::StreamExt::next(&mut s).await {
                            got.extend(crate::engine::rows(&b.unwrap()).unwrap());
                        }
                        assert!(got == plain.rows, "filter {i} oldest={oldest} limit={limit} offset={offset} first={first}: {} vs {}", got.len(), plain.rows.len());
                    }
                }
            }
        }
    }
}

fn sigma(yaml: &str) -> crate::sigma::Rules {
    let mut r = crate::sigma::Rules { map: crate::sigma::Mapping::load(None).unwrap(), ..Default::default() };
    r.add_text("test.yml", yaml);
    assert!(r.problems.is_empty(), "{}", r.problems[0].why);
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn detection_rules() {
    let d = Dir::new();
    d.write("a.log", lines(0..3000));
    d.write("b.log", "<13>Jul  4 13:00:00 web sshd[5]: Corrupted MAC on input\n<13>Jul  4 13:00:00 web other[5]: corrupted mac on input\n{\"path\":\"C:\\\\Temp\\\\evil.exe\",\"Cased\":\"AbC\"}\n");
    d.ingest();
    let rule = |title: &str, source: &str, detection: &str| format!("title: {title}\nlogsource: {{{source}}}\ndetection:\n{detection}\n---\n");
    let cases = [
        ("s: {action: DENY}\n  condition: s", "", 300),
        ("s: {n|lt: 10}\n  f: {action: allow}\n  condition: s and not f", "", 1),
        ("s: {msg|contains: 'IT 29', msg|endswith: '9'}\n  condition: s", "", 3), // 299, 2909..2999 too: see below
        ("s: {src_ip|cidr: 10.0.0.0/24}\n  condition: s", "", 256),
        ("s: ['corrupted MAC on']\n  condition: s", "product: linux, service: sshd", 1),
        ("s: ['corrupted MAC on']\n  condition: s", "product: toaster", 2),
        ("s: {path|endswith: '\\EVIL.exe'}\n  condition: s", "", 1),
        ("s: ['C:\\Temp\\evil']\n  condition: s", "", 1),
        ("s: {cased|cased: abc}\n  condition: s", "", 0),
        ("s: {cased|cased: AbC}\n  condition: s", "", 1),
        ("s: {cased|re: ^Ab}\n  condition: s", "", 1),
        ("s: {action: null}\n  condition: s", "", 3),
        ("s: {action|exists: true}\n  condition: s", "", 3000),
        ("s: {action|neq: deny}\n  condition: s", "", 2700),
        ("s: {n: 5}\n  condition: s", "", 1),
        ("s: {n: '29?'}\n  condition: s", "", 10),
        ("s: {_level: 5}\n  condition: s", "", 2),
        ("a1: {n: 5}\n  a2: {n: 6}\n  condition: 1 of a*", "", 2),
    ];
    let yaml: String = cases.iter().enumerate().map(|(i, (d, s, _))| rule(&format!("r{i}"), s, &format!("  {d}"))).collect();
    let rules = sigma(&yaml);
    for indexed in [false, true] {
        if indexed {
            d.index();
        }
        let e = d.engine();
        let r = crate::detect::run(&e, &rules, &q(""), None, |_, _| {}).await.unwrap();
        assert!(r.problems.is_empty() && r.not_applicable.is_empty() && r.ran == cases.len(), "{:?} {:?}", r.problems, r.not_applicable);
        for (i, (det, _, want)) in cases.iter().enumerate() {
            let got = r.hits.iter().find(|h| h.title == format!("r{i}")).map_or(0, |h| h.count);
            let want = if i == 2 { (0..3000).filter(|n| n.to_string().starts_with("29") && n % 10 == 9).count() as u64 } else { *want };
            assert_eq!(got, want, "{det}");
            // the search behind "show events" agrees
            let f = Filter { rule: Some(crate::detect::events_of(&rules, i, &e.snapshot().columns).unwrap()), ..q("") };
            assert_eq!(e.histogram(&f, 10).await.unwrap().total, want, "{det}");
            assert_eq!(e.search(&f, &[], 5000, 0, false).await.unwrap().len() as u64, want, "{det}");
        }
        let r = crate::detect::run(&e, &rules, &q("n<100"), None, |_, _| {}).await.unwrap();
        assert_eq!(r.hits.iter().find(|h| h.title == "r0").unwrap().count, 10);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn correlations() {
    let d = Dir::new();
    let mut log = String::new();
    let mut add = |s: u32, text: &str| log += &format!("<13>Jul  4 12:{:02}:{:02} web app[1]: {text}\n", s / 60, s % 60);
    for i in 0..12 {
        add(i, &format!("ev=fail src=10.0.0.1 usr=u{} x=1", i % 3)); // twice five, two left over; only three users
        add(i * 60, &format!("ev=fail src=10.0.0.2 usr=v{i} x=1")); // slow
    }
    add(20, "ev=ok src=10.0.0.1 who=u0 x=1");
    add(700, "ev=ok src=10.0.0.3 who=v11 x=1");
    add(710, "ev=fail src=10.0.0.3 usr=v11 x=1"); // wrong way round
    add(5, "ev=fail nosrc=1 usr=u0");
    d.write("a.log", log);
    d.ingest();
    let base = "title: f\nname: fail\ndetection: {s: {ev: fail}, condition: s}\n---\ntitle: o\nname: ok\ndetection: {s: {ev: ok}, condition: s}\n---\n";
    let e = d.engine();
    for (c, want, group) in [
        ("type: event_count, rules: [fail], group-by: [src], timespan: 10s, condition: {gte: 5}", 2, "src=10.0.0.1"),
        ("type: event_count, rules: [fail], group-by: [src], timespan: 10m, condition: {gt: 10}", 2, "src=10.0.0.1"),
        ("type: event_count, rules: [fail], timespan: 1s, condition: {gte: 3}", 2, ""),
        ("type: value_count, rules: [fail], group-by: [src], timespan: 10s, condition: {field: usr, gte: 3}", 4, "src=10.0.0.1"),
        ("type: value_count, rules: [fail], group-by: [src], timespan: 10s, condition: {field: usr, gte: 4}", 0, ""),
        ("type: temporal, rules: [fail, ok], group-by: [src], timespan: 30s", 2, "src=10.0.0.1"),
        ("type: temporal_ordered, rules: [fail, ok], group-by: [src], timespan: 30s", 1, "src=10.0.0.1"),
        ("type: temporal_ordered, rules: [fail, ok], group-by: [src], timespan: 5s", 0, ""),
        ("type: temporal_ordered, rules: [fail, ok], group-by: [u], aliases: {u: {fail: usr, ok: who}}, timespan: 1m", 2, "u=u0"),
    ] {
        let rules = sigma(&format!("{base}title: c\nlevel: high\ncorrelation: {{{c}}}"));
        let r = crate::detect::run(&e, &rules, &q(""), None, |_, _| {}).await.unwrap();
        assert!(r.not_applicable.is_empty(), "{c}: {:?}", r.not_applicable);
        assert!(r.hits.iter().all(|h| h.title != "f"), "the rules it builds on aren't reported");
        let hit = r.hits.iter().find(|h| h.title == "c");
        assert_eq!(hit.map_or(0, |h| h.count), want, "{c}: {:?}", hit.map(|h| &h.groups));
        if !group.is_empty() {
            assert!(hit.unwrap().groups.iter().any(|g| g.0 == group), "{c}: {:?}", hit.unwrap().groups);
        }
    }
    let rules = sigma("title: c\ncorrelation: {type: event_count, rules: [nope], timespan: 1s, condition: {gte: 1}}");
    let r = crate::detect::run(&e, &rules, &q(""), None, |_, _| {}).await.unwrap();
    assert!(r.not_applicable[0].1.contains("isn't loaded: nope"));
}

#[tokio::test(flavor = "multi_thread")]
async fn indicators() {
    use crate::ioc;
    let d = Dir::new();
    let mut log = lines(0..60_000);
    for (i, l) in [
        "dns query: www.Evil.example from 10.9.0.1",
        "dns query: notevil.example evil.example.org",
        "GET /r?u=http%3A%2F%2Fevil.example%2Fx and %2f203.0.113.9 or %20203.0.113.8",
        r#"{"msg":"visited\tevil.example","x":1}"#,
        "dns (3)www(4)evil(7)example(0)",
        "peer 2001:0DB8:0:0:0:0:0:1 and ::ffff:203.0.113.9",
        "short t.co here",
        "ptr 9.8.7.6.5.evil.test q 1.2.3.4.dead.test",
        "xn--bcher-kva.example B\u{fc}cher.example",
        "2001:db8:7::1 no time",
    ]
    .iter()
    .enumerate()
    {
        log += l;
        log.push('\n');
        log += &lines(60_000 + i * 3000..63_000 + i * 3000);
    }
    d.write("a.log", log);
    d.ingest();
    let small = "evil[.]example\tc2\n203.0.113[.]9\tloader\n203.0.113.8\n10.0.3.7\n10.9.0.0/16\n2001:db8::1\n2001:db8:7::/48\nb\u{fc}cher.example\n8.7.6.5.evil.test\n3.4.dead.test\nnope.example";
    let short = format!("{small}\nt.co");
    // enough of them to take the paths meant for long lists
    let long = format!("{small}\n{}", (0..9000).map(|i| format!("192.168.{}.{}\nhost{i}.nowhere.test\n172.{}.{}.0/24\n", i / 250, i % 250, 16 + i % 16, i / 16 % 256)).collect::<String>());
    let want = [
        ("evil.example", 4), ("203.0.113.9", 2), ("203.0.113.8", 1), ("10.0.3.7", 0), ("10.9.0.0/16", 1), ("2001:db8::1", 1),
        ("2001:db8:7::/48", 1), ("b\u{fc}cher.example", 1), ("8.7.6.5.evil.test", 1), ("3.4.dead.test", 1),
    ];
    let mut before = vec![];
    for indexed in [false, true] {
        if indexed {
            d.index();
        }
        let e = d.engine();
        for (n, text) in [small, &short, &long].into_iter().enumerate() {
            let mut l = ioc::List::default();
            l.add_text("t", text);
            assert!(l.problems.is_empty(), "{:?}", l.problems);
            let key = ioc::register(l.into()).unwrap();
            let r = ioc::run(&e, &key, &q("")).await.unwrap();
            for (name, want) in want {
                let want = if name == "10.0.3.7" { (0..90_000).filter(|i| i / 256 % 256 == 3 && i % 256 == 7).count() as u64 } else { want };
                let h = r.hits.iter().find(|h| h.name == name).unwrap_or_else(|| panic!("{name} not found, list {n}, index {indexed}"));
                assert_eq!(h.count, want, "{name}, list {n}, index {indexed}");
                let f = Filter { ioc: Some(h.key.clone()), ..q("") };
                let rows = e.search(&f, &[], 5000, 0, false).await.unwrap();
                assert_eq!(rows.len() as u64, want, "{name}");
                assert!(rows.iter().all(|r| r["_ioc"].as_str().unwrap().starts_with(name)), "{name}");
            }
            assert_eq!(r.hits.iter().any(|h| h.name == "t.co"), n == 1);
            assert_eq!(r.hits.len(), want.len() + usize::from(n == 1));
            let f = Filter { ioc: Some(key.clone()), ..q("") };
            assert_eq!(e.histogram(&f, 10).await.unwrap().total, r.events);
            let raw = e.search(&f, &["_raw".into()], 5, 0, false).await.unwrap();
            assert!(raw.iter().all(|r| r.len() == 1), "raw output stays as it was");
            let none = ioc::run(&e, &key, &q("action=deny n=1")).await.unwrap();
            assert_eq!((none.events, none.hits.len()), (0, 0));
            let all = serde_json::to_string(&r.hits.iter().map(|h| (&h.name, h.count, &h.first, &h.last)).collect::<Vec<_>>()).unwrap();
            if indexed { assert_eq!(before[n], all) } else { before.push(all) }
        }
        // the index is really used, except where a name is too short for it
        let plan = |k: String| { let e = &e; async move { e.sql(&format!("EXPLAIN SELECT _raw FROM events WHERE ioc_match(_raw, '{k}')"), 99).await.map(|t| format!("{:?}", t.rows)) } };
        let mut l = ioc::List::default();
        l.add_text("t", "nope.example\n192.0.2.200");
        let plan = plan(ioc::register(l.into()).unwrap()).await.unwrap();
        assert_eq!(plan.contains("EmptyExec"), indexed, "{plan}");
    }
    let e = d.engine();
    for bad in ["999999", "1:99999999", "x'; DROP", ""] {
        assert!(e.search(&Filter { ioc: Some(bad.into()), ..q("") }, &[], 5, 0, false).await.is_err());
    }
    let mut u16le = vec![0xff, 0xfe];
    u16le.extend("evil[.]example\tc2\r\n".encode_utf16().flat_map(u16::to_le_bytes));
    let l = ioc::List::load(&[d.write("l.txt", u16le)]).unwrap();
    assert_eq!((l.iocs[0].name.as_str(), l.iocs[0].label.as_str()), ("evil.example", "c2"));
}
