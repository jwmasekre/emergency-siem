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
