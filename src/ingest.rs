//! Bulk ingest: readers stream (and decompress, and hash) files into chunks cut at line
//! boundaries; workers parse each chunk into one Parquet segment; the main thread commits
//! a unit (one large file, or a group of small ones) once all its chunks are written.

use crate::case::{self, Case, Commit, Segment, Source};
use crate::parse::{self, Event, SEVERITIES};
use crate::rules::RuleSet;
use crate::timeparse::TimeCtx;
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use datafusion::arrow::array::{ArrayBuilder, ArrayRef, Int8Builder, Int64Builder, StringBuilder, TimestampMicrosecondBuilder};
use datafusion::arrow::datatypes::{Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::basic::{Compression, Encoding, ZstdLevel};
use datafusion::parquet::file::properties::{EnabledStatistics, WriterProperties};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// Files smaller than this are grouped, so thousands of tiny logs don't become thousands of segments.
const SMALL: u64 = 32 << 20;
/// Distinct extracted fields that get their own column. Past this they go to `_extra`,
/// so junk (or an attacker) can't blow up the schema.
const MAX_COLUMNS: usize = 500;

pub struct Options {
    pub tz: Tz,
    pub year: Option<i32>,
    pub rules: RuleSet,
    pub rules_name: Option<String>,
    pub force: bool,
    pub workers: Option<usize>,
    pub chunk_mb: usize,
    pub quiet: bool,
}

#[derive(Default, Debug)]
pub struct Summary {
    pub files: usize,
    pub events: u64,
    pub undated: u64,
    pub bytes: u64,
    pub skipped: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub parsers: BTreeMap<String, u64>,
}

#[derive(Clone)]
struct Planned {
    path: PathBuf,
    display: String,
    size: u64,
    mtime: DateTime<Utc>,
    start: u64,
}

/// Text from one file inside a chunk.
struct Part {
    file: Arc<str>,
    file_name: Arc<str>,
    source: usize,
    base: u64,
    mtime: DateTime<Utc>,
    range: std::ops::Range<usize>,
}

struct Chunk {
    unit: usize,
    data: Vec<u8>,
    parts: Vec<Part>,
}

enum Msg {
    Segment { unit: usize, segment: Option<Segment>, per_source: HashMap<usize, u64> },
    UnitRead { unit: usize, chunks: usize, sources: Vec<Source> },
}

// ---------------------------------------------------------------- planning

fn walk(inputs: &[PathBuf], case_dir: &Path, sum: &mut Summary) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for input in inputs {
        let root = fs::canonicalize(input).with_context(|| format!("cannot open {}", input.display()))?;
        for e in walkdir::WalkDir::new(&root).sort_by_file_name() {
            match e {
                Ok(e) if e.file_type().is_file() => {
                    let p = case::plain_path(e.path());
                    // a case stored next to its logs must not ingest itself
                    if !p.starts_with(case_dir) && seen.insert(p.clone()) {
                        out.push(p);
                    }
                }
                Ok(_) => {}
                Err(e) => sum.warnings.push(format!("unreadable: {e}")),
            }
        }
    }
    Ok(out)
}

fn hash_prefix(path: &Path, len: u64) -> io::Result<String> {
    let mut f = File::open(path)?.take(len);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(hex(h)),
            n => h.update(&buf[..n]),
        }
    }
}

fn hex(h: Sha256) -> String {
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Decide what to read. Identical content is skipped; a log that grew is resumed.
fn plan(paths: Vec<PathBuf>, commits: &[Commit], force: bool, sum: &mut Summary) -> Vec<Planned> {
    let known: Vec<&Source> = commits.iter().flat_map(|c| &c.sources).collect();
    let mut by_path: HashMap<&str, &Source> = HashMap::new();
    let mut known_hashes: HashMap<&str, &str> = HashMap::new();
    let mut known_sizes: HashSet<u64> = HashSet::new();
    for s in &known {
        by_path.insert(&s.path, s); // later commits win
        known_hashes.insert(&s.sha256, &s.path);
        known_sizes.insert(s.size);
    }

    let mut files = Vec::new();
    let mut size_count: HashMap<u64, usize> = HashMap::new();
    for path in paths {
        let display = path.to_string_lossy().into_owned();
        match fs::metadata(&path) {
            Ok(m) if m.len() == 0 => sum.skipped.push((display, "empty".into())),
            Ok(m) => {
                *size_count.entry(m.len()).or_default() += 1;
                let mtime = m.modified().map(DateTime::<Utc>::from).unwrap_or_else(|_| Utc::now());
                files.push(Planned { path, display, size: m.len(), mtime, start: 0 });
            }
            Err(e) => sum.warnings.push(format!("{display}: {e}")),
        }
    }
    if force {
        return files;
    }

    // equal sizes are the only way two files can be identical, so only those get hashed up front
    let needs_hash: Vec<usize> = (0..files.len())
        .filter(|&i| size_count[&files[i].size] > 1 || known_sizes.contains(&files[i].size))
        .collect();
    let hashes: Mutex<HashMap<usize, String>> = Mutex::default();
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4.min(needs_hash.len()) {
            s.spawn(|| {
                while let Some(&i) = needs_hash.get(next.fetch_add(1, Relaxed)) {
                    if let Ok(h) = hash_prefix(&files[i].path, u64::MAX) {
                        hashes.lock().unwrap().insert(i, h);
                    }
                }
            });
        }
    });
    let hashes = hashes.into_inner().unwrap();

    let mut out: Vec<Planned> = Vec::new();
    let mut run_hashes: HashMap<&str, String> = HashMap::new();
    for (i, mut f) in files.into_iter().enumerate() {
        if let Some(h) = hashes.get(&i) {
            if let Some(p) = known_hashes.get(h.as_str()) {
                sum.skipped.push((f.display, format!("already ingested ({p})")));
                continue;
            }
            if let Some(p) = run_hashes.get(h.as_str()) {
                sum.skipped.push((f.display, format!("identical to {p}")));
                continue;
            }
            run_hashes.insert(h, f.display.clone());
        }
        if let Some(prev) = by_path.get(f.display.as_str()) {
            let grew = prev.resumable && f.size > prev.size;
            if grew && hash_prefix(&f.path, prev.size).is_ok_and(|h| h == prev.sha256) {
                f.start = prev.size;
            } else {
                sum.warnings.push(format!(
                    "{}: different content was ingested from this path before; ingesting it as a new file",
                    f.display
                ));
            }
        }
        out.push(f);
    }
    out
}

// ---------------------------------------------------------------- reading

/// Hashes everything read through it.
struct Hashing<R> {
    inner: R,
    state: Arc<Mutex<(Sha256, u64)>>,
    progress: Arc<Progress>,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let mut s = self.state.lock().unwrap();
        s.0.update(&buf[..n]);
        s.1 += n as u64;
        self.progress.bytes.fetch_add(n as u64, Relaxed);
        Ok(n)
    }
}

#[derive(Default)]
struct Progress {
    bytes: AtomicU64,
    events: AtomicU64,
    done: AtomicBool,
}

enum Kind {
    Plain,
    Utf16,
    Gzip,
    Zstd,
    Bzip2,
    Zip,
    Unsupported(&'static str),
}

fn sniff(head: &[u8]) -> Kind {
    match head {
        [0x1f, 0x8b, ..] => Kind::Gzip,
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Kind::Zstd,
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41, ..] => Kind::Bzip2,
        [b'P', b'K', 3, 4, ..] => Kind::Zip,
        [0xff, 0xfe, ..] | [0xfe, 0xff, ..] => Kind::Utf16,
        [b'7', b'z', 0xbc, 0xaf, ..] => Kind::Unsupported("7z archive; extract it first"),
        [0xfd, b'7', b'z', b'X', b'Z', ..] => Kind::Unsupported("xz file; extract it first"),
        h if h.get(257..262) == Some(b"ustar") => Kind::Unsupported("tar archive; extract it first"),
        h if memchr::memchr(0, h).is_some() => Kind::Unsupported("binary file"),
        _ => Kind::Plain,
    }
}

/// Read until `buf` is full or EOF.
fn fill(r: &mut dyn Read, buf: &mut Vec<u8>, target: usize) -> io::Result<bool> {
    let want = target.saturating_sub(buf.len()) as u64;
    let got = r.take(want).read_to_end(buf)? as u64;
    Ok(got < want)
}

struct UnitReader<'a> {
    unit: usize,
    chunk_size: usize,
    tx: &'a mpsc::SyncSender<Chunk>,
    pending: Chunk,
    chunks: usize,
}

impl UnitReader<'_> {
    fn flush(&mut self) -> Result<()> {
        let c = std::mem::replace(&mut self.pending, Chunk { unit: self.unit, data: Vec::new(), parts: Vec::new() });
        if !c.parts.is_empty() {
            self.chunks += 1;
            self.tx.send(c).map_err(|_| anyhow!("ingest stopped"))?;
        }
        Ok(())
    }

    /// Stream text into chunks that end on a line boundary. The outer error is fatal;
    /// the inner one is a problem with this file only.
    fn text(&mut self, r: &mut dyn Read, f: &Planned, name: &str, source: usize, mut base: u64) -> Result<io::Result<()>> {
        let file: Arc<str> = name.into();
        let file_name: Arc<str> = name.rsplit(['/', '\\', '!']).next().unwrap_or(name).into();
        // text already pending from earlier small files; this file's part starts after it
        let mut start = self.pending.data.len();
        loop {
            let res = fill(r, &mut self.pending.data, self.chunk_size);
            // on a read error, still keep what came before it
            let eof = !matches!(res, Ok(false));
            let mut end = self.pending.data.len();
            if !eof {
                if let Some(n) = memchr::memrchr(b'\n', &self.pending.data[start..]) {
                    end = start + n + 1;
                } else if start > 0 {
                    end = start; // nothing complete yet: move it all to the next chunk
                }
                // else: no newline in a whole chunk, so split mid-line rather than buffer without bound
            }
            if end > start {
                self.pending.parts.push(Part {
                    file: file.clone(),
                    file_name: file_name.clone(),
                    source,
                    base,
                    mtime: f.mtime,
                    range: start..end,
                });
                base += (end - start) as u64;
            }
            if eof {
                return Ok(res.map(|_| ()));
            }
            let carry = self.pending.data.split_off(end);
            self.flush()?;
            self.pending.data = carry;
            start = 0;
        }
    }

    fn file(&mut self, f: &Planned, source: usize, progress: &Arc<Progress>) -> Result<Source, FileError> {
        let state = Arc::new(Mutex::new((Sha256::new(), 0u64)));
        let raw = File::open(&f.path).map_err(FileError::skip)?;
        let mut raw = BufReader::with_capacity(1 << 20, Hashing { inner: raw, state: state.clone(), progress: progress.clone() });
        let kind = sniff(peek(&mut raw).map_err(FileError::skip)?);
        let mut src = Source {
            path: f.display.clone(),
            mtime: f.mtime.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            start_offset: f.start,
            ..Default::default()
        };

        let outcome = match kind {
            Kind::Unsupported(why) => return Err(FileError::Skip(why.into())),
            Kind::Plain => {
                src.resumable = true;
                io::copy(&mut (&mut raw).take(f.start), &mut io::sink()).map_err(FileError::skip)?;
                self.text(&mut raw, f, &f.display, source, f.start)?
            }
            Kind::Utf16 => self.text(&mut encoding_rs_io::DecodeReaderBytes::new(&mut raw), f, &f.display, source, 0)?,
            Kind::Gzip => self.decoded(&mut flate2::bufread::MultiGzDecoder::new(&mut raw), f, &f.display, source)?,
            Kind::Bzip2 => self.decoded(&mut bzip2::bufread::MultiBzDecoder::new(&mut raw), f, &f.display, source)?,
            Kind::Zstd => {
                let mut d = zstd::stream::read::Decoder::with_buffer(&mut raw).map_err(FileError::skip)?;
                self.decoded(&mut d, f, &f.display, source)?
            }
            Kind::Zip => self.zip(f, source)?,
        };
        // decoders may stop before the end of the file; the hash must cover all of it
        let drained = io::copy(&mut raw, &mut io::sink());
        if let Err(e) = outcome.and(drained.map(|_| ())) {
            src.error = Some(e.to_string());
        }
        let (h, n) = std::mem::replace(&mut *state.lock().unwrap(), (Sha256::new(), 0));
        src.size = n;
        src.sha256 = hex(h);
        Ok(src)
    }

    /// Decompressed data: check it's text, and convert UTF-16.
    fn decoded(&mut self, r: &mut dyn Read, f: &Planned, name: &str, source: usize) -> Result<io::Result<()>, FileError> {
        let mut r = BufReader::with_capacity(1 << 18, r);
        let kind = match peek(&mut r) {
            Ok(h) => sniff(h),
            Err(e) => return Ok(Err(e)),
        };
        Ok(match kind {
            Kind::Plain => self.text(&mut r, f, name, source, 0)?,
            Kind::Utf16 => self.text(&mut encoding_rs_io::DecodeReaderBytes::new(&mut r), f, name, source, 0)?,
            Kind::Unsupported(why) => return Err(FileError::Skip(format!("contains a {why}"))),
            _ => return Err(FileError::Skip("nested archive; extract it first".into())),
        })
    }

    fn zip(&mut self, f: &Planned, source: usize) -> Result<io::Result<()>, FileError> {
        let file = File::open(&f.path).map_err(FileError::skip)?;
        let mut z = zip::ZipArchive::new(BufReader::new(file)).map_err(FileError::skip)?;
        let mut problems = Vec::new();
        for i in 0..z.len() {
            let mut m = match z.by_index(i) {
                Ok(m) if m.is_dir() || m.size() == 0 => continue,
                Ok(m) => m,
                Err(e) => {
                    problems.push(format!("member {i}: {e}"));
                    continue;
                }
            };
            let member = m.name().map_or_else(|_| format!("member {i}"), |n| n.into_owned());
            match self.decoded(&mut m, f, &format!("{}!{member}", f.display), source) {
                Ok(Ok(())) => {}
                Ok(Err(e)) => problems.push(format!("{member}: {e}")),
                Err(FileError::Skip(why)) => problems.push(format!("{member}: skipped, {why}")),
                Err(e) => return Err(e),
            }
        }
        Ok(if problems.is_empty() { Ok(()) } else { Err(io::Error::other(problems.join("; "))) })
    }
}

enum FileError {
    /// Leave this file out and carry on.
    Skip(String),
    /// The ingest as a whole is stopping.
    Fatal(anyhow::Error),
}

impl FileError {
    fn skip(e: impl std::fmt::Display) -> Self {
        Self::Skip(e.to_string())
    }
}

impl From<anyhow::Error> for FileError {
    fn from(e: anyhow::Error) -> Self {
        Self::Fatal(e)
    }
}

fn peek(r: &mut impl BufRead) -> io::Result<&[u8]> {
    let b = r.fill_buf()?;
    Ok(&b[..b.len().min(8192)])
}

// ---------------------------------------------------------------- building segments

#[derive(Default)]
struct Registry(Mutex<HashSet<String>>);

impl Registry {
    /// Does this field get its own column?
    fn admit(&self, name: &str) -> bool {
        let mut cols = self.0.lock().unwrap();
        cols.contains(name) || (cols.len() < MAX_COLUMNS && cols.insert(name.to_string()))
    }
}

struct Column {
    name: String,
    data: StringBuilder,
    count: u64,
}

/// Safe, bounded column name that can't shadow a built-in one.
fn column_name(raw: &str) -> String {
    let mut n: String = raw
        .chars()
        .take(64)
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@') { c } else { '_' })
        .collect();
    if n.is_empty() || case::BUILTIN.contains(&n.as_str()) {
        n.insert_str(0, "field");
    }
    n
}

#[derive(Default)]
struct Builder {
    rows: usize,
    undated: u64,
    range: Option<(i64, i64)>,
    time: TimestampMicrosecondBuilder,
    host: StringBuilder,
    app: StringBuilder,
    pid: StringBuilder,
    facility: StringBuilder,
    severity: StringBuilder,
    level: Int8Builder,
    msg: StringBuilder,
    raw: StringBuilder,
    rule: StringBuilder,
    file: StringBuilder,
    offset: Int64Builder,
    extra: StringBuilder,
    columns: Vec<Column>,
    /// Field name as seen -> column index, or None for `_extra`.
    index: ahash::AHashMap<String, Option<usize>>,
    parsers: BTreeMap<String, u64>,
}

impl Builder {
    fn push(&mut self, ev: &Event, raw: &str, file: &str, offset: u64, registry: &Registry) {
        self.time.append_option(ev.time);
        match ev.time {
            Some(t) => self.range = Some(self.range.map_or((t, t), |(a, b)| (a.min(t), b.max(t)))),
            None => self.undated += 1,
        }
        self.host.append_option(ev.host.as_deref());
        self.app.append_option(ev.app.as_deref());
        self.pid.append_option(ev.pid.as_deref());
        self.facility.append_option(ev.facility);
        self.severity.append_option(ev.level.map(|l| SEVERITIES[l as usize & 7]));
        self.level.append_option(ev.level.map(|l| l as i8));
        self.msg.append_value(&ev.msg);
        self.raw.append_value(raw);
        self.rule.append_value(&ev.rule);
        self.file.append_value(file);
        self.offset.append_value(offset as i64);
        match self.parsers.get_mut(ev.rule.as_ref()) {
            Some(n) => *n += 1,
            None => drop(self.parsers.insert(ev.rule.to_string(), 1)),
        }

        let mut extra = serde_json::Map::new();
        for (k, v) in &ev.fields {
            let idx = match self.index.get(k.as_ref()) {
                Some(i) => *i,
                None => {
                    let name = column_name(k);
                    let i = registry.admit(&name).then(|| {
                        self.columns.iter().position(|c| c.name == name).unwrap_or_else(|| {
                            self.columns.push(Column { name, data: StringBuilder::new(), count: 0 });
                            self.columns.len() - 1
                        })
                    });
                    // the cache itself must not grow without bound on junk names
                    if self.index.len() < 100_000 {
                        self.index.insert(k.to_string(), i);
                    }
                    i
                }
            };
            match idx {
                Some(i) => {
                    let c = &mut self.columns[i];
                    // a repeated key keeps its first value; the rest is still in _raw
                    if c.data.len() <= self.rows {
                        c.data.append_nulls(self.rows - c.data.len());
                        c.data.append_value(v);
                        c.count += 1;
                    }
                }
                None => {
                    extra.entry(k.to_string()).or_insert_with(|| v.as_ref().into());
                }
            }
        }
        self.extra.append_option((!extra.is_empty()).then(|| serde_json::Value::Object(extra).to_string()));
        self.rows += 1;
    }

    fn write(mut self, path: &Path, file: String) -> Result<Segment> {
        let mut arrays: Vec<(Field, ArrayRef)> = Vec::new();
        let mut add = |name: &str, a: ArrayRef| arrays.push((Field::new(name, a.data_type().clone(), true), a));
        add("_time", Arc::new(self.time.finish()));
        add("_host", Arc::new(self.host.finish()));
        add("_app", Arc::new(self.app.finish()));
        add("_pid", Arc::new(self.pid.finish()));
        add("_facility", Arc::new(self.facility.finish()));
        add("_severity", Arc::new(self.severity.finish()));
        add("_level", Arc::new(self.level.finish()));
        add("_msg", Arc::new(self.msg.finish()));
        add("_raw", Arc::new(self.raw.finish()));
        add("_rule", Arc::new(self.rule.finish()));
        add("_file", Arc::new(self.file.finish()));
        add("_offset", Arc::new(self.offset.finish()));
        add("_extra", Arc::new(self.extra.finish()));
        let mut fields = BTreeMap::new();
        for mut c in self.columns {
            c.data.append_nulls(self.rows - c.data.len());
            add(&c.name, Arc::new(c.data.finish()));
            fields.insert(c.name, c.count);
        }
        let (schema, arrays): (Vec<_>, Vec<_>) = arrays.into_iter().unzip();
        let batch = RecordBatch::try_new(Arc::new(Schema::new(schema)), arrays)?;

        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::try_new(1)?))
            // rows are in time order, so only _time gains from statistics finer than a row group
            .set_statistics_enabled(EnabledStatistics::Chunk)
            .set_column_statistics_enabled("_time".into(), EnabledStatistics::Page)
            .set_max_row_group_row_count(Some(128 * 1024))
            .set_created_by(case::tool())
            .set_column_dictionary_enabled("_raw".into(), false)
            .set_column_statistics_enabled("_raw".into(), EnabledStatistics::None)
            .set_column_dictionary_enabled("_time".into(), false)
            .set_column_encoding("_time".into(), Encoding::DELTA_BINARY_PACKED)
            .set_column_dictionary_enabled("_offset".into(), false)
            .set_column_encoding("_offset".into(), Encoding::DELTA_BINARY_PACKED)
            .build();
        let mut w = ArrowWriter::try_new(File::create(path)?, batch.schema(), Some(props))?;
        w.write(&batch)?;
        w.into_inner()?.sync_all()?;
        Ok(Segment {
            file,
            rows: self.rows as u64,
            undated: self.undated,
            min_time: self.range.map(|r| r.0),
            max_time: self.range.map(|r| r.1),
            fields,
            parsers: self.parsers,
        })
    }
}

fn parse_chunk(c: &Chunk, o: &Options, registry: &Registry, progress: &Progress) -> (Builder, HashMap<usize, u64>) {
    let mut b = Builder::default();
    let mut per_source = HashMap::new();
    for part in &c.parts {
        let ctx = TimeCtx::new(o.tz, o.year, part.mtime);
        let data = &c.data[part.range.clone()];
        let before = b.rows;
        let mut pos = 0;
        while pos < data.len() {
            let end = memchr::memchr(b'\n', &data[pos..]).map_or(data.len(), |n| pos + n);
            let mut line = &data[pos..end];
            let mut offset = part.base + pos as u64;
            pos = end + 1;
            if offset == 0 && line.starts_with(b"\xef\xbb\xbf") {
                line = &line[3..];
                offset = 3;
            }
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let text = String::from_utf8_lossy(line);
            let ev = parse::parse_line(&text, &part.file_name, &o.rules, &ctx);
            b.push(&ev, &text, &part.file, offset, registry);
        }
        let n = (b.rows - before) as u64;
        *per_source.entry(part.source).or_default() += n;
        progress.events.fetch_add(n, Relaxed);
    }
    (b, per_source)
}

// ---------------------------------------------------------------- orchestration

/// Parsing holds a chunk's text plus its columns, so memory bounds the worker count.
fn worker_count(o: &Options) -> usize {
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    let per_worker = (o.chunk_mb as u64) << 20;
    let by_memory = (sys.available_memory() / 2 / (per_worker * 5)).max(1) as usize;
    o.workers.unwrap_or(cores.min(by_memory)).max(1)
}

pub fn run(case: &Case, inputs: &[PathBuf], o: &Options) -> Result<Summary> {
    let lock = case.lock()?;
    let commits = case.commits()?;
    let mut sum = Summary::default();
    let swept = case.sweep(&lock, &commits)?;
    if swept > 0 {
        sum.warnings.push(format!("removed {swept} segment(s) left by an interrupted ingest"));
    }
    let paths = walk(inputs, &case.dir, &mut sum)?;
    if paths.is_empty() {
        bail!("no files found");
    }
    if !o.quiet {
        eprintln!("checking {} file(s)...", paths.len());
    }
    let files = plan(paths, &commits, o.force, &mut sum);

    let registry = Registry::default();
    for s in commits.iter().flat_map(|c| &c.segments) {
        registry.0.lock().unwrap().extend(s.fields.keys().cloned());
    }

    let chunk_size = o.chunk_mb << 20;
    let total: u64 = files.iter().map(|f| f.size).sum();
    let mut units: Vec<Vec<Planned>> = Vec::new();
    let mut group: Vec<Planned> = Vec::new();
    let mut group_size = 0;
    for f in files {
        if f.size >= SMALL {
            units.push(vec![f]);
            continue;
        }
        group_size += f.size;
        group.push(f);
        if group_size >= chunk_size as u64 || group.len() >= 2000 {
            units.push(std::mem::take(&mut group));
            group_size = 0;
        }
    }
    if !group.is_empty() {
        units.push(group);
    }

    let workers = worker_count(o);
    let readers = units.len().clamp(1, 4);
    let progress = Arc::new(Progress::default());
    let abort = AtomicBool::new(false);
    let next_unit = AtomicUsize::new(0);
    let next_seg = AtomicUsize::new(0);
    let run_id = format!("{:x}", Utc::now().timestamp_millis());
    let skipped: Mutex<Vec<(String, String)>> = Mutex::default();
    let failure: Mutex<Option<anyhow::Error>> = Mutex::default();
    let fail = |e: anyhow::Error| {
        abort.store(true, Relaxed);
        failure.lock().unwrap().get_or_insert(e);
    };
    let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Chunk>(1);
    let chunk_rx = Mutex::new(chunk_rx);
    let (msg_tx, msg_rx) = mpsc::channel::<Msg>();

    let read_unit = |unit: usize, files: &[Planned], tx: &mpsc::SyncSender<Chunk>| -> Result<(usize, Vec<Source>)> {
        let mut r = UnitReader {
            unit,
            chunk_size,
            tx,
            pending: Chunk { unit, data: Vec::new(), parts: Vec::new() },
            chunks: 0,
        };
        let mut sources: Vec<Source> = Vec::new();
        for f in files {
            if abort.load(Relaxed) {
                bail!("ingest stopped");
            }
            match r.file(f, sources.len(), &progress) {
                Ok(s) => sources.push(s),
                Err(FileError::Skip(why)) => {
                    // drop anything it contributed before being rejected
                    let idx = sources.len();
                    r.pending.parts.retain(|p| p.source != idx);
                    skipped.lock().unwrap().push((f.display.clone(), why));
                }
                Err(FileError::Fatal(e)) => return Err(e),
            }
        }
        r.flush()?;
        Ok((r.chunks, sources))
    };

    std::thread::scope(|s| {
        for _ in 0..readers {
            let (tx, msg_tx) = (chunk_tx.clone(), msg_tx.clone());
            let (units, next_unit, read_unit, fail, abort) = (&units, &next_unit, &read_unit, &fail, &abort);
            s.spawn(move || {
                while !abort.load(Relaxed) {
                    let unit = next_unit.fetch_add(1, Relaxed);
                    let Some(files) = units.get(unit) else { break };
                    match read_unit(unit, files, &tx) {
                        Ok((chunks, sources)) => drop(msg_tx.send(Msg::UnitRead { unit, chunks, sources })),
                        Err(e) => fail(e),
                    }
                }
            });
        }
        drop(chunk_tx);
        for _ in 0..workers {
            let msg_tx = msg_tx.clone();
            let (chunk_rx, fail, abort, next_seg, registry, progress, run_id) =
                (&chunk_rx, &fail, &abort, &next_seg, &registry, &progress, &run_id);
            s.spawn(move || {
                loop {
                    let Ok(chunk) = chunk_rx.lock().unwrap().recv() else { break };
                    if abort.load(Relaxed) {
                        continue; // keep draining so readers don't block
                    }
                    let (b, per_source) = parse_chunk(&chunk, o, registry, progress);
                    let unit = chunk.unit;
                    drop(chunk);
                    let segment = if b.rows == 0 {
                        None
                    } else {
                        let name = format!("seg-{run_id}-{:05}.parquet", next_seg.fetch_add(1, Relaxed));
                        match b.write(&case.segment_path(&name), name) {
                            Ok(s) => Some(s),
                            Err(e) => {
                                fail(e.context("writing segment (is the disk full?)"));
                                continue;
                            }
                        }
                    };
                    let _ = msg_tx.send(Msg::Segment { unit, segment, per_source });
                }
            });
        }
        drop(msg_tx);
        if !o.quiet {
            s.spawn(|| report(&progress, total, workers));
        }

        #[derive(Default)]
        struct Pending {
            done: usize,
            expected: Option<usize>,
            sources: Vec<Source>,
            segments: Vec<Segment>,
            counts: HashMap<usize, u64>,
        }
        let mut pending: HashMap<usize, Pending> = HashMap::new();
        for msg in msg_rx {
            let unit = match msg {
                Msg::Segment { unit, segment, per_source } => {
                    let p = pending.entry(unit).or_default();
                    p.done += 1;
                    p.segments.extend(segment);
                    for (k, n) in per_source {
                        *p.counts.entry(k).or_default() += n;
                    }
                    unit
                }
                Msg::UnitRead { unit, chunks, sources } => {
                    let p = pending.entry(unit).or_default();
                    p.expected = Some(chunks);
                    p.sources = sources;
                    unit
                }
            };
            if pending[&unit].expected != Some(pending[&unit].done) || abort.load(Relaxed) {
                continue;
            }
            let mut p = pending.remove(&unit).unwrap();
            if p.sources.is_empty() {
                continue;
            }
            for (i, s) in p.sources.iter_mut().enumerate() {
                s.events = p.counts.get(&i).copied().unwrap_or(0);
                sum.files += 1;
                sum.bytes += s.size - s.start_offset;
                if let Some(e) = &s.error {
                    sum.warnings.push(format!("{}: only partly read: {e}", s.path));
                }
            }
            for s in &p.segments {
                sum.events += s.rows;
                sum.undated += s.undated;
                for (k, n) in &s.parsers {
                    *sum.parsers.entry(k.clone()).or_default() += n;
                }
            }
            let commit = Commit {
                time: case::now(),
                tool: case::tool(),
                timezone: o.tz.name().into(),
                rules: o.rules_name.clone(),
                sources: p.sources,
                segments: p.segments,
            };
            if let Err(e) = case.commit(&lock, &commit) {
                fail(e.context("committing"));
            }
        }
        progress.done.store(true, Relaxed);
    });

    if let Some(e) = failure.into_inner().unwrap() {
        return Err(e.context(format!("stopped; {} file(s) were completed and are safe, rerun to continue", sum.files)));
    }
    sum.skipped.extend(skipped.into_inner().unwrap());
    Ok(sum)
}

fn report(p: &Progress, total: u64, workers: usize) {
    use std::io::IsTerminal;
    let tty = io::stderr().is_terminal();
    let every = Duration::from_millis(if tty { 500 } else { 10_000 });
    let start = Instant::now();
    let mut last = Instant::now();
    while !p.done.load(Relaxed) {
        std::thread::sleep(Duration::from_millis(50));
        if last.elapsed() < every {
            continue;
        }
        last = Instant::now();
        let (bytes, events) = (p.bytes.load(Relaxed), p.events.load(Relaxed));
        let secs = start.elapsed().as_secs_f64();
        let pct = bytes as f64 / total.max(1) as f64 * 100.0;
        let eta = (total.saturating_sub(bytes)) as f64 / (bytes as f64 / secs).max(1.0);
        eprint!(
            "{}{:5.1}%  {:.1}/{:.1} GB  {} events  {:.0} MB/s  ~{:.0}s left  ({workers} workers){}",
            if tty { "\r\x1b[K" } else { "" },
            pct.min(100.0),
            bytes as f64 / 1e9,
            total as f64 / 1e9,
            events,
            bytes as f64 / 1e6 / secs,
            eta,
            if tty { "" } else { "\n" },
        );
    }
    if tty {
        eprint!("\r\x1b[K");
    }
}
