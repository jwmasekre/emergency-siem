//! Optional term index, in the spirit of Kusto: one side file per segment, listing which
//! 1024-row blocks each term occurs in.
//!
//! It only ever rules blocks *out*; the real filter still runs on whatever is left. So the
//! one property that matters is that a block which could match is never dropped. Hence:
//!   * terms come from the raw line and from every extracted value, since rules and
//!     unescaping can produce values that aren't delimited terms of the raw line;
//!   * terms too long to store whole are stored as overlapping pieces, and lookups allow for it;
//!   * a missing, damaged or mismatched index file means "scan the whole segment".

use crate::case::{Case, Segment, WriteLock};
use ahash::AHashMap;
use anyhow::{Context, Result, bail, ensure};
use datafusion::arrow::array::{Array, AsArray};
use datafusion::arrow::datatypes::DataType;
use datafusion::parquet::arrow::ProjectionMask;
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};

pub const BLOCK_ROWS: usize = 1024;
const MIN_TERM: usize = 3;
const MAX_TERM: usize = 128;
/// Longer terms are stored as MAX_TERM-byte pieces starting this far apart, plus the last
/// MAX_TERM bytes. So any stretch of up to MAX_STRETCH bytes lies whole within some piece.
const STEP: usize = 96;
const MAX_STRETCH: usize = MAX_TERM - STEP + 1;
const GROUP: usize = 512;
/// Change this whenever the format or what counts as a term changes: old files are then ignored.
const MAGIC: &[u8; 8] = b"ESINDEX1";
const FOOTER: usize = 8 + 4 + 4 + 8;

// ---------------------------------------------------------------- terms

/// Lower-case the way case-insensitive matching sees it. Two non-ASCII characters fold to
/// ASCII letters (Kelvin sign, long s); everything else non-ASCII separates terms.
fn fold(s: &str, out: &mut Vec<u8>) {
    out.clear();
    if s.is_ascii() {
        out.extend_from_slice(s.as_bytes());
    } else {
        for c in s.chars() {
            match c {
                '\u{212a}' => out.push(b'k'),
                '\u{17f}' => out.push(b's'),
                c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            }
        }
    }
    out.make_ascii_lowercase();
}

/// Maximal runs of bytes satisfying `f`, as (start, end).
fn runs(b: &[u8], f: impl Fn(u8) -> bool + Copy) -> impl Iterator<Item = (usize, usize)> {
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < b.len() && !f(b[i]) {
            i += 1;
        }
        let start = i;
        while i < b.len() && f(b[i]) {
            i += 1;
        }
        (start < i).then_some((start, i))
    })
}

fn word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn dotted_byte(c: u8) -> bool {
    c.is_ascii_digit() || c == b'.'
}

/// An address-like run ("10.1.2.3") without surrounding dots, if it has at least three dots inside.
fn dotted(run: &[u8]) -> Option<&[u8]> {
    if run.len() < 7 {
        return None;
    }
    let a = run.iter().position(|c| *c != b'.')?;
    let b = run.iter().rposition(|c| *c != b'.')?;
    let t = &run[a..=b];
    (t.iter().filter(|c| **c == b'.').count() >= 3).then_some(t)
}

/// Every indexable term in folded text.
fn terms(b: &[u8], mut emit: impl FnMut(&[u8])) {
    let mut has_dot = false;
    for (s, e) in runs(b, word_byte) {
        if e - s >= MIN_TERM {
            emit(&b[s..e]);
        }
        has_dot |= b.get(e) == Some(&b'.');
    }
    if has_dot {
        runs(b, dotted_byte).filter_map(|(s, e)| dotted(&b[s..e])).for_each(emit);
    }
}

/// What is stored for a term: itself, or overlapping pieces covering it.
fn pieces(t: &[u8], mut f: impl FnMut(&[u8])) {
    let mut at = 0;
    while t.len() - at > MAX_TERM {
        f(&t[at..at + MAX_TERM]);
        at += STEP;
    }
    f(&t[if at == 0 { 0 } else { t.len() - MAX_TERM }..]);
}

// ---------------------------------------------------------------- predicates

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum How {
    Exact,
    Prefix,
    Suffix,
    Contains,
}

/// What a filter requires of a block, as far as the index can tell.
#[derive(Debug, Clone, PartialEq)]
pub enum Need {
    /// The index can't help.
    Anything,
    Term(How, Vec<u8>),
    /// An IPv4 address in this network.
    Net(u32, u8),
    /// `_time` within these bounds, inclusive.
    Time(i64, i64),
    All(Vec<Need>),
    Any(Vec<Need>),
}

impl Need {
    pub fn all(parts: impl IntoIterator<Item = Need>) -> Need {
        let mut v = Vec::new();
        for p in parts {
            match p {
                Need::Anything => {}
                Need::All(inner) => v.extend(inner),
                p => v.push(p),
            }
        }
        v.sort_by_key(Need::cost);
        match v.len() {
            0 => Need::Anything,
            1 => v.remove(0),
            _ => Need::All(v),
        }
    }

    pub fn any(parts: impl IntoIterator<Item = Need>) -> Need {
        let v: Vec<Need> = parts.into_iter().collect();
        if v.contains(&Need::Anything) { Need::Anything } else { Need::Any(v) }
    }

    fn cost(&self) -> u8 {
        match self {
            Need::Anything | Need::Time(..) => 0,
            Need::Term(How::Exact, _) => 1,
            Need::Term(How::Prefix, _) => 2,
            Need::Net(..) => 3,
            Need::Term(..) => 4,
            Need::All(v) => v.iter().map(Need::cost).min().unwrap_or(0),
            Need::Any(v) => v.iter().map(Need::cost).max().unwrap_or(0),
        }
    }

    /// Terms implied by a value containing `text`. `left`/`right` say whether that end of `text`
    /// is known to sit on a term boundary; if not, the term there may continue.
    pub fn text(text: &str, left: bool, right: bool) -> Need {
        let mut b = Vec::new();
        fold(text, &mut b);
        let need = |(s, e): (usize, usize), t: &[u8]| {
            let how = match (s > 0 || left, e < b.len() || right) {
                (true, true) => How::Exact,
                (true, false) => How::Prefix,
                (false, true) => How::Suffix,
                (false, false) => How::Contains,
            };
            // the first piece holds a long term's start, the last its end; see `pieces`
            let (how, t) = match how {
                How::Exact if t.len() > MAX_TERM => (How::Prefix, &t[..MAX_TERM]),
                How::Prefix => (how, &t[..t.len().min(MAX_TERM)]),
                How::Suffix => (how, &t[t.len().saturating_sub(MAX_TERM)..]),
                How::Contains => (how, &t[..t.len().min(MAX_STRETCH)]),
                How::Exact => (how, t),
            };
            Need::Term(how, t.to_vec())
        };
        let words = runs(&b, word_byte).filter(|(s, e)| e - s >= MIN_TERM).map(|r| need(r, &b[r.0..r.1]));
        let ips = runs(&b, dotted_byte).filter_map(|r| Some(need(r, dotted(&b[r.0..r.1])?)));
        Need::all(words.chain(ips).collect::<Vec<_>>())
    }

    pub fn segment_time(&self, s: &Segment) -> bool {
        match self {
            Need::Time(a, b) => s.min_time.is_some_and(|m| m <= *b) && s.max_time.is_some_and(|m| m >= *a),
            Need::All(v) => v.iter().all(|n| n.segment_time(s)),
            Need::Any(v) => v.iter().any(|n| n.segment_time(s)),
            _ => true,
        }
    }

    pub fn uses_terms(&self) -> bool {
        match self {
            Need::Term(..) | Need::Net(..) => true,
            Need::All(v) | Need::Any(v) => v.iter().any(Need::uses_terms),
            _ => false,
        }
    }
}

// ---------------------------------------------------------------- whole-term matching (`has`)

/// Finds a phrase as whole terms: not inside a longer word, nor an address inside a longer one.
pub struct Phrase {
    regex: regex::Regex,
    word_left: bool,
    word_right: bool,
    ip_left: bool,
    ip_right: bool,
}

impl Phrase {
    pub fn new(phrase: &str) -> Result<Self> {
        let mut b = Vec::new();
        fold(phrase, &mut b);
        ensure!(b.iter().any(|c| word_byte(*c)), "has needs at least one letter or digit to look for");
        let mut ips = runs(&b, dotted_byte).filter(|(s, e)| dotted(&b[*s..*e]).is_some()).peekable();
        let ip_left = ips.peek().is_some_and(|r| r.0 == 0);
        let ip_right = ips.last().is_some_and(|r| r.1 == b.len());
        Ok(Self {
            regex: regex::RegexBuilder::new(&regex::escape(phrase)).case_insensitive(true).build()?,
            word_left: word_byte(b[0]),
            word_right: word_byte(b[b.len() - 1]),
            ip_left,
            ip_right,
        })
    }

    pub fn is_match(&self, text: &str) -> bool {
        let b = text.as_bytes();
        let mut at = 0;
        while let Some(m) = self.regex.find_at(text, at) {
            let (before, after) = (&b[..m.start()], &b[m.end()..]);
            let left = !(self.word_left && ends_in_word(before))
                && !(self.ip_left && before.trim_dots_end().last().is_some_and(u8::is_ascii_digit));
            let right = !(self.word_right && starts_with_word(after))
                && !(self.ip_right && after.trim_dots_start().first().is_some_and(u8::is_ascii_digit));
            if left && right {
                return true;
            }
            at = m.start() + text[m.start()..].chars().next().map_or(1, char::len_utf8);
        }
        false
    }
}

trait TrimDots {
    fn trim_dots_end(&self) -> &[u8];
    fn trim_dots_start(&self) -> &[u8];
}
impl TrimDots for [u8] {
    fn trim_dots_end(&self) -> &[u8] {
        &self[..self.iter().rposition(|c| *c != b'.').map_or(0, |i| i + 1)]
    }
    fn trim_dots_start(&self) -> &[u8] {
        &self[self.iter().position(|c| *c != b'.').unwrap_or(self.len())..]
    }
}

// the same two non-ASCII letters `fold` treats as ASCII ones
fn ends_in_word(b: &[u8]) -> bool {
    b.last().is_some_and(|c| word_byte(*c)) || b.ends_with("\u{212a}".as_bytes()) || b.ends_with("\u{17f}".as_bytes())
}
fn starts_with_word(b: &[u8]) -> bool {
    b.first().is_some_and(|c| word_byte(*c)) || b.starts_with("\u{212a}".as_bytes()) || b.starts_with("\u{17f}".as_bytes())
}

// ---------------------------------------------------------------- block sets

#[derive(Clone, Debug, PartialEq)]
pub struct Blocks {
    bits: Vec<u64>,
    n: usize,
}

impl Blocks {
    fn none(n: usize) -> Self {
        Self { bits: vec![0; n.div_ceil(64)], n }
    }
    fn full(n: usize) -> Self {
        let mut b = Self::none(n);
        (0..n).for_each(|i| b.set(i));
        b
    }
    fn set(&mut self, i: usize) {
        self.bits[i / 64] |= 1 << (i % 64);
    }
    pub fn has(&self, i: usize) -> bool {
        self.bits[i / 64] >> (i % 64) & 1 == 1
    }
    pub fn count(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }
    fn union(&mut self, o: &Self) {
        self.bits.iter_mut().zip(&o.bits).for_each(|(a, b)| *a |= b);
    }
    fn intersect(&mut self, o: &Self) {
        self.bits.iter_mut().zip(&o.bits).for_each(|(a, b)| *a &= b);
    }
}

// ---------------------------------------------------------------- file format
//
//   MAGIC
//   groups: 512 terms each, sorted, front-coded:
//           shared u8, suffix length u8, suffix, posting length varint, posting
//           posting = block numbers as varint deltas
//   tail:   segment length, rows, row group sizes,
//           then per group: offset, crc32, first term
//   footer: tail offset u64, tail length u32, tail crc32, MAGIC

fn put(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Bounds-checked reader: a damaged file must produce an error, never a panic.
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0;
        for shift in (0..64).step_by(7) {
            let b = self.take(1)?[0];
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Ok(v);
            }
        }
        bail!("bad number")
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).context("index ends early")?;
        self.0 = b;
        Ok(a)
    }
    fn postings(&mut self, into: &mut Blocks) -> Result<()> {
        let len = self.varint()? as usize;
        let mut p = Cursor(self.take(len)?);
        let mut block = 0;
        while !p.0.is_empty() {
            block += p.varint()? as usize;
            ensure!(block < into.n, "bad block number");
            into.set(block);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Posting {
    last: u32,
    deltas: Vec<u8>,
}
impl Posting {
    fn add(&mut self, block: u32) {
        if self.deltas.is_empty() || self.last != block {
            put(&mut self.deltas, (block - self.last) as u64);
            self.last = block;
        }
    }
    fn write(&self, out: &mut Vec<u8>) {
        put(out, self.deltas.len() as u64);
        out.extend_from_slice(&self.deltas);
    }
}

pub fn path(segment: &Path) -> PathBuf {
    segment.with_extension("idx")
}

fn build(segment: &Path) -> Result<u64> {
    let file = File::open(segment)?;
    let seg_len = file.metadata()?.len();
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let row_groups: Vec<u64> = reader.metadata().row_groups().iter().map(|g| g.num_rows() as u64).collect();
    let text: Vec<usize> = (0..reader.schema().fields().len())
        .filter(|i| reader.schema().field(*i).data_type() == &DataType::Utf8)
        .collect();
    let mask = ProjectionMask::roots(reader.parquet_schema(), text);
    let mut map: AHashMap<Box<[u8]>, Posting> = AHashMap::new();
    let mut buf = Vec::new();
    let mut rows = 0usize;
    for batch in reader.with_projection(mask).with_batch_size(BLOCK_ROWS).build()? {
        let batch = batch?;
        for col in batch.columns() {
            let col = col.as_string::<i32>();
            let mut prev = None;
            for i in 0..col.len() {
                if col.is_null(i) || prev == Some(col.value(i)) && i % BLOCK_ROWS != 0 {
                    continue;
                }
                let v = col.value(i);
                prev = Some(v);
                let block = ((rows + i) / BLOCK_ROWS) as u32;
                let mut add = |t: &[u8]| {
                    pieces(t, |t| match map.get_mut(t) {
                        Some(p) => p.add(block),
                        None => {
                            let mut p = Posting::default();
                            p.add(block);
                            map.insert(t.into(), p);
                        }
                    })
                };
                fold(v, &mut buf);
                terms(&buf, &mut add);
                // ::ffff:102:304 is matched by IPv4 networks, so index it in that form too
                if memchr::memmem::find(&buf, b"ffff:").is_some() {
                    if let Ok(IpAddr::V6(ip)) = v.trim().trim_start_matches('[').split(']').next().unwrap_or("").parse() {
                        if let Some(v4) = ip.to_ipv4_mapped() {
                            add(v4.to_string().as_bytes());
                        }
                    }
                }
            }
        }
        rows += batch.num_rows();
    }

    let mut all: Vec<(Box<[u8]>, Posting)> = map.into_iter().collect();
    all.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut out = MAGIC.to_vec();
    let mut tail = Vec::new();
    put(&mut tail, seg_len);
    put(&mut tail, rows as u64);
    put(&mut tail, row_groups.len() as u64);
    row_groups.iter().for_each(|r| put(&mut tail, *r));
    put(&mut tail, all.chunks(GROUP).len() as u64);
    for g in all.chunks(GROUP) {
        let start = out.len();
        let mut prev: &[u8] = b"";
        for (t, p) in g {
            let shared = t.iter().zip(prev).take_while(|(a, b)| a == b).count();
            out.push(shared as u8);
            out.push((t.len() - shared) as u8);
            out.extend_from_slice(&t[shared..]);
            p.write(&mut out);
            prev = t;
        }
        put(&mut tail, start as u64);
        tail.extend_from_slice(&crc32fast::hash(&out[start..]).to_le_bytes());
        tail.push(g[0].0.len() as u8);
        tail.extend_from_slice(&g[0].0);
    }
    let tail_at = out.len() as u64;
    out.extend_from_slice(&tail);
    out.extend_from_slice(&tail_at.to_le_bytes());
    out.extend_from_slice(&(tail.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(&tail).to_le_bytes());
    out.extend_from_slice(MAGIC);

    let dest = path(segment);
    let tmp = dest.with_extension("idx-tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(&out)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &dest)?;
    Ok(out.len() as u64)
}

pub struct Index {
    file: Mutex<File>,
    groups: Vec<Group>,
    /// End of the last group.
    end: u64,
    pub row_groups: Vec<usize>,
    pub blocks: usize,
    /// All groups, loaded once something needs to scan the whole dictionary.
    everything: OnceLock<Vec<u8>>,
}

struct Group {
    at: u64,
    crc: u32,
    first: Box<[u8]>,
}

impl Index {
    /// `None` if the segment simply has no index.
    pub fn open(segment: &Path, rows: u64) -> Result<Option<Self>> {
        let mut file = match File::open(path(segment)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let len = file.metadata()?.len();
        ensure!(len >= (FOOTER + MAGIC.len()) as u64, "too short");
        file.seek(SeekFrom::Start(len - FOOTER as u64))?;
        let mut f = [0u8; FOOTER];
        file.read_exact(&mut f)?;
        ensure!(&f[16..] == MAGIC, "not a current index file");
        let end = u64::from_le_bytes(f[..8].try_into()?);
        let tail_len = u32::from_le_bytes(f[8..12].try_into()?) as u64;
        ensure!(end.checked_add(tail_len + FOOTER as u64) == Some(len), "wrong length");
        let mut tail = vec![0; tail_len as usize];
        file.seek(SeekFrom::Start(end))?;
        file.read_exact(&mut tail)?;
        ensure!(crc32fast::hash(&tail) == u32::from_le_bytes(f[12..16].try_into()?), "checksum mismatch");

        let mut c = Cursor(&tail);
        ensure!(c.varint()? == std::fs::metadata(segment)?.len() && c.varint()? == rows, "belongs to another segment");
        let row_groups = (0..c.varint()?).map(|_| Ok(c.varint()? as usize)).collect::<Result<Vec<_>>>()?;
        let blocks = (rows as usize).div_ceil(BLOCK_ROWS);
        let groups = (0..c.varint()?)
            .map(|_| {
                let at = c.varint()?;
                let crc = u32::from_le_bytes(c.take(4)?.try_into()?);
                let n = c.take(1)?[0] as usize;
                Ok(Group { at, crc, first: c.take(n)?.into() })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(Self { file: Mutex::new(file), groups, end, row_groups, blocks, everything: OnceLock::new() }))
    }

    fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        ensure!(from <= to && to <= self.end, "bad group position");
        let mut buf = vec![0; (to - from) as usize];
        let mut f = self.file.lock().unwrap();
        f.seek(SeekFrom::Start(from))?;
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Check every byte, which `open` doesn't.
    fn verify(&self) -> Result<()> {
        for (i, g) in self.groups.iter().enumerate() {
            ensure!(crc32fast::hash(&self.read(g.at, self.group_end(i))?) == g.crc, "checksum mismatch");
        }
        Ok(())
    }

    fn group_end(&self, i: usize) -> u64 {
        self.groups.get(i + 1).map_or(self.end, |g| g.at)
    }

    /// Visit terms in groups `from..to`, unioning the postings of those `f` accepts.
    fn collect(&self, from: usize, to: usize, f: impl Fn(&[u8]) -> bool) -> Result<Blocks> {
        let mut found = Blocks::none(self.blocks);
        if from >= to {
            return Ok(found);
        }
        let base = self.groups[from].at;
        let own;
        let data: &[u8] = if to - from == self.groups.len() {
            if self.everything.get().is_none() {
                let _ = self.everything.set(self.read(base, self.end)?);
            }
            self.everything.get().unwrap()
        } else {
            own = self.read(base, self.group_end(to - 1))?;
            &own
        };
        let mut term = Vec::with_capacity(MAX_TERM);
        for i in from..to {
            let g = &self.groups[i];
            let range = g.at.wrapping_sub(base) as usize..self.group_end(i).wrapping_sub(base) as usize;
            let bytes = data.get(range).context("bad group position")?;
            ensure!(crc32fast::hash(bytes) == g.crc, "checksum mismatch");
            let mut c = Cursor(bytes);
            term.clear();
            while !c.0.is_empty() {
                let head = c.take(2)?;
                ensure!(head[0] as usize <= term.len(), "bad term");
                term.truncate(head[0] as usize);
                term.extend_from_slice(c.take(head[1] as usize)?);
                if f(&term) {
                    c.postings(&mut found)?;
                } else {
                    let n = c.varint()? as usize;
                    c.take(n)?;
                }
            }
        }
        Ok(found)
    }

    /// Groups that can hold terms in `lo..hi` (`hi` None = no upper bound).
    fn span(&self, lo: &[u8], hi: Option<&[u8]>) -> (usize, usize) {
        let from = self.groups.partition_point(|g| &*g.first <= lo).saturating_sub(1);
        let to = hi.map_or(self.groups.len(), |hi| self.groups.partition_point(|g| &*g.first < hi));
        (from, to.max(from))
    }

    /// Blocks that might satisfy `need`: possibly too many, never too few.
    pub fn find(&self, need: &Need) -> Result<Blocks> {
        Ok(match need {
            Need::Anything | Need::Time(..) => Blocks::full(self.blocks),
            Need::Term(How::Exact, t) => {
                let after = [t.as_slice(), &[0]].concat();
                let (a, b) = self.span(t, Some(&after));
                self.collect(a, b, |x| x == t)?
            }
            Need::Term(How::Prefix, t) => {
                // terms are ASCII, so 0xff sorts after every continuation
                let after = [t.as_slice(), &[0xff]].concat();
                let (a, b) = self.span(t, Some(&after));
                self.collect(a, b, |x| x.starts_with(t))?
            }
            Need::Term(How::Suffix, t) => self.collect(0, self.groups.len(), |x| x.ends_with(t))?,
            Need::Term(How::Contains, t) => {
                let finder = memchr::memmem::Finder::new(t);
                self.collect(0, self.groups.len(), |x| x.len() >= t.len() && finder.find(x).is_some())?
            }
            Need::Net(net, len) => {
                let mask = u32::MAX.checked_shl(32 - *len as u32).unwrap_or(0);
                let (a, b) = self.span(b"0", Some(b":"));
                self.collect(a, b, |x| {
                    x.contains(&b'.')
                        && std::str::from_utf8(x)
                            .ok()
                            .and_then(|x| x.parse::<Ipv4Addr>().ok())
                            .is_some_and(|ip| u32::from(ip) & mask == net & mask)
                })?
            }
            Need::All(v) => {
                let mut out = Blocks::full(self.blocks);
                for n in v {
                    let left = out.count();
                    // few enough left that reading them beats walking the whole dictionary
                    if left == 0 || (n.cost() >= 3 && left <= self.blocks / 32) {
                        break;
                    }
                    out.intersect(&self.find(n)?);
                }
                out
            }
            Need::Any(v) => {
                let mut out = Blocks::none(self.blocks);
                for n in v {
                    out.union(&self.find(n)?);
                }
                out
            }
        })
    }
}

// ---------------------------------------------------------------- managing a case's index

#[derive(Default, Debug)]
pub struct Status {
    pub indexed: usize,
    pub segments: usize,
    pub bytes: u64,
}

pub fn status<'a>(case: &Case, segments: impl IntoIterator<Item = &'a Segment>) -> Status {
    let mut s = Status::default();
    for seg in segments {
        s.segments += 1;
        if let Ok(m) = std::fs::metadata(path(&case.segment_path(&seg.file))) {
            s.indexed += 1;
            s.bytes += m.len();
        }
    }
    s
}

/// Index every segment that lacks a usable index. Returns how many were built.
/// `verify` also reads existing index files in full, to find damage anywhere in them.
pub fn update(case: &Case, _lock: &WriteLock, workers: Option<usize>, verify: bool, quiet: bool) -> Result<usize> {
    let commits = case.commits()?;
    let todo: Vec<&Segment> = commits
        .iter()
        .flat_map(|c| &c.segments)
        .filter(|s| match Index::open(&case.segment_path(&s.file), s.rows) {
            Ok(Some(i)) => verify && i.verify().is_err(),
            _ => true,
        })
        .collect();
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    let by_memory = (sys.available_memory() / 2 / (400 << 20)).max(1) as usize;
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let workers = workers.unwrap_or(cores.min(by_memory)).clamp(1, todo.len().max(1));
    let (next, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let failure: Mutex<Option<anyhow::Error>> = Mutex::default();
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while let Some(seg) = todo.get(next.fetch_add(1, Relaxed)) {
                    if failure.lock().unwrap().is_some() {
                        return;
                    }
                    if let Err(e) = build(&case.segment_path(&seg.file)) {
                        failure.lock().unwrap().get_or_insert(e.context(format!("indexing {}", seg.file)));
                        return;
                    }
                    let n = done.fetch_add(1, Relaxed) + 1;
                    if !quiet && (n % 50 == 0 || n == todo.len()) {
                        eprintln!("indexed {n} of {} segments", todo.len());
                    }
                }
            });
        }
    });
    match failure.into_inner().unwrap() {
        Some(e) => Err(e),
        None => Ok(todo.len()),
    }
}

pub fn remove(case: &Case, _lock: &WriteLock) -> Result<usize> {
    let mut n = 0;
    for s in case.commits()?.iter().flat_map(|c| &c.segments) {
        match std::fs::remove_file(path(&case.segment_path(&s.file))) {
            Ok(()) => n += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(s: &str) -> Vec<String> {
        let (mut b, mut v) = (vec![], vec![]);
        fold(s, &mut b);
        terms(&b, |t| v.push(String::from_utf8(t.to_vec()).unwrap()));
        v
    }

    #[test]
    fn splitting() {
        assert_eq!(list("Failed-password for BOB_1 (uid=0)"), ["failed", "password", "for", "bob", "uid"]);
        assert_eq!(list("src=10.1.2.3:443:X0"), ["src", "443", "10.1.2.3"]);
        assert_eq!(list("to 192.168.1.20."), ["192", "168", "192.168.1.20"]);
        assert_eq!(list("v1.2.3 ..."), Vec::<String>::new());
        assert_eq!(list("\u{212a}elvin caf\u{e9}s"), ["kelvin", "caf"]);
    }

    #[test]
    fn long_terms_are_covered() {
        let text: String = (0..400).map(|i| format!("{i}x")).collect();
        for len in [1, 127, 128, 129, 223, 224, 225, 320, 1000] {
            let t = &text.as_bytes()[..len];
            let mut v = vec![];
            pieces(t, |p| v.push(p.to_vec()));
            assert!(v.iter().all(|p| p.len() <= MAX_TERM));
            assert!(t.starts_with(&v[0]) && t.ends_with(v.last().unwrap()));
            for w in t.windows(MAX_STRETCH.min(len)) {
                assert!(v.iter().any(|p| memchr::memmem::find(p, w).is_some()), "{len}");
            }
        }
    }

    #[test]
    fn needs() {
        let t = |h, s: &str| Need::Term(h, s.as_bytes().to_vec());
        assert_eq!(Need::text("needle", false, false), t(How::Contains, "needle"));
        assert_eq!(Need::text("needle", true, true), t(How::Exact, "needle"));
        assert_eq!(
            Need::text("aaa-BBB ccc", false, false),
            Need::All(vec![t(How::Exact, "bbb"), t(How::Prefix, "ccc"), t(How::Suffix, "aaa")])
        );
        assert_eq!(Need::text("10.1.2.3", true, true), t(How::Exact, "10.1.2.3"));
        assert_eq!(Need::text("10.1.2.3:", false, true), t(How::Suffix, "10.1.2.3"));
        assert_eq!(Need::text("10.1.2", true, true), Need::Anything);
        assert_eq!(Need::text("ab", true, true), Need::Anything);
        assert_eq!(Need::any([t(How::Exact, "a"), Need::Anything]), Need::Anything);
    }

    #[test]
    fn whole_terms() {
        for (phrase, text, want) in [
            ("bob", "user=BOB logged in", true),
            ("bob", "bobby kabob", false),
            ("bob", "bobby bob", true),
            ("failed login", "a Failed Login!", true),
            ("failed login", "failed logins", false),
            ("10.1.2.3", "from 10.1.2.3:443", true),
            ("10.1.2.3", "at 10.1.2.3.", true),
            ("10.1.2.3", "10.1.2.34 110.1.2.3 5.10.1.2.3 10.1.2.3.4 5..10.1.2.3", false),
            ("-foo", "a-foo", true),
            ("foo", "foo\u{212a}", false),
            ("aa", "aaa aa", true),
        ] {
            assert_eq!(Phrase::new(phrase).unwrap().is_match(text), want, "{phrase} in {text}");
        }
        assert!(Phrase::new("--").is_err() && Phrase::new("").is_err());
    }
}
