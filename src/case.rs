//! A case is a self-contained folder:
//!
//!   case.json            marker and format version
//!   commits/000001.json  one per atomic batch: sources (with SHA-256) and segments
//!   segments/*.parquet   the events
//!   segments/*.idx       optional term index, see index.rs
//!   tmp/                 query spill space
//!
//! A segment exists only once a commit names it, and commits are written with an atomic
//! rename. So readers never see half-ingested data, and an interrupted ingest loses at
//! most the files that were in flight.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

const FORMAT: u32 = 1;

/// Standard columns present in every segment, in display order.
pub const BUILTIN: [&str; 13] = [
    "_time", "_host", "_app", "_pid", "_facility", "_severity", "_level", "_msg", "_raw", "_rule", "_file", "_offset",
    "_extra",
];

#[derive(Serialize, Deserialize)]
struct Marker {
    format: u32,
    created: String,
    tool: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Source {
    pub path: String,
    /// Size and hash of the file on disk, as read (compressed files: the compressed bytes).
    pub size: u64,
    pub mtime: String,
    pub sha256: String,
    pub events: u64,
    /// Where reading started: non-zero when an already-ingested log had grown.
    #[serde(default)]
    pub start_offset: u64,
    /// Plain text, so a later, longer version can be resumed.
    #[serde(default)]
    pub resumable: bool,
    /// Set if reading stopped early (corrupt archive etc.); events up to there were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Segment {
    pub file: String,
    pub rows: u64,
    pub undated: u64,
    pub min_time: Option<i64>,
    pub max_time: Option<i64>,
    /// Extracted field -> number of events that have it.
    pub fields: BTreeMap<String, u64>,
    /// Which parser claimed how many events.
    pub parsers: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Commit {
    pub time: String,
    pub tool: String,
    pub timezone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    pub sources: Vec<Source>,
    pub segments: Vec<Segment>,
}

pub struct Case {
    pub dir: PathBuf,
}

/// Held for the duration of an ingest.
pub struct WriteLock(#[allow(dead_code)] File);

impl Case {
    pub fn open(dir: &Path) -> Result<Self> {
        let marker = dir.join("case.json");
        let text = fs::read_to_string(&marker)
            .with_context(|| format!("{} is not a case folder (no readable case.json)", dir.display()))?;
        let m: Marker = serde_json::from_str(&text).with_context(|| format!("reading {}", marker.display()))?;
        if m.format != FORMAT {
            bail!("case uses format {}, this version of the tool understands {FORMAT}", m.format);
        }
        Ok(Self { dir: plain_path(&fs::canonicalize(dir)?) })
    }

    pub fn open_or_create(dir: &Path) -> Result<Self> {
        if !dir.join("case.json").exists() {
            if dir.exists() && fs::read_dir(dir)?.next().is_some() {
                bail!("{} exists, isn't a case and isn't empty; pick another folder for the case", dir.display());
            }
            fs::create_dir_all(dir)?;
            let m = Marker { format: FORMAT, created: now(), tool: tool() };
            write_atomic(&dir.join("case.json"), &serde_json::to_vec_pretty(&m)?)?;
        }
        let case = Self::open(dir)?;
        for d in ["commits", "segments", "tmp"] {
            fs::create_dir_all(case.dir.join(d))?;
        }
        Ok(case)
    }

    pub fn lock(&self) -> Result<WriteLock> {
        let f = File::create(self.dir.join("ingest.lock"))?;
        match f.try_lock() {
            Ok(()) => Ok(WriteLock(f)),
            Err(fs::TryLockError::WouldBlock) => bail!("another ingest is already running on this case"),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    fn commit_paths(&self) -> Result<Vec<PathBuf>> {
        let mut v: Vec<PathBuf> = match fs::read_dir(self.dir.join("commits")) {
            Ok(d) => d
                .filter_map(|e| Some(e.ok()?.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "json"))
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        v.sort();
        Ok(v)
    }

    pub fn commit_count(&self) -> Result<usize> {
        Ok(self.commit_paths()?.len())
    }

    pub fn commits(&self) -> Result<Vec<Commit>> {
        self.commit_paths()?
            .iter()
            .map(|p| {
                let bytes = fs::read(p)?;
                serde_json::from_slice(&bytes).with_context(|| format!("reading {}", p.display()))
            })
            .collect()
    }

    pub fn segment_path(&self, file: &str) -> PathBuf {
        self.dir.join("segments").join(file)
    }

    /// Requires the write lock.
    pub fn commit(&self, _lock: &WriteLock, c: &Commit) -> Result<()> {
        let next = match self.commit_paths()?.last().and_then(|p| p.file_stem()?.to_str()?.parse::<u64>().ok()) {
            Some(n) => n + 1,
            None => 1,
        };
        write_atomic(&self.dir.join("commits").join(format!("{next:06}.json")), &serde_json::to_vec(c)?)
    }

    /// Delete segments (and index files) left by an interrupted ingest. Requires the write lock.
    pub fn sweep(&self, _lock: &WriteLock, commits: &[Commit]) -> Result<usize> {
        let live: HashSet<&str> = commits.iter().flat_map(|c| &c.segments).map(|s| s.file.as_str()).collect();
        let mut n = 0;
        for e in fs::read_dir(self.dir.join("segments"))? {
            let e = e?;
            let name = e.file_name();
            let name = name.to_string_lossy();
            let Some((stem, ext)) = name.split_once('.').filter(|(s, _)| s.starts_with("seg-")) else { continue };
            let orphan = match ext {
                "parquet" | "idx" => !live.contains(format!("{stem}.parquet").as_str()),
                "idx-tmp" => true,
                _ => false,
            };
            if orphan {
                fs::remove_file(e.path())?;
                n += usize::from(ext == "parquet");
            }
        }
        Ok(n)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn tool() -> String {
    concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION")).into()
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Drop Windows' `\\?\` prefix, which many consumers (and people) don't expect.
pub fn plain_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}").into();
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) => rest.into(),
        None => p.to_path_buf(),
    }
}
