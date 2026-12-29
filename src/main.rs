mod addr;
mod case;
mod detect;
mod engine;
mod export;
mod generate;
mod index;
mod ingest;
mod ioc;
mod like;
mod parse;
mod query;
mod rules;
mod scan;
mod sigma;
#[cfg(test)]
mod tests;
mod timeparse;
mod tui;
mod web;

use anyhow::{Context, Result, anyhow, bail};
use case::Case;
use chrono_tz::Tz;
use datafusion::arrow::datatypes::SchemaRef;
use clap::{Args, Parser, Subcommand};
use engine::{Engine, Filter, Table, cell};
use export::{Encoder, Format, printable, thousands};
use futures::StreamExt;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

/// Many threads building many small strings: the system allocator costs ingest about a quarter of its speed.
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Portable emergency SIEM: bulk-ingest syslog into a case folder, then search it
/// from a web UI, a terminal UI or the command line.
#[derive(Parser)]
#[command(version, after_help = "Start with:\n  emergency-siem ingest CASE LOGS...\n  emergency-siem serve CASE")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Read log files or folders into a case (created if needed)
    ///
    /// Handles plain text, UTF-16, .gz, .zst, .bz2 and .zip. Safe to interrupt and rerun:
    /// finished files are skipped, and logs that have grown continue where they left off.
    Ingest {
        case: PathBuf,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Parsing rules for unusual formats (see `rules example`)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Time zone of timestamps that don't state one, e.g. America/Chicago
        #[arg(long, default_value = "UTC")]
        tz: String,
        /// Year for timestamps without one (default: worked out from each file's modified time)
        #[arg(long)]
        year: Option<i32>,
        /// Parser threads (default: based on cores and free memory)
        #[arg(long)]
        workers: Option<usize>,
        /// MB of log text per segment; lower it on machines with little memory
        #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u16).range(1..=1024))]
        chunk_mb: u16,
        /// Also build the search index (a case that already has one keeps it up to date anyway)
        #[arg(long)]
        index: bool,
        /// Ingest even files whose content is already in the case
        #[arg(long)]
        force: bool,
    },
    /// Index the words in a case, to make searches for rare ones much faster
    ///
    /// Optional, and safe to add or remove at any time: results are the same either way.
    /// Helps most when looking for something specific (an address, a user, a host name).
    Index {
        case: PathBuf,
        /// Delete the index instead
        #[arg(long)]
        remove: bool,
        #[arg(long)]
        workers: Option<usize>,
    },
    /// Look for known threats using Sigma detection rules
    ///
    /// Rules are the usual .yml files: name files, folders or .zip downloads of them.
    /// Rules that need fields or kinds of log this case doesn't have are left out.
    /// To see the events behind a result: search CASE --sigma RULE.yml
    Detect {
        case: PathBuf,
        #[arg(required = true)]
        rules: Vec<PathBuf>,
        /// How Sigma's names correspond to yours (see `rules sigma-map`)
        #[arg(long)]
        map: Option<PathBuf>,
        /// Leave out rules less serious than this
        #[arg(long, value_enum)]
        level: Option<sigma::Level>,
        /// Only look at events matching this search
        #[arg(long, short = 'q', default_value = "", allow_hyphen_values = true)]
        query: String,
        /// Events at or after this time (UTC)
        #[arg(long)]
        from: Option<String>,
        /// Events before this time (UTC)
        #[arg(long)]
        to: Option<String>,
        /// List the rules that weren't run, and why
        #[arg(long)]
        why: bool,
        #[command(flatten)]
        out: OutArgs,
    },
    /// Look for a list of IP addresses, networks and domains
    ///
    /// One per line, with an optional label after a tab, comma or space. Defanged ones like
    /// 192.0.2[.]4 and hxxp://bad[.]example are fine. A domain also finds its subdomains.
    /// To see the events: search CASE --ioc LIST
    Ioc {
        case: PathBuf,
        #[arg(required = true)]
        lists: Vec<PathBuf>,
        /// Only look at events matching this search
        #[arg(long, short = 'q', default_value = "", allow_hyphen_values = true)]
        query: String,
        /// Events at or after this time (UTC)
        #[arg(long)]
        from: Option<String>,
        /// Events before this time (UTC)
        #[arg(long)]
        to: Option<String>,
        /// Also list the indicators that weren't found
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        out: OutArgs,
    },
    /// Browse a case in the web browser (this machine only)
    Serve {
        case: PathBuf,
        #[command(flatten)]
        sigma: SigmaArgs,
        /// List of addresses and domains to look for (can be repeated; see `ioc`)
        #[arg(long, value_name = "LIST")]
        ioc: Vec<PathBuf>,
        #[arg(long, default_value_t = 7514)]
        port: u16,
    },
    /// Browse a case in the terminal
    Tui {
        case: PathBuf,
        #[command(flatten)]
        sigma: SigmaArgs,
        /// List of addresses and domains to look for (can be repeated; see `ioc`)
        #[arg(long, value_name = "LIST")]
        ioc: Vec<PathBuf>,
    },
    /// Print or export matching events
    Search {
        case: PathBuf,
        #[command(flatten)]
        filter: FilterArgs,
        /// Only these fields, comma-separated
        #[arg(long, short = 'F', value_delimiter = ',')]
        fields: Vec<String>,
        /// Maximum events; 0 for all
        #[arg(long, short = 'n', default_value_t = 100)]
        limit: usize,
        /// Oldest events first
        #[arg(long)]
        oldest: bool,
        #[command(flatten)]
        out: OutArgs,
    },
    /// Count the most common values of a field, or combinations of several
    Top {
        case: PathBuf,
        /// Field, or comma-separated fields
        fields: String,
        #[command(flatten)]
        filter: FilterArgs,
        #[arg(long, short = 'n', default_value_t = 25)]
        limit: usize,
        #[command(flatten)]
        out: OutArgs,
    },
    /// List extracted fields and how many events have each
    Fields {
        case: PathBuf,
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Show event counts over time
    Hist {
        case: PathBuf,
        #[command(flatten)]
        filter: FilterArgs,
        #[arg(long, default_value_t = 40)]
        buckets: usize,
    },
    /// Run read-only SQL against the `events` table
    ///
    /// Column names are case-sensitive. cidr_match(field, '10.0.0.0/8') tests IP ranges.
    Sql {
        case: PathBuf,
        sql: String,
        /// Maximum rows; 0 for all
        #[arg(long, short = 'n', default_value_t = 1000)]
        limit: usize,
        #[command(flatten)]
        out: OutArgs,
    },
    /// Summarise a case: time span, parsers, source files
    Info {
        case: PathBuf,
        /// List every source file with its SHA-256
        #[arg(long)]
        sources: bool,
    },
    /// Work with parsing rules, for logs in unusual formats
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Make synthetic log files of any size, for stress tests and practice
    ///
    /// Mixes ten kinds of source, with day and night rhythm and some broken lines. The same
    /// options and --start always give the same files. Addresses and names are all reserved
    /// for testing. Line counts go in a .summary.json file beside the folder.
    Generate {
        /// Folder to write to
        out: PathBuf,
        /// Total size, e.g. 500MB, 50GB, 1TB
        #[arg(long, short = 's', value_parser = generate::parse_size)]
        size: u64,
        /// Split it over this many files
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100_000))]
        files: u32,
        /// First day covered (default: so that the logs end today)
        #[arg(long, value_parser = generate::parse_start)]
        start: Option<chrono::DateTime<chrono::Utc>>,
        /// Days covered
        #[arg(long, default_value_t = 7.0)]
        days: f64,
        /// Only these kinds of source, comma-separated
        #[arg(long, value_enum, value_delimiter = ',')]
        sources: Vec<generate::Kind>,
        /// Percentage of lines to damage: cut short, not UTF-8, very long, ...
        #[arg(long, default_value_t = 0.1)]
        messy: f64,
        /// Text to hide in some lines, to test finding it
        #[arg(long)]
        plant: Option<String>,
        /// How many lines to hide it in
        #[arg(long, default_value_t = 1, requires = "plant")]
        plant_count: u64,
        /// Change this for different logs
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long)]
        workers: Option<usize>,
    },
    /// Explain the search language
    Syntax,
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Print an annotated example rules file
    Example,
    /// Print the default map of Sigma's field and log names, to adapt for `--map`
    SigmaMap,
    /// Show how the first lines of a file would be parsed, without ingesting
    Test {
        rules: PathBuf,
        file: PathBuf,
        #[arg(long, short = 'n', default_value_t = 5)]
        lines: usize,
        #[arg(long, default_value = "UTC")]
        tz: String,
    },
}

#[derive(Args)]
struct SigmaArgs {
    /// Sigma rules to load: a file, folder or .zip (can be repeated)
    #[arg(long, value_name = "RULES")]
    sigma: Vec<PathBuf>,
    /// How Sigma's names correspond to yours (see `rules sigma-map`)
    #[arg(long, value_name = "FILE")]
    sigma_map: Option<PathBuf>,
}

impl SigmaArgs {
    fn load(&self) -> Result<sigma::Rules> {
        let r = sigma::Rules::load(&self.sigma, self.sigma_map.as_deref())?;
        if !self.sigma.is_empty() {
            eprintln!("loaded {} Sigma rule(s); {} couldn't be used", thousands(r.rules.len() as u64), thousands(r.problems.len() as u64));
        }
        Ok(r)
    }
}

#[derive(Args)]
struct FilterArgs {
    /// Search, e.g. 'action=deny dst_port=22' (see `syntax`)
    #[arg(default_value = "", allow_hyphen_values = true)]
    query: String,
    /// Events at or after this time (UTC), e.g. "2026-07-04 12:00"
    #[arg(long)]
    from: Option<String>,
    /// Events before this time (UTC)
    #[arg(long)]
    to: Option<String>,
    /// Only events that a Sigma rule matches (any of them, if there are several)
    #[arg(long, value_name = "RULES")]
    sigma: Vec<PathBuf>,
    /// How Sigma's names correspond to yours (see `rules sigma-map`)
    #[arg(long, value_name = "FILE", requires = "sigma")]
    sigma_map: Option<PathBuf>,
    /// Only events containing an address or domain from this list (can be repeated; see `ioc`)
    #[arg(long, value_name = "LIST")]
    ioc: Vec<PathBuf>,
}

impl FilterArgs {
    fn get(self, e: &Engine) -> Result<Filter> {
        let mut f = Filter::new(&self.query, self.from.as_deref(), self.to.as_deref())?;
        if !self.sigma.is_empty() {
            let r = sigma::Rules::load(&self.sigma, self.sigma_map.as_deref())?;
            for p in &r.problems {
                eprintln!("warning: {}: {}", printable(&p.file), printable(&p.why));
            }
            f.rule = Some(detect::events_of_all(&r, &e.snapshot().columns)?);
        }
        if !self.ioc.is_empty() {
            f.ioc = Some(ioc::register(load_iocs(&self.ioc)?.into())?);
        }
        Ok(f)
    }
}

fn load_iocs(paths: &[PathBuf]) -> Result<ioc::List> {
    let l = ioc::List::load(paths)?;
    const SHOW: usize = 20;
    for (at, why) in l.problems.iter().take(SHOW) {
        eprintln!("skipped {}: {}", printable(at), printable(why));
    }
    if l.problems.len() > SHOW {
        eprintln!("... and {} more lines skipped", thousands((l.problems.len() - SHOW) as u64));
    }
    if !paths.is_empty() {
        eprintln!("loaded {} indicator(s)", thousands(l.iocs.len() as u64));
    }
    Ok(l)
}

#[derive(Args)]
struct OutArgs {
    /// Output format (default: table, or csv with --output)
    #[arg(long, short = 'f', value_enum)]
    format: Option<Format>,
    /// Write to a file
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
    /// In CSV, defuse cells that spreadsheets would run as formulas (changes the data)
    #[arg(long)]
    excel_safe: bool,
}

impl OutArgs {
    fn format(&self) -> Format {
        self.format.unwrap_or(if self.output.is_some() { Format::Csv } else { Format::Table })
    }

    /// Stream a query to stdout or a file.
    async fn stream(&self, (schema, mut s): (SchemaRef, engine::Batches), limit: usize) -> Result<()> {
        let mut w: Box<dyn Write> = match &self.output {
            Some(p) => {
                Box::new(std::io::BufWriter::new(std::fs::File::create(p).with_context(|| format!("creating {}", p.display()))?))
            }
            None => Box::new(std::io::stdout().lock()),
        };
        let enc = Encoder::new(self.format(), self.excel_safe, &schema);
        w.write_all(&enc.header()?)?;
        let mut n = 0;
        while let Some(b) = s.next().await {
            let mut b = b?;
            if limit > 0 {
                b = b.slice(0, b.num_rows().min(limit - n));
            }
            n += b.num_rows();
            w.write_all(&enc.batch(&b)?)?;
            if limit > 0 && n >= limit {
                break;
            }
        }
        w.flush()?;
        if let Some(p) = &self.output {
            eprintln!("wrote {} row(s) to {}", thousands(n as u64), p.display());
        }
        Ok(())
    }
}

fn main() {
    let cli = Cli::parse();
    let rt = tokio::runtime::Runtime::new().expect("starting runtime");
    let r = rt.block_on(run(cli.cmd));
    // don't wait for abandoned query tasks
    rt.shutdown_background();
    if let Err(e) = r {
        // `... | head` closing the pipe is not an error
        if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
            return;
        }
        eprintln!("error: {}", printable(&format!("{e:#}")));
        std::process::exit(1);
    }
}

fn open(p: &std::path::Path) -> Result<Engine> {
    Engine::open(Case::open(p)?)
}

fn zone(s: &str) -> Result<Tz> {
    s.parse().map_err(|_| anyhow!("unknown time zone '{s}'; use a name like UTC or America/Chicago"))
}

async fn run(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Ingest { case, inputs, rules, tz, year, workers, chunk_mb, index, force } => {
            let opts = ingest::Options {
                tz: zone(&tz)?,
                year,
                rules: rules.as_deref().map(rules::RuleSet::load).transpose()?.unwrap_or_default(),
                rules_name: rules.as_deref().map(std::fs::read_to_string).transpose()?,
                force,
                workers,
                chunk_mb: chunk_mb as usize,
                quiet: false,
            };
            let start = std::time::Instant::now();
            let case = Case::open_or_create(&case)?;
            let s = tokio::task::block_in_place(|| ingest::run(&case, &inputs, &opts))?;
            print_summary(&s, start.elapsed().as_secs_f64(), &tz);
            let has_index = index::status(&case, case.commits()?.iter().flat_map(|c| &c.segments));
            let has_index = has_index.indexed + has_index.unusable > 0;
            if index || has_index {
                build_index(&case, workers, false)?;
            }
        }
        Cmd::Generate { out, size, files, start, days, sources, messy, plant, plant_count, seed, workers } => {
            let start = start.unwrap_or_else(|| {
                let today = chrono::Utc::now().date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
                today - chrono::Duration::days(days.clamp(0.0, 36_500.0).ceil() as i64)
            });
            let o = generate::Options { size, files, start, days, seed, sources, messy, plant, plant_count, workers };
            let began = std::time::Instant::now();
            let m = tokio::task::block_in_place(|| generate::run(&out, &o, false))?;
            let secs = began.elapsed().as_secs_f64();
            println!("{} lines, {:.2} GB in {} file(s), {secs:.1}s ({:.0} MB/s)", thousands(m.counts["lines"]), size as f64 / 1e9, m.files.len(), size as f64 / 1e6 / secs);
            println!("line counts: {}", m.summary.display());
        }
        Cmd::Index { case, remove, workers } => {
            let case = Case::open(&case)?;
            if remove {
                println!("removed {} index file(s)", index::remove(&case, &case.lock()?)?);
            } else {
                build_index(&case, workers, true)?;
            }
        }
        Cmd::Detect { case, rules, map, level, query, from, to, why, out } => {
            let e = open(&case)?;
            let f = Filter::new(&query, from.as_deref(), to.as_deref())?;
            let rules = sigma::Rules::load(&rules, map.as_deref())?;
            let r = detect::run(&e, &rules, &f, level, |n, of| {
                if of > 1 {
                    eprintln!("pass {} of {of}", n + 1);
                }
            });
            print_report(&r.await?, &out, why)?;
        }
        Cmd::Ioc { case, lists, query, from, to, all, out } => {
            let e = open(&case)?;
            let f = Filter::new(&query, from.as_deref(), to.as_deref())?;
            let key = ioc::register(load_iocs(&lists)?.into())?;
            let r = ioc::run(&e, &key, &f).await?;
            let t = r.table(all);
            if !t.rows.is_empty() || out.format() != Format::Table || out.output.is_some() {
                emit(&t, &out)?;
            }
            eprintln!(
                "{} of {} indicators found, in {} event(s){}",
                thousands(r.hits.len() as u64),
                thousands((r.hits.len() + r.unseen.len()) as u64),
                thousands(r.events),
                if all || r.unseen.is_empty() { "" } else { " (--all lists the rest too)" }
            );
        }
        Cmd::Serve { case, sigma, ioc, port } => web::serve(open(&case)?, sigma.load()?, load_iocs(&ioc)?, port).await?,
        Cmd::Tui { case, sigma, ioc } => {
            let e = open(&case)?;
            let (rules, iocs) = (sigma.load()?, load_iocs(&ioc)?);
            tokio::task::block_in_place(|| tui::run(e, rules, iocs))?
        }
        Cmd::Search { case, filter, fields, limit, oldest, out } => {
            let e = open(&case)?;
            let f = filter.get(&e)?;
            // few enough rows to hold: see which columns they use instead of searching twice
            if fields.is_empty() && out.format() == Format::Csv && (1..=10_000).contains(&limit) {
                let t = e.search_table(&f, limit, oldest).await?;
                emit(&t, &out)?;
                if let Some(p) = &out.output {
                    eprintln!("wrote {} row(s) to {}", thousands(t.rows.len() as u64), p.display());
                }
                return Ok(());
            }
            let fields = match (fields.is_empty(), out.format()) {
                (true, Format::Table) => ["_time", "_host", "_app", "_msg"].map(String::from).to_vec(),
                (true, Format::Raw) => vec!["_raw".into()],
                // leave out columns that would be empty throughout
                (true, Format::Csv) => {
                    let mut v: Vec<String> = case::BUILTIN.map(String::from).to_vec();
                    v.extend(e.fields(&f).await?.into_iter().map(|x| x.0));
                    v
                }
                _ => fields,
            };
            if out.format() == Format::Table && out.output.is_none() {
                let t = e.search_table_of(&f, &fields, limit, oldest).await?;
                print_table(&t, true)?;
                if limit > 0 && t.rows.len() == limit {
                    eprintln!("(stopped at {limit}; use -n for more, 0 for all)");
                }
            } else {
                let s = e.search_stream(&f, &fields, (limit > 0).then_some(limit), 0, oldest).await?;
                out.stream(s, limit).await?;
            }
        }
        Cmd::Top { case, fields, filter, limit, out } => {
            let e = open(&case)?;
            let fields: Vec<String> = fields.split(',').map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect();
            let t = e.top(&filter.get(&e)?, &fields, limit).await?;
            emit(&t, &out)?;
        }
        Cmd::Fields { case, filter } => {
            let e = open(&case)?;
            let rows = e.fields(&filter.get(&e)?).await?;
            let rows = rows.into_iter().map(|(f, n)| vec![f.into(), n.into()]).collect();
            print_table(&Table { columns: vec!["field".into(), "events".into()], rows, truncated: false }, false)?;
        }
        Cmd::Hist { case, filter, buckets } => {
            let e = open(&case)?;
            let h = e.histogram(&filter.get(&e)?, buckets).await?;
            let max = h.counts.iter().copied().max().unwrap_or(0).max(1);
            let mut o = std::io::stdout().lock();
            for (i, n) in h.counts.iter().enumerate() {
                let bar = "█".repeat((*n as f64 / max as f64 * 50.0).ceil() as usize);
                writeln!(o, "{}  {:>13}  {bar}", timeparse::display(h.start + i as i64 * h.bucket_us), thousands(*n))?;
            }
            writeln!(o, "{} events, {} without a timestamp", thousands(h.total), thousands(h.undated))?;
        }
        Cmd::Sql { case, sql, limit, out } => {
            let e = open(&case)?;
            if out.format() == Format::Table && out.output.is_none() {
                let t = e.sql(&sql, if limit == 0 { usize::MAX } else { limit }).await?;
                print_table(&t, false)?;
                if t.truncated {
                    eprintln!("(stopped at {limit}; use -n for more, 0 for all)");
                }
            } else {
                out.stream(e.open_stream(&sql).await?, limit).await?;
            }
        }
        Cmd::Info { case, sources } => info(&open(&case)?, sources)?,
        Cmd::Rules(RulesCmd::Example) => print!("{}", rules::EXAMPLE),
        Cmd::Rules(RulesCmd::SigmaMap) => print!("{}", sigma::MAP_EXAMPLE),
        Cmd::Rules(RulesCmd::Test { rules, file, lines, tz }) => test_rules(&rules, &file, lines, zone(&tz)?)?,
        Cmd::Syntax => print!("{}", query::HELP),
    }
    Ok(())
}

fn build_index(case: &Case, workers: Option<usize>, verify: bool) -> Result<()> {
    let start = std::time::Instant::now();
    let n = tokio::task::block_in_place(|| index::update(case, &case.lock()?, workers, verify, false))?;
    let s = index::status(case, case.commits()?.iter().flat_map(|c| &c.segments));
    println!("indexed {n} segment(s) in {:.1}s; the index takes {:.2} GB", start.elapsed().as_secs_f64(), s.bytes as f64 / 1e9);
    Ok(())
}

fn print_summary(s: &ingest::Summary, secs: f64, tz: &str) {
    println!(
        "ingested {} events from {} file(s), {:.2} GB in {:.1}s",
        thousands(s.events),
        s.files,
        s.bytes as f64 / 1e9,
        secs
    );
    for (p, n) in &s.parsers {
        println!("  {:>15}  parsed as {}", thousands(*n), printable(p));
    }
    if s.undated > 0 {
        println!("  {:>15}  have no recognised timestamp (time filters exclude them)", thousands(s.undated));
    }
    println!("times without a zone were read as {tz}");
    const SHOW: usize = 20;
    for (p, why) in s.skipped.iter().take(SHOW) {
        println!("skipped {}: {}", printable(p), printable(why));
    }
    if s.skipped.len() > SHOW {
        println!("... and {} more skipped", s.skipped.len() - SHOW);
    }
    for w in s.warnings.iter().take(SHOW) {
        eprintln!("warning: {}", printable(w));
    }
    if s.warnings.len() > SHOW {
        eprintln!("... and {} more warnings", s.warnings.len() - SHOW);
    }
}

fn info(e: &Engine, sources: bool) -> Result<()> {
    let s = e.snapshot();
    let mut o = std::io::stdout().lock();
    let files: Vec<_> = s.commits.iter().flat_map(|c| c.sources.iter().map(move |x| (c, x))).collect();
    let show = |t: Option<i64>| t.map(timeparse::display).unwrap_or_else(|| "-".into());
    writeln!(o, "case      {}", e.case.dir.display())?;
    writeln!(o, "events    {} ({} without a timestamp)", thousands(s.events), thousands(s.undated))?;
    writeln!(o, "span      {} to {} UTC", show(s.min_time), show(s.max_time))?;
    writeln!(o, "sources   {}", files.len())?;
    writeln!(o, "fields    {}", s.field_counts.len())?;
    let ix = index::status(&e.case, s.commits.iter().flat_map(|c| &c.segments));
    match ix.indexed {
        n if ix.unusable > 0 => writeln!(o, "index     {n} of {} segments; {} more need rebuilding: run `index`", ix.segments, ix.unusable)?,
        0 => writeln!(o, "index     none")?,
        n => writeln!(o, "index     {n} of {} segments, {:.2} GB", ix.segments, ix.bytes as f64 / 1e9)?,
    }
    for (p, n) in &s.parsers {
        writeln!(o, "parser    {}: {}", printable(p), thousands(*n))?;
    }
    for (_, x) in files.iter().filter(|(_, x)| x.error.is_some()) {
        writeln!(o, "PARTIAL   {}: {}", printable(&x.path), printable(x.error.as_deref().unwrap_or("")))?;
    }
    if sources {
        writeln!(o, "\nsha256\tbytes\tstart\tevents\tmodified\tingested\tzone\tpath")?;
        for (c, x) in files {
            writeln!(
                o,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                x.sha256, x.size, x.start_offset, x.events, x.mtime, c.time, c.timezone, printable(&x.path)
            )?;
        }
    }
    Ok(())
}

fn test_rules(rules: &std::path::Path, file: &std::path::Path, lines: usize, tz: Tz) -> Result<()> {
    use std::io::{BufRead, Read};
    let rules = rules::RuleSet::load(rules)?;
    let f = std::fs::File::open(file).with_context(|| format!("opening {}", file.display()))?;
    let ctx = timeparse::TimeCtx::new(tz, None, f.metadata()?.modified()?.into());
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let mut r = std::io::BufReader::new(encoding_rs_io::DecodeReaderBytes::new(f.take(64 << 20)));
    let mut o = std::io::stdout().lock();
    writeln!(o, "{} rule(s) loaded", rules.len())?;
    let mut buf = Vec::new();
    let mut n = 0;
    while n < lines {
        buf.clear();
        if r.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&buf);
        let line = text.trim_end_matches(['\n', '\r']);
        if line.trim().is_empty() {
            continue;
        }
        n += 1;
        let ev = parse::parse_line(line, &name, &rules, &ctx);
        writeln!(o, "\n{}", printable(line))?;
        let mut show = |k: &str, v: Option<&str>| match v {
            Some(v) => writeln!(o, "  {k:<16} {}", printable(v)),
            None => Ok(()),
        };
        show("_rule", Some(&ev.rule))?;
        show("_time", Some(&ev.time.map(timeparse::display).unwrap_or_else(|| "(none)".into())))?;
        show("_host", ev.host.as_deref())?;
        show("_app", ev.app.as_deref())?;
        show("_pid", ev.pid.as_deref())?;
        show("_severity", ev.level.map(|l| parse::SEVERITIES[l as usize]))?;
        show("_msg", Some(&ev.msg))?;
        for (k, v) in &ev.fields {
            show(k, Some(v))?;
        }
    }
    if n == 0 {
        bail!("{} has no lines to test", file.display());
    }
    Ok(())
}

fn print_report(r: &detect::Report, out: &OutArgs, why: bool) -> Result<()> {
    if out.format() == Format::Table && out.output.is_none() {
        let mut o = std::io::stdout().lock();
        for h in &r.hits {
            let what = if h.correlation { "alert(s)" } else { "event(s)" };
            let level = sigma::Level::name(h.level);
            let dash = |t: &Option<String>| t.clone().unwrap_or_else(|| "undated".into());
            writeln!(o, "{:<13} {}", if level.is_empty() { "-" } else { level }, printable(&h.title))?;
            writeln!(o, "{:14}{} {what}, {} to {}", "", thousands(h.count), dash(&h.first), dash(&h.last))?;
            for (g, n) in &h.groups {
                writeln!(o, "{:14}  {}{}", "", printable(g), if *n > 1 { format!("  ({} times)", thousands(*n)) } else { String::new() })?;
            }
            for n in &h.notes {
                writeln!(o, "{:14}note: {}", "", printable(n))?;
            }
            writeln!(o, "{:14}{}\n", "", printable(&h.file))?;
        }
    } else {
        emit(&r.table(), out)?;
    }
    if why {
        for (title, w) in &r.not_applicable {
            eprintln!("not run: {}: {}", printable(title), printable(w));
        }
        for (file, w) in &r.problems {
            eprintln!("unusable: {}: {}", printable(file), printable(w));
        }
    }
    eprintln!(
        "{} of {} rules found something. {} more can't apply to this case, {} couldn't be used{}",
        thousands(r.hits.len() as u64),
        thousands(r.ran as u64),
        thousands(r.not_applicable.len() as u64),
        thousands(r.problems.len() as u64),
        if why || r.not_applicable.len() + r.problems.len() == 0 { "" } else { " (--why lists them)" }
    );
    Ok(())
}

fn emit(t: &Table, out: &OutArgs) -> Result<()> {
    if out.format() == Format::Table && out.output.is_none() {
        return print_table(t, false);
    }
    if out.format() == Format::Raw {
        bail!("raw output only applies to search");
    }
    // small, already in memory: reuse the encoder's rules through JSON or CSV directly
    let mut w: Box<dyn Write> = match &out.output {
        Some(p) => Box::new(std::fs::File::create(p)?),
        None => Box::new(std::io::stdout().lock()),
    };
    w.write_all(&Encoder::table(out.format(), out.excel_safe, t)?)?;
    Ok(())
}

/// Aligned columns. The last column of a listing is cut to the terminal width.
fn print_table(t: &Table, cut: bool) -> Result<()> {
    let rows: Vec<Vec<String>> = t.rows.iter().map(|r| r.iter().map(|v| printable(&cell(v))).collect()).collect();
    let tty = std::io::stdout().is_terminal();
    let cap = if tty { 60 } else { usize::MAX };
    let width = |s: &str| s.chars().count();
    let widths: Vec<usize> = t
        .columns
        .iter()
        .enumerate()
        .map(|(i, c)| rows.iter().map(|r| width(&r[i])).max().unwrap_or(0).max(width(c)).min(cap))
        .collect();
    let term = if tty && cut { crossterm::terminal::size().map_or(usize::MAX, |s| s.0 as usize) } else { usize::MAX };
    let mut o = std::io::BufWriter::new(std::io::stdout().lock());
    let header: Vec<String> = t.columns.iter().map(|c| printable(c)).collect();
    for r in std::iter::once(&header).chain(&rows) {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            let last = i + 1 == r.len();
            if last {
                line.push_str(c);
            } else {
                let shown: String = if width(c) > cap { c.chars().take(cap - 1).chain(['…']).collect() } else { c.clone() };
                line.push_str(&shown);
                line.extend(std::iter::repeat_n(' ', widths[i] - width(&shown) + 2));
            }
        }
        if width(&line) > term {
            line = line.chars().take(term.saturating_sub(1)).chain(['…']).collect();
        }
        writeln!(o, "{}", line.trim_end())?;
    }
    o.flush()?;
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn arguments() {
        <Cli as clap::CommandFactory>::command().debug_assert();
        for args in [
            "top c src_ip,dst_ip",
            "top c src_ip action=deny -n 5",
            "search c",
            "search c -action=allow -n 2",
            "fields c",
            "hist c --from 2026-07-04",
            "index c --remove",
            "generate d -s 5GB --files 3 --sources asa,web --plant x --plant-count 4 --start 2026-07-01",
            "ingest c logs --index",
            "detect c rules more.zip --level high -q action=deny -f json",
            "search c action=deny --sigma r.yml",
            "ioc c list.txt more.csv -q action=deny --all -o x.csv",
            "top c src_ip --ioc list.txt",
            "serve c --ioc list.txt --sigma a --sigma b --sigma-map m.yml",
        ] {
            Cli::try_parse_from(["x"].into_iter().chain(args.split(' '))).unwrap_or_else(|e| panic!("{args}: {e}"));
        }
    }
}
