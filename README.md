# emergency-siem

A portable emergency SIEM. Point it at a pile of syslog files and it builds a compressed,
queryable case folder you can search from a browser, a terminal UI, or the command line.
One executable, no services to install, works offline.

## Quick start

Download the archive for Windows or Linux (x64) from
[Releases](https://github.com/jwmasekre/emergency-siem/releases) and unpack it.
To build it yourself: `cargo build --release` (Rust 1.90 or later).

```
emergency-siem ingest  mycase  D:\syslog            # files and/or folders
emergency-siem serve   mycase                       # web UI, prints a link to open
emergency-siem tui     mycase                       # terminal UI
emergency-siem search  mycase  'action=deny dst_port=(22,3389) src_ip!=@private'
```

## Ingest

* Reads plain text, UTF-16, `.gz`, `.zst`, `.bz2` and `.zip`, recognised by content rather than file name.
* Understands RFC 3164, RFC 5424, ISO-timestamped syslog and Kiwi files, and extracts `key=value`
  pairs (SonicWall, Fortinet, iptables...) and JSON. **A line it can't parse is still stored and searchable.**
* `src=10.0.0.5:51234:X0` is also split into `src_ip`, `src_port` and `src_if` (same for `dst`).
* Safe to interrupt and rerun. Finished files are skipped by SHA-256, and a plain-text log that has
  grown continues from where it ended. Files under 32 MB are committed in groups.
* Originals are only read. Each event keeps its raw line, source file and byte offset
  (for compressed or UTF-16 files, the offset is into the decoded text).

**Time zones:** everything is stored and shown in UTC. Timestamps that don't state a zone are assumed
to be UTC unless you pass, say, `--tz America/Chicago`. Get this right at ingest; it can't be changed later.
Timestamps without a year get one from the file's modified time, or `--year`.

### Odd formats

Describe them in a small rules file: a regex with named groups, delimited columns, JSON, or key=value.

```
emergency-siem rules example > my.toml            # annotated examples to edit
emergency-siem rules test my.toml weird.log       # see how lines would parse
emergency-siem ingest mycase weird.log --rules my.toml
```

The file can be YAML instead, if its name ends in `.yml` or `.yaml`. The settings are the same:

```yaml
rules:
  - name: acme-app
    scope: line
    delimiter: "|"
    columns: [_time, _severity, user, src, _msg]
    time_format: "%d.%m.%Y %H:%M:%S"
```

### Index (optional)

```
emergency-siem index mycase                       # add one to an existing case
emergency-siem ingest mycase D:\syslog --index    # or build it as part of ingest
emergency-siem index mycase --remove
```

The index records which small blocks of the case each word occurs in, much like Kusto's term index, so a
search for something rare skips nearly everything else. **Results are the same with or without it.**

* It helps when hunting for something specific: an address, a user, a host name, a hash. It does nothing for
  common words or for counting over everything, so skip it if that's all you need.
* On 5 GB of generated logs (20 million lines), a search with three matches went from 1.1 s to 0.08 s. Building
  the index took about as long as ingesting, and made the case about a fifth bigger.
* Once a case has an index, later ingests keep it up to date. If a file is missing or damaged, that part
  of the case is searched in full, and running `index` again repairs it.

Words are runs of ASCII letters and digits, three or longer. IPv4, IPv6 and MAC addresses are stored as numbers,
so a search for one address, or a whole network, goes straight to it.
`has word` matches whole words and is the fastest search; plain text, `field=value` and IP ranges use the index too.

## Search

`emergency-siem syntax` prints the full reference. The same language works in all three interfaces.

| | |
|---|---|
| `"failed login"` | text anywhere in the raw line, ignoring case |
| `has mimikatz` `msg has (failed,denied)` | whole words, ignoring case: `has fail` doesn't match `failed` |
| `usr=bob*` `usr="bob smith"` | wildcard, exact |
| `10.1.2.3` `10.1.0.0/16` `2001:db8::1` `00:11:22:33:44:55` | that address or network anywhere, however it's written |
| `src=10.0.0.0/8` `dst!=@private` | IP ranges |
| `dst_port=(22,3389)` `rcvd>1000000` | lists, numbers |
| `msg~"(?i)vpn\|ssl"` | regular expression |
| `A B` `A OR B` `-A` `( )` | and, or, not, grouping |

Addresses match in any spelling: `2001:db8::1` finds `2001:0DB8:0:0:0:0:0:1`, and `0011.2233.4455` finds
`00-11-22-33-44-55`. Put quotes around an address to search for exactly that text instead.

`!=` and `-` also keep events that lack the field. Add `usr=*` to require it.

## Detections (Sigma rules)

[Sigma](https://sigmahq.io) rules describe signs of known attacks, and thousands are published. Download a set
beforehand (the .zip from [SigmaHQ](https://github.com/SigmaHQ/sigma/releases) works as it is) and run it offline:

```
emergency-siem detect mycase sigma_core.zip my-rules/ --level medium
emergency-siem search mycase --sigma my-rules/bad.yml      # the events behind a result; also works with top, hist, fields
emergency-siem serve  mycase --sigma sigma_core.zip        # adds them to the Detections tab (`tui` too: press d)
```

* **A quiet result isn't an all-clear.** Most published rules need Windows, Sysmon or cloud logs, and rules for
  fields or log types your case doesn't have are left out. `--why` lists them with the reason.
* Rules use Sigma's own names (`src_ip`, `CommandLine`...). Common ones are matched to what logs call them; for the
  rest, adapt the output of `rules sigma-map` and pass it with `--map` (`--sigma-map` for the other commands).
* If the map doesn't say which events a rule is meant for, it's tried on all of them and the result carries a note.
  Expect false positives from those.
* Correlation rules of type `event_count`, `value_count`, `temporal` and `temporal_ordered` work, for things like
  "10 failed logins from one address in 5 minutes":

```yaml
title: Failed SSH login
name: ssh_fail
logsource: { product: linux, service: sshd }
detection:
  failed: ["Failed password"]
  condition: failed
---
title: SSH password guessing
level: high
correlation:
  type: event_count
  rules: [ssh_fail]
  group-by: [_host]
  timespan: 5m
  condition: { gte: 10 }
```

Not supported: the old `| count()` conditions, regular expressions with lookaround, and Sigma filters. Rules
that use them are reported, not skipped silently.

## Indicators (addresses and domains)

Got a list of bad addresses and domains? Look for all of them at once:

```
emergency-siem ioc    mycase iocs.txt                    # each one's label, event count, first and last time seen
emergency-siem search mycase --ioc iocs.txt -o hits.csv  # the events; the _ioc column says what was found, and its label
emergency-siem top    mycase src_ip --ioc iocs.txt       # which machines were involved (also: hist, fields)
emergency-siem serve  mycase --ioc iocs.txt              # Indicators tab, where you can also paste a list (`tui` too: press i)
```

One indicator per line, with an optional label after a tab, comma, semicolon, `|` or space:

```
1.2.3[.]4	c2
hxxps://cybercrime[.]net	loader
2001:db8::1
198.51.100.0/24	scanner
```

* IPv4, IPv6, networks and domains, defanged or not: `[.]` `(.)` `[dot]` `\.` `[:]` `hxxp://`. Lines starting with `#`
  are skipped. If an indicator isn't in the first column, the first column that holds one is used.
* **A domain also finds its subdomains:** `evil.com` finds `www.evil.com`, but not `notevil.com` or `evil.com.au`.
  IPv6 addresses match in any spelling.
* A port is ignored (`1.2.3.4:443` finds any port). A link to one page is skipped, since its host may be a legitimate
  site: list the host yourself if you want it. Hashes and email addresses are skipped too. Skipped lines are reported.
* Domains and single IPv4 addresses are also found inside encoded links (`u=http%3A%2F%2Fevil.com`), and domains
  in Windows DNS debug logs (`(4)evil(3)com(0)`).
* `--all` lists the ones that weren't found. That only means they aren't in these logs.

## Commands

| Old option | Now |
|---|---|
| *(all fields)* | `fields CASE [query]` |
| `--values-for usr=` | `top CASE usr [query]` |
| `--group-by src= dst=` | `top CASE src_ip,dst_ip [query]` |
| `--filter "action=deny"` | `search CASE 'action=deny' -f raw -n 0 -o out.log` |
| `--return-fields src= dst=` | `search CASE 'action=deny' -F src,dst -n 0 -o out.csv` |

Also `hist` (events over time), `sql`, and `info --sources` (file list with hashes).
Most take `--from`/`--to` and `-o FILE`; `--help` on any command has details.

### SQL

```
emergency-siem sql mycase "SELECT src_ip, count(DISTINCT dst_ip) AS targets FROM events
                          WHERE dst_port = '3389' GROUP BY src_ip ORDER BY targets DESC LIMIT 20"
```

Read-only, one table (`events`), case-sensitive column names. Extracted fields are text, so use
`TRY_CAST(rcvd AS BIGINT)` for arithmetic. Segments are ordinary Parquet files, so DuckDB, pandas and
the like can read `mycase/segments/*.parquet` too.

## Test data

`generate` makes synthetic logs of any size, for stress tests and practice:

```
emergency-siem generate testlogs --size 200GB --files 20
emergency-siem generate testlogs2 --size 5GB --sources asa,linux,windows --plant "needle-123" --plant-count 3
```

It mixes ten kinds of source (SonicWall, ASA, FortiGate, Palo Alto, Linux, RFC 5424 and JSON applications, web,
DNS/DHCP, Windows) with day and night rhythm, and damages 0.1% of lines by default (`--messy`).
`testlogs.summary.json` records how many lines of each kind were written, to check results against. The same options
give the same files, as long as you set `--start`. Addresses and domains come from private and reserved
ranges, not real hosts. It refuses to fill the disk or overwrite files.

## Security notes

* `serve` listens on 127.0.0.1 only, and needs the token in the link it prints. There are no user accounts
  or TLS, so don't expose it through a proxy or port forward.
* Log content is treated as hostile: escaped in the browser, stripped of control characters in the terminal.
* CSV exported from the web UI has cells beginning with `= + - @` prefixed with `'`, so a spreadsheet won't run
  them. The CLI writes data unaltered unless you add `--excel-safe`.
* A case folder contains the full logs, unencrypted. Protect it like the originals.

## Layout

| | |
|---|---|
| `src/parse.rs` `rules.rs` `timeparse.rs` | a line to an event |
| `src/ingest.rs` `case.rs` | files to Parquet segments, and the on-disk format |
| `src/addr.rs` | finding addresses in text |
| `src/index.rs` `scan.rs` | the optional term index, and using it to skip data |
| `src/sigma.rs` `detect.rs` `like.rs` | Sigma rules to SQL, running them, and matching many patterns at once |
| `src/ioc.rs` | lists of addresses and domains: reading, matching and counting |
| `src/generate.rs` | synthetic logs |
| `src/query.rs` `engine.rs` | search language to SQL, and execution (DataFusion) |
| `src/main.rs` `tui.rs` `web.rs` `web/index.html` | the three interfaces |
| `examples/quickscan.rs` | the original one-pass scanner: `cargo run --release --example quickscan -- <file>` |

Not built yet: a live syslog listener, and a shared server with logins and TLS.

## License

GPL-3.0. See `LICENSE`.
