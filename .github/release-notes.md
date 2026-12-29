First release. A portable emergency SIEM: point it at a pile of syslog files, get a compressed, searchable case folder.

```
emergency-siem ingest mycase path/to/logs
emergency-siem serve  mycase      # web UI; or: tui, search, top, hist, sql
```

- Reads plain text, UTF-16, gz, zst, bz2 and zip; safe to interrupt and rerun
- Parses RFC 3164/5424, Kiwi, key=value (SonicWall, Fortinet, iptables...) and JSON, plus your own rules for odd formats
- One search language across the web UI, terminal UI and command line, with read-only SQL when you need more
- Keeps the raw line, source file and byte offset of every event, and the SHA-256 of every source file

**Downloads:** each archive holds a single self-contained executable, with nothing to install. They aren't code-signed, so Windows SmartScreen may warn on first run; check the download against `SHA256SUMS`.

**Know before you use it**
- Timestamps without a time zone are read as UTC unless you pass `--tz`. This can't be changed after ingest.
- The web UI is for the local machine only. There are no user accounts or TLS.
- Tested so far on synthetic logs up to about 5 GB.
