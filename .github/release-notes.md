Adds an optional search index and a synthetic log generator. Cases made with v0.10.0 open as they are.

**Optional index.** Works like Kusto's term index: searches for something rare skip almost all of the data.

```
emergency-siem index  mycase                      # add to an existing case (--remove deletes it)
emergency-siem ingest mycase path/to/logs --index
```

- On 5 GB of generated logs, a search with three matches went from 1.1 s to 0.08 s. Common words and overall counts don't get faster
- Building it took about as long as ingesting, and made the case about a fifth bigger
- Results are the same with or without it
- New `has word` search matches whole words: `has mimikatz`, `msg has (failed,denied)`

**Log generator.** Makes realistic mixed logs of any size, with a record of exactly what was written.

```
emergency-siem generate testlogs --size 200GB --files 20 --plant "needle-123" --plant-count 3
```

**Downloads:** each archive holds a single self-contained executable, with nothing to install. They aren't code-signed, so Windows SmartScreen may warn on first run; check the download against `SHA256SUMS`.

**Know before you use it**
- Timestamps without a time zone are read as UTC unless you pass `--tz`. This can't be changed after ingest.
- The web UI is for the local machine only. There are no user accounts or TLS.
- Ingest and search have been tested only on synthetic logs, up to about 5 GB.
