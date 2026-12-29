Run Sigma detection rules against a case, and write parsing rules in YAML. Cases and indexes from v0.12.0 work as they are.

```
emergency-siem detect mycase sigma_core.zip --level medium
emergency-siem search mycase --sigma rule.yml        # the events behind a result
emergency-siem serve  mycase --sigma sigma_core.zip  # Detections tab; in the terminal UI, press d
```

- **Sigma rules:** load files, folders or a [SigmaHQ](https://github.com/SigmaHQ/sigma/releases) .zip as downloaded, or add rule files in the web UI
- **Correlations:** `event_count`, `value_count`, `temporal` and `temporal_ordered`, for things like "10 failed logins on one host in 5 minutes"
- **Field names:** common Sigma names are matched to what logs call them. Adapt the rest with `rules sigma-map` and `--map`
- **YAML parsing rules:** `--rules` accepts `.yml` and `.yaml` files with the same settings as TOML

Of 3,672 published rules compared with pySigma on made-up events, 3,670 gave the same counts; the other two involve non-English capitals, which the comparison database couldn't match. Keyword-only and correlation rules weren't part of that comparison. SigmaHQ's core set took 142 s on 160 GB of generated logs (647 million events).

**Read results with care**
- No hits isn't an all-clear. Most published rules need Windows, Sysmon or cloud logs, and rules your case has no fields or events for aren't run. `--why` lists them.
- Rules that only look for keywords can match a lot of harmless lines. Results say so when a rule was tried on every event because its log source isn't in the map.
- Not supported: old `| count()` conditions, regular expressions with lookaround, and Sigma filters. Such rules are reported as unusable.

**Downloads:** each archive holds a single self-contained executable, with nothing to install. They aren't code-signed, so Windows SmartScreen may warn on first run; check the download against `SHA256SUMS`.

**Know before you use it**
- Timestamps without a time zone are read as UTC unless you pass `--tz`. This can't be changed after ingest.
- The web UI is for the local machine only. There are no user accounts or TLS.
- Tested so far only on synthetic logs, up to 160 GB.
