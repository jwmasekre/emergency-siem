Look for a whole list of bad IP addresses, networks and domains at once, with labels, defanged or not. Cases and indexes from v0.12.0 and v0.13.0 work as they are.

```
emergency-siem ioc    mycase iocs.txt                    # label, event count, first and last seen for each
emergency-siem search mycase --ioc iocs.txt -o hits.csv  # the events; the _ioc column says what was found
emergency-siem top    mycase src_ip --ioc iocs.txt       # which machines were involved
emergency-siem serve  mycase --ioc iocs.txt              # Indicators tab, where you can also paste a list
```

- **Lists:** one indicator per line, with an optional label after a tab, comma, semicolon, `|` or space
- **Defanging:** `1.2.3[.]4`, `evil[dot]com`, `hxxps://evil[.]com` and similar are understood
- **Domains:** `evil.com` also finds `www.evil.com`, but not `notevil.com` or `evil.com.au`
- **Encoded links:** domains and single IPv4 addresses are found in text like `u=http%3A%2F%2Fevil.com`
- **Terminal UI:** press `i` for indicators. It used to open the search box; use `/` for that

On 160 GB of generated logs (647 million events), without a usable index, short lists took 39 to 50 s.

**Read results with care**
- Ports are ignored: `1.2.3.4:443` finds that address on any port.
- Links to one page, hashes and email addresses are skipped, and each skipped line is reported.
- An indicator that isn't found only means it isn't in these logs.

**If your index was built by v0.11.0, rebuild it:** run `emergency-siem index mycase`. Until then results are still correct, but at unindexed speed.

**Downloads:** each archive holds a single self-contained executable, with nothing to install. They aren't code-signed, so Windows SmartScreen may warn on first run; check the download against `SHA256SUMS`.

**Know before you use it**
- Timestamps without a time zone are read as UTC unless you pass `--tz`. This can't be changed after ingest.
- The web UI is for the local machine only. There are no user accounts or TLS.
- Tested so far only on synthetic logs, up to 160 GB.
