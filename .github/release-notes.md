Newest-first searching, and an index that understands IPv4, IPv6 and MAC addresses. Cases from earlier versions open as they are.

**If you have an index, rebuild it:** run `emergency-siem index mycase`. Until then searches still give correct results, but at unindexed speed.

Measured on 160 GB of generated logs (647 million events):

| Search | v0.11.0, no index | v0.11.0, index | v0.12.0, no index | v0.12.0, index |
|---|---|---|---|---|
| One IP address, newest 100 | 41 s | 8.5 s | 5.8 s | **1.5 s** |
| One MAC address | 28 s | 27 s | 32 s | **0.5 s** |
| Rare text, 7 matches | 30 s | 0.5 s | 32 s | 0.6 s |

- **Newest first:** on large cases, a search with a limit reads the newest data first and stops once it has enough, with or without an index
- **Addresses in any spelling:** `2001:db8::1` finds `2001:0DB8:0:0:0:0:0:1`, and `0011.2233.4455` finds `00-11-22-33-44-55`
- **Networks anywhere in a line:** search for just `10.1.0.0/16`, without naming a field
- **Faster CSV export:** exports of up to 10,000 rows search once instead of twice, and include only the columns those rows use

**What changed**
- An unquoted address now means exactly that address: `10.1.2.3` no longer matches inside `10.1.2.34`. Put quotes around it to search for the literal text.
- Without an index, searches with few or no matches are slightly slower: about 2 seconds in 30 at this size, and 4 for MAC addresses.
- Building the index takes about 20% longer, and it is about 4% bigger.

**Downloads:** each archive holds a single self-contained executable, with nothing to install. They aren't code-signed, so Windows SmartScreen may warn on first run; check the download against `SHA256SUMS`.

**Know before you use it**
- Timestamps without a time zone are read as UTC unless you pass `--tz`. This can't be changed after ingest.
- The web UI is for the local machine only. There are no user accounts or TLS.
- Tested so far only on synthetic logs, up to 160 GB.
