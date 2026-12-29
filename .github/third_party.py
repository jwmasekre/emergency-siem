"""Collect the licence texts of every crate compiled into the binary."""
import json
import pathlib
import subprocess
import sys

target = sys.argv[1]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]))
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
root = meta["resolve"]["root"]
seen, todo = set(), [root]
while todo:
    node = todo.pop()
    if node not in seen:
        seen.add(node)
        # kind None is a normal dependency; build and dev ones aren't shipped
        todo += [d["pkg"] for d in nodes[node]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

out = open("THIRD-PARTY-LICENSES.txt", "w", encoding="utf-8", newline="\n")
for p in sorted((p for p in meta["packages"] if p["id"] in seen - {root}), key=lambda p: (p["name"], p["version"])):
    out.write(f"\n{'=' * 78}\n{p['name']} {p['version']}  {p['license'] or 'see below'}\n{p['repository'] or ''}\n\n")
    for f in sorted(pathlib.Path(p["manifest_path"]).parent.iterdir()):
        if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")):
            out.write(f"--- {f.name}\n{f.read_text(encoding='utf-8', errors='replace')}\n")
print(len(seen) - 1, "crates")
