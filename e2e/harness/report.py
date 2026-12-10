#!/usr/bin/env python3
"""Render e2e/.artifacts/report.md from results.tsv; exit 1 if any result failed.

results.tsv columns: section, client, server, scenario, ok(1|0), detail
  section H : HTTP matrix cell (client, server, scenario H1..H7)
  section D1/D2/D3/C1/X : single checks (client column holds the name)
versions.txt: one `label<TAB>value` per line.
"""
import sys
from collections import defaultdict

SCEN = [f"H{i}" for i in range(1, 8)]


def main(results, versions, out, artifacts=None, elapsed=None):
    rows = [l.rstrip("\n").split("\t") for l in open(results) if l.strip()]
    cells = defaultdict(dict)  # (client, server) -> scenario -> (ok, detail)
    singles = defaultdict(list)
    for sec, client, server, scen, ok, detail in rows:
        if sec == "H":
            cells[(client, server)][scen] = (ok == "1", detail)
        else:
            singles[sec].append((client, ok == "1", detail))
    clients = sorted({c for c, _ in cells})
    servers = sorted({s for _, s in cells})
    failed = 0
    md = ["# xwing-hpke end-to-end report", "",
          "## HTTP matrix (H1-H7)", "",
          "Cell = scenarios passed / run, with failing scenarios listed (H6 runs only on servers that serve public keys).", ""]
    md.append("| client \\ server | " + " | ".join(servers) + " |")
    md.append("|---|" + "---|" * len(servers))
    for c in clients:
        line = [c]
        for s in servers:
            res = cells.get((c, s), {})
            fails = [sc for sc in SCEN if sc in res and not res[sc][0]]
            failed += len(fails)
            n = len(res)
            line.append(f"{n - len(fails)}/{n}" + (f" FAIL {','.join(fails)}" if fails else "") if n else "-")
        md.append("| " + " | ".join(line) + " |")
    bad = [(c, s, sc, d) for (c, s), r in cells.items() for sc, (ok, d) in r.items() if not ok]
    for c, s, sc, d in bad:
        md.append(f"\n- FAIL {c} x {s} {sc}: {d}")
    titles = {"D1": "D1 cross-program read", "D2": "D2 key rotation", "D3": "D3 cross-column copy",
              "C1": "C1 CLI <-> plain API", "J1": "J1 JSON profile (writer -> reader)", "X": "Extra checks", "L": "Log hygiene"}
    for sec in ("D1", "D2", "D3", "C1", "J1", "X", "L"):
        if sec not in singles:
            continue
        if sec == "J1":
            pairs = {tuple(n.split(" -> ")): ok for n, ok, _ in singles[sec]}
            ws = sorted({w for w, _ in pairs}); rs = sorted({r for _, r in pairs})
            md += ["", f"## {titles[sec]}", "",
                   "Depth-512 value with non-BMP text, duplicate keys (last wins), depth 513 refused with `invalid_format`.", "",
                   "| writer \\ reader | " + " | ".join(rs) + " |", "|---|" + "---|" * len(rs)]
            for w in ws:
                md.append("| " + w + " | " + " | ".join("PASS" if pairs.get((w, r)) else "FAIL" for r in rs) + " |")
            for name, ok, detail in singles[sec]:
                failed += not ok
                if not ok:
                    md.append(f"\n- FAIL {name}: {detail}")
            continue
        md += ["", f"## {titles[sec]}", "", "| check | result | detail |", "|---|---|---|"]
        for name, ok, detail in singles[sec]:
            failed += not ok
            md.append(f"| {name} | {'PASS' if ok else 'FAIL'} | {detail} |")
    md += ["", "## Versions", ""]
    md += [f"- {l.rstrip()}" .replace("\t", ": ") for l in open(versions) if l.strip()]
    if artifacts:
        md += ["", "## Artifact SHA-256", ""] + [f"- `{l.split()[0]}` {l.split()[1]}" for l in open(artifacts) if l.strip()]
    total = sum(len(r) for r in cells.values()) + sum(len(v) for v in singles.values())
    secs = open(elapsed).read().strip() if elapsed else "?"
    md += ["", f"**{total - failed}/{total} checks passed. Run time {secs} s.**", ""]
    open(out, "w").write("\n".join(md))
    print(f"report: {total - failed}/{total} passed -> {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:6]))
