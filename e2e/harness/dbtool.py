#!/usr/bin/env python3
"""Database helpers for the harness (stdlib sqlite3 only).

  dbtool.py expect --spec TAG:N[,TAG:N...]          print the rows the DB programs must read back
  dbtool.py compare EXPECTED.json ACTUAL.json       exit 0 if identical (ids ignored, order kept)
  dbtool.py copy DB SRC_COL DST_COL [ID]            raw SQL: copy ciphertext between columns
  dbtool.py ssn DB ID                               print the raw ssn ciphertext of a row
"""
import json
import sqlite3
import sys


def expect(spec):
    rows = []
    for item in spec.split(","):
        tag, n = item.rsplit(":", 1)
        for i in range(int(n)):
            rows.append({"name": f"{tag}-{i}", "ssn": f"{tag}-ssn-{i}", "profile": {"impl": tag, "i": i}})
    return rows


def norm(rows):
    return [{k: r[k] for k in ("name", "ssn", "profile")} for r in rows]


def main(argv):
    cmd = argv[1]
    if cmd == "expect":
        print(json.dumps(expect(argv[argv.index("--spec") + 1])))
    elif cmd == "compare":
        want = json.load(open(argv[2]))
        got = norm(json.load(open(argv[3])))
        if want == got:
            return 0
        print(f"expected {len(want)} rows, got {len(got)}; first diff: "
              f"{next(((w, g) for w, g in zip(want, got) if w != g), None)}")
        return 1
    elif cmd == "copy":
        db, src, dst = argv[2:5]
        assert src in ("name", "ssn", "profile") and dst in ("name", "ssn", "profile")
        rid = int(argv[5]) if len(argv) > 5 else 1
        con = sqlite3.connect(db)
        con.execute(f"UPDATE people SET {dst} = {src} WHERE id = ?", (rid,))
        con.commit()
    elif cmd == "ssn":
        con = sqlite3.connect(argv[2])
        print(con.execute("SELECT ssn FROM people WHERE id = ?", (int(argv[3]),)).fetchone()[0])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
