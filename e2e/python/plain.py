"""Plain-API program (impl py-plain): seal/open byte-compatible with the CLI.
Run: python plain.py seal --public-key-file pk --in x --out y [--aad A --context C] | open --in y --out z"""
import argparse
import json
import sys

from xwing_hpke import Keyring, XWingHPKEError, PublicKey


# J1 (Contract 06 amendment): the shared JSON profile through the binding's own JSON helpers.
J_AAD, J_CTX, LEAF = "j1", "xwing-hpke:j1", "\U0001d11e\U0001f600 end"


def deep_value():
    v = [LEAF]
    for _ in range(511):
        v = [v]
    return v


def is_deep_value(v):
    for _ in range(511):
        if not (isinstance(v, list) and len(v) == 1):
            return False
        v = v[0]
    return v == [LEAF]


def json_write(d):
    ring = Keyring.from_env()
    put = lambda n, t: open(f"{d}/{n}", "w").write(t)
    put("deep.pqe", ring.encrypt_json(deep_value(), J_AAD, J_CTX))
    put("dup.pqe", ring.encrypt_text(b'{"k":"first","k":"last"}', J_AAD, J_CTX))
    put("deep513.pqe", ring.encrypt_text(("[" * 513 + "1" + "]" * 513).encode(), J_AAD, J_CTX))
    # the writer itself refuses depth 513 with invalid_argument
    too_deep = 1
    for _ in range(513):
        too_deep = [too_deep]
    try:
        ring.encrypt_json(too_deep, J_AAD, J_CTX)
    except XWingHPKEError as e:
        if e.code != "invalid_argument":
            print(f"error: depth-513 write gave {e.code}", file=sys.stderr)
            return 1
    else:
        print("error: depth-513 write accepted", file=sys.stderr)
        return 1
    print(json.dumps({"impl": "py-plain", "wrote": 3}))
    return 0


def json_read(d):
    ring = Keyring.from_env()
    get = lambda n: open(f"{d}/{n}").read()
    problems = []
    try:
        if not is_deep_value(ring.decrypt_json(get("deep.pqe"), J_AAD, J_CTX)):
            problems.append("deep: value differs")
        if ring.decrypt_json(get("dup.pqe"), J_AAD, J_CTX) != {"k": "last"}:
            problems.append("dup: last key did not win")
    except XWingHPKEError as e:
        problems.append(f"deep/dup: {e.code}")
    try:
        ring.decrypt_json(get("deep513.pqe"), J_AAD, J_CTX)
        problems.append("deep513: accepted")
    except XWingHPKEError as e:
        if e.code != "invalid_format":
            problems.append(f"deep513: {e.code}")
    ok = not problems
    print(json.dumps({"reader": "py-plain", "ok": ok, "detail": "depth 512, duplicate keys, 513 refused" if ok else "; ".join(problems)}))
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["seal", "open", "json-write", "json-read"])
    p.add_argument("--public-key-file")
    p.add_argument("--in", dest="inp")
    p.add_argument("--out")
    p.add_argument("--dir")
    p.add_argument("--aad", default="")
    p.add_argument("--context", default="")
    a = p.parse_args()
    if a.cmd in ("json-write", "json-read"):
        sys.exit((json_write if a.cmd == "json-write" else json_read)(a.dir))
    try:
        data = open(a.inp, "rb").read()
        if a.cmd == "seal":
            pk = PublicKey.from_text(open(a.public_key_file).read().strip())
            # PublicKey has no seal_text in Python: a public-only keyring produces the armor.
            out = Keyring([pk]).encrypt_text(data, a.aad, a.context).encode()
        else:
            out = Keyring.from_env().decrypt_text(data.decode().strip(), a.aad, a.context)
        open(a.out, "wb").write(out)
    except XWingHPKEError as e:
        print(f"error: {e.code}", file=sys.stderr)
        sys.exit(1)


main()
