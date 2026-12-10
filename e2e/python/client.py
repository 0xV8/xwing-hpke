"""httpx client with XWingHPKETransport (impl py-httpx). H1-H7 per Contract 06 section 2.1.
Run: python client.py --base-url http://127.0.0.1:8080 --scenario H1 --public-key-file pk"""
import argparse
import json
import sys

import httpx
from xwing_hpke import XWingHPKEError, PublicKey
from xwing_hpke.http import seal_request
from xwing_hpke.httpx import XWingHPKETransport

IMPL = "py-httpx"
MARK = "e2e-secret-plaintext-7f3a"
BODY = json.dumps(
    {"msg": MARK, "n": 1, "nested": {"a": [1, 2, 3]}, "uni": "héllo 世界"}, separators=(",", ":"), ensure_ascii=False
).encode()
JSON = {"content-type": "application/json"}


def plain_client(base):
    return httpx.Client(base_url=base, trust_env=False, timeout=30)


def sealed_client(base, pk):
    return httpx.Client(base_url=base, transport=XWingHPKETransport(pk), timeout=30)


def h1(base, pk):
    with sealed_client(base, pk) as c:
        r = c.post("/echo", content=BODY, headers=JSON)
    v = r.json()
    assert r.status_code == 200, f"status {r.status_code}"
    assert v["echo"] == json.loads(BODY), f"echo mismatch {v}"
    assert v["len"] == len(BODY), f"len mismatch {v}"
    return f"server={v['server']}"


def h2(base, pk):
    with sealed_client(base, pk) as c:
        r = c.get("/echo?name=alice&n=7")
    v = r.json()
    assert r.status_code == 200 and v["query"] == {"name": "alice", "n": "7"}, f"{r.status_code} {v}"
    return f"server={v['server']}"


def rejected(r, label):
    assert r.status_code == 400 and r.text == "invalid encrypted request", f"{label}: {r.status_code} {r.text!r}"


def flip(b):
    b = bytearray(b)
    b[len(b) // 2 + min(40, len(b) // 4)] ^= 1
    return bytes(b)


def h3(base, pk):
    with plain_client(base) as c:
        s = seal_request(pk, "POST", "/echo", BODY, "application/json")
        rejected(c.post("/echo", content=flip(s.body), headers=s.headers), "POST")
        s = seal_request(pk, "GET", "/echo?name=x")
        from xwing_hpke.http import decode_header, encode_header

        q = flip(decode_header(s.headers["PQE-Request"]))
        rejected(c.get("/echo?name=x", headers={"PQE-Request": encode_header(q)}), "GET")
    return "POST and GET tamper rejected"


def h4(base, pk):
    with plain_client(base) as c:
        s = seal_request(pk, "POST", "/echo", BODY, "application/json")
        r1 = c.post("/echo", content=s.body, headers=s.headers)
        assert r1.status_code == 200, f"first send {r1.status_code}"
        s.open_response(r1.status_code, r1.content)
        rejected(c.post("/echo", content=s.body, headers=s.headers), "replay")
    return "200 then 400"


def h5(base, pk):
    with plain_client(base) as c:
        r = c.post("/echo", content=BODY, headers=JSON)
    rejected(r, "plaintext")
    return "plaintext refused with 400"


def h6(base, _pk):
    with plain_client(base) as c:
        r = c.get("/.well-known/xwing-hpke-keys")
    assert r.status_code == 200, f"well-known {r.status_code}"
    doc = r.json()
    entry = next(k for k in doc["keys"] if k["id"] == doc["primary"])
    pk = PublicKey.from_text(entry["public_key"])
    assert pk.id == doc["primary"], "advertised id does not match key"
    return h1(base, pk)


def h7(base, pk):
    try:
        with sealed_client(base, pk) as c:
            c.post("/echo", content=BODY, headers=JSON)
    except XWingHPKEError as e:
        return f"tampered response rejected: {e.code}"
    raise AssertionError("tampered response was accepted")


SCEN = {"H1": h1, "H2": h2, "H3": h3, "H4": h4, "H5": h5, "H6": h6, "H7": h7}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base-url", required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--public-key-file")
    a = p.parse_args()
    ok, detail = True, ""
    try:
        pk = PublicKey.from_text(open(a.public_key_file).read().strip()) if a.public_key_file and a.scenario != "H6" else None
        detail = SCEN[a.scenario](a.base_url.rstrip("/"), pk)
    except Exception as e:  # noqa: BLE001
        ok, detail = False, f"{type(e).__name__}: {e}"
    print(json.dumps({"client": IMPL, "scenario": a.scenario, "ok": ok, "detail": detail}))
    sys.exit(0 if ok else 1)


main()
