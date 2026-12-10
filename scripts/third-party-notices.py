#!/usr/bin/env python3
"""Generate THIRD_PARTY_NOTICES from `cargo metadata` (Contract 07, R1).

Covers the runtime (normal) dependency closure of the shipped crates for the host
target. Dev dependencies, build-only dependencies, proc-macro crates (which run at
compile time and are not linked in) and workspace members are excluded. Every
licence must be allowed by deny.toml. Output is deterministic.

Packages that ship no copy of their declared licence get, in order: a LICENSE vendored under
scripts/spdx-texts/vendored/<name>-<version>.LICENSE (the LICENSE nearest the crate's path_in_vcs
in its upstream repository at the released commit, else the repository root, with the URL and commit
in the matching .source file); or the canonical SPDX text without any invented copyright line.
Run the generator on the host of each target that ships a binary: the closure is per host target.
The vendored Rust standard library notice must match `rustc -V` (see vendor-rust-std-notice.py).

Usage:
    scripts/third-party-notices.py           write THIRD_PARTY_NOTICES
    scripts/third-party-notices.py --check   exit 1 if the committed file is stale
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD_PARTY_NOTICES"
SHIPPED = ["xwing-hpke", "xwing-hpke-cli", "xwing-hpke-python", "xwing-hpke-node", "xwing-hpke-ruby"]
LICENSE_FILE = re.compile(r"^(licen[sc]e|copying|notice|copyright)", re.IGNORECASE)
RULE = "=" * 78

# Canonical SPDX texts (scripts/spdx-texts/<id>.txt), used only for packages that ship no
# licence file. A package that needs a licence without such a file fails the generator.
SPDX_DIR = ROOT / "scripts" / "spdx-texts"


def fail(msg):
    print(f"third-party-notices: {msg}", file=sys.stderr)
    sys.exit(1)


def load_metadata():
    host = next(
        line.split(": ", 1)[1]
        for line in subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout.splitlines()
        if line.startswith("host: ")
    )
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", host],
        cwd=ROOT, capture_output=True, text=True,
    )
    if out.returncode != 0:
        fail(f"cargo metadata failed:\n{out.stderr}")
    return json.loads(out.stdout)


def runtime_closure(meta):
    """Return the non-workspace packages linked into the shipped crates."""
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])
    roots = [i for i in members if pkgs[i]["name"] in SHIPPED]
    missing = set(SHIPPED) - {pkgs[i]["name"] for i in roots}
    if missing:
        fail(f"shipped crates not in the workspace: {sorted(missing)}")

    def is_proc_macro(pkg):
        return any("proc-macro" in t["kind"] for t in pkg["targets"])

    seen, stack = set(), list(roots)
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for dep in nodes[cur]["deps"]:
            if not any(k["kind"] is None for k in dep["dep_kinds"]):
                continue  # dev or build only
            if is_proc_macro(pkgs[dep["pkg"]]):
                continue  # compile-time only, not linked into the binary
            stack.append(dep["pkg"])
    return sorted((pkgs[i] for i in seen - members), key=lambda p: (p["name"], p["version"]))


def deny_policy():
    cfg = tomllib.loads((ROOT / "deny.toml").read_text())
    allow = set(cfg["licenses"]["allow"])
    exceptions = {}
    for e in cfg["licenses"].get("exceptions", []):
        exceptions.setdefault(e["name"], set()).update(e["allow"])
    return allow, exceptions


def expression_ok(expr, allowed):
    """Evaluate an SPDX expression: OR needs one allowed side, AND needs both."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expr.replace("/", " OR "))
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def atom():
        if peek() == "(":
            take()
            value = or_expr()
            if take() != ")":
                raise ValueError(expr)
            return value
        name = take()
        if peek() == "WITH":
            take()
            name = f"{name} WITH {take()}"
        return name in allowed or name.rstrip("+") in allowed

    def and_expr():
        value = atom()
        while peek() == "AND":
            take()
            value = atom() and value
        return value

    def or_expr():
        value = and_expr()
        while peek() == "OR":
            take()
            value = and_expr() or value
        return value

    result = or_expr()
    if pos != len(tokens):
        raise ValueError(expr)
    return result


def licence_files(pkg):
    root = Path(pkg["manifest_path"]).parent
    files = {p for p in root.iterdir() if p.is_file() and LICENSE_FILE.match(p.name)}
    if pkg.get("license_file"):
        extra = root / pkg["license_file"]
        if extra.is_file():
            files.add(extra)
    return sorted(files, key=lambda p: p.name)


def spdx_ids(expr):
    return re.findall(r"[A-Za-z0-9.+-]+(?: WITH [A-Za-z0-9.+-]+)?", re.sub(r"\b(AND|OR)\b", " ", expr))


# Phrases that identify a licence text, used to tell whether a shipped file is the declared licence.
MARKERS = {
    "MIT": "permission is hereby granted, free of charge",
    "Apache-2.0": "apache license",
    "MPL-2.0": "mozilla public license",
    "ISC": "permission to use, copy, modify, and/or distribute",
    "BSD-3-Clause": "redistribution and use in source and binary forms",
    "Unicode-3.0": "unicode license v3",
}
PLACEHOLDER = re.compile(r"^Copyright \(c\) <year> <copyright holders>\n+", re.MULTILINE)
VENDORED = SPDX_DIR / "vendored"
RUST_STD = VENDORED / "rust-std-COPYRIGHT-library.txt"


def shipped_ids(entries, ids):
    """The declared licence ids that some shipped file contains."""
    text = " ".join(" ".join(body.lower().split()) for _, body in entries)
    return {i for i in ids if MARKERS.get(i.split(" WITH ")[0].rstrip("+"), "\0") in text}


def check_std_notice_version():
    """The vendored std notice must come from the toolchain that builds the release."""
    recorded = RUST_STD.read_text().splitlines()[0] if RUST_STD.is_file() else ""
    current = subprocess.run(["rustc", "-V"], capture_output=True, text=True, check=True).stdout.strip()
    if not recorded.endswith(f"toolchain {current}"):
        fail(
            f"the vendored Rust standard library notice was made for a different toolchain "
            f"(recorded: {recorded!r}; rustc -V: {current!r}); run scripts/vendor-rust-std-notice.py"
        )


def fallback_entries(pkg, ids, notes):
    """Texts for a package whose shipped files do not include its declared licence."""
    name, version = pkg["name"], pkg["version"]
    vendored = VENDORED / f"{name}-{version}.LICENSE"
    if vendored.is_file():
        source = (VENDORED / f"{name}-{version}.source").read_text().strip()
        notes.append(f"the package ships no licence file; the upstream LICENSE is used ({source})")
        return [(f"Upstream LICENSE of {name} {version}", vendored.read_text().strip("\n"))]
    entries = []
    for ident in ids:
        spdx = SPDX_DIR / f"{ident}.txt"
        if not spdx.is_file():
            fail(f"{name} {version}: no licence text shipped, and no SPDX text for {ident}")
        text = spdx.read_text().strip("\n")
        if PLACEHOLDER.search(text):
            text = PLACEHOLDER.sub("", text, count=1)
            notes.append(f"{ident}: the package publishes no copyright line, so none is given here")
        else:
            notes.append(f"the declared licence {ident} is not among the shipped files; its canonical SPDX text is used")
        entries.append((f"SPDX canonical text: {ident}", text.strip("\n")))
    return entries


def collect(packages, allow, exceptions):
    """Return (texts, notes): texts maps sha -> label/text/packages; notes maps name -> [note]."""
    texts, notes = {}, {}
    for pkg in packages:
        name, expr = pkg["name"], pkg.get("license")
        if not expr:
            fail(f"{name} {pkg['version']} declares no SPDX licence expression")
        allowed = allow | exceptions.get(name, set())
        try:
            ok = expression_ok(expr, allowed)
        except ValueError:
            fail(f"{name} {pkg['version']}: cannot parse licence expression {expr!r}")
        if not ok:
            fail(f"{name} {pkg['version']}: licence {expr!r} is not on the deny.toml allow list")
        if pkg.get("source") != "registry+https://github.com/rust-lang/crates.io-index":
            fail(f"{name} {pkg['version']}: source {pkg.get('source')!r} is not crates.io")
        entries = []
        for path in licence_files(pkg):
            body = path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n").strip("\n")
            entries.append((path.name, body))
        ids = [i for i in spdx_ids(expr) if i in allowed or i.rstrip("+") in allowed]
        present = shipped_ids(entries, ids)
        # AND needs every licence present, OR needs one: evaluate the expression over what ships.
        if not expression_ok(expr, present):
            missing = [i for i in ids if i not in present]
            entries += fallback_entries(pkg, missing, notes.setdefault(name, []))
        for label, body in entries:
            key = hashlib.sha256(body.encode()).hexdigest()
            slot = texts.setdefault(key, {"label": label, "text": body, "packages": []})
            slot["packages"].append(f"{name} {pkg['version']}")
    return texts, notes


def render(packages, texts, notes):
    out = [
        "THIRD-PARTY NOTICES",
        "",
        "xwing-hpke includes the third-party software listed below. Each package is",
        "listed with its version, SPDX licence expression and source; the licence texts",
        "follow, grouped so that each distinct text appears once. The notices of the Rust",
        "standard library, which is linked into every binary, follow at the end.",
        "This file is produced by scripts/third-party-notices.py. Do not edit it by hand.",
        "",
        RULE, "PACKAGES", RULE, "",
    ]
    for pkg in packages:
        out.append(f"{pkg['name']} {pkg['version']}")
        out.append(f"    license: {pkg['license']}")
        out.append(f"    source:  crates.io/crates/{pkg['name']}/{pkg['version']}")
        if "MPL-2.0" in pkg["license"]:
            crate = f"https://crates.io/crates/{pkg['name']}/{pkg['version']}"
            repo = f"; repository: {pkg['repository']}" if pkg.get("repository") else ""
            out.append(f"    Source Code Form: {crate} (crates.io: {pkg['name']} {pkg['version']}){repo}")
        for note in notes.get(pkg["name"], []):
            out.append(f"    note:    {note}")
        if pkg["name"] in notes and pkg.get("authors"):
            out.append(f"    authors: {', '.join(pkg['authors'])}")
    out += ["", RULE, "LICENSE TEXTS", RULE]
    ordered = sorted(texts.values(), key=lambda t: (sorted(t["packages"])[0], t["label"]))
    for n, slot in enumerate(ordered, 1):
        out += ["", f"--- Text {n}: {slot['label']}", "Used by:"]
        out += [f"    {p}" for p in sorted(set(slot["packages"]))]
        out += ["", slot["text"]]
    if not RUST_STD.is_file():
        fail(f"{RUST_STD} is missing; run scripts/vendor-rust-std-notice.py")
    out += ["", RULE, "RUST STANDARD LIBRARY", RULE, "", RUST_STD.read_text().strip("\n")]
    return "\n".join(out) + "\n"


def build():
    check_std_notice_version()
    packages = runtime_closure(load_metadata())
    allow, exceptions = deny_policy()
    texts, notes = collect(packages, allow, exceptions)
    return render(packages, texts, notes), packages, texts, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if THIRD_PARTY_NOTICES is stale")
    ap.add_argument("--output", type=Path, default=OUTPUT, help=argparse.SUPPRESS)
    args = ap.parse_args()
    text, packages, texts, notes = build()
    licences = {p["license"] for p in packages}
    summary = f"{len(packages)} packages, {len(licences)} distinct licence expressions, {len(texts)} distinct texts"
    if args.check:
        current = args.output.read_text() if args.output.exists() else None
        if current != text:
            fail(f"{args.output.name} is stale or missing; run scripts/third-party-notices.py")
        print(f"third-party-notices: OK ({summary})")
        return
    args.output.write_text(text)
    print(f"third-party-notices: wrote {args.output.name} ({summary})")
    if notes:
        print(f"third-party-notices: fallback texts used for: {', '.join(sorted(notes))}")


if __name__ == "__main__":
    main()
