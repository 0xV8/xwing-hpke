#!/usr/bin/env python3
"""Stages a standalone source tree for ``maturin sdist`` (Contract 02: source distributions).

The sdist must build with no checkout around it, so the staged crate has:
  * concrete manifest fields, copied from the workspace manifests (one source of truth);
  * an empty ``[workspace]`` table, so cargo never looks for a parent workspace;
  * the core vendored from ``cargo package`` output (exactly what crates.io would serve, minus its
    tests and examples) and referenced by path;
  * the ``Cargo.lock`` of the repository, pruned to what this crate needs.

Usage: ``stage_sdist.py <output-dir>``. Run it from anywhere; it locates the repository itself.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent  # bindings/python
ROOT = HERE.parent.parent


def run(*command: str | Path, cwd: Path = ROOT, quiet: bool = False) -> None:
    subprocess.run(
        [str(c) for c in command], cwd=cwd, check=True, stdout=subprocess.DEVNULL if quiet else None
    )


def vendor_core(out: Path, version: str) -> None:
    """Unpacks ``cargo package`` output of the core into ``out/vendor/xwing-hpke``."""
    run("cargo", "package", "-p", "xwing-hpke", "--allow-dirty", "--no-verify", "--offline")
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    crate = target / "package" / f"xwing-hpke-{version}.crate"
    vendor = out / "vendor"
    vendor.mkdir(parents=True)
    with tarfile.open(crate) as archive:
        archive.extractall(vendor, filter="data")
    unpacked = vendor / f"xwing-hpke-{version}"
    unpacked.rename(vendor / "xwing-hpke")
    core = vendor / "xwing-hpke"
    # Only the library is needed to build the binding: drop tests, examples and their manifest entries.
    for folder in ("tests", "examples"):
        shutil.rmtree(core / folder, ignore_errors=True)
    manifest = (core / "Cargo.toml").read_text()
    manifest = re.sub(r"\n\[\[(?:test|example)\]\]\n(?:[^\[\n][^\n]*\n)+", "\n", manifest)
    manifest = re.sub(r"\n\[dev-dependencies\.[^\]]+\]\n(?:[^\[\n][^\n]*\n)+", "\n", manifest)
    (core / "Cargo.toml").write_text(manifest)
    (core / "Cargo.lock").unlink(missing_ok=True)
    (core / "Cargo.toml.orig").unlink(missing_ok=True)  # refers to the workspace it no longer has


def manifest_text(workspace: dict, package: dict, profile: dict) -> str:
    fields = workspace["package"]
    pyo3 = workspace["dependencies"]["pyo3"]
    features = ", ".join(f'"{f}"' for f in pyo3["features"])
    return f"""[package]
name = "{package["name"]}"
version = "{fields["version"]}"
edition = "{fields["edition"]}"
rust-version = "{fields["rust-version"]}"
license-file = "LICENSE"
publish = false
description = "{package["description"]}"

[lib]
name = "_native"
crate-type = ["cdylib"]

[dependencies]
xwing-hpke = {{ path = "vendor/xwing-hpke", version = "{fields["version"]}" }}
pyo3 = {{ version = "{pyo3["version"]}", features = [{features}] }}
zeroize = "{workspace["dependencies"]["zeroize"]}"

# An empty table: this crate is its own workspace root, whatever directory it is unpacked into.
[workspace]

# The workspace release profile, so an sdist build is optimised like a repository build.
[profile.release]
opt-level = {profile["opt-level"]}
lto = "{profile["lto"]}"
codegen-units = {profile["codegen-units"]}
"""


def main(out_dir: str) -> None:
    out = Path(out_dir).resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    root_manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    workspace, profile = root_manifest["workspace"], root_manifest["profile"]["release"]
    package = tomllib.loads((HERE / "Cargo.toml").read_text())["package"]
    vendor_core(out, workspace["package"]["version"])
    (out / "Cargo.toml").write_text(manifest_text(workspace, package, profile))
    shutil.copytree(HERE / "src", out / "src")
    shutil.copytree(
        HERE / "python",
        out / "python",
        ignore=shutil.ignore_patterns("__pycache__", "*.so", "*.pyd", "*.pyc"),
    )
    for name in ("pyproject.toml", "README.md"):
        shutil.copy2(HERE / name, out / name)
    shutil.copy2(ROOT / "LICENSE", out / "LICENSE")
    shutil.copy2(ROOT / "THIRD_PARTY_NOTICES", out / "THIRD_PARTY_NOTICES")
    shutil.copy2(ROOT / "Cargo.lock", out / "Cargo.lock")
    # Prune the lock to this crate's graph (offline; versions are kept), then prove it is complete.
    run(
        "cargo",
        "metadata",
        "--offline",
        "--format-version",
        "1",
        "--manifest-path",
        out / "Cargo.toml",
        quiet=True,
    )
    run(
        "cargo",
        "metadata",
        "--offline",
        "--locked",
        "--format-version",
        "1",
        "--manifest-path",
        out / "Cargo.toml",
        quiet=True,
    )
    print(out)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
