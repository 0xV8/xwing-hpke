"""Checks the built wheel and sdist contents (P21, P22). Usage: check_dist.py <dist-dir>"""

import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

dist = Path(sys.argv[1])
(wheel,) = dist.glob("*.whl")
(sdist,) = dist.glob("*.tar.gz")
names = zipfile.ZipFile(wheel).namelist()
bad = [n for n in names if "__pycache__" in n or n.endswith(".pyc")]
assert not bad, f"bytecode in wheel: {bad}"
assert not any("/" not in n and n.lower().startswith("licen") for n in names), "LICENSE at wheel root"
assert any(n.endswith(".dist-info/licenses/LICENSE") for n in names), "LICENSE missing from dist-info"
repo_root = Path(__file__).resolve().parents[3]
notices = (repo_root / "THIRD_PARTY_NOTICES").read_bytes()
(notice_name,) = [n for n in names if n.endswith(".dist-info/licenses/THIRD_PARTY_NOTICES")] or [None]
assert notice_name, "THIRD_PARTY_NOTICES missing from dist-info"
assert zipfile.ZipFile(wheel).read(notice_name) == notices, (
    "wheel THIRD_PARTY_NOTICES differs from the root file"
)
assert any(n.startswith("xwing_hpke/_native") and n.endswith(".so") for n in names), "native module missing"
assert "xwing_hpke/py.typed" in names, "py.typed missing"

archive = tarfile.open(sdist)  # noqa: SIM115 - closed at exit
members = archive.getnames()
root = members[0].split("/")[0]
for need in (
    "Cargo.toml",
    "Cargo.lock",
    "LICENSE",
    "THIRD_PARTY_NOTICES",
    "vendor/xwing-hpke/Cargo.toml",
    "vendor/xwing-hpke/src/lib.rs",
):
    assert f"{root}/{need}" in members, f"sdist lacks {need}"
assert not [m for m in members if "__pycache__" in m or m.endswith(".pyc")], "bytecode in sdist"
assert archive.extractfile(f"{root}/THIRD_PARTY_NOTICES").read() == notices, (
    "sdist THIRD_PARTY_NOTICES differs from the root file"
)
manifest = archive.extractfile(f"{root}/Cargo.toml").read().decode()
assert "\n[workspace]" in manifest, "sdist manifest lacks an empty [workspace]"
assert "workspace = true" not in manifest, "sdist manifest still inherits from a workspace"
release = tomllib.loads(manifest)["profile"]["release"]
workspace_manifest = tomllib.loads((Path(__file__).resolve().parents[3] / "Cargo.toml").read_text())
assert release == workspace_manifest["profile"]["release"], f"sdist release profile differs: {release}"
assert {"opt-level", "lto", "codegen-units"} <= set(release), "release profile incomplete"
print("dist contents ok:", wheel.name, sdist.name)
