#!/usr/bin/env bash
# The only way to build a Python wheel that ships (Contract 07 R5). Runs `maturin build --release`
# with build-machine paths remapped, then checks every file inside every wheel it produced.
# Usage: scripts/build-release.sh [--out DIR] [extra maturin args...]
#   default output: $CARGO_TARGET_DIR/wheels (the workspace target/wheels)
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd -P)"
repo="$(cd "$here/../.." && pwd -P)"
out="${CARGO_TARGET_DIR:-$repo/target}/wheels"
args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out|-o) out="$2"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
mkdir -p "$out"
marker="$(mktemp)"
work="$(mktemp -d)"
trap 'rm -rf "$marker" "$work"' EXIT
"$here/scripts/prepare-license.sh"
cd "$here"
"$repo/scripts/release-env.sh" maturin build --release --out "$out" ${args[@]+"${args[@]}"}
found=0
while IFS= read -r wheel; do
  found=1
  rm -rf "$work/x"; mkdir "$work/x"
  python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$wheel" "$work/x"
  mapfile -d '' files < <(find "$work/x" -type f -print0)
  if ! "$repo/scripts/check-no-local-paths.sh" "${files[@]}"; then
    rm -f "$wheel"   # never leave a leaking wheel where an upload glob could pick it up
    echo "build-release: removed $wheel" >&2
    exit 1
  fi
  echo "build-release: $wheel"
done < <(find "$out" -maxdepth 1 -name '*.whl' -newer "$marker")
[ "$found" = 1 ] || { echo "build-release: no wheel was produced" >&2; exit 1; }
