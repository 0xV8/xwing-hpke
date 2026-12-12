#!/usr/bin/env bash
# Package gate (Contract 02 / 06): builds the wheel and the standalone sdist, checks their contents,
# then installs each into a fresh venv OUTSIDE the repository and imports every adapter.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

rm -f "$here/LICENSE" "$here/THIRD_PARTY_NOTICES"
"$here/scripts/prepare-license.sh"          # LICENSE and THIRD_PARTY_NOTICES are generated, never hand-copied
cd "$here"
# The release entry point: remaps build-machine paths and checks the extension in every wheel (R5).
"$here/scripts/build-release.sh" --out "$work/dist" >/dev/null

python3 "$here/scripts/stage_sdist.py" "$work/stage" >/dev/null
(cd "$work/stage" && maturin sdist --out "$work/dist" >/dev/null)

# R5 for the sdist: no file in it may carry a build-machine path.
repo_root="$(cd "$here/../.." && pwd -P)"
mkdir "$work/sdist-x"
tar -xzf "$work"/dist/*.tar.gz -C "$work/sdist-x"
mapfile -d '' sdist_files < <(find "$work/sdist-x" -type f -print0)
"$repo_root/scripts/check-no-local-paths.sh" "${sdist_files[@]}"

python3 -I "$here/scripts/check_dist.py" "$work/dist"

for kind in wheel sdist; do
  venv="$work/venv-$kind"
  uv venv -q "$venv"
  if [ "$kind" = wheel ]; then target="$(ls "$work"/dist/*.whl)"; else target="$(ls "$work"/dist/*.tar.gz)"; fi
  (cd "$work" && VIRTUAL_ENV="$venv" uv pip install -q "$target[sqlalchemy,django,httpx]" \
      fastapi starlette)
  (cd "$work" && "$venv/bin/python" -I "$here/scripts/smoke_installed.py")
  echo "ok: $kind installs and imports from outside the repository"
done
