#!/usr/bin/env bash
# Contract 07 (R5): prebuilt binaries we ship (the Python wheel's extension and the npm .node)
# must not embed build-machine paths. Usage: scripts/check-no-local-paths.sh FILE...
# Fails if a file contains /home/, /Users/, C:\Users, this checkout's real path, or the real
# $CARGO_HOME. The Ruby gem and the crates compile on the user's machine and are exempt.
set -euo pipefail
[ "$#" -ge 1 ] || { echo "usage: $0 FILE..." >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null || dirname "$here")
root=$(cd "$root" && pwd -P)
cargo_home=$(cd "${CARGO_HOME:-$HOME/.cargo}" 2>/dev/null && pwd -P || echo "${CARGO_HOME:-$HOME/.cargo}")
escape() { printf '%s' "$1" | sed 's/[][\.*^$(){}?+|/]/\\&/g'; }
pattern="/home/|/Users/|[A-Za-z]:\\\\Users|$(escape "$root")|$(escape "$cargo_home")"
status=0
for f in "$@"; do
  if [ ! -f "$f" ]; then echo "check-no-local-paths: no such file: $f" >&2; status=1; continue; fi
  if grep -a -q -E "$pattern" "$f"; then
    echo "check-no-local-paths: LOCAL PATH in $f ($(grep -a -o -E "[[:print:]]*($pattern)[[:print:]]*" "$f" | wc -l | tr -d ' ') matching strings); first few:" >&2
    { grep -a -o -E "[[:print:]]*($pattern)[[:print:]]*" "$f" | sort -u | head -n 5; } 2>/dev/null | sed 's/^/    /' >&2 || true
    status=1
  else
    echo "check-no-local-paths: OK $f"
  fi
done
exit "$status"
