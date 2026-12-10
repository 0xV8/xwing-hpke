#!/bin/sh
# Contract 07 (R5): run a release build of a shipped prebuilt binary with build-machine paths
# remapped. Usage: scripts/release-env.sh COMMAND [ARGS...]
# `[profile.release] trim-paths` is not stable on this toolchain, so paths are remapped instead.
# Dev and coverage builds must not use this wrapper. Works under bash, zsh and sh.
#
# The flags go into plain RUSTFLAGS, appended to any existing value, so flags that tools add
# themselves (for example napi's -crt-static and -s) keep working. RUSTFLAGS is split on
# whitespace, so a checkout root or CARGO_HOME containing whitespace is refused (fail closed).
# rustc applies the LAST matching --remap-path-prefix, so the more specific prefix (CARGO_HOME,
# which may sit inside the checkout) comes last.
set -eu
[ "$#" -ge 1 ] || { echo "usage: $0 COMMAND [ARGS...]" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null || dirname "$here")
root=$(cd "$root" && pwd -P)
cargo_home=$(cd "${CARGO_HOME:-$HOME/.cargo}" 2>/dev/null && pwd -P || echo "${CARGO_HOME:-$HOME/.cargo}")
for dir in "$root" "$cargo_home"; do
  case "$dir" in
    *[[:space:]]*)
      echo "release-env: refusing to build: '$dir' contains whitespace, which RUSTFLAGS cannot carry." >&2
      echo "release-env: build from a checkout and a CARGO_HOME without spaces." >&2
      exit 1 ;;
  esac
done
if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  echo "release-env: refusing to build: CARGO_ENCODED_RUSTFLAGS is set and would override RUSTFLAGS." >&2
  exit 1
fi
existing=$(printf '%s' "${RUSTFLAGS:-}" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
RUSTFLAGS="${existing:+$existing }--remap-path-prefix=$root=/src --remap-path-prefix=$cargo_home=/cargo"
export RUSTFLAGS
exec "$@"
