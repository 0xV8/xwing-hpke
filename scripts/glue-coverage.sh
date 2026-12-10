#!/usr/bin/env bash
# Contract 05 (Binding glue coverage): line coverage of one binding's Rust glue, measured by
# building the extension with llvm-cov instrumentation and running that binding's full host
# test suite. Exits 0 only when glue lines are 100%. The normal dev/release artifacts are
# restored afterwards, even on failure.
# Usage: scripts/glue-coverage.sh python|node|ruby
set -euo pipefail

binding=${1:-}
case "$binding" in
  python | node | ruby) ;;
  *) echo "usage: $0 python|node|ruby" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
dir="$root/bindings/$binding"
case "$binding" in python) target="$root/target/py-cov" ;; *) target="$root/target/$binding-cov" ;; esac
saved=$(mktemp -d)

export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}

restore() {
  local status=$?
  set +e
  # Back to a normal, uninstrumented environment.
  unset RUSTFLAGS RUSTDOCFLAGS LLVM_PROFILE_FILE CARGO_LLVM_COV CARGO_LLVM_COV_SHOW_ENV \
    CARGO_LLVM_COV_TARGET_DIR CARGO_LLVM_COV_BUILD_DIR CARGO_INCREMENTAL CARGO_ENCODED_RUSTFLAGS \
    CARGO_TARGET_DIR RB_SYS_CARGO_PROFILE
  cd "$dir" || exit "$status"
  case "$binding" in
    node)
      cp "$saved/xwing-hpke.node" xwing-hpke.node
      cp "$saved/native-binding.d.ts" native-binding.d.ts
      rm -f native-cov-binding.d.ts
      ;;
    python)
      VIRTUAL_ENV="$dir/.venv" PATH="$dir/.venv/bin:$PATH" maturin develop >/dev/null \
        || { echo "glue-coverage: restoring the Python build failed" >&2; status=1; }
      ;;
    ruby)
      rm -rf tmp lib/xwing_hpke/*.so
      bundle exec rake compile >/dev/null \
        || { echo "glue-coverage: restoring the Ruby build failed" >&2; status=1; }
      ;;
  esac
  find "$target" -maxdepth 1 -name '*.profraw' -delete 2>/dev/null
  rm -rf "$saved"
  exit "$status"
}
trap restore EXIT

cd "$dir"
if [ "$binding" = node ]; then
  cp xwing-hpke.node "$saved/xwing-hpke.node"
  cp native-binding.d.ts "$saved/native-binding.d.ts"
fi

# Instrumented environment, with a private target directory so the normal build is untouched.
source <(cargo llvm-cov show-env --export-prefix 2>/dev/null)
export CARGO_TARGET_DIR="$target" CARGO_LLVM_COV_TARGET_DIR="$target" CARGO_LLVM_COV_BUILD_DIR="$target"
export LLVM_PROFILE_FILE="$target/crypt-%p-%8m.profraw"
mkdir -p "$target"
rm -f "$target"/*.profraw

if [ "$binding" = ruby ]; then
  export RB_SYS_CARGO_PROFILE=dev
  if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]; then
    gcc_inc=$(ls -d /usr/lib/gcc/x86_64-linux-gnu/*/include 2>/dev/null | sort -V | tail -n 1 || true)
    [ -n "$gcc_inc" ] && export BINDGEN_EXTRA_CLANG_ARGS="-I$gcc_inc"
  fi
  if [ -z "${LIBCLANG_PATH:-}" ]; then
    llvm_lib=$(ls -d /usr/lib/llvm-*/lib 2>/dev/null | sort -V | tail -n 1 || true)
    [ -n "$llvm_lib" ] && export LIBCLANG_PATH="$llvm_lib"
  fi
fi

case "$binding" in
  python)
    export VIRTUAL_ENV="$dir/.venv" PATH="$dir/.venv/bin:$PATH"
    maturin develop
    python -m pytest
    ;;
  node)
    npx napi build --dts native-cov-binding.d.ts
    # The report reads the coverage map from the library in the target dir.
    cp xwing-hpke.node "$target/debug/libxwing_hpke_node.so"
    # The unoptimised instrumented build is slow, so the default 5 s test timeout is too tight.
    npx vitest run --testTimeout 120000
    ;;
  ruby)
    rm -rf tmp lib/xwing_hpke/*.so
    bundle exec rake compile
    # Unoptimised instrumented frames are large; give the deep-nesting tests (including the
    # fiber one) bigger stacks.
    export RUBY_FIBER_MACHINE_STACK_SIZE=${RUBY_FIBER_MACHINE_STACK_SIZE:-67108864}
    ulimit -s 262144 2>/dev/null || ulimit -s unlimited 2>/dev/null || true
    bundle exec rake test
    ;;
esac

echo "== $binding glue coverage =="
cargo llvm-cov report --fail-under-lines 100 \
  --ignore-filename-regex '(/crates/|\.cargo/registry|/rustc/)'
