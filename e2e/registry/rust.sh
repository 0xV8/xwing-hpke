# Rust registration (sourced by run.sh). Copy this file's shape to add a language:
# see "Adding a language" in e2e/README.md.

RUST_BIN="$ART/rust-bin"          # where this installer puts the e2e programs
CLI="$ART/bin/bin/xwing-hpke"     # the installed CLI (the harness requires this path)

rust_install() {
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  # Both crates in one call: xwing-hpke-cli's verify step needs the sibling unpublished core.
  # target/package is shared with other builds, so check that what we unpacked is exactly the
  # working tree's src/ and retry if another run overwrote the .crate in between.
  local c attempt ok
  for attempt in 1 2 3; do
    (cd "$ROOT" && cargo package -p xwing-hpke -p xwing-hpke-cli --allow-dirty) || return 1
    rm -rf "$ART/crates/xwing-hpke" "$ART/crates/xwing-hpke-cli"
    ok=1
    for c in xwing-hpke xwing-hpke-cli; do
      mkdir -p "$ART/crates/$c"
      tar -xzf "$CARGO_TARGET_DIR/package/$c-$(rust_crate_version).crate" --strip-components=1 -C "$ART/crates/$c" || return 1
      diff -rq "$ROOT/crates/$c/src" "$ART/crates/$c/src" >/dev/null || ok=0
    done
    [ $ok = 1 ] && break
    echo "unpacked crate differs from the working tree (attempt $attempt); repackaging" >&2
  done
  [ $ok = 1 ] || { echo "could not obtain a consistent package" >&2; return 1; }
  # Packaged files carry a fixed 2006 mtime; without a fresh mtime cargo's fingerprint would
  # keep an older build of the same path dependency.
  find "$ART/crates" -type f -exec touch {} +
  # Install the CLI from its unpacked package; the core comes from the unpacked package too.
  # Cargo would find the repo workspace above e2e/.artifacts, so install from an identical
  # copy of the unpacked package outside the repo tree.
  local stage; stage="$(mktemp -d)"
  cp -a "$ART/crates/xwing-hpke-cli/." "$stage/" || return 1
  cargo install --path "$stage" --root "$ART/bin" --force \
    --config "patch.crates-io.xwing-hpke.path='$ART/crates/xwing-hpke'"
  local rc=$?; rm -rf "$stage"; [ $rc -eq 0 ] || return 1
  # The e2e programs depend on the unpacked core by path.
  cargo build --release --manifest-path "$E2E/rust/Cargo.toml" || return 1
  local t="$CARGO_TARGET_DIR/release"
  mkdir -p "$RUST_BIN"
  for c in rust-axum-server rust-reqwest-client rust-rusqlite-db rust-plain; do
    cp "$t/$c" "$RUST_BIN/$c" || return 1
  done
}

rust_crate_version() { grep -m1 '^version' "$ROOT/Cargo.toml" | sed 's/.*"\(.*\)"/\1/'; }
lock_version() { awk -v n="$1" '$0=="name = \""n"\""{getline; gsub(/[^0-9.]/,"",$0); print; exit}' "$E2E/rust/Cargo.lock"; }

register_installer rust rust_install
register_server  rust-axum        "$RUST_BIN/rust-axum-server" wk
register_client  rust-reqwest     "$RUST_BIN/rust-reqwest-client"
register_db      rust-rusqlite    "$RUST_BIN/rust-rusqlite-db"
register_plain   rust-plain       "$RUST_BIN/rust-plain"
register_check   rust-plain-rotation "$RUST_BIN/rust-plain rotate-demo"

register_version rustc            "rustc --version"
register_version cargo            "cargo --version"
register_version xwing-hpke-crate "grep -m1 '^version' '$ART/crates/xwing-hpke/Cargo.toml' | cut -d'\"' -f2"
register_version xwing-hpke-cli   "'$CLI' --version"
register_version axum             "lock_version axum"
register_version reqwest          "lock_version reqwest"
register_version rusqlite         "lock_version rusqlite"
register_version libsqlite3-sys-crate "lock_version libsqlite3-sys"
