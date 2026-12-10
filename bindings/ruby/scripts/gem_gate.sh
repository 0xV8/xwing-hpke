#!/usr/bin/env bash
# Contract 02 "Source distributions build outside the repo" and Contract 06 section 1:
# builds the gem from a clean generated state with the documented command, installs the built
# artifact into a directory outside the repository (compiling the native extension the way a
# user gets it), and requires every adapter from there.
#
# Usage: scripts/gem_gate.sh     (heavy: one release build of the extension; run it alone)
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
work=$(mktemp -d "${TMPDIR:-/tmp}/xwing-hpke-gem-gate.XXXXXX")
trap 'rm -rf "$work"' EXIT
api=$(ruby -e 'print Gem.ruby_api_version')
frameworks="$here/vendor/bundle/ruby/$api"

# 1. Clean generated state: the build command alone must produce LICENSE, THIRD_PARTY_NOTICES and the staged crate.
rm -rf ext/xwing_hpke_gem LICENSE THIRD_PARTY_NOTICES
gem build xwing-hpke.gemspec --output "$work/xwing-hpke.gem" >/dev/null
echo "gem built: $(basename "$work/xwing-hpke.gem")"

# 2. The gem content is standalone.
mkdir "$work/unpacked"
tar -xOf "$work/xwing-hpke.gem" data.tar.gz | tar -xz -C "$work/unpacked"
ext="$work/unpacked/ext/xwing_hpke_gem"
for f in README.md LICENSE THIRD_PARTY_NOTICES lib/xwing_hpke.rb lib/xwing_hpke/rack.rb lib/xwing_hpke/active_record.rb \
         ext/xwing_hpke_gem/extconf.rb ext/xwing_hpke_gem/src/lib.rs ext/xwing_hpke_gem/Cargo.toml \
         ext/xwing_hpke_gem/Cargo.lock ext/xwing_hpke_gem/vendor/xwing-hpke/Cargo.toml \
         ext/xwing_hpke_gem/vendor/xwing-hpke/src/lib.rs; do
  [ -f "$work/unpacked/$f" ] || { echo "gate: $f is missing from the gem" >&2; exit 1; }
done
cmp -s "$work/unpacked/LICENSE" "$here/../../LICENSE" || { echo "gate: LICENSE differs from the root file" >&2; exit 1; }
cmp -s "$work/unpacked/THIRD_PARTY_NOTICES" "$here/../../THIRD_PARTY_NOTICES" \
  || { echo "gate: THIRD_PARTY_NOTICES differs from the root file" >&2; exit 1; }
if grep -q 'workspace = true' "$ext/Cargo.toml"; then
  echo "gate: the gem manifest still inherits from a workspace" >&2; exit 1
fi
grep -q '^\[profile.release\]' "$ext/Cargo.toml" && grep -q '^lto = "thin"' "$ext/Cargo.toml" \
  || { echo "gate: the gem manifest lacks the workspace release profile" >&2; exit 1; }
grep -q '^\[workspace\]' "$ext/Cargo.toml" || { echo "gate: the gem manifest has no [workspace] table" >&2; exit 1; }
(cd "$ext" && cargo metadata --format-version 1 --locked --offline >/dev/null 2>&1 \
  || cargo metadata --format-version 1 --locked >/dev/null) \
  || { echo "gate: the packaged crate does not resolve on its own" >&2; exit 1; }
echo "gem content: standalone manifest, vendored core, lockfile, README, LICENSE, THIRD_PARTY_NOTICES"

# 3. Install the artifact outside the repo; rb_sys comes from the development bundle.
export CARGO_TARGET_DIR="${GEM_GATE_TARGET:-${CARGO_TARGET_DIR:-$here/../../target}/ruby-gate}"
GEM_PATH="$frameworks" gem install --install-dir "$work/gems" --local --no-document \
  --ignore-dependencies "$work/xwing-hpke.gem" >"$work/install.log" 2>&1 \
  || { cat "$work/install.log" >&2; echo "gate: gem install failed" >&2; exit 1; }
echo "gem installed outside the repo"

# 4. Require every adapter from the installed gem only (no repo lib on the load path).
cd "$work"
GEM_HOME="$work/gems" GEM_PATH="$work/gems:$frameworks" ruby -e '
  repo = ARGV.first
  # Both require forms load the module: the gem name (what Bundler.require uses) and the underscore name.
  %w[xwing-hpke xwing_hpke xwing_hpke/http xwing_hpke/rack xwing_hpke/active_record].each { |f| require f }
  abort "gate: XWingHPKE not defined" unless defined?(XWingHPKE::VERSION)
  home = Gem.loaded_specs.fetch("xwing-hpke").full_gem_path
  abort "gate: unexpected gem directory #{home}" unless File.basename(home) == "xwing-hpke-#{XWingHPKE::VERSION}"
  abort "gate: lib/xwing-hpke.rb is not in the gem" unless File.file?(File.join(home, "lib", "xwing-hpke.rb"))
  abort "gate: loaded #{home}" unless home.start_with?(ENV.fetch("GEM_HOME"))
  abort "gate: repo lib on the load path" if $LOAD_PATH.any? { |p| p.start_with?(File.join(repo, "lib")) }
  sk = XWingHPKE::SecretKey.generate
  ring = XWingHPKE::Keyring.new([sk])
  abort "gate: round trip failed" unless ring.open(ring.seal("hello", "a", "c"), "a", "c") == "hello"
  sealed = XWingHPKE::HTTP.seal_request(sk.public_key, "POST", "/x", "body")
  opened = XWingHPKE::HTTP.open_request(ring, "POST", "/x", sealed.body)
  abort "gate: http round trip failed" unless opened.body == "body"
  puts "adapters required from #{home}"
' "$here"
echo "gem gate: OK"
