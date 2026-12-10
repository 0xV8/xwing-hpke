# Ruby registration: `gem build` (stages the standalone crate), then `gem install` into
# e2e/.artifacts/gems, which compiles the native extension the way users get it.
RUBYDIR="$E2E/ruby"
GEMS="$ART/gems"
RB="env GEM_HOME=$GEMS GEM_PATH=$GEMS"

ruby_install() {
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  # Host-specific libclang settings for rb-sys/bindgen; harmless where already set.
  export BINDGEN_EXTRA_CLANG_ARGS="${BINDGEN_EXTRA_CLANG_ARGS:--I/usr/lib/gcc/x86_64-linux-gnu/15/include}"
  export LIBCLANG_PATH="${LIBCLANG_PATH:-/usr/lib/llvm-21/lib}"
  rm -rf "$ART/dist/ruby" "$GEMS"; mkdir -p "$ART/dist/ruby" "$GEMS"
  (cd "$ROOT/bindings/ruby" && rm -rf ext/xwing_hpke_gem LICENSE \
    && gem build xwing-hpke.gemspec --output "$ART/dist/ruby/xwing-hpke.gem") || return 1
  # generated build inputs must not stay inside bindings/
  (cd "$ROOT/bindings/ruby" && rm -rf ext/xwing_hpke_gem LICENSE)
  GEM_HOME="$GEMS" GEM_PATH="$GEMS" gem install --install-dir "$GEMS" --no-document \
    "$ART/dist/ruby/xwing-hpke.gem" sinatra puma rack activerecord sqlite3 || return 1
  $RB ruby -e 'require "xwing_hpke"; require "xwing_hpke/rack"; require "xwing_hpke/active_record"
    h = Gem.loaded_specs.fetch("xwing-hpke").full_gem_path
    abort "loaded #{h}" unless h.start_with?(ENV.fetch("GEM_HOME"))' || return 1
}

ruby_gem_version() { $RB ruby -e 'puts Gem::Specification.find_by_name(ARGV[0]).version' "$1"; }

register_installer ruby ruby_install
register_server ruby-sinatra "$RB $GEMS/bin/puma -q -b tcp://127.0.0.1:\$PORT $RUBYDIR/sinatra_server.ru" wk
register_server ruby-rack    "$RB $GEMS/bin/puma -q -b tcp://127.0.0.1:\$PORT $RUBYDIR/rack_server.ru" wk
register_client ruby-http    "$RB ruby $RUBYDIR/client.rb"
register_db ruby-activerecord "$RB ruby $RUBYDIR/db_activerecord.rb"
register_plain ruby-plain    "$RB ruby $RUBYDIR/plain.rb"

register_version ruby              "ruby --version"
register_version xwing-hpke-gem    "basename $ART/dist/ruby/xwing-hpke.gem"
for _g in sinatra puma rack activerecord sqlite3 rb_sys; do
  register_version "gem:$_g" "ruby_gem_version $_g"
done
