# Node registration: the tarball from `npm pack` (after `npm run build:native`), installed into e2e/node.
NODEDIR="$E2E/node"

node_install() {
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  rm -rf "$ART/dist/node"; mkdir -p "$ART/dist/node"
  (cd "$ROOT/bindings/node" && npm run build:native && npm pack --pack-destination "$ART/dist/node") || return 1
  local tgz; tgz="$(ls "$ART"/dist/node/xwing-hpke-*.tgz)"
  rm -rf "$NODEDIR/node_modules"
  (cd "$NODEDIR" && npm install --no-save --no-audit --no-fund --no-package-lock --prefer-offline \
    "$tgz" express fastify hono @hono/node-server typeorm drizzle-orm sql.js reflect-metadata) || return 1
  # the installed copy is the one that loads
  (cd "$NODEDIR" && node -e "const p=require.resolve('xwing-hpke');if(!p.startsWith(process.cwd()+'/node_modules/'))process.exit(1)") || return 1
  rm -f "$ROOT"/bindings/node/*.tgz
}

node_version() { node -p "require('$NODEDIR/node_modules/$1/package.json').version"; }

register_installer node node_install
register_server node-express "node $NODEDIR/express-server.mjs" wk
register_server node-fastify "node $NODEDIR/fastify-server.mjs" wk
register_server node-hono    "node $NODEDIR/hono-server.mjs" wk
register_client node-fetch   "node $NODEDIR/client.mjs"
register_db node-typeorm     "node $NODEDIR/db-typeorm.mjs"
register_db node-drizzle     "node $NODEDIR/db-drizzle.mjs"
register_plain node-plain    "node $NODEDIR/plain.mjs"

register_version node "node --version"
register_version xwing-hpke-tarball "basename \$(ls $ART/dist/node/*.tgz)"
for _p in express fastify hono @hono/node-server typeorm drizzle-orm sql.js; do
  register_version "npm:$_p" "node_version $_p"
done
