#!/usr/bin/env bash
# Single entry point for the end-to-end verification (installed packages, real servers, every language pair).
# Generic: all language knowledge lives in e2e/registry/*.sh (see e2e/README.md).
# Exit 0 only if every check passes. Re-runnable without manual cleanup.
set -uo pipefail

E2E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$E2E")"
ART="$E2E/.artifacts"
RUN="$ART/run"; LOGS="$ART/logs"
HARNESS="$E2E/harness"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy
export NO_PROXY=127.0.0.1,localhost

SECRET_MARK="e2e-secret-plaintext-7f3a"   # appears in client request bodies
declare -a INSTALLERS=() SERVERS=() CLIENTS=() DBS=() PLAINS=() CHECKS=() VERSIONS=() PIDS=()
declare -A INSTALL_FN SERVER_CMD SERVER_WK CLIENT_CMD DB_CMD PLAIN_CMD CHECK_CMD VERSION_CMD

# ---- registration API (used by registry/*.sh) ----
register_installer() { INSTALLERS+=("$1"); INSTALL_FN[$1]="$2"; }            # NAME FUNCTION
register_server()    { SERVERS+=("$1"); SERVER_CMD[$1]="$2"; SERVER_WK[$1]="${3:-}"; }  # NAME CMD [wk]
register_client()    { CLIENTS+=("$1"); CLIENT_CMD[$1]="$2"; }               # NAME CMD
register_db()        { DBS+=("$1"); DB_CMD[$1]="$2"; }                       # NAME CMD
register_plain()     { PLAINS+=("$1"); PLAIN_CMD[$1]="$2"; }                 # NAME CMD
register_check()     { CHECKS+=("$1"); CHECK_CMD[$1]="$2"; }                 # NAME CMD (exit 0 = pass)
register_version()   { VERSIONS+=("$1"); VERSION_CMD[$1]="$2"; }             # LABEL CMD

# ---- helpers ----
log() { printf '\n== %s\n' "$*" >&2; }
record() { # SECTION CLIENT SERVER SCENARIO OK(1|0) DETAIL
  local d="${6:-}"; d="$(printf '%s' "$d" | tr '\t\n|' '   ' | cut -c1-300)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$d" >> "$RUN/results.tsv"
  [ "$5" = 1 ] || printf '   FAIL %s %s %s %s: %s\n' "$1" "$2" "$3" "$4" "$d" >&2
}
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
stop_pid() { # PID: TERM the process and its children, escalate to KILL after 5 s
  local p="$1" i; [ -n "$p" ] || return 0
  pkill -TERM -P "$p" 2>/dev/null; kill "$p" 2>/dev/null
  for i in $(seq 1 25); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
  pkill -KILL -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; wait "$p" 2>/dev/null; return 0
}
cleanup() { local p; for p in "${PIDS[@]:-}"; do stop_pid "$p"; done; }
START_TS=$(date +%s)
trap cleanup EXIT

start_bg() { # LOGFILE CMD... ; sets BG_PID
  local logf="$1"; shift
  "$@" >"$logf" 2>&1 & BG_PID=$!; PIDS+=("$BG_PID")
}
wait_http() { # URL
  local i; for i in $(seq 1 150); do curl -fsS -m 2 "$1" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1
}
json_field() { python3 -c 'import json,sys;print(json.loads(sys.stdin.read().strip().splitlines()[-1]).get(sys.argv[1],""))' "$1" 2>/dev/null; }

# ---- setup ----
rm -rf "$RUN" "$LOGS"; mkdir -p "$ART" "$RUN" "$LOGS"
: > "$RUN/results.tsv"
for f in "$E2E"/registry/*.sh; do . "$f"; done

log "1. build and install artifacts"
for n in "${INSTALLERS[@]}"; do
  echo "-- installer: $n" >&2
  if ! ${INSTALL_FN[$n]} >"$LOGS/install-$n.log" 2>&1; then
    echo "installer $n FAILED; see $LOGS/install-$n.log" >&2; tail -20 "$LOGS/install-$n.log" >&2; exit 2
  fi
done
[ -x "$CLI" ] || { echo "installed CLI missing at $CLI" >&2; exit 2; }

log "2. generate fresh keys with the installed CLI"
K="$RUN/keys"; mkdir -p "$K"
"$CLI" keygen --secret-out "$K/sk1" --public-out "$K/pk1" >/dev/null &&
"$CLI" keygen --secret-out "$K/sk2" --public-out "$K/pk2" >/dev/null &&
"$CLI" data-key --public-file "$K/pk1" > "$K/wk1" &&
"$CLI" data-key --public-file "$K/pk2" > "$K/wk2" || { echo "keygen failed" >&2; exit 2; }
KEYS1="$(cat "$K/sk1") $(cat "$K/wk1")"
KEYS2="$(cat "$K/sk2") $(cat "$K/sk1") $(cat "$K/wk2") $(cat "$K/wk1")"   # rotated: new keys first
{ for f in sk1 sk2; do tr -d '\n' < "$K/$f"; echo; tr -d '\n' < "$K/$f" | cut -d: -f2-; echo; done; echo "$SECRET_MARK"; } | sed "/^$/d" > "$RUN/secrets.txt"

log "3-5. HTTP scenarios H1-H7"
for srv in "${SERVERS[@]}"; do
  port=$(free_port); pport=$(free_port)
  wk=0; [ -n "${SERVER_WK[$srv]}" ] && wk=1
  echo "-- server $srv on :$port (public keys: $wk)" >&2
  start_bg "$LOGS/server-$srv.log" env PORT="$port" XWING_HPKE_KEYS="$KEYS1" SERVE_PUBLIC_KEYS="$wk" bash -c "exec ${SERVER_CMD[$srv]}"
  spid=$BG_PID
  start_bg "$LOGS/proxy-$srv.log" python3 "$HARNESS/tamper_proxy.py" --listen-port "$pport" --upstream-port "$port"
  ppid_proxy=$BG_PID
  if ! wait_http "http://127.0.0.1:$port/healthz"; then
    for cl in "${CLIENTS[@]}"; do record H "$cl" "$srv" H1 0 "server did not become ready"; done
    continue
  fi
  for cl in "${CLIENTS[@]}"; do
    for sc in H1 H2 H3 H4 H5 H6 H7; do
      [ "$sc" = H6 ] && [ "$wk" = 0 ] && continue
      base="http://127.0.0.1:$port"; [ "$sc" = H7 ] && base="http://127.0.0.1:$pport"
      out=$(timeout 60 bash -c "${CLIENT_CMD[$cl]} --base-url '$base' --scenario $sc --public-key-file '$K/pk1'" 2>"$RUN/client.err"); rc=$?
      ok=$(printf '%s' "$out" | json_field ok); detail=$(printf '%s' "$out" | json_field detail)
      if [ $rc -eq 0 ] && [ "$ok" = True ]; then record H "$cl" "$srv" "$sc" 1 "$detail"
      else record H "$cl" "$srv" "$sc" 0 "rc=$rc ${detail:-$out} $(head -c 200 "$RUN/client.err")"; fi
    done
  done
  stop_pid "$spid"; stop_pid "$ppid_proxy"
done

# ---- database programs ----
dbrun() { # NAME KEYS ARGS... (stdout only)
  local n="$1" keys="$2"; shift 2
  XWING_HPKE_KEYS="$keys" bash -c "${DB_CMD[$n]} \"\$@\"" _ "$@"
}
if [ ${#DBS[@]} -gt 0 ]; then
  log "D1 cross-program read"
  DB="$RUN/people.db"; rm -f "$DB"
  spec=""
  for n in "${DBS[@]}"; do
    dbrun "$n" "$KEYS1" --db "$DB" write --rows 3 --tag "$n" >/dev/null 2>"$RUN/db.err" ||
      record D1 "$n write" - - 0 "$(head -c 200 "$RUN/db.err")"
    spec+="${spec:+,}$n:3"
  done
  python3 "$HARNESS/dbtool.py" expect --spec "$spec" > "$RUN/expect1.json"
  for n in "${DBS[@]}"; do
    if dbrun "$n" "$KEYS1" --db "$DB" read >"$RUN/read.json" 2>"$RUN/db.err" &&
       msg=$(python3 "$HARNESS/dbtool.py" compare "$RUN/expect1.json" "$RUN/read.json"); then
      record D1 "$n reads all rows" - - 1 "${#DBS[@]} writers x 3 rows identical"
    else record D1 "$n reads all rows" - - 0 "${msg:-$(head -c 200 "$RUN/db.err")}"; fi
  done

  log "D2 rotation"
  kid_before=$("$CLI" inspect < <(python3 "$HARNESS/dbtool.py" ssn "$DB" 1) | tr '\n' ' ')
  spec2="$spec"
  for n in "${DBS[@]}"; do
    dbrun "$n" "$KEYS2" --db "$DB" write --rows 2 --tag "$n-rot" >/dev/null 2>"$RUN/db.err" ||
      record D2 "$n writes with rotated keys" - - 0 "$(head -c 200 "$RUN/db.err")"
    spec2+=",$n-rot:2"
  done
  python3 "$HARNESS/dbtool.py" expect --spec "$spec2" > "$RUN/expect2.json"
  last=$(python3 -c 'import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute("select max(id) from people").fetchone()[0])' "$DB")
  kid_after=$("$CLI" inspect < <(python3 "$HARNESS/dbtool.py" ssn "$DB" "$last") | tr '\n' ' ')
  if [ "$kid_before" != "$kid_after" ] && [ -n "$kid_before" ]; then
    record D2 "new rows use the new primary data key" - - 1 "before: $kid_before| after: $kid_after"
  else record D2 "new rows use the new primary data key" - - 0 "before=$kid_before after=$kid_after"; fi
  for n in "${DBS[@]}"; do
    if dbrun "$n" "$KEYS2" --db "$DB" read >"$RUN/read.json" 2>"$RUN/db.err" &&
       msg=$(python3 "$HARNESS/dbtool.py" compare "$RUN/expect2.json" "$RUN/read.json"); then
      record D2 "$n reads old and new rows" - - 1 "all rows readable with rotated keyring"
    else record D2 "$n reads old and new rows" - - 0 "${msg:-$(head -c 200 "$RUN/db.err")}"; fi
    if dbrun "$n" "$KEYS1" --db "$DB" read >"$RUN/read.json" 2>/dev/null; then
      record D2 "$n with the OLD keyring cannot read new rows" - - 0 "read succeeded"
    else record D2 "$n with the OLD keyring cannot read new rows" - - 1 "failed as expected"; fi
  done

  log "D3 cross-column copy"
  for pair in "ssn profile" "profile ssn"; do
    set -- $pair
    cp "$DB" "$RUN/d3.db"
    python3 "$HARNESS/dbtool.py" copy "$RUN/d3.db" "$1" "$2" 1
    for n in "${DBS[@]}"; do
      dbrun "$n" "$KEYS2" --db "$RUN/d3.db" read >"$RUN/read.json" 2>"$RUN/db.err"; rc=$?
      if [ $rc -ne 0 ] && [ ! -s "$RUN/read.json" ] && [ -s "$RUN/db.err" ]; then
        record D3 "$n: $1 ciphertext copied into $2" - - 1 "error, no output: $(head -c 120 "$RUN/db.err")"
      else record D3 "$n: $1 ciphertext copied into $2" - - 0 "rc=$rc stdout=$(head -c 80 "$RUN/read.json")"; fi
    done
  done
fi

# ---- plain API vs CLI (C1) ----
if [ ${#PLAINS[@]} -gt 0 ]; then
  log "C1 CLI <-> plain-API programs"
  P="$RUN/c1"; mkdir -p "$P"
  printf 'plain\xc3\xa9 text\nwith newline and %s\n\x00\x01binary' "$SECRET_MARK" > "$P/in.bin"
  for variant in "none|" "aad+ctx|--aad table:col --context ctx-1"; do
    label="${variant%%|*}"; opts="${variant#*|}"
    for n in "${PLAINS[@]}"; do
      "$CLI" seal --public-file "$K/pk1" --text $opts < "$P/in.bin" > "$P/cli.pqe" 2>"$P/err"
      if XWING_HPKE_KEYS="$KEYS1" bash -c "${PLAIN_CMD[$n]} open --in '$P/cli.pqe' --out '$P/out.bin' $opts" 2>"$P/err" && cmp -s "$P/in.bin" "$P/out.bin"; then
        record C1 "CLI seal -> $n open ($label)" - - 1 "identical bytes"
      else record C1 "CLI seal -> $n open ($label)" - - 0 "$(head -c 200 "$P/err")"; fi
      rm -f "$P/out.bin"
      if bash -c "${PLAIN_CMD[$n]} seal --public-key-file '$K/pk1' --in '$P/in.bin' --out '$P/prog.pqe' $opts" 2>"$P/err" &&
         "$CLI" open --secret-file "$K/sk1" $opts < "$P/prog.pqe" > "$P/out.bin" 2>>"$P/err" && cmp -s "$P/in.bin" "$P/out.bin"; then
        record C1 "$n seal -> CLI open ($label)" - - 1 "identical bytes"
      else record C1 "$n seal -> CLI open ($label)" - - 0 "$(head -c 200 "$P/err")"; fi
    done
  done
  # a wrong binding must not open
  n="${PLAINS[0]}"
  "$CLI" seal --public-file "$K/pk1" --text --aad right < "$P/in.bin" > "$P/cli.pqe"
  if XWING_HPKE_KEYS="$KEYS1" bash -c "${PLAIN_CMD[$n]} open --in '$P/cli.pqe' --out '$P/out2.bin' --aad wrong" 2>/dev/null; then
    record C1 "$n refuses a wrong aad" - - 0 "opened"; else record C1 "$n refuses a wrong aad" - - 1 "failed as expected"; fi
fi

# ---- J1: shared JSON profile, every ordered writer -> reader pair of the plain-API programs ----
if [ ${#PLAINS[@]} -gt 0 ]; then
  log "J1 JSON profile (writer -> reader)"
  for w in "${PLAINS[@]}"; do
    d="$RUN/j1/$w"; mkdir -p "$d"
    if ! out=$(XWING_HPKE_KEYS="$KEYS1" bash -c "${PLAIN_CMD[$w]} json-write --dir '$d'" 2>&1); then
      for r in "${PLAINS[@]}"; do record J1 "$w -> $r" - - 0 "writer failed: $out"; done; continue
    fi
    for r in "${PLAINS[@]}"; do
      out=$(XWING_HPKE_KEYS="$KEYS1" bash -c "${PLAIN_CMD[$r]} json-read --dir '$d'" 2>"$RUN/j1.err"); rc=$?
      ok=$(printf '%s' "$out" | json_field ok); detail=$(printf '%s' "$out" | json_field detail)
      if [ $rc -eq 0 ] && [ "$ok" = True ]; then record J1 "$w -> $r" - - 1 "$detail"
      else record J1 "$w -> $r" - - 0 "rc=$rc ${detail:-$out} $(head -c 200 "$RUN/j1.err")"; fi
    done
  done
fi

# ---- extra registered checks ----
for n in "${CHECKS[@]:-}"; do
  [ -z "$n" ] && continue
  if out=$(XWING_HPKE_KEYS="$KEYS1" bash -c "${CHECK_CMD[$n]}" 2>&1); then record X "$n" - - 1 "$out"
  else record X "$n" - - 0 "$out"; fi
done

# ---- log hygiene ----
log "log hygiene"
leaks=$(grep -rnF -f "$RUN/secrets.txt" "$LOGS"/server-*.log "$LOGS"/proxy-*.log 2>/dev/null | cut -c1-120)
if [ -z "$leaks" ]; then record L "server and proxy logs hold no key text or test plaintext" - - 1 "grepped $(ls "$LOGS"/server-*.log "$LOGS"/proxy-*.log | wc -l) logs"
else record L "server and proxy logs hold no key text or test plaintext" - - 0 "$leaks"; fi

# ---- versions and report ----
{
  for l in "${VERSIONS[@]}"; do printf '%s\t%s\n' "$l" "$(eval "${VERSION_CMD[$l]}" 2>&1 | head -1)"; done
  printf 'python-sqlite3\t%s (python %s)\n' "$(python3 -c 'import sqlite3;print(sqlite3.sqlite_version)')" "$(python3 -c 'import platform;print(platform.python_version())')"
} > "$RUN/versions.txt"
# artifact hashes: every built package, the unpacked-crate archives and the installed CLI
{
  for f in "$ART"/dist/*/*.whl "$ART"/dist/*/*.tgz "$ART"/dist/*/*.gem "$CARGO_TARGET_DIR"/package/xwing-hpke*.crate "$CLI"; do
    [ -f "$f" ] && printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(basename "$f")"
  done
} > "$RUN/artifacts.txt"
echo "$(( $(date +%s) - START_TS ))" > "$RUN/elapsed.txt"
python3 "$HARNESS/report.py" "$RUN/results.tsv" "$RUN/versions.txt" "$ART/report.md" "$RUN/artifacts.txt" "$RUN/elapsed.txt"
rc=$?
echo "report: $ART/report.md" >&2
exit $rc
