# End-to-end verification

`e2e/run.sh` builds and installs every artifact like a user would, starts real servers on localhost, runs the cross-language scenarios (every client against every server) and writes `e2e/.artifacts/report.md`. Exit 0 only if every check passes. `e2e/.artifacts/` (keys, databases, logs, builds) is git-ignored and recreated on every run.

## Programs (each reads keys from `XWING_HPKE_KEYS`)

| Program | How to run |
|---|---|
| `rust-axum` server | `PORT=8080 SERVE_PUBLIC_KEYS=1 rust-axum-server` |
| `rust-reqwest` client | `rust-reqwest-client --base-url http://127.0.0.1:8080 --scenario H1 --public-key-file pk` |
| `rust-rusqlite` DB | `rust-rusqlite-db --db f.db write --rows 3 --tag rust-rusqlite` / `rust-rusqlite-db --db f.db read` |
| `rust-plain` | `rust-plain seal --public-key-file pk --in x --out y [--aad A --context C]` / `rust-plain open --in y --out z` / `rust-plain rotate-demo` |
| `py-fastapi` | `PORT=8080 python -m uvicorn --app-dir e2e/python fastapi_server:app --port 8080` |
| `py-flask`, `py-django` | `gunicorn --chdir e2e/python -b 127.0.0.1:8080 flask_server:app` / `django_server:application` |
| `py-httpx` client | `python e2e/python/client.py --base-url URL --scenario H1 --public-key-file pk` |
| `py-sqlalchemy`, `py-django-orm` DB | `python e2e/python/db_sqlalchemy.py --db f.db write --rows 3 --tag T` (`db_django.py` likewise) |
| `py-plain` | `python e2e/python/plain.py seal --public-key-file pk --in x --out y` |
| `node-express`, `node-fastify`, `node-hono` | `PORT=8080 node e2e/node/express-server.mjs` (`fastify-server.mjs`, `hono-server.mjs`) |
| `node-fetch` client | `node e2e/node/client.mjs --base-url URL --scenario H1 --public-key-file pk` |
| `node-typeorm`, `node-drizzle` DB | `node e2e/node/db-typeorm.mjs --db f.db write --rows 3 --tag T` (`db-drizzle.mjs` likewise) |
| `node-plain` | `node e2e/node/plain.mjs seal --public-key-file pk --in x --out y` |
| `ruby-sinatra`, `ruby-rack` | `PORT=8080 puma -b tcp://127.0.0.1:8080 e2e/ruby/sinatra_server.ru` (`rack_server.ru`) |
| `ruby-http` client | `ruby e2e/ruby/client.rb --base-url URL --scenario H1 --public-key-file pk` |
| `ruby-activerecord` DB | `ruby e2e/ruby/db_activerecord.rb --db f.db write --rows 3 --tag T` |
| `ruby-plain` | `ruby e2e/ruby/plain.rb seal --public-key-file pk --in x --out y` |

Run the non-Rust programs with the interpreters `run.sh` installed (`e2e/.artifacts/py`, `e2e/node/node_modules`, `e2e/.artifacts/gems` via `GEM_HOME`/`GEM_PATH`). The tamper proxy for H7 is `harness/tamper_proxy.py` (stdlib, shared by all languages). Every server serves `/.well-known/xwing-hpke-keys` when `SERVE_PUBLIC_KEYS=1`, and `run.sh` enables it on all of them.

## Conventions every program follows

- `GET /echo?name=alice&n=7` answers `{"query": {"name": "alice", "n": "7"}, "server": IMPL}`; query values are strings. The Rust client also accepts a number for `n`.
- DB: `name` is plaintext; `ssn` and `profile` are encrypted. D3 copies ciphertext between the two encrypted columns (`ssn` to `profile` and back).
- The report lists SHA-256 of every built artifact (wheel, npm tarball, gem, `.crate` files, installed CLI) and the run time.
- Clients exit 0 only if the scenario passed and print one JSON line; DB `read` prints nothing on stdout when it fails.

## Adding a language

Add `e2e/registry/<lang>.sh` (sourced by `run.sh`; nothing else changes). Variables available: `ROOT`, `E2E`, `ART`, `CLI`. Register:

```bash
register_installer NAME FUNC            # FUNC builds/installs the artifact; non-zero aborts
register_server NAME "CMD" [wk]         # CMD gets PORT, XWING_HPKE_KEYS, SERVE_PUBLIC_KEYS; "wk" = H6 runs here
register_client NAME "CMD"              # CMD gets --base-url --scenario --public-key-file
register_db     NAME "CMD"              # CMD gets --db F write|read ...
register_plain  NAME "CMD"              # CMD gets seal|open ...
register_check  NAME "CMD"              # extra check, exit 0 = pass
register_version LABEL "CMD"            # one line shown in the report
```

Clients, servers and DB programs are crossed automatically (every client against every server, every DB program against every other). See `registry/rust.sh` for a complete example.
