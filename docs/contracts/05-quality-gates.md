# Contract 05 — Quality gates (apply to every track)

A track is done only when every gate below passes. Run the gates yourself and report the exact commands and their output summaries. Never weaken a gate: no skipped tests, no `#[ignore]`, no `# pragma: no cover`, no `/* istanbul ignore */` or `/* c8 ignore */`, no `:nocov:`, no coverage `omit`/`exclude` for source files, and no lowered thresholds.

## Universal rules

1. **Real implementations only.** No mocked crypto, frameworks or databases.
   - Tests use the real framework (FastAPI, Flask, Django, Express, Fastify, Hono, Rack, ActiveRecord …), real SQLite and the real native extension.
   - A framework's own official test client counts as real: Starlette TestClient, Django test client, Rack::MockRequest, `fastify.inject`, supertest.
2. **Tests ship in the same change as the code.** Coverage is 100% lines for the Rust core and CLI, and 100% lines **and** branches for host-language sources (Python package, Node TS sources, Ruby lib).
3. **Shared test vectors.** Every binding test suite loads `test-vectors/v1.json` and checks every entry: positive vectors decrypt to the expected plaintext, negative vectors raise the mapped error with the right `code`.
4. **No AI attribution anywhere.** No `Co-Authored-By` lines naming an AI, no "Generated with/by" an AI tool, and no AI vendor email or signature in code, docs, package metadata or commits. No mention of the AI assistant's or its vendor's name in tracked file paths, file contents, commit messages or commit authorship. AI-assistant instruction and memory files stay local, excluded through `.git/info/exclude` (never `.gitignore`, which would itself name them), and are never committed. `scripts/check-attribution.sh` and the `commit-msg` hook enforce this; the script must pass.
4a. **Release consistency.** Every change must pass:
   - `python3 scripts/third-party-notices.py --check`;
   - `scripts/check-versions.sh`.

   Release builds go only through each package's release-build script (Contract 07 R5). A plain `maturin build --release` or `napi build --release` is never used for an artifact that ships.
5. **Do not commit or push.** The orchestrator commits after review.
6. **Resource limits.** The machine has 8 cores and ~4 GB free RAM.
   - Export `CARGO_BUILD_JOBS=4`.
   - Run heavy builds and coverage runs one at a time, not concurrently.
   - Use the shared workspace `target/`.
7. **Stay in your lane.** Do not edit files outside your track's directories. If you find a defect elsewhere (for example in the core), report it with a reproduction instead of patching around it.
8. **Secure by default.**
   - Encryption is required unless explicitly exempted.
   - Errors never reveal why decryption failed.
   - No secrets in logs, exception messages or `repr`/`inspect` output.
   - Keys are never accepted as command-line arguments.

## Per-track commands

| Track | Gate commands (all must pass) |
|---|---|
| Rust core + CLI | `cargo fmt --all --check` · `cargo clippy -p xwing-hpke -p xwing-hpke-cli --all-targets -- -D warnings` · `cargo test -p xwing-hpke -p xwing-hpke-cli` · `cargo llvm-cov -p xwing-hpke -p xwing-hpke-cli --fail-under-lines 100` · `cargo deny check` · `cargo package -p xwing-hpke --allow-dirty` (dry run, no publish) |
| Python | `cargo clippy -p xwing-hpke-python -- -D warnings` · `ruff check` · `ruff format --check` · `mypy --strict python/xwing_hpke` · `pytest` with `--cov=xwing_hpke --cov-branch --cov-fail-under=100` · `scripts/build-release.sh` (release wheel builds, remapped and path-checked) · `scripts/gate-package.sh`, which installs the wheel **and** the sdist outside the repo |
| Node | `cargo clippy -p xwing-hpke-node -- -D warnings` · `tsc --noEmit` (strict) · lint (eslint or biome) · `vitest run --coverage` with 100% thresholds for lines, branches, functions and statements · `npm run build:native` (release `.node`, remapped; `npm pack` re-checks it) · `npm pack --dry-run` · `npm run gate:pack`, which installs the tarball outside the repo. It runs as a separate gate, not inside the unit suite. |
| Ruby | `cargo clippy -p xwing-hpke-ruby -- -D warnings` · `rubocop` (or `standardrb`) · `rake test` with SimpleCov `minimum_coverage line: 100, branch: 100` · `scripts/gem_gate.sh`, which builds the standalone gem and installs it outside the repo |
| Repo | `scripts/check-attribution.sh` · `python3 scripts/check-readme-examples.py` · `python3 -m unittest discover -s scripts/tests` (both after `e2e/run.sh`, which installs the packages it runs the README examples against; [Contract 09](09-package-readmes.md)) |

## Binding glue coverage (100%, measured)

Every library this project builds has a 100% coverage gate. That includes the Rust glue inside each binding, not just the host-language code.

- **How it's measured.** `scripts/glue-coverage.sh python|node|ruby`. It builds the extension with `cargo llvm-cov show-env` instrumentation in a private target directory, runs the binding's full host test suite, then reports with `cargo llvm-cov report --fail-under-lines 100 --ignore-filename-regex '(/crates/|\.cargo/registry|/rustc/)'`. This limits the report to the binding's own Rust sources; the core is gated separately. It exits 0 only at 100% glue lines, prints the lines, functions and regions summary, and restores the normal development and release artifacts afterwards.
- **If a toolchain truly cannot be instrumented** (for example rb-sys overriding RUSTFLAGS), stop. Report the exact failing command and output to the orchestrator, and do not mark the gate passed. No silent waivers.
- **Also required:** the API-surface test, which enumerates every exported class, method and function and asserts each is called. And every Rust error variant must be mapped to a host exception, asserted per error code.

| Library | Gate |
|---|---|
| `xwing-hpke` (Rust core) | 100% lines (`cargo llvm-cov`) |
| `xwing-hpke-cli` | 100% lines (`cargo llvm-cov`) |
| `xwing-hpke-python` glue + Python package | 100% lines (instrumented glue) + 100% lines and branches (pytest-cov) |
| `xwing-hpke-node` glue + TS sources | 100% lines (instrumented glue) + 100% lines, branches, functions and statements (vitest v8) |
| `xwing-hpke-ruby` glue + Ruby lib | 100% lines (instrumented glue) + 100% lines and branches (SimpleCov) |

Third-party crates (libcrux, hpke-rs, RustCrypto) are not ours to gate. We rely on libcrux's formal verification, upstream test vectors, and our differential tests against an independent implementation (Contract 01, check 3).

## Review and verification

- After a track reports done, an independent reviewer (never the author) checks it against its contract and these gates and reports findings. Findings go back to the author for fixes, and the reviewer re-checks.
- **Final verification is live and cross-language, using installed packages:** see [Contract 06](06-end-to-end.md).
