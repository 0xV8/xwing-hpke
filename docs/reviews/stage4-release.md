# Stage 4 review: release preparation (Contract 07)

Independent review of R1–R9 against [Contract 07](../contracts/07-release.md), done by a reviewer who did not write the work. Date: 2026-12-10. No repository files were changed apart from this report. Evidence files were kept in the session scratchpad (`review-stage4/`) and the large scratch builds were deleted afterwards.

## Verdict

**Not yet.** R1–R4, R6 and R7 are substantially met, and acceptance checks 1, 2, 4 and 5 pass. Release prep does not yet meet Contract 07 as a whole, for four reasons:

- R5 is not applied "the same way in every package". The Python wheel is remapped only inside its gate, and the gate throws that wheel away. Every other documented Python build leaks paths (S4-1).
- `check-no-local-paths.sh` can fail open (S4-2), and it does not look for the source tree (S4-4).
- The R9 checklist has a step that cannot pass, and it has no step that builds the release artifacts (S4-3).
- The R8 changelog leaves out two known limitations (S4-5), and the R2 notices use an MIT placeholder as if it were a copyright notice (S4-6).

## Findings (most severe first)

### S4-1 (High): the Python release build is not remapped; R5 holds only inside the gate

- **R5 says:** `--remap-path-prefix` must be "in the release build commands, applied the same way in every package".
  - **Node meets this.** The remap lives in the package's own build script (`build:native`).
  - **Python does not.** The remap is applied only in a subshell inside `bindings/python/scripts/gate-package.sh`, which builds into a `mktemp` directory and deletes it on exit.
- **Every other documented Python build leaks paths:**
  - the [Contract 05](../contracts/05-quality-gates.md) Python row (`maturin build --release`);
  - the [Contract 06](../contracts/06-end-to-end.md) artifact table, and `e2e/registry/python.sh:8`, which runs plain `maturin build --release`;
  - `maturin publish`.
- **Evidence:**
  - The wheel now in `target/wheels/xwing_hpke-0.1.0-cp311-abi3-linux_x86_64.whl` (10 Dec 03:24) is the obvious file to upload. `check-no-local-paths.sh` fails on its `_native.abi3.so`, which holds 49 `$HOME/.cargo/registry/...` strings.
  - A wheel built with the release environment has 0 such strings, and its notices are byte-identical to the root file.
- **The Node package has the same exposure in a weaker form:**
  - The Contract 05 Node row runs `napi build --release`, not `npm run build:native`. Glue coverage builds an instrumented `napi build` into the same `xwing-hpke.node`.
  - `scripts/prepack.mjs` checks only that the file exists. So `npm publish` ships whichever `.node` was built last; only the separate `gate:pack` checks it for paths.
- **Fix:**
  - Give each package one release-build entry point and use it everywhere: the gate, e2e, the Contract 05/06 rows and the checklist. For example, a `bindings/python/scripts/build-release.sh` that sources the release environment and writes the wheel to a known directory.
  - Make `prepack.mjs` run `check-no-local-paths.sh` on `xwing-hpke.node` and fail the pack on a hit.
  - Have the checklist publish exactly the checked files (`twine upload <wheel> <sdist>`, `npm publish <tarball>`), never a fresh build.

### S4-2 (Medium): `check-no-local-paths.sh` prints OK on a file full of leaked paths once the matches pass 64 KiB

- **Cause.** The test is `hits=$(grep ... | sort -u | head -n 5) && [ -n "$hits" ]`, under `set -o pipefail`. When the unique matches are larger than the pipe buffer, `head` exits first and `sort` dies of SIGPIPE (status 141). The assignment then fails, and the script takes the `else` branch and prints `OK`.
- **Reproduction.** A synthetic file holding 5000 `/home/builder/.cargo/registry/...` paths gave `check-no-local-paths: OK big.bin` with exit 0, five runs out of five. A file with a single such path correctly exits 1.
- **Real binaries in this repo** produce 27–34 KB of unique matches (`target/debug/xwing-hpke`: 34 KB), about half the threshold. A binary with more dependencies or with debug info would cross it.
- **Fix.**
  - Decide with `grep -a -q -E "$pattern" "$f"`.
  - Produce the display list separately (`... | sort -u | head -n 5 || true`).

### S4-3 (Medium): checklist step 9 cannot pass; the checklist builds no release artifacts and names no target platforms

- **Step 9 checks binaries that R5 exempts.** It runs the checker on the "Ruby extension and CLI binary". R5 exempts both, because they compile on the user's machine, and both always fail: `target/release/xwing-hpke` and `target/release/libxwing_hpke_ruby.so` exit 1. The script's own usage comment ("the Python/Ruby extension, the CLI") repeats the mistake.
- **No step builds the release artifacts.** Nothing defines how the files to publish are built:
  - the wheel(s) with the release environment;
  - the sdist;
  - `npm run build:native` and then `npm pack`;
  - the gem.

  Steps 16–19 say only "publish".
- **No platform matrix.** The npm package ships one host `xwing-hpke.node` (linux-x64-gnu) and the wheel is host-only. Neither the checklist nor the changelog says which platforms get prebuilt binaries.
- **Notices per target.** I compared the generator's closure across targets:
  - It is identical for x86_64 and aarch64 Linux (gnu and musl) and for both macOS targets.
  - On Windows it gains `windows-link 0.2.1`, which `napi-sys → libloading` pulls into the `.node`. It also gains `windows-sys`, `anstyle-wincon` and `once_cell_polyfill`, but those come only through the CLI, which ships as source.
  - The checklist must therefore name the shipped targets, and say that the notices are regenerated (or checked) per target if Windows binaries are ever added.

### S4-4 (Medium): the path check does not look for the source tree

- **What the checker looks for:** `/home/|\.cargo/registry|$CARGO_HOME/registry`.
- **What R5 forbids:** "no absolute path to the build machine's source tree".
- **Missed paths.** The checker accepts all of these:
  - `/Users/builder/src/crypt/bindings/node/src/lib.rs` (a macOS build);
  - `/opt/ci/workspace/crypt/target/release/build/.../out/x.rs` (a CI runner);
  - a Windows `C:\Users\...\.cargo\registry\...` path.

  Reproduced: `users.bin` gives exit 0.
- **Fix.**
  - Add the repository root (`pwd -P` of the script's parent) and `$HOME` to the pattern, plus `/Users/`.
  - Add backslash path forms if Windows is ever targeted.
  - Escape the values that go into the regular expression.

### S4-5 (Medium): the CHANGELOG leaves out known limitations

- **Missing limitations.** The JSON profile and large integers, and the runtime minimums, are documented in the bindings but missing from "Known limitations":
  - **Large integers.** This is a silent loss across bindings, not only a doc note. A value `{"n": 2**64+1}` sealed by Python decrypts in Node as `18446744073709552000`, with no error. The READMEs explain it: the Python README "Databases" section, the Node README introduction and the Ruby README "Quickstart".
  - **Runtime minimums.** Ruby ≥ 3.3 is in `xwing-hpke.gemspec` and the Ruby README. Node ≥ 20 is in `package.json` `engines`. The changelog states only the Python minimum.
- **Also worth adding:**
  - The threat model's "HTTP headers and bodyless statuses": an active attacker can substitute an unauthenticated 204/205/304. This is security-relevant for every HTTP client user.
  - The Ruby gem compiles on install. It needs Rust 1.89+, and through rb-sys it needs bindgen/libclang, which the Ruby README does not mention either.

### S4-6 (Medium): the MIT fallback prints the template line `Copyright (c) <year> <copyright holders>` as the notice

- **Affected packages:** `napi 3.17.0` and `napi-sys 3.4.1`, which ship no licence file (notices Text 37).
- **Why it fails MIT.** MIT requires "the above copyright notice" to be reproduced. A template placeholder is not a notice, and it reads as if one had been given.
- **Honest fix (invents nothing):**
  - Take the LICENSE file from the crate's declared `repository` (`https://github.com/napi-rs/napi-rs`) at the tag for that version.
  - Vendor it as a per-package override under `scripts/`, with its provenance (URL and commit) printed in the notices.
  - If upstream has no such file, render the MIT text without the placeholder line. Add a sentence saying that the package publishes no copyright line, and list the authors from its manifest (the generator already prints them).
  - Never fill in a year or a holder.

### S4-7 (Low): the MPL-2.0 entries do not say explicitly where the source is

- **MPL-2.0 §3.2(a):** recipients of the Executable Form must be told how to obtain the Source Code Form.
- **What the notices give.** The `hpke-rs`, `hpke-rs-crypto` and `hpke-rs-libcrux` entries have only `source: crates.io/crates/hpke-rs/0.8.1`. That line has no scheme and no statement.
- **Fix.** For MPL entries, add a line such as "Source Code Form: https://crates.io/crates/hpke-rs/0.8.1 (unmodified)". Printing the manifest's `repository` for every package would also help.

### S4-8 (Low): a package that ships only some of its licence files does not get its declared licence text

- **The case.** `libcrux-p384 0.0.2` declares `Apache-2.0`, but ships only `LICENSE-aucurves` and `LICENSE-fiat-crypto` (the MIT terms of code it embeds).
- **Why it happens.** The SPDX fallback triggers only when a package has no licence file at all, so no Apache-2.0 text is attributed to this package.
- **Fix.** For each allowed licence ID in the declared expression, add the canonical text unless a shipped file is recognisably that licence.

### S4-9 (Low): the Rust standard library is linked into every binary but is not in the notices

- **What is missing.** Symbols of `std`/`core`/`alloc` and of their vendored crates appear in the `.node` and in the wheel extension, but the notices do not cover them. The vendored crates are `hashbrown`, `gimli`, `addr2line`, `object`, `miniz_oxide`, `adler2`, `rustc-demangle` and `compiler_builtins`.
- **Not a closure gap.** Every registry crate whose path appears in the three binaries is listed.
- **Fix.** The toolchain ships the exact notices in `$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html` and `licenses/`. Add a fixed section that cites the toolchain version.

### S4-10 (Low): `release-env.sh` works only when bash sources it, and its remap order is reversed

- **It needs bash.**
  - It uses `BASH_SOURCE`, but its header documents `source scripts/release-env.sh && maturin build --release`.
  - Under zsh (this machine's shell, and the macOS default), the root it computes is the parent of the current directory. From the repo root that is `$HOME/personal`; from `bindings/node` it is `.../crypt/bindings`.
  - Under `sh` it prints "Bad substitution" and exports `--remap-path-prefix=/=/src`.
  - The gates are not affected, because `gate-package.sh` is bash and `build:native` calls `bash -c`.
- **The order is reversed.** rustc applies the *last* matching prefix; I confirmed this with nested prefixes. The script puts `CARGO_HOME` first and the root last. With `CARGO_HOME` inside the checkout (the usual CI cache layout), registry paths therefore become `/src/.cargo/registry/...`, and the checker rejects them as a leak (a false failure, not a leak). Put the root first and `CARGO_HOME` last.
- **Smaller points:**
  - Use `pwd -P`, because cargo sees the physical path in a symlinked checkout.
  - A space in a path breaks `RUSTFLAGS`; use `CARGO_ENCODED_RUSTFLAGS`.
  - Exporting `RUSTFLAGS` silently replaces any `build.rustflags` set in a cargo config.
  - Better still: turn it into an executable wrapper (`scripts/release-build.sh CMD...`) instead of a file to source.

### S4-11 (Low): `check-attribution.sh` does not scan any Stage 4 file

- **The gap.** It scans `git ls-files`, which is the index only: 54 staged files. Every file this stage added is untracked, so its "attribution check: OK" covers none of them:
  - `SECURITY.md`, `CONTRIBUTING.md`, `THIRD_PARTY_NOTICES`;
  - `scripts/*`;
  - `docs/releases/*`;
  - the binding READMEs and sources.
- **No violation.** I grepped every non-ignored file by hand and found no attribution in the Stage 4 files.
- **Fix.** Use `git ls-files --cached --others --exclude-standard`, or run checklist step 12 after `git add`.

### S4-12 (Low): `check-versions.sh` misses the lockfile's root package entry

It reads only the top-level `"version"` of `bindings/node/package-lock.json` (line 3). Changing `packages[""].version` (line 9) still gives `OK`. The other nine scratch mutations I tried were all caught:

- workspace version;
- workspace dependency;
- `package.json`;
- lockfile top-level version;
- Ruby `VERSION`;
- the staged gem manifest;
- a crate pinning a literal version;
- a static version in `pyproject`;
- a native sub-package `package.json`.

### S4-13 (Low): neither `--check` nor `check-versions.sh` runs in a gate

- **The gap.** The package gates compare each copy with the root `THIRD_PARTY_NOTICES`, not with the generator's output. So a dependency bump after checklist step 7 ships stale notices in every package.
- **Fix.** Add `third-party-notices.py --check` and `check-versions.sh` to the Contract 05 "Repo" row.

### S4-14 (Low, owner decision): AI-tool names in project documents outside the owner's allowance

- **Where:**
  - Contract 07, acceptance check 6, names the reviewing AI model.
  - `docs/reviews/stage2/*.md` quote scratchpad paths that contain the tool's name.
- **Status.** Neither file is a Stage 4 deliverable, but both will be committed. The owner allows only the local AI-assistant instruction and memory files, which stay out of git.

### S4-15 (Info): consistency and hygiene

- **Overview:**
  - `docs/architecture/overview.md` line 87 says that the notices go into "every package". R3 exempts the crates.
  - The repository-layout line for `scripts/` does not mention the release scripts.
- **Root README:**
  - The status column ("in development (0.1.0)") needs a checklist step at release time.
  - The Documentation list does not link SECURITY, CONTRIBUTING or the changelog.
  - Verify the phrase "one audited Rust core": the dependencies are audited or formally verified, but the core itself is not stated to be.
- **Changelog:**
  - The `[0.1.0]: #010---unreleased` link reference breaks once step 14 sets the date.
  - Next.js and Bun are claimed, but Contract 06 verifies only Hono on `@hono/node-server`.
- **Stray files:**
  - 15 untracked `default_*.profraw` files sit in `bindings/python/`, which no `.gitignore` covers, so `git add -A` would commit them.
  - Instrumented build scripts also left `.profraw` files inside `~/.cargo/registry/src/*`.
- **Memory note.** The project status notes (local, not in the repo) name `docs/releases/0.1.0/`; the file is `0.1.0-checklist.md`.

## What was checked and passed

- **Notices (R1, R2).**
  - `--check` exits 0: 86 packages, 8 expressions, 62 texts.
  - A scratch copy with the `zeroize` entry removed exits 1, and so does a missing file.
  - Two regenerations are byte-identical to the committed file (sha256 `d996dbc4…`), including under `LC_ALL=C`.
  - Dropping the MPL exceptions or ISC from the policy makes the generator exit 1.
- **Closure.**
  - Excluding proc-macros, build-only and dev dependencies is correct. Every registry crate whose path appears in the `.node`, the wheel extension and the Ruby extension is listed.
  - The 24 fallbacks are real: 3 hpke-rs crates, 19 libcrux crates and 2 napi crates ship no licence file.
  - The SPDX texts match the canonical Apache-2.0 and MPL-2.0 files.
- **Versions (R4).**
  - `check-versions.sh` exits 0, and the scratch mutations behave as listed in S4-12.
  - `xwing-hpke --version` prints 0.1.0, `XWingHPKE::VERSION` is 0.1.0, and `__version__` comes from `CARGO_PKG_VERSION`.
- **trim-paths.** It is still unstable on cargo 1.99.0: a scratch crate with `[profile.release] trim-paths = "all"` is refused. Using `--remap-path-prefix` is justified.
- **Binaries (R5).**
  - The `.node` from `npm run build:native` has no `/home/` and no user name, only `/cargo/...` and `/rustc/...`. Its `.comment` holds only tool versions.
  - A wheel built with the release environment is clean.
  - Binaries built without the fix fail the checker: the `target/wheels` wheel, the release CLI and the release Ruby extension. The negative half of acceptance check 3 holds.
- **Package gates (R3, acceptance check 4).** I ran each once, one at a time:
  - `gate-package.sh`: exit 0. Wheel and sdist notices are identical and the path check is OK.
  - `npm run gate:pack`: 6 of 6 checks ok.
  - `gem_gate.sh`: OK.
- **Notices inside the artifacts.** Checked independently of the gates, `THIRD_PARTY_NOTICES` is byte-identical to the root file in all four:
  - the wheel's `dist-info/licenses/`;
  - the npm tarball (with `LICENSE`);
  - the gem (with `LICENSE`);
  - the sdist (asserted by `check_dist.py`).
- **Documents (R6–R9).**
  - Every relative link and anchor resolves in SECURITY, CONTRIBUTING, the changelog, the checklist and the four READMEs.
  - No security contact is invented: SECURITY says it is added before release, and checklist step 1 tracks it.
  - CONTRIBUTING links to Contract 05 instead of copying its commands. It carries the legal-review note. Its toolchain versions match the machine (Rust 1.99 with gnu+musl, Python 3.13, Node 26, Ruby 4.0).
  - The licence is called "source-available" everywhere. The other licence label appears only where a document says the project is *not* that.
  - The checklist contains every item Contract 07 lists.
  - The changelog's existing limitations match the READMEs: keep-alive, Drizzle on SQLite, Django `order_by`, the protection boundary, row swapping, `bytea`, the raw target, wiping secrets.
- **Attribution (acceptance check 5).** `check-attribution.sh` reports OK (but see S4-11). The manual grep found nothing in the Stage 4 files.

**Side effect of this review.** A zsh-sourced test build rebuilt `target/release` for `xwing-hpke-python` with a different remap. The next `gate-package.sh` run will rebuild once (about one minute).

## Re-check after the fixes (2026-12-10)

This is a focused re-check of S4-1 to S4-15 against the author's and coordinator's fixes. The same reviewer did it; still no author involvement. The earlier evidence was re-run against the new scripts. The only repository file changed is this report.

**Verdict: nearly met, but not yet.** One Medium finding remains, the napi-sys notice (S4-16). Every other S4 item is closed, or left at Low/Info as listed below. Once S4-16 is fixed and the notices are regenerated, release prep meets Contract 07. The other open items are improvements or decisions for the owner and do not block the release.

### Runs

- **Package gates.** Each was run once, one at a time:
  - `bindings/python/scripts/gate-package.sh`: exit 0. The wheel and the sdist install and import outside the repo, and `check_dist.py` asserts that both notices copies match the root file.
  - `npm run gate:pack`: 6 of 6 checks ok. This includes "THIRD_PARTY_NOTICES matches the root file" and "no local paths in xwing-hpke.node".
  - `scripts/gem_gate.sh` (with the bindgen variables): `gem gate: OK`.
- **Notices check.** `third-party-notices.py --check` gives OK (86 packages, 8 expressions, 62 texts). The stale scratch copy (with the `zeroize` entry removed) exits 1. Two regenerations are byte-identical to the committed file.
- **`check-versions.sh`** gives OK (0.1.0).
- **`check-attribution.sh`** gives OK, and it now scans 261 files, untracked ones included.
- **Built artifacts, inspected with `strings`:**
  - `target/wheels` holds only `xwing_hpke-0.1.0-cp311-abi3-manylinux_2_34_x86_64.whl`. The stale leaking wheel is gone.
  - That wheel's extension and `bindings/node/xwing-hpke.node` both contain no `/home`, no user name and no checkout path. The only matches for "personal" are `rust_eh_personality` symbols. Remapped paths appear only as `/cargo/registry/...` and `/rustc/...`.
  - The wheel's notices are byte-identical to the root file.

### Status of each finding

| ID | Status | Evidence |
|---|---|---|
| S4-1 | Closed | `build-release.sh` is now the only Python release path. The gate, `e2e/registry/python.sh`, the Contract 05 row and rule 4a, and Contract 06 all use it. `prepack.mjs` refuses a `.node` that has local paths: in a scratch copy, an unremapped binary was rejected with exit 1 and 41 matching strings. The checklist publishes exactly the files built in step 9. |
| S4-2 | Closed | `big.bin` (5000 paths) now exits 1 and reports "5000 matching strings". |
| S4-3 | Closed | Step 9 builds the artifacts through the release scripts. The Ruby gem and the crates are stated as exempt. The targets are named (linux-x64-gnu `.node`, cp311-abi3 manylinux x86_64 wheel). The per-target notices are noted; see S4-19 for a caveat. |
| S4-4 | Closed | `users.bin` (`/Users/...` and `C:\Users\...`) exits 1. I ran a copy of the checker from a scratch checkout whose name contains a space, `+` and parentheses. A path under that checkout exits 1; a near-miss path exits 0. |
| S4-5 | Closed | The changelog now covers large integers, the runtime minimums, unauthenticated bodyless responses, the gem's build requirements and the platform scope. Small wording points are in S4-19. |
| S4-6 | **Partly open** | napi is correct. napi-sys is not; see S4-16. |
| S4-7 | Closed | MPL entries now have a "Source Code Form" line. See S4-19 for a suggestion. |
| S4-8 | Closed | `libcrux-p384` now gets the canonical Apache-2.0 text, with a note. |
| S4-9 | Closed | The std notices are included, with the toolchain version recorded. Their size is S4-17. |
| S4-10 | Closed, with residual edges | The script is now executable and gives the same result under `sh`, `bash` and `zsh`. A spaced checkout survives via `CARGO_ENCODED_RUSTFLAGS`. The order is now root first, then `CARGO_HOME`. A scratch crate whose dependency sits in a `CARGO_HOME` inside the checkout now embeds `/cargo/registry/src/dep/src/lib.rs`. Residual edges are in S4-18. |
| S4-11 | Closed | The check now scans untracked, non-ignored files as well. |
| S4-12 | Closed | Changing `packages[""].version` in a scratch copy is reported as a MISMATCH, exit 1. |
| S4-13 | Closed | Contract 05 rule 4a. |
| S4-14 | Partly open (owner decision) | Contract 07 no longer names a model. `docs/reviews/stage2/node.md` (6 lines) and `python.md` (2 lines) still quote scratchpad paths that contain the AI tool's name. |
| S4-15 | Mostly closed | Fixed: the overview's R3 wording, the changelog link references, Next.js and Bun marked "not verified" (changelog and README), the `*.profraw` files removed and ignored, and the memory note. Still open (Info): the `scripts/` line in the overview's repository layout; "one audited Rust core" in the README; the README's Documentation list, which does not link SECURITY, CONTRIBUTING or the changelog; and no checklist step to update the README status column. |

### New findings

#### S4-16 (Medium): the vendored napi-sys LICENSE is the wrong upstream file and drops a copyright notice

- **What is vendored.** Both napi and napi-sys use the repository-root `LICENSE`. I fetched it myself at the recorded commits; both copies are byte-identical to upstream (sha256 `3f1ce665…`).
  - **For napi this is correct.** `crates/napi` (its `path_in_vcs`) has no LICENSE at commit `3aec61f` (HTTP 404; the GitHub contents API lists only `CHANGELOG.md`, `Cargo.toml`, `README.md`, `build.rs`, `src`).
  - **For napi-sys it is not.** The crate's own directory `crates/sys` *does* have a `LICENSE` at commit `d9cb526`. The crate left it out of the package with `include = ["src/**/*", "build.rs", "Cargo.toml"]`.
- **What is lost.** That crate-level file reads "Copyright (c) 2020-present LongYinan" followed by a second MIT grant, "Copyright (c) 2015 David Herman" (napi-sys descends from neon). The vendored root file has "2018 GitHub" in its place. So the David Herman notice that covers napi-sys code is missing from `THIRD_PARTY_NOTICES`.
- **Fix:**
  - Vendor the LICENSE nearest to `path_in_vcs`, which for napi-sys is `https://raw.githubusercontent.com/napi-rs/napi-rs/d9cb526c15e63ba30e06b4d169068c9854180595/crates/sys/LICENSE`.
  - Record that path in the `.source` file.
  - Regenerate. napi and napi-sys will then become separate texts.
  - Make the rule "nearest LICENSE to path_in_vcs, else the repository root" explicit in the generator's documentation.

#### S4-17 (Low): the std section can lose about 1.18 MB without dropping anything legally required

- **Where the size comes from.** Of the 1,413,611-byte std section, 1,108,615 bytes are 113 copies of the Apache-2.0 terms, in only 3 byte-distinct variants.
- **What dedup gives.** The toolchain's `COPYRIGHT-library.html` is structured: 264 `<details><summary><code>FILE</code></summary><pre>TEXT</pre></details>` blocks. Grouping those texts by exact bytes (after CRLF normalisation), as the generator already does for crates, leaves 66 distinct texts and 206,376 bytes instead of 1,389,696. That saves 1,183,320 bytes, about 84%.
- **Why nothing is lost:**
  - Every package entry keeps its name, URL, authors and licence line.
  - Each distinct text, including every distinct MIT copyright line, stays.
  - Apache-2.0 §4(a) needs one copy of the licence, not one per package.
  - Only byte-identical texts merge, so NOTICE content is never collapsed.
- **Fix.** Have `vendor-rust-std-notice.py` parse those blocks and emit the per-package headers plus "--- Std text N" groups, instead of flattening the page.
- **Not recommended.** The list also includes library-workspace tooling that is not linked into std, such as `clap`, `serde`, `regex`, `rayon`, `syn` and the `wasm-*` crates. Pruning those would need std's per-target runtime closure, which this page does not provide, so it would be judgement rather than a mechanical step.
- **Cost of leaving it.** The download cost is small: the whole file gzips to 55 KB. The installed size grows by about 1.4 MB per package.
- **Also add a check.** No `rust-toolchain` file pins 1.99.0, so a release built with another rustc would ship a stale std section without anyone noticing. `--check` (or `build-release.sh`) could compare `rustc -V` with the version recorded in the vendored header.

#### S4-18 (Low): `release-env.sh` edge cases

- **napi's own flags get overridden.** `@napi-rs/cli` adds flags through `RUSTFLAGS`: `-C target-feature=-crt-static` for musl targets, and `-C link-arg=-s` for `--strip`. Cargo prefers `CARGO_ENCODED_RUSTFLAGS`, so with the wrapper those flags are silently ignored. Today's linux-x64-gnu `.node` is not affected. A musl `.node`, which the checklist allows as a future target, would lose `-crt-static`. Fix: have the wrapper put the remap flags into `RUSTFLAGS` when no path contains whitespace (and fail otherwise), or pass the napi flags explicitly in the musl build.
- **Stray spaces in an existing `RUSTFLAGS` break the build.** The wrapper converts `RUSTFLAGS` with `tr ' '`, so leading, trailing or doubled spaces become empty arguments. Reproduced: `RUSTFLAGS=" -C  debug-assertions=off "` fails with ``error: unknown codegen option: `` `` (exit 101). This fails closed, not as a leak. Fix: split on runs of whitespace and drop empty fields.

#### S4-19 (Info)

- `build-release.sh` leaves a wheel that failed the path check in the output directory. Deleting it on failure would stop a later `twine upload target/wheels/*` from picking it up.
- The generator has no `--target`. "Regenerated per target" therefore means running it on that target's host; the checklist could say so.
- **Changelog wording:**
  - The "Runtime minimums" item links its "Node README" text to `package.json`.
  - The changelog points to the Ruby README for libclang, but that README's Install section mentions only Rust.
  - The bodyless-response item adds HEAD to the threat model's 204/205/304. A HEAD response is unwrapped because it answers a HEAD request; that is not the same as an attacker substituting one. The wording could separate the two cases.
- The MPL "Source Code Form" line puts the repository URL first, which points to the head of a repository. The exact source is the crates.io package of that version, which is named only in parentheses. Consider making `https://crates.io/crates/hpke-rs/0.8.1` the primary pointer.
- `has_licence` is satisfied by any declared ID. An `AND` expression that ships only one of its texts would still miss the other. No such package exists today.
