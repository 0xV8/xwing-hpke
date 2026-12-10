# Contract 07: Release preparation (Stage 4)

This contract covers getting version 0.1.0 ready to ship. Publishing to crates.io, PyPI, npm or RubyGems is not in scope: each publish needs the owner's explicit approval at the time.

## Scope and deliverables

| # | Deliverable | Where |
|---|---|---|
| R1 | Third-party notices generator | `scripts/third-party-notices.py` |
| R2 | Generated notices | `THIRD_PARTY_NOTICES` (repository root, next to `LICENSE`) |
| R3 | Notices travel in every package | each binding's existing packaging step copies the root file in, the same way it copies `LICENSE` |
| R4 | Version consistency check | `scripts/check-versions.sh` |
| R5 | No local build paths in release binaries | release profile or release-build flags, plus `scripts/check-no-local-paths.sh` |
| R6 | Security policy | `SECURITY.md` |
| R7 | Contributor guide | `CONTRIBUTING.md` |
| R8 | Changelog | `docs/releases/CHANGELOG.md` |
| R9 | Release checklist | `docs/releases/0.1.0-checklist.md` |

## Rules

### R1–R3: Third-party notices
- Input is `cargo metadata` for the host target. The notices cover the normal (runtime) dependency closure of the shipped crates: `xwing-hpke`, `xwing-hpke-cli`, `xwing-hpke-python`, `xwing-hpke-node` and `xwing-hpke-ruby`.
  - Dev dependencies are excluded.
  - Build-only dependencies are excluded, unless they end up compiled into a shipped binary.
  - Workspace members are excluded.
- For each package, include: name, version, SPDX licence expression, source (the crates.io name), and the full text of every `LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*` and `COPYRIGHT*` file in its source directory.
  - Identical texts are grouped, so each text appears once with the packages that use it listed.
  - When a package ships no licence file, the generator uses the canonical SPDX text and says that it did.
- Output is deterministic: sorted, with no timestamps, and the same input gives the same bytes.
- `--check` exits non-zero when the committed file is stale.
- Every licence must be on the `deny.toml` allow list. Anything else fails the generator.
- These packages carry `THIRD_PARTY_NOTICES`: the wheel, the sdist, the npm tarball and the gem. The existing package gates assert it is present.
  - The crates are exempt. They ship source only; their dependencies are fetched from crates.io with their own licences; and cargo cannot include files from outside the package root, apart from `license-file` and `readme`.

### R4: Versions
- One version, the workspace `version` in the root `Cargo.toml`, appears in:
  - every crate;
  - the Python package metadata;
  - `bindings/node/package.json`, plus any native sub-package manifests;
  - `XWingHPKE::VERSION`;
  - the CLI's `--version` output.
- The check fails on any mismatch.

### R5: Local paths
- Prebuilt binaries we ship (the Python wheel's extension and the npm package's `.node`) contain no `/home/` path and no absolute path to the build machine's source tree or cargo registry.
  - The Ruby gem and the crates ship source that compiles on the user's machine, so their binaries carry the user's own paths. R5 does not apply to them.
- Prefer the stable `[profile.release] trim-paths` when the toolchain supports it. Otherwise use `--remap-path-prefix` in the release build commands, applied the same way in every package.
- `scripts/check-no-local-paths.sh FILE...` greps the binaries and fails on a match.

### R6–R9: Documents
- **No duplicated content.** Commands live in Contract 05; `CONTRIBUTING.md` links to it and does not copy them.
- **`SECURITY.md`** covers:
  - supported versions;
  - scope, linking to the threat model in `docs/architecture/overview.md`;
  - private reporting only, with what to include and the expected response.
  - **Contact address.** Do not invent one. The document says the contact address is added before the first public release, and the checklist tracks it.
- **`CONTRIBUTING.md`** covers:
  - **Licence.** xwing-hpke is source-available: modification needs the owner's written permission, so contributions are accepted only by prior agreement with the copyright holder. Mark the wording for legal review.
  - **Development environment.** Toolchain versions; `CARGO_BUILD_JOBS=4`; serialise heavy builds; the Ruby bindgen variables `BINDGEN_EXTRA_CLANG_ARGS="-I/usr/lib/gcc/x86_64-linux-gnu/15/include"` and `LIBCLANG_PATH=/usr/lib/llvm-21/lib`, given as an example for Debian/Ubuntu with GCC 15 and LLVM 21.
  - **Hooks.** `git config core.hooksPath scripts/git-hooks`.
  - **No AI-tool attribution.** None anywhere in the project.
  - **Contract-first workflow.** Wire-format changes need a new VERSION or SUITE, plus regenerated vectors.
  - **Coverage.** 100% coverage with no waivers.
- **`CHANGELOG.md`** follows Keep a Changelog. Version 0.1.0 is the initial release:
  - the core, CLI and suite;
  - the Python, Node and Ruby bindings and their framework adapters;
  - the HTTP protocol;
  - the known limitations, each stated once with a link to the README that explains it. Examples: no keep-alive for encrypted Node exchanges in v1; Drizzle supports SQLite only; Django `order_by` restrictions; the protection boundary.
- **The checklist** lists every remaining step in order, each with its command and its owner (the assistant or the owner):
  - the gates (Contract 05);
  - `e2e/run.sh` (Contract 06);
  - versions (R4);
  - notices `--check` (R1);
  - local paths (R5);
  - security contact;
  - legal review of `LICENSE` and of the contribution terms;
  - peer-dependency ranges;
  - the upstream zeroization report;
  - tagging;
  - each registry publish, which needs separate owner approval.

## Acceptance checks
1. `python3 scripts/third-party-notices.py --check` exits 0. Deleting a dependency's entry by hand makes it exit 1, and re-running the generator gives identical bytes.
2. `scripts/check-versions.sh` exits 0, and exits 1 after a version is changed in a scratch copy.
3. `scripts/check-no-local-paths.sh` passes on the freshly built wheel extension and `.node`, and fails on a binary built without the fix. The Python and Node package gates run it.
4. Every package gate still passes and asserts that `THIRD_PARTY_NOTICES` is present.
5. `scripts/check-attribution.sh` reports OK. The documents never call the licence "open source" (case-insensitive grep), except where they explicitly say it is *not* open source.
6. An independent reviewer, never the author, checks R1–R9 against this contract.
