# Contributing to xwing-hpke

Contributions are welcome: bug fixes, features, tests and documentation. This guide explains the terms, the workflow and the checks.

## License and contribution terms

xwing-hpke is **source-available** under the [xwing-hpke License 1.1](LICENSE). It is not open source. The LICENSE is the only binding text; this section is a plain summary.

- **Forking to contribute is allowed.** You may fork the repository and change the code only to prepare, test, discuss and submit pull requests, and keep the fork public for that purpose. The permission is personal to you: it gives no one else a right to use or install your fork, and does not allow publishing releases, packages or build artifacts of it. Any other modification, and distributing modified versions, needs the copyright holder's prior written permission.
- **Contribution terms (section 5).** By submitting a contribution you certify the [Developer Certificate of Origin](https://developercertificate.org/); grant the copyright holder (Vipin) a broad copyright license to it, including the right to relicense it; grant the copyright holder and everyone who receives the software a patent license for it; and confirm that you have the right to grant these licenses. You keep your copyright. The maintainer need not accept or credit a contribution.
- **Sign off every commit.** Use `git commit -s`, which adds a `Signed-off-by:` line with your real name and email. To fix a missed sign-off, run `git rebase --signoff main` and force-push your branch.
- **Legal review pending.** The license and these terms have not been reviewed by a lawyer. They may be refined in later versions. The 0.1.0 packages stay under License 1.0.

## Ways to contribute

- **Bugs and feature requests:** open an issue with the issue forms.
- **Questions and ideas:** use [GitHub Discussions](https://github.com/0xV8/xwing-hpke/discussions).
- **Security problems:** report them privately, as described in [SECURITY.md](SECURITY.md). Never open a public issue for a vulnerability.
- **Conduct:** everyone taking part follows the [Code of Conduct](.github/CODE_OF_CONDUCT.md). To report a concern privately, use the "Code of conduct contact" issue form.

## Workflow

1. **Open an issue first** for anything larger than a small fix. Describe the scope, the interfaces involved and the acceptance checks before writing much code. This keeps the work reviewable and avoids wasted effort.
2. Fork the repository and branch from `main`.
3. Set up the [development environment](#development-environment) and enable the [git hooks](#git-hooks).
4. Change the code and its tests together. Tests ship in the same change as the code.
5. Run the [checks](#checks-to-run) for the tracks you touched.
6. Sign off every commit and open a pull request against `main`. The pull request template lists what to confirm.
7. CI must pass. The maintainer then reviews and merges. For a first-time contributor, GitHub waits for a maintainer to approve the workflow run before CI starts.

### Design rules

- Cryptography and byte formats live only in `crates/xwing-hpke`. Bindings and adapters never re-implement them.
- A change to the wire format means a new VERSION or SUITE, plus regenerated `test-vectors/`. Never change an existing suite silently.
- Coverage is 100% on every track. There are no waivers: no skipped tests, no coverage pragmas, no `omit` entries for source files, and no lowered thresholds.
- Update the docs and the "Unreleased" section of [docs/releases/CHANGELOG.md](docs/releases/CHANGELOG.md) with your change.

## Checks to run

Run the checks for each track you touched. Export `CARGO_BUILD_JOBS=4` first. CI runs all of them on every pull request.

| Track | Commands |
|---|---|
| Rust core and CLI | `cargo fmt --all --check` · `cargo clippy -p xwing-hpke -p xwing-hpke-cli --all-targets -- -D warnings` · `cargo test -p xwing-hpke -p xwing-hpke-cli` · `cargo llvm-cov -p xwing-hpke -p xwing-hpke-cli --fail-under-lines 100` · `cargo deny check` · `cargo package -p xwing-hpke --allow-dirty` |
| Python (`bindings/python`) | `cargo clippy -p xwing-hpke-python -- -D warnings` · `ruff check` · `ruff format --check` · `mypy --strict python/xwing_hpke` · `pytest` with `--cov=xwing_hpke --cov-branch --cov-fail-under=100` · `scripts/build-release.sh` · `scripts/gate-package.sh` · `scripts/glue-coverage.sh python` (from the repository root) |
| Node.js (`bindings/node`) | `cargo clippy -p xwing-hpke-node -- -D warnings` · `npm run typecheck` · `npm run lint` · `npm run coverage` · `npm run build:native` · `npm pack --dry-run` · `npm run gate:pack` · `scripts/glue-coverage.sh node` (from the repository root) |
| Ruby (`bindings/ruby`) | `cargo clippy -p xwing-hpke-ruby -- -D warnings` · `bundle exec rubocop` · `bundle exec rake test` · `scripts/gem_gate.sh` · `scripts/glue-coverage.sh ruby` (from the repository root) |
| Cross-language (in this order) | `e2e/run.sh` · `python3 scripts/check-readme-examples.py` · `python3 -m unittest discover -s scripts/tests` |
| Repository | `scripts/check-attribution.sh` · `python3 scripts/check-dco.py <base> <head>` · `python3 scripts/third-party-notices.py --check` · `scripts/check-versions.sh` |

CI also runs `readme_renderer` on the Python README, `scripts/check-no-local-paths.sh` on the public READMEs and the changelog, and a grep for status wording (such as "yet" or "**Status:**") in the package READMEs.

Run heavy builds and coverage runs one at a time. Several concurrent builds can exhaust memory on a machine with about 4 GB free.

## Development environment

Toolchains used for development (the supported minimums are in each package's metadata):

- Rust 1.99 (minimum supported 1.89), with the gnu and musl targets
- Python 3.13, with `uv`
- Node 26 with npm
- Ruby 4.0 with bundler

Set up each binding once:

```sh
# Python, in bindings/python
uv venv --seed --python 3.13 .venv
VIRTUAL_ENV="$PWD/.venv" uv pip install --group dev maturin
. .venv/bin/activate
maturin develop

# Node.js, in bindings/node
npm ci
npm run build:native:debug

# Ruby, in bindings/ruby
bundle config set --local path vendor/bundle
bundle install
```

Ruby bindgen needs the C compiler's headers and libclang to be found. On Debian or Ubuntu with GCC 15 and LLVM 21, for example:

```sh
export BINDGEN_EXTRA_CLANG_ARGS="-I/usr/lib/gcc/x86_64-linux-gnu/15/include"
export LIBCLANG_PATH=/usr/lib/llvm-21/lib
```

Adjust the paths to your GCC and LLVM versions.

## Git hooks

Enable the repository hooks once per clone:

```sh
git config core.hooksPath scripts/git-hooks
```

## No AI-tool attribution

No file in the project, and no commit message, may carry attribution to an AI tool: no co-author lines, no "generated by" notes, no tool signatures, in code, documents or package metadata. AI-assistant instruction and memory files are kept local and never committed. `scripts/check-attribution.sh` and the `commit-msg` hook enforce this, and CI runs the check on every pull request commit.

## Release checks

Releases are made by the maintainers. Notable scripts: `scripts/third-party-notices.py` (regenerate `THIRD_PARTY_NOTICES` after any dependency change), `scripts/check-versions.sh`, and `scripts/check-no-local-paths.sh`.
