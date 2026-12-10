# Contract 09 — Package READMEs

Scope: `bindings/python/README.md`, `bindings/node/README.md` and `bindings/ruby/README.md`, plus the checker `scripts/check-readme-examples.py`.

Each README is the package's front page. PyPI and npm render it, it ships inside the wheel, sdist, npm tarball and gem, and GitHub shows it in the folder. The content requirements of [Contract 02](02-bindings.md) ("README (required, one per binding)" and every "the README states" rule) and the metadata of [Contract 08](08-naming.md) N6 still apply. N6's README bullet (first heading `# xwing-hpke`, all four languages named) is for the root `README.md`; the package READMEs follow P2 item 1 instead. This contract adds the reader, the structure, the accuracy rules and the checks.

## P1. Reader and voice

- **The reader** is a developer who has never heard of the project and arrives from a search engine or a registry page. Within a minute they should know:
  - what the package does;
  - whether it fits their framework;
  - how to install it;
  - how to encrypt something.
- **Style:** plain, direct English, short sentences, second person, and no marketing superlatives.
- **Wording rules:**
  - Write "source-available", never "open source".
  - Name no AI assistant or vendor ([Contract 05](05-quality-gates.md) rule 4).
- **No overclaims:**
  - The primitives are formally verified (libcrux); xwing-hpke itself has not been independently audited. Say both, as the root `README.md` does.
  - Claim support only for frameworks and runtimes the package actually ships and the e2e run verifies. For example, Next.js and Bun are not verified in 0.1.0.

## P2. Structure, in this order

1. **Title:** `# xwing-hpke for Python`, `# xwing-hpke for Node.js` or `# xwing-hpke for Ruby`.
2. **Opening paragraph.** Name each of the following:
   - post-quantum encryption;
   - X-Wing;
   - ML-KEM-768 (formerly Kyber);
   - X25519;
   - HPKE (RFC 9180);
   - the language;
   - the frameworks the package has adapters for.

   Then one or two sentences on why the encryption is hybrid: it stays secure if either half holds, and it protects data recorded today against future quantum computers ("harvest now, decrypt later").
3. **Status note,** one short paragraph:
   - 0.1.0 is not yet published to the registry.
   - Until then, build from the repository. Give the command, or an absolute link to the README's own `#install` section (`https://github.com/0xV8/xwing-hpke/blob/main/bindings/<lang>/README.md#install`).
   - Do not install a package of this name from the registry until the release is announced in the repository.

   Every registry command elsewhere in the README is introduced as "once 0.1.0 is published". The release checklist removes this note and every other not-yet-published sentence **before the release artifacts are built**, because the README ships inside them and a published version cannot be changed.
4. **`## Features`:** short bullets covering what the package gives you.
5. **`## Install`:** cover all of the following.
   - The registry command, with the Python extras if relevant.
   - The minimum runtime version.
   - Which platforms get a prebuilt native binary in 0.1.0. Take this from `docs/releases/0.1.0-checklist.md` and the manifests.
   - What a source build needs.
6. **`## Quickstart`:** one complete program. It generates a key, builds a keyring, encrypts and decrypts text and JSON, and shows the result.
7. **`## Keys and rotation`:** cover all of the following.
   - Saving keys as text (`pqe1sk:`, `pqe1pk:`) and loading them from `XWING_HPKE_KEYS`.
   - Public-key-only (encrypt-only) keyrings.
   - Sealing to a public key and opening.
   - Rotation: the new key goes first; old keys stay for decryption.
   - Where to keep secret keys (environment or a secret manager; never in source control).
8. **HTTP sections:**
   - a server example for each framework adapter;
   - the client;
   - the public-key endpoint;
   - an options table with defaults;
   - middleware placement;
   - the replay store;
   - limitations.
9. **Database section:**
   - an example for each ORM adapter;
   - what the AAD binds;
   - limitations.
10. **`## Errors`:**
    - the error classes and their stable codes;
    - what each code means for the caller;
    - that messages never contain plaintext or keys.
11. **`## Security notes`:**
    - what is protected and what is not, linking to the threat model;
    - that loaded records hold plaintext in memory;
    - the not-audited statement;
    - private vulnerability reporting: `https://github.com/0xV8/xwing-hpke/security/advisories/new`.
12. **`## Other languages`:**
    - Every binding is byte-compatible, because all of them run the one Rust core and pass the shared test vectors.
    - Link to the other two package READMEs and to the Rust crate.
13. **`## License`:** source-available under the xwing-hpke License 1.0, with the same three points as the root `README.md`:
    - free use, including commercial use;
    - modification needs written permission;
    - Copyright (c) 2026 Vipin.
14. **`## Development`** (optional, short): the gate commands, with a link to `CONTRIBUTING.md`.

**No loss of safety information.** Every caveat, limitation and security note in the README being replaced survives in substance. Long technical detail may move to a later subsection, but it may not be dropped.

**Anchors.** Other docs link to these anchors:

- Python: `#databases`, `#limitations`;
- Node: `#databases`, `#where-the-middleware-goes-in-the-stack`;
- Ruby: `#install`, `#activerecord`, `#where-the-middleware-sits-in-the-stack`.

Keep each of these headings, or update every link that uses it. The checker (P5) verifies them.

## P3. Accuracy

- **Facts come from the source.** Every API name, option, default, error code, version, platform and file path is taken from the source, manifests or scripts, never from memory.
- **No invented features.** No feature, option or framework is described unless the package ships it.
- **Build commands are copied, not new.** Commands for building from source come from scripts the e2e run or the gates already use: `e2e/registry/<lang>.sh`, the package scripts and `CONTRIBUTING.md`.

## P4. Code examples

- **Every fenced block names its language:**
  - `sh` for shell. Shell blocks are not executed. No other shell or text language (`bash`, `shell`, `console`, `text`) is used.
  - Otherwise `python`, `js` or `ruby`.
- **Fences start at column 0.** No fenced block inside a blockquote or a list item, and no indented code block, so the checker sees every block. Outside fences, no line starts with four or more spaces or a tab; the checker enforces this.
- **Every non-shell block has a marker on the line directly above it:**
  - `<!-- check: run -->`: a complete program. The checker runs it against the installed package. It must exit 0 within 60 seconds. It may use only localhost networking, and must close every server it opens.
  - `<!-- check: syntax -->`: a fragment, which is only syntax-checked.
- **Blocks that must be `run`:**
  - Quickstart;
  - Keys and rotation;
  - one example for each database adapter (in-memory or temporary SQLite);
  - in each binding, one full HTTP round trip (server plus client), if it can run in-process and exit on its own. If it cannot, the report says why.
- **Every `run` example proves its result** with an `assert`, `node:assert` or `raise unless`. Keep it readable.
- **No secrets in examples:**
  - Keys are generated at run time, never pasted: no README contains a `pqe1sk:` literal longer than the prefix.
  - No example prints or logs a secret key: no `run` output contains one.
- **Node examples are ES modules** (`import`). Use no TypeScript-only syntax: for a TypeORM entity, use `EntitySchema`, not decorators.

## P5. Links and rendering

- **Repository files use absolute links:** `https://github.com/0xV8/xwing-hpke/blob/main/<path>`, or `/tree/main/<path>` for a folder. Relative links break on PyPI and npm.
- **No in-page anchor links,** because PyPI does not render heading ids.
- **No badges or images,** because registry badges show "not found" until publication.
- **No raw HTML** apart from the P4 markers.
- **Security-relevant examples are safe to copy.** A placement, replay-store or key-distribution example that would be insecure if copied as is (for example a replay store written for one Redis client that silently stops working with another) names exactly what it needs and says how to check it.
- **`scripts/check-readme-examples.py`** uses only the standard library and runs with `python3`. It does the following:
  - For each README, checks that every non-shell block has exactly one valid marker, and that no marker is orphaned.
  - Runs `run` blocks in a fresh temporary directory outside the repository, against the packages that `e2e/run.sh` installed:
    - Python: `e2e/.artifacts/py/bin/python`;
    - Node: a `.mjs` file in a directory whose `node_modules` is a symlink to `e2e/node/node_modules`;
    - Ruby: `ruby` with `GEM_HOME` and `GEM_PATH` set to `e2e/.artifacts/gems`.

    If an install is missing, it says to run `e2e/run.sh` first and exits non-zero.
  - Syntax-checks `syntax` blocks with the same interpreter: `-m py_compile`, `node --check` on a `.mjs` file, or `ruby -c`.
  - Checks every absolute repository link in the three READMEs: the path must exist in `git ls-files`, or be a tracked folder, and an `#anchor` on a Markdown target (or on a folder, through its `README.md`) must match one of its headings, using GitHub's slug rules. Anchors on other files are not checked.
  - Checks every relative link from a tracked `.md` file into `bindings/` resolves the same way: the path must be a tracked file or folder, and an anchor on a Markdown target must exist (exact match).
  - Finds every repository URL (`github.com/0xV8/xwing-hpke`, any case, `http` or `https`, Markdown link or bare): it must use `https`, the `0xV8` spelling and `blob/main` or `tree/main` (repository root, `/issues` and `/security/advisories/new` excepted).
  - Fails on a fence that does not start at column 0, a line outside fences that starts with four or more spaces or a tab, a `pqe1sk:` literal or secret-key output of a `run` block, an image (`![`) and raw HTML other than the markers outside code.
  - Kills the whole process group of every block after it ends, not only on timeout, so no example leaves a process behind.
  - Reports a missing or unreadable file as a FAIL line, never a traceback.
  - Prints one line per block (`PASS|FAIL <lang> <file>:<line> run|syntax`) and one line per failed link. It exits 0 only if everything passes.
  - Takes `--lang python|node|ruby` to limit the run; the default is all three.

## P6. Other files

- **Root `README.md`:** add the three package READMEs to its documentation list, as relative links.
- **`docs/releases/0.1.0-checklist.md`:** add a step **before the gates and the artifact build** that removes the P2 status note and every other not-yet-published sentence from the three package READMEs, naming them. The intro names the prebuilt targets precisely (`manylinux_2_34` x86_64 wheel, linux-x64-gnu `.node` needing glibc 2.34 or newer).
- **[Contract 05](05-quality-gates.md):** the Repo row adds `python3 scripts/check-readme-examples.py` and its tests, `python3 -m unittest discover -s scripts/tests`; both need the [Contract 06](06-end-to-end.md) installs.
- **`scripts/tests/test_check_readme_examples.py`** (standard library `unittest`, no skips): fixture tests for every failure mode in P5 and one passing `run` and `syntax` block per language.

## Acceptance checks

1. `python3 scripts/check-readme-examples.py` and `python3 -m unittest discover -s scripts/tests` exit 0. The report lists the number of `run` and `syntax` blocks for each README, and the P4 minimum `run` blocks are present.
2. `python -m readme_renderer bindings/python/README.md` renders without warnings. This is what `twine check` uses for a Markdown long description.
3. `npm pack --dry-run` in `bindings/node` lists `README.md`, and `scripts/gem_gate.sh` passes. The gem gate checks that `README.md` is in the gem.
4. `scripts/check-attribution.sh`, `scripts/check-no-local-paths.sh` (on the tracked tree) and `scripts/check-versions.sh` pass.
5. The full [Contract 05](05-quality-gates.md) gate passes before the commit.
6. An independent reviewer, not the author, checks each README against P1 to P5 and against the source. The review covers at least:
   - option names and defaults;
   - error codes;
   - platform claims;
   - that every caveat in the previous README survives.
