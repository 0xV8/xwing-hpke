# Contract 08: naming and discoverability

Status: binding. This contract is the single source of truth for the project's names on every platform. Other documents use these names and do not redefine them.

## N1. Project name

The project is **xwing-hpke**. The name states the two standards the library is built on:

- **X-Wing**: the hybrid KEM made of X25519 and ML-KEM-768 (FIPS 203).
- **HPKE**: Hybrid Public Key Encryption (RFC 9180).

People who search a registry or the web for those terms should find it. In prose the name is written `xwing-hpke`, in lower case.

## N2. Names per platform

| Platform | Distribution name | How users load it | Internal names |
|---|---|---|---|
| Rust core | crate `xwing-hpke` (directory `crates/xwing-hpke`) | `use xwing_hpke::…` | none |
| Rust CLI | crate `xwing-hpke-cli` (directory `crates/xwing-hpke-cli`), library `xwing_hpke_cli` | command `xwing-hpke` | none |
| Python | PyPI `xwing-hpke` (wheel files `xwing_hpke-<version>-…`) | `import xwing_hpke` | native module `xwing_hpke._native`; binding crate `xwing-hpke-python` |
| Node.js | npm `xwing-hpke` | `import … from "xwing-hpke"`, and the subpath exports `xwing-hpke/express`, `xwing-hpke/fastify`, `xwing-hpke/fetch` and the rest | native file `xwing-hpke.node`; binding crate `xwing-hpke-node` (library `xwing_hpke_node`) |
| Ruby | gem `xwing-hpke` | `require "xwing_hpke"`. `require "xwing-hpke"` also works, so `Bundler.require` loads the gem with no `require:` option. | module `XWingHPKE`; files under `lib/xwing_hpke/` (subfeatures load as `require "xwing_hpke/rack"`); binding crate `xwing-hpke-ruby` (library and extension `xwing_hpke_ruby`) |
| GitHub | repository `0xV8/xwing-hpke` | none | none |

## N3. Identifiers in code

- **Type, class and module prefix:** `XWingHPKE`. Examples: `XWingHPKEError`, `XWingHPKEMiddleware`, `XWingHPKETransport`, `XWingHPKEOptions`, and the Ruby module `XWingHPKE`.
- **Function and value names in camelCase:**
  - `withXWingHPKE`;
  - `xwingHPKEPlugin`;
  - the Express middleware factory `xwingHPKE(options)`;
  - any other camelCase name that starts with the project name begins with `xwingHPKE`.
- **snake_case identifiers:** `xwing_hpke_…`.
- **Environment variables and framework settings:** `XWING_HPKE_…`, for example `XWING_HPKE_KEYS` and `XWING_HPKE_KEYRING`.

## N4. Wire labels

Several contracts define the protocol strings normatively: Contract 00 (byte format), Contract 01 Amendment A7 (key endpoint) and Contract 02 §A, "Database adapters" (database context). These strings use the project name:

- domain-separation and HPKE `info` labels start with `xwing-hpke/v1` (Contract 00);
- the media type is `application/vnd.xwing-hpke` (Contract 00);
- the key endpoint is `/.well-known/xwing-hpke-keys` (Contract 01 A7);
- the default database context is `xwing-hpke:db` (Contract 02 §A). It is bound into every stored field ciphertext, so all bindings must use the same string.

The format identifiers keep the abbreviation **PQE** ("post-quantum encryption"). It names the byte format, not the project, so it is deliberately not renamed:

- the magic bytes `0x50 0x51 0x45` ("PQE");
- the `PQE-Request` HTTP header;
- the text prefixes `pqe1sk:`, `pqe1pk:`, `pqe1wk:`, `pqe1m:` and `pqe1f:`.

Private test names that use the same abbreviation, such as `pqe-e2e-*` packages, `*.pqe` fixtures and `PQE_TEST_*` variables, also stay.

These strings were settled before the first publication, and no released artifact ever used other labels. The VERSION and SUITE bytes are unchanged. `test-vectors/v1.json` is regenerated with them, and the independent HPKE differential test must still agree.

## N5. Licence

The licence is the **xwing-hpke License 1.0**, with SPDX identifier `LicenseRef-xwing-hpke-1.0`. It is source-available: free to use, and changes need the copyright holder's permission. The rest of the licensing rules are in `docs/architecture/overview.md` (Licensing).

## N6. Discoverability metadata

- **Description:** one sentence, with the same meaning on every platform:
  - It reads "Post-quantum hybrid encryption: X-Wing (X25519 + ML-KEM-768) in HPKE (RFC 9180), with HTTP and database adapters. Source-available."
  - Each platform may name its language and frameworks, and may replace "HTTP and database adapters" with what that package actually ships. For example, the Rust core crate has no framework adapters, and the Ruby gem's Rack middleware covers Rails and Sinatra.
  - No description names an adapter, framework integration or claim that the package does not ship.
- **Keywords:**
  - crates.io allows at most 5: `post-quantum`, `ml-kem`, `hpke`, `x-wing`, `encryption`. The category is `cryptography`.
  - PyPI and npm use the shared list: `post-quantum`, `pqc`, `ml-kem`, `ml-kem-768`, `kyber`, `x-wing`, `xwing`, `hpke`, `rfc9180`, `x25519`, `hybrid-encryption`, `quantum-safe`, `encryption`.
  - Each may add the frameworks it supports.
  - A gemspec has no keywords field, so the gem's summary and description carry these terms in prose.
- **Links:** every package points at `https://github.com/0xV8/xwing-hpke`:
  - Cargo: `repository` and `homepage` in `[workspace.package]`;
  - PyPI: `[project.urls]`;
  - npm: `repository`, `homepage` and `bugs`;
  - gem: `homepage`, plus `source_code_uri`, `changelog_uri` and `bug_tracker_uri` metadata.
- **README:**
  - The first heading is `# xwing-hpke`.
  - The first paragraph names post-quantum encryption, X-Wing, ML-KEM-768 ("formerly Kyber"), X25519 and HPKE (RFC 9180). It also names Rust, Python, Node.js and Ruby.
  - The install commands for all four registries appear near the top.
- **GitHub:**
  - The repository description is the N6 sentence.
  - The topics are `post-quantum`, `pqc`, `ml-kem`, `kyber`, `x-wing`, `hpke`, `rfc9180`, `x25519`, `hybrid-encryption`, `quantum-safe`, `cryptography`, `encryption`, `rust`, `python`, `nodejs` and `ruby`.

## N7. Public-repository hygiene

The repository is public, so tracked files must not contain:

- machine-specific paths such as home directories or user names (use `$HOME`, `$REPO` or a relative path instead);
- private email addresses;
- secrets;
- any former project name.

Commits are authored with the owner's GitHub noreply address.

## Acceptance checks

1. A case-insensitive search of tracked paths and contents finds no former project name.
2. The names in N2 are confirmed from real artifacts:
   - `cargo metadata` package names;
   - the wheel file name, plus `import xwing_hpke` from the installed wheel;
   - the `npm pack` name, plus an import from the installed package;
   - the gem installs as `xwing-hpke-<version>`, which `gem build` names `xwing-hpke-<version>.gem`; both `require` forms load the module `XWingHPKE`;
   - the CLI command `xwing-hpke`.
3. The vectors are regenerated with the N4 labels. The core vector tests and the differential HPKE test pass, and every binding passes the shared vectors.
4. The full Contract 05 gate passes, with every coverage figure at 100%.
5. The Contract 06 end-to-end run passes, with every scenario green.
6. The Contract 07 checks pass: notices, versions, no local paths and attribution.
7. The N6 metadata is present in every package manifest and in the README.
8. `git grep -E '/home/|/Users/'` finds no machine-specific path in tracked files. The only allowed matches are the detection patterns in `scripts/check-no-local-paths.sh`, and generic examples that name no real user, such as `/home/<user>`.
