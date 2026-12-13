# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- **License 1.1 with contribution terms.** You may now fork the repository and modify the code to submit contributions without asking. Contributions need a DCO sign-off and are licensed to the Licensor under section 5. Other modification and distributing modified versions still need written permission. The packages already published stay under license 1.0.
- **CI on pull requests.** A workflow runs the policy, Rust, Python, Node.js, Ruby and end-to-end checks on every pull request and on pushes to `main`, including a sign-off check on each commit.
- **Issue forms** for bug reports and feature requests, and a **pull request template**. A conduct-contact form lets people ask for a private channel without giving details.
- **Code of Conduct** in `.github/CODE_OF_CONDUCT.md`.
- A rewritten [CONTRIBUTING.md](../../CONTRIBUTING.md) for outside contributors.

## 0.1.0 - 2026-12-13

Initial release, named `xwing-hpke` on every platform. 0.1.0 was published to crates.io (`xwing-hpke` and `xwing-hpke-cli`), PyPI, npm and RubyGems on 2026-12-13.

### Added

- **Core and suite.** The Rust core `xwing-hpke`: X-Wing (X25519 + ML-KEM-768) inside HPKE (RFC 9180) with ChaCha20-Poly1305, `seal`/`open` with associated data and context binding, compact symmetric data keys for database fields, a rotation-aware keyring, and armored text encoding. The bytes are fixed by the wire-format specification, with shared test vectors in `test-vectors/v1.json`.
- **CLI.** The `xwing-hpke` command (`xwing-hpke-cli`) with `keygen`, `public-key`, `key-id`, `data-key`, `seal`, `open` and `inspect` commands. Keys are never accepted as command-line arguments.
- **Python binding** (`xwing-hpke` on PyPI, abi3, Python 3.11 and later) with adapters for SQLAlchemy, Django, ASGI (FastAPI and Starlette), WSGI (Flask and Django) and an httpx client transport. See the [Python README](../../bindings/python/README.md).
- **Node.js binding** (`xwing-hpke` on npm) with adapters for Express, Fastify, Fetch-API handlers (verified with Hono on `@hono/node-server`; Next.js and Bun are not verified in v0.1.0), a fetch client, TypeORM and Drizzle. See the [Node README](../../bindings/node/README.md).
- **Ruby binding** (`xwing-hpke` gem) with ActiveRecord (`pq_encrypts`), Rack (Rails and Sinatra) and Net::HTTP client adapters. See the [Ruby README](../../bindings/ruby/README.md).
- **HTTP protocol.** End-to-end encrypted requests and responses with replay protection, bound to the method and target, implemented by the framework adapters above.
- **Release tooling.** `THIRD_PARTY_NOTICES` and its generator, a version consistency check, and a check that release binaries contain no local build paths.

### Known limitations

Each limitation is stated once here; the linked README explains it.

- **No keep-alive for encrypted Node exchanges.** In v1 the response to an encrypted request closes the connection. See the [Node README](../../bindings/node/README.md#where-the-middleware-goes-in-the-stack).
- **Drizzle supports SQLite only.** See the [Node README](../../bindings/node/README.md#databases).
- **Django `order_by` restrictions.** Encrypted fields cannot be filtered or ordered on, and Django cannot block `order_by()` calls. See the [Python README](../../bindings/python/README.md#databases).
- **Row swapping within one column.** Database adapters share one AAD per column; per-row AAD is not part of v1. See the [Python README](../../bindings/python/README.md#databases) and the [threat model](../architecture/overview.md#threat-model).
- **PostgreSQL binary columns.** `bytea` is not supported for the binary Python types, and the Ruby binary mode is verified on SQLite only; use text mode. See the [Python README](../../bindings/python/README.md#databases) and the [Ruby README](../../bindings/ruby/README.md#activerecord).
- **The protection boundary.** The public framework APIs and the objects they hand out are covered. A deliberate call into private server or runtime internals, such as writing to the raw socket, cannot be stopped from inside the process. See the [Node README](../../bindings/node/README.md#where-the-middleware-goes-in-the-stack) and the [Ruby README](../../bindings/ruby/README.md#where-the-middleware-sits-in-the-stack).
- **Raw request target.** Python servers that do not supply the raw target fall back to re-quoting the path. See the [Python README](../../bindings/python/README.md#limitations).
- **Wiping secrets.** Copies of secrets made inside dependencies are not wiped, and plaintext in host-language memory is not wiped. See the [threat model](../architecture/overview.md#threat-model).
- **JSON large integers.** Integers outside ±(2^53 − 1) are not portable across bindings: JavaScript reads them as doubles, so a large value sealed by one binding can decrypt as a different number in another. Store such values as strings. See the [Python README](../../bindings/python/README.md#databases).
- **Runtime minimums.** Ruby 3.3 or later and Node.js 20 or later (Python 3.11 or later). See the [Ruby README](../../bindings/ruby/README.md#install), the [Node README](../../bindings/node/README.md) (`engines` in `package.json`) and the [Python README](../../bindings/python/README.md).
- **Unauthenticated 204, 205 and 304 responses.** Only responses with a body have an authenticated status, so an active attacker can replace an exchange with one of these. Clients must not treat them as proof of success. See the [threat model](../architecture/overview.md#threat-model).
- **HEAD responses.** A HEAD response has no body, so its status is not authenticated either. See the [threat model](../architecture/overview.md#threat-model).
- **The gem compiles on install.** It needs a Rust toolchain (1.89 or later) and, through rb-sys, libclang. See the [Ruby README](../../bindings/ruby/README.md#install) and [CONTRIBUTING](../../CONTRIBUTING.md#development-environment).
- **Prebuilt binaries are linux-x64 only.** For v0.1.0 the npm `.node` is built for linux-x64-gnu and the wheel is cp311-abi3 manylinux x86_64. Other platforms need their own build.
