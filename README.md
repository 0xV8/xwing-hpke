# xwing-hpke

Post-quantum hybrid encryption for Rust, Python, Node.js and Ruby. It uses **X-Wing**, the hybrid of X25519 and ML-KEM-768 (the NIST post-quantum KEM formerly known as Kyber), inside standard **HPKE** (RFC 9180). That combination stays secure if either the classical X25519 half or the post-quantum ML-KEM-768 half holds. The library is source-available, with HTTP and database adapters for the common frameworks.

There is one Rust core and four platforms that use it. The core is built on formally verified cryptographic primitives (libcrux ML-KEM, X25519 and ChaCha20-Poly1305 through `hpke-rs`) and on RustCrypto crates; xwing-hpke itself has not been independently audited.

## Install

Version 0.1.0 is published to crates.io, PyPI, npm and RubyGems:

```sh
cargo add xwing-hpke        # Rust library (crates.io); cargo install xwing-hpke-cli for the xwing-hpke command
pip install xwing-hpke      # Python (PyPI), then: import xwing_hpke
npm install xwing-hpke      # Node.js (npm), then: import { Keyring } from "xwing-hpke"
gem install xwing-hpke      # Ruby (RubyGems), then: require "xwing_hpke"
```

| Platform | Package | Status |
|---|---|---|
| Rust | `xwing-hpke` crate + `xwing-hpke` CLI | 0.1.0 on [crates.io](https://crates.io/crates/xwing-hpke) |
| Python | `xwing-hpke` (PyPI): SQLAlchemy, Django, FastAPI/ASGI, Flask/WSGI, httpx | 0.1.0 on [PyPI](https://pypi.org/project/xwing-hpke/) |
| Node.js | `xwing-hpke` (npm): Express, Fastify, Fetch-API (Hono; Next.js and Bun are not verified in v0.1.0), TypeORM, Drizzle | 0.1.0 on [npm](https://www.npmjs.com/package/xwing-hpke) |
| Ruby | `xwing-hpke` gem: ActiveRecord, Rack (Rails/Sinatra), Net::HTTP | 0.1.0 on [RubyGems](https://rubygems.org/gems/xwing-hpke) |

## What it does

- **Encrypt anything** to a public key (`seal` / `open`), with optional associated data and context binding.
- **Database fields** get compact symmetric data keys (62 bytes of overhead) that are wrapped with the post-quantum key. Key rotation is built in.
- **HTTP requests and responses** are encrypted end to end, with replay protection, and drop into existing apps as middleware.
- **Every language is byte-compatible.** All crypto runs in the same Rust core, and shared test vectors check every binding.

## Documentation

- [Architecture and threat model](docs/architecture/overview.md)
- [Python package guide](bindings/python/README.md)
- [Node.js package guide](bindings/node/README.md)
- [Ruby package guide](bindings/ruby/README.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](docs/releases/CHANGELOG.md)
- [Shared test vectors](test-vectors/): the interoperability reference

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and follow the [Code of Conduct](.github/CODE_OF_CONDUCT.md).

## License

xwing-hpke is **source-available** under the [xwing-hpke License 1.1](LICENSE).

- **Free for everyone, including commercial use.** You can install it, use it, bundle it into your applications and redistribute unmodified copies.
- **Modification needs permission.** Modifying the library or distributing a modified version requires prior written permission from the copyright holder (Vipin).
- **Contributions are welcome** under section 5 of the license. You may fork the repository and change the code to send a pull request; any other modification, and distributing modified versions, still needs permission. See [CONTRIBUTING.md](CONTRIBUTING.md).

Copyright (c) 2026 Vipin.
