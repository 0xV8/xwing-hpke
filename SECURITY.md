# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes (security fixes) |
| older | not applicable (0.1.0 is the first release) |

Only the latest 0.1.x release receives fixes until a later minor version is published. This table is updated with each release.

## Scope

In scope: the Rust core (`xwing-hpke`), the CLI (`xwing-hpke-cli`), the Python, Node and Ruby bindings, and their framework adapters, in the way they are documented to be used.

What xwing-hpke does and does not protect is defined in the [threat model](docs/architecture/overview.md#threat-model). A behaviour that the threat model lists as not protected (for example sender authenticity, forward secrecy, metadata, or wiping every copy of a secret) is a documented limitation, not a vulnerability. Reports about it are still welcome as improvement suggestions, but they are not handled as security incidents.

Out of scope: vulnerabilities in third-party dependencies that do not affect xwing-hpke's use of them (report those upstream), and misconfiguration such as running without encryption where the documentation says it must be enabled.

The wire format and the cryptographic construction are described in the [architecture overview](docs/architecture/overview.md) and pinned by the shared test vectors in [`test-vectors/`](test-vectors/).

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting: <https://github.com/0xV8/xwing-hpke/security/advisories/new>. Do not open a public issue, pull request or discussion for a suspected vulnerability.

Please include:

- the affected package (Rust, Python, Node or Ruby), its version, and the platform;
- a description of the problem and its impact;
- steps to reproduce, ideally a minimal proof of concept;
- whether you have shared the details with anyone else, and any disclosure deadline you work to.

## What to expect

These are the intended targets, to be confirmed by the owner before the first public release:

- an acknowledgement of your report within a few working days;
- an assessment and a plan for a fix after that, with updates as work progresses;
- a fixed release, and credit to the reporter unless you ask not to be named.

Please give us reasonable time to release a fix before any public disclosure.
