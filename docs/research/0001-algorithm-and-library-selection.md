# ADR 0001 — Algorithm and library selection

- **Status:** accepted (2026-12-09)
- **Decision owner:** project owner

## Context

The earlier plan (archived: `docs/archive/Classic McEliece … Blueprint.docx`) was a from-scratch, zero-dependency Classic McEliece library. A review found the following:

- Its own test-vector gate could not be met as written: the Beneš control bits differ between algorithms, there was no way to inject an RNG, and the 6960119 padding was unspecified.
- Its const-generics design does not compile on stable Rust.
- Encrypting every database field with the KEM is too costly.
- Its replay claims for the API design were wrong.
- Classic McEliece's ~1 MB public keys make it unsuitable for per-request API use.

## Decision

1. **Algorithm.** X-Wing (X25519 + ML-KEM-768) inside RFC 9180 HPKE, Base mode, with HKDF-SHA256 and ChaCha20-Poly1305. It is hybrid, so it stays secure if either component holds. ML-KEM is FIPS 203. It uses a standard HPKE codepoint (`0x647a`), so other HPKE implementations can interoperate. Public key 1216 B, per-message overhead 1158 B.
2. **Data keys for databases.** A symmetric XChaCha20-Poly1305 data key per keyring, wrapped with X-Wing. This keeps post-quantum protection at the key-wrapping layer (256-bit symmetric keys already resist quantum attack) with a 62 B overhead per field.
3. **HTTP responses.** Keys are derived from the request's HPKE exporter, following RFC 9458 (Oblivious HTTP) §4.4. Replay protection is a timestamp window plus a request-id store checked after authentication.
4. **Libraries.**
   - Production: `hpke-rs` with the `hpke-rs-libcrux` backend (formally verified libcrux ML-KEM, X25519 and ChaCha20-Poly1305).
   - Differential oracle in tests: RustCrypto `hpke`, which is independent code.
5. **Classic McEliece** is deferred. Suite ids 0x10–0x1F are reserved for an archival McEliece hybrid.

## Evidence (probe, 2026-12-09)

A scratch program built `hpke-rs 0.8.1` (libcrux) and `hpke 0.15.2` (RustCrypto) side by side. Results:

- Secret key 32 B, public key 1216 B, encapsulated key 1120 B (both implementations).
- libcrux seal → RustCrypto open: OK. RustCrypto seal → libcrux open: OK.
- The public key derived from the same seed is identical in both.
- HPKE exporter outputs match (used by the HTTP response scheme).

## Consequences

- Dependencies are audited or formally verified, but they are third-party, so `cargo deny` gates licenses and advisories.
- hpke-rs is MPL-2.0. It is used unmodified as a dependency, which is compatible with this project's source-available license (xwing-hpke License 1.0). The other dependencies are MIT or Apache-2.0, and their notices ship in `THIRD_PARTY_NOTICES`.
- X-Wing is draft-06. If the final RFC changes the encoding, the result is a new SUITE id, never a silent change to suite 0x01.
- FIPS 140-3: the algorithms are approved or hybrid-approved, but this library is not a validated module. Claims must say so.
