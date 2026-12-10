# Contract 01 — Rust core (`crates/xwing-hpke`) and CLI (`crates/xwing-hpke-cli`)

Implements [Contract 00](00-wire-format.md) exactly. Quality gates: [Contract 05](05-quality-gates.md).

## Scope

- **In scope:** the whole wire format, `Keyring`, the HTTP protocol primitives, an in-memory replay store, text armor, the CLI, test-vector generation, and the differential test against RustCrypto `hpke`.
- **Out of scope:** framework code and language bindings.

## Crate settings

- Edition 2024, `rust-version = "1.89"` (libcrux-p384 requires 1.89), `license-file.workspace = true` (root `LICENSE`, xwing-hpke License 1.0, source-available). `cargo deny` needs a `[[licenses.clarify]]` entry, or an equivalent for the workspace's own crates, so the custom license passes. Third-party license allow-list as in the architecture doc.
- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`. Clippy must pass with `-D warnings`.
- Dependencies: exactly the list in `docs/architecture/overview.md` (Dependency policy).
  - Use `hpke-rs` with feature `libcrux` only, plus `hpke-rs-libcrux`. Leave `hazmat` off: it makes hpke-rs key types print raw key bytes in `Debug`, and feature unification would pass that on to every binding. `draft-ietf-hpke-pq` is not needed for X-Wing.
  - Derive public keys via `libcrux_kem::key_gen_derand(Algorithm::XWingKemDraft06, seed)`.
  - Validate public keys with libcrux-ml-kem's ML-KEM-768 public-key validation on bytes `[0..1184]`.
  - Dev-dependencies are free: `hpke` 0.15 (features `x25519,mlkem,chacha,hkdfsha2,getrandom,alloc`), `proptest`, `serde_json`, `hex`.
- `std` is required (environment variables, `SystemTime` in helpers). No `no_std` support in v1.

## Public API (names are binding; private internals are free)

```rust
pub use error::{Error, ErrorCode};   // ErrorCode::as_str() == Contract 00 §12 codes
pub type Result<T> = core::result::Result<T, Error>;

pub struct KeyId([u8; 16]);          // Copy, Eq, Hash; Display = 32 lowercase hex; as_bytes(); from_bytes([u8; 16]); from_hex(&str)
pub struct SecretKey { .. }          // zeroized on drop; Debug prints only the id; Clone ok
impl SecretKey {
    pub fn generate() -> Result<Self>;
    pub fn from_bytes(b: &[u8]) -> Result<Self>;            // KIND S
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>>;
    pub fn from_text(s: &str) -> Result<Self>;              // "pqe1sk:"
    pub fn to_text(&self) -> zeroize::Zeroizing<String>;
    pub fn public_key(&self) -> &PublicKey;
    pub fn id(&self) -> KeyId;
    pub fn open(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>; // KIND M
}
pub struct PublicKey { .. }          // Clone, Eq
impl PublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self>;            // KIND P + FIPS 203 check
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn from_text(s: &str) -> Result<Self>;
    pub fn to_text(&self) -> String;
    pub fn id(&self) -> KeyId;
    pub fn seal(&self, plaintext: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>; // KIND M
}
pub struct DataKey { .. }            // zeroized on drop; Debug prints only the id
impl DataKey {
    pub fn generate() -> Result<Self>;
    pub fn id(&self) -> KeyId;
    pub fn wrap(&self, pk: &PublicKey) -> Result<Vec<u8>>;           // KIND W
    pub fn wrap_text(&self, pk: &PublicKey) -> Result<String>;       // "pqe1wk:"
    pub fn unwrap(wrapped: &[u8], sk: &SecretKey) -> Result<Self>;
    pub fn unwrap_text(wrapped: &str, sk: &SecretKey) -> Result<Self>;
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>; // KIND F
    pub fn decrypt(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>;
}
pub struct Keyring { .. }            // Send + Sync + Clone
impl Keyring {
    pub fn new() -> Self;
    pub fn from_text(s: &str) -> Result<Self>;              // Contract 00 §11
    pub fn from_env(var: &str) -> Result<Self>;             // missing/empty var → invalid_argument
    pub fn add_secret_key(&mut self, k: SecretKey) -> Result<()>;
    pub fn add_public_key(&mut self, k: PublicKey) -> Result<()>;
    pub fn add_data_key(&mut self, k: DataKey) -> Result<()>;
    pub fn add_wrapped_data_key(&mut self, wrapped: &[u8]) -> Result<()>;
    pub fn primary_public_key(&self) -> Option<&PublicKey>;
    pub fn public_keys(&self) -> Vec<PublicKey>;            // insertion order
    pub fn secret_key(&self, id: &KeyId) -> Option<&SecretKey>;
    pub fn encrypt(&self, pt: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>;   // F if data key else M
    pub fn decrypt(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>;  // dispatch on KIND
    pub fn seal(&self, pt: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>>;      // always M
    pub fn encrypt_text(&self, pt: &[u8], aad: &[u8], context: &[u8]) -> Result<String>;
    pub fn decrypt_text(&self, text: &str, aad: &[u8], context: &[u8]) -> Result<Vec<u8>>;
}
pub fn encode_aad(parts: &[&[u8]]) -> Result<Vec<u8>>;
pub fn inspect(input: &[u8]) -> Result<Inspection>;         // raw bytes or text armor; never secrets
pub struct Inspection { pub kind: char, pub version: u8, pub suite: u8, pub key_id: Option<KeyId>, pub len: usize }

pub mod http {
    pub const MEDIA_TYPE: &str = "application/vnd.xwing-hpke";
    pub const REQUEST_HEADER: &str = "PQE-Request";
    pub const DEFAULT_WINDOW_SECS: u64 = 300;
    pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
    pub fn is_bodyless(method: &str) -> bool;               // GET HEAD DELETE OPTIONS (case-insensitive)
    pub fn now_unix() -> u64;
    pub fn seal_request(pk: &PublicKey, method: &str, target: &str, content_type: &str,
                        body: &[u8], now: u64) -> crate::Result<(Vec<u8>, ResponseOpener)>;
    pub fn encode_header(q: &[u8]) -> String;              // b64
    pub fn decode_header(v: &str) -> crate::Result<Vec<u8>>;
    pub struct ResponseOpener { .. }                       // Send; zeroized
    impl ResponseOpener { pub fn open(self, status: u16, r: &[u8]) -> crate::Result<(String, Vec<u8>)>; }
    pub fn open_request(ring: &crate::Keyring, method: &str, target: &str, q: &[u8],
                        now: u64, window_secs: u64) -> crate::Result<OpenedRequest>; // steps 1–4
    pub fn open_request_checked(ring: &crate::Keyring, store: &dyn ReplayStore, method: &str,
                        target: &str, q: &[u8], now: u64, window_secs: u64)
                        -> crate::Result<OpenedRequest>;   // steps 1–5
    pub struct OpenedRequest { pub content_type: String, pub body: Vec<u8>,
                               pub request_id: [u8; 16], pub timestamp: u64, pub sealer: ResponseSealer }
    pub struct ResponseSealer { .. }                       // Send; zeroized
    impl ResponseSealer { pub fn seal(self, status: u16, content_type: &str, body: &[u8]) -> crate::Result<Vec<u8>>; }
    pub trait ReplayStore: Send + Sync {
        fn check_and_store(&self, id: &[u8; 16], ttl_secs: u64, now: u64) -> crate::Result<bool>;
    }
    pub struct MemoryReplayStore { .. }                    // new(capacity); default capacity 100_000
}
```

`Error` implements `std::error::Error` and `Display`. Messages never contain key material or plaintext.

## Amendment A (Stage 2b): additive API so that bindings never re-implement formats

The Stage 2 bindings and the Rust e2e programs each had to re-implement small pieces of the format or of policy: armor prefixes, the replay TTL, `Keyring` open, the status mapping and the rejection body. This breaks the rule that formats live only in the core. Everything below is **additive**:
- the wire format, `test-vectors/v1.json` and all existing signatures stay unchanged;
- A6 is the one exception, and it is source-compatible for every existing caller.

| # | Item | Semantics |
|---|---|---|
| A1 | `Keyring::open(&self, msg, aad, context) -> Result<Vec<u8>>` | Accepts kind M only. Kind F → `invalid_format`. The kid is looked up among the secret keys; if none matches → `unknown_key`. The counterpart of `Keyring::seal`. |
| A2 | `Keyring::add_text(&mut self, s: &str) -> Result<()>` | Same token grammar and ordering as `from_text`: wrapped keys are processed after the others. **Atomic**: on any error the keyring is left unchanged. `from_text` becomes `new()` + `add_text`. |
| A3 | `PublicKey::seal_text(pt, aad, context) -> Result<String>` and `SecretKey::open_text(text, aad, context) -> Result<Vec<u8>>` | `pqe1m:` armor around `seal`/`open`. `open_text` rejects any other armor prefix with `invalid_format`. |
| A4 | `ErrorCode::http_status(self) -> u16` | `replay_store_full` → 503, `rng_failure` → 500, every other code → 400. 413 is not an error code; it remains the size-limit check. |
| A5 | `http::replay_ttl_secs(window_secs: u64) -> u64` | `2·window + 1`, saturating. `open_request_checked` uses it. Bindings with host-language replay stores call it instead of recomputing. |
| A6 | `encode_aad<P: AsRef<[u8]>>(parts: &[P]) -> Result<Vec<u8>>` | Same bytes as before. Accepts `&[&str]`, `&[String]`, `&[&[u8]]` and `&[Vec<u8>]`. Because the crate is unreleased, one source break was accepted: arrays of byte literals of different lengths, and the empty slice, need `encode_aad::<&[u8]>(…)`. |
| A7 | `http::REJECTION_BODY: &str = "invalid encrypted request"` and `http::WELL_KNOWN_PATH: &str = "/.well-known/xwing-hpke-keys"` | Single source for the strings the bindings currently hard-code. |
| A8 | `http::public_keys_document(ring: &Keyring) -> String` | The well-known JSON. Its exact bytes are `{"keys":[{"id":"<kid>","public_key":"pqe1pk:…"}],"primary":"<kid>"}`, with members in sorted order and no whitespace. `primary` is `null` when no key in the ring has its secret half. Only keys whose secret half is in the ring are listed, in keyring order, and `primary` is the first of them. A server never advertises a key it cannot decrypt for. The JSON is written by hand; there is no serde dependency. Every binding serves exactly these bytes. |

| A9 | `http::is_exempt_path<P: AsRef<str>>(path: &str, exempt: &[P]) -> bool` | `path` is the raw path part of the target: everything before `?`, not percent-decoded. The rules:<br>- A trailing `/` on an entry is ignored, so an entry covers itself and its subtree: `/public` and `/public/` both match `/public`, `/public/` and `/public/x`, but never `/publicity`. The entry `/` matches every clean absolute path.<br>- These paths are **never exempt**:<br>&nbsp;&nbsp;- any byte outside 0x21–0x7E;<br>&nbsp;&nbsp;- `%25`, `%2f`, `%5c` (any case) or a literal `\`;<br>&nbsp;&nbsp;- a segment whose part before the first `;` is `.` or `..`, also with `%2e` in any case;<br>&nbsp;&nbsp;- a path that does not start with `/`;<br>&nbsp;&nbsp;- a path containing `#` or `?` (callers pass the path only).<br>- Empty or relative entries, and entries containing `//`, match nothing. Only the exact entry `/` acts as root.<br>The exemption policy lives only here. |
| A10 | `http::STRIPPED_RESPONSE_HEADERS`, `http::STRIPPED_REQUEST_HEADERS`, `http::SENDFILE_HEADERS` (`&[&str]`, lowercase) | **Response headers** removed from every response to an encrypted request: `etag`, `content-md5`, `last-modified`, `content-encoding`, `digest`, `repr-digest`, `content-digest`, `content-length`, `transfer-encoding`, `content-range`, `accept-ranges`, `trailer`.<br>**Request headers** removed from every decrypted request before the app sees it: `x-http-method-override`, `x-http-method`, `x-method-override`, `accept-encoding`, `range`, `if-range`, `x-original-url`, `x-rewrite-url`, `if-none-match`, `if-modified-since`, `if-match`, `if-unmodified-since`, `pqe-request`. The app never sees the encrypted request header after decryption. Stripping the conditional headers stops an attacker from using a 304 or 412 response to confirm a guessed ETag. This list replaces the earlier `METHOD_OVERRIDE_HEADERS`.<br>**Sendfile:** `x-sendfile`, `x-sendfile2`, `x-sendfile-temporary`, `x-accel-redirect`, `x-lighttpd-send-file`. |
| A11 | `http::wraps_response(method: &str, status: u16) -> bool` | false for HEAD and for 1xx, 204, 205 and 304; true otherwise. |
| A13 | `http::is_stripped_request_header(name: &str) -> bool` | true if `name` matches an entry of `STRIPPED_REQUEST_HEADERS`. The comparison is ASCII case-insensitive and treats `_` and `-` as the same character, because CGI-style servers (WSGI, Rack, asgiref) map both to `HTTP_*`. Bindings filter every request header view with this function, so they never compare names themselves. |
| A12 | `http::is_media_type(content_type: &str) -> bool` (optional whitespace means space and tab only, per RFC 9110) and `http::is_encrypted_request(method: &str, content_type: Option<&str>, pqe_request: Option<&str>) -> bool` | Media type comparison is case-insensitive and ignores parameters and whitespace. A request is encrypted when it is a bodyless method with a non-empty `PQE-Request`, or any other method whose content type is the media type. Clients use `is_media_type` for responses. |

**Acceptance for Amendment A** (the review follow-ups are binding too: a multi-key `Keyring::open` test; `unsupported_version` and `unsupported_suite` for A1/A3; `pqe1m:` around a non-M object; `decrypt`'s M branch delegating to `open`; `http_status` documented as covering request-opening failures only)
- Each item has unit tests, including atomicity for A2 and every rejection path for A1 and A3.
- One integration test shows each item works for a downstream user.
- The core and CLI still pass every gate in Contract 05: 100% lines, clippy, fmt, deny, package.
- `test-vectors/v1.json` is byte-identical; check with `git diff --no-index`, or hash it before and after.
- Each binding then deletes its duplicated logic and calls these items. Their own gates stay at 100%.

## CLI `xwing-hpke` (crate `xwing-hpke-cli`, uses `clap` derive)

| Command | Behaviour |
|---|---|
| `keygen --secret-out F --public-out G` | Writes `pqe1sk:` to F (mode 0600 on Unix, refuses to overwrite) and `pqe1pk:` to G. `-` = stdout, allowed for the public key only. |
| `public-key --secret-file F` | Prints `pqe1pk:`. |
| `key-id --public-file F` | Prints the hex kid. |
| `data-key --public-file F` | Prints `pqe1wk:`. |
| `seal --public-file F [--aad S] [--context S] [--text]` | stdin → stdout. |
| `open --secret-file F \| --secret-env VAR [--aad S] [--context S]` | stdin (bytes or text armor) → stdout. |
| `inspect` | stdin → kind/version/suite/kid/length. |

- Secrets are never accepted as command-line values; they come from files or environment variables only.
- Exit codes: 0 ok, 1 crypto/format error (`error: <code>` printed on stderr), 2 usage.
- Structure: `lib.rs` exposes `run(args, stdin, stdout, stderr) -> i32` so it can be tested in-process; `main.rs` is a thin wrapper.

## Test vectors

- Example `cargo run -p xwing-hpke --example gen_vectors > test-vectors/v1.json` writes:
  - a keyring text (two secret keys, rotation order, plus one wrapped data key);
  - positive vectors for `M`, `F` and `W`;
  - negative vectors: 1-bit tamper, wrong aad, wrong context, unknown kid, version 0x02, suite 0x09, truncated, wrong text prefix, HTTP `Q` expired;
  - HTTP `Q` request vectors opened at a fixed `now`;
  - `load_keyring` vectors (keyring text → `ok` or `invalid_key`/`invalid_argument`/`invalid_format`).
- Each vector carries `aad` as hex or as `aad_parts`, `context`, `expect = "ok" | <error code>`, and the expected plaintext as hex.
- The file is generated once and committed. Test `vectors.rs` verifies every entry against the core. Bindings verify the same file.

## Acceptance checks (all must pass)

1. Round trips for every kind and for both text and binary forms. `Keyring` rotation: data encrypted under an old primary still decrypts after a new key is put first.
2. Negative paths return exactly the codes in Contract 00 (one test per code that the core can produce).
3. Differential conformance:
   - (a) a sealed message produced by the core opens with RustCrypto `hpke`, using a test-local reimplementation of the §6 `info`/`aad'` construction;
   - (b) a sealed message produced by RustCrypto opens with the core;
   - (c) the core's `pk` from a seed equals RustCrypto `XWing::sk_to_pk`;
   - (d) a full HTTP Q/R round trip where the client side is built with RustCrypto `setup_sender` and the §8 derivation.

   Together these prove the spec text matches the implementation.
4. Property tests (proptest): every parser, `open`/`decrypt` and `inspect` handles arbitrary input without panicking; any single-bit flip in a valid object gives an error; any change to aad or context → `decryption_failed`.
5. The HTTP window and replay rules work at their boundaries (|Δ| = window accepted, window+1 rejected). `MemoryReplayStore` handles TTL expiry and capacity (`replay_store_full`).
6. Public-key validation rejects an ML-KEM key with a coefficient ≥ q (constructed in the test).
7. `Debug` output of `SecretKey`, `DataKey` and the HTTP sealer/opener contains no key bytes (asserted).
8. The CLI integration test covers every command, the 0600 permission check and refusal to overwrite.
9. All gates in Contract 05 for Rust pass, including **100% line coverage** for both crates.
