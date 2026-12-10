# Contract 00 — Wire format v1 (normative)

Every implementation in this repository produces and accepts exactly these bytes. All cryptography is performed once, in the Rust core (`crates/xwing-hpke`); bindings never re-implement any of it. MUST, MUST NOT and SHOULD are used as in RFC 2119.

## 1. Primitives

| Name | Definition |
|---|---|
| `XWING` | X-Wing hybrid KEM (X25519 + ML-KEM-768), draft-connolly-cfrg-xwing-kem-06, HPKE KEM id `0x647a`. Secret key = 32-byte seed. Public key = 1216 B. Encapsulated key = 1120 B. |
| `HPKE` | RFC 9180, **Base mode** only, KEM = `XWING`, KDF = HKDF-SHA256 (`0x0001`), AEAD = ChaCha20-Poly1305 (`0x0003`). |
| `XCP` | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha), 32-byte key, 24-byte nonce, 16-byte tag. |
| `CP` | ChaCha20-Poly1305 (RFC 8439), 32-byte key, 12-byte nonce, 16-byte tag. |
| `SHA256`, `HKDF-Extract`, `HKDF-Expand` | FIPS 180-4 / RFC 5869 with SHA-256. |
| `lp(x)` | `u32_be(len(x)) ‖ x`. `len(x)` MUST be < 2^32, else `invalid_argument`. |
| `b64(x)` | base64url, **no padding**, strict: reject `=`, whitespace, non-alphabet characters and non-canonical trailing bits. |
| `RNG` | OS CSPRNG (`getrandom`) for seeds, data keys, nonces, request ids and response nonces. Ephemeral HPKE randomness comes from hpke-rs's HMAC-DRBG (SP 800-90A), which is seeded from the OS RNG. Construct it with `Hpke::try_new`; never use the panicking constructor. Any RNG or DRBG failure → error `rng_failure`, on every code path including open. Never fall back to another source. |

Implementation (binding, see Contract 01): `HPKE`/`XWING` from `hpke-rs` + `hpke-rs-libcrux` (formally verified libcrux backend); `XCP`, `CP` from RustCrypto `chacha20poly1305`; HKDF/SHA-256 from RustCrypto `hkdf`/`sha2`. RustCrypto `hpke` is a **dev-only** differential oracle.

## 2. Common header (6 bytes, every object)

```
offset 0..3  MAGIC    = 0x50 0x51 0x45  ("PQE")
offset 3     KIND     = one byte, table below
offset 4     VERSION  = 0x01
offset 5     SUITE    = one byte, table below
```

| KIND | Byte | Object | SUITE allowed |
|---|---|---|---|
| `S` | 0x53 | Secret key | 0x01 |
| `P` | 0x50 | Public key | 0x01 |
| `K` | 0x4B | Data key (plain; only ever exists in memory or inside `W`) | 0x02 |
| `W` | 0x57 | Wrapped data key | 0x01 |
| `M` | 0x4D | Sealed message (public-key encryption) | 0x01 |
| `F` | 0x46 | Field message (data-key encryption) | 0x02 |
| `Q` | 0x51 | HTTP request | 0x01 |
| `R` | 0x52 | HTTP response | 0x01 |

| SUITE | Meaning |
|---|---|
| 0x01 | `HPKE(XWING, HKDF-SHA256, ChaCha20-Poly1305)` |
| 0x02 | `XCP` with a 32-byte data key |

Reserved for future use, never emitted in v1: 0x03 (ML-KEM-1024 hybrid), 0x10–0x1F (Classic McEliece hybrids).

Parsing order (normative): (1) length ≥ 6 and MAGIC matches, else `invalid_format`; (2) KIND is the one the caller expects, else `invalid_format`; (3) VERSION = 0x01, else `unsupported_version`; (4) SUITE allowed for KIND, else `unsupported_suite`; (5) exact or minimum length for KIND, else `invalid_format`.

Length rule for step (5), all in bytes:

| Rule | Kinds |
|---|---|
| Exact length | `S` 38 · `P` 1222 · `K` 38 · `W` 1196 |
| Minimum length | `M` 1158 · `F` 62 · `Q` 1186 (the AEAD payload is at least `lp("")` + tag) · `R` 58 |

## 3. Identifiers

- Public-key id: `kid = SHA256("xwing-hpke/v1/key-id" ‖ SUITE ‖ pk)[0..16]`.
- Data-key id: `kid = SHA256("xwing-hpke/v1/data-key-id" ‖ key)[0..16]`.
- Text form of a kid: 32 lowercase hex characters. Parsing accepts lowercase only.

## 4. Keys

| KIND | Layout | Total |
|---|---|---|
| `S` | `header ‖ seed[32]` | 38 B |
| `P` | `header ‖ pk[1216]` | 1222 B |
| `K` | `header ‖ key[32]` | 38 B |

- `pk` is derived from `seed` with X-Wing deterministic key generation (`libcrux_kem::key_gen_derand(XWingKemDraft06, seed)`).
- Loading a `P` MUST validate the ML-KEM-768 part of `pk` with the FIPS 203 §7.2 encapsulation-key modulus check; failure → `invalid_key`.
- New seeds and data keys come from `RNG`.
- X25519 low-order points in `pk` are **not** rejected at load. The hybrid guarantee then rests on ML-KEM-768, and only a sender who chose a malicious recipient key is affected.
- If the HPKE backend refuses a `pk` that passed validation, the error is `invalid_key`. `rng_failure` is reserved for OS RNG failure.

## 5. Wrapped data key `W`

```
W = header(KIND=W, SUITE=0x01) ‖ kid_pk[16] ‖ enc[1120] ‖ ct
(enc, ct) = HPKE.SealBase(pk, info = "xwing-hpke/v1/wrap-data-key",
                          aad = header ‖ kid_pk, pt = K-bytes(38))
```

Unwrap: parse, find the secret key by `kid_pk` (missing → `unknown_key`), `OpenBase` (failure → `decryption_failed`), parse the inner `K` (failure → `invalid_format`).

## 6. Sealed message `M`

```
M = header(KIND=M, SUITE=0x01) ‖ kid_pk[16] ‖ enc[1120] ‖ ct
info = "xwing-hpke/v1/seal" ‖ lp(context)
aad' = header ‖ kid_pk ‖ lp(aad)
(enc, ct) = HPKE.SealBase(pk, info, aad', plaintext)
```

Minimum length 6+16+1120+16 = 1158 B.

Size limit: `len(plaintext)` and `len(aad')` must be ≤ 2³²−1 bytes, which is the AEAD backend's limit. Larger inputs → `invalid_argument`, never `invalid_key`. The same limit applies to `Q`/`R` bodies and to `F`.

## 7. Field message `F`

```
F = header(KIND=F, SUITE=0x02) ‖ kid_dk[16] ‖ nonce[24] ‖ ct
nonce = RNG(24)
ct = XCP.Seal(key, nonce, aad = header ‖ kid_dk ‖ lp(context) ‖ lp(aad), plaintext)
```

Minimum length 6+16+24+16 = 62 B.

## 8. HTTP request `Q` and response `R`

```
Q = header(KIND=Q, SUITE=0x01) ‖ kid_pk[16] ‖ ts[8] ‖ request_id[16] ‖ enc[1120] ‖ ct
ts          = u64_be(unix seconds at the client)
request_id  = RNG(16)
(enc, ctx)  = HPKE.SetupBaseS(pk, info = "xwing-hpke/v1/http-request")
aad'        = header ‖ kid_pk ‖ ts ‖ request_id ‖ lp(METHOD) ‖ lp(target)
ct          = ctx.Seal(aad', lp(content_type) ‖ body)          # sequence number 0
```

- `METHOD` is uppercase ASCII. `target` is the request target as the client sends it: path plus `?query` if present. If the server is configured with `bind_target = false`, both sides use `target = ""`.
- Server checks, in this order:
  1. parse (§2);
  2. `|now − ts| ≤ window` (default 300 s), else `request_expired`;
  3. find the secret key by kid, else `unknown_key`;
  4. `SetupBaseR` + `Open`, else `decryption_failed`;
  5. replay store `check_and_store(request_id, ttl = 2·window + 1, now)` returns false → `replay_detected`.

  - Store semantics (normative for every store, including Redis `SET NX EX ttl`): an id stored at time `t` is live while `now < t + ttl`. A request is valid at server times `[ts − w, ts + w]`, so `2w + 1` covers the worst case even when `window = 0`.
  - The replay check comes after authentication, so random bytes cannot fill the store. Anyone holding the public key can still create valid requests, so deployments need rate limiting in front of the server (see the threat model).
  - `content_type` must be 0–255 bytes of visible ASCII (0x20–0x7E; no CR, LF or other control characters). Sealing anything else → `invalid_argument`. When a request or response that authenticated has a malformed inner `lp(content_type)` or an invalid content type, the error is `invalid_format`. Bindings copy this value into real HTTP headers, so this rule prevents header injection.

```
R = header(KIND=R, SUITE=0x01) ‖ response_nonce[32] ‖ ct
secret         = ctx.Export("xwing-hpke/v1/http-response", 32)
response_nonce = RNG(32)
prk            = HKDF-Extract(salt = enc ‖ response_nonce, ikm = secret)
key            = HKDF-Expand(prk, "xwing-hpke/v1 response key", 32)
nonce          = HKDF-Expand(prk, "xwing-hpke/v1 response nonce", 12)
ct             = CP.Seal(key, nonce, aad = header ‖ response_nonce ‖ u16_be(status), lp(content_type) ‖ body)
```

The response design follows RFC 9458 (Oblivious HTTP) §4.4.

Transport rules:

- Encrypted bodies use media type `application/vnd.xwing-hpke`.
- Bodyless methods (GET, HEAD, DELETE, OPTIONS) send `Q` (body = empty, content_type = "") in the header `PQE-Request: b64(Q)`.
- A response is encrypted if and only if its request was encrypted.
- Which responses are wrapped is decided only by `http::wraps_response` (Contract 01 A11). HEAD, 1xx, 204, 205 and 304 are not wrapped. A `101 Switching Protocols` answer to an encrypted request is refused: the binding returns 500 and never upgrades.
- Server error replies:
  - 400 with plain-text body `invalid encrypted request` for every failure in steps 1–5 above. The specific reason is logged on the server, never sent to the client.
  - 503 when the replay store is full.
  - 413 when the body is larger than `max_body_bytes` (default 16 MiB).
  - 500 when `open_request` or `seal_response` fails with `rng_failure` (a server fault, not a client error).

## 9. Text armor

| Object | Text form |
|---|---|
| `S` | `pqe1sk:` ‖ b64(bytes) |
| `P` | `pqe1pk:` ‖ b64(bytes) |
| `W` | `pqe1wk:` ‖ b64(bytes) |
| `M` | `pqe1m:` ‖ b64(bytes) |
| `F` | `pqe1f:` ‖ b64(bytes) |

- The prefix MUST match the decoded KIND, else `invalid_format`.
- Secret-bearing encodings use a constant-time base64 implementation (`base64ct`).
- `K`, `Q` and `R` have no text armor.

## 10. Structured AAD

`encode_aad(parts) = lp(p₁) ‖ lp(p₂) ‖ … ‖ lp(pₙ)`.

- Bindings accept bytes (used raw), a string (UTF-8, used raw), or a sequence of parts (bytes / UTF-8 string / integer, where an integer becomes its decimal ASCII). A sequence is encoded with `encode_aad`.
- Database adapters always use parts `[table, column, …extra]`.

## 11. Keyring semantics

- Text loading: tokens separated by commas or whitespace. Accepted: `pqe1sk:` (decrypt + encrypt), `pqe1pk:` (encrypt only), `pqe1wk:` (unwrapped with a secret key already loaded; tokens are processed after all keys).
- A duplicate kid → `invalid_argument`.
- Primary keys: the first `pqe1sk:`/`pqe1pk:` token is the primary public key; the first data key is the primary data key. Rotation = put the new key first and keep the old ones after it.
- `encrypt` produces `F` with the primary data key if one exists, otherwise `M` to the primary public key. `decrypt` dispatches on KIND (`M` → secret key by kid, `F` → data key by kid). Keys missing from the ring → `unknown_key`.

## 12. Errors (stable codes, identical in every language)

| Code | Meaning |
|---|---|
| `invalid_format` | Malformed bytes or text. |
| `unsupported_version` | VERSION ≠ 0x01. |
| `unsupported_suite` | SUITE not allowed for KIND. |
| `invalid_key` | Key bytes fail validation (§4). |
| `unknown_key` | kid not in the keyring, only the public half is held, or the object's kid differs from the single key supplied (`SecretKey.open`, `DataKey.decrypt`/`unwrap`). |
| `decryption_failed` | Any authentication or decryption failure. Deliberately undifferentiated: wrong key, AAD, context or tampering all look the same. |
| `request_expired` | HTTP timestamp outside the window. |
| `replay_detected` | HTTP request id already seen. |
| `replay_store_full` | In-memory replay store at capacity after purging expired entries. |
| `invalid_argument` | Bad caller input (duplicate kid, oversized part, `encrypt`/`seal` on a keyring with no usable key, malformed kid hex, …). |
| `rng_failure` | OS RNG unavailable. |
