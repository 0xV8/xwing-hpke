//! HTTP request/response protocol primitives (Contract 00 section 8).

mod replay;

pub use replay::{DEFAULT_CAPACITY, MemoryReplayStore, ReplayStore};

use crate::armor::{b64_decode, b64_encode};
use crate::crypto::{self, HpkeContext};
use crate::error::{ErrorCode, Result, coded, ensure};
use crate::keyring::Keyring;
use crate::keys::{KeyId, PublicKey};
use crate::wire::{self, ENC_LEN, HEADER_LEN, KID_LEN, Kind};
use core::fmt;
use zeroize::Zeroizing;

/// Media type of encrypted bodies.
pub const MEDIA_TYPE: &str = "application/vnd.xwing-hpke";
/// Header that carries `Q` for bodyless methods.
pub const REQUEST_HEADER: &str = "PQE-Request";
/// Body of every rejection response (never says why a request was rejected).
pub const REJECTION_BODY: &str = "invalid encrypted request";
/// Path under which a server publishes its public keys.
pub const WELL_KNOWN_PATH: &str = "/.well-known/xwing-hpke-keys";
/// Response headers a wrapping layer must drop: they describe the plaintext response.
pub const STRIPPED_RESPONSE_HEADERS: &[&str] = &[
    "etag",
    "content-md5",
    "last-modified",
    "content-encoding",
    "digest",
    "repr-digest",
    "content-digest",
    "content-length",
    "transfer-encoding",
    "content-range",
    "accept-ranges",
    "trailer",
];
/// Request headers removed from every decrypted request before the app sees it: method
/// overrides, content negotiation and range handling, and URL rewriting.
pub const STRIPPED_REQUEST_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "accept-encoding",
    "range",
    "if-range",
    "x-original-url",
    "x-rewrite-url",
    "if-none-match",
    "if-modified-since",
    "if-match",
    "if-unmodified-since",
    "pqe-request",
];

/// Whether `name` is an entry of [`STRIPPED_REQUEST_HEADERS`]: ASCII case-insensitive, with `_`
/// and `-` treated as equal (servers that map headers to CGI-style names conflate them).
pub fn is_stripped_request_header(name: &str) -> bool {
    STRIPPED_REQUEST_HEADERS.iter().any(|h| {
        h.len() == name.len()
            && h.bytes().zip(name.bytes()).all(|(a, b)| {
                let b = if b == b'_' {
                    b'-'
                } else {
                    b.to_ascii_lowercase()
                };
                a == b
            })
    })
}
/// Response headers that make a server send a file itself, bypassing the wrapped body.
pub const SENDFILE_HEADERS: &[&str] = &[
    "x-sendfile",
    "x-sendfile2",
    "x-sendfile-temporary",
    "x-accel-redirect",
    "x-lighttpd-send-file",
];
/// Default accepted clock skew in seconds.
pub const DEFAULT_WINDOW_SECS: u64 = 300;
/// Default request body limit.
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

const INFO_REQUEST: &[u8] = b"xwing-hpke/v1/http-request";
const EXPORT_LABEL: &[u8] = b"xwing-hpke/v1/http-response";
/// Bytes of `Q` before `enc`: header, kid, timestamp, request id.
const Q_PREFIX_LEN: usize = HEADER_LEN + KID_LEN + 8 + 16;

/// Whether `method` is sent without a body (GET, HEAD, DELETE, OPTIONS; case-insensitive).
pub fn is_bodyless(method: &str) -> bool {
    ["GET", "HEAD", "DELETE", "OPTIONS"]
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method))
}

/// Replay-store TTL for a window: `2 * window + 1` seconds, saturating.
pub fn replay_ttl_secs(window_secs: u64) -> u64 {
    window_secs.saturating_mul(2).saturating_add(1)
}

/// Whether a response with this method and status is wrapped: false for HEAD and for 1xx,
/// 204, 205 and 304, true otherwise.
pub fn wraps_response(method: &str, status: u16) -> bool {
    !method.eq_ignore_ascii_case("HEAD") && !matches!(status, 100..=199 | 204 | 205 | 304)
}

/// Whether `content_type` is [`MEDIA_TYPE`]: case-insensitive, ignoring parameters and
/// surrounding optional whitespace (space and tab only, RFC 9110).
pub fn is_media_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|m| m.trim_matches([' ', '\t']).eq_ignore_ascii_case(MEDIA_TYPE))
}

/// Whether a request is encrypted: a bodyless method with a non-empty `PQE-Request` value, or
/// any other method whose content type is [`MEDIA_TYPE`].
pub fn is_encrypted_request(
    method: &str,
    content_type: Option<&str>,
    pqe_request: Option<&str>,
) -> bool {
    if is_bodyless(method) {
        pqe_request.is_some_and(|v| !v.is_empty())
    } else {
        content_type.is_some_and(is_media_type)
    }
}

/// Whether `path` (the raw path part of a request target: before `?`, not percent-decoded)
/// is exempt from encryption. A trailing `/` on an entry is ignored: an entry covers itself and
/// its subtree (`/public` and `/public/` both match `/public`, `/public/` and `/public/x`,
/// never `/publicity`), and `/` matches every clean absolute path. Fails closed: never exempt
/// is a path that does not start with `/`, has a byte outside 0x21 to 0x7E, contains `\`,
/// `%25`, `%2f` or `%5c` (any case), or has a segment whose part before the first `;` is `.`
/// or `..` (also with `%2e`, any case), or contains `?` or `#` (callers pass the path only).
/// Empty, relative and `//`-containing entries match nothing; only the exact entry `/` is root.
pub fn is_exempt_path<P: AsRef<str>>(path: &str, exempt: &[P]) -> bool {
    if !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'\\' | b'?' | b'#'))
        || has_forbidden_escape(path)
        || path.split('/').any(is_dot_segment)
    {
        return false;
    }
    exempt
        .iter()
        .map(|p| p.as_ref())
        .filter(|p| p.starts_with('/') && !p.contains("//"))
        .map(|p| p.trim_end_matches('/'))
        .any(|base| path == base || path.strip_prefix(base).is_some_and(|r| r.starts_with('/')))
}

/// Whether `path` contains `%25`, `%2f` or `%5c` in any case.
fn has_forbidden_escape(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%25") || lower.contains("%2f") || lower.contains("%5c")
}

/// Whether a segment, judged on the part before its first `;`, is `.` or `..` once `%2e` is
/// decoded.
fn is_dot_segment(seg: &str) -> bool {
    let name = seg.split(';').next().unwrap_or("");
    matches!(
        name.to_ascii_lowercase().replace("%2e", ".").as_str(),
        "." | ".."
    )
}

/// The well-known public-keys JSON served at [`WELL_KNOWN_PATH`]:
/// `{"keys":[{"id":"<kid hex>","public_key":"pqe1pk:..."}],"primary":"<kid hex>"}`, keys in
/// keyring order, `"primary":null` when there is none. Only keys whose secret half is in
/// the ring are listed (a server never advertises a key it cannot decrypt for), and `primary`
/// is the first of them. Compact JSON with members sorted by name.
pub fn public_keys_document(ring: &Keyring) -> String {
    let own: Vec<PublicKey> = ring
        .public_keys()
        .into_iter()
        .filter(|k| ring.secret_key(&k.id()).is_some())
        .collect();
    let keys: Vec<String> = own
        .iter()
        .map(|k| {
            format!(
                "{{\"id\":\"{}\",\"public_key\":\"{}\"}}",
                k.id(),
                k.to_text()
            )
        })
        .collect();
    let primary = own
        .first()
        .map_or("null".to_string(), |k| format!("\"{}\"", k.id()));
    format!("{{\"keys\":[{}],\"primary\":{}}}", keys.join(","), primary)
}

/// Current Unix time in seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Base64url form of `Q` for the `PQE-Request` header.
pub fn encode_header(q: &[u8]) -> String {
    b64_encode(q).to_string()
}

/// Strict inverse of [`encode_header`].
pub fn decode_header(v: &str) -> Result<Vec<u8>> {
    Ok(b64_decode(v)?.to_vec())
}

/// Longest accepted content type.
const MAX_CONTENT_TYPE_LEN: usize = 255;

/// Whether `ct` is 0 to 255 bytes of visible ASCII (0x20 to 0x7E; no CR, LF or controls).
fn valid_content_type(ct: &str) -> bool {
    ct.len() <= MAX_CONTENT_TYPE_LEN && ct.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// `lp(content_type) || body`, the plaintext inside `Q` and `R`. An invalid content type is
/// the caller's mistake: `invalid_argument`.
fn payload(content_type: &str, body: &[u8]) -> Result<Vec<u8>> {
    ensure(valid_content_type(content_type), ErrorCode::InvalidArgument)?;
    let mut out = Vec::with_capacity(body.len() + content_type.len() + 4);
    wire::push_lp(&mut out, content_type.as_bytes())?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Inverse of [`payload`]; an authenticated plaintext that is malformed, or whose content type
/// is invalid, is `invalid_format`.
fn split_payload(plain: &[u8]) -> Result<(String, Vec<u8>)> {
    let (ct, body) = wire::read_lp(plain)?;
    let content_type = coded(String::from_utf8(ct.to_vec()), ErrorCode::InvalidFormat)?;
    ensure(valid_content_type(&content_type), ErrorCode::InvalidFormat)?;
    Ok((content_type, body.to_vec()))
}

/// `aad'` of a request: `header || kid || ts || request_id || lp(METHOD) || lp(target)`
/// (the first four fields are the `Q` prefix).
fn request_aad(prefix: &[u8], method: &str, target: &str) -> Result<Vec<u8>> {
    let mut aad = prefix.to_vec();
    wire::push_lp(&mut aad, method.to_ascii_uppercase().as_bytes())?;
    wire::push_lp(&mut aad, target.as_bytes())?;
    Ok(aad)
}

/// Shared state of both response ends: the HPKE exporter secret and the request `enc`.
struct ResponseKeys {
    secret: Zeroizing<Vec<u8>>,
    enc: [u8; ENC_LEN],
}

impl ResponseKeys {
    fn new(ctx: &HpkeContext, enc: &[u8; ENC_LEN]) -> Result<Self> {
        Ok(ResponseKeys {
            secret: crypto::export(ctx, EXPORT_LABEL, 32)?,
            enc: *enc,
        })
    }

    fn seal(&self, status: u16, content_type: &str, body: &[u8]) -> Result<Vec<u8>> {
        let plain = Zeroizing::new(payload(content_type, body)?);
        let response_nonce = crypto::random::<32>()?;
        let (key, nonce) = crypto::response_key_nonce(&self.secret, &self.enc, &response_nonce)?;
        let head = [wire::header(Kind::R).as_slice(), response_nonce.as_slice()].concat();
        let aad = [head.as_slice(), &status.to_be_bytes()].concat();
        let ct = crypto::cp_seal(&key, &nonce, &aad, &plain)?;
        Ok([head, ct].concat())
    }

    fn open(&self, status: u16, r: &[u8]) -> Result<(String, Vec<u8>)> {
        let body = wire::parse(Kind::R, r)?;
        let (response_nonce, ct) = wire::chunk::<32>(body)?;
        let (key, nonce) = crypto::response_key_nonce(&self.secret, &self.enc, response_nonce)?;
        let aad = [&r[..HEADER_LEN + 32], &status.to_be_bytes()].concat();
        split_payload(&Zeroizing::new(crypto::cp_open(&key, &nonce, &aad, ct)?))
    }
}

/// Client side: decrypts the response to one request. Holds a secret; zeroized on drop.
pub struct ResponseOpener(ResponseKeys);

impl fmt::Debug for ResponseOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseOpener(..)")
    }
}

impl ResponseOpener {
    /// Opens `R` for the given HTTP status; returns `(content_type, body)`.
    pub fn open(self, status: u16, r: &[u8]) -> Result<(String, Vec<u8>)> {
        self.0.open(status, r)
    }
}

/// Server side: encrypts the response to one opened request. Holds a secret; zeroized on drop.
pub struct ResponseSealer(ResponseKeys);

impl fmt::Debug for ResponseSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseSealer(..)")
    }
}

impl ResponseSealer {
    /// Builds `R` for the given HTTP status.
    pub fn seal(self, status: u16, content_type: &str, body: &[u8]) -> Result<Vec<u8>> {
        self.0.seal(status, content_type, body)
    }
}

/// Builds a `Q` object at client time `now` and the opener for its response.
pub fn seal_request(
    pk: &PublicKey,
    method: &str,
    target: &str,
    content_type: &str,
    body: &[u8],
    now: u64,
) -> Result<(Vec<u8>, ResponseOpener)> {
    let plain = Zeroizing::new(payload(content_type, body)?);
    let request_id = crypto::random::<16>()?;
    let prefix = [
        wire::header(Kind::Q).as_slice(),
        pk.id().as_bytes(),
        &now.to_be_bytes(),
        request_id.as_slice(),
    ]
    .concat();
    let (enc, mut ctx) = crypto::setup_sender(pk.raw(), INFO_REQUEST)?;
    let aad = request_aad(&prefix, method, target)?;
    let ct = crypto::seal_in_context(&mut ctx, &aad, &plain)?;
    let opener = ResponseOpener(ResponseKeys::new(&ctx, &enc)?);
    Ok(([prefix.as_slice(), &enc, &ct].concat(), opener))
}

/// A decrypted request.
pub struct OpenedRequest {
    /// Content type of the plaintext body.
    pub content_type: String,
    /// Plaintext body.
    pub body: Vec<u8>,
    /// Request id chosen by the client.
    pub request_id: [u8; 16],
    /// Client timestamp (Unix seconds).
    pub timestamp: u64,
    /// Encrypts the response.
    pub sealer: ResponseSealer,
}

impl fmt::Debug for OpenedRequest {
    /// Never prints the body, only its length.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id: String = self.request_id.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("OpenedRequest")
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .field("request_id", &id)
            .field("timestamp", &self.timestamp)
            .field("sealer", &self.sealer)
            .finish()
    }
}

/// Steps 1 to 4 of the server checks: parse, window, key lookup, decrypt.
pub fn open_request(
    ring: &Keyring,
    method: &str,
    target: &str,
    q: &[u8],
    now: u64,
    window_secs: u64,
) -> Result<OpenedRequest> {
    let body = wire::parse(Kind::Q, q)?;
    let (kid, rest) = wire::chunk::<KID_LEN>(body)?;
    let (ts, rest) = wire::chunk::<8>(rest)?;
    let (request_id, rest) = wire::chunk::<16>(rest)?;
    let (enc, ct) = wire::chunk::<ENC_LEN>(rest)?;
    let ts = u64::from_be_bytes(*ts);
    ensure(now.abs_diff(ts) <= window_secs, ErrorCode::RequestExpired)?;
    let sk = coded(
        ring.secret_key(&KeyId::from_bytes(*kid)).ok_or(()),
        ErrorCode::UnknownKey,
    )?;
    let mut ctx = crypto::setup_receiver(sk.seed(), enc, INFO_REQUEST)?;
    let aad = request_aad(&q[..Q_PREFIX_LEN], method, target)?;
    let plain = Zeroizing::new(coded(ctx.open(&aad, ct), ErrorCode::DecryptionFailed)?);
    let (content_type, body) = split_payload(&plain)?;
    Ok(OpenedRequest {
        content_type,
        body,
        request_id: *request_id,
        timestamp: ts,
        sealer: ResponseSealer(ResponseKeys::new(&ctx, enc)?),
    })
}

/// Steps 1 to 5: [`open_request`] followed by the replay check (after authentication, so
/// unauthenticated garbage cannot fill the store). The store gets `ttl = 2 * window + 1`.
pub fn open_request_checked(
    ring: &Keyring,
    store: &dyn ReplayStore,
    method: &str,
    target: &str,
    q: &[u8],
    now: u64,
    window_secs: u64,
) -> Result<OpenedRequest> {
    let opened = open_request(ring, method, target, q, now, window_secs)?;
    let fresh = store.check_and_store(&opened.request_id, replay_ttl_secs(window_secs), now)?;
    ensure(fresh, ErrorCode::ReplayDetected)?;
    Ok(opened)
}
