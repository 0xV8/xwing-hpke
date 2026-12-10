//! Stateless helpers, exposed as static methods of one class.

use crate::error::{CoreResult, Result, coded, status_code, unsigned};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use xwing_hpke::{ErrorCode, http};

/// Non-secret description of an object.
#[napi(object)]
pub struct Inspection {
    /// Kind letter.
    pub kind: String,
    /// Format version.
    pub version: u32,
    /// Suite byte.
    pub suite: u32,
    /// Key id, hex, for kinds that carry one.
    pub key_id: Option<String>,
    /// Decoded length in bytes.
    pub len: u32,
}

/// The core's HTTP constants and error codes, the single source for every binding.
#[napi(object)]
pub struct Constants {
    /// Media type of encrypted bodies.
    pub media_type: String,
    /// Header that carries `Q` for bodyless methods.
    pub request_header: String,
    /// Body of every rejection response.
    pub rejection_body: String,
    /// Path under which a server publishes its public keys.
    pub well_known_path: String,
    /// Response headers removed from every response to an encrypted request.
    pub stripped_response_headers: Vec<String>,
    /// Request headers removed from every decrypted request.
    pub stripped_request_headers: Vec<String>,
    /// Response headers that make a server send a file itself.
    pub sendfile_headers: Vec<String>,
    /// Default accepted clock skew in seconds.
    pub default_window_secs: u32,
    /// Default request body limit in bytes.
    pub default_max_body_bytes: u32,
    /// Every stable error code string.
    pub error_codes: Vec<String>,
}

fn owned(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// Namespace for the stateless functions.
#[napi(js_name = "NativeUtil")]
pub struct NativeUtil {}

#[napi]
impl NativeUtil {
    /// The core's constants.
    #[napi(catch_unwind)]
    pub fn constants() -> Constants {
        Constants {
            media_type: http::MEDIA_TYPE.to_owned(),
            request_header: http::REQUEST_HEADER.to_owned(),
            rejection_body: http::REJECTION_BODY.to_owned(),
            well_known_path: http::WELL_KNOWN_PATH.to_owned(),
            stripped_response_headers: owned(http::STRIPPED_RESPONSE_HEADERS),
            stripped_request_headers: owned(http::STRIPPED_REQUEST_HEADERS),
            sendfile_headers: owned(http::SENDFILE_HEADERS),
            default_window_secs: u32::try_from(http::DEFAULT_WINDOW_SECS).unwrap_or(u32::MAX),
            default_max_body_bytes: u32::try_from(http::DEFAULT_MAX_BODY_BYTES).unwrap_or(u32::MAX),
            error_codes: ErrorCode::ALL
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect(),
        }
    }

    /// Whether a raw request path is exempt from encryption (core `is_exempt_path`).
    #[napi(catch_unwind)]
    pub fn is_exempt_path(path: String, exempt: Vec<String>) -> bool {
        http::is_exempt_path(&path, &exempt)
    }

    /// Whether a response with this method and status is wrapped.
    #[napi(catch_unwind)]
    pub fn wraps_response(method: String, status: u32) -> Result<bool> {
        Ok(http::wraps_response(&method, status_code(status)?))
    }

    /// Whether a Content-Type value is the xwing-hpke media type.
    #[napi(catch_unwind)]
    pub fn is_media_type(content_type: String) -> bool {
        http::is_media_type(&content_type)
    }

    /// Whether a request is encrypted, from its method, Content-Type and `PQE-Request` values.
    #[napi(catch_unwind)]
    pub fn is_encrypted_request(
        method: String,
        content_type: Option<String>,
        pqe_request: Option<String>,
    ) -> bool {
        http::is_encrypted_request(&method, content_type.as_deref(), pqe_request.as_deref())
    }

    /// Replay-store TTL for a window.
    #[napi(catch_unwind)]
    pub fn replay_ttl_secs(window_secs: i64) -> Result<i64> {
        Ok(i64::try_from(http::replay_ttl_secs(unsigned(window_secs)?)).unwrap_or(i64::MAX))
    }

    /// The HTTP status for a failure while opening a request, from the error code string.
    #[napi(catch_unwind)]
    pub fn http_status(code: String) -> Result<u32> {
        ErrorCode::from_code(&code)
            .map(|c| u32::from(c.http_status()))
            .ok_or_else(|| coded(ErrorCode::InvalidArgument, "invalid argument"))
    }

    /// Whether `name` is a request header the middleware strips (A13): case-insensitive, `_` equals `-`.
    #[napi(catch_unwind)]
    pub fn is_stripped_request_header(name: String) -> bool {
        http::is_stripped_request_header(&name)
    }

    /// Whether `method` is sent without a body.
    #[napi(catch_unwind)]
    pub fn is_bodyless(method: String) -> bool {
        http::is_bodyless(&method)
    }

    /// Current Unix time in seconds.
    #[napi(catch_unwind)]
    pub fn now_unix() -> i64 {
        i64::try_from(http::now_unix()).unwrap_or(i64::MAX)
    }

    /// Base64url form of `Q` for the `PQE-Request` header.
    #[napi(catch_unwind)]
    pub fn encode_header(q: Buffer) -> String {
        http::encode_header(&q)
    }

    /// Strict inverse of `encodeHeader`.
    #[napi(catch_unwind)]
    pub fn decode_header(value: String) -> Result<Buffer> {
        http::decode_header(&value).map(Buffer::from).js()
    }

    /// Describes raw bytes or a text armor.
    #[napi(catch_unwind)]
    pub fn inspect(input: Buffer) -> Result<Inspection> {
        let d = xwing_hpke::inspect(&input).js()?;
        Ok(Inspection {
            kind: d.kind.to_string(),
            version: u32::from(d.version),
            suite: u32::from(d.suite),
            key_id: d.key_id.map(|k| k.to_string()),
            len: u32::try_from(d.len).unwrap_or(u32::MAX),
        })
    }

    /// `lp(p1) || lp(p2) || ...`
    #[napi(catch_unwind)]
    pub fn encode_aad(parts: Vec<Buffer>) -> Result<Buffer> {
        let slices: Vec<&[u8]> = parts.iter().map(|p| p.as_ref()).collect();
        xwing_hpke::encode_aad(&slices).map(Buffer::from).js()
    }
}
