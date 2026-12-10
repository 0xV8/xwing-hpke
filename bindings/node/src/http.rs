//! HTTP primitives: request sealing, request opening and the replay store.

use crate::error::{CoreResult, Result, coded, status_code, unsigned};
use crate::keyring::NativeKeyring;
use crate::keys::NativePublicKey;
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use xwing_hpke::http::{ReplayStore, ResponseOpener, ResponseSealer};
use xwing_hpke::{ErrorCode, http};

fn used() -> napi::Error<String> {
    coded(ErrorCode::InvalidArgument, "response already used")
}

/// Plain content type and body of an opened response.
#[napi(object)]
pub struct Content {
    /// Inner content type.
    pub content_type: String,
    /// Plaintext body.
    pub body: Buffer,
}

/// A sealed request and the means to open its response (usable once).
#[napi(js_name = "NativeClientRequest")]
pub struct NativeClientRequest {
    request: Vec<u8>,
    opener: Option<ResponseOpener>,
}

#[napi]
impl NativeClientRequest {
    /// Builds a `Q` object at client time `now`.
    #[napi(factory, catch_unwind)]
    pub fn seal(
        key: &NativePublicKey,
        method: String,
        target: String,
        content_type: String,
        body: Buffer,
        now: i64,
    ) -> Result<Self> {
        let (request, opener) = http::seal_request(
            &key.inner,
            &method,
            &target,
            &content_type,
            &body,
            unsigned(now)?,
        )
        .js()?;
        Ok(Self {
            request,
            opener: Some(opener),
        })
    }

    /// The `Q` object.
    #[napi(getter, catch_unwind)]
    pub fn request(&self) -> Buffer {
        Buffer::from(self.request.clone())
    }

    /// Opens the response for `status`. Single use.
    #[napi(catch_unwind)]
    pub fn open_response(&mut self, status: u32, body: Buffer) -> Result<Content> {
        let status = status_code(status)?;
        let opener = self.opener.take().ok_or_else(used)?;
        let (content_type, plain) = opener.open(status, &body).js()?;
        Ok(Content {
            content_type,
            body: Buffer::from(plain),
        })
    }
}

/// A decrypted request (steps 1 to 4) and the means to seal its response (usable once).
#[napi(js_name = "NativeOpenedRequest")]
pub struct NativeOpenedRequest {
    content_type: String,
    body: Vec<u8>,
    request_id: [u8; 16],
    timestamp: i64,
    sealer: Option<ResponseSealer>,
}

#[napi]
impl NativeOpenedRequest {
    /// Parses, checks the window, finds the key and decrypts. The replay check is separate.
    #[napi(factory, catch_unwind)]
    pub fn open(
        keyring: &NativeKeyring,
        method: String,
        target: String,
        request: Buffer,
        now: i64,
        window_secs: i64,
    ) -> Result<Self> {
        let opened = http::open_request(
            &keyring.inner,
            &method,
            &target,
            &request,
            unsigned(now)?,
            unsigned(window_secs)?,
        )
        .js()?;
        Ok(Self {
            content_type: opened.content_type,
            body: opened.body,
            request_id: opened.request_id,
            timestamp: i64::try_from(opened.timestamp).unwrap_or(i64::MAX),
            sealer: Some(opened.sealer),
        })
    }

    /// Inner content type.
    #[napi(getter, catch_unwind)]
    pub fn content_type(&self) -> String {
        self.content_type.clone()
    }

    /// Plaintext body.
    #[napi(getter, catch_unwind)]
    pub fn body(&self) -> Buffer {
        Buffer::from(self.body.clone())
    }

    /// The 16-byte request id.
    #[napi(getter, catch_unwind)]
    pub fn request_id(&self) -> Buffer {
        Buffer::from(self.request_id.to_vec())
    }

    /// Client timestamp, Unix seconds.
    #[napi(getter, catch_unwind)]
    pub fn timestamp(&self) -> i64 {
        self.timestamp
    }

    /// Builds `R` for the given status. Single use.
    #[napi(catch_unwind)]
    pub fn seal_response(
        &mut self,
        status: u32,
        content_type: String,
        body: Buffer,
    ) -> Result<Buffer> {
        let status = status_code(status)?;
        // The status is validated before the single-use sealer is taken, so a bad argument
        // does not use it up.
        let sealer = self.sealer.take().ok_or_else(used)?;
        sealer
            .seal(status, &content_type, &body)
            .map(Buffer::from)
            .js()
    }
}

/// Process-local replay store.
#[napi(js_name = "NativeMemoryReplayStore")]
pub struct NativeMemoryReplayStore {
    inner: http::MemoryReplayStore,
}

#[napi]
impl NativeMemoryReplayStore {
    /// A store holding at most `capacity` ids.
    #[napi(constructor, catch_unwind)]
    pub fn new(capacity: u32) -> Self {
        Self {
            inner: http::MemoryReplayStore::new(capacity as usize),
        }
    }

    /// Records `id`; false means it was already live.
    #[napi(catch_unwind)]
    pub fn check_and_store(&self, id: Buffer, ttl_seconds: i64, now: i64) -> Result<bool> {
        let id: [u8; 16] = id
            .as_ref()
            .try_into()
            .map_err(|_| coded(ErrorCode::InvalidArgument, "invalid argument"))?;
        self.inner
            .check_and_store(&id, unsigned(ttl_seconds)?, unsigned(now)?)
            .js()
    }
}
