//! HTTP client and server primitives (Contract 00 section 8) and the replay stores.

use crate::convert::{to_py, utf8};
use crate::keyring::PyKeyring;
use crate::keys::PyPublicKey;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyString};
use std::sync::{Arc, Mutex, PoisonError};
use xwing_hpke::http::{self, MemoryReplayStore, ReplayStore, ResponseOpener, ResponseSealer};
use xwing_hpke::{Error, ErrorCode};

/// Takes the single-use value out of its slot. The lock is released before any error is
/// built, because building an error runs Python code.
fn take<T>(slot: &Mutex<Option<T>>) -> PyResult<T> {
    let taken = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    taken.ok_or_else(|| to_py(Error::new(ErrorCode::InvalidArgument)))
}

/// In-memory replay store (process local, thread safe).
#[pyclass(module = "xwing_hpke", name = "MemoryReplayStore", frozen)]
pub struct PyMemoryReplayStore {
    inner: Arc<MemoryReplayStore>,
}

#[pymethods]
impl PyMemoryReplayStore {
    #[new]
    #[pyo3(signature = (capacity=http::DEFAULT_CAPACITY))]
    fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(MemoryReplayStore::new(capacity)),
        }
    }

    /// True if `request_id` (16 bytes) is new, False for a replay.
    fn check_and_store(
        &self,
        py: Python<'_>,
        request_id: PyBackedBytes,
        ttl_seconds: u64,
        now: u64,
    ) -> PyResult<bool> {
        let id = <[u8; 16]>::try_from(&*request_id)
            .map_err(|_| to_py(Error::new(ErrorCode::InvalidArgument)))?;
        py.detach(|| self.inner.check_and_store(&id, ttl_seconds, now))
            .map_err(to_py)
    }
}

/// Opaque handle that decrypts the response to one request (single use).
#[pyclass(module = "xwing_hpke._native", name = "ResponseOpenerHandle", frozen)]
pub struct PyResponseOpener {
    inner: Mutex<Option<ResponseOpener>>,
}

/// Returns `(content_type, body)`; the handle can be used once.
#[pyfunction]
pub fn response_open<'py>(
    py: Python<'py>,
    opener: &PyResponseOpener,
    status: u16,
    body: PyBackedBytes,
) -> PyResult<(String, Bound<'py, PyBytes>)> {
    let opener = take(&opener.inner)?;
    let (content_type, plain) = py.detach(|| opener.open(status, &body)).map_err(to_py)?;
    Ok((content_type, PyBytes::new(py, &plain)))
}

/// Builds a request object. Returns `(q_bytes, ResponseOpenerHandle)`.
#[pyfunction]
pub fn seal_request<'py>(
    py: Python<'py>,
    public_key: &PyPublicKey,
    method: &Bound<'py, PyString>,
    target: &Bound<'py, PyString>,
    content_type: &Bound<'py, PyString>,
    body: PyBackedBytes,
    now: u64,
) -> PyResult<(Bound<'py, PyBytes>, PyResponseOpener)> {
    let (method, target, content_type) = (utf8(method)?, utf8(target)?, utf8(content_type)?);
    let (q, opener) = py
        .detach(|| http::seal_request(&public_key.inner, method, target, content_type, &body, now))
        .map_err(to_py)?;
    Ok((
        PyBytes::new(py, &q),
        PyResponseOpener {
            inner: Mutex::new(Some(opener)),
        },
    ))
}

/// Opaque handle that encrypts the response to one opened request (single use).
#[pyclass(module = "xwing_hpke._native", name = "ResponseSealerHandle", frozen)]
pub struct PyResponseSealer {
    inner: Mutex<Option<ResponseSealer>>,
}

/// Encrypts the response to the request; the handle can be used once.
#[pyfunction]
pub fn response_seal<'py>(
    py: Python<'py>,
    sealer: &PyResponseSealer,
    status: u16,
    content_type: &Bound<'py, PyString>,
    body: PyBackedBytes,
) -> PyResult<Bound<'py, PyBytes>> {
    let content_type = utf8(content_type)?;
    let sealer = take(&sealer.inner)?;
    let out = py
        .detach(|| sealer.seal(status, content_type, &body))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

/// `(content_type, body, request_id, timestamp, sealer)` of an opened request.
type OpenedRequest<'py> = (
    String,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    u64,
    PyResponseSealer,
);

/// Server steps 1 to 5 (Contract 00 section 8). `store` is a `MemoryReplayStore` or any object
/// with `check_and_store(request_id, ttl_seconds, now) -> bool`. Returns
/// `(content_type, body, request_id, timestamp, ResponseSealerHandle)`.
///
/// Steps 1 to 4 run in the core with the keyring read lock held and the GIL released; the lock
/// is gone before the replay check (step 5), so a Python store never runs under a Rust lock. A
/// store exception propagates unchanged.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub fn open_request<'py>(
    py: Python<'py>,
    keyring: &PyKeyring,
    method: &Bound<'py, PyString>,
    target: &Bound<'py, PyString>,
    request: PyBackedBytes,
    now: u64,
    window: u64,
    store: &Bound<'py, PyAny>,
) -> PyResult<OpenedRequest<'py>> {
    let (method, target) = (utf8(method)?, utf8(target)?);
    let opened = keyring
        .with_read(py, |ring| {
            http::open_request(ring, method, target, &request, now, window)
        })
        .map_err(to_py)?;
    let ttl = http::replay_ttl_secs(window);
    let fresh = if let Ok(memory) = store.cast::<PyMemoryReplayStore>() {
        let memory = Arc::clone(&memory.get().inner);
        py.detach(|| memory.check_and_store(&opened.request_id, ttl, now))
            .map_err(to_py)?
    } else {
        let id = PyBytes::new(py, &opened.request_id);
        store
            .call_method1("check_and_store", (id, ttl, now))?
            .extract::<bool>()?
    };
    if !fresh {
        return Err(to_py(Error::new(ErrorCode::ReplayDetected)));
    }
    Ok((
        opened.content_type,
        PyBytes::new(py, &opened.body),
        PyBytes::new(py, &opened.request_id),
        opened.timestamp,
        PyResponseSealer {
            inner: Mutex::new(Some(opened.sealer)),
        },
    ))
}

#[pyfunction]
pub fn is_bodyless(method: &Bound<'_, PyString>) -> PyResult<bool> {
    Ok(http::is_bodyless(utf8(method)?))
}

#[pyfunction]
pub fn now_unix() -> u64 {
    http::now_unix()
}

#[pyfunction]
pub fn encode_header(q: PyBackedBytes) -> String {
    http::encode_header(&q)
}

#[pyfunction]
pub fn decode_header<'py>(
    py: Python<'py>,
    value: &Bound<'py, PyString>,
) -> PyResult<Bound<'py, PyBytes>> {
    let q = http::decode_header(utf8(value)?).map_err(to_py)?;
    Ok(PyBytes::new(py, &q))
}

/// Whether a request header name is one of the core's stripped request headers (A13).
#[pyfunction]
pub fn is_stripped_request_header(name: &Bound<'_, PyString>) -> PyResult<bool> {
    Ok(http::is_stripped_request_header(utf8(name)?))
}

/// Whether `path` (the raw path part of a request target) is exempt from encryption (A9).
#[pyfunction]
pub fn is_exempt_path(
    path: &Bound<'_, PyString>,
    exempt: Vec<Bound<'_, PyString>>,
) -> PyResult<bool> {
    let exempt = exempt
        .iter()
        .map(|entry| utf8(entry).map(str::to_owned))
        .collect::<PyResult<Vec<_>>>()?;
    Ok(http::is_exempt_path(utf8(path)?, &exempt))
}

/// Whether a response to this method and status is wrapped (A11).
#[pyfunction]
pub fn wraps_response(method: &Bound<'_, PyString>, status: u16) -> PyResult<bool> {
    Ok(http::wraps_response(utf8(method)?, status))
}

/// Whether a Content-Type value is the xwing-hpke media type (A12).
#[pyfunction]
pub fn is_media_type(content_type: &Bound<'_, PyString>) -> PyResult<bool> {
    Ok(http::is_media_type(utf8(content_type)?))
}

/// Whether a request is encrypted, judged on its method, Content-Type and `PQE-Request` (A12).
#[pyfunction]
#[pyo3(signature = (method, content_type=None, pqe_request=None))]
pub fn is_encrypted_request(
    method: &Bound<'_, PyString>,
    content_type: Option<&Bound<'_, PyString>>,
    pqe_request: Option<&Bound<'_, PyString>>,
) -> PyResult<bool> {
    let content_type = content_type.map(utf8).transpose()?;
    let pqe_request = pqe_request.map(utf8).transpose()?;
    Ok(http::is_encrypted_request(
        utf8(method)?,
        content_type,
        pqe_request,
    ))
}

/// The well-known public-keys JSON for a keyring (A8).
#[pyfunction]
pub fn public_keys_document(py: Python<'_>, keyring: &PyKeyring) -> String {
    keyring.with_read(py, http::public_keys_document)
}

/// The HTTP status for an error code raised while opening a request (A4). An unknown code is a
/// server fault (500).
#[pyfunction]
pub fn error_http_status(code: &str) -> u16 {
    ErrorCode::from_code(code).map_or(500, ErrorCode::http_status)
}
