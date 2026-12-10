//! Python binding glue for xwing-hpke: moves bytes between Python and the Rust core. All
//! cryptography and byte formats live in the core crate; the Python API is built on top of
//! these functions in `python/xwing_hpke`.

mod convert;
mod http;
mod keyring;
mod keys;

use pyo3::prelude::*;
use xwing_hpke::http::{self as core, SENDFILE_HEADERS as SENDFILE};
use xwing_hpke::http::{
    STRIPPED_REQUEST_HEADERS as REQUEST, STRIPPED_RESPONSE_HEADERS as RESPONSE,
};

const WINDOW: u64 = xwing_hpke::http::DEFAULT_WINDOW_SECS;
const MAX_BODY: usize = xwing_hpke::http::DEFAULT_MAX_BODY_BYTES;

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("MEDIA_TYPE", xwing_hpke::http::MEDIA_TYPE)?;
    m.add("REQUEST_HEADER", xwing_hpke::http::REQUEST_HEADER)?;
    m.add("REJECTION_BODY", core::REJECTION_BODY)?;
    m.add("WELL_KNOWN_PATH", core::WELL_KNOWN_PATH)?;
    m.add("STRIPPED_RESPONSE_HEADERS", RESPONSE.to_vec())?;
    m.add("STRIPPED_REQUEST_HEADERS", REQUEST.to_vec())?;
    m.add("SENDFILE_HEADERS", SENDFILE.to_vec())?;
    m.add("DEFAULT_WINDOW_SECONDS", WINDOW)?;
    m.add("DEFAULT_MAX_BODY_BYTES", MAX_BODY)?;
    m.add_class::<keys::PyPublicKey>()?;
    m.add_class::<keys::PySecretKey>()?;
    m.add_class::<keys::PyDataKey>()?;
    m.add_class::<keyring::PyKeyring>()?;
    m.add_class::<http::PyMemoryReplayStore>()?;
    m.add_class::<http::PyResponseOpener>()?;
    m.add_class::<http::PyResponseSealer>()?;
    m.add_function(wrap_pyfunction!(keys::public_key_from_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::public_key_from_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(keys::public_key_to_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::public_key_to_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(keys::public_key_id, m)?)?;
    m.add_function(wrap_pyfunction!(keys::public_key_seal, m)?)?;
    m.add_function(wrap_pyfunction!(keys::public_key_seal_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_generate, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_from_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_from_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_to_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_to_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_public, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_id, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_open, m)?)?;
    m.add_function(wrap_pyfunction!(keys::secret_key_open_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_generate, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_id, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_wrap, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_wrap_text, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_unwrap, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(keys::data_key_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_new, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_from_text, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_from_env, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_add_secret_key, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_add_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_add_data_key, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_add_wrapped_data_key, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_add_text, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_primary_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_public_keys, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_encrypt_text, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_decrypt_text, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_seal, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::keyring_open, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::encode_aad, m)?)?;
    m.add_function(wrap_pyfunction!(keyring::inspect, m)?)?;
    m.add_function(wrap_pyfunction!(http::seal_request, m)?)?;
    m.add_function(wrap_pyfunction!(http::open_request, m)?)?;
    m.add_function(wrap_pyfunction!(http::response_open, m)?)?;
    m.add_function(wrap_pyfunction!(http::response_seal, m)?)?;
    m.add_function(wrap_pyfunction!(http::is_bodyless, m)?)?;
    m.add_function(wrap_pyfunction!(http::is_exempt_path, m)?)?;
    m.add_function(wrap_pyfunction!(http::is_stripped_request_header, m)?)?;
    m.add_function(wrap_pyfunction!(http::wraps_response, m)?)?;
    m.add_function(wrap_pyfunction!(http::is_media_type, m)?)?;
    m.add_function(wrap_pyfunction!(http::is_encrypted_request, m)?)?;
    m.add_function(wrap_pyfunction!(http::public_keys_document, m)?)?;
    m.add_function(wrap_pyfunction!(http::error_http_status, m)?)?;
    m.add_function(wrap_pyfunction!(http::now_unix, m)?)?;
    m.add_function(wrap_pyfunction!(http::encode_header, m)?)?;
    m.add_function(wrap_pyfunction!(http::decode_header, m)?)?;
    Ok(())
}
