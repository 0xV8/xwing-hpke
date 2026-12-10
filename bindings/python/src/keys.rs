//! Key handles and the functions that operate on them.
//!
//! The classes carry no methods of their own: the Python package wraps them (see
//! `python/xwing_hpke/keys.py`), and every operation is a function taking the handle.

use crate::convert::{blob, to_py, utf8};
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyString};
use xwing_hpke::{DataKey, PublicKey, SecretKey};

/// Opaque handle to a public key.
#[pyclass(module = "xwing_hpke._native", name = "PublicKeyHandle", frozen)]
#[derive(Clone)]
pub struct PyPublicKey {
    pub(crate) inner: PublicKey,
}

/// Opaque handle to a secret key.
#[pyclass(module = "xwing_hpke._native", name = "SecretKeyHandle", frozen)]
#[derive(Clone)]
pub struct PySecretKey {
    pub(crate) inner: SecretKey,
}

/// Opaque handle to a data key.
#[pyclass(module = "xwing_hpke._native", name = "DataKeyHandle", frozen)]
#[derive(Clone)]
pub struct PyDataKey {
    pub(crate) inner: DataKey,
}

#[pyfunction]
pub fn public_key_from_text(text: &Bound<'_, PyString>) -> PyResult<PyPublicKey> {
    PublicKey::from_text(utf8(text)?)
        .map(|inner| PyPublicKey { inner })
        .map_err(to_py)
}

#[pyfunction]
pub fn public_key_from_bytes(data: PyBackedBytes) -> PyResult<PyPublicKey> {
    PublicKey::from_bytes(&data)
        .map(|inner| PyPublicKey { inner })
        .map_err(to_py)
}

#[pyfunction]
pub fn public_key_to_text(key: &PyPublicKey) -> String {
    key.inner.to_text()
}

#[pyfunction]
pub fn public_key_to_bytes<'py>(py: Python<'py>, key: &PyPublicKey) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &key.inner.to_bytes())
}

#[pyfunction]
pub fn public_key_id(key: &PyPublicKey) -> String {
    key.inner.id().to_string()
}

#[pyfunction]
#[pyo3(signature = (key, plaintext, aad=None, context=None))]
pub fn public_key_seal<'py>(
    py: Python<'py>,
    key: &PyPublicKey,
    plaintext: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| key.inner.seal(&plaintext, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (key, plaintext, aad=None, context=None))]
pub fn public_key_seal_text<'py>(
    py: Python<'py>,
    key: &PyPublicKey,
    plaintext: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<String> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    py.detach(|| key.inner.seal_text(&plaintext, &aad, &context))
        .map_err(to_py)
}

#[pyfunction]
pub fn secret_key_generate(py: Python<'_>) -> PyResult<PySecretKey> {
    py.detach(SecretKey::generate)
        .map(|inner| PySecretKey { inner })
        .map_err(to_py)
}

#[pyfunction]
pub fn secret_key_from_text(py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<PySecretKey> {
    let text = utf8(text)?;
    py.detach(|| SecretKey::from_text(text))
        .map(|inner| PySecretKey { inner })
        .map_err(to_py)
}

#[pyfunction]
pub fn secret_key_from_bytes(py: Python<'_>, data: PyBackedBytes) -> PyResult<PySecretKey> {
    py.detach(|| SecretKey::from_bytes(&data))
        .map(|inner| PySecretKey { inner })
        .map_err(to_py)
}

#[pyfunction]
pub fn secret_key_to_text(key: &PySecretKey) -> String {
    key.inner.to_text().to_string()
}

#[pyfunction]
pub fn secret_key_to_bytes<'py>(py: Python<'py>, key: &PySecretKey) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &key.inner.to_bytes())
}

#[pyfunction]
pub fn secret_key_public(key: &PySecretKey) -> PyPublicKey {
    PyPublicKey {
        inner: key.inner.public_key().clone(),
    }
}

#[pyfunction]
pub fn secret_key_id(key: &PySecretKey) -> String {
    key.inner.id().to_string()
}

#[pyfunction]
#[pyo3(signature = (key, message, aad=None, context=None))]
pub fn secret_key_open<'py>(
    py: Python<'py>,
    key: &PySecretKey,
    message: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| key.inner.open(&message, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (key, text, aad=None, context=None))]
pub fn secret_key_open_text<'py>(
    py: Python<'py>,
    key: &PySecretKey,
    text: &Bound<'py, PyString>,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let text = utf8(text)?;
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| key.inner.open_text(text, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub fn data_key_generate(py: Python<'_>) -> PyResult<PyDataKey> {
    py.detach(DataKey::generate)
        .map(|inner| PyDataKey { inner })
        .map_err(to_py)
}

#[pyfunction]
pub fn data_key_id(key: &PyDataKey) -> String {
    key.inner.id().to_string()
}

#[pyfunction]
pub fn data_key_wrap<'py>(
    py: Python<'py>,
    key: &PyDataKey,
    public_key: &PyPublicKey,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = py
        .detach(|| key.inner.wrap(&public_key.inner))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub fn data_key_wrap_text(
    py: Python<'_>,
    key: &PyDataKey,
    public_key: &PyPublicKey,
) -> PyResult<String> {
    py.detach(|| key.inner.wrap_text(&public_key.inner))
        .map_err(to_py)
}

/// `wrapped` is a `W` object (bytes) or its `pqe1wk:` text.
#[pyfunction]
pub fn data_key_unwrap(
    py: Python<'_>,
    wrapped: &Bound<'_, PyAny>,
    secret_key: &PySecretKey,
) -> PyResult<PyDataKey> {
    let sk = &secret_key.inner;
    let result = if let Ok(text) = wrapped.extract::<String>() {
        py.detach(|| DataKey::unwrap_text(&text, sk))
    } else {
        let data = wrapped.extract::<PyBackedBytes>()?;
        py.detach(|| DataKey::unwrap(&data, sk))
    };
    result.map(|inner| PyDataKey { inner }).map_err(to_py)
}

#[pyfunction]
#[pyo3(signature = (key, plaintext, aad=None, context=None))]
pub fn data_key_encrypt<'py>(
    py: Python<'py>,
    key: &PyDataKey,
    plaintext: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| key.inner.encrypt(&plaintext, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (key, message, aad=None, context=None))]
pub fn data_key_decrypt<'py>(
    py: Python<'py>,
    key: &PyDataKey,
    message: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| key.inner.decrypt(&message, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}
