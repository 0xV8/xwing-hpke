//! `Keyring`, `inspect` and `encode_aad`.

use crate::convert::{blob, to_py, utf8};
use crate::keys::{PyDataKey, PyPublicKey, PySecretKey};
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyTuple};
use std::sync::{PoisonError, RwLock, RwLockReadGuard};
use xwing_hpke::{DataKey, Keyring};
use zeroize::Zeroizing;

/// One item of a `Keyring([...])` list, as text.
enum Piece<'a> {
    Borrowed(&'a str),
    Secret(Zeroizing<String>),
}

impl Piece<'_> {
    fn as_str(&self) -> &str {
        match self {
            Piece::Borrowed(s) => s,
            Piece::Secret(s) => s,
        }
    }
}

/// Walks the items of a `Keyring([...])` list in argument order. Every item's text form goes into
/// one `Zeroizing<String>`, reserved at its final size first so that growing it never leaves an
/// unwiped copy behind; `DataKey` objects, which have no text form, are returned separately and
/// added last. Text items are borrowed from their Python strings, not copied.
fn join_items(items: &[Bound<'_, PyAny>]) -> PyResult<(Zeroizing<String>, Vec<DataKey>)> {
    let (mut pieces, mut data_keys) = (Vec::with_capacity(items.len()), Vec::new());
    for item in items {
        if let Ok(k) = item.cast::<PySecretKey>() {
            pieces.push(Piece::Secret(k.get().inner.to_text()));
        } else if let Ok(k) = item.cast::<PyPublicKey>() {
            pieces.push(Piece::Secret(Zeroizing::new(k.get().inner.to_text())));
        } else if let Ok(k) = item.cast::<PyDataKey>() {
            data_keys.push(k.get().inner.clone());
        } else if let Ok(text) = item.cast::<PyString>() {
            pieces.push(Piece::Borrowed(utf8(text)?));
        } else {
            return Err(PyTypeError::new_err(
                "expected SecretKey, PublicKey, DataKey or key text",
            ));
        }
    }
    let total = pieces.iter().map(|p| p.as_str().len() + 1).sum();
    let mut joined = Zeroizing::new(String::with_capacity(total));
    for piece in &pieces {
        joined.push_str(piece.as_str());
        joined.push(' ');
    }
    Ok((joined, data_keys))
}

/// Opaque handle to a keyring, safe to share across threads.
#[pyclass(module = "xwing_hpke._native", name = "KeyringHandle", frozen)]
pub struct PyKeyring {
    pub(crate) inner: RwLock<Keyring>,
}

impl PyKeyring {
    fn read(&self) -> RwLockReadGuard<'_, Keyring> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the keyring under the write lock, with the GIL released. Nothing that can
    /// run Python code (error construction, callbacks) may happen inside `f`: the caller
    /// converts the returned core result after the lock is gone.
    fn with_write<R: Send>(&self, py: Python<'_>, f: impl FnOnce(&mut Keyring) -> R + Send) -> R {
        py.detach(|| {
            let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
            f(&mut guard)
        })
    }

    /// Runs `f` on the keyring under the read lock, with the GIL released (same rule as
    /// [`PyKeyring::with_write`]).
    pub(crate) fn with_read<R: Send>(
        &self,
        py: Python<'_>,
        f: impl FnOnce(&Keyring) -> R + Send,
    ) -> R {
        py.detach(|| f(&self.read()))
    }

    fn from_core(ring: Keyring) -> Self {
        Self {
            inner: RwLock::new(ring),
        }
    }
}

/// `keys` is a list of key objects and/or text tokens, or a single string of tokens. A list behaves
/// like `from_text` on the items' text forms joined in argument order (wrapped data keys are
/// processed last, as always); `DataKey` objects are added after everything else. The call is
/// atomic.
#[pyfunction]
#[pyo3(signature = (keys=None))]
pub fn keyring_new(py: Python<'_>, keys: Option<&Bound<'_, PyAny>>) -> PyResult<PyKeyring> {
    let Some(keys) = keys else {
        return Ok(PyKeyring::from_core(Keyring::new()));
    };
    if let Ok(text) = keys.cast::<PyString>() {
        let text = utf8(text)?; // borrowed from the Python string: no copy of the key text
        return py
            .detach(|| Keyring::from_text(text))
            .map(PyKeyring::from_core)
            .map_err(to_py);
    }
    let items = keys.try_iter()?.collect::<PyResult<Vec<_>>>()?;
    let (joined, data_keys) = join_items(&items)?;
    let built = py.detach(|| -> xwing_hpke::Result<Keyring> {
        let mut ring = Keyring::new();
        ring.add_text(&joined)?;
        for key in data_keys {
            ring.add_data_key(key)?;
        }
        Ok(ring)
    });
    built.map(PyKeyring::from_core).map_err(to_py)
}

#[pyfunction]
pub fn keyring_from_text(py: Python<'_>, text: &Bound<'_, PyString>) -> PyResult<PyKeyring> {
    let text = utf8(text)?;
    py.detach(|| Keyring::from_text(text))
        .map(PyKeyring::from_core)
        .map_err(to_py)
}

#[pyfunction]
pub fn keyring_from_env(py: Python<'_>, var: &str) -> PyResult<PyKeyring> {
    py.detach(|| Keyring::from_env(var))
        .map(PyKeyring::from_core)
        .map_err(to_py)
}

#[pyfunction]
pub fn keyring_add_secret_key(py: Python<'_>, ring: &PyKeyring, key: &PySecretKey) -> PyResult<()> {
    let key = key.inner.clone();
    ring.with_write(py, |r| r.add_secret_key(key))
        .map_err(to_py)
}

#[pyfunction]
pub fn keyring_add_public_key(py: Python<'_>, ring: &PyKeyring, key: &PyPublicKey) -> PyResult<()> {
    let key = key.inner.clone();
    ring.with_write(py, |r| r.add_public_key(key))
        .map_err(to_py)
}

#[pyfunction]
pub fn keyring_add_data_key(py: Python<'_>, ring: &PyKeyring, key: &PyDataKey) -> PyResult<()> {
    let key = key.inner.clone();
    ring.with_write(py, |r| r.add_data_key(key)).map_err(to_py)
}

/// `wrapped` is a `W` object (bytes); its secret key must already be in the ring.
#[pyfunction]
pub fn keyring_add_wrapped_data_key(
    py: Python<'_>,
    ring: &PyKeyring,
    wrapped: PyBackedBytes,
) -> PyResult<()> {
    ring.with_write(py, |r| r.add_wrapped_data_key(&wrapped))
        .map_err(to_py)
}

/// Adds `pqe1sk:`, `pqe1pk:` or `pqe1wk:` tokens separated by commas or whitespace. Atomic:
/// wrapped keys are processed last, and a failure leaves the keyring unchanged.
#[pyfunction]
pub fn keyring_add_text(
    py: Python<'_>,
    ring: &PyKeyring,
    text: &Bound<'_, PyString>,
) -> PyResult<()> {
    let text = utf8(text)?;
    ring.with_write(py, |r| r.add_text(text)).map_err(to_py)
}

#[pyfunction]
pub fn keyring_primary_public_key(py: Python<'_>, ring: &PyKeyring) -> Option<PyPublicKey> {
    ring.with_read(py, |r| r.primary_public_key().cloned())
        .map(|inner| PyPublicKey { inner })
}

#[pyfunction]
pub fn keyring_public_keys(py: Python<'_>, ring: &PyKeyring) -> Vec<PyPublicKey> {
    ring.with_read(py, Keyring::public_keys)
        .into_iter()
        .map(|inner| PyPublicKey { inner })
        .collect()
}

#[pyfunction]
#[pyo3(signature = (ring, plaintext, aad=None, context=None))]
pub fn keyring_encrypt<'py>(
    py: Python<'py>,
    ring: &PyKeyring,
    plaintext: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| ring.read().encrypt(&plaintext, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (ring, message, aad=None, context=None))]
pub fn keyring_decrypt<'py>(
    py: Python<'py>,
    ring: &PyKeyring,
    message: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| ring.read().decrypt(&message, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
#[pyo3(signature = (ring, plaintext, aad=None, context=None))]
pub fn keyring_encrypt_text(
    py: Python<'_>,
    ring: &PyKeyring,
    plaintext: PyBackedBytes,
    aad: Option<&Bound<'_, PyAny>>,
    context: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    py.detach(|| ring.read().encrypt_text(&plaintext, &aad, &context))
        .map_err(to_py)
}

#[pyfunction]
#[pyo3(signature = (ring, text, aad=None, context=None))]
pub fn keyring_decrypt_text<'py>(
    py: Python<'py>,
    ring: &PyKeyring,
    text: &Bound<'py, PyString>,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let text = utf8(text)?;
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| ring.read().decrypt_text(text, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

/// Always encrypts to the primary public key (kind `M`).
#[pyfunction]
#[pyo3(signature = (ring, plaintext, aad=None, context=None))]
pub fn keyring_seal<'py>(
    py: Python<'py>,
    ring: &PyKeyring,
    plaintext: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| ring.read().seal(&plaintext, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

/// Opens a kind `M` object only; a data-key (`F`) object is `invalid_format`.
#[pyfunction]
#[pyo3(signature = (ring, message, aad=None, context=None))]
pub fn keyring_open<'py>(
    py: Python<'py>,
    ring: &PyKeyring,
    message: PyBackedBytes,
    aad: Option<&Bound<'py, PyAny>>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let (aad, context) = (blob(aad)?, blob(context)?);
    let out = py
        .detach(|| ring.read().open(&message, &aad, &context))
        .map_err(to_py)?;
    Ok(PyBytes::new(py, &out))
}

/// `encode_aad(parts)`: Contract 00 section 10. A bare bytes or str is one part.
#[pyfunction]
pub fn encode_aad<'py>(
    py: Python<'py>,
    parts: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let encoded = if parts.is_instance_of::<PyList>() || parts.is_instance_of::<PyTuple>() {
        blob(Some(parts))?
    } else {
        blob(Some(&PyList::new(py, [parts])?.into_any()))?
    };
    Ok(PyBytes::new(py, &encoded))
}

/// `inspect(data)`: kind, version, suite, key id and length of bytes or text. No secrets.
#[pyfunction]
pub fn inspect<'py>(py: Python<'py>, data: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyDict>> {
    let input = if let Ok(text) = data.cast::<PyString>() {
        utf8(text)?.as_bytes().to_vec()
    } else {
        data.extract::<PyBackedBytes>()?.to_vec()
    };
    let info = xwing_hpke::inspect(&input).map_err(to_py)?;
    let out = PyDict::new(py);
    out.set_item("kind", info.kind.to_string())?;
    out.set_item("version", info.version)?;
    out.set_item("suite", info.suite)?;
    out.set_item("key_id", info.key_id.map(|k| k.to_string()))?;
    out.set_item("length", info.len)?;
    Ok(out)
}
