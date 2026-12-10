//! Shared conversions: core errors to Python exceptions and aad/context arguments to bytes.

use pyo3::PyTypeInfo;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBool, PyInt, PyList, PyString, PyTuple};

/// Maps a core error to the exception class chosen by `xwing_hpke.errors.error_from_code`.
pub fn to_py(e: xwing_hpke::Error) -> PyErr {
    Python::attach(|py| {
        py.import("xwing_hpke.errors")
            .and_then(|m| m.getattr("error_from_code"))
            .and_then(|f| f.call1((e.code().as_str(), e.to_string())))
            .map(PyErr::from_value)
            .unwrap_or_else(|import_error| import_error)
    })
}

/// An `InvalidArgumentError` that names only the problem, never the input (Contract 02 "Text that is
/// not valid UTF-8"). It is built fresh, so nothing is chained to it.
pub fn invalid_argument(message: &str) -> PyErr {
    Python::attach(|py| {
        py.import("xwing_hpke.errors")
            .and_then(|m| m.getattr("error_from_code"))
            .and_then(|f| f.call1((xwing_hpke::ErrorCode::InvalidArgument.as_str(), message)))
            .map(PyErr::from_value)
            .unwrap_or_else(|import_error| import_error)
    })
}

/// The UTF-8 text of a Python `str`, borrowed from the string itself (no copy is made here).
/// A string that cannot be encoded (a lone surrogate) is `InvalidArgumentError`: PyO3's own
/// `UnicodeEncodeError` would carry the whole string in `args`, `repr` and pickles.
pub fn utf8<'a>(s: &'a Bound<'_, PyString>) -> PyResult<&'a str> {
    s.to_str()
        .map_err(|_| invalid_argument("text is not valid UTF-8"))
}

/// bytes (raw) or str (UTF-8, raw).
fn raw(o: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = o.extract::<PyBackedBytes>() {
        return Ok(b.to_vec());
    }
    if let Ok(text) = o.cast::<PyString>() {
        return Ok(utf8(text)?.as_bytes().to_vec());
    }
    Err(PyTypeError::new_err(
        "expected bytes, str, or a list of str, bytes and int",
    ))
}

/// One element of a part list: an int becomes its decimal ASCII; bool is rejected. The digits
/// come from `int.__repr__`, so an int subclass (an `IntEnum`, say) with its own `__str__`
/// still encodes as the plain decimal number.
fn part(o: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if o.is_instance_of::<PyInt>() && !o.is_instance_of::<PyBool>() {
        let digits = PyInt::type_object(o.py()).call_method1("__repr__", (o,))?;
        return Ok(digits.extract::<String>()?.into_bytes()); // ASCII digits
    }
    raw(o)
}

/// An `aad` or `context` argument: absent is empty, bytes and str are used raw, and a list or
/// tuple of parts is encoded with `encode_aad` (Contract 00 section 10).
pub fn blob(o: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<u8>> {
    let Some(o) = o else {
        return Ok(Vec::new());
    };
    if !(o.is_instance_of::<PyList>() || o.is_instance_of::<PyTuple>()) {
        return raw(o);
    }
    let parts = o
        .try_iter()?
        .map(|item| part(&item?))
        .collect::<PyResult<Vec<_>>>()?;
    xwing_hpke::encode_aad(&parts).map_err(to_py)
}
