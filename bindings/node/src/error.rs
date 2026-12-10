//! Maps core errors to JavaScript errors whose `code` property is the Contract 00 section 12
//! string. The TypeScript layer re-throws them as `XWingHPKEError`.

use napi::Error;

/// Result type of every exported function.
pub type Result<T> = core::result::Result<T, Error<String>>;

/// A JS error carrying `code`; the message is the code's stable description.
pub fn coded(code: xwing_hpke::ErrorCode, message: &str) -> Error<String> {
    Error::new(code.as_str().to_owned(), message.to_owned())
}

/// Converts a core error.
pub fn from_core(err: xwing_hpke::Error) -> Error<String> {
    coded(err.code(), &err.to_string())
}

/// Shorthand for `Result::map_err(from_core)`.
pub trait CoreResult<T> {
    /// Converts the error side.
    fn js(self) -> Result<T>;
}

impl<T> CoreResult<T> for xwing_hpke::Result<T> {
    fn js(self) -> Result<T> {
        self.map_err(from_core)
    }
}

/// A non-negative JS integer as `u64`; negative input is the caller's mistake.
pub fn unsigned(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| coded(xwing_hpke::ErrorCode::InvalidArgument, "invalid argument"))
}

/// A JS status number as `u16`; anything out of range is the caller's mistake.
pub fn status_code(n: u32) -> Result<u16> {
    u16::try_from(n).map_err(|_| coded(xwing_hpke::ErrorCode::InvalidArgument, "invalid argument"))
}
