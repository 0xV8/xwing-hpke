//! Stable error codes (Contract 00 section 12).

use core::fmt;

/// Stable, language-independent error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Malformed bytes or text.
    InvalidFormat,
    /// VERSION is not 0x01.
    UnsupportedVersion,
    /// SUITE is not allowed for the KIND.
    UnsupportedSuite,
    /// Key bytes fail validation.
    InvalidKey,
    /// The key id is not in the keyring, or only the public half is held.
    UnknownKey,
    /// Any authentication or decryption failure (deliberately undifferentiated).
    DecryptionFailed,
    /// HTTP timestamp outside the window.
    RequestExpired,
    /// HTTP request id already seen.
    ReplayDetected,
    /// In-memory replay store at capacity after purging expired entries.
    ReplayStoreFull,
    /// Bad caller input.
    InvalidArgument,
    /// The OS random number generator is unavailable.
    RngFailure,
}

impl ErrorCode {
    /// Every code, in the order of Contract 00 section 12.
    pub const ALL: [ErrorCode; 11] = [
        ErrorCode::InvalidFormat,
        ErrorCode::UnsupportedVersion,
        ErrorCode::UnsupportedSuite,
        ErrorCode::InvalidKey,
        ErrorCode::UnknownKey,
        ErrorCode::DecryptionFailed,
        ErrorCode::RequestExpired,
        ErrorCode::ReplayDetected,
        ErrorCode::ReplayStoreFull,
        ErrorCode::InvalidArgument,
        ErrorCode::RngFailure,
    ];

    /// The stable snake_case code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidFormat => "invalid_format",
            ErrorCode::UnsupportedVersion => "unsupported_version",
            ErrorCode::UnsupportedSuite => "unsupported_suite",
            ErrorCode::InvalidKey => "invalid_key",
            ErrorCode::UnknownKey => "unknown_key",
            ErrorCode::DecryptionFailed => "decryption_failed",
            ErrorCode::RequestExpired => "request_expired",
            ErrorCode::ReplayDetected => "replay_detected",
            ErrorCode::ReplayStoreFull => "replay_store_full",
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::RngFailure => "rng_failure",
        }
    }

    /// The HTTP status a server answers with when *opening a request* fails: 503 for
    /// `replay_store_full`, 500 for `rng_failure`, 400 for every other code. It does not apply
    /// to sealing a response: a failure there is always 500. (413 is the size-limit check, not a code.)
    pub const fn http_status(self) -> u16 {
        match self {
            ErrorCode::ReplayStoreFull => 503,
            ErrorCode::RngFailure => 500,
            _ => 400,
        }
    }

    /// Parses a stable code string.
    pub fn from_code(s: &str) -> Option<ErrorCode> {
        ErrorCode::ALL.into_iter().find(|c| c.as_str() == s)
    }

    const fn description(self) -> &'static str {
        match self {
            ErrorCode::InvalidFormat => "malformed bytes or text",
            ErrorCode::UnsupportedVersion => "unsupported format version",
            ErrorCode::UnsupportedSuite => "unsupported cipher suite",
            ErrorCode::InvalidKey => "key bytes fail validation",
            ErrorCode::UnknownKey => "key id not found in the keyring",
            ErrorCode::DecryptionFailed => "decryption failed",
            ErrorCode::RequestExpired => "request timestamp outside the allowed window",
            ErrorCode::ReplayDetected => "request id already seen",
            ErrorCode::ReplayStoreFull => "replay store is full",
            ErrorCode::InvalidArgument => "invalid argument",
            ErrorCode::RngFailure => "operating system random number generator failed",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error type of every fallible operation. Carries only a stable code; messages never
/// contain key material or plaintext and never explain why a decryption failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    code: ErrorCode,
}

impl Error {
    /// Builds an error from a code.
    pub const fn new(code: ErrorCode) -> Self {
        Error { code }
    }

    /// The stable error code.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }
}

impl From<ErrorCode> for Error {
    fn from(code: ErrorCode) -> Self {
        Error::new(code)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.code.description())
    }
}

impl std::error::Error for Error {}

/// Result alias used across the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Maps any foreign error to `code`. The single place where errors that cannot occur for
/// valid internal inputs are converted, so they create no unreachable lines elsewhere.
pub(crate) fn coded<T, E>(r: core::result::Result<T, E>, code: ErrorCode) -> Result<T> {
    r.map_err(|_| Error::new(code))
}

/// Returns `code` unless `cond` holds.
pub(crate) fn ensure(cond: bool, code: ErrorCode) -> Result<()> {
    if cond { Ok(()) } else { Err(Error::new(code)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_display() {
        for c in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_code(c.as_str()), Some(c));
            assert_eq!(c.to_string(), c.as_str());
            let e = Error::from(c);
            assert_eq!(e.code(), c);
            assert!(e.to_string().starts_with(c.as_str()));
        }
        assert_eq!(ErrorCode::from_code("nope"), None);
        let boxed: Box<dyn std::error::Error> = Box::new(Error::new(ErrorCode::UnknownKey));
        assert!(boxed.to_string().contains("unknown_key"));
    }

    #[test]
    fn helpers_map_errors() {
        assert_eq!(coded::<u8, ()>(Ok(1), ErrorCode::RngFailure).unwrap(), 1);
        assert_eq!(
            coded::<u8, ()>(Err(()), ErrorCode::RngFailure)
                .unwrap_err()
                .code(),
            ErrorCode::RngFailure
        );
        assert!(ensure(true, ErrorCode::InvalidKey).is_ok());
        assert_eq!(
            ensure(false, ErrorCode::InvalidKey).unwrap_err().code(),
            ErrorCode::InvalidKey
        );
    }
}
