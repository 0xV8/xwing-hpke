//! xwing-hpke: post-quantum hybrid encryption (X-Wing = X25519 + ML-KEM-768 inside HPKE,
//! RFC 9180). The wire format is pinned by the shared test vectors in the repository's `test-vectors/`.
//!
//! All cryptography lives in this crate; language bindings only move bytes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod armor;
mod crypto;
mod error;
pub mod http;
mod inspect;
mod keyring;
mod keys;
mod wire;

pub use error::{Error, ErrorCode, Result};
pub use inspect::{Inspection, encode_aad, inspect};
pub use keyring::Keyring;
pub use keys::{DataKey, KeyId, PublicKey, SecretKey};
