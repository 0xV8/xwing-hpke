//! `SecretKey`, `PublicKey` and `DataKey` classes. Plain byte movers: all logic is in the core.

use crate::error::{CoreResult, Result};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;

fn buf(v: Vec<u8>) -> Buffer {
    Buffer::from(v)
}

/// X-Wing public key.
#[napi(js_name = "NativePublicKey")]
pub struct NativePublicKey {
    pub(crate) inner: xwing_hpke::PublicKey,
}

#[napi]
impl NativePublicKey {
    /// Parses the `pqe1pk:` text form.
    #[napi(factory, catch_unwind)]
    pub fn from_text(text: String) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::PublicKey::from_text(&text).js()?,
        })
    }

    /// Parses a `P` object.
    #[napi(factory, catch_unwind)]
    pub fn from_bytes(bytes: Buffer) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::PublicKey::from_bytes(&bytes).js()?,
        })
    }

    /// The `pqe1pk:` text form.
    #[napi(catch_unwind)]
    pub fn to_text(&self) -> String {
        self.inner.to_text()
    }

    /// The `P` object.
    #[napi(catch_unwind)]
    pub fn to_bytes(&self) -> Buffer {
        buf(self.inner.to_bytes())
    }

    /// Key id as 32 hex characters.
    #[napi(getter, catch_unwind)]
    pub fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Public-key encryption into an `M` object.
    #[napi(catch_unwind)]
    pub fn seal(&self, plaintext: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner.seal(&plaintext, &aad, &context).map(buf).js()
    }

    /// `seal` in `pqe1m:` text form.
    #[napi(catch_unwind)]
    pub fn seal_text(&self, plaintext: Buffer, aad: Buffer, context: Buffer) -> Result<String> {
        self.inner.seal_text(&plaintext, &aad, &context).js()
    }
}

/// X-Wing secret key.
#[napi(js_name = "NativeSecretKey")]
pub struct NativeSecretKey {
    pub(crate) inner: xwing_hpke::SecretKey,
}

#[napi]
impl NativeSecretKey {
    /// Generates a key from the OS CSPRNG.
    #[napi(factory, catch_unwind)]
    pub fn generate() -> Result<Self> {
        xwing_hpke::SecretKey::generate()
            .map(|inner| Self { inner })
            .js()
    }

    /// Parses the `pqe1sk:` text form.
    #[napi(factory, catch_unwind)]
    pub fn from_text(text: String) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::SecretKey::from_text(&text).js()?,
        })
    }

    /// Parses an `S` object.
    #[napi(factory, catch_unwind)]
    pub fn from_bytes(bytes: Buffer) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::SecretKey::from_bytes(&bytes).js()?,
        })
    }

    /// The `pqe1sk:` text form.
    #[napi(catch_unwind)]
    pub fn to_text(&self) -> String {
        self.inner.to_text().to_string()
    }

    /// The `S` object.
    #[napi(catch_unwind)]
    pub fn to_bytes(&self) -> Buffer {
        buf(self.inner.to_bytes().to_vec())
    }

    /// The matching public key.
    #[napi(catch_unwind)]
    pub fn public_key(&self) -> NativePublicKey {
        NativePublicKey {
            inner: self.inner.public_key().clone(),
        }
    }

    /// Key id as 32 hex characters.
    #[napi(getter, catch_unwind)]
    pub fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Opens an `M` object.
    #[napi(catch_unwind)]
    pub fn open(&self, message: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner.open(&message, &aad, &context).map(buf).js()
    }

    /// Opens a `pqe1m:` text object; any other prefix is `invalid_format`.
    #[napi(catch_unwind)]
    pub fn open_text(&self, text: String, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner.open_text(&text, &aad, &context).map(buf).js()
    }
}

/// Symmetric data key.
#[napi(js_name = "NativeDataKey")]
pub struct NativeDataKey {
    pub(crate) inner: xwing_hpke::DataKey,
}

#[napi]
impl NativeDataKey {
    /// Generates a key from the OS CSPRNG.
    #[napi(factory, catch_unwind)]
    pub fn generate() -> Result<Self> {
        xwing_hpke::DataKey::generate()
            .map(|inner| Self { inner })
            .js()
    }

    /// Unwraps a `W` object.
    #[napi(factory, catch_unwind)]
    pub fn unwrap(wrapped: Buffer, key: &NativeSecretKey) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::DataKey::unwrap(&wrapped, &key.inner).js()?,
        })
    }

    /// Unwraps the `pqe1wk:` text form.
    #[napi(factory, catch_unwind)]
    pub fn unwrap_text(wrapped: String, key: &NativeSecretKey) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::DataKey::unwrap_text(&wrapped, &key.inner).js()?,
        })
    }

    /// Key id as 32 hex characters.
    #[napi(getter, catch_unwind)]
    pub fn id(&self) -> String {
        self.inner.id().to_string()
    }

    /// Wraps this key to `key` as a `W` object.
    #[napi(catch_unwind)]
    pub fn wrap(&self, key: &NativePublicKey) -> Result<Buffer> {
        self.inner.wrap(&key.inner).map(buf).js()
    }

    /// Wraps this key to `key` in `pqe1wk:` text form.
    #[napi(catch_unwind)]
    pub fn wrap_text(&self, key: &NativePublicKey) -> Result<String> {
        self.inner.wrap_text(&key.inner).js()
    }

    /// Encrypts into an `F` object.
    #[napi(catch_unwind)]
    pub fn encrypt(&self, plaintext: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner.encrypt(&plaintext, &aad, &context).map(buf).js()
    }

    /// Decrypts an `F` object.
    #[napi(catch_unwind)]
    pub fn decrypt(&self, message: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner.decrypt(&message, &aad, &context).map(buf).js()
    }
}
