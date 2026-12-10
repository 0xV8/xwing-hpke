//! `Keyring`, `encodeAad` and `inspect`.

use crate::error::{CoreResult, Result, coded};
use crate::keys::{NativeDataKey, NativePublicKey, NativeSecretKey};
use napi::bindgen_prelude::{Buffer, ClassInstance, Either4};
use napi_derive::napi;
use xwing_hpke::ErrorCode;
use zeroize::Zeroizing;

/// One argument of `from_items`: key text, or a secret, public or data key object.
type KeyringItem<'env> = Either4<
    String,
    ClassInstance<'env, NativeSecretKey>,
    ClassInstance<'env, NativePublicKey>,
    ClassInstance<'env, NativeDataKey>,
>;

/// Rotation-aware key set.
#[napi(js_name = "NativeKeyring")]
pub struct NativeKeyring {
    pub(crate) inner: xwing_hpke::Keyring,
}

#[napi]
impl NativeKeyring {
    /// An empty keyring.
    #[napi(constructor, catch_unwind)]
    pub fn new() -> Self {
        Self {
            inner: xwing_hpke::Keyring::new(),
        }
    }

    /// Builds a keyring from key objects and key text, in argument order: it behaves exactly
    /// like `from_text` of the items' texts joined by spaces (the first secret or public key is
    /// primary; wrapped data keys are processed last), then the data keys are added. The joined
    /// text, which holds secret key text, is a `Zeroizing<String>` that never reaches the host
    /// language. All or nothing: an error returns no keyring.
    #[napi(factory, catch_unwind)]
    pub fn from_items(items: Vec<KeyringItem<'_>>) -> Result<Self> {
        let mut joined = Zeroizing::new(String::new());
        let mut data = Vec::new();
        for item in &items {
            let text = match item {
                Either4::A(text) => Zeroizing::new(text.clone()),
                Either4::B(key) => key.inner.to_text(),
                Either4::C(key) => Zeroizing::new(key.inner.to_text()),
                Either4::D(key) => {
                    data.push(key.inner.clone());
                    continue;
                }
            };
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(&text);
        }
        let mut inner = xwing_hpke::Keyring::from_text(&joined).js()?;
        for key in data {
            inner.add_data_key(key).js()?;
        }
        Ok(Self { inner })
    }

    /// Parses comma or whitespace separated key tokens.
    #[napi(factory, catch_unwind)]
    pub fn from_text(text: String) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::Keyring::from_text(&text).js()?,
        })
    }

    /// Reads the tokens from an environment variable.
    #[napi(factory, catch_unwind)]
    pub fn from_env(name: String) -> Result<Self> {
        Ok(Self {
            inner: xwing_hpke::Keyring::from_env(&name).js()?,
        })
    }

    /// Adds key tokens (`pqe1sk:`, `pqe1pk:`, `pqe1wk:`) to this keyring. The core parses
    /// them, processes wrapped data keys last and leaves the ring unchanged on any error.
    #[napi(catch_unwind)]
    pub fn add_text(&mut self, text: String) -> Result<()> {
        self.inner.add_text(&text).js()
    }

    /// Adds a wrapped data key given as `pqe1wk:` text. Any other kind of object, and any
    /// text that is not exactly one object, is `invalid_format`. The ring is left unchanged on
    /// any error.
    #[napi(catch_unwind)]
    pub fn add_wrapped_text(&mut self, text: String) -> Result<()> {
        let kind = xwing_hpke::inspect(text.as_bytes()).js()?.kind;
        if kind != 'W' {
            return Err(coded(
                ErrorCode::InvalidFormat,
                "expected a wrapped data key",
            ));
        }
        self.inner.add_text(&text).js()
    }

    /// Adds a secret key.
    #[napi(catch_unwind)]
    pub fn add_secret_key(&mut self, key: &NativeSecretKey) -> Result<()> {
        self.inner.add_secret_key(key.inner.clone()).js()
    }

    /// Adds a public key (encrypt only).
    #[napi(catch_unwind)]
    pub fn add_public_key(&mut self, key: &NativePublicKey) -> Result<()> {
        self.inner.add_public_key(key.inner.clone()).js()
    }

    /// Adds a data key.
    #[napi(catch_unwind)]
    pub fn add_data_key(&mut self, key: &NativeDataKey) -> Result<()> {
        self.inner.add_data_key(key.inner.clone()).js()
    }

    /// Unwraps a `W` object with a secret key already in the ring and adds the data key.
    #[napi(catch_unwind)]
    pub fn add_wrapped_data_key(&mut self, wrapped: Buffer) -> Result<()> {
        self.inner.add_wrapped_data_key(&wrapped).js()
    }

    /// The primary public key, if any.
    #[napi(catch_unwind)]
    pub fn primary_public_key(&self) -> Option<NativePublicKey> {
        self.inner
            .primary_public_key()
            .map(|k| NativePublicKey { inner: k.clone() })
    }

    /// Every public key in insertion order.
    #[napi(catch_unwind)]
    pub fn public_keys(&self) -> Vec<NativePublicKey> {
        self.inner
            .public_keys()
            .into_iter()
            .map(|inner| NativePublicKey { inner })
            .collect()
    }

    /// Encrypts with the primary data key if any, else to the primary public key.
    #[napi(catch_unwind)]
    pub fn encrypt(&self, plaintext: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner
            .encrypt(&plaintext, &aad, &context)
            .map(Buffer::from)
            .js()
    }

    /// Always encrypts to the primary public key.
    #[napi(catch_unwind)]
    pub fn seal(&self, plaintext: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner
            .seal(&plaintext, &aad, &context)
            .map(Buffer::from)
            .js()
    }

    /// Decrypts an `M` object only (the counterpart of `seal`).
    #[napi(catch_unwind)]
    pub fn open(&self, message: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner
            .open(&message, &aad, &context)
            .map(Buffer::from)
            .js()
    }

    /// The well-known public-keys document, exactly as every binding serves it.
    #[napi(catch_unwind)]
    pub fn public_keys_document(&self) -> String {
        xwing_hpke::http::public_keys_document(&self.inner)
    }

    /// Decrypts an `M` or `F` object.
    #[napi(catch_unwind)]
    pub fn decrypt(&self, message: Buffer, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner
            .decrypt(&message, &aad, &context)
            .map(Buffer::from)
            .js()
    }

    /// `encrypt` in text armor.
    #[napi(catch_unwind)]
    pub fn encrypt_text(&self, plaintext: Buffer, aad: Buffer, context: Buffer) -> Result<String> {
        self.inner.encrypt_text(&plaintext, &aad, &context).js()
    }

    /// `decrypt` for the text armor.
    #[napi(catch_unwind)]
    pub fn decrypt_text(&self, text: String, aad: Buffer, context: Buffer) -> Result<Buffer> {
        self.inner
            .decrypt_text(&text, &aad, &context)
            .map(Buffer::from)
            .js()
    }
}
