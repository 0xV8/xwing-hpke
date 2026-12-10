//! `Keyring`: key rotation and dispatch (Contract 00 section 11).

use crate::armor::{self, ARMOR_F, ARMOR_M, ARMOR_S, ARMOR_W};
use crate::error::{ErrorCode, Result, coded, ensure};
use crate::keys::{DataKey, KeyId, PublicKey, SecretKey};
use crate::wire::{self, KID_LEN, Kind};
use zeroize::Zeroizing;

/// A set of keys. The first public/secret key is the primary public key and the first data
/// key is the primary data key; later keys only decrypt (rotation).
#[derive(Clone, Debug, Default)]
pub struct Keyring {
    secrets: Vec<SecretKey>,
    publics: Vec<PublicKey>,
    data: Vec<DataKey>,
}

impl Keyring {
    /// An empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses tokens separated by commas or whitespace: `pqe1sk:`, `pqe1pk:`, `pqe1wk:`.
    /// Wrapped data keys are processed after all other keys.
    pub fn from_text(s: &str) -> Result<Self> {
        let mut ring = Keyring::new();
        ring.add_text(s)?;
        Ok(ring)
    }

    /// Adds the keys of a keyring text (same grammar and ordering as [`Keyring::from_text`];
    /// wrapped data keys are processed after the others). Atomic: on any error the keyring
    /// is left unchanged.
    pub fn add_text(&mut self, s: &str) -> Result<()> {
        let tokens: Vec<&str> = s
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|t| !t.is_empty())
            .collect();
        let mut scratch = self.clone();
        for t in tokens.iter().filter(|t| !t.starts_with(ARMOR_W.prefix)) {
            if t.starts_with(ARMOR_S.prefix) {
                scratch.add_secret_key(SecretKey::from_text(t)?)?;
            } else {
                scratch.add_public_key(PublicKey::from_text(t)?)?;
            }
        }
        for t in tokens.iter().filter(|t| t.starts_with(ARMOR_W.prefix)) {
            scratch.add_wrapped_data_key(&armor::decode(&ARMOR_W, t)?)?;
        }
        *self = scratch;
        Ok(())
    }

    /// Reads the keyring text from environment variable `var`; unset or empty is
    /// `invalid_argument`.
    pub fn from_env(var: &str) -> Result<Self> {
        let value = Zeroizing::new(coded(std::env::var(var), ErrorCode::InvalidArgument)?);
        ensure(!value.trim().is_empty(), ErrorCode::InvalidArgument)?;
        Self::from_text(&value)
    }

    fn ensure_new_public(&self, id: &KeyId) -> Result<()> {
        ensure(
            self.publics.iter().all(|p| p.id() != *id),
            ErrorCode::InvalidArgument,
        )
    }

    /// Adds a secret key (decrypt and encrypt).
    pub fn add_secret_key(&mut self, k: SecretKey) -> Result<()> {
        self.ensure_new_public(&k.id())?;
        self.publics.push(k.public_key().clone());
        self.secrets.push(k);
        Ok(())
    }

    /// Adds a public key (encrypt only).
    pub fn add_public_key(&mut self, k: PublicKey) -> Result<()> {
        self.ensure_new_public(&k.id())?;
        self.publics.push(k);
        Ok(())
    }

    /// Adds a data key.
    pub fn add_data_key(&mut self, k: DataKey) -> Result<()> {
        ensure(
            self.data.iter().all(|d| d.id() != k.id()),
            ErrorCode::InvalidArgument,
        )?;
        self.data.push(k);
        Ok(())
    }

    /// Unwraps a `W` object with a secret key already in the ring and adds the data key.
    pub fn add_wrapped_data_key(&mut self, wrapped: &[u8]) -> Result<()> {
        let kid = DataKey::wrapped_kid(wrapped)?;
        let sk = coded(self.secret_key(&kid).ok_or(()), ErrorCode::UnknownKey)?;
        let key = DataKey::unwrap(wrapped, sk)?;
        self.add_data_key(key)
    }

    /// The primary (first) public key.
    pub fn primary_public_key(&self) -> Option<&PublicKey> {
        self.publics.first()
    }

    /// All public keys in insertion order.
    pub fn public_keys(&self) -> Vec<PublicKey> {
        self.publics.clone()
    }

    /// The secret key with id `id`, if the ring holds it.
    pub fn secret_key(&self, id: &KeyId) -> Option<&SecretKey> {
        self.secrets.iter().find(|k| k.id() == *id)
    }

    fn data_key(&self, id: &KeyId) -> Option<&DataKey> {
        self.data.iter().find(|k| k.id() == *id)
    }

    fn primary_for_seal(&self) -> Result<&PublicKey> {
        coded(
            self.primary_public_key().ok_or(()),
            ErrorCode::InvalidArgument,
        )
    }

    /// Encrypts with the primary data key (`F`) if there is one, else to the primary public
    /// key (`M`). An empty ring is `invalid_argument`.
    pub fn encrypt(&self, pt: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        match self.data.first() {
            Some(dk) => dk.encrypt(pt, aad, context),
            None => self.seal(pt, aad, context),
        }
    }

    /// Always encrypts to the primary public key (`M`).
    pub fn seal(&self, pt: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.primary_for_seal()?.seal(pt, aad, context)
    }

    /// Decrypts an `M` or `F` object, dispatching on KIND and finding the key by id.
    pub fn decrypt(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let kind = wire::peek_kind(msg)?;
        ensure(matches!(kind, Kind::M | Kind::F), ErrorCode::InvalidFormat)?;
        if kind == Kind::M {
            return self.open(msg, aad, context);
        }
        let body = wire::parse(kind, msg)?;
        let (kid, _) = wire::chunk::<KID_LEN>(body)?;
        let dk = coded(
            self.data_key(&KeyId::from_bytes(*kid)).ok_or(()),
            ErrorCode::UnknownKey,
        )?;
        dk.decrypt(msg, aad, context)
    }

    /// Decrypts an `M` object only (the counterpart of [`Keyring::seal`]). Kind `F` or any
    /// other kind is `invalid_format`; a kid without a secret key in the ring is `unknown_key`.
    pub fn open(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        ensure(wire::peek_kind(msg)? == Kind::M, ErrorCode::InvalidFormat)?;
        let body = wire::parse(Kind::M, msg)?;
        let (kid, _) = wire::chunk::<KID_LEN>(body)?;
        let sk = coded(
            self.secret_key(&KeyId::from_bytes(*kid)).ok_or(()),
            ErrorCode::UnknownKey,
        )?;
        sk.open(msg, aad, context)
    }

    /// [`Keyring::encrypt`] in `pqe1f:` or `pqe1m:` text form.
    pub fn encrypt_text(&self, pt: &[u8], aad: &[u8], context: &[u8]) -> Result<String> {
        let bytes = self.encrypt(pt, aad, context)?;
        let armor = if bytes[3] == Kind::F.byte() {
            &ARMOR_F
        } else {
            &ARMOR_M
        };
        Ok(armor::encode(armor, &bytes).to_string())
    }

    /// [`Keyring::decrypt`] for the text forms.
    pub fn decrypt_text(&self, text: &str, aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(&armor::decode_any(text)?, aad, context)
    }
}
