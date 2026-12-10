//! Key types: `KeyId`, `SecretKey`, `PublicKey`, `DataKey` (Contract 00 sections 3 to 7).

use crate::armor::{self, ARMOR_M, ARMOR_P, ARMOR_S, ARMOR_W};
use crate::crypto;
use crate::error::{ErrorCode, Result, coded, ensure};
use crate::wire::{
    self, DATA_KEY_LEN, ENC_LEN, HEADER_LEN, KID_LEN, Kind, PK_LEN, SEED_LEN, XCP_NONCE_LEN,
};
use core::fmt;

use zeroize::Zeroizing;

const INFO_WRAP: &[u8] = b"xwing-hpke/v1/wrap-data-key";
const INFO_SEAL: &[u8] = b"xwing-hpke/v1/seal";
const DOMAIN_PK_ID: &[u8] = b"xwing-hpke/v1/key-id";
const DOMAIN_DK_ID: &[u8] = b"xwing-hpke/v1/data-key-id";

/// 16-byte key identifier; text form is 32 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; KID_LEN]);

impl KeyId {
    /// Wraps 16 raw bytes.
    pub const fn from_bytes(bytes: [u8; KID_LEN]) -> Self {
        KeyId(bytes)
    }
    /// The raw 16 bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Parses the 32-character lowercase hex form.
    pub fn from_hex(s: &str) -> Result<Self> {
        let b = s.as_bytes();
        ensure(
            b.len() == 2 * KID_LEN && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
            ErrorCode::InvalidArgument,
        )?;
        let mut out = [0u8; KID_LEN];
        for (o, pair) in out.iter_mut().zip(b.chunks(2)) {
            *o = (nibble(pair[0]) << 4) | nibble(pair[1]);
        }
        Ok(KeyId(out))
    }

    /// The first 16 bytes of a digest.
    fn from_digest(d: [u8; 32]) -> KeyId {
        KeyId(core::array::from_fn(|i| d[i]))
    }
}

fn nibble(c: u8) -> u8 {
    if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Public-key id for an X-Wing public key under SUITE 0x01.
pub(crate) fn public_key_id(pk: &[u8]) -> KeyId {
    KeyId::from_digest(crypto::sha256(&[DOMAIN_PK_ID, &[wire::SUITE_HPKE], pk]))
}

/// `info` of a sealed message: `"xwing-hpke/v1/seal" || lp(context)`.
fn seal_info(context: &[u8]) -> Result<Vec<u8>> {
    let mut info = INFO_SEAL.to_vec();
    wire::push_lp(&mut info, context)?;
    Ok(info)
}

/// `aad'` of a sealed message: `header || kid || lp(aad)`.
fn seal_aad(kid: &KeyId, aad: &[u8]) -> Result<Vec<u8>> {
    let mut out = [wire::header(Kind::M).as_slice(), kid.as_bytes()].concat();
    wire::push_lp(&mut out, aad)?;
    Ok(out)
}

/// `aad` of a field message: `header || kid || lp(context) || lp(aad)`.
fn field_aad(kid: &KeyId, aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let mut out = [wire::header(Kind::F).as_slice(), kid.as_bytes()].concat();
    wire::push_lp(&mut out, context)?;
    wire::push_lp(&mut out, aad)?;
    Ok(out)
}

/// An X-Wing public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
    id: KeyId,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.id)
    }
}

impl PublicKey {
    /// Builds a key from its 1216 bytes, validating the ML-KEM part (FIPS 203 section 7.2).
    fn from_raw(raw: &[u8]) -> Result<Self> {
        ensure(raw.len() == PK_LEN, ErrorCode::InvalidFormat)?;
        ensure(crypto::validate_public_key(raw), ErrorCode::InvalidKey)?;
        Ok(PublicKey {
            bytes: raw.to_vec(),
            id: public_key_id(raw),
        })
    }

    /// Parses a `P` object (1222 bytes) and validates the ML-KEM-768 modulus check.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        Self::from_raw(wire::parse(Kind::P, b)?)
    }

    /// The `P` object.
    pub fn to_bytes(&self) -> Vec<u8> {
        [wire::header(Kind::P).as_slice(), &self.bytes].concat()
    }

    /// Parses the `pqe1pk:` text form.
    pub fn from_text(s: &str) -> Result<Self> {
        Self::from_bytes(&armor::decode(&ARMOR_P, s)?)
    }

    /// The `pqe1pk:` text form.
    pub fn to_text(&self) -> String {
        armor::encode(&ARMOR_P, &self.to_bytes()).to_string()
    }

    /// The key id.
    pub fn id(&self) -> KeyId {
        self.id
    }

    /// Public-key encryption into an `M` object.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let info = seal_info(context)?;
        let aad2 = seal_aad(&self.id, aad)?;
        let (enc, ct) = crypto::hpke_seal(&self.bytes, &info, &aad2, plaintext)?;
        Ok([
            wire::header(Kind::M).as_slice(),
            self.id.as_bytes(),
            &enc,
            &ct,
        ]
        .concat())
    }

    /// [`PublicKey::seal`] in `pqe1m:` text form.
    pub fn seal_text(&self, plaintext: &[u8], aad: &[u8], context: &[u8]) -> Result<String> {
        let bytes = self.seal(plaintext, aad, context)?;
        Ok(armor::encode(&ARMOR_M, &bytes).to_string())
    }

    /// Raw 1216-byte key, used for the HTTP request construction.
    pub(crate) fn raw(&self) -> &[u8] {
        &self.bytes
    }
}

/// An X-Wing secret key (the 32-byte seed together with the derived public key).
#[derive(Clone)]
pub struct SecretKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    public: PublicKey,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({})", self.public.id)
    }
}

impl SecretKey {
    fn from_seed(seed: Zeroizing<[u8; SEED_LEN]>) -> Result<Self> {
        let public = PublicKey::from_raw(&crypto::public_from_seed(&seed)?)?;
        Ok(SecretKey { seed, public })
    }

    /// Generates a new key from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Self::from_seed(crypto::random()?)
    }

    /// Parses an `S` object (38 bytes).
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let (seed, _) = wire::chunk::<SEED_LEN>(wire::parse(Kind::S, b)?)?;
        Self::from_seed(crypto::zeroizing_copy(seed))
    }

    /// The `S` object.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([wire::header(Kind::S).as_slice(), &*self.seed].concat())
    }

    /// Parses the `pqe1sk:` text form.
    pub fn from_text(s: &str) -> Result<Self> {
        Self::from_bytes(&armor::decode(&ARMOR_S, s)?)
    }

    /// The `pqe1sk:` text form.
    pub fn to_text(&self) -> Zeroizing<String> {
        armor::encode(&ARMOR_S, &self.to_bytes())
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The key id (that of the public key).
    pub fn id(&self) -> KeyId {
        self.public.id
    }

    /// Opens an `M` object produced by [`PublicKey::seal`].
    pub fn open(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let body = wire::parse(Kind::M, msg)?;
        let (kid, rest) = wire::chunk::<KID_LEN>(body)?;
        let kid = KeyId::from_bytes(*kid);
        ensure(kid == self.public.id, ErrorCode::UnknownKey)?;
        let (enc, ct) = wire::chunk::<ENC_LEN>(rest)?;
        crypto::hpke_open(
            &self.seed,
            enc,
            &seal_info(context)?,
            &seal_aad(&kid, aad)?,
            ct,
        )
    }

    /// [`SecretKey::open`] for the `pqe1m:` text form; any other prefix is `invalid_format`.
    pub fn open_text(&self, text: &str, aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.open(&armor::decode(&ARMOR_M, text)?, aad, context)
    }

    /// Seed access for the HTTP layer.
    pub(crate) fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }
}

/// A 32-byte symmetric data key (suite 0x02, XChaCha20-Poly1305).
#[derive(Clone)]
pub struct DataKey {
    key: Zeroizing<[u8; DATA_KEY_LEN]>,
    id: KeyId,
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DataKey({})", self.id)
    }
}

impl DataKey {
    fn from_key(key: Zeroizing<[u8; DATA_KEY_LEN]>) -> Self {
        let id = KeyId::from_digest(crypto::sha256(&[DOMAIN_DK_ID, &*key]));
        DataKey { key, id }
    }

    /// Generates a new key from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_key(crypto::random()?))
    }

    /// The key id.
    pub fn id(&self) -> KeyId {
        self.id
    }

    fn k_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([wire::header(Kind::K).as_slice(), &*self.key].concat())
    }

    /// Wraps this key to `pk` as a `W` object.
    pub fn wrap(&self, pk: &PublicKey) -> Result<Vec<u8>> {
        let aad = [wire::header(Kind::W).as_slice(), pk.id.as_bytes()].concat();
        let (enc, ct) = crypto::hpke_seal(&pk.bytes, INFO_WRAP, &aad, &self.k_bytes())?;
        Ok([aad.as_slice(), &enc, &ct].concat())
    }

    /// Wraps this key to `pk` in `pqe1wk:` text form.
    pub fn wrap_text(&self, pk: &PublicKey) -> Result<String> {
        Ok(armor::encode(&ARMOR_W, &self.wrap(pk)?).to_string())
    }

    /// Key id a `W` object is addressed to.
    pub(crate) fn wrapped_kid(wrapped: &[u8]) -> Result<KeyId> {
        let (kid, _) = wire::chunk::<KID_LEN>(wire::parse(Kind::W, wrapped)?)?;
        Ok(KeyId::from_bytes(*kid))
    }

    /// Unwraps a `W` object with `sk`.
    pub fn unwrap(wrapped: &[u8], sk: &SecretKey) -> Result<Self> {
        let kid = Self::wrapped_kid(wrapped)?;
        ensure(kid == sk.id(), ErrorCode::UnknownKey)?;
        let (enc, ct) = wire::chunk::<ENC_LEN>(&wrapped[HEADER_LEN + KID_LEN..])?;
        let aad = &wrapped[..HEADER_LEN + KID_LEN];
        let k = Zeroizing::new(crypto::hpke_open(sk.seed(), enc, INFO_WRAP, aad, ct)?);
        Self::from_k_bytes(&k)
    }

    /// Parses the inner `K` object; any defect there is `invalid_format`.
    fn from_k_bytes(k: &[u8]) -> Result<Self> {
        let body = coded(wire::parse(Kind::K, k), ErrorCode::InvalidFormat)?;
        let (key, _) = wire::chunk::<DATA_KEY_LEN>(body)?;
        Ok(Self::from_key(crypto::zeroizing_copy(key)))
    }

    /// Unwraps a `pqe1wk:` text form.
    pub fn unwrap_text(wrapped: &str, sk: &SecretKey) -> Result<Self> {
        Self::unwrap(&armor::decode(&ARMOR_W, wrapped)?, sk)
    }

    /// Encrypts into an `F` object.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let nonce = crypto::random::<XCP_NONCE_LEN>()?;
        let aad2 = field_aad(&self.id, aad, context)?;
        let ct = crypto::xcp_seal(&self.key, &nonce, &aad2, plaintext)?;
        Ok([
            wire::header(Kind::F).as_slice(),
            self.id.as_bytes(),
            nonce.as_slice(),
            &ct,
        ]
        .concat())
    }

    /// Decrypts an `F` object.
    pub fn decrypt(&self, msg: &[u8], aad: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let body = wire::parse(Kind::F, msg)?;
        let (kid, rest) = wire::chunk::<KID_LEN>(body)?;
        let kid = KeyId::from_bytes(*kid);
        ensure(kid == self.id, ErrorCode::UnknownKey)?;
        let (nonce, ct) = wire::chunk::<XCP_NONCE_LEN>(rest)?;
        crypto::xcp_open(&self.key, nonce, &field_aad(&kid, aad, context)?, ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `W` object whose authenticated payload is `inner` instead of a valid `K`.
    fn wrapped_with_payload(sk: &SecretKey, inner: &[u8]) -> Vec<u8> {
        let aad = [wire::header(Kind::W).as_slice(), sk.id().as_bytes()].concat();
        let (enc, ct) = crypto::hpke_seal(sk.public.raw(), INFO_WRAP, &aad, inner).unwrap();
        [aad.as_slice(), &enc, &ct].concat()
    }

    #[test]
    fn malformed_inner_key_is_invalid_format() {
        let sk = SecretKey::generate().unwrap();
        let good = DataKey::generate().unwrap();
        let k = good.key.to_vec();
        let mut cases: Vec<Vec<u8>> = vec![
            [wire::header(Kind::K).as_slice(), &k].concat(),
            vec![0u8; 38],
            vec![1u8; 10],
            vec![],
        ];
        cases[0][4] = 9; // version
        let mut wrong_suite = [wire::header(Kind::K).as_slice(), &k].concat();
        wrong_suite[5] = 1;
        cases.push(wrong_suite);
        for inner in cases {
            let w = wrapped_with_payload(&sk, &inner);
            assert_eq!(
                DataKey::unwrap(&w, &sk).unwrap_err().code(),
                ErrorCode::InvalidFormat
            );
        }
        let ok = wrapped_with_payload(&sk, &[wire::header(Kind::K).as_slice(), &k].concat());
        assert_eq!(DataKey::unwrap(&ok, &sk).unwrap().id(), good.id());
    }

    #[test]
    fn key_id_equality_and_hex() {
        let a = KeyId::from_hex(&"ab".repeat(16)).unwrap();
        assert_eq!(a, KeyId::from_bytes([0xab; 16]));
        assert_ne!(a, KeyId::from_bytes([0xac; 16]));
        assert_eq!(a.to_string(), "ab".repeat(16));
    }
}
