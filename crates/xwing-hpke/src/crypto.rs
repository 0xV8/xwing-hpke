//! The only module that calls cryptographic primitives. Everything else composes these.

use crate::error::{Error, ErrorCode, Result, coded};
use crate::wire::{self, ENC_LEN, PK_LEN, SEED_LEN};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Context, Hpke, HpkeError, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_libcrux::HpkeLibcrux;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// HPKE context of the libcrux backend.
pub(crate) type HpkeContext = Context<HpkeLibcrux>;

/// ML-KEM-768 encapsulation key length (first part of the X-Wing public key).
const MLKEM768_PK_LEN: usize = 1184;

/// Builds the HPKE instance. Uses the fallible constructor: the panicking one would abort
/// the process when the OS RNG is unavailable.
fn hpke() -> Result<Hpke<HpkeLibcrux>> {
    let h = Hpke::<HpkeLibcrux>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    );
    coded(h, ErrorCode::RngFailure)
}

/// Maps a backend error: randomness failures are `rng_failure`; everything else becomes
/// `otherwise`.
pub(crate) fn map_hpke_error(e: &HpkeError, otherwise: ErrorCode) -> Error {
    match e {
        HpkeError::InsufficientRandomness => Error::new(ErrorCode::RngFailure),
        _ => Error::new(otherwise),
    }
}

/// Maps an encapsulation error: randomness failures are `rng_failure`, a rejected public key
/// is `invalid_key`, and anything else is `invalid_argument`.
pub(crate) fn map_encaps_error(e: &HpkeError) -> Error {
    match e {
        HpkeError::CryptoError(_) => Error::new(ErrorCode::InvalidKey),
        HpkeError::InsufficientRandomness => Error::new(ErrorCode::RngFailure),
        _ => Error::new(ErrorCode::InvalidArgument),
    }
}

/// `N` bytes from the OS CSPRNG, written in place into a zeroizing array. Never falls back.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0u8; N]);
    coded(getrandom::fill(&mut *b), ErrorCode::RngFailure)?;
    Ok(b)
}

/// Copies a fixed-size secret into a zeroizing array.
pub(crate) fn zeroizing_copy<const N: usize>(src: &[u8; N]) -> Zeroizing<[u8; N]> {
    let mut z = Zeroizing::new([0u8; N]);
    z.copy_from_slice(src);
    z
}

/// SHA-256 over the concatenation of `parts`.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// X-Wing public key for `seed` (deterministic key generation).
pub(crate) fn public_from_seed(seed: &[u8; SEED_LEN]) -> Result<Vec<u8>> {
    let derived = libcrux_kem::key_gen_derand(libcrux_kem::Algorithm::XWingKemDraft06, seed);
    let (_, pk) = coded(derived, ErrorCode::InvalidKey)?;
    Ok(pk.encode())
}

/// FIPS 203 section 7.2 modulus check of the ML-KEM-768 part of an X-Wing public key.
pub(crate) fn validate_public_key(pk: &[u8]) -> bool {
    use libcrux_ml_kem::mlkem768::{MlKem768PublicKey, validate_public_key};
    let key = pk
        .get(..MLKEM768_PK_LEN)
        .and_then(|k| MlKem768PublicKey::try_from(k).ok());
    pk.len() == PK_LEN && key.is_some_and(|k| validate_public_key(&k))
}

/// Converts a backend `Vec` to a fixed-size array; any other length is a backend defect.
fn fixed<const N: usize>(v: Vec<u8>) -> Result<[u8; N]> {
    coded(v.try_into(), ErrorCode::InvalidKey)
}

/// The AEAD backend's limit: plaintext and AAD must be at most 2^32 - 1 bytes. Larger input is
/// the caller's mistake (`invalid_argument`), never a key problem.
pub(crate) fn check_size(len: usize) -> Result<()> {
    wire::lp_len(len).map(|_| ())
}

/// Seals in an HPKE context; size and AEAD errors are `invalid_argument`.
pub(crate) fn seal_in_context(ctx: &mut HpkeContext, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    check_size(aad.len())?;
    check_size(pt.len())?;
    coded(ctx.seal(aad, pt), ErrorCode::InvalidArgument)
}

/// HPKE `SealBase`: key and randomness errors come from `setup_sender`, the AEAD step maps to
/// `invalid_argument`. Returns `(enc, ct)`.
pub(crate) fn hpke_seal(
    pk: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<([u8; ENC_LEN], Vec<u8>)> {
    let (enc, mut ctx) = setup_sender(pk, info)?;
    Ok((enc, seal_in_context(&mut ctx, aad, pt)?))
}

/// HPKE `OpenBase` with the X-Wing seed as private key.
pub(crate) fn hpke_open(
    seed: &[u8; SEED_LEN],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>> {
    let h = hpke()?;
    let sk = HpkePrivateKey::new(seed.to_vec());
    let opened = h.open(enc, &sk, info, aad, ct, None, None, None);
    opened.map_err(|e| map_hpke_error(&e, ErrorCode::DecryptionFailed))
}

/// HPKE `SetupBaseS`; returns `(enc, context)`.
pub(crate) fn setup_sender(pk: &[u8], info: &[u8]) -> Result<([u8; ENC_LEN], HpkeContext)> {
    let mut h = hpke()?;
    let setup = h.setup_sender(&HpkePublicKey::new(pk.to_vec()), info, None, None, None);
    let (enc, ctx) = setup.map_err(|e| map_encaps_error(&e))?;
    Ok((fixed(enc)?, ctx))
}

/// HPKE `SetupBaseR`.
pub(crate) fn setup_receiver(
    seed: &[u8; SEED_LEN],
    enc: &[u8],
    info: &[u8],
) -> Result<HpkeContext> {
    let h = hpke()?;
    let sk = HpkePrivateKey::new(seed.to_vec());
    let ctx = h.setup_receiver(enc, &sk, info, None, None, None);
    ctx.map_err(|e| map_hpke_error(&e, ErrorCode::DecryptionFailed))
}

/// Context export of `len` bytes.
pub(crate) fn export(ctx: &HpkeContext, label: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(coded(
        ctx.export(label, len),
        ErrorCode::InvalidArgument,
    )?))
}

/// XChaCha20-Poly1305 encryption.
pub(crate) fn xcp_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    check_size(aad.len())?;
    check_size(pt.len())?;
    let c = XChaCha20Poly1305::new(key.into());
    coded(
        c.encrypt(nonce.into(), Payload { msg: pt, aad }),
        ErrorCode::InvalidArgument,
    )
}

/// XChaCha20-Poly1305 decryption.
pub(crate) fn xcp_open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let c = XChaCha20Poly1305::new(key.into());
    coded(
        c.decrypt(nonce.into(), Payload { msg: ct, aad }),
        ErrorCode::DecryptionFailed,
    )
}

/// ChaCha20-Poly1305 encryption.
pub(crate) fn cp_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    check_size(aad.len())?;
    check_size(pt.len())?;
    let c = ChaCha20Poly1305::new(key.into());
    coded(
        c.encrypt(nonce.into(), Payload { msg: pt, aad }),
        ErrorCode::InvalidArgument,
    )
}

/// ChaCha20-Poly1305 decryption.
pub(crate) fn cp_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let c = ChaCha20Poly1305::new(key.into());
    coded(
        c.decrypt(nonce.into(), Payload { msg: ct, aad }),
        ErrorCode::DecryptionFailed,
    )
}

/// Response key and nonce (Contract 00 section 8).
pub(crate) fn response_key_nonce(
    secret: &[u8],
    enc: &[u8; ENC_LEN],
    response_nonce: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12])> {
    let salt = [enc.as_slice(), response_nonce.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(Some(&salt), secret);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    let key_out = hk.expand(b"xwing-hpke/v1 response key", &mut *key);
    coded(key_out, ErrorCode::InvalidArgument)?;
    let nonce_out = hk.expand(b"xwing-hpke/v1 response nonce", &mut nonce);
    coded(nonce_out, ErrorCode::InvalidArgument)?;
    Ok((key, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_pk() -> (Zeroizing<[u8; SEED_LEN]>, Vec<u8>) {
        let seed = random::<SEED_LEN>().unwrap();
        let pk = public_from_seed(&seed).unwrap();
        (seed, pk)
    }

    #[test]
    fn primitives_report_stable_codes() {
        let (seed, pk) = valid_pk();
        assert_eq!(pk.len(), PK_LEN);
        let (enc, ct) = hpke_seal(&pk, b"info", b"aad", b"pt").unwrap();
        assert_eq!(hpke_open(&seed, &enc, b"info", b"aad", &ct).unwrap(), b"pt");
        assert_eq!(
            hpke_open(&seed, &enc, b"info", b"AAD", &ct)
                .unwrap_err()
                .code(),
            ErrorCode::DecryptionFailed
        );
        assert_eq!(
            hpke_open(&seed, &enc[..5], b"info", b"aad", &ct)
                .unwrap_err()
                .code(),
            ErrorCode::DecryptionFailed
        );
        assert_eq!(
            setup_receiver(&seed, &enc[..5], b"info")
                .err()
                .unwrap()
                .code(),
            ErrorCode::DecryptionFailed
        );
        assert_eq!(
            hpke_seal(&pk[..10], b"i", b"a", b"p").unwrap_err().code(),
            ErrorCode::InvalidKey
        );
        assert_eq!(
            setup_sender(&pk[..10], b"i").err().unwrap().code(),
            ErrorCode::InvalidKey
        );
        let (_, ctx) = setup_sender(&pk, b"i").unwrap();
        assert_eq!(export(&ctx, b"l", 32).unwrap().len(), 32);
        assert_eq!(
            export(&ctx, b"l", 1 << 20).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn x25519_low_order_public_key_is_rejected_as_invalid_key() {
        // ML-KEM half valid, X25519 half the all-zero (low order) point: the backend refuses.
        let (_, mut pk) = valid_pk();
        pk[1184..].fill(0);
        assert!(validate_public_key(&pk));
        assert_eq!(
            hpke_seal(&pk, b"i", b"a", b"p").unwrap_err().code(),
            ErrorCode::InvalidKey
        );
        assert_eq!(
            setup_sender(&pk, b"i").err().unwrap().code(),
            ErrorCode::InvalidKey
        );
    }

    #[test]
    fn backend_errors_map_to_stable_codes() {
        let all = [
            HpkeError::OpenError,
            HpkeError::InvalidConfig,
            HpkeError::InvalidInput,
            HpkeError::UnknownMode,
            HpkeError::InconsistentPsk,
            HpkeError::MissingPsk,
            HpkeError::UnnecessaryPsk,
            HpkeError::InsecurePsk,
            HpkeError::CryptoError("x".into()),
            HpkeError::MessageLimitReached,
            HpkeError::InsufficientRandomness,
        ];
        for e in &all {
            let rng = matches!(e, HpkeError::InsufficientRandomness);
            let open = map_hpke_error(e, ErrorCode::DecryptionFailed).code();
            assert_eq!(
                open,
                if rng {
                    ErrorCode::RngFailure
                } else {
                    ErrorCode::DecryptionFailed
                },
                "{e:?}"
            );
            let enc = map_encaps_error(e).code();
            let expected = match e {
                HpkeError::InsufficientRandomness => ErrorCode::RngFailure,
                HpkeError::CryptoError(_) => ErrorCode::InvalidKey,
                _ => ErrorCode::InvalidArgument,
            };
            assert_eq!(enc, expected, "{e:?}");
        }
    }

    #[test]
    fn oversized_input_is_invalid_argument_not_invalid_key() {
        // no allocation: only the length check is exercised
        assert!(check_size(0).is_ok());
        assert!(check_size(u32::MAX as usize).is_ok());
        for len in [u32::MAX as usize + 1, usize::MAX] {
            assert_eq!(
                check_size(len).unwrap_err().code(),
                ErrorCode::InvalidArgument
            );
        }
        // a successful seal goes through the same context path as the HTTP request
        let (_, pk) = valid_pk();
        let (_, mut ctx) = setup_sender(&pk, b"i").unwrap();
        assert!(seal_in_context(&mut ctx, b"a", b"p").is_ok());
        // the AEAD-step error mapping is invalid_argument (the backend refusing is not a key error)
        let aead_refusal: Result<()> = coded(
            Err::<(), _>(HpkeError::CryptoError("aead".into())),
            ErrorCode::InvalidArgument,
        );
        assert_eq!(aead_refusal.unwrap_err().code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn aead_helpers() {
        let (k, n24, n12) = ([1u8; 32], [2u8; 24], [3u8; 12]);
        let ct = xcp_seal(&k, &n24, b"a", b"hello").unwrap();
        assert_eq!(xcp_open(&k, &n24, b"a", &ct).unwrap(), b"hello");
        assert_eq!(
            xcp_open(&k, &n24, b"b", &ct).unwrap_err().code(),
            ErrorCode::DecryptionFailed
        );
        let ct = cp_seal(&k, &n12, b"a", b"hello").unwrap();
        assert_eq!(cp_open(&k, &n12, b"a", &ct).unwrap(), b"hello");
        assert_eq!(
            cp_open(&k, &n12, b"b", &ct).unwrap_err().code(),
            ErrorCode::DecryptionFailed
        );
        assert_eq!(sha256(&[b"a", b"bc"]), sha256(&[b"abc"]));
        let (key, nonce) = response_key_nonce(&[9; 32], &[0; ENC_LEN], &[1; 32]).unwrap();
        assert_ne!(key.as_slice()[..12], nonce);
        assert_eq!(*zeroizing_copy(&[5u8; 4]), [5u8; 4]);
        assert_eq!(fixed::<2>(vec![1, 2]).unwrap(), [1, 2]);
        assert_eq!(
            fixed::<2>(vec![1]).unwrap_err().code(),
            ErrorCode::InvalidKey
        );
    }

    #[test]
    fn mlkem_modulus_check() {
        let (_, mut pk) = valid_pk();
        assert!(validate_public_key(&pk));
        assert!(!validate_public_key(&pk[..PK_LEN - 1]));
        assert!(!validate_public_key(&pk[..10]));
        pk[0] = 0xff;
        pk[1] |= 0x0f;
        assert!(!validate_public_key(&pk));
    }
}
