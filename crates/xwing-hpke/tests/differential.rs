//! Acceptance 3: differential conformance against RustCrypto `hpke` (dev-only oracle).
//! The info/aad/derivation constructions below are written independently from Contract 00.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use hpke::aead::ChaCha20Poly1305 as HpkeCp;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use sha2::{Digest, Sha256};
use xwing_hpke::http;
use xwing_hpke::{Keyring, PublicKey, SecretKey};

type Sk = <XWing as Kem>::PrivateKey;
type Pk = <XWing as Kem>::PublicKey;
type Enc = <XWing as Kem>::EncappedKey;

const NOW: u64 = 1_700_000_000;

fn lp(x: &[u8]) -> Vec<u8> {
    let mut v = (x.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(x);
    v
}

fn parts(sk: &SecretKey) -> (Sk, Pk, [u8; 16]) {
    let s = sk.to_bytes();
    assert_eq!(&s[..6], &[0x50, 0x51, 0x45, 0x53, 1, 1]);
    let rsk = Sk::from_bytes(&s[6..]).unwrap();
    let rpk = Pk::from_bytes(&sk.public_key().to_bytes()[6..]).unwrap();
    let mut h = Sha256::new();
    h.update(b"xwing-hpke/v1/key-id");
    h.update([1u8]);
    h.update(rpk.to_bytes());
    let kid: [u8; 16] = h.finalize()[..16].try_into().unwrap();
    (rsk, rpk, kid)
}

fn m_info_aad(kid: &[u8; 16], aad: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let info = [b"xwing-hpke/v1/seal".as_slice(), &lp(ctx)].concat();
    let aad2 = [&[0x50, 0x51, 0x45, 0x4d, 1, 1][..], kid, &lp(aad)].concat();
    (info, aad2)
}

#[test]
fn core_public_key_equals_oracle_sk_to_pk_and_key_id() {
    for _ in 0..4 {
        let sk = SecretKey::generate().unwrap();
        let (rsk, rpk, kid) = parts(&sk);
        assert_eq!(
            XWing::sk_to_pk(&rsk).to_bytes().as_slice(),
            &sk.public_key().to_bytes()[6..]
        );
        assert_eq!(rpk.to_bytes().len(), 1216);
        assert_eq!(sk.id().as_bytes(), &kid);
    }
}

#[test]
fn core_seal_opens_with_oracle() {
    let sk = SecretKey::generate().unwrap();
    let (rsk, _, kid) = parts(&sk);
    let m = sk
        .public_key()
        .seal(b"differential", b"the aad", b"the context")
        .unwrap();
    assert_eq!(&m[6..22], &kid);
    let enc = Enc::from_bytes(&m[22..1142]).unwrap();
    let (info, aad2) = m_info_aad(&kid, b"the aad", b"the context");
    let pt = hpke::single_shot_open::<HpkeCp, HkdfSha256, XWing>(
        &OpModeR::Base,
        &rsk,
        &enc,
        &info,
        &m[1142..],
        &aad2,
    )
    .unwrap();
    assert_eq!(pt, b"differential");
}

#[test]
fn oracle_seal_opens_with_core() {
    let sk = SecretKey::generate().unwrap();
    let (_, rpk, kid) = parts(&sk);
    let (info, aad2) = m_info_aad(&kid, b"aad", b"ctx");
    let (enc, ct) = hpke::single_shot_seal::<HpkeCp, HkdfSha256, XWing>(
        &OpModeS::Base,
        &rpk,
        &info,
        b"from the oracle",
        &aad2,
    )
    .unwrap();
    let m = [
        &[0x50, 0x51, 0x45, 0x4d, 1, 1][..],
        &kid,
        enc.to_bytes().as_slice(),
        &ct,
    ]
    .concat();
    assert_eq!(sk.open(&m, b"aad", b"ctx").unwrap(), b"from the oracle");
    assert!(sk.open(&m, b"aad", b"other").is_err());
}

#[test]
fn wrapped_data_key_matches_oracle_construction() {
    let sk = SecretKey::generate().unwrap();
    let (rsk, _, kid) = parts(&sk);
    let dk = xwing_hpke::DataKey::generate().unwrap();
    let w = dk.wrap(sk.public_key()).unwrap();
    let aad = [&[0x50, 0x51, 0x45, 0x57, 1, 1][..], &kid].concat();
    assert_eq!(&w[..22], aad.as_slice());
    let enc = Enc::from_bytes(&w[22..1142]).unwrap();
    let k = hpke::single_shot_open::<HpkeCp, HkdfSha256, XWing>(
        &OpModeR::Base,
        &rsk,
        &enc,
        b"xwing-hpke/v1/wrap-data-key",
        &w[1142..],
        &aad,
    )
    .unwrap();
    assert_eq!(&k[..6], &[0x50, 0x51, 0x45, 0x4b, 1, 2]);
    // data-key id is SHA256(domain || key)[..16]
    let mut h = Sha256::new();
    h.update(b"xwing-hpke/v1/data-key-id");
    h.update(&k[6..]);
    assert_eq!(&h.finalize()[..16], dk.id().as_bytes());
}

fn response_key_nonce(secret: &[u8], enc: &[u8], nonce: &[u8]) -> ([u8; 32], [u8; 12]) {
    let hk = Hkdf::<Sha256>::new(Some(&[enc, nonce].concat()), secret);
    let mut key = [0u8; 32];
    let mut n = [0u8; 12];
    hk.expand(b"xwing-hpke/v1 response key", &mut key).unwrap();
    hk.expand(b"xwing-hpke/v1 response nonce", &mut n).unwrap();
    (key, n)
}

#[test]
fn http_round_trip_with_oracle_client() {
    let sk = SecretKey::generate().unwrap();
    let ring = Keyring::from_text(&sk.to_text()).unwrap();
    let (_, rpk, kid) = parts(&sk);

    // client built with RustCrypto setup_sender and the section 8 derivation
    let (enc, mut ctx) = hpke::setup_sender::<HpkeCp, HkdfSha256, XWing>(
        &OpModeS::Base,
        &rpk,
        b"xwing-hpke/v1/http-request",
    )
    .unwrap();
    let rid = [0x42u8; 16];
    let prefix = [
        &[0x50, 0x51, 0x45, 0x51, 1, 1][..],
        &kid,
        &NOW.to_be_bytes(),
        &rid,
    ]
    .concat();
    let aad2 = [prefix.as_slice(), &lp(b"POST"), &lp(b"/v1/x?y=1")].concat();
    let plain = [lp(b"application/json"), b"{\"k\":true}".to_vec()].concat();
    let ct = ctx.seal(&plain, &aad2).unwrap();
    let enc_bytes = enc.to_bytes();
    let q = [prefix.as_slice(), enc_bytes.as_slice(), &ct].concat();
    let mut secret = [0u8; 32];
    ctx.export(b"xwing-hpke/v1/http-response", &mut secret)
        .unwrap();

    let opened = http::open_request(&ring, "POST", "/v1/x?y=1", &q, NOW, 300).unwrap();
    assert_eq!(
        (opened.content_type.as_str(), opened.body.as_slice()),
        ("application/json", &b"{\"k\":true}"[..])
    );
    assert_eq!(opened.request_id, rid);

    let r = opened.sealer.seal(200, "text/plain", b"pong").unwrap();
    assert_eq!(&r[..6], &[0x50, 0x51, 0x45, 0x52, 1, 1]);
    let (key, nonce) = response_key_nonce(&secret, enc_bytes.as_slice(), &r[6..38]);
    let aad = [&r[..38], &200u16.to_be_bytes()[..]].concat();
    let pt = ChaCha20Poly1305::new((&key).into())
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &r[38..],
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(pt, [lp(b"text/plain"), b"pong".to_vec()].concat());
}

#[test]
fn http_round_trip_with_oracle_server() {
    let sk = SecretKey::generate().unwrap();
    let (rsk, _, _) = parts(&sk);
    let (q, opener) =
        http::seal_request(sk.public_key(), "put", "/r", "text/plain", b"hello", NOW).unwrap();

    let enc = Enc::from_bytes(&q[46..1166]).unwrap();
    let mut ctx = hpke::setup_receiver::<HpkeCp, HkdfSha256, XWing>(
        &OpModeR::Base,
        &rsk,
        &enc,
        b"xwing-hpke/v1/http-request",
    )
    .unwrap();
    let aad2 = [&q[..46], &lp(b"PUT")[..], &lp(b"/r")].concat();
    let plain = ctx.open(&q[1166..], &aad2).unwrap();
    assert_eq!(plain, [lp(b"text/plain"), b"hello".to_vec()].concat());
    let mut secret = [0u8; 32];
    ctx.export(b"xwing-hpke/v1/http-response", &mut secret)
        .unwrap();

    // response built with the section 8 derivation
    let response_nonce = [7u8; 32];
    let (key, nonce) = response_key_nonce(&secret, &q[46..1166], &response_nonce);
    let header = [0x50, 0x51, 0x45, 0x52, 1, 1];
    let aad = [&header[..], &response_nonce, &418u16.to_be_bytes()].concat();
    let ct = ChaCha20Poly1305::new((&key).into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &[lp(b"x/y"), b"teapot".to_vec()].concat(),
                aad: &aad,
            },
        )
        .unwrap();
    let r = [&header[..], &response_nonce, &ct].concat();
    assert_eq!(
        opener.open(418, &r).unwrap(),
        ("x/y".to_string(), b"teapot".to_vec())
    );
}

#[test]
fn core_keys_parse_in_oracle() {
    // sanity: a public key accepted by the core parses in the oracle
    let sk = SecretKey::generate().unwrap();
    assert!(Pk::from_bytes(&sk.public_key().to_bytes()[6..]).is_ok());
    assert!(PublicKey::from_bytes(&sk.public_key().to_bytes()).is_ok());
}

/// Independent rebuild of the section 8 server side: decrypts `q` with the oracle and answers
/// with `payload` as the authenticated plaintext of `R`.
fn oracle_response(q: &[u8], rsk: &Sk, status: u16, payload: &[u8]) -> Vec<u8> {
    let enc = Enc::from_bytes(&q[46..1166]).unwrap();
    let ctx = hpke::setup_receiver::<HpkeCp, HkdfSha256, XWing>(
        &OpModeR::Base,
        rsk,
        &enc,
        b"xwing-hpke/v1/http-request",
    )
    .unwrap();
    let mut secret = [0u8; 32];
    ctx.export(b"xwing-hpke/v1/http-response", &mut secret)
        .unwrap();
    let response_nonce = [9u8; 32];
    let (key, nonce) = response_key_nonce(&secret, &q[46..1166], &response_nonce);
    let header = [0x50, 0x51, 0x45, 0x52, 1, 1];
    let aad = [&header[..], &response_nonce, &status.to_be_bytes()].concat();
    let ct = ChaCha20Poly1305::new((&key).into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .unwrap();
    [&header[..], &response_nonce, &ct].concat()
}

#[test]
fn response_with_malformed_content_type_is_invalid_format() {
    let sk = SecretKey::generate().unwrap();
    let (rsk, _, _) = parts(&sk);
    let long = lp("a".repeat(256).as_bytes());
    for payload in [
        vec![],
        vec![0, 0, 0, 9, b'a'],
        [lp(b"a\r\nInjected: 1"), b"body".to_vec()].concat(),
        [lp(&[0xff, 0xfe]), b"body".to_vec()].concat(),
        [long, b"body".to_vec()].concat(),
    ] {
        let (q, opener) = http::seal_request(sk.public_key(), "GET", "/", "", b"", NOW).unwrap();
        let r = oracle_response(&q, &rsk, 200, &payload);
        assert_eq!(
            opener.open(200, &r).unwrap_err().code(),
            xwing_hpke::ErrorCode::InvalidFormat,
            "{payload:?}"
        );
    }
    let (q, opener) = http::seal_request(sk.public_key(), "GET", "/", "", b"", NOW).unwrap();
    let r = oracle_response(&q, &rsk, 200, &[lp(b"t/t"), b"ok".to_vec()].concat());
    assert_eq!(
        opener.open(200, &r).unwrap(),
        ("t/t".to_string(), b"ok".to_vec())
    );
}

/// Section 7 AAD, written from the contract text: `header || kid || lp(context) || lp(aad)`.
fn f_aad(kid: &[u8], context: &[u8], aad: &[u8]) -> Vec<u8> {
    [
        &[0x50, 0x51, 0x45, 0x46, 1, 2][..],
        kid,
        &lp(context),
        &lp(aad),
    ]
    .concat()
}

#[test]
fn field_message_matches_independent_xchacha_construction() {
    use chacha20poly1305::XChaCha20Poly1305;
    let sk = SecretKey::generate().unwrap();
    let dk = xwing_hpke::DataKey::generate().unwrap();
    // recover the raw key through the section 5 wrapping, opened with the oracle
    let (rsk, _, _) = parts(&sk);
    let w = dk.wrap(sk.public_key()).unwrap();
    let enc = Enc::from_bytes(&w[22..1142]).unwrap();
    let k = hpke::single_shot_open::<HpkeCp, HkdfSha256, XWing>(
        &OpModeR::Base,
        &rsk,
        &enc,
        b"xwing-hpke/v1/wrap-data-key",
        &w[1142..],
        &w[..22],
    )
    .unwrap();
    let key = &k[6..];
    let kid = dk.id();

    // core encrypts, a separate XChaCha20Poly1305 instance decrypts
    let f = dk
        .encrypt(b"field value", b"the aad", b"the context")
        .unwrap();
    assert_eq!(&f[..6], &[0x50, 0x51, 0x45, 0x46, 1, 2]);
    assert_eq!(&f[6..22], kid.as_bytes());
    let aad = f_aad(kid.as_bytes(), b"the context", b"the aad");
    let c = XChaCha20Poly1305::new(<&[u8; 32]>::try_from(key).unwrap().into());
    let pt = c
        .decrypt(
            <&[u8; 24]>::try_from(&f[22..46]).unwrap().into(),
            Payload {
                msg: &f[46..],
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(pt, b"field value");

    // a separate instance encrypts with a 24-byte nonce, core decrypts
    let nonce = [0x24u8; 24];
    let aad = f_aad(kid.as_bytes(), b"ctx", b"");
    let ct = c
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: b"from the oracle",
                aad: &aad,
            },
        )
        .unwrap();
    let f = [
        &[0x50, 0x51, 0x45, 0x46, 1, 2][..],
        kid.as_bytes(),
        &nonce,
        &ct,
    ]
    .concat();
    assert_eq!(dk.decrypt(&f, b"", b"ctx").unwrap(), b"from the oracle");
    // context and aad are separate, ordered fields
    assert!(dk.decrypt(&f, b"ctx", b"").is_err());
}

#[test]
fn empty_context_and_empty_aad_match_oracle() {
    let sk = SecretKey::generate().unwrap();
    let (rsk, rpk, kid) = parts(&sk);
    let m = sk.public_key().seal(b"empty context", b"", b"").unwrap();
    let enc = Enc::from_bytes(&m[22..1142]).unwrap();
    let (info, aad2) = m_info_aad(&kid, b"", b"");
    assert_eq!(
        info,
        [b"xwing-hpke/v1/seal".as_slice(), &[0, 0, 0, 0]].concat()
    );
    let pt = hpke::single_shot_open::<HpkeCp, HkdfSha256, XWing>(
        &OpModeR::Base,
        &rsk,
        &enc,
        &info,
        &m[1142..],
        &aad2,
    )
    .unwrap();
    assert_eq!(pt, b"empty context");
    let (enc, ct) = hpke::single_shot_seal::<HpkeCp, HkdfSha256, XWing>(
        &OpModeS::Base,
        &rpk,
        &info,
        b"back",
        &aad2,
    )
    .unwrap();
    let m = [
        &[0x50, 0x51, 0x45, 0x4d, 1, 1][..],
        &kid,
        enc.to_bytes().as_slice(),
        &ct,
    ]
    .concat();
    assert_eq!(sk.open(&m, b"", b"").unwrap(), b"back");
}
