//! Acceptance 1, 2, 6, 7: round trips, error codes, key validation, Debug hygiene.

use xwing_hpke::http::{self, MemoryReplayStore};
use xwing_hpke::{DataKey, ErrorCode, KeyId, Keyring, PublicKey, SecretKey, encode_aad, inspect};

fn code<T: std::fmt::Debug>(r: xwing_hpke::Result<T>) -> ErrorCode {
    r.unwrap_err().code()
}

#[test]
fn key_round_trips_binary_and_text() {
    let sk = SecretKey::generate().unwrap();
    let bytes = sk.to_bytes();
    assert_eq!(bytes.len(), 38);
    assert_eq!(&bytes[..6], b"PQE\x53\x01\x01");
    let again = SecretKey::from_bytes(&bytes).unwrap();
    assert_eq!(again.id(), sk.id());
    assert_eq!(again.public_key(), sk.public_key());
    assert_eq!(SecretKey::from_text(&sk.to_text()).unwrap().id(), sk.id());
    assert!(sk.to_text().starts_with("pqe1sk:"));

    let pk = sk.public_key();
    let pb = pk.to_bytes();
    assert_eq!(pb.len(), 1222);
    assert_eq!(PublicKey::from_bytes(&pb).unwrap(), *pk);
    assert!(pk.to_text().starts_with("pqe1pk:"));
    assert_eq!(PublicKey::from_text(&pk.to_text()).unwrap().id(), sk.id());

    let id = sk.id();
    assert_eq!(id.to_string().len(), 32);
    assert_eq!(KeyId::from_hex(&id.to_string()).unwrap(), id);
    assert_eq!(KeyId::from_bytes(*id.as_bytes()), id);
    let set: std::collections::HashSet<KeyId> = [id, id, KeyId::from_bytes([0; 16])].into();
    assert_eq!(set.len(), 2);
    assert_eq!(id.as_bytes().len(), 16);
    assert!(format!("{id:?}").contains(&id.to_string()));
    assert_ne!(SecretKey::generate().unwrap().id(), id);
}

#[test]
fn key_id_hex_validation() {
    for bad in ["", "zz", &"A".repeat(32), &"0".repeat(31), &"0".repeat(33)] {
        assert_eq!(
            code(KeyId::from_hex(bad)),
            ErrorCode::InvalidArgument,
            "{bad}"
        );
    }
    assert!(KeyId::from_hex(&"0123456789abcdef".repeat(2)).is_ok());
}

#[test]
fn sealed_message_round_trip() {
    let sk = SecretKey::generate().unwrap();
    for pt in [&b""[..], b"hello", &[7u8; 5000]] {
        let m = sk.public_key().seal(pt, b"aad", b"ctx").unwrap();
        assert!(m.len() >= 1158);
        assert_eq!(&m[..6], b"PQE\x4d\x01\x01");
        assert_eq!(sk.open(&m, b"aad", b"ctx").unwrap(), pt);
    }
}

#[test]
fn data_key_round_trips() {
    let sk = SecretKey::generate().unwrap();
    let dk = DataKey::generate().unwrap();
    let w = dk.wrap(sk.public_key()).unwrap();
    assert_eq!(w.len(), 1196);
    assert_eq!(DataKey::unwrap(&w, &sk).unwrap().id(), dk.id());
    let wt = dk.wrap_text(sk.public_key()).unwrap();
    assert!(wt.starts_with("pqe1wk:"));
    assert_eq!(DataKey::unwrap_text(&wt, &sk).unwrap().id(), dk.id());

    let f = dk.encrypt(b"field", b"aad", b"ctx").unwrap();
    assert_eq!(&f[..6], b"PQE\x46\x01\x02");
    assert_eq!(dk.decrypt(&f, b"aad", b"ctx").unwrap(), b"field");
    assert_eq!(
        dk.decrypt(&dk.encrypt(b"", b"", b"").unwrap(), b"", b"")
            .unwrap(),
        b""
    );
}

#[test]
fn keyring_rotation_and_text_forms() {
    let old = SecretKey::generate().unwrap();
    let new = SecretKey::generate().unwrap();
    let old_only = Keyring::from_text(&old.to_text()).unwrap();
    let m_old = old_only.encrypt(b"old data", b"a", b"c").unwrap();
    assert_eq!(m_old[3], b'M');

    // rotation: the new key goes first, the old one stays for decryption
    let ring = Keyring::from_text(&format!(
        "{},{}",
        new.to_text().as_str(),
        old.to_text().as_str()
    ))
    .unwrap();
    assert_eq!(ring.primary_public_key().unwrap().id(), new.id());
    assert_eq!(ring.public_keys().len(), 2);
    assert_eq!(ring.public_keys()[1].id(), old.id());
    assert_eq!(ring.decrypt(&m_old, b"a", b"c").unwrap(), b"old data");
    let m_new = ring.encrypt(b"new data", b"a", b"c").unwrap();
    assert_eq!(new.open(&m_new, b"a", b"c").unwrap(), b"new data");
    assert_eq!(code(old.open(&m_new, b"a", b"c")), ErrorCode::UnknownKey);
    assert!(ring.secret_key(&old.id()).is_some());
    let always_m = ring.seal(b"x", b"", b"").unwrap();
    assert_eq!(always_m[3], b'M');

    // data keys: F is preferred, M data stays readable
    let dk = DataKey::generate().unwrap();
    let wk = dk.wrap_text(new.public_key()).unwrap();
    let text = format!(
        "{}\n{} {}\t{}",
        wk.as_str(),
        new.to_text().as_str(),
        old.to_text().as_str(),
        ring.public_keys()[0].to_text()
    );
    assert_eq!(code(Keyring::from_text(&text)), ErrorCode::InvalidArgument); // duplicate pk of `new`
    let text = format!(
        "{}\n{} {}",
        wk.as_str(),
        new.to_text().as_str(),
        old.to_text().as_str()
    );
    let ring2 = Keyring::from_text(&text).unwrap();
    let f = ring2.encrypt(b"field", b"a", b"c").unwrap();
    assert_eq!(f[3], b'F');
    assert_eq!(ring2.decrypt(&f, b"a", b"c").unwrap(), b"field");
    assert_eq!(ring2.decrypt(&m_old, b"a", b"c").unwrap(), b"old data");
    let t = ring2.encrypt_text(b"field", b"a", b"c").unwrap();
    assert!(t.starts_with("pqe1f:"));
    assert_eq!(ring2.decrypt_text(&t, b"a", b"c").unwrap(), b"field");
    let t = ring.encrypt_text(b"sealed", b"a", b"c").unwrap();
    assert!(t.starts_with("pqe1m:"));
    assert_eq!(ring.decrypt_text(&t, b"a", b"c").unwrap(), b"sealed");

    // a data key from an older primary still decrypts after rotation (new data key first)
    let dk2 = DataKey::generate().unwrap();
    let mut ring3 = Keyring::new();
    ring3.add_secret_key(new.clone()).unwrap();
    ring3.add_data_key(dk.clone()).unwrap();
    let f_old = ring3.encrypt(b"before", b"", b"").unwrap();
    let mut rotated = Keyring::new();
    rotated.add_secret_key(new.clone()).unwrap();
    rotated.add_data_key(dk2.clone()).unwrap();
    rotated.add_data_key(dk.clone()).unwrap();
    assert_eq!(rotated.decrypt(&f_old, b"", b"").unwrap(), b"before");
    assert_eq!(
        code(ring3.decrypt(&rotated.encrypt(b"after", b"", b"").unwrap(), b"", b"")),
        ErrorCode::UnknownKey
    );

    // builder API with wrapped keys
    let mut ring4 = Keyring::new();
    ring4.add_public_key(new.public_key().clone()).unwrap();
    assert_eq!(
        code(ring4.add_wrapped_data_key(&dk.wrap(new.public_key()).unwrap())),
        ErrorCode::UnknownKey
    );
    ring4.add_secret_key(old.clone()).unwrap();
    assert_eq!(
        code(ring4.add_public_key(old.public_key().clone())),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        code(ring4.add_secret_key(new.clone())),
        ErrorCode::InvalidArgument
    );
}

#[test]
fn keyring_errors() {
    let sk = SecretKey::generate().unwrap();
    let empty = Keyring::new();
    assert!(empty.primary_public_key().is_none());
    assert_eq!(
        code(empty.encrypt(b"x", b"", b"")),
        ErrorCode::InvalidArgument
    );
    assert_eq!(code(empty.seal(b"x", b"", b"")), ErrorCode::InvalidArgument);
    assert!(Keyring::from_text("").unwrap().public_keys().is_empty());
    assert!(
        Keyring::from_text(" , ,\n")
            .unwrap()
            .public_keys()
            .is_empty()
    );
    assert_eq!(
        code(Keyring::from_text("pqe1m:AAAA")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(Keyring::from_text("garbage")),
        ErrorCode::InvalidFormat
    );
    let sk_text = sk.to_text();
    assert_eq!(
        code(Keyring::from_text(&format!("{0},{0}", sk_text.as_str()))),
        ErrorCode::InvalidArgument
    );
    let dk = DataKey::generate().unwrap();
    let wk = dk.wrap_text(sk.public_key()).unwrap();
    assert_eq!(code(Keyring::from_text(&wk)), ErrorCode::UnknownKey);
    assert_eq!(
        code(Keyring::from_text(&format!(
            "{0} {1} {1}",
            sk_text.as_str(),
            wk
        ))),
        ErrorCode::InvalidArgument
    );

    // public-only rings cannot decrypt
    let pub_ring = Keyring::from_text(&sk.public_key().to_text()).unwrap();
    let m = pub_ring.encrypt(b"x", b"", b"").unwrap();
    assert_eq!(code(pub_ring.decrypt(&m, b"", b"")), ErrorCode::UnknownKey);
    // and a ring cannot decrypt non-message kinds
    assert_eq!(
        code(pub_ring.decrypt(&sk.to_bytes(), b"", b"")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(pub_ring.decrypt(b"", b"", b"")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(pub_ring.decrypt_text("pqe1sk:AAAA", b"", b"")),
        ErrorCode::InvalidFormat
    );
    // a data key unknown to the ring
    let f = dk.encrypt(b"x", b"", b"").unwrap();
    assert_eq!(
        code(
            Keyring::from_text(&sk.to_text())
                .unwrap()
                .decrypt(&f, b"", b"")
        ),
        ErrorCode::UnknownKey
    );
}

#[test]
fn negative_paths_return_contract_codes() {
    let sk = SecretKey::generate().unwrap();
    let other = SecretKey::generate().unwrap();
    let pk = sk.public_key();
    let m = pk.seal(b"secret", b"aad", b"ctx").unwrap();

    // invalid_format
    assert_eq!(
        code(sk.open(&m[..100], b"aad", b"ctx")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(sk.open(&m[..1157], b"aad", b"ctx")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(code(sk.open(b"", b"aad", b"ctx")), ErrorCode::InvalidFormat);
    assert_eq!(
        code(SecretKey::from_bytes(&pk.to_bytes())),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(PublicKey::from_text("pqe1sk:AAAA")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(SecretKey::from_text(&format!("{}=", sk.to_text().as_str()))),
        ErrorCode::InvalidFormat
    );
    assert_eq!(
        code(SecretKey::from_text(&format!(
            "{}\n",
            sk.to_text().as_str()
        ))),
        ErrorCode::InvalidFormat
    );
    // unsupported_version / unsupported_suite
    let mut v = m.clone();
    v[4] = 2;
    assert_eq!(
        code(sk.open(&v, b"aad", b"ctx")),
        ErrorCode::UnsupportedVersion
    );
    let mut s = m.clone();
    s[5] = 9;
    assert_eq!(
        code(sk.open(&s, b"aad", b"ctx")),
        ErrorCode::UnsupportedSuite
    );
    let mut skb = sk.to_bytes().to_vec();
    skb[5] = 2;
    assert_eq!(
        code(SecretKey::from_bytes(&skb)),
        ErrorCode::UnsupportedSuite
    );
    // unknown_key
    assert_eq!(code(other.open(&m, b"aad", b"ctx")), ErrorCode::UnknownKey);
    let dk = DataKey::generate().unwrap();
    let w = dk.wrap(pk).unwrap();
    assert_eq!(code(DataKey::unwrap(&w, &other)), ErrorCode::UnknownKey);
    let f = dk.encrypt(b"x", b"", b"").unwrap();
    assert_eq!(
        code(DataKey::generate().unwrap().decrypt(&f, b"", b"")),
        ErrorCode::UnknownKey
    );
    // decryption_failed: wrong aad, wrong context, tamper
    assert_eq!(
        code(sk.open(&m, b"other", b"ctx")),
        ErrorCode::DecryptionFailed
    );
    assert_eq!(
        code(sk.open(&m, b"aad", b"other")),
        ErrorCode::DecryptionFailed
    );
    let mut t = m.clone();
    *t.last_mut().unwrap() ^= 1;
    assert_eq!(
        code(sk.open(&t, b"aad", b"ctx")),
        ErrorCode::DecryptionFailed
    );
    let mut t = w.clone();
    *t.last_mut().unwrap() ^= 1;
    assert_eq!(code(DataKey::unwrap(&t, &sk)), ErrorCode::DecryptionFailed);
    assert_eq!(code(dk.decrypt(&f, b"x", b"")), ErrorCode::DecryptionFailed);
    assert_eq!(code(dk.decrypt(&f, b"", b"x")), ErrorCode::DecryptionFailed);
    let mut t = f.clone();
    *t.last_mut().unwrap() ^= 1;
    assert_eq!(code(dk.decrypt(&t, b"", b"")), ErrorCode::DecryptionFailed);
    // aad/context are not interchangeable
    let swapped = dk.encrypt(b"x", b"A", b"B").unwrap();
    assert_eq!(
        code(dk.decrypt(&swapped, b"B", b"A")),
        ErrorCode::DecryptionFailed
    );
    // wrong kind where another is expected
    assert_eq!(code(DataKey::unwrap(&m, &sk)), ErrorCode::InvalidFormat);
}

#[test]
fn invalid_argument_cases() {
    assert_eq!(
        code(Keyring::from_env("XWING_HPKE_DEFINITELY_UNSET_VAR")),
        ErrorCode::InvalidArgument
    );
    assert!(
        encode_aad::<&[u8]>(&[b"a", b"", b"cd"])
            .unwrap()
            .starts_with(&[0, 0, 0, 1, b'a', 0, 0, 0, 0])
    );
    assert_eq!(encode_aad::<&[u8]>(&[]).unwrap(), b"");
    assert_eq!(
        encode_aad(&[b"t", b"c"]).unwrap(),
        [0, 0, 0, 1, b't', 0, 0, 0, 1, b'c']
    );
}

#[test]
fn public_key_validation_rejects_coefficient_at_or_above_q() {
    let sk = SecretKey::generate().unwrap();
    let mut pb = sk.public_key().to_bytes();
    // first 12-bit coefficient of the ML-KEM-768 key becomes 0xFFF (4095 >= 3329)
    pb[6] = 0xFF;
    pb[7] |= 0x0F;
    assert_eq!(code(PublicKey::from_bytes(&pb)), ErrorCode::InvalidKey);
    let text = format!("pqe1pk:{}", base64url(&pb));
    assert_eq!(code(PublicKey::from_text(&text)), ErrorCode::InvalidKey);
    assert_eq!(code(Keyring::from_text(&text)), ErrorCode::InvalidKey);
    // the same key with a valid coefficient loads
    assert!(PublicKey::from_bytes(&sk.public_key().to_bytes()).is_ok());
    // wrong length is a format error
    let mut longer = sk.public_key().to_bytes();
    longer.push(0);
    assert_eq!(
        code(PublicKey::from_bytes(&longer)),
        ErrorCode::InvalidFormat
    );
}

fn base64url(b: &[u8]) -> String {
    let t = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(t[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn debug_output_never_contains_key_material_or_plaintext() {
    const MARKER: &str = "PLAINTEXT-MARKER-7f3a9c";
    let sk = SecretKey::generate().unwrap();
    let dk = DataKey::generate().unwrap();
    let pk = sk.public_key();
    let seed_hex: String = sk.to_bytes()[6..]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let secret_b64 = sk.to_text()["pqe1sk:".len()..].to_string();
    let mut ring = Keyring::from_text(&sk.to_text()).unwrap();
    ring.add_data_key(dk.clone()).unwrap();
    let (q, opener) =
        http::seal_request(pk, "POST", "/x", "text/plain", MARKER.as_bytes(), 1).unwrap();
    let opened = http::open_request(&ring, "POST", "/x", &q, 1, 300).unwrap();
    assert_eq!(opened.body, MARKER.as_bytes());
    let request_id_hex: String = opened
        .request_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let opened_debug = format!("{opened:?}");
    let sealer_debug = format!("{:?}", opened.sealer);
    let texts = [
        format!("{sk:?}"),
        format!("{dk:?}"),
        format!("{pk:?}"),
        format!("{ring:?}"),
        format!("{opener:?}"),
        sealer_debug.clone(),
        opened_debug.clone(),
        format!("{:?}", MemoryReplayStore::default()),
        format!("{:?}", xwing_hpke::inspect(&q).unwrap()),
        format!("{:?}", xwing_hpke::inspect(&sk.to_bytes()).unwrap()),
    ];
    for t in &texts {
        for secret in [
            seed_hex.as_str(),
            secret_b64.as_str(),
            MARKER,
            "[80, 108",
            "[0x",
        ] {
            assert!(!t.contains(secret), "{t} leaks {secret}");
        }
    }
    // the structured fields that are safe to show
    assert_eq!(format!("{sk:?}"), format!("SecretKey({})", sk.id()));
    assert_eq!(format!("{dk:?}"), format!("DataKey({})", dk.id()));
    assert_eq!(format!("{opener:?}"), "ResponseOpener(..)");
    assert_eq!(sealer_debug, "ResponseSealer(..)");
    assert!(opened_debug.contains("text/plain") && opened_debug.contains(&request_id_hex));
    assert!(opened_debug.contains(&format!("body_len: {}", MARKER.len())));
    assert!(opened_debug.contains("ResponseSealer(..)"));
}

#[test]
fn inspect_describes_every_kind_without_secrets() {
    let sk = SecretKey::generate().unwrap();
    let pk = sk.public_key();
    let dk = DataKey::generate().unwrap();

    let s = inspect(&sk.to_bytes()).unwrap();
    assert_eq!((s.kind, s.version, s.suite, s.len), ('S', 1, 1, 38));
    assert!(s.key_id.is_none());
    let p = inspect(pk.to_text().as_bytes()).unwrap();
    assert_eq!((p.kind, p.len), ('P', 1222));
    assert_eq!(p.key_id, Some(sk.id()));
    let m = pk.seal(b"x", b"", b"").unwrap();
    assert_eq!(inspect(&m).unwrap().key_id, Some(sk.id()));
    assert_eq!(inspect(&m).unwrap().len, m.len());
    let w = dk.wrap(pk).unwrap();
    assert_eq!(inspect(&w).unwrap().kind, 'W');
    let f = dk.encrypt(b"x", b"", b"").unwrap();
    let fi = inspect(&f).unwrap();
    assert_eq!((fi.kind, fi.suite, fi.key_id), ('F', 2, Some(dk.id())));
    let (q, _) = http::seal_request(pk, "GET", "/", "", b"", 5).unwrap();
    let qi = inspect(&q).unwrap();
    assert_eq!((qi.kind, qi.key_id), ('Q', Some(sk.id())));
    assert_eq!(
        inspect(&sk.to_bytes()[..37]).unwrap_err().code(),
        ErrorCode::InvalidFormat
    );
    assert_eq!(code(inspect(&[0xff, 0xfe])), ErrorCode::InvalidFormat);
    assert_eq!(code(inspect(b"hello")), ErrorCode::InvalidFormat);
    let mut v = m.clone();
    v[4] = 3;
    assert_eq!(code(inspect(&v)), ErrorCode::UnsupportedVersion);
    // K and R bytes (only in memory) are described without a key id
    let mut k = vec![b'P', b'Q', b'E', b'K', 1, 2];
    k.extend_from_slice(&[0u8; 32]);
    assert!(inspect(&k).unwrap().key_id.is_none());
    let mut r = vec![b'P', b'Q', b'E', b'R', 1, 1];
    r.extend_from_slice(&[0u8; 52]);
    assert_eq!(inspect(&r).unwrap().kind, 'R');
}
