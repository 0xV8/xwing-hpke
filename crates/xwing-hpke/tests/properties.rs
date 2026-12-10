//! Acceptance 4: property tests. Parsers never panic, structure-aware mutations of valid
//! objects always fail, and any aad/context change is `decryption_failed`.

use proptest::prelude::*;
use std::sync::LazyLock;
use xwing_hpke::http::{self, MemoryReplayStore, ReplayStore};
use xwing_hpke::{DataKey, ErrorCode, Keyring, PublicKey, SecretKey, inspect};

const CASES: u32 = 256;
const NOW: u64 = 1000;

struct Fixture {
    sk: SecretKey,
    dk: DataKey,
    ring: Keyring,
    /// Valid objects: S, P, W, M, F, Q.
    objects: Vec<Vec<u8>>,
    m: Vec<u8>,
    f: Vec<u8>,
    w: Vec<u8>,
    q: Vec<u8>,
}

static FX: LazyLock<Fixture> = LazyLock::new(|| {
    let sk = SecretKey::generate().unwrap();
    let dk = DataKey::generate().unwrap();
    let mut ring = Keyring::new();
    ring.add_secret_key(sk.clone()).unwrap();
    ring.add_data_key(dk.clone()).unwrap();
    let m = sk.public_key().seal(b"plaintext", b"aad", b"ctx").unwrap();
    let f = dk.encrypt(b"plaintext", b"aad", b"ctx").unwrap();
    let w = dk.wrap(sk.public_key()).unwrap();
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/p", "t/t", b"body", NOW).unwrap();
    let objects = vec![
        sk.to_bytes().to_vec(),
        sk.public_key().to_bytes(),
        w.clone(),
        m.clone(),
        f.clone(),
        q.clone(),
    ];
    Fixture {
        sk,
        dk,
        ring,
        objects,
        m,
        f,
        w,
        q,
    }
});

fn flip(v: &[u8], bit: usize) -> Vec<u8> {
    let mut t = v.to_vec();
    t[(bit / 8) % v.len()] ^= 1 << (bit % 8);
    t
}

/// Feeds `bytes` to every byte-oriented entry point; none may panic.
fn feed(bytes: &[u8]) {
    let fx = &*FX;
    let _ = PublicKey::from_bytes(bytes);
    let _ = SecretKey::from_bytes(bytes);
    let _ = DataKey::unwrap(bytes, &fx.sk);
    let _ = fx.sk.open(bytes, b"", b"");
    let _ = fx.dk.decrypt(bytes, b"", b"");
    let _ = fx.ring.decrypt(bytes, b"", b"");
    let _ = inspect(bytes);
    let _ = http::open_request(&fx.ring, "POST", "/p", bytes, NOW, 300);
    let _ = http::decode_header(&String::from_utf8_lossy(bytes));
}

/// Feeds `text` to every text-oriented entry point; none may panic.
fn feed_text(text: &str) {
    let fx = &*FX;
    let _ = PublicKey::from_text(text);
    let _ = SecretKey::from_text(text);
    let _ = DataKey::unwrap_text(text, &fx.sk);
    let _ = Keyring::from_text(text);
    let _ = fx.ring.decrypt_text(text, b"", b"");
    let _ = inspect(text.as_bytes());
}

/// A valid object with a random mutation: truncation, extension, splice or overwrite.
fn mutated() -> impl Strategy<Value = Vec<u8>> {
    let tail = proptest::collection::vec(any::<u8>(), 0..64);
    (
        0usize..6,
        any::<prop::sample::Index>(),
        any::<prop::sample::Index>(),
        tail,
        0u8..4,
    )
        .prop_map(|(which, a, b, tail, op)| {
            let fx = &*FX;
            let base = &fx.objects[which];
            let (i, j) = (a.index(base.len() + 1), b.index(fx.objects[3].len() + 1));
            match op {
                0 => base[..i].to_vec(),
                1 => [base.as_slice(), &tail].concat(),
                2 => [&base[..i], &fx.objects[3][j..]].concat(),
                _ => [&base[..i], tail.as_slice(), &base[i..]].concat(),
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2000), text in ".{0,200}") {
        feed(&bytes);
        feed_text(&text);
    }

    #[test]
    fn valid_header_with_random_tail_never_panics(
        kind in prop::sample::select(b"SPKWMFQR".to_vec()),
        version in 0u8..3,
        suite in 0u8..4,
        body in proptest::collection::vec(any::<u8>(), 0..1300),
    ) {
        let mut v = vec![b'P', b'Q', b'E', kind, version, suite];
        v.extend_from_slice(&body);
        feed(&v);
    }

    /// The right KIND, VERSION and SUITE for the kind, so parsing reaches the length checks and
    /// the cryptography; tails are random or the valid tail with a few bytes replaced.
    #[test]
    fn well_formed_headers_reach_the_crypto_and_fail(
        which in 0usize..6,
        tail in proptest::collection::vec(any::<u8>(), 0..1300),
        keep_len in any::<bool>(),
        patch_at in any::<prop::sample::Index>(),
        patch in proptest::collection::vec(any::<u8>(), 1..8),
    ) {
        let fx = &*FX;
        let valid = &fx.objects[which];
        let mut v = valid[..6].to_vec();
        if keep_len {
            v.extend_from_slice(&valid[6..]);
            let at = 6 + patch_at.index(valid.len() - 6);
            for (k, b) in patch.iter().enumerate() {
                if let Some(slot) = v.get_mut(at + k) {
                    *slot ^= b | 1;
                }
            }
        } else {
            v.extend_from_slice(&tail);
        }
        feed(&v);
        prop_assert!(fx.ring.decrypt(&v, b"aad", b"ctx").map(|p| p != b"plaintext").unwrap_or(true));
    }

    #[test]
    fn truncations_extensions_and_splices_never_panic_and_never_decrypt(obj in mutated()) {
        let fx = &*FX;
        feed(&obj);
        if obj != fx.m {
            prop_assert!(fx.sk.open(&obj, b"aad", b"ctx").is_err());
        }
        if obj != fx.f {
            prop_assert!(fx.dk.decrypt(&obj, b"aad", b"ctx").is_err());
        }
        if obj != fx.w {
            prop_assert!(DataKey::unwrap(&obj, &fx.sk).is_err());
        }
        if obj != fx.q {
            prop_assert!(http::open_request(&fx.ring, "POST", "/p", &obj, NOW, 300).is_err());
        }
    }

    /// A valid armor prefix followed by random base64 (valid and invalid alphabets).
    #[test]
    fn armor_prefix_with_random_base64_never_panics(
        prefix in prop::sample::select(vec!["pqe1sk:", "pqe1pk:", "pqe1wk:", "pqe1m:", "pqe1f:", "pqe1x:", "pqe1"]),
        body in "[A-Za-z0-9_=+/ -]{0,400}",
    ) {
        feed_text(&format!("{prefix}{body}"));
        let valid_b64 = http::encode_header(body.as_bytes());
        feed_text(&format!("{prefix}{valid_b64}"));
    }

    #[test]
    fn any_bit_flip_in_a_message_fails(bit in 0usize..1_000_000) {
        let fx = &*FX;
        let t = flip(&fx.m, bit);
        prop_assert!(fx.sk.open(&t, b"aad", b"ctx").is_err());
        prop_assert!(fx.ring.decrypt(&t, b"aad", b"ctx").is_err());
        let t = flip(&fx.f, bit);
        prop_assert!(fx.dk.decrypt(&t, b"aad", b"ctx").is_err());
        prop_assert!(fx.ring.decrypt(&t, b"aad", b"ctx").is_err());
        let t = flip(&fx.w, bit);
        prop_assert!(DataKey::unwrap(&t, &fx.sk).is_err());
    }

    #[test]
    fn any_bit_flip_in_a_request_fails(bit in 0usize..1_000_000) {
        let fx = &*FX;
        let t = flip(&fx.q, bit);
        prop_assert!(http::open_request(&fx.ring, "POST", "/p", &t, NOW, 300).is_err());
    }

    #[test]
    fn changed_aad_or_context_is_decryption_failed(aad in proptest::collection::vec(any::<u8>(), 0..32), ctx in proptest::collection::vec(any::<u8>(), 0..32)) {
        let fx = &*FX;
        prop_assume!(aad != b"aad" || ctx != b"ctx");
        for r in [fx.sk.open(&fx.m, &aad, &ctx), fx.dk.decrypt(&fx.f, &aad, &ctx), fx.ring.decrypt(&fx.m, &aad, &ctx)] {
            prop_assert_eq!(r.unwrap_err().code(), ErrorCode::DecryptionFailed);
        }
    }

    #[test]
    fn changed_method_or_target_fails_authentication(method in "[A-Z]{1,7}", target in "[ -~]{0,40}") {
        let fx = &*FX;
        prop_assume!(method != "POST" || target != "/p");
        let r = http::open_request(&fx.ring, &method, &target, &fx.q, NOW, 300);
        prop_assert_eq!(r.unwrap_err().code(), ErrorCode::DecryptionFailed);
    }

    #[test]
    fn round_trip_any_plaintext(pt in proptest::collection::vec(any::<u8>(), 0..4000), aad in proptest::collection::vec(any::<u8>(), 0..64), ctx in proptest::collection::vec(any::<u8>(), 0..64)) {
        let fx = &*FX;
        let m = fx.sk.public_key().seal(&pt, &aad, &ctx).unwrap();
        prop_assert_eq!(fx.sk.open(&m, &aad, &ctx).unwrap(), pt.clone());
        let f = fx.dk.encrypt(&pt, &aad, &ctx).unwrap();
        prop_assert_eq!(fx.ring.decrypt(&f, &aad, &ctx).unwrap(), pt);
    }

    #[test]
    fn http_round_trip_any_body(body in proptest::collection::vec(any::<u8>(), 0..3000), ct in "[ -~]{0,255}", status in any::<u16>()) {
        let fx = &*FX;
        let (q, opener) = http::seal_request(fx.sk.public_key(), "PUT", "/x", &ct, &body, NOW).unwrap();
        let opened = http::open_request(&fx.ring, "PUT", "/x", &q, NOW, 300).unwrap();
        prop_assert_eq!((opened.content_type.as_str(), opened.body.as_slice()), (ct.as_str(), body.as_slice()));
        let r = opened.sealer.seal(status, &ct, &body).unwrap();
        prop_assert_eq!(opener.open(status, &r).unwrap(), (ct, body));
    }

    #[test]
    fn replay_store_follows_ttl_semantics(id in any::<[u8; 16]>(), now in 0u64..1_000_000, ttl in 1u64..1000) {
        let store = MemoryReplayStore::new(4);
        prop_assert!(store.check_and_store(&id, ttl, now).unwrap());
        prop_assert!(!store.check_and_store(&id, ttl, now + ttl - 1).unwrap());
        prop_assert!(store.check_and_store(&id, ttl, now + ttl).unwrap());
    }
}
