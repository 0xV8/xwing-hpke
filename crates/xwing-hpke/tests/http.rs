//! Acceptance 5 and the HTTP error paths: window and replay boundaries, round trip, R handling.

use xwing_hpke::http::{self, MemoryReplayStore, ReplayStore};
use xwing_hpke::{ErrorCode, Keyring, SecretKey};

const NOW: u64 = 1_700_000_000;

fn setup() -> (SecretKey, Keyring) {
    let sk = SecretKey::generate().unwrap();
    let ring = Keyring::from_text(&sk.to_text()).unwrap();
    (sk, ring)
}

fn code<T: std::fmt::Debug>(r: xwing_hpke::Result<T>) -> ErrorCode {
    r.unwrap_err().code()
}

#[test]
fn constants_and_helpers() {
    assert_eq!(http::MEDIA_TYPE, "application/vnd.xwing-hpke");
    assert_eq!(http::REQUEST_HEADER, "PQE-Request");
    assert_eq!(http::DEFAULT_WINDOW_SECS, 300);
    assert_eq!(http::DEFAULT_MAX_BODY_BYTES, 16 * 1024 * 1024);
    assert_eq!(http::DEFAULT_CAPACITY, 100_000);
    for m in ["GET", "head", "Delete", "options"] {
        assert!(http::is_bodyless(m), "{m}");
    }
    for m in ["POST", "PUT", "PATCH", ""] {
        assert!(!http::is_bodyless(m), "{m}");
    }
    assert!(http::now_unix() > 1_700_000_000);
    let h = http::encode_header(&[1, 2, 3, 4]);
    assert_eq!(h, "AQIDBA");
    assert_eq!(http::decode_header(&h).unwrap(), [1, 2, 3, 4]);
    assert_eq!(
        code(http::decode_header("AQIDBA==")),
        ErrorCode::InvalidFormat
    );
    assert_eq!(code(http::decode_header("A QID")), ErrorCode::InvalidFormat);
}

#[test]
fn full_round_trip_with_binding() {
    let (sk, ring) = setup();
    let (q, opener) = http::seal_request(
        sk.public_key(),
        "post",
        "/api/items?x=1",
        "application/json",
        b"{\"a\":1}",
        NOW,
    )
    .unwrap();
    assert_eq!(&q[..6], b"PQE\x51\x01\x01");
    assert!(q.len() >= 1186);
    let opened = http::open_request(&ring, "POST", "/api/items?x=1", &q, NOW, 300).unwrap();
    assert_eq!(opened.content_type, "application/json");
    assert_eq!(opened.body, b"{\"a\":1}");
    assert_eq!(opened.timestamp, NOW);
    assert_eq!(opened.request_id.as_slice(), &q[30..46]);
    let r = opened.sealer.seal(201, "text/plain", b"created").unwrap();
    assert_eq!(&r[..6], b"PQE\x52\x01\x01");
    let (ct, body) = opener.open(201, &r).unwrap();
    assert_eq!(
        (ct.as_str(), body.as_slice()),
        ("text/plain", &b"created"[..])
    );
}

#[test]
fn bodyless_request_and_empty_response() {
    let (sk, ring) = setup();
    let (q, opener) = http::seal_request(sk.public_key(), "GET", "/health", "", b"", NOW).unwrap();
    let header = http::encode_header(&q);
    let q2 = http::decode_header(&header).unwrap();
    let opened = http::open_request(&ring, "GET", "/health", &q2, NOW, 300).unwrap();
    assert_eq!((opened.content_type.as_str(), opened.body.len()), ("", 0));
    let r = opened.sealer.seal(200, "", b"").unwrap();
    assert_eq!(opener.open(200, &r).unwrap(), (String::new(), Vec::new()));
}

#[test]
fn request_binding_to_method_and_target() {
    let (sk, ring) = setup();
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/a", "t", b"x", NOW).unwrap();
    assert_eq!(
        code(http::open_request(&ring, "PUT", "/a", &q, NOW, 300)),
        ErrorCode::DecryptionFailed
    );
    assert_eq!(
        code(http::open_request(&ring, "POST", "/b", &q, NOW, 300)),
        ErrorCode::DecryptionFailed
    );
    // bind_target = false: both sides use an empty target
    let (q, _) = http::seal_request(sk.public_key(), "POST", "", "t", b"x", NOW).unwrap();
    assert!(http::open_request(&ring, "POST", "", &q, NOW, 300).is_ok());
}

#[test]
fn window_boundaries() {
    let (sk, ring) = setup();
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", NOW).unwrap();
    assert!(http::open_request(&ring, "POST", "/", &q, NOW + 300, 300).is_ok());
    assert!(http::open_request(&ring, "POST", "/", &q, NOW - 300, 300).is_ok());
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &q, NOW + 301, 300)),
        ErrorCode::RequestExpired
    );
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &q, NOW - 301, 300)),
        ErrorCode::RequestExpired
    );
    // extreme timestamps do not overflow
    let (q0, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", 0).unwrap();
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &q0, u64::MAX, 300)),
        ErrorCode::RequestExpired
    );
    let (qm, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", u64::MAX).unwrap();
    assert!(http::open_request(&ring, "POST", "/", &qm, u64::MAX, u64::MAX).is_ok());
}

#[test]
fn request_error_codes_and_check_order() {
    let (sk, ring) = setup();
    let other = SecretKey::generate().unwrap();
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", NOW).unwrap();
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &q[..100], NOW, 300)),
        ErrorCode::InvalidFormat
    );
    let mut v = q.clone();
    v[4] = 2;
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &v, NOW, 300)),
        ErrorCode::UnsupportedVersion
    );
    let mut s = q.clone();
    s[5] = 7;
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &s, NOW, 300)),
        ErrorCode::UnsupportedSuite
    );
    // expiry is checked before the key lookup, the key lookup before decryption
    let other_ring = Keyring::from_text(&other.to_text()).unwrap();
    assert_eq!(
        code(http::open_request(
            &other_ring,
            "POST",
            "/",
            &q,
            NOW + 1000,
            300
        )),
        ErrorCode::RequestExpired
    );
    assert_eq!(
        code(http::open_request(&other_ring, "POST", "/", &q, NOW, 300)),
        ErrorCode::UnknownKey
    );
    // tamper anywhere after the kid
    for i in [22, 30, 46, 1166, q.len() - 1] {
        let mut t = q.clone();
        t[i] ^= 0x80;
        let c = code(http::open_request(&ring, "POST", "/", &t, NOW, 300));
        let expected = if i == 22 {
            ErrorCode::RequestExpired
        } else {
            ErrorCode::DecryptionFailed
        };
        assert_eq!(c, expected, "byte {i}");
    }
}

#[test]
fn replay_check_comes_after_authentication() {
    let (sk, ring) = setup();
    let store = MemoryReplayStore::new(2);
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", NOW).unwrap();
    assert!(http::open_request_checked(&ring, &store, "POST", "/", &q, NOW, 300).is_ok());
    assert_eq!(
        code(http::open_request_checked(
            &ring, &store, "POST", "/", &q, NOW, 300
        )),
        ErrorCode::ReplayDetected
    );
    // garbage does not consume store capacity
    for i in 0..5u8 {
        let mut t = q.clone();
        t[1166 + usize::from(i)] ^= 1;
        assert_eq!(
            code(http::open_request_checked(
                &ring, &store, "POST", "/", &t, NOW, 300
            )),
            ErrorCode::DecryptionFailed
        );
    }
    let (q2, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"y", NOW).unwrap();
    assert!(http::open_request_checked(&ring, &store, "POST", "/", &q2, NOW, 300).is_ok());
    // store now full (2 live entries)
    let (q3, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"z", NOW).unwrap();
    assert_eq!(
        code(http::open_request_checked(
            &ring, &store, "POST", "/", &q3, NOW, 300
        )),
        ErrorCode::ReplayStoreFull
    );
}

#[test]
fn memory_store_ttl_and_capacity() {
    let store = MemoryReplayStore::new(2);
    let (a, b, c) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    assert!(store.check_and_store(&a, 10, 100).unwrap());
    assert!(!store.check_and_store(&a, 10, 100).unwrap());
    assert!(!store.check_and_store(&a, 10, 109).unwrap());
    assert!(store.check_and_store(&b, 100, 105).unwrap());
    // full with two live entries
    assert_eq!(
        code(store.check_and_store(&c, 10, 105)),
        ErrorCode::ReplayStoreFull
    );
    // `a` expired at 110: purged to make room
    assert!(store.check_and_store(&c, 10, 110).unwrap());
    assert!(!store.check_and_store(&b, 100, 110).unwrap());
    // an expired id can be stored again, also at capacity (re-use of its own slot)
    assert!(store.check_and_store(&c, 10, 120).unwrap());
    assert!(!store.check_and_store(&c, 10, 125).unwrap());
    // ttl overflow saturates instead of wrapping
    let big = MemoryReplayStore::default();
    assert!(big.check_and_store(&a, u64::MAX, u64::MAX - 1).unwrap());
    assert!(!big.check_and_store(&a, 1, u64::MAX - 1).unwrap());
}

#[test]
fn memory_store_is_shareable_across_threads() {
    let store = std::sync::Arc::new(MemoryReplayStore::new(1000));
    let wins: usize = (0..8)
        .map(|_| {
            let s = store.clone();
            std::thread::spawn(move || s.check_and_store(&[9u8; 16], 60, 1).unwrap())
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| usize::from(h.join().unwrap()))
        .sum();
    assert_eq!(wins, 1);
}

/// A fresh request/response pair: the client's opener and the server's `R`.
fn exchange(sk: &SecretKey, ring: &Keyring, status: u16) -> (http::ResponseOpener, Vec<u8>) {
    let (q, opener) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", NOW).unwrap();
    let opened = http::open_request(ring, "POST", "/", &q, NOW, 300).unwrap();
    (opener, opened.sealer.seal(status, "a/b", b"ok").unwrap())
}

#[test]
fn response_binding_and_errors() {
    let (sk, ring) = setup();
    // intact: opens with the right opener and status
    let (opener, r) = exchange(&sk, &ring, 200);
    assert_eq!(
        opener.open(200, &r).unwrap(),
        ("a/b".to_string(), b"ok".to_vec())
    );
    // wrong status
    let (opener, r) = exchange(&sk, &ring, 200);
    assert_eq!(code(opener.open(404, &r)), ErrorCode::DecryptionFailed);
    // tampering anywhere in R, always with the correct opener
    let (_, r) = exchange(&sk, &ring, 200);
    for i in [6, 20, 37, 38, r.len() - 1] {
        let (opener, r) = exchange(&sk, &ring, 200);
        let mut t = r.clone();
        t[i] ^= 1;
        assert_eq!(
            code(opener.open(200, &t)),
            ErrorCode::DecryptionFailed,
            "byte {i}"
        );
    }
    // header problems and truncation
    for (i, v, expected) in [
        (4, 2, ErrorCode::UnsupportedVersion),
        (5, 9, ErrorCode::UnsupportedSuite),
    ] {
        let (opener, r) = exchange(&sk, &ring, 200);
        let mut t = r.clone();
        t[i] = v;
        assert_eq!(code(opener.open(200, &t)), expected);
    }
    let (opener, r) = exchange(&sk, &ring, 200);
    assert_eq!(code(opener.open(200, &r[..50])), ErrorCode::InvalidFormat);
    // an R handed to the server side parser is the wrong kind
    assert_eq!(
        code(http::open_request(&ring, "POST", "/", &r, NOW, 300)),
        ErrorCode::InvalidFormat
    );
    // a response of another exchange does not open
    let (opener, _) = exchange(&sk, &ring, 200);
    let (_, other) = exchange(&sk, &ring, 200);
    assert_eq!(code(opener.open(200, &other)), ErrorCode::DecryptionFailed);
}

#[test]
fn content_type_rules_in_both_directions() {
    let (sk, ring) = setup();
    let long_ok = "a".repeat(255);
    let too_long = "a".repeat(256);
    for bad in [
        "text/plain\r\nX-Evil: 1",
        "a\nb",
        "a\rb",
        "tab\there",
        "nul\0",
        "del\x7f",
        "caf\u{e9}",
        too_long.as_str(),
    ] {
        assert_eq!(
            code(http::seal_request(
                sk.public_key(),
                "POST",
                "/",
                bad,
                b"x",
                NOW
            )),
            ErrorCode::InvalidArgument,
            "{bad:?}"
        );
        let (q, _) = http::seal_request(sk.public_key(), "POST", "/", "t", b"x", NOW).unwrap();
        let opened = http::open_request(&ring, "POST", "/", &q, NOW, 300).unwrap();
        assert_eq!(
            code(opened.sealer.seal(200, bad, b"x")),
            ErrorCode::InvalidArgument,
            "{bad:?}"
        );
    }
    for good in [
        "",
        " ",
        "application/json; charset=utf-8",
        "~!",
        long_ok.as_str(),
    ] {
        let (q, opener) =
            http::seal_request(sk.public_key(), "POST", "/", good, b"x", NOW).unwrap();
        let opened = http::open_request(&ring, "POST", "/", &q, NOW, 300).unwrap();
        assert_eq!(opened.content_type, good);
        let r = opened.sealer.seal(200, good, b"y").unwrap();
        assert_eq!(opener.open(200, &r).unwrap().0, good);
    }
}

/// Seals a request whose authenticated payload is `plain` (bypassing the sender checks), the way
/// a buggy or hostile client holding the public key could.
fn raw_request(sk: &SecretKey, plain: &[u8]) -> Vec<u8> {
    use hpke::aead::ChaCha20Poly1305;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::XWing;
    use hpke::{Deserializable, Kem, OpModeS, Serializable};
    let rpk = <XWing as Kem>::PublicKey::from_bytes(&sk.public_key().to_bytes()[6..]).unwrap();
    let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &rpk,
        b"xwing-hpke/v1/http-request",
    )
    .unwrap();
    let prefix = [
        &b"PQE\x51\x01\x01"[..],
        sk.id().as_bytes(),
        &NOW.to_be_bytes(),
        &[3u8; 16],
    ]
    .concat();
    let aad = [
        prefix.as_slice(),
        &[0, 0, 0, 4],
        b"POST",
        &[0, 0, 0, 1],
        b"/",
    ]
    .concat();
    let ct = ctx.seal(plain, &aad).unwrap();
    [prefix.as_slice(), enc.to_bytes().as_slice(), &ct].concat()
}

#[test]
fn authenticated_but_malformed_content_type_is_invalid_format() {
    let (sk, ring) = setup();
    let lp = |x: &[u8]| [(x.len() as u32).to_be_bytes().as_slice(), x].concat();
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0, 0],
        vec![0, 0, 0, 9, b'a'],
        [lp(b"a\r\nb"), b"body".to_vec()].concat(),
        [lp(b"\xff\xfe"), b"body".to_vec()].concat(),
        [lp("a".repeat(256).as_bytes()), b"body".to_vec()].concat(),
    ];
    for plain in cases {
        let q = raw_request(&sk, &plain);
        assert_eq!(
            code(http::open_request(&ring, "POST", "/", &q, NOW, 300)),
            ErrorCode::InvalidFormat,
            "{plain:?}"
        );
    }
    // sanity: a well-formed payload through the same raw path opens
    let q = raw_request(&sk, &[lp(b"t/t"), b"body".to_vec()].concat());
    assert_eq!(
        http::open_request(&ring, "POST", "/", &q, NOW, 300)
            .unwrap()
            .body,
        b"body"
    );
}

#[test]
fn window_and_replay_boundaries_combine_without_gaps() {
    let (sk, ring) = setup();
    for window in [0u64, 1, 300] {
        let t = NOW;
        // the client clock runs ahead by the full window: ts = t + w, first seen at t
        let (q, _) =
            http::seal_request(sk.public_key(), "POST", "/", "x", b"b", t + window).unwrap();
        let store = MemoryReplayStore::default();
        let open =
            |now: u64| http::open_request_checked(&ring, &store, "POST", "/", &q, now, window);
        assert!(open(t).is_ok(), "w={window}: first sight at ts - w");
        // every second up to and including ts + w = t + 2w is a replay, never accepted again
        for now in [t, t + window, t + 2 * window] {
            assert_eq!(
                code(open(now)),
                ErrorCode::ReplayDetected,
                "w={window} now={now}"
            );
        }
        // one second later the window itself rejects it
        assert_eq!(
            code(open(t + 2 * window + 1)),
            ErrorCode::RequestExpired,
            "w={window}"
        );
        // and the store entry (ttl = 2w + 1) is gone at that same instant
        let id: [u8; 16] = q[30..46].try_into().unwrap();
        assert!(!store.check_and_store(&id, 1, t + 2 * window).unwrap());
        assert!(store.check_and_store(&id, 1, t + 2 * window + 1).unwrap());
    }
}

#[test]
fn zero_window_same_second_replay_is_detected() {
    let (sk, ring) = setup();
    let store = MemoryReplayStore::default();
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/", "x", b"b", NOW).unwrap();
    assert!(http::open_request_checked(&ring, &store, "POST", "/", &q, NOW, 0).is_ok());
    assert_eq!(
        code(http::open_request_checked(
            &ring, &store, "POST", "/", &q, NOW, 0
        )),
        ErrorCode::ReplayDetected
    );
    assert_eq!(
        code(http::open_request_checked(
            &ring,
            &store,
            "POST",
            "/",
            &q,
            NOW + 1,
            0
        )),
        ErrorCode::RequestExpired
    );
}

/// Records the arguments the server hands to the store.
struct Recording(std::sync::Mutex<Vec<(u64, u64)>>);
impl http::ReplayStore for Recording {
    fn check_and_store(&self, _: &[u8; 16], ttl: u64, now: u64) -> xwing_hpke::Result<bool> {
        self.0.lock().unwrap().push((ttl, now));
        Ok(true)
    }
}

#[test]
fn server_passes_ttl_of_twice_the_window_plus_one() {
    let (sk, ring) = setup();
    let store = Recording(Default::default());
    let (q, _) = http::seal_request(sk.public_key(), "POST", "/", "x", b"b", NOW).unwrap();
    for window in [0, 5, 300, u64::MAX] {
        http::open_request_checked(&ring, &store, "POST", "/", &q, NOW, window).unwrap();
    }
    let calls = store.0.lock().unwrap().clone();
    assert_eq!(calls, [(1, NOW), (11, NOW), (601, NOW), (u64::MAX, NOW)]);
}

#[test]
fn memory_store_purges_in_order_and_reuses_expired_ids() {
    let store = MemoryReplayStore::new(3);
    let id = |n: u8| [n; 16];
    // ids stored at increasing times with a constant ttl
    for (n, now) in [(1u8, 100u64), (2, 101), (3, 102)] {
        assert!(store.check_and_store(&id(n), 10, now).unwrap());
    }
    assert_eq!(
        code(store.check_and_store(&id(4), 10, 103)),
        ErrorCode::ReplayStoreFull
    );
    // at 110 only id 1 has expired: exactly one slot frees up
    assert!(store.check_and_store(&id(4), 10, 110).unwrap());
    assert_eq!(
        code(store.check_and_store(&id(5), 10, 110)),
        ErrorCode::ReplayStoreFull
    );
    // id 1 itself can come back (new entry), id 2 is still live until 111
    assert!(!store.check_and_store(&id(2), 10, 110).unwrap());
    assert!(store.check_and_store(&id(2), 10, 111).unwrap());
    // stale queue entries of re-stored ids do not evict the fresh entry
    assert!(!store.check_and_store(&id(2), 10, 120).unwrap());
    // everything expires eventually and the store is reusable
    assert!(store.check_and_store(&id(1), 10, 1000).unwrap());
    assert!(store.check_and_store(&id(2), 10, 1000).unwrap());
    assert!(store.check_and_store(&id(3), 10, 1000).unwrap());
    assert_eq!(
        code(store.check_and_store(&id(4), 10, 1000)),
        ErrorCode::ReplayStoreFull
    );
}

#[test]
fn full_store_sweeps_expired_entries_when_the_clock_goes_backwards() {
    let id = |n: u8| [n; 16];
    let store = MemoryReplayStore::new(3);
    // a stored at 1000 (expires 1601), b and c at 100 (expire 701): the queue is not monotonic
    assert!(store.check_and_store(&id(1), 601, 1000).unwrap());
    assert!(store.check_and_store(&id(2), 601, 100).unwrap());
    assert!(store.check_and_store(&id(3), 601, 100).unwrap());
    // at 800 b and c are expired although `a` blocks the queue front
    assert!(store.check_and_store(&id(4), 601, 800).unwrap());
    // replay detection is untouched: a is live, d is live, b and c are gone
    assert!(!store.check_and_store(&id(1), 601, 800).unwrap());
    assert!(!store.check_and_store(&id(4), 601, 800).unwrap());
    assert!(store.check_and_store(&id(2), 601, 800).unwrap());
    // genuinely full of live entries still reports it
    assert_eq!(
        code(store.check_and_store(&id(5), 601, 800)),
        ErrorCode::ReplayStoreFull
    );
}

#[test]
fn full_store_sweeps_expired_entries_with_mixed_ttls() {
    let id = |n: u8| [n; 16];
    let store = MemoryReplayStore::new(3);
    // a lives 601 s, b and c only 61 s
    assert!(store.check_and_store(&id(1), 601, 0).unwrap());
    assert!(store.check_and_store(&id(2), 61, 0).unwrap());
    assert!(store.check_and_store(&id(3), 61, 0).unwrap());
    // at 100 b and c have expired behind the live front entry
    assert!(store.check_and_store(&id(4), 61, 100).unwrap());
    assert!(!store.check_and_store(&id(1), 601, 100).unwrap());
    assert!(!store.check_and_store(&id(4), 61, 100).unwrap());
    assert!(store.check_and_store(&id(2), 61, 100).unwrap());
    assert_eq!(
        code(store.check_and_store(&id(5), 61, 100)),
        ErrorCode::ReplayStoreFull
    );
    // after everything expired the store is empty again, and stale queue entries are harmless
    for n in 1..=3 {
        assert!(store.check_and_store(&id(n), 5, 5000).unwrap());
    }
}
