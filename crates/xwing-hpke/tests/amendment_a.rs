//! Amendment A (Stage 2b): the additive API that bindings use instead of re-implementing
//! formats and HTTP policy. Each item is exercised through the public API only.

use serde_json::json;
use sha2::Digest;
use xwing_hpke::http::{self, MemoryReplayStore};
use xwing_hpke::{DataKey, ErrorCode, Keyring, PublicKey, SecretKey, encode_aad, inspect};

const SK1: &str = "pqe1sk:UFFFUwEBAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const SK2: &str = "pqe1sk:UFFFUwEBQEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";
const NOW: u64 = 1_700_000_000;

fn code<T: std::fmt::Debug>(r: xwing_hpke::Result<T>) -> ErrorCode {
    r.unwrap_err().code()
}

fn sk(t: &str) -> SecretKey {
    SecretKey::from_text(t).unwrap()
}

// ---------- A1 Keyring::open ----------

#[test]
fn a1_open_accepts_m_only() {
    let ring = Keyring::from_text(SK1).unwrap();
    let m = ring.seal(b"hi", b"a", b"c").unwrap();
    assert_eq!(ring.open(&m, b"a", b"c").unwrap(), b"hi");
    // Wrong aad or context is a decryption failure.
    assert_eq!(code(ring.open(&m, b"x", b"c")), ErrorCode::DecryptionFailed);
    assert_eq!(code(ring.open(&m, b"a", b"x")), ErrorCode::DecryptionFailed);
}

#[test]
fn a1_open_rejections() {
    let dk = DataKey::generate().unwrap();
    let mut ring = Keyring::from_text(SK1).unwrap();
    ring.add_data_key(dk).unwrap();
    // Kind F is not accepted, though `decrypt` takes it.
    let f = ring.encrypt(b"x", b"", b"").unwrap();
    assert_eq!(inspect(&f).unwrap().kind, 'F');
    assert_eq!(ring.decrypt(&f, b"", b"").unwrap(), b"x");
    assert_eq!(code(ring.open(&f, b"", b"")), ErrorCode::InvalidFormat);
    // Garbage and truncation.
    assert_eq!(code(ring.open(b"", b"", b"")), ErrorCode::InvalidFormat);
    assert_eq!(code(ring.open(b"PQES", b"", b"")), ErrorCode::InvalidFormat);
    let m = ring.seal(b"x", b"", b"").unwrap();
    assert_eq!(
        code(ring.open(&m[..10], b"", b"")),
        ErrorCode::InvalidFormat
    );
    // A kind other than M or F.
    let sbytes = sk(SK1).to_bytes();
    assert_eq!(code(ring.open(&sbytes, b"", b"")), ErrorCode::InvalidFormat);
    // Unknown kid, and a ring that holds only the public half.
    let other = Keyring::from_text(SK2).unwrap();
    assert_eq!(code(other.open(&m, b"", b"")), ErrorCode::UnknownKey);
    let pk_only = Keyring::from_text(&sk(SK1).public_key().to_text()).unwrap();
    assert_eq!(code(pk_only.open(&m, b"", b"")), ErrorCode::UnknownKey);
}

// ---------- A2 Keyring::add_text ----------

/// Observable state of a ring: public key texts, which secrets open an `M`, the primary data
/// key id, and whether a probe data key is known.
fn snapshot(ring: &Keyring) -> (Vec<String>, Vec<bool>, Option<String>) {
    let pubs = ring.public_keys().iter().map(PublicKey::to_text).collect();
    let can_open = [SK1, SK2]
        .iter()
        .map(|t| {
            let m = sk(t).public_key().seal(b"p", b"", b"").unwrap();
            ring.open(&m, b"", b"").is_ok()
        })
        .collect();
    let dk = ring.encrypt(b"p", b"", b"").ok().and_then(|b| {
        let i = inspect(&b).ok()?;
        (i.kind == 'F').then(|| i.key_id.unwrap().to_string())
    });
    (pubs, can_open, dk)
}

#[test]
fn a2_add_text_extends_in_from_text_order() {
    let dk = DataKey::generate().unwrap();
    let wk = dk.wrap_text(sk(SK2).public_key()).unwrap();
    let mut ring = Keyring::from_text(SK1).unwrap();
    // The wrapped key comes first in the text but is processed last, so SK2 is known by then.
    ring.add_text(&format!("{wk}, {SK2}")).unwrap();
    assert_eq!(ring.public_keys().len(), 2);
    assert_eq!(ring.public_keys()[0].id(), sk(SK1).id());
    assert_eq!(ring.public_keys()[1].id(), sk(SK2).id());
    let f = ring.encrypt(b"z", b"", b"").unwrap();
    assert_eq!(inspect(&f).unwrap().key_id.unwrap(), dk.id());
    // Same result as from_text over the whole input.
    let whole = Keyring::from_text(&format!("{SK1} {wk} {SK2}")).unwrap();
    assert_eq!(snapshot(&whole), snapshot(&ring));
    // Empty input is a no-op.
    ring.add_text("  , ").unwrap();
    assert_eq!(snapshot(&whole), snapshot(&ring));
}

#[test]
fn a2_add_text_is_atomic() {
    let pk2 = sk(SK2).public_key().to_text();
    let mut base = Keyring::from_text(SK1).unwrap();
    base.add_data_key(DataKey::generate().unwrap()).unwrap();
    let probe = DataKey::generate().unwrap();
    let probe_wk = probe.wrap_text(sk(SK2).public_key()).unwrap();
    let probe_f = probe.encrypt(b"p", b"", b"").unwrap();
    let stranger = DataKey::generate()
        .unwrap()
        .wrap_text(SecretKey::generate().unwrap().public_key())
        .unwrap();
    let before = snapshot(&base);

    let cases = [
        // Good keys first, then garbage in the middle of the plain tokens.
        format!("{SK2} {pk2}x not-a-key"),
        // A duplicate of an existing key after a new key.
        format!("{SK2} {SK1}"),
        // A new key, then a duplicate inside the same input.
        format!("{SK2} {SK2}"),
        // Plain tokens succeed, then a wrapped key fails (unknown key).
        format!("{SK2} {stranger}"),
        // A valid wrapped key followed by a broken one: all rolled back.
        format!("{SK2} {probe_wk} pqe1wk:AAAA"),
    ];
    for text in &cases {
        let mut ring = base.clone();
        assert!(ring.add_text(text).is_err(), "{text}");
        assert_eq!(snapshot(&ring), before, "{text}");
        assert_eq!(ring.public_keys().len(), 1);
        // The data key from the rolled-back input is not in the ring.
        assert_eq!(
            code(ring.decrypt(&probe_f, b"", b"")),
            ErrorCode::UnknownKey
        );
        // And the ring is still usable: the same keys can be added afterwards.
        ring.add_text(SK2).unwrap();
        assert_eq!(ring.public_keys().len(), 2);
    }
}

// ---------- A3 seal_text / open_text ----------

#[test]
fn a3_text_round_trip_and_rejections() {
    let key = sk(SK1);
    let text = key.public_key().seal_text(b"data", b"aad", b"ctx").unwrap();
    assert!(text.starts_with("pqe1m:"));
    assert_eq!(key.open_text(&text, b"aad", b"ctx").unwrap(), b"data");
    // Interoperates with the byte form and the keyring.
    let ring = Keyring::from_text(SK1).unwrap();
    assert_eq!(ring.decrypt_text(&text, b"aad", b"ctx").unwrap(), b"data");
    assert_eq!(
        code(key.open_text(&text, b"x", b"ctx")),
        ErrorCode::DecryptionFailed
    );
    assert_eq!(
        code(key.open_text(&text, b"aad", b"x")),
        ErrorCode::DecryptionFailed
    );
    // Other armor prefixes, bad base64, a wrong key, and the empty string.
    let f = {
        let mut r = Keyring::new();
        r.add_data_key(DataKey::generate().unwrap()).unwrap();
        r.encrypt_text(b"d", b"", b"").unwrap()
    };
    assert!(f.starts_with("pqe1f:"));
    for bad in [
        f.as_str(),
        SK1,
        "pqe1pk:AAAA",
        "pqe1m:!!",
        "pqe1m:",
        "",
        "pqe1M:AAAA",
    ] {
        assert_eq!(
            code(key.open_text(bad, b"", b"")),
            ErrorCode::InvalidFormat,
            "{bad}"
        );
    }
    assert_eq!(
        code(sk(SK2).open_text(&text, b"aad", b"ctx")),
        ErrorCode::UnknownKey
    );
}

// ---------- A4 http_status ----------

#[test]
fn a4_http_status() {
    for c in ErrorCode::ALL {
        let want = match c {
            ErrorCode::ReplayStoreFull => 503,
            ErrorCode::RngFailure => 500,
            _ => 400,
        };
        assert_eq!(c.http_status(), want, "{c}");
    }
}

// ---------- A5 replay_ttl_secs ----------

#[test]
fn a5_replay_ttl() {
    assert_eq!(http::replay_ttl_secs(0), 1);
    assert_eq!(http::replay_ttl_secs(300), 601);
    assert_eq!(http::replay_ttl_secs(u64::MAX / 2), u64::MAX);
    assert_eq!(http::replay_ttl_secs(u64::MAX / 2 + 1), u64::MAX);
    assert_eq!(http::replay_ttl_secs(u64::MAX), u64::MAX);
}

/// A real `ReplayStore` that remembers the TTL it was given.
struct TtlProbe(std::sync::Mutex<Vec<u64>>);

impl http::ReplayStore for TtlProbe {
    fn check_and_store(
        &self,
        _id: &[u8; 16],
        ttl_secs: u64,
        _now: u64,
    ) -> xwing_hpke::Result<bool> {
        self.0.lock().unwrap().push(ttl_secs);
        Ok(true)
    }
}

#[test]
fn a5_open_request_checked_uses_the_ttl() {
    let ring = Keyring::from_text(SK1).unwrap();
    let pk = ring.primary_public_key().unwrap().clone();
    let (q, _) = http::seal_request(&pk, "POST", "/x", "text/plain", b"b", NOW).unwrap();
    for window in [0, 10, 300, u64::MAX] {
        let probe = TtlProbe(Default::default());
        http::open_request_checked(&ring, &probe, "POST", "/x", &q, NOW, window).unwrap();
        assert_eq!(*probe.0.lock().unwrap(), [http::replay_ttl_secs(window)]);
    }
}

// ---------- A6 encode_aad ----------

#[test]
fn a6_encode_aad_accepts_all_slice_kinds() {
    let want = [0, 0, 0, 1, b't', 0, 0, 0, 2, b'c', b'd'];
    assert_eq!(encode_aad(&["t", "cd"]).unwrap(), want);
    assert_eq!(
        encode_aad(&["t".to_string(), "cd".to_string()]).unwrap(),
        want
    );
    assert_eq!(encode_aad(&[b"t".as_slice(), b"cd"]).unwrap(), want);
    assert_eq!(encode_aad(&[vec![b't'], b"cd".to_vec()]).unwrap(), want);
    assert_eq!(encode_aad::<&str>(&[]).unwrap(), b"");
    // Existing callers keep working with the explicit slice type.
    assert_eq!(encode_aad::<&[u8]>(&[b"t", b"cd"]).unwrap(), want);
}

// ---------- A7 constants ----------

#[test]
fn a7_constants() {
    assert_eq!(http::REJECTION_BODY, "invalid encrypted request");
    assert_eq!(http::WELL_KNOWN_PATH, "/.well-known/xwing-hpke-keys");
}

// ---------- A8 public_keys_document ----------

#[test]
fn a8_empty_ring_has_null_primary() {
    assert_eq!(
        http::public_keys_document(&Keyring::new()),
        r#"{"keys":[],"primary":null}"#
    );
    let dk_only = {
        let mut r = Keyring::new();
        r.add_data_key(DataKey::generate().unwrap()).unwrap();
        r
    };
    assert_eq!(
        http::public_keys_document(&dk_only),
        r#"{"keys":[],"primary":null}"#
    );
}

#[test]
fn a8_pinned_bytes_for_known_keys() {
    let ring = Keyring::from_text(&format!("{SK1},{SK2}")).unwrap();
    let doc = http::public_keys_document(&ring);
    let (k1, k2) = (sk(SK1), sk(SK2));
    let expected = format!(
        concat!(
            r#"{{"keys":[{{"id":"{}","public_key":"{}"}},"#,
            r#"{{"id":"{}","public_key":"{}"}}],"primary":"{}"}}"#
        ),
        k1.id(),
        k1.public_key().to_text(),
        k2.id(),
        k2.public_key().to_text(),
        k1.id()
    );
    assert_eq!(doc, expected);
    // The whole document, pinned by hash (sha256 of the exact bytes).
    let digest = sha2::Sha256::digest(doc.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, PINNED_DOC_SHA256);
    // The kids as pinned literals (lowercase hex), so a change of key-id derivation or of the
    // JSON layout is caught here.
    assert_eq!(k1.id().to_string(), PINNED_KID1);
    assert_eq!(k2.id().to_string(), PINNED_KID2);
    assert!(doc.starts_with(&format!(
        r#"{{"keys":[{{"id":"{PINNED_KID1}","public_key":"pqe1pk:"#
    )));
    assert!(doc.ends_with(&format!(r#""primary":"{PINNED_KID1}"}}"#)));
}

const PINNED_DOC_SHA256: &str = "0f01327f82eac54a1ab68d4579b58ef44aa7db9d2e9efa586a25d64aa7c53690";
const PINNED_KID1: &str = "361b3f3752f295a9d450d39cb4e4cd2a";
const PINNED_KID2: &str = "df430dcc7da82a31b8b75dbc93224f8e";

#[test]
fn a8_matches_the_e2e_server_serialisation() {
    // `e2e/rust/src/bin/server.rs` builds `json!({"primary": .., "keys": [{"id", "public_key"}]})`
    // and serialises it with serde_json (compact, members sorted by name). For rings of secret
    // keys, which is all this loop uses, A8 gives the same bytes.
    for text in [SK1.to_string(), format!("{SK1} {SK2}"), String::new()] {
        let ring = Keyring::from_text(&text).unwrap();
        let keys: Vec<serde_json::Value> = ring
            .public_keys()
            .iter()
            .map(|k| json!({"id": k.id().to_string(), "public_key": k.to_text()}))
            .collect();
        let primary = ring.primary_public_key().map(|k| k.id().to_string());
        let reference = serde_json::to_string(&json!({"primary": primary, "keys": keys})).unwrap();
        assert_eq!(http::public_keys_document(&ring), reference);
    }
}

// ---------- A9 is_exempt_path ----------

#[test]
fn a9_exact_and_subtree() {
    let ex = ["/health", "/public/", "/status"];
    assert!(http::is_exempt_path("/health", &ex));
    assert!(http::is_exempt_path("/health/", &ex));
    assert!(http::is_exempt_path("/health/deep/er", &ex));
    assert!(http::is_exempt_path("/public/", &ex));
    assert!(http::is_exempt_path("/public/a/b.txt", &ex));
    assert!(http::is_exempt_path("/public", &ex));
    assert!(!http::is_exempt_path("/publicity/x", &ex));
    assert!(!http::is_exempt_path("/other", &ex));
    assert!(!http::is_exempt_path("/", &ex));
    // Owned strings work too.
    let owned = vec!["/health".to_string()];
    assert!(http::is_exempt_path("/health", &owned));
}

#[test]
fn a9_prefix_lookalikes_are_not_exempt() {
    let ex = ["/health"];
    assert!(!http::is_exempt_path("/healthcare", &ex));
    assert!(!http::is_exempt_path("/health-admin", &ex));
    assert!(!http::is_exempt_path("/healt", &ex));
    assert!(!http::is_exempt_path("/health.json", &ex));
}

#[test]
fn a9_dot_segments_are_never_exempt() {
    let ex = ["/public/", "/health", "/"];
    for p in [
        "/public/../admin",
        "/public/./x",
        "/public/..",
        "/public/.",
        "/./public/x",
        "/public/%2e%2e/admin",
        "/public/%2E%2E/admin",
        "/public/%2e%2E/admin",
        "/public/.%2e/admin",
        "/public/%2e./admin",
        "/public/%2e/x",
        "/public/%2E/x",
        "/health/..",
    ] {
        assert!(!http::is_exempt_path(p, &ex), "{p}");
    }
    // Dots inside a longer segment are ordinary.
    assert!(http::is_exempt_path("/public/a.b/..c/d..", &ex));
    assert!(http::is_exempt_path("/public/%2e%2ex", &ex));
}

#[test]
fn a9_encoded_separators_and_backslash_are_never_exempt() {
    let ex = ["/public/", "/health", "/"];
    for p in [
        "/public/a%2fb",
        "/public/a%2Fb",
        "/public%2fx",
        "/health%2F",
        "/public/a%5cb",
        "/public/a%5Cb",
        "/public/a\\b",
        "/public\\x",
        "/health\\",
    ] {
        assert!(!http::is_exempt_path(p, &ex), "{p}");
    }
    // Other escapes are fine.
    assert!(http::is_exempt_path("/public/a%20b", &ex));
}

#[test]
fn a9_relative_empty_and_root() {
    assert!(!http::is_exempt_path("health", &["health", "/health"]));
    assert!(!http::is_exempt_path("", &["", "/"]));
    assert!(!http::is_exempt_path("*", &["*", "/"]));
    assert!(!http::is_exempt_path("http://h/health", &["/health", "/"]));
    let none: [&str; 0] = [];
    assert!(!http::is_exempt_path("/health", &none));
    assert!(!http::is_exempt_path("/", &none));
    // Empty entries match nothing.
    assert!(!http::is_exempt_path("/health", &[""]));
    // `/` as an entry exempts every clean absolute path.
    assert!(http::is_exempt_path("/", &["/"]));
    assert!(http::is_exempt_path("/anything/at/all", &["/"]));
    // A query string is the caller's to strip; it is not part of the path.
    assert!(!http::is_exempt_path("/health?x=1", &["/health"]));
}

// ---------- A10 header lists ----------

#[test]
fn a10_header_lists() {
    assert_eq!(
        http::STRIPPED_RESPONSE_HEADERS,
        [
            "etag",
            "content-md5",
            "last-modified",
            "content-encoding",
            "digest",
            "repr-digest",
            "content-digest",
            "content-length",
            "transfer-encoding",
            "content-range",
            "accept-ranges",
            "trailer"
        ]
    );
    assert_eq!(
        http::STRIPPED_REQUEST_HEADERS,
        [
            "x-http-method-override",
            "x-http-method",
            "x-method-override",
            "accept-encoding",
            "range",
            "if-range",
            "x-original-url",
            "x-rewrite-url",
            "if-none-match",
            "if-modified-since",
            "if-match",
            "if-unmodified-since",
            "pqe-request"
        ]
    );
    assert_eq!(
        http::SENDFILE_HEADERS,
        [
            "x-sendfile",
            "x-sendfile2",
            "x-sendfile-temporary",
            "x-accel-redirect",
            "x-lighttpd-send-file"
        ]
    );
    for h in http::STRIPPED_RESPONSE_HEADERS
        .iter()
        .chain(http::STRIPPED_REQUEST_HEADERS)
        .chain(http::SENDFILE_HEADERS)
    {
        assert_eq!(*h, h.to_ascii_lowercase());
    }
}

// ---------- A11 wraps_response ----------

#[test]
fn a11_wraps_response() {
    for (m, s) in [
        ("GET", 200),
        ("POST", 201),
        ("PUT", 400),
        ("get", 404),
        ("GET", 500),
        ("DELETE", 200),
        ("GET", 99),
        ("GET", 200 + 100),
    ] {
        assert!(http::wraps_response(m, s), "{m} {s}");
    }
    for (m, s) in [
        ("HEAD", 200),
        ("head", 200),
        ("Head", 404),
        ("GET", 100),
        ("GET", 101),
        ("GET", 199),
        ("POST", 204),
        ("GET", 205),
        ("GET", 304),
    ] {
        assert!(!http::wraps_response(m, s), "{m} {s}");
    }
    assert!(http::wraps_response("GET", 200));
    assert!(http::wraps_response("GET", 203));
    assert!(http::wraps_response("GET", 206));
    assert!(http::wraps_response("GET", 303));
    assert!(http::wraps_response("GET", 305));
}

// ---------- A12 is_media_type / is_encrypted_request ----------

#[test]
fn a12_is_media_type() {
    for ct in [
        "application/vnd.xwing-hpke",
        "Application/VND.xwing-hpke ; charset=binary",
        "APPLICATION/VND.XWING-HPKE",
        "  application/vnd.xwing-hpke  ",
        "application/vnd.xwing-hpke;",
        "application/vnd.xwing-hpke;a=b;c=d",
        "\tapplication/vnd.xwing-hpke\t;x",
    ] {
        assert!(http::is_media_type(ct), "{ct}");
    }
    for ct in [
        "",
        ";",
        "application/json",
        "application/vnd.xwing-hpke+json",
        "application/vnd.xwing-hpkes",
        "x/application/vnd.xwing-hpke",
        "text/plain; x=application/vnd.xwing-hpke",
        "; application/vnd.xwing-hpke",
    ] {
        assert!(!http::is_media_type(ct), "{ct}");
    }
}

#[test]
fn a12_is_encrypted_request_matrix() {
    let media = Some("application/vnd.xwing-hpke");
    let json = Some("application/json");
    let ct_cases = [None, media, json];
    let hdr_cases = [None, Some(""), Some("AQID")];
    for method in [
        "GET", "head", "DELETE", "Options", "POST", "put", "PATCH", "",
    ] {
        for ct in ct_cases {
            for h in hdr_cases {
                let want = if http::is_bodyless(method) {
                    h == Some("AQID")
                } else {
                    ct == media
                };
                assert_eq!(
                    http::is_encrypted_request(method, ct, h),
                    want,
                    "{method} {ct:?} {h:?}"
                );
            }
        }
    }
    // A parameterised, mixed-case media type counts for body methods only.
    assert!(http::is_encrypted_request(
        "POST",
        Some("Application/VND.xwing-hpke ; charset=binary"),
        None
    ));
    assert!(!http::is_encrypted_request(
        "GET",
        Some("application/vnd.xwing-hpke"),
        None
    ));
}

// ---------- Integration: a downstream user of the whole amendment ----------

#[test]
fn integration_server_and_client_use_only_the_new_items() {
    // Server: ring from text, then extended atomically; keys document served at the well-known path.
    let mut ring = Keyring::new();
    ring.add_text(SK1).unwrap();
    let doc = http::public_keys_document(&ring);
    assert!(doc.contains(&ring.primary_public_key().unwrap().to_text()));

    // Client: finds the key in the document's `public_key`, seals text and an HTTP request.
    let pk_text = doc
        .split(r#""public_key":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let pk = PublicKey::from_text(pk_text).unwrap();
    let aad = encode_aad(&["users", "email"]).unwrap();
    let text = pk.seal_text(b"secret", &aad, b"ctx").unwrap();
    assert_eq!(sk(SK1).open_text(&text, &aad, b"ctx").unwrap(), b"secret");
    let m = pk.seal(b"secret", &aad, b"ctx").unwrap();
    assert_eq!(ring.open(&m, &aad, b"ctx").unwrap(), b"secret");

    let method = "POST";
    let (q, opener) =
        http::seal_request(&pk, method, "/orders", "text/plain", b"hello", NOW).unwrap();
    let header = http::encode_header(&q);
    assert!(http::is_encrypted_request(
        method,
        Some(http::MEDIA_TYPE),
        None
    ));
    assert!(http::is_encrypted_request("GET", None, Some(&header)));
    assert!(!http::is_exempt_path("/orders", &["/health", "/public/"]));
    assert!(http::is_exempt_path("/health", &["/health", "/public/"]));
    let store = MemoryReplayStore::new(http::DEFAULT_CAPACITY);
    let req = http::open_request_checked(&ring, &store, method, "/orders", &q, NOW, 300).unwrap();
    assert_eq!(req.body, b"hello");
    assert!(http::wraps_response(method, 200));
    let r = req.sealer.seal(200, "text/plain", b"ok").unwrap();
    let (ct, body) = opener.open(200, &r).unwrap();
    assert_eq!(ct, "text/plain");
    assert!(!http::is_media_type(&ct));
    assert_eq!(body, b"ok");

    // A failed request maps to its status and the shared rejection body.
    let again = http::open_request_checked(&ring, &store, method, "/orders", &q, NOW, 300);
    let status = again.unwrap_err().code().http_status();
    assert_eq!(status, 400);
    assert_eq!(http::REJECTION_BODY, "invalid encrypted request");
    assert_eq!(http::WELL_KNOWN_PATH, "/.well-known/xwing-hpke-keys");
    assert!(http::STRIPPED_RESPONSE_HEADERS.contains(&"content-length"));
    assert!(http::STRIPPED_REQUEST_HEADERS.contains(&"x-http-method"));
    assert!(http::SENDFILE_HEADERS.contains(&"x-sendfile"));
    assert_eq!(http::replay_ttl_secs(300), 601);

    // Rotation: add a second key, atomically; a bad addition leaves the ring as it was.
    assert!(ring.add_text(&format!("{SK2} garbage")).is_err());
    assert_eq!(ring.public_keys().len(), 1);
    ring.add_text(SK2).unwrap();
    assert_eq!(ring.public_keys().len(), 2);
    let text2 = sk(SK2).public_key().seal_text(b"s2", b"", b"").unwrap();
    assert_eq!(sk(SK2).open_text(&text2, b"", b"").unwrap(), b"s2");
}

// ---------- Review follow-ups ----------

#[test]
fn a9_trailing_slash_on_entries_is_ignored() {
    for p in [
        "/public",
        "/public/",
        "/public//",
        "/public/;x",
        "/public/x",
    ] {
        let with = http::is_exempt_path(p, &["/public/"]);
        assert_eq!(with, http::is_exempt_path(p, &["/public"]), "{p}");
        assert!(with, "{p}");
    }
    for p in ["/publicity", "/publicity/x", "/publi", "/"] {
        assert!(!http::is_exempt_path(p, &["/public/"]), "{p}");
        assert!(!http::is_exempt_path(p, &["/public"]), "{p}");
    }
    assert!(!http::is_exempt_path("/public", &["/public//"]));
    assert!(!http::is_exempt_path("/a", &["//"]));
    assert!(!http::is_exempt_path("/a", &["///"]));
    assert!(!http::is_exempt_path("/a/b", &["/a//b", "/a//"]));
}

#[test]
fn a9_fail_closed_hardening() {
    let ex = ["/public", "/"];
    for p in [
        "/public/a\tb",
        "/public/a\0b",
        "/public/a b",
        "/public/\u{ff0e}\u{ff0e}/admin",
        "/public/caf\u{e9}",
        "/public/\u{7f}",
        "/public/%25",
        "/public/%252e%252e/admin",
        "/public/%252E%252E/admin",
        "/public/a%25b",
        "/public/..;/admin",
        "/public/.;x/admin",
        "/public/%2e%2e;/admin",
        "/public/%2E%2E;a=b/admin",
        "/public/..;",
    ] {
        assert!(!http::is_exempt_path(p, &ex), "{p:?}");
    }
    // A `;` after a real name is fine, and so is a dot name that is not the whole segment.
    assert!(http::is_exempt_path("/public/a;..", &ex));
    assert!(http::is_exempt_path("/public/;..", &ex));
}

#[test]
fn a12_only_space_and_tab_are_whitespace() {
    assert!(http::is_media_type(" \tapplication/vnd.xwing-hpke\t "));
    for ct in [
        "\u{3000}application/vnd.xwing-hpke",
        "application/vnd.xwing-hpke\u{a0}",
        "\u{a0}application/vnd.xwing-hpke",
        "application/vnd.xwing-hpke\r\n",
        "application/vnd.xwing-hpke\n",
        "\u{b}application/vnd.xwing-hpke",
        "application/vnd.xwing-hpke\u{c}",
        "\u{c}application/vnd.xwing-hpke;x",
    ] {
        assert!(!http::is_media_type(ct), "{ct:?}");
    }
}

#[test]
fn a8_lists_only_keys_with_a_secret_half() {
    let other = SecretKey::generate().unwrap().public_key().to_text();
    let mine = sk(SK1);
    let ring = Keyring::from_text(&format!("{other} {SK1}")).unwrap();
    assert_eq!(ring.public_keys().len(), 2);
    let want = format!(
        r#"{{"keys":[{{"id":"{}","public_key":"{}"}}],"primary":"{}"}}"#,
        mine.id(),
        mine.public_key().to_text(),
        mine.id()
    );
    assert_eq!(http::public_keys_document(&ring), want);
    // Public keys only: nothing is advertised.
    let pk_only = Keyring::from_text(&other).unwrap();
    assert_eq!(
        http::public_keys_document(&pk_only),
        r#"{"keys":[],"primary":null}"#
    );
    // Order follows the ring; primary is the first secret-backed key.
    let ring = Keyring::from_text(&format!("{SK2} {other} {SK1}")).unwrap();
    let doc = http::public_keys_document(&ring);
    let (a, b) = (sk(SK2).id().to_string(), mine.id().to_string());
    assert!(doc.find(&a).unwrap() < doc.find(&b).unwrap());
    assert!(doc.ends_with(&format!(r#""primary":"{a}"}}"#)));
    assert!(!doc.contains(&other));
}

#[test]
fn a1_open_picks_the_key_by_kid() {
    let ring = Keyring::from_text(&format!("{SK2} {SK1}")).unwrap();
    let m = sk(SK1).public_key().seal(b"for one", b"a", b"c").unwrap();
    assert_eq!(ring.open(&m, b"a", b"c").unwrap(), b"for one");
    let m2 = sk(SK2).public_key().seal(b"for two", b"a", b"c").unwrap();
    assert_eq!(ring.open(&m2, b"a", b"c").unwrap(), b"for two");
    assert_eq!(ring.decrypt(&m, b"a", b"c").unwrap(), b"for one");
}

#[test]
fn a1_a3_version_and_suite_rejections() {
    let key = sk(SK1);
    let ring = Keyring::from_text(SK1).unwrap();
    let m = key.public_key().seal(b"x", b"", b"").unwrap();
    for (idx, val, want) in [
        (4, 2, ErrorCode::UnsupportedVersion),
        (5, 9, ErrorCode::UnsupportedSuite),
    ] {
        let mut bad = m.clone();
        bad[idx] = val;
        assert_eq!(code(ring.open(&bad, b"", b"")), want);
        let text = format!("pqe1m:{}", b64url(&bad));
        assert_eq!(code(key.open_text(&text, b"", b"")), want);
    }
}

#[test]
fn a3_open_text_rejects_m_prefix_around_other_objects() {
    let key = sk(SK1);
    let mut r = Keyring::new();
    r.add_data_key(DataKey::generate().unwrap()).unwrap();
    let f = r.encrypt(b"d", b"", b"").unwrap();
    for obj in [f, key.to_bytes().to_vec(), key.public_key().to_bytes()] {
        let text = format!("pqe1m:{}", b64url(&obj));
        assert_eq!(
            code(key.open_text(&text, b"", b"")),
            ErrorCode::InvalidFormat
        );
    }
}

/// Base64url without padding, for building armor around chosen bytes.
fn b64url(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | u32::from(*b) << (16 - 8 * i));
        for i in 0..=c.len() {
            out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn a9_query_and_fragment_characters_fail_closed() {
    for p in [
        "/public/..#",
        "/public/..#x",
        "/public/.#",
        "/public/x#y",
        "/public/..?",
        "/health?x=1",
    ] {
        assert!(
            !http::is_exempt_path(p, &["/public", "/health", "/"]),
            "{p}"
        );
    }
}

// ---------- A13 is_stripped_request_header ----------

#[test]
fn a13_every_entry_matches_in_any_case_and_with_underscores() {
    for h in http::STRIPPED_REQUEST_HEADERS {
        let upper = h.to_ascii_uppercase();
        let mixed: String = h
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        let under = h.replace('-', "_");
        let under_upper = under.to_ascii_uppercase();
        for name in [h.to_string(), upper, mixed, under, under_upper] {
            assert!(http::is_stripped_request_header(&name), "{name}");
        }
    }
    assert!(http::is_stripped_request_header("x_http_method_override"));
    assert!(http::is_stripped_request_header("ACCEPT_ENCODING"));
    assert!(http::is_stripped_request_header("If_None_Match"));
    assert!(http::is_stripped_request_header("If-Modified-Since"));
    assert!(http::is_stripped_request_header("PQE-Request"));
    assert!(http::is_stripped_request_header("pqe_request"));
    assert!(http::is_stripped_request_header(
        &http::REQUEST_HEADER.to_ascii_lowercase()
    ));
}

#[test]
fn a13_near_misses_are_not_stripped() {
    for name in [
        "",
        "x-http-method-overrid",
        "x-http-method-override2",
        "-x-http-method-override",
        "x-http-method-override ",
        " range",
        "accept",
        "content-encoding",
        "ranges",
        "rang",
        "x.http.method.override",
        "x http method override",
        "if-none-matc",
        "content-type",
        "pqe-requests",
        "pqe-respons",
        // Non-ASCII look-alikes (same byte length where possible, and different lengths).
        "r\u{430}nge",
        "ranGe\u{212a}",
        "\u{212a}range",
        "if-m\u{e0}tch",
        "accept\u{2011}encoding",
        "accept\u{2010}encoding",
    ] {
        assert!(!http::is_stripped_request_header(name), "{name:?}");
    }
}
