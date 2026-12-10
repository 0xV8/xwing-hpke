//! Generates `test-vectors/v1.json`:
//! `cargo run -p xwing-hpke --example gen_vectors > test-vectors/v1.json`
//!
//! The secret keys are fixed, public test seeds; data keys, nonces and HPKE ephemerals are
//! random, so the file is generated once and then committed.

use serde_json::{Value, json};
use xwing_hpke::{DataKey, Keyring, SecretKey, encode_aad, http};

const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 300;

fn secret_from_seed(first: u8) -> SecretKey {
    let mut s = vec![0x50, 0x51, 0x45, 0x53, 1, 1];
    s.extend((0..32).map(|i| first.wrapping_add(i)));
    SecretKey::from_bytes(&s).unwrap()
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn with_prefix(prefix: &str, bytes: &[u8]) -> String {
    let m = b64(bytes);
    format!("{prefix}{m}")
}

/// base64url without padding, for armoring objects built by hand.
fn b64(b: &[u8]) -> String {
    http::encode_header(b)
}

struct Gen {
    new: SecretKey,
    old: SecretKey,
    unknown: SecretKey,
    dk: DataKey,
    vectors: Vec<Value>,
}

impl Gen {
    fn decrypt(
        &mut self,
        name: &str,
        input: Value,
        aad: Value,
        context: &str,
        expect: &str,
        plaintext: Option<&[u8]>,
    ) {
        let mut v = json!({"name": name, "op": "decrypt", "context": context, "expect": expect});
        let o = v.as_object_mut().unwrap();
        for (k, val) in input
            .as_object()
            .unwrap()
            .iter()
            .chain(aad.as_object().unwrap())
        {
            o.insert(k.clone(), val.clone());
        }
        if let Some(p) = plaintext {
            o.insert("plaintext_hex".into(), json!(hx(p)));
        }
        self.vectors.push(v);
    }
}

fn aad_hex(b: &[u8]) -> Value {
    json!({"aad": hx(b)})
}

fn main() {
    let (new, old, unknown) = (
        secret_from_seed(0x00),
        secret_from_seed(0x40),
        secret_from_seed(0x80),
    );
    let dk = DataKey::generate().unwrap();
    let wrapped_text = dk.wrap_text(new.public_key()).unwrap();
    let keyring = format!(
        "{},{},{}",
        new.to_text().as_str(),
        old.to_text().as_str(),
        wrapped_text
    );
    Keyring::from_text(&keyring).unwrap();
    let mut g = Gen {
        new: new.clone(),
        old: old.clone(),
        unknown: unknown.clone(),
        dk: dk.clone(),
        vectors: vec![],
    };

    // positive M vectors (binary and text, plain aad and structured aad parts)
    let m_new = new
        .public_key()
        .seal(b"hello post-quantum world", b"aad-1", b"ctx-1")
        .unwrap();
    g.decrypt(
        "m_new_binary",
        json!({"input_hex": hx(&m_new)}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "ok",
        Some(b"hello post-quantum world"),
    );
    let m_old = old
        .public_key()
        .seal(b"sealed to the rotated-out key", b"", b"")
        .unwrap();
    g.decrypt(
        "m_old_key_binary",
        json!({"input_hex": hx(&m_old)}),
        aad_hex(b""),
        "",
        "ok",
        Some(b"sealed to the rotated-out key"),
    );
    let parts = encode_aad::<&[u8]>(&[b"users", b"email", b"42"]).unwrap();
    let m_text = new
        .public_key()
        .seal(
            "caf\u{e9} \u{1f510}".as_bytes(),
            &parts,
            "ctx-\u{e9}".as_bytes(),
        )
        .unwrap();
    g.decrypt(
        "m_text_armor_aad_parts",
        json!({"input_text": with_prefix("pqe1m:", &m_text)}),
        json!({"aad_parts": ["users", "email", 42]}),
        "ctx-\u{e9}",
        "ok",
        Some("caf\u{e9} \u{1f510}".as_bytes()),
    );
    let m_empty = new.public_key().seal(b"", b"", b"").unwrap();
    g.decrypt(
        "m_empty_plaintext",
        json!({"input_hex": hx(&m_empty)}),
        aad_hex(b""),
        "",
        "ok",
        Some(b""),
    );

    // positive F vectors
    let f_bin = dk
        .encrypt(b"field value", b"table|column", b"ctx-f")
        .unwrap();
    g.decrypt(
        "f_binary",
        json!({"input_hex": hx(&f_bin)}),
        aad_hex(b"table|column"),
        "ctx-f",
        "ok",
        Some(b"field value"),
    );
    let f_parts = dk
        .encrypt(
            b"row data",
            &encode_aad::<&[u8]>(&[b"orders", b"note", b"7"]).unwrap(),
            b"",
        )
        .unwrap();
    g.decrypt(
        "f_text_armor_aad_parts",
        json!({"input_text": with_prefix("pqe1f:", &f_parts)}),
        json!({"aad_parts": ["orders", "note", 7]}),
        "",
        "ok",
        Some(b"row data"),
    );
    g.decrypt(
        "f_empty_plaintext",
        json!({"input_hex": hx(&dk.encrypt(b"", b"", b"").unwrap())}),
        aad_hex(b""),
        "",
        "ok",
        Some(b""),
    );

    // negative M vectors
    let flip_last = |v: &[u8]| {
        let mut t = v.to_vec();
        *t.last_mut().unwrap() ^= 1;
        t
    };
    g.decrypt(
        "m_tampered_bit",
        json!({"input_hex": hx(&flip_last(&m_new))}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "decryption_failed",
        None,
    );
    g.decrypt(
        "m_wrong_aad",
        json!({"input_hex": hx(&m_new)}),
        aad_hex(b"aad-2"),
        "ctx-1",
        "decryption_failed",
        None,
    );
    g.decrypt(
        "m_wrong_context",
        json!({"input_hex": hx(&m_new)}),
        aad_hex(b"aad-1"),
        "ctx-2",
        "decryption_failed",
        None,
    );
    let m_unknown = unknown.public_key().seal(b"x", b"aad-1", b"ctx-1").unwrap();
    g.decrypt(
        "m_unknown_kid",
        json!({"input_hex": hx(&m_unknown)}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "unknown_key",
        None,
    );
    let mut v2 = m_new.clone();
    v2[4] = 0x02;
    g.decrypt(
        "m_version_0x02",
        json!({"input_hex": hx(&v2)}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "unsupported_version",
        None,
    );
    let mut s9 = m_new.clone();
    s9[5] = 0x09;
    g.decrypt(
        "m_suite_0x09",
        json!({"input_hex": hx(&s9)}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "unsupported_suite",
        None,
    );
    g.decrypt(
        "m_truncated",
        json!({"input_hex": hx(&m_new[..100])}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "invalid_format",
        None,
    );
    g.decrypt(
        "m_wrong_text_prefix",
        json!({"input_text": with_prefix("pqe1f:", &m_new)}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "invalid_format",
        None,
    );
    g.decrypt(
        "m_not_armor",
        json!({"input_text": "pqe9m:AAAA"}),
        aad_hex(b""),
        "",
        "invalid_format",
        None,
    );
    g.decrypt(
        "m_padded_base64",
        json!({"input_text": format!("pqe1m:{}=", b64(&m_new))}),
        aad_hex(b"aad-1"),
        "ctx-1",
        "invalid_format",
        None,
    );

    // negative F vectors
    g.decrypt(
        "f_tampered_bit",
        json!({"input_hex": hx(&flip_last(&f_bin))}),
        aad_hex(b"table|column"),
        "ctx-f",
        "decryption_failed",
        None,
    );
    g.decrypt(
        "f_wrong_aad",
        json!({"input_hex": hx(&f_bin)}),
        aad_hex(b"table|other"),
        "ctx-f",
        "decryption_failed",
        None,
    );
    g.decrypt(
        "f_wrong_context",
        json!({"input_hex": hx(&f_bin)}),
        aad_hex(b"table|column"),
        "ctx-x",
        "decryption_failed",
        None,
    );
    let f_other = DataKey::generate()
        .unwrap()
        .encrypt(b"x", b"", b"")
        .unwrap();
    g.decrypt(
        "f_unknown_kid",
        json!({"input_hex": hx(&f_other)}),
        aad_hex(b""),
        "",
        "unknown_key",
        None,
    );
    let mut fv = f_bin.clone();
    fv[4] = 0x02;
    g.decrypt(
        "f_version_0x02",
        json!({"input_hex": hx(&fv)}),
        aad_hex(b""),
        "",
        "unsupported_version",
        None,
    );
    let mut fs = f_bin.clone();
    fs[5] = 0x09;
    g.decrypt(
        "f_suite_0x09",
        json!({"input_hex": hx(&fs)}),
        aad_hex(b""),
        "",
        "unsupported_suite",
        None,
    );
    g.decrypt(
        "f_truncated",
        json!({"input_hex": hx(&f_bin[..40])}),
        aad_hex(b""),
        "",
        "invalid_format",
        None,
    );

    // wrapped data key vectors
    let w = dk.wrap(new.public_key()).unwrap();
    let unwrap = |name: &str, input: Value, sk: &SecretKey, expect: &str, id: Option<String>| {
        let mut v = json!({"name": name, "op": "unwrap", "secret_key": sk.to_text().as_str(), "expect": expect});
        let o = v.as_object_mut().unwrap();
        for (k, val) in input.as_object().unwrap() {
            o.insert(k.clone(), val.clone());
        }
        if let Some(id) = id {
            o.insert("expect_key_id".into(), json!(id));
        }
        v
    };
    let dk_id = dk.id().to_string();
    let mut unwraps = vec![
        unwrap(
            "w_binary",
            json!({"input_hex": hx(&w)}),
            &new,
            "ok",
            Some(dk_id.clone()),
        ),
        unwrap(
            "w_text_armor",
            json!({"input_text": wrapped_text}),
            &new,
            "ok",
            Some(dk_id),
        ),
        unwrap(
            "w_wrong_secret_key",
            json!({"input_hex": hx(&w)}),
            &old,
            "unknown_key",
            None,
        ),
        unwrap(
            "w_tampered_bit",
            json!({"input_hex": hx(&flip_last(&w))}),
            &new,
            "decryption_failed",
            None,
        ),
        unwrap(
            "w_truncated",
            json!({"input_hex": hx(&w[..500])}),
            &new,
            "invalid_format",
            None,
        ),
    ];
    g.vectors.append(&mut unwraps);

    // HTTP requests opened at a fixed `now`
    let request = |name: &str,
                   q: &[u8],
                   method: &str,
                   target: &str,
                   now: u64,
                   expect: &str,
                   content_type: &str,
                   body: Option<&[u8]>| {
        let mut v = json!({"name": name, "op": "open_request", "input_hex": hx(q), "method": method, "target": target,
            "now": now, "window_secs": WINDOW, "expect": expect});
        if let Some(b) = body {
            v["content_type"] = json!(content_type);
            v["plaintext_hex"] = json!(hx(b));
        }
        v
    };
    let (q_post, _) = http::seal_request(
        new.public_key(),
        "POST",
        "/v1/items?x=1",
        "application/json",
        b"{\"hello\":\"world\"}",
        NOW,
    )
    .unwrap();
    let (q_get, _) = http::seal_request(old.public_key(), "GET", "/health", "", b"", NOW).unwrap();
    let (q_unknown, _) =
        http::seal_request(unknown.public_key(), "POST", "/", "text/plain", b"x", NOW).unwrap();
    let mut q_ver = q_post.clone();
    q_ver[4] = 0x02;
    g.vectors.extend([
        request(
            "q_post_ok",
            &q_post,
            "POST",
            "/v1/items?x=1",
            NOW,
            "ok",
            "application/json",
            Some(b"{\"hello\":\"world\"}"),
        ),
        request(
            "q_post_window_edge_ok",
            &q_post,
            "POST",
            "/v1/items?x=1",
            NOW + WINDOW,
            "ok",
            "application/json",
            Some(b"{\"hello\":\"world\"}"),
        ),
        request(
            "q_get_old_key_ok",
            &q_get,
            "GET",
            "/health",
            NOW,
            "ok",
            "",
            Some(b""),
        ),
        request(
            "q_expired",
            &q_post,
            "POST",
            "/v1/items?x=1",
            NOW + WINDOW + 1,
            "request_expired",
            "",
            None,
        ),
        request(
            "q_from_the_future",
            &q_post,
            "POST",
            "/v1/items?x=1",
            NOW - WINDOW - 1,
            "request_expired",
            "",
            None,
        ),
        request(
            "q_wrong_target",
            &q_post,
            "POST",
            "/v1/other",
            NOW,
            "decryption_failed",
            "",
            None,
        ),
        request(
            "q_wrong_method",
            &q_post,
            "PUT",
            "/v1/items?x=1",
            NOW,
            "decryption_failed",
            "",
            None,
        ),
        request(
            "q_tampered_bit",
            &flip_last(&q_post),
            "POST",
            "/v1/items?x=1",
            NOW,
            "decryption_failed",
            "",
            None,
        ),
        request(
            "q_unknown_kid",
            &q_unknown,
            "POST",
            "/",
            NOW,
            "unknown_key",
            "",
            None,
        ),
        request(
            "q_version_0x02",
            &q_ver,
            "POST",
            "/v1/items?x=1",
            NOW,
            "unsupported_version",
            "",
            None,
        ),
        request(
            "q_truncated",
            &q_post[..200],
            "POST",
            "/v1/items?x=1",
            NOW,
            "invalid_format",
            "",
            None,
        ),
    ]);

    // keyring loading failures: a public key with an ML-KEM coefficient >= q, and a duplicate kid
    let mut bad_pk = new.public_key().to_bytes();
    bad_pk[6] = 0xff;
    bad_pk[7] |= 0x0f;
    let load = |name: &str, text: String, expect: &str| json!({"name": name, "op": "load_keyring", "keyring_text": text, "expect": expect});
    g.vectors.extend([
        load(
            "keyring_public_key_coefficient_not_reduced",
            with_prefix("pqe1pk:", &bad_pk),
            "invalid_key",
        ),
        load(
            "keyring_duplicate_kid",
            format!("{},{}", new.to_text().as_str(), new.public_key().to_text()),
            "invalid_argument",
        ),
        load(
            "keyring_duplicate_secret_key",
            format!("{} {}", old.to_text().as_str(), old.to_text().as_str()),
            "invalid_argument",
        ),
        load(
            "keyring_wrong_prefix",
            "pqe1m:AAAA".to_string(),
            "invalid_format",
        ),
        load("keyring_ok_public_only", new.public_key().to_text(), "ok"),
    ]);

    let doc = json!({
        "format": "xwing-hpke-test-vectors",
        "version": 1,
        "description": "Cross-language vectors. Load `keyring` with Keyring.from_text. op=decrypt: Keyring.decrypt (input_hex) or decrypt_text (input_text) with aad (hex bytes) or aad_parts (strings and integers, an integer becomes its decimal ASCII; encode with encode_aad) and context (UTF-8 string). op=unwrap: DataKey.unwrap(input, secret_key) and compare the data key id with expect_key_id. op=load_keyring: Keyring.from_text(keyring_text) must succeed or fail with the code. op=open_request: http.open_request(keyring, method, target, input, now, window_secs); content_type and plaintext_hex are the expected request content. expect is `ok` or an error code of Contract 00 section 12.",
        "keyring": keyring,
        "keys": {
            "secret_keys": [g.new.to_text().as_str(), g.old.to_text().as_str()],
            "public_keys": [g.new.public_key().to_text(), g.old.public_key().to_text()],
            "key_ids": [g.new.id().to_string(), g.old.id().to_string()],
            "unknown_secret_key": g.unknown.to_text().as_str(),
            "data_key_id": g.dk.id().to_string(),
        },
        "http": {"now": NOW, "window_secs": WINDOW},
        "vectors": g.vectors,
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
