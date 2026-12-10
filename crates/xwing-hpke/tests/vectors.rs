//! Verifies every entry of `test-vectors/v1.json` as it exists on disk against the core.

use serde_json::Value;
use xwing_hpke::{DataKey, ErrorCode, KeyId, Keyring, SecretKey, encode_aad, http};

fn load() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/v1.json");
    let text = std::fs::read_to_string(path).expect("test-vectors/v1.json must exist");
    serde_json::from_str(&text).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("missing string {k} in {v}"))
}

fn aad_of(v: &Value) -> Vec<u8> {
    match v.get("aad_parts") {
        Some(parts) => {
            let owned: Vec<Vec<u8>> = parts
                .as_array()
                .unwrap()
                .iter()
                .map(|p| match p {
                    Value::String(t) => t.as_bytes().to_vec(),
                    n => n.as_u64().unwrap().to_string().into_bytes(),
                })
                .collect();
            encode_aad(&owned.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap()
        }
        None => hex::decode(s(v, "aad")).unwrap(),
    }
}

fn input_of(v: &Value) -> (Option<Vec<u8>>, Option<&str>) {
    (
        v.get("input_hex")
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap()),
        v.get("input_text").map(|t| t.as_str().unwrap()),
    )
}

fn check<T: std::fmt::Debug>(
    name: &str,
    expect: &str,
    r: xwing_hpke::Result<T>,
    on_ok: impl FnOnce(T),
) {
    match (expect, r) {
        ("ok", Ok(t)) => on_ok(t),
        ("ok", Err(e)) => panic!("{name}: expected ok, got {e}"),
        (code, Ok(t)) => panic!("{name}: expected {code}, got Ok({t:?})"),
        (code, Err(e)) => {
            assert!(
                ErrorCode::from_code(code).is_some(),
                "{name}: unknown code {code}"
            );
            assert_eq!(e.code().as_str(), code, "{name}");
        }
    }
}

#[test]
fn every_vector_matches_the_core() {
    let doc = load();
    assert_eq!(doc["format"], "xwing-hpke-test-vectors");
    assert_eq!(doc["version"], 1);
    let ring = Keyring::from_text(s(&doc, "keyring")).unwrap();
    let keys = &doc["keys"];
    let ids: Vec<String> = ring
        .public_keys()
        .iter()
        .map(|k| k.id().to_string())
        .collect();
    let listed: Vec<&str> = keys["key_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap())
        .collect();
    assert_eq!(ids, listed);
    for (i, t) in keys["secret_keys"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            SecretKey::from_text(t.as_str().unwrap())
                .unwrap()
                .id()
                .to_string(),
            listed[i]
        );
    }
    assert!(KeyId::from_hex(s(keys, "data_key_id")).is_ok());

    let http_cfg = &doc["http"];
    let mut counts = std::collections::BTreeMap::new();
    let mut codes = std::collections::BTreeSet::new();
    for v in doc["vectors"].as_array().unwrap() {
        let (name, expect, op) = (s(v, "name"), s(v, "expect"), s(v, "op"));
        *counts.entry(op.to_string()).or_insert(0) += 1;
        codes.insert(expect.to_string());
        let expected_pt = v
            .get("plaintext_hex")
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap());
        match op {
            "decrypt" => {
                let (aad, ctx) = (aad_of(v), s(v, "context").as_bytes());
                let r = match input_of(v) {
                    (Some(bytes), None) => ring.decrypt(&bytes, &aad, ctx),
                    (None, Some(text)) => ring.decrypt_text(text, &aad, ctx),
                    _ => panic!("{name}: exactly one of input_hex or input_text"),
                };
                check(name, expect, r, |pt| {
                    assert_eq!(Some(pt), expected_pt, "{name}")
                });
            }
            "unwrap" => {
                let sk = SecretKey::from_text(s(v, "secret_key")).unwrap();
                let r = match input_of(v) {
                    (Some(bytes), None) => DataKey::unwrap(&bytes, &sk),
                    (None, Some(text)) => DataKey::unwrap_text(text, &sk),
                    _ => panic!("{name}: exactly one of input_hex or input_text"),
                };
                check(name, expect, r, |dk| {
                    assert_eq!(dk.id().to_string(), s(v, "expect_key_id"), "{name}")
                });
            }
            "open_request" => {
                let q = hex::decode(s(v, "input_hex")).unwrap();
                let r = http::open_request(
                    &ring,
                    s(v, "method"),
                    s(v, "target"),
                    &q,
                    v["now"].as_u64().unwrap(),
                    v["window_secs"].as_u64().unwrap(),
                );
                check(name, expect, r, |o| {
                    assert_eq!(o.content_type, s(v, "content_type"), "{name}");
                    assert_eq!(Some(o.body), expected_pt, "{name}");
                });
            }
            "load_keyring" => {
                let r = Keyring::from_text(s(v, "keyring_text"));
                check(name, expect, r, |ring| {
                    assert_eq!(ring.public_keys().len(), 1, "{name}")
                });
            }
            other => panic!("{name}: unknown op {other}"),
        }
    }
    assert_eq!(http_cfg["window_secs"], 300);
    assert!(
        counts["decrypt"] >= 20
            && counts["unwrap"] >= 4
            && counts["open_request"] >= 10
            && counts["load_keyring"] >= 4,
        "{counts:?}"
    );
    for needed in [
        "ok",
        "decryption_failed",
        "unknown_key",
        "unsupported_version",
        "unsupported_suite",
        "invalid_format",
        "request_expired",
    ] {
        assert!(codes.contains(needed), "vector file lacks a {needed} case");
    }
}
