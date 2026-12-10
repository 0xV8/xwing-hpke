//! Plain-API program: seal/open (byte-compatible with the CLI `seal --text` / `open`) and a
//! rotation demo (Contract 06 section 2.1, impl `rust-plain`).
use pqe_e2e_rust::{Args, die, keyring};
use xwing_hpke::{DataKey, Keyring, PublicKey, SecretKey, encode_aad};
use serde_json::json;

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e}")))
}

fn fail(e: xwing_hpke::Error) -> ! {
    die(&e.to_string())
}

fn main() {
    let a = Args::parse();
    let aad = a.get("aad").unwrap_or("").as_bytes().to_vec();
    let context = a.get("context").unwrap_or("").as_bytes().to_vec();
    match a.words.first().map(String::as_str) {
        Some("seal") => {
            let pk_text = String::from_utf8(read(&a.need("public-key-file"))).unwrap_or_else(|_| die("key not utf-8"));
            let pk = PublicKey::from_text(pk_text.trim()).unwrap_or_else(|e| fail(e));
            let text = pk.seal_text(&read(&a.need("in")), &aad, &context).unwrap_or_else(|e| fail(e));
            std::fs::write(a.need("out"), text).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("open") => {
            let text = String::from_utf8(read(&a.need("in"))).unwrap_or_else(|_| die("input not utf-8"));
            let plain = keyring().decrypt_text(text.trim(), &aad, &context).unwrap_or_else(|e| fail(e));
            std::fs::write(a.need("out"), plain).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("rotate-demo") => rotate_demo(),
        Some("json-write") => json_write(&a.need("dir")),
        Some("json-read") => json_read(&a.need("dir")),
        _ => die("usage: rust-plain (seal|open|rotate-demo) ..."),
    }
}

/// Key generation, data keys, and a primary-key rotation where old data stays readable.
fn rotate_demo() {
    let aad = encode_aad(&[b"people".as_slice(), b"ssn".as_slice()]).unwrap_or_else(|e| fail(e));
    let ctx = b"xwing-hpke:db";
    let sk1 = SecretKey::generate().unwrap_or_else(|e| fail(e));
    let dk1 = DataKey::generate().unwrap_or_else(|e| fail(e));
    let mut old = Keyring::new();
    old.add_secret_key(sk1.clone()).unwrap_or_else(|e| fail(e));
    old.add_data_key(dk1.clone()).unwrap_or_else(|e| fail(e));
    let before = old.encrypt_text(b"before rotation", &aad, ctx).unwrap_or_else(|e| fail(e));

    // New primary secret key and data key first, old ones kept after them.
    let sk2 = SecretKey::generate().unwrap_or_else(|e| fail(e));
    let dk2 = DataKey::generate().unwrap_or_else(|e| fail(e));
    let wrapped2 = dk2.wrap_text(sk2.public_key()).unwrap_or_else(|e| fail(e));
    let wrapped1 = dk1.wrap_text(sk1.public_key()).unwrap_or_else(|e| fail(e));
    let ring_text = format!("{} {} {wrapped2} {wrapped1}", sk2.to_text().as_str(), sk1.to_text().as_str());
    let new = Keyring::from_text(&ring_text).unwrap_or_else(|e| fail(e));
    let after = new.encrypt_text(b"after rotation", &aad, ctx).unwrap_or_else(|e| fail(e));

    let ok = new.decrypt_text(&before, &aad, ctx).ok().as_deref() == Some(b"before rotation".as_slice())
        && new.decrypt_text(&after, &aad, ctx).ok().as_deref() == Some(b"after rotation".as_slice())
        && old.decrypt_text(&after, &aad, ctx).is_err()
        && new.primary_public_key().map(|k| k.id()) == Some(sk2.id());
    println!("{}", json!({"impl": "rust-plain", "rotation_ok": ok}));
    std::process::exit(if ok { 0 } else { 1 });
}

// ---- J1 (Contract 06 amendment): the shared JSON profile. The core has no JSON helper, so this
// program applies the profile itself with serde_json: depth <= 512 accepted, deeper refused with
// invalid_format, duplicate member names resolve to the last one.

const J_AAD: &[u8] = b"j1";
const J_CTX: &[u8] = b"xwing-hpke:j1";
const LEAF: &str = "\u{1D11E}\u{1F600} end";
const MAX_DEPTH: usize = 512;

fn nested_array_text(depth: usize) -> String {
    format!("{}1{}", "[".repeat(depth), "]".repeat(depth))
}

fn deep_value() -> serde_json::Value {
    let mut v = json!([LEAF]);
    for _ in 1..MAX_DEPTH {
        v = serde_json::Value::Array(vec![v]);
    }
    v
}

/// Nesting depth of a JSON text, ignoring brackets inside strings.
fn json_depth(text: &[u8]) -> usize {
    let (mut depth, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &b in text {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' | b'{' => {
                    depth += 1;
                    max = max.max(depth);
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    max
}

fn decrypt_json(ring: &Keyring, text: &str) -> Result<serde_json::Value, String> {
    let plain = ring.decrypt_text(text.trim(), J_AAD, J_CTX).map_err(|e| e.code().to_string())?;
    if json_depth(&plain) > MAX_DEPTH {
        return Err("invalid_format".into());
    }
    let mut de = serde_json::Deserializer::from_slice(&plain);
    de.disable_recursion_limit();
    serde::Deserialize::deserialize(&mut de).map_err(|_| "invalid_format".to_string())
}

fn json_write(dir: &str) {
    let ring = keyring();
    let put = |name: &str, t: Result<String, xwing_hpke::Error>| {
        std::fs::write(format!("{dir}/{name}"), t.unwrap_or_else(|e| fail(e))).unwrap_or_else(|e| die(&e.to_string()));
    };
    put("deep.pqe", ring.encrypt_text(deep_value().to_string().as_bytes(), J_AAD, J_CTX));
    put("dup.pqe", ring.encrypt_text(br#"{"k":"first","k":"last"}"#, J_AAD, J_CTX));
    put("deep513.pqe", ring.encrypt_text(nested_array_text(MAX_DEPTH + 1).as_bytes(), J_AAD, J_CTX));
    println!("{}", json!({"impl": "rust-plain", "wrote": 3}));
}

fn json_read(dir: &str) {
    let ring = keyring();
    let read = |n: &str| std::fs::read_to_string(format!("{dir}/{n}")).unwrap_or_else(|e| die(&e.to_string()));
    let mut problems = Vec::new();
    match decrypt_json(&ring, &read("deep.pqe")) {
        Ok(v) if v == deep_value() => {}
        other => problems.push(format!("deep: {other:?}").chars().take(80).collect::<String>()),
    }
    match decrypt_json(&ring, &read("dup.pqe")) {
        Ok(v) if v == json!({"k": "last"}) => {}
        other => problems.push(format!("dup: {other:?}")),
    }
    match decrypt_json(&ring, &read("deep513.pqe")) {
        Err(code) if code == "invalid_format" => {}
        other => problems.push(format!("deep513: {:?}", other.map(|_| "accepted"))),
    }
    let ok = problems.is_empty();
    println!("{}", json!({"reader": "rust-plain", "ok": ok, "detail": if ok { "depth 512, duplicate keys, 513 refused".to_string() } else { problems.join("; ") }}));
    std::process::exit(if ok { 0 } else { 1 });
}
