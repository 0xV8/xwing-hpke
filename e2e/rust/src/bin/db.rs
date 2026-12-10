//! rusqlite app using `Keyring` with AAD `[table, column]` and context `xwing-hpke:db`
//! (Contract 06 section 2.1, impl `rust-rusqlite`).
use pqe_e2e_rust::{Args, die, keyring};
use xwing_hpke::{Keyring, encode_aad};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const IMPL: &str = "rust-rusqlite";
const CONTEXT: &[u8] = b"xwing-hpke:db";

fn aad(column: &str) -> Vec<u8> {
    encode_aad(&["people", column]).unwrap_or_else(|e| die(&e.to_string()))
}

fn encrypt(ring: &Keyring, column: &str, plain: &[u8]) -> String {
    ring.encrypt_text(plain, &aad(column), CONTEXT)
        .unwrap_or_else(|e| die(&format!("encrypt {column}: {e}")))
}

fn decrypt(ring: &Keyring, column: &str, text: &str) -> Vec<u8> {
    ring.decrypt_text(text, &aad(column), CONTEXT)
        .unwrap_or_else(|e| die(&format!("decrypt {column}: {e}")))
}

fn main() {
    let a = Args::parse();
    let db = Connection::open(a.need("db")).unwrap_or_else(|e| die(&e.to_string()));
    db.execute_batch("CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)")
        .unwrap_or_else(|e| die(&e.to_string()));
    let ring = keyring();
    match a.words.first().map(String::as_str) {
        Some("write") => {
            let rows: i64 = a.need("rows").parse().unwrap_or_else(|_| die("bad --rows"));
            let tag = a.need("tag");
            for i in 0..rows {
                let ssn = encrypt(&ring, "ssn", format!("{tag}-ssn-{i}").as_bytes());
                let profile = encrypt(&ring, "profile", json!({"impl": tag, "i": i}).to_string().as_bytes());
                db.execute(
                    "INSERT INTO people(name, ssn, profile) VALUES (?1, ?2, ?3)",
                    params![format!("{tag}-{i}"), ssn, profile],
                )
                .unwrap_or_else(|e| die(&e.to_string()));
            }
            println!("{}", json!({"impl": IMPL, "wrote": rows}));
        }
        Some("read") => {
            let mut stmt = db
                .prepare("SELECT id, name, ssn, profile FROM people ORDER BY id")
                .unwrap_or_else(|e| die(&e.to_string()));
            let raw: Vec<(i64, Option<String>, Option<String>, Option<String>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .and_then(|it| it.collect())
                .unwrap_or_else(|e| die(&e.to_string()));
            // Decrypt everything before printing anything: a failure must leave stdout empty.
            let mut out = Vec::new();
            for (id, name, ssn, profile) in raw {
                let ssn = ssn.map(|t| String::from_utf8(decrypt(&ring, "ssn", &t)).unwrap_or_else(|_| die("ssn not utf-8")));
                let profile: Option<Value> = profile.map(|t| {
                    serde_json::from_slice(&decrypt(&ring, "profile", &t)).unwrap_or_else(|_| die("profile not JSON"))
                });
                out.push(json!({"id": id, "name": name, "ssn": ssn, "profile": profile}));
            }
            println!("{}", Value::Array(out));
        }
        _ => die("usage: rust-rusqlite-db --db FILE (write --rows N --tag T | read)"),
    }
}
