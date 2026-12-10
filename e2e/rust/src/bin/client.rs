//! reqwest client using `xwing_hpke::http` (Contract 06 section 2.1, impl `rust-reqwest`).
use pqe_e2e_rust::Args;
use xwing_hpke::{PublicKey, http};
use reqwest::blocking::{Client, Response};
use serde_json::{Value, json};

const IMPL: &str = "rust-reqwest";
const SECRET_MARK: &str = "e2e-secret-plaintext-7f3a";

type Res<T> = Result<T, String>;

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

struct Ctx {
    http: Client,
    base: String,
    pk: Option<PublicKey>,
}

impl Ctx {
    fn pk(&self) -> Res<&PublicKey> {
        self.pk.as_ref().ok_or_else(|| "no public key".to_string())
    }

    /// Seal a request exactly as a user would, returning the raw wire parts.
    fn seal(&self, method: &str, target: &str, body: &[u8]) -> Res<(Vec<u8>, http::ResponseOpener)> {
        let ct = if http::is_bodyless(method) { "" } else { "application/json" };
        http::seal_request(self.pk()?, method, target, ct, body, http::now_unix()).map_err(e)
    }

    fn send(&self, method: &str, target: &str, q: &[u8]) -> Res<Response> {
        let url = format!("{}{}", self.base, target);
        let rb = if http::is_bodyless(method) {
            self.http.request(method.parse().map_err(e)?, url).header(http::REQUEST_HEADER, http::encode_header(q))
        } else {
            self.http
                .request(method.parse().map_err(e)?, url)
                .header("Content-Type", http::MEDIA_TYPE)
                .body(q.to_vec())
        };
        rb.send().map_err(e)
    }

    /// Full round trip: seal, send, check status, open the response.
    fn call(&self, method: &str, target: &str, body: &[u8]) -> Res<Value> {
        let (q, opener) = self.seal(method, target, body)?;
        let resp = self.send(method, target, &q)?;
        let status = resp.status().as_u16();
        let ctype = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).map(String::from);
        let bytes = resp.bytes().map_err(e)?;
        if status != 200 {
            return Err(format!("status {status}: {}", String::from_utf8_lossy(&bytes)));
        }
        let ctype = ctype.unwrap_or_default();
        if http::wraps_response(method, status) && !http::is_media_type(&ctype) {
            return Err(format!("downgrade: unencrypted {status} response to an encrypted request"));
        }
        let (_ct, plain) = opener.open(status, &bytes).map_err(|x| x.code().to_string())?;
        serde_json::from_slice(&plain).map_err(e)
    }
}

fn h1_body() -> Vec<u8> {
    serde_json::to_vec(&json!({"msg": SECRET_MARK, "n": 1, "nested": {"a": [1, 2, 3]}, "uni": "h\u{e9}llo \u{4e16}\u{754c}"})).unwrap()
}

fn h1(c: &Ctx) -> Res<String> {
    let body = h1_body();
    let want: Value = serde_json::from_slice(&body).unwrap();
    let v = c.call("POST", "/echo", &body)?;
    if v["echo"] != want {
        return Err(format!("echo mismatch: {v}"));
    }
    if v["len"].as_u64() != Some(body.len() as u64) {
        return Err(format!("len mismatch: {v}"));
    }
    Ok(format!("server={}", v["server"]))
}

fn h2(c: &Ctx) -> Res<String> {
    let v = c.call("GET", "/echo?name=alice&n=7", b"")?;
    let q = &v["query"];
    let n_ok = q["n"] == json!("7") || q["n"] == json!(7);
    if q["name"] != json!("alice") || !n_ok {
        return Err(format!("query mismatch: {v}"));
    }
    Ok(format!("server={}", v["server"]))
}

fn flip(b: &mut [u8]) {
    let i = b.len() / 2 + 40.min(b.len() / 4);
    b[i] ^= 1;
}

fn expect_rejected(resp: Response, label: &str) -> Res<()> {
    let status = resp.status().as_u16();
    let body = resp.text().map_err(e)?;
    if status == 400 && body == http::REJECTION_BODY {
        Ok(())
    } else {
        Err(format!("{label}: expected 400 'invalid encrypted request', got {status} {body:?}"))
    }
}

fn h3(c: &Ctx) -> Res<String> {
    let (mut q, _) = c.seal("POST", "/echo", &h1_body())?;
    flip(&mut q);
    expect_rejected(c.send("POST", "/echo", &q)?, "POST")?;
    let (mut q, _) = c.seal("GET", "/echo?name=x", b"")?;
    flip(&mut q); // acts on the decoded header value; send() re-encodes it
    expect_rejected(c.send("GET", "/echo?name=x", &q)?, "GET")?;
    Ok("POST and GET tamper rejected".into())
}

fn h4(c: &Ctx) -> Res<String> {
    let (q, opener) = c.seal("POST", "/echo", &h1_body())?;
    let first = c.send("POST", "/echo", &q)?;
    let status = first.status().as_u16();
    let bytes = first.bytes().map_err(e)?;
    if status != 200 {
        return Err(format!("first send status {status}"));
    }
    opener.open(status, &bytes).map_err(|x| x.code().to_string())?;
    expect_rejected(c.send("POST", "/echo", &q)?, "replay")?;
    Ok("200 then 400".into())
}

fn h5(c: &Ctx) -> Res<String> {
    let r = c.http.post(format!("{}/echo", c.base)).header("Content-Type", "application/json").body(h1_body()).send().map_err(e)?;
    let status = r.status().as_u16();
    let body = r.text().map_err(e)?;
    if status != 400 || body != http::REJECTION_BODY {
        return Err(format!("expected 400 {:?}, got {status} {body:?}", http::REJECTION_BODY));
    }
    Ok("plaintext refused with 400".into())
}

fn h6(c: &mut Ctx) -> Res<String> {
    let r = c.http.get(format!("{}{}", c.base, http::WELL_KNOWN_PATH)).send().map_err(e)?;
    if r.status().as_u16() != 200 {
        return Err(format!("well-known status {}", r.status()));
    }
    let doc: Value = serde_json::from_str(&r.text().map_err(e)?).map_err(e)?;
    let primary = doc["primary"].as_str().ok_or("no primary")?;
    let entry = doc["keys"].as_array().ok_or("no keys")?.iter().find(|k| k["id"] == primary).ok_or("primary not listed")?;
    let pk = PublicKey::from_text(entry["public_key"].as_str().ok_or("no public_key")?).map_err(e)?;
    if pk.id().to_string() != primary {
        return Err("advertised id does not match key".into());
    }
    c.pk = Some(pk);
    h1(c)
}

fn h7(c: &Ctx) -> Res<String> {
    let body = h1_body();
    let (q, opener) = c.seal("POST", "/echo", &body)?;
    let resp = c.send("POST", "/echo", &q)?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().map_err(e)?;
    if status != 200 {
        return Err(format!("status {status} through proxy"));
    }
    match opener.open(status, &bytes) {
        Err(x) => Ok(format!("tampered response rejected: {}", x.code())),
        Ok(_) => Err("tampered response was accepted".into()),
    }
}

fn main() {
    let a = Args::parse();
    let scenario = a.need("scenario");
    let mut c = Ctx {
        http: Client::builder().no_proxy().build().unwrap(),
        base: a.need("base-url").trim_end_matches('/').to_string(),
        pk: None,
    };
    if scenario != "H6" {
        let file = a.need("public-key-file");
        match std::fs::read_to_string(&file).map_err(e).and_then(|t| PublicKey::from_text(t.trim()).map_err(e)) {
            Ok(pk) => c.pk = Some(pk),
            Err(m) => finish(&scenario, Err(format!("public key: {m}"))),
        }
    }
    let r = match scenario.as_str() {
        "H1" => h1(&c),
        "H2" => h2(&c),
        "H3" => h3(&c),
        "H4" => h4(&c),
        "H5" => h5(&c),
        "H6" => h6(&mut c),
        "H7" => h7(&c),
        s => Err(format!("unknown scenario {s}")),
    };
    finish(&scenario, r)
}

fn finish(scenario: &str, r: Res<String>) -> ! {
    let (ok, detail) = match r {
        Ok(d) => (true, d),
        Err(d) => (false, d),
    };
    println!("{}", json!({"client": IMPL, "scenario": scenario, "ok": ok, "detail": detail}));
    std::process::exit(if ok { 0 } else { 1 })
}
