//! axum server speaking the xwing-hpke HTTP protocol directly via `xwing_hpke::http`
//! (Contract 06 section 2.1, impl name `rust-axum`).
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
};
use pqe_e2e_rust::{keyring, die};
use xwing_hpke::{Keyring, http};
use serde_json::{Value, json};
use std::sync::Arc;

const IMPL: &str = "rust-axum";
const WINDOW: u64 = 300;
const MAX_BODY: usize = 1024 * 1024;

struct App {
    ring: Keyring,
    store: http::MemoryReplayStore,
    serve_keys: bool,
}

fn plain(status: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Response {
    let mut r = Response::new(Body::from(body.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_str(ctype).unwrap());
    r
}

/// Middleware-generated replies are plaintext and never cacheable (Contract 02, bodies of generated replies).
fn text(status: StatusCode, msg: &'static str) -> Response {
    let mut r = plain(status, "text/plain; charset=utf-8", msg);
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The application: it only ever sees decrypted bodies.
fn route(method: &Method, path: &str, query: Option<&str>, body: &[u8]) -> (u16, Vec<u8>) {
    let ok = |v: Value| (200, serde_json::to_vec(&v).unwrap());
    match (method.as_str(), path) {
        ("POST", "/echo") => match serde_json::from_slice::<Value>(body) {
            Ok(v) => ok(json!({"echo": v, "server": IMPL, "len": body.len()})),
            Err(_) => (400, b"{\"error\":\"bad json\"}".to_vec()),
        },
        ("GET", "/echo") => {
            let mut q = serde_json::Map::new();
            for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                q.insert(k.to_string(), Value::String(v.to_string()));
            }
            ok(json!({"query": q, "server": IMPL}))
        }
        _ => (404, b"{\"error\":\"not found\"}".to_vec()),
    }
}

async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let exempt = ["/healthz"];
    if path == http::WELL_KNOWN_PATH && app.serve_keys {
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            return text(StatusCode::METHOD_NOT_ALLOWED, http::REJECTION_BODY);
        }
        let doc = http::public_keys_document(&app.ring);
        return plain(StatusCode::OK, "application/json", doc.into_bytes());
    }

    let header_str = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
    let pqe_request = header_str(http::REQUEST_HEADER);
    if !http::is_encrypted_request(parts.method.as_str(), header_str("content-type"), pqe_request) {
        if http::is_exempt_path(&path, &exempt) {
            return exempt_app(&path);
        }
        eprintln!("warn: plaintext request refused for {path}");
        return text(StatusCode::BAD_REQUEST, http::REJECTION_BODY);
    }

    // Size limit applies to the wire body (and the header form of Q).
    let Ok(raw) = axum::body::to_bytes(body, MAX_BODY).await else {
        return text(StatusCode::PAYLOAD_TOO_LARGE, http::REJECTION_BODY);
    };
    let q: Vec<u8> = if http::is_bodyless(parts.method.as_str()) {
        match pqe_request.and_then(|v| http::decode_header(v).ok()) {
            Some(q) if q.len() <= MAX_BODY => q,
            _ => return bad("header form of Q is malformed"),
        }
    } else {
        raw.to_vec()
    };
    // The app never sees headers that could change routing or caching of the plaintext.
    let mut app_headers = parts.headers.clone();
    for h in http::STRIPPED_REQUEST_HEADERS {
        app_headers.remove(*h);
    }

    let target = parts
        .uri
        .path_and_query()
        .map_or(path.as_str(), |pq| pq.as_str());
    let opened = match http::open_request_checked(
        &app.ring,
        &app.store,
        parts.method.as_str(),
        target,
        &q,
        http::now_unix(),
        WINDOW,
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("warn: request rejected: {}", e.code());
            return match e.code().http_status() {
                503 => text(StatusCode::SERVICE_UNAVAILABLE, "service unavailable"),
                500 => text(StatusCode::INTERNAL_SERVER_ERROR, http::REJECTION_BODY),
                _ => bad("rejected"),
            };
        }
    };

    let (status, out) = route(&parts.method, &path, parts.uri.query(), &opened.body);
    let _ = &app_headers;
    let mut resp = if http::wraps_response(parts.method.as_str(), status) {
        match opened.sealer.seal(status, "application/json", &out) {
            Ok(sealed) => plain(StatusCode::from_u16(status).unwrap(), http::MEDIA_TYPE, sealed),
            Err(e) => {
                eprintln!("warn: sealing response failed: {}", e.code());
                return text(StatusCode::INTERNAL_SERVER_ERROR, http::REJECTION_BODY);
            }
        }
    } else {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::from_u16(status).unwrap();
        r
    };
    for h in http::STRIPPED_RESPONSE_HEADERS {
        if *h != "content-length" {
            resp.headers_mut().remove(*h);
        }
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The only plaintext route: readiness probe.
fn exempt_app(path: &str) -> Response {
    if path == "/healthz" {
        text(StatusCode::OK, "ok")
    } else {
        text(StatusCode::NOT_FOUND, "not found")
    }
}

fn bad(reason: &str) -> Response {
    eprintln!("warn: {reason}");
    text(StatusCode::BAD_REQUEST, http::REJECTION_BODY)
}

#[tokio::main]
async fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| die("PORT not set"));
    let app = Arc::new(App {
        ring: keyring(),
        store: http::MemoryReplayStore::new(http::DEFAULT_CAPACITY),
        serve_keys: std::env::var("SERVE_PUBLIC_KEYS").is_ok_and(|v| v == "1"),
    });
    let router = Router::new().fallback(handle).with_state(app);
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .unwrap_or_else(|e| die(&format!("bind: {e}")));
    eprintln!("info: {IMPL} listening on 127.0.0.1:{port}");
    axum::serve(listener, router).await.unwrap();
}
