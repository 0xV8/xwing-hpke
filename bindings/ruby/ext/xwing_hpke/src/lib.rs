//! Ruby binding glue for xwing-hpke. All cryptography and byte formats live in the core
//! crate; this file only moves bytes between Ruby and Rust and maps errors.
//!
//! Every fallible call returns an `XWingHPKE::*Error` (built by `XWingHPKE.build_error` on the
//! Ruby side, carrying the stable `#code`), never a panic.

use magnus::value::ReprValue;
use magnus::{
    Error, Exception, Module, Object, RArray, RModule, RString, Ruby, TryConvert, function, method,
};
use std::sync::{Mutex, PoisonError, RwLock};
use xwing_hpke::http::{self, MemoryReplayStore, ReplayStore, ResponseOpener, ResponseSealer};
use xwing_hpke::{DataKey, ErrorCode, Keyring, PublicKey, SecretKey};
use zeroize::Zeroizing;

type Res<T> = Result<T, Error>;

// Locking rule (Contract 02, "Locks and host callbacks"): no Rust lock is ever held while Ruby
// code runs. `fail`, `ok` and every Ruby allocation happen only after the guard is gone: the
// keyring is touched solely through `RbKeyring::read_with` / `write_with`, whose closures see
// plain core calls and return owned values.

/// Converts a core error into the matching Ruby exception.
fn fail(ruby: &Ruby, e: xwing_hpke::Error) -> Error {
    fail_with(ruby, e.code(), e.to_string())
}

/// The Ruby exception for `code` with `message`.
fn fail_with(ruby: &Ruby, code: ErrorCode, message: String) -> Error {
    let built: Res<Exception> = ruby
        .class_object()
        .const_get::<_, RModule>("XWingHPKE")
        .and_then(|m| m.funcall("build_error", (code.as_str(), message)));
    built.map_or_else(|raised| raised, Error::from)
}

/// Maps a core result to a Ruby result.
fn ok<T>(ruby: &Ruby, r: xwing_hpke::Result<T>) -> Res<T> {
    r.map_err(|e| fail(ruby, e))
}

fn invalid(code: ErrorCode) -> xwing_hpke::Error {
    xwing_hpke::Error::new(code)
}

/// Copies the bytes of a Ruby string (any encoding, never transcoded).
fn bytes(s: RString) -> Vec<u8> {
    // SAFETY: the slice is copied immediately; no Ruby code runs while it is borrowed.
    unsafe { s.as_slice() }.to_vec()
}

/// The UTF-8 text of a Ruby string, zeroized on drop (it may be a key). The raw bytes are taken
/// as they are; invalid UTF-8 is `code` and no input byte reaches the message.
fn utf8(ruby: &Ruby, s: RString, code: ErrorCode) -> Res<Zeroizing<String>> {
    let decoded = String::from_utf8(bytes(s)).map(Zeroizing::new);
    decoded.map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        fail_with(
            ruby,
            code,
            format!("{}: text is not valid UTF-8", code.as_str()),
        )
    })
}

/// Key, keyring and armor text: invalid UTF-8 is a caller error (`invalid_argument`).
fn text(ruby: &Ruby, s: RString) -> Res<Zeroizing<String>> {
    utf8(ruby, s, ErrorCode::InvalidArgument)
}

/// Text that came off the wire (method, target, header, content type): invalid UTF-8 is
/// `invalid_format`, which the middleware answers with a 400.
fn wire_text(ruby: &Ruby, s: RString) -> Res<Zeroizing<String>> {
    utf8(ruby, s, ErrorCode::InvalidFormat)
}

fn binary(ruby: &Ruby, b: &[u8]) -> RString {
    ruby.str_from_slice(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn take<T>(ruby: &Ruby, slot: &Mutex<Option<T>>) -> Res<T> {
    let taken = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    taken
        .ok_or(())
        .map_err(|()| fail(ruby, invalid(ErrorCode::InvalidArgument)))
}

// ---------------------------------------------------------------- PublicKey

#[magnus::wrap(class = "XWingHPKE::PublicKey", free_immediately, size)]
struct RbPublicKey(PublicKey);

impl RbPublicKey {
    fn from_text(ruby: &Ruby, s: RString) -> Res<Self> {
        ok(ruby, PublicKey::from_text(&text(ruby, s)?)).map(Self)
    }
    fn from_bytes(ruby: &Ruby, b: RString) -> Res<Self> {
        ok(ruby, PublicKey::from_bytes(&bytes(b))).map(Self)
    }
    fn to_text(&self) -> String {
        self.0.to_text()
    }
    fn to_bytes(ruby: &Ruby, rb_self: &Self) -> RString {
        binary(ruby, &rb_self.0.to_bytes())
    }
    fn id(&self) -> String {
        self.0.id().to_string()
    }
    fn seal(ruby: &Ruby, rb_self: &Self, pt: RString, aad: RString, ctx: RString) -> Res<RString> {
        let out = ok(ruby, rb_self.0.seal(&bytes(pt), &bytes(aad), &bytes(ctx)))?;
        Ok(binary(ruby, &out))
    }
    /// Contract 01 A3: the `pqe1m:` armor of an M object.
    fn seal_text(
        ruby: &Ruby,
        rb_self: &Self,
        pt: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<String> {
        ok(
            ruby,
            rb_self.0.seal_text(&bytes(pt), &bytes(aad), &bytes(ctx)),
        )
    }
}

// ---------------------------------------------------------------- SecretKey

#[magnus::wrap(class = "XWingHPKE::SecretKey", free_immediately, size)]
struct RbSecretKey(SecretKey);

impl RbSecretKey {
    fn generate(ruby: &Ruby) -> Res<Self> {
        ok(ruby, SecretKey::generate()).map(Self)
    }
    fn from_text(ruby: &Ruby, s: RString) -> Res<Self> {
        ok(ruby, SecretKey::from_text(&text(ruby, s)?)).map(Self)
    }
    fn from_bytes(ruby: &Ruby, b: RString) -> Res<Self> {
        ok(ruby, SecretKey::from_bytes(&Zeroizing::new(bytes(b)))).map(Self)
    }
    fn to_text(ruby: &Ruby, rb_self: &Self) -> RString {
        ruby.str_new(&rb_self.0.to_text())
    }
    fn to_bytes(ruby: &Ruby, rb_self: &Self) -> RString {
        binary(ruby, &rb_self.0.to_bytes())
    }
    fn public_key(&self) -> RbPublicKey {
        RbPublicKey(self.0.public_key().clone())
    }
    fn id(&self) -> String {
        self.0.id().to_string()
    }
    fn open(ruby: &Ruby, rb_self: &Self, msg: RString, aad: RString, ctx: RString) -> Res<RString> {
        let out = ok(ruby, rb_self.0.open(&bytes(msg), &bytes(aad), &bytes(ctx)))?;
        Ok(binary(ruby, &out))
    }
    /// Contract 01 A3: opens the `pqe1m:` armor of an M object.
    fn open_text(
        ruby: &Ruby,
        rb_self: &Self,
        armored: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<RString> {
        let armored = text(ruby, armored)?;
        let out = ok(
            ruby,
            rb_self.0.open_text(&armored, &bytes(aad), &bytes(ctx)),
        )?;
        Ok(binary(ruby, &out))
    }
}

// ----------------------------------------------------------------- DataKey

#[magnus::wrap(class = "XWingHPKE::DataKey", free_immediately, size)]
struct RbDataKey(DataKey);

/// Unwraps a W object given as binary bytes or as `pqe1wk:` text: bytes first, and when
/// they are not a binary W object but are UTF-8, as text.
fn unwrap_any(wrapped: &[u8], sk: &SecretKey) -> xwing_hpke::Result<DataKey> {
    match DataKey::unwrap(wrapped, sk) {
        Err(e) if e.code() == ErrorCode::InvalidFormat => {
            std::str::from_utf8(wrapped).map_or(Err(e), |armored| DataKey::unwrap_text(armored, sk))
        }
        other => other,
    }
}

impl RbDataKey {
    fn generate(ruby: &Ruby) -> Res<Self> {
        ok(ruby, DataKey::generate()).map(Self)
    }
    fn id(&self) -> String {
        self.0.id().to_string()
    }
    fn wrap(ruby: &Ruby, rb_self: &Self, pk: &RbPublicKey) -> Res<RString> {
        let out = ok(ruby, rb_self.0.wrap(&pk.0))?;
        Ok(binary(ruby, &out))
    }
    fn wrap_text(ruby: &Ruby, rb_self: &Self, pk: &RbPublicKey) -> Res<String> {
        ok(ruby, rb_self.0.wrap_text(&pk.0))
    }
    fn unwrap(ruby: &Ruby, wrapped: RString, sk: &RbSecretKey) -> Res<Self> {
        ok(ruby, unwrap_any(&bytes(wrapped), &sk.0)).map(Self)
    }
    fn encrypt(
        ruby: &Ruby,
        rb_self: &Self,
        pt: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<RString> {
        ok(
            ruby,
            rb_self.0.encrypt(&bytes(pt), &bytes(aad), &bytes(ctx)),
        )
        .map(|out| binary(ruby, &out))
    }
    fn decrypt(
        ruby: &Ruby,
        rb_self: &Self,
        msg: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<RString> {
        let out = ok(
            ruby,
            rb_self.0.decrypt(&bytes(msg), &bytes(aad), &bytes(ctx)),
        )?;
        Ok(binary(ruby, &out))
    }
}

// ----------------------------------------------------------------- Keyring

/// Adds a W object (bytes or `pqe1wk:` text, see [`unwrap_any`]) unwrapped with a secret key
/// already in the ring. Nothing is added unless every step succeeds.
fn add_wrapped(ring: &mut Keyring, wrapped: &[u8]) -> xwing_hpke::Result<()> {
    match ring.add_wrapped_data_key(wrapped) {
        Err(e) if e.code() == ErrorCode::InvalidFormat => match std::str::from_utf8(wrapped) {
            Ok(armored) => {
                let kid = xwing_hpke::inspect(armored.as_bytes())?.key_id;
                let sk = kid.and_then(|k| ring.secret_key(&k).cloned());
                let sk = sk.ok_or(invalid(ErrorCode::UnknownKey))?;
                ring.add_data_key(DataKey::unwrap_text(armored, &sk)?)
            }
            Err(_) => Err(e),
        },
        other => other,
    }
}

/// `RwLock` makes a ring shareable across Ruby threads; poisoning is ignored because no
/// keyring operation leaves the ring half-modified.
#[magnus::wrap(class = "XWingHPKE::Keyring", free_immediately, size)]
struct RbKeyring(RwLock<Keyring>);

impl RbKeyring {
    /// Runs `f` under the read lock. `f` must not call Ruby; the guard is gone on return.
    fn read_with<T>(&self, f: impl FnOnce(&Keyring) -> T) -> T {
        let guard = self.0.read().unwrap_or_else(PoisonError::into_inner);
        f(&guard)
    }
    /// Runs `f` under the write lock. `f` must not call Ruby; the guard is gone on return.
    fn write_with<T>(&self, f: impl FnOnce(&mut Keyring) -> T) -> T {
        let mut guard = self.0.write().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }
    fn empty() -> Self {
        Self(RwLock::new(Keyring::new()))
    }
    fn from_text(ruby: &Ruby, s: RString) -> Res<Self> {
        ok(ruby, Keyring::from_text(&text(ruby, s)?)).map(|k| Self(RwLock::new(k)))
    }
    /// `Keyring.new([...])`: the text of every key object and every text item, joined in
    /// argument order as a `Zeroizing<String>` (secret text never becomes a Ruby String), parsed
    /// by the core (wrapped tokens last), then the `DataKey` objects. Only real Strings and key
    /// objects are taken (no `to_str`), so no Ruby code runs here, and the array is indexed live:
    /// no `VALUE` is ever kept in memory the GC cannot see. Nothing is built unless every item is
    /// acceptable.
    fn from_items(ruby: &Ruby, items: RArray) -> Res<Self> {
        let mut parts: Vec<Zeroizing<String>> = Vec::new();
        let mut data_keys = Vec::new();
        let mut index = 0;
        while index < items.len() {
            let item: magnus::Value = items.entry(index as isize)?;
            index += 1;
            if let Ok(sk) = <&RbSecretKey>::try_convert(item) {
                parts.push(sk.0.to_text());
            } else if let Ok(pk) = <&RbPublicKey>::try_convert(item) {
                parts.push(Zeroizing::new(pk.0.to_text()));
            } else if let Ok(dk) = <&RbDataKey>::try_convert(item) {
                data_keys.push(dk.0.clone());
            } else if let Some(tokens) = RString::from_value(item) {
                parts.push(text(ruby, tokens)?);
            } else {
                // No class name: asking for one could run the app's own `inspect`.
                return Err(Error::new(
                    ruby.exception_type_error(),
                    "a Keyring takes only Strings and key objects",
                ));
            }
        }
        // One allocation of the final size: growing a secret buffer would free unzeroized copies.
        let mut joined = Zeroizing::new(String::with_capacity(
            parts.iter().map(|p| p.len() + 1).sum(),
        ));
        for part in &parts {
            joined.push_str(part);
            joined.push(' ');
        }
        let mut ring = ok(ruby, Keyring::from_text(&joined))?;
        for key in data_keys {
            ok(ruby, ring.add_data_key(key))?;
        }
        Ok(Self(RwLock::new(ring)))
    }
    fn from_env(ruby: &Ruby, var: RString) -> Res<Self> {
        ok(ruby, Keyring::from_env(&text(ruby, var)?)).map(|k| Self(RwLock::new(k)))
    }
    fn add_secret_key(ruby: &Ruby, rb_self: &Self, k: &RbSecretKey) -> Res<()> {
        let r = rb_self.write_with(|ring| ring.add_secret_key(k.0.clone()));
        ok(ruby, r)
    }
    fn add_public_key(ruby: &Ruby, rb_self: &Self, k: &RbPublicKey) -> Res<()> {
        let r = rb_self.write_with(|ring| ring.add_public_key(k.0.clone()));
        ok(ruby, r)
    }
    fn add_data_key(ruby: &Ruby, rb_self: &Self, k: &RbDataKey) -> Res<()> {
        let r = rb_self.write_with(|ring| ring.add_data_key(k.0.clone()));
        ok(ruby, r)
    }
    fn add_wrapped_data_key(ruby: &Ruby, rb_self: &Self, wrapped: RString) -> Res<()> {
        let wrapped = bytes(wrapped);
        let r = rb_self.write_with(|ring| add_wrapped(ring, &wrapped));
        ok(ruby, r)
    }
    /// Contract 01 A2: tokens separated by commas or whitespace, atomic.
    fn add_text(ruby: &Ruby, rb_self: &Self, tokens: RString) -> Res<()> {
        let tokens = text(ruby, tokens)?;
        let r = rb_self.write_with(|ring| ring.add_text(&tokens));
        ok(ruby, r)
    }
    fn primary_public_key(&self) -> Option<RbPublicKey> {
        let primary = self.read_with(|ring| ring.primary_public_key().cloned());
        primary.map(RbPublicKey)
    }
    fn public_keys(ruby: &Ruby, rb_self: &Self) -> Res<RArray> {
        let keys = rb_self.read_with(Keyring::public_keys);
        let out = ruby.ary_new();
        for k in keys {
            out.push(RbPublicKey(k))?;
        }
        Ok(out)
    }
    fn public_keys_document(&self) -> String {
        self.read_with(http::public_keys_document)
    }
    fn encrypt(
        ruby: &Ruby,
        rb_self: &Self,
        pt: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<RString> {
        let (pt, aad, ctx) = (bytes(pt), bytes(aad), bytes(ctx));
        let r = rb_self.read_with(|ring| ring.encrypt(&pt, &aad, &ctx));
        Ok(binary(ruby, &ok(ruby, r)?))
    }
    fn seal(ruby: &Ruby, rb_self: &Self, pt: RString, aad: RString, ctx: RString) -> Res<RString> {
        let (pt, aad, ctx) = (bytes(pt), bytes(aad), bytes(ctx));
        let r = rb_self.read_with(|ring| ring.seal(&pt, &aad, &ctx));
        Ok(binary(ruby, &ok(ruby, r)?))
    }
    fn decrypt(
        ruby: &Ruby,
        rb_self: &Self,
        msg: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<RString> {
        let (msg, aad, ctx) = (bytes(msg), bytes(aad), bytes(ctx));
        let r = rb_self.read_with(|ring| ring.decrypt(&msg, &aad, &ctx));
        Ok(binary(ruby, &ok(ruby, r)?))
    }
    /// Contract 01 A1: kind M only.
    fn open(ruby: &Ruby, rb_self: &Self, msg: RString, aad: RString, ctx: RString) -> Res<RString> {
        let (msg, aad, ctx) = (bytes(msg), bytes(aad), bytes(ctx));
        let r = rb_self.read_with(|ring| ring.open(&msg, &aad, &ctx));
        Ok(binary(ruby, &ok(ruby, r)?))
    }
    fn encrypt_text(
        ruby: &Ruby,
        rb_self: &Self,
        pt: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<String> {
        let (pt, aad, ctx) = (bytes(pt), bytes(aad), bytes(ctx));
        let r = rb_self.read_with(|ring| ring.encrypt_text(&pt, &aad, &ctx));
        ok(ruby, r)
    }
    fn decrypt_text(
        ruby: &Ruby,
        rb_self: &Self,
        armored: RString,
        aad: RString,
        ctx: RString,
    ) -> Res<RString> {
        let armored = text(ruby, armored)?;
        let (aad, ctx) = (bytes(aad), bytes(ctx));
        let r = rb_self.read_with(|ring| ring.decrypt_text(&armored, &aad, &ctx));
        Ok(binary(ruby, &ok(ruby, r)?))
    }
}

// -------------------------------------------------------------------- HTTP

#[magnus::wrap(class = "XWingHPKE::ResponseOpener", free_immediately, size)]
struct RbOpener(Mutex<Option<ResponseOpener>>);

impl RbOpener {
    fn open(ruby: &Ruby, rb_self: &Self, status: u16, r: RString) -> Res<(String, RString)> {
        let opener = take(ruby, &rb_self.0)?;
        let (content_type, body) = ok(ruby, opener.open(status, &bytes(r)))?;
        Ok((content_type, binary(ruby, &body)))
    }
}

#[magnus::wrap(class = "XWingHPKE::OpenedRequest", free_immediately, size)]
struct RbOpened {
    content_type: String,
    body: Vec<u8>,
    request_id: [u8; 16],
    timestamp: u64,
    sealer: Mutex<Option<ResponseSealer>>,
}

impl RbOpened {
    fn content_type(&self) -> String {
        self.content_type.clone()
    }
    fn body(ruby: &Ruby, rb_self: &Self) -> RString {
        binary(ruby, &rb_self.body)
    }
    fn request_id(ruby: &Ruby, rb_self: &Self) -> RString {
        binary(ruby, &rb_self.request_id)
    }
    fn timestamp(&self) -> u64 {
        self.timestamp
    }
    fn seal_response(
        ruby: &Ruby,
        rb_self: &Self,
        status: u16,
        ct: RString,
        body: RString,
    ) -> Res<RString> {
        let ct = wire_text(ruby, ct)?;
        let sealer = take(ruby, &rb_self.sealer)?;
        let out = ok(ruby, sealer.seal(status, &ct, &bytes(body)))?;
        Ok(binary(ruby, &out))
    }
}

#[magnus::wrap(class = "XWingHPKE::MemoryReplayStore", free_immediately, size)]
struct RbMemoryStore(MemoryReplayStore);

impl RbMemoryStore {
    fn with_capacity(capacity: usize) -> Self {
        Self(MemoryReplayStore::new(capacity))
    }
    fn check_and_store(ruby: &Ruby, rb_self: &Self, id: RString, ttl: u64, now: u64) -> Res<bool> {
        let id = <[u8; 16]>::try_from(bytes(id).as_slice())
            .map_err(|_| invalid(ErrorCode::InvalidArgument));
        let id = ok(ruby, id)?;
        ok(ruby, rb_self.0.check_and_store(&id, ttl, now))
    }
}

fn seal_request(
    ruby: &Ruby,
    pk: &RbPublicKey,
    method: RString,
    target: RString,
    content_type: RString,
    body: RString,
    now: u64,
) -> Res<(RString, RbOpener)> {
    let (method, target, content_type) = (
        wire_text(ruby, method)?,
        wire_text(ruby, target)?,
        wire_text(ruby, content_type)?,
    );
    let (q, opener) = ok(
        ruby,
        http::seal_request(&pk.0, &method, &target, &content_type, &bytes(body), now),
    )?;
    Ok((binary(ruby, &q), RbOpener(Mutex::new(Some(opener)))))
}

fn open_request(
    ruby: &Ruby,
    ring: &RbKeyring,
    method: RString,
    target: RString,
    q: RString,
    now: u64,
    window: u64,
) -> Res<RbOpened> {
    let (method, target, q) = (wire_text(ruby, method)?, wire_text(ruby, target)?, bytes(q));
    let r = ring.read_with(|k| http::open_request(k, &method, &target, &q, now, window));
    let o = ok(ruby, r)?;
    Ok(RbOpened {
        content_type: o.content_type,
        body: o.body,
        request_id: o.request_id,
        timestamp: o.timestamp,
        sealer: Mutex::new(Some(o.sealer)),
    })
}

fn is_bodyless(ruby: &Ruby, method: RString) -> Res<bool> {
    Ok(http::is_bodyless(&wire_text(ruby, method)?))
}

fn now_unix() -> u64 {
    http::now_unix()
}

fn encode_header(q: RString) -> String {
    http::encode_header(&bytes(q))
}

fn decode_header(ruby: &Ruby, v: RString) -> Res<RString> {
    let out = ok(ruby, http::decode_header(&wire_text(ruby, v)?))?;
    Ok(binary(ruby, &out))
}

/// Contract 01 A4: the status a failed request opening is answered with.
fn http_status(ruby: &Ruby, code: RString) -> Res<u16> {
    let code = wire_text(ruby, code)?;
    let parsed = ErrorCode::from_code(&code).ok_or(invalid(ErrorCode::InvalidArgument));
    Ok(ok(ruby, parsed)?.http_status())
}

/// Contract 01 A10: whether a request header name is on the stripped list (a name that is not
/// UTF-8 is not).
fn stripped(name: RString) -> bool {
    std::str::from_utf8(&bytes(name)).is_ok_and(http::is_stripped_request_header)
}

/// Contract 01 A5.
fn replay_ttl_secs(window: u64) -> u64 {
    http::replay_ttl_secs(window)
}

/// Contract 01 A11.
fn wraps_response(ruby: &Ruby, method: RString, status: u16) -> Res<bool> {
    Ok(http::wraps_response(&wire_text(ruby, method)?, status))
}

/// Contract 01 A12. Raw bytes that are not UTF-8 can never be the media type.
fn is_media_type(content_type: RString) -> bool {
    String::from_utf8(bytes(content_type)).is_ok_and(|ct| http::is_media_type(&ct))
}

/// Contract 01 A12. Header values that are not UTF-8 are treated as absent.
fn is_encrypted_request(
    ruby: &Ruby,
    method: RString,
    content_type: Option<RString>,
    pqe_request: Option<RString>,
) -> Res<bool> {
    let method = wire_text(ruby, method)?;
    let lossy = |v: Option<RString>| v.map(|s| String::from_utf8_lossy(&bytes(s)).into_owned());
    Ok(http::is_encrypted_request(
        &method,
        lossy(content_type).as_deref(),
        lossy(pqe_request).as_deref(),
    ))
}

/// Contract 01 A9. `path` is the raw path part of the target; a path that is not UTF-8 is
/// never exempt.
fn is_exempt_path(ruby: &Ruby, path: RString, exempt: RArray) -> Res<bool> {
    let entries = exempt
        .into_iter()
        .map(|v| RString::try_convert(v).and_then(|s| wire_text(ruby, s)))
        .collect::<Res<Vec<_>>>()?;
    let entries: Vec<&str> = entries.iter().map(|e| e.as_str()).collect();
    Ok(String::from_utf8(bytes(path)).is_ok_and(|p| http::is_exempt_path(&p, &entries)))
}

// ------------------------------------------------------------ module level

fn encode_aad(ruby: &Ruby, parts: RArray) -> Res<RString> {
    let owned = parts
        .into_iter()
        .map(|v| RString::try_convert(v).map(bytes))
        .collect::<Res<Vec<Vec<u8>>>>()?;
    let out = ok(ruby, xwing_hpke::encode_aad(&owned))?;
    Ok(binary(ruby, &out))
}

/// `[kind, version, suite, key_id_hex_or_nil, len]`.
fn inspect(ruby: &Ruby, input: RString) -> Res<(String, u8, u8, Option<String>, usize)> {
    let i = ok(ruby, xwing_hpke::inspect(&bytes(input)))?;
    let kid = i.key_id.map(|k| hex(k.as_bytes()));
    Ok((i.kind.to_string(), i.version, i.suite, kid, i.len))
}

fn string_list(ruby: &Ruby, items: &[&str]) -> RArray {
    ruby.ary_from_iter(items.iter().copied())
}

#[magnus::init(name = "xwing_hpke_ruby")]
#[rustfmt::skip]
fn init(ruby: &Ruby) -> Res<()> {
    let root = ruby.define_module("XWingHPKE")?;

    root.const_set("MEDIA_TYPE", http::MEDIA_TYPE)?;
    root.const_set("REQUEST_HEADER", http::REQUEST_HEADER)?;
    root.const_set("DEFAULT_WINDOW_SECS", http::DEFAULT_WINDOW_SECS)?;
    root.const_set("DEFAULT_MAX_BODY_BYTES", http::DEFAULT_MAX_BODY_BYTES)?;
    root.const_set("DEFAULT_REPLAY_CAPACITY", http::DEFAULT_CAPACITY)?;
    root.const_set("REJECTION_BODY", http::REJECTION_BODY)?;
    root.const_set("WELL_KNOWN_PATH", http::WELL_KNOWN_PATH)?;
    root.const_set("STRIPPED_RESPONSE_HEADERS", string_list(ruby, http::STRIPPED_RESPONSE_HEADERS))?;
    root.const_set("STRIPPED_REQUEST_HEADERS", string_list(ruby, http::STRIPPED_REQUEST_HEADERS))?;
    root.const_set("SENDFILE_HEADERS", string_list(ruby, http::SENDFILE_HEADERS))?;
    root.define_module_function("native_encode_aad", function!(encode_aad, 1))?;
    root.define_module_function("native_inspect", function!(inspect, 1))?;
    root.define_module_function("native_is_bodyless", function!(is_bodyless, 1))?;
    root.define_module_function("native_now_unix", function!(now_unix, 0))?;
    root.define_module_function("native_http_status", function!(http_status, 1))?;
    root.define_module_function("native_replay_ttl_secs", function!(replay_ttl_secs, 1))?;
    root.define_module_function("native_wraps_response", function!(wraps_response, 2))?;
    root.define_module_function("native_is_media_type", function!(is_media_type, 1))?;
    root.define_module_function("native_is_encrypted_request", function!(is_encrypted_request, 3))?;
    root.define_module_function("native_is_stripped_request_header", function!(stripped, 1))?;
    root.define_module_function("native_is_exempt_path", function!(is_exempt_path, 2))?;
    root.define_module_function("native_encode_header", function!(encode_header, 1))?;
    root.define_module_function("native_decode_header", function!(decode_header, 1))?;
    root.define_module_function("native_seal_request", function!(seal_request, 6))?;
    root.define_module_function("native_open_request", function!(open_request, 6))?;

    let c = root.define_class("PublicKey", ruby.class_object())?;
    c.define_singleton_method("native_from_text", function!(RbPublicKey::from_text, 1))?;
    c.define_singleton_method("native_from_bytes", function!(RbPublicKey::from_bytes, 1))?;
    c.define_method("to_text", method!(RbPublicKey::to_text, 0))?;
    c.define_method("to_bytes", method!(RbPublicKey::to_bytes, 0))?;
    c.define_method("id", method!(RbPublicKey::id, 0))?;
    c.define_method("native_seal", method!(RbPublicKey::seal, 3))?;
    c.define_method("native_seal_text", method!(RbPublicKey::seal_text, 3))?;

    let c = root.define_class("SecretKey", ruby.class_object())?;
    c.define_singleton_method("generate", function!(RbSecretKey::generate, 0))?;
    c.define_singleton_method("native_from_text", function!(RbSecretKey::from_text, 1))?;
    c.define_singleton_method("native_from_bytes", function!(RbSecretKey::from_bytes, 1))?;
    c.define_method("to_text", method!(RbSecretKey::to_text, 0))?;
    c.define_method("to_bytes", method!(RbSecretKey::to_bytes, 0))?;
    c.define_method("public_key", method!(RbSecretKey::public_key, 0))?;
    c.define_method("id", method!(RbSecretKey::id, 0))?;
    c.define_method("native_open", method!(RbSecretKey::open, 3))?;
    c.define_method("native_open_text", method!(RbSecretKey::open_text, 3))?;

    let c = root.define_class("DataKey", ruby.class_object())?;
    c.define_singleton_method("generate", function!(RbDataKey::generate, 0))?;
    c.define_singleton_method("native_unwrap", function!(RbDataKey::unwrap, 2))?;
    c.define_method("id", method!(RbDataKey::id, 0))?;
    c.define_method("wrap", method!(RbDataKey::wrap, 1))?;
    c.define_method("wrap_text", method!(RbDataKey::wrap_text, 1))?;
    c.define_method("native_encrypt", method!(RbDataKey::encrypt, 3))?;
    c.define_method("native_decrypt", method!(RbDataKey::decrypt, 3))?;

    let c = root.define_class("Keyring", ruby.class_object())?;
    c.define_singleton_method("empty", function!(RbKeyring::empty, 0))?;
    c.define_singleton_method("native_from_text", function!(RbKeyring::from_text, 1))?;
    c.define_singleton_method("native_from_items", function!(RbKeyring::from_items, 1))?;
    c.define_singleton_method("native_from_env", function!(RbKeyring::from_env, 1))?;
    c.define_method("add_secret_key", method!(RbKeyring::add_secret_key, 1))?;
    c.define_method("add_public_key", method!(RbKeyring::add_public_key, 1))?;
    c.define_method("add_data_key", method!(RbKeyring::add_data_key, 1))?;
    c.define_method("native_add_wrapped_data_key", method!(RbKeyring::add_wrapped_data_key, 1))?;
    c.define_method("native_add_text", method!(RbKeyring::add_text, 1))?;
    c.define_method("native_public_keys_document", method!(RbKeyring::public_keys_document, 0))?;
    c.define_method("native_open", method!(RbKeyring::open, 3))?;
    c.define_method("primary_public_key", method!(RbKeyring::primary_public_key, 0))?;
    c.define_method("public_keys", method!(RbKeyring::public_keys, 0))?;
    c.define_method("native_encrypt", method!(RbKeyring::encrypt, 3))?;
    c.define_method("native_seal", method!(RbKeyring::seal, 3))?;
    c.define_method("native_decrypt", method!(RbKeyring::decrypt, 3))?;
    c.define_method("native_encrypt_text", method!(RbKeyring::encrypt_text, 3))?;
    c.define_method("native_decrypt_text", method!(RbKeyring::decrypt_text, 3))?;

    let c = root.define_class("ResponseOpener", ruby.class_object())?;
    c.define_method("native_open", method!(RbOpener::open, 2))?;

    let c = root.define_class("OpenedRequest", ruby.class_object())?;
    c.define_method("content_type", method!(RbOpened::content_type, 0))?;
    c.define_method("body", method!(RbOpened::body, 0))?;
    c.define_method("request_id", method!(RbOpened::request_id, 0))?;
    c.define_method("timestamp", method!(RbOpened::timestamp, 0))?;
    c.define_method("native_seal_response", method!(RbOpened::seal_response, 3))?;

    let c = root.define_class("MemoryReplayStore", ruby.class_object())?;
    c.define_singleton_method("with_capacity", function!(RbMemoryStore::with_capacity, 1))?;
    c.define_method("check_and_store", method!(RbMemoryStore::check_and_store, 3))?;
    Ok(())
}
