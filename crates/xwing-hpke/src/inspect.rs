//! `inspect` and `encode_aad`.

use crate::armor;
use crate::error::{ErrorCode, Result, coded};
use crate::keys::{KeyId, public_key_id};
use crate::wire::{self, HEADER_LEN, KID_LEN, Kind, MAGIC};

/// Non-secret description of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    /// Kind letter: `S P K W M F Q R`.
    pub kind: char,
    /// Format version byte.
    pub version: u8,
    /// Suite byte.
    pub suite: u8,
    /// Key id for `P`, `W`, `M`, `F`, `Q`; none for secret-bearing or keyless kinds.
    pub key_id: Option<KeyId>,
    /// Length in bytes of the decoded object.
    pub len: usize,
}

/// `lp(p1) || lp(p2) || ...` (Contract 00 section 10).
/// Accepts `&[&str]`, `&[String]`, `&[&[u8]]` and `&[Vec<u8>]`.
pub fn encode_aad<P: AsRef<[u8]>>(parts: &[P]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for p in parts {
        wire::push_lp(&mut out, p.as_ref())?;
    }
    Ok(out)
}

/// Describes raw bytes or a text armor. Never reveals secrets.
pub fn inspect(input: &[u8]) -> Result<Inspection> {
    if input.starts_with(&MAGIC) {
        describe(input)
    } else {
        let text = coded(core::str::from_utf8(input), ErrorCode::InvalidFormat)?;
        describe(&armor::decode_any(text)?)
    }
}

fn describe(bytes: &[u8]) -> Result<Inspection> {
    let kind = wire::peek_kind(bytes)?;
    let body = wire::parse(kind, bytes)?;
    let key_id = match kind {
        Kind::P => Some(public_key_id(body)),
        Kind::W | Kind::M | Kind::F | Kind::Q => {
            Some(KeyId::from_bytes(*wire::chunk::<KID_LEN>(body)?.0))
        }
        Kind::S | Kind::K | Kind::R => None,
    };
    Ok(Inspection {
        kind: char::from(kind.byte()),
        version: bytes[4],
        suite: bytes[5],
        key_id,
        len: HEADER_LEN + body.len(),
    })
}
