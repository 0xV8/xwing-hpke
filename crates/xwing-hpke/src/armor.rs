//! Text armor (Contract 00 section 9): `prefix` + strict unpadded base64url.

use crate::error::{ErrorCode, Result, coded, ensure};
use crate::wire::Kind;
use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

/// A text prefix and the object kind it stands for.
pub(crate) struct Armor {
    pub(crate) prefix: &'static str,
    pub(crate) kind: Kind,
}

pub(crate) const ARMOR_S: Armor = Armor {
    prefix: "pqe1sk:",
    kind: Kind::S,
};
pub(crate) const ARMOR_P: Armor = Armor {
    prefix: "pqe1pk:",
    kind: Kind::P,
};
pub(crate) const ARMOR_W: Armor = Armor {
    prefix: "pqe1wk:",
    kind: Kind::W,
};
pub(crate) const ARMOR_M: Armor = Armor {
    prefix: "pqe1m:",
    kind: Kind::M,
};
pub(crate) const ARMOR_F: Armor = Armor {
    prefix: "pqe1f:",
    kind: Kind::F,
};
pub(crate) const ARMORS: [&Armor; 5] = [&ARMOR_S, &ARMOR_P, &ARMOR_W, &ARMOR_M, &ARMOR_F];

/// Strict base64url (no padding) encoding. The result is zeroized on drop because the input
/// may be secret.
pub(crate) fn b64_encode(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(Base64UrlUnpadded::encode_string(bytes))
}

/// Strict base64url (no padding) decoding; rejects padding, whitespace, foreign
/// characters and non-canonical trailing bits.
pub(crate) fn b64_decode(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = coded(
        Base64UrlUnpadded::decode_vec(text),
        ErrorCode::InvalidFormat,
    )?;
    Ok(Zeroizing::new(bytes))
}

/// `prefix` followed by the base64url form of `bytes`.
pub(crate) fn encode(armor: &Armor, bytes: &[u8]) -> Zeroizing<String> {
    let body = b64_encode(bytes);
    let mut out = Zeroizing::new(String::with_capacity(armor.prefix.len() + body.len()));
    out.push_str(armor.prefix);
    out.push_str(&body);
    out
}

/// Decodes `text` using exactly `armor`'s prefix; the decoded KIND byte must match.
pub(crate) fn decode(armor: &Armor, text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let body = coded(
        text.strip_prefix(armor.prefix).ok_or(()),
        ErrorCode::InvalidFormat,
    )?;
    let bytes = b64_decode(body)?;
    ensure(
        bytes.get(3) == Some(&armor.kind.byte()),
        ErrorCode::InvalidFormat,
    )?;
    Ok(bytes)
}

/// Decodes `text` with whichever known prefix it carries.
pub(crate) fn decode_any(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let armor = ARMORS.into_iter().find(|a| text.starts_with(a.prefix));
    decode(coded(armor.ok_or(()), ErrorCode::InvalidFormat)?, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_base64() {
        for n in 0..9usize {
            let data: Vec<u8> = (0..n as u8).collect();
            assert_eq!(&**b64_decode(&b64_encode(&data)).unwrap(), &data);
        }
        for bad in ["AA==", "A", "AB", "A A", " AAAA", "AAAA\n", "AA+/", "é"] {
            assert_eq!(
                b64_decode(bad).unwrap_err().code(),
                ErrorCode::InvalidFormat,
                "{bad}"
            );
        }
    }

    #[test]
    fn prefixes_must_match_kind() {
        let mut m = vec![0u8; 8];
        m[3] = b'M';
        let t = encode(&ARMOR_M, &m);
        assert!(t.starts_with("pqe1m:"));
        assert_eq!(&**decode(&ARMOR_M, &t).unwrap(), &m);
        assert_eq!(&**decode_any(&t).unwrap(), &m);
        let wrong = format!("pqe1f:{}", &t["pqe1m:".len()..]);
        assert_eq!(
            decode_any(&wrong).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        assert_eq!(
            decode(&ARMOR_F, &t).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        assert_eq!(
            decode_any("pqe2m:AAAA").unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        let short = encode(&ARMOR_M, &[1, 2]);
        assert_eq!(
            decode_any(&short).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
    }
}
