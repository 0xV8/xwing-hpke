//! Header, length-prefix and parsing rules (Contract 00 sections 2 and 10).

use crate::error::{ErrorCode, Result, coded, ensure};

pub(crate) const MAGIC: [u8; 3] = *b"PQE";
pub(crate) const VERSION: u8 = 0x01;
pub(crate) const SUITE_HPKE: u8 = 0x01;
pub(crate) const SUITE_XCP: u8 = 0x02;
pub(crate) const HEADER_LEN: usize = 6;
pub(crate) const KID_LEN: usize = 16;
pub(crate) const SEED_LEN: usize = 32;
pub(crate) const PK_LEN: usize = 1216;
pub(crate) const ENC_LEN: usize = 1120;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const DATA_KEY_LEN: usize = 32;
pub(crate) const XCP_NONCE_LEN: usize = 24;
/// Length of a `K` object: header plus key.
pub(crate) const K_LEN: usize = HEADER_LEN + DATA_KEY_LEN;

/// Object kinds (byte 3 of the header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    S,
    P,
    K,
    W,
    M,
    F,
    Q,
    R,
}

impl Kind {
    pub(crate) const ALL: [Kind; 8] = [
        Kind::S,
        Kind::P,
        Kind::K,
        Kind::W,
        Kind::M,
        Kind::F,
        Kind::Q,
        Kind::R,
    ];

    pub(crate) const fn byte(self) -> u8 {
        match self {
            Kind::S => b'S',
            Kind::P => b'P',
            Kind::K => b'K',
            Kind::W => b'W',
            Kind::M => b'M',
            Kind::F => b'F',
            Kind::Q => b'Q',
            Kind::R => b'R',
        }
    }

    pub(crate) const fn suite(self) -> u8 {
        match self {
            Kind::K | Kind::F => SUITE_XCP,
            _ => SUITE_HPKE,
        }
    }

    /// Minimum length and whether the length must match exactly.
    const fn layout(self) -> (usize, bool) {
        match self {
            Kind::S | Kind::K => (HEADER_LEN + 32, true),
            Kind::P => (HEADER_LEN + PK_LEN, true),
            Kind::W => (HEADER_LEN + KID_LEN + ENC_LEN + K_LEN + TAG_LEN, true),
            Kind::M => (HEADER_LEN + KID_LEN + ENC_LEN + TAG_LEN, false),
            Kind::F => (HEADER_LEN + KID_LEN + XCP_NONCE_LEN + TAG_LEN, false),
            // header, kid, ts, request id, enc, and a tagged payload holding at least lp(content_type)
            Kind::Q => (HEADER_LEN + KID_LEN + 8 + 16 + ENC_LEN + 4 + TAG_LEN, false),
            // header, response nonce, and a tagged payload holding at least lp(content_type)
            Kind::R => (HEADER_LEN + 32 + 4 + TAG_LEN, false),
        }
    }
}

/// The 6-byte header for `kind`.
pub(crate) fn header(kind: Kind) -> [u8; HEADER_LEN] {
    [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        kind.byte(),
        VERSION,
        kind.suite(),
    ]
}

/// Reads the kind of an object without validating the rest (parsing order, step 1).
pub(crate) fn peek_kind(bytes: &[u8]) -> Result<Kind> {
    ensure(
        bytes.len() >= HEADER_LEN && bytes[..3] == MAGIC,
        ErrorCode::InvalidFormat,
    )?;
    let kind = Kind::ALL.into_iter().find(|k| k.byte() == bytes[3]);
    coded(kind.ok_or(()), ErrorCode::InvalidFormat)
}

/// Normative parsing order (Contract 00 section 2); returns the bytes after the header.
pub(crate) fn parse(expected: Kind, bytes: &[u8]) -> Result<&[u8]> {
    ensure(
        bytes.len() >= HEADER_LEN && bytes[..3] == MAGIC,
        ErrorCode::InvalidFormat,
    )?;
    ensure(bytes[3] == expected.byte(), ErrorCode::InvalidFormat)?;
    ensure(bytes[4] == VERSION, ErrorCode::UnsupportedVersion)?;
    ensure(bytes[5] == expected.suite(), ErrorCode::UnsupportedSuite)?;
    let (min, exact) = expected.layout();
    ensure(
        bytes.len() >= min && (!exact || bytes.len() == min),
        ErrorCode::InvalidFormat,
    )?;
    Ok(&bytes[HEADER_LEN..])
}

/// Checks that a length fits the `u32` of an `lp` prefix.
pub(crate) fn lp_len(len: usize) -> Result<u32> {
    coded(u32::try_from(len), ErrorCode::InvalidArgument)
}

/// Appends `lp(x)` = `u32_be(len) || x`.
pub(crate) fn push_lp(out: &mut Vec<u8>, x: &[u8]) -> Result<()> {
    out.extend_from_slice(&lp_len(x.len())?.to_be_bytes());
    out.extend_from_slice(x);
    Ok(())
}

/// Splits a fixed-size field off the front of `input`; short input is `invalid_format`.
pub(crate) fn chunk<const N: usize>(input: &[u8]) -> Result<(&[u8; N], &[u8])> {
    coded(
        input.split_first_chunk::<N>().ok_or(()),
        ErrorCode::InvalidFormat,
    )
}

/// Splits one `lp` field off the front of `input`: returns `(value, rest)`.
pub(crate) fn read_lp(input: &[u8]) -> Result<(&[u8], &[u8])> {
    let (len, rest) = chunk::<4>(input)?;
    let split = rest.split_at_checked(u32::from_be_bytes(*len) as usize);
    coded(split.ok_or(()), ErrorCode::InvalidFormat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_bytes() {
        assert_eq!(header(Kind::M), [0x50, 0x51, 0x45, b'M', 1, 1]);
        assert_eq!(header(Kind::F), [0x50, 0x51, 0x45, b'F', 1, 2]);
        assert_eq!(header(Kind::K)[5], 2);
        assert_eq!(header(Kind::R)[5], 1);
    }

    #[test]
    fn parse_order() {
        let mut m = vec![0u8; 1158];
        m[..6].copy_from_slice(&header(Kind::M));
        assert!(parse(Kind::M, &m).is_ok());
        assert_eq!(peek_kind(&m).unwrap(), Kind::M);
        assert_eq!(
            parse(Kind::M, &m[..5]).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        let mut bad = m.clone();
        bad[0] = 0;
        assert_eq!(
            parse(Kind::M, &bad).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        assert_eq!(
            peek_kind(&bad).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        assert_eq!(
            parse(Kind::F, &m).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        let mut bad = m.clone();
        bad[4] = 2;
        // version is checked before suite and length
        bad[5] = 9;
        assert_eq!(
            parse(Kind::M, &bad).unwrap_err().code(),
            ErrorCode::UnsupportedVersion
        );
        let mut bad = m.clone();
        bad[5] = 9;
        assert_eq!(
            parse(Kind::M, &bad).unwrap_err().code(),
            ErrorCode::UnsupportedSuite
        );
        assert_eq!(
            parse(Kind::M, &m[..1157]).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        let mut k = vec![0u8; 39];
        k[..6].copy_from_slice(&header(Kind::K));
        assert_eq!(
            parse(Kind::K, &k).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        let mut bad = m.clone();
        bad[3] = b'Z';
        assert_eq!(
            peek_kind(&bad).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
    }

    #[test]
    fn lp_round_trip_and_limits() {
        let mut enc = Vec::new();
        push_lp(&mut enc, b"abc").unwrap();
        assert_eq!(enc, [0, 0, 0, 3, b'a', b'b', b'c']);
        let mut tail = enc.clone();
        tail.push(9);
        assert_eq!(read_lp(&tail).unwrap(), (&b"abc"[..], &[9u8][..]));
        assert_eq!(
            read_lp(&enc[..3]).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
        assert_eq!(
            read_lp(&enc[..6]).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
    }

    #[test]
    fn length_and_chunk_helpers() {
        assert_eq!(lp_len(7).unwrap(), 7);
        assert_eq!(lp_len(u32::MAX as usize).unwrap(), u32::MAX);
        assert_eq!(
            lp_len(u32::MAX as usize + 1).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            lp_len(usize::MAX).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        let (head, tail) = chunk::<2>(&[1, 2, 3]).unwrap();
        assert_eq!((head, tail), (&[1, 2], &[3u8][..]));
        assert_eq!(
            chunk::<4>(&[1, 2, 3]).unwrap_err().code(),
            ErrorCode::InvalidFormat
        );
    }
}
