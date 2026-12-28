//! Byte-level helpers: a bounds-checked reader, writers, identifiers, hex.
//!
//! Nothing here allocates more than a length that has already been checked
//! against the remaining input.

use crate::error::{Error, Result, malformed};
use std::cmp::Ordering;
use std::fmt;

/// An identifier: 1 to 64 bytes of `[a-z0-9._-]`, first byte `[a-z0-9]`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name(String);

impl Name {
    pub const MAX: usize = 64;

    pub fn new(s: &str) -> Result<Name> {
        if Self::valid(s.as_bytes()) {
            Ok(Name(s.to_string()))
        } else {
            Err(Error::BadName(s.chars().take(80).collect()))
        }
    }

    pub(crate) fn valid(b: &[u8]) -> bool {
        let Some(first) = b.first() else { return false };
        b.len() <= Self::MAX
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
            && b.iter().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// "Ordered by name" (format.md section 1): raw bytes, proper prefix first.
/// This is exactly `[u8]`'s lexicographic order.
impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8], what: &'static str) -> Self {
        Reader { buf, what }
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return malformed(self.what, "truncated");
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A `u64` that must be at most 2^63 - 1.
    pub fn u63(&mut self) -> Result<u64> {
        let v = self.u64()?;
        if v > i64::MAX as u64 {
            return malformed(self.what, "value above 2^63 - 1");
        }
        Ok(v)
    }

    pub fn name8(&mut self) -> Result<Name> {
        let n = self.u8()? as usize;
        if n == 0 || n > Name::MAX {
            return malformed(self.what, "identifier length out of range");
        }
        let b = self.bytes(n)?;
        if !Name::valid(b) {
            return malformed(
                self.what,
                "identifier has a character outside a-z 0-9 . _ -",
            );
        }
        // Valid names are ASCII, so this can't fail; map it anyway rather than unwrap.
        let s = std::str::from_utf8(b).map_err(|_| Error::Malformed {
            what: self.what,
            why: "identifier",
        })?;
        Ok(Name(s.to_string()))
    }

    pub fn magic(&mut self, m: &[u8]) -> Result<()> {
        if self.bytes(m.len())? != m {
            return malformed(self.what, "wrong magic (not this format or version)");
        }
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            malformed(self.what, "trailing bytes")
        }
    }
}

pub(crate) fn put_name8(out: &mut Vec<u8>, n: &Name) {
    // A Name is at most 64 bytes, so the length always fits a u8.
    out.push(n.0.len() as u8);
    out.extend_from_slice(n.0.as_bytes());
}

pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        for nib in [x >> 4, x & 15] {
            s.push(D.get(nib as usize).map_or('0', |c| *c as char));
        }
    }
    s
}

/// Lowercase hex only, exact length.
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let val = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, [h, l]) in out.iter_mut().zip(pairs) {
        *o = (val(*h)? << 4) | val(*l)?;
    }
    Some(out)
}

/// Decimal without leading zeros or signs, at most 2^63 - 1.
pub(crate) fn parse_dec(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 19
        || !s.bytes().all(|c| c.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    let v: u64 = s.parse().ok()?;
    (v <= i64::MAX as u64).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in [
            "a",
            "0",
            "config.dell",
            "shepherd-rules",
            "a_b",
            &"x".repeat(64),
        ] {
            assert!(Name::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            ".a",
            "_a",
            "A",
            "a b",
            "é",
            &"x".repeat(65),
            "a/b",
        ] {
            assert!(Name::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn name_order_is_raw_bytes_prefix_first() {
        let mut v: Vec<Name> = ["reviewer", "mac-2", "b", "aa", "a", "mac", "checker"]
            .iter()
            .map(|s| Name::new(s).unwrap())
            .collect();
        v.sort();
        let got: Vec<&str> = v.iter().map(Name::as_str).collect();
        assert_eq!(got, ["a", "aa", "b", "checker", "mac", "mac-2", "reviewer"]);
    }

    #[test]
    fn hex_roundtrip_and_strictness() {
        assert_eq!(hex(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(unhex::<3>("00abff"), Some([0, 0xab, 0xff]));
        assert_eq!(unhex::<3>("00ABff"), None);
        assert_eq!(unhex::<3>("00abf"), None);
    }

    #[test]
    fn decimal() {
        assert_eq!(parse_dec("0"), Some(0));
        assert_eq!(parse_dec("42"), Some(42));
        for bad in [
            "",
            "01",
            "+1",
            "-1",
            "1_0",
            "0x2",
            "9223372036854775808",
            " 1",
        ] {
            assert_eq!(parse_dec(bad), None, "{bad}");
        }
        assert_eq!(parse_dec("9223372036854775807"), Some(i64::MAX as u64));
    }
}
