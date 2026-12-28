//! The detached signature file (format.md section 4).

use crate::error::{Error, Result, malformed};
use crate::scheme::{SCHEME_MLDSA65_ED25519, SIG_LEN};
use crate::statement::{self, Statement};
use crate::wire::{Name, Reader, put_name8};

pub const MAGIC: &[u8; 18] = b"signet-envelope-v1";
pub const MAX_SIGNATURES: usize = 16;
/// Reject anything larger before reading further.
pub const MAX_FILE: usize = 65_536;
/// Largest envelope that can be valid (for documentation and tests).
pub const MAX_VALID: usize =
    18 + 4 + statement::MAX_LEN + 1 + MAX_SIGNATURES * (1 + 64 + 2 + 2 + SIG_LEN);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub signer: Name,
    pub scheme: u16,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The statement exactly as signed.
    pub statement_bytes: Vec<u8>,
    pub statement: Statement,
    /// Strictly ordered by signer name.
    pub entries: Vec<Entry>,
}

impl Envelope {
    pub fn decode(b: &[u8]) -> Result<Envelope> {
        if b.len() > MAX_FILE {
            return Err(Error::TooLarge {
                what: "envelope",
                got: b.len() as u64,
                max: MAX_FILE as u64,
            });
        }
        let mut r = Reader::new(b, "envelope");
        r.magic(MAGIC)?;
        let stmt_len = r.u32()? as usize;
        if !(statement::MIN_LEN..=statement::MAX_LEN).contains(&stmt_len) {
            return malformed("envelope", "statement length out of range");
        }
        let statement_bytes = r.bytes(stmt_len)?.to_vec();
        let statement = Statement::decode(&statement_bytes)?;
        let count = r.u8()? as usize;
        if count == 0 || count > MAX_SIGNATURES {
            return malformed("envelope", "signature count must be 1 to 16");
        }
        let mut entries: Vec<Entry> = Vec::with_capacity(count);
        for _ in 0..count {
            let signer = r.name8()?;
            let scheme = r.u16()?;
            let sig_len = r.u16()? as usize;
            if scheme != SCHEME_MLDSA65_ED25519 {
                return malformed("envelope", "unknown signature scheme");
            }
            if sig_len != SIG_LEN {
                return malformed("envelope", "wrong signature length for the scheme");
            }
            let signature = r.bytes(sig_len)?.to_vec();
            if let Some(prev) = entries.last()
                && prev.signer >= signer
            {
                return malformed(
                    "envelope",
                    "signers must be strictly ordered by name (duplicate or out of order)",
                );
            }
            entries.push(Entry {
                signer,
                scheme,
                signature,
            });
        }
        r.finish()?;
        Ok(Envelope {
            statement_bytes,
            statement,
            entries,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.entries.is_empty() || self.entries.len() > MAX_SIGNATURES {
            return Err(Error::Sign("an envelope holds 1 to 16 signatures".into()));
        }
        let mut out = Vec::with_capacity(MAX_VALID);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.statement_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.statement_bytes);
        out.push(self.entries.len() as u8);
        for e in &self.entries {
            put_name8(&mut out, &e.signer);
            out.extend_from_slice(&e.scheme.to_be_bytes());
            out.extend_from_slice(&(e.signature.len() as u16).to_be_bytes());
            out.extend_from_slice(&e.signature);
        }
        Ok(out)
    }

    /// Start an envelope for a statement (no signatures yet; `encode` refuses
    /// until one is added).
    pub fn new(statement: Statement) -> Envelope {
        Envelope {
            statement_bytes: statement.encode(),
            statement,
            entries: Vec::new(),
        }
    }

    /// Insert a signature keeping the name order. A second signature from the
    /// same signer is an error, never a replacement.
    pub fn insert(&mut self, entry: Entry) -> Result<()> {
        match self
            .entries
            .binary_search_by(|e| e.signer.cmp(&entry.signer))
        {
            Ok(_) => Err(Error::Sign(format!(
                "{} has already signed this envelope",
                entry.signer
            ))),
            Err(at) => {
                if self.entries.len() >= MAX_SIGNATURES {
                    return Err(Error::Sign(
                        "an envelope holds at most 16 signatures".into(),
                    ));
                }
                self.entries.insert(at, entry);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::tests::sample;

    fn entry(name: &str) -> Entry {
        Entry {
            signer: Name::new(name).unwrap(),
            scheme: SCHEME_MLDSA65_ED25519,
            signature: vec![1; SIG_LEN],
        }
    }

    fn env(names: &[&str]) -> Envelope {
        let mut e = Envelope::new(sample());
        for n in names {
            e.insert(entry(n)).unwrap();
        }
        e
    }

    #[test]
    fn roundtrip_sorted() {
        let e = env(&["reviewer", "checker", "mac"]);
        let names: Vec<&str> = e.entries.iter().map(|x| x.signer.as_str()).collect();
        assert_eq!(names, ["checker", "mac", "reviewer"]);
        let b = e.encode().unwrap();
        assert_eq!(Envelope::decode(&b).unwrap(), e);
    }

    #[test]
    fn max_valid_size() {
        let names: Vec<String> = (0..16).map(|i| format!("{:0>64}", i)).collect();
        let mut s = sample();
        s.namespace = Name::new(&"a".repeat(64)).unwrap();
        s.payload_type = Name::new(&"b".repeat(64)).unwrap();
        s.subject = Name::new(&"c".repeat(64)).unwrap();
        let mut e = Envelope::new(s);
        for n in &names {
            e.insert(entry(n)).unwrap();
        }
        let b = e.encode().unwrap();
        assert_eq!(b.len(), MAX_VALID);
        assert_eq!(MAX_VALID, 55_430);
        assert!(Envelope::decode(&b).is_ok());
    }

    #[test]
    fn duplicate_and_unordered_signers_rejected() {
        assert!(env(&["mac"]).insert(entry("mac")).is_err());
        let mut e = env(&["checker", "mac"]);
        e.entries.swap(0, 1);
        assert!(Envelope::decode(&e.encode().unwrap()).is_err());
        let mut e = env(&["mac"]);
        e.entries.push(entry("mac"));
        assert!(Envelope::decode(&e.encode().unwrap()).is_err());
    }

    #[test]
    fn rejects_every_truncation_and_trailing_bytes() {
        let b = env(&["checker", "mac"]).encode().unwrap();
        for n in 0..b.len() {
            assert!(Envelope::decode(&b[..n]).is_err(), "truncated at {n}");
        }
        let mut t = b.clone();
        t.push(0);
        assert!(Envelope::decode(&t).is_err());
    }

    #[test]
    fn rejects_bad_lengths_scheme_and_count() {
        let good = env(&["mac"]).encode().unwrap();
        let stmt_len = sample().encode().len();
        // statement length field too big
        let mut b = good.clone();
        b[18..22].copy_from_slice(&(u32::MAX).to_be_bytes());
        assert!(Envelope::decode(&b).is_err());
        let count_at = 22 + stmt_len;
        // zero signatures, and 17
        let mut b = good.clone();
        b[count_at] = 0;
        assert!(Envelope::decode(&b).is_err());
        let mut b = good.clone();
        b[count_at] = 17;
        assert!(Envelope::decode(&b).is_err());
        // unknown scheme
        let scheme_at = count_at + 1 + 1 + 3;
        let mut b = good.clone();
        b[scheme_at + 1] = 2;
        assert!(Envelope::decode(&b).is_err());
        // signature length field huge
        let mut b = good.clone();
        b[scheme_at + 2..scheme_at + 4].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(Envelope::decode(&b).is_err());
        // oversize file
        let big = vec![0u8; MAX_FILE + 1];
        assert!(matches!(
            Envelope::decode(&big),
            Err(Error::TooLarge { .. })
        ));
    }
}
