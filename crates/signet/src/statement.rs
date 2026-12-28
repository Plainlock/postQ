//! The statement every signer signs (format.md section 3).

use crate::error::{Result, malformed};
use crate::wire::{Name, Reader, put_name8};

pub const MAGIC: &[u8; 19] = b"signet-statement-v1";
pub const MIN_LEN: usize = 19 + 2 + 2 + 2 + 8 + 64 + 8 + 32 + 1 + 8; // 146
pub const MAX_LEN: usize = 19 + 65 * 3 + 8 + 64 + 8 + 32 + 1 + 8; // 335

/// Payload type reserved for policy updates.
pub const POLICY_TYPE: &str = "signet-policy";
/// Subject used for policy updates.
pub const POLICY_SUBJECT: &str = "policy";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub namespace: Name,
    pub payload_type: Name,
    pub subject: Name,
    pub payload_len: u64,
    pub payload_sha512: [u8; 64],
    pub generation: u64,
    pub policy_id: [u8; 32],
    pub expiry: Option<u64>,
}

impl Statement {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_LEN);
        out.extend_from_slice(MAGIC);
        put_name8(&mut out, &self.namespace);
        put_name8(&mut out, &self.payload_type);
        put_name8(&mut out, &self.subject);
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload_sha512);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.policy_id);
        match self.expiry {
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.to_be_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_be_bytes());
            }
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Statement> {
        if b.len() < MIN_LEN || b.len() > MAX_LEN {
            return malformed("statement", "length out of range");
        }
        let mut r = Reader::new(b, "statement");
        r.magic(MAGIC)?;
        let namespace = r.name8()?;
        let payload_type = r.name8()?;
        let subject = r.name8()?;
        let payload_len = r.u64()?;
        let payload_sha512 = r.array::<64>()?;
        let generation = r.u63()?;
        let policy_id = r.array::<32>()?;
        let has_expiry = r.u8()?;
        let expiry_raw = r.u64()?;
        let expiry = match has_expiry {
            0 if expiry_raw == 0 => None,
            0 => return malformed("statement", "expiry is set while has_expiry is 0"),
            1 => Some(expiry_raw),
            _ => return malformed("statement", "has_expiry must be 0 or 1"),
        };
        r.finish()?;
        Ok(Statement {
            namespace,
            payload_type,
            subject,
            payload_len,
            payload_sha512,
            generation,
            policy_id,
            expiry,
        })
    }

    /// A statement must not be signed for a generation above 2^63 - 1; the
    /// decoder enforces that, and signers check it with this.
    pub fn check_generation(g: u64) -> Result<()> {
        if g > i64::MAX as u64 {
            malformed("statement", "generation above 2^63 - 1")
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample() -> Statement {
        Statement {
            namespace: Name::new("countersign").unwrap(),
            payload_type: Name::new("config").unwrap(),
            subject: Name::new("config.dell").unwrap(),
            payload_len: 5,
            payload_sha512: [7; 64],
            generation: 3,
            policy_id: [9; 32],
            expiry: None,
        }
    }

    #[test]
    fn roundtrip_and_lengths() {
        let s = sample();
        let b = s.encode();
        assert_eq!(Statement::decode(&b).unwrap(), s);
        let mut e = s.clone();
        e.expiry = Some(1_900_000_000);
        assert_eq!(Statement::decode(&e.encode()).unwrap(), e);

        let short = Statement {
            namespace: Name::new("a").unwrap(),
            payload_type: Name::new("b").unwrap(),
            subject: Name::new("c").unwrap(),
            ..s.clone()
        };
        assert_eq!(short.encode().len(), MIN_LEN);
        let long = Statement {
            namespace: Name::new(&"a".repeat(64)).unwrap(),
            payload_type: Name::new(&"b".repeat(64)).unwrap(),
            subject: Name::new(&"c".repeat(64)).unwrap(),
            ..s
        };
        assert_eq!(long.encode().len(), MAX_LEN);
    }

    #[test]
    fn rejects_bad_fields() {
        let good = sample().encode();
        // has_expiry = 2
        let mut b = good.clone();
        let at = b.len() - 9;
        b[at] = 2;
        assert!(Statement::decode(&b).is_err());
        // expiry value without the flag
        let mut b = good.clone();
        let last = b.len() - 1;
        b[last] = 1;
        assert!(Statement::decode(&b).is_err());
        // uppercase in a name
        let mut b = good.clone();
        b[20] = b'C';
        assert!(Statement::decode(&b).is_err());
        // wrong magic
        let mut b = good.clone();
        b[0] ^= 1;
        assert!(Statement::decode(&b).is_err());
        // trailing byte
        let mut b = good.clone();
        b.push(0);
        assert!(Statement::decode(&b).is_err());
        // generation 2^63
        let mut s = sample();
        s.generation = 1 << 63;
        assert!(Statement::decode(&s.encode()).is_err());
        // every truncation
        for n in 0..good.len() {
            assert!(Statement::decode(&good[..n]).is_err(), "truncated at {n}");
        }
    }
}
