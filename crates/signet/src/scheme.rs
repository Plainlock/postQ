//! RFC 10073 composite MLDSA65-Ed25519-SHA512 (format.md section 2).
//!
//! Nothing here is new cryptography: it builds the RFC's message
//! representative `M'` and calls ML-DSA-65 and Ed25519 on it. Both must
//! verify.

use crate::error::{Error, Result};
use crate::mldsa;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use sha2::{Digest, Sha512};

pub const SCHEME_MLDSA65_ED25519: u16 = 0x0001;
pub const SCHEME_NAME: &str = "mldsa65-ed25519-sha512";

pub const PK_LEN: usize = mldsa::PK_LEN + 32; // 1984
pub const SIG_LEN: usize = mldsa::SIG_LEN + 64; // 3373
pub const SK_LEN: usize = 64;

/// RFC 10073 Prefix.
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 Label for id-MLDSA65-Ed25519-SHA512.
pub const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// The composite `ctx` signet always uses.
pub const SIGNET_CTX: &[u8; 9] = b"signet/v1";

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
pub fn message_representative(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len())
        .map_err(|_| Error::Sign("composite context longer than 255 bytes".into()))?;
    let mut m = Vec::with_capacity(32 + 30 + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(ctx_len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(msg));
    Ok(m)
}

/// A composite public key that has passed the load-time checks.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; PK_LEN],
    ed: EdVerifyingKey,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PublicKey({})",
            crate::wire::hex(&self.fingerprint()[..8])
        )
    }
}

impl PublicKey {
    /// Parse and check: exact length, Ed25519 half canonical and not of small
    /// order (format.md 2.1 rules 2 and 3).
    pub fn from_bytes(b: &[u8]) -> Result<PublicKey> {
        let bytes: [u8; PK_LEN] = b.try_into().map_err(|_| {
            Error::Policy(format!(
                "public key is {} bytes, expected {PK_LEN}",
                b.len()
            ))
        })?;
        let ed_bytes = ed_half(&bytes);
        let ed = ed25519_public(&ed_bytes)
            .map_err(|e| Error::Policy(format!("Ed25519 half of public key: {e}")))?;
        Ok(PublicKey { bytes, ed })
    }

    pub fn as_bytes(&self) -> &[u8; PK_LEN] {
        &self.bytes
    }

    pub fn mldsa_half(&self) -> &[u8] {
        self.bytes.get(..mldsa::PK_LEN).unwrap_or_default()
    }

    pub fn ed25519_half(&self) -> [u8; 32] {
        ed_half(&self.bytes)
    }

    /// SHA-256 of the whole key, for display and comparisons.
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::Sha256;
        Sha256::digest(self.bytes).into()
    }

    /// RFC 10073 composite verification with `ctx`. Both halves must verify.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIG_LEN {
            return false;
        }
        let Ok(mp) = message_representative(msg, ctx) else {
            return false;
        };
        let (ml_sig, ed_sig) = sig.split_at(mldsa::SIG_LEN);
        // Evaluate both, then combine, so the outcome never depends on order.
        let ml_ok = mldsa::verify(self.mldsa_half(), &mp, LABEL, ml_sig);
        let ed_ok = ed25519_verify_strict(&self.ed, &mp, ed_sig);
        ml_ok & ed_ok
    }
}

fn ed_half(b: &[u8; PK_LEN]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Some(s) = b.get(mldsa::PK_LEN..) {
        out.copy_from_slice(s);
    }
    out
}

/// p = 2^255 - 19, little-endian.
const P_LE: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Little-endian comparison of two 32-byte values.
fn le_ge(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    true
}

/// format.md 2.1 rule 2: is this a canonical point encoding?
pub fn ed25519_encoding_canonical(enc: &[u8; 32]) -> bool {
    let mut y = *enc;
    let sign = y[31] >> 7;
    y[31] &= 0x7f;
    if le_ge(&y, &P_LE) {
        return false;
    }
    // x = 0 exactly when y = 1 or y = p - 1; then the sign bit must be clear.
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut p_minus_1 = P_LE;
    p_minus_1[0] = 0xec;
    !(sign == 1 && (y == one || y == p_minus_1))
}

/// An Ed25519 public key that is canonical and not of small order.
pub fn ed25519_public(enc: &[u8; 32]) -> std::result::Result<EdVerifyingKey, &'static str> {
    if !ed25519_encoding_canonical(enc) {
        return Err("non-canonical encoding");
    }
    let vk = EdVerifyingKey::from_bytes(enc).map_err(|_| "not a point on the curve")?;
    if vk.is_weak() {
        return Err("small-order key");
    }
    Ok(vk)
}

/// format.md 2.1: S < L, R canonical and not small order, cofactorless
/// equation by recomputing R. `verify_strict` does the last three; R's
/// canonicity is implied because the recomputed R is compared byte for byte
/// with the given one.
pub fn ed25519_verify_strict(vk: &EdVerifyingKey, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(arr) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    let s = EdSignature::from_bytes(&arr);
    vk.verify_strict(msg, &s).is_ok()
}

#[cfg(feature = "sign")]
pub use signing::SecretKey;

#[cfg(feature = "sign")]
mod signing {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use zeroize::{Zeroize, Zeroizing};

    /// `mldsaSeed (32) || ed25519SK (32)`, zeroed on drop.
    pub struct SecretKey {
        bytes: Zeroizing<[u8; SK_LEN]>,
    }

    impl SecretKey {
        pub fn generate() -> Result<SecretKey> {
            let mut b = Zeroizing::new([0u8; SK_LEN]);
            getrandom::fill(&mut b[..]).map_err(|e| Error::Sign(format!("no randomness: {e}")))?;
            Ok(SecretKey { bytes: b })
        }

        pub fn from_bytes(b: &[u8]) -> Result<SecretKey> {
            let mut bytes = Zeroizing::new([0u8; SK_LEN]);
            if b.len() != SK_LEN {
                return Err(Error::KeyFile(format!(
                    "secret key is {} bytes, expected {SK_LEN}",
                    b.len()
                )));
            }
            bytes.copy_from_slice(b);
            Ok(SecretKey { bytes })
        }

        pub fn as_bytes(&self) -> &[u8; SK_LEN] {
            &self.bytes
        }

        fn seed(&self) -> Zeroizing<[u8; 32]> {
            let mut s = Zeroizing::new([0u8; 32]);
            s.copy_from_slice(self.bytes.get(..32).unwrap_or(&[0u8; 32]));
            s
        }

        fn ed(&self) -> EdSigningKey {
            let mut s = [0u8; 32];
            s.copy_from_slice(self.bytes.get(32..).unwrap_or(&[0u8; 32]));
            let k = EdSigningKey::from_bytes(&s);
            s.zeroize();
            k
        }

        pub fn public_key(&self) -> Result<PublicKey> {
            let ml = mldsa::public_from_seed(&self.seed())
                .ok_or_else(|| Error::Sign("ML-DSA key generation failed".into()))?;
            let mut b = ml;
            b.extend_from_slice(self.ed().verifying_key().as_bytes());
            PublicKey::from_bytes(&b)
                .map_err(|e| Error::Sign(format!("derived public key rejected: {e}")))
        }

        /// RFC 10073 composite signing with `ctx`.
        pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
            let mp = message_representative(msg, ctx)?;
            let mut sig = mldsa::sign(&self.seed(), &mp, LABEL)
                .ok_or_else(|| Error::Sign("ML-DSA signing failed".into()))?;
            sig.extend_from_slice(&self.ed().sign(&mp).to_bytes());
            if sig.len() != SIG_LEN {
                return Err(Error::Sign(
                    "composite signature has the wrong length".into(),
                ));
            }
            Ok(sig)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_rfc_10073() {
        assert_eq!(PREFIX.len(), 32);
        assert_eq!(LABEL.len(), 30);
        assert_eq!(PK_LEN, 1984);
        assert_eq!(SIG_LEN, 3373);
        assert_eq!(&PREFIX[..], &b"CompositeAlgorithmSignatures2025"[..]);
    }

    #[test]
    fn canonical_encodings() {
        // y = p is non-canonical.
        assert!(!ed25519_encoding_canonical(&P_LE));
        // y = 1 with the sign bit set (x = 0, "negative zero") is non-canonical.
        let mut neg_zero = [0u8; 32];
        neg_zero[0] = 1;
        neg_zero[31] = 0x80;
        assert!(!ed25519_encoding_canonical(&neg_zero));
        // The identity (y = 1, sign clear) is canonical but small order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(ed25519_encoding_canonical(&identity));
        assert_eq!(ed25519_public(&identity).err(), Some("small-order key"));
        // y = p + 1 (the identity, non-canonically) is rejected.
        let mut p1 = P_LE;
        p1[0] = 0xee;
        assert!(!ed25519_encoding_canonical(&p1));
    }
}
