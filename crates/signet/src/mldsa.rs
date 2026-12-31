//! ML-DSA-65 backends.
//!
//! `aws-lc` (default) is AWS-LC through aws-lc-rs; its ML-DSA code is
//! mldsa-native. Context strings are only exposed under aws-lc-rs's
//! `unstable` feature, so the version is pinned exactly. `rustcrypto` is the
//! pure-Rust RustCrypto `ml-dsa` crate, which says of itself that it has never
//! been independently audited. When both are compiled in, verification uses
//! aws-lc; the tests check that the two agree in both directions.

pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;
pub const SEED_LEN: usize = 32;

#[cfg(not(any(feature = "aws-lc", feature = "rustcrypto")))]
compile_error!("signet needs an ML-DSA backend: enable feature `aws-lc` or `rustcrypto`");

/// Verify an ML-DSA-65 signature with context `ctx` (FIPS 204 Algorithm 3).
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    #[cfg(feature = "aws-lc")]
    {
        awslc::verify(pk, msg, ctx, sig)
    }
    #[cfg(all(not(feature = "aws-lc"), feature = "rustcrypto"))]
    {
        rustcrypto::verify(pk, msg, ctx, sig)
    }
}

/// The public key for a seed (FIPS 204 Algorithm 6, KeyGen_internal).
#[cfg(feature = "sign")]
pub fn public_from_seed(seed: &[u8; SEED_LEN]) -> Option<Vec<u8>> {
    #[cfg(feature = "aws-lc")]
    {
        awslc::public_from_seed(seed)
    }
    #[cfg(all(not(feature = "aws-lc"), feature = "rustcrypto"))]
    {
        rustcrypto::public_from_seed(seed)
    }
}

/// Sign with context `ctx` (FIPS 204 Algorithm 2).
#[cfg(feature = "sign")]
pub fn sign(seed: &[u8; SEED_LEN], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    #[cfg(feature = "aws-lc")]
    {
        awslc::sign(seed, msg, ctx)
    }
    #[cfg(all(not(feature = "aws-lc"), feature = "rustcrypto"))]
    {
        rustcrypto::sign(seed, msg, ctx)
    }
}

/// Which backend `verify` and `sign` use in this build.
pub const fn backend() -> &'static str {
    if cfg!(feature = "aws-lc") {
        "aws-lc"
    } else {
        "rustcrypto"
    }
}

#[cfg(feature = "aws-lc")]
pub mod awslc {
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier,
    };

    pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        if pk.len() != super::PK_LEN || sig.len() != super::SIG_LEN {
            return false;
        }
        let Ok(parsed) = ParsedPublicKey::new(&ML_DSA_65, pk) else {
            return false;
        };
        let Ok(v) = PqdsaVerifier::new(&parsed) else {
            return false;
        };
        v.verify_with_context(msg, ctx, sig).is_ok()
    }

    pub fn public_from_seed(seed: &[u8; super::SEED_LEN]) -> Option<Vec<u8>> {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).ok()?;
        Some(kp.public_key().as_ref().to_vec())
    }

    pub fn sign(seed: &[u8; super::SEED_LEN], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).ok()?;
        let mut sig = vec![0u8; super::SIG_LEN];
        let n = kp.sign_with_context(msg, ctx, &mut sig).ok()?;
        (n == super::SIG_LEN).then_some(sig)
    }
}

#[cfg(feature = "rustcrypto")]
pub mod rustcrypto {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};

    pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(pk) else {
            return false;
        };
        let vk = VerifyingKey::<MlDsa65>::decode(&enc);
        let Ok(sig) = Signature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        vk.verify_with_context(msg, ctx, &sig)
    }

    #[cfg(feature = "sign")]
    pub fn public_from_seed(seed: &[u8; super::SEED_LEN]) -> Option<Vec<u8>> {
        let s = Seed::try_from(&seed[..]).ok()?;
        let sk = SigningKey::<MlDsa65>::from_seed(&s);
        Some(sk.expanded_key().verifying_key().encode().to_vec())
    }

    /// Deterministic ML-DSA (FIPS 204 Algorithm 2 with rnd = 0). Verifies the
    /// same way as hedged signing; see design.md for why this backend signs
    /// deterministically.
    #[cfg(feature = "sign")]
    pub fn sign(seed: &[u8; super::SEED_LEN], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
        let s = Seed::try_from(&seed[..]).ok()?;
        let sk = SigningKey::<MlDsa65>::from_seed(&s);
        let sig = sk.expanded_key().sign_deterministic(msg, ctx).ok()?;
        Some(sig.encode().to_vec())
    }
}
