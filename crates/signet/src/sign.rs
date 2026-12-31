//! Producing statements and signatures (feature `sign`).

use crate::envelope::{Entry, Envelope};
use crate::error::{Error, Result};
use crate::policy::Policy;
use crate::scheme::{SCHEME_MLDSA65_ED25519, SIGNET_CTX, SecretKey};
use crate::statement::Statement;
use crate::wire::Name;
use sha2::{Digest, Sha512};

/// Describe `payload` for signing under `policy`.
pub fn statement_for(
    policy: &Policy,
    payload_type: &Name,
    subject: &Name,
    payload: &[u8],
    generation: u64,
    expiry: Option<u64>,
) -> Result<Statement> {
    Statement::check_generation(generation)?;
    Ok(Statement {
        namespace: policy.namespace.clone(),
        payload_type: payload_type.clone(),
        subject: subject.clone(),
        payload_len: payload.len() as u64,
        payload_sha512: Sha512::digest(payload).into(),
        generation,
        policy_id: policy.id,
        expiry,
    })
}

/// Add `signer`'s signature over the envelope's statement. Refuses if the
/// key isn't that signer's key in `policy`, so a wrong key file is caught
/// before anything is written.
pub fn add_signature(
    env: &mut Envelope,
    policy: &Policy,
    signer: &Name,
    sk: &SecretKey,
) -> Result<()> {
    let s = policy
        .signer(signer)
        .ok_or_else(|| Error::Sign(format!("{signer} isn't a signer in this policy")))?;
    if sk.public_key()? != s.key {
        return Err(Error::Sign(format!(
            "this key isn't {signer}'s key in the policy"
        )));
    }
    add_signature_unchecked(env, signer, sk)
}

/// Add a signature without checking the key against a policy. Used for
/// policy updates, where the signer may be in the new policy only.
pub fn add_signature_unchecked(env: &mut Envelope, signer: &Name, sk: &SecretKey) -> Result<()> {
    let signature = sk.sign(&env.statement_bytes, SIGNET_CTX)?;
    env.insert(Entry {
        signer: signer.clone(),
        scheme: SCHEME_MLDSA65_ED25519,
        signature,
    })
}
