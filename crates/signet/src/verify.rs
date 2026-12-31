//! Checking an envelope against a policy (format.md section 7, steps 1-7).

use crate::envelope::{Entry, Envelope};
use crate::error::{Error, Result};
use crate::policy::{Policy, Role, Signer};
use crate::scheme::SIGNET_CTX;
use crate::statement::{POLICY_TYPE, Statement};
use crate::wire::{Name, hex};
use sha2::{Digest, Sha512};

/// What the caller expects the file to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    pub namespace: Name,
    pub payload_type: Name,
    pub subject: Name,
}

impl Expect {
    pub fn new(namespace: &str, payload_type: &str, subject: &str) -> Result<Expect> {
        Ok(Expect {
            namespace: Name::new(namespace)?,
            payload_type: Name::new(payload_type)?,
            subject: Name::new(subject)?,
        })
    }
}

/// The result of a stateless check. It does not carry the payload: only
/// `Trust::open` hands payload bytes back, after the generation check.
#[derive(Clone, Debug)]
pub struct Checked {
    pub statement: Statement,
    pub signers: Vec<Name>,
    pub counted: usize,
}

/// Verify every entry with a key found by `lookup`. Any unknown signer, wrong
/// scheme or bad signature rejects the whole envelope.
pub(crate) fn verify_entries<'p>(
    env: &Envelope,
    mut lookup: impl FnMut(&Name) -> Option<&'p Signer>,
) -> Result<Vec<&'p Signer>> {
    let mut out = Vec::with_capacity(env.entries.len());
    for Entry {
        signer,
        scheme,
        signature,
    } in &env.entries
    {
        let s = lookup(signer).ok_or_else(|| Error::UnknownSigner(signer.to_string()))?;
        if *scheme != s.scheme {
            return Err(Error::WrongScheme(signer.to_string()));
        }
        if !s.key.verify(&env.statement_bytes, SIGNET_CTX, signature) {
            return Err(Error::BadSignature(signer.to_string()));
        }
        out.push(s);
    }
    Ok(out)
}

/// SHA-512 of `b`.
pub fn sha512(b: &[u8]) -> [u8; 64] {
    Sha512::digest(b).into()
}

/// Whether `payload` is what the statement describes (length and SHA-512).
pub fn check_payload_matches(st: &Statement, payload: &[u8]) -> Result<()> {
    check_payload_hash(st, payload)
}

pub(crate) fn check_payload_hash(st: &Statement, payload: &[u8]) -> Result<()> {
    let digest = sha512(payload);
    if st.payload_len != payload.len() as u64 || st.payload_sha512 != digest {
        return Err(Error::PayloadMismatch);
    }
    Ok(())
}

fn check_names(st: &Statement, expect: &Expect) -> Result<()> {
    if st.namespace != expect.namespace {
        return Err(Error::WrongNamespace {
            got: st.namespace.to_string(),
            expected: expect.namespace.to_string(),
        });
    }
    if st.payload_type != expect.payload_type {
        return Err(Error::WrongPayloadType {
            got: st.payload_type.to_string(),
            expected: expect.payload_type.to_string(),
        });
    }
    if st.subject != expect.subject {
        return Err(Error::WrongSubject {
            got: st.subject.to_string(),
            expected: expect.subject.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn check_expiry(st: &Statement, now: Option<u64>) -> Result<()> {
    if let Some(expiry) = st.expiry {
        let now = now.ok_or(Error::ClockRequired)?;
        if now >= expiry {
            return Err(Error::Expired { expiry, now });
        }
    }
    Ok(())
}

pub(crate) fn require_roles(verified: &[&Signer], roles: &[Role]) -> Result<()> {
    for r in roles {
        if !verified.iter().any(|s| s.role == *r) {
            return Err(Error::MissingRole(r.as_str().into()));
        }
    }
    Ok(())
}

/// Verify every signature already in an envelope, looking each signer up in
/// the given policies in order (for policy updates: current, then new).
/// Used by signing tools so a planted bad entry is caught before more
/// signatures are added.
pub fn check_existing_signatures(env: &Envelope, policies: &[&Policy]) -> Result<()> {
    verify_entries(env, |id| policies.iter().find_map(|p| p.signer(id))).map(|_| ())
}

/// format.md section 7 steps 1 to 7, with no state. Use it to check a file
/// before signing or shipping it; to accept a file, use `Trust::open`.
pub fn check(
    policy: &Policy,
    expect: &Expect,
    payload: &[u8],
    envelope: &[u8],
    now: Option<u64>,
) -> Result<Checked> {
    let env = Envelope::decode(envelope)?;
    let st = &env.statement;
    check_names(st, expect)?;
    if expect.namespace != policy.namespace {
        return Err(Error::WrongNamespace {
            got: policy.namespace.to_string(),
            expected: expect.namespace.to_string(),
        });
    }
    if st.payload_type.as_str() == POLICY_TYPE {
        return Err(Error::UndeclaredPayloadType(POLICY_TYPE.into()));
    }
    let rule = policy
        .payload_rule(&st.payload_type)
        .ok_or_else(|| Error::UndeclaredPayloadType(st.payload_type.to_string()))?;
    if st.policy_id != policy.id {
        return Err(Error::WrongPolicy {
            got: hex(&st.policy_id),
            expected: policy.id_hex(),
        });
    }
    check_expiry(st, now)?;
    check_payload_hash(st, payload)?;
    let verified = verify_entries(&env, |id| policy.signer(id))?;
    let counted = policy.count(&verified, false);
    if counted < rule.threshold {
        return Err(Error::BelowThreshold {
            got: counted,
            needed: rule.threshold,
        });
    }
    require_roles(&verified, &rule.require_roles)?;
    let signers = verified.iter().map(|s| s.id.clone()).collect();
    Ok(Checked {
        statement: env.statement.clone(),
        signers,
        counted,
    })
}
