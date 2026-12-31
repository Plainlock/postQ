//! Typed errors. Every failure is one of these; nothing is a warning.

use std::path::PathBuf;

/// Why something was rejected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    // ---- encoding ----
    #[error("malformed {what}: {why}")]
    Malformed {
        what: &'static str,
        why: &'static str,
    },
    #[error("{what} is {got} bytes; the limit is {max}")]
    TooLarge {
        what: &'static str,
        got: u64,
        max: u64,
    },
    #[error(
        "invalid identifier {0:?}: use 1 to 64 of a-z 0-9 . _ - starting with a letter or digit"
    )]
    BadName(String),

    // ---- policy ----
    #[error("policy: {0}")]
    Policy(String),

    // ---- trust directory and pin ----
    #[error("trust: {0}")]
    Trust(String),
    #[error("{path}: {why}")]
    Permissions { path: PathBuf, why: String },
    #[error("can't read {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    // ---- verification ----
    #[error("signed for namespace {got:?}, expected {expected:?}")]
    WrongNamespace { got: String, expected: String },
    #[error("signed as payload type {got:?}, expected {expected:?}")]
    WrongPayloadType { got: String, expected: String },
    #[error("signed for subject {got:?}, expected {expected:?}")]
    WrongSubject { got: String, expected: String },
    #[error("payload type {0:?} isn't declared in the policy")]
    UndeclaredPayloadType(String),
    #[error(
        "signed under a different policy (the statement names {got}, the trusted policy is {expected})"
    )]
    WrongPolicy { got: String, expected: String },
    #[error("the statement has an expiry, so a clock is required")]
    ClockRequired,
    #[error("expired at {expiry} (now {now})")]
    Expired { expiry: u64, now: u64 },
    #[error("the payload doesn't match the signed hash or length")]
    PayloadMismatch,
    #[error("signer {0:?} isn't in the policy")]
    UnknownSigner(String),
    #[error("signer {0:?} signed with a scheme the policy doesn't give it")]
    WrongScheme(String),
    #[error("signature by {0:?} doesn't verify")]
    BadSignature(String),
    #[error("not enough signers: {got} counted (distinct hosts), {needed} needed")]
    BelowThreshold { got: usize, needed: usize },
    #[error("no verified signer has role {0:?}")]
    MissingRole(String),

    // ---- rollback ----
    #[error("rollback: generation {got} is older than the accepted generation {have}")]
    Rollback { got: u64, have: u64 },
    #[error("generation {0} was already accepted with different contents")]
    GenerationReused(u64),
    #[error("policy rollback: the state records policy version {have}, the chain ends at {got}")]
    PolicyRollback { got: u64, have: u64 },
    #[error("the state records a different policy for version {0}")]
    PolicySwapped(u64),
    #[error(
        "the trusted policy has changed (pin, a policy file for version {0}, or the recorded policy); reload the trust chain"
    )]
    PolicyChanged(u64),

    // ---- state ----
    #[error("state: {0}")]
    State(String),

    // ---- legacy ----
    #[error("legacy signature refused: {0}")]
    Legacy(String),

    // ---- signing ----
    #[error("signing: {0}")]
    Sign(String),
    #[error("key file: {0}")]
    KeyFile(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn malformed<T>(what: &'static str, why: &'static str) -> Result<T> {
    Err(Error::Malformed { what, why })
}
