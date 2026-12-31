//! signet: hybrid Ed25519 + ML-DSA-65 signatures (RFC 10073 composite
//! MLDSA65-Ed25519-SHA512) under a k-of-n policy.
//!
//! The format is specified in `docs/format.md` and the threat model in
//! `docs/threat-model.md`. In short: a detached envelope holds up to 16
//! independent composite signatures over one statement that names the
//! namespace, payload type, subject, payload hash, generation and policy. A
//! verifier trusts a pinned policy chain and remembers the last accepted
//! generation, so files can't be swapped, replayed or rolled back.
//!
//! To accept a file, load a [`Trust`] and call [`Trust::open`] (or
//! [`Trust::open_files`]). It returns the payload bytes only after every
//! check has passed and the new generation is saved. [`check`] verifies
//! without state and returns no payload, for tooling.

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod envelope;
pub mod error;
pub mod mldsa;
mod perms;
pub mod policy;
pub mod scheme;
pub mod state;
pub mod statement;
pub mod trust;
pub mod verify;
pub mod wire;

#[cfg(feature = "sign")]
pub mod sign;

#[cfg(feature = "keyfile")]
pub mod keyfile;

#[cfg(feature = "legacy-sshsig")]
pub mod legacy;

#[cfg(any(test, feature = "test-util"))]
pub mod testutil;

pub use envelope::Envelope;
pub use error::{Error, Result};
pub use policy::{Policy, Role};
pub use scheme::PublicKey;
#[cfg(feature = "sign")]
pub use scheme::SecretKey;
pub use statement::Statement;
pub use trust::{Trust, Verified, parse_pin, render_pin, reset_namespace};
pub use verify::{Checked, Expect, check};
pub use wire::Name;

/// Create an empty state at install time (format.md section 8).
pub fn init_state(dir: &std::path::Path) -> Result<()> {
    state::Locked::init(dir)
}
