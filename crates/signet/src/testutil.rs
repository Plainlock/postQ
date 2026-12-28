//! Helpers for tests, here and in crates that use signet (feature
//! `test-util`). Every key here comes from a fixed, public seed and is named
//! TEST: never use one for anything real.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

/// A temporary directory removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "signet-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "sign")]
pub use signing::*;

#[cfg(feature = "sign")]
mod signing {
    use super::*;
    use crate::envelope::Envelope;
    use crate::policy::Policy;
    use crate::scheme::SecretKey;
    use crate::sign::{add_signature_unchecked, statement_for};
    use crate::statement::{POLICY_SUBJECT, POLICY_TYPE, Statement};
    use crate::wire::Name;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use sha2::{Digest, Sha512};

    /// TEST key number `i`: secret key bytes are SHA-512("signet TEST key i").
    pub fn test_key(i: u32) -> SecretKey {
        let d = Sha512::digest(format!("signet TEST key {i}").as_bytes());
        SecretKey::from_bytes(&d).unwrap()
    }

    pub fn test_pub_b64(i: u32) -> String {
        B64.encode(test_key(i).public_key().unwrap().as_bytes())
    }

    /// One `[[signer]]` table for TEST key `i`.
    pub fn signer_toml(id: &str, role: &str, host: &str, key: u32) -> String {
        format!(
            "[[signer]]\nid = \"{id}\"\nrole = \"{role}\"\nhost = \"{host}\"\nscheme = \"mldsa65-ed25519-sha512\"\npublic_key = \"{}\"\n\n",
            test_pub_b64(key)
        )
    }

    /// The owner's planned shape: 2 of 3, a human on its own host and two
    /// automatic signers sharing one, with `payload_types` requiring human.
    /// Keys: mac = TEST 1, checker = TEST 2, reviewer = TEST 3.
    pub fn two_of_three(namespace: &str, version: u64, payload_types: &[&str]) -> String {
        let mut s = format!(
            "signet_policy = 1\nnamespace = \"{namespace}\"\nversion = {version}\nthreshold = 2\npolicy_threshold = 2\n\n"
        );
        s += &signer_toml("mac", "human", "mac-offline", 1);
        s += &signer_toml("checker", "checker", "dell", 2);
        s += &signer_toml("reviewer", "reviewer", "dell", 3);
        for t in payload_types {
            s += &format!("[[payload]]\ntype = \"{t}\"\nrequire_roles = [\"human\"]\n\n");
        }
        s
    }

    /// Sign `payload` under `policy` by the given (id, TEST key) pairs.
    pub fn sign_payload(
        policy: &Policy,
        payload_type: &str,
        subject: &str,
        payload: &[u8],
        generation: u64,
        expiry: Option<u64>,
        signers: &[(&str, u32)],
    ) -> Vec<u8> {
        let st = statement_for(
            policy,
            &Name::new(payload_type).unwrap(),
            &Name::new(subject).unwrap(),
            payload,
            generation,
            expiry,
        )
        .unwrap();
        sign_statement(st, signers)
    }

    pub fn sign_statement(st: Statement, signers: &[(&str, u32)]) -> Vec<u8> {
        let mut env = Envelope::new(st);
        for (id, k) in signers {
            add_signature_unchecked(&mut env, &Name::new(id).unwrap(), &test_key(*k)).unwrap();
        }
        env.encode().unwrap()
    }

    /// The envelope for policy update `new` (bytes) over `old`.
    pub fn sign_policy_update(old: &Policy, new_bytes: &[u8], signers: &[(&str, u32)]) -> Vec<u8> {
        let new = Policy::parse(new_bytes).unwrap();
        let st = Statement {
            namespace: old.namespace.clone(),
            payload_type: Name::new(POLICY_TYPE).unwrap(),
            subject: Name::new(POLICY_SUBJECT).unwrap(),
            payload_len: new_bytes.len() as u64,
            payload_sha512: Sha512::digest(new_bytes).into(),
            generation: new.version,
            policy_id: old.id,
            expiry: None,
        };
        sign_statement(st, signers)
    }

    /// Lay out a trust directory with `policies` (first one pinned) and an
    /// initialised state directory. Returns (trust_dir, state_dir).
    /// (version, policy bytes, envelope bytes for versions after the pin)
    pub type PolicyFile = (u64, Vec<u8>, Option<Vec<u8>>);

    pub fn install(root: &Path, policies: &[PolicyFile]) -> (PathBuf, PathBuf) {
        let trust = root.join("trust");
        let state = root.join("state");
        std::fs::create_dir_all(trust.join(crate::trust::POLICIES_DIR)).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        for (v, toml, env) in policies {
            std::fs::write(
                trust
                    .join(crate::trust::POLICIES_DIR)
                    .join(format!("{v}.toml")),
                toml,
            )
            .unwrap();
            if let Some(e) = env {
                std::fs::write(
                    trust
                        .join(crate::trust::POLICIES_DIR)
                        .join(format!("{v}.toml.signet")),
                    e,
                )
                .unwrap();
            }
        }
        let (v, first, _) = &policies[0];
        std::fs::write(
            trust.join(crate::trust::PIN_FILE),
            crate::trust::render_pin(*v, &Policy::id_of(first)),
        )
        .unwrap();
        crate::state::Locked::init_with(&state, crate::perms::Checks::SkipOwnership).unwrap();
        (trust, state)
    }
}
