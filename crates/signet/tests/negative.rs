//! The negative table from the brief (section 3.6), one test each, plus the
//! cases the format reviews added. Every key is a fixed TEST key.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use signet::envelope::{Entry, Envelope};
use signet::scheme::{SCHEME_MLDSA65_ED25519, SIGNET_CTX};
use signet::testutil::*;
use signet::{Error, Expect, Policy, Trust};

const NS: &str = "countersign";
const CONFIG: &[u8] = b"[consumer]\nname = \"railway\"\n";

struct Fx {
    _d: TempDir,
    trust: Trust,
    policy: Policy,
}

fn fx_with(policy_toml: String) -> Fx {
    let d = TempDir::new("neg");
    let (t, s) = install(d.path(), &[(1, policy_toml.clone().into_bytes(), None)]);
    let trust = Trust::load_for_tests(&t, &s).unwrap();
    let policy = Policy::parse(policy_toml.as_bytes()).unwrap();
    Fx {
        _d: d,
        trust,
        policy,
    }
}

fn fx() -> Fx {
    fx_with(two_of_three(NS, 1, &["config"]))
}

fn expect() -> Expect {
    Expect::new(NS, "config", "config.dell").unwrap()
}

fn signed(f: &Fx, gen_: u64, signers: &[(&str, u32)]) -> Vec<u8> {
    sign_payload(
        &f.policy,
        "config",
        "config.dell",
        CONFIG,
        gen_,
        None,
        signers,
    )
}

fn open(f: &Fx, env: &[u8]) -> Result<signet::Verified, Error> {
    f.trust.open(&expect(), CONFIG.to_vec(), env, None)
}

const MAC: (&str, u32) = ("mac", 1);
const CHECKER: (&str, u32) = ("checker", 2);
const REVIEWER: (&str, u32) = ("reviewer", 3);

#[test]
fn baseline_accepts_mac_plus_checker() {
    let f = fx();
    let v = open(&f, &signed(&f, 1, &[MAC, CHECKER])).unwrap();
    assert_eq!(v.payload(), CONFIG);
    assert_eq!(v.generation, Some(1));
    // Restart with the same file is fine.
    assert!(open(&f, &signed(&f, 1, &[MAC, REVIEWER])).is_ok());
}

/// Replace one signer's composite signature with crafted halves.
fn with_sig(env: &[u8], signer: &str, sig: Vec<u8>) -> Vec<u8> {
    let mut e = Envelope::decode(env).unwrap();
    let at = e
        .entries
        .iter()
        .position(|x| x.signer.as_str() == signer)
        .unwrap();
    e.entries[at] = Entry {
        signer: e.entries[at].signer.clone(),
        scheme: SCHEME_MLDSA65_ED25519,
        signature: sig,
    };
    e.encode().unwrap()
}

fn sig_of(env: &[u8], signer: &str) -> Vec<u8> {
    Envelope::decode(env)
        .unwrap()
        .entries
        .into_iter()
        .find(|x| x.signer.as_str() == signer)
        .unwrap()
        .signature
}

#[test]
fn ed25519_half_only() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    let mut s = sig_of(&env, "mac");
    s[..3309].fill(0);
    assert!(matches!(
        open(&f, &with_sig(&env, "mac", s)),
        Err(Error::BadSignature(_))
    ));
}

#[test]
fn mldsa_half_only() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    let mut s = sig_of(&env, "mac");
    s[3309..].fill(0);
    assert!(matches!(
        open(&f, &with_sig(&env, "mac", s)),
        Err(Error::BadSignature(_))
    ));
}

#[test]
fn halves_from_two_signers() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    let (m, c) = (sig_of(&env, "mac"), sig_of(&env, "checker"));
    let mixed = [&m[..3309], &c[3309..]].concat();
    assert!(matches!(
        open(&f, &with_sig(&env, "mac", mixed)),
        Err(Error::BadSignature(_))
    ));
}

#[test]
fn halves_swapped_between_messages() {
    let f = fx();
    let a = signed(&f, 1, &[MAC, CHECKER]);
    let b = signed(&f, 2, &[MAC, CHECKER]);
    let (sa, sb) = (sig_of(&a, "mac"), sig_of(&b, "mac"));
    let mixed = [&sa[..3309], &sb[3309..]].concat();
    assert!(matches!(
        open(&f, &with_sig(&a, "mac", mixed)),
        Err(Error::BadSignature(_))
    ));
}

#[test]
fn wrong_namespace() {
    let f = fx();
    let other = Policy::parse(two_of_three("shepherd", 1, &["config"]).as_bytes()).unwrap();
    let env = sign_payload(
        &other,
        "config",
        "config.dell",
        CONFIG,
        1,
        None,
        &[MAC, CHECKER],
    );
    assert!(matches!(open(&f, &env), Err(Error::WrongNamespace { .. })));
}

#[test]
fn wrong_payload_type() {
    let f = fx_with(two_of_three(NS, 1, &["config", "rules"]));
    let env = sign_payload(
        &f.policy,
        "rules",
        "config.dell",
        CONFIG,
        1,
        None,
        &[MAC, CHECKER],
    );
    assert!(matches!(
        open(&f, &env),
        Err(Error::WrongPayloadType { .. })
    ));
}

#[test]
fn wrong_subject() {
    let f = fx();
    let env = sign_payload(
        &f.policy,
        "config",
        "config.other-host",
        CONFIG,
        1,
        None,
        &[MAC, CHECKER],
    );
    assert!(matches!(open(&f, &env), Err(Error::WrongSubject { .. })));
}

#[test]
fn undeclared_payload_type() {
    let f = fx();
    let env = sign_payload(
        &f.policy,
        "rules",
        "config.dell",
        CONFIG,
        1,
        None,
        &[MAC, CHECKER],
    );
    let e = Expect::new(NS, "rules", "config.dell").unwrap();
    assert!(matches!(
        f.trust.open(&e, CONFIG.to_vec(), &env, None),
        Err(Error::UndeclaredPayloadType(_))
    ));
}

#[test]
fn signed_under_a_different_policy() {
    let f = fx();
    let other = two_of_three(NS, 1, &["config"]) + "# a comment changes the id\n";
    let other = Policy::parse(other.as_bytes()).unwrap();
    let env = sign_payload(
        &other,
        "config",
        "config.dell",
        CONFIG,
        1,
        None,
        &[MAC, CHECKER],
    );
    assert!(matches!(open(&f, &env), Err(Error::WrongPolicy { .. })));
}

#[test]
fn replayed_older_generation() {
    let f = fx();
    let old = signed(&f, 4, &[MAC, CHECKER]);
    open(&f, &signed(&f, 5, &[MAC, CHECKER])).unwrap();
    assert!(matches!(
        open(&f, &old),
        Err(Error::Rollback { got: 4, have: 5 })
    ));
}

#[test]
fn same_generation_new_bytes() {
    let f = fx();
    open(&f, &signed(&f, 5, &[MAC, CHECKER])).unwrap();
    let other = b"[consumer]\nname = \"evil\"\n";
    let env = sign_payload(
        &f.policy,
        "config",
        "config.dell",
        other,
        5,
        None,
        &[MAC, CHECKER],
    );
    assert!(matches!(
        f.trust.open(&expect(), other.to_vec(), &env, None),
        Err(Error::GenerationReused(5))
    ));
}

#[test]
fn k_minus_one_signers() {
    let f = fx();
    assert!(matches!(
        open(&f, &signed(&f, 1, &[MAC])),
        Err(Error::BelowThreshold { got: 1, needed: 2 })
    ));
}

#[test]
fn duplicate_signer() {
    let f = fx();
    let env = signed(&f, 1, &[MAC]);
    let mut e = Envelope::decode(&env).unwrap();
    let dup = e.entries[0].clone();
    assert!(
        e.insert(dup.clone()).is_err(),
        "insert refuses a second entry"
    );
    e.entries.push(dup);
    let raw = e.encode().unwrap();
    assert!(matches!(open(&f, &raw), Err(Error::Malformed { .. })));
}

#[test]
fn duplicate_key_under_two_ids() {
    let mut p = format!(
        "signet_policy = 1\nnamespace = \"{NS}\"\nversion = 1\nthreshold = 2\npolicy_threshold = 2\n\n"
    );
    p += &signer_toml("mac", "human", "mac-offline", 1);
    p += &signer_toml("mac-again", "checker", "dell", 1);
    p += "[[payload]]\ntype = \"config\"\n";
    assert!(
        matches!(Policy::parse(p.as_bytes()), Err(Error::Policy(m)) if m.contains("already used"))
    );
}

#[test]
fn two_signers_on_one_host() {
    // A payload type with no role requirement: checker + reviewer, both on
    // the Dell, count once and fall short of 2.
    let mut p = format!(
        "signet_policy = 1\nnamespace = \"{NS}\"\nversion = 1\nthreshold = 2\npolicy_threshold = 2\n\n"
    );
    p += &signer_toml("mac", "human", "mac-offline", 1);
    p += &signer_toml("checker", "checker", "dell", 2);
    p += &signer_toml("reviewer", "reviewer", "dell", 3);
    p += "[[payload]]\ntype = \"config\"\n";
    let f = fx_with(p);
    assert!(matches!(
        open(&f, &signed(&f, 1, &[CHECKER, REVIEWER])),
        Err(Error::BelowThreshold { got: 1, needed: 2 })
    ));
    // With allow_same_host they would count twice.
    let mut q = format!(
        "signet_policy = 1\nnamespace = \"{NS}\"\nversion = 1\nthreshold = 2\npolicy_threshold = 2\nallow_same_host = true\n\n"
    );
    q += &signer_toml("mac", "human", "mac-offline", 1);
    q += &signer_toml("checker", "checker", "dell", 2);
    q += &signer_toml("reviewer", "reviewer", "dell", 3);
    q += "[[payload]]\ntype = \"config\"\n";
    let g = fx_with(q);
    assert!(open(&g, &signed(&g, 1, &[CHECKER, REVIEWER])).is_ok());
}

#[test]
fn human_role_required_even_with_enough_hosts() {
    // Checker and reviewer on different hosts reach 2, but config needs human.
    let mut p = format!(
        "signet_policy = 1\nnamespace = \"{NS}\"\nversion = 1\nthreshold = 2\npolicy_threshold = 2\n\n"
    );
    p += &signer_toml("mac", "human", "mac-offline", 1);
    p += &signer_toml("checker", "checker", "dell", 2);
    p += &signer_toml("reviewer", "reviewer", "box-two", 3);
    p += "[[payload]]\ntype = \"config\"\nrequire_roles = [\"human\"]\n";
    let f = fx_with(p);
    assert!(matches!(
        open(&f, &signed(&f, 1, &[CHECKER, REVIEWER])),
        Err(Error::MissingRole(_))
    ));
}

#[test]
fn unknown_signer() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER, ("stranger", 9)]);
    assert!(matches!(open(&f, &env), Err(Error::UnknownSigner(_))));
}

#[test]
fn right_id_wrong_key() {
    let f = fx();
    let env = signed(&f, 1, &[("mac", 9), CHECKER]);
    assert!(matches!(open(&f, &env), Err(Error::BadSignature(_))));
}

#[test]
fn expired() {
    let f = fx();
    let env = sign_payload(
        &f.policy,
        "config",
        "config.dell",
        CONFIG,
        1,
        Some(1_000),
        &[MAC, CHECKER],
    );
    assert!(matches!(
        f.trust.open(&expect(), CONFIG.to_vec(), &env, None),
        Err(Error::ClockRequired)
    ));
    assert!(matches!(
        f.trust.open(&expect(), CONFIG.to_vec(), &env, Some(1_000)),
        Err(Error::Expired { .. })
    ));
    assert!(
        f.trust
            .open(&expect(), CONFIG.to_vec(), &env, Some(999))
            .is_ok()
    );
}

#[test]
fn payload_changed() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    assert!(matches!(
        f.trust.open(&expect(), b"other".to_vec(), &env, None),
        Err(Error::PayloadMismatch)
    ));
}

#[test]
fn truncated_at_every_byte() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    for n in 0..env.len() {
        assert!(open(&f, &env[..n]).is_err(), "accepted truncation at {n}");
    }
}

#[test]
fn trailing_bytes() {
    let f = fx();
    let mut env = signed(&f, 1, &[MAC, CHECKER]);
    env.push(0);
    assert!(matches!(open(&f, &env), Err(Error::Malformed { .. })));
}

#[test]
fn oversize_lengths() {
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    let mut big = env.clone();
    big[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(open(&f, &big).is_err());
    let huge = vec![0u8; signet::envelope::MAX_FILE + 1];
    assert!(matches!(open(&f, &huge), Err(Error::TooLarge { .. })));
}

#[test]
fn signature_made_for_another_context_is_refused() {
    // The same key signing the same statement bytes without signet's ctx.
    let f = fx();
    let env = signed(&f, 1, &[MAC, CHECKER]);
    let e = Envelope::decode(&env).unwrap();
    let other = test_key(1).sign(&e.statement_bytes, b"").unwrap();
    assert_ne!(SIGNET_CTX.as_slice(), b"");
    assert!(matches!(
        open(&f, &with_sig(&env, "mac", other)),
        Err(Error::BadSignature(_))
    ));
}

#[test]
fn check_returns_no_payload_and_writes_nothing() {
    let f = fx();
    let env = signed(&f, 7, &[MAC, CHECKER]);
    let c = signet::check(&f.policy, &expect(), CONFIG, &env, None).unwrap();
    assert_eq!(c.statement.generation, 7);
    assert_eq!(c.counted, 2);
    // Nothing was recorded, so an older generation is still accepted by open.
    assert!(open(&f, &signed(&f, 3, &[MAC, CHECKER])).is_ok());
}
