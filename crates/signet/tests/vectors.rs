//! Known-answer and cross-implementation tests.
//!
//! - RFC 10073's own vectors for id-MLDSA65-Ed25519-SHA512 and id-ML-DSA-65
//!   (tests/data/rfc10073.json, IETF licence beside it).
//! - Wycheproof ML-DSA-65 seeded-signing and verification vectors, through
//!   both backends.
//! - Wycheproof Ed25519 vectors through signet's strict Ed25519 rules.
//! - Both ML-DSA backends agree in both directions on random messages.

#![cfg(all(feature = "aws-lc", feature = "rustcrypto"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use signet::mldsa::{awslc, rustcrypto};
use signet::scheme::{PublicKey, SIGNET_CTX, SecretKey, ed25519_public, ed25519_verify_strict};
use wycheproof::TestResult;

#[derive(serde::Deserialize)]
struct File {
    m: String,
    ctx: String,
    tests: Vec<Case>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: String,
    pk: String,
    sk: String,
    s: String,
    s_with_context: String,
}

fn d(s: &str) -> Vec<u8> {
    B64.decode(s).unwrap()
}

fn rfc() -> File {
    serde_json::from_str(include_str!("data/rfc10073.json")).unwrap()
}

#[test]
fn rfc10073_composite_vectors() {
    let f = rfc();
    let c = f
        .tests
        .iter()
        .find(|c| c.tc_id == "id-MLDSA65-Ed25519-SHA512")
        .unwrap();
    let (m, ctx) = (d(&f.m), d(&f.ctx));
    let sk = SecretKey::from_bytes(&d(&c.sk)).unwrap();
    // Our key derivation gives the published public key (both backends are
    // covered by the separate rustcrypto check below).
    assert_eq!(
        sk.public_key().unwrap().as_bytes().as_slice(),
        d(&c.pk).as_slice(),
        "pk from sk"
    );
    let pk = PublicKey::from_bytes(&d(&c.pk)).unwrap();
    assert!(pk.verify(&m, b"", &d(&c.s)), "s");
    assert!(pk.verify(&m, &ctx, &d(&c.s_with_context)), "sWithContext");
    assert!(!pk.verify(&m, &ctx, &d(&c.s)));
    assert!(!pk.verify(&m, b"", &d(&c.s_with_context)));
    assert!(!pk.verify(b"other", b"", &d(&c.s)));
    // Each half on its own is not enough: corrupt one half at a time.
    for at in [0usize, 3308, 3309, 3372] {
        let mut s = d(&c.s);
        s[at] ^= 1;
        assert!(!pk.verify(&m, b"", &s), "flipped byte {at}");
    }
    // Our own signature over the vector message verifies, and the published
    // one doesn't verify as a signet signature (different ctx).
    let ours = sk.sign(&m, &ctx).unwrap();
    assert!(pk.verify(&m, &ctx, &ours));
    assert!(!pk.verify(&m, SIGNET_CTX, &d(&c.s)));

    // The RustCrypto backend derives the same ML-DSA public key from the seed.
    let seed: [u8; 32] = d(&c.sk)[..32].try_into().unwrap();
    assert_eq!(
        rustcrypto::public_from_seed(&seed).unwrap(),
        d(&c.pk)[..1952]
    );
    assert_eq!(awslc::public_from_seed(&seed).unwrap(), d(&c.pk)[..1952]);
}

/// The composite construction end to end on the RustCrypto backend alone:
/// build M' by hand from RFC 10073 and check each half separately.
#[test]
fn rfc10073_composite_vector_rustcrypto_by_hand() {
    use sha2::{Digest, Sha512};
    let f = rfc();
    let c = f
        .tests
        .iter()
        .find(|c| c.tc_id == "id-MLDSA65-Ed25519-SHA512")
        .unwrap();
    let (m, ctx, pk, s) = (d(&f.m), d(&f.ctx), d(&c.pk), d(&c.s_with_context));
    let mut mp = b"CompositeAlgorithmSignatures2025".to_vec();
    mp.extend_from_slice(b"COMPSIG-MLDSA65-Ed25519-SHA512");
    mp.push(ctx.len() as u8);
    mp.extend_from_slice(&ctx);
    mp.extend_from_slice(&Sha512::digest(&m));
    assert!(rustcrypto::verify(
        &pk[..1952],
        &mp,
        b"COMPSIG-MLDSA65-Ed25519-SHA512",
        &s[..3309]
    ));
    let ed: [u8; 32] = pk[1952..].try_into().unwrap();
    assert!(ed25519_verify_strict(
        &ed25519_public(&ed).unwrap(),
        &mp,
        &s[3309..]
    ));
    assert_eq!(
        signet::scheme::message_representative(&m, &ctx).unwrap(),
        mp
    );
}

#[test]
fn rfc10073_plain_mldsa65_vector_both_backends() {
    let f = rfc();
    let c = f.tests.iter().find(|c| c.tc_id == "id-ML-DSA-65").unwrap();
    let (m, ctx) = (d(&f.m), d(&f.ctx));
    let (pk, s, sc) = (d(&c.pk), d(&c.s), d(&c.s_with_context));
    let seed: [u8; 32] = d(&c.sk).try_into().unwrap();
    for (name, pub_from_seed, verify) in [
        (
            "aws-lc",
            awslc::public_from_seed as fn(&[u8; 32]) -> Option<Vec<u8>>,
            awslc::verify as fn(&[u8], &[u8], &[u8], &[u8]) -> bool,
        ),
        (
            "rustcrypto",
            rustcrypto::public_from_seed,
            rustcrypto::verify,
        ),
    ] {
        assert_eq!(pub_from_seed(&seed).unwrap(), pk, "{name}: pk from seed");
        assert!(verify(&pk, &m, b"", &s), "{name}: s");
        assert!(verify(&pk, &m, &ctx, &sc), "{name}: sWithContext");
        assert!(!verify(&pk, &m, &ctx, &s), "{name}: s with ctx");
    }
}

type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

#[test]
fn wycheproof_mldsa65_verify_both_backends() {
    use wycheproof::mldsa_verify::{TestName, TestSet};
    let set = TestSet::load(TestName::MlDsa65Verify).unwrap();
    let mut n = 0;
    for (name, verify) in [
        ("aws-lc", awslc::verify as Verify),
        ("rustcrypto", rustcrypto::verify as Verify),
    ] {
        for g in &set.test_groups {
            for t in &g.tests {
                let ctx = t.ctx.as_ref().map(|c| c.to_vec()).unwrap_or_default();
                let got = verify(&g.pubkey, &t.msg, &ctx, &t.sig);
                match t.result {
                    TestResult::Valid => {
                        assert!(got, "{name} tc {} ({}) should verify", t.tc_id, t.comment)
                    }
                    TestResult::Invalid => {
                        assert!(!got, "{name} tc {} ({}) should fail", t.tc_id, t.comment)
                    }
                    TestResult::Acceptable => {}
                }
                n += 1;
            }
        }
    }
    assert!(n > 100, "ran {n} cases");
}

#[test]
fn wycheproof_mldsa65_seeded_signing_kat() {
    use wycheproof::mldsa_sign::{TestName, TestSet};
    let set = TestSet::load(TestName::MlDsa65SignSeed).unwrap();
    let mut checked = 0;
    for g in &set.test_groups {
        let Some(seed) = g.privseed.as_ref() else {
            continue;
        };
        let Ok(seed) = <[u8; 32]>::try_from(&seed[..]) else {
            continue;
        };
        let Some(pk) = g.pubkey.as_ref() else {
            continue;
        };
        assert_eq!(
            awslc::public_from_seed(&seed).unwrap(),
            pk.to_vec(),
            "aws-lc keygen"
        );
        assert_eq!(
            rustcrypto::public_from_seed(&seed).unwrap(),
            pk.to_vec(),
            "rustcrypto keygen"
        );
        for t in &g.tests {
            // Deterministic vectors (no rnd, message given, valid): the
            // RustCrypto backend signs deterministically and must match
            // byte for byte. Every valid signature must verify on both.
            let (Some(msg), TestResult::Valid) = (t.msg.as_ref(), t.result) else {
                continue;
            };
            let ctx = t.ctx.as_ref().map(|c| c.to_vec()).unwrap_or_default();
            if t.rnd.is_none() && t.mu.is_none() {
                assert_eq!(
                    rustcrypto::sign(&seed, msg, &ctx).unwrap(),
                    t.sig.to_vec(),
                    "tc {} deterministic KAT",
                    t.tc_id
                );
            }
            assert!(awslc::verify(pk, msg, &ctx, &t.sig), "tc {}", t.tc_id);
            assert!(rustcrypto::verify(pk, msg, &ctx, &t.sig), "tc {}", t.tc_id);
            checked += 1;
        }
    }
    assert!(checked > 10, "checked {checked}");
}

#[test]
fn backends_agree_both_directions() {
    // Deterministic pseudo-random inputs so failures reproduce.
    use sha2::{Digest, Sha512};
    for i in 0u32..24 {
        let h = Sha512::digest(format!("cross-check {i}").as_bytes());
        let seed: [u8; 32] = h[..32].try_into().unwrap();
        let msg = Sha512::digest(h).repeat(1 + (i as usize % 5));
        let ctx = &h[32..32 + (i as usize % 30)];
        let pk_a = awslc::public_from_seed(&seed).unwrap();
        let pk_r = rustcrypto::public_from_seed(&seed).unwrap();
        assert_eq!(pk_a, pk_r);
        let sa = awslc::sign(&seed, &msg, ctx).unwrap();
        let sr = rustcrypto::sign(&seed, &msg, ctx).unwrap();
        assert!(
            rustcrypto::verify(&pk_a, &msg, ctx, &sa),
            "aws-lc -> rustcrypto, {i}"
        );
        assert!(
            awslc::verify(&pk_r, &msg, ctx, &sr),
            "rustcrypto -> aws-lc, {i}"
        );
        let mut bad = sa.clone();
        bad[i as usize] ^= 0x40;
        assert!(!rustcrypto::verify(&pk_a, &msg, ctx, &bad));
        assert!(!awslc::verify(&pk_a, &msg, ctx, &bad));
    }
}

#[test]
fn wycheproof_ed25519_strict() {
    use wycheproof::eddsa::{TestName, TestSet};
    let set = TestSet::load(TestName::Ed25519).unwrap();
    let mut n = 0;
    for g in &set.test_groups {
        let key: [u8; 32] = g.key.pk[..].try_into().unwrap();
        let vk = ed25519_public(&key);
        for t in &g.tests {
            let got = vk
                .as_ref()
                .map(|vk| ed25519_verify_strict(vk, &t.msg, &t.sig))
                .unwrap_or(false);
            match t.result {
                TestResult::Valid => assert!(got, "tc {} ({}) should verify", t.tc_id, t.comment),
                TestResult::Invalid => assert!(!got, "tc {} ({}) should fail", t.tc_id, t.comment),
                TestResult::Acceptable => {}
            }
            n += 1;
        }
    }
    assert!(n > 100, "ran {n}");
}

/// The vector file is the one reviewed; a change to it must be deliberate.
#[test]
fn vector_file_is_the_reviewed_copy() {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(include_bytes!("data/rfc10073.json"));
    assert_eq!(
        signet::wire::hex(&h),
        "55b219f80442f531de89bd9e7048b6e8c9fd235b0b46a9f133bd5f61bc5ae430"
    );
}
