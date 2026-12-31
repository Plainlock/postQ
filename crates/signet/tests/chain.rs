//! Policy chain, pin, state and legacy tests (format.md sections 6, 8, 9).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use signet::testutil::*;
use signet::trust::{PIN_FILE, POLICIES_DIR};
use signet::{Error, Expect, Policy, Trust};

const NS: &str = "countersign";
const CONFIG: &[u8] = b"cfg = 1\n";

fn v1() -> String {
    two_of_three(NS, 1, &["config"])
}

/// v2: drop the reviewer, add a second human on a new host (TEST key 4).
fn v2() -> String {
    let mut s = format!(
        "signet_policy = 1\nnamespace = \"{NS}\"\nversion = 2\nthreshold = 2\npolicy_threshold = 2\n\n"
    );
    s += &signer_toml("mac", "human", "mac-offline", 1);
    s += &signer_toml("checker", "checker", "dell", 2);
    s += &signer_toml("usb", "human", "usb-token", 4);
    s += "[[payload]]\ntype = \"config\"\nrequire_roles = [\"human\"]\n";
    s
}

fn expect() -> Expect {
    Expect::new(NS, "config", "config.dell").unwrap()
}

fn chain(d: &TempDir, v2_signers: &[(&str, u32)]) -> (std::path::PathBuf, std::path::PathBuf) {
    let p1 = Policy::parse(v1().as_bytes()).unwrap();
    let e2 = sign_policy_update(&p1, v2().as_bytes(), v2_signers);
    install(
        d.path(),
        &[
            (1, v1().into_bytes(), None),
            (2, v2().into_bytes(), Some(e2)),
        ],
    )
}

#[test]
fn update_signed_by_old_and_new_thresholds_is_accepted() {
    let d = TempDir::new("chain-ok");
    // mac (in both) + checker (in both) + usb (new only): old count = mac,
    // checker on 2 hosts with a human; new count = mac, checker, usb.
    let (t, s) = chain(&d, &[("mac", 1), ("checker", 2), ("usb", 4)]);
    let trust = Trust::load_for_tests(&t, &s).unwrap();
    assert_eq!(trust.policy().version, 2);
    // Payloads must now name policy 2; the removed reviewer no longer counts.
    let p2 = trust.policy().clone();
    let env = sign_payload(
        &p2,
        "config",
        "config.dell",
        CONFIG,
        1,
        None,
        &[("mac", 1), ("usb", 4)],
    );
    assert!(trust.open(&expect(), CONFIG.to_vec(), &env, None).is_ok());
    let env = sign_payload(
        &p2,
        "config",
        "config.dell",
        CONFIG,
        2,
        None,
        &[("mac", 1), ("reviewer", 3)],
    );
    assert!(matches!(
        trust.open(&expect(), CONFIG.to_vec(), &env, None),
        Err(Error::UnknownSigner(_))
    ));
    let p1 = Policy::parse(v1().as_bytes()).unwrap();
    let old = sign_payload(
        &p1,
        "config",
        "config.dell",
        CONFIG,
        3,
        None,
        &[("mac", 1), ("checker", 2)],
    );
    assert!(matches!(
        trust.open(&expect(), CONFIG.to_vec(), &old, None),
        Err(Error::WrongPolicy { .. })
    ));
}

#[test]
fn policy_signed_only_by_the_new_keys() {
    let d = TempDir::new("chain-newonly");
    let (t, s) = chain(&d, &[("usb", 4)]);
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::Trust(_))
    ));
}

#[test]
fn policy_update_without_a_human_of_the_old_policy() {
    let d = TempDir::new("chain-nohuman");
    // checker (old, dell) + usb (new only): old side has 1 host and no human.
    let (t, s) = chain(&d, &[("checker", 2), ("usb", 4)]);
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::Trust(_))
    ));
}

#[test]
fn policy_update_by_two_dell_signers_is_refused() {
    let d = TempDir::new("chain-dell");
    let (t, s) = chain(&d, &[("checker", 2), ("reviewer", 3)]);
    assert!(Trust::load_for_tests(&t, &s).is_err());
}

#[test]
fn deleting_newer_policy_files_is_a_rollback() {
    let d = TempDir::new("chain-rollback");
    let (t, s) = chain(&d, &[("mac", 1), ("checker", 2), ("usb", 4)]);
    Trust::load_for_tests(&t, &s).unwrap();
    std::fs::remove_file(t.join(POLICIES_DIR).join("2.toml")).unwrap();
    std::fs::remove_file(t.join(POLICIES_DIR).join("2.toml.signet")).unwrap();
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::PolicyRollback { got: 1, have: 2 })
    ));
}

#[test]
fn gap_or_stray_file_rejects() {
    let d = TempDir::new("chain-gap");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    std::fs::write(t.join(POLICIES_DIR).join("3.toml"), v2()).unwrap();
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::Trust(_))
    ));
    std::fs::remove_file(t.join(POLICIES_DIR).join("3.toml")).unwrap();
    std::fs::write(t.join(POLICIES_DIR).join("notes.txt"), "x").unwrap();
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::Trust(_))
    ));
    std::fs::remove_file(t.join(POLICIES_DIR).join("notes.txt")).unwrap();
    // The pinned version's own envelope is history and ignored.
    std::fs::write(t.join(POLICIES_DIR).join("1.toml.signet"), "x").unwrap();
    assert!(Trust::load_for_tests(&t, &s).is_ok());
}

#[test]
fn pin_mismatch_and_bad_pin() {
    let d = TempDir::new("chain-pin");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    std::fs::write(t.join(POLICIES_DIR).join("1.toml"), v1() + "# edited\n").unwrap();
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::Trust(_))
    ));
    for bad in [
        "signet-pin-v1 1 abc\n",
        "signet-pin-v1 01 00\n",
        "",
        "signet-pin-v1 1 x",
    ] {
        assert!(signet::parse_pin(bad.as_bytes()).is_err(), "{bad:?}");
    }
    std::fs::write(t.join(PIN_FILE), "nonsense\n").unwrap();
    assert!(Trust::load_for_tests(&t, &s).is_err());
}

#[test]
fn signer_cannot_change_key_under_the_same_id() {
    let d = TempDir::new("chain-rekey");
    let p1 = Policy::parse(v1().as_bytes()).unwrap();
    let mut bad = format!(
        "signet_policy = 1\nnamespace = \"{NS}\"\nversion = 2\nthreshold = 2\npolicy_threshold = 2\n\n"
    );
    bad += &signer_toml("mac", "human", "mac-offline", 5); // new key, same id
    bad += &signer_toml("checker", "checker", "dell", 2);
    bad += &signer_toml("usb", "human", "usb-token", 4);
    bad += "[[payload]]\ntype = \"config\"\n";
    let e2 = sign_policy_update(
        &p1,
        bad.as_bytes(),
        &[("checker", 2), ("mac", 1), ("usb", 4)],
    );
    let (t, s) = install(
        d.path(),
        &[
            (1, v1().into_bytes(), None),
            (2, bad.into_bytes(), Some(e2)),
        ],
    );
    assert!(
        matches!(Trust::load_for_tests(&t, &s), Err(Error::Trust(m)) if m.contains("changes key"))
    );
}

#[test]
fn missing_state_rejects() {
    let d = TempDir::new("chain-nostate");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    std::fs::remove_file(s.join("signet.state")).unwrap();
    assert!(matches!(
        Trust::load_for_tests(&t, &s),
        Err(Error::State(_))
    ));
}

#[test]
fn running_verifier_notices_a_newer_policy() {
    let d = TempDir::new("chain-moved");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    let old = Trust::load_for_tests(&t, &s).unwrap();
    // Another process installs and loads policy 2.
    let p1 = Policy::parse(v1().as_bytes()).unwrap();
    std::fs::write(t.join(POLICIES_DIR).join("2.toml"), v2()).unwrap();
    std::fs::write(
        t.join(POLICIES_DIR).join("2.toml.signet"),
        sign_policy_update(
            &p1,
            v2().as_bytes(),
            &[("mac", 1), ("checker", 2), ("usb", 4)],
        ),
    )
    .unwrap();
    Trust::load_for_tests(&t, &s).unwrap();
    let env = sign_payload(
        &p1,
        "config",
        "config.dell",
        CONFIG,
        1,
        None,
        &[("mac", 1), ("reviewer", 3)],
    );
    assert!(matches!(
        old.open(&expect(), CONFIG.to_vec(), &env, None),
        Err(Error::PolicyChanged(2))
    ));
}

#[test]
fn a_new_policy_file_stops_a_running_verifier_before_anyone_reloads() {
    let d = TempDir::new("chain-live");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    let trust = Trust::load_for_tests(&t, &s).unwrap();
    let p1 = trust.policy().clone();
    std::fs::write(t.join(POLICIES_DIR).join("2.toml"), v2()).unwrap();
    let env = sign_payload(
        &p1,
        "config",
        "config.dell",
        CONFIG,
        1,
        None,
        &[("mac", 1), ("reviewer", 3)],
    );
    assert!(matches!(
        trust.open(&expect(), CONFIG.to_vec(), &env, None),
        Err(Error::PolicyChanged(2))
    ));
    // So does any later version, not only the next one.
    std::fs::remove_file(t.join(POLICIES_DIR).join("2.toml")).unwrap();
    std::fs::write(t.join(POLICIES_DIR).join("3.toml"), v2()).unwrap();
    assert!(matches!(
        trust.open(&expect(), CONFIG.to_vec(), &env, None),
        Err(Error::PolicyChanged(3))
    ));
    std::fs::rename(
        t.join(POLICIES_DIR).join("3.toml"),
        t.join(POLICIES_DIR).join("2.toml"),
    )
    .unwrap();
    // A moved pin does the same.
    std::fs::remove_file(t.join(POLICIES_DIR).join("2.toml")).unwrap();
    std::fs::write(t.join(PIN_FILE), signet::render_pin(1, &[0; 32])).unwrap();
    assert!(matches!(
        trust.open(&expect(), CONFIG.to_vec(), &env, None),
        Err(Error::PolicyChanged(1))
    ));
}

#[test]
fn trailing_slash_and_dot_dot_paths_are_refused() {
    let d = TempDir::new("chain-paths");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    let slash = std::path::PathBuf::from(format!("{}/", t.display()));
    assert!(matches!(
        Trust::load_for_tests(&slash, &s),
        Err(Error::Permissions { .. })
    ));
    let dot = std::path::PathBuf::from(format!("{}/.", t.display()));
    assert!(matches!(
        Trust::load_for_tests(&dot, &s),
        Err(Error::Permissions { .. })
    ));
    let double = std::path::PathBuf::from(t.display().to_string().replacen("/trust", "//trust", 1));
    assert!(matches!(
        Trust::load_for_tests(&double, &s),
        Err(Error::Permissions { .. })
    ));
    let dots = t.join("..").join("trust");
    assert!(matches!(
        Trust::load_for_tests(&dots, &s),
        Err(Error::Permissions { .. })
    ));
}

#[test]
fn release_load_refuses_a_world_writable_ancestor() {
    // The temp dir sits under /tmp (mode 1777), so the ancestor check fails.
    let d = TempDir::new("chain-perms");
    let (t, s) = install(d.path(), &[(1, v1().into_bytes(), None)]);
    assert!(matches!(
        Trust::load(&t, &s),
        Err(Error::Permissions { .. })
    ));
}

#[test]
fn policy_rules() {
    let base = v1();
    let bad = [
        base.replace("policy_threshold = 2", "policy_threshold = 1"),
        base.replace("threshold = 2\npolicy", "threshold = 17\npolicy"),
        base.replace("signet_policy = 1", "signet_policy = 2"),
        base.clone() + "surprise = true\n",
        base.replace("role = \"checker\"", "role = \"admin\""),
        base.replace(
            "scheme = \"mldsa65-ed25519-sha512\"",
            "scheme = \"ed25519\"",
        ),
        base.replace(
            "[[payload]]\ntype = \"config\"",
            "[[payload]]\ntype = \"signet-x\"",
        ),
        format!("\u{feff}{base}"),
        base.replace("role = \"human\"", "role = \"checker\""),
        base.replace("version = 1", "version = 0"),
        base.replace("version = 1", "version = -1"),
    ];
    for b in bad {
        assert!(Policy::parse(b.as_bytes()).is_err(), "accepted:\n{b}");
    }
    // A threshold that hosts can never meet: two Dell signers, threshold 3.
    let unreachable = base.replace("threshold = 2\npolicy", "threshold = 3\npolicy");
    assert!(
        matches!(Policy::parse(unreachable.as_bytes()), Err(Error::Policy(m)) if m.contains("never be met"))
    );
    assert!(Policy::parse(base.as_bytes()).is_ok());
}

mod legacy {
    use super::*;
    use sha2::{Digest, Sha512};

    // Same ssh-keygen vector as the unit test: "testing" under "example".
    const SIG: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgsz6u836i33yqAQ3v3qNOJB9l8b
UppPQ+0UMn9cVKq2IAAAAHZXhhbXBsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQy
NTUxOQAAAEBPEav+tMGNnox4MuzM7rlHyVBajCn8B0kAyiOWwPKprNsG3i6X+voz/WCSik
/FowYwqhgCABUJSvRX3AERVBUP
-----END SSH SIGNATURE-----
";
    const PUB: &str = "user@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    const MSG: &[u8] = b"testing";
    const UNTIL: u64 = 1_806_451_200; // 2027-03-31

    fn policy() -> String {
        format!(
            "{}[legacy_sshsig]\nuntil = \"2027-03-31\"\n[[legacy_sshsig.allow]]\npayload_type = \"config\"\nsubject = \"config.dell\"\npayload_sha512 = \"{}\"\nnamespace = \"example\"\nallowed_signer = \"{PUB}\"\n",
            v1(),
            signet::wire::hex(&Sha512::digest(MSG))
        )
    }

    fn setup(d: &TempDir) -> Trust {
        let (t, s) = install(d.path(), &[(1, policy().into_bytes(), None)]);
        Trust::load_for_tests(&t, &s).unwrap()
    }

    #[test]
    fn listed_bytes_accepted_before_the_date() {
        let d = TempDir::new("legacy-ok");
        let t = setup(&d);
        let v = t
            .open_legacy(&expect(), MSG.to_vec(), SIG, UNTIL - 1)
            .unwrap();
        assert!(v.legacy && v.generation.is_none());
    }

    #[test]
    fn other_bytes_refused_even_if_signed() {
        let d = TempDir::new("legacy-other");
        let t = setup(&d);
        assert!(
            t.open_legacy(&expect(), b"testing2".to_vec(), SIG, UNTIL - 1)
                .is_err()
        );
    }

    #[test]
    fn window_closes_for_good_at_the_date() {
        let d = TempDir::new("legacy-date");
        let t = setup(&d);
        assert!(t.open_legacy(&expect(), MSG.to_vec(), SIG, UNTIL).is_err());
        // Moving the clock back doesn't reopen it.
        assert!(
            matches!(t.open_legacy(&expect(), MSG.to_vec(), SIG, UNTIL - 100), Err(Error::Legacy(m)) if m.contains("closed"))
        );
    }

    #[test]
    fn first_signet_acceptance_closes_the_legacy_path() {
        let d = TempDir::new("legacy-closed");
        let t = setup(&d);
        let env = sign_payload(
            t.policy(),
            "config",
            "config.dell",
            CONFIG,
            1,
            None,
            &[("mac", 1), ("checker", 2)],
        );
        t.open(&expect(), CONFIG.to_vec(), &env, None).unwrap();
        assert!(
            t.open_legacy(&expect(), MSG.to_vec(), SIG, UNTIL - 1)
                .is_err()
        );
    }

    #[test]
    fn other_subject_has_no_legacy_entry() {
        let d = TempDir::new("legacy-subject");
        let t = setup(&d);
        let e = Expect::new(NS, "config", "config.mac").unwrap();
        assert!(t.open_legacy(&e, MSG.to_vec(), SIG, UNTIL - 1).is_err());
    }

    #[test]
    fn duplicate_allow_entries_reject_the_policy() {
        let p = policy();
        let start = p.find("[[legacy_sshsig.allow]]").unwrap();
        let dup = format!("{p}{}", &p[start..]);
        assert!(Policy::parse(dup.as_bytes()).is_err());
    }
}
