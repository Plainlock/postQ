//! End-to-end runs of the `signet` binary. The passphrase prompt needs a
//! terminal, so encrypted keys are covered by the library's key-file tests;
//! here signing uses plain keys from /run/credentials/ when the test can
//! create that directory (as root), and is skipped otherwise.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use signet::testutil::*;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_signet"))
}

fn run(args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut c = bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn policy_check_inspect_and_stateless_verify() {
    let d = TempDir::new("cli");
    let policy_toml = two_of_three("countersign", 1, &["config"]);
    let pp = d.path().join("policy.toml");
    std::fs::write(&pp, &policy_toml).unwrap();
    let (code, out, _) = run(&["policy", "check", s(&pp)], "");
    assert_eq!(code, 0);
    assert!(out.contains("pin line: signet-pin-v1 1 "), "{out}");

    let policy = signet::Policy::parse(policy_toml.as_bytes()).unwrap();
    let payload = d.path().join("config.toml");
    std::fs::write(&payload, b"x = 1\n").unwrap();
    let env = sign_payload(
        &policy,
        "config",
        "config.dell",
        b"x = 1\n",
        4,
        None,
        &[("mac", 1), ("checker", 2)],
    );
    let ep = d.path().join("config.toml.signet");
    std::fs::write(&ep, &env).unwrap();

    let (code, out, _) = run(&["inspect", s(&ep)], "");
    assert_eq!(code, 0);
    assert!(
        out.contains("generation    4") && out.contains("checker, mac"),
        "{out}"
    );

    let base = [
        "verify",
        "--policy",
        s(&pp),
        "--payload",
        s(&payload),
        "--envelope",
        s(&ep),
        "--namespace",
        "countersign",
        "--type",
        "config",
    ];
    let (code, out, _) = run(&[&base[..], &["--subject", "config.dell"]].concat(), "");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("valid: generation 4"));
    let (code, _, err) = run(&[&base[..], &["--subject", "config.mac"]].concat(), "");
    assert_eq!(code, 1);
    assert!(err.contains("subject"), "{err}");
    let (code, _, _) = run(&["verify", "--policy"], "");
    assert_eq!(code, 2);
}

#[test]
fn plain_keys_are_refused_outside_run_credentials() {
    let d = TempDir::new("cli-plain");
    let (k, p) = (d.path().join("k"), d.path().join("k.pub"));
    let (code, _, _) = run(&["keygen", "--plain", "--out", s(&k), "--pub", s(&p)], "");
    assert_eq!(code, 0);
    assert!(
        std::fs::read_to_string(&p)
            .unwrap()
            .starts_with("signet-pub-v1 mldsa65-ed25519-sha512 ")
    );
    let (code, _, err) = run(&["pubkey", "--key", s(&k)], "");
    assert_eq!(code, 1);
    assert!(err.contains("/run/credentials/"), "{err}");
    // keygen never overwrites.
    let (code, _, _) = run(&["keygen", "--plain", "--out", s(&k), "--pub", s(&p)], "");
    assert_eq!(code, 1);
}

#[test]
fn sign_two_signers_with_typed_confirmation() {
    let creds = Path::new("/run/credentials/signet-cli-test");
    if std::fs::create_dir_all(creds).is_err() {
        eprintln!("skipped: can't create {}", creds.display());
        return;
    }
    let d = TempDir::new("cli-sign");
    let policy_toml = two_of_three("countersign", 1, &["config"]);
    let pp = d.path().join("policy.toml");
    std::fs::write(&pp, &policy_toml).unwrap();
    let payload = d.path().join("config.toml");
    std::fs::write(&payload, b"y = 2\n").unwrap();
    for (name, k) in [("mac", 1u32), ("checker", 2)] {
        std::fs::write(creds.join(name), signet::keyfile::plain(&test_key(k))).unwrap();
    }
    let hash = signet::wire::hex(&signet::verify::sha512(b"y = 2\n"));
    let sign = |signer: &str, extra: &[&str], stdin: &str| {
        let key = creds.join(signer);
        let mut a = vec![
            "sign",
            "--policy",
            s(&pp),
            "--payload",
            s(&payload),
            "--type",
            "config",
            "--subject",
            "config.dell",
            "--signer",
            signer,
            "--key",
        ];
        a.push(key.to_str().unwrap());
        a.extend_from_slice(extra);
        run(&a, stdin)
    };
    // Wrong confirmation: nothing written.
    let (code, _, err) = sign("mac", &["--generation", "1"], "deadbeef\n");
    assert_eq!(code, 1, "{err}");
    assert!(!d.path().join("config.toml.signet").exists());
    // Right confirmation.
    let (code, out, err) = sign("mac", &["--generation", "1"], &format!("{}\n", &hash[..8]));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("1 signature(s)"));
    // Second signer appends with --yes (key from /run/credentials/).
    let (code, out, err) = sign("checker", &["--yes"], "");
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("2 signature(s)"));
    // Same signer again is refused.
    let (code, _, _) = sign("checker", &["--yes"], "");
    assert_eq!(code, 1);
    // Wrong key for the signer id.
    let (code, _, err) = run(
        &[
            "sign",
            "--policy",
            s(&pp),
            "--payload",
            s(&payload),
            "--type",
            "config",
            "--subject",
            "config.dell",
            "--signer",
            "reviewer",
            "--key",
            creds.join("mac").to_str().unwrap(),
            "--yes",
        ],
        "",
    );
    assert_eq!(code, 1);
    assert!(err.contains("isn't reviewer's key"), "{err}");
    let _ = std::fs::remove_dir_all(creds);
    let (code, out, _) = run(
        &[
            "verify",
            "--policy",
            s(&pp),
            "--payload",
            s(&payload),
            "--envelope",
            s(&d.path().join("config.toml.signet")),
            "--namespace",
            "countersign",
            "--type",
            "config",
            "--subject",
            "config.dell",
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
}

#[test]
fn sign_policy_refuses_a_planted_envelope_of_another_type() {
    let creds = Path::new("/run/credentials/signet-cli-test-c1");
    if std::fs::create_dir_all(creds).is_err() {
        eprintln!("skipped: can't create {}", creds.display());
        return;
    }
    let d = TempDir::new("cli-c1");
    let cur = two_of_three("countersign", 1, &["config"]);
    let new = two_of_three("countersign", 2, &["config"]);
    let (cp, np) = (d.path().join("1.toml"), d.path().join("2.toml"));
    std::fs::write(&cp, &cur).unwrap();
    std::fs::write(&np, &new).unwrap();
    // A compromised host plants a `config` envelope over the new policy's bytes.
    let p1 = signet::Policy::parse(cur.as_bytes()).unwrap();
    let planted = sign_payload(
        &p1,
        "config",
        "policy",
        new.as_bytes(),
        9,
        None,
        &[("checker", 2)],
    );
    std::fs::write(d.path().join("2.toml.signet"), planted).unwrap();
    std::fs::write(creds.join("mac"), signet::keyfile::plain(&test_key(1))).unwrap();
    let (code, _, err) = run(
        &[
            "sign-policy",
            "--current",
            s(&cp),
            "--new",
            s(&np),
            "--signer",
            "mac",
            "--key",
            creds.join("mac").to_str().unwrap(),
            "--yes",
        ],
        "",
    );
    let _ = std::fs::remove_dir_all(creds);
    assert_eq!(code, 1);
    assert!(err.contains("isn't a policy update"), "{err}");
}
