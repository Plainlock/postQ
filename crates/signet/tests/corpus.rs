//! Writes seed inputs for the fuzz targets. Run with
//! `cargo test -p signet --all-features --test corpus -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use signet::testutil::*;
use std::path::Path;

#[test]
#[ignore]
fn write_seed_corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let w = |target: &str, name: &str, bytes: &[u8]| {
        let d = root.join(target);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(name), bytes).unwrap();
    };
    let toml = two_of_three("fuzz", 1, &["config"]);
    let p = signet::Policy::parse(toml.as_bytes()).unwrap();
    let env = sign_payload(
        &p,
        "config",
        "x",
        b"payload",
        1,
        Some(9),
        &[("mac", 1), ("checker", 2)],
    );
    w("envelope", "two-signers", &env);
    w("check", "two-signers", &env);
    w(
        "envelope",
        "statement",
        &signet::Envelope::decode(&env).unwrap().statement_bytes,
    );
    w("policy", "two-of-three", toml.as_bytes());
    w("policy", "pin", signet::render_pin(1, &p.id).as_bytes());
    let state = format!(
        "signet-state-v1\npolicy fuzz 1 {}\ngen fuzz config x 3 {}\nlegacy-closed fuzz config x\n",
        "ab".repeat(32),
        "cd".repeat(64)
    );
    w("state", "full", state.as_bytes());
}
