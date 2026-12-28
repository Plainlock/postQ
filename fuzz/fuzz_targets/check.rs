//! Full stateless verification of arbitrary envelope bytes against a fixed
//! TEST policy must never panic, and must accept nothing except the one
//! valid seed envelope itself: with one encoding per meaning and signatures
//! over the statement, any other accepted input would be a forgery.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const SEED: &[u8] = include_bytes!("../corpus/check/two-signers");

fn policy() -> &'static signet::Policy {
    static P: OnceLock<signet::Policy> = OnceLock::new();
    P.get_or_init(|| {
        let t = signet::testutil::two_of_three("fuzz", 1, &["config"]);
        signet::Policy::parse(t.as_bytes()).expect("fixture policy")
    })
}

fuzz_target!(|data: &[u8]| {
    let expect = signet::Expect::new("fuzz", "config", "x").expect("names");
    if signet::check(policy(), &expect, b"payload", data, Some(0)).is_ok() {
        assert_eq!(data, SEED, "accepted an envelope that isn't the signed seed");
    }
});
