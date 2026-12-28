//! Full stateless verification of arbitrary envelope bytes against a fixed
//! TEST policy must never panic, and may accept only envelopes whose
//! statement is exactly the one the TEST signers signed for the seed
//! (generation 1, expiry 9, payload "payload", subject "x"). Accepting any
//! other statement would be a forgery.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn policy() -> &'static signet::Policy {
    static P: OnceLock<signet::Policy> = OnceLock::new();
    P.get_or_init(|| {
        let t = signet::testutil::two_of_three("fuzz", 1, &["config"]);
        signet::Policy::parse(t.as_bytes()).expect("fixture policy")
    })
}

fuzz_target!(|data: &[u8]| {
    let expect = signet::Expect::new("fuzz", "config", "x").expect("names");
    if let Ok(c) = signet::check(policy(), &expect, b"payload", data, Some(0)) {
        let st = c.statement;
        assert_eq!((st.generation, st.expiry), (1, Some(9)), "accepted a statement nobody signed");
        assert_eq!(st.payload_sha512, signet::verify::sha512(b"payload"));
    }
});
