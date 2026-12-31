//! Envelope and statement decoding must never panic, and a decoded envelope
//! must re-encode to the same bytes (one encoding per meaning).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(e) = signet::Envelope::decode(data) {
        assert_eq!(e.encode().ok().as_deref(), Some(data));
    }
    if let Ok(s) = signet::Statement::decode(data) {
        assert_eq!(s.encode(), data);
    }
});
