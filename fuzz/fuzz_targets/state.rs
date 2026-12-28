//! State parsing must never panic, and an accepted state renders back to
//! the same text up to line order.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(r) = signet::state::Records::parse(text)
    {
        let again = signet::state::Records::parse(&r.render()).expect("rendered state parses");
        assert_eq!(again, r);
    }
});
