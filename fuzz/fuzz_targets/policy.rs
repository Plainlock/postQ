//! Policy parsing must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = signet::Policy::parse(data);
    let _ = signet::parse_pin(data);
});
