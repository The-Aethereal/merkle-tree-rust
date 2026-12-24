//! What a log sends to a witness.
#![no_main]
use counterfoil::witness::Request;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(request) = Request::parse(text) {
        assert_eq!(request.to_string(), text);
    }
});
