//! A receipt is the most exposed input: it comes from someone who may be lying.
#![no_main]
use counterfoil_verify::{Policy, Receipt};
use libfuzzer_sys::fuzz_target;

const GENUINE: &[u8] = include_bytes!("../../web/example/receipt.tlog-proof");
const LOG_KEY: &str = include_str!("../../web/example/log.pub");
const WITNESS_KEY: &str = include_str!("../../web/example/witness.pub");

fuzz_target!(|bytes: &[u8]| {
    let Ok(receipt) = Receipt::parse(bytes) else { return };
    assert_eq!(receipt.to_string().as_bytes(), bytes, "a receipt has one form");
    let key = |text: &str| text.trim().parse().unwrap();
    let policy = Policy::new(key(LOG_KEY), vec![key(WITNESS_KEY)]).unwrap();
    // The fuzzer does not have the keys, so it can only find the genuine one.
    assert!(receipt.verify(&policy).is_err() || bytes == GENUINE, "forged a receipt");
});
