//! Browser bindings. All decisions are made in `counterfoil-verify`, the same
//! code the command-line tool runs. This file only passes values across.

use counterfoil_verify::{CheckpointError, KeyKind, Policy, Receipt, ReceiptError, VerifierKey};
use wasm_bindgen::prelude::wasm_bindgen;

/// The result of checking a receipt, for the page to display.
#[wasm_bindgen(getter_with_clone)]
#[derive(Default)]
pub struct Outcome {
    /// Which check failed: `key`, `format`, `signature`, `witness` or `entry`.
    /// Empty if the receipt is valid.
    pub failed: String,
    /// The error, if there is one.
    pub message: String,
    /// The entry the receipt is about. Only a claim if `failed` is not empty.
    pub entry: Vec<u8>,
    /// The entry's position in the log. Decimal text, since it may exceed 2^53.
    pub index: String,
    /// The name of the log.
    pub origin: String,
    /// The number of entries covered by the checkpoint.
    pub size: String,
    /// The names of the trusted witnesses that cosigned.
    pub witnesses: Vec<String>,
    /// When each of them did, in seconds since 1970, in the same order.
    pub witness_times: Vec<f64>,
    /// The number of signatures by keys the verifier does not know.
    pub ignored_signatures: usize,
}

/// Checks a receipt. `witness_keys` holds one key per line, and may be empty.
#[wasm_bindgen]
pub fn check(receipt: &[u8], log_key: &str, witness_keys: &str) -> Outcome {
    let fail = |failed: &str, message: String| Outcome {
        failed: failed.to_owned(),
        message,
        ..Outcome::default()
    };
    let policy = match policy(log_key, witness_keys) {
        Ok(policy) => policy,
        Err(message) => return fail("key", message),
    };
    let receipt = match Receipt::parse(receipt) {
        Ok(receipt) => receipt,
        Err(error) => return fail("format", error.to_string()),
    };
    let claim = Outcome {
        entry: receipt.entry.data.clone(),
        index: receipt.index.to_string(),
        ..Outcome::default()
    };
    match receipt.verify(&policy) {
        Ok(verified) => Outcome {
            origin: verified.checkpoint.origin,
            size: verified.checkpoint.size.to_string(),
            witness_times: verified.cosignatures.iter().map(|c| c.time as f64).collect(),
            witnesses: verified.cosignatures.into_iter().map(|c| c.witness).collect(),
            ignored_signatures: verified.ignored_signatures,
            ..claim
        },
        Err(error) => {
            let failed = match error {
                ReceiptError::Format(_) => "format",
                ReceiptError::Checkpoint(CheckpointError::Format(_)) => "format",
                ReceiptError::Checkpoint(
                    CheckpointError::TooFewWitnesses { .. }
                    | CheckpointError::BadSignature { kind: KeyKind::Witness, .. },
                ) => "witness",
                ReceiptError::Checkpoint(_) => "signature",
                ReceiptError::Inclusion(_) => "entry",
            };
            Outcome { failed: failed.to_owned(), message: error.to_string(), ..claim }
        }
    }
}

fn policy(log_key: &str, witness_keys: &str) -> Result<Policy, String> {
    let parse = |key: &str| key.parse::<VerifierKey>().map_err(|error| error.to_string());
    let log = parse(log_key.trim()).map_err(|error| format!("log key: {error}"))?;
    let witnesses = witness_keys
        .split_whitespace()
        .map(parse)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("witness key: {error}"))?;
    Policy::new(log, witnesses).map_err(|error| error.to_string())
}
