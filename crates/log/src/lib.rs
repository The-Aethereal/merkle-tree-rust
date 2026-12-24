//! A tamper-evident log: append entries, sign checkpoints, export receipts.
//!
//! This crate is the operator's side. Checking what it produces needs only the
//! much smaller [`counterfoil_verify`] crate.
//!
//! - [`tree`]: the Merkle tree, and proofs built from stored nodes.
//! - [`store`]: the log on disk and what survives a crash.
//! - [`keys`]: signing keys, checkpoints and cosignatures.
//! - [`witness`]: the independent party that refuses to sign a rewritten history.
//! - [`audit`]: re-reads a whole log and compares it with an older checkpoint.

pub mod audit;
mod error;
pub mod files;
pub mod keys;
pub mod store;
pub mod tree;
pub mod witness;

pub use error::Error;

use counterfoil_verify::Receipt;
use counterfoil_verify::checkpoint::read_checkpoint;
use counterfoil_verify::merkle::verify_inclusion;

/// Exports entry `index` with a proof that leads to `checkpoint`, a signed note.
///
/// The proof is checked first, so a damaged log or a foreign checkpoint gives an
/// error here instead of a receipt that nobody will accept. The checkpoint's
/// signatures are not checked: whom to trust is for the verifier to decide.
pub fn export_receipt(
    log: &mut store::Reader,
    index: u64,
    checkpoint: String,
) -> Result<Receipt, Error> {
    let signed = read_checkpoint(&checkpoint)?;
    let entry = log.entry(index)?;
    let proof = log.prove_inclusion(index, signed.size)?;
    verify_inclusion(entry.leaf_hash(), index, signed.size, &proof, &signed.root)?;
    Ok(Receipt { entry, index, proof, checkpoint })
}
