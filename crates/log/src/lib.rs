//! A tamper-evident log: append entries, sign checkpoints, export receipts.
//!
//! This crate is the operator's side. Checking what it produces needs only the
//! much smaller [`counterfoil_verify`] crate.
//!
//! - [`tree`]: the Merkle tree, and proofs built from stored nodes.
//! - [`store`]: the log on disk and what survives a crash.

mod error;
pub mod files;
pub mod store;
pub mod tree;

pub use error::Error;
