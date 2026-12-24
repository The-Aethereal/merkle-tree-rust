//! The part of Counterfoil you have to trust.
//!
//! Everything here is a pure function of its inputs. There is no storage, no
//! signing, no clock and no I/O, so the same code runs in the command-line tool
//! and, compiled to WebAssembly, in a browser.
//!
//! Read it in this order:
//!
//! 1. [`merkle`]: RFC 9162 hashing, inclusion and consistency checks.
//! 2. [`note`]: C2SP signed notes and public keys.
//! 3. [`checkpoint`]: a signed statement of a log's size and root hash.
//! 4. [`receipt`]: one entry, its inclusion proof and a checkpoint, in one file.

pub mod checkpoint;
pub mod merkle;
pub mod note;
pub mod receipt;

pub use checkpoint::{Checkpoint, CheckpointError, Policy, VerifiedCheckpoint};
pub use merkle::{Hash, LeafHash, ProofError};
pub use note::{FormatError, KeyKind, VerifierKey};
pub use receipt::{Entry, Receipt, ReceiptError, VerifiedReceipt};
