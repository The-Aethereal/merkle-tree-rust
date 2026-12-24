//! Receipts: proof that one entry is in a log, in one small text file.
//!
//! A receipt is a [C2SP `tlog-proof`](https://c2sp.org/tlog-proof) file whose
//! `extra` line carries the entry and its salt:
//!
//! ```text
//! c2sp.org/tlog-proof@v1
//! extra <base64("counterfoil-entry-v1\n" || salt || entry)>
//! index <position of the entry>
//! <base64 hash, one line for each step of the inclusion proof>
//!
//! <checkpoint>
//! ```

use crate::checkpoint::{Checkpoint, CheckpointError, Cosignature, Policy, verify_checkpoint};
use crate::merkle::{Hash, LeafHash, ProofError, verify_inclusion};
use crate::note::{FormatError, decode_base64, decode_hash, encode_hash, parse_decimal};
use base64ct::{Base64, Encoding};
use std::fmt;

/// The length of an entry's random salt.
pub const SALT_LEN: usize = 16;

/// The largest entry a log accepts, in bytes.
pub const MAX_ENTRY_LEN: usize = 1 << 20;

/// The largest receipt that will be parsed. Leaves room for an entry of the
/// maximum size in base64, a full-length proof and a checkpoint.
pub const MAX_RECEIPT_LEN: usize = 2 << 20;

const HEADER: &str = "c2sp.org/tlog-proof@v1";
const ENTRY_TAG: &[u8] = b"counterfoil-entry-v1\n";
const MAX_PROOF_LEN: usize = 64;

/// A log entry and the random salt that hides it.
///
/// Receipts for other entries contain this entry's leaf hash. Without the salt,
/// anyone could confirm a guess such as "user 17 logged in" by hashing it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Random bytes, chosen when the entry was appended.
    pub salt: [u8; SALT_LEN],
    /// The entry itself.
    pub data: Vec<u8>,
}

impl Entry {
    /// The RFC 9162 leaf hash, with `salt || data` as the leaf's data.
    ///
    /// The salt has a fixed length, so no two entries share the same leaf data.
    pub fn leaf_hash(&self) -> LeafHash {
        LeafHash::of_parts(&[&self.salt, &self.data])
    }
}

/// A parsed receipt. Nothing in it is trustworthy until [`Receipt::verify`] succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The entry this receipt is about.
    pub entry: Entry,
    /// The entry's position in the log, counted from zero.
    pub index: u64,
    /// The inclusion proof, from the leaf's sibling up to the root's child.
    pub proof: Vec<Hash>,
    /// The signed checkpoint, exactly as the log and witnesses signed it.
    pub checkpoint: String,
}

/// Why a receipt was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    /// It is not a well-formed receipt.
    Format(FormatError),
    /// Its checkpoint cannot be trusted.
    Checkpoint(CheckpointError),
    /// The checkpoint is good, but the entry is not in the log it describes.
    Inclusion(ProofError),
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(error) => write!(f, "not a valid receipt: {error}"),
            Self::Checkpoint(error) => write!(f, "checkpoint not accepted: {error}"),
            Self::Inclusion(error) => write!(f, "entry is not in the signed log: {error}"),
        }
    }
}

impl std::error::Error for ReceiptError {}

impl From<FormatError> for ReceiptError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

/// What a valid receipt proves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReceipt {
    /// The entry, exactly as it was logged.
    pub entry: Entry,
    /// Its position in the log.
    pub index: u64,
    /// The signed state of the log that includes it.
    pub checkpoint: Checkpoint,
    /// The trusted witnesses that cosigned that state.
    pub cosignatures: Vec<Cosignature>,
    /// Signatures by keys the verifier does not know. They mean nothing.
    pub ignored_signatures: usize,
}

impl Receipt {
    /// Parses a receipt. There is exactly one way to write any given receipt.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() > MAX_RECEIPT_LEN {
            return Err(FormatError("the receipt is too large"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| FormatError("not UTF-8 text"))?;
        let (head, checkpoint) =
            text.split_once("\n\n").ok_or(FormatError("the receipt has no checkpoint"))?;
        let mut lines = head.split('\n');
        if lines.next() != Some(HEADER) {
            return Err(FormatError("the first line is not 'c2sp.org/tlog-proof@v1'"));
        }

        let extra = lines
            .next()
            .and_then(|line| line.strip_prefix("extra "))
            .ok_or(FormatError("the receipt has no entry"))?;
        let extra = decode_base64(extra)?;
        let (salt, data) = extra
            .strip_prefix(ENTRY_TAG)
            .and_then(|rest| rest.split_first_chunk())
            .ok_or(FormatError("the entry is not in Counterfoil's format"))?;
        if data.len() > MAX_ENTRY_LEN {
            return Err(FormatError("the entry is too large"));
        }

        let index = lines
            .next()
            .and_then(|line| line.strip_prefix("index "))
            .ok_or(FormatError("the receipt has no index"))?;
        let proof =
            lines.take(MAX_PROOF_LEN + 1).map(decode_hash).collect::<Result<Vec<_>, _>>()?;
        if proof.len() > MAX_PROOF_LEN {
            return Err(FormatError("the proof is too long"));
        }
        Ok(Self {
            entry: Entry { salt: *salt, data: data.to_vec() },
            index: parse_decimal(index)?,
            proof,
            checkpoint: checkpoint.to_owned(),
        })
    }

    /// Checks the receipt against the keys in `policy`.
    pub fn verify(self, policy: &Policy) -> Result<VerifiedReceipt, ReceiptError> {
        let verified =
            verify_checkpoint(&self.checkpoint, policy).map_err(ReceiptError::Checkpoint)?;
        let Checkpoint { size, root, .. } = &verified.checkpoint;
        verify_inclusion(self.entry.leaf_hash(), self.index, *size, &self.proof, root)
            .map_err(ReceiptError::Inclusion)?;
        Ok(VerifiedReceipt {
            entry: self.entry,
            index: self.index,
            checkpoint: verified.checkpoint,
            cosignatures: verified.cosignatures,
            ignored_signatures: verified.ignored_signatures,
        })
    }
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra = [ENTRY_TAG, &self.entry.salt, &self.entry.data].concat();
        writeln!(f, "{HEADER}\nextra {}\nindex {}", Base64::encode_string(&extra), self.index)?;
        for hash in &self.proof {
            writeln!(f, "{}", encode_hash(hash))?;
        }
        write!(f, "\n{}", self.checkpoint)
    }
}
