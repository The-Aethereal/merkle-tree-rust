use counterfoil_verify::{CheckpointError, FormatError, ProofError};
use std::{fmt, io};

/// Anything that can go wrong on the operator's or the witness's side.
#[derive(Debug)]
pub enum Error {
    /// The operating system reported an error.
    Io(io::Error),
    /// The directory is not a log.
    NotALog,
    /// Another process is writing to this directory.
    Locked,
    /// The stored log contradicts itself. The text says where.
    Corrupt(String),
    /// There is no such entry, or no such earlier size.
    OutOfRange {
        /// What was asked for.
        requested: u64,
        /// The size of the log.
        size: u64,
    },
    /// The entry is longer than a receipt may carry.
    EntryTooLarge {
        /// The length of the entry in bytes.
        len: usize,
    },
    /// An earlier write failed, so what is on disk is unknown. Open the log again.
    WriteFailedEarlier,
    /// A key, checkpoint or request is malformed.
    Format(FormatError),
    /// A checkpoint was not accepted.
    Checkpoint(CheckpointError),
    /// A proof was not accepted.
    Proof(ProofError),
    /// The request is well formed but is refused. The text says why.
    Refused(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::NotALog => write!(f, "this directory is not a Counterfoil log"),
            Self::Locked => write!(f, "another process is writing to this directory"),
            Self::Corrupt(what) => write!(f, "the stored log is damaged: {what}"),
            Self::OutOfRange { requested, size } => {
                write!(f, "{requested} is out of range for a log of size {size}")
            }
            Self::EntryTooLarge { len } => write!(f, "an entry of {len} bytes is too large"),
            Self::WriteFailedEarlier => write!(f, "an earlier write failed; reopen the log"),
            Self::Format(error) => error.fmt(f),
            Self::Checkpoint(error) => error.fmt(f),
            Self::Proof(error) => error.fmt(f),
            Self::Refused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

macro_rules! from {
    ($($source:ty => $variant:ident),*) => {$(
        impl From<$source> for Error {
            fn from(error: $source) -> Self {
                Self::$variant(error)
            }
        }
    )*};
}
from!(io::Error => Io, FormatError => Format, CheckpointError => Checkpoint, ProofError => Proof);
