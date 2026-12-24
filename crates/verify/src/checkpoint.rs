//! [C2SP checkpoints](https://c2sp.org/tlog-checkpoint): a signed statement
//! that a log had a given size and root hash.

use crate::merkle::Hash;
use crate::note::{
    FormatError, KeyKind, Note, SignatureLine, VerifierKey, decode_hash, encode_hash, parse_decimal,
};
use std::fmt;

/// The state of a log at one moment. Its [`Display`](fmt::Display) form is the
/// exact text that gets signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The log's name, which is also the name of its signing key.
    pub origin: String,
    /// The number of entries.
    pub size: u64,
    /// The root hash of the tree over those entries.
    pub root: Hash,
}

impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}\n{}\n{}", self.origin, self.size, encode_hash(&self.root))
    }
}

impl Checkpoint {
    /// Parses the text of a checkpoint note.
    ///
    /// The specification allows extra lines but advises against them. They are
    /// rejected here, so nothing can be signed that a verifier does not show.
    fn parse(text: &str) -> Result<Self, FormatError> {
        let lines: Vec<&str> = text.split('\n').collect();
        let [origin, size, root, ""] = lines[..] else {
            return Err(FormatError("a checkpoint is an origin, a size and a root hash"));
        };
        if origin.is_empty() {
            return Err(FormatError("the checkpoint has no origin"));
        }
        Ok(Self { origin: origin.to_owned(), size: parse_decimal(size)?, root: decode_hash(root)? })
    }
}

/// Whom to believe: one log, and any number of witnesses.
///
/// A policy always comes from the person verifying. Nothing in a checkpoint or
/// a receipt can add to it.
#[derive(Clone, Debug)]
pub struct Policy {
    log: VerifierKey,
    witnesses: Vec<VerifierKey>,
    required: usize,
}

impl Policy {
    /// Trusts `log`, and requires a cosignature from every one of `witnesses`.
    pub fn new(log: VerifierKey, witnesses: Vec<VerifierKey>) -> Result<Self, FormatError> {
        if log.kind() != KeyKind::Log {
            return Err(FormatError("the log key is a witness key"));
        }
        for (i, witness) in witnesses.iter().enumerate() {
            if witness.kind() != KeyKind::Witness {
                return Err(FormatError("a witness key is a log key"));
            }
            // Cosignatures do not cover the witness's name, so one key under two
            // names would count twice. The log cannot be its own witness either.
            if witnesses[..i].iter().any(|other| other.same_key(witness)) {
                return Err(FormatError("the same witness key is listed twice"));
            }
            if witness.same_key(&log) {
                return Err(FormatError("the log's own key is listed as a witness"));
            }
        }
        Ok(Self { log, required: witnesses.len(), witnesses })
    }

    /// The trusted witnesses.
    pub fn witnesses(&self) -> &[VerifierKey] {
        &self.witnesses
    }

    /// Accepts cosignatures from any `required` of the witnesses instead of all.
    pub fn require(mut self, required: usize) -> Result<Self, FormatError> {
        if required > self.witnesses.len() {
            return Err(FormatError("more cosignatures are required than there are witnesses"));
        }
        self.required = required;
        Ok(self)
    }
}

/// Why a checkpoint was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointError {
    /// It is not a well-formed checkpoint.
    Format(FormatError),
    /// It is from a different log than the trusted one.
    WrongLog {
        /// The origin in the checkpoint.
        found: String,
        /// The name of the trusted key.
        expected: String,
    },
    /// The trusted log key did not sign it.
    NotSignedByLog,
    /// It carries a signature in a trusted key's name that is not valid.
    BadSignature {
        /// The name of that key.
        name: String,
        /// Whether it is the log's key or a witness's.
        kind: KeyKind,
    },
    /// Too few trusted witnesses cosigned it.
    TooFewWitnesses {
        /// How many valid cosignatures there are.
        found: usize,
        /// How many the policy asks for.
        required: usize,
    },
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(error) => error.fmt(f),
            Self::WrongLog { found, expected } => {
                write!(f, "the checkpoint is from log {found:?}, not {expected:?}")
            }
            Self::NotSignedByLog => write!(f, "the trusted log key did not sign this checkpoint"),
            Self::BadSignature { name, .. } => write!(f, "the signature by {name:?} is not valid"),
            Self::TooFewWitnesses { found, required } => {
                write!(f, "{required} trusted cosignature(s) required, found {found}")
            }
        }
    }
}

impl std::error::Error for CheckpointError {}

impl From<FormatError> for CheckpointError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

/// A cosignature that checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosignature {
    /// The witness's key name.
    pub witness: String,
    /// When the witness says it signed, in seconds since 1970.
    pub time: u64,
}

/// A checkpoint whose signatures satisfy a [`Policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    /// What was signed.
    pub checkpoint: Checkpoint,
    /// Valid cosignatures by witnesses in the policy.
    pub cosignatures: Vec<Cosignature>,
    /// Signatures by keys that are not in the policy. They mean nothing.
    pub ignored_signatures: usize,
}

/// Reads what a signed checkpoint says **without checking its signatures**.
pub fn read_checkpoint(note: &str) -> Result<Checkpoint, FormatError> {
    Checkpoint::parse(Note::parse(note)?.text)
}

/// Checks a checkpoint's signatures against `policy`.
pub fn verify_checkpoint(
    note: &str,
    policy: &Policy,
) -> Result<VerifiedCheckpoint, CheckpointError> {
    let note = Note::parse(note)?;
    let checkpoint = Checkpoint::parse(note.text)?;
    if checkpoint.origin != policy.log.name() {
        return Err(CheckpointError::WrongLog {
            found: checkpoint.origin,
            expected: policy.log.name().to_owned(),
        });
    }

    let (mut signed_by_log, mut cosignatures, mut ignored_signatures) = (false, Vec::new(), 0);
    for line in &note.signatures {
        // A bad signature in a trusted key's name rejects the whole note, as
        // the specification recommends. Only unknown keys are skipped.
        let bad = |kind| CheckpointError::BadSignature { name: line.name.to_owned(), kind };
        if line.is_from(&policy.log) {
            if !policy.log.verify(note.text.as_bytes(), &line.signature) {
                return Err(bad(KeyKind::Log));
            }
            signed_by_log = true;
        } else if let Some(witness) = policy.witnesses.iter().find(|key| line.is_from(key)) {
            let time = verify_cosignature(note.text, line, witness)
                .ok_or_else(|| bad(KeyKind::Witness))?;
            cosignatures.push(Cosignature { witness: line.name.to_owned(), time });
        } else {
            ignored_signatures += 1;
        }
    }

    if !signed_by_log {
        return Err(CheckpointError::NotSignedByLog);
    }
    if cosignatures.len() < policy.required {
        return Err(CheckpointError::TooFewWitnesses {
            found: cosignatures.len(),
            required: policy.required,
        });
    }
    Ok(VerifiedCheckpoint { checkpoint, cosignatures, ignored_signatures })
}

/// The message a witness signs, from the
/// [cosignature specification](https://c2sp.org/tlog-cosignature).
pub fn cosignature_message(checkpoint_text: &str, time: u64) -> String {
    format!("cosignature/v1\ntime {time}\n{checkpoint_text}")
}

/// Returns the time in the cosignature if it is valid.
fn verify_cosignature(text: &str, line: &SignatureLine, witness: &VerifierKey) -> Option<u64> {
    let (time, signature) = line.signature.split_first_chunk::<8>()?;
    let time = u64::from_be_bytes(*time);
    witness.verify(cosignature_message(text, time).as_bytes(), signature).then_some(time)
}
