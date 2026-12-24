//! The witness: an independent party that remembers the last checkpoint it saw.
//!
//! A log that rewrites its history has to sign a checkpoint that does not extend
//! an earlier one. A witness never cosigns such a checkpoint, so a receipt that
//! carries its cosignature is on the one history the witness has seen.
//!
//! Requests and replies use the bodies of the
//! [C2SP witness protocol](https://c2sp.org/tlog-witness), without its HTTP
//! layer. Any way of moving a few lines of text between machines will do.

use crate::keys::SecretKey;
use crate::store::Reader;
use crate::{Error, files, keys};
use counterfoil_verify::checkpoint::verify_checkpoint;
use counterfoil_verify::merkle::{Hash, verify_consistency};
use counterfoil_verify::note::{decode_hash, encode_hash, parse_decimal};
use counterfoil_verify::{FormatError, Policy, VerifierKey};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::{fmt, fs, io};

/// The protocol's limit on proof lines.
const MAX_PROOF_LEN: usize = 63;

/// A request to cosign a checkpoint: `old <size>`, a consistency proof with one
/// hash per line, a blank line, and the checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The size of the last checkpoint the witness cosigned, or 0.
    pub old_size: u64,
    /// Proves that the new checkpoint extends that one.
    pub proof: Vec<Hash>,
    /// The new checkpoint, signed by the log.
    pub checkpoint: String,
}

impl Request {
    /// Asks for a cosignature on the latest checkpoint of the log in `dir`.
    pub fn new(dir: &Path, old_size: u64, log_key: &VerifierKey) -> Result<Self, Error> {
        let checkpoint = keys::latest_checkpoint(dir)?
            .ok_or_else(|| Error::Refused("the log has no checkpoint yet".into()))?;
        let policy = Policy::new(log_key.clone(), Vec::new())?;
        let new_size = verify_checkpoint(&checkpoint, &policy)?.checkpoint.size;
        let proof = Reader::open(dir)?.prove_consistency(old_size, new_size)?;
        Ok(Self { old_size, proof, checkpoint })
    }

    /// Parses a request.
    pub fn parse(text: &str) -> Result<Self, FormatError> {
        let (head, checkpoint) =
            text.split_once("\n\n").ok_or(FormatError("the request has no checkpoint"))?;
        let mut lines = head.split('\n');
        let old_size = lines
            .next()
            .and_then(|line| line.strip_prefix("old "))
            .ok_or(FormatError("the request does not start with 'old'"))?;
        let proof =
            lines.take(MAX_PROOF_LEN + 1).map(decode_hash).collect::<Result<Vec<_>, _>>()?;
        if proof.len() > MAX_PROOF_LEN {
            return Err(FormatError("the proof is too long"));
        }
        let old_size = parse_decimal(old_size)?;
        Ok(Self { old_size, proof, checkpoint: checkpoint.to_owned() })
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "old {}", self.old_size)?;
        for hash in &self.proof {
            writeln!(f, "{}", encode_hash(hash))?;
        }
        write!(f, "\n{}", self.checkpoint)
    }
}

/// Decides on a request, and returns a cosignature line if the new checkpoint
/// extends the last one cosigned.
///
/// `dir` is where this witness remembers checkpoints, one file for each log. If
/// it has none for this log, the request is refused unless `first_use` is set.
/// Losing the memory must not quietly turn into trusting whatever comes next.
pub fn cosign(
    dir: &Path,
    request: &Request,
    log_key: &VerifierKey,
    witness_key: &SecretKey,
    first_use: bool,
    now: u64,
) -> Result<String, Error> {
    let log_only = Policy::new(log_key.clone(), Vec::new())?;
    let new = verify_checkpoint(&request.checkpoint, &log_only)?.checkpoint;

    // Held until the new checkpoint is stored. Otherwise two requests could
    // both be compared with the same old one, and the smaller could win.
    files::create_dir(dir)?;
    let _lock = files::lock(&dir.join("lock"))?;
    let name: String = Sha256::digest(&new.origin).iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(name);
    let seen = match fs::read_to_string(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        note => Some(verify_checkpoint(&note?, &log_only)?.checkpoint),
    };

    let (seen_size, seen_root) = match (&seen, first_use) {
        (Some(seen), _) => (seen.size, seen.root),
        (None, true) => (0, counterfoil_verify::merkle::empty_root()),
        (None, false) => {
            return Err(Error::Refused(format!(
                "this witness has never seen {:?}; to start trusting its current state, \
                 repeat with --first-use",
                new.origin
            )));
        }
    };
    if request.old_size != seen_size {
        return Err(Error::Refused(format!(
            "this witness last cosigned size {seen_size}; send a proof with --old-size {seen_size}"
        )));
    }
    verify_consistency(seen_size, &seen_root, new.size, &new.root, &request.proof).map_err(
        |error| {
            Error::Refused(format!(
                "NOT COSIGNED: size {} does not extend size {seen_size}, which this witness \
                 cosigned before: {error}",
                new.size
            ))
        },
    )?;

    // Remember first, sign second. After a crash in between, the witness has
    // committed to a history it did not announce, which is harmless. The other
    // way round it could forget one it did announce.
    let cosignature = witness_key.cosign(&request.checkpoint, now)?;
    files::replace(&path, request.checkpoint.as_bytes())?;
    Ok(cosignature)
}
