//! Signing keys, checkpoints and cosignatures.
//!
//! A secret key is one line in the format Go's `note` package uses:
//! `PRIVATE+KEY+<name>+<key ID>+<base64(type byte || seed)>`. It is stored
//! unencrypted, in a file only its owner can read.

use crate::store::Reader;
use crate::{Error, files};
use base64ct::{Base64, Encoding};
use counterfoil_verify::checkpoint::{cosignature_message, verify_checkpoint};
use counterfoil_verify::merkle::verify_consistency;
use counterfoil_verify::note::{Note, SignatureLine};
use counterfoil_verify::{
    Checkpoint, FormatError, KeyKind, Policy, VerifiedCheckpoint, VerifierKey,
};
use ed25519_dalek::{Signer, SigningKey};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// A log's or a witness's signing key.
pub struct SecretKey {
    key: SigningKey,
    public: VerifierKey,
}

impl fmt::Debug for SecretKey {
    /// Shows only the public half, so a key cannot end up in a log by accident.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({})", self.public)
    }
}

impl SecretKey {
    /// Makes a new random key.
    pub fn generate(name: &str, kind: KeyKind) -> Result<Self, Error> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(io::Error::from)?;
        Self::from_seed(name, kind, &seed)
    }

    fn from_seed(name: &str, kind: KeyKind, seed: &[u8; 32]) -> Result<Self, Error> {
        let key = SigningKey::from_bytes(seed);
        let public = VerifierKey::new(name, kind, key.verifying_key())?;
        Ok(Self { key, public })
    }

    /// The public half, which verifiers need.
    pub fn public(&self) -> &VerifierKey {
        &self.public
    }

    /// Writes the key to a new file that only its owner can read.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = files::named(path, options.open(path))?;
        file.write_all(self.encode().as_bytes())?;
        Ok(file.sync_all()?)
    }

    /// Reads a key, and refuses one that other users of this machine can read.
    pub fn load(path: &Path) -> Result<Self, Error> {
        #[cfg(unix)]
        {
            let metadata = files::named(path, fs::metadata(path))?;
            let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
            if mode & 0o077 != 0 {
                return Err(Error::Refused(format!(
                    "{} can be read by other users; run: chmod 600 {0}",
                    path.display()
                )));
            }
        }
        Self::decode(&files::named(path, fs::read_to_string(path))?)
    }

    fn encode(&self) -> String {
        let id = u32::from_be_bytes(self.public.id());
        let secret = [&[self.public.kind().type_byte()], self.key.as_bytes().as_slice()].concat();
        let secret = Base64::encode_string(&secret);
        format!("PRIVATE+KEY+{}+{id:08x}+{secret}\n", self.public.name())
    }

    fn decode(text: &str) -> Result<Self, Error> {
        let parse = || {
            let mut parts = text.strip_prefix("PRIVATE+KEY+")?.splitn(3, '+');
            let (name, _id, secret) = (parts.next()?, parts.next()?, parts.next()?);
            let secret = Base64::decode_vec(secret.trim_end()).ok()?;
            let (kind, seed) = secret.split_first()?;
            let kind = KeyKind::from_type_byte(*kind).ok()?;
            let key = Self::from_seed(name, kind, seed.try_into().ok()?).ok()?;
            // Also compares the ID, so a damaged key is not used.
            (key.encode().trim_end() == text.trim_end()).then_some(key)
        };
        parse().ok_or(Error::Format(FormatError("this is not a Counterfoil secret key")))
    }

    fn line(&self, signature: Vec<u8>) -> String {
        format!("{}\n", SignatureLine { name: self.public.name(), id: self.public.id(), signature })
    }

    fn expect(&self, kind: KeyKind) -> Result<(), Error> {
        match (self.public.kind() == kind, kind) {
            (true, _) => Ok(()),
            (_, KeyKind::Log) => Err(FormatError("this is a witness key, not a log key").into()),
            (_, KeyKind::Witness) => {
                Err(FormatError("this is a log key, not a witness key").into())
            }
        }
    }

    /// Signs a checkpoint and returns the complete note.
    fn sign_checkpoint(&self, checkpoint: &Checkpoint) -> String {
        let text = checkpoint.to_string();
        let signature = self.key.sign(text.as_bytes()).to_bytes().to_vec();
        format!("{text}\n{}", self.line(signature))
    }

    /// Cosigns a checkpoint and returns the signature line.
    pub(crate) fn cosign(&self, note: &str, time: u64) -> Result<String, Error> {
        self.expect(KeyKind::Witness)?;
        let message = cosignature_message(Note::parse(note)?.text, time);
        let signature = self.key.sign(message.as_bytes()).to_bytes();
        Ok(self.line([time.to_be_bytes().as_slice(), &signature].concat()))
    }
}

/// Signs the current state of the log in `dir` and stores it as `dir/checkpoint`.
///
/// Refuses if the log no longer extends the checkpoint signed before this one.
/// Two signed checkpoints that contradict each other are permanent evidence
/// against the log, so an honest operator must never produce them.
pub fn sign_checkpoint(dir: &Path, key: &SecretKey) -> Result<String, Error> {
    key.expect(KeyKind::Log)?;
    // Held while the last checkpoint is compared and replaced. The log is opened
    // after that, so it cannot be older than the checkpoint.
    let _lock = files::wait_for_lock(&dir.join("checkpoint.lock"))?;
    let mut log = Reader::open(dir)?;
    let size = log.size();
    let root = log.root(size)?;

    if let Some(note) = latest_checkpoint(dir)? {
        let policy = Policy::new(key.public.clone(), Vec::new())?;
        let last = verify_checkpoint(&note, &policy)?.checkpoint;
        if last.size == size && last.root == root {
            return Ok(note); // nothing new, so keep its cosignatures
        }
        let rewritten = |_| {
            Error::Refused(format!(
                "the log no longer extends its last checkpoint, of size {}; run an audit",
                last.size
            ))
        };
        let proof = log.prove_consistency(last.size, size).map_err(rewritten)?;
        verify_consistency(last.size, &last.root, size, &root, &proof)
            .map_err(|error| rewritten(error.into()))?;
    }

    let origin = key.public.name().to_owned();
    let note = key.sign_checkpoint(&Checkpoint { origin, size, root });
    files::replace(&dir.join("checkpoint"), note.as_bytes())?;
    Ok(note)
}

/// The last checkpoint signed for the log in `dir`, with its cosignatures.
pub fn latest_checkpoint(dir: &Path) -> Result<Option<String>, Error> {
    match fs::read_to_string(dir.join("checkpoint")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        text => Ok(Some(text?)),
    }
}

/// Adds a witness's cosignature to the log's latest checkpoint.
///
/// `policy` names the log and the one witness whose signature is being added.
pub fn attach_cosignature(
    dir: &Path,
    line: &str,
    policy: &Policy,
) -> Result<VerifiedCheckpoint, Error> {
    let _lock = files::wait_for_lock(&dir.join("checkpoint.lock"))?;
    let note = latest_checkpoint(dir)?
        .ok_or_else(|| Error::Refused("the log has no checkpoint yet".into()))?;
    let new = SignatureLine::parse(line.trim_end())?;
    if !policy.witnesses().iter().any(|key| new.is_from(key)) {
        return Err(Error::Refused("this is not a cosignature by the given witness key".into()));
    }
    // A witness may sign the same checkpoint again later. Keep the newer one.
    let Note { text, signatures } = Note::parse(&note)?;
    let kept = signatures.iter().filter(|old| (old.name, old.id) != (new.name, new.id));
    let lines: String = kept.chain([&new]).map(|line| format!("{line}\n")).collect();
    let note = format!("{text}\n{lines}");
    let verified = verify_checkpoint(&note, policy)?;
    files::replace(&dir.join("checkpoint"), note.as_bytes())?;
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip() {
        for kind in [KeyKind::Log, KeyKind::Witness] {
            let key = SecretKey::generate("example.com/log", kind).unwrap();
            let decoded = SecretKey::decode(&key.encode()).unwrap();
            assert_eq!(decoded.public, key.public);
            assert_eq!(format!("{key:?}"), format!("SecretKey({})", key.public));
        }
    }

    #[test]
    fn damaged_keys_are_refused() {
        let text = SecretKey::generate("example.com/log", KeyKind::Log).unwrap().encode();
        for at in 0..text.len() - 1 {
            let mut bad = text.clone();
            bad.remove(at);
            assert!(SecretKey::decode(&bad).is_err() || bad == text, "byte {at}");
        }
        assert!(SecretKey::decode("").is_err());
    }
}
