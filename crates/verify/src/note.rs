//! [C2SP signed notes](https://c2sp.org/signed-note) and their public keys.
//!
//! A signed note is some text, a blank line, and one or more signature lines:
//!
//! ```text
//! <text, ending in a newline>
//!
//! — <key name> <base64(4-byte key ID || signature)>
//! ```

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// The specification requires room for at least 16 signatures.
const MAX_SIGNATURES: usize = 64;

/// Text that does not follow the format it should.
///
/// The message says which rule was broken. It never contains the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatError(pub &'static str);

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for FormatError {}

/// What a key is allowed to sign.
///
/// The kind is part of the key ID, so a log's signature can never be read as a
/// witness's cosignature, even if someone used the same secret for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// Signs the checkpoints of its own log (signature type `0x01`).
    Log,
    /// Cosigns other logs' checkpoints, with a timestamp (signature type `0x04`).
    Witness,
}

impl KeyKind {
    /// The signature type byte assigned by the signed-note specification.
    pub fn type_byte(self) -> u8 {
        match self {
            Self::Log => 0x01,
            Self::Witness => 0x04,
        }
    }

    /// The kind that a signature type byte stands for.
    pub fn from_type_byte(byte: u8) -> Result<Self, FormatError> {
        match byte {
            0x01 => Ok(Self::Log),
            0x04 => Ok(Self::Witness),
            _ => Err(FormatError("the key has an unsupported signature type")),
        }
    }
}

/// A public key someone has decided to trust, written as
/// `<name>+<key ID in hex>+<base64(type byte || Ed25519 key)>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierKey {
    name: String,
    kind: KeyKind,
    id: [u8; 4],
    key: VerifyingKey,
}

impl VerifierKey {
    /// Builds a key from its parts and computes its ID.
    pub fn new(name: &str, kind: KeyKind, key: VerifyingKey) -> Result<Self, FormatError> {
        check_name(name)?;
        let digest = Sha256::new()
            .chain_update(name)
            .chain_update([b'\n', kind.type_byte()])
            .chain_update(key.as_bytes())
            .finalize();
        let id = [digest[0], digest[1], digest[2], digest[3]];
        Ok(Self { name: name.to_owned(), kind, id, key })
    }

    /// The key's name. For a log this is also the log's origin.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What the key may sign.
    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The four-byte ID that signature lines use to refer to this key.
    pub fn id(&self) -> [u8; 4] {
        self.id
    }

    /// Whether both are the same Ed25519 key, whatever their names and kinds.
    pub(crate) fn same_key(&self, other: &Self) -> bool {
        self.key == other.key
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        // `verify_strict` also rejects weak keys and malleable signatures.
        Signature::from_slice(signature)
            .is_ok_and(|signature| self.key.verify_strict(message, &signature).is_ok())
    }
}

impl fmt::Display for VerifierKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = u32::from_be_bytes(self.id);
        let material = [&[self.kind.type_byte()], self.key.as_bytes().as_slice()].concat();
        write!(f, "{}+{id:08x}+{}", self.name, Base64::encode_string(&material))
    }
}

impl FromStr for VerifierKey {
    type Err = FormatError;

    fn from_str(text: &str) -> Result<Self, FormatError> {
        // Base64 may contain '+', so only the first two separate the parts.
        let mut parts = text.splitn(3, '+');
        let (Some(name), Some(_), Some(material)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(FormatError("a public key looks like name+id+base64"));
        };
        let material = decode_base64(material)?;
        let (type_byte, key) =
            material.split_first().ok_or(FormatError("the public key is empty"))?;
        let kind = KeyKind::from_type_byte(*type_byte)?;
        let key = <&[u8; 32]>::try_from(key)
            .ok()
            .and_then(|bytes| VerifyingKey::from_bytes(bytes).ok())
            .ok_or(FormatError("the public key is not a valid Ed25519 key"))?;
        let parsed = Self::new(name, kind, key)?;
        // This also checks the ID, which is how a mistyped key gets noticed.
        if parsed.to_string() != text {
            return Err(FormatError("the public key does not match its ID"));
        }
        Ok(parsed)
    }
}

/// One signature line of a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureLine<'a> {
    /// The name of the key that supposedly made the signature.
    pub name: &'a str,
    /// The ID of that key.
    pub id: [u8; 4],
    /// The signature itself, whose format depends on the key.
    pub signature: Vec<u8>,
}

impl<'a> SignatureLine<'a> {
    /// Parses one line, without its newline.
    pub fn parse(line: &'a str) -> Result<Self, FormatError> {
        let (name, encoded) = line
            .strip_prefix("— ")
            .and_then(|rest| rest.split_once(' '))
            .ok_or(FormatError("a signature line looks like '— name base64'"))?;
        check_name(name)?;
        let bytes = decode_base64(encoded)?;
        let (id, signature) =
            bytes.split_first_chunk().ok_or(FormatError("a signature is too short"))?;
        Ok(Self { name, id: *id, signature: signature.to_vec() })
    }

    /// Whether this line claims to be made by `key`.
    pub fn is_from(&self, key: &VerifierKey) -> bool {
        self.name == key.name && self.id == key.id
    }
}

impl fmt::Display for SignatureLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = [self.id.as_slice(), &self.signature].concat();
        write!(f, "— {} {}", self.name, Base64::encode_string(&bytes))
    }
}

/// A note split into its text and signatures. Nothing has been verified yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note<'a> {
    /// The signed text, including its final newline.
    pub text: &'a str,
    /// The signature lines, in order.
    pub signatures: Vec<SignatureLine<'a>>,
}

impl<'a> Note<'a> {
    /// Parses a note.
    pub fn parse(note: &'a str) -> Result<Self, FormatError> {
        if note.bytes().any(|byte| byte < 0x20 && byte != b'\n') {
            return Err(FormatError("a note cannot contain control characters"));
        }
        let split = note.rfind("\n\n").ok_or(FormatError("the note has no signatures"))?;
        let (text, signatures) = (&note[..=split], &note[split + 2..]);
        let signatures = signatures
            .strip_suffix('\n')
            .ok_or(FormatError("the note does not end in a newline"))?
            .split('\n')
            .take(MAX_SIGNATURES + 1)
            .map(SignatureLine::parse)
            .collect::<Result<Vec<_>, _>>()?;
        if signatures.len() > MAX_SIGNATURES {
            return Err(FormatError("the note has too many signatures"));
        }
        for (i, line) in signatures.iter().enumerate() {
            if signatures[..i].iter().any(|other| (other.name, other.id) == (line.name, line.id)) {
                return Err(FormatError("the note has two signatures from the same key"));
            }
        }
        Ok(Self { text, signatures })
    }
}

fn check_name(name: &str) -> Result<(), FormatError> {
    let forbidden = |c: char| c.is_whitespace() || c.is_control() || c == '+';
    if name.is_empty() || name.len() > 255 || name.contains(forbidden) {
        return Err(FormatError("a key name must be 1 to 255 bytes with no spaces or '+'"));
    }
    Ok(())
}

/// Decodes padded base64 and rejects non-canonical encodings.
pub(crate) fn decode_base64(text: &str) -> Result<Vec<u8>, FormatError> {
    Base64::decode_vec(text).map_err(|_| FormatError("invalid base64"))
}

/// Decodes the base64 form of one hash.
pub fn decode_hash(text: &str) -> Result<[u8; 32], FormatError> {
    decode_base64(text)?.try_into().map_err(|_| FormatError("a hash must be 32 bytes"))
}

/// Encodes a hash the way notes, proofs and receipts write it.
pub fn encode_hash(hash: &[u8; 32]) -> String {
    Base64::encode_string(hash)
}

/// Parses a decimal number with no sign and no extra leading zeros.
pub fn parse_decimal(text: &str) -> Result<u64, FormatError> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return Err(FormatError("expected a plain decimal number"));
    }
    text.parse().map_err(|_| FormatError("a number is too large"))
}
