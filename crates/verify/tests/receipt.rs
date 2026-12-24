//! Signed notes, checkpoints and receipts: known answers and tampering.

use counterfoil_verify::checkpoint::{CheckpointError, cosignature_message, verify_checkpoint};
use counterfoil_verify::note::{Note, SignatureLine, parse_decimal};
use counterfoil_verify::receipt::{MAX_ENTRY_LEN, MAX_RECEIPT_LEN, ReceiptError};
use counterfoil_verify::{
    Checkpoint, Entry, FormatError, KeyKind, Policy, ProofError, Receipt, VerifierKey,
};
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;

/// Fixed test keys. They protect nothing.
fn keys(name: &str, kind: KeyKind, seed: u8) -> (SigningKey, VerifierKey) {
    let secret = SigningKey::from_bytes(&[seed; 32]);
    let public = VerifierKey::new(name, kind, secret.verifying_key()).unwrap();
    (secret, public)
}

fn log_key() -> (SigningKey, VerifierKey) {
    keys("example.com/log", KeyKind::Log, 1)
}

fn witness_key() -> (SigningKey, VerifierKey) {
    keys("witness.example/w1", KeyKind::Witness, 2)
}

fn sign(text: &str, (secret, public): &(SigningKey, VerifierKey)) -> String {
    let signature = secret.sign(text.as_bytes()).to_bytes().to_vec();
    format!("{}\n", SignatureLine { name: public.name(), id: public.id(), signature })
}

fn cosign(text: &str, time: u64, (secret, public): &(SigningKey, VerifierKey)) -> String {
    let signature = secret.sign(cosignature_message(text, time).as_bytes()).to_bytes();
    let signature = [time.to_be_bytes().as_slice(), &signature].concat();
    format!("{}\n", SignatureLine { name: public.name(), id: public.id(), signature })
}

/// A receipt for entry 2 of a three-entry log, signed by the log and a witness.
fn receipt() -> Receipt {
    let entries = [b"a", b"b", b"c"].map(|data| Entry { salt: [9; 16], data: data.to_vec() });
    let [a, b, c] = entries.clone().map(|entry| entry.leaf_hash().to_hash());
    let left = counterfoil_verify::merkle::node_hash(&a, &b);
    let root = counterfoil_verify::merkle::node_hash(&left, &c);
    let text = Checkpoint { origin: "example.com/log".into(), size: 3, root }.to_string();
    let signatures = sign(&text, &log_key()) + &cosign(&text, 1_700_000_000, &witness_key());
    let [.., entry] = entries;
    Receipt { entry, index: 2, proof: vec![left], checkpoint: format!("{text}\n{signatures}") }
}

fn policy() -> Policy {
    Policy::new(log_key().1, vec![witness_key().1]).unwrap()
}

fn check(bytes: &[u8], policy: &Policy) -> Result<(), ReceiptError> {
    Receipt::parse(bytes)?.verify(policy).map(drop)
}

#[test]
fn note_from_the_specification() {
    // https://c2sp.org/signed-note, "Example"
    let key: VerifierKey =
        "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k".parse().unwrap();
    let note = "This is an example message.\n\n— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
    let note = Note::parse(note).unwrap();
    assert!(note.signatures[0].is_from(&key));
    // The text is not a checkpoint, but the signature is checked the same way.
    let error = verify_checkpoint(
        &format!("{}\n{}\n", note.text, note.signatures[0]),
        &Policy::new(key, vec![]).unwrap(),
    );
    assert!(matches!(error, Err(CheckpointError::Format(_))));
}

#[test]
fn valid_receipt() {
    let verified = receipt().verify(&policy()).unwrap();
    assert_eq!(verified.entry.data, b"c");
    assert_eq!((verified.index, verified.checkpoint.size), (2, 3));
    assert_eq!(verified.cosignatures[0].time, 1_700_000_000);
    assert_eq!(verified.ignored_signatures, 0);
    let text = receipt().to_string();
    assert_eq!(Receipt::parse(text.as_bytes()).unwrap(), receipt());
}

/// Every single-byte replacement, deletion and insertion, and every truncation.
#[test]
fn every_one_byte_change_is_rejected() {
    let (good, policy) = (receipt().to_string().into_bytes(), policy());
    assert_eq!(check(&good, &policy), Ok(()));
    for at in 0..good.len() {
        let mut bad = good.clone();
        for value in (0..=255).filter(|value| *value != good[at]) {
            bad[at] = value;
            assert!(check(&bad, &policy).is_err(), "byte {at} changed to {value}");
        }
        assert!(check(&good[..at], &policy).is_err(), "cut to {at} bytes");
        bad.remove(at);
        assert!(check(&bad, &policy).is_err(), "byte {at} removed");
        for extra in *b"\n A0=\r" {
            let mut bad = good.clone();
            bad.insert(at, extra);
            assert!(check(&bad, &policy).is_err() || bad == good, "{extra} added at {at}");
        }
    }
}

#[test]
fn every_changed_field_is_rejected_for_the_right_reason() {
    let check = |change: fn(&mut Receipt)| {
        let mut receipt = receipt();
        change(&mut receipt);
        receipt.verify(&policy()).unwrap_err()
    };
    let mismatch = ReceiptError::Inclusion(ProofError::RootMismatch);
    assert_eq!(check(|r| r.entry.data = b"C".to_vec()), mismatch);
    assert_eq!(check(|r| r.entry.salt[0] ^= 1), mismatch);
    // Moving a byte between salt and entry must not go unnoticed either.
    assert_eq!(check(|r| r.entry.data.insert(0, 9)), mismatch);
    assert_eq!(check(|r| r.proof[0][31] ^= 1), mismatch);
    assert_eq!(check(|r| r.proof.clear()), ReceiptError::Inclusion(ProofError::WrongLength));
    assert_eq!(check(|r| r.index = 0), ReceiptError::Inclusion(ProofError::WrongLength));
    assert_eq!(
        check(|r| r.index = 3),
        ReceiptError::Inclusion(ProofError::IndexOutOfRange { index: 3, size: 3 })
    );
    let bad = CheckpointError::BadSignature { name: "example.com/log".into(), kind: KeyKind::Log };
    assert_eq!(
        check(|r| r.checkpoint = r.checkpoint.replacen("\n3\n", "\n4\n", 1)),
        ReceiptError::Checkpoint(bad)
    );
}

#[test]
fn only_trusted_keys_count() {
    let text = receipt().checkpoint;
    let (stranger, witness) = (keys("example.com/log", KeyKind::Log, 3).1, witness_key().1);
    // Same name, different key: the ID differs, so the signature is unknown.
    let error = verify_checkpoint(&text, &Policy::new(stranger, vec![]).unwrap());
    assert_eq!(error, Err(CheckpointError::NotSignedByLog));

    let other_log = keys("example.com/other", KeyKind::Log, 1).1;
    let error = verify_checkpoint(&text, &Policy::new(other_log, vec![]).unwrap());
    assert!(matches!(error, Err(CheckpointError::WrongLog { .. })));

    let without_witness = Policy::new(log_key().1, vec![]).unwrap();
    assert_eq!(verify_checkpoint(&text, &without_witness).unwrap().ignored_signatures, 1);

    let second = keys("witness.example/w2", KeyKind::Witness, 4).1;
    let two = Policy::new(log_key().1, vec![witness, second]).unwrap();
    let error = verify_checkpoint(&text, &two);
    assert_eq!(error, Err(CheckpointError::TooFewWitnesses { found: 1, required: 2 }));
    assert!(verify_checkpoint(&text, &two.clone().require(1).unwrap()).is_ok());
    assert!(two.clone().require(2).is_ok());
    assert!(two.require(3).is_err());
}

#[test]
fn log_and_witness_signatures_are_not_interchangeable() {
    // One secret used for both roles. Neither signature may pass for the other.
    let log = keys("example.com/log", KeyKind::Log, 1);
    let witness = keys("example.com/log", KeyKind::Witness, 1);
    assert_ne!(log.1.id(), witness.1.id());
    assert!(Policy::new(witness.1.clone(), vec![]).is_err());
    assert!(Policy::new(log.1.clone(), vec![log.1.clone()]).is_err());
    // One signer must not count as two, and not as a witness of itself.
    let (w1, w2) = (witness_key().1, keys("witness.example/w2", KeyKind::Witness, 2).1);
    assert!(Policy::new(log.1.clone(), vec![w1.clone(), w1.clone()]).is_err());
    assert!(Policy::new(log.1.clone(), vec![w1.clone(), w2]).is_err());
    assert!(Policy::new(log.1.clone(), vec![witness.1.clone()]).is_err());

    let text = Checkpoint { origin: "example.com/log".into(), size: 0, root: [0; 32] }.to_string();
    let only_cosigned = format!("{text}\n{}", cosign(&text, 5, &witness));
    let error = verify_checkpoint(&only_cosigned, &Policy::new(log.1, vec![w1]).unwrap());
    assert_eq!(error, Err(CheckpointError::NotSignedByLog));
}

#[test]
fn malformed_notes_and_keys() {
    let good = log_key().1.to_string();
    assert_eq!(good.parse::<VerifierKey>().unwrap(), log_key().1);
    let (name, rest) = good.split_once('+').unwrap();
    for bad in [
        String::new(),
        name.to_owned(),
        format!("other+{rest}"),
        format!("{name}+00000000+{}", rest.split_once('+').unwrap().1),
        good.replace("example", "exam ple"),
        format!("{good}="),
        good.to_uppercase(),
    ] {
        assert!(bad.parse::<VerifierKey>().is_err(), "{bad}");
    }

    let text = receipt().checkpoint;
    let line = text.lines().last().unwrap();
    let twice = format!("{text}{line}\n");
    let error = FormatError("the note has two signatures from the same key");
    assert_eq!(Note::parse(&twice), Err(error));
    let many: String = (0..65).map(|i| line.replace("w1", &format!("x{i}")) + "\n").collect();
    assert_eq!(Note::parse(&(text + &many)), Err(FormatError("the note has too many signatures")));

    let extended = Checkpoint { origin: "o\n1".into(), size: 0, root: [0; 32] }.to_string();
    let key = keys("o", KeyKind::Log, 1);
    let note = format!("{extended}\n{}", sign(&extended, &key));
    let error = verify_checkpoint(&note, &Policy::new(key.1, vec![]).unwrap());
    assert!(matches!(error, Err(CheckpointError::Format(_))), "extension lines are refused");
}

#[test]
fn key_names_and_kinds() {
    let key = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let new = |name: &str| VerifierKey::new(name, KeyKind::Log, key);
    for good in ["a", "example.com/log", &"n".repeat(255), "überall"] {
        assert_eq!(new(good).unwrap().to_string().parse(), new(good));
    }
    for bad in ["", "a b", "a+b", "a\nb", "a\u{a0}b", "a\u{7f}b", &"n".repeat(256)] {
        assert!(new(bad).is_err(), "{bad:?}");
    }
    let witness = witness_key().1;
    assert_eq!(witness.to_string().parse(), Ok(witness));
}

#[test]
fn numbers_have_one_form() {
    assert_eq!(parse_decimal("0"), Ok(0));
    assert_eq!(parse_decimal("18446744073709551615"), Ok(u64::MAX));
    for bad in ["", "+5", "-5", " 5", "05", "00", "5a", "٣", "18446744073709551616"] {
        assert!(parse_decimal(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn limits_are_exact() {
    let with = |change: &dyn Fn(&mut Receipt)| {
        let mut receipt = receipt();
        change(&mut receipt);
        Receipt::parse(receipt.to_string().as_bytes())
    };
    assert!(with(&|r| r.entry.data = vec![b'x'; MAX_ENTRY_LEN]).is_ok());
    let error = with(&|r| r.entry.data = vec![b'x'; MAX_ENTRY_LEN + 1]);
    assert_eq!(error, Err(FormatError("the entry is too large")));
    assert!(with(&|r| r.proof = vec![[0; 32]; 64]).is_ok());
    let error = with(&|r| r.proof = vec![[0; 32]; 65]);
    assert_eq!(error, Err(FormatError("the proof is too long")));

    let padded = |len: usize| {
        let empty = with(&|r| r.checkpoint = String::new()).unwrap().to_string().len();
        with(&|r| r.checkpoint = "c".repeat(len - empty))
    };
    assert!(padded(MAX_RECEIPT_LEN).is_ok());
    assert_eq!(padded(MAX_RECEIPT_LEN + 1), Err(FormatError("the receipt is too large")));

    let line = |i: u32| sign("", &keys(&format!("k{i}"), KeyKind::Log, 1));
    let note = |count| format!("text\n\n{}", (0..count).map(line).collect::<String>());
    assert_eq!(Note::parse(&note(64)).unwrap().signatures.len(), 64);
    assert!(Note::parse(&note(65)).is_err());
}

#[test]
fn errors_say_which_check_failed() {
    let policy = policy();
    let message = |text: String| check(text.as_bytes(), &policy).unwrap_err().to_string();
    let good = receipt().to_string();
    for (from, to, expected) in [
        ("index 2", "index 02", "not a valid receipt: expected a plain decimal number"),
        (
            "index 2",
            "index 9",
            "entry is not in the signed log: index 9 does not exist in a tree of size 3",
        ),
        (
            "\n3\n",
            "\n4\n",
            "checkpoint not accepted: the signature by \"example.com/log\" is not valid",
        ),
    ] {
        assert_eq!(message(good.replacen(from, to, 1)), expected);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..Default::default() })]

    /// Whatever parses is written back byte for byte, so a receipt has one form.
    #[test]
    fn receipts_round_trip(
        salt in any::<[u8; 16]>(), data in prop::collection::vec(any::<u8>(), 0..300),
        index in any::<u64>(), proof in prop::collection::vec(any::<[u8; 32]>(), 0..=64),
        checkpoint in "\\PC*",
    ) {
        let receipt = Receipt { entry: Entry { salt, data }, index, proof, checkpoint };
        let text = receipt.to_string();
        prop_assert_eq!(Receipt::parse(text.as_bytes()), Ok(receipt));
    }

    #[test]
    fn arbitrary_text_does_not_panic(bytes in prop::collection::vec(any::<u8>(), 0..400), text in "(\\PC|\n)*") {
        prop_assert!(check(&bytes, &policy()).is_err());
        prop_assert!(check(text.as_bytes(), &policy()).is_err());
        prop_assert!(verify_checkpoint(&text, &policy()).is_err());
        prop_assert!(text.parse::<VerifierKey>().is_err());
    }
}
