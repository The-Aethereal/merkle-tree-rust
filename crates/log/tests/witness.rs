//! Checkpoints, receipts and the witness, from the library's side.

use counterfoil::keys::{SecretKey, attach_cosignature, latest_checkpoint, sign_checkpoint};
use counterfoil::store::{Reader, Writer};
use counterfoil::witness::{Request, cosign};
use counterfoil::{Error, export_receipt};
use counterfoil_verify::{CheckpointError, KeyKind, Policy, Receipt, ReceiptError};
use proptest::prelude::*;
use tempfile::TempDir;

struct Setup {
    log: TempDir,
    state: TempDir,
    log_key: SecretKey,
    witness_key: SecretKey,
}

fn setup(entries: u64) -> Setup {
    let setup = Setup {
        log: tempfile::tempdir().unwrap(),
        state: tempfile::tempdir().unwrap(),
        log_key: SecretKey::generate("example.com/log", KeyKind::Log).unwrap(),
        witness_key: SecretKey::generate("witness.example/w1", KeyKind::Witness).unwrap(),
    };
    Writer::create(setup.log.path()).unwrap();
    setup.append(entries);
    setup
}

impl Setup {
    fn append(&self, count: u64) {
        let (mut log, _) = Writer::open(self.log.path()).unwrap();
        let first = log.size();
        let batch: Vec<_> = (first..first + count).map(|i| format!("entry {i}")).collect();
        log.append(&batch).unwrap();
    }

    fn sign(&self) -> String {
        sign_checkpoint(self.log.path(), &self.log_key).unwrap()
    }

    fn request(&self, old_size: u64) -> Request {
        Request::new(self.log.path(), old_size, self.log_key.public()).unwrap()
    }

    fn cosign(&self, request: &Request, first_use: bool) -> Result<String, Error> {
        let (state, log_key) = (self.state.path(), self.log_key.public());
        cosign(state, request, log_key, &self.witness_key, first_use, 1_700_000_000)
    }

    fn policy(&self) -> Policy {
        let witnesses = vec![self.witness_key.public().clone()];
        Policy::new(self.log_key.public().clone(), witnesses).unwrap()
    }
}

fn refused<T: std::fmt::Debug>(result: Result<T, Error>, why: &str) {
    match result {
        Err(Error::Refused(text)) => assert!(text.contains(why), "{text}"),
        other => panic!("expected a refusal because {why:?}, got {other:?}"),
    }
}

#[test]
fn a_receipt_with_a_cosignature_is_valid() {
    let s = setup(10);
    s.sign();
    let line = s.cosign(&s.request(0), true).unwrap();
    attach_cosignature(s.log.path(), &line, &s.policy()).unwrap();
    let checkpoint = latest_checkpoint(s.log.path()).unwrap().unwrap();

    // The log may grow in the meantime. The receipt is about the checkpoint.
    s.append(5);
    let mut log = Reader::open(s.log.path()).unwrap();
    for index in 0..10 {
        let receipt = export_receipt(&mut log, index, checkpoint.clone()).unwrap().to_string();
        let verified = Receipt::parse(receipt.as_bytes()).unwrap().verify(&s.policy()).unwrap();
        assert_eq!(verified.entry.data, format!("entry {index}").as_bytes());
        assert_eq!(verified.cosignatures.len(), 1);
    }
    // This entry is newer than the checkpoint.
    assert!(export_receipt(&mut log, 10, checkpoint).is_err());
}

#[test]
fn the_witness_follows_a_growing_log() {
    let s = setup(1);
    s.sign();
    refused(s.cosign(&s.request(0), false), "never seen");
    s.cosign(&s.request(0), true).unwrap();
    let mut seen = 1;
    for count in [1, 1, 2, 3, 8, 1] {
        s.append(count);
        s.sign();
        refused(s.cosign(&s.request(0), true), &format!("last cosigned size {seen}"));
        s.cosign(&s.request(seen), false).unwrap();
        // Asking again about the same state is fine.
        s.cosign(&s.request(seen + count), false).unwrap();
        seen += count;
    }
}

/// The operator rewrites history, updates every hash and signs the result with
/// the real key. The signature is good. The witness still refuses.
#[test]
fn the_witness_refuses_a_rewritten_history() {
    let s = setup(6);
    s.sign();
    s.cosign(&s.request(0), true).unwrap();

    for size in [6, 9] {
        let forged = Setup { log: tempfile::tempdir().unwrap(), ..setup(0) };
        Writer::create(forged.log.path()).unwrap();
        forged.append(size);
        sign_checkpoint(forged.log.path(), &s.log_key).unwrap();
        let request = Request::new(forged.log.path(), 6, s.log_key.public()).unwrap();
        refused(s.cosign(&request, false), "NOT COSIGNED");
        refused(s.cosign(&request, true), "NOT COSIGNED");
    }

    // A shorter history is refused as well, whatever the request claims.
    let forged = Setup { log: tempfile::tempdir().unwrap(), ..setup(0) };
    Writer::create(forged.log.path()).unwrap();
    forged.append(4);
    let checkpoint = sign_checkpoint(forged.log.path(), &s.log_key).unwrap();
    let request = Request { old_size: 6, proof: Vec::new(), checkpoint };
    refused(s.cosign(&request, false), "NOT COSIGNED");

    // None of this changed what the witness remembers.
    s.append(1);
    s.sign();
    s.cosign(&s.request(6), false).unwrap();
}

#[test]
fn the_witness_checks_who_signed() {
    let s = setup(3);
    let stranger = SecretKey::generate("example.com/log", KeyKind::Log).unwrap();
    s.sign();
    let request = s.request(0);
    let ask =
        |log_key: &SecretKey, key| cosign(s.state.path(), &request, log_key.public(), key, true, 0);
    let error = ask(&stranger, &s.witness_key);
    assert!(matches!(error, Err(Error::Checkpoint(CheckpointError::NotSignedByLog))));
    assert!(matches!(ask(&s.log_key, &stranger), Err(Error::Format(_))), "not a witness key");
    // The failed attempts must not have counted as the first use.
    refused(s.cosign(&request, false), "never seen");
}

#[test]
fn two_requests_at_once_cannot_race() {
    let s = setup(3);
    s.sign();
    let lock = std::fs::File::create(s.state.path().join("lock")).unwrap();
    lock.lock().unwrap();
    assert!(matches!(s.cosign(&s.request(0), true), Err(Error::Locked)));
}

#[test]
fn an_honest_operator_cannot_sign_a_contradiction() {
    let s = setup(6);
    let first = s.sign();
    assert_eq!(s.sign(), first, "nothing new to sign");
    let other_key = SecretKey::generate("example.com/log", KeyKind::Log).unwrap();
    assert!(sign_checkpoint(s.log.path(), &other_key).is_err());
    assert!(sign_checkpoint(s.log.path(), &s.witness_key).is_err());

    // Replace the log but keep its last checkpoint.
    for size in [4, 6, 8] {
        for name in ["entries", "tree", "commit"] {
            std::fs::remove_file(s.log.path().join(name)).unwrap();
        }
        Writer::create(s.log.path()).unwrap();
        s.append(size);
        refused(sign_checkpoint(s.log.path(), &s.log_key), "no longer extends");
    }
}

/// Several processes may sign while the log grows. The stored checkpoint must
/// never go back to an older one.
#[test]
fn signing_in_parallel_is_orderly() {
    let s = setup(1);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| (0..15).for_each(|_| drop(s.sign())));
        }
        (0..15).for_each(|_| s.append(1));
    });
    let size = |note: &str| counterfoil_verify::checkpoint::read_checkpoint(note).unwrap().size;
    assert_eq!(size(&s.sign()), 16);
    let files = std::fs::read_dir(s.log.path()).unwrap().count();
    assert_eq!(files, 6, "no temporary files are left");
}

#[test]
fn attaching_checks_the_cosignature() {
    let s = setup(3);
    let log = s.log.path();
    refused(attach_cosignature(log, "", &s.policy()), "no checkpoint");
    s.sign();
    let old = s.cosign(&s.request(0), true).unwrap();
    s.append(1);
    let current = s.sign();
    let error = attach_cosignature(log, &old, &s.policy());
    assert!(matches!(error, Err(Error::Checkpoint(CheckpointError::BadSignature { .. }))));
    assert!(matches!(attach_cosignature(log, "nonsense", &s.policy()), Err(Error::Format(_))));
    assert_eq!(latest_checkpoint(log).unwrap().unwrap(), current, "left alone");

    // A line by anyone but the witness in the policy is not stored.
    let line = s.cosign(&s.request(3), false).unwrap();
    let log_only = Policy::new(s.log_key.public().clone(), vec![]).unwrap();
    refused(attach_cosignature(log, &line, &log_only), "not a cosignature by");
    assert_eq!(latest_checkpoint(log).unwrap().unwrap(), current, "left alone");

    // A second cosignature by the same witness replaces the first.
    for _ in 0..2 {
        let line = s.cosign(&s.request(3), false).or_else(|_| s.cosign(&s.request(4), false));
        let verified = attach_cosignature(log, &line.unwrap(), &s.policy()).unwrap();
        assert_eq!((verified.cosignatures.len(), verified.ignored_signatures), (1, 0));
    }
    // Signing again when nothing changed must not throw the cosignature away.
    let cosigned = latest_checkpoint(log).unwrap().unwrap();
    assert_eq!(s.sign(), cosigned);
}

/// "There is no earlier checkpoint" and "the earlier checkpoint cannot be read"
/// must not be confused. The second would allow a contradiction to be signed.
#[test]
#[cfg(unix)]
fn an_unreadable_memory_is_not_an_empty_one() {
    let s = setup(3);
    s.sign();
    let request = s.request(0);
    s.cosign(&request, true).unwrap();
    let remembered = std::fs::read_dir(s.state.path())
        .unwrap()
        .map(|file| file.unwrap().path())
        .find(|path| !path.ends_with("lock"))
        .unwrap();
    for path in [&remembered, &s.log.path().join("checkpoint")] {
        // A directory in its place exists, but reading it fails.
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir(path).unwrap();
    }
    // Without `--first-use`, treating it as empty would say "never seen" instead.
    assert!(matches!(s.cosign(&request, false), Err(Error::Io(_))));
    assert!(matches!(s.cosign(&request, true), Err(Error::Io(_))));
    assert!(matches!(latest_checkpoint(s.log.path()), Err(Error::Io(_))));
    assert!(matches!(sign_checkpoint(s.log.path(), &s.log_key), Err(Error::Io(_))));
}

#[test]
#[cfg(unix)]
fn secret_keys_are_private_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.key");
    let key = SecretKey::generate("example.com/log", KeyKind::Log).unwrap();
    key.save(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(SecretKey::load(&path).unwrap().public(), key.public());
    assert!(key.save(&path).is_err(), "an existing key is never overwritten");
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o640)).unwrap();
    refused(SecretKey::load(&path), "chmod 600");
}

/// Every one-byte change to a real receipt, exported from a log on disk.
#[test]
fn a_changed_receipt_is_rejected() {
    let s = setup(21);
    s.sign();
    let line = s.cosign(&s.request(0), true).unwrap();
    attach_cosignature(s.log.path(), &line, &s.policy()).unwrap();
    let checkpoint = latest_checkpoint(s.log.path()).unwrap().unwrap();
    let mut log = Reader::open(s.log.path()).unwrap();
    let good = export_receipt(&mut log, 13, checkpoint).unwrap().to_string().into_bytes();
    let check =
        |bytes: &[u8]| -> Result<_, ReceiptError> { Receipt::parse(bytes)?.verify(&s.policy()) };
    assert!(check(&good).is_ok());
    for at in 0..good.len() {
        for change in [0x01, 0x02, 0x10, 0x20, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= change;
            assert!(check(&bad).is_err(), "byte {at} ^ {change:#x}");
        }
    }
}

#[test]
fn malformed_requests() {
    let hash = counterfoil_verify::note::encode_hash(&[1; 32]);
    let request =
        |count: usize| format!("old 5\n{}\ncheckpoint", format!("{hash}\n").repeat(count));
    assert_eq!(Request::parse(&request(63)).unwrap().proof.len(), 63);
    assert!(Request::parse(&request(64)).is_err(), "the protocol's limit is 63");
    for bad in ["", "\n\n", "old\n\nc", "old 05\n\nc", "new 5\n\nc", "old 5\nAAAA\n\nc", "old 5\n"]
    {
        assert!(Request::parse(bad).is_err(), "{bad:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..Default::default() })]

    #[test]
    fn requests_round_trip(old_size in any::<u64>(), checkpoint in "\\PC*",
        proof in prop::collection::vec(any::<[u8; 32]>(), 0..=63)) {
        let request = Request { old_size, proof, checkpoint };
        prop_assert_eq!(Request::parse(&request.to_string()), Ok(request));
    }
}

/// Nothing in a receipt for one entry gives away the entries next to it: their
/// hashes are there, but guessing the right content does not confirm it.
#[test]
fn a_guess_about_another_entry_cannot_be_confirmed() {
    let s = setup(2);
    s.sign();
    let checkpoint = latest_checkpoint(s.log.path()).unwrap().unwrap();
    let mut log = Reader::open(s.log.path()).unwrap();
    let receipt = export_receipt(&mut log, 0, checkpoint).unwrap();
    let neighbour = log.entry(1).unwrap();
    assert_eq!(neighbour.data, b"entry 1", "the right guess");
    assert_eq!(receipt.proof, [neighbour.leaf_hash().to_hash()], "its hash is in the receipt");
    for salt in [[0; 16], receipt.entry.salt] {
        let guess = counterfoil_verify::Entry { salt, data: b"entry 1".to_vec() };
        assert_ne!(receipt.proof[0], guess.leaf_hash().to_hash());
    }
}
