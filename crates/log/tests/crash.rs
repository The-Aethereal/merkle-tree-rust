//! What the store promises about crashes, truncation and damage.
//!
//! Killing a process does not lose data that the operating system has cached, so
//! it says nothing about power cuts. Those are covered by building, byte by
//! byte, files that a power cut could leave, and opening them: cut off at every
//! length, with what is missing absent, zero or garbage.

use counterfoil::audit::{History, audit};
use counterfoil::store::{Reader, Recovery, Writer};
use counterfoil::{Error, tree};
use counterfoil_verify::Checkpoint;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const FILES: [&str; 3] = ["entries", "tree", "commit"];

/// The contents of `entries`, `tree` and `commit`.
type Files = [Vec<u8>; 3];

/// These tests write the state of the disk themselves, so a RAM disk is as good
/// as a real one and flushes thousands of times faster.
fn new_dir() -> TempDir {
    let ram = Path::new("/dev/shm");
    let parent = if ram.is_dir() { ram.to_owned() } else { std::env::temp_dir() };
    tempfile::tempdir_in(parent).unwrap()
}

fn read_files(dir: &Path) -> Files {
    FILES.map(|name| fs::read(dir.join(name)).unwrap())
}

fn log_with(files: &Files) -> TempDir {
    let dir = new_dir();
    for (name, content) in FILES.iter().zip(files) {
        fs::write(dir.path().join(name), content).unwrap();
    }
    dir
}

fn entry(i: u64) -> Vec<u8> {
    format!("entry number {i}").into_bytes()
}

fn entries(range: std::ops::Range<u64>) -> Vec<Vec<u8>> {
    range.map(entry).collect()
}

/// The files of a log with `before` entries, and after `added` more in one batch.
fn before_and_after(before: u64, added: u64) -> (Files, Files) {
    let dir = new_dir();
    let mut log = Writer::create(dir.path()).unwrap();
    log.append(&entries(0..before)).unwrap();
    let old = read_files(dir.path());
    log.append(&entries(before..before + added)).unwrap();
    (old, read_files(dir.path()))
}

fn checkpoint(dir: &Path) -> Checkpoint {
    let mut log = Reader::open(dir).unwrap();
    let size = log.size();
    Checkpoint { origin: "test".into(), size, root: log.root(size).unwrap() }
}

/// Opens a log for writing and checks everything about it that can be checked.
fn assert_recovers(dir: &Path, sizes: std::ops::RangeInclusive<u64>) -> Recovery {
    let (mut log, recovery) = Writer::open(dir).unwrap();
    let size = log.size();
    assert!(sizes.contains(&size), "size {size} is not in {sizes:?}");
    log.append(&[entry(size)]).unwrap();
    drop(log);

    let mut log = Reader::open(dir).unwrap();
    for i in 0..=size {
        assert_eq!(log.entry(i).unwrap().data, entry(i));
        log.prove_inclusion(i, size + 1).unwrap();
    }
    assert!(audit(dir, &checkpoint(dir)).unwrap().is_clean());
    recovery
}

/// What the end of a file may hold after a power cut, if it was growing from
/// `old` to `new` and was not flushed: any length, and any part unwritten.
fn torn(old: &[u8], new: &[u8]) -> Vec<Vec<u8>> {
    let mut states = vec![old.to_vec(), new.to_vec()];
    for cut in old.len()..new.len() {
        states.push(new[..cut].to_vec());
        for filler in [0, 0xa5] {
            let mut state = new.to_vec();
            state[cut..].fill(filler);
            states.push(state);
        }
        // The start is missing but the end was written.
        let mut state = new.to_vec();
        state[old.len()..=cut].fill(0);
        states.push(state);
    }
    states
}

#[test]
fn power_cut_before_the_flush() {
    let (old, new) = before_and_after(3, 3);
    let trees = torn(&old[1], &new[1]);
    let entries = torn(&old[0], &new[0]);
    // Every state of `entries` with a few of `tree`, and the other way round.
    for (i, entries) in entries.iter().enumerate() {
        for tree in [&trees[0], &trees[1], &trees[2 + i % (trees.len() - 2)]] {
            let files = [entries.clone(), tree.clone(), old[2].clone()];
            assert_recovers(log_with(&files).path(), 3..=6);
        }
    }
    for tree in &trees {
        for entries in [&old[0], &new[0]] {
            let files = [entries.clone(), tree.clone(), old[2].clone()];
            assert_recovers(log_with(&files).path(), 3..=6);
        }
    }
}

#[test]
fn power_cut_during_the_commit() {
    let (old, new) = before_and_after(3, 3);
    let changed: Vec<_> =
        (0..new[2].len()).filter(|i| old[2].get(*i) != Some(&new[2][*i])).collect();
    assert!((40..=80).contains(&changed.len()), "one slot is written");
    for cut in changed.into_iter().flat_map(|at| [at, at + 1]) {
        // The first `cut` bytes were written, the rest is still the old content.
        let mut commit = new[2][..cut].to_vec();
        commit.extend(old[2].iter().skip(cut));
        let log = log_with(&[new[0].clone(), new[1].clone(), commit]);
        // `entries` was already flushed, so nothing at all may be lost.
        assert_recovers(log.path(), 6..=6);
    }
}

#[test]
fn kept_entries_are_committed_at_once() {
    let (old, new) = before_and_after(3, 3);
    let log = log_with(&[new[0].clone(), old[1].clone(), old[2].clone()]);
    let (writer, recovery) = Writer::open(log.path()).unwrap();
    assert_eq!((writer.size(), recovery.entries_kept), (6, 3));
    drop(writer);
    assert_eq!(Reader::open(log.path()).unwrap().size(), 6);
    assert_eq!(Writer::open(log.path()).unwrap().1, Recovery::default(), "nothing left to do");
}

/// Entries whose own hashes are right, but which are not the committed ones.
#[test]
fn a_rebuilt_tree_must_match_the_commit() {
    let (_, files) = before_and_after(3, 3);
    let (_, other) = before_and_after(3, 3);
    assert_eq!(files[0].len(), other[0].len());
    let log = log_with(&[other[0].clone(), files[1][..100].to_vec(), files[2].clone()]);
    assert!(matches!(Writer::open(log.path()), Err(Error::Corrupt(_))));
}

#[test]
fn readers_see_the_committed_state_while_an_append_is_unfinished() {
    let (old, new) = before_and_after(3, 3);
    let log = log_with(&[new[0].clone(), new[1].clone(), old[2].clone()]);
    let mut reader = Reader::open(log.path()).unwrap();
    assert_eq!(reader.size(), 3);
    assert!(matches!(reader.entry(3), Err(Error::OutOfRange { requested: 3, size: 3 })));
    assert!(matches!(reader.root(4), Err(Error::OutOfRange { requested: 4, size: 3 })));
    assert!(matches!(reader.prove_inclusion(0, 4), Err(Error::OutOfRange { .. })));
    assert!(matches!(reader.prove_consistency(3, 4), Err(Error::OutOfRange { .. })));
}

#[test]
fn losing_committed_entries_is_an_error() {
    let (old, files) = before_and_after(3, 3);
    let earlier = checkpoint(log_with(&old).path());
    let full = checkpoint(log_with(&files).path());
    for len in 0..files[0].len() {
        let log = log_with(&[files[0][..len].to_vec(), files[1].clone(), files[2].clone()]);
        assert!(matches!(Writer::open(log.path()), Err(Error::Corrupt(_))), "{len} bytes left");
        let report = audit(log.path(), &full).unwrap();
        let record_len = files[0].len() / 6;
        assert_eq!((report.history, report.altered_count), (History::Truncated, 0));
        assert_eq!(report.size, (len / record_len) as u64);
        assert!(!report.is_clean());

        // Seen from an earlier checkpoint, history is fine but the log is not.
        let earlier = audit(log.path(), &earlier).unwrap();
        let expected = if len >= 3 * record_len { History::Intact } else { History::Truncated };
        assert_eq!((earlier.history, earlier.is_clean()), (expected, false));
    }
}

#[test]
fn a_damaged_tree_is_rebuilt() {
    let (_, files) = before_and_after(3, 3);
    for len in 0..files[1].len() {
        let log = log_with(&[files[0].clone(), files[1][..len].to_vec(), files[2].clone()]);
        assert!(assert_recovers(log.path(), 6..=6).tree_rebuilt, "{len} bytes left");
    }
    let log = log_with(&files);
    fs::remove_file(log.path().join("tree")).unwrap();
    assert!(assert_recovers(log.path(), 6..=6).tree_rebuilt);
}

/// Flips every byte of every file. An audit must find any change to an entry,
/// name it, and never blame an entry for damage elsewhere.
#[test]
fn audit_finds_every_changed_byte() {
    let (_, files) = before_and_after(3, 3);
    let good = checkpoint(log_with(&files).path());
    let record_len = files[0].len() / 6;
    for (which, name) in FILES.iter().enumerate() {
        for at in 0..files[which].len() {
            let mut files = files.clone();
            files[which][at] ^= 0x01;
            let log = log_with(&files);
            let report = audit(log.path(), &good).unwrap();
            let context = format!("byte {at} of {name}: {report:?}");
            match which {
                0 if at % record_len >= record_len - 32 => {
                    // The stored leaf hash, not the entry itself.
                    assert_eq!(report.history, History::Intact, "{context}");
                    assert!(report.bookkeeping_damaged, "{context}");
                }
                0 => {
                    assert_eq!(report.history, History::Changed, "{context}");
                    assert_eq!(report.altered[0], (at / record_len) as u64, "{context}");
                }
                1 => {
                    assert_eq!((report.history, report.altered_count), (History::Intact, 0));
                    assert!(report.bookkeeping_damaged, "{context}");
                }
                _ => {
                    assert_eq!((report.history, report.size), (History::Intact, 6), "{context}");
                    assert_eq!(report.altered_count, 0, "{context}");
                    // The first slot holds the newest state here. The second is
                    // only a spare, and a crash can leave it like this.
                    assert_eq!(report.bookkeeping_damaged, at < 80, "{context}");
                }
            }
            if which == 1 {
                // Rebuilding `tree` from intact entries must never be refused,
                // and serving a proof from a damaged one must never happen.
                if let Ok(mut reader) = Reader::open(log.path()) {
                    for i in 0..6 {
                        let result = reader.entry(i);
                        assert!(result.is_err() || result.unwrap().data == entry(i));
                    }
                }
                Writer::open(log.path()).unwrap();
                Reader::open(log.path()).expect("usable again after opening for writing");
            }
        }
    }
}

#[test]
fn audit_names_only_the_entry_whose_length_changed() {
    let (_, files) = before_and_after(3, 3);
    let good = checkpoint(log_with(&files).path());
    let record_len = files[0].len() / 6;
    for (len, name) in [(3, "shorter"), (30, "longer")] {
        let mut files = files.clone();
        files[0][2 * record_len] = len;
        let report = audit(log_with(&files).path(), &good).unwrap();
        assert_eq!((report.history, report.altered), (History::Changed, vec![2]), "{name}");
    }
}

/// Entries after the checkpoint are compared with the log's own hashes only.
#[test]
fn audit_separates_covered_and_newer_entries() {
    let (old, files) = before_and_after(3, 3);
    let earlier = checkpoint(log_with(&old).path());
    let record_len = files[0].len() / 6;
    for index in 0..6 {
        let mut files = files.clone();
        files[0][index * record_len + 25] ^= 1;
        let report = audit(log_with(&files).path(), &earlier).unwrap();
        let history = if index < 3 { History::Changed } else { History::Intact };
        assert_eq!((report.history, &report.altered), (history, &vec![index as u64]));
        assert_eq!((report.size, report.altered_count), (6, 1));
        assert!(!report.is_clean() && !report.bookkeeping_damaged);
    }
    assert!(audit(log_with(&files).path(), &earlier).unwrap().is_clean());

    // Every entry altered: all are counted, the first ten are listed.
    let (_, files) = before_and_after(1, 14);
    let good = checkpoint(log_with(&files).path());
    let mut changed = files.clone();
    let (mut at, mut count) = (0, 0);
    while at < changed[0].len() {
        let len = 52 + usize::from(files[0][at]);
        changed[0][at + 20] = b'E';
        (at, count) = (at + len, count + 1);
    }
    let report = audit(log_with(&changed).path(), &good).unwrap();
    assert_eq!((count, report.altered_count, report.altered.len()), (15, 15, 10));
}

#[test]
fn audit_without_the_other_files() {
    let (_, files) = before_and_after(3, 3);
    let good = checkpoint(log_with(&files).path());
    let expect_damage = |log: TempDir| {
        let report = audit(log.path(), &good).unwrap();
        assert_eq!((report.history, report.size, report.altered_count), (History::Intact, 6, 0));
        assert!(report.bookkeeping_damaged && !report.is_clean());
    };
    let log = log_with(&files);
    fs::remove_file(log.path().join("tree")).unwrap();
    expect_damage(log);
    expect_damage(log_with(&[files[0].clone(), files[1].clone(), vec![0; 5000]]));

    let log = log_with(&files);
    fs::remove_file(log.path().join("commit")).unwrap();
    assert!(matches!(audit(log.path(), &good), Err(Error::NotALog)));

    // Without `commit`, a changed entry is still found and named.
    let mut changed = files[0].clone();
    changed[25] ^= 1;
    let report = audit(log_with(&[changed, files[1].clone(), vec![0; 5000]]).path(), &good);
    let report = report.unwrap();
    assert_eq!((report.history, report.altered), (History::Changed, vec![0]));
}

/// An attacker who can write files can also update every hash in them. Only the
/// checkpoint, kept elsewhere, gives the change away.
#[test]
fn a_consistent_rewrite_is_caught_by_the_checkpoint() {
    let honest = new_dir();
    Writer::create(honest.path()).unwrap().append(&entries(0..6)).unwrap();
    let saved = checkpoint(honest.path());

    let forged = new_dir();
    let mut batch = entries(0..6);
    batch[2] = b"nothing happened here".to_vec();
    Writer::create(forged.path()).unwrap().append(&batch).unwrap();
    let report = audit(forged.path(), &saved).unwrap();
    assert_eq!((report.history, report.altered_count), (History::Changed, 0));
    assert!(audit(forged.path(), &checkpoint(forged.path())).unwrap().is_clean());

    let shorter = new_dir();
    Writer::create(shorter.path()).unwrap().append(&entries(0..4)).unwrap();
    assert_eq!(audit(shorter.path(), &saved).unwrap().history, History::Truncated);
}

/// `commit` can be put back to an older state, whose checksum is good.
#[test]
fn audit_notices_a_commit_that_is_too_old() {
    let (old, new) = before_and_after(3, 3);
    let good = checkpoint(log_with(&new).path());
    let log = log_with(&[new[0].clone(), new[1].clone(), old[2].clone()]);
    let report = audit(log.path(), &good).unwrap();
    assert_eq!((report.history, report.size, report.altered_count), (History::Intact, 6, 0));
    assert!(report.bookkeeping_damaged);
    // Opening the log for writing is enough to repair it.
    assert_eq!(Writer::open(log.path()).unwrap().1.entries_kept, 3);
    assert!(audit(log.path(), &good).unwrap().is_clean());
}

/// What an unfinished append left behind is not damage, however it looks.
#[test]
fn audit_ignores_an_unfinished_append() {
    let (old, new) = before_and_after(3, 3);
    let good = checkpoint(log_with(&old).path());
    let mut tree = new[1].clone();
    tree[old[1].len()..].fill(0xa5);
    // Complete entries whose nodes were not written.
    let log = log_with(&[new[0].clone(), tree.clone(), old[2].clone()]);
    let report = audit(log.path(), &good).unwrap();
    assert_eq!((report.is_clean(), report.size), (true, 6));
    // An entry of the right length with the wrong content.
    let mut entries = new[0].clone();
    entries[old[0].len() + 25] ^= 1;
    let report = audit(log_with(&[entries, tree, old[2].clone()]).path(), &good).unwrap();
    assert_eq!((report.is_clean(), report.size), (true, 3));
}

#[test]
fn the_newest_commit_slot_is_enough() {
    let (_, files) = before_and_after(3, 3);
    for len in [80, 1000, 4096, 4175] {
        let log = log_with(&[files[0].clone(), files[1].clone(), files[2][..len].to_vec()]);
        assert_eq!(Reader::open(log.path()).unwrap().size(), 6, "{len} bytes of 'commit'");
        assert_recovers(log.path(), 6..=6);
    }
}

#[test]
fn an_interrupted_init_can_be_repeated() {
    let dir = new_dir();
    let log = dir.path().join("a/b/c");
    fs::create_dir_all(&log).unwrap();
    fs::write(log.join("entries"), "").unwrap();
    assert!(matches!(Writer::open(&log), Err(Error::NotALog)));
    Writer::create(&log).unwrap().append(&["x"]).unwrap();
    assert!(matches!(Writer::create(&log), Err(Error::Refused(_))));
    // Entries without a commit are somebody's data, not an unfinished init.
    fs::remove_file(log.join("commit")).unwrap();
    assert!(matches!(Writer::create(&log), Err(Error::Refused(_))));
}

#[test]
fn ordinary_mistakes_are_errors() {
    let dir = new_dir();
    assert!(matches!(Writer::open(dir.path()), Err(Error::NotALog)));
    assert!(matches!(Reader::open(dir.path()), Err(Error::NotALog)));

    let mut log = Writer::create(dir.path()).unwrap();
    assert!(matches!(Writer::open(dir.path()), Err(Error::Locked)));
    assert!(matches!(Writer::create(dir.path()), Err(Error::Locked)));
    let mut empty = Reader::open(dir.path()).unwrap();
    assert_eq!(empty.root(0).unwrap(), counterfoil_verify::merkle::empty_root());
    assert!(matches!(empty.entry(0), Err(Error::OutOfRange { requested: 0, size: 0 })));
    assert!(matches!(empty.prove_inclusion(0, 0), Err(Error::OutOfRange { .. })));

    // A refused batch changes nothing, and the writer still works.
    let too_large = vec![0; (1 << 20) + 1];
    let batch = [b"fine".to_vec(), too_large];
    assert!(matches!(log.append(&batch), Err(Error::EntryTooLarge { .. })));
    assert_eq!(log.append::<&[u8]>(&[]).unwrap(), 0..0);
    // Any bytes are fine, including none and the longest possible.
    let batch = [vec![], vec![0xff, 0, b'\n'], vec![7; 1 << 20]];
    assert_eq!(log.append(&batch).unwrap(), 0..3);
    drop(log);
    assert!(Writer::create(dir.path()).is_err());
    let mut log = Reader::open(dir.path()).unwrap();
    for (i, data) in batch.iter().enumerate() {
        assert_eq!(&log.entry(i as u64).unwrap().data, data);
    }
}

/// A failing disk must be reported as that, and not as a log that ends early.
#[test]
#[cfg(unix)]
fn read_errors_are_not_mistaken_for_missing_data() {
    let (_, files) = before_and_after(3, 3);
    let good = checkpoint(log_with(&files).path());
    for name in FILES {
        let log = log_with(&files);
        let path = log.path().join(name);
        // Opening a directory works, and reading from it fails.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let reader = Reader::open(log.path()).and_then(|mut log| log.entry(0));
        assert!(matches!(reader, Err(Error::Io(_))), "{name}");
        assert!(matches!(audit(log.path(), &good), Err(Error::Io(_))), "{name}");
        assert!(matches!(Reader::open(&path.join("x")), Err(Error::NotALog)), "{name}");
    }
    let file = log_with(&files);
    let not_a_directory = file.path().join("entries");
    assert!(matches!(Reader::open(&not_a_directory), Err(Error::Io(_))));
}

#[test]
fn equal_entries_have_different_hashes() {
    let dir = new_dir();
    Writer::create(dir.path()).unwrap().append(&["same", "same"]).unwrap();
    let mut log = Reader::open(dir.path()).unwrap();
    let hash = |i, log: &mut Reader| log.entry(i).unwrap().leaf_hash();
    assert_ne!(hash(0, &mut log), hash(1, &mut log));
}

#[test]
fn stored_tree_equals_the_tree_in_memory() {
    let dir = new_dir();
    let mut log = Writer::create(dir.path()).unwrap();
    let mut memory = tree::MemoryTree::default();
    for size in 0..100_u64 {
        log.append(&[entry(size)]).unwrap();
        let mut reader = Reader::open(dir.path()).unwrap();
        memory.push(reader.entry(size).unwrap().leaf_hash().to_hash());
        assert_eq!(log.root(), memory.root());
        for index in [0, size / 2, size] {
            let stored = reader.prove_inclusion(index, size + 1).unwrap();
            assert_eq!(stored, tree::prove_inclusion(&mut memory, index, size + 1).unwrap());
            let stored = reader.prove_consistency(index, size + 1).unwrap();
            assert_eq!(stored, tree::prove_consistency(&mut memory, index, size + 1).unwrap());
        }
    }
}
