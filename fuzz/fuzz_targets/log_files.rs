//! The files of a log, after anything at all happened to them.
#![no_main]
use counterfoil::audit::audit;
use counterfoil::store::{Reader, Writer};
use counterfoil_verify::Checkpoint;
use libfuzzer_sys::fuzz_target;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

/// The files of a log with five entries, and its checkpoint.
static GENUINE: LazyLock<([Vec<u8>; 3], Checkpoint)> = LazyLock::new(|| {
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    let mut log = Writer::create(dir.path()).unwrap();
    log.append(&["a", "bb", "ccc", "dddd", ""]).unwrap();
    let checkpoint = Checkpoint { origin: "fuzz".into(), size: 5, root: log.root() };
    (FILES.map(|name| fs::read(dir.path().join(name)).unwrap()), checkpoint)
});
const FILES: [&str; 3] = ["entries", "tree", "commit"];

/// For each file: whether to replace it, what to change in it, and its length.
type Change = (Option<Vec<u8>>, Vec<(u16, u8)>, Option<u16>);

fuzz_target!(|changes: [Change; 3]| {
    let (genuine, checkpoint) = &*GENUINE;
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    let mut entries_changed = false;
    for ((name, original), (replacement, flips, len)) in FILES.iter().zip(genuine).zip(changes) {
        let mut content = replacement.unwrap_or_else(|| original.clone());
        for (at, bits) in flips {
            if let Some(byte) = content.get_mut(usize::from(at)) {
                *byte ^= bits;
            }
        }
        content.truncate(len.map_or(usize::MAX, usize::from));
        entries_changed |= *name == "entries" && content != *original;
        fs::write(dir.path().join(name), content).unwrap();
    }
    if let Ok(report) = audit(dir.path(), checkpoint) {
        assert!(!report.is_clean() || !entries_changed || appended_only(dir.path(), genuine));
    }
    if let Ok(mut reader) = Reader::open(dir.path()) {
        for index in 0..reader.size().min(8) {
            let _ = reader.entry(index);
            let _ = reader.prove_inclusion(index, reader.size());
            let _ = reader.prove_consistency(index, reader.size());
        }
    }
    if let Ok((mut writer, _)) = Writer::open(dir.path()) {
        writer.append(&["more"]).unwrap();
    }
});

/// Extra bytes after intact entries look like an unfinished append.
fn appended_only(dir: &Path, genuine: &[Vec<u8>; 3]) -> bool {
    fs::read(dir.join("entries")).unwrap().starts_with(&genuine[0])
}
