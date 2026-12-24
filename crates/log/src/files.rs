//! Small helpers for writing files that must survive a crash.

use crate::Error;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::Path;

/// Adds the name of the file to an error, which the standard library leaves out.
pub fn named<T>(path: &Path, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

/// Flushes a directory, so that files created or renamed in it stay there.
fn sync_dir(dir: &Path) -> io::Result<()> {
    // Windows cannot open a directory as a file.
    if cfg!(unix) { File::open(dir)?.sync_all() } else { Ok(()) }
}

fn parent(path: &Path) -> &Path {
    path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Creates a directory and the ones above it, so that they survive a power cut.
pub fn create_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    create_dir(parent(dir))?;
    named(dir, fs::create_dir(dir))?;
    sync_dir(parent(dir))
}

/// Replaces a file in one step: after a crash it holds the old or the new content.
pub fn replace(path: &Path, content: &[u8]) -> io::Result<()> {
    // A random name, so that this can never overwrite someone else's file.
    let random = getrandom::u64().map_err(io::Error::from)?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{random:016x}.tmp"));
    let temporary = Path::new(&temporary);
    let write = || {
        let mut file = File::create_new(temporary)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(temporary, path)
    };
    named(path, write()).inspect_err(|_| drop(fs::remove_file(temporary)))?;
    sync_dir(parent(path))
}

/// Opens a lock file. The operating system releases the lock when the process
/// ends, however it ends.
fn lock_file(path: &Path) -> io::Result<File> {
    named(path, OpenOptions::new().create(true).write(true).truncate(false).open(path))
}

/// Takes an exclusive lock, or fails if another process has it.
pub(crate) fn lock(path: &Path) -> Result<File, Error> {
    let file = lock_file(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::Locked),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Takes an exclusive lock, and waits for it if necessary.
pub(crate) fn wait_for_lock(path: &Path) -> Result<File, Error> {
    let file = lock_file(path)?;
    file.lock()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_touches_no_other_file() {
        let dir = tempfile::tempdir().unwrap();
        let names = || {
            let mut names: Vec<_> =
                fs::read_dir(&dir).unwrap().map(|file| file.unwrap().file_name()).collect();
            names.sort();
            names
        };
        fs::write(dir.path().join("k.tmp"), "precious").unwrap();
        for content in ["first", "second"] {
            replace(&dir.path().join("k.pub"), content.as_bytes()).unwrap();
            assert_eq!(fs::read_to_string(dir.path().join("k.pub")).unwrap(), content);
        }
        assert_eq!(fs::read_to_string(dir.path().join("k.tmp")).unwrap(), "precious");
        assert_eq!(names(), ["k.pub", "k.tmp"]);

        // A failed attempt leaves nothing behind.
        fs::create_dir(dir.path().join("taken")).unwrap();
        assert!(replace(&dir.path().join("taken"), b"x").is_err());
        assert_eq!(names(), ["k.pub", "k.tmp", "taken"]);
    }
}
