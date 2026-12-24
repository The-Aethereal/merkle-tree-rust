//! The log on disk.
//!
//! A log is a directory with three files that matter:
//!
//! | File | Holds | If lost |
//! |---|---|---|
//! | `entries` | The entries, their salts and leaf hashes | The log is lost |
//! | `tree` | The offset of each entry, and the tree's nodes | Rebuilt from `entries` |
//! | `commit` | How much of the other two is durable | The log does not open |
//!
//! # What an append guarantees
//!
//! [`Writer::append`] writes `entries` and `tree`, flushes both, and only then
//! writes and flushes `commit`. So:
//!
//! - **Once it returns, the entries survive** a killed process or a power cut,
//!   as far as the disk keeps what it confirmed as flushed.
//! - **If it does not return**, reopening the log finds some prefix of the
//!   batch: none, some or all of the entries, in order, each one whole.
//! - **Committed entries are never dropped silently.** If `entries` is shorter
//!   than what was committed, opening it for appending fails with
//!   [`Error::Corrupt`]. Damage that keeps the length is noticed when the entry
//!   is read, and by an [audit](crate::audit).
//!
//! Readers take no lock. They read `commit` once and then look only at bytes it
//! covers, which no writer ever changes.

use crate::Error;
use crate::files::{create_dir, lock, replace};
use crate::tree::{self, Frontier, Nodes, node_count, node_position};
use counterfoil_verify::Hash;
use counterfoil_verify::receipt::{Entry, MAX_ENTRY_LEN, SALT_LEN};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

const HASH_LEN: u64 = 32;
const OFFSET_LEN: u64 = 8;

/// The state that `commit` describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The number of entries.
    pub size: u64,
    /// The length of the `entries` file that holds them.
    pub entries_len: u64,
    /// The root hash over them.
    pub root: Hash,
}

/// `commit` has two slots, written in turn. A write that is cut short damages
/// only the older state. The slots are far enough apart to be on different
/// sectors, so the disk cannot damage both at once either.
const SLOT_OFFSETS: [u64; 2] = [0, 4096];
const SLOT_LEN: usize = 80;

impl Head {
    fn encode(&self) -> [u8; SLOT_LEN] {
        let mut slot = [0; SLOT_LEN];
        slot[..8].copy_from_slice(&self.size.to_le_bytes());
        slot[8..16].copy_from_slice(&self.entries_len.to_le_bytes());
        slot[16..48].copy_from_slice(&self.root);
        let checksum = Self::checksum(&slot[..48]);
        slot[48..].copy_from_slice(&checksum);
        slot
    }

    fn decode(slot: &[u8; SLOT_LEN]) -> Option<Self> {
        let (body, checksum) = slot.split_at(48);
        let number = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| body[at + i]));
        let root = std::array::from_fn(|i| body[16 + i]);
        let head = Self { size: number(0), entries_len: number(8), root };
        // The limits keep every later offset calculation far from overflowing,
        // even if someone wrote this file by hand.
        let possible =
            head.entries_len < 1 << 62 && head.size <= head.entries_len / Record::MIN_LEN;
        (Self::checksum(body) == checksum && possible).then_some(head)
    }

    fn checksum(body: &[u8]) -> Hash {
        Sha256::new_with_prefix("counterfoil commit v1\n").chain_update(body).finalize().into()
    }

    /// Returns the newest intact state and the slot it is in.
    pub(crate) fn read(dir: &Path) -> Result<(Self, usize), Error> {
        let mut file = match File::open(dir.join("commit")) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Error::NotALog),
            file => file?,
        };
        let mut newest = None;
        for (index, offset) in SLOT_OFFSETS.into_iter().enumerate() {
            let mut slot = [0; SLOT_LEN];
            file.seek(SeekFrom::Start(offset))?;
            match file.read_exact(&mut slot) {
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => continue,
                result => result?,
            }
            if let Some(head) = Self::decode(&slot)
                && newest.is_none_or(|(other, _): (Self, usize)| head.size > other.size)
            {
                newest = Some((head, index));
            }
        }
        newest.ok_or_else(|| Error::Corrupt("neither half of 'commit' is intact".into()))
    }
}

/// One entry as stored: `length (4 bytes) || salt || data || leaf hash`.
///
/// The leaf hash doubles as a checksum, so a half-written record is noticed.
pub(crate) struct Record {
    pub(crate) entry: Entry,
    pub(crate) stored_hash: Hash,
}

impl Record {
    const MIN_LEN: u64 = 4 + SALT_LEN as u64 + HASH_LEN;

    fn encode(entry: &Entry, buffer: &mut Vec<u8>) -> Hash {
        let hash = entry.leaf_hash().to_hash();
        buffer.extend((entry.data.len() as u32).to_le_bytes());
        buffer.extend(entry.salt);
        buffer.extend(&entry.data);
        buffer.extend(hash);
        hash
    }

    /// Reads the next record. `None` means there is no complete one.
    pub(crate) fn read(from: &mut impl Read) -> io::Result<Option<Self>> {
        let (mut len, mut salt, mut stored_hash) = ([0; 4], [0; SALT_LEN], [0; 32]);
        let mut read = || -> io::Result<Vec<u8>> {
            from.read_exact(&mut len)?;
            from.read_exact(&mut salt)?;
            let len = u32::from_le_bytes(len) as usize;
            if len > MAX_ENTRY_LEN {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut data = vec![0; len];
            from.read_exact(&mut data)?;
            from.read_exact(&mut stored_hash)?;
            Ok(data)
        };
        match read() {
            Ok(data) => Ok(Some(Self { entry: Entry { salt, data }, stored_hash })),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Whether the entry is the one that was written.
    pub(crate) fn is_intact(&self) -> bool {
        self.entry.leaf_hash().to_hash() == self.stored_hash
    }

    /// The length of this record in the file.
    pub(crate) fn len(&self) -> u64 {
        Self::MIN_LEN + self.entry.data.len() as u64
    }
}

/// The `tree` file: for each leaf, the offset of its entry followed by the
/// nodes it completes.
pub(crate) struct TreeFile(pub(crate) File);

impl TreeFile {
    /// The length of the file for a log of `size` entries.
    fn len(size: u64) -> u64 {
        node_count(size) * HASH_LEN + size * OFFSET_LEN
    }

    fn read<const N: usize>(&mut self, offset: u64) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.0.seek(SeekFrom::Start(offset))?;
        match self.0.read_exact(&mut bytes) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                Err(Error::Corrupt("'tree' is too short".into()))
            }
            result => Ok(result.map(|()| bytes)?),
        }
    }

    /// Where the entry with this index starts in `entries`.
    pub(crate) fn entry_offset(&mut self, index: u64) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.read(Self::len(index))?))
    }
}

impl Nodes for TreeFile {
    fn node(&mut self, level: u32, index: u64) -> Result<Hash, Error> {
        // The offsets stored before a node are those of every leaf up to and
        // including the last one below it.
        let leaves = (index + 1) << level;
        self.read(node_position(level, index) * HASH_LEN + leaves * OFFSET_LEN)
    }
}

/// A read-only view of the log as it was when the reader was opened.
///
/// Methods take `&mut self` because they move the position in a shared file.
pub struct Reader {
    entries: File,
    tree: TreeFile,
    head: Head,
}

impl Reader {
    /// Opens the committed state of a log. Never waits for a writer.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        let (head, _) = Head::read(dir)?;
        let entries = File::open(dir.join("entries"))?;
        let mut tree = TreeFile(File::open(dir.join("tree"))?);
        if tree::root(&mut tree, head.size)? != head.root {
            return Err(Error::Corrupt("'tree' does not match 'commit'".into()));
        }
        Ok(Self { entries, tree, head })
    }

    /// The number of entries.
    pub fn size(&self) -> u64 {
        self.head.size
    }

    /// The root hash of the tree over the first `size` entries.
    pub fn root(&mut self, size: u64) -> Result<Hash, Error> {
        self.check_size(size)?;
        tree::root(&mut self.tree, size)
    }

    /// Reads an entry and checks it against the tree.
    pub fn entry(&mut self, index: u64) -> Result<Entry, Error> {
        if index >= self.head.size {
            return Err(Error::OutOfRange { requested: index, size: self.head.size });
        }
        let offset = self.tree.entry_offset(index)?;
        self.entries.seek(SeekFrom::Start(offset))?;
        let record = Record::read(&mut BufReader::new(&self.entries))?;
        let expected = self.tree.node(0, index)?;
        match record {
            Some(record) if record.entry.leaf_hash().to_hash() == expected => Ok(record.entry),
            _ => Err(Error::Corrupt(format!("entry {index} is not the one that was appended"))),
        }
    }

    /// Proves that entry `index` is among the first `size` entries.
    pub fn prove_inclusion(&mut self, index: u64, size: u64) -> Result<Vec<Hash>, Error> {
        self.check_size(size)?;
        tree::prove_inclusion(&mut self.tree, index, size)
    }

    /// Proves that the log of `new` entries extends the log of `old` entries.
    pub fn prove_consistency(&mut self, old: u64, new: u64) -> Result<Vec<Hash>, Error> {
        self.check_size(new)?;
        tree::prove_consistency(&mut self.tree, old, new)
    }

    fn check_size(&self, size: u64) -> Result<(), Error> {
        let available = self.head.size;
        if size > available {
            return Err(Error::OutOfRange { requested: size, size: available });
        }
        Ok(())
    }
}

/// What opening a log had to do because the last writer was interrupted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Complete entries found after the committed ones, and kept.
    pub entries_kept: u64,
    /// Bytes of an incomplete entry at the end, removed.
    pub bytes_discarded: u64,
    /// Whether `tree` was rebuilt from `entries`.
    pub tree_rebuilt: bool,
}

/// The one process that may append to a log.
pub struct Writer {
    entries: File,
    tree: File,
    commit: File,
    frontier: Frontier,
    entries_len: u64,
    /// The slot of `commit` that holds the current state.
    slot: usize,
    failed: bool,
    _lock: File,
}

impl Writer {
    /// Creates an empty log in `dir`, which must not already hold one.
    pub fn create(dir: &Path) -> Result<Self, Error> {
        create_dir(dir)?;
        let lock = lock(&dir.join("lock"))?;
        let exists = || Error::Refused("this directory already holds a log".into());
        if dir.join("commit").try_exists()? {
            return Err(exists());
        }
        for name in ["entries", "tree"] {
            // Empty files are what an interrupted attempt leaves.
            let file = OpenOptions::new().create(true).append(true).open(dir.join(name))?;
            if file.metadata()?.len() > 0 {
                return Err(exists());
            }
            file.sync_all()?;
        }
        // `commit` turns the directory into a log, so it appears last and whole.
        let empty = Head { size: 0, entries_len: 0, root: Frontier::default().root() };
        let mut commit = vec![0; SLOT_OFFSETS[1] as usize + SLOT_LEN];
        commit[..SLOT_LEN].copy_from_slice(&empty.encode());
        replace(&dir.join("commit"), &commit)?;
        Ok(Self::open_locked(dir, lock)?.0)
    }

    /// Opens a log for appending, and repairs what an interrupted writer left.
    pub fn open(dir: &Path) -> Result<(Self, Recovery), Error> {
        if !dir.join("commit").try_exists()? {
            return Err(Error::NotALog);
        }
        Self::open_locked(dir, lock(&dir.join("lock"))?)
    }

    fn open_locked(dir: &Path, lock: File) -> Result<(Self, Recovery), Error> {
        let (head, slot) = Head::read(dir)?;
        let open = |name: &str, create| {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(create).truncate(false).open(dir.join(name))
        };
        let mut writer = Self {
            entries: open("entries", false)?,
            tree: open("tree", true)?,
            commit: open("commit", false)?,
            frontier: Frontier::default(),
            entries_len: head.entries_len,
            slot,
            failed: false,
            _lock: lock,
        };
        // The last writer may have stopped before it flushed this slot. Make it
        // durable before the other one is overwritten, so that one is always good.
        writer.write_slot(&head)?;
        let recovery = writer.recover(&head)?;
        Ok((writer, recovery))
    }

    fn recover(&mut self, head: &Head) -> Result<Recovery, Error> {
        let mut recovery = Recovery::default();
        let file_len = self.entries.metadata()?.len();
        if file_len < head.entries_len {
            return Err(Error::Corrupt(format!(
                "'entries' has {file_len} bytes, but {} were committed",
                head.entries_len
            )));
        }

        let mut tree = TreeFile(self.tree.try_clone()?);
        match Frontier::load(&mut tree, head.size) {
            Ok(frontier) if frontier.root() == head.root => self.frontier = frontier,
            Ok(_) | Err(Error::Corrupt(_)) => {
                self.rebuild_tree(head)?;
                recovery.tree_rebuilt = true;
            }
            Err(error) => return Err(error),
        }

        // Whatever follows the committed entries was being written when the last
        // writer stopped. Keep the complete records and drop the rest.
        let (mut records, mut nodes) = (Vec::new(), Vec::new());
        self.entries.seek(SeekFrom::Start(self.entries_len))?;
        let mut tail = BufReader::new(self.entries.try_clone()?);
        while let Some(record) = Record::read(&mut tail)?.filter(Record::is_intact) {
            Record::encode(&record.entry, &mut records);
            self.add_to_tree(record.stored_hash, record.len(), &mut nodes);
            recovery.entries_kept += 1;
        }
        recovery.bytes_discarded = file_len - self.entries_len;

        if recovery != Recovery::default() {
            // Write the kept entries again instead of only flushing them. If a
            // flush failed earlier, the operating system may consider its copy
            // clean although it never reached the disk. They are written over
            // themselves, so a crash in the middle of this cannot lose them.
            self.entries.seek(SeekFrom::Start(head.entries_len))?;
            self.entries.write_all(&records)?;
            self.entries.set_len(self.entries_len)?;
            self.tree.set_len(TreeFile::len(head.size))?;
            self.tree.seek(SeekFrom::Start(TreeFile::len(head.size)))?;
            self.tree.write_all(&nodes)?;
            self.flush_and_commit(recovery.entries_kept > 0)?;
        }
        Ok(recovery)
    }

    /// Recomputes `tree` for the committed entries.
    fn rebuild_tree(&mut self, head: &Head) -> Result<(), Error> {
        (self.frontier, self.entries_len) = (Frontier::default(), 0);
        self.entries.seek(SeekFrom::Start(0))?;
        self.tree.seek(SeekFrom::Start(0))?;
        let mut entries = BufReader::new(self.entries.try_clone()?);
        let mut nodes = Vec::new();
        for index in 0..head.size {
            let record = Record::read(&mut entries)?
                .filter(Record::is_intact)
                .ok_or_else(|| Error::Corrupt(format!("entry {index} is unreadable or altered")))?;
            self.add_to_tree(record.stored_hash, record.len(), &mut nodes);
            if nodes.len() > 1 << 20 {
                self.tree.write_all(&nodes)?;
                nodes.clear();
            }
        }
        self.tree.write_all(&nodes)?;
        if self.frontier.root() != head.root || self.entries_len != head.entries_len {
            return Err(Error::Corrupt("'entries' does not match 'commit'".into()));
        }
        Ok(())
    }

    /// Adds a leaf to the tree in memory and what `tree` must store to `nodes`.
    fn add_to_tree(&mut self, leaf: Hash, record_len: u64, nodes: &mut Vec<u8>) {
        nodes.extend(self.entries_len.to_le_bytes());
        self.frontier.push(leaf, |node| nodes.extend(node));
        self.entries_len += record_len;
    }

    /// The number of entries.
    pub fn size(&self) -> u64 {
        self.frontier.size()
    }

    /// The root hash over all entries.
    pub fn root(&self) -> Hash {
        self.frontier.root()
    }

    /// Appends a batch of entries and returns their indices.
    ///
    /// When this returns `Ok`, the entries are durable. The cost is three
    /// flushes per call, however many entries there are, so batch if you can.
    ///
    /// If writing fails, this writer refuses further appends. After a failed
    /// flush the operating system may have dropped the data while reporting
    /// success for the next flush, so only reopening shows what is stored.
    pub fn append<T: AsRef<[u8]>>(&mut self, batch: &[T]) -> Result<Range<u64>, Error> {
        if self.failed {
            return Err(Error::WriteFailedEarlier);
        }
        // Everything that can be refused is refused before anything changes.
        if let Some(entry) = batch.iter().find(|entry| entry.as_ref().len() > MAX_ENTRY_LEN) {
            return Err(Error::EntryTooLarge { len: entry.as_ref().len() });
        }
        let mut salts = vec![[0; SALT_LEN]; batch.len()];
        getrandom::fill(salts.as_flattened_mut()).map_err(io::Error::from)?;

        let first = self.size();
        if batch.is_empty() {
            return Ok(first..first);
        }
        self.failed = true;
        let (entries_at, tree_at) = (self.entries_len, TreeFile::len(first));
        let (mut records, mut nodes) = (Vec::new(), Vec::new());
        for (data, salt) in batch.iter().zip(salts) {
            let start = records.len();
            let hash = Record::encode(&Entry { salt, data: data.as_ref().to_vec() }, &mut records);
            self.add_to_tree(hash, (records.len() - start) as u64, &mut nodes);
        }
        self.entries.seek(SeekFrom::Start(entries_at))?;
        self.entries.write_all(&records)?;
        self.tree.seek(SeekFrom::Start(tree_at))?;
        self.tree.write_all(&nodes)?;
        self.flush_and_commit(true)?;
        self.failed = false;
        Ok(first..self.size())
    }

    /// Makes `entries` and `tree` durable, then records that they are.
    ///
    /// The order is the whole point: `commit` must never describe bytes that a
    /// power cut could still take away.
    fn flush_and_commit(&mut self, grew: bool) -> Result<(), Error> {
        self.entries.sync_data()?;
        self.tree.sync_data()?;
        if grew { self.commit() } else { Ok(()) }
    }

    fn commit(&mut self) -> Result<(), Error> {
        self.slot = 1 - self.slot;
        let (size, entries_len, root) = (self.size(), self.entries_len, self.root());
        self.write_slot(&Head { size, entries_len, root })
    }

    fn write_slot(&mut self, head: &Head) -> Result<(), Error> {
        self.commit.seek(SeekFrom::Start(SLOT_OFFSETS[self.slot]))?;
        self.commit.write_all(&head.encode())?;
        Ok(self.commit.sync_data()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impossible_heads_are_refused_even_with_a_good_checksum() {
        let decode =
            |size, entries_len| Head::decode(&Head { size, entries_len, root: [1; 32] }.encode());
        let smallest = Record::MIN_LEN;
        assert!(decode(0, 0).is_some());
        assert!(decode(3, 3 * smallest).is_some());
        assert!(decode(3, 3 * smallest - 1).is_none());
        assert!(decode(u64::MAX, u64::MAX).is_none());
        assert!(decode(1, (1 << 62) - 1).is_some());
        assert!(decode(1, 1 << 62).is_none());
    }
}
