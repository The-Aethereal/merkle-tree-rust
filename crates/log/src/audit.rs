//! Re-reads every entry of a log and compares the result with a checkpoint that
//! was saved earlier, somewhere the log's operator could not change it.
//!
//! The verdict rests on the checkpoint alone. The log's own files are used only
//! to say *which* entry changed, because whoever changed an entry could have
//! changed those files too.

use crate::Error;
use crate::store::{Head, Record, TreeFile};
use crate::tree::{Frontier, Nodes};
use counterfoil_verify::Checkpoint;
use std::fs::File;
use std::io::{BufReader, Seek, SeekFrom};
use std::path::Path;

/// How many damaged entries are listed by index.
const MAX_LISTED: usize = 10;

/// Whether the entries covered by the checkpoint are still the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    /// They are, all of them.
    Intact,
    /// At least one was changed, removed, inserted or reordered.
    Changed,
    /// The log now holds fewer entries than the checkpoint covers.
    Truncated,
}

/// What an audit found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The verdict on the entries covered by the checkpoint.
    pub history: History,
    /// The number of entries found in the log.
    pub size: u64,
    /// The first few entries that differ from the log's own hash of them.
    pub altered: Vec<u64>,
    /// How many there are in total.
    pub altered_count: u64,
    /// Whether the log's own bookkeeping is damaged, whatever the entries say.
    pub bookkeeping_damaged: bool,
}

impl Report {
    /// Whether nothing at all was found to be wrong.
    pub fn is_clean(&self) -> bool {
        self.history == History::Intact && self.altered_count == 0 && !self.bookkeeping_damaged
    }
}

/// Audits the log in `dir` against a checkpoint whose signature was verified.
pub fn audit(dir: &Path, checkpoint: &Checkpoint) -> Result<Report, Error> {
    let head = match Head::read(dir) {
        Ok((head, _)) => Some(head),
        Err(Error::Corrupt(_)) => None,
        Err(error) => return Err(error),
    };
    let committed = head.map_or(0, |head| head.size);
    let entries = File::open(dir.join("entries"))?;
    let entries_len = entries.metadata()?.len();
    let mut entries = BufReader::with_capacity(1 << 16, entries);
    let mut tree = File::open(dir.join("tree")).ok().map(TreeFile);

    let mut computed = Frontier::default();
    let mut root_at_checkpoint = (checkpoint.size == 0).then(|| computed.root());
    let mut bookkeeping_damaged = head.is_none();
    let (mut altered, mut altered_count) = (Vec::new(), 0);
    let mut position = 0;
    for index in 0.. {
        let record = Record::read(&mut entries)?;
        let stored = tree.as_mut().and_then(|tree| tree.node(0, index).ok());
        let next = tree.as_mut().and_then(|tree| tree.entry_offset(index + 1).ok());
        let must_exist = index < committed;
        let intact = record.as_ref().is_some_and(|record| {
            let as_in_tree = stored.is_none_or(|stored| stored == record.stored_hash);
            record.is_intact() && (as_in_tree || !must_exist)
        });
        // Past the committed entries there may be more, if `commit` is damaged
        // or a writer is busy. Read them, but the first bad one is the end.
        if !intact && !must_exist && (record.is_none() || index >= checkpoint.size) {
            break;
        }
        if !intact {
            altered_count += 1;
            if altered.len() < MAX_LISTED {
                altered.push(index);
            }
        }
        // After an unreadable entry nothing can be hashed into the right place.
        let Some(record) = record else { break };
        computed.push(record.entry.leaf_hash().to_hash(), |_| {});

        if computed.size() == checkpoint.size {
            let root = computed.root();
            root_at_checkpoint = Some(root);
            if root == checkpoint.root && altered_count > 0 {
                // The checkpoint proves every entry so far right, so it must be
                // the log's own copies of the hashes that are damaged.
                (altered, altered_count) = (Vec::new(), 0);
                bookkeeping_damaged = true;
            }
        }
        if let Some(head) = head.filter(|head| head.size == computed.size()) {
            let stored = tree.as_mut().and_then(|tree| Frontier::load(tree, head.size).ok());
            bookkeeping_damaged |= altered_count == 0
                && (computed.root() != head.root
                    || stored.is_none_or(|stored| stored.root() != head.root));
        }

        // If this entry's length was changed, find the next one with the
        // offsets in `tree`, so that only this entry is reported. Only ever
        // move forwards, so that forged offsets cannot make this loop.
        let start = position;
        position += record.len();
        if let Some(next) = next
            .filter(|next| !intact && *next != position && (start + 1..=entries_len).contains(next))
        {
            position = next;
            entries.seek(SeekFrom::Start(next))?;
        }
    }

    let history = match root_at_checkpoint {
        Some(root) if root == checkpoint.root => History::Intact,
        Some(_) => History::Changed,
        None if altered_count > 0 => History::Changed,
        None => History::Truncated,
    };
    Ok(Report { history, size: computed.size(), altered, altered_count, bookkeeping_damaged })
}
