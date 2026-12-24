//! An append-only RFC 9162 Merkle tree, and proofs built from its stored nodes.
//!
//! Only the roots of *complete* subtrees are stored, because those never change
//! once written. Everything else is computed from them when needed:
//!
//! ```text
//! level 2          6                   Appending leaf 3 writes three nodes:
//!               /     \                its own hash (4), its parent (5) and
//! level 1      2       5               its grandparent (6). Leaf 4 completes
//!             / \     / \              nothing, so it writes only itself (7).
//! level 0    0   1   3   4   7
//! ```
//!
//! The numbers are the order in which nodes are written, which is also where
//! they are stored. So storage is append-only, and [`node_position`] finds any
//! node without an index.

use crate::Error;
use counterfoil_verify::Hash;
use counterfoil_verify::merkle::{empty_root, node_hash};

/// How many nodes a tree of `size` leaves stores.
pub fn node_count(size: u64) -> u64 {
    // Each 1 bit in the size is one complete subtree of k leaves and 2k-1 nodes.
    2 * size - u64::from(size.count_ones())
}

/// Where the root of the `index`th complete subtree of `2^level` leaves is stored.
pub fn node_position(level: u32, index: u64) -> u64 {
    // It is written `level` places after the hash of its own last leaf.
    let last_leaf = ((index + 1) << level) - 1;
    node_count(last_leaf) + u64::from(level)
}

/// Something that can look up stored nodes.
pub trait Nodes {
    /// Returns the root of the `index`th complete subtree of `2^level` leaves.
    fn node(&mut self, level: u32, index: u64) -> Result<Hash, Error>;
}

/// The root of the tree over the first `size` leaves.
pub fn root(nodes: &mut impl Nodes, size: u64) -> Result<Hash, Error> {
    if size == 0 { Ok(empty_root()) } else { subtree(nodes, 0, size) }
}

/// Proves that leaf `index` is in the tree of the first `size` leaves.
///
/// This is `PATH` in RFC 9162, section 2.1.3.1, as a loop. The proof is found
/// from the root down and reversed at the end.
pub fn prove_inclusion(nodes: &mut impl Nodes, index: u64, size: u64) -> Result<Vec<Hash>, Error> {
    if index >= size {
        return Err(Error::OutOfRange { requested: index, size });
    }
    let (mut start, mut end, mut proof) = (0, size, Vec::new());
    while end - start > 1 {
        let middle = split(start, end);
        if index < middle {
            proof.push(subtree(nodes, middle, end)?);
            end = middle;
        } else {
            proof.push(subtree(nodes, start, middle)?);
            start = middle;
        }
    }
    proof.reverse();
    Ok(proof)
}

/// Proves that the tree of the first `new` leaves extends the one of the first `old`.
///
/// This is `SUBPROOF` in RFC 9162, section 2.1.4.1, as a loop.
pub fn prove_consistency(nodes: &mut impl Nodes, old: u64, new: u64) -> Result<Vec<Hash>, Error> {
    if old > new {
        return Err(Error::OutOfRange { requested: old, size: new });
    }
    if old == 0 {
        return Ok(Vec::new());
    }
    let (mut start, mut end, mut proof) = (0, new, Vec::new());
    while old != end {
        let middle = split(start, end);
        if old <= middle {
            proof.push(subtree(nodes, middle, end)?);
            end = middle;
        } else {
            proof.push(subtree(nodes, start, middle)?);
            start = middle;
        }
    }
    // The walk ended at the last complete subtree of the old tree. If that is
    // the whole old tree, the verifier already has its hash.
    if start != 0 {
        proof.push(subtree(nodes, start, end)?);
    }
    proof.reverse();
    Ok(proof)
}

/// Where RFC 9162 splits a tree: after the largest power of two leaves that
/// leaves something for the right side.
fn split(start: u64, end: u64) -> u64 {
    start + (1 << (end - start - 1).ilog2())
}

/// The hash of leaves `start..end`, a range reached by [`split`]ting a tree.
///
/// One read if the range is complete. Otherwise it is on the right edge, and
/// takes one read for each complete subtree in it: at most log2(size).
fn subtree(nodes: &mut impl Nodes, start: u64, end: u64) -> Result<Hash, Error> {
    let width = end - start;
    if width.is_power_of_two() {
        let level = width.ilog2();
        return nodes.node(level, start >> level);
    }
    let middle = split(start, end);
    let left = subtree(nodes, start, middle)?;
    Ok(node_hash(&left, &subtree(nodes, middle, end)?))
}

/// The right edge of a tree: just enough to append to it and compute its root.
#[derive(Clone, Debug, Default)]
pub struct Frontier {
    size: u64,
    /// Roots of the complete subtrees, from the largest to the smallest.
    peaks: Vec<Hash>,
}

impl Frontier {
    /// Loads the right edge of a stored tree.
    pub fn load(nodes: &mut impl Nodes, size: u64) -> Result<Self, Error> {
        let (mut peaks, mut start) = (Vec::new(), 0);
        for level in (0..u64::BITS).rev().filter(|level| size >> level & 1 == 1) {
            peaks.push(nodes.node(level, start >> level)?);
            start += 1 << level;
        }
        Ok(Self { size, peaks })
    }

    /// The number of leaves.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Appends a leaf and passes each new node to `store`, in storage order.
    pub fn push(&mut self, leaf: Hash, mut store: impl FnMut(&Hash)) {
        store(&leaf);
        let mut node = leaf;
        // Like adding 1 in binary: each trailing 1 bit is a peak to merge.
        for _ in 0..self.size.trailing_ones() {
            let left = self.peaks.pop().expect("one peak for each 1 bit in the size");
            node = node_hash(&left, &node);
            store(&node);
        }
        self.peaks.push(node);
        self.size += 1;
    }

    /// The root hash.
    pub fn root(&self) -> Hash {
        let merged =
            self.peaks.iter().rev().copied().reduce(|right, left| node_hash(&left, &right));
        merged.unwrap_or_else(empty_root)
    }
}

/// A tree held in memory.
#[derive(Clone, Debug, Default)]
pub struct MemoryTree {
    nodes: Vec<Hash>,
    frontier: Frontier,
}

impl MemoryTree {
    /// Appends a leaf.
    pub fn push(&mut self, leaf: Hash) {
        self.frontier.push(leaf, |node| self.nodes.push(*node));
    }

    /// The root hash.
    pub fn root(&self) -> Hash {
        self.frontier.root()
    }
}

impl Nodes for MemoryTree {
    fn node(&mut self, level: u32, index: u64) -> Result<Hash, Error> {
        let node = self.nodes.get(node_position(level, index) as usize);
        node.copied().ok_or(Error::OutOfRange { requested: index, size: self.frontier.size })
    }
}
