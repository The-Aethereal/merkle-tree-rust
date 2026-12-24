//! RFC 9162 Merkle tree hashing and proof verification.
//!
//! Two rules rule out whole classes of false proof. Leaves and inner nodes are
//! hashed with different prefixes, so one can never pass for the other. And
//! every check takes the tree size, which fixes the exact shape of the proof.

use sha2::{Digest, Sha256};
use std::fmt;

/// A SHA-256 output.
pub type Hash = [u8; 32];

const LEAF_PREFIX: [u8; 1] = [0x00];
const NODE_PREFIX: [u8; 1] = [0x01];

/// The hash of a leaf.
///
/// It can only be made from the leaf's content, so an inner node or a root
/// cannot be handed to [`verify_inclusion`] by mistake or on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafHash(Hash);

impl LeafHash {
    /// Hashes a leaf: `SHA-256(0x00 || data)`.
    pub fn of(data: &[u8]) -> Self {
        Self::of_parts(&[data])
    }

    /// Hashes a leaf whose data is the concatenation of `parts`.
    pub(crate) fn of_parts(parts: &[&[u8]]) -> Self {
        let mut hasher = Sha256::new_with_prefix(LEAF_PREFIX);
        for part in parts {
            hasher.update(part);
        }
        Self(hasher.finalize().into())
    }

    /// The raw hash, for storing or for combining into parent nodes.
    pub fn to_hash(self) -> Hash {
        self.0
    }
}

/// Hashes two children into their parent: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new_with_prefix(NODE_PREFIX);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// The root of a tree with no leaves: the hash of the empty string.
pub fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

/// Why a proof was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// The leaf index is not below the tree size.
    IndexOutOfRange {
        /// The index that was claimed.
        index: u64,
        /// The size of the tree.
        size: u64,
    },
    /// The older tree is larger than the newer one.
    SizesReversed {
        /// The size claimed for the older tree.
        old: u64,
        /// The size claimed for the newer tree.
        new: u64,
    },
    /// The proof has too many or too few hashes for this position and size.
    WrongLength,
    /// The proof is well formed but leads to a different root.
    RootMismatch,
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfRange { index, size } => {
                write!(f, "index {index} does not exist in a tree of size {size}")
            }
            Self::SizesReversed { old, new } => {
                write!(f, "a tree of size {new} cannot extend one of size {old}")
            }
            Self::WrongLength => write!(f, "the proof has the wrong number of hashes"),
            Self::RootMismatch => write!(f, "the proof does not lead to the expected root hash"),
        }
    }
}

impl std::error::Error for ProofError {}

/// Checks that `leaf` is entry number `index` of the tree with this `size` and `root`.
///
/// This is RFC 9162, section 2.1.3.2.
pub fn verify_inclusion(
    leaf: LeafHash,
    index: u64,
    size: u64,
    proof: &[Hash],
    root: &Hash,
) -> Result<(), ProofError> {
    if index >= size {
        return Err(ProofError::IndexOutOfRange { index, size });
    }
    let mut path = Path { node: index, last: size - 1 };
    let mut hash = leaf.to_hash();
    for sibling in proof {
        hash = match path.climb()? {
            Side::Left => node_hash(sibling, &hash),
            Side::Right => node_hash(&hash, sibling),
        };
    }
    path.finish()?;
    expect_root(&hash, root)
}

/// Checks that the tree (`new_size`, `new_root`) only appended to (`old_size`, `old_root`).
///
/// This is RFC 9162, section 2.1.4.2, plus the two cases it leaves to the
/// caller: equal sizes, and an empty older tree. Both need an empty proof.
pub fn verify_consistency(
    old_size: u64,
    old_root: &Hash,
    new_size: u64,
    new_root: &Hash,
    proof: &[Hash],
) -> Result<(), ProofError> {
    if old_size > new_size {
        return Err(ProofError::SizesReversed { old: old_size, new: new_size });
    }
    if old_size == 0 || old_size == new_size {
        if !proof.is_empty() {
            return Err(ProofError::WrongLength);
        }
        if new_size == 0 {
            expect_root(new_root, &empty_root())?;
        }
        let expected = if old_size == 0 { &empty_root() } else { new_root };
        return expect_root(old_root, expected);
    }

    // Start from the largest complete subtree that ends the older tree. When
    // the older tree is itself complete, that subtree is its root, which the
    // verifier already has and the proof leaves out.
    let mut path = Path { node: old_size - 1, last: new_size - 1 };
    path.skip_while(|node| node % 2 == 1);
    let (start, rest) = if old_size.is_power_of_two() {
        (old_root, proof)
    } else {
        proof.split_first().ok_or(ProofError::WrongLength)?
    };

    let (mut old, mut new) = (*start, *start);
    for sibling in rest {
        match path.climb()? {
            Side::Left => {
                old = node_hash(sibling, &old);
                new = node_hash(sibling, &new);
            }
            // The sibling is to the right, so only the newer tree contains it.
            Side::Right => new = node_hash(&new, sibling),
        }
    }
    path.finish()?;
    expect_root(&old, old_root)?;
    expect_root(&new, new_root)
}

fn expect_root(actual: &Hash, expected: &Hash) -> Result<(), ProofError> {
    // Roots are public, so this comparison does not need to be constant time.
    if actual == expected { Ok(()) } else { Err(ProofError::RootMismatch) }
}

/// Which side of the current node its sibling is on.
enum Side {
    Left,
    Right,
}

/// A walk from a node to the root. `node` and `last` are the positions of the
/// current node and of the last node, both counted within the current level.
struct Path {
    node: u64,
    last: u64,
}

impl Path {
    /// Moves up to the next level at which this node has a sibling.
    fn climb(&mut self) -> Result<Side, ProofError> {
        if self.last == 0 {
            return Err(ProofError::WrongLength); // already at the root
        }
        let side = if self.node % 2 == 1 {
            Side::Left
        } else if self.node == self.last {
            // The last node of an odd level has no sibling. It moves up
            // unchanged until it becomes a right child.
            self.skip_while(|node| node % 2 == 0);
            Side::Left
        } else {
            Side::Right
        };
        self.up();
        Ok(side)
    }

    fn skip_while(&mut self, condition: impl Fn(u64) -> bool) {
        while self.node != 0 && condition(self.node) {
            self.up();
        }
    }

    fn up(&mut self) {
        self.node /= 2;
        self.last /= 2;
    }

    /// Checks that the walk ended exactly at the root.
    fn finish(&self) -> Result<(), ProofError> {
        if self.last == 0 { Ok(()) } else { Err(ProofError::WrongLength) }
    }
}
