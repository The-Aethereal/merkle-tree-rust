//! The tree and its proofs against an independent implementation.

use counterfoil::Error;
use counterfoil::tree::{
    Frontier, MemoryTree, Nodes, node_count, node_position, prove_consistency, prove_inclusion,
    root,
};
use counterfoil_verify::merkle::{Hash, LeafHash, verify_consistency, verify_inclusion};
use ct_merkle::mem_backed_tree::MemoryBackedTree;
use sha2::Sha256;

fn entry(i: u64) -> Vec<u8> {
    format!("entry {i}").into_bytes()
}

fn leaf(i: u64) -> LeafHash {
    LeafHash::of(&entry(i))
}

/// Roots and proofs are byte for byte those of `ct-merkle`, for every tree up to
/// 130 leaves, every index, and every earlier size. One tree serves all sizes,
/// so this also covers proofs for states the log has since grown past.
#[test]
fn matches_an_independent_implementation() {
    const MAX: u64 = 130;
    let mut ours = MemoryTree::default();
    (0..MAX).for_each(|i| ours.push(leaf(i).to_hash()));

    let mut theirs = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    for size in 0..=MAX {
        let new_root = root(&mut ours, size).unwrap();
        assert_eq!(new_root.as_slice(), theirs.root().as_bytes().as_slice(), "root of {size}");
        for index in 0..size {
            let proof = prove_inclusion(&mut ours, index, size).unwrap();
            let expected = theirs.prove_inclusion(index as usize);
            assert_eq!(proof.as_flattened(), expected.as_bytes(), "{index} in {size}");
            verify_inclusion(leaf(index), index, size, &proof, &new_root).unwrap();
        }
        for old in 0..=size {
            let proof = prove_consistency(&mut ours, old, size).unwrap();
            if old > 0 && old < size {
                let expected = theirs.prove_consistency((size - old) as usize);
                assert_eq!(proof.as_flattened(), expected.as_bytes(), "{old} to {size}");
            }
            let old_root = root(&mut ours, old).unwrap();
            verify_consistency(old, &old_root, size, &new_root, &proof).unwrap();
        }
        theirs.push(entry(size));
    }
}

#[test]
fn positions_are_the_order_of_writing() {
    let (mut frontier, mut written) = (Frontier::default(), 0);
    for leaf_index in 0..1000 {
        let mut level = 0;
        frontier.push(leaf(leaf_index).to_hash(), |_| {
            assert_eq!(node_position(level, leaf_index >> level), written);
            level += 1;
            written += 1;
        });
        assert_eq!(node_count(leaf_index + 1), written);
    }
}

#[test]
fn out_of_range_requests_are_errors() {
    let mut tree = MemoryTree::default();
    assert!(matches!(prove_inclusion(&mut tree, 0, 0), Err(Error::OutOfRange { .. })));
    (0..5).for_each(|i| tree.push(leaf(i).to_hash()));
    assert!(matches!(prove_inclusion(&mut tree, 5, 5), Err(Error::OutOfRange { .. })));
    assert!(matches!(prove_inclusion(&mut tree, 0, 6), Err(Error::OutOfRange { .. })));
    assert!(matches!(prove_consistency(&mut tree, 6, 5), Err(Error::OutOfRange { .. })));
    assert!(matches!(prove_consistency(&mut tree, 2, 9), Err(Error::OutOfRange { .. })));
}

/// A tree of any size, all of whose nodes are zero, that counts reads.
struct Counter(u32);

impl Nodes for Counter {
    fn node(&mut self, _: u32, _: u64) -> Result<Hash, Error> {
        self.0 += 1;
        Ok([0; 32])
    }
}

#[test]
fn proofs_take_logarithmically_many_reads() {
    for log2 in 1..50 {
        for size in [(1 << log2) - 1, 1 << log2, (1 << log2) + 1, (1 << log2) / 3 * 2 + 1] {
            for index in [0, size / 3, size / 2, size - 1] {
                let mut reads = Counter(0);
                prove_inclusion(&mut reads, index, size).unwrap();
                assert!(reads.0 <= 2 * (log2 + 1), "{} reads for {index} in {size}", reads.0);
                let mut reads = Counter(0);
                prove_consistency(&mut reads, index, size).unwrap();
                assert!(reads.0 <= 2 * (log2 + 1), "{} reads for {index} to {size}", reads.0);
            }
        }
    }
}
