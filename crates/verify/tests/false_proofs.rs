//! The false proofs that the first version of this crate accepted.
//!
//! The same attacks run against that first version in `bench/tests`, where they
//! all succeed. That is the evidence that these tests can fail.

use counterfoil_verify::merkle::{Hash, LeafHash, node_hash, verify_inclusion};
use ct_merkle::mem_backed_tree::MemoryBackedTree;
use sha2::Sha256;

type Tree = MemoryBackedTree<Sha256, Vec<u8>>;

fn tree(entries: &[&str]) -> (Tree, Hash) {
    let mut tree = Tree::new();
    entries.iter().for_each(|entry| tree.push(entry.as_bytes().to_vec()));
    let root = root(&tree);
    (tree, root)
}

fn root(tree: &Tree) -> Hash {
    (*tree.root().as_bytes()).into()
}

fn proof(tree: &Tree, index: usize) -> Vec<Hash> {
    tree.prove_inclusion(index).as_bytes().as_chunks().0.to_vec()
}

fn leaf(entry: &str) -> LeafHash {
    LeafHash::of(entry.as_bytes())
}

const EIGHT: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

#[test]
fn index_high_bits_are_checked() {
    let (tree, root) = tree(&EIGHT);
    let proof = proof(&tree, 5);
    assert_eq!(verify_inclusion(leaf("f"), 5, 8, &proof, &root), Ok(()));
    for wrong in [13, 21, 8005, 5 + (1 << 63)] {
        assert!(verify_inclusion(leaf("f"), wrong, 8, &proof, &root).is_err(), "{wrong}");
    }
}

#[test]
fn index_past_the_end_is_rejected() {
    let (tree, root) = tree(&["a", "b", "c"]);
    let proof = proof(&tree, 2);
    assert_eq!(verify_inclusion(leaf("c"), 2, 3, &proof, &root), Ok(()));
    assert!(verify_inclusion(leaf("c"), 3, 3, &proof, &root).is_err());
}

#[test]
fn repeating_the_last_leaf_changes_the_root() {
    assert_ne!(tree(&["a", "b", "c"]).1, tree(&["a", "b", "c", "c"]).1);
}

#[test]
fn inner_node_is_not_a_leaf() {
    // `LeafHash` cannot hold an inner node, so the closest an attacker can get
    // is an entry whose bytes are the two child hashes.
    let (_, root) = tree(&["a", "b", "c", "d"]);
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|entry| leaf(entry).to_hash());
    let (inner, sibling) = (node_hash(&a, &b), node_hash(&c, &d));
    assert_eq!(node_hash(&inner, &sibling), root);
    let forged = LeafHash::of(&[a, b].concat());
    for size in 1..=8 {
        for index in 0..size {
            assert!(verify_inclusion(forged, index, size, &[sibling], &root).is_err());
        }
    }
}

#[test]
fn root_is_not_a_leaf() {
    let (tree, root) = tree(&EIGHT);
    let left = tree.prove_inclusion(7).as_bytes().last_chunk::<32>().unwrap().to_vec();
    let right = tree.prove_inclusion(0).as_bytes().last_chunk::<32>().unwrap().to_vec();
    let forged = LeafHash::of(&[left, right].concat());
    for size in 1..=8 {
        for index in [0, 7, 1_000_000] {
            assert!(verify_inclusion(forged, index, size, &[], &root).is_err());
        }
    }
}

#[test]
fn empty_tree_and_out_of_range_index_are_errors() {
    let empty = counterfoil_verify::merkle::empty_root();
    assert!(verify_inclusion(leaf("a"), 0, 0, &[], &empty).is_err());
    assert!(verify_inclusion(leaf("a"), u64::MAX, 1, &[], &leaf("a").to_hash()).is_err());
}
