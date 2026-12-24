//! Each test states what a sound verifier must do. Against the first version of
//! this crate every one of them fails: these are proofs of things that are false.

use alloy_primitives::B256;
use merkle_tree::{calc_root_hash, get_merkle_proof, hash_txn, pair_hashes, verify_hash};

fn leaves(n: usize) -> Vec<B256> {
    (0..n).map(|i| hash_txn(&format!("txn{i}"))).collect()
}

#[test]
fn index_high_bits_are_checked() {
    let l = leaves(8);
    let (root, proof) = (calc_root_hash(l.clone()), get_merkle_proof(l.clone(), 5));
    for wrong in [13, 21, 8005] {
        assert!(!verify_hash(root, &proof, l[5], wrong), "leaf 5 accepted at {wrong}");
    }
}

#[test]
fn index_past_the_end_is_rejected() {
    let l = leaves(3);
    let (root, proof) = (calc_root_hash(l.clone()), get_merkle_proof(l.clone(), 2));
    assert!(!verify_hash(root, &proof, l[2], 3), "index 3 of a 3-leaf tree");
}

#[test]
fn repeating_the_last_leaf_changes_the_root() {
    let abc = leaves(3);
    let abcc = [abc.clone(), vec![abc[2]]].concat();
    assert_ne!(calc_root_hash(abc), calc_root_hash(abcc));
}

#[test]
fn inner_node_is_not_a_leaf() {
    let l = leaves(4);
    let (root, inner) = (calc_root_hash(l.clone()), pair_hashes(l[0], l[1]));
    let proof = [pair_hashes(l[2], l[3])];
    assert!(!verify_hash(root, &proof, inner, 0), "inner node accepted as leaf 0");
}

#[test]
fn root_is_not_a_leaf() {
    let root = calc_root_hash(leaves(8));
    for index in [0, 7, 1_000_000] {
        assert!(!verify_hash(root, &[], root, index), "root accepted at {index}");
    }
}

#[test]
fn empty_tree_does_not_panic() {
    calc_root_hash(Vec::new());
}

#[test]
fn out_of_range_index_does_not_panic() {
    get_merkle_proof(leaves(4), 4);
}
