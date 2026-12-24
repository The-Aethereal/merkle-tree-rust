//! The false proofs, run against the first version, which accepts every one.
//!
//! `crates/verify/tests/false_proofs.rs` runs the same attacks against the
//! current verifier, which rejects them. Together they show that those tests
//! are able to fail.

use alloy_primitives::B256;
use original::{calc_root_hash, get_merkle_proof, hash_txn, pair_hashes, verify_hash};

fn leaves(n: usize) -> Vec<B256> {
    (0..n).map(|i| hash_txn(&format!("txn{i}"))).collect()
}

#[test]
fn index_high_bits_are_ignored() {
    let l = leaves(8);
    let (root, proof) = (calc_root_hash(l.clone()), get_merkle_proof(l.clone(), 5));
    for wrong in [13, 21, 8005] {
        assert!(verify_hash(root, &proof, l[5], wrong));
    }
}

#[test]
fn index_past_the_end_is_accepted() {
    let l = leaves(3);
    let (root, proof) = (calc_root_hash(l.clone()), get_merkle_proof(l.clone(), 2));
    assert!(verify_hash(root, &proof, l[2], 3));
}

#[test]
fn repeating_the_last_leaf_keeps_the_root() {
    let abc = leaves(3);
    let abcc = [abc.clone(), vec![abc[2]]].concat();
    assert_eq!(calc_root_hash(abc), calc_root_hash(abcc));
}

#[test]
fn inner_node_is_accepted_as_a_leaf() {
    let l = leaves(4);
    let root = calc_root_hash(l.clone());
    let (inner, sibling) = (pair_hashes(l[0], l[1]), pair_hashes(l[2], l[3]));
    assert!(verify_hash(root, &[sibling], inner, 0));
}

#[test]
fn root_is_accepted_as_a_leaf() {
    let root = calc_root_hash(leaves(8));
    for index in [0, 7, 1_000_000] {
        assert!(verify_hash(root, &[], root, index));
    }
}

#[test]
#[should_panic(expected = "at least one leaf")]
fn empty_tree_panics() {
    calc_root_hash(Vec::new());
}

#[test]
#[should_panic(expected = "out of range")]
fn out_of_range_index_panics() {
    get_merkle_proof(leaves(4), 4);
}
