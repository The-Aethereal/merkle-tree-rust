use alloy_primitives::{B256, keccak256};

/// Hash a transaction into a leaf.
pub fn hash_txn(txn: &str) -> B256 {
    keccak256(txn.as_bytes())
}

/// Hash two child nodes into their parent.
pub fn pair_hashes(hash_1: B256, hash_2: B256) -> B256 {
    // Merkle trees concatenate raw bytes, not hex strings.
    let mut buffer = [0u8; 64];
    buffer[..32].copy_from_slice(hash_1.as_slice());
    buffer[32..].copy_from_slice(hash_2.as_slice());
    keccak256(buffer)
}

/// Build the level above `prev_level`. An odd last node is paired with itself.
pub fn next_level(prev_level: &[B256]) -> Vec<B256> {
    prev_level
        .chunks(2)
        .map(|pair| pair_hashes(pair[0], *pair.last().unwrap()))
        .collect()
}

/// Reduce the leaves to a single root, one level at a time.
///
/// Panics if `leaf_nodes` is empty, since an empty tree has no root.
pub fn calc_root_hash(leaf_nodes: Vec<B256>) -> B256 {
    assert!(!leaf_nodes.is_empty(), "a Merkle tree needs at least one leaf");

    let mut level = leaf_nodes;
    while level.len() > 1 {
        level = next_level(&level);
    }
    level[0]
}

/// Collect the sibling hash at every level on the path from leaf `index` to the root.
///
/// Panics if `index` is out of range.
pub fn get_merkle_proof(leaf_nodes: Vec<B256>, mut index: usize) -> Vec<B256> {
    assert!(index < leaf_nodes.len(), "leaf index out of range");

    let mut level = leaf_nodes;
    let mut merkle_proof = Vec::new();
    while level.len() > 1 {
        // Even nodes have their sibling on the right, odd nodes on the left.
        // The last node of an odd level is its own sibling.
        let sibling = level.get(index ^ 1).unwrap_or(&level[index]);
        merkle_proof.push(*sibling);

        level = next_level(&level);
        index /= 2; // position of the parent in the next level
    }
    merkle_proof
}

/// Recompute the root from one leaf and its proof, and compare it with `root_hash`.
pub fn verify_hash(root_hash: B256, merkle_proof: &[B256], leaf_hash: B256, mut index: usize) -> bool {
    let mut hash = leaf_hash;
    for sibling in merkle_proof {
        hash = if index % 2 == 0 {
            pair_hashes(hash, *sibling)
        } else {
            pair_hashes(*sibling, hash)
        };
        index /= 2;
    }
    hash == root_hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<B256> {
        (0..n).map(|i| hash_txn(&format!("txn{i}"))).collect()
    }

    #[test]
    fn root_of_four_leaves_matches_manual_hashing() {
        let l = leaves(4);
        let expected = pair_hashes(pair_hashes(l[0], l[1]), pair_hashes(l[2], l[3]));
        assert_eq!(calc_root_hash(l), expected);
    }

    #[test]
    fn single_leaf_is_its_own_root() {
        let l = leaves(1);
        assert_eq!(calc_root_hash(l.clone()), l[0]);
        assert!(verify_hash(l[0], &[], l[0], 0));
    }

    #[test]
    fn odd_last_leaf_is_paired_with_itself() {
        let l = leaves(3);
        let expected = pair_hashes(pair_hashes(l[0], l[1]), pair_hashes(l[2], l[2]));
        assert_eq!(calc_root_hash(l), expected);
    }

    #[test]
    fn every_proof_verifies_for_every_tree_size() {
        for n in 1..=33 {
            let l = leaves(n);
            let root = calc_root_hash(l.clone());
            for (i, leaf) in l.iter().enumerate() {
                let proof = get_merkle_proof(l.clone(), i);
                assert!(verify_hash(root, &proof, *leaf, i), "n={n}, i={i}");
            }
        }
    }

    #[test]
    fn wrong_leaf_index_or_proof_is_rejected() {
        let l = leaves(8);
        let root = calc_root_hash(l.clone());
        let mut proof = get_merkle_proof(l.clone(), 5);
        assert!(!verify_hash(root, &proof, l[4], 5));
        assert!(!verify_hash(root, &proof, l[5], 4));
        proof[1] = hash_txn("tampered");
        assert!(!verify_hash(root, &proof, l[5], 5));
    }
}
