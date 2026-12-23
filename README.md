# merkle-tree-rust

A small Merkle tree library in Rust: build a root from a list of transactions, produce an inclusion proof for any leaf, and verify it. Hashes are Keccak-256, from Alloy's `alloy-primitives`.

```rust
use merkle_tree::{calc_root_hash, get_merkle_proof, hash_txn, verify_hash};

let leaves: Vec<_> = ["txn1", "txn2", "txn3", "txn4"].iter().map(|t| hash_txn(t)).collect();

let root = calc_root_hash(leaves.clone());
let proof = get_merkle_proof(leaves.clone(), 1);      // prove txn2 is in the tree

assert!(verify_hash(root, &proof, leaves[1], 1));     // needs only 2 hashes, not all 4 leaves
```

## How a proof works

To prove leaf B is in the tree, you only need the sibling hash at each level. The verifier rebuilds the path to the root and compares.

```text
                 Root
               /      \
       Hash(A+B)      Hash(C+D)  <- proof[1]
        /     \
   Hash(A)   Hash(B)  <- leaf being proved
      ^
   proof[0]

proof = [Hash(A), Hash(C+D)]
```

The leaf's index decides the order of hashing at each level: an even index means the sibling goes on the right, an odd index means it goes on the left. The index is halved on the way up.

## API

| Function | What it does |
|---|---|
| `hash_txn(txn: &str) -> B256` | Hashes a transaction into a leaf |
| `pair_hashes(left: B256, right: B256) -> B256` | Hashes two children into their parent |
| `calc_root_hash(leaves: Vec<B256>) -> B256` | Computes the root |
| `get_merkle_proof(leaves: Vec<B256>, index: usize) -> Vec<B256>` | Sibling hashes from the leaf up to the root |
| `verify_hash(root: B256, proof: &[B256], leaf: B256, index: usize) -> bool` | Checks a proof against a root |

## Tests

```bash
cargo test
```

The tests check every proof for every tree size from 1 to 33 leaves, and that a wrong leaf, a wrong index or a tampered proof is rejected.

## Limitations

- When a level has an odd number of nodes, the last one is paired with itself, as in Bitcoin. This means a list with its last leaf repeated can have the same root as the original list, so callers should also check the leaf count.
- Leaves and inner nodes are hashed the same way, with no domain separation.
- The tree is rebuilt for each proof instead of being kept in memory.
