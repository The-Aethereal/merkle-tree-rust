//! The proof verifier against published probes and an independent implementation.

use counterfoil_verify::merkle::{
    Hash, LeafHash, empty_root, node_hash, verify_consistency, verify_inclusion,
};
use counterfoil_verify::note::decode_hash;
use ct_merkle::mem_backed_tree::MemoryBackedTree;
use proptest::prelude::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};

type Tree = MemoryBackedTree<Sha256, Vec<u8>>;

/// The inputs behind the published probes and roots.
const INPUTS: [&[u8]; 8] = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    b"\x50\x51\x52\x53\x54\x55\x56\x57",
    b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
];

fn hex(text: &str) -> Hash {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn published_hashes() {
    let leaf = |i: usize| LeafHash::of(INPUTS[i]).to_hash();
    assert_eq!(
        empty_root(),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(leaf(0), hex("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"));
    assert_eq!(leaf(7), hex("46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1"));
    let two = node_hash(&leaf(0), &leaf(1));
    assert_eq!(two, hex("fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"));
    // The root for three leaves: the odd leaf is not duplicated.
    assert_eq!(
        node_hash(&two, &leaf(2)),
        hex("aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77")
    );
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InclusionProbe {
    leaf_idx: u64,
    tree_size: u64,
    root: Option<String>,
    leaf_hash: Option<String>,
    proof: Option<Vec<String>>,
    desc: String,
    want_err: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConsistencyProbe {
    size1: u64,
    size2: u64,
    root1: Option<String>,
    root2: Option<String>,
    proof: Option<Vec<String>>,
    desc: String,
    want_err: bool,
}

fn parse_hash(text: Option<String>) -> Option<Hash> {
    decode_hash(&text?).ok()
}

/// Some probes use text such as "don't care 1" as a root. Its SHA-256 stands in
/// for it, which keeps equal roots equal and different ones different.
fn parse_root(text: Option<String>) -> Hash {
    let text = text.unwrap_or_default();
    decode_hash(&text).unwrap_or_else(|_| Sha256::digest(text).into())
}

fn parse_proof(proof: Option<Vec<String>>) -> Option<Vec<Hash>> {
    proof.unwrap_or_default().into_iter().map(|hash| parse_hash(Some(hash))).collect()
}

/// Runs one probe. `None` means the types cannot even express the bad input,
/// such as a 31-byte hash or a leaf hash that is not the hash of any leaf.
fn run_inclusion(probe: InclusionProbe) -> Option<bool> {
    let claimed = parse_hash(probe.leaf_hash)?;
    let leaf = INPUTS.map(LeafHash::of).into_iter().find(|leaf| leaf.to_hash() == claimed)?;
    let (proof, root) = (parse_proof(probe.proof)?, parse_root(probe.root));
    Some(verify_inclusion(leaf, probe.leaf_idx, probe.tree_size, &proof, &root).is_ok())
}

fn run_consistency(probe: ConsistencyProbe) -> Option<bool> {
    let (root1, root2) = (parse_root(probe.root1), parse_root(probe.root2));
    let proof = parse_proof(probe.proof)?;
    Some(verify_consistency(probe.size1, &root1, probe.size2, &root2, &proof).is_ok())
}

#[test]
fn published_inclusion_probes() {
    let probes: Vec<InclusionProbe> =
        serde_json::from_str(include_str!("data/inclusion.json")).unwrap();
    let (mut run, mut inexpressible) = (0, 0);
    for probe in probes {
        let (want, desc) = (!probe.want_err, probe.desc.clone());
        match run_inclusion(probe) {
            Some(accepted) => {
                run += 1;
                assert_eq!(accepted, want, "{desc}");
            }
            None => inexpressible += 1,
        }
    }
    // The rest give a leaf hash without its leaf, or a proof hash that is not 32
    // bytes long. `LeafHash` and `Hash` cannot hold either.
    assert_eq!((run, inexpressible), (67, 31));
}

#[test]
fn published_consistency_probes() {
    let probes: Vec<ConsistencyProbe> =
        serde_json::from_str(include_str!("data/consistency.json")).unwrap();
    let (mut run, mut inexpressible) = (0, 0);
    for probe in probes {
        // The one deliberate difference: the Go library refuses to compare with
        // an empty tree, while https://c2sp.org/tlog-witness requires it.
        let from_empty = probe.desc == "size1 is zero and size2 is not zero";
        let (want, desc) = (!probe.want_err || from_empty, probe.desc.clone());
        match run_consistency(probe) {
            Some(accepted) => {
                run += 1;
                assert_eq!(accepted, want, "{desc}");
            }
            None => inexpressible += 1,
        }
    }
    assert_eq!((run, inexpressible), (90, 8));
}

fn entry(i: u64) -> Vec<u8> {
    format!("entry {i}").into_bytes()
}

fn tree(size: u64) -> (Tree, Hash) {
    let mut tree = Tree::new();
    (0..size).for_each(|i| tree.push(entry(i)));
    let root = (*tree.root().as_bytes()).into();
    (tree, root)
}

fn hashes(proof: &[u8]) -> Vec<Hash> {
    proof.as_chunks().0.to_vec()
}

/// Every proof for every tree of up to 70 leaves is accepted for exactly one
/// claim: the right entry, at the right index, in a tree of the right size.
#[test]
fn inclusion_accepts_only_the_true_claim() {
    const MAX: u64 = 70;
    for size in 1..=MAX {
        let (tree, root) = tree(size);
        for index in 0..size {
            let proof = hashes(tree.prove_inclusion(index as usize).as_bytes());
            let leaf = LeafHash::of(&entry(index));
            for other in 0..=MAX + 1 {
                let as_index = verify_inclusion(leaf, other, size, &proof, &root);
                assert_eq!(as_index.is_ok(), other == index, "{index}/{size} as index {other}");
                let entry = LeafHash::of(&entry(other));
                let as_entry = verify_inclusion(entry, index, size, &proof, &root);
                assert_eq!(as_entry.is_ok(), other == index, "{index}/{size} as entry {other}");
            }
        }
    }
}

/// Why a root must never be trusted without its size: the proof that "c" is
/// entry 2 of 3 is, hash for hash, also a proof that it is entry 1 of 2. This is
/// a property of RFC 9162, not a bug. Checkpoints sign both numbers together,
/// and `every_one_byte_change_is_rejected` in `receipt.rs` covers changing one.
#[test]
fn a_root_means_nothing_without_its_size() {
    let (tree, root) = tree(3);
    let (proof, leaf) = (hashes(tree.prove_inclusion(2).as_bytes()), LeafHash::of(&entry(2)));
    assert_eq!(verify_inclusion(leaf, 2, 3, &proof, &root), Ok(()));
    assert_eq!(verify_inclusion(leaf, 1, 2, &proof, &root), Ok(()));
}

#[test]
fn consistency_accepts_every_true_extension() {
    for new in 0..=130 {
        let (new_tree, new_root) = tree(new);
        for old in 0..=new {
            let old_root = tree(old).1;
            // ct-merkle leaves these two trivial cases to its caller.
            let proof = if old == 0 || old == new {
                Vec::new()
            } else {
                hashes(new_tree.prove_consistency((new - old) as usize).as_bytes())
            };
            let check = |old, root: &Hash, new, proof: &[Hash]| {
                verify_consistency(old, root, new, &new_root, proof).is_ok()
            };
            assert!(check(old, &old_root, new, &proof), "{old} -> {new}");
            assert!(!check(old, &[7; 32], new, &proof), "{old} -> {new} with another old root");
            for i in 0..proof.len() {
                let mut bad = proof.clone();
                bad[i][0] ^= 1;
                assert!(!check(old, &old_root, new, &bad), "{old} -> {new}, hash {i} changed");
                assert!(!check(old, &old_root, new, &proof[..i]), "{old} -> {new}, cut at {i}");
            }
            let longer = [proof.clone(), vec![new_root]].concat();
            assert!(!check(old, &old_root, new, &longer), "{old} -> {new}, extra hash");
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..Default::default() })]

    /// Changing any single bit of a proof or root makes it invalid.
    #[test]
    fn any_changed_bit_is_rejected(
        size in 1u64..600, pick in any::<prop::sample::Index>(),
        at in any::<prop::sample::Index>(), bit in 0u32..8,
    ) {
        let (tree, root) = tree(size);
        let index = pick.index(size as usize) as u64;
        let mut bytes = tree.prove_inclusion(index as usize).as_bytes().to_vec();
        bytes.extend(root);
        let at = at.index(bytes.len());
        bytes[at] ^= 1 << bit;
        let mut proof = hashes(&bytes);
        let root = proof.pop().unwrap();
        let leaf = LeafHash::of(&entry(index));
        prop_assert!(verify_inclusion(leaf, index, size, &proof, &root).is_err());
    }

    /// Arbitrary input never panics, even at the limits of `u64`.
    #[test]
    fn arbitrary_input_does_not_panic(
        a in any::<u64>(), b in any::<u64>(), root in any::<Hash>(),
        proof in prop::collection::vec(any::<Hash>(), 0..70),
    ) {
        for (a, b) in [(a, b), (a, u64::MAX), (u64::MAX - 1, u64::MAX), (1 << 63, u64::MAX)] {
            prop_assert!(verify_inclusion(LeafHash::of(b"x"), a, b, &proof, &root).is_err());
            prop_assert!(verify_consistency(a, &root, b, &[0; 32], &proof).is_err());
        }
    }
}
