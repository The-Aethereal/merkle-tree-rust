//! Changes to genuine proofs, compared with the only claim that is true.
#![no_main]
use counterfoil::tree::{MemoryTree, prove_consistency, prove_inclusion, root};
use counterfoil_verify::merkle::{LeafHash, verify_consistency, verify_inclusion};
use libfuzzer_sys::fuzz_target;

type Input = (u8, u8, u64, bool, Vec<(u8, u8)>, i8);

fuzz_target!(|input: Input| {
    let (size, index, claimed, consistency, flips, longer) = input;
    let size = u64::from(size) + 1;
    let index = u64::from(index) % size;
    let mut tree = MemoryTree::default();
    let leaf = |i: u64| LeafHash::of(&i.to_le_bytes());
    (0..size).for_each(|i| tree.push(leaf(i).to_hash()));
    let new_root = tree.root();

    let genuine = if consistency {
        prove_consistency(&mut tree, index, size).unwrap()
    } else {
        prove_inclusion(&mut tree, index, size).unwrap()
    };
    let mut proof = genuine.clone();
    let len = proof.len().saturating_add_signed(isize::from(longer) % 3);
    proof.resize(len, new_root);
    for (at, bits) in flips {
        if let Some(byte) = proof.as_flattened_mut().get_mut(usize::from(at)) {
            *byte ^= bits;
        }
    }

    let (accepted, unchanged) = if consistency {
        let old_root = root(&mut tree, index).unwrap();
        let accepted = verify_consistency(claimed, &old_root, size, &new_root, &proof).is_ok();
        (accepted, claimed == index && proof == genuine)
    } else {
        let accepted = verify_inclusion(leaf(index), claimed, size, &proof, &new_root).is_ok();
        (accepted, claimed == index && proof == genuine)
    };
    assert_eq!(accepted, unchanged, "claim {claimed}, truth {index} of {size}");
});
