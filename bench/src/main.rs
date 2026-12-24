//! Measures the first version, the tree in memory and the log on disk.
//!
//!     cargo run --release -- <directory on the disk to measure>
//!
//! Prints Markdown. Every time is the median of the stated number of runs.

use counterfoil::audit::audit;
use counterfoil::store::{Reader, Writer};
use counterfoil::tree::{MemoryTree, prove_inclusion};
use counterfoil_verify::Checkpoint;
use counterfoil_verify::merkle::{LeafHash, verify_inclusion};
use std::hint::black_box;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const SIZES: [u64; 4] = [1_000, 10_000, 100_000, 1_000_000];
const ENTRY_LEN: usize = 100;

fn entry(i: u64) -> String {
    format!("{:<ENTRY_LEN$}", format!("{{\"n\":{i}}}"))
}

/// The median time of `runs` calls.
fn median<T>(runs: u32, mut f: impl FnMut(u32) -> T) -> Duration {
    let mut times: Vec<_> = (0..runs)
        .map(|run| {
            let start = Instant::now();
            black_box(f(run));
            start.elapsed()
        })
        .collect();
    times.sort();
    times[times.len() / 2]
}

fn show(time: Duration) -> String {
    let us = time.as_secs_f64() * 1e6;
    match us {
        ..10.0 => format!("{us:.2} µs"),
        ..1_000.0 => format!("{us:.0} µs"),
        ..1_000_000.0 => format!("{:.1} ms", us / 1e3),
        _ => format!("{:.2} s", us / 1e6),
    }
}

/// Spreads runs over the whole log.
fn pick(run: u32, size: u64) -> u64 {
    (u64::from(run) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) % size
}

fn main() {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: counterfoil-bench <directory>"),
    );
    let dir = dir.join(format!("counterfoil-bench-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    in_memory();
    on_disk(&dir);
    durable_appends(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
}

fn in_memory() {
    println!("### In memory: first version and current tree\n");
    println!(
        "| Entries | Build, first | Build, now | One proof, first | One proof, now | Verify, first | Verify, now | Proof hashes, first | now |"
    );
    println!("|--:|--:|--:|--:|--:|--:|--:|--:|--:|");
    for size in SIZES {
        let entries: Vec<_> = (0..size).map(entry).collect();
        let runs = if size > 100_000 { 5 } else { 15 };

        let hash_old = || {
            entries
                .iter()
                .map(|e| original::hash_txn(e))
                .collect::<Vec<_>>()
        };
        let build_old = median(runs, |_| original::calc_root_hash(hash_old()));
        let (leaves, root_old) = (hash_old(), original::calc_root_hash(hash_old()));
        // The copy of the leaves is part of the first version's interface, but
        // it is made in advance here, so only its real work is measured.
        let mut copies = vec![leaves.clone(); runs as usize];
        let prove_old = median(runs, |run| {
            original::get_merkle_proof(copies.pop().unwrap(), pick(run, size) as usize)
        });
        let index = size as usize / 3;
        let proof_old = original::get_merkle_proof(leaves.clone(), index);
        let verify_old = median(1001, |_| {
            assert!(original::verify_hash(
                root_old,
                &proof_old,
                leaves[index],
                index
            ));
        });

        let build = || {
            let mut tree = MemoryTree::default();
            entries
                .iter()
                .for_each(|e| tree.push(LeafHash::of(e.as_bytes()).to_hash()));
            tree
        };
        let build_new = median(runs, |_| build().root());
        let mut tree = build();
        let prove_new = median(1001, |run| {
            prove_inclusion(&mut tree, pick(run, size), size).unwrap()
        });
        let (root, index) = (tree.root(), size / 3);
        let proof = prove_inclusion(&mut tree, index, size).unwrap();
        let leaf = LeafHash::of(entries[index as usize].as_bytes());
        let verify_new = median(1001, |_| {
            verify_inclusion(leaf, index, size, &proof, &root).unwrap()
        });

        println!(
            "| {size} | {} | {} | {} | {} | {} | {} | {} | {} |",
            show(build_old),
            show(build_new),
            show(prove_old),
            show(prove_new),
            show(verify_old),
            show(verify_new),
            proof_old.len(),
            proof.len(),
        );
    }
}

fn on_disk(dir: &std::path::Path) {
    println!("\n### On disk, entries of {ENTRY_LEN} bytes\n");
    println!(
        "| Entries | Appends, 10,000 at a time | Open and prove one entry | Prove, already open | Consistency proof | Full audit | Disk space per entry |"
    );
    println!("|--:|--:|--:|--:|--:|--:|--:|");
    for size in SIZES {
        let log = dir.join(format!("log-{size}"));
        let mut writer = Writer::create(&log).unwrap();
        let started = Instant::now();
        for start in (0..size).step_by(10_000) {
            let batch: Vec<_> = (start..size.min(start + 10_000)).map(entry).collect();
            writer.append(&batch).unwrap();
        }
        let rate = size as f64 / started.elapsed().as_secs_f64();
        let root = writer.root();
        drop(writer);
        let prove = |reader: &mut Reader, run| {
            let index = pick(run, size);
            (
                reader.entry(index).unwrap(),
                reader.prove_inclusion(index, size).unwrap(),
            )
        };
        let cold = median(201, |run| prove(&mut Reader::open(&log).unwrap(), run));
        let mut reader = Reader::open(&log).unwrap();
        let warm = median(1001, |run| prove(&mut reader, run));
        let consistency = median(1001, |run| {
            reader.prove_consistency(pick(run, size), size).unwrap()
        });
        let checkpoint = Checkpoint {
            origin: "bench".into(),
            size,
            root,
        };
        let audited = median(3, |_| assert!(audit(&log, &checkpoint).unwrap().is_clean()));
        let bytes: u64 = ["entries", "tree"]
            .iter()
            .map(|f| log.join(f).metadata().unwrap().len())
            .sum();
        println!(
            "| {size} | {rate:.0} per second | {} | {} | {} | {} | {} bytes |",
            show(cold),
            show(warm),
            show(consistency),
            show(audited),
            bytes / size
        );
    }
}

fn durable_appends(dir: &std::path::Path) {
    println!("\n### Durable appends, entries of {ENTRY_LEN} bytes\n");
    println!("| Entries per append | Appends | Median time per append | Entries per second |");
    println!("|--:|--:|--:|--:|");
    for (batch_len, runs) in [(1, 301), (10, 301), (100, 301), (1_000, 101), (10_000, 31)] {
        let log = dir.join(format!("append-{batch_len}"));
        let mut writer = Writer::create(&log).unwrap();
        let batch: Vec<_> = (0..batch_len).map(entry).collect();
        let start = Instant::now();
        let time = median(runs, |_| writer.append(&batch).unwrap());
        let rate = (batch_len * u64::from(runs)) as f64 / start.elapsed().as_secs_f64();
        println!("| {batch_len} | {runs} | {} | {rate:.0} |", show(time));
    }
}
