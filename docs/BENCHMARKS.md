# Benchmarks

Measured on 2026-12-24 with

```sh
cd bench && cargo run --release -- ~/.cache
```

- **Machine:** Intel Core i9-13900H laptop, 20 threads, 8 GB of memory given to WSL 2, otherwise idle
- **System:** Ubuntu 24.04 in WSL 2 on Windows 11, Linux 6.6, ext4 on a virtual disk
- **Compiler:** Rust 1.92, release profile with link-time optimisation

"First" is [`bench/src/original.rs`](../bench/src/original.rs), the first version of this project. Every time
is a median. The numbers of runs are in [`bench/src/main.rs`](../bench/src/main.rs).

## In memory: first version and current tree

| Entries | Build, first | Build, now | One proof, first | One proof, now | Verify, first | Verify, now | Proof hashes, first | now |
|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1000 | 442 µs | 198 µs | 194 µs | 0.51 µs | 2.61 µs | 0.90 µs | 10 | 10 |
| 10000 | 4.9 ms | 1.7 ms | 2.5 ms | 0.47 µs | 4.45 µs | 1.22 µs | 14 | 14 |
| 100000 | 53.6 ms | 17.1 ms | 24.5 ms | 0.87 µs | 3.87 µs | 1.34 µs | 17 | 17 |
| 1000000 | 542.4 ms | 191.6 ms | 265.0 ms | 0.98 µs | 7.09 µs | 1.49 µs | 20 | 20 |

## On disk, entries of 100 bytes

| Entries | Appends, 10,000 at a time | Open and prove one entry | Prove, already open | Consistency proof | Full audit | Disk space per entry |
|--:|--:|--:|--:|--:|--:|--:|
| 1000 | 30464 per second | 25 µs | 5.00 µs | 3.01 µs | 307 µs | 223 bytes |
| 10000 | 114409 per second | 26 µs | 5.40 µs | 3.81 µs | 3.6 ms | 223 bytes |
| 100000 | 165958 per second | 25 µs | 8.66 µs | 5.25 µs | 35.2 ms | 223 bytes |
| 1000000 | 84675 per second | 27 µs | 9.76 µs | 7.15 µs | 358.8 ms | 223 bytes |

## Durable appends, entries of 100 bytes

| Entries per append | Appends | Median time per append | Entries per second |
|--:|--:|--:|--:|
| 1 | 301 | 14.6 ms | 67 |
| 10 | 301 | 15.1 ms | 659 |
| 100 | 301 | 19.6 ms | 5085 |
| 1000 | 101 | 25.5 ms | 36042 |
| 10000 | 31 | 92.6 ms | 108975 |

## How to read these

- **Proofs** improved because nodes are now stored. The first version hashed the whole tree again for each one.
- **Building and checking** improved mostly because of the hash function: this processor has instructions for
  SHA-256 and none for Keccak-256. Do not credit the design with that.
- **Proof size** did not change. Both trees have the same height, and both hashes are 32 bytes.
- **Files are in the operating system's cache** in the second table. A proof from a cold disk needs one read
  for most of its hashes.
- **Durable appends** are dominated by three flushes, and depend on what else the drive is doing. Three
  runs on this machine gave 41, 80 and 67 single entries per second. The last one is shown here. A
  virtual disk is slower than the drive below it, and laptop drives are slower than server drives that can
  safely confirm a flush early.
- **Disk space** is the entry itself plus 123 bytes: salt, length, leaf hash, offset and two tree nodes.
