`src/original.rs` is the first version of this project, byte for byte as in commit `d82cde1`. CI compares it
with `original.sha256`, so do not run `cargo fmt` here. It is kept
to compare against:

- `cargo test` shows that it accepts the false proofs that the current verifier rejects.
- `cargo run --release -- <directory>` measures both versions. The directory should be on the disk
  whose flushes you want to measure, not on a RAM disk.

This is a separate workspace, so the first version's dependencies stay out of the real one.
