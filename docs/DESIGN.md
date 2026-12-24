# Design

## Formats

Everything that leaves the machine uses a published format, so other tools can read it.

| What | Format |
|---|---|
| Tree, inclusion and consistency proofs | [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html), section 2.1, with SHA-256 |
| Checkpoint | [C2SP checkpoint](https://c2sp.org/tlog-checkpoint) in a [signed note](https://c2sp.org/signed-note) |
| Cosignature | [C2SP cosignature/v1](https://c2sp.org/tlog-cosignature), Ed25519 |
| Witness request and reply | The bodies of [C2SP `add-checkpoint`](https://c2sp.org/tlog-witness), without HTTP |
| Receipt | [C2SP tlog-proof](https://c2sp.org/tlog-proof) |
| Secret key | The one-line format of Go's `golang.org/x/mod/sumdb/note` |

Two things are specific to Counterfoil. The data of a leaf is `salt || entry`, with a 16-byte salt.
And the `extra` line of a receipt holds `counterfoil-entry-v1\n || salt || entry`. The specification
warns that `extra` is not authenticated. That is not a problem here, because the leaf hash is computed
from it: a changed `extra` leads to a different root.

Checkpoints may have extra lines according to the specification, which advises against them.
Counterfoil refuses them, so that nobody can sign something a verifier is not shown.

## Files of a log

```text
entries   for each entry: length (4 bytes) || salt (16) || data || leaf hash (32)
tree      for each leaf:  offset of its entry (8 bytes) || the nodes it completes (32 each)
commit    two slots, at 0 and 4096: size || length of entries || root || SHA-256 of those three
checkpoint, and the empty files lock and checkpoint.lock
```

`entries` is the log. `tree` can be rebuilt from it. `commit` says how much of both is durable.

Only complete subtrees are stored, in the order they are completed. They never change afterwards, so
`tree` only ever grows. The position of any node follows from a formula, so there is no index.

## Decisions

### Flush the data, then a commit record

An append writes `entries` and `tree`, flushes both, then writes and flushes `commit`.

*Alternative:* one file and one flush, with a checksum on each batch. That would be up to three times
faster for small appends, and many databases do it. But after a crash, such a log cannot tell a
half-written last batch from an acknowledged one that was damaged later, and has to drop both. For an
audit log, dropping an acknowledged entry without a word is the worst thing to do. The commit record
says how many entries must be there.

`commit` has two slots, written in turn, because overwriting the only copy could destroy it. Opening a log
for writing flushes the newest slot again first, since the last writer may have died before it could.

### Keep complete entries after the last commit

After a crash there may be entries that were written but not committed. They are kept if their hash is
right. Dropping them would also be allowed, since `append` never returned for them. Keeping them means
that damage to the newest commit slot does not cost any entries.

They are written again, not just flushed again. After a failed flush, Linux may mark the data in its
cache as clean, so another flush would report success without writing anything.

### What an audit's "DAMAGED" means

The entries are proven right by the checkpoint, but `tree` or `commit` does not match them. Both can be
rebuilt: delete `tree` and append something, or nothing with `counterfoil append log --jsonl </dev/null`.
If the entries themselves changed, that command fails, because they no longer lead to the committed root.

### Readers take no lock

A reader takes one consistent look at `commit` and then reads only bytes it covers, which never change.
So `append --jsonl` can run for weeks while other processes make checkpoints and receipts.

### Hash leaves with a salt

Without a salt, a receipt would let anyone confirm guesses about neighbouring entries. The alternatives
were HMAC with the salt as key, which is as good but no longer a plain RFC 9162 leaf, and one secret
per log, which could not be revealed for one entry without exposing all of them. Salted SHA-256 with
128 random bits is also what SD-JWT ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html)) uses to
hide undisclosed claims. The salt has a fixed length, so `salt || entry` cannot be split in two ways.

It costs 16 bytes for each entry, and equal entries can no longer be recognised by their hash.

### The verifier takes the size from the checkpoint

A proof is only meaningful for a root *and* a size: the proof that an entry is number 2 of 3 is also,
hash for hash, a proof that it is number 1 of 2 (`a_root_means_nothing_without_its_size` in
[`merkle.rs`](../crates/verify/tests/merkle.rs)). The checkpoint signs both numbers together.

### A witness refuses a log it does not remember

A witness that has never seen a log has nothing to compare it with. It could accept the first
checkpoint, but then losing its memory would silently allow a rewrite. So the first time has to be
confirmed with `--first-use`. The witness stores the new checkpoint before it releases the cosignature:
a crash in between must not make it forget something it signed.

### No HTTP server for the witness

The witness reads a request and writes a reply. `ssh` already moves text between machines and controls
who may do so. Since the bodies are those of the C2SP protocol, an HTTP layer could be added without
changing the witness itself.

### Ed25519

C2SP now recommends ML-DSA-44 for new cosigners, since Ed25519 will not withstand a large quantum
computer. Ed25519 was chosen for its small signatures and long-reviewed implementations. A receipt's
value rests on the signature, so a receipt that must convince someone in 20 years would need more.

`verify_strict` is used so that weak keys and altered but still valid signatures are refused.

### One HTML file for the browser

It can be saved, mailed and opened without a server. The policy `default-src 'none'` in its header makes
the browser refuse to fetch or send anything, which can be checked by looking at the file, unlike a promise.
It cannot prevent navigation to another address, but that is visible.
The WebAssembly has to be embedded as base64, which adds a third to its size.

### One difference from the Go library

`transparency-dev/merkle` refuses to check consistency with an empty tree, because it says nothing. The
C2SP witness protocol requires accepting it with an empty proof, since that is how a witness first meets
a log. Counterfoil follows the protocol. One of the 196 published probes covers this and is marked in the test.

## Dependencies

| Crate | Direct dependencies |
|---|---|
| `counterfoil-verify` | `sha2`, `ed25519-dalek`, `base64ct` |
| `counterfoil` | these, and `getrandom`, `clap`, `serde_json` |
| `counterfoil-wasm` | `counterfoil-verify`, `wasm-bindgen` |

`alloy-primitives`, which the first version used for Keccak-256, is gone from all of them. It remains in
[`bench`](../bench), a separate workspace that keeps the first version for comparison.
