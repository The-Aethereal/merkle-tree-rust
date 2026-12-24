# How Counterfoil works, and why

This guide is for explaining the code in an interview. Each section covers one hard part: what the problem is, what the code does, and what else could have been done. Questions with short answers follow at the end. Functions and tests are named so that you can search for them.

**In one minute:** Counterfoil is an append-only log whose whole state is summed up by one hash. Signing that hash gives a *checkpoint*. Keep one somewhere safe, and no entry that it covers can change without being noticed. The same hash makes it possible to prove that one entry is in the log, with about 20 hashes instead of a million entries. That proof fits into a small text file, a *receipt*, which anyone can check offline.

**Reading order:** `merkle.rs`, `note.rs`, `checkpoint.rs` and `receipt.rs` in [`crates/verify/src`](../crates/verify/src), then `tree.rs`, `store.rs`, `witness.rs` and `audit.rs` in [`crates/log/src`](../crates/log/src).

## 1. Checking a proof

`verify_inclusion` in [`merkle.rs`](../crates/verify/src/merkle.rs) starts with the hash of the entry and combines it with one hash from the proof at each level. If it arrives at the signed root, the entry is in the log. The only question at each step is whether the next hash belongs on the left or on the right.

`Path` answers it with two numbers: the position of the current node, and the position of the *last* node on that level.

- **Odd position:** the partner is on the left.
- **Even position, not the last:** the partner is on the right.
- **Even position, and the last:** there is no partner. The node moves up unchanged until it becomes a right child.

At the end, `Path::finish` checks that the walk stopped exactly at the root. One hash too many or too few is an error.

### Why the first version accepted false proofs

It had three separate faults, and none of them showed in its tests:

1. **It did not know the size of the tree.** It took one bit of the index for each hash in the proof and ignored the rest. With three hashes, index 5 (binary `101`) and index 13 (`1101`) look the same. Now the size is a parameter, an index beyond it is refused, and size and index together fix the length of the proof.
2. **It paired an odd last node with itself.** So `[a, b, c]` and `[a, b, c, c]` had the same root, and a tree with 3 leaves seemed to have one at index 3. Bitcoin had the same flaw (CVE-2012-2459). RFC 9162 lets the node move up instead.
3. **It hashed leaves and inner nodes alike.** An inner node is the hash of 64 bytes, and nothing said that those 64 bytes were not an entry. Now a leaf is `SHA-256(0x00 || data)` and a node is `SHA-256(0x01 || left || right)`, so neither can pass for the other.

The type `LeafHash` adds a second barrier against the third fault. It can only be made from an entry's content, so handing the verifier an inner node does not compile.

### Consistency proofs

`verify_consistency` answers another question: does the new tree contain the old one unchanged? The old tree consists of complete subtrees, and all of them are also part of the new tree. The proof supplies enough hashes to compute *both* roots from shared pieces. So the function keeps two running hashes. A partner on the left belongs to both trees and goes into both. A partner on the right exists only in the new tree and goes into that one. If both arrive at their known roots, nothing old was changed.

Two cases are left to the caller by the RFC and handled here: equal sizes, and an empty old tree. Both need an empty proof.

## 2. Storing the tree

### Append without rebuilding

[`tree.rs`](../crates/log/src/tree.rs) stores only the roots of *complete* subtrees, because those never change again. `Frontier::push` appends a leaf. It works like adding 1 to a binary number: each trailing 1 bit in the size is a finished subtree of the same height as the new one, so the two merge, like a carry. On average that is one extra hash per append.

### Find a node without an index

Nodes are written in the order in which they are completed. Before leaf *n* there are always `2n - popcount(n)` of them, because each 1 bit in *n* is one complete subtree with *k* leaves and *2k - 1* nodes. A node at level *k* is written *k* places after the last leaf below it. That is all of `node_position`, and no lookup table is needed.

### Why a proof takes O(log n) reads

Some hashes in a proof belong to subtrees that are not complete, and those are not stored. But this only happens at the right edge of the tree. While walking down towards the entry, a partner on the left is always complete. As soon as the path turns left once, everything beside it is complete too. So at most *one* hash has to be computed, from at most log2(n) stored ones.

`proofs_take_logarithmically_many_reads` counts the reads for trees with up to 2^50 leaves. `prove_inclusion` also takes a size, so it can prove an entry against an older checkpoint after the log has grown.

### What else could have been done

| Option | Problem |
|---|---|
| Keep all levels in separate files | Many files to flush together |
| A database such as SQLite | Solves durability, but that is one of the parts this project is about |
| Tiles, as in C2SP `tlog-tiles` | Better for serving a public log over HTTP, more code for a single file on disk |
| **One file with computed positions** | **Chosen** |

## 3. An append that is really stored

### The order

`Writer::append` in [`store.rs`](../crates/log/src/store.rs) does this:

1. Write the records to `entries` and the new nodes to `tree`.
2. Flush both.
3. Write size, length and root into the older of two slots in `commit`.
4. Flush that, and return.

`commit` therefore never describes bytes that a power cut could take away. [`flush_order.sh`](../crates/log/tests/flush_order.sh) confirms the order from the real system calls.

### Why not a single flush?

Each record ends with its own hash, so a half-written record at the end would be noticed without `commit`. But then a stored entry that is damaged *later* looks exactly like an append that never finished, and the only thing to do with that is to drop it. For an audit log, dropping an entry without a word is the worst possible reaction. `commit` tells the two apart: whatever it covers must be there.

The price is three flushes. `append --jsonl` makes up for it by grouping lines: `append_lines` in [`main.rs`](../crates/log/src/main.rs) commits when no complete line is waiting in its buffer. A slow producer gets each line stored at once, and a fast one gets large batches, without a setting.

### Recovery

`Writer::open` repairs what the last writer left, in this order:

1. **Flush the current `commit` slot again.** The last writer may have been killed between writing and flushing it. If the next append overwrote the other slot at that point, both could be lost.
2. **Check that `entries` is long enough.** If not, stop with an error.
3. **Check `tree` against the committed root,** and rebuild it from `entries` if they disagree.
4. **Look at what follows the committed entries.** Complete records are kept, and an incomplete one at the end is removed.

Kept records are written again and not just flushed. After a failed flush, Linux may mark the affected pages as clean. The next flush then succeeds without writing anything. PostgreSQL ran into this in 2018. Writing the bytes again makes the pages dirty, so that the flush means something. They are written over themselves, so a crash during recovery cannot lose them either.

### Readers

`Reader` reads `commit` once and then only what it covers. Those bytes are never changed, so it needs no lock, and it never sees half an append. Its methods take `&mut self` although they change nothing, because they move the position in a file. This lets the compiler rule out that two threads do so at once.

## 4. Who signs what

### The operator is the problem

A signature proves that the holder of the key said something. It does not stop them from saying something else later. So signing alone gives no protection against the operator. What does is a checkpoint that the operator cannot take back, because someone else has it.

### The witness

`cosign` in [`witness.rs`](../crates/log/src/witness.rs) is a witness's whole decision:

1. Is the new checkpoint signed by the log's key?
2. Take a lock, and load the last checkpoint seen from this log.
3. Does the request start from that size?
4. Does the consistency proof hold?
5. Store the new checkpoint. *Then* return the signature.

**The lock** covers steps 2 to 5. Otherwise two requests could both be compared with the same old state, and the smaller one could be stored last.

**The order in step 5** matters if the machine crashes in between. The witness has then remembered a state that it never announced, which is harmless. The other way round, it could forget a state that it signed, and later sign one that contradicts it.

**A missing memory** is an error unless `--first-use` is given. If a witness that lost its files silently started again, that would be the ideal moment to rewrite history.

### Signatures that cannot be confused

A log signs the checkpoint itself. A witness signs the text `cosignature/v1`, a time, and then the checkpoint. The key ID also depends on the kind of key. So neither signature can be used as the other, even if someone used the same secret for both.

A cosignature does *not* cover the witness's name. The same key under two names would therefore count as two witnesses. `Policy::new` in [`checkpoint.rs`](../crates/verify/src/checkpoint.rs) compares the keys and refuses that.

## 5. Receipts

A [receipt](../crates/verify/src/receipt.rs) is a C2SP `tlog-proof` file: the entry, its index, the proof, and the checkpoint exactly as it was signed.

### The salt

A receipt contains the hash of a neighbouring entry. Log entries are often predictable, so someone could hash every likely neighbour and compare. That is why the hashed data is `salt || entry`, with 128 random bits as the salt. The salt is revealed only in that entry's own receipt. `a_guess_about_another_entry_cannot_be_confirmed` shows that even the right guess leads nowhere.

| Option | Problem |
|---|---|
| No salt | Guesses can be confirmed |
| One secret for the whole log | It cannot be revealed for one entry without exposing all others |
| HMAC with the salt as its key | As good, but no longer a plain RFC 9162 leaf |
| **A random salt for each entry, in front of it** | 16 bytes each. **Chosen.** SD-JWT (RFC 9901) uses salted hashes for the same purpose |

The salt has a fixed length. Otherwise the border between salt and entry could be moved without changing the hash.

### One spelling only

The parser accepts exactly one way of writing each receipt, and a fuzz target checks that whatever it accepts is written back byte for byte. Two programs can therefore not read the same file differently, and every changed byte is a real change.

The `extra` line, which holds the entry, is not authenticated according to the format. That is fine here, because the leaf hash is computed from it. If it changes, the root changes.

## 6. Finding the entry that changed

`audit` in [`audit.rs`](../crates/log/src/audit.rs) reads every entry once and computes the root as it was at the checkpoint's size. That comparison alone decides whether history changed.

Naming the entry is a separate matter. For that, each entry is compared with the hash stored for it in `tree`. Someone who changed the entry could have changed that hash as well, so this is a help and not evidence. Three cases needed care:

- **A changed length** shifts everything that follows. The stored offsets are used to find the next entry, so that only one is reported.
- **Damage to the stored hashes** would blame an entry that is fine. If the root at the checkpoint is right, all entries before it are proven right, and the audit reports the files instead.
- **A missing end** is reported as truncation and not as an altered entry.

## 7. The browser page

[`crates/wasm`](../crates/wasm/src/lib.rs) calls the same `Receipt::parse` and `Receipt::verify` as the command line. The JavaScript makes no decision of its own and inserts only text, never HTML.

The claim "nothing is uploaded" is made checkable by the page's Content-Security-Policy, which starts with `default-src 'none'`. [`web/test.mjs`](../web/test.mjs) loads the page in a real browser and tries `fetch`, `sendBeacon`, an image and a WebSocket. All four are blocked. The one thing that a policy cannot prevent is that a page sends the user to another address, and the user would see that.

## 8. Questions

**What is the difference between this and a signed log file?**
A signed file can only be checked as a whole, and its owner can sign a changed version at any time. Here one entry can be checked alone, and a consistency proof shows whether an old state is still part of the new one.

**Is this a blockchain?**
No. There is no consensus, no network and no token. It uses the same hash tree, but there is one operator, and outsiders check what they did.

**Why "tamper-evident" and not "tamper-proof"?**
Nothing here prevents a change. It makes sure that the change is noticed, if someone kept a checkpoint.

**The operator has the key. What stops them from rewriting everything?**
Nothing stops them, but it will not go unnoticed if an earlier checkpoint is out of their reach. `the_witness_refuses_a_rewritten_history` signs a rewritten log with the real key, and the witness still refuses.

**What if the witness works with the operator?**
Then its signature is worth nothing. Whoever checks a receipt can require several witnesses, all of them or a given number.

**Is a root hash enough to check a proof?**
No. The proof that an entry is number 2 of 3 is also a proof that it is number 1 of 2 under the same root. That is a property of RFC 9162. Size and root have to come together, which is why a checkpoint signs both. See `a_root_means_nothing_without_its_size`.

**How does a verifier know which key to trust?**
It has to be told, through a channel that the attacker does not control. A key inside the receipt would be useless, because a forger would include their own.

**How do you know that your verifier is right?**
Four independent reasons. It agrees with 157 published probes, apart from one difference that is explained in [DESIGN.md](DESIGN.md#one-difference-from-the-go-library). Its results match the Rust crate `ct-merkle` for every tree of up to 130 entries. Go libraries accept its receipts, and it accepts theirs. And for every tree of up to 70 entries, all wrong claims were tried and refused.

**196 probes were published. Why only 157?**
The other 39 contain values that the types cannot hold, such as a hash of the wrong length or a leaf hash without its entry. They are counted in the test, so the number cannot drop quietly.

**How do you test a power cut without cutting the power?**
Killing the process is not enough, because the operating system still writes what it has cached. `crash.rs` builds the files that a cut could leave: every length, with the missing part absent, zero or garbage. That makes 4,248 states. For each one it opens the log, checks every entry and appends another. The flush order, on which this model depends, is checked separately from the system calls.

**What does that model not cover?**
A disk that loses single blocks in the middle of a write in some other pattern, and a disk that reports a flush that it did not do. The first is caught when the record's hash is checked. Against the second, software can do little.

**What happens if a flush fails?**
The writer refuses all further appends with `WriteFailedEarlier`. Trying again would be wrong, for the reason in section 3. The log has to be opened again, which shows what is really there.

**Why three flushes and not a faster design?**
See section 3. It is a deliberate trade: 41 to 80 single appends per second on a laptop, but about 109,000 entries per second in batches of 10,000. If single appends had to be fast, I would first let concurrent writers share a flush.

**How would you handle a log with a billion entries?**
Appends and proofs would hardly change, since both depend on the logarithm of the size. The audit would, because it reads everything: at the measured rate, which was for cached files, about six minutes for small entries. It could start from an earlier audited state, or read parts in parallel, since subtrees are independent.

**Why is there no `unsafe`?**
Nothing here needs it. Files, hashing and signatures are covered by safe interfaces. The compiler forbids it in all three crates.

**Why is the comparison of hashes not constant-time?**
Everything that the verifier handles is public, so timing reveals nothing. The signing itself is done by the `ed25519-dalek` crate.

**Did you invent any cryptography?**
No. SHA-256 and Ed25519 come from reviewed crates, and the tree and the formats from RFC 9162 and C2SP. My only choice was what a leaf contains, a salt and then the entry, and that has a precedent too.

**Why Ed25519, if C2SP recommends ML-DSA-44?**
Ed25519 has the longer record of review and small signatures. It will not withstand a large quantum computer. For receipts that must convince someone in decades, ML-DSA-44 would be the better choice.

**Can I trust the web page?**
As much as the place you got it from. Someone who can replace the page can make it say anything. Save a copy from a source you trust, or use the command line. This is true for every verifier.

**Does anything like this exist already?**
Yes, and the README names five projects. Nucleo comes closest, with portable receipts and an offline page. What I did not find elsewhere is the combination: the same verifier on the command line and in the page, salted receipts by default, and a codebase small enough to read in one sitting.

**What was the hardest bug?**
An audit that failed could end with exit status 0. The tool treated a closed output pipe as "the reader has seen enough", which is right for a program like `cat` and wrong for one whose exit status is the answer. A script running `audit … | head -1` would have read success. Now a closed pipe never counts as success, and `a_closed_pipe_is_not_a_success` covers it. The lesson was that the verifier can be perfect while the program around it still gives the wrong answer.

**Tell me about a time you were wrong.**
The kill test. It passed at the first attempt, which was a reason to be suspicious. It also printed that none of its 25 kills had interrupted anything: it killed the writer right after each confirmation, when there was nothing to lose. With an independent timer, 17 to 21 of 25 kills land inside a write. The test now fails if none does.

**How do you know that the tests are any good?**
By planting faults. `cargo-mutants` made 463 small changes to the verifier and the log, and the tests noticed 455. The rest change speed or flushes and not results. Earlier rounds found real gaps: the audit skipped parts of `tree`, and one test passed only because of an unrelated error.

**What would you do next?**
Replacing a signing key without starting a new log. Then an HTTP layer for the witness, whose messages already follow the C2SP protocol, so that public witnesses could sign these logs. Then ML-DSA-44 signatures.

**What is wrong with it?**
The README lists the known limits. The most important ones are that single appends are slow, that a key cannot be replaced, that a witness needs someone to run it, and that nobody has audited the code independently.

## 9. Resume bullets

Every number comes from this repository and can be reproduced with the commands in it.

- Built Counterfoil, a tamper-evident audit log in Rust with crash-safe storage and signed checkpoints. Proving one of 1,000,000 entries went from 265 ms in the first version, which rebuilt the tree in memory, to 9.76 µs from an open log on disk, with its files cached.
- Designed single-entry receipts that anyone can verify offline, with the same Rust verifier on the command line and in the browser through WebAssembly. They follow the C2SP and RFC 9162 standards and are checked in CI against independent Go and Rust implementations.
- Found and fixed four kinds of false proof that the original verifier accepted. Tested the rewrite with 157 published probes, 116,000 altered receipts, 4,248 simulated power cuts and five fuzz targets. CI runs on Linux and macOS.
