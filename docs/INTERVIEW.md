# Interview notes

How each hard part works, why it is built that way, and questions to expect. Every answer names the code
that backs it up.

## Two-minute summary

Counterfoil is an append-only log whose state is summed up by one hash. Signing that hash is a checkpoint.
Keep one somewhere safe, and no entry it covers can change without being noticed. The same hash makes it
possible to prove that one entry is in the log with about 20 hashes instead of a million entries.

There are four hard parts: a verifier that accepts nothing false, proofs from disk without rebuilding the
tree, an append that is really durable once it returns, and being honest about what a signature proves.

Reading order: `crates/verify/src/merkle.rs`, `note.rs`, `checkpoint.rs`, `receipt.rs`, then
`crates/log/src/tree.rs`, `store.rs`, `witness.rs`, `audit.rs`.

---

## 1. The Merkle verifier

**How it works.** `verify_inclusion` starts with the entry's hash and combines it with one hash from the
proof at each level. The position of the entry says whether that hash goes left or right. `Path` tracks two
numbers: the position of the current node, and the position of the last node on that level. When the current
node is the last one and has no sibling, it moves up unchanged. The proof is right if the walk ends exactly
at the root, with no hashes left over, and the hash is the expected one.

**What are the false proofs the first version accepted?** Three causes:

1. *No tree size.* It used one index bit for each proof hash and ignored the rest, so index 5 and index 13
   looked the same with a three-hash proof. Now `index >= size` is refused and the size fixes the proof length.
2. *Duplicating the odd node.* `[a, b, c]` and `[a, b, c, c]` got the same root. Bitcoin has the same
   weakness (CVE-2012-2459). RFC 9162 moves the odd node up instead.
3. *One hash function for everything.* An inner node is the hash of 64 bytes, and nothing stopped anyone
   from presenting it as a leaf. Now leaves are hashed with the prefix `0x00` and nodes with `0x01`.

**How do you know that your regression tests test anything?** The first version is still in
`bench/src/original.rs`. `bench/tests/false_proofs.rs` runs the same attacks against it and they succeed.
The first commit of the rewrite also adds them as failing tests.

**Why is there a `LeafHash` type?** A verifier that takes any 32 bytes as "the leaf hash" relies on every
caller to have hashed an actual entry. `LeafHash` has no constructor from raw bytes, so the mistake does
not compile.

**Is a root hash enough to check a proof?** No, you need the size too. The proof that an entry is number 2
of 3 is also a valid proof that it is number 1 of 2 with the same root. That is a property of RFC 9162, not
a bug, and the reason why checkpoints sign size and root together. See
`a_root_means_nothing_without_its_size` in `crates/verify/tests/merkle.rs`.

**Why not constant-time comparison for hashes?** Everything the verifier handles is public. There is no
secret that timing could reveal.

**How does a consistency proof work?** The old tree is made of complete subtrees, and all of them are also in
the new tree. The proof gives enough hashes to compute *both* roots from shared parts. `verify_consistency`
keeps two running hashes: siblings on the left belong to both trees, siblings on the right only to the new
one. If both end at the right root, the new tree contains the old one unchanged.

## 2. The tree and its proofs

**How can appending be cheap?** Only complete subtrees are stored. Appending leaf *n* completes one subtree
for each trailing 1 bit of *n*, just like carrying when adding 1 in binary (`Frontier::push`). That is one
extra hash per append on average, and at most log2(n).

**How do you find a node on disk without an index?** Nodes are stored in the order they are completed. Before
leaf *n* there are `2n - popcount(n)` nodes, and a node at level *k* is written *k* places after its last
leaf. That is `node_position`. `positions_are_the_order_of_writing` checks it against real appends.

**Why are proofs O(log n) reads, if some nodes are not stored?** Only nodes on the right edge are missing. A
proof needs at most one of them, because once the path turns left, everything beside it is complete.
Computing that one takes up to log2(n) more reads. `proofs_take_logarithmically_many_reads` counts reads for
trees of up to 2^50 leaves.

**Can you make a proof for an older size?** Yes, with the same nodes, since complete subtrees never change.
That is needed all the time: a receipt uses the last checkpoint, and the log has grown since then.

**Alternatives?** Tiles, as in C2SP `tlog-tiles`, store subtrees of height 8 as files. They are better for
serving a public log from a CDN. For one local file, fixed positions are simpler.

## 3. Durability

**What exactly is guaranteed once `append` returns?** The entries survive a killed process and a power cut,
provided the disk does what it confirmed. If it does not return, any prefix of the batch may be there, with
each entry whole. The text is at the top of `store.rs`.

**Walk me through an append.** Write the records to `entries` and the nodes to `tree`. Flush both. Write the
new size, length and root to the unused slot of `commit`. Flush. Return. The commit record never describes
bytes that are not yet safe. `crates/log/tests/flush_order.sh` confirms the order with `strace`.

**Why not a single flush?** A checksum on each batch would be enough to find a half-written end. But then an
acknowledged entry that is damaged later looks exactly like an unfinished one, and would be dropped. The
commit record tells the two apart. It costs extra flushes, and batching makes up for that.

**What if a flush fails?** The writer refuses all further appends (`Error::WriteFailedEarlier`). Linux may
mark the pages as clean after a failed flush, so trying again can report success without writing anything.
PostgreSQL ran into this in 2018. For the same reason, recovery writes the entries it keeps again instead
of just flushing them.

**How did you test power cuts without cutting the power?** Killing a process loses nothing that is in the
operating system's cache, so it cannot stand in for a power cut. `crates/log/tests/crash.rs` therefore
builds the files a cut could leave: every length, with the missing part absent, zero or garbage, for each file.
Then it opens the log and checks everything. The kill test in `cli.rs` covers a real process on a real disk.

**What did testing find?** The first kill test passed, but it printed that 0 of 25 kills had interrupted
anything, because it killed the process right after an acknowledgement. It now uses a timer, and fails if no
kill lands inside a write. Mutation testing showed that the audit checked only part of the `tree` file. A
review looking for faults found that `audit | head -1` could turn a failed audit into a success, because a
closed pipe was treated as "the reader has seen enough" (`a_closed_pipe_is_not_a_success`), and that
`keygen --out k.tmp` overwrote its own secret through a temporary file of the same name.

**Why are the two commit slots 4096 bytes apart?** So that they are on different sectors. A write that goes
wrong halfway can then damage only the slot being written.

**What about two processes at once?** One writer holds an operating system lock, released even if it is killed.
Readers need none: they read the commit record once, and the bytes it covers never change.

## 4. Signatures, keys and witnesses

**The operator has the key. What stops them from rewriting everything?** Nothing. Signing does not help
against the signer. An earlier checkpoint kept elsewhere does: the rewritten log cannot be consistent with it.
A witness does this automatically. `the_witness_refuses_a_rewritten_history` signs a rewritten log with
the real key and shows that the witness still refuses.

**Can one witness count as two?** Not here. An Ed25519 cosignature does not cover the witness's name, so the same
key listed under two names would satisfy "two of two". `Policy::new` compares the keys themselves.

**What does a witness's cosignature mean?** "This extends everything I have cosigned before." Not that the
entries are true, and not that nobody else saw another version, unless they rely on the same witness.

**What if the witness loses its memory?** Then it refuses until someone passes `--first-use`. Accepting the
next checkpoint silently would be the perfect moment for a rewrite.

**Why store the checkpoint before returning the cosignature?** After a crash in between, the witness has
remembered something it did not announce. That is harmless. The other order could make it forget a state it
has signed for. See the end of `cosign` in `witness.rs`.

**How does a verifier know which key to trust?** It has to be told, through a channel the operator's enemy
does not control. A key inside the receipt would prove nothing, since a forger would include their own. That
is why the page has an empty key field and does not fill it in from the receipt.

**Could a log's signature pass as a witness's?** No. The key ID covers the type of the key, and the signed
messages start differently. See `log_and_witness_signatures_are_not_interchangeable`.

**Did you invent any cryptography?** No. SHA-256 and Ed25519 come from RustCrypto and dalek, and the tree and
the formats from RFC 9162 and C2SP. The only choice of mine is what a leaf contains: a salt, then the entry.

## 5. Receipts and salts

**What leaks from a receipt?** The log's name and size, the position of the entry, and the hashes of a
neighbour and of larger groups. Not their content, because of the salt.

**Why is a hash without a salt not enough?** Entries are often predictable. If someone can list every likely
entry, they can hash the list and compare. With 128 random bits in front, the list would have to be repeated
for 2^128 salts. See `a_guess_about_another_entry_cannot_be_confirmed`.

**The `extra` line of a `tlog-proof` is not authenticated. Is that a problem?** Not here. The entry in it is
hashed to get the leaf, so changing it changes the root. `every_one_byte_change_is_rejected` tries all 255
other values for every byte of a receipt. The exception is a signature by a key the verifier does not list. The
note format requires ignoring those, so changing one changes nothing. The result says how many were ignored.

**Why refuse receipts with unusual formatting?** So that a receipt has exactly one form. Then "changed" and
"different" mean the same thing, and two programs cannot read the same file differently.

## 6. The browser page

**How can a user know that nothing is uploaded?** The page's Content-Security-Policy is `default-src 'none'`,
so the browser itself blocks requests. `web/test.mjs` tries `fetch`, `sendBeacon`, an image and a WebSocket,
and checks that all four are blocked. The policy cannot forbid a page to navigate to another address, which
could carry data too, but the user would see that.

**Why must I trust the page at all?** Someone who can replace the page can make it say anything. Get it from a
source you trust, save it, or use the command line. The same goes for any verifier.

**Is it really the same code?** `crates/wasm/src/lib.rs` calls `Receipt::parse` and `Receipt::verify` from
`counterfoil-verify`, like the command line. It only translates the result.

## 7. Weak points to admit

- Three flushes for each append make single appends slow. See [the numbers](BENCHMARKS.md).
- Everything is one writer on one machine.
- A signing key cannot be replaced without starting a new log.
- The witness needs someone to run it and something to carry the messages.
- The code was tested a lot but not audited. Ed25519 is not safe against a future quantum computer.
- Portable receipts, browser checks and witnesses all existed before. The README says which projects have them.

**What would you do next?** Key rotation, then an HTTP layer for the witness, so that it could join the
public C2SP witness network, then ML-DSA-44 cosignatures.

---

## Resume bullets

Every number is from this repository and can be reproduced with the commands in it.

- Built Counterfoil, a tamper-evident audit log in Rust with crash-safe storage and signed checkpoints. Proving
  one of 1,000,000 entries went from 265.0 ms in the first version, which rebuilt the tree in memory, to
  9.76 µs from an open log on disk, with its files cached.
- Designed single-entry receipts that anyone can verify offline, with the same Rust verifier on the command line
  and in the browser through WebAssembly. They follow the C2SP and RFC 9162 standards and are checked in CI against
  independent Go and Rust implementations.
- Found and fixed four kinds of false proof that the original verifier accepted, then tested the rewrite with 157
  published probes, every one-byte change to a receipt, simulated power cuts at every byte of a write, and five
  fuzz targets. CI runs on Linux and macOS.
