# Counterfoil

[![CI](https://github.com/The-Aethereal/merkle-tree-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/The-Aethereal/merkle-tree-rust/actions/workflows/ci.yml)

A **tamper-evident log** with **receipts anyone can check**, written in Rust.

Whoever runs a server can quietly edit its audit log, and nobody can tell. Here, someone changes who approved a payment, directly in the log's file:

```console
$ counterfoil keygen example.com/payments --out log.key
example.com/payments+f04fda02+AS5bGQetv5lDcN25fltExc7nByTDIn3ZLvNOjPKCZsbh
$ counterfoil init log
$ counterfoil append log --jsonl < demo/events.jsonl
appended entries 0 to 3 (log size 4)
$ counterfoil checkpoint log --key log.key > auditor.checkpoint
$ perl -pi -e 's/dana","invoice/evan","invoice/' log/entries
$ counterfoil audit log --checkpoint auditor.checkpoint --log-key log.pub
checkpoint  signature valid, covers the first 4 entries
history     CHANGED: those entries are not the ones that were signed
entry 1     ALTERED or unreadable
result      FAIL
```

The auditor kept only a five-line checkpoint. That is enough to notice the change and to name the entry.

The second problem is proving one entry to an outsider. Usually that means sharing the whole log, or asking to be believed. Counterfoil exports a single entry as a small text file, which anyone with the log's public key can check offline, in a terminal or in a [browser page](#checking-a-receipt-in-the-browser):

| Genuine | One digit of the entry changed |
|---|---|
| ![A green ticket marked Genuine, showing the entry and four passed checks](docs/images/genuine.png) | ![A red ticket marked Not valid: the entry is not in the signed log](docs/images/tampered.png) |

*A counterfoil is the part of a ticket or cheque that you keep, to prove later what the other part said.*

## At a glance

| | | Where to check |
|---|---|---|
| **Accepts nothing false** | 116,000 altered versions of a receipt are all rejected, among them every replacement, removal and cut of a single byte. In every tree of up to 70 entries, a proof is valid for one entry at one position only | [`receipt.rs`](crates/verify/tests/receipt.rs), [`merkle.rs`](crates/verify/tests/merkle.rs) |
| **Survives crashes** | 4,248 states that a power cut could leave on the disk, built byte by byte and opened. A busy writer is also killed 25 times on a real disk | [`crash.rs`](crates/log/tests/crash.rs), [`cli.rs`](crates/log/tests/cli.rs) |
| **Agrees with others** | Proofs equal those of an independent Rust crate byte for byte. Receipts and keys pass both ways between this and Go libraries | [`tree.rs`](crates/log/tests/tree.rs), [`interop/`](interop/) |
| **Small part to trust** | The verifier is 633 lines, with three direct dependencies and no storage, signing, clock or network | [`crates/verify`](crates/verify/src) |
| **No `unsafe`** | Forbidden by the compiler in all three crates | [`Cargo.toml`](Cargo.toml) |
| **Tests that are tested** | Of 463 faults planted in the code, the tests notice 455. The other 8 change speed or flushes, not results | [Testing](#testing) |
| **Measured** | Benchmarks against the first version, including the case that is slow | [Benchmarks](#benchmarks) |
| **Documentation that runs** | Each `$` example in this file is executed by a test and its output compared | [`readme.rs`](crates/log/tests/readme.rs) |

It is about 2,050 lines of Rust without comments and tests, on Linux and macOS.

## Contents

- [A tour](#a-tour)
- [Install and build](#install-and-build)
- [How it works](#how-it-works)
- [The verifier in depth](#the-verifier-in-depth)
- [The log on disk in depth](#the-log-on-disk-in-depth)
- [Threat model](#threat-model)
- [Hard problems and how they are solved](#hard-problems-and-how-they-are-solved)
- [Design decisions](#design-decisions)
- [Testing](#testing)
- [Benchmarks](#benchmarks)
- [Reference](#reference)
- [What else exists](#what-else-exists)
- [Known limits](#known-limits)
- [Origin](#origin)

## A tour

This continues where the example at the top stopped.

### Putting the entry back

The audit compares content, not dates or permissions. With the old name restored, the log is again the one that was signed:

```console
$ perl -pi -e 's/evan","invoice/dana","invoice/' log/entries
$ counterfoil audit log --checkpoint auditor.checkpoint --log-key log.pub
checkpoint  signature valid, covers the first 4 entries
history     INTACT: those 4 entries are unchanged
result      PASS
```

### Proving one entry

```console
$ counterfoil receipt log 1 --out entry-1.tlog-proof
$ counterfoil verify entry-1.tlog-proof --log-key log.pub
VALID    entry 1 of example.com/payments
         in the signed checkpoint of size 4
entry    {"action":"payment.approve","actor":"dana","invoice":"INV-2041","amount":1280}
```

The receipt is plain text in a [published format](https://c2sp.org/tlog-proof). It holds the entry with its salt (`extra`), its position, the hashes that connect it to the root, and the signed checkpoint:

```console
$ cat entry-1.tlog-proof
c2sp.org/tlog-proof@v1
extra Y291bnRlcmZvaWwtZW50cnktdjEKqV3eNY4VmkyjVN/QKHVH9HsiYWN0aW9uIjoicGF5bWVudC5hcHByb3ZlIiwiYWN0b3IiOiJkYW5hIiwiaW52b2ljZSI6IklOVi0yMDQxIiwiYW1vdW50IjoxMjgwfQ==
index 1
0Id5yyLDGOmD4uKNAyCEC1jBmBbw/ECqnnwsVWLZTx8=
kSL2vhlb1GGexeLpsrm6Mqe1Q0IhpBIeKcmlqWv9GuE=

example.com/payments
4
T/XDu7xF65v2C1cK5LexAId0lf3/IvrN3wIYmOYqj2I=

— example.com/payments 8E/aAuYHzqfDXKOxURNqDp1JJDZmU1xCfL8KmJhsZmbAYbuIhyMGpJ849pCwMu3Ef48yh/UQBaG/dLc/Xm/b9rptJwk=
```

Claiming a different position for the entry does not work, and neither does any other change:

```console
$ sed 's/^index 1$/index 2/' entry-1.tlog-proof > forged.tlog-proof
$ counterfoil verify forged.tlog-proof --log-key log.pub
INVALID  entry is not in the signed log: the proof does not lead to the expected root hash
$ echo $?
1
```

### When the operator is the attacker

Whoever holds the signing key can write a new history and sign it. The signature will be good, so a signature alone is no protection against the signer. For this there is a **witness**, which runs on a machine that the operator does not control. It remembers the last checkpoint and adds its own signature to the next one only if the log was extended:

```console
$ counterfoil keygen witness.example/w1 --witness --out witness.key
witness.example/w1+06ae75bd+BBUYsrmr2MOdN6144ZfslZ8Be1eVEeVOVKMbIh5SW4X5
$ counterfoil witness-request log --log-key log.pub > request
$ counterfoil witness --state seen --key witness.key --log-key log.pub --first-use < request > cosignature
$ counterfoil attach log --log-key log.pub --witness-key witness.pub < cosignature
checkpoint of size 4 is cosigned by witness.example/w1
```

Now the operator builds a second log, in which evan approved the payment, and signs it with the real key. It is consistent in itself, and its own files give no hint. But the witness refuses to sign it, and the auditor's checkpoint does not match it either:

```console
$ counterfoil init rewritten
$ sed 's/dana","invoice/evan","invoice/' demo/events.jsonl | counterfoil append rewritten --jsonl
appended entries 0 to 3 (log size 4)
$ counterfoil checkpoint rewritten --key log.key > /dev/null
$ counterfoil witness-request rewritten --old-size 4 --log-key log.pub > request
$ counterfoil witness --state seen --key witness.key --log-key log.pub < request
error: NOT COSIGNED: size 4 does not extend size 4, which this witness cosigned before: the proof does not lead to the expected root hash
$ counterfoil audit rewritten --checkpoint auditor.checkpoint --log-key log.pub
checkpoint  signature valid, covers the first 4 entries
history     CHANGED: those entries are not the ones that were signed
            the log's own hashes were rewritten to match the change,
            so it cannot tell which entry it was
result      FAIL
```

A receipt can carry the witness's signature too. Whoever checks it decides which witnesses to require:

```console
$ counterfoil receipt log 1 --out entry-1.tlog-proof
$ counterfoil verify entry-1.tlog-proof --log-key log.pub --witness-key witness.pub
VALID    entry 1 of example.com/payments
         in the signed checkpoint of size 4
         cosigned by witness.example/w1 at Unix time 1798139378
entry    {"action":"payment.approve","actor":"dana","invoice":"INV-2041","amount":1280}
```

### After a crash

If the power fails in the middle of an append, half an entry may be left at the end of the file. The next append notices and removes it:

```console
$ printf 'half an entry' >> log/entries
$ counterfoil append log '{"action":"login","actor":"kim"}'
removed 13 bytes of an entry that was only partly written
appended entry 4 (log size 5)
```

Entries that were once confirmed as stored are another matter. If some of those are missing, the log refuses to go on without them:

```console
$ cp -r log damaged
$ head -c 300 log/entries > damaged/entries
$ counterfoil append damaged '{"action":"logout","actor":"kim"}'
error: the stored log is damaged: 'entries' has 300 bytes, but 533 were committed
```

### Feeding it from another program

Anything that prints JSON lines can be piped in. Lines that arrive while the disk is busy share the next flush, so a fast producer gets large batches and a slow one gets each line on disk at once. A line that is not JSON stops the import, after everything before it was stored:

```console
$ printf '{"n":1}\n{"n":2}\nnot json\n' | counterfoil append log --jsonl
error: line 3 is not valid JSON of at most 1048576 bytes; the lines before it were appended (log size 7)
```

### Checking a receipt in the browser

The [checker](web/) is a single HTML file that runs the same Rust verifier, compiled to WebAssembly. Paste or drop a receipt and the log's public key, and it shows the verdict, the entry, and which of the four checks failed. A button changes one character of the entry, to see what that does.

Its Content-Security-Policy forbids it to contact any server, and the browser enforces that. You can save the file and use it without a connection.

## Install and build

Needs Rust 1.89 or newer, on Linux, macOS or WSL.

```sh
cargo install --locked --git https://github.com/The-Aethereal/merkle-tree-rust counterfoil
```

To work on it, or to see the story above run by itself:

```sh
git clone https://github.com/The-Aethereal/merkle-tree-rust
cd merkle-tree-rust
cargo test
demo/demo.sh
```

The browser page is built by [`web/build.sh`](web/build.sh), which also needs Node.js and `wasm-bindgen`. Every [CI run](https://github.com/The-Aethereal/merkle-tree-rust/actions/workflows/ci.yml) has the finished file attached as `receipt-checker`.

A witness only needs a way to exchange a few lines of text, for example `ssh`:

```sh
counterfoil witness-request log --old-size 4 --log-key log.pub |
  ssh witness.example counterfoil witness --state seen --key witness.key --log-key log.pub |
  counterfoil attach log --log-key log.pub --witness-key witness.pub
```

## How it works

Every entry is hashed, and the hashes are combined in pairs until one is left, the **root**. It depends on every entry, so signing it covers all of them. This is a Merkle tree, as used by Certificate Transparency and defined in [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html).

```text
                       root  ◄── signed together with the size: a checkpoint
                     /      \
                 h(0,1)    [h(2,3)]        A receipt for entry 1 holds the entry, its salt,
                 /    \     /    \         the two hashes in brackets, and the checkpoint.
              [h0]    h1   h2    h3        Hashing upwards from entry 1 must give the
                      ▲                    signed root.
                   entry 1
```

| Term | What it is | What it is for |
|---|---|---|
| **Checkpoint** | Size and root hash, signed with Ed25519 | Keep one, and no entry it covers can change unnoticed |
| **Inclusion proof** | One hash for each level of the tree, 20 for a million entries | Shows that an entry is under a root |
| **Consistency proof** | About as many hashes | Shows that a newer tree only added to an older one |
| **Receipt** | An entry, its inclusion proof and a checkpoint | Proves one entry to someone who does not have the log |
| **Cosignature** | A witness's signature on a checkpoint, with a time | Shows that history was not rewritten since the witness first looked |

```mermaid
flowchart LR
  P[Any program] -->|JSON lines| L[(Log on disk)]
  L -->|sign| C[Checkpoint]
  C -->|request with proof| W[Witness on another machine]
  W -->|cosignature| C
  C --> R[Receipt for one entry]
  L --> R
  R --> V1[Command line]
  R --> V2[Browser page]
  L --> A[Audit]
  C -->|kept elsewhere| A
```

| Files | Role |
|---|---|
| **[`crates/verify`](crates/verify/src)** | **What a verifier has to trust. No I/O at all** |
| [`merkle.rs`](crates/verify/src/merkle.rs) | Hashing, and checking inclusion and consistency proofs |
| [`note.rs`](crates/verify/src/note.rs) | Public keys, and text with signatures under it |
| [`checkpoint.rs`](crates/verify/src/checkpoint.rs) | Checkpoints, cosignatures, and the policy that says whom to trust |
| [`receipt.rs`](crates/verify/src/receipt.rs) | Receipts, and the salt that hides an entry |
| **[`crates/log`](crates/log/src)** | **The operator's side** |
| [`tree.rs`](crates/log/src/tree.rs) | Appending to a tree, and building proofs from stored nodes |
| [`store.rs`](crates/log/src/store.rs) | The files, what an append guarantees, and recovery |
| [`keys.rs`](crates/log/src/keys.rs) | Secret keys, signing checkpoints, attaching cosignatures |
| [`witness.rs`](crates/log/src/witness.rs) | The witness's decision and its memory |
| [`audit.rs`](crates/log/src/audit.rs) | Reading a whole log again and comparing it with a checkpoint |
| [`main.rs`](crates/log/src/main.rs) | The command-line tool |
| **[`crates/wasm`](crates/wasm/src), [`web`](web)** | **The browser page** |

## The verifier in depth

The first version of this project had a verifier of 12 lines. Its tests passed, and it accepted proofs of things that were not true.

### The false proofs

| It accepted | Cause | What rules it out now |
|---|---|---|
| The proof for leaf 5 of 8 at index 13, 21 or 8005 | It used one bit of the index for each hash and ignored the rest | The verifier takes the size of the tree, which fixes the length and the shape of the proof |
| The last of 3 leaves at index 3, which does not exist | A last node without a partner was paired with itself | It moves up unpaired, as in RFC 9162 |
| `[a, b, c]` and `[a, b, c, c]` as the same tree | The same. Bitcoin had this flaw too (CVE-2012-2459) | The same |
| An inner node as if it were an entry | Leaves and nodes were hashed the same way | Leaves are hashed with a prefix of `0x00`, nodes with `0x01` |
| The root as an entry, with an empty proof, at any index | The same | The same, and the size |

It also panicked on an empty tree and on an index out of range. Two things keep this from coming back:

- **The attacks run against both versions.** They [must fail now](crates/verify/tests/false_proofs.rs), and they [must still succeed](bench/tests/false_proofs.rs) against the first version, which is kept unchanged in [`bench`](bench). A test that cannot fail proves nothing.
- **The type system helps.** The verifier takes a `LeafHash`, which can only be made from an entry's content. Passing it an inner node does not compile.

### A root means nothing without its size

This is easy to overlook, because it is true of correct implementations as well. The proof that an entry is number 2 of 3 is, hash for hash, also a proof that it is number 1 of 2 under the same root. RFC 9162 is not wrong here. It simply expects that size and root come together, which is why a checkpoint signs both. A test named `a_root_means_nothing_without_its_size` states it.

### What a verdict rests on

A receipt is checked in this order, and the first failure decides:

1. **Form.** Every receipt has exactly one valid spelling. Base64 has to be canonical, numbers have no leading zeros, and nothing may follow the end.
2. **The log's signature,** by the key that the *verifier* named. A receipt never says which key to trust, since a forger would name their own.
3. **Cosignatures** by the witnesses that the verifier requires, all of them or a given number.
4. **Inclusion.** The entry is hashed with its salt, and the proof has to lead to the signed root.

Signatures by unknown keys are ignored, as the format demands, and the verdict says how many there were. A *bad* signature in the name of a known key rejects everything.

## The log on disk in depth

```text
entries    length │ salt │ data │ leaf hash      one record for each entry
tree       offset │ hash │ finished parents      one group for each entry
commit     size │ length of entries │ root │ checksum      two copies, written in turn
```

`entries` is the log. `tree` makes proofs fast and can be rebuilt. `commit` says how much of the other two is known to be on the disk.

### What an append guarantees

- **When it returns, the entries are durable.** They survive a killed process and a power cut, as long as the disk did what it reported.
- **If it does not return,** the log holds some of the batch from the start: none, a few or all, each one whole.
- **Stored entries never disappear quietly.** If `entries` has become shorter than `commit` says, the log cannot be appended to.

```mermaid
sequenceDiagram
  participant W as Writer
  participant E as entries
  participant T as tree
  participant C as commit
  W->>E: write records
  W->>T: write new nodes
  W->>E: flush
  W->>T: flush
  Note over W,T: from here on, a crash loses nothing
  W->>C: write size and root into the older copy
  W->>C: flush
  Note over W,C: only now does append return
```

The order is the point: `commit` must never describe bytes that a power cut could still take away. [`flush_order.sh`](crates/log/tests/flush_order.sh) watches the real system calls and fails if the order changes.

### Finding a hash without an index

Only the roots of *complete* subtrees are stored, in the order in which they are completed. They never change afterwards, so the file only grows:

```text
level 2          6                   Appending leaf 3 writes three nodes:
              /     \                its own hash (4), its parent (5) and
level 1      2       5               its grandparent (6). Leaf 4 completes
            / \     / \              nothing, so it writes only itself (7).
level 0    0   1   3   4   7
```

Before leaf *n* there are always `2n - popcount(n)` nodes, so the place of any node can be computed. Appending works like adding 1 in binary, where each carry is one finished parent. On average that is one extra hash.

A proof reads at most one stored hash for each level, and up to as many again for the unfinished right edge. That stays true for older sizes of the log, which is needed all the time: a receipt uses the last checkpoint, and the log has grown since.

### Readers do not wait

A reader looks at `commit` once and then reads only what it covers, which no writer ever changes. A service can keep a pipe into `append --jsonl` open for weeks while other processes sign checkpoints and export receipts.

### What the audit relies on

The verdict comes from the checkpoint alone. The audit reads every entry, computes the root as it was at the checkpoint's size, and compares. The log's own hashes serve only to say *which* entry changed, because whoever changed an entry could have changed those too. That is why the audit in the tour could name entry 1 the first time and not the second.

## Threat model

| Someone… | Noticed? |
|---|---|
| changes, removes, inserts or reorders entries covered by a checkpoint you kept | **Yes**, by `audit`, which names the first one that differs |
| does that and also fixes every hash in the log's files | **Yes**, by `audit`, but it cannot say which entry |
| alters a receipt, or makes one up | **Yes**, by `verify` |
| holds the signing key and rewrites the whole log | **Only** if an earlier checkpoint is kept where they cannot change it, by you or by a witness |
| holds the signing key and shows different logs to different people | **Only** if both sides require the same witness |
| changes an entry that is newer than the last checkpoint you kept | **No** |
| logs something false, or leaves something out | **No**. A log proves what was written, not what is true |
| gives you a wrong public key | **No**. Get keys from their owner, never along with a receipt |

**Which key to trust.** The verifier has to be told. The command line takes the key as an option, and the web page has a field for it and does not fill it in from the receipt. How the key reaches you is up to you: from the operator's website, in a contract, or in person.

**Where signing keys live.** In a file that only its owner can read, which the tool checks before each use. The key is not encrypted, so whoever has root on that machine has the key. It is never printed, not even in debug output, and `keygen` never overwrites one.

**Entries that can be guessed.** A receipt contains hashes of neighbouring entries. Without precautions, anyone could test a guess such as "user 17 logged in" by hashing it. Each entry therefore gets its own random 128-bit salt, which only that entry's receipt reveals. What a receipt does show is the name and size of the log and the position of the entry.

**What nothing here protects:** the log against being deleted, the entries against being read by someone with access to the machine, and you against a witness who works with the operator.

## Hard problems and how they are solved

A Merkle tree is a page of code. Most of the work is in cases like these. The last column says where it is tested.

### Storage

| Problem | If ignored | What Counterfoil does | Test |
|---|---|---|---|
| A flush fails, and the next one succeeds | Linux may have dropped the data after the first failure, so the second success means nothing | The writer refuses to continue. Recovery writes the kept entries again instead of only flushing them | None, since a disk that fails on demand is needed |
| A half-written last entry looks like a damaged stored one | Either a crash blocks the log, or damage is silently "repaired" by dropping an entry | `commit` says how many entries must be there | `losing_committed_entries_is_an_error` |
| The only copy of `commit` is cut short while being replaced | The log cannot be opened | Two copies, written in turn, 4 KiB apart | `power_cut_during_the_commit` |
| The newest copy was written but not flushed when the process died | The next append would put both copies at risk | Opening the log flushes it again first | [`flush_order.sh`](crates/log/tests/flush_order.sh) |
| A read error is taken for the end of the file | Entries seem to be missing, or a witness seems to have no memory | Only a real end counts as one | `read_errors_are_not_mistaken_for_missing_data` |
| `init` is interrupted | A folder that is neither a log nor free | It can simply be repeated, and refuses if there is data | `an_interrupted_init_can_be_repeated` |

### Keys and witnesses

| Problem | If ignored | What Counterfoil does | Test |
|---|---|---|---|
| The operator signs two histories that contradict each other | Permanent evidence against an honest operator | Compares with the last checkpoint before signing | `an_honest_operator_cannot_sign_a_contradiction` |
| The witness loses its memory | It would accept whatever comes next, which is the best moment to rewrite history | Refuses until `--first-use` is given | `the_witness_follows_a_growing_log` |
| The witness's memory cannot be read | The same | An error, never "nothing seen yet" | `an_unreadable_memory_is_not_an_empty_one` |
| One witness key is listed under two names | One signer passes for "two of two", because the signature does not cover the name | Compares the keys, not the names | `log_and_witness_signatures_are_not_interchangeable` |
| Two processes sign at the same time | An older checkpoint could replace a newer one | A lock around comparing and replacing | `signing_in_parallel_is_orderly` |

### Telling the user

| Problem | If ignored | What Counterfoil does | Test |
|---|---|---|---|
| An entry contains control characters, or a line such as `VALID` | It could draw a false verdict in the terminal | Escapes them, and indents what belongs to the entry | `control_characters_cannot_draw_on_the_terminal` |
| Nobody reads the output, as in `audit … \| head -1` | A failed audit could end with status 0 | A closed pipe is never a success | `a_closed_pipe_is_not_a_success` |
| The audit's own bookkeeping is damaged | It would blame an entry that is fine | If the checkpoint proves the entries, it reports the files instead | `audit_finds_every_changed_byte` |
| A changed length shifts everything after it | Every later entry would be reported | Finds the next entry through the stored offsets | `audit_names_only_the_entry_whose_length_changed` |

## Design decisions

| Decision | Alternatives | Why | What it costs |
|---|---|---|---|
| **The verifier is its own crate** | One crate with features | It is what outsiders must trust, so it should be small enough to read, and it runs in the browser unchanged | Some types are shared across crates |
| **Published formats** ([C2SP](https://c2sp.org)) for everything that leaves the machine | A format of my own, probably JSON | Other tools can check the results. Go libraries do so in CI | Less freedom, for example about where the salt goes |
| **A commit record, flushed separately** | One file and one flush, with checksums | Can tell an unfinished append from a damaged entry | Three flushes for each append instead of one |
| **A salt for each entry** | No salt, or one secret for the whole log | Receipts do not leak neighbours, and revealing one salt reveals nothing else | 16 bytes for each entry |
| **The witness has no server** | HTTP, as in the C2SP protocol | `ssh` already moves text and controls access. The messages are the same, so HTTP could be added | Transport is left to the user |
| **`--first-use` has to be typed** | Trust the first checkpoint silently | Losing the memory must not look like a fresh start | One extra option, once |
| **Ed25519** | ML-DSA-44, which C2SP now recommends | Long-reviewed implementations and small signatures | Not safe against a future quantum computer |
| **One HTML file** for the browser | Separate files on a server | Can be saved, mailed and opened offline, and its policy can forbid all requests | A third more bytes, since WebAssembly is embedded as text |
| **Refuse extra checkpoint lines** | Allow them, as the format does | Nobody can sign something that the verifier is not shown | Logs that use them are not accepted |

[docs/DESIGN.md](docs/DESIGN.md) describes the formats exactly and explains these choices at more length. [docs/INTERVIEW.md](docs/INTERVIEW.md) goes through the hard parts with likely questions and answers.

## Testing

`cargo test` runs 76 tests in a few seconds once built. CI runs them on Linux and macOS, with rustfmt and with clippy warnings treated as errors.

| Suite | Tests | What it checks |
|---|---:|---|
| [`false_proofs.rs`](crates/verify/tests/false_proofs.rs) | 6 | The attacks that worked on the first version |
| [`merkle.rs`](crates/verify/tests/merkle.rs) | 8 | 196 published probes, 157 of which can be expressed, and every claim in every tree of up to 70 entries |
| [`receipt.rs`](crates/verify/tests/receipt.rs) | 13 | Signatures, policies, limits, and 116,000 altered receipts |
| [`tree.rs`](crates/log/tests/tree.rs) | 4 | Roots and proofs against `ct-merkle` for all trees of up to 130 entries, and the number of reads for a proof |
| [`crash.rs`](crates/log/tests/crash.rs) | 20 | 4,248 states after a power cut, damage to every byte of every file, and what the audit says about it |
| [`witness.rs`](crates/log/tests/witness.rs) | 14 | Rewritten histories, lost memory, and signing in parallel |
| [`cli.rs`](crates/log/tests/cli.rs) | 6 | The tool as a separate process, including the kill test |
| [`readme.rs`](crates/log/tests/readme.rs) | 1 | The examples in this file |
| Unit tests in [`crates/log/src`](crates/log/src) | 4 | Key files, replacing files, limits of the commit record |

CI also runs what `cargo test` cannot:

| Check | What it does |
|---|---|
| [`interop/`](interop/) | Go programs built on `sumdb/note` and `transparency-dev` check our receipts, and we check theirs |
| [`fuzz/`](fuzz/) | Five targets for everything that reads untrusted input: receipts, checkpoints and keys, witness requests, proofs, and the log's files |
| [`flush_order.sh`](crates/log/tests/flush_order.sh) | Traces the system calls of an append |
| [`web/test.mjs`](web/test.mjs) | Opens the page in Chrome with good and bad receipts, and tries to send data out of it |
| [`bench/tests`](bench/tests) | Confirms that the first version still accepts all the false proofs |

Killing a process loses nothing that the operating system has cached, so it cannot stand in for a power cut. `crash.rs` therefore builds the files that a cut could leave: every length, with the missing part absent, zero or garbage. Then it opens the log and checks every entry.

### What testing turned up

The first version that seemed to work still had serious faults. How they were found says more than the number of tests:

- **A test that tested nothing.** The kill test passed at once. But it also printed that 0 of 25 kills had interrupted anything, because it struck right after each confirmation. With an independent timer, 17 to 21 of 25 kills land inside a write, and the test now fails if none does.
- **An audit that looked away.** Planting faults in the code on purpose showed that nobody noticed when the audit skipped parts of `tree`. It really did skip them. It now checks every byte, and reads the file only once.
- **A failure that looked like success.** A review of the finished code found that `audit … | head -1` could exit with status 0 although the audit had failed, because a closed pipe was taken to mean that the reader had seen enough.
- **A key that erased itself.** The same review ran `keygen --out k.tmp`. The public key was written through a temporary file, which had the same name as the new secret.
- **A test that passed for the wrong reason.** An unreadable checkpoint was supposed to stop the operator from signing. The test saw an error, but it came from a later step. Again, planted faults gave it away.

## Benchmarks

Medians, for entries of 100 bytes. Measured with `cd bench && cargo run --release -- <directory>` on a laptop with an Intel Core i9-13900H, in WSL 2 (Ubuntu 24.04, ext4 on a virtual disk), with Rust 1.92.

| Entries | One proof, first version | One proof, now | Same, from disk | Hashes in a proof |
|---:|---:|---:|---:|---:|
| 1,000 | 194 µs | 0.51 µs | 5.00 µs | 10 |
| 10,000 | 2.5 ms | 0.47 µs | 5.40 µs | 14 |
| 100,000 | 24.5 ms | 0.87 µs | 8.66 µs | 17 |
| 1,000,000 | 265.0 ms | 0.98 µs | 9.76 µs | 20 |

| With 1,000,000 entries | First version | Now |
|---|---:|---:|
| Build the tree in memory | 542.4 ms | 191.6 ms |
| Check one proof | 7.09 µs | 1.49 µs |
| Audit the whole log on disk | – | 358.8 ms |

| Entries for each append | Time for each append | Entries per second |
|---:|---:|---:|
| 1 | 14.6 ms | 67 |
| 10 | 15.1 ms | 659 |
| 100 | 19.6 ms | 5,085 |
| 1,000 | 25.5 ms | 36,042 |
| 10,000 | 92.6 ms | 108,975 |

- **Proofs hardly depend on the size of the log any more.** The first version hashed the whole tree again for each one. The files are cached by the operating system here. From a cold disk, each hash may cost a read.
- **Building and checking** are faster mainly because this processor has instructions for SHA-256 and none for Keccak-256, not because of the design.
- **The worst case is one entry at a time.** Each append waits for three flushes, and the disk decides how long that takes: three runs gave 41, 80 and 67 entries per second. The last one is shown.
- **Batches make up for it.** `append --jsonl` forms them by itself from whatever arrives during a flush.

[docs/BENCHMARKS.md](docs/BENCHMARKS.md) has all sizes and more about how to read them.

## Reference

### Commands

| Command | What it does |
|---|---|
| `keygen NAME --out FILE [--witness]` | Make a signing key, and print the public one |
| `init LOG` | Create an empty log |
| `append LOG [ENTRY]` | Append one entry, or everything on stdin as one entry, of any bytes |
| `append LOG --jsonl [--ack]` | Append each line of stdin. With `--ack`, print the size each time a batch is on disk |
| `checkpoint LOG --key FILE` | Sign the current state |
| `receipt LOG INDEX [--checkpoint FILE] [--out FILE]` | Export one entry |
| `verify RECEIPT --log-key KEY [--witness-key KEY]… [--raw]` | Check a receipt. With `--raw`, write the entry's exact bytes to stdout |
| `audit LOG --checkpoint FILE --log-key KEY` | Compare a whole log with an earlier checkpoint |
| `witness-request LOG --log-key KEY [--old-size N]` | Ask a witness to sign the latest checkpoint |
| `witness --state DIR --key FILE --log-key KEY [--first-use]` | Be a witness: request on stdin, signature on stdout |
| `attach LOG --log-key KEY --witness-key KEY` | Add a witness's signature, from stdin, to the latest checkpoint |

`KEY` is a public key or a file that holds one. `--witnesses N` accepts any N of the listed witnesses instead of all.

### Exit status

| Status | Meaning |
|---:|---|
| 0 | Done, or the check passed |
| 1 | Something was checked and did not hold up, or a request was refused |
| 2 | The command could not be carried out |

### Formats

| What | Format |
|---|---|
| Tree and proofs | [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html) with SHA-256 |
| Checkpoint, key and signature | [checkpoint](https://c2sp.org/tlog-checkpoint) and [signed note](https://c2sp.org/signed-note) |
| Witness | [cosignature](https://c2sp.org/tlog-cosignature), and the messages of the [witness protocol](https://c2sp.org/tlog-witness) |
| Receipt | [tlog-proof](https://c2sp.org/tlog-proof) |

No cryptography was invented here. The hashing and signatures come from the RustCrypto and dalek projects.

## What else exists

None of the ideas are new. These projects were studied first, in December 2026:

| Project | What it does better, or before | What is different here |
|---|---|---|
| [siglog](https://github.com/prefix-dev/siglog) | A complete log server and witness for the same formats, with S3 and Postgres. Use it to run a public log | One local tool, single-file receipts, a browser page |
| [quipu-core](https://github.com/draft-dhgo/Quipu-Log) | An embedded audit log with retention, field encryption and search | An export that outsiders can check offline, witnesses |
| [etchlog](https://github.com/harungungorer/etchlog) | A self-hosted service with a dashboard, and checks in the browser | One receipt file, and one verifier instead of Java and TypeScript versions |
| [Nucleo](https://github.com/nucleoledger/nucleo) | The closest: portable receipts with an offline web page | The page runs the same code as the command line |
| [metamorphic-log](https://github.com/moss-piglet/metamorphic-log) | Already runs a Rust log verifier in the browser, as a toolkit | A finished tool and page, with crash-safe storage |

What I did not find elsewhere is the combination: one receipt file, salted by default, checked by the *same* verifier on the command line and on a ready-made page, in a codebase that can be read in one sitting.

## Known limits

**The log**
- One writer at a time, on one machine. There is no replication, deletion, retention or encryption at rest.
- Entries can have up to 1 MiB, because a receipt contains the whole entry.
- Appending single entries is slow, because each append waits for three flushes.
- An audit reads the whole log, 358.8 ms for a million small entries.

**Keys and witnesses**
- A signing key cannot be replaced without starting a new log. Hardware keys are not supported.
- A witness has to be asked, and something has to carry the messages.
- Ed25519 will not withstand a large quantum computer, so a receipt that has to convince someone in decades needs more.

**The project**
- CI covers Linux and macOS. Windows is untested.
- The code was tested a lot, but nobody has audited it independently.

## Origin

This started as a [Merkle tree in one file](https://github.com/The-Aethereal/merkle-tree-rust/tree/d82cde1), written to learn how inclusion proofs work.

| | First version | Now |
|---|---|---|
| Purpose | A library that nothing used | A log, receipts, a witness and a browser page |
| Verifier | Accepted [false proofs](#the-false-proofs) | Rejects all of them, and takes the size into account |
| Bad input | Panicked on an empty tree or a wrong index | Typed errors, fuzzed |
| Proofs | Hashed the whole tree again for each one | Read about 20 stored hashes |
| Storage | None | Crash-safe files |
| Hashing | Keccak-256, one function for everything | SHA-256 as in RFC 9162, so that others can check it |
| Tests | 5 | 76, plus fuzzing, Go programs and a real browser |
