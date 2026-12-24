# Counterfoil

[![CI](https://github.com/The-Aethereal/merkle-tree-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/The-Aethereal/merkle-tree-rust/actions/workflows/ci.yml)

A tamper-evident log, with receipts anyone can check. Written in Rust.

- **Whoever runs a server can quietly edit its audit log.** With Counterfoil, a change to any entry
  covered by a checkpoint you saved earlier is detected.
- **Proving one log entry to an outsider usually means sharing the whole log, or asking to be
  believed.** Counterfoil exports one entry as a small text file. Anyone with the log's public key
  can check it offline, in a terminal or a browser, and it does not reveal the other entries.

*A counterfoil is the part of a ticket or cheque that you keep, to prove later what the other part
said.*

## See it catch a change

This is the output of [`demo/demo.sh`](demo/demo.sh), shortened. CI checks that it is still what the
tool prints.

```console
# The operator makes a key, starts a log and pipes events into it.
$ counterfoil keygen example.com/payments --out log.key
example.com/payments+2490754e+AYJab8DmHkhwcMU8rOdIAlxwiNwThjq2PAmSO+0ODtZQ
$ counterfoil init log
$ cat events.jsonl | counterfoil append log --jsonl
appended entries 0 to 3 (log size 4)

# An auditor keeps a signed checkpoint where the operator cannot reach it.
$ counterfoil checkpoint log --key log.key > auditor.checkpoint
$ cat auditor.checkpoint
example.com/payments
4
DEe2qDFq0Jzv+hgfpfroDvYQ0fNWXW9iNLR1R1N5pFc=

— example.com/payments JJB1TnaxYyAa1EGYDNM9ZzMuT1nMti5BrYd89mjoGWV+qsitDm3lG9BYWVX5/tGfQ9ml06eBRxOtDLzQJ8A9TjAR9gw=

# A receipt proves one entry to an outsider, who needs only the public key.
$ counterfoil receipt log 1 --out entry-1.tlog-proof
$ counterfoil verify entry-1.tlog-proof --log-key log.pub
VALID    entry 1 of example.com/payments
         in the signed checkpoint of size 4
entry    {"action":"payment.approve","actor":"dana","invoice":"INV-2041","amount":1280}

# Now someone edits an old entry directly on disk: dana becomes evan.
$ perl -pi -e 's/dana","invoice/evan","invoice/' log/entries
$ counterfoil audit log --checkpoint auditor.checkpoint --log-key log.pub
checkpoint  signature valid, covers the first 4 entries
history     CHANGED: those entries are not the ones that were signed
entry 1     ALTERED or unreadable
result      FAIL
(exit status 1)
```

And the receipt in the [browser checker](web/), before and after changing one digit of the entry:

| Genuine | One digit changed |
|---|---|
| ![A green ticket marked Genuine, showing the entry and four passed checks](docs/images/genuine.png) | ![A red ticket marked Not valid: the entry is not in the signed log](docs/images/tampered.png) |

The page is one HTML file that runs the same Rust verifier as the command line, compiled to
WebAssembly. Its security policy forbids it to contact any server, and the browser enforces that.

## Try it

```sh
cargo install --locked --git https://github.com/The-Aethereal/merkle-tree-rust counterfoil

counterfoil keygen example.com/audit --out log.key     # also writes log.pub
counterfoil init log
my-service | counterfoil append log --jsonl            # one entry for each line
counterfoil checkpoint log --key log.key > saved       # keep a copy somewhere else
counterfoil receipt log 0 --out entry.tlog-proof
counterfoil verify entry.tlog-proof --log-key log.pub
counterfoil audit log --checkpoint saved --log-key log.pub
```

Until this is merged, add `--branch feat/tamper-evident-log` to the first command. To build the
browser checker, run `web/build.sh`, or download it from the artifacts of any CI run.

A **witness** runs on a machine the log's operator does not control. It remembers the last
checkpoint and cosigns a new one only if the log was extended, not rewritten:

```sh
counterfoil witness-request log --log-key log.pub --old-size 0 |
  ssh witness.example counterfoil witness --state seen --key witness.key --log-key log.pub --first-use |
  counterfoil attach log --log-key log.pub --witness-key witness.pub
```

From then on, `--old-size` is the size it last cosigned, and `--first-use` is left out.

## How it works

Entries are the leaves of a Merkle tree, as in [RFC 9162][rfc] (Certificate Transparency). Its root
hash depends on every entry.

```text
                       root  ◄── signed, together with the size: a checkpoint
                     /      \
                 h(0,1)    [h(2,3)]        A receipt for entry 1 holds the entry, its salt,
                 /    \     /    \         the two hashes in brackets, and the checkpoint.
              [h0]    h1   h2    h3        Hashing upwards from entry 1 must give the
                      ▲                    signed root.
                   entry 1
```

- A **checkpoint** is the size and root hash, signed with Ed25519.
- An **inclusion proof** shows that an entry is under a root, with about log2(size) hashes: 20 for a
  million entries.
- A **consistency proof** shows that a newer tree only added to an older one. Witnesses check it.
- A **receipt** is an entry, its inclusion proof and a checkpoint, in the standard
  [`tlog-proof`][proof] format.

| Part | Lines | Job |
|---|--:|---|
| [`crates/verify`](crates/verify/src) | 914 | Everything a verifier has to trust. No I/O, storage, signing or clock. Three direct dependencies: `sha2`, `ed25519-dalek`, `base64ct` |
| [`crates/log`](crates/log/src) | 1,883 | Storage, signing, witness, audit and the command line |
| [`crates/wasm`](crates/wasm/src) and [`web`](web) | 436 | The browser checker |

There is no `unsafe` in any of them; the compiler enforces it.

## What it protects against, and what it does not

| Someone… | Noticed? |
|---|---|
| changes, removes, inserts or reorders entries covered by a checkpoint you kept | **Yes**, by `audit`, which names the first one that differs |
| does that and also fixes every hash in the log's files | **Yes**, by `audit`, but it can no longer say which entry |
| alters a receipt, or makes one up | **Yes**, by `verify` |
| holds the signing key and rewrites the whole log | **Only** if an earlier checkpoint is kept where they cannot change it, by you or a witness |
| holds the signing key and shows different logs to different people | **Only** if both sides require the same witness |
| changes an entry newer than the last checkpoint you kept | **No** |
| logs something false, or does not log something | **No**. A log proves what was written, not what is true |
| gives you a wrong public key | **No**. Get keys from their owner, never along with a receipt |

- **Which key to trust.** A receipt never says so. The verifier passes the key in, and the web page
  makes you paste it. How you get it is up to you: from the operator's website, a contract, or in person.
- **Where signing keys live.** In a file only its owner can read (mode 0600), which the tool refuses
  to use if others can read it. The key is not encrypted, so anyone with root on that machine has it.
  Hardware keys are not supported, and a key cannot be replaced without starting a new log.
- **Guessable entries.** A receipt contains hashes of other entries. Without precautions, anyone could
  test a guess such as "user 17 logged in" by hashing it. Each entry is therefore hashed with its own
  128-bit random salt, which only that entry's receipt reveals. A receipt still shows the size of
  the log and the position of the entry.

## If the power goes out

Once `append` returns, the entries are on disk. If it does not return, reopening the log finds the
complete entries that made it, in order, and drops a half-written last one. If the file has become
shorter than what was once acknowledged, the log refuses further entries instead of carrying on
without the old ones.

This holds because each append flushes the data first and a small commit record second. The tests cut
the files off at every byte, with the rest missing, zero or garbage, and open the result. They also
kill a busy writer 25 times on a real disk. The limit is a disk that reports a flush it has not done.

## Benchmarks

Measured with `cd bench && cargo run --release -- <directory>` on an Intel Core i9-13900H laptop
running Ubuntu 24.04 in WSL 2, on ext4 on a virtual disk, with Rust 1.92. Medians, 100-byte entries.
The [full results](docs/BENCHMARKS.md) include more sizes.

| In memory, 1,000,000 entries | First version | Now |
|---|--:|--:|
| Build the tree | 542.4 ms | 191.6 ms |
| Produce one proof | 265.0 ms | 0.98 µs |
| Check one proof | 7.09 µs | 1.49 µs |
| Hashes in a proof | 20 | 20 |

The first version rebuilt the tree for every proof. Now a proof reads about 20 stored hashes, and
on disk that takes 9.76 µs. Part of the difference in the other rows comes from SHA-256, which
this processor has instructions for, replacing Keccak-256.

| Durable appends | Time per append | Entries per second |
|---|--:|--:|
| 1 entry per append | 14.6 ms | 67 |
| 10 entries per append | 15.1 ms | 659 |
| 100 entries per append | 19.6 ms | 5,085 |
| 1,000 entries per append | 25.5 ms | 36,042 |
| 10,000 entries per append | 92.6 ms | 108,975 |

**Appending one entry at a time is slow**, because each append waits for three disk flushes. It also
varies: three runs on this machine gave 41, 80 and 67 entries per second. Batching is the remedy, and
`append --jsonl` does it by itself: lines that arrive during one flush share the next.

## The false proofs the first version accepted

This project began as a [one-file Merkle tree](bench/src/original.rs) whose tests all passed. Its
verifier still accepted proofs of things that were not true:

| It accepted | Cause | Now |
|---|---|---|
| The proof for leaf 5 of 8 at index 13, 21 or 8005 | Only the lowest bits of the index were used | The verifier takes the tree size, which fixes the length and shape of every proof |
| The last of 3 leaves at index 3, which does not exist | An odd last node was paired with itself | It moves up unpaired, as in RFC 9162 |
| The same root for `[a, b, c]` and `[a, b, c, c]` | The same | The same |
| An inner node as a leaf, and the root as a leaf at any index | Leaves and nodes were hashed alike | Different prefixes. The `LeafHash` type can only be made from an entry, so passing in a node does not compile |

It also panicked on an empty tree and on a bad index. The attacks are kept as tests in two places:
they [must fail against the current code](crates/verify/tests/false_proofs.rs) and
[must succeed against the first version](bench/tests/false_proofs.rs), which proves that the tests can fail.

## How it is tested

| What | How |
|---|---|
| Against published data | 196 probes from [transparency-dev/merkle][tdm]: 157 run and agree, except for one [documented difference](docs/DESIGN.md#one-difference-from-the-go-library), and 39 contain values the types cannot hold |
| Against other implementations | Roots and proofs equal [`ct-merkle`][ctm]'s byte for byte for every tree up to 130 leaves. Receipts and keys are exchanged [both ways with Go libraries](interop/) |
| Against tampering | Every one-byte change to a receipt is rejected, if the verifier lists the keys of all its signers. So is every wrong index in every tree up to 70 leaves |
| Against crashes | Files cut off at every byte, a kill loop, and a [system call trace](crates/log/tests/flush_order.sh) of the flush order |
| Against hostile input | Five [fuzz targets](fuzz/fuzz_targets), for receipts, checkpoints and keys, witness requests, proofs and damaged log files |
| Of the tests themselves | Of 463 small faults put into the verifier and the log by [`cargo-mutants`](https://mutants.rs) (all but the command line), the tests notice 455. The other 8 change speed or disk flushes, not results |

## What else exists

None of the ideas here are new. I read these projects first, in December 2026:

- **[siglog](https://github.com/prefix-dev/siglog)** is a far more complete log server and witness for the
  same C2SP formats, with S3 and Postgres storage. Use it to run a public log.
- **[quipu-core](https://github.com/draft-dhgo/Quipu-Log)** is an embedded audit log with retention, field
  encryption and search, and its own crash tests. I found no way to export one entry for an offline check.
- **[etchlog](https://github.com/harungungorer/etchlog)** is a self-hosted log service with a dashboard.
  It can check an entry offline from separate files, and in the browser with a TypeScript version of
  its Java verifier.
- **[Nucleo](https://github.com/nucleoledger/nucleo)** is the closest: portable receipts with an offline
  web page. The page uses a separate TypeScript implementation.
- **[metamorphic-log](https://github.com/moss-piglet/metamorphic-log)** already runs a Rust log verifier
  in the browser, as a toolkit for developers.

What I did not find elsewhere is the combination: one receipt file with salted entries by default,
checked by the *same* verifier source on the command line and on a ready-made page, in a codebase
small enough to read in one sitting.

## Known limits

- One writer at a time, on one machine. No replication, deletion, retention rules or encryption at rest.
- Entries are at most 1 MiB, since a receipt contains the whole entry.
- `audit` reads the whole log: 358.8 ms for a million 100-byte entries.
- A witness has to be asked. The commands exchange text and leave transport to you, for example `ssh`.
- Ed25519 signatures would not withstand a large quantum computer. C2SP now recommends ML-DSA-44; I chose
  Ed25519 for its longer record of review.
- CI covers Linux and macOS. Windows is untested.
- Nobody has audited this code independently.

More detail: [design decisions and formats](docs/DESIGN.md), [questions and answers](docs/INTERVIEW.md).

[rfc]: https://www.rfc-editor.org/rfc/rfc9162.html
[proof]: https://c2sp.org/tlog-proof
[tdm]: https://github.com/transparency-dev/merkle
[ctm]: https://github.com/rozbb/ct-merkle
