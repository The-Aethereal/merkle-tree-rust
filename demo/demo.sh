#!/bin/sh
# Writes a log, keeps a checkpoint, changes an old entry on disk, and lets the
# audit find it. Usage: demo/demo.sh [path to the counterfoil binary]
set -eu
binary=${1:-}
if [ -z "$binary" ]; then
    cd "$(dirname "$0")/.."
    cargo build --quiet --release
    binary=${CARGO_TARGET_DIR:-target}/release/counterfoil
fi
binary=$(realpath "$binary")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
counterfoil() { "$binary" "$@"; }

say() { printf '\n# %s\n' "$1"; }
show() { printf '$ %s\n' "$1"; eval "$1" || printf '(exit status %s)\n' "$?"; }

say "The operator makes a key, starts a log and pipes events into it."
show 'counterfoil keygen example.com/payments --out log.key'
show 'counterfoil init log'
cat >events.jsonl <<'JSON'
{"action":"payment.create","actor":"sam","invoice":"INV-2041","amount":1280}
{"action":"payment.approve","actor":"dana","invoice":"INV-2041","amount":1280}
{"action":"limit.change","actor":"root","limit":5000}
{"action":"logout","actor":"dana"}
JSON
show 'cat events.jsonl | counterfoil append log --jsonl'

say "An auditor keeps a signed checkpoint where the operator cannot reach it."
show 'counterfoil checkpoint log --key log.key > auditor.checkpoint'
show 'cat auditor.checkpoint'

say "A receipt proves one entry to an outsider, who needs only the public key."
show 'counterfoil receipt log 1 --out entry-1.tlog-proof'
show 'counterfoil verify entry-1.tlog-proof --log-key log.pub'

say "The log grows. The audit confirms that nothing old has changed."
show 'counterfoil append log "{\"action\":\"login\",\"actor\":\"kim\"}"'
show 'counterfoil audit log --checkpoint auditor.checkpoint --log-key log.pub'

say "Now someone edits an old entry directly on disk: dana becomes evan."
show "perl -pi -e 's/dana\",\"invoice/evan\",\"invoice/' log/entries"
show 'counterfoil audit log --checkpoint auditor.checkpoint --log-key log.pub'
