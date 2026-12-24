#!/bin/sh
# Exchanges receipts and keys with independent Go implementations, both ways.
# Usage: interop/run.sh <path to the counterfoil binary>
set -eu
counterfoil=$(realpath "$1")
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go build -o "$work/interop" .
cd "$work"

"$counterfoil" keygen example.com/log --out log.key >/dev/null
"$counterfoil" keygen witness.example/w1 --witness --out witness.key >/dev/null
"$counterfoil" init log
seq 1 200 | "$counterfoil" append log --jsonl >/dev/null
"$counterfoil" checkpoint log --key log.key >/dev/null
"$counterfoil" witness-request log --log-key log.pub |
    "$counterfoil" witness --state seen --key witness.key --log-key log.pub --first-use |
    "$counterfoil" attach log --log-key log.pub --witness-key witness.pub >/dev/null
for index in 0 1 127 128 199; do
    "$counterfoil" receipt log "$index" --out receipt
    ./interop verify receipt log.pub witness.pub
done

mkdir go
./interop make go
"$counterfoil" verify go/receipt --log-key go/log.pub --witness-key go/witness.pub
# A key made by Go signs for Counterfoil.
"$counterfoil" init go/log
"$counterfoil" checkpoint go/log --key go/log.key >/dev/null
echo "interop: ok"
