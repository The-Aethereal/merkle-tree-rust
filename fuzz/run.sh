#!/bin/sh
# Runs every fuzz target at the same time. Usage: fuzz/run.sh [seconds]
# Needs a nightly toolchain, cargo-fuzz and Linux.
set -eu
cd "$(dirname "$0")"
seconds=${1:-60}
targets="receipt checkpoint witness_request proof log_files"
cargo +nightly fuzz build
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
pids=
for target in $targets; do
    mkdir -p "corpus/$target" "seeds/$target"
    cargo +nightly fuzz run "$target" "corpus/$target" "seeds/$target" -- \
        -max_total_time="$seconds" -max_len=4096 >"$logs/$target" 2>&1 &
    pids="$pids $!:$target"
done
failed=0
for entry in $pids; do
    if wait "${entry%%:*}"; then
        printf '%-16s %s\n' "${entry#*:}" "$(grep '^Done' "$logs/${entry#*:}")"
    else
        failed=1
        printf '%-16s FAILED\n' "${entry#*:}"
        tail -40 "$logs/${entry#*:}"
    fi
done
exit $failed
