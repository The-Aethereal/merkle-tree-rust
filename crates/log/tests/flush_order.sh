#!/bin/sh
# Watches the system calls of one append and checks the order that everything
# in store.rs relies on: entries and tree are flushed before the commit record
# is written, and the commit record is flushed before success is reported.
# Linux only; needs strace. Usage: flush_order.sh <path to the counterfoil binary>
set -eu
counterfoil=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
"$counterfoil" init log
strace -y -e trace=write,fdatasync -o trace "$counterfoil" append log hello >/dev/null

order=$(sed -nE 's/^(write|fdatasync)\([0-9]+<([^>]*)>.*/\1 \2/p' trace |
    sed -E 's# [^ ]*/log/# #; s#^write (/|pipe).*#report#')
printf '%s\n' "$order"
[ "$order" = "write entries
write tree
fdatasync entries
fdatasync tree
write commit
fdatasync commit
report" ]
echo "flush order: ok"
