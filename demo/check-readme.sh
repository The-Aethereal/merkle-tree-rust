#!/bin/sh
# Checks that the demo in the README is what the tool really prints. Keys,
# hashes and signatures are random, so only their place is compared.
# Usage: demo/check-readme.sh <path to the counterfoil binary>
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
hide_random() { sed -E 's#\+[0-9a-f]{8}\+#+ID+#; s#[A-Za-z0-9+/]{42,}=*#BASE64#'; }

sh "$(dirname "$0")/demo.sh" "$1" | hide_random >"$work/real"
# The README shows the same output in several blocks, each marked "console".
sed -n '/^```console$/,/^```$/p' "$(dirname "$0")/../README.md" | grep -v '^```' |
    hide_random >"$work/shown"
while IFS= read -r line; do
    grep -qxF -- "$line" "$work/real" || {
        printf 'not in the output of the demo: %s\n' "$line" >&2
        exit 1
    }
done <"$work/shown"
[ -s "$work/shown" ]
echo "README demo: ok"
