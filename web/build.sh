#!/bin/sh
# Builds web/dist/counterfoil.html: the whole receipt checker in one file.
# Needs the wasm32-unknown-unknown target, wasm-bindgen-cli and Node.js.
set -eu
cd "$(dirname "$0")/.."

version=$(sed -n '/^name = "wasm-bindgen"$/{n;s/^version = "\(.*\)"$/\1/p;}' Cargo.lock)
if [ "$(wasm-bindgen --version 2>/dev/null)" != "wasm-bindgen $version" ]; then
    echo "wasm-bindgen $version is needed: cargo install wasm-bindgen-cli --version $version --locked" >&2
    exit 1
fi

cargo build --locked --release --target wasm32-unknown-unknown -p counterfoil-wasm
target=${CARGO_TARGET_DIR:-target}
wasm-bindgen --target no-modules --no-typescript --out-dir "$target/web" \
    "$target/wasm32-unknown-unknown/release/counterfoil_wasm.wasm"
node web/bundle.mjs "$target/web" web/dist/counterfoil.html
