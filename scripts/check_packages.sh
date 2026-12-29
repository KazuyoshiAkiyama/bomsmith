#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# With the usual cargo home, each run would leave its unpacked crates there.
home=${CARGO_HOME:-$HOME/.cargo}
mkdir -p "$work/home/registry/index" "$work/home/registry/cache"
for part in index cache; do
	ln -s "$home/registry/$part"/index.crates.io-* "$work/home/registry/$part"
done
export CARGO_HOME="$work/home" CARGO_TARGET_DIR="$work/target"
cargo package --workspace --exclude xtask --allow-dirty
for package in "$work"/target/package/*.crate; do
	tar -tf "$package" | grep -q '^[^/]*/LICENSE$' || { echo "$package has no LICENSE"; exit 1; }
done
