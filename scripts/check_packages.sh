#!/bin/sh
# It works on a copy, because cargo does not package crates with `publish = false` together.
set -eu
cd "$(dirname "$0")/.."
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
git ls-files -z bomsmith crates xtask schema spec-sources LICENSES LICENSE NOTICE README.md Cargo.toml Cargo.lock |
	tar -c --null -T - | tar -x -C "$copy"
cd "$copy"
sed -i 's/^publish = false$/publish = true/' Cargo.toml
{
	echo '[patch.crates-io]'
	sed -n '/^spdx3-rs = { git/s/, version = "[^"]*"//p' Cargo.toml
} >patch.toml
# Cargo keeps unpacked crates in its home and does not see that a crate with the same version changed.
home=${CARGO_HOME:-$HOME/.cargo}
mkdir -p home/registry/index home/registry/cache
ln -s "$home/git" home/git
for part in index cache; do
	ln -s "$home/registry/$part"/index.crates.io-* "home/registry/$part"
done
export CARGO_HOME="$copy/home" CARGO_TARGET_DIR="$copy/target"
cargo package --workspace --exclude xtask --config patch.toml
for package in target/package/*.crate; do
	tar -tf "$package" | grep -q '^[^/]*/LICENSE$' || { echo "$package has no LICENSE"; exit 1; }
done
