#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 scripts/check_english.py
python3 scripts/check_sources.py
python3 scripts/test_pages.py
python3 scripts/test_third_party.py
python3 scripts/test_attention.py
python3 scripts/test_dependency_update.py
python3 scripts/test_patch_release.py
if command -v suikou >/dev/null; then
  python3 scripts/check_japanese.py
fi
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -q -p xtask -- gen-rust
git diff --exit-code schema crates/bomsmith-check/src/generated.rs
scripts/check_packages.sh
scripts/check_to_spdx2.sh
if python3 -c "import rdflib" 2>/dev/null; then
  tmp=$(mktemp)
  cargo run -q -p xtask -- sparql-features > "$tmp"
  python3 -I scripts/sparql_inventory.py --compare "$tmp"
  rm -f "$tmp"
fi
