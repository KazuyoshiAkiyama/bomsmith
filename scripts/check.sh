#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 scripts/check_english.py
python3 scripts/check_sources.py
python3 scripts/check_approved_statements.py
(cd formal && lake build --wfail && lake test && lake env leanchecker --fresh Bomsmith &&
  lake exe oracle spdx2-tv-fuzz 20000 1 &&
  lake env lean Drafts/Stage1.lean)
if [ -f Cargo.toml ]; then
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  scripts/check_to_spdx2.sh
  cargo run -q -p xtask -- gen-lean
  git diff --exit-code formal/Bomsmith/Generated
  python3 -I scripts/gen_json_lemmas.py > formal/Bomsmith/Proofs/Spdx2Json.lean
  git diff --exit-code formal/Bomsmith/Proofs/Spdx2Json.lean
  if python3 -c "import rdflib" 2>/dev/null; then
    tmp=$(mktemp)
    cargo run -q -p xtask -- sparql-features > "$tmp"
    python3 -I scripts/sparql_inventory.py --compare "$tmp"
    rm -f "$tmp"
  fi
fi
