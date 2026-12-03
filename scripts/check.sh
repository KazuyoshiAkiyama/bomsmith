#!/bin/sh
# Local equivalent of the CI checks.
set -eu
cd "$(dirname "$0")/.."
(cd formal && lake build --wfail && lake test && lake env leanchecker --fresh Bomsmith &&
  lake exe oracle spdx2-tv-fuzz 20000 1 &&
  lake env lean Drafts/TagValue.lean && lake env lean Drafts/Stage1.lean)
if [ -f Cargo.toml ]; then
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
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
