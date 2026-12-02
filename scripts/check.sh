#!/bin/sh
# Local equivalent of the CI checks.
set -eu
cd "$(dirname "$0")/.."
(cd formal && lake build --wfail && lake test && lake env leanchecker --fresh Bomsmith)
if [ -f Cargo.toml ]; then
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo run -q -p xtask -- gen-lean
  git diff --exit-code formal/Bomsmith/Generated
fi
