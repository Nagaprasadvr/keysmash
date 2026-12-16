#!/usr/bin/env bash

set -euo pipefail
# Lints, then runs the test suite; extra args go to `cargo test` (e.g. a test name filter).
manifest="$(dirname "$0")/../Cargo.toml"
echo "==> clippy"
cargo clippy -q --manifest-path "$manifest" --all-targets -- -D warnings
echo "==> tests"
exec cargo test --manifest-path "$manifest" -- "$@"
