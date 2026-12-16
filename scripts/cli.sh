#!/usr/bin/env bash

set -euo pipefail
# Runs keysmash from any directory; caller's cwd is kept so relative @file paths still work.
# Release build: the brute-force searches are far too slow unoptimised.
exec cargo run -q --release --manifest-path "$(dirname "$0")/../Cargo.toml" --bin keysmash -- "$@"
