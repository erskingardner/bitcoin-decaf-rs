#!/usr/bin/env bash
# Linux x86_64 or aarch64. The intentional positive control reports a Memcheck error.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --bin bitcoin-decaf-ctgrind --manifest-path ctgrind/Cargo.toml --release --locked
exec valgrind --tool=memcheck --leak-check=no --error-limit=no --num-callers=16 \
    "${CARGO_TARGET_DIR:-ctgrind/target}/release/bitcoin-decaf-ctgrind"
