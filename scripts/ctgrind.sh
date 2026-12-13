#!/usr/bin/env bash
# Linux x86_64 or aarch64. The intentional positive control reports a Memcheck error.
# The unoptimized build catches a secret-dependent branch that only the optimizer removes.
set -euo pipefail
cd "$(dirname "$0")/.."
for profile in release unoptimized; do
    cargo build --bin bitcoin-decaf-ctgrind --manifest-path ctgrind/Cargo.toml --profile "$profile" --locked "$@"
    valgrind --tool=memcheck --leak-check=no --error-limit=no --num-callers=16 \
        "${CARGO_TARGET_DIR:-ctgrind/target}/$profile/bitcoin-decaf-ctgrind"
done
