# Provenance and reproducibility

## Sources

The extraction is based on [erskingardner/big-bitcoin-curves at beab0fc20249a63b8bf7f64c319be473398363e0e6fcfe2656d373f645533073](https://github.com/erskingardner/big-bitcoin-curves/tree/beab0fc20249a63b8bf7f64c319be473398363e0e6fcfe2656d373f645533073). The three manifests that cover the files below, at the root and in `compare/` and `ctgrind/`, each declare Apache-2.0 OR MIT. This repository keeps that choice.

| Upstream | Here |
| --- | --- |
| `compare/src/decaf448/field.rs` and `point.rs` | Adapted field, Edwards formulas, Decaf448 codecs and RFC 9496 B.1/B.2 tests in `src/`. Added the 32-bit field and secret cleanup. |
| `compare/src/decaf448/group.rs` | The fixed-base layout and width-five verification strategy informed `src/group.rs` and `src/recoding.rs`. Fourteen rows suffice because a reduced scalar has at most 446 bits. The new implementation has no benchmark backend trait or runtime table initialization. |
| `docs/DECAF448_SCHNORR.md` and `compare/src/decaf448/mod.rs` | The same `aux`, `nonce` and `challenge` tags, auxiliary mask, key encoding and signature equation. Signing now reports errors and offers opt-in post-signing verification (`sign_checked` / `sign_with_aux_checked`). Batch verification requires fresh randomness, rejects empty batches and zero coefficients, uses bounded scratch space with `alloc` disabled, and derives its coefficients under a new tag, `batchcoef`, where the original uses `batch` for both of its hashes. |
| `compare/reference/decaf448_schnorr.py` | The affine Python reference with its code unchanged. Upstream describes it as written from RFC 9496 and the draft above, independently of the Rust code in `compare/src/decaf448/`. The docstring here quotes that sentence and names local paths. One comment now names the [protocol definitions](PROTOCOLS.md), and one no longer likens the 112-byte hash output to Ed448's, which is 114 bytes. |
| `compare/vectors/decaf448_schnorr_v1.csv` | Unchanged. SHA-256 `fd3c5193d090ee529b984c1f4d7a84451e380169fd100b25ac6e36c1e732c7d0`. |
| `src/musig2_ops.rs` | Reference for ordered key lists, context binding and consumable nonces. The Decaf448 transcript and implementation are new. |
| `ctgrind/src/main.rs` | Adapted Valgrind client requests and taint helpers for a separate, test-only executable. |

The FROST adaptation, group-specific agreement hash and [multiparty transcript vectors](../vectors/protocols_v1.txt) are new. See the [complete protocol definitions](PROTOCOLS.md) for constants and related standards. The crate implements a selection of [libsecp256k1 capabilities](https://github.com/bitcoin-core/secp256k1/tree/813a75ea98aa5fde3956951114bdab0000e7d66d) through Rust types.

## Validation

Run commands from the repository root with Python 3.11 or newer. The reference scripts check tracked files by default. Pass `--write` to an individual reference script only to deliberately regenerate a fixture, then inspect its diff.

```sh
python3 -I reference/table.py
python3 -I reference/decaf448_schnorr.py
python3 -I reference/protocols.py
python3 -I scripts/check-locks.py
cargo test --locked --release --all-features
cargo test --locked --release --manifest-path fuzz/Cargo.toml --test differential
cargo run --locked --release --example cooperative
```

- The table script derives all affine entries by repeated addition of the RFC generator. Rust checks the compiled table against its own repeated additions. Unit tests compare fixed-base, arbitrary-base and public multiplication at edge cases and deterministic scalar samples.
- The affine reference checks the original signatures. The additional Python generator computes group keys and bound nonces from known discrete logs, checks final signatures with the affine verifier and records intermediate values. The code paths differ, but both implementations share a draft. Agreement cannot rule out a shared specification error.
- The isolated differential test compares wide scalar reduction, point multiplication, tweaking and decoding against RustCrypto `ed448-goldilocks` over 256 reproducible cases. The isolated verifier separately reconstructs the challenge and checks the compressed group equation for all 21 Schnorr vectors. The fuzz oracle described below reproduces the six signing vectors and the aggregate keys, package digests and signatures of the Python transcripts. The two sides are not independent throughout. Both hash with the same `shake` and `keccak` crates and compute with the same `crypto-bigint`: the library's scalars are its Montgomery form, while RustCrypto's scalars are its plain 448-bit integers and RustCrypto's field elements its Montgomery form. `scripts/check-locks.py` holds every crate the two lockfiles share to one version and checksum. The scalar comparisons, wide reduction included, therefore set two routines of one crate against each other. Only the field arithmetic, which is `fiat-crypto` in the library, and the point and codec formulas are compared with separately written code. None of this validates the new protocol design.
- The integration suite exercises malformed inputs, every bit flip of one signature, cancelling errors in a batch, RNG failures, swapped sessions, incorrect participants, changed shares and every subset for thresholds two through five with five participants. Compile-fail examples exercise one-use nonce ownership.
- [Machine-checked properties and mutation controls](../verification/README.md) complement these comparisons.
- The differential oracle and fuzzer, Valgrind harness and [Rust-to-Lean extractor](../verification/extract/Cargo.toml) use separate manifests. Check all four Cargo lockfiles when changing dependencies. The [limb translator](../verification/limbs.py) also pins the two Fiat source modules by SHA-256. Consumers resolving their own dependency versions should repeat the checks.

## Portability and instrumentation

```sh
rustup target add wasm32-wasip1 thumbv7em-none-eabihf aarch64-unknown-none wasm32-unknown-unknown
CARGO_TARGET_WASM32_WASIP1_RUNNER="node scripts/wasi.mjs" \
  cargo test --locked --release --target wasm32-wasip1 --lib --tests -- --test-threads=1
cargo check --locked --no-default-features --target thumbv7em-none-eabihf \
  --target aarch64-unknown-none --target wasm32-unknown-unknown
scripts/ctgrind.sh
scripts/ctgrind.sh --features compact-tables
scripts/fuzz-smoke.sh 60
```

The WASI runner uses Node with WASI preview 1. The bare-metal checks only compile. The fuzzer uses nightly Rust and cargo-fuzz. Its first argument specifies seconds per target. Optional remaining arguments select individual targets. Seeds come from the original CSV, small session headers, encodings above the field prime and batches with opposite errors on each pair of positions.

| Target | Checked behavior |
| --- | --- |
| `wire` | Compare each parser's decision to accept or reject with the RustCrypto decoders. Round-trip accepted wire encodings and compare Schnorr verification decisions with the RustCrypto-based verifier. |
| `sign` | Sign arbitrary messages, compare each signature with the oracle's and check the doubled key. |
| `musig2` | Exercise duplicate keys, additive tweaks and altered partials. Compare the aggregate key and the signature with the oracle's. |
| `frost` | Vary the threshold, subset and roster. Check wrong shares, repeated identifiers and bad partials. Compare the package digest and the signature with the oracle's. |
| `batch` | Compare randomized batches of up to 24 entries (under default `alloc` features, spanning Pippenger widths 4 and 5) with individual verification. |

The oracle is a second computation of the [protocol definitions](PROTOCOLS.md) in the [fuzz support library](../fuzz/src/lib.rs). It uses RustCrypto arithmetic and takes only the secrets and the random bytes each party draws, so a library that signs consistently but departs from the definitions no longer passes. It shares the `shake` and `crypto-bigint` crates with the library, as described under Validation: both sides hash with one implementation of SHAKE256, and the scalar arithmetic on both sides comes from one crate.

The fuzz RNG is deterministic for reproducibility. The protocol targets use small groups and deliberately exercise valid sessions before mutations. They cannot establish bounds on failure probability. Save failures from `fuzz/artifacts/<target>/` and replay with `cargo +nightly fuzz run <target> <file>`. The manual workflow prints failing inputs in base64. Reduce confirmed failures to deterministic regression tests before changing the implementation.

The Valgrind harness runs on Linux x86-64 or AArch64. It compiles the library's source files into a separate binary, once optimized and once unoptimized, marks secret inputs undefined, checks output equivalence, and counts new Memcheck reports. Memcheck reports a branch or a memory address that depends on a marked value. **The positive control intentionally produces reports.** A silent control or an added report in any check fails the harness. It checks wide reduction, fixed and arbitrary base multiplication, nonce hashing and response arithmetic on three input classes. It then runs four flows through the public API with the caller's random bytes and tweak marked: key generation, import, export, both tweaks of a signing key and of a verifying key, and negation; signing and key agreement; MuSig2 for two signers; FROST dealing, share export and import, and signing for two of three.

In those flows a value computed from a secret may decide a branch or an address only after one of the eight `declassify` calls in the library. [The list](../src/declassify.rs) gives the reason for each: the value is public by then, or it is one bit that the returned error reveals anyway, such as an invalid input or a zero result. The library's `declassify` does nothing. The harness's own tells Memcheck that the value is public, and the run fails unless a secret reaches every entry of the list, each from one call.

The harness checks the library's source, not its compiled artifact. It compiles every library module from the same file, its manifest repeats the library's dependencies and enables both protocol features, and `scripts/check-locks.py` holds its lockfile to the library's versions. Its machine code is still not a consumer's: the `declassify` calls are real, and the compiler, flags and target are those of the run. A new module or public function is not checked until it is added to the harness. This evidence is limited to the tested builds and paths. CI runs the harness on x86-64 only, so it covers neither another CPU nor the 28-bit field limbs and 32-bit scalar limbs of a 32-bit target, and neither profile enables overflow checks or debug assertions. The flows exercise valid inputs as well as selected rejection paths (noncanonical and zero scalars, cancelling tweaks, and a mismatched FROST share). Memcheck cannot measure instruction latency or physical leakage.

## Local timing diagnostic

Use an idle machine with a stable CPU configuration. Record the processor, OS, compiler, flags and sample count. Keep the output of each run, including failures.

```sh
cargo +stable run --locked --release --manifest-path ctgrind/Cargo.toml --bin timing -- 20000
```

The [timing program](../ctgrind/src/bin/timing.rs) compares scalar one, 224-bit leading-zero scalars (Minerva-style) and full-width synthetic scalars across public key derivation, multiplicative tweaks, ECDH key agreement, Schnorr signing, MuSig2 commit+sign (with the target signer in slot 1 so `a_1 = 1`), and FROST commit+sign (using explicit short vs full secret shares). It times both inputs in randomized order within each pair after 128 warm-up pairs. Inputs are generated deterministically outside the measured interval. It reports a paired t statistic on elapsed-time differences, both raw and symmetrically clipped at the 99th percentile of absolute differences. An intentionally extra derivation in the random class must be detected. Any tested operation reaching an absolute t of 4.5 in either statistic triggers investigation (note that testing eight classes against one threshold increases the occasional false-alarm rate under host jitter).

This is an exploratory signal on the measured binaries and input classes. A threshold crossing may reflect host noise or a real timing difference. A quiet result cannot exclude other leakage, particularly operand-dependent instructions, other input distributions, different CPUs or compiler changes. This test is intentionally opt-in.
