<img src="assets/icon.svg" width="64" height="64" alt="">

# bitcoin-decaf

A single Rust crate for Schnorr signatures, MuSig2 multisignatures and FROST threshold signatures over [Decaf448](https://www.rfc-editor.org/rfc/rfc9496.html#section-5). All three paths produce a 112-byte signature that the same verifier accepts under a 56-byte public key.

**Experimental and unaudited. Do not use this code to secure funds.** The signing protocols are drafts. Bitcoin consensus and existing secp256k1 software cannot verify these signatures.

## Getting started

Use a local path dependency while the protocols are under review. The example uses the operating system RNG through `getrandom`. The library accepts a caller-supplied `rand_core::TryCryptoRng`.

```toml
[dependencies]
bitcoin-decaf = { path = "../bitcoin-decaf-rs" }
getrandom = { version = "0.4", features = ["sys_rng"] }
```

```rust
use bitcoin_decaf::{Error, Signature, SigningKey, VerifyingKey};
use getrandom::SysRng;

fn main() -> Result<(), Error> {
    let key = SigningKey::generate(&mut SysRng)?;
    let message = b"example message";
    let signature = key.sign(message, &mut SysRng)?;

    let public = VerifyingKey::from_bytes(&key.verifying_key().to_bytes())?;
    let received = Signature::from_bytes(&signature.to_bytes())?;
    public.verify(message, &received)
}
```

Run `cargo run --locked --example cooperative` for [both multiparty protocols](examples/cooperative.rs). The example simulates all roles locally. A real signer independently authenticates its group, approves the message and checks the round-one list.

## Scope

| API | What it provides |
| --- | --- |
| `SigningKey`, `VerifyingKey` | Key generation, canonical parsing and serialization, additive and multiplicative tweaks, negation, public key sums and Decaf448 key agreement |
| `Signature`, `verify_batch` | Single signing with auxiliary randomness, verification and randomized batch verification |
| `musig2` | Ordered key aggregation, additive tweaks, two-nonce signing, partial verification and checked aggregation |
| `frost` | Trusted-dealer t-of-n sharing, verified import against public polynomial commitments, subset signing, partial verification and checked aggregation |

The crate targets Rust 1.87 or later and uses `no_std`. Both default features, `musig2` and `frost`, enable `alloc`. Applications can enable `alloc` separately to use adaptive batch verification with scratch space proportional to the batch size. With `default-features = false` and no features enabled, the core needs no heap. Batch verification then processes 16 items at a time using eight point buckets and packed scalar digits.

The six direct library dependencies are `fiat-crypto` for the base field, `crypto-bigint` for scalars, `shake` for SHAKE256, `rand_core` for RNG traits, `subtle` for selection and equality, and `zeroize` for secret storage. Default dependency features are disabled. The library forbids unsafe Rust. The isolated test tools have separate manifests and lockfiles.

The API takes inspiration from [libsecp256k1](https://github.com/bitcoin-core/secp256k1). There is no C ABI, ECDSA, recovery, ElligatorSwift, Bitcoin transaction logic or distributed key generation. Keys are Decaf448 group elements, with no x-only or parity convention. Ed448 and X448 have different encodings and protocols.

## Review and testing

- [Protocol definitions and wire formats](docs/PROTOCOLS.md) describe all hashes, scalar encodings, round inputs and deviations from related standards.
- [Security assumptions and assurance limits](SECURITY.md) cover nonce management, dealer trust, secret handling and work required before deployment.
- [Formal verification](verification/README.md) explains how Lean checks formulas extracted from Rust and arithmetic from both Fiat backends. It includes replay commands and the limits of the Lean, Kani, Tamarin and PARI/GP results.
- [Provenance and reproducibility](docs/PROVENANCE.md) identifies the extracted code and the comparisons with other implementations, and says what each of those shares with the library.

```sh
cargo test --locked --all-features
cargo test --locked --no-default-features
cargo test --locked --release --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo doc --locked --no-deps
python3 -I reference/decaf448_schnorr.py
python3 -I reference/protocols.py
python3 -I reference/table.py
cargo test --locked --release --manifest-path fuzz/Cargo.toml --test differential
```

Run `scripts/fuzz-smoke.sh 60` with nightly Rust and cargo-fuzz to exercise all five seeded targets for one minute each. To focus on threshold signing and batches, use `scripts/fuzz-smoke.sh 600 frost batch`. The [extended fuzz workflow](.github/workflows/fuzz.yml) runs the five targets independently on manual dispatch.

Dual licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
