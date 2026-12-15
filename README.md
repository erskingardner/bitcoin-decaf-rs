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
| `SigningKey`, `VerifyingKey` | Key generation, canonical parsing and serialization, additive and multiplicative tweaks, negation and public key sums |
| `ecdh` | Dedicated Decaf448 key agreement (`SecretKey`, `PublicKey`), type-separated from signing keys |
| `Signature`, `verify_batch` | Single signing with auxiliary randomness, verification and randomized batch verification |
| `musig2` | Ordered key aggregation, hashed and raw additive tweaks, message-bound or pre-committed two-nonce signing, 112-byte `AggNonce` sessions, stateless deterministic last-signer, partial verification and checked aggregation |
| `frost` | Trusted-dealer t-of-n sharing, verified import against public polynomial commitments, subset signing with optional session salt, partial verification and checked aggregation |

The crate targets Rust 1.100 or later and uses `no_std`. Both default features, `musig2` and `frost`, enable `alloc`. Applications can enable `alloc` separately to use adaptive batch verification with scratch space proportional to the batch size. With `default-features = false` and no features enabled, the core needs no heap. Batch verification then processes 8 items at a time using eight point buckets and packed scalar digits.

The six direct library dependencies are `fiat-crypto` for the base field, `crypto-bigint` for scalars, `shake` for SHAKE256, `rand_core` for RNG traits, `subtle` for selection and equality, and `zeroize` for secret storage. Default dependency features are disabled. The library forbids unsafe Rust. The isolated test tools have separate manifests and lockfiles.

The API takes inspiration from [libsecp256k1](https://github.com/bitcoin-core/secp256k1). There is no C ABI, ECDSA, recovery, ElligatorSwift, Bitcoin transaction logic or distributed key generation. Keys are Decaf448 group elements, with no x-only or parity convention. Ed448 and X448 have different encodings and protocols.

## Embedded targets

The crate is `no_std` and requires a 32-bit or 64-bit target. For heap-free Schnorr and batch verification, set `default-features = false` and leave `alloc` disabled. Enabling `alloc`, `musig2` or `frost` on bare metal requires the firmware to initialize a global allocator, such as [`esp-alloc`](https://docs.rs/esp-alloc/). Both `thumbv7em-none-eabihf` and `riscv32imc-unknown-none-elf` automatically select 32-bit scalar limbs through `crypto-bigint`'s `cpubits` backend selection.

```toml
[dependencies]
bitcoin-decaf = { path = "../bitcoin-decaf-rs", default-features = false, features = ["compact-tables"] }
```

The optional `compact-tables` feature reduces the read-only fixed-base table from 28 KiB (14 rows of eight affine entries) to 8 KiB (four rows). The smaller table fits within the shared flash cache capacity of the ESP32-C3 (16 KiB) and ESP32-C6 (32 KiB). Secret fixed-base multiplication uses one point accumulator instead of eight, saving about 1.8 KiB of accumulator storage at the cost of 80 additional point doublings. Actual stack usage depends on the target and compiler. [ESP32-C3 technical reference manual](https://documentation.espressif.com/esp32-c3_technical_reference_manual_en.pdf), [ESP32-C6 datasheet](https://documentation.espressif.com/esp32-C6_datasheet_en.pdf)

The example adapts an `esp-hal` 1.1.1 TRNG to the crate's re-exported `rand_core` 0.10 traits. Enable the HAL's `unstable` feature and the feature for your chip. Keep the ADC-backed entropy source alive while generating random bytes, and avoid sampling application ADC channels concurrently with `TrngSource`. With Wi-Fi/BLE disabled, ESP32-C3/C6 hardware RNG relies on SAR ADC noise that can degrade or saturate under noisy power rails; although this crate conditions RNG draws through SHAKE256 for keys, dealer polynomials and nonces, production firmware should health-check hardware entropy and feed it into a dedicated CSPRNG/DRBG (and pair multiparty retries with a persistent monotonic counter via `commit_with_extra`). [`esp-hal` TRNG documentation](https://docs.espressif.com/projects/rust/esp-hal/1.1.1/esp32c3/esp_hal/rng/struct.Trng.html)

```rust
use bitcoin_decaf::{
    Error, SigningKey,
    rand_core::{TryCryptoRng, TryRng, utils},
};
use core::convert::Infallible;
use esp_hal::{
    peripherals::{ADC1, RNG},
    rng::{Trng, TrngSource},
};

struct HardwareRng(Trng);

impl TryRng for HardwareRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.random())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        utils::next_u64_via_u32(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl TryCryptoRng for HardwareRng {}

fn generate_key<'d>(rng: RNG<'d>, adc: ADC1<'d>) -> Result<SigningKey, Error> {
    let _source = TrngSource::new(rng, adc);
    let mut rng = HardwareRng(Trng::try_new().map_err(|_| Error::Randomness)?);
    SigningKey::generate(&mut rng)
}
```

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
