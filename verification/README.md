# Verification scope and replay

These checks run outside the library's dependency graph. Each tool establishes a different property. No check proves the entire crate secure. Read the [protocol specification](../docs/PROTOCOLS.md) and [deployment limits](../SECURITY.md) alongside the results.

## What is checked

| Evidence | Claim and boundary |
| --- | --- |
| [Parameters](parameters.py) | Reads the Rust order, Edwards constants, first affine table entry and straight-line exponent chain. Checks the exponent, inverse roots, nonsquare parameter and identifier bound. PARI/GP generates and validates primality certificates for p and ℓ, counts 4ℓ points on the birational Weierstrass curve and checks that twice the table representative has order ℓ. This relies on Python, PARI/GP and the coordinate conversion. The prime certificates are regenerated on each run. |
| [Fiat arithmetic](limbs.py) and [word bounds](lean/Decaf/Limbs.lean) | For each of the 32-bit and 64-bit P448 backends, Lean checks the translation of `relax`, `add`, `sub`, `opp`, `carry`, `carry_mul` and `carry_square`. Under the input bounds, arithmetic and casts fit their unsigned widths, all output limbs meet their bounds and the weighted result equals the specified operation modulo p. |
| [Field byte operations](codec.rs) | Kani checks both locked Fiat modules directly. Unpacking matches little-endian bit slices for all 56-byte inputs. Packing any tight array yields a value below p that differs from the original by zero or p. Selection returns the specified array for either choice bit. |
| [Canonical field parser](canonical.rs) | Kani checks the Rust field module with its actual dependencies. For every 56-byte input, parsing succeeds exactly below p. For accepted inputs it checks re-encoding, zero detection, parity and absolute value against independent byte arithmetic. |
| [Extracted Rust formulas](lean/Decaf/Rust.lean) and [refinement proofs](lean/Decaf/Refinement.lean) | Lean checks the exponent chain, inverse square root with numerator one, coordinate conversion, mixed addition and the point formulas. Addition, cached subtraction and doubling preserve validity for arbitrary valid extended inputs. Self-subtraction passes the identity test. Equality is an equivalence relation on valid points. After canonical parsing, the decoder accepts exactly even inputs with an inverse-square witness. The point is valid, passes the identity test exactly for zero input, and encodes back to the accepted field element. |
| [Edwards formulas](lean/Decaf/Edwards.lean) | In a field, checked decoding lands on the curve and X vanishes exactly for zero input. Under the nonsquare assumption, addition preserves the curve and its denominators stay nonzero. Covers XY = ZT, doubling versus self-addition and the effect of projective scaling on both formulas. |
| [Round trip](lean/Decaf/RoundTrip.lean) and [prime field](lean/Decaf/Prime.lean) | For prime p = 4m + 3, Fermat's theorem proves the inverse-square-root exponent works on nonzero squares. The even-root convention gives a unique root. For every even input satisfying the decoder's square witness, encoding the decoded point returns the input, including zero. Also proves the modular identity for reduction of a double-width input. Assumes correct arithmetic, constants and representation. |
| [Rust recoding](recoding.rs) | Kani imports [the production source](../src/recoding.rs). For every 56-byte integer below 2^446 it checks all 112 signed digits, each carry equation and the terminal carry. The width-five public step is checked for every 16-bit window and both carries, including table bounds and terminal conditions. The latter proof assumes the window was read at the correct offset. |
| [Fixed-base multiplication](lean/Decaf/Comb.lean) | The carry equations telescope. Regrouping into eight columns, using row bases 2^(32w) G and combining by four doublings per column yields the input scalar times G. Assumes correct signed table selection and group operations. The 112 table entries have a separate [recomputation check](../reference/table.py). |
| [Signing algebra](lean/Decaf/Signing.lean) | In a group with field scalars, checked partial equations imply the final Schnorr equation for MuSig2 with additive tweaks and for FROST. Proves the exact FROST weight formula, nonzero weights for distinct nonzero identifiers, reconstruction for every subset larger than the polynomial degree, and why a known zero share can be omitted. Also covers verification shares, generator binding, tweaks, agreement, valid batches, single-error rejection and uniqueness of a cancelling coefficient with all others fixed. No claim about hash distribution or batch error probability. |
| [Nonce model](Nonce.spthy) | Tamarin checks that signing and retry after abort are possible, a prepared pair is consumed at most once, and signing agrees with a preparation on the key, context and pair. The network never learns two different responses that one key made under one prepared pair. An active network controls requests and scheduling. The model assumes fresh randomness, linear state and no key compromise. It abstracts the context as a tuple and the rest of the signer list as an adversarial term. It has no scalar equations: responses are opaque terms, so it cannot show what a second response would reveal. A rule that sends a key refutes the statement about responses, because the network can then build two itself. A rule that sends only a nonce refutes nothing: the model says nothing about the secrecy of nonces. It does not prove unforgeability. |

## How Rust connects to Lean

The [limb translator](limbs.py) locates `fiat-crypto` with locked Cargo metadata and checks the SHA-256 digest of each P448 source file. This independently checks the exact Rust routines shipped by the locked dependency against the bounds the crate relies on. It reads a restricted grammar of straight-line unsigned operations and rejects unknown statements. For radix B = 2^28 or 2^56, tight limbs lie in [0, B] and loose limbs in [0, 3B], including the endpoints. Each instruction produces a bounded integer. Lean checks the bounds, the shift and mask identities and a polynomial identity for the full result in `ZMod P448`. Python proposes a divisibility witness. Lean verifies it and substitutes the actual carry quotients.

The [Rust extractor](extract/src/main.rs) reads selected functions in [field.rs](../src/field.rs) and [point.rs](../src/point.rs) using `syn`. It translates the expressions into field operations and propositions. The [wrapper checks](extract/src/guards.rs) compare the parameters and bodies of the field helpers to reviewed syntax. The point proofs start after canonical input parsing and end before byte serialization. The [parameter checks](parameters.py) separately validate the concrete constants behind the field hypotheses.

The mixed-addition theorem assumes the cached affine values are `xpy = x + y` and `dt = d·x·y`. Extraction does not cover the affine table constructors, identity, negation or selection. The doubling proof covers one step and leaves the `double_n` loop outside its scope.

Both translators are trusted. They operate on source syntax, without Rust name resolution, macro expansion or compiler semantics. The wrapper checks detect source changes but do not formally compose the individual backend theorems. Lean does not import Kani, Tamarin or PARI/GP results. There is no proof of the complete Decaf quotient group law, SHAKE, protocol unforgeability, the compiler or constant-time machine code. The custom protocols still need independent design review.

## Replay

Run each command from the repository root with Python 3.11 or newer. [CI](../.github/workflows/assurance.yml) separates the toolchains so a failed job cannot hide the results of others.

### Lean

Use stable Rust and Cargo plus Elan with the checked-in [toolchain](lean/lean-toolchain) and [mathlib lockfile](lean/lake-manifest.json). The cache download is optional. It avoids building mathlib from source.

```sh
(cd verification/lean && lake exe cache get \
  Mathlib.Algebra.BigOperators.Ring.Finset Mathlib.Algebra.Module.BigOperators \
  Mathlib.Data.ZMod.Basic Mathlib.Algebra.Order.Ring.Int Mathlib.Algebra.Field.Basic \
  Mathlib.FieldTheory.Finite.Basic Mathlib.LinearAlgebra.Lagrange \
  Mathlib.Tactic.LinearCombination Mathlib.Tactic.Module Mathlib.Tactic.Ring)
RUSTUP_TOOLCHAIN=stable python3 -I verification/proofs.py
```

The [driver](proofs.py) checks that regeneration matches `Rust.lean` byte for byte, builds the package and generates the backend proofs in `verification/lean/.lake/build/refinement/`. Running `lake build` alone skips regeneration and the backend proofs. The driver treats warnings as errors and checks each expected theorem with `#print axioms`. Only `propext`, `Quot.sound` and `Classical.choice` are allowed.

The extractor must reject changes to `Fe::ONE` and the byte order of `Fe::from_u64` before it treats those expressions as field numerals. Two further controls change the Rust addition sign and decoder parity in a temporary copy. Lean must fail at the corresponding proofs after re-extraction. On each backend the limb translator must reject a wrong operand and an overflowing operation for the expected reasons. Separate controls bypass the translator and require Lean to reject a stale certificate and an impossible bound.

To review a formula change, compare the extracted definitions before updating the checked-in file and replaying the proofs.

```sh
candidate=$(mktemp)
cargo +stable run --quiet --locked --manifest-path verification/extract/Cargo.toml -- src > "$candidate"
diff -u verification/lean/Decaf/Rust.lean "$candidate"
```

### Parameters and symbolic traces

Tested with PARI/GP 2.19.1, Tamarin 1.12.0 and Maude 3.5.1. On macOS, name each dependency from the Tamarin tap so [Homebrew trusts just those formulae](https://docs.brew.sh/Tap-Trust).

```sh
brew install pari tamarin-prover/tap/libbuddy tamarin-prover/tap/maude tamarin-prover/tap/tamarin-prover
```

```sh
python3 -I verification/parameters.py
python3 -I verification/traces.py
```

The [trace driver](traces.py) requires a verdict on each of the five lemmas in the model and in three intentionally weakened copies. The model must prove all five. Making pending state reusable permits replay: that copy must refute single use and the single response. Dropping the context check permits substitution: that copy must refute context agreement. Repeating entropy permits recreating a spent pair even with linear state: that copy must refute single use, the single response and retry, because a new attempt in the same context repeats the pair. The latter models the risk of VM snapshots and RNG rollback. Each copy must prove the lemmas not named for it. The driver does not read the lemma statements: it compares Tamarin's exit status, the lemma names and these 20 verdicts. An edit to the model or to a lemma that keeps them passes unnoticed.

### Rust and negative controls

```sh
cargo +stable install --locked kani-verifier --version 0.68.0
kani setup
python3 -I verification/kani.py
RUSTUP_TOOLCHAIN=stable python3 -I verification/mutations.py
```

[Kani's driver](kani.py) requires both recoding proofs and three reachable edge cases. It then expects two specific assertion failures in disposable copies with broken radix rounding and public-window carry logic. Read the driver's final exit status. A compilation error cannot satisfy the controls.

Six more harnesses check the two Fiat modules and require witnesses for packing with and without reduction on each. Two final harnesses run with `cargo kani` in a temporary crate using the root manifest and lockfile. One uses the original field module. The other reverses only the backend selection predicates. Both require witnesses for zero, an accepted odd field element and a noncanonical input. Both word sizes run on the host. This does not test the ABI or code generation of a 32-bit target.

The [mutation suite](mutations.py) first runs the selected tests unmodified, then makes one change at a time in a temporary directory. It requires the named test to run and fail. It covers batch indexing, auxiliary randomness, release checks, key and nonce binding, and truncation to one byte of batch positions, MuSig2 slot indices, the FROST participant count and FROST identifiers, both in the hashes that take an identifier and in the Lagrange weights. Update the mutation sites deliberately when refactoring. See [validation and fuzzing](../docs/PROVENANCE.md) for complementary tests.
