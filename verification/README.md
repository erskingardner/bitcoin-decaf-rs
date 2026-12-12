# Verification scope and replay

These checks run outside the library's dependency graph. Each tool establishes a different property. No check proves the entire crate secure. Read the [protocol specification](../docs/PROTOCOLS.md) and [deployment limits](../SECURITY.md) alongside the results.

## What is checked

| Evidence | Claim and boundary |
| --- | --- |
| [Parameters](parameters.py) | Reads the Rust order, Edwards constants, first affine table entry and straight-line exponent chain. Checks the exponent, inverse roots, nonsquare parameter and identifier bound. PARI/GP generates and validates primality certificates for p and ℓ, counts 4ℓ points on the birational Weierstrass curve and checks that twice the table representative has order ℓ. This relies on Python, PARI/GP and the coordinate conversion. The prime certificates are regenerated on each run. |
| [Edwards formulas](lean/Decaf/Edwards.lean) | In a field, checked decoding lands on the curve and X vanishes exactly for zero input. Under the nonsquare assumption, addition preserves the curve and its denominators stay nonzero. Covers XY = ZT, doubling versus self-addition and the effect of projective scaling on both formulas. |
| [Round trip](lean/Decaf/RoundTrip.lean) and [prime field](lean/Decaf/Prime.lean) | For prime p = 4m + 3, Fermat's theorem proves the inverse-square-root exponent works on nonzero squares. The even-root convention gives a unique root. For every even input satisfying the decoder's square witness, encoding the decoded point returns the input, including zero. Also proves the modular identity for reduction of a double-width input. Assumes correct arithmetic, constants and representation. |
| [Rust recoding](recoding.rs) | Kani imports [the production source](../src/recoding.rs). For every 56-byte integer below 2^446 it checks all 112 signed digits, each carry equation and the terminal carry. The width-five public step is checked for every 16-bit window and both carries, including table bounds and terminal conditions. The latter proof assumes the window was read at the correct offset. |
| [Fixed-base multiplication](lean/Decaf/Comb.lean) | The carry equations telescope. Regrouping into eight columns, using row bases 2^(32w) G and combining by four doublings per column yields the input scalar times G. Assumes correct signed table selection and group operations. The 112 table entries have a separate [recomputation check](../reference/table.py). |
| [Signing algebra](lean/Decaf/Signing.lean) | In a group with field scalars, checked partial equations imply the final Schnorr equation for MuSig2 with additive tweaks and for FROST. Proves the exact FROST weight formula, nonzero weights for distinct nonzero identifiers, reconstruction for every subset larger than the polynomial degree, and why a known zero share can be omitted. Also covers verification shares, generator binding, tweaks, agreement, valid batches, single-error rejection and uniqueness of a cancelling coefficient with all others fixed. No claim about hash distribution or batch error probability. |
| [Nonce model](Nonce.spthy) | Tamarin checks that signing and retry after abort are possible, a prepared pair is consumed at most once, and signing agrees with a preparation on the key, context and pair. Checks symbolic key and nonce secrecy under opaque constructors. An active network controls requests and scheduling. The model assumes fresh randomness, linear state and no key compromise. It abstracts the context as a tuple and the rest of the signer list as an adversarial term. It neither models scalar equations nor proves unforgeability. |

The Lean theorems use mathematical definitions written by hand. They do not consume Rust or Kani output. The column and field hypotheses connect the checks by inspection. There is no verified compiler, proof of the complete Decaf quotient group law, proof of SHAKE or proof that the compiled binaries execute in constant time. The protocols are custom suites. An independent design review remains necessary.

## Replay

Run each command from the repository root with Python 3.11 or newer. [CI](../.github/workflows/assurance.yml) separates the toolchains so a failed job cannot hide the results of others.

### Lean

Use Elan with the checked-in [toolchain](lean/lean-toolchain) and [mathlib lockfile](lean/lake-manifest.json). The cache download is optional. It avoids building mathlib from source.

```sh
(cd verification/lean && lake exe cache get \
  Mathlib.Algebra.BigOperators.Ring.Finset Mathlib.Algebra.Module.BigOperators \
  Mathlib.FieldTheory.Finite.Basic Mathlib.LinearAlgebra.Lagrange \
  Mathlib.Tactic.LinearCombination Mathlib.Tactic.Module Mathlib.Tactic.Ring)
python3 -I verification/proofs.py
```

The [driver](proofs.py) builds with warnings treated as errors and checks each expected theorem with `#print axioms`. Only `propext`, `Quot.sound` and `Classical.choice` are allowed. A missing theorem, a placeholder proof or a dependency on an extra axiom fails this check.

### Parameters and symbolic traces

Tested with PARI/GP 2.19.1, Tamarin 1.12.0 and Maude 3.5.1. On macOS, `brew install pari tamarin-prover` provides the tools.

```sh
python3 -I verification/parameters.py
python3 -I verification/traces.py
```

The [trace driver](traces.py) requires all six proofs and counterexamples in three intentionally weakened copies. Making pending state reusable permits replay. Dropping the context check permits substitution. Repeating entropy permits recreating a spent pair even with linear state. The latter models the risk of VM snapshots and RNG rollback.

### Rust and negative controls

```sh
cargo +stable install --locked kani-verifier --version 0.68.0
kani setup
python3 -I verification/kani.py
RUSTUP_TOOLCHAIN=stable python3 -I verification/mutations.py
```

[Kani's driver](kani.py) requires both harnesses and three reachable edge cases. It then expects two specific assertion failures in disposable copies with broken radix rounding and public-window carry logic. Read the driver's final exit status. A compilation error cannot satisfy the controls.

The [mutation suite](mutations.py) first runs the selected tests unmodified, then makes one change at a time in a temporary directory. It requires the named test to run and fail. It covers batch indexing, auxiliary randomness, release checks, key and nonce binding, duplicate pairs, package validation and multibyte identifiers. Update the mutation sites deliberately when refactoring. See [validation and fuzzing](../docs/PROVENANCE.md) for complementary tests.
