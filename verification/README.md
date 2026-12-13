# Verification scope and replay

These checks run outside the library's dependency graph. Each tool establishes a different property. No check proves the entire crate secure. Read the [protocol specification](../docs/PROTOCOLS.md) and [deployment limits](../SECURITY.md) alongside the results.

## What is checked

| Evidence | Claim and boundary |
| --- | --- |
| [Parameters](parameters.py) | Reads the Rust order, Edwards constants, first affine table entry and straight-line exponent chain. Checks the exponent, inverse roots, nonsquare parameter and identifier bound. PARI/GP generates and validates primality certificates for p and ℓ, counts 4ℓ points on the birational Weierstrass curve and checks that twice the table representative has order ℓ. This relies on Python, PARI/GP and the coordinate conversion. The prime certificates are regenerated on each run. |
| [Fiat arithmetic](limbs.py) and [word bounds](lean/Decaf/Limbs.lean) | For each of the 32-bit and 64-bit P448 backends, Lean checks the translation of `relax`, `add`, `sub`, `opp`, `carry`, `carry_mul` and `carry_square`. Under the input bounds, arithmetic and casts fit their unsigned widths, all output limbs meet their bounds and the weighted result equals the specified operation modulo p. |
| [Field byte operations](codec.rs) | Kani checks both locked Fiat modules directly. Unpacking matches little-endian bit slices for all 56-byte inputs. Packing any tight array yields a value below p that differs from the original by zero or p. Selection returns the specified array for either choice bit. |
| [Canonical field parser](canonical.rs) | Kani checks the Rust field module with its actual dependencies. For every 56-byte input, parsing succeeds exactly below p. For accepted inputs it checks re-encoding, zero detection, parity and absolute value against independent byte arithmetic. The field equality checks cover comparison with zero, equality after double negation and inequality after adding one. |
| [Extracted Rust formulas](lean/Decaf/Rust.lean) and [refinement proofs](lean/Decaf/Refinement.lean) | Lean checks the exponent chain, inverse square root with numerator one, coordinate conversion, mixed addition and the point formulas. Addition, cached subtraction and doubling preserve validity for arbitrary valid extended inputs. Self-subtraction passes the identity test. Equality is an equivalence relation on valid points. After canonical parsing, the decoder accepts exactly even inputs with an inverse-square witness. The point is valid, passes the identity test exactly for zero input, and encodes back to the accepted field element. The round trip starts at the decoder's output, where Z = 1. Encoding is invariant under any nonzero projective scale and under negating X and Y together, which exchanges the two coset representatives of a valid point. The encoder gives zero whenever X = T = 0, including both representatives of the identity. A separate theorem shows that taking the absolute value of the inverse root, as in the RFC helper, gives the same encoding. These theorems use arithmetic modulo a prime p. Acceptance, the round trip, normalization of the inverse root and encoding invariance require p = 4m + 3 for the extracted exponent m = (2^448 − 2^224 − 4)/4. Validity and the round trip assume 2 ≠ 0. Of the constants, they assume only `SQRT_MINUS_D · INVSQRT_MINUS_D = 1`, and the round trip also d ≠ 1. The extractor reads `ONE_MINUS_D` as 1 − d. No theorem assumes that `SQRT_MINUS_D` squares to −d, so these theorems also hold for constants other than those of RFC 9496. They show that the codec agrees with itself. Conformance to the RFC rests on the [parameter checks](parameters.py) and the test vectors. |
| [Edwards formulas](lean/Decaf/Edwards.lean) | In a field, checked decoding lands on the curve and X vanishes exactly for zero input. Under the nonsquare assumption, addition preserves the curve and its denominators stay nonzero. Covers XY = ZT, doubling versus self-addition and the effect of projective scaling on both formulas. |
| [Round trip](lean/Decaf/RoundTrip.lean) and [prime field](lean/Decaf/Prime.lean) | For prime p = 4m + 3, Fermat's theorem proves the inverse-square-root exponent works on nonzero squares. The even-root convention gives a unique root. For every even input satisfying the decoder's square witness, encoding the decoded point returns the input, including zero. Also proves the modular identity for reduction of a double-width input. These theorems are about exact field arithmetic, not limbs. The encoder input is the decoder's own output, with Z = 1 and T = XY. The constants d, a and inv are arbitrary field elements with 2 ≠ 0, d ≠ 1 and a · inv = 1. Neither a² = −d nor a nonsquare d is assumed. |
| [Rust recoding](recoding.rs) | Kani imports [the production source](../src/recoding.rs). For every 56-byte integer below 2^446 it checks all 112 signed radix-16 digits: each carry equation, the terminal carry and the digit range. For the same integers it checks the scalar read and carry equation of the width-five step from any bit position below 448 with a carry of zero or one. The production Strauss recoder uses the step's parity and low four bits. A [hand induction](#from-one-step-to-the-whole-public-recoding) covers narrowing the step and recoding the whole scalar. Tests exercise the digit packing and the Strauss and Pippenger consumers. |
| [Table selection](select.rs) | Kani checks `select` in the library's [group module](../src/group.rs) with its actual dependencies, on the 64-bit field backend. For any eight table entries with limbs up to 2^56 it returns, limb for limb, the identity for digit 0, entry j for digit j and the library's negation of entry j for digit -j, for every j from 1 to 8. The negation formula and the 32-bit backend are outside this check. |
| [Fixed-base multiplication](lean/Decaf/Comb.lean) | The carry equations telescope. Regrouping into eight columns, using row bases 2^(32w) G and combining by four doublings per column yields the input scalar times G. The carry equations and the zero first and last carries are hypotheses. Kani checks them on the Rust recoder. Matching its nibbles, carries and digits to the theorem's variables is by inspection. The theorem also assumes signed table selection, the row and accumulator indices and doubling schedule of `mul_base`, and the group operations. Of these, Kani checks only the selection. The 112 table entries have a separate [recomputation check](../reference/table.py). |
| [Signing algebra](lean/Decaf/Signing.lean) | In a group with field scalars, checked partial equations imply the final Schnorr equation for MuSig2 with additive tweaks and for FROST. The MuSig2 nonce in that equation is the combination `U + bV` of the two nonce sums. The theorem does not cover the generator that the library puts in its place when the combination is the identity. Proves the exact FROST weight formula, nonzero weights for distinct nonzero identifiers, reconstruction for every subset larger than the polynomial degree, and why a known zero share can be omitted. Also covers verification shares, generator binding, tweaks, agreement, valid batches, single-error rejection and uniqueness of a cancelling coefficient with all others fixed. No claim about hash distribution or batch error probability. |
| [Nonce model](Nonce.spthy) | Tamarin checks that signing and retry after abort are possible, a prepared pair is consumed at most once, and signing agrees with a preparation on the key, context and pair. The network never learns two different responses that one key made under one prepared pair. An active network controls requests and scheduling. The model assumes fresh randomness, linear state and no key compromise. It abstracts the context as a tuple and the rest of the signer list as an adversarial term. It has no scalar equations: responses are opaque terms, so it cannot show what a second response would reveal. A rule that sends a key refutes the statement about responses, because the network can then build two itself. A rule that sends only a nonce refutes nothing: the model says nothing about the secrecy of nonces. It does not prove unforgeability. |

## How Rust connects to Lean

The [limb translator](limbs.py) locates `fiat-crypto` with locked Cargo metadata and checks the SHA-256 digest of each P448 source file. This independently checks the exact Rust routines shipped by the locked dependency against the bounds the crate relies on. It reads a restricted grammar of straight-line unsigned operations and rejects unknown statements. For radix B = 2^28 or 2^56, tight limbs lie in [0, B] and loose limbs in [0, 3B], including the endpoints. Each instruction produces a bounded integer. Lean checks the bounds, the shift and mask identities and a polynomial identity for the full result in `ZMod P448`. Python proposes a divisibility witness. Lean verifies it and substitutes the actual carry quotients.

The [Rust extractor](extract/src/main.rs) reads selected functions in [field.rs](../src/field.rs) and [point.rs](../src/point.rs) using `syn`. It translates the expressions into field operations and propositions, interpreting tight and loose limb representations as values in the same field. The [wrapper checks](extract/src/guards.rs) compare the parameters and bodies of the field helpers to reviewed syntax, including the loose operations and their use of Fiat arithmetic. The point proofs start after canonical input parsing and end before byte serialization. The [parameter checks](parameters.py) separately validate the concrete constants behind the field hypotheses.

The mixed-addition theorem assumes the cached affine values are `xpy = x + y` and `dt = d·x·y`. Extraction does not cover the affine table constructors, identity, negation or selection. The doubling proof covers one step and leaves the `double_n` loop outside its scope.

Both translators are trusted. They operate on source syntax, without Rust name resolution, macro expansion or compiler semantics. The wrapper checks detect source changes but do not formally compose the individual backend theorems. Lean does not import Kani, Tamarin or PARI/GP results.

No group law is proved, for the curve or for the Decaf quotient. The point theorems show that addition, subtraction and doubling keep a valid point valid. They do not show associativity or that the operations respect equality. No theorem connects the abstract group of the comb and signing theorems to the extracted formulas. It is also not proved that decoding lands in the even subgroup, or that decoding an encoded point returns an equal point. Lean therefore does not show that the codec yields a group of prime order. There is no proof of SHAKE, protocol unforgeability, the compiler or constant-time machine code. The custom protocols still need independent design review.

## From one step to the whole public recoding

Kani checks one call of `wnaf_step` from any scalar `k` below 2^446, any bit position `i` below 448 and a carry of zero or one. When the step reads an even window plus carry, `wnaf` advances one bit and keeps the returned carry. For an odd result, reducing the width-five digit modulo 16 recovers the low nibble of the window plus carry. If that nibble is `n`, the width-four carry is `c = (n + 8) >> 4` and the signed digit is `n - 16*c`. The loop stores that digit as a nibble and advances four bits. Each nonzero digit is odd and has `|digit| / 2` below 4.

Before each iteration, `sum out[j]*2^j + carry*2^i` equals the lowest `i` bits of `k`. The carry is zero or one and indexes from `i` up still hold zero. The step equation says that the next `b` bits of `k` plus the carry equal `digit + next*2^b` for `b` equal to 1 or 4. Multiplying by `2^i` preserves the invariant at `i + b`. A four-bit step that reaches the end starts at bit 444 or later, where the window is at most 3. Adding a carry of one stays below 8, so the next carry is zero. A one-bit step that reaches the end finds an even result at bit 447, which is zero in `k`, so its incoming and outgoing carry are both zero. The final digits therefore sum to `k`.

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

The [driver](proofs.py) checks that regeneration matches `Rust.lean` byte for byte, builds the package and generates the backend proofs in `verification/lean/.lake/build/refinement/`. Running `lake build` alone skips regeneration and the backend proofs. The driver treats warnings as errors and has Lean list the axioms that each theorem and definition depends on. Only `propext`, `Quot.sound` and `Classical.choice` are allowed.

Lean itself lists the theorems and definitions of the hand-written files: every declaration for which it stored a position in the source. No theorem is left out because of how its line is written. For each one Lean reports what it states or how it is defined, after elaboration. The driver compares the report with the checked-in [record](lean/statements.txt). Weakening, replacing, adding or deleting a statement fails the run until the record changes with it, so the change shows up in review outside the proof files. Each entry ends with a SHA-256 digest of its fully explicit form, because the readable form leaves out implicit arguments, instances and the types of numerals. A digest that changes under unchanged text means that one of those changed. Every run writes the explicit forms to `verification/lean/.lake/build/statements-explicit.txt`. Comparing that file from a run before the change with the one after it shows what changed. Neither form includes proofs. To accept a reviewed change, copy `verification/lean/.lake/build/statements.txt`, which the failed run writes, over the record. The definitions in `Rust.lean` are pinned by regeneration and are not repeated in the record. The backend theorems are generated on each run and are not recorded, but the definitions they are stated in are. A new Lean or mathlib version can change the digests. The list and the reports come from a Lean command in a file that imports every proof file, so a file that the package leaves out fails the run. They assume that no proof file contains a metaprogram that changes how Lean elaborates declarations, prints terms or runs that command.

The extractor must reject changes to `Fe::ONE` and the byte order of `Fe::from_u64` before it treats those expressions as field numerals. Three further controls change the Rust addition sign, reverse the decoder parity check and remove the encoder's multiplication by Z. Lean must fail at the corresponding proofs after re-extraction. On each backend the limb translator must reject a wrong operand and an overflowing operation for the expected reasons. Separate controls bypass the translator and require Lean to reject a stale certificate and an impossible bound.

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

[Kani's driver](kani.py) names each harness it expects and the number of edge cases that harness must reach. A missing, extra or renamed harness fails it. It also lists every `kani::assume` in the harness files and accepts no other, so an assumption cannot narrow an input domain without an edit to the driver.

Each assertion in the recoding and selection harnesses has one negative control. The driver breaks a disposable copy of the library source in one place and requires the named harness to fail that assertion and no other check. Three controls break the radix-16 recoder: its carry propagation, its top digit and its rounding. Six break the public step: the carry on a zero digit in two ways, the carry out of the last window, both bit counts and the recentering of large digits. One breaks the absolute value in `select`. Deleting or rewording an assertion makes its control report something else, and the driver fails. Read the driver's final exit status. A compilation error cannot satisfy a control.

The controls show that each assertion is reached and can fail. They do not show that a harness quantifies over its whole domain: an input narrowed without `kani::assume` can go unnoticed.

Six more harnesses check the two Fiat modules and require witnesses for packing with and without reduction on each. Two harnesses run with `cargo kani` in a temporary crate using the root manifest and lockfile. One uses the original field module. The other reverses only the backend selection predicates. Both require witnesses for zero, an accepted odd field element and a noncanonical input. Both word sizes run on the host. This does not test the ABI or code generation of a 32-bit target.

The selection harness runs with `cargo kani` in a temporary copy of the whole library. The driver adds the harness as a module and makes `select`, the fields of `Affine` and the limbs of `Fe` visible to it. Nothing else in the copy differs from the library. It requires witnesses for the digits -8, 0 and 8. Only the host's 64-bit field backend runs.

The [mutation suite](mutations.py) first runs the selected tests unmodified, then makes one change at a time in a temporary directory. It requires the named test to run and fail. It covers batch indexing, auxiliary randomness, release checks, key and nonce binding, and truncation to one byte of batch positions, MuSig2 slot indices, the FROST participant count and FROST identifiers, both in the hashes that take an identifier and in the Lagrange weights. It also covers checks on inputs and state: a scalar followed by extra bytes, a field element encoded at or above the prime, point equality that ignores sign, a comparison of only one half of a signer's own nonce pair, more MuSig2 nonce pairs than keys, a MuSig2 tweak recorded before the key update that rejects it, and another point in place of the generator when the MuSig2 nonces cancel. Update the mutation sites deliberately when refactoring. See [validation and fuzzing](../docs/PROVENANCE.md) for complementary tests.
