# Security status

**Experimental, unaudited, and unsuitable for protecting funds.** No release has been approved for deployment. Publishing is disabled in Cargo. The [protocol document](docs/PROTOCOLS.md) defines new signing suites and a key-agreement hash. The security arguments and interoperability of the related standards do not automatically extend to these choices.

## Integration requirements

- Use an independently seeded cryptographic RNG. Handle errors by aborting the attempt. Never use the fixture RNGs from tests. Keep signing, key-agreement and share material separate. An explicit all-zero auxiliary input applies only to single-signer Schnorr.
- Treat both secret nonces as spent when signing starts, even on failure. The Rust API consumes the pair, forbids cloning it and provides no serialization for it. Forking, rewinding a VM, restoring a backup or replaying RNG output can still reproduce a nonce pair. Reuse across distinct signing transcripts can disclose the long-term key or share.
- Authenticate the public setup, roles, message and signing session outside this library. Each signer must independently authorize the exact message and expected keys, tweaks and participant list, then construct the session locally. A coordinator can withhold or change messages and force an abort. Do not retry with existing nonces. Use application-level domain separation and replay protection.
- Use MuSig2 key aggregation for untrusted keys. Plain point addition is vulnerable to rogue-key selection. Duplicate public keys represent multiple slots controlled by the same secret, not independent approvals: one round-one message and one partial signature from the key holder can fill every slot of that key. A verified partial signature does not prove that the slot's key holder took part. Enforce distinct identities separately when required by policy.
- FROST assumes honest setup. The trusted dealer sees the full key and every share. Send shares confidentially and authenticate one public package to everyone. Erase dealer copies when provisioning is complete. A share check proves consistency with a polynomial, without proving an honest distribution, secure erasure or independence of the coefficients. Package import rejects a public zero share, shares matching each other up to sign, and shares matching the group key up to sign. Other predictable relations or a dishonest dealer can still defeat the threshold. External provisioning needs its own security review.
- Bound input sizes before allocation or parsing. FROST signing for k participants and threshold t takes O(k² + kt) arithmetic work. Package import checks all n verification shares in O(nt) group operations with O(n) additional storage and O(n log n) comparisons. Set limits appropriate to the device. Batch verification has constant scratch space with a substantial stack requirement.
- Public key agreement requires authenticated peers and a separate protocol KDF. The included construction defines no transport protocol or forward secrecy policy.

## Implementation boundary

The crate forbids unsafe code. Internal fixed-base multiplication scans every entry in each signed radix-16 row. Variable-base secret multiplication evaluates both alternatives on every bit and selects with masks. The field uses Fiat-Crypto's p448 operations. Scalar arithmetic uses constant-modulus Montgomery operations. Public verification and public transcript calculations use variable-time recoding. Self-verification operates on the intended public signature or partial response before release. Input validity, RNG failure and exceptional zero results are observable.

Owned secret keys, shares, nonce scalars and selected temporary buffers use zeroizing storage. The library enables zeroization for SHAKE state. Secret types redact debug output. Protect exported bytes, caller buffers, logs and process memory. Compiler-created copies, registers, stack spills, aborted processes and snapshots can retain data. No guarantee of complete erasure, blinding, fault resistance or physical side-channel resistance is made.

[Machine-checked results](verification/README.md) cover bounds and modular arithmetic on both Fiat backends, field encoding, point formulas extracted from Rust, two Rust recoders, signing and reconstruction, and a symbolic nonce lifecycle. The source translators and the connections between the proofs remain trusted. The signing algebra assumes correct group operations. The symbolic model assumes fresh randomness and ideal constructors. These checks do not establish unforgeability, side-channel resistance or end-to-end equivalence between the Rust crate and a specification.

## Before deployment

1. Obtain independent cryptographic review of the transcript definitions, malicious-coordinator behavior, key tweaks, nonce hedging and cross-protocol key use. Have a separate implementer reproduce all signing transcripts from the specification.
2. Audit group and scalar arithmetic, scalar reduction, decoding, memory handling and aggregate verification. Expand negative tests and sustained fuzzing across the entire state machine. Review dependency provenance, generated code and the selected lockfile.
3. Inspect optimized binaries on each supported CPU and compiler. Run statistical leakage tests, address and branch tracing, stack measurements and fault-injection tests on target hardware. Repeat after toolchain or feature changes.
4. Review the integrating application's entropy, rollback protection, key distribution, authentication and recovery. Freeze versioned formats only after interoperability testing and external audit findings are resolved.

See [provenance and validation](docs/PROVENANCE.md) for what the available checks exercise. Report suspected security issues privately to the repository owner. Do not include production secrets or private signing transcripts.
