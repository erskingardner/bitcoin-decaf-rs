# Decaf448 signature drafts

This document defines the byte strings implemented here. The underlying group follows [RFC 9496 §5](https://www.rfc-editor.org/rfc/rfc9496.html#section-5). The protocols are experimental. The ordinary verifier checks one Schnorr equation regardless of how signers produced a signature.

## Encoding and hashes

- `l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`. All scalar calculations are modulo `l`. A wire scalar is exactly 56 little-endian bytes with integer value below `l`. Secret keys and shares must be nonzero. Random keys and dealer coefficients draw 112 random bytes `r` and compute `F("Decaf448-Scalar/v1/random", r)` (using that literal tag), failing on zero.
- `G` is the canonical generator, encoded as 28 bytes of `66` followed by 28 bytes of `33` in hex. Each point in a transcript means its canonical 56-byte encoding. RFC decoding rejects noncanonical, negative and nonsquare encodings. Public keys, public polynomial coefficients, individual nonce points and signature points must also be non-identity.
- `||` denotes concatenation. `LE2` and `LE8` denote unsigned little-endian integers of the specified byte length. `S(x)` encodes a scalar. Messages `m` are arbitrary byte strings, including empty. Tags are literal ASCII without terminators.
- `T = SHAKE256(tag, 68)`. Define `H(tag, x, n) = SHAKE256(T || T || x, n)`, with lengths in bytes. `D(tag, x)` requests 64 bytes. `F(tag, x)` reads 112 bytes as a little-endian integer and reduces modulo `l`. Each section gives the prefix to prepend to its local tags.
- Key tweaks accept canonical scalars. Addition maps `P` to `P + tG`, multiplication maps it to `tP`. Reject identity outputs. There is no parity normalization. An unweighted sum of keys is unsuitable for adversarial multisignatures.

## Single Schnorr and batch verification

This preserves the [original Schnorr draft](https://github.com/erskingardner/big-bitcoin-curves/blob/beab0fc20249a63b8bf7f64c319be473398363e0e6fcfe2656d373f645533073/docs/DECAF448_SCHNORR.md), inspired by [BIP 340](https://bips.dev/340/). All tags here start with `BIP0340-Decaf448/`.

For secret `d`, use `P = dG`. Draw a fresh 32-byte auxiliary input `a` or provide it explicitly. An all-zero auxiliary input gives deterministic signatures.

```text
t = S(d) XOR H("aux", a, 56)
k = F("nonce", t || P || m)
R = kG
c = F("challenge", R || P || m)
s = k + c*d
signature = R || S(s)
```

Fail on zero `k`. Signers may optionally verify before release (`sign_checked` / `sign_with_aux_checked`). Verification requires exactly 112 bytes, valid non-identity `P` and `R`, canonical `s`, and `sG = R + cP`. Call the challenge function above `challenge(R, P, m)` throughout.

For a nonempty ordered batch, draw a fresh 32-byte seed after the inputs are fixed. Index from zero. Concatenate `P_i || signature_i || LE8(len(m_i)) || m_i` for each entry, in order, as `B`. Compute `K = D("batch", seed || B)`. Set `u_0 = 1` and `u_i = F("batchcoef", K || LE8(i))` for later entries. The original draft uses `batch` for both hashes. Reject any zero coefficient. Accept if `(sum u_i*s_i)G = sum (u_i*R_i + u_i*c_i*P_i)`. This randomized test can accept an invalid batch with nonzero probability. Use individual verification for deterministic decisions.

## Common multiparty rules

Each participant independently validates the parameters, key setup, message and signing group. Generate a fresh 64-byte random string `w` **for every attempt**, and optionally supply caller-provided auxiliary session bytes `extra` (empty by default, e.g. a monotonic attempt counter or session identifier). Each suite defines its own tag prefix and 64-byte context `C`. Given the local secret scalar `x`, derive

```text
d = F("nonce", w || S(x) || C || LE8(len(extra)) || extra || 00)
e = F("nonce", w || S(x) || C || LE8(len(extra)) || extra || 01)
D_i = dG
E_i = eG
```

The suffixes are single hex bytes. Reject zero nonces. Send `D_i || E_i` in round one, retaining `d,e,C` in one-use state. A signer must match its key, context and both commitments against its own slot before releasing a response. Round two consumes that state, including on error. Reusing the same random input and `extra` in the same context repeats the nonce pair. Mixing a distinct `extra` per attempt hedges against RNG repetition on retries of the same message, and protects against VM rollback only when `extra` comes from outside the rolled-back state; fresh randomness remains mandatory.

A session may repeat a public nonce pair. A pair carries no proof that its sender knows the secret nonces, so comparing pairs cannot show that slots are independent. A participant that copies another's pair still needs a response that verifies in its own slot. Under a different MuSig2 key or FROST identifier, producing one takes secrets the copier does not hold, so its response fails verification at its own position. MuSig2 slots with the same key accept the same pair and the same response: repeated slots are not independent approvals, and a verified response does not prove that its slot's key holder took part.

Each round-two message is a canonical 56-byte scalar `S(z_i)`. A signer may optionally self-verify its own response before release (`sign_checked`). The aggregator always verifies every response against its expected slot and verifies the final signature. An identity aggregate `R` aborts FROST, while MuSig2 continues with `R = G` as its section explains. Restart with fresh randomness if any step fails. Transport authenticates the protocol version, group, session, senders and message. Slot and participant identifiers travel outside the nonce and partial-signature encodings.

The aggregator can batch-check the public response equations `z_i*G = D_i + b_i*E_i + w_i*P_i`. With the tag `Decaf448-Multiparty/v1/partialbatch`, hash `LE8(count)` followed by each ordered entry `LE8(signer_i) || S(z_i) || D_i || E_i || P_i || S(b_i) || S(w_i)` to a 64-byte digest. The batch weights are one for the first entry and `F("Decaf448-Multiparty/v1/partialbatchcoef", digest || LE8(i))` for later zero-based positions. Because the weights are derived deterministically via Fiat-Shamir from the complete transcript (including all responses) rather than fresh verifier randomness, soundness of this optimization relies on the random oracle model; `aggregate` also checks the final Schnorr signature equation. A zero weight or failed batch equation triggers individual checks in the original order to name the first invalid response. Batches smaller than seven entries use individual checks.

## MuSig2

Tag prefix `MuSig2-Decaf448/v1/`. The key weights and two-nonce equations follow [BIP 327](https://bips.dev/327/). This suite uses full points, SHAKE256, and supports both message-bound round-one nonces (`KeyAggContext::commit`) and BIP 327-style optional pre-committed nonces (`PreNonce`), 112-byte aggregated nonces (`AggNonce` / `Session::from_agg_nonce`), and a stateless deterministic last-signer (`KeyAggContext::deterministic_sign*`). As in BIP 327, the round-two hashes take the list only through the two component sums `U || V` (`AggNonce`), and an identity effective aggregate nonce is replaced by `G`. The suite omits parity logic.

1. For a nonempty ordered key list, set `L = D("list", P_0 || ... || P_(n-1))`. The first key distinct from `P_0`, if any, gets coefficient one wherever it occurs. Every other coefficient is `a_i = F("coefficient", L || P_i)`. Reject zero coefficients. Repeated keys retain separate zero-based slots.
2. Set `Q_0 = sum a_i*P_i`. For the agreed tweaks `t_1, ..., t_k` in sequence, set `Q_j = Q_(j-1) + t_j*G`. Hashed tweaks derive `t_j = F("tweak", Q_(j-1) || data_j)` from the pre-tweak aggregate key `Q_(j-1)` and caller data `data_j`. Reject an identity `Q_0` or `Q_j`. Let `Q = Q_k` and `t = sum t_j`, so that `Q = Q_0` and `t = 0` without tweaks. Every later step takes this tweaked `Q`.
3. Slot `i` uses `x_i` with `P_i = x_i*G` and `C = D("context", L || Q || LE8(i) || m)` for message-bound `commit`. Alternatively, when round-one public nonces must be exchanged before `m` is known, `PreNonce::generate` / `PreNonce::generate_with_extra` draws fresh 64-byte randomness `w` and derives:
   - without group binding (`flag = 00`): `F("prenonce", w || S(x_i) || P_i || 00 || LE8(len(extra)) || extra || j)` for `j in {00, 01}`;
   - with group binding (`flag = 01`): `F("prenonce", w || S(x_i) || P_i || 01 || L || Q || LE8(len(extra)) || extra || j)` for `j in {00, 01}`.
   Reject zero nonces. `PreNonce` is single-use, binds `P_i` (and `L, Q` when `flag = 01`), and is consumed on round two even on error.
4. Sum the first and second nonce components separately to form `U` and `V`, encoded as the 112-byte `AggNonce = U || V` (an intermediate identity component is encoded as 56 zero bytes, matching BIP 327 `cbytes_ext`). Signers may construct a session from either the full round-one list (`Session::new`) or just the 112-byte `AggNonce` (`Session::from_agg_nonce`). Compute `b = F("noncecoef", U || V || Q || m)` and `R = U + bV`. If that is the identity, set `R = G`. Then `c = challenge(R, Q, m)`.
5. Sign with `z_i = d_i + b*e_i + c*a_i*x_i`. Verify `z_i*G = D_i + b*E_i + c*a_i*P_i`.
6. Return `R || S(sum z_i + c*t)`. The tweak correction is still necessary when there is no parity bookkeeping.
7. **Stateless deterministic last-signer (`deterministic_sign*`)**: At most one participant in a session (the last signer, after receiving the aggregated nonce `A_other = U_other || V_other` of all other signers) may sign in one stateless step. Draw fresh 32-byte auxiliary input `a` (or supply it explicitly; all zeros is purely deterministic). Compute `mask = S(x_i) XOR H("detaux", a, 56)` and derive `d_i, e_i = F("detnonce", mask || L || Q || LE8(i) || A_other || LE8(len(m)) || m || j)` for `j in {00, 01}`, rejecting zero. Form `D_i = d_i*G`, `E_i = e_i*G`, set `U || V = A_other + (D_i || E_i)`, run steps 4–5, and return `(D_i || E_i, z_i)`.

A participant that has seen the other pairs can send their negated sums. `U`, `V` and `U + bV` are then the identity, and nothing in round one shows whose pair did it. Aborting at that point would let any one participant stop every attempt without being named, so step 4 continues with `R = G`, the choice BIP 327 makes for the same reason. Every honest response still verifies in step 5. Whoever cancelled the others cannot answer in every slot it holds. Its pairs sum to minus the other signers' pairs, so responses that verify in its slots add up to `sum c*a_j*x_j` over those slots minus `sum (d_i + b*e_i)` over the other signers' slots. It does not know the other signers' secret nonces `d_i` and `e_i`, and a response `z_i` reveals `d_i + b*e_i` only to someone who knows `x_i`. Response verification therefore names one of its slots, provided the verifier holds the round-one list the signers used. No signature comes out of such a session: with verified responses the scalar `s` of step 6 satisfies `sG = cQ`, and the final check needs `sG = G + cQ`. FROST keeps its abort: each binding factor there depends on the whole commitment list, so no participant can choose a pair that cancels the others.

A raw scalar tweak is any canonical scalar, and nothing shows where it came from. BIP 327 warns that accepting arbitrary tweaks breaks security, and the same holds here. With two distinct keys, the participant in slot 0 can propose `t = -a_0*x_0` (or `t = delta - a_0*x_0` for a known additive derivation tweak `delta`). Then `Q = P_1` (or `P_1 + delta*G`), and the session's signature verifies as an ordinary signature under that other key alone. Prefer hashed tweaks (`t_j = F("tweak", Q_(j-1) || data_j)`), and take no raw tweak as a bare scalar from another participant unless derived under a separate specification that hashes the pre-tweak key.

As in BIP 327, this two-nonce (`v = 2`) MuSig2 construction relies on the algebraic group model plus random oracle model (under AOMDL), whereas four-nonce MuSig2 (`v = 4`) is proven in the plain random oracle model.

## FROST

Tag prefix `FROST-Decaf448/v1/`. The protocol follows [RFC 9591 §§4–5](https://www.rfc-editor.org/rfc/rfc9591.html#section-4) with a custom group, tags, nonce generation and Schnorr-compatible challenge. It is distinct from the RFC's Ed448 ciphersuite.

1. Choose `2 <= t <= n <= 65535` and participant identifiers `1..=n`. The trusted dealer uses a degree `t-1` polynomial `f` with constant term the group secret and independent random nonzero higher coefficients. Commit to each coefficient as `A_j = f_j*G`. Distribute `x_i = f(i)` privately, rejecting zero shares. Authenticate `LE2(n) || A_0 || ... || A_(t-1)` to everyone. Its digest under `D("package", ...)` is `K`. The number of coefficients defines `t`. The group key is `Q = A_0`.
2. The verification share of identifier `i` is `Y_i = sum i^j*A_j`. Package import checks `2 <= t <= n` and evaluates no shares: the dealer is trusted for the polynomial, and no check of the commitments can show that its coefficients are independent and secret. Any identity share `Y_i` publicly reveals `f(i) = 0` and lowers the effective secrecy threshold by 1 even if `i` never joins a session, so callers importing externally generated packages with bounded `n` should check `Y_i` for every `1..=n`. Reject a signer whose `Y_i` is the identity. Each signer checks `x_i*G = Y_i` on share import. Its nonce context is `C = D("context", K || LE2(i) || m)`.
3. Accept at least `t` and at most `n` commitments in strictly increasing identifier order. Let `B` concatenate `S(i) || D_i || E_i` in that order. Compute `M = D("message", m)`, `J = D("commitments", B)` and `rho_i = F("binding", Q || M || J || S(i))`. The identifier has two encodings: the 56-byte scalar `S(i)` in `B` and in the binding factor, and the two bytes `LE2(i)` in the context `C` of step 2.
4. Set `R = sum (D_i + rho_i*E_i)`, `c = challenge(R, Q, m)`. Over the actual signing subset compute `lambda_i = product (j / (j-i))` for all other identifiers `j`.
5. Sign with `z_i = d_i + rho_i*e_i + c*lambda_i*x_i`. Verify `z_i*G = D_i + rho_i*E_i + c*lambda_i*Y_i`.
6. Require the exact ordered identifier list again with the responses. Return `R || S(sum z_i)`. A participant dropping out changes the subset and requires a new attempt.

## Key agreement

Key agreement uses dedicated types (`ecdh::SecretKey` and `ecdh::PublicKey`) separate from signing keys. For local secret `x`, public key `P` and validated peer key `Q`, compute `Z = xQ` and reject identity. Output `D("ECDH-Decaf448/v1", Z || min(P,Q) || max(P,Q))` with lexicographic byte ordering and the entire literal tag shown. Authenticate peers and apply a protocol-specific KDF to bind roles, transcript and purpose.
