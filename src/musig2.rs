//! Two-round n-of-n MuSig2 adapted from BIP 327. The signer order is significant.
//! Agree on the complete list, tweaks and message before signing.
//! Signers can bind nonces to the message in round one via [`KeyAggContext::commit`],
//! pre-generate message-independent nonces via [`PreNonce`], sign from a 112-byte
//! [`AggNonce`] via [`Session::from_agg_nonce`], or act as a stateless last signer via
//! [`KeyAggContext::deterministic_sign`]. A successful aggregate is an ordinary crate
//! Schnorr signature.

use crate::{
    Error, PartialSignature, PublicNonce, SecretNonce, Signature, SigningKey, VerifyingKey, group,
    hash,
    multiparty::{self, Terms},
    point::Point,
    scalar::{self, Scalar},
    schnorr,
};
use alloc::{boxed::Box, vec::Vec};
use core::fmt;
use rand_core::TryCryptoRng;
use shake::Update;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Aggregated 112-byte MuSig2 public nonce `U || V` (component-wise sum of round-one nonces).
///
/// Unlike an individual [`PublicNonce`], either component may be the identity element
/// (encoded as 56 zero bytes), matching BIP 327 `cbytes_ext` / `cpoint_ext`.
#[derive(Clone, Copy)]
pub struct AggNonce {
    first: Point,
    first_bytes: [u8; 56],
    second: Point,
    second_bytes: [u8; 56],
}

impl PartialEq for AggNonce {
    fn eq(&self, other: &Self) -> bool {
        self.first_bytes == other.first_bytes && self.second_bytes == other.second_bytes
    }
}

impl Eq for AggNonce {}

impl fmt::Debug for AggNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AggNonce")
            .field("first", &self.first_bytes)
            .field("second", &self.second_bytes)
            .finish()
    }
}

impl From<PublicNonce> for AggNonce {
    fn from(nonce: PublicNonce) -> Self {
        Self {
            first: nonce.first.point,
            first_bytes: nonce.first.bytes,
            second: nonce.second.point,
            second_bytes: nonce.second.bytes,
        }
    }
}

impl AggNonce {
    /// Identity aggregate nonce (`00..00 || 00..00`), representing the sum of zero nonces.
    ///
    /// Useful as `agg_other_nonce` for a single-signer [`KeyAggContext::deterministic_sign`]
    /// call or as an accumulator identity with [`Self::add`].
    pub const IDENTITY: Self = Self {
        first: Point::IDENTITY,
        first_bytes: [0; 56],
        second: Point::IDENTITY,
        second_bytes: [0; 56],
    };

    /// Aggregate a nonempty slice of individual round-one [`PublicNonce`] commitments.
    pub fn new(nonces: &[PublicNonce]) -> Result<Self, Error> {
        if nonces.is_empty() {
            return Err(Error::InvalidCount);
        }
        let mut first = Point::IDENTITY;
        let mut second = Point::IDENTITY;
        for nonce in nonces {
            first = first.add(&nonce.first.point);
            second = second.add(&nonce.second.point);
        }
        Ok(Self::from_points(first, second))
    }

    fn from_points(first: Point, second: Point) -> Self {
        Self {
            first,
            first_bytes: first.encode(),
            second,
            second_bytes: second.encode(),
        }
    }

    /// Combine two aggregated nonces component-wise.
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        Self::from_points(self.first.add(&other.first), self.second.add(&other.second))
    }

    /// Decode exactly 112 bytes (`U || V`). Canonical identity components (`[0; 56]`)
    /// are permitted; noncanonical, negative or nonsquare encodings are rejected.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        if input.len() != 112 {
            return Err(Error::InvalidPoint);
        }
        let first_bytes: [u8; 56] = input[..56].try_into().map_err(|_| Error::InvalidPoint)?;
        let second_bytes: [u8; 56] = input[56..].try_into().map_err(|_| Error::InvalidPoint)?;
        let first = Point::decode(&first_bytes).ok_or(Error::InvalidPoint)?;
        let second = Point::decode(&second_bytes).ok_or(Error::InvalidPoint)?;
        Ok(Self {
            first,
            first_bytes,
            second,
            second_bytes,
        })
    }

    /// Encode as 112 canonical bytes (`U || V`), with identity encoded as 56 zero bytes.
    pub fn to_bytes(self) -> [u8; 112] {
        let mut out = [0; 112];
        out[..56].copy_from_slice(&self.first_bytes);
        out[56..].copy_from_slice(&self.second_bytes);
        out
    }
}

/// One-use pre-committed MuSig2 secret nonce generated before the message is known.
///
/// Prefer [`KeyAggContext::commit`] when the signing group and message are already known
/// in round one. Use [`PreNonce`] only when round-one public nonces must be exchanged
/// ahead of time (for example, pre-generated nonce pools). Keep it private until round
/// two, pass it by value, and never restore a snapshot or reuse a random stream.
///
/// ```compile_fail,E0382
/// use bitcoin_decaf::musig2::PreNonce;
/// fn duplicate(n: PreNonce) -> (PreNonce, PreNonce) { (n, n) }
/// ```
/// ```compile_fail,E0599
/// use bitcoin_decaf::musig2::PreNonce;
/// fn copy(n: &PreNonce) -> PreNonce { (*n).clone() }
/// ```
pub struct PreNonce {
    // Heap-allocated so moving this value copies a pointer, never the secret scalars.
    pair: Box<Zeroizing<[Scalar; 2]>>,
    signer: VerifyingKey,
    group: Option<([u8; 64], VerifyingKey)>,
    public: PublicNonce,
}

impl fmt::Debug for PreNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreNonce([REDACTED])")
    }
}

impl ZeroizeOnDrop for PreNonce {}

impl PreNonce {
    /// Generate a fresh pre-committed nonce pair bound to `key`, independent of the
    /// signing group and message.
    pub fn generate(key: &SigningKey, rng: &mut impl TryCryptoRng) -> Result<Self, Error> {
        Self::generate_with_extra(key, None, &[], rng)
    }

    /// Generate a fresh pre-committed nonce pair bound to `key`, optionally bound to
    /// `context` (its key list and current tweaked aggregate key) and mixed with
    /// caller-supplied auxiliary session bytes `extra`.
    ///
    /// If `context` is `Some`, `key` must appear in `context` or [`Error::KeyMismatch`]
    /// is returned.
    #[inline(never)]
    pub fn generate_with_extra(
        key: &SigningKey,
        context: Option<&KeyAggContext>,
        extra: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<Self, Error> {
        let signer = key.verifying_key();
        let group = match context {
            Some(ctx) => {
                if !ctx.keys.iter().any(|(k, _)| *k == signer) {
                    return Err(Error::KeyMismatch);
                }
                Some((ctx.list_hash, ctx.public))
            }
            None => None,
        };
        let mut random = Zeroizing::new([0; 64]);
        rng.try_fill_bytes(&mut *random)
            .map_err(|_| Error::Randomness)?;
        let secret_bytes = key.to_bytes();
        let extra_len = (extra.len() as u64).to_le_bytes();
        let mut pair = Box::new(Zeroizing::new([Scalar::ZERO; 2]));
        for (i, k) in (0u8..).zip(pair.iter_mut()) {
            *k = match &group {
                Some((list_hash, public)) => *hash::scalar(
                    b"MuSig2-Decaf448/v1/prenonce",
                    &[
                        &*random,
                        &*secret_bytes,
                        &signer.bytes,
                        &[1],
                        list_hash,
                        &public.bytes,
                        &extra_len,
                        extra,
                        &[i],
                    ],
                ),
                None => *hash::scalar(
                    b"MuSig2-Decaf448/v1/prenonce",
                    &[
                        &*random,
                        &*secret_bytes,
                        &signer.bytes,
                        &[0],
                        &extra_len,
                        extra,
                        &[i],
                    ],
                ),
            };
            scalar::nonzero(k)?;
        }
        let public = PublicNonce {
            first: VerifyingKey::new(&group::mul_base(&pair[0]))?,
            second: VerifyingKey::new(&group::mul_base(&pair[1]))?,
        };
        Ok(Self {
            pair,
            signer,
            group,
            public,
        })
    }

    /// The round-one public nonce commitment to send to peers or the coordinator.
    pub fn public_nonce(&self) -> PublicNonce {
        self.public
    }
}

/// Ordered, immutable participant list with an optional cumulative additive tweak.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyAggContext {
    keys: Vec<(VerifyingKey, Scalar)>,
    list_hash: [u8; 64],
    public: VerifyingKey,
    tweak: Scalar,
}

impl KeyAggContext {
    /// Aggregate an ordered nonempty list. Repeated keys occupy distinct slots.
    /// Slots that repeat a key are not independent approvals: its holder can fill
    /// all of them with one nonce pair and one response.
    pub fn new(keys: &[VerifyingKey]) -> Result<Self, Error> {
        let first = keys.first().ok_or(Error::InvalidCount)?;
        let second = keys.iter().find(|k| *k != first);
        let mut h = hash::tagged(b"MuSig2-Decaf448/v1/list");
        for key in keys {
            h.update(&key.bytes);
        }
        let list_hash = hash::finish::<64>(h);
        let mut participants = Vec::with_capacity(keys.len());
        let mut terms = Vec::new();
        let mut sum = Point::IDENTITY;
        for key in keys {
            let a = if Some(key) == second {
                Scalar::ONE
            } else {
                *hash::scalar(b"MuSig2-Decaf448/v1/coefficient", &[&list_hash, &key.bytes])
            };
            if a == Scalar::ZERO {
                return Err(Error::ZeroScalar);
            }
            if a == Scalar::ONE {
                sum = sum.add(&key.point);
            } else {
                terms.push((a, key.point));
            }
            participants.push((*key, a));
        }
        sum = sum.add(&group::sum_products_vartime(&terms));
        Ok(Self {
            keys: participants,
            list_hash,
            public: VerifyingKey::new(&sum)?,
            tweak: Scalar::ZERO,
        })
    }

    /// Derive and apply a domain-separated additive tweak bound to the current
    /// aggregate public key: `t = F("MuSig2-Decaf448/v1/tweak", Q || data)`.
    /// Failure leaves the context unchanged.
    ///
    /// Prefer this method over [`Self::add_unvalidated_tweak`]. Binding the tweak
    /// to [`Self::verifying_key`] prevents a counterparty from choosing a scalar
    /// that cancels its own share and turns the aggregate into another signer's
    /// solo or additively derived key.
    pub fn add_hashed_tweak(&mut self, data: &[u8]) -> Result<(), Error> {
        let tweak = *hash::scalar(b"MuSig2-Decaf448/v1/tweak", &[&self.public.bytes, data]);
        self.apply_tweak(tweak)
    }

    /// Add a raw, public, canonical scalar tweak without hashing it against the
    /// current aggregate key. Failure leaves the context unchanged.
    ///
    /// **Prefer [`Self::add_hashed_tweak`].** Any canonical scalar is accepted,
    /// and a tweak that another participant was free to choose breaks MuSig2
    /// unforgeability. With two distinct keys, the holder of the first can offer
    /// `t = -a_0 * x_0` (or `t = delta - a_0 * x_0` for a known public derivation
    /// tweak `delta`) so that the aggregate becomes the other signer's solo or
    /// derived key, and the session output verifies under that key alone. Use this
    /// method only when the caller derives the scalar under an independent
    /// specification that hashes [`Self::verifying_key`] before this call.
    pub fn add_unvalidated_tweak(&mut self, input: &[u8]) -> Result<(), Error> {
        let mut tweak = Scalar::ZERO;
        scalar::parse(input, &mut tweak)?;
        self.apply_tweak(tweak)
    }

    fn apply_tweak(&mut self, tweak: Scalar) -> Result<(), Error> {
        self.public = self.public.add_tweak_scalar(&tweak)?;
        self.tweak += tweak;
        Ok(())
    }

    /// The final aggregate public key including any tweaks.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.public
    }

    fn check(&self, index: usize, key: &SigningKey) -> Result<(), Error> {
        let (expected, _) = self.keys.get(index).ok_or(Error::InvalidParticipant)?;
        if *expected == key.verifying_key() {
            Ok(())
        } else {
            Err(Error::KeyMismatch)
        }
    }

    fn slot_bytes(index: usize) -> [u8; 8] {
        (index as u64).to_le_bytes()
    }

    fn context(&self, index: usize, msg: &[u8]) -> [u8; 64] {
        *hash::hash(
            b"MuSig2-Decaf448/v1/context",
            &[
                &self.list_hash,
                &self.public.bytes,
                &Self::slot_bytes(index),
                msg,
            ],
        )
    }

    /// Round one. Use fresh independent randomness for every call, even on retry.
    /// The zero-based index identifies a slot in the original key list.
    pub fn commit(
        &self,
        index: usize,
        key: &SigningKey,
        msg: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<SecretNonce, Error> {
        self.commit_with_extra(index, key, msg, &[], rng)
    }

    /// Round one with caller-supplied auxiliary session data (such as an external
    /// monotonic counter or unique session identifier) mixed into nonce derivation.
    ///
    /// Mixing a distinct `extra` per attempt hedges against RNG repetition on
    /// retries of the same message and key context; it protects against VM rollback
    /// only when `extra` comes from outside the rolled-back state. Still supply
    /// fresh independent randomness on every call.
    pub fn commit_with_extra(
        &self,
        index: usize,
        key: &SigningKey,
        msg: &[u8],
        extra: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<SecretNonce, Error> {
        self.check(index, key)?;
        SecretNonce::generate(
            b"MuSig2-Decaf448/v1/nonce",
            self.context(index, msg),
            &key.secret,
            extra,
            rng,
        )
    }
    /// Stateless last-signer signing hedged with fresh auxiliary randomness.
    ///
    /// Computes both this signer's round-one [`PublicNonce`] and round-two
    /// [`PartialSignature`] in a single stateless call after receiving the aggregated
    /// nonce `agg_other_nonce` of all other signers.
    ///
    /// **At most one signer in a session may use deterministic signing** (the last signer,
    /// after committing to all other signers' nonces via `agg_other_nonce`). Does not
    /// self-verify the partial response before release; use
    /// [`Self::deterministic_sign_checked`] to verify before release.
    pub fn deterministic_sign(
        &self,
        index: usize,
        key: &SigningKey,
        agg_other_nonce: AggNonce,
        msg: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<(PublicNonce, PartialSignature), Error> {
        let aux = Self::random_aux(rng)?;
        self.deterministic_sign_with_aux(index, key, agg_other_nonce, msg, &aux)
    }

    /// Stateless last-signer signing hedged with fresh auxiliary randomness,
    /// self-verifying the partial response before returning it.
    ///
    /// **At most one signer in a session may use deterministic signing.**
    pub fn deterministic_sign_checked(
        &self,
        index: usize,
        key: &SigningKey,
        agg_other_nonce: AggNonce,
        msg: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<(PublicNonce, PartialSignature), Error> {
        let aux = Self::random_aux(rng)?;
        self.deterministic_sign_with_aux_checked(index, key, agg_other_nonce, msg, &aux)
    }

    /// Stateless last-signer signing with explicit 32-byte auxiliary randomness.
    /// All zeros gives purely deterministic nonces bound to the key, group, slot,
    /// `agg_other_nonce` and `msg`.
    ///
    /// **At most one signer in a session may use deterministic signing.** Prefer
    /// [`Self::deterministic_sign`] or [`Self::deterministic_sign_with_aux_checked`]
    /// in production: purely deterministic signing (`aux = [0; 32]`) is exposed to
    /// differential fault attacks.
    #[inline(never)]
    pub fn deterministic_sign_with_aux(
        &self,
        index: usize,
        key: &SigningKey,
        agg_other_nonce: AggNonce,
        msg: &[u8],
        aux: &[u8; 32],
    ) -> Result<(PublicNonce, PartialSignature), Error> {
        self.deterministic_sign_impl(index, key, agg_other_nonce, msg, aux, false)
    }

    /// Stateless last-signer signing with explicit 32-byte auxiliary randomness,
    /// self-verifying the partial response before returning it.
    ///
    /// **At most one signer in a session may use deterministic signing.**
    #[inline(never)]
    pub fn deterministic_sign_with_aux_checked(
        &self,
        index: usize,
        key: &SigningKey,
        agg_other_nonce: AggNonce,
        msg: &[u8],
        aux: &[u8; 32],
    ) -> Result<(PublicNonce, PartialSignature), Error> {
        self.deterministic_sign_impl(index, key, agg_other_nonce, msg, aux, true)
    }

    fn random_aux(rng: &mut impl TryCryptoRng) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut aux = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut *aux)
            .map_err(|_| Error::Randomness)?;
        Ok(aux)
    }

    #[inline(never)]
    fn deterministic_sign_impl(
        &self,
        index: usize,
        key: &SigningKey,
        agg_other_nonce: AggNonce,
        msg: &[u8],
        aux: &[u8; 32],
        checked: bool,
    ) -> Result<(PublicNonce, PartialSignature), Error> {
        self.check(index, key)?;
        let mut mask = hash::hash::<56>(b"MuSig2-Decaf448/v1/detaux", &[aux]);
        for (m, d) in mask.iter_mut().zip(key.to_bytes().iter()) {
            *m ^= d;
        }
        let slot_bytes = Self::slot_bytes(index);
        let other_bytes = agg_other_nonce.to_bytes();
        let msg_len = (msg.len() as u64).to_le_bytes();
        let mut pair = Zeroizing::new([Scalar::ZERO; 2]);
        for (i, k) in (0u8..).zip(pair.iter_mut()) {
            *k = *hash::scalar(
                b"MuSig2-Decaf448/v1/detnonce",
                &[
                    &*mask,
                    &self.list_hash,
                    &self.public.bytes,
                    &slot_bytes,
                    &other_bytes,
                    &msg_len,
                    msg,
                    &[i],
                ],
            );
            scalar::nonzero(k)?;
        }
        let public = PublicNonce {
            first: VerifyingKey::new(&group::mul_base(&pair[0]))?,
            second: VerifyingKey::new(&group::mul_base(&pair[1]))?,
        };
        let agg_nonce = agg_other_nonce.add(&AggNonce::from(public));
        let session = Session::from_agg_nonce(self, agg_nonce, msg)?;
        let terms = session.terms_for(index, public)?;
        let partial = if checked {
            multiparty::respond_pair_checked(&pair, &key.secret, &terms)?
        } else {
            multiparty::respond_pair(&pair, &key.secret, &terms)
        };
        Ok((public, partial))
    }
}

/// Round two for one key context, round-one nonces and message. As in BIP 327,
/// a response is bound to its signer's own pair and slot and to the two sums
/// over all pairs, not to how the other pairs are arranged.
pub struct Session<'a> {
    keys: &'a KeyAggContext,
    nonces: Option<&'a [PublicNonce]>,
    agg_nonce: AggNonce,
    msg: &'a [u8],
    r: VerifyingKey,
    binding: Scalar,
    challenge: Scalar,
}

impl<'a> Session<'a> {
    /// Build a session from the complete ordered round-one [`PublicNonce`] list.
    ///
    /// Required for [`Self::verify_partial`] and [`Self::aggregate`]. If a signer
    /// only receives the 112-byte [`AggNonce`], use [`Self::from_agg_nonce`].
    ///
    /// If the nonces cancel so that R would be the identity, continue with
    /// R = G as BIP 327 does. Stopping here could not say who caused it, and
    /// a participant that has seen the other pairs can cause it at will. That
    /// participant cannot then answer in its own slot, so
    /// [`Self::verify_partial`] and [`Self::aggregate`] name it. Such a
    /// session yields no signature: if every response verifies after all,
    /// `aggregate` returns [`Error::InvalidSignature`].
    pub fn new(
        keys: &'a KeyAggContext,
        nonces: &'a [PublicNonce],
        msg: &'a [u8],
    ) -> Result<Self, Error> {
        if nonces.len() != keys.keys.len() {
            return Err(Error::InvalidCount);
        }
        let agg_nonce = AggNonce::new(nonces)?;
        Self::from_parts(keys, Some(nonces), agg_nonce, msg)
    }

    /// Build a signer session directly from a 112-byte [`AggNonce`], without
    /// requiring the full list of peers' individual [`PublicNonce`] commitments.
    ///
    /// Supports [`Self::sign`], [`Self::sign_checked`], [`Self::sign_precommitted`],
    /// [`Self::sign_precommitted_checked`] and [`Self::verify_partial_with_nonce`].
    /// To aggregate with identifiable abort across all slots, build a session with
    /// [`Self::new`] from the full round-one list.
    pub fn from_agg_nonce(
        keys: &'a KeyAggContext,
        agg_nonce: AggNonce,
        msg: &'a [u8],
    ) -> Result<Self, Error> {
        Self::from_parts(keys, None, agg_nonce, msg)
    }

    fn from_parts(
        keys: &'a KeyAggContext,
        nonces: Option<&'a [PublicNonce]>,
        agg_nonce: AggNonce,
        msg: &'a [u8],
    ) -> Result<Self, Error> {
        let binding = *hash::scalar(
            b"MuSig2-Decaf448/v1/noncecoef",
            &[
                &agg_nonce.first_bytes,
                &agg_nonce.second_bytes,
                &keys.public.bytes,
                msg,
            ],
        );
        let mut r = agg_nonce
            .first
            .add(&group::mul_vartime(binding, agg_nonce.second));
        if bool::from(r.is_identity()) {
            r = group::generator();
        }
        let r = VerifyingKey::new(&r)?;
        let challenge = schnorr::challenge(&r.bytes, &keys.public, msg);
        Ok(Self {
            keys,
            nonces,
            agg_nonce,
            msg,
            r,
            binding,
            challenge,
        })
    }

    /// Return the 112-byte aggregated public nonce `U || V` for this session.
    pub fn agg_nonce(&self) -> AggNonce {
        self.agg_nonce
    }

    /// Return the effective final nonce commitment `R` (after any `R = G` fallback).
    pub fn final_nonce(&self) -> VerifyingKey {
        self.r
    }

    fn terms_for(&self, index: usize, nonce: PublicNonce) -> Result<Terms, Error> {
        let &(key, a) = self.keys.keys.get(index).ok_or(Error::InvalidParticipant)?;
        Ok(Terms {
            signer: index,
            key: key.point,
            key_bytes: Some(key.bytes),
            nonce,
            binding: self.binding,
            weight: self.challenge * a,
        })
    }

    fn terms(&self, index: usize) -> Result<Terms, Error> {
        let nonces = self.nonces.ok_or(Error::InvalidNonce)?;
        let nonce = *nonces.get(index).ok_or(Error::InvalidParticipant)?;
        self.terms_for(index, nonce)
    }

    /// Consume the slot's secret nonce and compute the partial response.
    ///
    /// Does not self-verify the partial response before returning it. Use
    /// [`Self::sign_checked`] to verify before release.
    pub fn sign(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: SecretNonce,
    ) -> Result<PartialSignature, Error> {
        self.sign_impl(index, key, nonce, false)
    }

    /// Consume the slot's secret nonce and self-verify the partial response
    /// before returning it.
    pub fn sign_checked(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: SecretNonce,
    ) -> Result<PartialSignature, Error> {
        self.sign_impl(index, key, nonce, true)
    }

    fn check_signer(&self, index: usize, key: &SigningKey) -> Result<(), Error> {
        self.keys.check(index, key)?;
        Ok(())
    }

    fn sign_impl(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: SecretNonce,
        checked: bool,
    ) -> Result<PartialSignature, Error> {
        self.check_signer(index, key)?;
        let context = self.keys.context(index, self.msg);
        let terms = match self.nonces {
            Some(list) => {
                self.terms_for(index, *list.get(index).ok_or(Error::InvalidParticipant)?)?
            }
            None => self.terms_for(index, nonce.public_nonce())?,
        };
        if checked {
            nonce.respond_checked(context, &key.secret, &terms)
        } else {
            nonce.respond(context, &key.secret, &terms)
        }
    }

    /// Consume a pre-committed [`PreNonce`] and compute the partial response.
    ///
    /// Always consumes and wipes `nonce`, even on error. Checks that `key` matches
    /// slot `index`, that `nonce` was generated for `key` (and for this key context
    /// if bound at generation time), and—when this session was created with
    /// [`Self::new`]—that `nonce.public_nonce()` matches slot `index` in the
    /// round-one list. Does not self-verify the partial response before returning it;
    /// use [`Self::sign_precommitted_checked`] to verify before release.
    pub fn sign_precommitted(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: PreNonce,
    ) -> Result<PartialSignature, Error> {
        self.sign_precommitted_impl(index, key, nonce, false)
    }

    /// Consume a pre-committed [`PreNonce`] and self-verify the partial response
    /// before returning it.
    pub fn sign_precommitted_checked(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: PreNonce,
    ) -> Result<PartialSignature, Error> {
        self.sign_precommitted_impl(index, key, nonce, true)
    }

    fn sign_precommitted_impl(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: PreNonce,
        checked: bool,
    ) -> Result<PartialSignature, Error> {
        self.check_signer(index, key)?;
        if nonce.signer != key.verifying_key() {
            return Err(Error::InvalidNonce);
        }
        if let Some((list_hash, public)) = nonce.group
            && (list_hash != self.keys.list_hash || public != self.keys.public)
        {
            return Err(Error::InvalidNonce);
        }
        let terms = match self.nonces {
            Some(list) => {
                let expected = *list.get(index).ok_or(Error::InvalidParticipant)?;
                if nonce.public != expected {
                    return Err(Error::InvalidNonce);
                }
                self.terms_for(index, expected)?
            }
            None => self.terms_for(index, nonce.public)?,
        };
        if checked {
            multiparty::respond_pair_checked(&nonce.pair, &key.secret, &terms)
        } else {
            Ok(multiparty::respond_pair(&nonce.pair, &key.secret, &terms))
        }
    }

    /// Verify a response against its original zero-based slot using the round-one
    /// list passed to [`Self::new`]. Returns [`Error::InvalidNonce`] if this session
    /// was created with [`Self::from_agg_nonce`]; use [`Self::verify_partial_with_nonce`]
    /// in that case.
    pub fn verify_partial(&self, index: usize, partial: &PartialSignature) -> Result<(), Error> {
        self.terms(index)?.verify(partial)
    }

    /// Verify a response against its zero-based slot and explicit [`PublicNonce`].
    /// Works on sessions created with either [`Self::new`] or [`Self::from_agg_nonce`].
    pub fn verify_partial_with_nonce(
        &self,
        index: usize,
        nonce: &PublicNonce,
        partial: &PartialSignature,
    ) -> Result<(), Error> {
        self.terms_for(index, *nonce)?.verify(partial)
    }

    /// Batch-check the contributions, apply the accumulated tweak correction,
    /// and verify the resulting Schnorr signature. A failed contribution check
    /// reports the first invalid response in key-list order.
    ///
    /// Requires the full round-one list passed to [`Self::new`]; returns
    /// [`Error::InvalidNonce`] if this session was created with
    /// [`Self::from_agg_nonce`].
    pub fn aggregate(&self, partials: &[PartialSignature]) -> Result<Signature, Error> {
        let nonces = self.nonces.ok_or(Error::InvalidNonce)?;
        if partials.len() != nonces.len() {
            return Err(Error::InvalidCount);
        }
        let terms = (0..partials.len())
            .map(|i| self.terms(i))
            .collect::<Result<Vec<_>, _>>()?;
        let entries: Vec<_> = terms.iter().zip(partials).collect();
        Terms::verify_batch(&entries)?;
        let s = partials
            .iter()
            .fold(self.challenge * self.keys.tweak, |s, p| s + p.0);
        Signature::checked(&self.r, s, &self.keys.public, self.msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The tweak that takes the aggregate key to the identity is minus its secret,
    // a_0 * x_0 plus the tweak so far. No public function returns the coefficient
    // a_0, so this test reads it from the context.
    #[test]
    fn failed_tweak_leaves_the_context_unchanged() {
        let key = SigningKey::from_bytes(&[1; 56]).unwrap();
        let mut ctx = KeyAggContext::new(&[key.verifying_key()]).unwrap();
        ctx.add_unvalidated_tweak(&[2; 56]).unwrap();
        let (public, tweak) = (ctx.public, ctx.tweak);
        let secret = ctx.keys[0].1 * *key.secret + tweak;
        assert_eq!(
            ctx.add_unvalidated_tweak(&scalar::bytes(&-secret)),
            Err(Error::InvalidPoint)
        );
        assert_eq!((ctx.public, ctx.tweak), (public, tweak));
    }

    #[test]
    fn precommitted_release_check_rejects_faulty_partial() {
        let key = SigningKey::from_bytes(&[1; 56]).unwrap();
        let pk = key.verifying_key();
        let ctx = KeyAggContext::new(&[pk]).unwrap();
        let g = VerifyingKey::new(&group::generator()).unwrap();
        let pub_nonce = PublicNonce {
            first: g,
            second: g,
        };
        let faulty = PreNonce {
            // First scalar (2) disagrees with pub_nonce.first (1*G).
            pair: Box::new(Zeroizing::new([Scalar::ONE + Scalar::ONE, Scalar::ONE])),
            signer: pk,
            group: Some((ctx.list_hash, ctx.public)),
            public: pub_nonce,
        };
        let session = Session::from_agg_nonce(&ctx, AggNonce::from(pub_nonce), b"fault").unwrap();
        assert_eq!(
            session.sign_precommitted_checked(0, &key, faulty),
            Err(Error::InvalidPartial(0))
        );
    }

    #[test]
    fn group_bound_prenonce_rejects_same_aggregate_key_from_different_list() {
        let k0 = SigningKey::from_bytes(&[1; 56]).unwrap();
        let k1 = SigningKey::from_bytes(&[2; 56]).unwrap();
        let k2 = SigningKey::from_bytes(&[3; 56]).unwrap();
        let ctx_a = KeyAggContext::new(&[k0.verifying_key(), k1.verifying_key()]).unwrap();
        let mut ctx_b = KeyAggContext::new(&[k0.verifying_key(), k2.verifying_key()]).unwrap();
        assert_ne!(ctx_a.list_hash, ctx_b.list_hash);
        // Tweak ctx_b so its tweaked aggregate key matches ctx_a's exactly while list_hash differs.
        let sk_a = ctx_a.keys[0].1 * *k0.secret + ctx_a.keys[1].1 * *k1.secret;
        let sk_b = ctx_b.keys[0].1 * *k0.secret + ctx_b.keys[1].1 * *k2.secret;
        ctx_b
            .add_unvalidated_tweak(&scalar::bytes(&(sk_a - sk_b)))
            .unwrap();
        assert_eq!(ctx_a.verifying_key(), ctx_b.verifying_key());

        let g = VerifyingKey::new(&group::generator()).unwrap();
        let pub_nonce = PublicNonce {
            first: g,
            second: g,
        };
        let bound_to_a = PreNonce {
            pair: Box::new(Zeroizing::new([Scalar::ONE, Scalar::ONE])),
            signer: k0.verifying_key(),
            group: Some((ctx_a.list_hash, ctx_a.public)),
            public: pub_nonce,
        };
        let session_b = Session::from_agg_nonce(&ctx_b, AggNonce::from(pub_nonce), b"msg").unwrap();
        assert_eq!(
            session_b.sign_precommitted(0, &k0, bound_to_a),
            Err(Error::InvalidNonce)
        );
    }
}
