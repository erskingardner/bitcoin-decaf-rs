//! Two-round n-of-n MuSig2 adapted from BIP 327. The signer order is significant.
//! Agree on the complete list, tweaks and message before generating nonces.
//! Each signer builds its own session from the entire ordered round-one list.
//! A successful aggregate is an ordinary crate Schnorr signature.

use crate::{
    Error, PartialSignature, PublicNonce, SecretNonce, Signature, SigningKey, VerifyingKey, group,
    hash,
    multiparty::Terms,
    point::Point,
    scalar::{self, Scalar},
    schnorr,
};
use alloc::vec::Vec;
use rand_core::TryCryptoRng;
use shake::Update;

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

    fn context(&self, index: usize, msg: &[u8]) -> [u8; 64] {
        *hash::hash(
            b"MuSig2-Decaf448/v1/context",
            &[
                &self.list_hash,
                &self.public.bytes,
                &(index as u64).to_le_bytes(),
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
}

/// Round two for one key context, round-one list and message. As in BIP 327,
/// a response is bound to its signer's own pair and slot and to the two sums
/// over all pairs, not to how the other pairs are arranged.
pub struct Session<'a> {
    keys: &'a KeyAggContext,
    nonces: &'a [PublicNonce],
    msg: &'a [u8],
    r: VerifyingKey,
    binding: Scalar,
    challenge: Scalar,
}

impl<'a> Session<'a> {
    /// Recompute both components locally.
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
        let mut d = Point::IDENTITY;
        let mut e = Point::IDENTITY;
        for nonce in nonces {
            d = d.add(&nonce.first.point);
            e = e.add(&nonce.second.point);
        }
        let binding = *hash::scalar(
            b"MuSig2-Decaf448/v1/noncecoef",
            &[&d.encode(), &e.encode(), &keys.public.bytes, msg],
        );
        let mut r = d.add(&group::mul_vartime(binding, e));
        if bool::from(r.is_identity()) {
            r = group::generator();
        }
        let r = VerifyingKey::new(&r)?;
        let challenge = schnorr::challenge(&r.bytes, &keys.public, msg);
        Ok(Self {
            keys,
            nonces,
            msg,
            r,
            binding,
            challenge,
        })
    }

    fn terms(&self, index: usize) -> Result<Terms, Error> {
        let &(key, a) = self.keys.keys.get(index).ok_or(Error::InvalidParticipant)?;
        Ok(Terms {
            signer: index,
            key: key.point,
            key_bytes: Some(key.bytes),
            nonce: self.nonces[index],
            binding: self.binding,
            weight: self.challenge * a,
        })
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

    fn sign_impl(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: SecretNonce,
        checked: bool,
    ) -> Result<PartialSignature, Error> {
        self.keys.check(index, key)?;
        let context = self.keys.context(index, self.msg);
        let terms = self.terms(index)?;
        if checked {
            nonce.respond_checked(context, &key.secret, &terms)
        } else {
            nonce.respond(context, &key.secret, &terms)
        }
    }

    /// Verify a response against its original zero-based slot. Slots that repeat
    /// both a key and a nonce pair accept the same response.
    pub fn verify_partial(&self, index: usize, partial: &PartialSignature) -> Result<(), Error> {
        self.terms(index)?.verify(partial)
    }

    /// Batch-check the contributions, apply the accumulated tweak correction,
    /// and verify the resulting Schnorr signature. A failed contribution check
    /// reports the first invalid response in key-list order.
    pub fn aggregate(&self, partials: &[PartialSignature]) -> Result<Signature, Error> {
        if partials.len() != self.nonces.len() {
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
}
