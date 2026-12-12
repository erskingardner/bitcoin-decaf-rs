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
#[derive(Clone, Debug)]
pub struct KeyAggContext {
    keys: Vec<(VerifyingKey, Scalar)>,
    list_hash: [u8; 64],
    public: VerifyingKey,
    tweak: Scalar,
}

impl KeyAggContext {
    /// Aggregate an ordered nonempty list. Repeated keys occupy distinct slots.
    pub fn new(keys: &[VerifyingKey]) -> Result<Self, Error> {
        let first = keys.first().ok_or(Error::InvalidCount)?;
        let second = keys.iter().find(|k| *k != first);
        let mut h = hash::tagged(b"MuSig2-Decaf448/v1/list");
        for key in keys {
            h.update(&key.bytes);
        }
        let list_hash = hash::finish::<64>(h);
        let mut participants = Vec::with_capacity(keys.len());
        let mut sum = Point::IDENTITY;
        for key in keys {
            let a = if Some(key) == second {
                Scalar::ONE
            } else {
                hash::scalar(b"MuSig2-Decaf448/v1/coefficient", &[&list_hash, &key.bytes])
            };
            if a == Scalar::ZERO {
                return Err(Error::ZeroScalar);
            }
            sum = sum.add(&group::mul_vartime(a, key.point));
            participants.push((*key, a));
        }
        Ok(Self {
            keys: participants,
            list_hash,
            public: VerifyingKey::new(sum)?,
            tweak: Scalar::ZERO,
        })
    }

    /// Add a public, canonical scalar tweak. Failure leaves the context unchanged.
    pub fn add_tweak(&mut self, input: &[u8]) -> Result<(), Error> {
        let tweak = scalar::parse(input)?;
        self.public = self.public.add_tweak(input)?;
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
        hash::hash(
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
        self.check(index, key)?;
        SecretNonce::generate(
            b"MuSig2-Decaf448/v1/nonce",
            self.context(index, msg),
            &key.secret,
            rng,
        )
    }
}

/// Round two, bound to the exact key context, ordered nonces and message.
pub struct Session<'a> {
    keys: &'a KeyAggContext,
    nonces: &'a [PublicNonce],
    msg: &'a [u8],
    r: VerifyingKey,
    binding: Scalar,
    challenge: Scalar,
}

impl<'a> Session<'a> {
    /// Reject repeated nonce pairs and recompute both components locally.
    /// Abort on identity R.
    pub fn new(
        keys: &'a KeyAggContext,
        nonces: &'a [PublicNonce],
        msg: &'a [u8],
    ) -> Result<Self, Error> {
        if nonces.len() != keys.keys.len() {
            return Err(Error::InvalidCount);
        }
        PublicNonce::check_distinct(nonces.iter())?;
        let mut d = Point::IDENTITY;
        let mut e = Point::IDENTITY;
        for nonce in nonces {
            d = d.add(&nonce.first.point);
            e = e.add(&nonce.second.point);
        }
        let binding = hash::scalar(
            b"MuSig2-Decaf448/v1/noncecoef",
            &[&d.encode(), &e.encode(), &keys.public.bytes, msg],
        );
        let r = VerifyingKey::new(d.add(&group::mul_vartime(binding, e)))
            .map_err(|_| Error::InvalidNonce)?;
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
            index,
            key,
            nonce: self.nonces[index],
            binding: self.binding,
            weight: self.challenge * a,
        })
    }

    /// Consume the slot's secret nonce and self-verify the partial response.
    pub fn sign(
        &self,
        index: usize,
        key: &SigningKey,
        nonce: SecretNonce,
    ) -> Result<PartialSignature, Error> {
        self.keys.check(index, key)?;
        nonce.respond(
            self.keys.context(index, self.msg),
            &key.secret,
            &self.terms(index)?,
        )
    }

    /// Verify a response against its original zero-based slot.
    pub fn verify_partial(&self, index: usize, partial: &PartialSignature) -> Result<(), Error> {
        self.terms(index)?.verify(partial)
    }

    /// Check every contribution in key-list order, apply the accumulated
    /// tweak correction, and verify the resulting Schnorr signature.
    pub fn aggregate(&self, partials: &[PartialSignature]) -> Result<Signature, Error> {
        if partials.len() != self.nonces.len() {
            return Err(Error::InvalidCount);
        }
        let mut s = self.challenge * self.keys.tweak;
        for (i, p) in partials.iter().enumerate() {
            self.verify_partial(i, p)?;
            s += p.0;
        }
        Signature::checked(self.r, s, &self.keys.public, self.msg)
    }
}
