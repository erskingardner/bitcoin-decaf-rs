//! Shared two-nonce machinery. The protocol modules supply distinct domain tags
//! and bind the signer's role, key context and message before round one.
use crate::declassify::{Public, declassify};
use crate::{
    Error, VerifyingKey, group, hash,
    point::Point,
    scalar::{self, Scalar},
};
use alloc::boxed::Box;
use rand_core::TryCryptoRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Two public, non-identity commitments from round one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicNonce {
    pub(crate) first: VerifyingKey,
    pub(crate) second: VerifyingKey,
}

impl PublicNonce {
    /// Decode exactly two canonical 56-byte group elements.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        if input.len() != 112 {
            return Err(Error::InvalidPoint);
        }
        Ok(Self {
            first: VerifyingKey::from_bytes(&input[..56])?,
            second: VerifyingKey::from_bytes(&input[56..])?,
        })
    }

    /// Encode the two commitments in protocol order.
    pub fn to_bytes(self) -> [u8; 112] {
        let mut out = [0; 112];
        out[..56].copy_from_slice(&self.first.bytes);
        out[56..].copy_from_slice(&self.second.bytes);
        out
    }
}

/// One-use state. Keep it private until round two, then pass it by value.
/// Never restore a snapshot or reuse a random stream across signing attempts.
///
/// ```compile_fail,E0382
/// use bitcoin_decaf::SecretNonce;
/// fn duplicate(n: SecretNonce) -> (SecretNonce, SecretNonce) { (n, n) }
/// ```
/// ```compile_fail,E0599
/// use bitcoin_decaf::SecretNonce;
/// fn copy(n: &SecretNonce) -> SecretNonce { (*n).clone() }
/// ```
pub struct SecretNonce {
    // On the heap, because this value is handed over by value: a move then copies a pointer.
    // Stored inline, each move would leave both scalars behind in a frame nothing can wipe.
    pair: Box<Zeroizing<[Scalar; 2]>>,
    context: [u8; 64],
    public: PublicNonce,
}

impl core::fmt::Debug for SecretNonce {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretNonce([REDACTED])")
    }
}
impl ZeroizeOnDrop for SecretNonce {}

impl SecretNonce {
    pub(crate) fn generate(
        tag: &[u8],
        context: [u8; 64],
        secret: &Scalar,
        rng: &mut impl TryCryptoRng,
    ) -> Result<Self, Error> {
        let mut random = Zeroizing::new([0; 64]);
        rng.try_fill_bytes(&mut *random)
            .map_err(|_| Error::Randomness)?;
        let key = scalar::secret_bytes(secret);
        let mut pair = Box::new(Zeroizing::new([Scalar::ZERO; 2]));
        for (i, k) in (0..).zip(pair.iter_mut()) {
            *k = *hash::scalar(tag, &[&*random, &*key, &context, &[i]]);
            scalar::nonzero(k)?;
        }
        let public = PublicNonce {
            first: VerifyingKey::new(&group::mul_base(&pair[0]))?,
            second: VerifyingKey::new(&group::mul_base(&pair[1]))?,
        };
        Ok(Self {
            pair,
            context,
            public,
        })
    }

    /// The round-one message to send to the coordinator.
    pub fn public_nonce(&self) -> PublicNonce {
        self.public
    }

    pub(crate) fn respond(
        self,
        context: [u8; 64],
        secret: &Scalar,
        terms: &Terms,
    ) -> Result<PartialSignature, Error> {
        if self.context != context || self.public != terms.nonce {
            return Err(Error::InvalidNonce);
        }
        let [first, second] = &**self.pair;
        let mut z = Zeroizing::new(terms.binding);
        scalar::mul_assign(&mut z, second);
        scalar::add_assign(&mut z, first);
        let mut share = Zeroizing::new(terms.weight);
        scalar::mul_assign(&mut share, secret);
        scalar::add_assign(&mut z, &share);
        let mut partial = PartialSignature(*z);
        declassify(Public::PartialResponse, &mut partial);
        terms.verify(&partial)?;
        Ok(partial)
    }
}

/// Round-two response scalar. Authenticate its sender and session out of band.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartialSignature(pub(crate) Scalar);

impl PartialSignature {
    /// Decode a canonical little-endian response. Zero is permitted.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        let mut z = Scalar::ZERO;
        scalar::parse(input, &mut z)?;
        Ok(Self(z))
    }

    /// Encode a response as 56 little-endian bytes.
    pub fn to_bytes(self) -> [u8; 56] {
        scalar::bytes(&self.0)
    }
}

/// Public inputs for z_i G = D_i + binding_i E_i + weight_i P_i.
pub(crate) struct Terms {
    /// What a failed check reports: the key-list slot in MuSig2, the identifier in FROST.
    pub signer: usize,
    pub key: Point,
    pub nonce: PublicNonce,
    pub binding: Scalar,
    pub weight: Scalar,
}

impl Terms {
    pub fn verify(&self, partial: &PartialSignature) -> Result<(), Error> {
        let lhs = group::mul_base_plus_vartime(
            &partial.0,
            &[
                (-self.binding, self.nonce.second.point),
                (-self.weight, self.key),
            ],
        );
        if bool::from(lhs.ct_eq(&self.nonce.first.point)) {
            Ok(())
        } else {
            Err(Error::InvalidPartial(self.signer))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_check_rejects_faulty_partial() {
        let g = VerifyingKey::new(&group::generator()).unwrap();
        let nonce = PublicNonce {
            first: g,
            second: g,
        };
        let terms = Terms {
            signer: 3,
            key: g.point,
            nonce,
            binding: Scalar::ONE,
            weight: Scalar::ONE,
        };
        let faulty = SecretNonce {
            // The first scalar disagrees with the public first.
            pair: Box::new(Zeroizing::new([Scalar::ONE + Scalar::ONE, Scalar::ONE])),
            context: [0; 64],
            public: nonce,
        };
        assert_eq!(
            faulty.respond([0; 64], &Scalar::ONE, &terms),
            Err(Error::InvalidPartial(3))
        );
    }
}
