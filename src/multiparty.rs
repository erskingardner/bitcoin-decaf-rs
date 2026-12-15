//! Shared two-nonce machinery. The protocol modules supply distinct domain tags
//! and bind the signer's role, key context and message before round one.
use crate::declassify::{Public, declassify};
use crate::{
    Error, VerifyingKey, group, hash,
    point::Point,
    scalar::{self, Scalar},
};
use alloc::{boxed::Box, vec::Vec};
use rand_core::TryCryptoRng;
use shake::Update;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const PARTIAL_BATCH: &[u8] = b"Decaf448-Multiparty/v1/partialbatch";
const PARTIAL_BATCH_COEFFICIENT: &[u8] = b"Decaf448-Multiparty/v1/partialbatchcoef";
const PARTIAL_BATCH_THRESHOLD: usize = 7;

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
        extra: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<Self, Error> {
        let mut random = Zeroizing::new([0; 64]);
        rng.try_fill_bytes(&mut *random)
            .map_err(|_| Error::Randomness)?;
        let key = scalar::secret_bytes(secret);
        let extra_len = (extra.len() as u64).to_le_bytes();
        let mut pair = Box::new(Zeroizing::new([Scalar::ZERO; 2]));
        for (i, k) in (0..).zip(pair.iter_mut()) {
            *k = *hash::scalar(tag, &[&*random, &*key, &context, &extra_len, extra, &[i]]);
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

    fn check_binding(&self, context: [u8; 64], terms: &Terms) -> Result<(), Error> {
        if self.context != context || self.public != terms.nonce {
            return Err(Error::InvalidNonce);
        }
        Ok(())
    }

    pub(crate) fn respond(
        self,
        context: [u8; 64],
        secret: &Scalar,
        terms: &Terms,
    ) -> Result<PartialSignature, Error> {
        self.check_binding(context, terms)?;
        Ok(respond_pair(&self.pair, secret, terms))
    }

    pub(crate) fn respond_checked(
        self,
        context: [u8; 64],
        secret: &Scalar,
        terms: &Terms,
    ) -> Result<PartialSignature, Error> {
        self.check_binding(context, terms)?;
        respond_pair_checked(&self.pair, secret, terms)
    }
}

pub(crate) fn respond_pair(pair: &[Scalar; 2], secret: &Scalar, terms: &Terms) -> PartialSignature {
    let [first, second] = pair;
    let mut z = Zeroizing::new(terms.binding);
    scalar::mul_assign(&mut z, second);
    scalar::add_assign(&mut z, first);
    let mut share = Zeroizing::new(terms.weight);
    scalar::mul_assign(&mut share, secret);
    scalar::add_assign(&mut z, &share);
    let mut partial = PartialSignature(*z);
    declassify(Public::PartialResponse, &mut partial);
    partial
}

pub(crate) fn respond_pair_checked(
    pair: &[Scalar; 2],
    secret: &Scalar,
    terms: &Terms,
) -> Result<PartialSignature, Error> {
    let partial = respond_pair(pair, secret, terms);
    terms.verify(&partial)?;
    Ok(partial)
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
    pub key_bytes: Option<[u8; 56]>,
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

    pub(crate) fn verify_batch(entries: &[(&Self, &PartialSignature)]) -> Result<(), Error> {
        if entries.len() >= PARTIAL_BATCH_THRESHOLD && partial_batch_equation(entries) {
            return Ok(());
        }
        Self::verify_individually(entries)
    }

    pub(crate) fn verify_individually(entries: &[(&Self, &PartialSignature)]) -> Result<(), Error> {
        for (terms, partial) in entries {
            terms.verify(partial)?;
        }
        Ok(())
    }
}

fn partial_batch_digest(entries: &[(&Terms, &PartialSignature)]) -> [u8; 64] {
    // Bind the ordered list of public equations, including every response,
    // before deriving weights. Every field has a fixed-length encoding.
    let mut transcript = hash::tagged(PARTIAL_BATCH);
    transcript.update(&(entries.len() as u64).to_le_bytes());
    for (terms, partial) in entries {
        transcript.update(&(terms.signer as u64).to_le_bytes());
        transcript.update(&partial.to_bytes());
        transcript.update(&terms.nonce.to_bytes());
        let encoded;
        let key_bytes = match &terms.key_bytes {
            Some(bytes) => bytes,
            None => {
                encoded = terms.key.encode();
                &encoded
            }
        };
        transcript.update(key_bytes);
        transcript.update(&scalar::bytes(&terms.binding));
        transcript.update(&scalar::bytes(&terms.weight));
    }
    hash::finish::<64>(transcript)
}

fn partial_batch_weight(digest: &[u8; 64], i: usize) -> Scalar {
    *hash::scalar(
        PARTIAL_BATCH_COEFFICIENT,
        &[digest, &(i as u64).to_le_bytes()],
    )
}

fn partial_batch_equation(entries: &[(&Terms, &PartialSignature)]) -> bool {
    let digest = partial_batch_digest(entries);
    let mut products = Vec::with_capacity(3 * entries.len() - 1);
    let (first, partial) = entries[0];
    let mut response = partial.0;
    for (i, &(terms, partial)) in entries.iter().enumerate() {
        let r = if i == 0 {
            Scalar::ONE
        } else {
            let r = partial_batch_weight(&digest, i);
            if r == Scalar::ZERO {
                return false;
            }
            response += r * partial.0;
            products.push((-r, terms.nonce.first.point));
            r
        };
        products.push((-r * terms.binding, terms.nonce.second.point));
        products.push((-r * terms.weight, terms.key));
    }
    // Every term on the right of z_i G = D_i + binding_i E_i + weight_i P_i
    // is subtracted. Subtract the first D directly because its weight is one.
    let total = group::mul_base_vartime(&response)
        .add(&first.nonce.first.point.neg())
        .add(&group::sum_products_vartime(&products));
    bool::from(total.is_identity())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_equation_distinguishes_valid_and_cancelling_responses() {
        let g = VerifyingKey::new(&group::generator()).unwrap();
        let nonce = PublicNonce {
            first: g,
            second: g,
        };
        let [first, second] = [17, 91].map(|signer| Terms {
            signer,
            key: g.point,
            key_bytes: Some(g.bytes),
            nonce,
            binding: Scalar::ONE,
            weight: Scalar::ONE,
        });
        let z = Scalar::ONE + Scalar::ONE + Scalar::ONE;
        let valid = PartialSignature(z);
        let plus = PartialSignature(z + Scalar::ONE);
        let minus = PartialSignature(z - Scalar::ONE);
        let good = [(&first, &valid), (&second, &valid)];
        let bad = [(&first, &plus), (&second, &minus)];
        assert!(partial_batch_equation(&good));
        assert!(!partial_batch_equation(&bad));
        assert_eq!(Terms::verify_batch(&good), Ok(()));
        assert_eq!(Terms::verify_batch(&bad), Err(Error::InvalidPartial(17)));
        assert_eq!(Terms::verify_batch(&[]), Ok(()));
        assert_eq!(Terms::verify_batch(&[(&first, &valid)]), Ok(()));
        assert_eq!(
            Terms::verify_batch(&[(&second, &minus)]),
            Err(Error::InvalidPartial(91))
        );
        let group: [Terms; PARTIAL_BATCH_THRESHOLD] = core::array::from_fn(|i| Terms {
            signer: 100 + i,
            key: g.point,
            key_bytes: None,
            nonce,
            binding: Scalar::ONE,
            weight: Scalar::ONE,
        });
        let valid_batch: Vec<_> = group.iter().map(|t| (t, &valid)).collect();
        assert_eq!(Terms::verify_batch(&valid_batch), Ok(()));
        let mut bad_batch = valid_batch;
        bad_batch[2].1 = &plus;
        bad_batch[5].1 = &minus;
        assert!(!partial_batch_equation(&bad_batch));
        assert_eq!(
            Terms::verify_batch(&bad_batch),
            Err(Error::InvalidPartial(102))
        );
    }

    #[test]
    fn partial_batch_transcript_pins_responses_and_digest() {
        let g = VerifyingKey::new(&group::generator()).unwrap();
        let nonce = PublicNonce {
            first: g,
            second: g,
        };
        let [first_cached, second_cached] = [17, 91].map(|signer| Terms {
            signer,
            key: g.point,
            key_bytes: Some(g.bytes),
            nonce,
            binding: Scalar::ONE,
            weight: Scalar::ONE,
        });
        let [first_computed, second_computed] = [17, 91].map(|signer| Terms {
            signer,
            key: g.point,
            key_bytes: None,
            nonce,
            binding: Scalar::ONE,
            weight: Scalar::ONE,
        });
        let z = Scalar::ONE + Scalar::ONE + Scalar::ONE;
        let valid = PartialSignature(z);
        let altered = PartialSignature(z + Scalar::ONE);
        let good = [(&first_cached, &valid), (&second_cached, &valid)];
        let good_computed = [(&first_computed, &valid), (&second_computed, &valid)];
        let changed = [(&first_cached, &altered), (&second_cached, &valid)];

        let digest = partial_batch_digest(&good);
        assert_eq!(digest, partial_batch_digest(&good_computed));
        let mut expected = hash::tagged(PARTIAL_BATCH);
        expected.update(&2u64.to_le_bytes());
        for (terms, partial) in good {
            expected.update(&(terms.signer as u64).to_le_bytes());
            expected.update(&partial.to_bytes());
            expected.update(&terms.nonce.to_bytes());
            expected.update(&terms.key.encode());
            expected.update(&scalar::bytes(&terms.binding));
            expected.update(&scalar::bytes(&terms.weight));
        }
        assert_eq!(digest, hash::finish::<64>(expected));
        assert_ne!(digest, partial_batch_digest(&changed));
        assert_eq!(
            partial_batch_weight(&digest, 1),
            *hash::scalar(PARTIAL_BATCH_COEFFICIENT, &[&digest, &1u64.to_le_bytes()])
        );
        assert_ne!(
            partial_batch_weight(&digest, 1),
            *hash::scalar(PARTIAL_BATCH_COEFFICIENT, &[&1u64.to_le_bytes()])
        );
    }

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
            key_bytes: Some(g.bytes),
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
            faulty.respond_checked([0; 64], &Scalar::ONE, &terms),
            Err(Error::InvalidPartial(3))
        );
    }
}
