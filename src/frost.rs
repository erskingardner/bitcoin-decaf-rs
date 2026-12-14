//! Two-round threshold Schnorr signing following the structure of RFC 9591.
//!
//! This is a custom Decaf448 suite. Participant identifiers are integers 1..=n.
//! A trusted dealer sees the full key. Distribute shares confidentially,
//! authenticate the same public package to everyone, then erase dealer secrets.
//! Applications can instead import verifiable shares from external provisioning.

use crate::declassify::{Public, declassify};
use crate::{
    Error, PartialSignature, PublicNonce, SecretNonce, Signature, SigningKey, VerifyingKey, group,
    hash,
    multiparty::Terms,
    point::Point,
    scalar::{self, Scalar, from_id},
    schnorr,
};
use alloc::{vec, vec::Vec};
use rand_core::TryCryptoRng;
use shake::Update;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Public coefficient commitments, in ascending degree order, for a group of n signers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKeyPackage {
    n: u16,
    coefficients: Vec<VerifyingKey>,
    fingerprint: [u8; 64],
}

impl PublicKeyPackage {
    /// Import authenticated commitments. Their count sets the threshold.
    ///
    /// This suite requires every coefficient commitment to be non-identity.
    /// Import does not evaluate verifying shares `1..=n` or test the
    /// polynomial: no check of public commitments can show that its
    /// coefficients are independent and secret. Any identity verifying share
    /// `Y_j = O` publicly reveals `f(j) = 0` and lowers the effective secrecy
    /// threshold by 1 even if `j` never joins a session; callers importing
    /// externally provisioned packages with bounded `n` should validate
    /// [`Self::verifying_share`] for every identifier `1..=n`. The caller must
    /// establish the dealer or external setup's trustworthiness, ensure an
    /// external DKG provides per-participant proofs of knowledge against
    /// rogue-key attacks and commitment/complaint rounds if unbiased group-key
    /// generation is required, and bound `n` and `commitments.len()` before
    /// signing because [`Session::new`] performs `O(k^2 + kt)` work.
    pub fn from_commitments(n: u16, commitments: &[VerifyingKey]) -> Result<Self, Error> {
        if !(2..=usize::from(n)).contains(&commitments.len()) {
            return Err(Error::InvalidCount);
        }
        let mut h = hash::tagged(b"FROST-Decaf448/v1/package");
        h.update(&n.to_le_bytes());
        for c in commitments {
            h.update(&c.bytes);
        }
        Ok(Self {
            n,
            coefficients: commitments.to_vec(),
            fingerprint: hash::finish(h),
        })
    }

    /// The number of shareholders.
    pub fn participants(&self) -> u16 {
        self.n
    }

    /// The minimum number of signers.
    pub fn threshold(&self) -> usize {
        self.coefficients.len()
    }

    /// Public polynomial for distribution with the participant count.
    pub fn commitments(&self) -> &[VerifyingKey] {
        &self.coefficients
    }

    /// Group key for the ordinary Schnorr verifier.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.coefficients[0]
    }

    /// Digest for comparing the full package over an authenticated channel.
    pub fn fingerprint(&self) -> [u8; 64] {
        self.fingerprint
    }

    /// Evaluate the public polynomial at an identifier to obtain its verification share.
    /// An identity share is an error: that identifier can never sign, and any
    /// identity share in the package publicly reveals `f(id) = 0`, lowering the
    /// effective secrecy threshold by 1.
    pub fn verifying_share(&self, id: u16) -> Result<VerifyingKey, Error> {
        VerifyingKey::new(&self.evaluate(id)?)
    }

    fn evaluate(&self, id: u16) -> Result<Point, Error> {
        if id == 0 || id > self.n {
            return Err(Error::InvalidParticipant);
        }
        let t = self.threshold();
        let mut acc = self.coefficients[t - 1].point;
        for c in self.coefficients[..t - 1].iter().rev() {
            acc = group::mul_u16_vartime(id, &acc).add(&c.point);
        }
        Ok(acc)
    }
}

/// A verified secret share. The identifier and package digest are public.
pub struct SecretShare {
    id: u16,
    secret: Zeroizing<Scalar>,
    package: [u8; 64],
}
impl ZeroizeOnDrop for SecretShare {}
impl core::fmt::Debug for SecretShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretShare([REDACTED])")
    }
}

impl SecretShare {
    /// Import a canonical nonzero scalar and check it against the authenticated package.
    pub fn from_bytes(public: &PublicKeyPackage, id: u16, input: &[u8]) -> Result<Self, Error> {
        let mut secret = Zeroizing::new(Scalar::ZERO);
        scalar::parse(input, &mut secret)?;
        Self::check(public, id, &secret)?;
        Ok(Self {
            id,
            secret: secret.clone(),
            package: public.fingerprint,
        })
    }

    // The share is checked where it lies. Taking it by value would move it.
    fn check(public: &PublicKeyPackage, id: u16, secret: &Scalar) -> Result<(), Error> {
        scalar::nonzero(secret)?;
        let expected = public.evaluate(id)?;
        if bool::from(expected.is_identity()) {
            return Err(Error::InvalidPoint);
        }
        let mut matches = bool::from(group::mul_base(secret).ct_eq(&expected));
        declassify(Public::ShareMatchesPackage, &mut matches);
        if matches {
            Ok(())
        } else {
            Err(Error::KeyMismatch)
        }
    }

    /// The participant identifier, starting at one.
    pub fn identifier(&self) -> u16 {
        self.id
    }

    /// Export the secret scalar. Send the identifier separately and protect both in transit.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 56]> {
        scalar::secret_bytes(&self.secret)
    }

    fn context(&self, msg: &[u8]) -> [u8; 64] {
        *hash::hash(
            b"FROST-Decaf448/v1/context",
            &[&self.package, &self.id.to_le_bytes(), msg],
        )
    }

    /// Round one. Generate fresh one-time nonces for an approved message.
    /// The final signing subset is selected in round two.
    pub fn commit(&self, msg: &[u8], rng: &mut impl TryCryptoRng) -> Result<SecretNonce, Error> {
        self.commit_with_extra(msg, &[], rng)
    }

    /// Round one with caller-supplied auxiliary session data (such as an external
    /// monotonic counter or unique session identifier) mixed into nonce derivation.
    ///
    /// Mixing a distinct `extra` per attempt hedges against RNG repetition on
    /// retries of the same message and package; it protects against VM rollback
    /// only when `extra` comes from outside the rolled-back state. Still supply
    /// fresh independent randomness on every call.
    pub fn commit_with_extra(
        &self,
        msg: &[u8],
        extra: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<SecretNonce, Error> {
        SecretNonce::generate(
            b"FROST-Decaf448/v1/nonce",
            self.context(msg),
            &self.secret,
            extra,
            rng,
        )
    }
}

/// Split a key into n shares using a trusted dealer and a threshold in 2..=n.
/// The dealer knows the secret key. Keep it and the shares off the coordinator.
/// Fails on a zero coefficient or share. Nothing else tests the polynomial: an
/// `rng` whose output repeats or can be predicted lowers the real threshold.
pub fn deal(
    key: &SigningKey,
    threshold: u16,
    n: u16,
    rng: &mut impl TryCryptoRng,
) -> Result<(PublicKeyPackage, Vec<SecretShare>), Error> {
    if threshold < 2 || threshold > n {
        return Err(Error::InvalidCount);
    }
    // Coefficients and shares are computed in the storage that keeps them. Pushing a
    // finished value would move it through this frame.
    let mut coefficients = vec![Zeroizing::new(Scalar::ZERO); usize::from(threshold)];
    *coefficients[0] = *key.secret;
    for a in &mut coefficients[1..] {
        scalar::random(rng, a)?;
    }
    let commitments = coefficients
        .iter()
        .map(|a| VerifyingKey::new(&group::mul_base(a)))
        .collect::<Result<Vec<_>, _>>()?;
    let public = PublicKeyPackage::from_commitments(n, &commitments)?;
    let mut shares: Vec<_> = (1..=n)
        .map(|id| SecretShare {
            id,
            secret: Zeroizing::new(Scalar::ZERO),
            package: public.fingerprint,
        })
        .collect();
    for share in &mut shares {
        let x = from_id(share.id);
        for a in coefficients.iter().rev() {
            scalar::mul_assign(&mut share.secret, &x);
            scalar::add_assign(&mut share.secret, a);
        }
        SecretShare::check(&public, share.id, &share.secret)?;
    }
    Ok((public, shares))
}

fn id_bytes(id: u16) -> [u8; 56] {
    let mut out = [0; 56];
    out[..2].copy_from_slice(&id.to_le_bytes());
    out
}

// L_i(0) = product of x_j / (x_j - x_i) over other participants.
// The session has already validated the public identifiers.
#[inline(never)]
fn lagrange_weights(list: &[(u16, PublicNonce)]) -> Result<Vec<Scalar>, Error> {
    let ids: Vec<_> = list.iter().map(|&(id, _)| from_id(id)).collect();
    let mut weights = Vec::with_capacity(ids.len());
    let mut denominators = Vec::with_capacity(ids.len());
    let mut product = Scalar::ONE;
    for (i, &x) in ids.iter().enumerate() {
        let mut numerator = Scalar::ONE;
        let mut denominator = Scalar::ONE;
        for (j, &y) in ids.iter().enumerate() {
            if i != j {
                numerator *= y;
                denominator *= y - x;
            }
        }
        weights.push(numerator);
        denominators.push((denominator, product));
        product *= denominator;
    }

    // At each step inverse is the inverse of the product through this denominator.
    // Multiplying by the preceding prefix isolates the denominator's inverse.
    let mut inverse =
        Option::<Scalar>::from(product.invert_vartime()).ok_or(Error::InvalidParticipant)?;
    for (weight, (denominator, prefix)) in weights.iter_mut().zip(denominators).rev() {
        *weight *= inverse * prefix;
        inverse *= denominator;
    }
    Ok(weights)
}

/// A validated signing subset and message. Signers must construct this locally.
pub struct Session<'a> {
    public: &'a PublicKeyPackage,
    msg: &'a [u8],
    r: VerifyingKey,
    signers: Vec<(u16, Terms)>,
}

impl<'a> Session<'a> {
    /// Validate the complete, strictly increasing list of identifiers and nonces.
    pub fn new(
        public: &'a PublicKeyPackage,
        list: &[(u16, PublicNonce)],
        msg: &'a [u8],
    ) -> Result<Self, Error> {
        if list.len() < public.threshold() || list.len() > usize::from(public.n) {
            return Err(Error::InvalidCount);
        }
        let mut h = hash::tagged(b"FROST-Decaf448/v1/commitments");
        let mut previous = 0;
        for (id, nonce) in list {
            if *id <= previous || *id > public.n {
                return Err(Error::InvalidParticipant);
            }
            previous = *id;
            h.update(&id_bytes(*id));
            h.update(&nonce.to_bytes());
        }
        let commitments = hash::finish::<64>(h);
        let message = *hash::hash::<64>(b"FROST-Decaf448/v1/message", &[msg]);
        let pk = public.verifying_key();
        let mut signers = Vec::with_capacity(list.len());
        let mut nonce_terms = Vec::with_capacity(list.len());
        let mut sum = Point::IDENTITY;
        for (&(id, nonce), weight) in list.iter().zip(lagrange_weights(list)?) {
            let binding = *hash::scalar(
                b"FROST-Decaf448/v1/binding",
                &[&pk.bytes, &message, &commitments, &id_bytes(id)],
            );
            sum = sum.add(&nonce.first.point);
            let key = public.evaluate(id)?;
            if bool::from(key.is_identity()) {
                return Err(Error::InvalidPoint);
            }
            nonce_terms.push((binding, nonce.second.point));
            signers.push((
                id,
                Terms {
                    // A failed check names the signer. A list position could
                    // be mistaken for another signer's identifier.
                    signer: usize::from(id),
                    key,
                    key_bytes: None,
                    nonce,
                    binding,
                    weight,
                },
            ));
        }
        sum = sum.add(&group::sum_products_vartime(&nonce_terms));
        let r = VerifyingKey::new(&sum).map_err(|_| Error::InvalidNonce)?;
        let challenge = schnorr::challenge(&r.bytes, &pk, msg);
        for (_, terms) in &mut signers {
            terms.weight *= challenge;
        }
        Ok(Self {
            public,
            msg,
            r,
            signers,
        })
    }

    fn terms(&self, id: u16) -> Result<&Terms, Error> {
        let i = self
            .signers
            .binary_search_by_key(&id, |(id, _)| *id)
            .map_err(|_| Error::InvalidParticipant)?;
        Ok(&self.signers[i].1)
    }

    /// Consume both secret nonces and compute a response for this subset.
    ///
    /// Does not self-verify the partial response before returning it. Use
    /// [`Self::sign_checked`] to verify before release.
    pub fn sign(&self, share: &SecretShare, nonce: SecretNonce) -> Result<PartialSignature, Error> {
        self.sign_impl(share, nonce, false)
    }

    /// Consume both secret nonces and self-verify a response for this subset
    /// before returning it.
    pub fn sign_checked(
        &self,
        share: &SecretShare,
        nonce: SecretNonce,
    ) -> Result<PartialSignature, Error> {
        self.sign_impl(share, nonce, true)
    }

    fn sign_impl(
        &self,
        share: &SecretShare,
        nonce: SecretNonce,
        checked: bool,
    ) -> Result<PartialSignature, Error> {
        if share.package != self.public.fingerprint {
            return Err(Error::KeyMismatch);
        }
        let context = share.context(self.msg);
        let terms = self.terms(share.id)?;
        if checked {
            nonce.respond_checked(context, &share.secret, terms)
        } else {
            nonce.respond(context, &share.secret, terms)
        }
    }

    /// Check a response for the given participant identifier.
    pub fn verify_partial(&self, id: u16, partial: &PartialSignature) -> Result<(), Error> {
        self.terms(id)?.verify(partial)
    }

    /// Batch-check the responses and verify the final Schnorr signature. A failed
    /// response is reported with the first invalid participant's identifier
    /// in commitment-list order.
    pub fn aggregate(&self, partials: &[(u16, PartialSignature)]) -> Result<Signature, Error> {
        if partials.len() != self.signers.len() {
            return Err(Error::InvalidCount);
        }
        let mut s = Scalar::ZERO;
        let mut entries = Vec::with_capacity(partials.len());
        for ((expected, terms), (id, partial)) in self.signers.iter().zip(partials) {
            if id != expected {
                // Earlier invalid responses take precedence over a later wrong identifier.
                Terms::verify_batch(&entries)?;
                return Err(Error::InvalidParticipant);
            }
            entries.push((terms, partial));
            s += partial.0;
        }
        Terms::verify_batch(&entries)?;
        Signature::checked(&self.r, s, &self.public.verifying_key(), self.msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_bytes_match_canonical_scalars() {
        for id in [0, 1, 255, 256, u16::MAX] {
            assert_eq!(id_bytes(id), scalar::bytes(&from_id(id)));
        }
    }

    #[test]
    fn verifying_share_matches_power_sum() {
        let commitments: Vec<_> = (1..=10)
            .map(|k| VerifyingKey::new(&group::mul_base(&from_id(k))).unwrap())
            .collect();
        for t in 2..=10 {
            let public = PublicKeyPackage::from_commitments(u16::MAX, &commitments[..t]).unwrap();
            for id in [1, 2, 255, 256, 1024, 65534, u16::MAX] {
                let x = from_id(id);
                let mut power = Scalar::ONE;
                let mut expected = Point::IDENTITY;
                for c in &commitments[..t] {
                    expected = expected.add(&group::mul_secret(&power, &c.point));
                    power *= x;
                }
                assert_eq!(
                    public.verifying_share(id),
                    VerifyingKey::new(&expected),
                    "threshold {t}, identifier {id}"
                );
            }
        }
    }

    #[test]
    fn batch_lagrange_matches_individual_inversions() {
        let g = VerifyingKey::new(&group::generator()).unwrap();
        let nonce = PublicNonce {
            first: g,
            second: g,
        };
        let ids = [1, 2, 3, 5, 17, 127, 255, 256, 1024, u16::MAX];
        for k in [2, 3, 5, 10] {
            let mut list: Vec<_> = ids[..k - 1]
                .iter()
                .copied()
                .chain([u16::MAX])
                .map(|id| (id, nonce))
                .collect();
            let weights = lagrange_weights(&list).unwrap();
            assert_eq!(weights.len(), k);
            for (&(id, _), weight) in list.iter().zip(weights) {
                let x = from_id(id);
                let mut expected = Scalar::ONE;
                for &(other, _) in &list {
                    if other != id {
                        let y = from_id(other);
                        expected *= y * (y - x).invert().unwrap();
                    }
                }
                assert_eq!(weight, expected, "{k} participants, identifier {id}");
            }
            list[k - 1] = list[0];
            assert_eq!(lagrange_weights(&list), Err(Error::InvalidParticipant));
        }
    }
}
