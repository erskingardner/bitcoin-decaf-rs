//! Two-round threshold Schnorr signing following the structure of RFC 9591.
//!
//! This is a custom Decaf448 suite. Participant identifiers are integers 1..=n.
//! A trusted dealer sees the full key. Distribute shares confidentially,
//! authenticate the same public package to everyone, then erase dealer secrets.
//! Applications can instead import verifiable shares from external provisioning.

use crate::{
    Error, PartialSignature, PublicNonce, SecretNonce, Signature, SigningKey, VerifyingKey, group,
    hash,
    multiparty::Terms,
    point::Point,
    scalar::{self, Scalar, from_id},
    schnorr,
};
use alloc::{collections::BTreeSet, vec::Vec};
use rand_core::TryCryptoRng;
use shake::Update;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Public coefficient commitments, in ascending degree order, for a group of n signers.
#[derive(Clone, Debug)]
pub struct PublicKeyPackage {
    n: u16,
    coefficients: Vec<VerifyingKey>,
    fingerprint: [u8; 64],
}

impl PublicKeyPackage {
    /// Import authenticated commitments. Their count sets the threshold.
    /// This suite requires every coefficient commitment to be non-identity.
    /// Checks every registered share for identity. Rejects shares equal up to
    /// sign to another share or the group key, including for non-signers.
    /// Bound both sizes before import. This costs O(n × threshold) group operations.
    /// The caller must establish the dealer or external setup's trustworthiness.
    pub fn from_commitments(n: u16, commitments: &[VerifyingKey]) -> Result<Self, Error> {
        if !(2..=usize::from(n)).contains(&commitments.len()) {
            return Err(Error::InvalidCount);
        }
        let mut h = hash::tagged(b"FROST-Decaf448/v1/package");
        h.update(&n.to_le_bytes());
        for c in commitments {
            h.update(&c.bytes);
        }
        let package = Self {
            n,
            coefficients: commitments.to_vec(),
            fingerprint: hash::finish(h),
        };
        // A public zero is a known interpolation point for every signing
        // subset. Checking just the signers would miss a reduced threshold.
        // A holder of x also knows -x. Treat the group key as slot zero
        // and compare canonical encodings modulo this sign ambiguity.
        let mut seen = BTreeSet::new();
        for id in 0..=n {
            let point = if id == 0 {
                package.verifying_key().point
            } else {
                package.evaluate(id)
            };
            if bool::from(point.is_identity())
                || !seen.insert(point.encode().min(point.neg().encode()))
            {
                return Err(Error::InvalidPoint);
            }
        }
        Ok(package)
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
    pub fn verifying_share(&self, id: u16) -> Result<VerifyingKey, Error> {
        if id == 0 || id > self.n {
            return Err(Error::InvalidParticipant);
        }
        VerifyingKey::new(self.evaluate(id))
    }

    fn evaluate(&self, id: u16) -> Point {
        let x = from_id(id);
        let mut power = Scalar::ONE;
        let mut sum = self.coefficients[0].point;
        for c in &self.coefficients[1..] {
            power *= x;
            sum = sum.add(&group::mul_vartime(power, c.point));
        }
        sum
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
        Self::checked(public, id, scalar::nonzero(scalar::parse(input)?)?)
    }

    fn checked(
        public: &PublicKeyPackage,
        id: u16,
        secret: Zeroizing<Scalar>,
    ) -> Result<Self, Error> {
        let expected = public.verifying_share(id)?;
        if !bool::from(group::mul_base(&secret).ct_eq(&expected.point)) {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            id,
            secret,
            package: public.fingerprint,
        })
    }

    /// The participant identifier, starting at one.
    pub fn identifier(&self) -> u16 {
        self.id
    }

    /// Export the secret scalar. Send the identifier separately and protect both in transit.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 56]> {
        Zeroizing::new(scalar::bytes(&self.secret))
    }

    fn context(&self, msg: &[u8]) -> [u8; 64] {
        hash::hash(
            b"FROST-Decaf448/v1/context",
            &[&self.package, &self.id.to_le_bytes(), msg],
        )
    }

    /// Round one. Generate fresh one-time nonces for an approved message.
    /// The final signing subset is selected in round two.
    pub fn commit(&self, msg: &[u8], rng: &mut impl TryCryptoRng) -> Result<SecretNonce, Error> {
        SecretNonce::generate(
            b"FROST-Decaf448/v1/nonce",
            self.context(msg),
            &self.secret,
            rng,
        )
    }
}

/// Split a key into n shares using a trusted dealer and a threshold in 2..=n.
/// The dealer knows the secret key. Keep it and the shares off the coordinator.
pub fn deal(
    key: &SigningKey,
    threshold: u16,
    n: u16,
    rng: &mut impl TryCryptoRng,
) -> Result<(PublicKeyPackage, Vec<SecretShare>), Error> {
    if threshold < 2 || threshold > n {
        return Err(Error::InvalidCount);
    }
    let mut coefficients = Vec::with_capacity(usize::from(threshold));
    coefficients.push(Zeroizing::new(*key.secret));
    for _ in 1..threshold {
        coefficients.push(scalar::random(rng)?);
    }
    let commitments = coefficients
        .iter()
        .map(|a| VerifyingKey::new(group::mul_base(a)))
        .collect::<Result<Vec<_>, _>>()?;
    let public = PublicKeyPackage::from_commitments(n, &commitments)?;
    let mut shares = Vec::with_capacity(usize::from(n));
    for id in 1..=n {
        let x = from_id(id);
        let mut y = Zeroizing::new(Scalar::ZERO);
        for a in coefficients.iter().rev() {
            *y = *y * x + **a;
        }
        if *y == Scalar::ZERO {
            return Err(Error::ZeroScalar);
        }
        shares.push(SecretShare::checked(&public, id, y)?);
    }
    Ok((public, shares))
}

// L_i(0) = product of x_j / (x_j - x_i) over other participants.
// Only validated, distinct, nonzero public identifiers reach this routine.
fn lagrange(id: u16, list: &[(u16, PublicNonce)]) -> Result<Scalar, Error> {
    let x = from_id(id);
    let mut numerator = Scalar::ONE;
    let mut denominator = Scalar::ONE;
    for &(other, _) in list {
        if other != id {
            let y = from_id(other);
            numerator *= y;
            denominator *= y - x;
        }
    }
    let inverse = Option::<Scalar>::from(denominator.invert()).ok_or(Error::InvalidParticipant)?;
    Ok(numerator * inverse)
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
            h.update(&scalar::bytes(&from_id(*id)));
            h.update(&nonce.to_bytes());
        }
        let commitments = hash::finish::<64>(h);
        let message = hash::hash::<64>(b"FROST-Decaf448/v1/message", &[msg]);
        let pk = public.verifying_key();
        let mut signers = Vec::with_capacity(list.len());
        let mut sum = Point::IDENTITY;
        for &(id, nonce) in list {
            let binding = hash::scalar(
                b"FROST-Decaf448/v1/binding",
                &[
                    &pk.bytes,
                    &message,
                    &commitments,
                    &scalar::bytes(&from_id(id)),
                ],
            );
            sum = sum
                .add(&nonce.first.point)
                .add(&group::mul_vartime(binding, nonce.second.point));
            let key = public.verifying_share(id)?;
            signers.push((
                id,
                Terms {
                    // A failed check names the signer. A list position could
                    // be mistaken for another signer's identifier.
                    index: usize::from(id),
                    key,
                    nonce,
                    binding,
                    weight: lagrange(id, list)?,
                },
            ));
        }
        let r = VerifyingKey::new(sum).map_err(|_| Error::InvalidNonce)?;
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

    /// Consume both secret nonces and self-verify a response for this subset.
    pub fn sign(&self, share: &SecretShare, nonce: SecretNonce) -> Result<PartialSignature, Error> {
        if share.package != self.public.fingerprint {
            return Err(Error::KeyMismatch);
        }
        nonce.respond(
            share.context(self.msg),
            &share.secret,
            self.terms(share.id)?,
        )
    }

    /// Check a response for the given participant identifier.
    pub fn verify_partial(&self, id: u16, partial: &PartialSignature) -> Result<(), Error> {
        self.terms(id)?.verify(partial)
    }

    /// Verify each response in commitment-list order and check the final Schnorr signature.
    /// A failed response is reported with its participant identifier.
    pub fn aggregate(&self, partials: &[(u16, PartialSignature)]) -> Result<Signature, Error> {
        if partials.len() != self.signers.len() {
            return Err(Error::InvalidCount);
        }
        let mut s = Scalar::ZERO;
        for ((expected, terms), (id, partial)) in self.signers.iter().zip(partials) {
            if id != expected {
                return Err(Error::InvalidParticipant);
            }
            terms.verify(partial)?;
            s += partial.0;
        }
        Signature::checked(self.r, s, &self.public.verifying_key(), self.msg)
    }
}
