use crate::declassify::{Public, declassify};
use crate::{
    Error, group, hash,
    point::Point,
    scalar::{self, Scalar},
};
use core::fmt;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A nonzero scalar and its cached public key.
///
/// Dropping the key wipes the scalar it holds. A move wipes nothing: it copies the key and
/// can leave the scalar in the place it came from, such as the `Result` a constructor returns.
pub struct SigningKey {
    pub(crate) secret: Zeroizing<Scalar>,
    public: VerifyingKey,
}

impl ZeroizeOnDrop for SigningKey {}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

impl SigningKey {
    /// Generate a signing key with a caller-provided cryptographic RNG.
    pub fn generate(rng: &mut impl TryCryptoRng) -> Result<Self, Error> {
        let mut secret = Zeroizing::new(Scalar::ZERO);
        scalar::random(rng, &mut secret)?;
        Self::new(&secret)
    }

    /// Parse exactly 56 little-endian bytes in the range 1..l.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        let mut secret = Zeroizing::new(Scalar::ZERO);
        scalar::parse(input, &mut secret)?;
        Self::new(&secret)
    }

    // The key gets a copy. The caller's storage wipes itself.
    fn new(secret: &Scalar) -> Result<Self, Error> {
        scalar::nonzero(secret)?;
        let public = VerifyingKey::new(&group::mul_base(secret))?;
        Ok(Self {
            secret: Zeroizing::new(*secret),
            public,
        })
    }

    /// Export the secret scalar. Protect any copies made by the caller.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 56]> {
        scalar::secret_bytes(&self.secret)
    }

    /// Return the corresponding public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.public
    }

    /// Add a canonical little-endian tweak, rejecting a zero result.
    pub fn add_tweak(&self, tweak: &[u8]) -> Result<Self, Error> {
        let mut secret = Zeroizing::new(Scalar::ZERO);
        scalar::parse(tweak, &mut secret)?;
        scalar::add_assign(&mut secret, &self.secret);
        Self::new(&secret)
    }

    /// Multiply by a nonzero canonical little-endian tweak.
    pub fn mul_tweak(&self, tweak: &[u8]) -> Result<Self, Error> {
        let mut secret = Zeroizing::new(Scalar::ZERO);
        scalar::parse(tweak, &mut secret)?;
        scalar::mul_assign(&mut secret, &self.secret);
        Self::new(&secret)
    }

    /// Derive the negated signing key.
    #[must_use]
    pub fn negate(&self) -> Self {
        let mut secret = Zeroizing::new(*self.secret);
        scalar::negate(&mut secret);
        Self {
            secret: secret.clone(),
            public: self.public.negate(),
        }
    }

    /// Decaf448 key agreement with a dedicated key. Authenticate the peer separately.
    ///
    /// Returns 64 bytes of tagged SHAKE256 over the encoded shared point and
    /// both public keys in lexical order. This construction is specific to this
    /// crate. Use protocol-specific key separation before traffic encryption.
    pub fn ecdh(&self, peer: &VerifyingKey) -> Result<Zeroizing<[u8; 64]>, Error> {
        let shared = group::mul_secret(&self.secret, &peer.point);
        let mut identity = bool::from(shared.is_identity());
        declassify(Public::SharedPointIsIdentity, &mut identity);
        if identity {
            return Err(Error::InvalidPoint);
        }
        let mut encoded = shared.encode();
        let mut keys = [self.public.bytes, peer.bytes];
        keys.sort_unstable();
        let output = hash::hash(b"ECDH-Decaf448/v1", &[&encoded, &keys[0], &keys[1]]);
        encoded.zeroize();
        Ok(output.clone())
    }
}

/// A validated, non-identity Decaf448 public key.
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    pub(crate) point: Point,
    pub(crate) bytes: [u8; 56],
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for VerifyingKey {}
impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey").field(&self.bytes).finish()
    }
}

impl VerifyingKey {
    pub(crate) fn new(point: &Point) -> Result<Self, Error> {
        // Never retain projective coordinates from a secret multiplication
        // in a freely copyable public key or nonce. Check the encoding too.
        let public = {
            let mut encoded = point.encode();
            declassify(Public::PointEncoding, &mut encoded);
            Self::from_bytes(&encoded)?
        };
        let mut same = bool::from(point.ct_eq(&public.point));
        declassify(Public::PointRoundTrip, &mut same);
        if !same {
            return Err(Error::InvalidPoint);
        }
        Ok(public)
    }

    /// Parse a canonical RFC 9496 encoding and reject the identity.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        let bytes = input.try_into().map_err(|_| Error::InvalidPoint)?;
        let point = Point::decode(&bytes).ok_or(Error::InvalidPoint)?;
        if bool::from(point.is_identity()) {
            return Err(Error::InvalidPoint);
        }
        Ok(Self { point, bytes })
    }

    /// Return the canonical 56-byte encoding.
    pub fn to_bytes(self) -> [u8; 56] {
        self.bytes
    }

    /// Return P + tweak * G. Reject a noncanonical tweak or identity result.
    pub fn add_tweak(&self, tweak: &[u8]) -> Result<Self, Error> {
        let mut k = Zeroizing::new(Scalar::ZERO);
        scalar::parse(tweak, &mut k)?;
        self.add_tweak_scalar(&k)
    }

    pub(crate) fn add_tweak_scalar(&self, k: &Scalar) -> Result<Self, Error> {
        let mut sum = self.point.add(&group::mul_base(k));
        let public = Self::new(&sum);
        sum.zeroize();
        public
    }

    /// Return tweak * P. Reject a noncanonical or zero tweak.
    pub fn mul_tweak(&self, tweak: &[u8]) -> Result<Self, Error> {
        let mut k = Zeroizing::new(Scalar::ZERO);
        scalar::parse(tweak, &mut k)?;
        scalar::nonzero(&k)?;
        Self::new(&group::mul_secret(&k, &self.point))
    }

    /// Return the inverse group element.
    #[must_use]
    pub fn negate(&self) -> Self {
        let point = self.point.neg();
        Self {
            point,
            bytes: point.encode(),
        }
    }

    /// Unweighted group sum. Unsafe for untrusted multisignature key lists
    /// because of rogue keys. Use MuSig2 key aggregation for that purpose.
    pub fn combine(keys: &[Self]) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(Error::InvalidCount);
        }
        Self::new(&keys.iter().fold(Point::IDENTITY, |p, k| p.add(&k.point)))
    }
}
