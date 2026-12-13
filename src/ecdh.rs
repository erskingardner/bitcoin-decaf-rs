//! Dedicated Decaf448 key agreement types.
//!
//! Keep key-agreement secrets separate from Schnorr, MuSig2 and FROST signing
//! keys. Authenticate peers and apply a protocol-specific KDF to bind roles,
//! transcript and purpose before using the output for traffic encryption.

use crate::declassify::{Public, declassify};
use crate::{
    Error, VerifyingKey, group, hash,
    point::Point,
    scalar::{self, Scalar},
};
use core::fmt;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A nonzero Decaf448 key-agreement secret and its cached public key.
///
/// Separate from [`crate::SigningKey`] so signing and key-agreement secrets are
/// not reused across protocols. Dropping the key wipes the scalar it holds. A
/// move wipes nothing: it copies the key and can leave the scalar in the place
/// it came from, such as the `Result` a constructor returns.
pub struct SecretKey {
    secret: Zeroizing<Scalar>,
    public: PublicKey,
}

impl ZeroizeOnDrop for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ecdh::SecretKey([REDACTED])")
    }
}

impl SecretKey {
    /// Generate a key-agreement secret with a caller-provided cryptographic RNG.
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

    fn new(secret: &Scalar) -> Result<Self, Error> {
        scalar::nonzero(secret)?;
        let public = PublicKey::new(&group::mul_base(secret))?;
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
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Decaf448 key agreement with an authenticated peer public key.
    ///
    /// Returns 64 bytes of tagged SHAKE256 over the encoded shared point and
    /// both public keys in lexical order. This construction is specific to this
    /// crate. Use protocol-specific key separation before traffic encryption.
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<Zeroizing<[u8; 64]>, Error> {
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

/// A validated, non-identity Decaf448 public key for key agreement.
#[derive(Clone, Copy)]
pub struct PublicKey {
    point: Point,
    bytes: [u8; 56],
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ecdh::PublicKey").field(&self.bytes).finish()
    }
}

impl PublicKey {
    fn new(point: &Point) -> Result<Self, Error> {
        let public = VerifyingKey::new(point)?;
        Ok(Self {
            point: public.point,
            bytes: public.bytes,
        })
    }

    /// Parse a canonical RFC 9496 encoding and reject the identity.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        let public = VerifyingKey::from_bytes(input)?;
        Ok(Self {
            point: public.point,
            bytes: public.bytes,
        })
    }

    /// Return the canonical 56-byte encoding.
    pub fn to_bytes(self) -> [u8; 56] {
        self.bytes
    }
}
