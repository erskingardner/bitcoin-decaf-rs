//! Scalars modulo the prime order in RFC 9496 section 5.
use crate::Error;
use crypto_bigint::{U448, const_monty_params, modular::ConstMontyForm};
use rand_core::TryCryptoRng;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const_monty_params!(
    Order,
    U448,
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3"
);
pub type Scalar = ConstMontyForm<Order, { U448::LIMBS }>;

pub fn bytes(k: &Scalar) -> [u8; 56] {
    let mut out = [0; 56];
    out.copy_from_slice(Zeroizing::new(k.retrieve()).to_le_bytes().as_slice());
    out
}

/// Only hashes and fresh random material are reduced. Wire inputs must round trip.
pub fn parse(input: &[u8]) -> Result<Scalar, Error> {
    let input: &[u8; 56] = input.try_into().map_err(|_| Error::InvalidScalar)?;
    let k = Zeroizing::new(Scalar::new(&Zeroizing::new(U448::from_le_slice(input))));
    let canonical = Zeroizing::new(bytes(&k));
    if bool::from(canonical.ct_eq(input)) {
        Ok(*k)
    } else {
        Err(Error::InvalidScalar)
    }
}

pub fn nonzero(k: Scalar) -> Result<Zeroizing<Scalar>, Error> {
    let k = Zeroizing::new(k);
    if *k == Scalar::ZERO {
        Err(Error::ZeroScalar)
    } else {
        Ok(k)
    }
}

pub fn reduce(wide: &[u8; 112]) -> Scalar {
    // Radix = 2^448 mod l. Montgomery ONE stores that integer on both word sizes.
    const RADIX: Scalar = Scalar::new(Scalar::ONE.as_montgomery());
    let lo = Zeroizing::new(U448::from_le_slice(&wide[..56]));
    let hi = Zeroizing::new(U448::from_le_slice(&wide[56..]));
    Scalar::new(&lo) + Scalar::new(&hi) * RADIX
}

pub fn random(rng: &mut impl TryCryptoRng) -> Result<Zeroizing<Scalar>, Error> {
    let mut wide = Zeroizing::new([0; 112]);
    rng.try_fill_bytes(&mut *wide)
        .map_err(|_| Error::Randomness)?;
    nonzero(reduce(&wide))
}

#[cfg(feature = "frost")]
pub fn from_id(id: u16) -> Scalar {
    Scalar::new(&U448::from_u16(id))
}
