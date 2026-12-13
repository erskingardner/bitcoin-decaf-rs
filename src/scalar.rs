//! Scalars modulo the prime order in RFC 9496 section 5.
//!
//! A secret stays in `Zeroizing` storage, which wipes it where it is dropped. A move drops
//! nothing and leaves the bytes behind, so secrets are not moved. Helpers borrow a secret or
//! write into storage the caller owns, a function that returns one returns a copy of its own
//! storage, and what the bignum library returns by value is bound to a local and wiped there.
use crate::Error;
use crate::declassify::{Public, declassify};
use crypto_bigint::{U448, const_monty_params, modular::ConstMontyForm};
use rand_core::TryCryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const_monty_params!(
    Order,
    U448,
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3"
);
pub type Scalar = ConstMontyForm<Order, { U448::LIMBS }>;

/// The encoding of a public scalar.
pub fn bytes(k: &Scalar) -> [u8; 56] {
    *secret_bytes(k)
}

pub fn secret_bytes(k: &Scalar) -> Zeroizing<[u8; 56]> {
    let mut canonical = k.retrieve();
    let mut encoded = canonical.to_le_bytes();
    let mut out = Zeroizing::new([0; 56]);
    out.copy_from_slice(&encoded);
    canonical.zeroize();
    encoded.zeroize();
    out.clone()
}

/// The integer in `bytes`, reduced.
fn load(bytes: &[u8], out: &mut Scalar) {
    let mut integer = U448::from_le_slice(bytes);
    let mut k = Scalar::new(&integer);
    *out = k;
    integer.zeroize();
    k.zeroize();
}

/// Only hashes and fresh random material are reduced. Wire inputs must round trip.
pub fn parse(input: &[u8], out: &mut Scalar) -> Result<(), Error> {
    let input: &[u8; 56] = input.try_into().map_err(|_| Error::InvalidScalar)?;
    load(input, out);
    let mut canonical = bool::from(secret_bytes(out).ct_eq(input));
    declassify(Public::ScalarIsCanonical, &mut canonical);
    if canonical {
        Ok(())
    } else {
        Err(Error::InvalidScalar)
    }
}

pub fn nonzero(k: &Scalar) -> Result<(), Error> {
    // Compare the integers. `==` on the scalar type is derived, and without the optimizer
    // it branches on this bit before the bit is marked.
    let mut zero = bool::from(crypto_bigint::CtEq::ct_eq(
        k.as_montgomery(),
        Scalar::ZERO.as_montgomery(),
    ));
    declassify(Public::ScalarIsZero, &mut zero);
    if zero { Err(Error::ZeroScalar) } else { Ok(()) }
}

pub fn reduce(wide: &[u8; 112]) -> Zeroizing<Scalar> {
    // Radix = 2^448 mod l. Montgomery ONE stores that integer on both word sizes.
    const RADIX: Scalar = Scalar::new(Scalar::ONE.as_montgomery());
    let mut lo = Zeroizing::new(Scalar::ZERO);
    let mut hi = Zeroizing::new(Scalar::ZERO);
    load(&wide[..56], &mut lo);
    load(&wide[56..], &mut hi);
    mul_assign(&mut hi, &RADIX);
    add_assign(&mut hi, &lo);
    hi.clone()
}

pub fn random(rng: &mut impl TryCryptoRng, out: &mut Scalar) -> Result<(), Error> {
    let mut wide = Zeroizing::new([0; 112]);
    rng.try_fill_bytes(&mut *wide)
        .map_err(|_| Error::Randomness)?;
    *out = *reduce(&wide);
    nonzero(out)
}

pub fn add_assign(acc: &mut Scalar, b: &Scalar) {
    let mut sum = Scalar::add(acc, b);
    *acc = sum;
    sum.zeroize();
}

pub fn mul_assign(acc: &mut Scalar, b: &Scalar) {
    let mut product = Scalar::mul(acc, b);
    *acc = product;
    product.zeroize();
}

pub fn negate(k: &mut Scalar) {
    let mut negated = Scalar::neg(k);
    *k = negated;
    negated.zeroize();
}

#[cfg(feature = "frost")]
pub fn from_id(id: u16) -> Scalar {
    Scalar::new(&U448::from_u16(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduce_uses_two_to_the_448_as_radix() {
        let mut power = Scalar::ONE;
        for _ in 0..448 {
            power = Scalar::add(&power, &power);
        }
        assert_eq!(Scalar::new(Scalar::ONE.as_montgomery()), power);

        let mut wide = [0; 112];
        wide[56] = 1;
        assert_eq!(*reduce(&wide), power);
    }
}
