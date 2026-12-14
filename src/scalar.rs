//! Scalars modulo the prime order in RFC 9496 section 5.
//!
//! A secret stays in `Zeroizing` storage, which wipes it where it is dropped. A move drops
//! nothing and leaves the bytes behind, so secrets are not moved. Helpers borrow a secret or
//! write into storage the caller owns, a function that returns one returns a copy of its own
//! storage, and what the bignum library returns by value is bound to a local and wiped there.
use crate::declassify::{Public, declassify};
use crate::{Error, hash};
use crypto_bigint::{CheckedSub, U448, const_monty_params, modular::ConstMontyForm};
use rand_core::TryCryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const_monty_params!(
    Order,
    U448,
    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3"
);
pub type Scalar = ConstMontyForm<Order, { U448::LIMBS }>;
pub(crate) type HalfScalar = [u8; 28];

// Montgomery ONE stores R = 2^448 mod l on both limb widths.
const _: () = assert!(matches!(
    Scalar::ONE.as_montgomery().cmp_vartime(&U448::from_be_hex(
        "000000000000000000000000000000000000000000000000000000020cd77058eec492d944a725bf7a4cf635c8e9c2ab721cf5b5529eec34"
    )),
    core::cmp::Ordering::Equal
));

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
        out.zeroize();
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

#[inline(never)]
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
    let mut seed = Zeroizing::new([0; 112]);
    rng.try_fill_bytes(&mut *seed)
        .map_err(|_| Error::Randomness)?;
    *out = *hash::scalar(b"Decaf448-Scalar/v1/random", &[&*seed]);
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

/// Given a nonzero public challenge, find r and a signed v such that v*e = r mod l.
fn half_gcd(e: &Scalar) -> (U448, U448, bool) {
    let (mut r0, mut r1) = (*Scalar::MODULUS.as_ref(), e.retrieve());
    let (mut t0, mut t1) = (U448::ZERO, U448::ONE);
    // r1 ≡ (-1)^negative * t1 * e mod l. The coefficient of r0 has the opposite sign.
    let mut negative = false;
    loop {
        let bits = r1.bit_width_vartime();
        if bits <= 223 {
            break;
        }
        // Long division by shifts and subtraction. Apply each quotient bit directly
        // to the coefficient. The invariant t1*r0 + t0*r1 = l bounds each sum by l.
        let mut shift = r0.bit_width_vartime() - bits;
        while shift > 0 {
            if let Some(rem) = r0.checked_sub(&r1.shl_vartime(shift)).into_option() {
                r0 = rem;
                t0 = t0.wrapping_add(&t1.shl_vartime(shift));
            }
            shift -= 1;
        }
        if r0 >= r1 {
            r0 = r0.wrapping_sub(&r1);
            t0 = t0.wrapping_add(&t1);
        }
        core::mem::swap(&mut r0, &mut r1);
        core::mem::swap(&mut t0, &mut t1);
        negative = !negative;
    }
    // The last r0 is at least 2^223, so t1 <= l/r0 < 2^223. The prime order
    // and nonzero e ensure that r1 is positive (the Euclidean algorithm reaches 1).
    (r1, t1, negative)
}

/// Split v*s mod l at bit 224 and return both halves followed by r, |v| and its sign.
#[inline(never)]
pub(crate) fn verification_scalars_vartime(
    s: &Scalar,
    e: &Scalar,
) -> (HalfScalar, HalfScalar, HalfScalar, HalfScalar, bool) {
    let (r, v, negative) = half_gcd(e);
    let product = Scalar::new(&v) * s;
    let encoding = bytes(&if negative { -product } else { product });
    (
        encoding[..28].try_into().unwrap(),
        encoding[28..].try_into().unwrap(),
        r.to_le_bytes()[..28].try_into().unwrap(),
        v.to_le_bytes()[..28].try_into().unwrap(),
        negative,
    )
}

#[cfg(feature = "frost")]
pub fn from_id(id: u16) -> Scalar {
    Scalar::new(&U448::from_u16(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash;

    #[test]
    fn half_gcd_bounds_congruence_and_response_split() {
        let one = Scalar::ONE;
        let threshold = Scalar::new(&U448::ONE.shl_vartime(223));
        let midpoint = Scalar::new(&Scalar::MODULUS.as_ref().shr_vartime(1));
        let edges = [
            one,
            one + one,
            Scalar::new(&U448::from_u8(3)),
            threshold - one,
            threshold,
            threshold + one,
            -one,
            -one - one,
            midpoint,
        ];
        let random =
            (0..1024u32).map(|i| *hash::scalar(b"half-GCD challenge", &[&i.to_le_bytes()]));
        let radix = Scalar::new(&U448::ONE.shl_vartime(224));
        for (i, e) in edges.into_iter().chain(random).enumerate() {
            let (r, v, negative) = half_gcd(&e);
            assert!((1..=223).contains(&r.bit_width_vartime()), "r at {i}");
            assert!((1..=223).contains(&v.bit_width_vartime()), "v at {i}");
            let v_scalar = Scalar::new(&v);
            let signed_v = if negative { -v_scalar } else { v_scalar };
            assert_eq!(signed_v * e, Scalar::new(&r), "congruence at {i}");

            let random_s = *hash::scalar(b"half-GCD response", &[&(i as u32).to_le_bytes()]);
            for s in [Scalar::ZERO, one, -one, random_s] {
                let (s0, s1, r_bytes, v_bytes, neg) = verification_scalars_vartime(&s, &e);
                let load_half = |b: &HalfScalar| {
                    let mut wide = [0; 56];
                    wide[..28].copy_from_slice(b);
                    U448::from_le_slice(&wide)
                };
                assert_eq!(load_half(&r_bytes), r);
                assert_eq!(load_half(&v_bytes), v);
                assert_eq!(neg, negative);
                assert!(s1[27] < 64);
                let low = Scalar::new(&load_half(&s0));
                let high = Scalar::new(&load_half(&s1));
                assert_eq!(low + radix * high, signed_v * s, "split at {i}");
            }
        }
    }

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

    #[test]
    fn random_conditions_raw_rng_bytes_through_shake256() {
        struct Constant(u8);
        impl rand_core::TryRng for Constant {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                unreachable!()
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                unreachable!()
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                dst.fill(self.0);
                Ok(())
            }
        }
        impl TryCryptoRng for Constant {}

        // Even an all-zero raw draw yields a nonzero conditioned scalar.
        let mut out = Scalar::ZERO;
        random(&mut Constant(0), &mut out).unwrap();
        assert_eq!(
            out,
            *hash::scalar(b"Decaf448-Scalar/v1/random", &[&[0; 112]])
        );
    }

    #[test]
    fn parse_zeroizes_out_on_noncanonical_input() {
        let mut out = Scalar::ONE;
        let noncanonical = [0xff; 56];
        assert_eq!(parse(&noncanonical, &mut out), Err(Error::InvalidScalar));
        assert_eq!(out, Scalar::ZERO);
    }
}
