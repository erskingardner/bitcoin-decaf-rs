//! Fixed-schedule multiplication for secrets, width-5 Strauss for public inputs.
use crate::{
    point::{Affine, Cached, Point},
    scalar::{Scalar, bytes},
    table::COMB,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

pub fn generator() -> Point {
    COMB[0][0].as_point()
}

/// Signed radix 16. The top nibble is at most 3 before carry since k < 2^446.
fn radix16(k: &Scalar) -> Zeroizing<[i8; 112]> {
    let encoding = Zeroizing::new(bytes(k));
    let mut d = Zeroizing::new([0i8; 112]);
    crate::recoding::radix16(&encoding, &mut d);
    d
}

fn select(row: &[Affine; 8], digit: i8) -> Affine {
    let neg = Choice::from((digit as u8) >> 7);
    // Not `unsigned_abs`: it is an `if` on the sign, which only the optimizer removes.
    let mask = (digit >> 7) as u8;
    let abs = ((digit as u8) ^ mask).wrapping_sub(mask);
    let mut out = Affine::IDENTITY;
    for (j, entry) in row.iter().enumerate() {
        out.conditional_assign(entry, abs.ct_eq(&((j + 1) as u8)));
    }
    Affine::conditional_select(&out, &out.neg(), neg)
}

/// Digit 8w+r contributes to accumulator r. Combine by Horner's rule.
#[inline(never)]
pub fn mul_base(k: &Scalar) -> Point {
    let digits = radix16(k);
    let mut acc = Zeroizing::new([Point::IDENTITY; 8]);
    for (i, &d) in digits.iter().enumerate() {
        acc[i % 8] = acc[i % 8].add_affine(&select(&COMB[i / 8], d));
    }
    let mut sum = acc[7];
    for r in (0..7).rev() {
        sum = sum.double_n(4).add(&acc[r]);
    }
    sum
}

/// Fixed schedule even when the scalar is zero. Used for key agreement.
#[inline(never)]
pub fn mul_secret(k: &Scalar, p: &Point) -> Point {
    let encoding = Zeroizing::new(bytes(k));
    let mut sum = Point::IDENTITY;
    let q = p.cached();
    for b in encoding.iter().rev() {
        for bit in (0..8).rev() {
            let doubled = sum.double();
            sum = Point::conditional_select(
                &doubled,
                &doubled.add_cached(&q),
                Choice::from((b >> bit) & 1),
            );
        }
    }
    sum
}

// All routines below are variable time. They may only see public values.
const NAF_LEN: usize = 448;

/// Read five bits at a time, carrying one bit between windows.
fn wnaf(k: &Scalar) -> [i8; NAF_LEN] {
    let mut extended = [0u8; 57];
    extended[..56].copy_from_slice(&bytes(k));
    let mut out = [0; NAF_LEN];
    let mut i = 0;
    let mut carry = 0;
    while i < NAF_LEN {
        let j = i / 8;
        let window = u16::from_le_bytes([extended[j], extended[j + 1]]) >> (i % 8);
        let (digit, next, bits) = crate::recoding::wnaf_step(window, carry);
        out[i] = digit;
        carry = next;
        i += bits;
    }
    out
}

fn odd_multiples(p: &Point) -> [Cached; 8] {
    let p2 = p.double().cached();
    let mut m = *p;
    let mut out = [p.cached(); 8];
    for entry in out.iter_mut().skip(1) {
        m = m.add_cached(&p2);
        *entry = m.cached();
    }
    out
}

/// Strauss pass with bounded scratch space, independent of the batch size.
#[inline(never)]
pub fn multiscalar_vartime<const N: usize>(terms: &[(Scalar, Point); N]) -> Point {
    let digits: [_; N] = core::array::from_fn(|i| wnaf(&terms[i].0));
    let tables: [_; N] = core::array::from_fn(|i| odd_multiples(&terms[i].1));
    let mut sum = Point::IDENTITY;
    let mut owed = 0;
    for i in (0..NAF_LEN).rev() {
        owed += 1;
        for (d, table) in digits.iter().zip(&tables) {
            let digit = d[i];
            if digit != 0 {
                sum = sum.double_n(owed);
                owed = 0;
                let entry = &table[usize::from(digit.unsigned_abs() / 2)];
                sum = if digit > 0 {
                    sum.add_cached(entry)
                } else {
                    sum.sub_cached(entry)
                };
            }
        }
    }
    sum.double_n(owed)
}

#[cfg(any(feature = "frost", feature = "musig2"))]
pub fn mul_vartime(k: Scalar, p: Point) -> Point {
    multiscalar_vartime(&[(k, p)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash, point::GENERATOR_BYTES};

    #[test]
    fn generator_table_matches_repeated_addition() {
        let mut base = Point::decode(&GENERATOR_BYTES).unwrap();
        for row in &COMB {
            let mut p = base;
            for entry in row {
                assert_eq!(entry.as_point().encode(), p.encode());
                assert_eq!(Point::IDENTITY.add_affine(entry).encode(), p.encode());
                assert_eq!(p.normalized().as_point().encode(), p.encode());
                p = p.add(&base);
            }
            base = base.double_n(32);
        }
    }

    #[test]
    fn three_multiplication_paths_agree() {
        let edge = [
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            -Scalar::ONE - Scalar::ONE,
        ];
        let random = (0..64).map(|i| hash::scalar(b"test", &[&[i]]));
        for k in edge.into_iter().chain(random) {
            let expected = mul_secret(&k, &generator()).encode();
            assert_eq!(mul_base(&k).encode(), expected);
            assert_eq!(multiscalar_vartime(&[(k, generator())]).encode(), expected);
        }
    }
}
