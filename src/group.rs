//! Fixed-schedule multiplication for secrets. Width-5 Strauss for public inputs and for the
//! release check of a response.
use crate::{
    point::{Affine, Cached, Point},
    scalar::{Scalar, bytes, secret_bytes},
    table::COMB,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

pub fn generator() -> Point {
    COMB[0][0].as_point()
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
    let mut negated = out.neg();
    let selected = Affine::conditional_select(&out, &negated, neg);
    out.zeroize();
    negated.zeroize();
    selected
}

/// Digit 8w+r contributes to accumulator r. Combine by Horner's rule.
///
/// Each point an operation returns is bound to a local and wiped there once it is stored,
/// and the caller gets a copy of the sum. See the note on secrets in `scalar`.
#[inline(never)]
pub fn mul_base(k: &Scalar) -> Zeroizing<Point> {
    // Signed radix 16. The top nibble is at most 3 before carry since k < 2^446.
    let mut digits = Zeroizing::new([0i8; 112]);
    crate::recoding::radix16(&secret_bytes(k), &mut digits);
    let mut acc = Zeroizing::new([Point::IDENTITY; 8]);
    for (i, &d) in digits.iter().enumerate() {
        let mut selected = select(&COMB[i / 8], d);
        let mut next = acc[i % 8].add_affine(&selected);
        selected.zeroize();
        acc[i % 8] = next;
        next.zeroize();
    }
    let mut sum = Zeroizing::new(acc[7]);
    for r in (0..7).rev() {
        let mut shifted = sum.double_n(4);
        let mut next = shifted.add(&acc[r]);
        *sum = next;
        shifted.zeroize();
        next.zeroize();
    }
    sum.clone()
}

/// Fixed schedule even when the scalar is zero. Used for key agreement and for the
/// multiplicative tweak of a public key.
#[inline(never)]
pub fn mul_secret(k: &Scalar, p: &Point) -> Zeroizing<Point> {
    let encoding = secret_bytes(k);
    let mut sum = Zeroizing::new(Point::IDENTITY);
    let q = p.cached();
    for b in encoding.iter().rev() {
        for bit in (0..8).rev() {
            let mut doubled = sum.double();
            let mut added = doubled.add_cached(&q);
            let mut next =
                Point::conditional_select(&doubled, &added, Choice::from((b >> bit) & 1));
            *sum = next;
            doubled.zeroize();
            added.zeroize();
            next.zeroize();
        }
    }
    sum.clone()
}

// All routines below are variable time. Their inputs are public, with two qualifications.
// A batch coefficient comes from the verifier's own random seed, which protects no secret.
// The release check runs them on a signature's response or a partial response before it is
// released. A response that fails the check is withheld, so it was recoded here without
// becoming public. `declassify::Public` lists both kinds of response.
const NAF_LEN: usize = 448;

/// Read five bits at a time, carrying one bit between windows.
fn wnaf(k: &Scalar) -> [i8; NAF_LEN] {
    let encoding = bytes(k);
    let mut out = [0; NAF_LEN];
    let mut i = 0;
    let mut carry = 0;
    while i < NAF_LEN {
        let (digit, next, bits) = crate::recoding::wnaf_step(&encoding, i, carry);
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
        let random = (0..64).map(|i| *hash::scalar(b"test", &[&[i]]));
        for k in edge.into_iter().chain(random) {
            let expected = mul_secret(&k, &generator()).encode();
            assert_eq!(mul_base(&k).encode(), expected);
            assert_eq!(multiscalar_vartime(&[(k, generator())]).encode(), expected);
        }
    }
}
