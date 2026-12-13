//! Fixed-schedule multiplication for secrets. Width-4 Strauss and signed Pippenger for
//! public inputs and the release check of a response.
use crate::{
    point::{Affine, Cached, Point},
    scalar::{HalfScalar, Scalar, bytes, secret_bytes, verification_scalars_vartime},
    table::COMB,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(test, feature = "musig2"))]
pub fn generator() -> Point {
    COMB[0][0].as_point()
}

fn split_signed_digit(digit: i8) -> (Choice, u8) {
    let neg = Choice::from((digit as u8) >> 7);
    // Not `unsigned_abs`: it is an `if` on the sign, which only the optimizer removes.
    let mask = (digit >> 7) as u8;
    let abs = ((digit as u8) ^ mask).wrapping_sub(mask);
    (neg, abs)
}

fn select(row: &[Affine; 8], digit: i8) -> Affine {
    let (neg, abs) = split_signed_digit(digit);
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

#[inline(never)]
fn select_cached(table: &[Cached; 8], digit: i8) -> Cached {
    let (neg, abs) = split_signed_digit(digit);
    let mut out = Cached::IDENTITY;
    for (j, entry) in table.iter().enumerate() {
        out.conditional_assign(entry, abs.ct_eq(&((j + 1) as u8)));
    }
    let mut negated = out.neg();
    let selected = Cached::conditional_select(&out, &negated, neg);
    out.zeroize();
    negated.zeroize();
    selected
}

/// Digit 8w+r contributes to accumulator r. Combine by Horner's rule.
///
/// The accumulators and arithmetic temporaries are wiped before returning a copy of the sum.
/// See the note on secrets in `scalar`.
#[inline(never)]
pub fn mul_base(k: &Scalar) -> Zeroizing<Point> {
    // Signed radix 16. The top nibble is at most 3 before carry since k < 2^446.
    let mut digits = Zeroizing::new([0i8; 112]);
    crate::recoding::radix16(&secret_bytes(k), &mut digits);
    let mut acc = [Point::IDENTITY; 8];
    for (slot, &digit) in acc.iter_mut().zip(&digits[..8]) {
        let mut selected = select(&COMB[0], digit);
        *slot = selected.as_point();
        selected.zeroize();
    }
    for (row, row_digits) in COMB.iter().zip(digits.chunks_exact(8)).skip(1) {
        for (slot, &digit) in acc.iter_mut().zip(row_digits) {
            let mut selected = select(row, digit);
            let mut next = slot.add_affine(&selected);
            selected.zeroize();
            *slot = next;
            next.zeroize();
        }
    }
    let mut sum = Zeroizing::new(acc[7]);
    for r in (0..7).rev() {
        let mut shifted = sum.double_n(4);
        let mut next = shifted.add(&acc[r]);
        *sum = next;
        shifted.zeroize();
        next.zeroize();
    }
    acc.zeroize();
    sum.clone()
}

// Fill 1P through 8P in place, keeping the construction scratch out of the window loop.
#[inline(never)]
fn cached_multiples(p: &Point, table: &mut [Cached; 8]) {
    let [first, middle @ .., last] = table;
    *first = p.cached();
    let mut multiple = p.double();
    for entry in middle {
        *entry = multiple.cached();
        let mut next = multiple.add_cached(first);
        multiple = next;
        next.zeroize();
    }
    *last = multiple.cached();
    multiple.zeroize();
}

/// Signed radix-16 multiplication with a fixed schedule, including for a zero scalar.
/// Used for key agreement and for the multiplicative tweak of a public key.
#[inline(never)]
pub fn mul_secret(k: &Scalar, p: &Point) -> Zeroizing<Point> {
    let mut digits = Zeroizing::new([0i8; 112]);
    crate::recoding::radix16(&secret_bytes(k), &mut digits);

    let mut table = [Cached::IDENTITY; 8];
    cached_multiples(p, &mut table);

    let mut selected = select_cached(&table, digits[111]);
    let mut sum = Zeroizing::new(Point::IDENTITY.add_cached(&selected));
    selected.zeroize();
    for &d in digits[..111].iter().rev() {
        let mut shifted = sum.double_n(4);
        selected = select_cached(&table, d);
        let mut next = shifted.add_cached(&selected);
        *sum = next;
        selected.zeroize();
        shifted.zeroize();
        next.zeroize();
    }
    table.zeroize();
    sum.clone()
}

// All routines below are variable time. Their inputs are public, with two qualifications.
// A batch coefficient comes from the verifier's own random seed, which protects no secret.
// The release check runs them on a signature's response or a partial response before it is
// released. A response that fails the check is withheld, so it was recoded here without
// becoming public. `declassify::Public` lists both kinds of response.
#[cfg(any(test, feature = "musig2", feature = "frost"))]
const NAF_LEN: usize = 448;
// A carry from bit 223 of a full 224-bit integer can become a digit at bit 224.
const HALF_NAF_LEN: usize = 225;
const HALF_WNAF_BYTES: usize = (HALF_NAF_LEN + 3).div_ceil(8);
type HalfWnaf = [u8; HALF_WNAF_BYTES];

// Nonzero width-4 wNAF digits are at least four bits apart. Each byte holds
// the signed digit in its low nibble and its offset within the block above it.
#[cfg(any(test, feature = "musig2", feature = "frost"))]
type Wnaf = [u8; NAF_LEN / 4];

/// Write width-4 wNAF digits into a zero-filled buffer.
#[cfg(any(test, feature = "musig2", feature = "frost"))]
#[inline(never)]
fn wnaf(k: &Scalar, out: &mut Wnaf) {
    for_each_wnaf_digit(&bytes(k), NAF_LEN, |i, low| {
        out[i / 4] = ((i % 4) as u8) << 4 | low;
    });
}

// A digit at bit i is recorded as a marker at i+3 and three payload bits at
// i..i+2. Its odd low nibble is recovered from the payload by restoring the low
// one bit. Nonzero digits are at least four bits apart, so the codes never overlap.
#[inline(never)]
fn wnaf_half(k: &HalfScalar, out: &mut HalfWnaf) {
    let mut encoding = [0; 56];
    encoding[..28].copy_from_slice(k);
    for_each_wnaf_digit(&encoding, HALF_NAF_LEN, |i, low| {
        let word = u16::from(8 | (low >> 1)) << (i % 8);
        out[i / 8] |= word as u8;
        if i % 8 > 4 {
            out[i / 8 + 1] |= (word >> 8) as u8;
        }
    });
}

// Read markers in descending bit order, skipping the payload of each one found.
fn wnaf_half_digit(digits: &HalfWnaf, bit: usize, end: &mut usize) -> i8 {
    if bit >= *end {
        return 0;
    }
    let word = u16::from_le_bytes([digits[bit / 8], digits[(bit + 3) / 8]]);
    let code = (word >> (bit % 8)) as u8;
    if code & 8 == 0 {
        return 0;
    }
    *end = bit.saturating_sub(3);
    signed_nibble((code << 1) | 1)
}

#[inline(always)]
fn for_each_wnaf_digit(encoding: &[u8; 56], len: usize, mut emit: impl FnMut(usize, u8)) {
    let mut i = 0;
    let mut carry = 0;
    while i < len {
        let (digit, next, bits) = crate::recoding::wnaf_step(encoding, i, carry);
        if bits == 1 {
            carry = next;
            i += 1;
        } else {
            // The low four bits are unchanged by signed width-5 recoding.
            // Balance that nibble and advance four bits with its own carry.
            let low = digit & 15;
            carry = (low + 8) >> 4;
            emit(i, low as u8);
            i += 4;
        }
    }
}

#[cfg(any(test, feature = "musig2", feature = "frost"))]
fn wnaf_digit(digits: &Wnaf, bit: usize) -> i8 {
    let byte = digits[bit / 4];
    if usize::from(byte >> 4) == bit % 4 {
        signed_nibble(byte)
    } else {
        0
    }
}

#[inline(always)]
fn odd_multiples(p: &Point, out: &mut [Cached; 4]) {
    out[0] = p.cached();
    let mut multiple = p.double();
    let step = multiple.cached();
    multiple = p.add_cached(&step);
    out[1] = multiple.cached();
    for entry in &mut out[2..] {
        multiple = multiple.add_cached(&step);
        *entry = multiple.cached();
    }
}

/// Width-4 Strauss pass. The odd multiples of the generator live in the first comb row.
#[cfg(any(test, feature = "musig2", feature = "frost"))]
#[inline(never)]
pub fn mul_base_plus_vartime<const N: usize>(
    g_scalar: &Scalar,
    terms: &[(Scalar, Point); N],
) -> Point {
    let mut g_digits: Wnaf = [0; NAF_LEN / 4];
    let mut digits = [g_digits; N];
    let mut tables = [[Cached::IDENTITY; 4]; N];
    let mut active = *g_scalar != Scalar::ZERO;
    if active {
        wnaf(g_scalar, &mut g_digits);
    }
    for ((k, p), (d, table)) in terms.iter().zip(digits.iter_mut().zip(&mut tables)) {
        if *k != Scalar::ZERO && !bool::from(p.is_identity()) {
            wnaf(k, d);
            odd_multiples(p, table);
            active = true;
        }
    }
    if !active {
        return Point::IDENTITY;
    }

    let mut sum = Point::IDENTITY;
    let mut started = false;
    let mut owed = 0;
    for i in (0..NAF_LEN).rev() {
        owed += u32::from(started);
        let g = wnaf_digit(&g_digits, i);
        if g != 0 {
            if owed != 0 {
                sum = sum.double_n(owed);
                owed = 0;
            }
            sum = add_base_digit(&sum, &COMB[0], g);
            started = true;
        }
        for (d, table) in digits.iter().zip(&tables) {
            let digit = wnaf_digit(d, i);
            if digit != 0 {
                if owed != 0 {
                    sum = sum.double_n(owed);
                    owed = 0;
                }
                let entry = &table[usize::from(digit.unsigned_abs() / 2)];
                if digit > 0 {
                    sum = sum.add_cached(entry);
                } else {
                    sum = sum.sub_cached(entry);
                }
                started = true;
            }
        }
    }
    if owed != 0 { sum.double_n(owed) } else { sum }
}

/// Verify sG = R + eP in the prime-order Decaf group using four half-size scalars.
pub(crate) fn verify_half_size_vartime(s: &Scalar, e: &Scalar, p: &Point, r: &Point) -> bool {
    if *e == Scalar::ZERO {
        bool::from(mul_base_vartime(s).ct_eq(r))
    } else {
        verify_nonzero_challenge(s, e, p, r)
    }
}

// Keep the Straus scratch space off the zero-challenge path.
#[inline(never)]
fn verify_nonzero_challenge(s: &Scalar, e: &Scalar, p: &Point, r: &Point) -> bool {
    // With nonzero v modulo the prime order, multiplying by v preserves the equation
    // in both directions. Substitute r_coef = v*e mod l and split v*s at bit 224.
    let (s0, s1, r_coef, v_abs, v_neg) = verification_scalars_vartime(s, e);
    let mut base_digits = [[0; HALF_WNAF_BYTES]; 2];
    for (k, digits) in [s0, s1].iter().zip(&mut base_digits) {
        if *k != [0; 28] {
            wnaf_half(k, digits);
        }
    }
    let mut point_digits = [[0; HALF_WNAF_BYTES]; 2];
    let mut tables = [[Cached::IDENTITY; 4]; 2];
    for ((k, p), (digits, table)) in [(&r_coef, p), (&v_abs, r)]
        .into_iter()
        .zip(point_digits.iter_mut().zip(&mut tables))
    {
        if *k != [0; 28] && !bool::from(p.is_identity()) {
            wnaf_half(k, digits);
            odd_multiples(p, table);
        }
    }
    // Apply the signs of -P and -vR to the digits instead of negating the tables.
    let signs = [-1, if v_neg { 1 } else { -1 }];
    let mut sum = Point::IDENTITY;
    let mut started = false;
    let mut owed = 0;
    let mut base_next = [HALF_NAF_LEN; 2];
    let mut point_next = [HALF_NAF_LEN; 2];
    for i in (0..HALF_NAF_LEN).rev() {
        owed += u32::from(started);
        // Row 7 gives the odd multiples of 2^(32*7) G for the high half.
        for ((digits, next), row) in base_digits
            .iter()
            .zip(&mut base_next)
            .zip([&COMB[0], &COMB[7]])
        {
            let digit = wnaf_half_digit(digits, i, next);
            if digit != 0 {
                if owed != 0 {
                    sum = sum.double_n(owed);
                    owed = 0;
                }
                sum = add_base_digit(&sum, row, digit);
                started = true;
            }
        }
        for (((digits, next), table), sign) in point_digits
            .iter()
            .zip(&mut point_next)
            .zip(&tables)
            .zip(signs)
        {
            let digit = wnaf_half_digit(digits, i, next) * sign;
            if digit != 0 {
                if owed != 0 {
                    sum = sum.double_n(owed);
                    owed = 0;
                }
                let entry = &table[usize::from(digit.unsigned_abs() / 2)];
                sum = if digit > 0 {
                    sum.add_cached(entry)
                } else {
                    sum.sub_cached(entry)
                };
                started = true;
            }
        }
    }
    // Any pending doublings preserve both identity and non-identity in this group.
    bool::from(sum.is_identity())
}

#[cfg(feature = "musig2")]
pub fn mul_vartime(k: Scalar, p: Point) -> Point {
    mul_base_plus_vartime(&Scalar::ZERO, &[(k, p)])
}

/// Multiply by a public participant identifier, starting at its leading one bit.
#[cfg(feature = "frost")]
pub(crate) fn mul_u16_vartime(k: u16, p: &Point) -> Point {
    match k {
        0 => return Point::IDENTITY,
        1 => return *p,
        _ => {}
    }

    let cached = p.cached();
    let mut sum = *p;
    for bit in (0..15 - k.leading_zeros()).rev() {
        sum = sum.double();
        if (k >> bit) & 1 != 0 {
            sum = sum.add_cached(&cached);
        }
    }
    sum
}

#[inline(never)]
fn add_base_digit(sum: &Point, row: &[Affine; 8], digit: i8) -> Point {
    let entry = &row[usize::from(digit.unsigned_abs() - 1)];
    if digit > 0 {
        sum.add_affine(entry)
    } else {
        sum.add_affine(&entry.neg())
    }
}

/// Evaluate the comb a row of digits at a time in Horner order.
#[inline(never)]
pub fn mul_base_vartime(k: &Scalar) -> Point {
    let mut digits = [0; 112];
    crate::recoding::radix16(&bytes(k), &mut digits);
    let mut sum = Point::IDENTITY;
    let mut started = false;
    for r in (0..8).rev() {
        if started {
            sum = sum.double_n(4);
        }
        for (w, row) in COMB.iter().enumerate() {
            let digit = digits[8 * w + r];
            if digit != 0 {
                sum = add_base_digit(&sum, row, digit);
                started = true;
            }
        }
    }
    sum
}

fn signed_nibble(byte: u8) -> i8 {
    ((byte << 4) as i8) >> 4
}

/// Two signed radix-16 digits per byte, low digit first.
pub struct PackedRadix16([u8; 56]);

impl PackedRadix16 {
    pub const ZERO: Self = Self([0; 56]);

    pub fn recode(&mut self, k: &Scalar) {
        let mut digits = [0; 112];
        crate::recoding::radix16(&bytes(k), &mut digits);
        for (byte, pair) in self.0.iter_mut().zip(digits.chunks_exact(2)) {
            *byte = (pair[0] as u8 & 15) | ((pair[1] as u8) << 4);
        }
    }

    fn digit(&self, index: usize) -> i8 {
        signed_nibble(self.0[index / 2] >> (4 * (index % 2)))
    }
}

/// Signed Pippenger with eight reusable buckets. Borrow points by index so batch
/// verification only needs scratch space for the packed digits and buckets.
#[inline(never)]
pub fn pippenger_vartime<'p>(
    digits: &[PackedRadix16],
    point: impl Fn(usize) -> &'p Point,
) -> Point {
    let mut buckets = [Point::IDENTITY; 8];
    let mut sum = Point::IDENTITY;
    let mut started = false;
    for window in (0..112).rev() {
        let mut occupied = 0u8;
        for (i, d) in digits.iter().enumerate() {
            let digit = d.digit(window);
            if digit != 0 {
                let p = point(i);
                let index = usize::from(digit.unsigned_abs() - 1);
                let bucket = &mut buckets[index];
                let bit = 1 << index;
                if occupied & bit == 0 {
                    if digit > 0 {
                        *bucket = *p;
                    } else {
                        *bucket = p.neg();
                    }
                } else {
                    let cached = p.cached();
                    if digit > 0 {
                        *bucket = bucket.add_cached(&cached);
                    } else {
                        *bucket = bucket.sub_cached(&cached);
                    }
                }
                occupied |= bit;
            }
        }
        if started {
            sum = sum.double_n(4);
        }
        if occupied == 0 {
            continue;
        }
        // Adding the descending prefix sums weights bucket j by j + 1.
        let top = 7 - occupied.leading_zeros() as usize;
        let mut running = buckets[top];
        if started {
            sum = sum.add(&running);
        } else {
            sum = running;
        }
        for i in (0..top).rev() {
            if occupied & (1 << i) != 0 {
                running = running.add(&buckets[i]);
            }
            sum = sum.add(&running);
        }
        started = true;
    }
    sum
}

/// Sum public scalar-point products in chunks with bounded digit scratch space.
#[cfg(feature = "frost")]
#[inline(never)]
pub(crate) fn sum_products_vartime<T>(
    terms: &[T],
    components: impl Fn(&T) -> (&Scalar, &Point),
) -> Point {
    let mut digits = [PackedRadix16::ZERO; 16];
    let mut sum = Point::IDENTITY;
    for chunk in terms.chunks(digits.len()) {
        let digits = &mut digits[..chunk.len()];
        for (digit, term) in digits.iter_mut().zip(chunk) {
            digit.recode(components(term).0);
        }
        sum = sum.add(&pippenger_vartime(digits, |i| components(&chunk[i]).1));
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash, point::GENERATOR_BYTES};
    use crypto_bigint::U448;

    #[test]
    fn packed_half_wnaf_recovers_every_digit_and_the_top_carry() {
        let check = |k: HalfScalar| {
            let mut digits = [0; HALF_WNAF_BYTES];
            wnaf_half(&k, &mut digits);
            let mut next = HALF_NAF_LEN;
            let mut reconstructed = U448::ZERO;
            let mut previous = HALF_NAF_LEN + 3;
            for i in (0..HALF_NAF_LEN).rev() {
                let digit = wnaf_half_digit(&digits, i, &mut next);
                if digit != 0 {
                    assert!(digit & 1 != 0 && (-7..=7).contains(&digit));
                    assert!(previous - i >= 4);
                    previous = i;
                }
                reconstructed = reconstructed.shl_vartime(1);
                let magnitude = U448::from_u8(digit.unsigned_abs());
                reconstructed = if digit < 0 {
                    reconstructed.wrapping_sub(&magnitude)
                } else {
                    reconstructed.wrapping_add(&magnitude)
                };
            }
            let mut encoding = [0; 56];
            encoding[..28].copy_from_slice(&k);
            assert_eq!(reconstructed, U448::from_le_slice(&encoding), "{k:?}");
            digits
        };

        assert_eq!(check([0; 28]), [0; HALF_WNAF_BYTES]);
        let top = check([0xff; 28]);
        let mut next = HALF_NAF_LEN;
        for i in (0..HALF_NAF_LEN).rev() {
            let expected = match i {
                224 => 1,
                0 => -1,
                _ => 0,
            };
            assert_eq!(wnaf_half_digit(&top, i, &mut next), expected, "{i}");
        }

        // All local windows, including cross-byte codes and terminal carries.
        for pattern in 0..=u8::MAX {
            for bit in (0..8).chain(216..224) {
                let mut k = [0; 28];
                let [low, high] = (u16::from(pattern) << (bit % 8)).to_le_bytes();
                k[bit / 8] = low;
                if let Some(next) = k.get_mut(bit / 8 + 1) {
                    *next = high;
                }
                check(k);
            }
        }
    }

    #[test]
    fn half_size_verification_matches_full_strauss_on_edges_and_random_cases() {
        let one = Scalar::ONE;
        let threshold = Scalar::new(&U448::ONE.shl_vartime(223));
        let split = Scalar::new(&U448::ONE.shl_vartime(224));
        let p = generator().double_n(2);
        let d = Scalar::new(&U448::from_u8(4));
        let wrong_p = p.add(&generator());
        let check = |s: &Scalar, e: &Scalar, p: &Point, r: &Point, accepts| {
            let full = mul_base_plus_vartime(s, &[(-*e, *p)]);
            assert_eq!(bool::from(full.ct_eq(r)), accepts, "full Strauss");
            assert_eq!(
                verify_half_size_vartime(s, e, p, r),
                accepts,
                "s={s:?}, e={e:?}"
            );
        };
        let check_response = |s: Scalar, e: Scalar| {
            let r = mul_base_vartime(&(s - e * d));
            check(&s, &e, &p, &r, true);
            check(&(s + one), &e, &p, &r, false);
            check(&(s - one), &e, &p, &r, false);
            check(&s, &e, &p, &r.neg(), bool::from(r.is_identity()));
            check(&s, &e, &wrong_p, &r, e == Scalar::ZERO);
            let r = mul_base_vartime(&s);
            check(&s, &e, &Point::IDENTITY, &r, true);
        };
        for e in [
            Scalar::ZERO,
            one,
            one + one,
            threshold - one,
            threshold,
            threshold + one,
            -one,
            -one - one,
        ] {
            for s in [Scalar::ZERO, one, -one, split, split - one] {
                check_response(s, e);
            }
        }
        for i in 0..64 {
            let e = *hash::scalar(b"half-size verification challenge", &[&[i]]);
            let s = *hash::scalar(b"half-size verification response", &[&[i]]);
            check_response(s, e);
        }
    }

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

    fn radix16_edges() -> [Scalar; 7] {
        [
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            -Scalar::ONE - Scalar::ONE,
            Scalar::new(&U448::from_u8(7)),
            Scalar::new(&U448::from_u8(8)),
            Scalar::new(&U448::from_u8(0x3f).shl_vartime(440)),
        ]
    }

    #[test]
    fn three_multiplication_paths_agree() {
        let random = (0..64).map(|i| *hash::scalar(b"test", &[&[i]]));
        for k in radix16_edges().into_iter().chain(random) {
            let expected = mul_secret(&k, &generator()).encode();
            assert_eq!(mul_base(&k).encode(), expected);
            assert_eq!(mul_base_vartime(&k).encode(), expected);
        }
    }

    #[test]
    fn secret_multiplication_on_non_generator_points() {
        let scalars = radix16_edges();
        for (k, index, digit) in [
            (scalars[4], 0, 7),
            (scalars[5], 0, -8),
            (scalars[6], 111, 4),
        ] {
            let mut digits = [0; 112];
            crate::recoding::radix16(&bytes(&k), &mut digits);
            assert_eq!(digits[index], digit);
        }
        for multiple in [0, 2, 7] {
            let multiple = Scalar::new(&U448::from_u8(multiple));
            let p = mul_base_vartime(&multiple);
            for k in scalars {
                assert_eq!(
                    mul_secret(&k, &p).encode(),
                    mul_base_vartime(&(k * multiple)).encode(),
                    "multiple={multiple:?}, scalar={k:?}"
                );
            }
        }
    }

    #[test]
    fn strauss_matches_separate_secret_multiplications() {
        let g = generator();
        let p = g.double();
        let q = p.double().neg();
        let edge = [
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            -Scalar::ONE - Scalar::ONE,
        ];
        let random = (0..32).map(|i| *hash::scalar(b"Strauss test", &[&[i]]));
        for k in edge.into_iter().chain(random) {
            let kg = mul_secret(&k, &g);
            let kp = mul_secret(&k, &p);
            let kq = mul_secret(&-k, &q);
            assert_eq!(
                mul_base_plus_vartime(&k, &[(k, p)]).encode(),
                kg.add(&kp).encode()
            );
            assert_eq!(
                mul_base_plus_vartime(&k, &[(k, p), (-k, q)]).encode(),
                kg.add(&kp).add(&kq).encode()
            );
            assert_eq!(
                mul_base_plus_vartime(&Scalar::ZERO, &[(Scalar::ZERO, p), (k, Point::IDENTITY)])
                    .encode(),
                Point::IDENTITY.encode()
            );
            #[cfg(feature = "musig2")]
            assert_eq!(mul_vartime(k, p).encode(), kp.encode());
        }
    }

    #[cfg(feature = "frost")]
    #[test]
    fn u16_multiplication_matches_secret_multiplication() {
        for p in [Point::IDENTITY, generator(), generator().double()] {
            for k in [0, 1, 2, 3, 255, 256, 1024, 65534, 65535] {
                let expected = mul_secret(&crate::scalar::from_id(k), &p);
                assert!(bool::from(mul_u16_vartime(k, &p).ct_eq(&expected)), "{k}");
            }
        }
    }

    #[test]
    fn pippenger_matches_separate_secret_multiplications() {
        let mut high = [0xff; 56];
        high[55] = 0x3e;
        let mut high_scalar = Scalar::ZERO;
        crate::scalar::parse(&high, &mut high_scalar).unwrap();
        let g = generator();
        let mut terms = [(Scalar::ZERO, Point::IDENTITY); 32];
        terms[..5].copy_from_slice(&[
            (high_scalar, g),
            (high_scalar, g.neg()),
            (Scalar::ONE, g.double()),
            (-Scalar::ONE, g.double()),
            (Scalar::ZERO, g),
        ]);
        for (i, term) in terms.iter_mut().enumerate().skip(5) {
            *term = (
                *hash::scalar(b"Pippenger test", &[&[i as u8]]),
                g.double_n(i as u32),
            );
        }
        let mut digits = [PackedRadix16::ZERO; 32];
        for (d, (k, _)) in digits.iter_mut().zip(&terms) {
            d.recode(k);
        }
        for n in [0, 1, 2, 15, 16, 17, 32] {
            let expected = terms[..n]
                .iter()
                .fold(Point::IDENTITY, |sum, (k, p)| sum.add(&mul_secret(k, p)));
            let actual = pippenger_vartime(&digits[..n], |i| &terms[i].1);
            assert_eq!(actual.encode(), expected.encode(), "{n} terms");
            #[cfg(feature = "frost")]
            assert!(bool::from(
                sum_products_vartime(&terms[..n], |(k, p)| (k, p)).ct_eq(&expected)
            ));
        }
    }
}
