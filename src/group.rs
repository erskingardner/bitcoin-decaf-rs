//! Fixed-schedule multiplication for secrets. Width-4 Strauss and signed Pippenger for
//! public inputs and the release check of a response.
use crate::{
    point::{Affine, Cached, Point},
    scalar::{HalfScalar, Scalar, bytes, secret_bytes, verification_scalars_vartime},
    table::{COMB, HALF_BASE_ROW},
};
#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

const COMB_COLUMNS: usize = 112 / COMB.len();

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

#[inline(never)]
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
#[cfg(not(feature = "compact-tables"))]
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
    for (row, row_digits) in COMB.iter().zip(digits.as_chunks::<8>().0).skip(1) {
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
        let mut cached = acc[r].cached();
        let mut next = shifted.add_cached(&cached);
        *sum = next;
        cached.zeroize();
        shifted.zeroize();
        next.zeroize();
    }
    acc.zeroize();
    sum.clone()
}

/// Digit 28w+col weights row w in column col. Evaluate the columns by Horner's rule.
#[cfg(feature = "compact-tables")]
#[inline(never)]
pub fn mul_base(k: &Scalar) -> Zeroizing<Point> {
    let mut digits = Zeroizing::new([0i8; 112]);
    crate::recoding::radix16(&secret_bytes(k), &mut digits);
    let mut sum = Zeroizing::new(Point::IDENTITY);
    for col in (0..COMB_COLUMNS).rev() {
        if col != COMB_COLUMNS - 1 {
            let mut shifted = sum.double_n(4);
            *sum = shifted;
            shifted.zeroize();
        }
        for (w, row) in COMB.iter().enumerate() {
            let mut selected = select(row, digits[COMB_COLUMNS * w + col]);
            let mut next = sum.add_affine(&selected);
            selected.zeroize();
            *sum = next;
            next.zeroize();
        }
    }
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
// The opt-in `*_checked` release checks (and aggregation) run them on a signature's
// response or a partial response before it is released. A response that fails an opt-in
// check is withheld, so it was recoded here without becoming public. `declassify::Public`
// lists both kinds of response.
const NAF_LEN: usize = 448;
// A carry from bit 223 of a full 224-bit integer can become a digit at bit 224.
const HALF_NAF_LEN: usize = 225;
const HALF_WNAF_BYTES: usize = (HALF_NAF_LEN + 3).div_ceil(8);
type HalfWnaf = [u8; HALF_WNAF_BYTES];

// Nonzero width-4 wNAF digits are at least four bits apart. Each byte holds
// the signed digit in its low nibble and its offset within the block above it.
type Wnaf = [u8; NAF_LEN / 4];

/// Write width-4 wNAF digits into a zero-filled buffer.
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
    for_each_wnaf_digit(&crate::recoding::pad_half(k), HALF_NAF_LEN, |i, low| {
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
fn for_each_wnaf_digit<const N: usize>(
    encoding: &[u8; N],
    len: usize,
    mut emit: impl FnMut(usize, u8),
) {
    let mut i = 0;
    let mut carry = 0;
    while i < len {
        let (digit, next, bits) = crate::recoding::wnaf_step(encoding, i, carry);
        if bits == 4 {
            emit(i, (digit & 15) as u8);
        }
        carry = next;
        i += bits;
    }
}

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
        // The second row used here gives the odd multiples of 2^224 G for the high half.
        for ((digits, next), row) in base_digits
            .iter()
            .zip(&mut base_next)
            .zip([&COMB[0], &COMB[HALF_BASE_ROW]])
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

/// Evaluate the comb one column at a time in Horner order.
#[inline(never)]
pub fn mul_base_vartime(k: &Scalar) -> Point {
    let mut digits = [0; 112];
    crate::recoding::radix16(&bytes(k), &mut digits);
    let mut sum = Point::IDENTITY;
    let mut started = false;
    for col in (0..COMB_COLUMNS).rev() {
        if started {
            sum = sum.double_n(4);
        }
        for (w, row) in COMB.iter().enumerate() {
            let digit = digits[COMB_COLUMNS * w + col];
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
#[cfg(any(not(feature = "alloc"), test))]
pub struct PackedRadix16([u8; 56]);

#[cfg(any(not(feature = "alloc"), test))]
impl PackedRadix16 {
    pub const ZERO: Self = Self([0; 56]);

    pub fn recode(&mut self, k: &Scalar) {
        let mut digits = [0; 112];
        crate::recoding::radix16(&bytes(k), &mut digits);
        for (byte, pair) in self.0.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = (pair[0] as u8 & 15) | ((pair[1] as u8) << 4);
        }
    }

    fn digit(&self, index: usize) -> i8 {
        signed_nibble(self.0[index / 2] >> (4 * (index % 2)))
    }
}

/// Signed Pippenger with eight reusable buckets. Borrow points by index so batch
/// verification only needs scratch space for the packed digits and buckets.
// Keep buckets off the stack while the chunk caller hashes and recodes.
#[cfg(any(not(feature = "alloc"), test))]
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

/// Sum public scalar-point products with scratch space chosen by the allocator feature.
#[inline]
pub(crate) fn sum_products_vartime(terms: &[(Scalar, Point)]) -> Point {
    #[cfg(feature = "alloc")]
    {
        pippenger_alloc_vartime(terms)
    }
    #[cfg(not(feature = "alloc"))]
    match terms {
        [] => Point::IDENTITY,
        &[(k, p)] => mul_vartime(k, p),
        _ => sum_products_chunked_vartime(terms),
    }
}

#[cfg(not(feature = "alloc"))]
#[inline(never)]
fn sum_products_chunked_vartime(terms: &[(Scalar, Point)]) -> Point {
    let mut digits = [PackedRadix16::ZERO; 16];
    let mut sum = Point::IDENTITY;
    for chunk in terms.chunks(digits.len()) {
        let digits = &mut digits[..chunk.len()];
        for (digit, (scalar, _)) in digits.iter_mut().zip(chunk) {
            digit.recode(scalar);
        }
        sum = sum.add(&pippenger_vartime(digits, |i| &chunk[i].1));
    }
    sum
}

#[cfg(feature = "alloc")]
fn pippenger_width(count: usize) -> usize {
    match count {
        0..16 => 4,
        16..48 => 5,
        48..160 => 6,
        160..512 => 7,
        _ => 8,
    }
}

#[cfg(feature = "alloc")]
fn recode_pippenger(encoding: &[u8; 56], width: usize, digits: &mut [i8]) {
    let radix = 1u16 << width;
    let mut carry = 0;
    for (window, digit) in digits.iter_mut().enumerate() {
        let bit = window * width;
        let low = encoding[bit / 8];
        let high = encoding.get(bit / 8 + 1).copied().unwrap_or(0);
        let bits = (u16::from_le_bytes([low, high]) >> (bit % 8)) & (radix - 1);
        // The sum is in [0, radix]. Round to the nearest multiple of radix,
        // choosing a negative digit at the midpoint. The next carry is 0 or 1.
        let value = bits + carry;
        carry = (value + radix / 2) >> width;
        *digit = (value as i16 - (carry * radix) as i16) as i8;
    }
    debug_assert_eq!(carry, 0);
}

/// Signed Pippenger for public inputs, with one window schedule for the full MSM.
#[cfg(feature = "alloc")]
#[inline(never)]
pub(crate) fn pippenger_alloc_vartime(terms: &[(Scalar, Point)]) -> Point {
    match terms {
        [] => return Point::IDENTITY,
        &[(k, p)] => return mul_vartime(k, p),
        _ => {}
    }
    let active = terms
        .iter()
        .filter(|(k, p)| *k != Scalar::ZERO && !bool::from(p.is_identity()));
    let count = active.clone().count();
    if count == 0 {
        return Point::IDENTITY;
    }
    let width = pippenger_width(count);
    // Include a window starting at bit 446 if the width divides 446. Otherwise,
    // for widths 4 through 8 at most width - 2 scalar bits reach the last window.
    // Either way the top window can absorb the carry and its digit is nonnegative.
    let windows = 446 / width + 1;
    let mut digits = vec![0; count * windows];
    let mut points = Vec::with_capacity(count);
    for ((k, p), digits) in active.zip(digits.chunks_exact_mut(windows)) {
        recode_pippenger(&bytes(k), width, digits);
        points.push((p, p.cached()));
    }

    let mut buckets = vec![Point::IDENTITY; 1 << (width - 1)];
    let mut sum = Point::IDENTITY;
    let mut started = false;
    for window in (0..windows).rev() {
        let mut occupied = 0u128;
        for ((p, cached), digits) in points.iter().zip(digits.chunks_exact(windows)) {
            let digit = digits[window];
            if digit == 0 {
                continue;
            }
            let index = usize::from(digit.unsigned_abs() - 1);
            let bit = 1u128 << index;
            let bucket = &mut buckets[index];
            *bucket = match (occupied & bit == 0, digit > 0) {
                (true, true) => **p,
                (true, false) => p.neg(),
                (false, true) => bucket.add_cached(cached),
                (false, false) => bucket.sub_cached(cached),
            };
            occupied |= bit;
        }
        if started {
            sum = sum.double_n(width as u32);
        }
        if occupied == 0 {
            continue;
        }
        // Adding the descending prefix sums weights bucket j by j + 1.
        let top = 127 - occupied.leading_zeros() as usize;
        let mut running = buckets[top];
        sum = if started { sum.add(&running) } else { running };
        for i in (0..top).rev() {
            if occupied & (1u128 << i) != 0 {
                running = running.add(&buckets[i]);
            }
            sum = sum.add(&running);
        }
        started = true;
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
            base = base.double_n(4 * COMB_COLUMNS as u32);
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
        terms[..8].copy_from_slice(&[
            (high_scalar, g),
            (high_scalar, g.neg()),
            (Scalar::ONE, g.double()),
            (-Scalar::ONE, g.double()),
            (Scalar::ZERO, g),
            (Scalar::new(&U448::from_u8(0x88)), g.double()),
            (Scalar::new(&U448::from_u8(0x78)), g.double().neg()),
            (Scalar::new(&U448::from_u8(0x77)), g),
        ]);
        for (i, term) in terms.iter_mut().enumerate().skip(8) {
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
            assert!(bool::from(
                sum_products_vartime(&terms[..n]).ct_eq(&expected)
            ));
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn adaptive_recoding_reconstructs_extreme_digits_and_top_windows() {
        let mut maximum = [0xff; 56];
        maximum[55] = 0x3f;
        let full = U448::from_le_slice(&maximum);
        for width in 4..=8 {
            let half = 1u8 << (width - 1);
            let check = |value: U448| {
                let mut digits = vec![0; 446 / width + 1];
                recode_pippenger(&value.to_le_bytes().into(), width, &mut digits);
                assert!(*digits.last().unwrap() >= 0);
                let mut reconstructed = U448::ZERO;
                for &digit in digits.iter().rev() {
                    assert!((-i16::from(half)..i16::from(half)).contains(&i16::from(digit)));
                    reconstructed = reconstructed.shl_vartime(width as u32);
                    let magnitude = U448::from_u8(digit.unsigned_abs());
                    reconstructed = if digit < 0 {
                        reconstructed.wrapping_sub(&magnitude)
                    } else {
                        reconstructed.wrapping_add(&magnitude)
                    };
                }
                assert_eq!(reconstructed, value, "width {width}");
                digits
            };
            assert_eq!(check(U448::from_u8(half - 1))[0], (half - 1) as i8);
            assert_eq!(
                check(U448::from_u8(half))[..2],
                [-(i16::from(half)) as i8, 1]
            );
            assert_eq!(check(U448::ZERO)[0], 0);
            assert_eq!(check(full)[0], -1);
            assert_eq!(check(full)[446 / width], 1 << (446 % width));
            check((-Scalar::ONE).retrieve());
            check((-Scalar::ONE - Scalar::ONE).retrieve());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn adaptive_pippenger_matches_secret_multiplications_at_each_width() {
        let g = generator();
        let mut p = g;
        let mut terms = Vec::new();
        let mut expected = Point::IDENTITY;
        let high = Scalar::new(&U448::from_u8(63).shl_vartime(440));
        for (n, width) in [
            (0, 4),
            (1, 4),
            (2, 4),
            (15, 4),
            (16, 5),
            (47, 5),
            (48, 6),
            (64, 6),
            (159, 6),
            (160, 7),
            (200, 7),
            (511, 7),
            (512, 8),
        ] {
            for i in terms.len()..n {
                let k = match i {
                    0 => -Scalar::ONE,
                    1 => -Scalar::ONE - Scalar::ONE,
                    2 => high,
                    _ => *hash::scalar(b"Pippenger test", &[&(i as u64).to_le_bytes()]),
                };
                expected = expected.add(&mul_secret(&k, &p));
                terms.push((k, p));
                p = p.double();
            }
            assert_eq!(pippenger_width(n), width);
            let actual = pippenger_alloc_vartime(&terms);
            assert!(
                bool::from(actual.ct_eq(&expected)),
                "{n} terms, width {width}"
            );
        }

        assert!(bool::from(
            pippenger_alloc_vartime(&[(Scalar::ZERO, g), (Scalar::ONE, Point::IDENTITY)])
                .is_identity()
        ));
        let half = Scalar::new(&U448::from_u8(128));
        terms.extend([
            (Scalar::ZERO, p),
            (Scalar::ONE, Point::IDENTITY),
            (half, p),
            (half, p.neg()),
        ]);
        assert!(bool::from(pippenger_alloc_vartime(&terms).ct_eq(&expected)));
    }
}
