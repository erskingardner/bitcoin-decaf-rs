//! Integer-only primitives shared with the Kani harness. Keep radix16 fixed time.

#[inline]
pub(crate) fn radix16(encoding: &[u8; 56], d: &mut [i8; 112]) {
    for (i, b) in encoding.iter().enumerate() {
        d[2 * i] = (b & 15) as i8;
        d[2 * i + 1] = (b >> 4) as i8;
    }
    for i in 0..111 {
        let carry = (d[i] + 8) >> 4;
        d[i] -= carry << 4;
        d[i + 1] += carry;
    }
}

/// Leave a zero byte for the carry at bit 224 and another for the window read.
#[inline]
pub(crate) fn pad_half(encoding: &[u8; 28]) -> [u8; 30] {
    let mut padded = [0; 30];
    padded[..28].copy_from_slice(encoding);
    padded
}

/// One variable-time width-4 step at bit `i`. Returns the signed digit, carry and bit count.
/// The byte containing `i` must exist. A missing next byte reads as zero.
#[inline]
pub(crate) fn wnaf_step<const N: usize>(
    encoding: &[u8; N],
    i: usize,
    carry: i8,
) -> (i8, i8, usize) {
    let byte = i / 8;
    let shift = i % 8;
    let low = encoding[byte];
    let sum = ((low >> shift) as i8).wrapping_add(carry);
    if sum & 1 == 0 {
        (0, carry, 1)
    } else {
        // Only a nonzero digit consumes any bits from the next byte.
        let high = encoding.get(byte + 1).copied().unwrap_or(0);
        let upper = (u16::from(high) << (8 - shift)) as i8;
        let digit = sum.wrapping_add(upper) & 15;
        let next = (digit + 8) >> 4;
        (digit - (next << 4), next, 4)
    }
}
