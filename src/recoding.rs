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

/// One variable-time step at bit `i` of a scalar that `group::wnaf` recodes. Returns digit,
/// carry and bit count.
#[inline]
pub(crate) fn wnaf_step(encoding: &[u8; 56], i: usize, carry: i8) -> (i8, i8, usize) {
    const WIDTH: u32 = 5;
    // The scalar reads as zero past its last byte.
    let high = encoding.get(i / 8 + 1).copied().unwrap_or(0);
    let window = u16::from_le_bytes([encoding[i / 8], high]) >> (i % 8);
    let digit = (window & ((1 << WIDTH) - 1)) as i8 + carry;
    if digit & 1 == 0 {
        (0, carry, 1)
    } else {
        let next = i8::from(digit >= 1 << (WIDTH - 1));
        (digit - (next << WIDTH), next, WIDTH as usize)
    }
}
