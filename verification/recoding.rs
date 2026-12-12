//! Run with standalone Kani. This imports the same source as the library.
#[path = "../src/recoding.rs"]
mod recoding;

// Check each radix-16 column with an independent carry witness. Multiplying
// by 16^i and summing telescopes because initial and terminal carries are zero.
#[kani::proof]
#[kani::unwind(113)]
fn fixed_base_digits() {
    let k: [u8; 56] = kani::any();
    kani::assume(k[55] < 64); // the full interval 0 <= k < 2^446
    let mut digits = [0; 112];
    recoding::radix16(&k, &mut digits);
    let mut carry = 0i16;
    for i in 0..112 {
        let digit = digits[i];
        assert!((-8..=7).contains(&digit));
        if i == 111 {
            assert!((0..=4).contains(&digit));
        }
        let nibble = (k[i / 2] >> ((i % 2) * 4)) & 15;
        let delta = i16::from(nibble) + carry - i16::from(digit);
        assert!(delta == 0 || delta == 16);
        carry = delta / 16;
    }
    assert!(carry == 0);
    kani::cover!(digits[0] == -8 && digits[111] == 4);
}

#[kani::proof]
fn public_window() {
    let window: u16 = kani::any();
    let carry: i8 = kani::any();
    kani::assume(carry == 0 || carry == 1);
    let (digit, next, bits) = recoding::wnaf_step(window, carry);
    assert!(next == 0 || next == 1);
    if digit == 0 {
        assert!(bits == 1);
    } else {
        assert!(bits == 5 && digit & 1 != 0);
        assert!(digit.unsigned_abs() / 2 < 8);
    }
    let n = i32::from(window);
    assert!(n + i32::from(carry) == i32::from(digit) + (((n >> bits) + i32::from(next)) << bits));

    // The highest two input bits are zero. No carry or data can remain
    // when the final step reaches or crosses the end of the output array.
    let i: usize = kani::any();
    kani::assume(i < 448);
    kani::assume(i < 443 || window < (1u16 << 446usize.saturating_sub(i)));
    kani::cover!(i == 447 && carry == 1 && digit == 1);
    kani::cover!(digit == -15 && bits == 5);
    if i + bits >= 448 {
        assert!(next == 0 && (window >> bits) == 0);
    }
}
