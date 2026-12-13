//! Run with standalone Kani. This imports the same source as the library.
#[path = "../src/recoding.rs"]
mod recoding;

// Every scalar the library recodes is below the group order, so below 2^446.
fn scalar() -> [u8; 56] {
    let k: [u8; 56] = kani::any();
    kani::assume(k[55] < 64);
    k
}

// Check each radix-16 column with an independent carry witness. Multiplying
// by 16^i and summing telescopes because initial and terminal carries are zero.
// Kani assumes each assertion once it is checked, so the digit range comes
// last: checked first, it would mask a wrong terminal carry.
#[kani::proof]
#[kani::unwind(113)]
fn fixed_base_digits() {
    let k = scalar();
    let mut digits = [0; 112];
    recoding::radix16(&k, &mut digits);
    let mut carry = 0i16;
    for i in 0..112 {
        let nibble = (k[i / 2] >> ((i % 2) * 4)) & 15;
        let delta = i16::from(nibble) + carry - i16::from(digits[i]);
        assert!(delta == 0 || delta == 16);
        carry = i16::from(delta == 16);
    }
    assert!(carry == 0);
    for digit in digits {
        assert!((-8..=7).contains(&digit));
    }
    kani::cover!(digits[0] == -8 && digits[111] == 4);
}

// One width-4 step from any state the production loop can reach. Its caller
// stores the digit at bit i, keeps the carry and advances by the count.
fn check_public_step<const N: usize, const M: usize>(
    k: &[u8; N],
    encoding: &[u8; M],
    i: usize,
    carry: i8,
    end: usize,
) -> (i8, i8) {
    kani::assume(carry == 0 || carry == 1);
    let (digit, next, bits) = recoding::wnaf_step(encoding, i, carry);
    // The carry stays a bit, as assumed of the state this step starts from.
    // The step that ends the loop leaves no carry.
    assert!(next == 0 || next == 1);
    if i + bits >= end {
        assert!(next == 0);
    }
    if digit == 0 {
        assert!(bits == 1);
    } else {
        assert!(bits == 4 && digit & 1 != 0);
        assert!(digit.unsigned_abs() <= 7);
    }
    // The bits consumed, read here from the scalar itself, plus the incoming
    // carry equal the digit plus the outgoing carry at the next position.
    let mut delta = i16::from(carry) - i16::from(digit);
    for b in 0..bits {
        if i + b < 8 * N {
            delta += i16::from((k[(i + b) / 8] >> ((i + b) % 8)) & 1) << b;
        }
    }
    assert!(delta == i16::from(next) << bits);
    (digit, next)
}

#[kani::proof]
#[kani::unwind(5)]
fn public_full_step() {
    let k = scalar();
    let i: usize = kani::any();
    let carry: i8 = kani::any();
    kani::assume(i < 448);
    let (digit, _) = check_public_step(&k, &k, i, carry, 448);
    kani::cover!(i == 447 && carry == 1 && digit == 1);
    kani::cover!(digit == -7);
}

#[kani::proof]
#[kani::unwind(5)]
fn public_half_step() {
    let k: [u8; 28] = kani::any();
    let i: usize = kani::any();
    let carry: i8 = kani::any();
    kani::assume(i < 225);
    let (digit, next) = check_public_step(&k, &recoding::pad_half(&k), i, carry, 225);
    kani::cover!(i == 220 && digit == -1 && next == 1);
    kani::cover!(i == 224 && carry == 1 && digit == 1 && next == 0);
}
