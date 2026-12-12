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
        carry = delta / 16;
    }
    assert!(carry == 0);
    for digit in digits {
        assert!((-8..=7).contains(&digit));
    }
    kani::cover!(digits[0] == -8 && digits[111] == 4);
}

// One step of the width-five recoder from any state its loop can reach. The
// loop stores the digit at bit i, keeps the carry and advances by the count.
#[kani::proof]
#[kani::unwind(6)]
fn public_step() {
    let k = scalar();
    let i: usize = kani::any();
    let carry: i8 = kani::any();
    kani::assume(i < 448);
    kani::assume(carry == 0 || carry == 1);
    let (digit, next, bits) = recoding::wnaf_step(&k, i, carry);
    // The carry stays a bit, as assumed of the state this step starts from.
    // The step that ends the loop leaves no carry.
    assert!(next == 0 || next == 1);
    if i + bits >= 448 {
        assert!(next == 0);
    }
    if digit == 0 {
        assert!(bits == 1);
    } else {
        assert!(bits == 5 && digit & 1 != 0);
        assert!(digit.unsigned_abs() / 2 < 8);
    }
    // The bits consumed, read here from the scalar itself, plus the incoming
    // carry equal the digit plus the outgoing carry at the next position.
    let mut delta = i32::from(carry) - i32::from(digit);
    for b in 0..bits {
        if i + b < 448 {
            delta += i32::from((k[(i + b) / 8] >> ((i + b) % 8)) & 1) << b;
        }
    }
    assert!(delta == i32::from(next) << bits);
    kani::cover!(i == 447 && carry == 1 && digit == 1);
    kani::cover!(digit == -15 && bits == 5);
}
