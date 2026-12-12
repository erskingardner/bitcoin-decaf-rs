//! Kani check of fixed-base table selection in the library's group module, on
//! the 64-bit field backend. The driver adds this module to a temporary copy
//! of the crate and makes `select`, the fields of `Affine` and the limbs of
//! `Fe` visible to it. Nothing else differs from the library source.
use crate::{field::Fe, group::select, point::Affine};
use fiat_crypto::p448_solinas_64::fiat_p448_tight_field_element as Tight;

// Any limbs within the bound that every field operation returns.
fn any_fe() -> Fe {
    let limbs: [u64; 8] = kani::any();
    for limb in limbs {
        kani::assume(limb <= 1 << 56);
    }
    Fe(Tight(limbs))
}

// For any eight entries and any digit with a table entry, compare the selected
// entry limb for limb with one chosen by plain branches.
#[kani::proof]
#[kani::unwind(9)]
fn table_selection() {
    let row: [Affine; 8] = core::array::from_fn(|_| Affine {
        x: any_fe(),
        y: any_fe(),
        xpy: any_fe(),
        dt: any_fe(),
    });
    let digit: i8 = kani::any();
    kani::assume((-8..=8).contains(&digit));
    let mut expected = Affine::IDENTITY;
    for j in 0..8 {
        if digit.unsigned_abs() == j as u8 + 1 {
            expected = row[j];
        }
    }
    if digit < 0 {
        expected = expected.neg();
    }
    let out = select(&row, digit);
    for (a, b) in [
        (out.x, expected.x),
        (out.y, expected.y),
        (out.xpy, expected.xpy),
        (out.dt, expected.dt),
    ] {
        for i in 0..8 {
            assert!(a.0.0[i] == b.0.0[i]);
        }
    }
    kani::cover!(digit == -8);
    kani::cover!(digit == 0);
    kani::cover!(digit == 8);
}
