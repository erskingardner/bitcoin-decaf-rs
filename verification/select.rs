//! Kani checks of fixed-base and secret variable-base table selection, on
//! the 64-bit field backend. The driver adds this module to a temporary copy
//! of the crate and exposes the selectors, table entry fields and `Fe` limbs.
use crate::{
    field::Fe,
    group::{select, select_cached},
    point::{Affine, Cached},
};
use fiat_crypto::p448_solinas_64::fiat_p448_tight_field_element as Tight;

// Any limbs within the bound that every field operation returns.
fn any_fe() -> Fe {
    let limbs: [u64; 8] = kani::any();
    for limb in limbs {
        kani::assume(limb <= 1 << 56);
    }
    Fe(Tight(limbs))
}

fn signed_digit() -> i8 {
    let digit: i8 = kani::any();
    kani::assume((-8..=8).contains(&digit));
    digit
}

// For any eight entries and any digit with a table entry, compare the selected
// entry limb for limb with one chosen by plain branches.
#[kani::proof]
#[kani::unwind(10)]
fn table_selection() {
    let row: [Affine; 8] = core::array::from_fn(|_| Affine {
        x: any_fe(),
        y: any_fe(),
        xpy: any_fe(),
        dt: any_fe(),
    });
    let digit = signed_digit();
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

#[kani::proof]
#[kani::unwind(10)]
fn cached_selection() {
    let table: [Cached; 8] = core::array::from_fn(|_| Cached {
        x: any_fe(),
        y: any_fe(),
        xpy: any_fe(),
        dt: any_fe(),
        z: any_fe(),
    });
    let digit = signed_digit();
    let mut expected = Cached::IDENTITY;
    for (j, entry) in table.iter().enumerate() {
        if digit.unsigned_abs() == j as u8 + 1 {
            expected = *entry;
        }
    }
    if digit < 0 {
        expected = expected.neg();
    }
    let out = select_cached(&table, digit);
    for (a, b) in [
        (out.x, expected.x),
        (out.y, expected.y),
        (out.xpy, expected.xpy),
        (out.dt, expected.dt),
        (out.z, expected.z),
    ] {
        for i in 0..8 {
            assert!(a.0.0[i] == b.0.0[i]);
        }
    }
    kani::cover!(digit == -8);
    kani::cover!(digit == 0);
    kani::cover!(digit == 8);
}
