//! Memcheck harness for the exact internal arithmetic sources. Keep the
//! Valgrind client assembly and test-only access out of the library.
#![allow(dead_code)]
use bitcoin_decaf::Error;
use core::hint::black_box;
#[path = "../../src/field.rs"]
mod field;
#[path = "../../src/group.rs"]
mod group;
#[path = "../../src/hash.rs"]
mod hash;
#[path = "../../src/point.rs"]
mod point;
#[path = "../../src/recoding.rs"]
mod recoding;
#[path = "../../src/scalar.rs"]
mod scalar;
#[path = "../../src/table.rs"]
mod table;
mod valgrind;

/// A copy of `value` whose bytes memcheck treats as secret (undefined).
///
/// Only used on plain-data types (scalars, field elements, byte arrays): a tainted pointer
/// would make every access through it an error.
fn secret<T: Copy>(value: T) -> T {
    let mut slot = black_box(value);
    valgrind::make_undefined(core::ptr::from_mut(&mut slot).cast::<u8>(), size_of::<T>());
    slot
}

/// Declassify a whole value: the operation that produced it is over and it is public now.
fn public<T>(mut value: T) -> T {
    valgrind::make_defined(core::ptr::from_mut(&mut value).cast::<u8>(), size_of::<T>());
    value
}

fn check<const N: usize>(name: &str, data: [u8; 112], op: impl Fn([u8; 112]) -> [u8; N]) {
    let expected = op(black_box(data));
    let before = valgrind::error_count();
    let actual = public(op(secret(data)));
    assert_eq!(expected, actual, "{name} result");
    assert_eq!(
        before,
        valgrind::error_count(),
        "secret-dependent branch or index in {name}"
    );
}

fn main() {
    assert!(valgrind::is_running(), "run under Linux Valgrind Memcheck");
    // Positive control. This report is expected and proves taint is active.
    let before = valgrind::error_count();
    let index = secret(black_box(2usize));
    black_box(black_box([0u8, 1, 2, 3])[index]);
    assert!(valgrind::error_count() > before, "silent positive control");
    eprintln!("End of intentional positive control. All following checks must be clean.");
    let peer = group::mul_base(&hash::scalar(b"test", &[b"peer"]));
    for input in [
        [0; 112],
        [255; 112],
        core::array::from_fn(|i| (i * 37) as u8),
    ] {
        check("wide reduction", input, |b| {
            scalar::bytes(&scalar::reduce(&b))
        });
        check("fixed base", input, |b| {
            group::mul_base(&scalar::reduce(&b)).encode()
        });
        check("variable base", input, |b| {
            group::mul_secret(&scalar::reduce(&b), &peer).encode()
        });
        check("nonce derivation", input, |b| {
            scalar::bytes(&hash::scalar(b"BIP0340-Decaf448/nonce", &[&b, b"message"]))
        });
        check("response arithmetic", input, |b| {
            let d = scalar::reduce(&b);
            let k = hash::scalar(b"first", &[&b]);
            let t = hash::scalar(b"second", &[&b]);
            // k + t * public + challenge * d, with the library's in-place steps.
            let mut z = hash::scalar(b"public", &[]);
            scalar::mul_assign(&mut z, &t);
            scalar::add_assign(&mut z, &k);
            let mut share = hash::scalar(b"challenge", &[]);
            scalar::mul_assign(&mut share, &d);
            scalar::add_assign(&mut z, &share);
            scalar::bytes(&z)
        });
    }
    println!("Passed 15 secret arithmetic checks");
}
