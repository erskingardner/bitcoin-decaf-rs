#![no_main]
use bitcoin_decaf::{BatchItem, Signature, SigningKey, verify_batch};
use bitcoin_decaf_fuzz::rng;
use ed448_goldilocks::{DecafScalar, elliptic_curve::ff::PrimeField};
use libfuzzer_sys::fuzz_target;

// The same signature with a known error added to its response.
fn shift(signature: &Signature, error: DecafScalar) -> Signature {
    let mut bytes = signature.to_bytes();
    let mut repr = <DecafScalar as PrimeField>::Repr::default();
    repr.copy_from_slice(&bytes[56..]);
    let s = DecafScalar::from_repr(repr).unwrap() + error;
    bytes[56..].copy_from_slice(&s.to_repr());
    Signature::from_bytes(&bytes).unwrap()
}

fuzz_target!(|input: &[u8]| {
    let [size, mode, selector, bit, msg @ ..] = input else {
        return;
    };
    let mut random = rng(input);
    let keys = [
        SigningKey::generate(&mut random).unwrap(),
        SigningKey::generate(&mut random).unwrap(),
    ];
    let public = keys.each_ref().map(SigningKey::verifying_key);
    let sigs = keys.each_ref().map(|k| k.sign(msg, &mut random).unwrap());
    let mut bad = sigs[0].to_bytes();
    bad[56 + usize::from(selector % 55)] ^= 1 << (bit % 8);
    let Ok(bad) = Signature::from_bytes(&bad) else {
        return;
    };
    // Up to 24 entries produces up to 25 MSM terms, spanning Pippenger widths 4 and 5.
    let count = 1 + usize::from(size % 24);
    let (first, second) = (usize::from(*selector) % count, usize::from(*bit) % count);
    // Errors of +x and -y for x and y from 1 to 4. They cancel when the two
    // coefficients are in the ratio y to x: equal ones when x = y, otherwise a
    // predictable pair such as 1 and 2.
    let plus = shift(&sigs[first % 2], DecafScalar::from(1 + mode / 5 % 4));
    let minus = shift(&sigs[second % 2], -DecafScalar::from(1 + mode / 20 % 4));
    let mut batch: Vec<_> = (0..count)
        .map(|i| BatchItem {
            key: &public[i % 2],
            message: msg,
            signature: &sigs[i % 2],
        })
        .collect();
    match mode % 5 {
        0 => batch[first].signature = &bad,
        1 => batch[first].key = &public[usize::from(*bit % 2)],
        2 => batch[first].message = input,
        3 => {
            batch[first].signature = &plus;
            batch[second].signature = &minus;
        }
        _ => {}
    }
    let individual = batch
        .iter()
        .all(|i| i.key.verify(i.message, i.signature).is_ok());
    assert_eq!(verify_batch(&batch, &mut random).is_ok(), individual);
});
