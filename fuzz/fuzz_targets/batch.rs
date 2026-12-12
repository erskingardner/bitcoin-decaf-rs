#![no_main]
use bitcoin_decaf::{BatchItem, Signature, SigningKey, verify_batch};
use bitcoin_decaf_fuzz::rng;
use libfuzzer_sys::fuzz_target;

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
    let count = 1 + usize::from(size % 13);
    let mut batch: Vec<_> = (0..count)
        .map(|i| BatchItem {
            key: &public[i % 2],
            message: msg,
            signature: &sigs[i % 2],
        })
        .collect();
    let entry = &mut batch[usize::from(*selector) % count];
    match mode % 4 {
        0 => entry.signature = &bad,
        1 => entry.key = &public[usize::from(*bit % 2)],
        2 => entry.message = input,
        _ => {}
    }
    let individual = batch
        .iter()
        .all(|i| i.key.verify(i.message, i.signature).is_ok());
    assert_eq!(verify_batch(&batch, &mut random).is_ok(), individual);
});
