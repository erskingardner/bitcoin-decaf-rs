#![no_main]
use bitcoin_decaf::{Signature, SigningKey, VerifyingKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if input.len() < 88 {
        return;
    }
    let mut secret: [u8; 56] = input[..56].try_into().unwrap();
    secret[55] &= 63;
    let Ok(key) = SigningKey::from_bytes(&secret) else {
        return;
    };
    let msg = &input[88..];
    let aux = input[56..88].try_into().unwrap();
    let sig = key.sign_with_aux(msg, aux).unwrap();
    let public = VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    public
        .verify(msg, &Signature::from_bytes(&sig.to_bytes()).unwrap())
        .unwrap();
    assert!(bitcoin_decaf_fuzz::verify(
        &public.to_bytes(),
        msg,
        &sig.to_bytes()
    ));
    assert!(public.negate().verify(msg, &sig).is_err());
    let doubled = key.add_tweak(&secret).unwrap();
    assert_eq!(
        doubled.verifying_key(),
        VerifyingKey::combine(&[public, public]).unwrap()
    );
});
