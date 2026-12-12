#![no_main]
use bitcoin_decaf::{PartialSignature, PublicNonce, Signature, SigningKey, VerifyingKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(key) = VerifyingKey::from_bytes(input) {
        assert_eq!(key.to_bytes(), input);
        // Force actual re-encoding instead of relying on the cached bytes.
        assert_eq!(key.negate().negate().to_bytes(), input);
    }
    if let Ok(key) = SigningKey::from_bytes(input) {
        assert_eq!(key.to_bytes().as_slice(), input);
    }
    if let Ok(p) = PartialSignature::from_bytes(input) {
        assert_eq!(p.to_bytes(), input);
    }
    if let Ok(n) = PublicNonce::from_bytes(input) {
        assert_eq!(n.to_bytes(), input);
    }
    if let Ok(s) = Signature::from_bytes(input) {
        assert_eq!(s.to_bytes(), input);
    }
    if input.len() < 168 {
        return;
    }
    let pk: [u8; 56] = input[..56].try_into().unwrap();
    let sig: [u8; 112] = input[56..168].try_into().unwrap();
    let message = &input[168..];
    let actual = VerifyingKey::from_bytes(&pk)
        .and_then(|k| k.verify(message, &Signature::from_bytes(&sig)?));
    assert_eq!(
        actual.is_ok(),
        bitcoin_decaf_fuzz::verify(&pk, message, &sig)
    );
});
