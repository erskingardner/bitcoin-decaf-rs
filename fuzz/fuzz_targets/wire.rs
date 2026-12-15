#![no_main]
use bitcoin_decaf::{
    PartialSignature, PublicNonce, Signature, SigningKey, VerifyingKey, ecdh, musig2::AggNonce,
};
use bitcoin_decaf_fuzz::{point, point_or_identity, scalar, verify};
use ed448_goldilocks::DecafScalar;
use libfuzzer_sys::fuzz_target;

// Every parser accepts exactly what the RustCrypto decoders accept, and what
// it accepts encodes back to the same bytes.
fn parse(input: &[u8]) {
    let key = VerifyingKey::from_bytes(input);
    assert_eq!(key.is_ok(), point(input).is_some());
    if let Ok(key) = key {
        assert_eq!(key.to_bytes(), input);
        // Force actual re-encoding instead of relying on the cached bytes.
        assert_eq!(key.negate().negate().to_bytes(), input);
    }
    let ecdh_pub = ecdh::PublicKey::from_bytes(input);
    assert_eq!(ecdh_pub.is_ok(), point(input).is_some());
    if let Ok(pub_key) = ecdh_pub {
        assert_eq!(pub_key.to_bytes(), input);
    }
    let secret = SigningKey::from_bytes(input);
    let nonzero = scalar(input).is_some_and(|x| x != DecafScalar::ZERO);
    assert_eq!(secret.is_ok(), nonzero);
    if let Ok(key) = secret {
        assert_eq!(key.to_bytes().as_slice(), input);
    }
    let ecdh_sec = ecdh::SecretKey::from_bytes(input);
    assert_eq!(ecdh_sec.is_ok(), nonzero);
    if let Ok(sec_key) = ecdh_sec {
        assert_eq!(sec_key.to_bytes().as_slice(), input);
    }
    let partial = PartialSignature::from_bytes(input);
    assert_eq!(partial.is_ok(), scalar(input).is_some());
    if let Ok(p) = partial {
        assert_eq!(p.to_bytes(), input);
    }
    let halves = (input.len() == 112).then(|| input.split_at(56));
    let nonce = PublicNonce::from_bytes(input);
    assert_eq!(
        nonce.is_ok(),
        halves.is_some_and(|(d, e)| point(d).is_some() && point(e).is_some())
    );
    if let Ok(n) = nonce {
        assert_eq!(n.to_bytes(), input);
    }
    let agg_nonce = AggNonce::from_bytes(input);
    assert_eq!(
        agg_nonce.is_ok(),
        halves
            .is_some_and(|(d, e)| point_or_identity(d).is_some() && point_or_identity(e).is_some())
    );
    if let Ok(a) = agg_nonce {
        assert_eq!(a.to_bytes(), input);
    }
    let signature = Signature::from_bytes(input);
    assert_eq!(
        signature.is_ok(),
        halves.is_some_and(|(r, s)| point(r).is_some() && scalar(s).is_some())
    );
    if let Ok(s) = signature {
        assert_eq!(s.to_bytes(), input);
    }
}

fuzz_target!(|input: &[u8]| {
    parse(input);
    if input.len() < 168 {
        return;
    }
    let pk: [u8; 56] = input[..56].try_into().unwrap();
    let sig: [u8; 112] = input[56..168].try_into().unwrap();
    let message = &input[168..];
    parse(&pk);
    parse(&sig);
    let actual = VerifyingKey::from_bytes(&pk)
        .and_then(|k| k.verify(message, &Signature::from_bytes(&sig)?));
    assert_eq!(actual.is_ok(), verify(&pk, message, &sig));
});
