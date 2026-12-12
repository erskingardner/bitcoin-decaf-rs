//! Test shared encodings and protocol separation.
#![cfg(any(feature = "musig2", feature = "frost"))]
mod common;
use bitcoin_decaf::{Error, PartialSignature, PublicNonce};
use common::*;

#[test]
fn strict_wire_types() {
    let public = vector("FROST.nonce.1");
    assert!(PublicNonce::from_bytes(&public).is_ok());
    for length in 0..=113 {
        let mut bad = public.clone();
        bad.resize(length, 0);
        if length != 112 {
            assert_eq!(PublicNonce::from_bytes(&bad), Err(Error::InvalidPoint));
        }
        if length != 56 {
            assert!(PartialSignature::from_bytes(&bad).is_err());
        }
    }
    for index in [0, 56] {
        for invalid in [[0; 56], [255; 56]] {
            let mut bad = public.clone();
            bad[index..index + 56].copy_from_slice(&invalid);
            assert_eq!(PublicNonce::from_bytes(&bad), Err(Error::InvalidPoint));
        }
    }
    assert!(PartialSignature::from_bytes(&order()).is_err());
    assert!(PartialSignature::from_bytes(&scalar(0)).is_ok());
}

#[cfg(all(feature = "musig2", feature = "frost"))]
#[test]
fn identical_secret_message_and_entropy_are_separated_by_protocol() {
    use bitcoin_decaf::{SigningKey, frost, musig2};
    let (_, shares) = frost::deal(&key(42), 2, 3, &mut Fixture(27)).unwrap();
    let k = SigningKey::from_bytes(&*shares[0].to_bytes()).unwrap();
    let ctx = musig2::KeyAggContext::new(&[k.verifying_key()]).unwrap();
    let n = shares[0].commit(MSG, &mut Fixture(97)).unwrap();
    let m = ctx.commit(0, &k, MSG, &mut Fixture(97)).unwrap();
    assert_ne!(n.public_nonce(), m.public_nonce());
    let public = [n.public_nonce()];
    let session = musig2::Session::new(&ctx, &public, MSG).unwrap();
    assert_eq!(session.sign(0, &k, n), Err(Error::InvalidNonce));
}
