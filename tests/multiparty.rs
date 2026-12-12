//! Test shared encodings and protocol separation.
#![cfg(any(feature = "musig2", feature = "frost"))]
mod common;
use bitcoin_decaf::{Error, PartialSignature, PublicNonce};
use common::*;

#[test]
fn strict_wire_types() {
    let public = vector("FROST.nonce.1");
    assert!(PublicNonce::from_bytes(&public).is_ok());
    // Each parser gets an encoding it accepts, at every length but the right one.
    for length in 0..=113 {
        if length != 112 {
            assert_eq!(
                PublicNonce::from_bytes(&resized(&public, length)),
                Err(Error::InvalidPoint)
            );
        }
        if length != 56 {
            assert_eq!(
                PartialSignature::from_bytes(&resized(&scalar(1), length)),
                Err(Error::InvalidScalar)
            );
        }
    }
    for index in [0, 56] {
        let with_half = |half: [u8; 56]| {
            let mut bytes = public.clone();
            bytes[index..index + 56].copy_from_slice(&half);
            PublicNonce::from_bytes(&bytes)
        };
        // The field element 2 encodes a valid point, so p + 2 is refused only for
        // being a second encoding of it.
        with_half(scalar(2)).unwrap();
        for invalid in [[0; 56], [255; 56], two_plus_p()] {
            assert_eq!(with_half(invalid), Err(Error::InvalidPoint));
        }
    }
    assert_eq!(
        PartialSignature::from_bytes(&order()),
        Err(Error::InvalidScalar)
    );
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
