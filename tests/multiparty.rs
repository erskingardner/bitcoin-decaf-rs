//! Test shared encodings and protocol separation.
#![cfg(any(feature = "musig2", feature = "frost"))]
mod common;
use bitcoin_decaf::{Error, PartialSignature, PublicNonce};
use common::*;
use crypto_bigint::U448;

fn cancelling_errors(first: PartialSignature, second: PartialSignature) -> [PartialSignature; 2] {
    let order = U448::from_le_slice(&order());
    let first = U448::from_le_slice(&first.to_bytes()).wrapping_add(&U448::ONE);
    let second = U448::from_le_slice(&second.to_bytes());
    let first = if first == order { U448::ZERO } else { first };
    let second = if second == U448::ZERO { order } else { second }.wrapping_sub(&U448::ONE);
    [first, second].map(|z| PartialSignature::from_bytes(&z.to_le_bytes()).unwrap())
}

#[cfg(feature = "musig2")]
#[test]
fn musig2_aggregate_rejects_cancelling_partial_errors_in_slot_order() {
    use bitcoin_decaf::{
        SecretNonce, SigningKey,
        musig2::{KeyAggContext, Session},
    };

    for count in [2, 5, 10, 20] {
        let keys: Vec<_> = (1..=count as u8).map(key).collect();
        let public: Vec<_> = keys.iter().map(SigningKey::verifying_key).collect();
        let mut ctx = KeyAggContext::new(&public).unwrap();
        ctx.add_unvalidated_tweak(&scalar(42)).unwrap();
        let secrets: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| ctx.commit(i, k, MSG, &mut Fixture(10 + i as u8)).unwrap())
            .collect();
        let nonces: Vec<_> = secrets.iter().map(SecretNonce::public_nonce).collect();
        let session = Session::new(&ctx, &nonces, MSG).unwrap();
        let partials: Vec<_> = keys
            .iter()
            .zip(secrets)
            .enumerate()
            .map(|(i, (k, nonce))| session.sign(i, k, nonce).unwrap())
            .collect();
        let signature = session.aggregate(&partials).unwrap();
        ctx.verifying_key().verify(MSG, &signature).unwrap();

        for first in [0, count - 2] {
            let mut bad = partials.clone();
            [bad[first], bad[first + 1]] = cancelling_errors(partials[first], partials[first + 1]);
            assert_eq!(session.aggregate(&bad), Err(Error::InvalidPartial(first)));
        }
    }
}

#[cfg(feature = "frost")]
#[test]
fn frost_aggregate_rejects_cancelling_partial_errors_in_identifier_order() {
    use bitcoin_decaf::frost::{Session, deal};

    for count in [2, 5, 10, 20] {
        let (package, shares) = deal(&key(23), count, 2 * count, &mut Fixture(31)).unwrap();
        // Use sparse identifiers to distinguish a signer identifier from its slot.
        let signers: Vec<_> = shares.iter().skip(1).step_by(2).collect();
        let secrets: Vec<_> = signers
            .iter()
            .map(|s| {
                s.commit(MSG, &mut Fixture(70 + s.identifier() as u8))
                    .unwrap()
            })
            .collect();
        let nonces: Vec<_> = signers
            .iter()
            .zip(&secrets)
            .map(|(share, nonce)| (share.identifier(), nonce.public_nonce()))
            .collect();
        let session = Session::new(&package, &nonces, MSG).unwrap();
        let partials: Vec<_> = signers
            .iter()
            .zip(secrets)
            .map(|(share, nonce)| (share.identifier(), session.sign(share, nonce).unwrap()))
            .collect();
        let signature = session.aggregate(&partials).unwrap();
        package.verifying_key().verify(MSG, &signature).unwrap();

        for first in [0, partials.len() - 2] {
            let mut bad = partials.clone();
            [bad[first].1, bad[first + 1].1] =
                cancelling_errors(partials[first].1, partials[first + 1].1);
            let first_id = usize::from(bad[first].0);
            assert_eq!(
                session.aggregate(&bad),
                Err(Error::InvalidPartial(first_id))
            );
            // A later wrong identifier must not hide an earlier invalid response.
            bad[first + 1].0 = bad[first].0;
            assert_eq!(
                session.aggregate(&bad),
                Err(Error::InvalidPartial(first_id))
            );
            bad[first].1 = partials[first].1;
            assert_eq!(session.aggregate(&bad), Err(Error::InvalidParticipant));
        }
    }
}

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
