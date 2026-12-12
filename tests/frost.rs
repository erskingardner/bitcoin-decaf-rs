//! FROST known answers, subset properties and adversarial packages.
#![cfg(feature = "frost")]
mod common;
use bitcoin_decaf::{
    Error, PartialSignature, PublicNonce,
    frost::{PublicKeyPackage, SecretShare, Session, deal},
};
use common::*;

#[test]
fn python_transcript_and_wire_import() {
    let (public, shares) = deal(&key(23), 3, 5, &mut Fixture(31)).unwrap();
    let public =
        PublicKeyPackage::from_commitments(public.participants(), public.commitments()).unwrap();
    assert_eq!(public.threshold(), 3);
    assert_eq!(public.fingerprint().as_slice(), vector("FROST.package"));
    assert_eq!(
        public.verifying_key().to_bytes().as_slice(),
        vector("FROST.key")
    );
    for share in &shares {
        let id = share.identifier();
        assert_eq!(
            share.to_bytes().as_slice(),
            vector(&format!("FROST.share.{id}"))
        );
        assert_eq!(
            public.verifying_share(id).unwrap(),
            bitcoin_decaf::SigningKey::from_bytes(&*share.to_bytes())
                .unwrap()
                .verifying_key()
        );
    }
    let subset = [1, 3, 5].map(|id| {
        SecretShare::from_bytes(&public, id, &vector(&format!("FROST.share.{id}"))).unwrap()
    });
    let secrets = subset.each_ref().map(|s| {
        s.commit(MSG, &mut Fixture(70 + s.identifier() as u8))
            .unwrap()
    });
    let list: Vec<_> = subset
        .iter()
        .zip(&secrets)
        .map(|(s, n)| {
            let id = s.identifier();
            let wire = n.public_nonce().to_bytes();
            assert_eq!(wire.as_slice(), vector(&format!("FROST.nonce.{id}")));
            (id, PublicNonce::from_bytes(&wire).unwrap())
        })
        .collect();
    let session = Session::new(&public, &list, MSG).unwrap();
    let mut partials: Vec<_> = subset
        .iter()
        .zip(secrets)
        .map(|(s, nonce)| {
            let id = s.identifier();
            let p = session.sign(s, nonce).unwrap();
            session.verify_partial(id, &p).unwrap();
            assert_eq!(
                p.to_bytes().as_slice(),
                vector(&format!("FROST.partial.{id}"))
            );
            (id, PartialSignature::from_bytes(&p.to_bytes()).unwrap())
        })
        .collect();
    let sig = session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("FROST.signature"));
    public.verifying_key().verify(MSG, &sig).unwrap();
    assert_eq!(session.aggregate(&partials[..2]), Err(Error::InvalidCount));
    assert_eq!(
        session.verify_partial(2, &partials[0].1),
        Err(Error::InvalidParticipant)
    );
    assert_eq!(
        session.verify_partial(5, &partials[0].1),
        Err(Error::InvalidPartial(5))
    );
    partials.swap(0, 1);
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidParticipant));
    partials.swap(0, 1);
    partials[1].1 = partials[0].1;
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(3)));
}

#[test]
fn every_subset_for_two_through_five_of_five() {
    for threshold in 2..=5 {
        let (package, shares) = deal(&key(7), threshold, 5, &mut Fixture(13)).unwrap();
        for mask in 0u8..32 {
            let subset: Vec<_> = shares
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, s)| s)
                .collect();
            let msg = [threshold as u8, mask];
            let secret: Vec<_> = subset
                .iter()
                .map(|s| {
                    s.commit(&msg, &mut Fixture(s.identifier() as u8 + mask))
                        .unwrap()
                })
                .collect();
            let list: Vec<_> = subset
                .iter()
                .zip(&secret)
                .map(|(s, n)| (s.identifier(), n.public_nonce()))
                .collect();
            let session = Session::new(&package, &list, &msg);
            if mask.count_ones() < u32::from(threshold) {
                assert!(matches!(session, Err(Error::InvalidCount)));
                continue;
            }
            let session = session.unwrap();
            let partials: Vec<_> = subset
                .into_iter()
                .zip(secret)
                .map(|(s, n)| (s.identifier(), session.sign(s, n).unwrap()))
                .collect();
            let sig = session.aggregate(&partials).unwrap();
            package.verifying_key().verify(&msg, &sig).unwrap();
        }
    }
}

#[test]
fn rejects_bad_dealer_inputs_and_unverified_shares() {
    let root = key(2);
    for (t, n) in [(0, 0), (1, 3), (4, 3)] {
        assert!(matches!(
            deal(&root, t, n, &mut Fixture(0)),
            Err(Error::InvalidCount)
        ));
    }
    assert!(matches!(
        deal(&root, 2, 3, &mut Failed),
        Err(Error::Randomness)
    ));
    let (pkg, shares) = deal(&root, 2, 3, &mut Fixture(5)).unwrap();
    let s = &shares[0];
    assert!(matches!(s.commit(MSG, &mut Failed), Err(Error::Randomness)));
    assert_eq!(format!("{s:?}"), "SecretShare([REDACTED])");
    for id in [0, 4] {
        assert_eq!(
            SecretShare::from_bytes(&pkg, id, &*s.to_bytes()).unwrap_err(),
            Error::InvalidParticipant
        );
    }
    assert_eq!(
        SecretShare::from_bytes(&pkg, 2, &*s.to_bytes()).unwrap_err(),
        Error::KeyMismatch
    );
    for (bad, err) in [
        (order(), Error::InvalidScalar),
        (scalar(0), Error::ZeroScalar),
        (scalar(3), Error::KeyMismatch),
    ] {
        assert_eq!(SecretShare::from_bytes(&pkg, 1, &bad).unwrap_err(), err);
    }
    assert!(PublicKeyPackage::from_commitments(1, pkg.commitments()).is_err());
    let bad = PublicKeyPackage::from_commitments(
        2,
        &[root.verifying_key(), root.verifying_key().negate()],
    );
    assert!(matches!(bad, Err(Error::InvalidPoint)));
}

#[test]
fn rejects_bad_participant_lists_and_session_substitution() {
    let (pkg, shares) = deal(&key(2), 2, 3, &mut Fixture(0)).unwrap();
    let (other, _) = deal(&key(2), 2, 3, &mut Fixture(19)).unwrap();
    let mut rng = Fixture(27);
    let nonce = shares[0].commit(MSG, &mut rng).unwrap();
    let n = nonce.public_nonce();
    let m = shares[1].commit(MSG, &mut rng).unwrap().public_nonce();
    for (a, b) in [(0, 1), (1, 4), (1, 1), (2, 1)] {
        assert!(matches!(
            Session::new(&pkg, &[(a, n), (b, m)], MSG),
            Err(Error::InvalidParticipant)
        ));
    }
    let list = [(1, n), (2, m)];
    assert_eq!(
        Session::new(&pkg, &list, b"altered")
            .unwrap()
            .sign(&shares[0], nonce),
        Err(Error::InvalidNonce)
    );
    let session = Session::new(&pkg, &list, MSG).unwrap();
    assert_eq!(
        session.sign(&shares[0], shares[0].commit(MSG, &mut rng).unwrap()),
        Err(Error::InvalidNonce)
    );
    assert_eq!(
        session.sign(&shares[2], shares[2].commit(MSG, &mut rng).unwrap()),
        Err(Error::InvalidParticipant)
    );
    let wrong = Session::new(&other, &list, MSG).unwrap();
    assert_eq!(
        wrong.sign(&shares[0], shares[0].commit(MSG, &mut rng).unwrap()),
        Err(Error::KeyMismatch)
    );
}

#[test]
fn rejects_identity_share_even_outside_signing_subset() {
    // f(x) = 5 - x. Any holder plus the public zero at 5 can interpolate f(0).
    let c = [key(5).verifying_key(), key(1).verifying_key().negate()];
    let smaller = PublicKeyPackage::from_commitments(4, &c).unwrap();
    assert_eq!(smaller.verifying_share(4).unwrap(), key(1).verifying_key());
    assert!(matches!(
        PublicKeyPackage::from_commitments(5, &c),
        Err(Error::InvalidPoint)
    ));
}

#[test]
fn copied_nonce_pair_fails_at_the_copiers_identifier() {
    let (pkg, shares) = deal(&key(23), 2, 3, &mut Fixture(16)).unwrap();
    let secret = shares[0].commit(MSG, &mut Fixture(17)).unwrap();
    let n = secret.public_nonce();
    let session = Session::new(&pkg, &[(1, n), (3, n)], MSG).unwrap();
    let z = session.sign(&shares[0], secret).unwrap();
    assert_eq!(
        session.aggregate(&[(1, z), (3, z)]),
        Err(Error::InvalidPartial(3))
    );
}

#[test]
fn invalid_partial_names_the_signer_not_its_list_position() {
    // Signer 9 sits at list position 2, and 2 is another signer's identifier.
    let (pkg, shares) = deal(&key(23), 3, 9, &mut Fixture(33)).unwrap();
    let signers = [2, 5, 9].map(|id| &shares[id - 1]);
    let mut rng = Fixture(34);
    let nonces = signers.map(|s| s.commit(MSG, &mut rng).unwrap());
    let list: Vec<_> = signers
        .iter()
        .zip(&nonces)
        .map(|(s, n)| (s.identifier(), n.public_nonce()))
        .collect();
    let session = Session::new(&pkg, &list, MSG).unwrap();
    let mut partials: Vec<_> = signers
        .iter()
        .zip(nonces)
        .map(|(s, n)| (s.identifier(), session.sign(s, n).unwrap()))
        .collect();
    partials[2].1 = partials[0].1;
    assert_eq!(
        session.verify_partial(9, &partials[2].1),
        Err(Error::InvalidPartial(9))
    );
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(9)));
}

#[test]
fn rejects_shares_equal_up_to_sign_to_each_other_or_group_key() {
    // All coefficients and shares in these examples are nonzero.
    // A holder can supply the other scalar without solving any discrete log.
    for [a, b, c] in [
        [10, -3, 1], // f(1) = f(2) = 8
        [1, -9, 5],  // f(1) = -3 and f(2) = 3
        [10, -2, 1], // f(2) = f(0)
        [5, -11, 1], // f(1) = -f(0)
    ] {
        let commitments = [a, b, c].map(|v: i8| {
            let k = key(v.unsigned_abs()).verifying_key();
            if v < 0 { k.negate() } else { k }
        });
        assert!(
            matches!(
                PublicKeyPackage::from_commitments(3, &commitments),
                Err(Error::InvalidPoint)
            ),
            "{a} {b} {c}"
        );
    }
}

#[test]
fn sparse_multibyte_identifiers() {
    // f(x) = 1 + 2x, with ids 1 and 257 colliding if truncated to a byte.
    let package =
        PublicKeyPackage::from_commitments(257, &[key(1).verifying_key(), key(2).verifying_key()])
            .unwrap();
    let shares = [1u16, 256, 257].map(|id| {
        let mut bytes = [0; 56];
        bytes[..2].copy_from_slice(&(1 + 2 * id).to_le_bytes());
        SecretShare::from_bytes(&package, id, &bytes).unwrap()
    });
    let mut rng = Fixture(12);
    let nonces = shares
        .each_ref()
        .map(|share| share.commit(MSG, &mut rng).unwrap());
    let list: Vec<_> = shares
        .iter()
        .zip(&nonces)
        .map(|(s, n)| (s.identifier(), n.public_nonce()))
        .collect();
    let session = Session::new(&package, &list, MSG).unwrap();
    let partials: Vec<_> = shares
        .iter()
        .zip(nonces)
        .map(|(s, n)| (s.identifier(), session.sign(s, n).unwrap()))
        .collect();
    package
        .verifying_key()
        .verify(MSG, &session.aggregate(&partials).unwrap())
        .unwrap();
}
