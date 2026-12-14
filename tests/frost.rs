//! FROST known answers, subset properties and adversarial packages.
#![cfg(feature = "frost")]
mod common;
use bitcoin_decaf::{
    Error, PartialSignature, PublicNonce, SigningKey,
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
fn python_transcript_with_two_byte_count_and_identifiers() {
    // f(x) = 29 + 31x for 65535 participants, signed by three. The count and
    // two of the signers' identifiers need a second byte.
    let commitments = [29, 31].map(|k| key(k).verifying_key());
    let public = PublicKeyPackage::from_commitments(u16::MAX, &commitments).unwrap();
    assert_eq!(public.participants(), u16::MAX);
    assert_eq!(
        public.fingerprint().as_slice(),
        vector("FROST.wide.package")
    );
    assert_eq!(
        public.verifying_key().to_bytes().as_slice(),
        vector("FROST.wide.key")
    );
    let subset = [1, 256, u16::MAX].map(|id| {
        SecretShare::from_bytes(&public, id, &vector(&format!("FROST.wide.share.{id}"))).unwrap()
    });
    let secrets = subset.each_ref().map(|s| {
        s.commit(MSG, &mut Fixture(70u8.wrapping_add(s.identifier() as u8)))
            .unwrap()
    });
    let list: Vec<_> = subset
        .iter()
        .zip(&secrets)
        .map(|(s, n)| {
            let id = s.identifier();
            let nonce = n.public_nonce();
            assert_eq!(
                nonce.to_bytes().as_slice(),
                vector(&format!("FROST.wide.nonce.{id}"))
            );
            (id, nonce)
        })
        .collect();
    let session = Session::new(&public, &list, MSG).unwrap();
    let partials: Vec<_> = subset
        .iter()
        .zip(secrets)
        .map(|(s, nonce)| {
            let id = s.identifier();
            let p = session.sign(s, nonce).unwrap();
            session.verify_partial(id, &p).unwrap();
            assert_eq!(
                p.to_bytes().as_slice(),
                vector(&format!("FROST.wide.partial.{id}"))
            );
            (id, p)
        })
        .collect();
    let sig = session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("FROST.wide.signature"));
    public.verifying_key().verify(MSG, &sig).unwrap();
}

#[test]
fn two_of_two_signing_and_share_bounds() {
    let mut rng = Fixture(13);
    let (package, shares) = deal(&key(7), 2, 2, &mut rng).unwrap();
    assert_eq!(package.threshold(), 2);
    assert_eq!(package.participants(), 2);
    for id in [0, package.participants() + 1] {
        assert_eq!(package.verifying_share(id), Err(Error::InvalidParticipant));
    }

    let nonces: Vec<_> = shares
        .iter()
        .map(|share| share.commit(MSG, &mut rng).unwrap())
        .collect();
    let list: Vec<_> = shares
        .iter()
        .zip(&nonces)
        .map(|(share, nonce)| (share.identifier(), nonce.public_nonce()))
        .collect();
    let session = Session::new(&package, &list, MSG).unwrap();
    let partials: Vec<_> = shares
        .iter()
        .zip(nonces)
        .map(|(share, nonce)| (share.identifier(), session.sign(share, nonce).unwrap()))
        .collect();
    package
        .verifying_key()
        .verify(MSG, &session.aggregate(&partials).unwrap())
        .unwrap();
}

#[test]
fn seventeen_of_twenty_signing() {
    let mut rng = Fixture(13);
    let (package, shares) = deal(&key(7), 17, 20, &mut rng).unwrap();
    let signers = &shares[3..];
    let nonces: Vec<_> = signers
        .iter()
        .map(|share| share.commit(MSG, &mut rng).unwrap())
        .collect();
    let commitments: Vec<_> = signers
        .iter()
        .zip(&nonces)
        .map(|(share, nonce)| (share.identifier(), nonce.public_nonce()))
        .collect();
    let session = Session::new(&package, &commitments, MSG).unwrap();
    let partials: Vec<_> = signers
        .iter()
        .zip(nonces)
        .map(|(share, nonce)| (share.identifier(), session.sign(share, nonce).unwrap()))
        .collect();
    let signature = session.aggregate(&partials).unwrap();
    package.verifying_key().verify(MSG, &signature).unwrap();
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
    // The valid share itself is refused once a byte follows it.
    assert_eq!(
        SecretShare::from_bytes(&pkg, 1, &resized(&*s.to_bytes(), 57)).unwrap_err(),
        Error::InvalidScalar
    );
    // Package import checks the counts and nothing else: a threshold in 2..=n.
    for (n, threshold) in [(1, 2), (3, 0), (3, 1)] {
        assert_eq!(
            PublicKeyPackage::from_commitments(n, &pkg.commitments()[..threshold]).unwrap_err(),
            Error::InvalidCount
        );
    }
}

#[test]
fn dealer_rejects_a_zero_share() {
    // The key is minus the dealer's one draw a, so f(x) = a*x - a vanishes at identifier one.
    let key = SigningKey::generate(&mut Fixture(40)).unwrap().negate();
    assert_eq!(
        deal(&key, 2, 3, &mut Fixture(40)).unwrap_err(),
        Error::ZeroScalar
    );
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
fn identity_share_is_rejected_at_use_not_at_import() {
    // f(x) = 5 - x. Import evaluates no shares, so it accepts the package.
    // Identifier 5 has no key, and a session must not take it as a signer.
    let c = [key(5).verifying_key(), key(1).verifying_key().negate()];
    let package = PublicKeyPackage::from_commitments(5, &c).unwrap();
    assert_eq!(package.verifying_share(4).unwrap(), key(1).verifying_key());
    assert_eq!(package.verifying_share(5), Err(Error::InvalidPoint));
    let four = SecretShare::from_bytes(&package, 4, &scalar(1)).unwrap();
    let n = four.commit(MSG, &mut Fixture(9)).unwrap().public_nonce();
    assert!(matches!(
        Session::new(&package, &[(4, n), (5, n)], MSG),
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

#[test]
fn python_transcript_with_extra_nonce_salt() {
    let (public, shares) = deal(&key(23), 3, 5, &mut Fixture(31)).unwrap();
    let subset = [&shares[0], &shares[2], &shares[4]];
    let extra = b"attempt-7";
    let secrets = subset.map(|s| {
        s.commit_with_extra(MSG, extra, &mut Fixture(70 + s.identifier() as u8))
            .unwrap()
    });
    // Distinct extra salt separates retries even when RNG output repeats on the same message.
    let without_extra = subset[0].commit(MSG, &mut Fixture(71)).unwrap();
    assert_ne!(secrets[0].public_nonce(), without_extra.public_nonce());
    let list: Vec<_> = subset
        .iter()
        .zip(&secrets)
        .map(|(s, n)| {
            let id = s.identifier();
            assert_eq!(
                n.public_nonce().to_bytes().as_slice(),
                vector(&format!("FROST.extra.nonce.{id}"))
            );
            (id, n.public_nonce())
        })
        .collect();
    let session = Session::new(&public, &list, MSG).unwrap();
    let partials: Vec<_> = subset
        .iter()
        .zip(secrets)
        .map(|(s, nonce)| {
            let id = s.identifier();
            let p = session.sign(s, nonce).unwrap();
            assert_eq!(
                p.to_bytes().as_slice(),
                vector(&format!("FROST.extra.partial.{id}"))
            );
            (id, p)
        })
        .collect();
    let sig = session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("FROST.extra.signature"));
    public.verifying_key().verify(MSG, &sig).unwrap();
}

#[test]
fn sign_checked_matches_sign() {
    let (public, shares) = deal(&key(23), 2, 3, &mut Fixture(31)).unwrap();
    let s0 = shares[0].commit(MSG, &mut Fixture(41)).unwrap();
    let s1 = shares[2].commit(MSG, &mut Fixture(42)).unwrap();
    let s0_dup = shares[0].commit(MSG, &mut Fixture(41)).unwrap();
    let list = [
        (shares[0].identifier(), s0.public_nonce()),
        (shares[2].identifier(), s1.public_nonce()),
    ];
    let session = Session::new(&public, &list, MSG).unwrap();
    let p0 = session.sign(&shares[0], s0).unwrap();
    let p0_checked = session.sign_checked(&shares[0], s0_dup).unwrap();
    let p1 = session.sign_checked(&shares[2], s1).unwrap();
    assert_eq!(p0, p0_checked);
    let sig = session
        .aggregate(&[
            (shares[0].identifier(), p0_checked),
            (shares[2].identifier(), p1),
        ])
        .unwrap();
    public.verifying_key().verify(MSG, &sig).unwrap();
}

#[test]
fn late_identifier_mismatch_batches_earlier_partials_with_same_precedence() {
    let (pkg, shares) = deal(&key(23), 8, 8, &mut Fixture(50)).unwrap();
    assert_eq!(pkg, pkg.clone());
    assert_ne!(
        pkg,
        PublicKeyPackage::from_commitments(9, pkg.commitments()).unwrap()
    );
    let mut rng = Fixture(51);
    let nonces: Vec<_> = shares
        .iter()
        .map(|s| s.commit(MSG, &mut rng).unwrap())
        .collect();
    let list: Vec<_> = shares
        .iter()
        .zip(&nonces)
        .map(|(s, n)| (s.identifier(), n.public_nonce()))
        .collect();
    let session = Session::new(&pkg, &list, MSG).unwrap();
    let mut partials: Vec<_> = shares
        .iter()
        .zip(nonces)
        .map(|(s, n)| (s.identifier(), session.sign(s, n).unwrap()))
        .collect();
    // Corrupt the last identifier so the preceding 7 valid partials hit the batched path.
    partials[7].0 = 9;
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidParticipant));
    // An invalid partial in the batched prefix still takes precedence over the late mismatch.
    partials[2].1 = partials[0].1;
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(3)));
}
