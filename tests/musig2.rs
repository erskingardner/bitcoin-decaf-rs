//! MuSig2 transcript, round binding, and negative tests.
#![cfg(feature = "musig2")]
mod common;
use bitcoin_decaf::{
    Error, PartialSignature, PublicNonce, SecretNonce, SigningKey,
    musig2::{KeyAggContext, Session},
};
use common::*;

#[test]
fn python_transcript_with_duplicates_and_tweaks() {
    let keys = [3, 3, 9, 17].map(key);
    let public = keys.each_ref().map(SigningKey::verifying_key);
    let mut ctx = KeyAggContext::new(&public).unwrap();
    assert_eq!(
        ctx.verifying_key().to_bytes().as_slice(),
        vector("MuSig2.untweaked")
    );
    ctx.add_unvalidated_tweak(&scalar(11)).unwrap();
    ctx.add_unvalidated_tweak(&scalar(29)).unwrap();
    let pk = ctx.verifying_key();
    assert_eq!(pk.to_bytes().as_slice(), vector("MuSig2.key"));
    assert_eq!(
        ctx.add_unvalidated_tweak(&order()),
        Err(Error::InvalidScalar)
    );
    assert_eq!(ctx.verifying_key(), pk);
    let secret: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| ctx.commit(i, k, MSG, &mut Fixture(10 + i as u8)).unwrap())
        .collect();
    let nonces: Vec<_> = secret
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let wire = n.public_nonce().to_bytes();
            assert_eq!(wire.as_slice(), vector(&format!("MuSig2.nonce.{i}")));
            PublicNonce::from_bytes(&wire).unwrap()
        })
        .collect();
    let session = Session::new(&ctx, &nonces, MSG).unwrap();
    let mut partials: Vec<_> = secret
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            let p = session.sign(i, &keys[i], n).unwrap();
            let wire = p.to_bytes();
            assert_eq!(wire.as_slice(), vector(&format!("MuSig2.partial.{i}")));
            session.verify_partial(i, &p).unwrap();
            PartialSignature::from_bytes(&wire).unwrap()
        })
        .collect();
    let sig = session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("MuSig2.signature"));
    pk.verify(MSG, &sig).unwrap();
    assert_eq!(pk.verify(b"changed", &sig), Err(Error::InvalidSignature));
    assert_eq!(session.aggregate(&partials[1..]), Err(Error::InvalidCount));
    assert_eq!(
        session.verify_partial(4, &partials[0]),
        Err(Error::InvalidParticipant)
    );
    partials.swap(0, 1);
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(0)));
}

#[test]
fn python_transcript_with_258_slots_and_no_tweak() {
    // The last two slot indices need a second byte. Three copies of the first key
    // precede the second distinct one, which then recurs.
    let keys: Vec<_> = [5, 5, 5, 7, 11, 7]
        .repeat(43)
        .into_iter()
        .map(key)
        .collect();
    let public: Vec<_> = keys.iter().map(SigningKey::verifying_key).collect();
    let ctx = KeyAggContext::new(&public).unwrap();
    assert_eq!(
        ctx.verifying_key().to_bytes().as_slice(),
        vector("MuSig2.wide.key")
    );
    let secret: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| ctx.commit(i, k, MSG, &mut Fixture((10 + i) as u8)).unwrap())
        .collect();
    let nonces: Vec<_> = secret.iter().map(SecretNonce::public_nonce).collect();
    assert_eq!(
        nonces[257].to_bytes().as_slice(),
        vector("MuSig2.wide.nonce.257")
    );
    let session = Session::new(&ctx, &nonces, MSG).unwrap();
    let partials: Vec<_> = secret
        .into_iter()
        .enumerate()
        .map(|(i, n)| session.sign(i, &keys[i], n).unwrap())
        .collect();
    assert_eq!(
        partials[257].to_bytes().as_slice(),
        vector("MuSig2.wide.partial.257")
    );
    let sig = session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("MuSig2.wide.signature"));
}

#[test]
fn python_aggregates_without_a_second_key() {
    // No key differs from the first, so no coefficient is one, even for a lone signer.
    for count in [1, 3] {
        let ctx = KeyAggContext::new(&vec![key(5).verifying_key(); count]).unwrap();
        assert_eq!(
            ctx.verifying_key().to_bytes().as_slice(),
            vector(&format!("MuSig2.equal.{count}.key"))
        );
    }
}

#[test]
fn rejects_wrong_key_nonce_message_slot_and_tweak() {
    let keys = [key(1), key(2)];
    let public = keys.each_ref().map(SigningKey::verifying_key);
    assert_eq!(KeyAggContext::new(&[]).unwrap_err(), Error::InvalidCount);
    let ctx = KeyAggContext::new(&public).unwrap();
    let swapped = KeyAggContext::new(&[public[1], public[0]]).unwrap();
    assert_ne!(ctx.verifying_key(), swapped.verifying_key());
    let mut rng = Fixture(7);
    assert!(matches!(
        ctx.commit(0, &keys[1], MSG, &mut rng),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        ctx.commit(2, &keys[0], MSG, &mut rng),
        Err(Error::InvalidParticipant)
    ));
    assert!(matches!(
        ctx.commit(0, &keys[0], MSG, &mut Failed),
        Err(Error::Randomness)
    ));
    // The signer's slot keeps one of its two commitments and takes the other from slot 1.
    for replaced in [0..56, 56..112] {
        let a = ctx.commit(0, &keys[0], MSG, &mut rng).unwrap();
        let b = ctx.commit(1, &keys[1], MSG, &mut rng).unwrap();
        let mut mixed = a.public_nonce().to_bytes();
        mixed[replaced.clone()].copy_from_slice(&b.public_nonce().to_bytes()[replaced]);
        let public = [PublicNonce::from_bytes(&mixed).unwrap(), b.public_nonce()];
        let session = Session::new(&ctx, &public, MSG).unwrap();
        assert_eq!(session.sign(0, &keys[0], a), Err(Error::InvalidNonce));
    }
    for mode in 1..5 {
        let mut changed = ctx.clone();
        let a = ctx.commit(0, &keys[0], MSG, &mut rng).unwrap();
        let b = ctx.commit(1, &keys[1], MSG, &mut rng).unwrap();
        let public = [a.public_nonce(), b.public_nonce()];
        if mode == 1 {
            changed.add_unvalidated_tweak(&scalar(3)).unwrap();
        }
        let msg = if mode == 2 { b"altered" } else { MSG };
        let session = Session::new(&changed, &public, msg).unwrap();
        let index = if mode == 3 { 1 } else { 0 };
        let key = if mode == 4 { &keys[1] } else { &keys[index] };
        let error = if mode == 4 {
            Error::KeyMismatch
        } else {
            Error::InvalidNonce
        };
        assert_eq!(session.sign(index, key, a), Err(error));
    }
}

#[test]
fn session_takes_exactly_one_nonce_pair_per_key() {
    let keys = [key(1), key(2)];
    let ctx = KeyAggContext::new(&keys.each_ref().map(SigningKey::verifying_key)).unwrap();
    let pair = ctx
        .commit(0, &keys[0], MSG, &mut Fixture(7))
        .unwrap()
        .public_nonce();
    for count in [0, 1, 3] {
        assert!(
            matches!(
                Session::new(&ctx, &[pair; 3][..count], MSG),
                Err(Error::InvalidCount)
            ),
            "{count} pairs for two keys"
        );
    }
}

#[test]
fn cancelled_nonces_continue_with_the_generator_and_name_their_sender() {
    let keys = [3, 3, 9, 17].map(key);
    let mut ctx = KeyAggContext::new(&keys.each_ref().map(SigningKey::verifying_key)).unwrap();
    ctx.add_unvalidated_tweak(&scalar(11)).unwrap();
    ctx.add_unvalidated_tweak(&scalar(29)).unwrap();
    let secret: Vec<_> = (0..3)
        .map(|i| {
            ctx.commit(i, &keys[i], MSG, &mut Fixture(10 + i as u8))
                .unwrap()
        })
        .collect();
    let mut nonces: Vec<_> = secret.iter().map(SecretNonce::public_nonce).collect();
    // Slot 3 answers the other pairs with their negated sums.
    nonces.push(PublicNonce::from_bytes(&vector("MuSig2.cancelled.nonce.3")).unwrap());
    let session = Session::new(&ctx, &nonces, MSG).unwrap();
    let mut partials: Vec<_> = secret
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            let p = session.sign(i, &keys[i], n).unwrap();
            let expected = vector(&format!("MuSig2.cancelled.partial.{i}"));
            assert_eq!(p.to_bytes().as_slice(), expected);
            p
        })
        .collect();
    // Slot 3 cannot answer without the other signers' secret nonces.
    partials.push(partials[0]);
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(3)));
    // A holder of every secret can, and still obtains no signature.
    partials[3] = PartialSignature::from_bytes(&vector("MuSig2.cancelled.partial.3")).unwrap();
    assert_eq!(session.aggregate(&partials), Err(Error::InvalidSignature));
}

#[test]
fn cancelling_either_nonce_component_preserves_a_valid_session() {
    let keys = [3, 3, 9, 17].map(key);
    let mut ctx = KeyAggContext::new(&keys.each_ref().map(SigningKey::verifying_key)).unwrap();
    ctx.add_unvalidated_tweak(&scalar(40)).unwrap();
    for component in 0..2 {
        let fixture = format!("MuSig2.cancelled_component.{component}");
        let secret: Vec<_> = (0..3)
            .map(|i| {
                ctx.commit(i, &keys[i], MSG, &mut Fixture(10 + i as u8))
                    .unwrap()
            })
            .collect();
        let mut nonces: Vec<_> = secret.iter().map(SecretNonce::public_nonce).collect();
        nonces.push(PublicNonce::from_bytes(&vector(&format!("{fixture}.nonce.3"))).unwrap());
        let session = Session::new(&ctx, &nonces, MSG).unwrap();
        let mut partials: Vec<_> = secret
            .into_iter()
            .enumerate()
            .map(|(i, nonce)| session.sign(i, &keys[i], nonce).unwrap())
            .collect();
        let last = PartialSignature::from_bytes(&vector(&format!("{fixture}.partial.3"))).unwrap();
        session.verify_partial(3, &last).unwrap();
        partials.push(last);
        let signature = session.aggregate(&partials).unwrap();
        assert_eq!(
            signature.to_bytes().as_slice(),
            vector(&format!("{fixture}.signature"))
        );
        ctx.verifying_key().verify(MSG, &signature).unwrap();
    }
}

#[test]
fn repeated_first_and_second_distinct_keys() {
    let mut rng = Fixture(1);
    for repeated in [5, 7] {
        let keys = [5, 7, repeated].map(key);
        let context = KeyAggContext::new(&keys.each_ref().map(SigningKey::verifying_key)).unwrap();
        let public = context.verifying_key();
        assert_eq!(
            public.to_bytes().as_slice(),
            vector(&format!("MuSig2.repeated.{repeated}.key"))
        );
        let secret = [0, 1, 2].map(|i| context.commit(i, &keys[i], MSG, &mut rng).unwrap());
        let nonces = secret.each_ref().map(SecretNonce::public_nonce);
        let session = Session::new(&context, &nonces, MSG).unwrap();
        let partials: Vec<_> = secret
            .into_iter()
            .enumerate()
            .map(|(i, nonce)| session.sign(i, &keys[i], nonce).unwrap())
            .collect();
        let signature = session.aggregate(&partials).unwrap();
        public.verify(MSG, &signature).unwrap();
    }
}

#[test]
fn honest_sessions_of_one_to_eight_signers_yield_valid_signatures() {
    let mut rng = Fixture(1);
    for size in 1..=8 {
        let keys: Vec<_> = (1..=size).map(key).collect();
        let ctx = KeyAggContext::new(
            &keys
                .iter()
                .map(SigningKey::verifying_key)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let ns: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| ctx.commit(i, k, b"", &mut rng).unwrap())
            .collect();
        let public: Vec<_> = ns.iter().map(SecretNonce::public_nonce).collect();
        let session = Session::new(&ctx, &public, b"").unwrap();
        let parts: Vec<_> = ns
            .into_iter()
            .enumerate()
            .map(|(i, n)| session.sign(i, &keys[i], n).unwrap())
            .collect();
        ctx.verifying_key()
            .verify(b"", &session.aggregate(&parts).unwrap())
            .unwrap();
    }
}

#[test]
fn secret_nonce_is_bound_to_one_slot_of_a_repeated_key() {
    let signer = key(3);
    let ctx = KeyAggContext::new(&[signer.verifying_key(); 2]).unwrap();
    let first = ctx.commit(0, &signer, MSG, &mut Fixture(71)).unwrap();
    let second = ctx.commit(1, &signer, MSG, &mut Fixture(71)).unwrap();
    assert_eq!(format!("{first:?}"), "SecretNonce([REDACTED])");
    let a = first.public_nonce();
    let b = second.public_nonce();
    assert_ne!(a, b);
    let swapped = [b, a];
    let session = Session::new(&ctx, &swapped, MSG).unwrap();
    assert_eq!(session.sign(1, &signer, first), Err(Error::InvalidNonce));
}

#[test]
fn one_pair_and_one_response_fill_every_slot_of_a_repeated_key() {
    let signer = key(3);
    let ctx = KeyAggContext::new(&[signer.verifying_key(); 2]).unwrap();
    let secret = ctx.commit(0, &signer, MSG, &mut Fixture(71)).unwrap();
    let copied = [secret.public_nonce(); 2];
    let session = Session::new(&ctx, &copied, MSG).unwrap();
    let z = session.sign(0, &signer, secret).unwrap();
    let sig = session.aggregate(&[z, z]).unwrap();
    ctx.verifying_key().verify(MSG, &sig).unwrap();
}

#[test]
fn copied_nonce_pair_fails_at_the_copiers_slot() {
    let keys = [key(1), key(2)];
    let ctx = KeyAggContext::new(&keys.each_ref().map(SigningKey::verifying_key)).unwrap();
    let secret = ctx.commit(0, &keys[0], MSG, &mut Fixture(71)).unwrap();
    let copied = [secret.public_nonce(); 2];
    let session = Session::new(&ctx, &copied, MSG).unwrap();
    let z = session.sign(0, &keys[0], secret).unwrap();
    assert_eq!(session.aggregate(&[z, z]), Err(Error::InvalidPartial(1)));
}

#[test]
fn python_transcript_with_hashed_tweaks_and_extra_nonce_salt() {
    let keys = [3, 9].map(key);
    let public = keys.each_ref().map(SigningKey::verifying_key);
    let mut ctx = KeyAggContext::new(&public).unwrap();
    assert_eq!(
        ctx.verifying_key().to_bytes().as_slice(),
        vector("MuSig2.hashed.untweaked")
    );
    let mut swapped_order = ctx.clone();
    ctx.add_hashed_tweak(b"tapscript").unwrap();
    let after_first = ctx.verifying_key();
    ctx.add_hashed_tweak(b"epoch-1").unwrap();
    let pk = ctx.verifying_key();
    assert_eq!(pk.to_bytes().as_slice(), vector("MuSig2.hashed.key"));
    // Chained hashed tweaks bind the intermediate aggregate key, so order matters.
    swapped_order.add_hashed_tweak(b"epoch-1").unwrap();
    assert_ne!(swapped_order.verifying_key(), after_first);
    swapped_order.add_hashed_tweak(b"tapscript").unwrap();
    assert_ne!(swapped_order.verifying_key(), pk);

    let extra = b"session-42";
    let secret: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            ctx.commit_with_extra(i, k, MSG, extra, &mut Fixture(10 + i as u8))
                .unwrap()
        })
        .collect();
    // Distinct extra salt produces a distinct nonce even if the RNG stream repeats.
    let without_extra = ctx.commit(0, &keys[0], MSG, &mut Fixture(10)).unwrap();
    assert_ne!(secret[0].public_nonce(), without_extra.public_nonce());
    let nonces: Vec<_> = secret
        .iter()
        .enumerate()
        .map(|(i, n)| {
            assert_eq!(
                n.public_nonce().to_bytes().as_slice(),
                vector(&format!("MuSig2.hashed.nonce.{i}"))
            );
            n.public_nonce()
        })
        .collect();
    let session = Session::new(&ctx, &nonces, MSG).unwrap();
    let partials: Vec<_> = secret
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            let p = session.sign(i, &keys[i], n).unwrap();
            assert_eq!(
                p.to_bytes().as_slice(),
                vector(&format!("MuSig2.hashed.partial.{i}"))
            );
            p
        })
        .collect();
    let sig = session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("MuSig2.hashed.signature"));
    pk.verify(MSG, &sig).unwrap();
}

#[test]
fn sign_checked_matches_sign() {
    let keys = [key(1), key(2)];
    let pks = keys.each_ref().map(SigningKey::verifying_key);
    let ctx = KeyAggContext::new(&pks).unwrap();
    let s0 = ctx.commit(0, &keys[0], MSG, &mut Fixture(21)).unwrap();
    let s1 = ctx.commit(1, &keys[1], MSG, &mut Fixture(22)).unwrap();
    let s0_dup = ctx.commit(0, &keys[0], MSG, &mut Fixture(21)).unwrap();
    let nonces = [s0.public_nonce(), s1.public_nonce()];
    let session = Session::new(&ctx, &nonces, MSG).unwrap();
    let p0 = session.sign(0, &keys[0], s0).unwrap();
    let p0_checked = session.sign_checked(0, &keys[0], s0_dup).unwrap();
    let p1 = session.sign_checked(1, &keys[1], s1).unwrap();
    assert_eq!(p0, p0_checked);
    let sig = session.aggregate(&[p0_checked, p1]).unwrap();
    ctx.verifying_key().verify(MSG, &sig).unwrap();
    assert_eq!(ctx, ctx.clone());
    let mut tweaked = ctx.clone();
    tweaked.add_hashed_tweak(b"diff").unwrap();
    assert_ne!(ctx, tweaked);
}
