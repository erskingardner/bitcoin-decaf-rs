//! MuSig2 transcript, round binding, and negative tests.
#![cfg(feature = "musig2")]
mod common;
use bitcoin_decaf::{
    Error, PartialSignature, PublicNonce, SecretNonce, SigningKey,
    musig2::{AggNonce, KeyAggContext, PreNonce, Session},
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

#[test]
fn agg_nonce_wire_format_and_from_agg_nonce_session() {
    assert_eq!(AggNonce::new(&[]), Err(Error::InvalidCount));
    assert_eq!(AggNonce::from_bytes(&[0; 111]), Err(Error::InvalidPoint));
    assert_eq!(AggNonce::from_bytes(&[0; 113]), Err(Error::InvalidPoint));
    // Identity components are valid in AggNonce (unlike PublicNonce).
    let id = AggNonce::from_bytes(&[0; 112]).unwrap();
    assert_eq!(id, AggNonce::IDENTITY);
    assert_eq!(id.to_bytes(), [0; 112]);
    assert_eq!(PublicNonce::from_bytes(&[0; 112]), Err(Error::InvalidPoint));

    // Reject non-canonical (>= p), negative LSB, and non-square in either half.
    let mut p = [0xffu8; 56];
    p[28] = 0xfe;
    let mut odd_zero = [0u8; 56];
    odd_zero[0] = 1;
    let mut bad_half = [0u8; 112];
    for bad in [&p, &odd_zero] {
        bad_half[..56].copy_from_slice(bad);
        bad_half[56..].fill(0);
        assert_eq!(AggNonce::from_bytes(&bad_half), Err(Error::InvalidPoint));
        bad_half[..56].fill(0);
        bad_half[56..].copy_from_slice(bad);
        assert_eq!(AggNonce::from_bytes(&bad_half), Err(Error::InvalidPoint));
    }

    let keys = [key(3), key(9), key(17)];
    let pks = keys.each_ref().map(SigningKey::verifying_key);
    let ctx = KeyAggContext::new(&pks).unwrap();
    let secrets = [0, 1, 2].map(|i| {
        ctx.commit(i, &keys[i], MSG, &mut Fixture(10 + i as u8))
            .unwrap()
    });
    let pubnonces = secrets.each_ref().map(SecretNonce::public_nonce);

    let agg = AggNonce::new(&pubnonces).unwrap();
    let agg_step = AggNonce::from(pubnonces[0])
        .add(&AggNonce::from(pubnonces[1]))
        .add(&AggNonce::from(pubnonces[2]));
    assert_eq!(agg, agg_step);
    assert_eq!(agg.add(&AggNonce::IDENTITY), agg);
    assert_eq!(AggNonce::from_bytes(&agg.to_bytes()).unwrap(), agg);

    let full_session = Session::new(&ctx, &pubnonces, MSG).unwrap();
    let agg_session = Session::from_agg_nonce(&ctx, agg, MSG).unwrap();
    assert_eq!(full_session.agg_nonce(), agg);
    assert_eq!(agg_session.agg_nonce(), agg);
    assert_eq!(full_session.final_nonce(), agg_session.final_nonce());

    // Sign via the 112-byte AggNonce session without the full pubnonce slice.
    let partials: Vec<_> = secrets
        .into_iter()
        .enumerate()
        .map(|(i, sn)| {
            let p = if i == 0 {
                agg_session.sign_checked(i, &keys[i], sn).unwrap()
            } else {
                agg_session.sign(i, &keys[i], sn).unwrap()
            };
            agg_session
                .verify_partial_with_nonce(i, &pubnonces[i], &p)
                .unwrap();
            p
        })
        .collect();

    // AggNonce-only sessions reject slot-indexed verify_partial and aggregate.
    assert_eq!(
        agg_session.verify_partial(0, &partials[0]),
        Err(Error::InvalidNonce)
    );
    assert_eq!(agg_session.aggregate(&partials), Err(Error::InvalidNonce));

    // Coordinator aggregates with the full list and verifies the final signature.
    let sig = full_session.aggregate(&partials).unwrap();
    ctx.verifying_key().verify(MSG, &sig).unwrap();

    // Identity AggNonce continues with R = G.
    let cancelled = Session::from_agg_nonce(&ctx, AggNonce::IDENTITY, MSG).unwrap();
    assert_eq!(
        cancelled.final_nonce(),
        SigningKey::from_bytes(&scalar(1)).unwrap().verifying_key()
    );
}

#[test]
fn python_precommitted_nonces_and_agg_nonce_session() {
    let keys = [3, 9, 17].map(key);
    let pks = keys.each_ref().map(SigningKey::verifying_key);
    let ctx = KeyAggContext::new(&pks).unwrap();
    assert_eq!(
        ctx.verifying_key().to_bytes().as_slice(),
        vector("MuSig2.pre.key")
    );

    let pre0 = PreNonce::generate(&keys[0], &mut Fixture(40)).unwrap();
    let pre1 =
        PreNonce::generate_with_extra(&keys[1], Some(&ctx), b"pool-1", &mut Fixture(41)).unwrap();
    let sn2 = ctx.commit(2, &keys[2], MSG, &mut Fixture(42)).unwrap();
    assert_eq!(format!("{pre0:?}"), "PreNonce([REDACTED])");

    let pubnonces = [pre0.public_nonce(), pre1.public_nonce(), sn2.public_nonce()];
    for (i, pn) in pubnonces.iter().enumerate() {
        assert_eq!(
            pn.to_bytes().as_slice(),
            vector(&format!("MuSig2.pre.nonce.{i}"))
        );
    }

    let agg = AggNonce::new(&pubnonces).unwrap();
    assert_eq!(agg.to_bytes().as_slice(), vector("MuSig2.pre.aggnonce"));

    // Signers only need the 112-byte AggNonce.
    let signer_session = Session::from_agg_nonce(&ctx, agg, MSG).unwrap();
    let p0 = signer_session.sign_precommitted(0, &keys[0], pre0).unwrap();
    let p1 = signer_session
        .sign_precommitted_checked(1, &keys[1], pre1)
        .unwrap();
    let p2 = signer_session.sign(2, &keys[2], sn2).unwrap();
    let partials = [p0, p1, p2];
    for (i, p) in partials.iter().enumerate() {
        assert_eq!(
            p.to_bytes().as_slice(),
            vector(&format!("MuSig2.pre.partial.{i}"))
        );
    }

    let coord_session = Session::new(&ctx, &pubnonces, MSG).unwrap();
    let sig = coord_session.aggregate(&partials).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), vector("MuSig2.pre.signature"));
    ctx.verifying_key().verify(MSG, &sig).unwrap();
}

#[test]
fn precommitted_nonce_rejects_wrong_key_group_tweak_and_slot_nonce() {
    let keys = [key(1), key(2)];
    let outsider = key(99);
    let pks = keys.each_ref().map(SigningKey::verifying_key);
    let ctx = KeyAggContext::new(&pks).unwrap();

    assert!(matches!(
        PreNonce::generate_with_extra(&outsider, Some(&ctx), b"", &mut Fixture(1)),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        PreNonce::generate(&keys[0], &mut Failed),
        Err(Error::Randomness)
    ));

    // Group-bound PreNonce rejects a tweaked or different KeyAggContext.
    let bound =
        PreNonce::generate_with_extra(&keys[0], Some(&ctx), b"tag", &mut Fixture(2)).unwrap();
    let other = PreNonce::generate(&keys[1], &mut Fixture(3)).unwrap();
    let pubnonces = [bound.public_nonce(), other.public_nonce()];
    let mut tweaked = ctx.clone();
    tweaked.add_hashed_tweak(b"tap").unwrap();
    let tweaked_session = Session::new(&tweaked, &pubnonces, MSG).unwrap();
    assert_eq!(
        tweaked_session.sign_precommitted(0, &keys[0], bound),
        Err(Error::InvalidNonce)
    );
    // Unbound PreNonce succeeds even on the tweaked context and any message.
    let p1 = tweaked_session
        .sign_precommitted_checked(1, &keys[1], other)
        .unwrap();
    tweaked_session.verify_partial(1, &p1).unwrap();

    // Wrong signer key vs slot, wrong signer vs PreNonce, and wrong slot nonce.
    let pre_a = PreNonce::generate(&keys[0], &mut Fixture(4)).unwrap();
    let pre_b = PreNonce::generate(&keys[1], &mut Fixture(5)).unwrap();
    let pair_nonces = [pre_a.public_nonce(), pre_b.public_nonce()];
    let session = Session::new(&ctx, &pair_nonces, MSG).unwrap();
    assert_eq!(
        session.sign_precommitted(0, &keys[1], pre_a),
        Err(Error::KeyMismatch)
    );
    let pre_for_1 = PreNonce::generate(&keys[1], &mut Fixture(6)).unwrap();
    assert_eq!(
        session.sign_precommitted(0, &keys[0], pre_for_1),
        Err(Error::InvalidNonce)
    );
    let mismatched_pub = PreNonce::generate(&keys[0], &mut Fixture(7)).unwrap();
    assert_eq!(
        session.sign_precommitted(0, &keys[0], mismatched_pub),
        Err(Error::InvalidNonce)
    );
}

#[test]
fn python_deterministic_last_signer_and_hedging() {
    let keys = [3, 9, 17].map(key);
    let pks = keys.each_ref().map(SigningKey::verifying_key);
    let mut ctx = KeyAggContext::new(&pks).unwrap();
    ctx.add_hashed_tweak(b"taproot").unwrap();
    assert_eq!(
        ctx.verifying_key().to_bytes().as_slice(),
        vector("MuSig2.det.key")
    );

    let aux_hedged: [u8; 32] = core::array::from_fn(|i| (90 + i) as u8);
    for (prefix, aux) in [("MuSig2.det", [0u8; 32]), ("MuSig2.det_hedged", aux_hedged)] {
        let s0 = ctx.commit(0, &keys[0], MSG, &mut Fixture(50)).unwrap();
        let s1 = ctx.commit(1, &keys[1], MSG, &mut Fixture(51)).unwrap();
        let agg_other = AggNonce::new(&[s0.public_nonce(), s1.public_nonce()]).unwrap();
        assert_eq!(
            agg_other.to_bytes().as_slice(),
            vector(&format!("{prefix}.agg_other"))
        );

        let (pn2, p2) = ctx
            .deterministic_sign_with_aux(2, &keys[2], agg_other, MSG, &aux)
            .unwrap();
        let (pn2_chk, p2_chk) = ctx
            .deterministic_sign_with_aux_checked(2, &keys[2], agg_other, MSG, &aux)
            .unwrap();
        assert_eq!((pn2, p2), (pn2_chk, p2_chk));
        assert_eq!(
            pn2.to_bytes().as_slice(),
            vector(&format!("{prefix}.nonce.2"))
        );
        assert_eq!(
            p2.to_bytes().as_slice(),
            vector(&format!("{prefix}.partial.2"))
        );

        let all_nonces = [s0.public_nonce(), s1.public_nonce(), pn2];
        let session = Session::new(&ctx, &all_nonces, MSG).unwrap();
        let p0 = session.sign(0, &keys[0], s0).unwrap();
        let p1 = session.sign(1, &keys[1], s1).unwrap();
        let sig = session.aggregate(&[p0, p1, p2]).unwrap();
        assert_eq!(
            sig.to_bytes().as_slice(),
            vector(&format!("{prefix}.signature"))
        );
        ctx.verifying_key().verify(MSG, &sig).unwrap();
    }

    // Hedging with RNG matches explicit aux; different aux/msg/other-nonce produce distinct nonces.
    let (pn_rng, p_rng) = ctx
        .deterministic_sign(2, &keys[2], AggNonce::IDENTITY, MSG, &mut Fixture(90))
        .unwrap();
    let (pn_rng_chk, p_rng_chk) = ctx
        .deterministic_sign_checked(2, &keys[2], AggNonce::IDENTITY, MSG, &mut Fixture(90))
        .unwrap();
    let (pn_aux, p_aux) = ctx
        .deterministic_sign_with_aux(2, &keys[2], AggNonce::IDENTITY, MSG, &aux_hedged)
        .unwrap();
    assert_eq!((pn_rng, p_rng), (pn_rng_chk, p_rng_chk));
    assert_eq!((pn_rng, p_rng), (pn_aux, p_aux));
    let (pn_zero, _) = ctx
        .deterministic_sign_with_aux(2, &keys[2], AggNonce::IDENTITY, MSG, &[0; 32])
        .unwrap();
    assert_ne!(pn_rng, pn_zero);
    let (pn_msg, _) = ctx
        .deterministic_sign_with_aux(2, &keys[2], AggNonce::IDENTITY, b"other", &[0; 32])
        .unwrap();
    assert_ne!(pn_zero, pn_msg);

    // 1-of-1 stateless deterministic signing with AggNonce::IDENTITY.
    let solo_ctx = KeyAggContext::new(&[pks[0]]).unwrap();
    let (solo_pn, solo_p) = solo_ctx
        .deterministic_sign_checked(0, &keys[0], AggNonce::IDENTITY, MSG, &mut Fixture(1))
        .unwrap();
    let solo_nonces = [solo_pn];
    let solo_session = Session::new(&solo_ctx, &solo_nonces, MSG).unwrap();
    let solo_sig = solo_session.aggregate(&[solo_p]).unwrap();
    solo_ctx.verifying_key().verify(MSG, &solo_sig).unwrap();

    // Error paths.
    assert_eq!(
        ctx.deterministic_sign_with_aux(2, &keys[0], AggNonce::IDENTITY, MSG, &[0; 32]),
        Err(Error::KeyMismatch)
    );
    assert_eq!(
        ctx.deterministic_sign_with_aux(3, &keys[2], AggNonce::IDENTITY, MSG, &[0; 32]),
        Err(Error::InvalidParticipant)
    );
    assert_eq!(
        ctx.deterministic_sign(2, &keys[2], AggNonce::IDENTITY, MSG, &mut Failed),
        Err(Error::Randomness)
    );
}
