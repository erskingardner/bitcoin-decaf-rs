#![no_main]
use bitcoin_decaf::{
    Error, PartialSignature, PublicNonce, SigningKey,
    musig2::{AggNonce, KeyAggContext, PreNonce, Session},
};
use bitcoin_decaf_fuzz::rng;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let [flags, selector, rest @ ..] = input else {
        return;
    };
    let mut random = rng(input);
    // Range 2..=9 so sessions reach PARTIAL_BATCH_THRESHOLD (7).
    let count = 2 + usize::from(flags & 3) + if flags & 128 != 0 { 4 } else { 0 };
    let mut keys: Vec<_> = (0..count)
        .map(|_| SigningKey::generate(&mut random).unwrap())
        .collect();
    if flags & 4 != 0 {
        keys[1] = SigningKey::from_bytes(&*keys[0].to_bytes()).unwrap();
    }
    let mut ctx = KeyAggContext::new(
        &keys
            .iter()
            .map(SigningKey::verifying_key)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let tweaks: Vec<_> = (0..((flags >> 3) & 3))
        .map(|_| *SigningKey::generate(&mut random).unwrap().to_bytes())
        .collect();
    for tweak in &tweaks {
        ctx.add_unvalidated_tweak(tweak).unwrap();
    }
    let hashed_tweaks: [&[u8]; 1] = [rest];
    let use_hashed = flags & 32 != 0;
    if use_hashed {
        ctx.add_hashed_tweak(rest).unwrap();
    }
    let extra: &[u8] = if flags & 64 != 0 { rest } else { &[] };
    let mut drawn = Vec::new();
    let secret: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            drawn.push(random.peek());
            ctx.commit_with_extra(i, k, rest, extra, &mut random)
                .unwrap()
        })
        .collect();
    let public: Vec<_> = secret
        .iter()
        .map(|s| PublicNonce::from_bytes(&s.public_nonce().to_bytes()).unwrap())
        .collect();
    let i = usize::from(*selector) % count;
    let session = Session::new(&ctx, &public, rest).unwrap();
    let mut partials: Vec<_> = secret
        .into_iter()
        .enumerate()
        .map(|(slot, n)| session.sign(slot, &keys[slot], n).unwrap())
        .collect();
    let sig = session.aggregate(&partials).unwrap();
    let secrets: Vec<_> = keys.iter().map(|k| *k.to_bytes()).collect();
    assert_eq!(
        (ctx.verifying_key().to_bytes(), sig.to_bytes()),
        bitcoin_decaf_fuzz::musig2_full(
            &secrets,
            &tweaks,
            if use_hashed { &hashed_tweaks } else { &[] },
            &drawn,
            extra,
            rest
        )
    );
    ctx.verifying_key().verify(rest, &sig).unwrap();
    let mut wire = partials[i].to_bytes();
    wire[usize::from(*flags) % 55] ^= 1 << (selector % 8);
    if let Ok(altered) = PartialSignature::from_bytes(&wire) {
        partials[i] = altered;
        assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(i)));
    }

    // Exercise PreNonce, AggNonce wire round-trip, Session::from_agg_nonce, and
    // stateless deterministic last-signer in a mixed session.
    let mut mixed_pub = Vec::with_capacity(count);
    let mut pre_nonces = Vec::with_capacity(count - 1);
    for (slot, k) in keys[..count - 1].iter().enumerate() {
        let group_opt = (slot % 2 == 0).then_some(&ctx);
        let pre = PreNonce::generate_with_extra(k, group_opt, extra, &mut random).unwrap();
        mixed_pub.push(pre.public_nonce());
        pre_nonces.push(pre);
    }
    let agg_other = AggNonce::new(&mixed_pub).unwrap();
    let agg_other = AggNonce::from_bytes(&agg_other.to_bytes()).unwrap();
    let mut det_aux = [0u8; 32];
    if flags & 16 != 0 {
        det_aux = random.peek();
    }
    let last_slot = count - 1;
    let (det_pub, det_partial) = ctx
        .deterministic_sign_with_aux_checked(last_slot, &keys[last_slot], agg_other, rest, &det_aux)
        .unwrap();
    mixed_pub.push(det_pub);
    let full_agg =
        AggNonce::from_bytes(&agg_other.add(&AggNonce::from(det_pub)).to_bytes()).unwrap();
    let agg_session = Session::from_agg_nonce(&ctx, full_agg, rest).unwrap();
    let mut mixed_partials: Vec<_> = pre_nonces
        .into_iter()
        .enumerate()
        .map(|(slot, pre)| {
            let p = agg_session
                .sign_precommitted_checked(slot, &keys[slot], pre)
                .unwrap();
            agg_session
                .verify_partial_with_nonce(slot, &mixed_pub[slot], &p)
                .unwrap();
            p
        })
        .collect();
    agg_session
        .verify_partial_with_nonce(last_slot, &det_pub, &det_partial)
        .unwrap();
    mixed_partials.push(det_partial);
    let coord_session = Session::new(&ctx, &mixed_pub, rest).unwrap();
    assert_eq!(coord_session.agg_nonce(), full_agg);
    assert_eq!(coord_session.final_nonce(), agg_session.final_nonce());
    let mixed_sig = coord_session.aggregate(&mixed_partials).unwrap();
    ctx.verifying_key().verify(rest, &mixed_sig).unwrap();
});
