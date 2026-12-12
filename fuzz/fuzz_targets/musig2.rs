#![no_main]
use bitcoin_decaf::{
    Error, PartialSignature, PublicNonce, SigningKey,
    musig2::{KeyAggContext, Session},
};
use bitcoin_decaf_fuzz::rng;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let [flags, selector, rest @ ..] = input else {
        return;
    };
    let mut random = rng(input);
    let count = 2 + usize::from(flags & 3);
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
        ctx.add_tweak(tweak).unwrap();
    }
    let mut drawn = Vec::new();
    let secret: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            drawn.push(random.peek());
            ctx.commit(i, k, rest, &mut random).unwrap()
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
        bitcoin_decaf_fuzz::musig2(&secrets, &tweaks, &drawn, rest)
    );
    ctx.verifying_key().verify(rest, &sig).unwrap();
    let mut wire = partials[i].to_bytes();
    wire[usize::from(*flags) % 55] ^= 1 << (selector % 8);
    if let Ok(altered) = PartialSignature::from_bytes(&wire) {
        partials[i] = altered;
        assert_eq!(session.aggregate(&partials), Err(Error::InvalidPartial(i)));
    }
});
