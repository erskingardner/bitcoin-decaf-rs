#![no_main]
use bitcoin_decaf::{
    Error, SigningKey,
    frost::{SecretShare, Session, deal},
};
use bitcoin_decaf_fuzz::rng;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let [size, threshold, mask, mode, payload @ ..] = input else {
        return;
    };
    let mut random = rng(input);
    // Range 2..=8 fits the 8-bit participant mask and reaches PARTIAL_BATCH_THRESHOLD (7).
    let n = 2 + u16::from((size & 0x7f) % 7);
    let t = 2 + u16::from(*threshold) % (n - 1);
    let (extra, msg): (&[u8], &[u8]) = if size & 0x80 != 0 {
        payload.split_at(usize::from(*mode) % (payload.len() + 1))
    } else {
        (&[], payload)
    };
    let key = SigningKey::generate(&mut random).unwrap();
    // The dealer draws 112 bytes for each of its t - 1 <= 7 random coefficients.
    let dealer: [u8; 7 * 112] = random.peek();
    let (pkg, shares) = deal(&key, t, n, &mut random).unwrap();
    let i = usize::from(*mode) % shares.len();
    let wrong = shares[(i + 1) % shares.len()].identifier();
    assert!(matches!(
        SecretShare::from_bytes(&pkg, wrong, &*shares[i].to_bytes()),
        Err(Error::KeyMismatch)
    ));
    let chosen: Vec<_> = shares
        .iter()
        .enumerate()
        .filter(|(j, _)| mask & (1 << j) != 0)
        .map(|(_, s)| s)
        .collect();
    let mut drawn = Vec::new();
    let secrets: Vec<_> = chosen
        .iter()
        .map(|s| {
            drawn.push((s.identifier(), random.peek()));
            s.commit_with_extra(msg, extra, &mut random).unwrap()
        })
        .collect();
    let mut list: Vec<_> = chosen
        .iter()
        .zip(&secrets)
        .map(|(s, n)| (s.identifier(), n.public_nonce()))
        .collect();
    if chosen.len() < usize::from(t) {
        assert!(matches!(
            Session::new(&pkg, &list, msg),
            Err(Error::InvalidCount)
        ));
        return;
    }
    let slot = usize::from(*mode) % chosen.len();
    let next = (slot + 1) % chosen.len();
    let original = list[slot];
    list[slot].0 = list[next].0;
    assert!(matches!(
        Session::new(&pkg, &list, msg),
        Err(Error::InvalidParticipant)
    ));
    list[slot] = original;
    let session = Session::new(&pkg, &list, msg).unwrap();
    let mut parts: Vec<_> = chosen
        .iter()
        .zip(secrets)
        .map(|(s, n)| (s.identifier(), session.sign(s, n).unwrap()))
        .collect();
    let sig = session.aggregate(&parts).unwrap();
    assert_eq!(
        (pkg.fingerprint(), sig.to_bytes()),
        bitcoin_decaf_fuzz::frost_with_extra(
            &key.to_bytes(),
            &dealer.as_chunks().0[..usize::from(t) - 1],
            n,
            &drawn,
            extra,
            msg
        )
    );
    key.verifying_key().verify(msg, &sig).unwrap();
    let last = parts.len() - 1;
    let last_id = parts[last].0;
    parts[last].0 = last_id.wrapping_add(1);
    assert_eq!(session.aggregate(&parts), Err(Error::InvalidParticipant));
    parts[last].0 = last_id;
    parts[slot].1 = parts[next].1;
    assert_eq!(
        session.aggregate(&parts),
        Err(Error::InvalidPartial(usize::from(parts[slot].0)))
    );
    if slot < last {
        parts[last].0 = last_id.wrapping_add(1);
        assert_eq!(
            session.aggregate(&parts),
            Err(Error::InvalidPartial(usize::from(parts[slot].0)))
        );
    }
});
