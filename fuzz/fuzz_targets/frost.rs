#![no_main]
use bitcoin_decaf::{
    Error, SigningKey,
    frost::{SecretShare, Session, deal},
};
use bitcoin_decaf_fuzz::rng;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let [size, threshold, mask, mode, msg @ ..] = input else {
        return;
    };
    let mut random = rng(input);
    let n = 2 + u16::from(size % 5);
    let t = 2 + u16::from(*threshold) % (n - 1);
    let key = SigningKey::generate(&mut random).unwrap();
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
    let secrets: Vec<_> = chosen
        .iter()
        .map(|s| s.commit(msg, &mut random).unwrap())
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
    key.verifying_key().verify(msg, &sig).unwrap();
    assert!(bitcoin_decaf_fuzz::verify(
        &key.verifying_key().to_bytes(),
        msg,
        &sig.to_bytes()
    ));
    parts[slot].1 = parts[next].1;
    assert_eq!(
        session.aggregate(&parts),
        Err(Error::InvalidPartial(usize::from(parts[slot].0)))
    );
});
