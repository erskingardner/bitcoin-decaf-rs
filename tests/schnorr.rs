//! Wire compatibility, batch checks, key arithmetic and agreement.
mod common;
use bitcoin_decaf::{BatchItem, Error, Signature, SigningKey, VerifyingKey, ecdh, verify_batch};
use common::*;

#[test]
fn original_vectors() {
    let mut count = 0;
    for line in include_str!("../vectors/decaf448_schnorr_v1.csv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split(',').collect();
        let (sk, pk, aux, msg, sig) = (hex(f[1]), hex(f[2]), hex(f[3]), hex(f[4]), hex(f[5]));
        if !sk.is_empty() {
            let key = SigningKey::from_bytes(&sk).unwrap();
            assert_eq!(key.verifying_key().to_bytes().as_slice(), pk);
            if f[0] == "2" {
                assert_eq!(
                    key.sign(&msg, &mut Fixture(32))
                        .unwrap()
                        .to_bytes()
                        .as_slice(),
                    sig
                );
            }
            assert_eq!(
                key.sign_with_aux(&msg, &aux.try_into().unwrap())
                    .unwrap()
                    .to_bytes()
                    .as_slice(),
                sig
            );
        }
        let result = VerifyingKey::from_bytes(&pk)
            .and_then(|k| k.verify(&msg, &Signature::from_bytes(&sig)?));
        // A row that blames the public key fails where the key is parsed. In every
        // other failing row the signature is malformed or does not verify.
        let expected = match (f[6], f[7].starts_with("public key")) {
            ("TRUE", _) => Ok(()),
            (_, true) => Err(Error::InvalidPoint),
            (_, false) => Err(Error::InvalidSignature),
        };
        assert_eq!(result, expected, "case {}: {}", f[0], f[7]);
        count += 1;
    }
    assert_eq!(count, 21);
}

#[test]
fn verify_batches_across_pippenger_boundaries() {
    let mut rng = Fixture(37);
    let keys: Vec<_> = (1..=33).map(key).collect();
    let messages: Vec<_> = (1..=33).map(|i| vec![i as u8; i * 37]).collect();
    let public: Vec<_> = keys.iter().map(SigningKey::verifying_key).collect();
    let signatures: Vec<_> = keys
        .iter()
        .zip(&messages)
        .map(|(k, m)| k.sign(m, &mut rng).unwrap())
        .collect();
    let mut items: Vec<_> = (0..keys.len())
        .map(|i| BatchItem {
            key: &public[i],
            message: &messages[i],
            signature: &signatures[i],
        })
        .collect();
    assert_eq!(verify_batch(&[], &mut rng), Err(Error::InvalidCount));
    assert_eq!(verify_batch(&items, &mut Failed), Err(Error::Randomness));
    assert_eq!(
        verify_batch(&items[..1], &mut Failed),
        Err(Error::Randomness)
    );
    for n in [1, 2, 15, 16, 17, 31, 32, 33] {
        verify_batch(&items[..n], &mut rng).unwrap();
        items[n - 1].message = b"wrong";
        assert_eq!(
            verify_batch(&items[..n], &mut rng),
            Err(Error::InvalidSignature)
        );
        items[n - 1].message = &messages[n - 1];
    }
}

#[test]
fn verify_batches_with_repeated_keys_and_distinct_messages() {
    let keys = [key(3), key(9), key(42)];
    let public = keys.each_ref().map(SigningKey::verifying_key);
    let mut rng = Fixture(91);
    let messages: Vec<_> = (0u16..128).map(u16::to_le_bytes).collect();
    for different_keys in [1, keys.len()] {
        let signatures: Vec<_> = messages
            .iter()
            .enumerate()
            .map(|(i, msg)| keys[i % different_keys].sign(msg, &mut rng).unwrap())
            .collect();
        let mut items: Vec<_> = messages
            .iter()
            .zip(&signatures)
            .enumerate()
            .map(|(i, (message, signature))| BatchItem {
                key: &public[i % different_keys],
                message,
                signature,
            })
            .collect();
        for size in [4, 16, 64, 128] {
            verify_batch(&items[..size], &mut rng).unwrap();
            items[..size].reverse();
            verify_batch(&items[..size], &mut rng).unwrap();
            items[size - 1].message = b"wrong";
            assert_eq!(
                verify_batch(&items[..size], &mut rng),
                Err(Error::InvalidSignature),
                "{size} entries with {different_keys} distinct keys"
            );
            items[size - 1].message = &messages[0];
            items[..size].reverse();
        }
    }
}

#[test]
fn keys_tweaks_and_agreement() {
    assert_eq!(VerifyingKey::combine(&[]), Err(Error::InvalidCount));
    let mut rng = Fixture(19);
    for i in 1..=16 {
        let a = SigningKey::generate(&mut rng).unwrap();
        let b = key(i);
        let x = a.verifying_key();
        let y = b.verifying_key();
        assert_eq!(a.add_tweak(&scalar(0)).unwrap().verifying_key(), x);
        assert_eq!(x.add_tweak(&scalar(0)), Ok(x));
        assert_eq!(a.negate().verifying_key(), x.negate());
        assert_eq!(
            a.add_tweak(&scalar(i)).unwrap().verifying_key(),
            x.add_tweak(&scalar(i)).unwrap()
        );
        assert_eq!(
            a.mul_tweak(&scalar(i)).unwrap().verifying_key(),
            x.mul_tweak(&scalar(i)).unwrap()
        );
        assert_eq!(
            VerifyingKey::combine(&[x, y]).unwrap(),
            x.add_tweak(&scalar(i)).unwrap()
        );
        assert_eq!(
            VerifyingKey::combine(&[x, x.negate()]),
            Err(Error::InvalidPoint)
        );
        // A zero secret and a zero factor are reported as zero. A public key
        // tweaked onto the identity is reported as an invalid point.
        let minus_a = a.negate().to_bytes();
        assert_eq!(a.add_tweak(&*minus_a).unwrap_err(), Error::ZeroScalar);
        assert_eq!(x.add_tweak(&*minus_a), Err(Error::InvalidPoint));
        assert_eq!(a.mul_tweak(&scalar(0)).unwrap_err(), Error::ZeroScalar);
        assert_eq!(x.mul_tweak(&scalar(0)), Err(Error::ZeroScalar));
        let ea = ecdh::SecretKey::from_bytes(&*a.to_bytes()).unwrap();
        let eb = ecdh::SecretKey::from_bytes(&*b.to_bytes()).unwrap();
        let ex = ea.public_key();
        let ey = eb.public_key();
        assert_eq!(
            *ea.diffie_hellman(&ey).unwrap(),
            *eb.diffie_hellman(&ex).unwrap()
        );
        let neg_ey = ecdh::PublicKey::from_bytes(&y.negate().to_bytes()).unwrap();
        assert_ne!(
            *ea.diffie_hellman(&ey).unwrap(),
            *ea.diffie_hellman(&neg_ey).unwrap()
        );
        assert_eq!(
            SigningKey::from_bytes(&*a.to_bytes())
                .unwrap()
                .verifying_key(),
            x
        );
    }
    assert!(matches!(
        SigningKey::generate(&mut Failed),
        Err(Error::Randomness)
    ));
    assert!(matches!(
        ecdh::SecretKey::generate(&mut Failed),
        Err(Error::Randomness)
    ));
    let ecdh_gen = ecdh::SecretKey::generate(&mut rng).unwrap();
    assert_eq!(
        ecdh::SecretKey::from_bytes(&*ecdh_gen.to_bytes())
            .unwrap()
            .public_key(),
        ecdh_gen.public_key()
    );
    assert_eq!(format!("{ecdh_gen:?}"), "ecdh::SecretKey([REDACTED])");
    assert_eq!(key(1).sign(b"test", &mut Failed), Err(Error::Randomness));
    assert_eq!(format!("{:?}", key(1)), "SigningKey([REDACTED])");
}

#[test]
fn negation_and_multiplicative_tweak_boundaries() {
    let a = key(3);
    let public = a.verifying_key();
    let negated = a.negate();
    let negated_public = public.negate();
    let signature = negated.sign_with_aux(MSG, &[0; 32]).unwrap();
    negated_public.verify(MSG, &signature).unwrap();
    assert_eq!(public.verify(MSG, &signature), Err(Error::InvalidSignature));
    assert_eq!(*negated.negate().to_bytes(), *a.to_bytes());
    assert_eq!(negated_public.negate(), public);

    let mut minus_one = order();
    minus_one[0] -= 1;
    for (tweak, expected) in [(scalar(1), &a), (minus_one, &negated)] {
        let tweaked = a.mul_tweak(&tweak).unwrap();
        assert_eq!(*tweaked.to_bytes(), *expected.to_bytes());
        assert_eq!(tweaked.verifying_key(), expected.verifying_key());
        assert_eq!(public.mul_tweak(&tweak), Ok(expected.verifying_key()));
    }
}

#[test]
fn combine_single_three_and_repeated_keys() {
    let [a, b, c] = [3, 5, 7].map(|i| key(i).verifying_key());
    assert_eq!(VerifyingKey::combine(&[a]), Ok(a));
    assert_eq!(
        VerifyingKey::combine(&[a, b, c]),
        Ok(key(15).verifying_key())
    );
    assert_eq!(
        VerifyingKey::combine(&[a, b, a]),
        Ok(key(11).verifying_key())
    );
}

#[test]
fn python_arithmetic() {
    for i in 0..6 {
        let v = vector(&format!("key.{i}"));
        let sk = SigningKey::from_bytes(&v[..56]).unwrap();
        assert_eq!(sk.verifying_key().to_bytes().as_slice(), &v[56..]);
    }
    for i in 0..8 {
        let expected = vector(&format!("random.{i}"));
        let sk = SigningKey::generate(&mut Fixture(i * 19)).unwrap();
        assert_eq!(sk.to_bytes().as_slice(), &expected[..56]);
        assert_eq!(sk.verifying_key().to_bytes().as_slice(), &expected[56..]);
    }
    let a = ecdh::SecretKey::from_bytes(&vector("ecdh.a")).unwrap();
    let b = ecdh::SecretKey::from_bytes(&vector("ecdh.b")).unwrap();
    assert_eq!(
        a.diffie_hellman(&b.public_key()).unwrap().as_slice(),
        vector("ecdh")
    );
    assert_eq!(
        a.diffie_hellman(&a.public_key()).unwrap().as_slice(),
        vector("ecdh.self")
    );
}

#[test]
fn strict_wire_boundaries_and_signature_mutations() {
    let sk = key(1);
    let pk = sk.verifying_key();
    let sig = sk.sign_with_aux(MSG, &[0; 32]).unwrap();
    let mut bytes = sig.to_bytes();
    // Each parser gets an encoding it accepts, at every length but the right one.
    for n in 0..=113 {
        if n != 112 {
            assert_eq!(
                Signature::from_bytes(&resized(&bytes, n)),
                Err(Error::InvalidSignature)
            );
        }
        if n != 56 {
            let k = resized(&scalar(1), n);
            assert_eq!(
                SigningKey::from_bytes(&k).unwrap_err(),
                Error::InvalidScalar
            );
            assert_eq!(sk.add_tweak(&k).unwrap_err(), Error::InvalidScalar);
            assert_eq!(sk.mul_tweak(&k).unwrap_err(), Error::InvalidScalar);
            assert_eq!(pk.add_tweak(&k), Err(Error::InvalidScalar));
            assert_eq!(pk.mul_tweak(&k), Err(Error::InvalidScalar));
            assert_eq!(
                VerifyingKey::from_bytes(&resized(&pk.to_bytes(), n)),
                Err(Error::InvalidPoint)
            );
            assert_eq!(
                ecdh::SecretKey::from_bytes(&k).unwrap_err(),
                Error::InvalidScalar
            );
            assert_eq!(
                ecdh::PublicKey::from_bytes(&resized(&pk.to_bytes(), n)),
                Err(Error::InvalidPoint)
            );
        }
    }
    for invalid in [order(), [0xff; 56]] {
        assert_eq!(
            SigningKey::from_bytes(&invalid).unwrap_err(),
            Error::InvalidScalar
        );
        assert_eq!(
            ecdh::SecretKey::from_bytes(&invalid).unwrap_err(),
            Error::InvalidScalar
        );
        assert_eq!(pk.add_tweak(&invalid), Err(Error::InvalidScalar));
        assert_eq!(sk.mul_tweak(&invalid).unwrap_err(), Error::InvalidScalar);
        bytes[56..].copy_from_slice(&invalid);
        assert_eq!(Signature::from_bytes(&bytes), Err(Error::InvalidSignature));
    }
    assert_eq!(
        SigningKey::from_bytes(&[0; 56]).unwrap_err(),
        Error::ZeroScalar
    );
    assert_eq!(
        ecdh::SecretKey::from_bytes(&[0; 56]).unwrap_err(),
        Error::ZeroScalar
    );
    assert_eq!(VerifyingKey::from_bytes(&[0; 56]), Err(Error::InvalidPoint));
    assert_eq!(
        ecdh::PublicKey::from_bytes(&[0; 56]),
        Err(Error::InvalidPoint)
    );
    bytes[56..].fill(0);
    let zero_s = Signature::from_bytes(&bytes).unwrap();
    assert_eq!(pk.verify(MSG, &zero_s), Err(Error::InvalidSignature));
    bytes[..56].fill(0);
    assert_eq!(Signature::from_bytes(&bytes), Err(Error::InvalidSignature));
    // The field element 2 encodes a valid point. p + 2 is the same element, so a
    // parser that takes it has stopped requiring the canonical encoding.
    bytes[..56].copy_from_slice(&scalar(2));
    VerifyingKey::from_bytes(&bytes[..56]).unwrap();
    Signature::from_bytes(&bytes).unwrap();
    bytes[..56].copy_from_slice(&two_plus_p());
    assert_eq!(
        VerifyingKey::from_bytes(&bytes[..56]),
        Err(Error::InvalidPoint)
    );
    assert_eq!(Signature::from_bytes(&bytes), Err(Error::InvalidSignature));
    for i in 0..896 {
        let mut altered = sig.to_bytes();
        altered[i / 8] ^= 1 << (i % 8);
        assert_eq!(
            Signature::from_bytes(&altered).and_then(|s| pk.verify(MSG, &s)),
            Err(Error::InvalidSignature)
        );
    }
}

#[test]
fn batch_coefficients_prevent_cancelling_errors() {
    let sk = key(42);
    let pk = sk.verifying_key();
    let valid = sk.sign_with_aux(MSG, &[7; 32]).unwrap();
    let mut plus = valid.to_bytes();
    let mut minus = plus;
    plus[56] += 1;
    minus[56] -= 1;
    let plus = Signature::from_bytes(&plus).unwrap();
    let minus = Signature::from_bytes(&minus).unwrap();
    for invalid in [plus, minus] {
        assert_eq!(pk.verify(MSG, &invalid), Err(Error::InvalidSignature));
    }
    // Opposite errors cancel exactly if two positions share a coefficient.
    for (a, b) in [(0, 1), (15, 16), (1, 16), (1, 17), (17, 32)] {
        let mut items = [BatchItem {
            key: &pk,
            message: MSG,
            signature: &valid,
        }; 33];
        items[a].signature = &plus;
        items[b].signature = &minus;
        assert_eq!(
            verify_batch(&items[..=b], &mut Fixture(41)),
            Err(Error::InvalidSignature),
            "{a}, {b}"
        );
    }
    // Positions 256 apart share a coefficient if the index keeps only its low byte.
    let mut items = vec![
        BatchItem {
            key: &pk,
            message: MSG,
            signature: &valid,
        };
        258
    ];
    items[1].signature = &plus;
    items[257].signature = &minus;
    assert_eq!(
        verify_batch(&items, &mut Fixture(41)),
        Err(Error::InvalidSignature)
    );
}
