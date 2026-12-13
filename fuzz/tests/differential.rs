//! Test-only RustCrypto oracle isolated from the library lockfile.
use bitcoin_decaf::{
    SigningKey, VerifyingKey,
    rand_core::{TryCryptoRng, TryRng},
};
use ed448_goldilocks::{
    CompressedDecaf, DecafPoint, DecafScalar, WideDecafScalarBytes,
    elliptic_curve::ff::PrimeField,
    shake::{ExtendableOutput, Shake256, Update, XofReader},
};

struct Stream([u8; 112]);
impl TryCryptoRng for Stream {}
impl TryRng for Stream {
    type Error = core::convert::Infallible;
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.copy_from_slice(&self.0[..dst.len()]);
        Ok(())
    }
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
}

#[test]
fn rustcrypto_group_and_scalars() {
    let mut h = Shake256::default();
    h.update(b"bitcoin-decaf differential test cases");
    let mut data = h.finalize_xof();
    let mut peer = DecafScalar::ONE;
    for _ in 0..256 {
        let mut wide = WideDecafScalarBytes::default();
        data.read(&mut wide);
        let x = bitcoin_decaf_fuzz::hash_to_scalar("Decaf448-Scalar/v1/random", &[&wide]);
        let key = SigningKey::generate(&mut Stream(wide.into())).unwrap();
        assert_eq!(key.to_bytes().as_slice(), x.to_repr().as_slice());
        let expected = DecafPoint::GENERATOR * x;
        assert_eq!(key.verifying_key().to_bytes(), expected.compress().0);
        let product = key
            .verifying_key()
            .mul_tweak(peer.to_repr().as_slice())
            .unwrap();
        assert_eq!(product.to_bytes(), (expected * peer).compress().0);
        let sum = key
            .verifying_key()
            .add_tweak(peer.to_repr().as_slice())
            .unwrap();
        assert_eq!(
            sum.to_bytes(),
            (expected + DecafPoint::GENERATOR * peer).compress().0
        );
        peer = x;
        let mut bytes = [0; 56];
        data.read(&mut bytes);
        let reference = Option::<DecafPoint>::from(CompressedDecaf(bytes).decompress())
            .filter(|p| p.compress().0 == bytes && bytes != [0; 56]);
        let parsed = VerifyingKey::from_bytes(&bytes).ok();
        assert_eq!(
            parsed.map(|p| p.negate().to_bytes()),
            reference.map(|p| (-p).compress().0)
        );
    }
}

fn hex(input: &str) -> Vec<u8> {
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rustcrypto_verifier_matches_all_known_answers() {
    let mut count = 0;
    for line in include_str!("../../vectors/decaf448_schnorr_v1.csv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split(',').collect();
        let pk = hex(f[2]);
        let sig = hex(f[5]);
        let accepted = match (pk.as_slice().try_into(), sig.as_slice().try_into()) {
            (Ok(pk), Ok(sig)) => bitcoin_decaf_fuzz::verify(pk, &hex(f[4]), sig),
            _ => false,
        };
        assert_eq!(accepted, f[6] == "TRUE", "case {}", f[0]);
        count += 1;
    }
    assert_eq!(count, 21);
}

// The fuzz targets compare the library with these three functions. Their own
// expected values are the Python references' signatures and intermediate values.
#[test]
fn specification_oracle_matches_python_references() {
    let mut signed = 0;
    for line in include_str!("../../vectors/decaf448_schnorr_v1.csv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split(',').collect();
        if let Ok(secret) = hex(f[1]).as_slice().try_into() {
            let aux = hex(f[3]).try_into().unwrap();
            let signature = bitcoin_decaf_fuzz::sign(secret, &aux, &hex(f[4]));
            assert_eq!(signature.as_slice(), hex(f[5]), "case {}", f[0]);
            signed += 1;
        }
    }
    assert_eq!(signed, 6);

    // The inputs of reference/protocols.py: small scalars and counting byte streams.
    fn small<const N: usize>(k: u8) -> [u8; N] {
        core::array::from_fn(|i| if i == 0 { k } else { 0 })
    }
    fn stream<const N: usize>(start: usize) -> [u8; N] {
        core::array::from_fn(|i| (start + i) as u8)
    }
    let message = b"Decaf448\0cooperative signing";
    let vector = |name: String| {
        let line = include_str!("../../vectors/protocols_v1.txt")
            .lines()
            .find_map(|line| line.strip_prefix(&name)?.strip_prefix('='));
        hex(line.unwrap())
    };

    let musig2 = |keys: &[u8], tweaks: &[u8]| {
        let secrets: Vec<_> = keys.iter().map(|k| small(*k)).collect();
        let tweaks: Vec<_> = tweaks.iter().map(|t| small(*t)).collect();
        let random: Vec<_> = (0..keys.len()).map(|i| stream(10 + i)).collect();
        bitcoin_decaf_fuzz::musig2(&secrets, &tweaks, &random, message)
    };
    // The second has 258 slots, so its last indices need a second byte.
    for (name, keys, tweaks) in [
        ("MuSig2", vec![3, 3, 9, 17], vec![11, 29]),
        ("MuSig2.wide", [5, 5, 5, 7, 11, 7].repeat(43), vec![]),
    ] {
        let (key, signature) = musig2(&keys, &tweaks);
        assert_eq!(key.as_slice(), vector(format!("{name}.key")));
        assert_eq!(signature.as_slice(), vector(format!("{name}.signature")));
    }
    // No key differs from the first, so no coefficient is one.
    for count in [1, 3] {
        let (key, _) = musig2(&vec![5; count], &[]);
        assert_eq!(key.as_slice(), vector(format!("MuSig2.equal.{count}.key")));
    }

    // Hashed tweaks + non-empty extra salt.
    {
        let secrets = [small(3), small(9)];
        let random = [stream(10), stream(11)];
        let (key, signature) = bitcoin_decaf_fuzz::musig2_full(
            &secrets,
            &[],
            &[b"tapscript", b"epoch-1"],
            &random,
            b"session-42",
            message,
        );
        assert_eq!(key.as_slice(), vector("MuSig2.hashed.key".into()));
        assert_eq!(
            signature.as_slice(),
            vector("MuSig2.hashed.signature".into())
        );
    }

    // The second has 65535 participants and two identifiers above 255.
    let (package, signature) = bitcoin_decaf_fuzz::frost(
        &small(23),
        &[stream(31), stream(143)],
        5,
        &[1, 3, 5].map(|id| (id, stream(70 + usize::from(id)))),
        message,
    );
    assert_eq!(package.as_slice(), vector("FROST.package".into()));
    assert_eq!(signature.as_slice(), vector("FROST.signature".into()));

    let (package, signature) = bitcoin_decaf_fuzz::frost_from_coefficients(
        &[DecafScalar::from(29u16), DecafScalar::from(31u16)],
        65535,
        &[1, 256, 65535].map(|id| (id, stream(70 + usize::from(id)))),
        &[],
        message,
    );
    assert_eq!(package.as_slice(), vector("FROST.wide.package".into()));
    assert_eq!(signature.as_slice(), vector("FROST.wide.signature".into()));

    let coeffs = [
        DecafScalar::from(23u16),
        bitcoin_decaf_fuzz::hash_to_scalar("Decaf448-Scalar/v1/random", &[&stream::<112>(31)]),
        bitcoin_decaf_fuzz::hash_to_scalar("Decaf448-Scalar/v1/random", &[&stream::<112>(143)]),
    ];
    let (package, signature) = bitcoin_decaf_fuzz::frost_from_coefficients(
        &coeffs,
        5,
        &[1, 3, 5].map(|id| (id, stream(70 + usize::from(id)))),
        b"attempt-7",
        message,
    );
    assert_eq!(package.as_slice(), vector("FROST.extra.package".into()));
    assert_eq!(signature.as_slice(), vector("FROST.extra.signature".into()));
}
