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
        let x = DecafScalar::from_bytes_mod_order_wide(&wide);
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

#[test]
fn rustcrypto_verifier_matches_all_known_answers() {
    fn hex(input: &str) -> Vec<u8> {
        (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect()
    }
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
