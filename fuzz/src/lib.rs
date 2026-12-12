//! Test-only shared machinery. Deterministic entropy must never reach an application.
use bitcoin_decaf::rand_core::{TryCryptoRng, TryRng};
use ed448_goldilocks::{
    CompressedDecaf, DecafPoint, DecafScalar, WideDecafScalarBytes,
    elliptic_curve::ff::PrimeField,
    shake::{ExtendableOutput, Shake256, Shake256Reader, Update, XofReader},
};

pub struct Fixture(Shake256Reader);

pub fn rng(seed: &[u8]) -> Fixture {
    let mut h = Shake256::default();
    h.update(b"bitcoin-decaf/fuzz-only");
    h.update(seed);
    Fixture(h.finalize_xof())
}

impl TryCryptoRng for Fixture {}
impl TryRng for Fixture {
    type Error = core::convert::Infallible;
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dst);
        Ok(())
    }
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.0.read(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.0.read(&mut b);
        Ok(u64::from_le_bytes(b))
    }
}

/// Separate group operations and transcript construction. Compare compressed
/// R directly, so a noncanonical R cannot pass even if a decoder reduces it.
pub fn verify(pk: &[u8; 56], message: &[u8], sig: &[u8; 112]) -> bool {
    let Some(point) = Option::<DecafPoint>::from(CompressedDecaf(*pk).decompress()) else {
        return false;
    };
    if point.compress().0 != *pk || *pk == [0; 56] || sig[..56] == [0; 56] {
        return false;
    }
    let mut repr = <DecafScalar as PrimeField>::Repr::default();
    repr.copy_from_slice(&sig[56..]);
    let Some(s) = Option::<DecafScalar>::from(DecafScalar::from_repr(repr)) else {
        return false;
    };
    let mut tag = Shake256::default();
    tag.update(b"BIP0340-Decaf448/challenge");
    let mut block = [0; 136];
    tag.finalize_xof().read(&mut block[..68]);
    block.copy_within(..68, 68);
    let mut h = Shake256::default();
    h.update(&block);
    h.update(&sig[..56]);
    h.update(pk);
    h.update(message);
    let mut wide = WideDecafScalarBytes::default();
    h.finalize_xof().read(&mut wide);
    let e = DecafScalar::from_bytes_mod_order_wide(&wide);
    (DecafPoint::GENERATOR * s - point * e).compress().0 == sig[..56]
}
