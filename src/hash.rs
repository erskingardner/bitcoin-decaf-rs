//! Tagged SHAKE256. Two 68-byte tag digests absorb exactly one rate block.
use crate::scalar::{self, Scalar};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

pub fn tagged(tag: &[u8]) -> Shake256 {
    let mut prefix = [0; 68];
    let mut h = Shake256::default();
    h.update(tag);
    h.finalize_xof().read(&mut prefix);
    let mut h = Shake256::default();
    h.update(&prefix);
    h.update(&prefix);
    h
}

pub fn hash<const N: usize>(tag: &[u8], parts: &[&[u8]]) -> [u8; N] {
    let mut h = tagged(tag);
    for part in parts {
        h.update(part);
    }
    finish(h)
}

pub fn finish<const N: usize>(h: Shake256) -> [u8; N] {
    let mut out = [0; N];
    h.finalize_xof().read(&mut out);
    out
}

pub fn scalar(tag: &[u8], parts: &[&[u8]]) -> Scalar {
    scalar::reduce(&Zeroizing::new(hash(tag, parts)))
}
