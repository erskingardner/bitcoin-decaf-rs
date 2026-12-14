//! `GF(p)`, `p = 2^448 - 2^224 - 1`, using 8 56-bit limbs on 64-bit targets and
//! 16 28-bit limbs on 32-bit targets.
//!
//! Field elements are tightly carried by default. Addition and subtraction can defer the
//! carry when their results go directly into multiplication or squaring.

#[cfg(target_pointer_width = "32")]
use fiat_crypto::p448_solinas_32 as p448;
#[cfg(not(target_pointer_width = "32"))]
use fiat_crypto::p448_solinas_64 as p448;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
const LIMBS: usize = if cfg!(target_pointer_width = "32") {
    16
} else {
    8
};
use p448::{
    fiat_p448_add, fiat_p448_carry, fiat_p448_carry_mul, fiat_p448_carry_square,
    fiat_p448_from_bytes, fiat_p448_loose_field_element as Loose, fiat_p448_opp, fiat_p448_relax,
    fiat_p448_sub, fiat_p448_tight_field_element as Tight, fiat_p448_to_bytes,
};

/// A field element.
#[derive(Clone, Copy)]
pub struct Fe(Tight);

/// An uncarried field element ready for multiplication or squaring.
pub struct LooseFe(Loose);

impl LooseFe {
    #[inline(never)]
    pub const fn mul(&self, rhs: &Self) -> Fe {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry_mul(&mut out, &self.0, &rhs.0);
        Fe(out)
    }

    #[inline(never)]
    pub fn square(&self) -> Fe {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry_square(&mut out, &self.0);
        Fe(out)
    }
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

impl Fe {
    pub const ZERO: Self = Self(Tight([0; LIMBS]));
    pub const ONE: Self = Self::from_u64(1);

    /// A small constant.
    pub const fn from_u64(v: u64) -> Self {
        let mut b = [0u8; 56];
        let le = v.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            b[i] = le[i];
            i += 1;
        }
        Self::from_bytes_unchecked(&b)
    }

    /// A constant from 112 little-endian hex digits.
    pub const fn from_hex_le(h: &str) -> Self {
        let h = h.as_bytes();
        assert!(h.len() == 112);
        let mut b = [0u8; 56];
        let mut i = 0;
        while i < 56 {
            b[i] = (hex_nibble(h[2 * i]) << 4) | hex_nibble(h[2 * i + 1]);
            i += 1;
        }
        Self::from_bytes_unchecked(&b)
    }

    const fn from_bytes_unchecked(b: &[u8; 56]) -> Self {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_from_bytes(&mut out, b);
        Self(out)
    }

    /// Decode 56 little-endian bytes, rejecting values `>= p`.
    pub fn from_bytes_canonical(b: &[u8; 56]) -> Option<Self> {
        let fe = Self::from_bytes_unchecked(b);
        bool::from(fe.encode().ct_eq(b)).then_some(fe)
    }

    /// The canonical 56-byte little-endian encoding.
    #[inline(never)]
    pub fn encode(&self) -> [u8; 56] {
        let mut out = [0u8; 56];
        fiat_p448_to_bytes(&mut out, &self.0);
        out
    }

    #[inline(always)]
    pub const fn mul(&self, rhs: &Self) -> Self {
        self.relax().mul(&rhs.relax())
    }

    #[inline(always)]
    pub fn square(&self) -> Self {
        self.relax().square()
    }

    /// `self^(2^n)`.
    #[inline(never)]
    pub fn sqn(&self, n: u32) -> Self {
        let mut x = *self;
        for _ in 0..n {
            x = x.square();
        }
        x
    }

    #[inline(always)]
    const fn carry(a: &Loose) -> Self {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry(&mut out, a);
        Self(out)
    }

    #[inline(always)]
    pub const fn add(&self, rhs: &Self) -> Self {
        Self::carry(&self.add_loose(rhs).0)
    }

    #[inline(always)]
    pub fn sub(&self, rhs: &Self) -> Self {
        Self::carry(&self.sub_loose(rhs).0)
    }

    #[inline(always)]
    pub const fn relax(&self) -> LooseFe {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_relax(&mut out, &self.0);
        LooseFe(out)
    }

    #[inline(always)]
    pub const fn add_loose(&self, rhs: &Self) -> LooseFe {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_add(&mut out, &self.0, &rhs.0);
        LooseFe(out)
    }

    #[inline(always)]
    pub fn sub_loose(&self, rhs: &Self) -> LooseFe {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_sub(&mut out, &self.0, &rhs.0);
        LooseFe(out)
    }

    #[inline(always)]
    pub fn neg(&self) -> Self {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_opp(&mut out, &self.0);
        Self::carry(&out)
    }

    /// RFC 9496 `IS_NEGATIVE`: the canonical value is odd.
    pub fn is_negative(&self) -> Choice {
        Choice::from(self.encode()[0] & 1)
    }

    pub fn is_zero(&self) -> Choice {
        self.encode().ct_eq(&[0u8; 56])
    }

    /// RFC 9496 `CT_ABS`.
    pub fn abs(&self) -> Self {
        Self::conditional_select(self, &self.neg(), self.is_negative())
    }

    /// `self^((p - 3) / 4)`. The exponent is 223 one bits, a zero, then 222 one bits.
    pub fn pow_p_minus_3_div_4(&self) -> Self {
        // `x_k = self^(2^k - 1)`; `x_{a+b} = x_a^(2^b) * x_b`.
        let x1 = *self;
        let x2 = x1.square().mul(&x1);
        let x3 = x2.square().mul(&x1);
        let x6 = x3.sqn(3).mul(&x3);
        let x12 = x6.sqn(6).mul(&x6);
        let x24 = x12.sqn(12).mul(&x12);
        let x48 = x24.sqn(24).mul(&x24);
        let x96 = x48.sqn(48).mul(&x48);
        let x192 = x96.sqn(96).mul(&x96);
        let x216 = x192.sqn(24).mul(&x24);
        let x222 = x216.sqn(6).mul(&x6);
        let x223 = x222.square().mul(&x1);
        x223.sqn(223).mul(&x222)
    }

    /// RFC 9496 `SQRT_RATIO_M1(u, v)` (section 5.2): `(was_square, |sqrt(u / v)|)`.
    pub fn sqrt_ratio_m1(u: &Self, v: &Self) -> (Choice, Self) {
        let r = u.mul(&u.mul(v).pow_p_minus_3_div_4());
        let check = v.mul(&r.square());
        (check.ct_eq(u), r.abs())
    }

    /// Inversion by Fermat (`self^(p - 2)`): the fixed chain above, two squarings and one
    /// multiplication. Test only.
    #[cfg(test)]
    pub fn invert(&self) -> Self {
        // p - 2 = (p - 3) / 4 * 4 + 1.
        self.pow_p_minus_3_div_4().sqn(2).mul(self)
    }
}

impl ConstantTimeEq for Fe {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.sub(other).is_zero()
    }
}

impl ConditionallySelectable for Fe {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let choice = Choice::from(choice.unwrap_u8());
        let mut out = [0; LIMBS];
        let mut i = 0;
        while i < LIMBS {
            out[i] = ConditionallySelectable::conditional_select(&a.0.0[i], &b.0.0[i], choice);
            i += 1;
        }
        Self(Tight(out))
    }
}

impl zeroize::Zeroize for Fe {
    fn zeroize(&mut self) {
        self.0.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_and_sqrt() {
        let x = Fe::from_u64(123_456_789);
        assert!(bool::from(x.mul(&x.invert()).ct_eq(&Fe::ONE)));
        let sq = x.square();
        let (ok, r) = Fe::sqrt_ratio_m1(&sq, &Fe::ONE);
        assert!(bool::from(ok));
        assert!(bool::from(r.square().ct_eq(&sq)));
        assert!(!bool::from(r.is_negative()));
        // -1 is a non-square because p = 3 (mod 4).
        let (ok, _) = Fe::sqrt_ratio_m1(&Fe::ONE.neg(), &Fe::ONE);
        assert!(!bool::from(ok));
    }

    #[test]
    fn sqrt_ratio_m1_zero_inputs() {
        for (u, v, was_square) in [
            (Fe::ZERO, Fe::ZERO, true),
            (Fe::ZERO, Fe::ONE, true),
            (Fe::ONE, Fe::ZERO, false),
        ] {
            let (ok, r) = Fe::sqrt_ratio_m1(&u, &v);
            assert_eq!(bool::from(ok), was_square);
            assert!(bool::from(r.is_zero()));
        }
    }

    #[test]
    fn canonical_decoding() {
        let mut p = [0xffu8; 56];
        p[28] = 0xfe;
        assert!(Fe::from_bytes_canonical(&p).is_none());
        p[0] = 0xfe;
        assert!(Fe::from_bytes_canonical(&p).is_some());
    }

    #[test]
    fn ct_eq_handles_unreduced_and_distinct_values() {
        let mut p_bytes = [0xffu8; 56];
        p_bytes[28] = 0xfe;
        let unreduced_zero = Fe::from_bytes_unchecked(&p_bytes);
        let p_minus_1 = Fe::ZERO.sub(&Fe::ONE);

        for x in [Fe::ZERO, Fe::ONE, p_minus_1, Fe::from_u64(123_456_789)] {
            assert!(bool::from(x.ct_eq(&x)));
            assert!(bool::from(x.ct_eq(&x.neg().neg())));
            assert!(bool::from(x.ct_eq(&x.add(&unreduced_zero))));
            assert!(!bool::from(x.ct_eq(&x.add(&Fe::ONE))));
            assert_eq!(bool::from(x.ct_eq(&Fe::ZERO)), bool::from(x.is_zero()));
        }
        assert!(bool::from(unreduced_zero.ct_eq(&Fe::ZERO)));
        assert!(bool::from(Fe::ZERO.ct_eq(&unreduced_zero)));
    }

    #[test]
    fn zeroize_clears_every_limb() {
        let mut x = Fe::from_bytes_unchecked(&[0xa5; 56]);
        assert!(x.0.0.iter().all(|&limb| limb != 0));
        zeroize::Zeroize::zeroize(&mut x);
        assert_eq!(x.0.0, [0; LIMBS]);
    }
}
