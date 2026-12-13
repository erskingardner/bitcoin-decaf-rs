//! decaf448 group elements on edwards448 (`x^2 + y^2 = 1 + d x^2 y^2`, `d = -39081`), over the
//! fiat-crypto field in [`super::field`].
//!
//! Internally a point is in extended coordinates `(X : Y : Z : T)`, `x = X/Z`, `y = Y/Z`,
//! `T = XY/Z`. The formulas are Hisil-Wong-Carter-Dawson 2008 for `a = 1`. Addition is complete
//! on edwards448 because `d` is not a square, and doubling never involves `d`, so neither has
//! exceptional cases. Encoding, decoding and equality follow RFC 9496 section 5.3.
//!
//! Costs, in field multiplications (M) and squarings (S):
//!
//! | operation | cost |
//! |---|---|
//! | doubling, extended -> extended | 4S + 4M |
//! | doubling inside a run of doublings | 4S + 3M (no `T`) |
//! | `+` a [`Cached`] point (any `Z`) | 9M |
//! | `+` an [`Affine`] point (`Z = 1`, tables of `G`) | 8M |
//!
//! [`Cached`] and [`Affine`] store `X + Y` and `d * T` ahead of time; that removes the
//! multiplication by `d` from every addition, as curve25519-dalek's "Niels" forms do.

use super::field::{Fe, LooseFe};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// edwards448's `d = -39081`.
const D: Fe = Fe::from_hex_le(
    "5667fffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff",
);
const ONE_MINUS_D: Fe = Fe::from_u64(39082);
const SQRT_MINUS_D: Fe = Fe::from_hex_le(
    "362757450fef429652ce20aaf67b3360d2de6efdf4669a83ba148c9680d7a2644bd5b8a5b8a7f1a1a06aa22f728df63b68f724ebfb62d922",
);
const INVSQRT_MINUS_D: Fe = Fe::from_hex_le(
    "2c6878b85ebbaf53f3949ef17924bbef15ba1fc2e27e70be1a52a628f156bad6a7275b3a0c95905a07c8ca0b5ae32b9057c022e25206f46e",
);

/// The canonical generator's encoding (RFC 9496 section 5): `1/sqrt(5)`.
#[cfg(test)]
pub const GENERATOR_BYTES: [u8; 56] = {
    let mut b = [0x66u8; 56];
    let mut i = 28;
    while i < 56 {
        b[i] = 0x33;
        i += 1;
    }
    b
};

/// A decaf448 element in extended coordinates.
#[derive(Clone, Copy)]
pub struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

/// A point prepared for repeated addition: `(X, Y, X + Y, d*T, Z)`.
#[derive(Clone, Copy)]
pub struct Cached {
    x: Fe,
    y: Fe,
    xpy: Fe,
    dt: Fe,
    z: Fe,
}

impl Cached {
    pub const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        xpy: Fe::ONE,
        dt: Fe::ZERO,
        z: Fe::ONE,
    };

    pub fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            xpy: self.y.sub(&self.x),
            dt: self.dt.neg(),
            z: self.z,
        }
    }
}

impl ConditionallySelectable for Cached {
    fn conditional_select(a: &Self, b: &Self, c: Choice) -> Self {
        Self {
            x: Fe::conditional_select(&a.x, &b.x, c),
            y: Fe::conditional_select(&a.y, &b.y, c),
            xpy: Fe::conditional_select(&a.xpy, &b.xpy, c),
            dt: Fe::conditional_select(&a.dt, &b.dt, c),
            z: Fe::conditional_select(&a.z, &b.z, c),
        }
    }
}

impl zeroize::Zeroize for Cached {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.xpy.zeroize();
        self.dt.zeroize();
        self.z.zeroize();
    }
}

/// A normalized (`Z = 1`) point prepared for addition: `(x, y, x + y, d*x*y)`.
#[derive(Clone, Copy)]
pub struct Affine {
    x: Fe,
    y: Fe,
    xpy: Fe,
    dt: Fe,
}

/// The intermediate `(E, F, G, H)` of both formulas: `X = EF`, `Y = GH`, `Z = FG`, `T = EH`.
struct Completed {
    e: LooseFe,
    f: LooseFe,
    g: LooseFe,
    h: LooseFe,
}

impl Completed {
    #[inline(always)]
    fn to_extended(&self) -> Point {
        Point {
            x: self.e.mul(&self.f),
            y: self.g.mul(&self.h),
            z: self.f.mul(&self.g),
            t: self.e.mul(&self.h),
        }
    }

    /// `(X, Y, Z)` only, for a point that is about to be doubled again.
    #[inline(always)]
    fn to_projective(&self) -> (Fe, Fe, Fe) {
        (
            self.e.mul(&self.f),
            self.g.mul(&self.h),
            self.f.mul(&self.g),
        )
    }
}

/// dbl-2008-hwcd with `a = 1`: `T` is not read.
#[inline(always)]
fn double_xyz(x: &Fe, y: &Fe, z: &Fe) -> Completed {
    let a = x.square();
    let b = y.square();
    let zz = z.square();
    let c = zz.add(&zz);
    let g = a.add(&b);
    let e = x.add_loose(y).square().sub_loose(&g);
    Completed {
        e,
        f: g.sub_loose(&c),
        g: g.relax(),
        h: a.sub_loose(&b),
    }
}

impl Point {
    pub const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// RFC 9496 section 5.3.1.
    #[inline(never)]
    pub fn decode(bytes: &[u8; 56]) -> Option<Self> {
        let s = Fe::from_bytes_canonical(bytes)?;
        let s_is_negative = s.is_negative();
        let ss = s.square();
        let u1 = Fe::ONE.add(&ss);
        let u1_sq = u1.square();
        let d_ss = D.mul(&ss);
        let two_d_ss = d_ss.add(&d_ss);
        let four_d_ss = two_d_ss.add(&two_d_ss);
        let u2 = u1_sq.sub(&four_d_ss);
        let (was_square, invsqrt) = Fe::sqrt_ratio_m1(&Fe::ONE, &u2.mul(&u1_sq));
        let inv_u1 = invsqrt.mul(&u1);
        let u3 = s.add(&s).mul(&inv_u1).mul(&SQRT_MINUS_D).abs();
        let x = u3.mul(&invsqrt).mul(&u2).mul(&INVSQRT_MINUS_D);
        let y = Fe::ONE.sub(&ss).mul(&inv_u1);
        let ok = was_square & !s_is_negative;
        bool::from(ok).then(|| Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }

    /// RFC 9496 section 5.3.2.
    #[inline(never)]
    pub fn encode(&self) -> [u8; 56] {
        let Self {
            x: x0,
            y: _,
            z: z0,
            t: t0,
        } = self;
        let u1 = x0.add(t0).mul(&x0.sub(t0));
        // Both absolute values absorb the sign of the inverse square root.
        let invsqrt = u1.mul(&ONE_MINUS_D).mul(&x0.square()).pow_p_minus_3_div_4();
        let ratio = invsqrt.mul(&u1).mul(&SQRT_MINUS_D).abs();
        let u2 = INVSQRT_MINUS_D.mul(&ratio).mul(z0).sub(t0);
        ONE_MINUS_D.mul(&invsqrt).mul(x0).mul(&u2).abs().encode()
    }

    /// RFC 9496 section 5.3.3: `x1 * y2 == y1 * x2`.
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.x.mul(&other.y).ct_eq(&self.y.mul(&other.x))
    }

    /// Equal to the identity (`x == 0`, which also covers the 2-torsion point `(0, -1)`).
    pub fn is_identity(&self) -> Choice {
        self.x.is_zero()
    }

    pub fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            t: self.t.neg(),
            ..*self
        }
    }

    #[inline(never)]
    pub fn double(&self) -> Self {
        double_xyz(&self.x, &self.y, &self.z).to_extended()
    }

    /// `2^n * self`, skipping `T` between doublings.
    #[inline(never)]
    pub fn double_n(&self, n: u32) -> Self {
        if n == 0 {
            return *self;
        }
        let (mut x, mut y, mut z) = (self.x, self.y, self.z);
        for _ in 1..n {
            (x, y, z) = double_xyz(&x, &y, &z).to_projective();
        }
        double_xyz(&x, &y, &z).to_extended()
    }

    #[inline(never)]
    pub fn cached(&self) -> Cached {
        Cached {
            x: self.x,
            y: self.y,
            xpy: self.x.add(&self.y),
            dt: D.mul(&self.t),
            z: self.z,
        }
    }

    /// add-2008-hwcd with `a = 1` against `(x2, y2, x2 + y2, d*t2, z2)`; `z2 = None` means 1.
    #[inline(always)]
    fn add_parts(&self, x2: &Fe, y2: &Fe, xpy2: &Fe, dt2: &Fe, z2: Option<&Fe>) -> Point {
        let a = self.x.mul(x2);
        let b = self.y.mul(y2);
        let e = self
            .x
            .add_loose(&self.y)
            .mul(&xpy2.relax())
            .sub(&a)
            .sub_loose(&b);
        let c = self.t.mul(dt2);
        let dd = match z2 {
            Some(z2) => self.z.mul(z2),
            None => self.z,
        };
        Completed {
            e,
            f: dd.sub_loose(&c),
            g: dd.add_loose(&c),
            h: b.sub_loose(&a),
        }
        .to_extended()
    }

    pub fn add(&self, other: &Self) -> Self {
        self.add_cached(&other.cached())
    }

    #[inline(never)]
    pub fn add_cached(&self, q: &Cached) -> Self {
        self.add_parts(&q.x, &q.y, &q.xpy, &q.dt, Some(&q.z))
    }

    #[inline(never)]
    pub fn sub_cached(&self, q: &Cached) -> Self {
        let (nx, ndt) = (q.x.neg(), q.dt.neg());
        self.add_parts(&nx, &q.y, &q.y.sub(&q.x), &ndt, Some(&q.z))
    }

    #[inline(never)]
    pub fn add_affine(&self, q: &Affine) -> Self {
        self.add_parts(&q.x, &q.y, &q.xpy, &q.dt, None)
    }

    /// Normalize to `Z = 1`. Test only: the compiled table is generated by reference/table.py.
    #[cfg(test)]
    pub fn normalized(&self) -> Affine {
        let zinv = self.z.invert();
        let x = self.x.mul(&zinv);
        let y = self.y.mul(&zinv);
        Affine {
            x,
            y,
            xpy: x.add(&y),
            dt: D.mul(&x).mul(&y),
        }
    }
}

impl Affine {
    // All coordinates are generated from the RFC generator in reference/table.py.
    pub const fn from_xy(x: &str, y: &str) -> Self {
        let x = Fe::from_hex_le(x);
        let y = Fe::from_hex_le(y);
        Self {
            x,
            y,
            xpy: x.add(&y),
            dt: D.mul(&x).mul(&y),
        }
    }

    #[cfg(any(not(feature = "compact-tables"), feature = "musig2", test))]
    pub fn as_point(&self) -> Point {
        Point {
            x: self.x,
            y: self.y,
            z: Fe::ONE,
            t: self.x.mul(&self.y),
        }
    }

    pub const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        xpy: Fe::ONE,
        dt: Fe::ZERO,
    };

    pub fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            xpy: self.y.sub(&self.x),
            dt: self.dt.neg(),
        }
    }
}

impl ConditionallySelectable for Affine {
    fn conditional_select(a: &Self, b: &Self, c: Choice) -> Self {
        Self {
            x: Fe::conditional_select(&a.x, &b.x, c),
            y: Fe::conditional_select(&a.y, &b.y, c),
            xpy: Fe::conditional_select(&a.xpy, &b.xpy, c),
            dt: Fe::conditional_select(&a.dt, &b.dt, c),
        }
    }
}

impl zeroize::Zeroize for Affine {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.xpy.zeroize();
        self.dt.zeroize();
    }
}

impl zeroize::Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
}

impl ConditionallySelectable for Point {
    fn conditional_select(a: &Self, b: &Self, c: Choice) -> Self {
        Self {
            x: Fe::conditional_select(&a.x, &b.x, c),
            y: Fe::conditional_select(&a.y, &b.y, c),
            z: Fe::conditional_select(&a.z, &b.z, c),
            t: Fe::conditional_select(&a.t, &b.t, c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex56(s: &str) -> [u8; 56] {
        let mut out = [0u8; 56];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// RFC 9496 B.1: encodings of `0*G .. 15*G`, built by repeated addition.
    const MULTIPLES: [&str; 16] = [
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333",
        "c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514ac816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75",
        "a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc",
        "b46f1836aa287c0a5a5653f0ec5ef9e903f436e21c1570c29ad9e5f596da97eeaf17150ae30bcb3174d04bc2d712c8c7789d7cb4fda138f4",
        "1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e",
        "86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c",
        "502bcb6842eb06f0e49032bae87c554c031d6d4d2d7694efbf9c468d48220c50f8ca28843364d70cee92d6fe246e61448f9db9808b3b2408",
        "0c9810f1e2ebd389caa789374d78007974ef4d17227316f40e578b336827da3f6b482a4794eb6a3975b971b5e1388f52e91ea2f1bcb0f912",
        "20d41d85a18d5657a29640321563bbd04c2ffbd0a37a7ba43a4f7d263ce26faf4e1f74f9f4b590c69229ae571fe37fa639b5b8eb48bd9a55",
        "e6b4b8f408c7010d0601e7eda0c309a1a42720d6d06b5759fdc4e1efe22d076d6c44d42f508d67be462914d28b8edce32e7094305164af17",
        "be88bbb86c59c13d8e9d09ab98105f69c2d1dd134dbcd3b0863658f53159db64c0e139d180f3c89b8296d0ae324419c06fa87fc7daaf34c1",
        "a456f9369769e8f08902124a0314c7a06537a06e32411f4f93415950a17badfa7442b6217434a3a05ef45be5f10bd7b2ef8ea00c431edec5",
        "186e452c4466aa4383b4c00210d52e7922dbf9771e8b47e229a9b7b73c8d10fd7ef0b6e41530f91f24a3ed9ab71fa38b98b2fe4746d51d68",
        "4ae7fdcae9453f195a8ead5cbe1a7b9699673b52c40ab27927464887be53237f7f3a21b938d40d0ec9e15b1d5130b13ffed81373a53e2b43",
        "841981c3bfeec3f60cfeca75d9d8dc17f46cf0106f2422b59aec580a58f342272e3a5e575a055ddb051390c54c24c6ecb1e0aceb075f6056",
    ];

    /// RFC 9496 B.2: non-canonical, negative and non-square encodings.
    const INVALID: [&str; 21] = [
        "8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "866d54bd4c4ff41a55d4eefdbeca73cbd653c7bd3135b383708ec0bdffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "4a380ccdab9c86364a89e77a464d64f9157538cfdfa686adc0d5ece4ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "f22d9d4c945dd44d11e0b1d3d3d358d959b4844d83b08c44e659d79fffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "8cdffc681aa99e9c818c8ef4c3808b58e86acdef1ab68c8477af185bffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0e1c12ac7b5920effbd044e897c57634e2d05b5c27f8fa3df8a086a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795",
        "455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93",
        "810b1d8e8bf3a9c023294bbfd3d905a97531709bdc0f42390feedd7010f77e98686d400c9c86ed250ceecd9de0a18888ffecda0f4ea1c60d",
        "d3af9cc41be0e5de83c0c6273bedcb9351970110044a9a41c7b9b2267cdb9d7bf4dc9c2fdb8bed32878184604f1d9944305a8df4274ce301",
        "9312bcab09009e4330ff89c4bc1e9e000d863efc3c863d3b6c507a40fd2cdefde1bf0892b4b5ed9780b91ed1398fb4a7344c605aa5efda74",
        "53d11bce9e62a29d63ed82ae93761bdd76e38c21e2822d6ebee5eb1c5b8a03eaf9df749e2490eda9d8ac27d1f71150de93668074d18d1c3a",
        "697c1aed3cd8858515d4be8ac158b229fe184d79cb2b06e49210a6f3a7cd537bcd9bd390d96c4ab6a4406da5d93640726285370cfa95df80",
        "58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0",
        "8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1",
        "982c0ec7f43d9f97c0a74b36db0abd9ca6bfb98123a90782787242c8a523cdc76df14a910d54471127e7662a1059201f902940cd39d57af5",
        "baa9ab82d07ca282b968a911a6c3728d74bf2fe258901925787f03ee4be7e3cb6684fd1bcfe5071a9a974ad249a4aaa8ca81264216c68574",
        "2ed9ffe2ded67a372b181ac524996402c42970629db03f5e8636cbaf6074b523d154a7a8c4472c4c353ab88cd6fec7da7780834cc5bd5242",
        "f063769e4241e76d815800e4933a3a144327a30ec40758ad3723a788388399f7b3f5d45b6351eb8eddefda7d5bff4ee920d338a8b89d8b63",
        "5a0104f1f55d152ceb68bc138182499891d90ee8f09b40038ccc1e07cb621fd462f781d045732a4f0bda73f0b2acf94355424ff0388d4b9c",
    ];

    #[test]
    fn rfc9496_multiples_of_the_generator() {
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        let mut acc = Point::IDENTITY;
        for (i, expected) in MULTIPLES.iter().enumerate() {
            let expected = hex56(expected);
            assert_eq!(acc.encode(), expected, "multiple {i}");
            assert!(bool::from(Point::decode(&expected).unwrap().ct_eq(&acc)));
            if let Some(twice) = MULTIPLES.get(2 * i) {
                assert_eq!(acc.double().encode(), hex56(twice), "doubling {i}");
            }
            acc = acc.add(&g);
        }
    }

    // Negation changes the sign of one side of `x1 * y2 == y1 * x2`. A comparison of
    // the squares would hold for every point and its inverse.
    #[test]
    fn equality_tells_a_point_from_its_negation() {
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        assert!(!bool::from(g.ct_eq(&g.neg())));
    }

    #[test]
    fn two_torsion_does_not_change_the_decaf_element() {
        let torsion = Point {
            y: Fe::ONE.neg(),
            ..Point::IDENTITY
        };
        assert!(bool::from(torsion.is_identity()));
        assert!(bool::from(torsion.ct_eq(&Point::IDENTITY)));
        assert_eq!(torsion.encode(), [0; 56]);

        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        let representative = Point {
            x: g.x.neg(),
            y: g.y.neg(),
            ..g
        };
        assert!(!bool::from(representative.is_identity()));
        assert!(bool::from(representative.ct_eq(&g)));
        assert_eq!(representative.encode(), GENERATOR_BYTES);
    }

    #[test]
    fn half_size_verification_treats_two_torsion_as_identity() {
        use crate::{group, scalar::Scalar};

        let torsion = Point {
            y: Fe::ONE.neg(),
            ..Point::IDENTITY
        };
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        for e in [Scalar::ZERO, Scalar::ONE, -Scalar::ONE] {
            for (s, accepts) in [(e, true), (e + Scalar::ONE, false)] {
                let full = group::mul_base_plus_vartime(&s, &[(-e, g)]);
                assert_eq!(bool::from(full.ct_eq(&torsion)), accepts);
                assert_eq!(
                    group::verify_half_size_vartime(&s, &e, &g, &torsion),
                    accepts
                );
            }
        }
        assert_eq!(
            crate::Signature::from_bytes(&[0; 112]),
            Err(crate::Error::InvalidSignature)
        );
    }

    #[test]
    fn projective_scaling_preserves_the_group_element() {
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        let lambda = Fe::from_u64(7);
        let scaled = Point {
            x: g.x.mul(&lambda),
            y: g.y.mul(&lambda),
            z: g.z.mul(&lambda),
            t: g.t.mul(&lambda),
        };
        assert!(bool::from(scaled.ct_eq(&g)));
        assert_eq!(scaled.encode(), GENERATOR_BYTES);
        assert_eq!(scaled.double().encode(), hex56(MULTIPLES[2]));

        let twice = g.double();
        let expected = hex56(MULTIPLES[3]);
        assert_eq!(scaled.add(&twice).encode(), expected);
        assert_eq!(twice.add(&scaled).encode(), expected);
    }

    #[test]
    fn double_n_matches_repeated_doubling() {
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        let mut repeated = g;
        for n in 0..=5 {
            assert_eq!(g.double_n(n).encode(), repeated.encode(), "n = {n}");
            repeated = repeated.double();
        }
    }

    #[test]
    fn rfc9496_invalid_encodings() {
        for (i, bad) in INVALID.iter().enumerate() {
            assert!(Point::decode(&hex56(bad)).is_none(), "invalid encoding {i}");
        }
    }

    #[test]
    fn zeroize_clears_every_coordinate() {
        // 2G: no coordinate is zero, so a coordinate the wipe skips stays visible.
        let mut p = Point::decode(&GENERATOR_BYTES).unwrap().double();
        let zeros = |p: &Point| [p.x, p.y, p.z, p.t].map(|c| bool::from(c.is_zero()));
        assert_eq!(zeros(&p), [false; 4]);
        zeroize::Zeroize::zeroize(&mut p);
        assert_eq!(zeros(&p), [true; 4]);
    }

    #[test]
    fn zeroize_clears_affine() {
        let mut affine = Point::decode(&GENERATOR_BYTES).unwrap().normalized();
        let zeros = |p: &Affine| [p.x, p.y, p.xpy, p.dt].map(|c| bool::from(c.is_zero()));
        assert_eq!(zeros(&affine), [false; 4]);
        zeroize::Zeroize::zeroize(&mut affine);
        assert_eq!(zeros(&affine), [true; 4]);
    }

    fn cached_coordinates(p: &Cached) -> [[u8; 56]; 5] {
        [p.x, p.y, p.xpy, p.dt, p.z].map(|c| c.encode())
    }

    #[test]
    fn cached_negation_matches_point_negation() {
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        for p in [Point::IDENTITY, g, g.double()] {
            assert_eq!(
                cached_coordinates(&p.cached().neg()),
                cached_coordinates(&p.neg().cached())
            );
        }
    }

    #[test]
    fn cached_selection_selects_every_coordinate() {
        let g = Point::decode(&GENERATOR_BYTES).unwrap();
        let a = g.cached();
        let b = g.double().cached();
        for (i, expected) in [(0, a), (1, b)] {
            assert_eq!(
                cached_coordinates(&Cached::conditional_select(&a, &b, Choice::from(i))),
                cached_coordinates(&expected)
            );
        }
    }

    #[test]
    fn zeroize_clears_cached_coordinates() {
        let mut p = Point::decode(&GENERATOR_BYTES).unwrap().double().cached();
        let zero = [0; 56];
        assert!(cached_coordinates(&p).iter().all(|c| *c != zero));
        zeroize::Zeroize::zeroize(&mut p);
        assert_eq!(cached_coordinates(&p), [zero; 5]);
    }
}
