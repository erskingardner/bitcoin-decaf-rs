//! Pin helpers whose bodies are outside the extracted formulas.
use super::{Methods, tokens};

pub fn check(fe: &Methods, point: &Methods) {
    macro_rules! require_body {
        ($methods:ident, $name:literal, ($($params:tt)*), $body:block) => {{
            let (params, body) = &$methods[$name];
            let expected: syn::Block = syn::parse_quote!($body);
            assert_eq!(params, &quote::quote!($($params)*).to_string(), "{} parameters", $name);
            assert_eq!(tokens(body), tokens(expected), "{} field boundary", $name);
        }};
    }
    require_body!(fe, "Fe.ZERO", (), { Self(Tight([0; LIMBS])) });
    require_body!(fe, "Fe.ONE", (), { Self::from_u64(1) });
    require_body!(fe, "Fe.from_u64", (v: u64), {
        let mut b = [0u8; 56];
        let le = v.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            b[i] = le[i];
            i += 1;
        }
        Self::from_bytes_unchecked(&b)
    });
    require_body!(fe, "Fe.from_hex_le", (h: &str), {
        let h = h.as_bytes();
        assert!(h.len() == 112);
        let mut b = [0u8; 56];
        let mut i = 0;
        while i < 56 {
            b[i] = (hex_nibble(h[2 * i]) << 4) | hex_nibble(h[2 * i + 1]);
            i += 1;
        }
        Self::from_bytes_unchecked(&b)
    });
    require_body!(fe, "hex_nibble", (c: u8), {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    });
    require_body!(fe, "Fe.carry", (a: &Loose), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry(&mut out, a);
        Self(out)
    });
    require_body!(fe, "Fe.add", (&self, rhs: &Self), {
        Self::carry(&self.add_loose(rhs).0)
    });
    require_body!(fe, "Fe.sub", (&self, rhs: &Self), {
        Self::carry(&self.sub_loose(rhs).0)
    });
    require_body!(fe, "Fe.relax", (&self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_relax(&mut out, &self.0);
        LooseFe(out)
    });
    require_body!(fe, "Fe.add_loose", (&self, rhs: &Self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_add(&mut out, &self.0, &rhs.0);
        LooseFe(out)
    });
    require_body!(fe, "Fe.sub_loose", (&self, rhs: &Self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_sub(&mut out, &self.0, &rhs.0);
        LooseFe(out)
    });
    require_body!(fe, "Fe.neg", (&self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_opp(&mut out, &self.0);
        Self::carry(&out)
    });
    require_body!(fe, "Fe.mul", (&self, rhs: &Self), {
        self.relax().mul(&rhs.relax())
    });
    require_body!(fe, "Fe.square", (&self), { self.relax().square() });
    require_body!(fe, "LooseFe.mul", (&self, rhs: &Self), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry_mul(&mut out, &self.0, &rhs.0);
        Fe(out)
    });
    require_body!(fe, "LooseFe.square", (&self), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry_square(&mut out, &self.0);
        Fe(out)
    });
    require_body!(fe, "Fe.sqn", (&self, n: u32), {
        let mut x = *self;
        for _ in 0..n {
            x = x.square();
        }
        x
    });
    require_body!(fe, "Fe.from_bytes_unchecked", (b: &[u8; 56]), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_from_bytes(&mut out, b);
        Self(out)
    });
    require_body!(fe, "Fe.from_bytes_canonical", (b: &[u8; 56]), {
        let fe = Self::from_bytes_unchecked(b);
        bool::from(fe.encode().ct_eq(b)).then_some(fe)
    });
    require_body!(fe, "Fe.encode", (&self), {
        let mut out = [0u8; 56];
        fiat_p448_to_bytes(&mut out, &self.0);
        out
    });
    require_body!(fe, "Fe.ct_eq", (&self, other: &Self), {
        self.sub(other).is_zero()
    });
    require_body!(fe, "Fe.is_zero", (&self), {
        self.encode().ct_eq(&[0u8; 56])
    });
    require_body!(fe, "Fe.is_negative", (&self), {
        Choice::from(self.encode()[0] & 1)
    });
    require_body!(fe, "Fe.abs", (&self), {
        Self::conditional_select(self, &self.neg(), self.is_negative())
    });
    require_body!(fe, "Fe.conditional_select", (a: &Self, b: &Self, choice: Choice), {
        let choice = Choice::from(choice.unwrap_u8());
        let mut out = [0; LIMBS];
        let mut i = 0;
        while i < LIMBS {
            out[i] = ConditionallySelectable::conditional_select(&a.0.0[i], &b.0.0[i], choice);
            i += 1;
        }
        Self(Tight(out))
    });
    for name in fe.keys() {
        if name.starts_with("LooseFe.") {
            assert!(
                matches!(name.as_str(), "LooseFe.mul" | "LooseFe.square"),
                "unguarded LooseFe method {name}"
            );
        }
    }

    require_body!(point, "Point.IDENTITY", (), {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    });
    require_body!(point, "Point.double_n", (&self, n: u32), {
        if n == 0 {
            return *self;
        }
        let (mut x, mut y, mut z) = (self.x, self.y, self.z);
        for _ in 1..n {
            (x, y, z) = double_xyz(&x, &y, &z).to_projective();
        }
        double_xyz(&x, &y, &z).to_extended()
    });
    require_body!(point, "Affine.from_xy", (x: &str, y: &str), {
        let x = Fe::from_hex_le(x);
        let y = Fe::from_hex_le(y);
        Self {
            x,
            y,
            xpy: x.add(&y),
            dt: D.mul(&x).mul(&y),
        }
    });
    require_body!(point, "Affine.IDENTITY", (), {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            xpy: Fe::ONE,
            dt: Fe::ZERO,
        }
    });
    require_body!(point, "Affine.neg", (&self), {
        Self {
            x: self.x.neg(),
            y: self.y,
            xpy: self.y.sub(&self.x),
            dt: self.dt.neg(),
        }
    });
    require_body!(point, "Cached.IDENTITY", (), {
        Self {
            x: Fe::ZERO,
            y: Fe::ONE,
            xpy: Fe::ONE,
            dt: Fe::ZERO,
            z: Fe::ONE,
        }
    });
    require_body!(point, "Cached.neg", (&self), {
        Self {
            x: self.x.neg(),
            y: self.y,
            xpy: self.y.sub(&self.x),
            dt: self.dt.neg(),
            z: self.z,
        }
    });
}
