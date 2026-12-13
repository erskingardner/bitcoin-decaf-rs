//! Trusted interface to the separately checked limb and byte operations.
//! A wrapper change must be reviewed before its field interpretation is reused.
use super::{Methods, tokens};

pub fn check(fe: &Methods) {
    macro_rules! require_body {
        ($name:literal, ($($params:tt)*), $body:block) => {{
            let (params, body) = &fe[$name];
            let expected: syn::Block = syn::parse_quote!($body);
            assert_eq!(params, &quote::quote!($($params)*).to_string(), "{} parameters", $name);
            assert_eq!(tokens(body), tokens(expected), "{} field boundary", $name);
        }};
    }
    require_body!("Fe.ONE", (), { Self::from_u64(1) });
    require_body!("Fe.from_u64", (v: u64), {
        let mut b = [0u8; 56];
        let le = v.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            b[i] = le[i];
            i += 1;
        }
        Self::from_bytes_unchecked(&b)
    });
    require_body!("Fe.carry", (a: &Loose), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry(&mut out, a);
        Self(out)
    });
    require_body!("Fe.add", (&self, rhs: &Self), {
        Self::carry(&self.add_loose(rhs).0)
    });
    require_body!("Fe.sub", (&self, rhs: &Self), {
        Self::carry(&self.sub_loose(rhs).0)
    });
    require_body!("Fe.relax", (&self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_relax(&mut out, &self.0);
        LooseFe(out)
    });
    require_body!("Fe.add_loose", (&self, rhs: &Self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_add(&mut out, &self.0, &rhs.0);
        LooseFe(out)
    });
    require_body!("Fe.sub_loose", (&self, rhs: &Self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_sub(&mut out, &self.0, &rhs.0);
        LooseFe(out)
    });
    require_body!("Fe.neg", (&self), {
        let mut out = Loose([0; LIMBS]);
        fiat_p448_opp(&mut out, &self.0);
        Self::carry(&out)
    });
    require_body!("Fe.mul", (&self, rhs: &Self), {
        self.relax().mul(&rhs.relax())
    });
    require_body!("Fe.square", (&self), { self.relax().square() });
    require_body!("LooseFe.mul", (&self, rhs: &Self), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry_mul(&mut out, &self.0, &rhs.0);
        Fe(out)
    });
    require_body!("LooseFe.square", (&self), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_carry_square(&mut out, &self.0);
        Fe(out)
    });
    require_body!("Fe.sqn", (&self, n: u32), {
        let mut x = *self;
        for _ in 0..n {
            x = x.square();
        }
        x
    });
    require_body!("Fe.from_bytes_unchecked", (b: &[u8; 56]), {
        let mut out = Tight([0; LIMBS]);
        fiat_p448_from_bytes(&mut out, b);
        Self(out)
    });
    require_body!("Fe.from_bytes_canonical", (b: &[u8; 56]), {
        let fe = Self::from_bytes_unchecked(b);
        bool::from(fe.encode().ct_eq(b)).then_some(fe)
    });
    require_body!("Fe.encode", (&self), {
        let mut out = [0u8; 56];
        fiat_p448_to_bytes(&mut out, &self.0);
        out
    });
    require_body!("Fe.ct_eq", (&self, other: &Self), {
        self.sub(other).is_zero()
    });
    require_body!("Fe.is_zero", (&self), { self.encode().ct_eq(&[0u8; 56]) });
    require_body!("Fe.is_negative", (&self), {
        Choice::from(self.encode()[0] & 1)
    });
    require_body!("Fe.abs", (&self), {
        Self::conditional_select(self, &self.neg(), self.is_negative())
    });
    require_body!("Fe.conditional_select", (a: &Self, b: &Self, choice: Choice), {
        let mut out = [0; LIMBS];
        fiat_p448_selectznz(&mut out, choice.unwrap_u8(), &a.0.0, &b.0.0);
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
}
