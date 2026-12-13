//! Kani checks for the production field parser and sign convention.
//! The second copy only reverses the backend selection predicates.
#![allow(dead_code)]
mod alternate;
mod field;
use subtle::ConstantTimeEq;

macro_rules! check_parser {
    ($module:ident, $name:ident) => {
        #[kani::proof]
        #[kani::unwind(58)]
        fn $name() {
            // p = 2^448 - 2^224 - 1 has one 0xfe byte, at offset 28.
            let bytes: [u8; 56] = kani::any();
            let mut below = false;
            let mut zero = true;
            let odd = bytes[0] & 1 == 1;
            let mut neg = [0; 56];
            let mut borrow = 0i16;
            for i in 0..56 {
                let p = if i == 28 { 0xfe } else { 0xff };
                below = bytes[i] < p || (bytes[i] == p && below);
                zero &= bytes[i] == 0;
                let diff = i16::from(p) - i16::from(bytes[i]) - borrow;
                neg[i] = diff as u8;
                borrow = i16::from(diff < 0);
            }
            let decoded = $module::Fe::from_bytes_canonical(&bytes);
            assert!(decoded.is_some() == below);
            if let Some(fe) = decoded {
                assert!(fe.encode() == bytes);
                assert!(bool::from(fe.is_negative()) == odd);
                assert!(bool::from(fe.is_zero()) == zero);
                assert!(bool::from(fe.ct_eq(&$module::Fe::ZERO)) == zero);
                assert!(bool::from(fe.ct_eq(&fe.neg().neg())));
                assert!(!bool::from(fe.ct_eq(&fe.add(&$module::Fe::ONE))));
                assert!(fe.abs().encode() == if odd { neg } else { bytes });
            }
            kani::cover!(below && zero);
            kani::cover!(below && odd);
            kani::cover!(!below);
        }
    };
}

check_parser!(field, canonical);
check_parser!(alternate, canonical_alternate);
