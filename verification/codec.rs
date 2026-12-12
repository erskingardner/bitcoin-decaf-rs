//! Standalone Kani harness. The driver supplies the two digest-checked
//! dependency modules alongside this file. No crate test features required.
#![allow(dead_code)]
#[path = "fiat32.rs"]
mod src32;
#[path = "fiat64.rs"]
mod src64;

// Independently unpack contiguous 56-bit chunks, including the nibble crossing
// a byte boundary on the 32-bit backend.
fn chunk(bytes: &[u8; 56], i: usize) -> u64 {
    let n = 7 * i;
    u64::from_le_bytes([
        bytes[n],
        bytes[n + 1],
        bytes[n + 2],
        bytes[n + 3],
        bytes[n + 4],
        bytes[n + 5],
        bytes[n + 6],
        0,
    ])
}

macro_rules! check_backend {
    ($module:ident, $src:ident, $word:ty, $bits:expr, $count:expr) => {
        mod $module {
            use super::$src::*;
            const B: $word = 1 << $bits;
            const N: usize = $count;

            fn digit(bytes: &[u8; 56], i: usize) -> $word {
                let x = super::chunk(bytes, i * $bits / 56);
                ((x >> (i * $bits % 56)) as $word) & (B - 1)
            }

            #[kani::proof]
            #[kani::unwind(17)]
            fn unpack() {
                let bytes: [u8; 56] = kani::any();
                let mut out = fiat_p448_tight_field_element([0; N]);
                fiat_p448_from_bytes(&mut out, &bytes);
                for i in 0..N {
                    assert!(out.0[i] == digit(&bytes, i));
                }
            }

            #[kani::proof]
            #[kani::unwind(17)]
            fn pack() {
                let input: [$word; N] = kani::any();
                for i in 0..N {
                    kani::assume(input[i] <= B);
                }
                let mut out = [0; 56];
                fiat_p448_to_bytes(&mut out, &fiat_p448_tight_field_element(input));

                // Subtract the encoded value from the input column by column.
                // The difference must be either zero or p, with no final carry.
                let mut exact = true;
                let mut reduced = true;
                let mut below = false;
                let mut a = 0i64;
                let mut b = 0i64;
                for i in 0..N {
                    let p = (B - 1 - <$word>::from(i == N / 2)) as i64;
                    let encoded = digit(&out, i) as i64;
                    below = encoded < p || (encoded == p && below);
                    let diff = input[i] as i64 - encoded;
                    a += diff;
                    b += diff - p;
                    exact &= a & ((B - 1) as i64) == 0;
                    reduced &= b & ((B - 1) as i64) == 0;
                    a >>= $bits;
                    b >>= $bits;
                }
                assert!(below);
                assert!((exact && a == 0) || (reduced && b == 0));
                kani::cover!(exact);
                kani::cover!(reduced);
            }

            #[kani::proof]
            #[kani::unwind(17)]
            fn select() {
                let x: [$word; N] = kani::any();
                let y: [$word; N] = kani::any();
                let choice: bool = kani::any();
                let mut out = [0; N];
                fiat_p448_selectznz(&mut out, u8::from(choice), &x, &y);
                for i in 0..N {
                    assert!(out[i] == if choice { y[i] } else { x[i] });
                }
            }
        }
    };
}

check_backend!(fiat32, src32, u32, 28, 16);
check_backend!(fiat64, src64, u64, 56, 8);
