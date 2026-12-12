//! Local timing diagnostic. Use a quiet host, a release build and synthetic keys only.
use bitcoin_decaf::SigningKey;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::hint::black_box;
use std::time::Instant;

type Input = [u8; 56];
const LIMIT: f64 = 4.5;

fn measure(input: &Input, operation: &impl Fn(&Input)) -> f64 {
    let start = Instant::now();
    operation(black_box(input));
    start.elapsed().as_nanos() as f64
}

fn paired_t(diffs: &[f64]) -> f64 {
    let n = diffs.len() as f64;
    let mean = diffs.iter().sum::<f64>() / n;
    let variance = diffs.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / (n - 1.0);
    assert!(variance > 0.0, "timer has insufficient resolution");
    mean / (variance / n).sqrt()
}

// Randomize order within pairs to limit drift. Both classes use the same
// operation on stack-resident bytes. Generate inputs outside timed intervals.
fn sample(name: &str, count: usize, operation: impl Fn(&Input)) -> f64 {
    let mut h = Shake256::default();
    h.update(b"bitcoin-decaf timing diagnostic v1");
    h.update(name.as_bytes());
    let mut stream = h.finalize_xof();
    let mut fixed = [0; 56];
    fixed[0] = 1;
    let mut diffs = Vec::with_capacity(count);
    for i in 0..count + 128 {
        let mut random = [0; 56];
        stream.read(&mut random);
        random[55] &= 63;
        let mut order = [0];
        stream.read(&mut order);
        let diff = if order[0] & 1 == 0 {
            measure(&fixed, &operation) - measure(&random, &operation)
        } else {
            let b = measure(&random, &operation);
            measure(&fixed, &operation) - b
        };
        if i >= 128 {
            diffs.push(diff);
        }
    }
    let raw = paired_t(&diffs);
    // Clip symmetrically by absolute difference, regardless of class.
    diffs.sort_unstable_by(|a, b| a.abs().total_cmp(&b.abs()));
    let limit = diffs[count * 99 / 100].abs();
    for d in &mut diffs {
        *d = d.clamp(-limit, limit);
    }
    let clipped = paired_t(&diffs);
    println!("{name}: {count} pairs, t(raw)={raw:.3}, t(clipped)={clipped:.3}, clip={limit} ns");
    raw.abs().max(clipped.abs())
}

fn derive(bytes: &Input) {
    drop(black_box(SigningKey::from_bytes(bytes).unwrap()));
}

fn main() {
    if cfg!(debug_assertions) {
        panic!("use --release");
    }
    let count = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(20_000);
    assert!((1_000..=10_000_000).contains(&count));
    let control = sample("intentional extra derivation", 512, |bytes| {
        derive(bytes);
        if bytes[55] != 0 {
            derive(bytes);
        }
    });
    let public = SigningKey::from_bytes(&[7; 56]).unwrap().verifying_key();
    let base = sample("fixed base", count, derive);
    let variable = sample("variable base", count, |bytes| {
        black_box(public.mul_tweak(bytes).unwrap());
    });
    assert!(control >= LIMIT, "positive control was silent");
    assert!(
        base < LIMIT && variable < LIMIT,
        "timing signal needs investigation"
    );
}
