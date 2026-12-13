//! Local timing diagnostic. Use a quiet host, a release build and synthetic keys only.
use bitcoin_decaf::{
    SigningKey, ecdh, frost, musig2,
    rand_core::{TryCryptoRng, TryRng},
};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::hint::black_box;
use std::time::Instant;

type Input = [u8; 56];
const LIMIT: f64 = 4.5;
const MSG: &[u8] = b"timing diagnostic message";

struct FixedRng([u8; 64]);

impl TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for (slot, &b) in dst.iter_mut().zip(self.0.iter().cycle()) {
            *slot = b;
        }
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

fn measure<T>(input: &T, operation: &impl Fn(&T)) -> f64 {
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

// Randomize order within pairs to limit drift. Inputs are generated outside timed intervals.
fn sample_pair<T>(
    name: &str,
    count: usize,
    mut make_pair: impl FnMut(&mut shake::Shake256Reader) -> (T, T),
    operation: impl Fn(&T),
) -> f64 {
    let mut h = Shake256::default();
    h.update(b"bitcoin-decaf timing diagnostic v2");
    h.update(name.as_bytes());
    let mut stream = h.finalize_xof();
    let mut diffs = Vec::with_capacity(count);
    for i in 0..count + 128 {
        let (a, b) = make_pair(&mut stream);
        let mut order = [0];
        stream.read(&mut order);
        let diff = if order[0] & 1 == 0 {
            measure(&a, &operation) - measure(&b, &operation)
        } else {
            let second = measure(&b, &operation);
            measure(&a, &operation) - second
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

fn random_scalar(stream: &mut shake::Shake256Reader) -> Input {
    let mut out = [0; 56];
    stream.read(&mut out);
    out[55] &= 63;
    if out == [0; 56] {
        out[0] = 1;
    }
    out
}

/// Minerva / TPM-FAIL style short scalar: top 28 bytes are zero.
fn short_scalar(stream: &mut shake::Shake256Reader) -> Input {
    let mut out = [0; 56];
    stream.read(&mut out[..28]);
    if out == [0; 56] {
        out[0] = 1;
    }
    out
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

    let mut fixed_one = [0; 56];
    fixed_one[0] = 1;
    let control = sample_pair(
        "intentional extra derivation",
        512,
        |s| (fixed_one, random_scalar(s)),
        |bytes| {
            derive(bytes);
            if bytes[55] != 0 {
                derive(bytes);
            }
        },
    );
    assert!(control >= LIMIT, "positive control was silent");

    let public = SigningKey::from_bytes(&[7; 56]).unwrap().verifying_key();
    let ecdh_peer = ecdh::SecretKey::from_bytes(&[7; 56]).unwrap().public_key();
    let mut max_t = 0.0f64;

    max_t = max_t.max(sample_pair(
        "fixed base (1 vs random)",
        count,
        |s| (fixed_one, random_scalar(s)),
        derive,
    ));
    max_t = max_t.max(sample_pair(
        "fixed base (leading-zero vs full)",
        count,
        |s| (short_scalar(s), random_scalar(s)),
        derive,
    ));
    max_t = max_t.max(sample_pair(
        "variable base (1 vs random)",
        count,
        |s| (fixed_one, random_scalar(s)),
        |bytes| {
            black_box(public.mul_tweak(bytes).unwrap());
        },
    ));
    max_t = max_t.max(sample_pair(
        "variable base (leading-zero vs full)",
        count,
        |s| (short_scalar(s), random_scalar(s)),
        |bytes| {
            black_box(public.mul_tweak(bytes).unwrap());
        },
    ));
    max_t = max_t.max(sample_pair(
        "ecdh (leading-zero vs full)",
        count,
        |s| {
            (
                ecdh::SecretKey::from_bytes(&short_scalar(s)).unwrap(),
                ecdh::SecretKey::from_bytes(&random_scalar(s)).unwrap(),
            )
        },
        |sk| {
            black_box(sk.diffie_hellman(&ecdh_peer).unwrap());
        },
    ));
    max_t = max_t.max(sample_pair(
        "schnorr sign_with_aux (leading-zero key vs full)",
        count,
        |s| {
            let mut aux = [0; 32];
            s.read(&mut aux);
            (
                (SigningKey::from_bytes(&short_scalar(s)).unwrap(), aux),
                (SigningKey::from_bytes(&random_scalar(s)).unwrap(), aux),
            )
        },
        |(sk, aux)| {
            black_box(sk.sign_with_aux(MSG, aux).unwrap());
        },
    ));

    // MuSig2 commit + sign: target signer sits in slot 1 (second distinct key,
    // coefficient a_1 = 1) so the response arithmetic directly uses the short vs full key.
    let alice = SigningKey::from_bytes(&[9; 56]).unwrap();
    let short_key = SigningKey::from_bytes(&fixed_one).unwrap();
    let full_key = SigningKey::from_bytes(&[0x2a; 56]).unwrap();
    let short_ctx =
        musig2::KeyAggContext::new(&[alice.verifying_key(), short_key.verifying_key()]).unwrap();
    let full_ctx =
        musig2::KeyAggContext::new(&[alice.verifying_key(), full_key.verifying_key()]).unwrap();
    let alice_short_pub = short_ctx
        .commit(0, &alice, MSG, &mut FixedRng([3; 64]))
        .unwrap()
        .public_nonce();
    let alice_full_pub = full_ctx
        .commit(0, &alice, MSG, &mut FixedRng([3; 64]))
        .unwrap()
        .public_nonce();
    max_t = max_t.max(sample_pair(
        "musig2 commit+sign (short vs full key, a=1)",
        count / 2,
        |s| {
            let mut seed = [0; 64];
            s.read(&mut seed);
            ((true, seed), (false, seed))
        },
        |&(is_short, seed)| {
            let (ctx, sk, peer_nonce) = if is_short {
                (&short_ctx, &short_key, alice_short_pub)
            } else {
                (&full_ctx, &full_key, alice_full_pub)
            };
            let secret = ctx.commit(1, sk, MSG, &mut FixedRng(seed)).unwrap();
            let nonces = [peer_nonce, secret.public_nonce()];
            let session = musig2::Session::new(ctx, &nonces, MSG).unwrap();
            black_box(session.sign(1, sk, secret).unwrap());
        },
    ));

    // FROST commit + sign with explicit short vs full secret share scalars:
    // f(x) = a0 + a1*x => share(1) = a0 + a1, share(2) = a0 + 2*a1.
    let one_key = SigningKey::from_bytes(&fixed_one).unwrap();
    let pkg_short = frost::PublicKeyPackage::from_commitments(
        3,
        &[one_key.verifying_key(), one_key.verifying_key()],
    )
    .unwrap();
    let mut two = [0; 56];
    two[0] = 2;
    let mut three = [0; 56];
    three[0] = 3;
    let share_short_1 = frost::SecretShare::from_bytes(&pkg_short, 1, &two).unwrap();
    let share_short_2 = frost::SecretShare::from_bytes(&pkg_short, 2, &three).unwrap();

    let full_a0 = SigningKey::from_bytes(&[0x19; 56]).unwrap();
    let full_a1 = SigningKey::from_bytes(&[0x11; 56]).unwrap();
    let pkg_full = frost::PublicKeyPackage::from_commitments(
        3,
        &[full_a0.verifying_key(), full_a1.verifying_key()],
    )
    .unwrap();
    let share_full_1 = frost::SecretShare::from_bytes(&pkg_full, 1, &[0x2a; 56]).unwrap();
    let share_full_2 = frost::SecretShare::from_bytes(&pkg_full, 2, &[0x3b; 56]).unwrap();

    let peer_short_pub = share_short_2
        .commit(MSG, &mut FixedRng([6; 64]))
        .unwrap()
        .public_nonce();
    let peer_full_pub = share_full_2
        .commit(MSG, &mut FixedRng([6; 64]))
        .unwrap()
        .public_nonce();
    max_t = max_t.max(sample_pair(
        "frost commit+sign (short vs full share)",
        count / 2,
        |s| {
            let mut seed = [0; 64];
            s.read(&mut seed);
            ((true, seed), (false, seed))
        },
        |&(is_short, seed)| {
            let (pkg, share, peer_nonce) = if is_short {
                (&pkg_short, &share_short_1, peer_short_pub)
            } else {
                (&pkg_full, &share_full_1, peer_full_pub)
            };
            let secret = share.commit(MSG, &mut FixedRng(seed)).unwrap();
            let list = [(1, secret.public_nonce()), (2, peer_nonce)];
            let session = frost::Session::new(pkg, &list, MSG).unwrap();
            black_box(session.sign(share, secret).unwrap());
        },
    ));

    assert!(
        max_t < LIMIT,
        "timing signal needs investigation: {max_t:.3}"
    );
}
