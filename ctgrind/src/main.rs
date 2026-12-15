//! Memcheck harness for the library's own source files, compiled here with a `declassify`
//! that makes the Memcheck request. Keep the Valgrind client assembly and test-only access
//! out of the library.
#![allow(dead_code)]
extern crate alloc;
use bitcoin_decaf::Error;
use core::hint::black_box;
use keys::{SigningKey, VerifyingKey};
use multiparty::{PartialSignature, PublicNonce, SecretNonce};
use schnorr::Signature;
mod declassify;
#[path = "../../src/ecdh.rs"]
mod ecdh;
#[path = "../../src/field.rs"]
mod field;
#[path = "../../src/frost.rs"]
mod frost;
#[path = "../../src/group.rs"]
mod group;
#[path = "../../src/hash.rs"]
mod hash;
#[path = "../../src/keys.rs"]
mod keys;
#[path = "../../src/multiparty.rs"]
mod multiparty;
#[path = "../../src/musig2.rs"]
mod musig2;
#[path = "../../src/point.rs"]
mod point;
#[path = "../../src/recoding.rs"]
mod recoding;
#[path = "../../src/scalar.rs"]
mod scalar;
#[path = "../../src/schnorr.rs"]
mod schnorr;
#[path = "../../src/table.rs"]
mod table;
mod valgrind;

/// A copy of `value` whose bytes memcheck treats as secret (undefined).
///
/// Only used on plain-data types (scalars, field elements, byte arrays): a tainted pointer
/// would make every access through it an error.
fn secret<T: Copy>(value: T) -> T {
    let mut slot = black_box(value);
    valgrind::make_undefined(core::ptr::from_mut(&mut slot).cast::<u8>(), size_of::<T>());
    slot
}

/// Declassify a whole value: the operation that produced it is over and it is public now.
fn public<T>(mut value: T) -> T {
    valgrind::make_defined(core::ptr::from_mut(&mut value).cast::<u8>(), size_of::<T>());
    value
}

fn check<const N: usize>(name: &str, data: [u8; 112], op: impl Fn([u8; 112]) -> [u8; N]) {
    let expected = op(black_box(data));
    let before = valgrind::error_count();
    let actual = public(op(secret(data)));
    assert_eq!(expected, actual, "{name} result");
    assert_eq!(
        before,
        valgrind::error_count(),
        "secret-dependent branch or index in {name}"
    );
}

/// What a flow does to each of its secret inputs: nothing, or mark it secret for memcheck.
type Mark = fn(&mut [u8]);

fn plain(_: &mut [u8]) {}

fn tainted(bytes: &mut [u8]) {
    valgrind::make_undefined(bytes.as_mut_ptr(), bytes.len());
}

/// The caller's random number generator: a reproducible stream whose output is secret.
struct Entropy(u8, Mark);

impl rand_core::TryRng for Entropy {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0 += 1;
        dst.fill(self.0);
        self.1(dst);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Entropy {}

/// Run what a caller runs, first plainly and then with every secret input marked. Both runs
/// must return the same bytes, and the marked one must not add a memcheck report.
///
/// A flow returns its public outputs as the library gave them, so one that still depends on
/// a secret is a report when the two runs are compared. It declassifies its secret outputs.
fn flow(name: &str, run: fn(Mark) -> Vec<u8>) {
    let expected = run(plain);
    let before = valgrind::error_count();
    assert_eq!(expected, run(tainted), "{name} result");
    assert_eq!(
        before,
        valgrind::error_count(),
        "secret-dependent branch or index in {name}"
    );
}

const MESSAGE: &[u8] = b"message";

fn keys(mark: Mark) -> Vec<u8> {
    let key = SigningKey::generate(&mut Entropy(0, mark)).unwrap();
    let imported = SigningKey::from_bytes(&*key.to_bytes()).unwrap();
    let mut tweak = [3; 56];
    mark(&mut tweak);
    let derived = [
        imported,
        key.add_tweak(&tweak).unwrap(),
        key.mul_tweak(&tweak).unwrap(),
        key.negate(),
    ];
    let mut out = Vec::new();
    for key in &derived {
        out.extend(key.verifying_key().to_bytes());
        out.extend(public(*key.to_bytes()));
    }
    out.extend(key.verifying_key().add_tweak(&tweak).unwrap().to_bytes());
    out.extend(key.verifying_key().mul_tweak(&tweak).unwrap().to_bytes());
    // Tainted boundary and error paths.
    let mut noncanonical = [0xff; 56];
    let mut zero = [0; 56];
    mark(&mut noncanonical);
    mark(&mut zero);
    assert_eq!(
        SigningKey::from_bytes(&noncanonical).unwrap_err(),
        Error::InvalidScalar
    );
    assert_eq!(
        SigningKey::from_bytes(&zero).unwrap_err(),
        Error::ZeroScalar
    );
    let negated = key.negate().to_bytes();
    assert_eq!(key.add_tweak(&*negated).unwrap_err(), Error::ZeroScalar);
    assert_eq!(key.mul_tweak(&zero).unwrap_err(), Error::ZeroScalar);
    assert_eq!(
        key.verifying_key().add_tweak(&*negated).unwrap_err(),
        Error::InvalidPoint
    );
    assert_eq!(
        key.verifying_key().mul_tweak(&zero).unwrap_err(),
        Error::ZeroScalar
    );
    out
}

fn signing(mark: Mark) -> Vec<u8> {
    let mut rng = Entropy(0, mark);
    let key = SigningKey::generate(&mut rng).unwrap();
    let signature = key.sign(MESSAGE, &mut rng).unwrap();
    let checked = key.sign_checked(MESSAGE, &mut rng).unwrap();
    let dh_key = ecdh::SecretKey::generate(&mut rng).unwrap();
    let dh_imported = ecdh::SecretKey::from_bytes(&*dh_key.to_bytes()).unwrap();
    let mut noncanonical = [0xff; 56];
    let mut zero = [0; 56];
    mark(&mut noncanonical);
    mark(&mut zero);
    assert_eq!(
        ecdh::SecretKey::from_bytes(&noncanonical).unwrap_err(),
        Error::InvalidScalar
    );
    assert_eq!(
        ecdh::SecretKey::from_bytes(&zero).unwrap_err(),
        Error::ZeroScalar
    );
    let peer = ecdh::SecretKey::from_bytes(&[2; 56]).unwrap().public_key();
    let shared = dh_imported.diffie_hellman(&peer).unwrap();
    [
        signature.to_bytes().as_slice(),
        checked.to_bytes().as_slice(),
        &public(*dh_imported.to_bytes()),
        &public(*shared),
    ]
    .concat()
}

fn two_of_two(mark: Mark) -> Vec<u8> {
    let mut rng = Entropy(0, mark);
    let keys = [(); 2].map(|()| SigningKey::generate(&mut rng).unwrap());
    let mut context =
        musig2::KeyAggContext::new(&keys.each_ref().map(SigningKey::verifying_key)).unwrap();
    context.add_hashed_tweak(b"ctgrind-tweak").unwrap();
    let first = context
        .commit_with_extra(0, &keys[0], MESSAGE, b"attempt-1", &mut rng)
        .unwrap();
    let second = context
        .commit_with_extra(1, &keys[1], MESSAGE, b"attempt-1", &mut rng)
        .unwrap();
    let nonces = [first.public_nonce(), second.public_nonce()];
    let session = musig2::Session::new(&context, &nonces, MESSAGE).unwrap();
    let partials = [
        session.sign(0, &keys[0], first).unwrap(),
        session.sign_checked(1, &keys[1], second).unwrap(),
    ];
    let mut out = session.aggregate(&partials).unwrap().to_bytes().to_vec();
    for (nonce, partial) in nonces.iter().zip(partials) {
        out.extend(nonce.to_bytes());
        out.extend(partial.to_bytes());
    }
    // Exercise PreNonce, AggNonce session and stateless deterministic last-signer.
    let pre =
        musig2::PreNonce::generate_with_extra(&keys[0], Some(&context), b"pool", &mut rng).unwrap();
    let other_agg = musig2::AggNonce::from(pre.public_nonce());
    let (det_pub, det_partial) = context
        .deterministic_sign_checked(1, &keys[1], other_agg, MESSAGE, &mut rng)
        .unwrap();
    let full_agg = other_agg.add(&musig2::AggNonce::from(det_pub));
    let agg_session = musig2::Session::from_agg_nonce(&context, full_agg, MESSAGE).unwrap();
    let pre_partial = agg_session
        .sign_precommitted_checked(0, &keys[0], pre)
        .unwrap();
    let combined = [pre_partial, det_partial];
    let det_nonces = [other_agg, musig2::AggNonce::from(det_pub)];
    out.extend(det_pub.to_bytes());
    for (a, p) in det_nonces.iter().zip(combined) {
        out.extend(a.to_bytes());
        out.extend(p.to_bytes());
    }
    out
}

fn two_of_three(mark: Mark) -> Vec<u8> {
    let mut rng = Entropy(0, mark);
    let key = SigningKey::generate(&mut rng).unwrap();
    let (package, dealt) = frost::deal(&key, 2, 3, &mut rng).unwrap();
    let mut out = package.fingerprint().to_vec();
    // Each share leaves the dealer as bytes and is imported by its holder.
    let shares: Vec<_> = dealt
        .iter()
        .map(|share| {
            let bytes = share.to_bytes();
            out.extend(public(*bytes));
            frost::SecretShare::from_bytes(&package, share.identifier(), &*bytes).unwrap()
        })
        .collect();
    let (one, three) = (&shares[0], &shares[2]);
    assert_eq!(
        frost::SecretShare::from_bytes(&package, 2, &*one.to_bytes()).unwrap_err(),
        Error::KeyMismatch
    );
    let first = one
        .commit_with_extra(MESSAGE, b"attempt-1", &mut rng)
        .unwrap();
    let second = three
        .commit_with_extra(MESSAGE, b"attempt-1", &mut rng)
        .unwrap();
    let list = [(1, first.public_nonce()), (3, second.public_nonce())];
    let session = frost::Session::new(&package, &list, MESSAGE).unwrap();
    let partials = [
        (1, session.sign(one, first).unwrap()),
        (3, session.sign_checked(three, second).unwrap()),
    ];
    out.extend(session.aggregate(&partials).unwrap().to_bytes());
    for ((_, nonce), (_, partial)) in list.iter().zip(partials) {
        out.extend(nonce.to_bytes());
        out.extend(partial.to_bytes());
    }
    out
}

fn main() {
    assert!(valgrind::is_running(), "run under Linux Valgrind Memcheck");
    // Positive control. This report is expected and proves taint is active.
    let before = valgrind::error_count();
    let index = secret(black_box(2usize));
    black_box(black_box([0u8, 1, 2, 3])[index]);
    assert!(valgrind::error_count() > before, "silent positive control");
    eprintln!("End of intentional positive control. All following checks must be clean.");
    let peer = group::mul_base(&hash::scalar(b"test", &[b"peer"]));
    for input in [
        [0; 112],
        [255; 112],
        core::array::from_fn(|i| (i * 37) as u8),
    ] {
        check("wide reduction", input, |b| {
            scalar::bytes(&scalar::reduce(&b))
        });
        check("fixed base", input, |b| {
            group::mul_base(&scalar::reduce(&b)).encode()
        });
        check("variable base", input, |b| {
            group::mul_secret(&scalar::reduce(&b), &peer).encode()
        });
        check("nonce derivation", input, |b| {
            scalar::bytes(&hash::scalar(b"BIP0340-Decaf448/nonce", &[&b, b"message"]))
        });
        check("response arithmetic", input, |b| {
            let d = scalar::reduce(&b);
            let k = hash::scalar(b"first", &[&b]);
            let t = hash::scalar(b"second", &[&b]);
            // k + t * public + challenge * d, with the library's in-place steps.
            let mut z = hash::scalar(b"public", &[]);
            scalar::mul_assign(&mut z, &t);
            scalar::add_assign(&mut z, &k);
            let mut share = hash::scalar(b"challenge", &[]);
            scalar::mul_assign(&mut share, &d);
            scalar::add_assign(&mut z, &share);
            scalar::bytes(&z)
        });
    }
    println!("Passed 15 secret arithmetic checks");
    flow("keys, tweaks and negation", keys);
    flow("signing and key agreement", signing);
    flow("MuSig2", two_of_two);
    flow("FROST", two_of_three);
    // An entry that no secret reaches is not needed. One that a secret reaches from two calls
    // covers a place its reason was not written for.
    let reached = declassify::reached();
    assert!(
        reached
            .iter()
            .map(|(entry, _)| entry)
            .eq(declassify::ENTRIES),
        "the declassification list is not the calls that a secret reached: {reached:?}"
    );
    println!(
        "Passed 4 public API flows, declassifying at {} listed calls",
        reached.len()
    );
}
