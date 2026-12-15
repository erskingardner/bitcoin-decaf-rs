//! Test-only shared machinery. Deterministic entropy must never reach an application.
use bitcoin_decaf::rand_core::{TryCryptoRng, TryRng};
use ed448_goldilocks::{
    CompressedDecaf, DecafPoint, DecafScalar, WideDecafScalarBytes,
    elliptic_curve::ff::PrimeField,
    shake::{ExtendableOutput, Shake256, Shake256Reader, Update, XofReader},
};
use std::sync::LazyLock;

pub struct Fixture(Shake256Reader);

pub fn rng(seed: &[u8]) -> Fixture {
    let mut h = Shake256::default();
    h.update(b"bitcoin-decaf/fuzz-only");
    h.update(seed);
    Fixture(h.finalize_xof())
}

impl Fixture {
    /// The bytes the next draws will return, left in the stream for the library.
    pub fn peek<const N: usize>(&self) -> [u8; N] {
        let mut out = [0; N];
        self.0.clone().read(&mut out);
        out
    }
}

impl TryCryptoRng for Fixture {}
impl TryRng for Fixture {
    type Error = core::convert::Infallible;
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dst);
        Ok(())
    }
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.0.read(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.0.read(&mut b);
        Ok(u64::from_le_bytes(b))
    }
}

/// A canonical encoding of a group element, permitting the identity.
pub fn point_or_identity(bytes: &[u8]) -> Option<DecafPoint> {
    let bytes: [u8; 56] = bytes.try_into().ok()?;
    Option::<DecafPoint>::from(CompressedDecaf(bytes).decompress())
        .filter(|p| p.compress().0 == bytes)
}

/// A canonical encoding of a group element other than the identity.
pub fn point(bytes: &[u8]) -> Option<DecafPoint> {
    point_or_identity(bytes).filter(|_| bytes != [0; 56])
}

/// A canonical encoding of a scalar.
pub fn scalar(bytes: &[u8]) -> Option<DecafScalar> {
    DecafScalar::from_repr(bytes.try_into().ok()?).into()
}

/// `H(tag, x, n)` for the concatenation `x` of `parts`, as a stream.
fn hash(tag: &str, parts: &[&[u8]]) -> Shake256Reader {
    let mut prefix = [0; 68];
    let mut h = Shake256::default();
    h.update(tag.as_bytes());
    h.finalize_xof().read(&mut prefix);
    let mut h = Shake256::default();
    h.update(&prefix);
    h.update(&prefix);
    for part in parts {
        h.update(part);
    }
    h.finalize_xof()
}

/// `D(tag, x)`.
fn digest(tag: &str, parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0; 64];
    hash(tag, parts).read(&mut out);
    out
}

/// `F(tag, x)`.
pub fn hash_to_scalar(tag: &str, parts: &[&[u8]]) -> DecafScalar {
    let mut wide = WideDecafScalarBytes::default();
    hash(tag, parts).read(&mut wide);
    DecafScalar::from_bytes_mod_order_wide(&wide)
}

fn challenge(r: &[u8], pk: &[u8], message: &[u8]) -> DecafScalar {
    hash_to_scalar("BIP0340-Decaf448/challenge", &[r, pk, message])
}

/// Separate group operations and transcript construction. Compare compressed
/// R directly, so a noncanonical R cannot pass even if a decoder reduces it.
pub fn verify(pk: &[u8; 56], message: &[u8], sig: &[u8; 112]) -> bool {
    let (Some(key), Some(s)) = (point(pk), scalar(&sig[56..])) else {
        return false;
    };
    let e = challenge(&sig[..56], pk, message);
    sig[..56] != [0; 56] && (DecafPoint::GENERATOR * s - key * e).compress().0 == sig[..56]
}

// From here on: what docs/PROTOCOLS.md says an honest run must output, computed
// from the secrets and the random bytes alone. Each sum of points in a protocol
// is taken as the sum of their discrete logarithms, so nothing follows the
// library's group operations.

/// The encoding of `k*G`, as the sum of the doublings of `G` at the set bits of
/// `k`. RustCrypto's own multiplication doubles and adds at each of 448 bits,
/// and the targets call this several times in every execution.
fn mul_base(k: DecafScalar) -> [u8; 56] {
    static DOUBLINGS: LazyLock<[DecafPoint; 448]> = LazyLock::new(|| {
        let mut table = [DecafPoint::GENERATOR; 448];
        for i in 1..448 {
            table[i] = table[i - 1] + table[i - 1];
        }
        table
    });
    let set = DOUBLINGS.iter().zip(k.bits()).filter(|(_, bit)| *bit);
    set.map(|(p, _)| p).sum::<DecafPoint>().compress().0
}

/// `R || S(k + c*d)` for the nonce `k` and the secret `d` of the key `pk`.
fn respond(k: DecafScalar, d: DecafScalar, pk: &[u8; 56], message: &[u8]) -> [u8; 112] {
    let r = mul_base(k);
    let mut signature = [0; 112];
    signature[..56].copy_from_slice(&r);
    signature[56..].copy_from_slice(&(k + challenge(&r, pk, message) * d).to_bytes());
    signature
}

/// The signature of the single-signer section for a canonical nonzero secret.
pub fn sign(secret: &[u8; 56], aux: &[u8; 32], message: &[u8]) -> [u8; 112] {
    let d = scalar(secret).unwrap();
    let pk = mul_base(d);
    let mut t = [0; 56];
    hash("BIP0340-Decaf448/aux", &[aux]).read(&mut t);
    for (mask, byte) in t.iter_mut().zip(secret) {
        *mask ^= byte;
    }
    let k = hash_to_scalar("BIP0340-Decaf448/nonce", &[&t, &pk, message]);
    respond(k, d, &pk, message)
}

/// The secret nonce pair of the common multiparty rules for the random string `w`
/// and optional auxiliary session bytes `extra`.
fn nonces(
    tag: &str,
    w: &[u8; 64],
    x: DecafScalar,
    context: &[u8; 64],
    extra: &[u8],
) -> [DecafScalar; 2] {
    let extra_len = (extra.len() as u64).to_le_bytes();
    [0, 1].map(|i| hash_to_scalar(tag, &[w, &x.to_bytes(), context, &extra_len, extra, &[i]]))
}

/// The aggregate key and the signature of a MuSig2 session in which slot `i`
/// holds `secrets[i]` and draws `random[i]`.
///
/// The session is the plain Schnorr signature of the aggregate secret under
/// the nonce `sum d_i + b * sum e_i`. Honest signers reach a zero nonce with
/// negligible probability, so the rule that replaces an identity `R` by `G`
/// is left out.
pub fn musig2(
    secrets: &[[u8; 56]],
    tweaks: &[[u8; 56]],
    random: &[[u8; 64]],
    message: &[u8],
) -> ([u8; 56], [u8; 112]) {
    musig2_full(secrets, tweaks, &[], random, &[], message)
}

/// MuSig2 oracle supporting raw tweaks, chained hashed tweaks and auxiliary nonce salt.
pub fn musig2_full(
    secrets: &[[u8; 56]],
    tweaks: &[[u8; 56]],
    hashed_tweaks: &[&[u8]],
    random: &[[u8; 64]],
    extra: &[u8],
    message: &[u8],
) -> ([u8; 56], [u8; 112]) {
    let secrets: Vec<_> = secrets.iter().map(|x| scalar(x).unwrap()).collect();
    let keys: Vec<_> = secrets.iter().map(|x| mul_base(*x)).collect();
    let list = digest("MuSig2-Decaf448/v1/list", &[&keys.concat()]);
    let second = keys.iter().find(|key| **key != keys[0]);
    let mut q: DecafScalar = tweaks.iter().map(|t| scalar(t).unwrap()).sum();
    for (x, key) in secrets.iter().zip(&keys) {
        q += if Some(key) == second {
            *x
        } else {
            hash_to_scalar("MuSig2-Decaf448/v1/coefficient", &[&list, key]) * x
        };
    }
    for data in hashed_tweaks {
        let current = mul_base(q);
        q += hash_to_scalar("MuSig2-Decaf448/v1/tweak", &[&current, data]);
    }
    let pk = mul_base(q);
    let (mut d, mut e) = (DecafScalar::ZERO, DecafScalar::ZERO);
    for (i, (x, w)) in secrets.iter().zip(random).enumerate() {
        let slot = (i as u64).to_le_bytes();
        let context = digest("MuSig2-Decaf448/v1/context", &[&list, &pk, &slot, message]);
        let [first, second] = nonces("MuSig2-Decaf448/v1/nonce", w, *x, &context, extra);
        d += first;
        e += second;
    }
    let b = hash_to_scalar(
        "MuSig2-Decaf448/v1/noncecoef",
        &[&mul_base(d), &mul_base(e), &pk, message],
    );
    (pk, respond(d + b * e, q, &pk, message))
}

/// The package digest and the signature of a FROST session.
///
/// `dealer` holds the random bytes of each coefficient above the constant
/// term `secret`, lowest degree first. `signers` pairs each identifier with
/// the 64 random bytes it draws, in increasing order. With at least as many
/// signers as coefficients, the Lagrange weights interpolate their shares to
/// the constant term, so the responses sum to `k + c*secret` for the nonce
/// `k = sum (d_i + rho_i*e_i)`.
pub fn frost(
    secret: &[u8; 56],
    dealer: &[[u8; 112]],
    n: u16,
    signers: &[(u16, [u8; 64])],
    message: &[u8],
) -> ([u8; 64], [u8; 112]) {
    frost_with_extra(secret, dealer, n, signers, &[], message)
}

/// FROST oracle from dealer seeds with optional auxiliary nonce salt.
pub fn frost_with_extra(
    secret: &[u8; 56],
    dealer: &[[u8; 112]],
    n: u16,
    signers: &[(u16, [u8; 64])],
    extra: &[u8],
    message: &[u8],
) -> ([u8; 64], [u8; 112]) {
    let mut coefficients = vec![scalar(secret).unwrap()];
    for seed in dealer {
        coefficients.push(hash_to_scalar("Decaf448-Scalar/v1/random", &[seed]));
    }
    frost_from_coefficients(&coefficients, n, signers, extra, message)
}

/// FROST oracle from explicit polynomial coefficients and optional auxiliary nonce salt.
pub fn frost_from_coefficients(
    coefficients: &[DecafScalar],
    n: u16,
    signers: &[(u16, [u8; 64])],
    extra: &[u8],
    message: &[u8],
) -> ([u8; 64], [u8; 112]) {
    let commitments: Vec<_> = coefficients.iter().map(|a| mul_base(*a)).collect();
    let pk = commitments[0];
    let package = digest(
        "FROST-Decaf448/v1/package",
        &[&n.to_le_bytes(), &commitments.concat()],
    );
    let mut pairs = Vec::new();
    let mut list = Vec::new();
    for (id, w) in signers {
        let x = DecafScalar::from(*id);
        let share = coefficients
            .iter()
            .rev()
            .fold(DecafScalar::ZERO, |y, a| y * x + a);
        let context = digest(
            "FROST-Decaf448/v1/context",
            &[&package, &id.to_le_bytes(), message],
        );
        let [d, e] = nonces("FROST-Decaf448/v1/nonce", w, share, &context, extra);
        list.extend(x.to_bytes());
        list.extend(mul_base(d));
        list.extend(mul_base(e));
        pairs.push((x, d, e));
    }
    let m = digest("FROST-Decaf448/v1/message", &[message]);
    let j = digest("FROST-Decaf448/v1/commitments", &[&list]);
    let k = pairs
        .iter()
        .map(|(x, d, e)| {
            let rho = hash_to_scalar("FROST-Decaf448/v1/binding", &[&pk, &m, &j, &x.to_bytes()]);
            d + rho * e
        })
        .sum();
    (package, respond(k, coefficients[0], &pk, message))
}
