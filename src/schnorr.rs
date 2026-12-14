use crate::declassify::{Public, declassify};
use crate::{
    Error, SigningKey, VerifyingKey, group, hash,
    point::Point,
    scalar::{self, Scalar},
};
#[cfg(feature = "alloc")]
use alloc::{collections::BTreeMap, vec::Vec};
use rand_core::TryCryptoRng;
use shake::Update;
use zeroize::Zeroizing;

const BATCH: &[u8] = b"BIP0340-Decaf448/batch";
const BATCH_COEFFICIENT: &[u8] = b"BIP0340-Decaf448/batchcoef";
#[cfg(not(feature = "alloc"))]
const BATCH_CHUNK: usize = 8;

pub(crate) fn challenge(r: &[u8; 56], pk: &VerifyingKey, msg: &[u8]) -> Scalar {
    *hash::scalar(b"BIP0340-Decaf448/challenge", &[r, &pk.bytes, msg])
}

/// A canonical Schnorr signature. Parsing validates the encoding only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signature {
    pub(crate) r: VerifyingKey,
    pub(crate) s: Scalar,
}

impl Signature {
    /// Parse exactly 112 bytes. R must be non-identity and s must be below l.
    #[inline(never)]
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        if input.len() != 112 {
            return Err(Error::InvalidSignature);
        }
        let r = VerifyingKey::from_bytes(&input[..56]).map_err(|_| Error::InvalidSignature)?;
        let mut s = Scalar::ZERO;
        scalar::parse(&input[56..], &mut s).map_err(|_| Error::InvalidSignature)?;
        Ok(Self { r, s })
    }

    /// Encode as R followed by a little-endian scalar.
    pub fn to_bytes(self) -> [u8; 112] {
        Self::encode(&self.r, &self.s)
    }

    fn encode(r: &VerifyingKey, s: &Scalar) -> [u8; 112] {
        let mut out = [0; 112];
        out[..56].copy_from_slice(&r.bytes);
        out[56..].copy_from_slice(&scalar::bytes(s));
        out
    }

    // R's encoding was checked when the verifying key was constructed.
    // Check the response's wire encoding before checking the equation.
    // Callers pass an already-public or already-declassified response scalar.
    pub(crate) fn checked(
        r: &VerifyingKey,
        s: Scalar,
        pk: &VerifyingKey,
        msg: &[u8],
    ) -> Result<Self, Error> {
        let s_bytes = scalar::bytes(&s);
        let mut parsed = Scalar::ZERO;
        scalar::parse(&s_bytes, &mut parsed).map_err(|_| Error::InvalidSignature)?;
        let sig = Self { r: *r, s: parsed };
        pk.verify(msg, &sig)?;
        Ok(sig)
    }
}

impl SigningKey {
    /// Sign a message using fresh auxiliary randomness.
    ///
    /// Does not verify the resulting signature before returning it. Use
    /// [`Self::sign_checked`] to run a post-signing verification check before
    /// release.
    pub fn sign(&self, msg: &[u8], rng: &mut impl TryCryptoRng) -> Result<Signature, Error> {
        let aux = Self::random_aux(rng)?;
        self.sign_with_aux(msg, &aux)
    }

    /// Sign a message using fresh auxiliary randomness and verify the result
    /// before releasing it.
    pub fn sign_checked(
        &self,
        msg: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<Signature, Error> {
        let aux = Self::random_aux(rng)?;
        self.sign_with_aux_checked(msg, &aux)
    }

    fn random_aux(rng: &mut impl TryCryptoRng) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut aux = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut *aux)
            .map_err(|_| Error::Randomness)?;
        Ok(aux)
    }

    /// Sign using explicit auxiliary randomness. All zeros gives deterministic
    /// signatures.
    ///
    /// Prefer [`Self::sign`] with fresh randomness in production. Purely
    /// deterministic signing (`aux = [0; 32]`) is exposed to differential
    /// fault attacks; use [`Self::sign_with_aux_checked`] to run a
    /// post-signing verification check before release.
    #[inline(never)]
    pub fn sign_with_aux(&self, msg: &[u8], aux: &[u8; 32]) -> Result<Signature, Error> {
        let pk = self.verifying_key();
        let mut s = Zeroizing::new(Scalar::ZERO);
        let r = self.sign_response(msg, aux, &pk, &mut s)?;
        let mut s = *s;
        declassify(Public::Response, &mut s);
        Ok(Signature { r, s })
    }

    /// Sign using explicit auxiliary randomness and verify the result before
    /// releasing it. All zeros gives deterministic signatures.
    ///
    /// Prefer [`Self::sign`] or [`Self::sign_checked`] with fresh randomness in
    /// production. Purely deterministic signing (`aux = [0; 32]`) is still
    /// vulnerable to differential fault attacks if a fault bypasses or leaks
    /// through the release check, which runs the variable-time verifier even on
    /// a response it withholds.
    #[inline(never)]
    pub fn sign_with_aux_checked(&self, msg: &[u8], aux: &[u8; 32]) -> Result<Signature, Error> {
        let sig = self.sign_with_aux(msg, aux)?;
        Signature::checked(&sig.r, sig.s, &self.verifying_key(), msg)
    }

    // The nonce and response arithmetic finishes before the release check needs its stack.
    #[inline(never)]
    fn sign_response(
        &self,
        msg: &[u8],
        aux: &[u8; 32],
        pk: &VerifyingKey,
        response: &mut Zeroizing<Scalar>,
    ) -> Result<VerifyingKey, Error> {
        let mut mask = hash::hash::<56>(b"BIP0340-Decaf448/aux", &[aux]);
        for (m, d) in mask.iter_mut().zip(self.to_bytes().iter()) {
            *m ^= d;
        }
        let k = hash::scalar(b"BIP0340-Decaf448/nonce", &[&*mask, &pk.bytes, msg]);
        scalar::nonzero(&k)?;
        let r = VerifyingKey::new(&group::mul_base(&k))?;
        // e, then e*d, then k + e*d, in one wiped place.
        **response = challenge(&r.bytes, pk, msg);
        scalar::mul_assign(response, &self.secret);
        scalar::add_assign(response, &k);
        Ok(r)
    }
}

impl VerifyingKey {
    /// Verify the Schnorr equation. Variable time on public inputs.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Error> {
        let e = challenge(&sig.r.bytes, self, msg);
        if group::verify_half_size_vartime(&sig.s, &e, &self.point, &sig.r.point) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

/// One public input to batch verification.
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a> {
    /// Signer's public key.
    pub key: &'a VerifyingKey,
    /// Exact message bytes.
    pub message: &'a [u8],
    /// Canonically decoded signature.
    pub signature: &'a Signature,
}

/// Verify a nonempty batch with fresh random coefficients bound to all inputs.
///
/// With `alloc`, this probabilistic check uses heap scratch space proportional
/// to the batch size. Without `alloc`, it processes the batch in fixed-size
/// chunks on the stack. Use individual verification when deterministic
/// acceptance is required.
pub fn verify_batch(items: &[BatchItem<'_>], rng: &mut impl TryCryptoRng) -> Result<(), Error> {
    let mut response = Scalar::ZERO;
    let mut sum = Point::IDENTITY;
    combine(items, rng, &mut response, &mut sum)?;
    if bool::from(sum.ct_eq(&group::mul_base_vartime(&response))) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

#[inline(never)]
fn batch_key(seed: [u8; 32], items: &[BatchItem<'_>]) -> [u8; 64] {
    let mut transcript = hash::tagged(BATCH);
    transcript.update(&seed);
    for item in items {
        transcript.update(&item.key.bytes);
        transcript.update(&item.signature.to_bytes());
        transcript.update(&(item.message.len() as u64).to_le_bytes());
        transcript.update(item.message);
    }
    hash::finish::<64>(transcript)
}

// Both sides of the batch equation: sum u_i*s_i and sum (u_i*R_i + u_i*c_i*P_i).
// Accepting or rejecting never reveals a coefficient, so the known-answer test
// reads the two sides here. Fill the caller's buffers to keep copies off the stack.
fn combine(
    items: &[BatchItem<'_>],
    rng: &mut impl TryCryptoRng,
    response: &mut Scalar,
    sum: &mut Point,
) -> Result<(), Error> {
    let Some(first) = items.first() else {
        return Err(Error::InvalidCount);
    };
    let mut seed = [0; 32];
    rng.try_fill_bytes(&mut seed)
        .map_err(|_| Error::Randomness)?;
    // The first nonce contributes directly because its coefficient is one.
    if items.len() == 1 {
        *response = first.signature.s;
        *sum = combine_single(first);
        Ok(())
    } else {
        *response = Scalar::ZERO;
        *sum = first.signature.r.point;
        combine_batch(items, &batch_key(seed, items), response, sum)
    }
}

// Keep the single multiplication's scratch space off the chunked path.
#[inline(never)]
fn combine_single(item: &BatchItem<'_>) -> Point {
    let e = challenge(&item.signature.r.bytes, item.key, item.message);
    let ep = group::sum_products_vartime(&[(e, item.key.point)]);
    item.signature.r.point.add(&ep)
}

fn batch_coefficient(key: &[u8; 64], i: usize) -> Result<Scalar, Error> {
    let index = i as u64;
    let u = *hash::scalar(BATCH_COEFFICIENT, &[key, &index.to_le_bytes()]);
    if u == Scalar::ZERO {
        Err(Error::InvalidSignature)
    } else {
        Ok(u)
    }
}

#[cfg(feature = "alloc")]
fn combine_batch(
    items: &[BatchItem<'_>],
    key: &[u8; 64],
    response: &mut Scalar,
    sum: &mut Point,
) -> Result<(), Error> {
    let mut terms = Vec::with_capacity(items.len() - 1);
    let mut keys = BTreeMap::new();
    for (i, item) in items.iter().enumerate() {
        let u = if i == 0 {
            Scalar::ONE
        } else {
            let u = batch_coefficient(key, i)?;
            terms.push((u, item.signature.r.point));
            u
        };
        *response += u * item.signature.s;
        let e = challenge(&item.signature.r.bytes, item.key, item.message);
        let (weight, _) = keys
            .entry(item.key.bytes)
            .or_insert((Scalar::ZERO, &item.key.point));
        *weight += u * e;
    }
    terms.reserve_exact(keys.len());
    terms.extend(
        keys.into_values()
            .filter_map(|(weight, point)| (weight != Scalar::ZERO).then_some((weight, *point))),
    );
    *sum = sum.add(&group::sum_products_vartime(&terms));
    Ok(())
}

#[cfg(not(feature = "alloc"))]
#[inline(never)]
fn combine_batch(
    items: &[BatchItem<'_>],
    key: &[u8; 64],
    response: &mut Scalar,
    sum: &mut Point,
) -> Result<(), Error> {
    for (pass, chunk) in items.chunks(BATCH_CHUNK).enumerate() {
        let start = usize::from(pass == 0);
        let mut digits = [group::PackedRadix16::ZERO; 2 * BATCH_CHUNK];
        recode_batch_chunk(chunk, key, pass, start, response, &mut digits)?;
        let points = group::pippenger_vartime(&digits[start..2 * chunk.len()], |i| {
            let slot = i + start;
            let item = &chunk[slot / 2];
            if slot % 2 == 0 {
                &item.signature.r.point
            } else {
                &item.key.point
            }
        });
        *sum = sum.add(&points);
    }
    Ok(())
}

// Keep the coefficient and challenge arithmetic off the stack during Pippenger.
#[cfg(not(feature = "alloc"))]
#[inline(never)]
fn recode_batch_chunk(
    chunk: &[BatchItem<'_>],
    key: &[u8; 64],
    pass: usize,
    start: usize,
    response: &mut Scalar,
    digits: &mut [group::PackedRadix16; 2 * BATCH_CHUNK],
) -> Result<(), Error> {
    for (i, item) in chunk.iter().enumerate() {
        let u = if i < start {
            Scalar::ONE
        } else {
            let u = batch_coefficient(key, pass * BATCH_CHUNK + i)?;
            digits[2 * i].recode(&u);
            u
        };
        *response += u * item.signature.s;
        let e = challenge(&item.signature.r.bytes, item.key, item.message);
        digits[2 * i + 1].recode(&(u * e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_check_rejects_faulty_response() {
        let key = SigningKey::from_bytes(&[1; 56]).unwrap();
        let sig = key.sign_with_aux(b"fault", &[3; 32]).unwrap();
        assert_eq!(
            Signature::checked(&sig.r, sig.s + Scalar::ONE, &key.verifying_key(), b"fault"),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn checked_signing_matches_unchecked() {
        let key = SigningKey::from_bytes(&[1; 56]).unwrap();
        let sig = key.sign_with_aux(b"checked", &[3; 32]).unwrap();
        assert_eq!(
            sig,
            key.sign_with_aux_checked(b"checked", &[3; 32]).unwrap()
        );
        assert_eq!(
            key.sign(b"checked", &mut Seed([3; 32])).unwrap(),
            key.sign_checked(b"checked", &mut Seed([3; 32])).unwrap()
        );
    }

    struct Seed([u8; 32]);
    impl rand_core::TryRng for Seed {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.copy_from_slice(&self.0);
            Ok(())
        }
    }
    impl TryCryptoRng for Seed {}

    fn vector<const N: usize>(name: &str) -> [u8; N] {
        let hex = include_str!("../vectors/protocols_v1.txt")
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap();
        assert_eq!(hex.len(), 2 * N);
        core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    // The same nine entries, seed and two wrong responses as reference/protocols.py.
    #[test]
    fn batch_equation_matches_python_reference() {
        let data: [u8; 296] = core::array::from_fn(|i| i as u8);
        let keys: [SigningKey; 9] =
            core::array::from_fn(|i| SigningKey::from_bytes(&[i as u8 + 1; 56]).unwrap());
        let public = keys.each_ref().map(SigningKey::verifying_key);
        let mut signatures: [Signature; 9] =
            core::array::from_fn(|i| keys[i].sign_with_aux(&data[..37 * i], &[0; 32]).unwrap());
        signatures[1].s += Scalar::ONE;
        signatures[4].s -= Scalar::ONE;
        let items: [BatchItem<'_>; 9] = core::array::from_fn(|i| BatchItem {
            key: &public[i],
            message: &data[..37 * i],
            signature: &signatures[i],
        });
        let seed = core::array::from_fn(|i| 41 + i as u8);
        let mut response = Scalar::ZERO;
        let mut sum = Point::IDENTITY;
        combine(&items, &mut Seed(seed), &mut response, &mut sum).unwrap();
        assert_eq!(scalar::bytes(&response), vector("batch.response"));
        assert_eq!(sum.encode(), vector("batch.sum"));
    }
}
