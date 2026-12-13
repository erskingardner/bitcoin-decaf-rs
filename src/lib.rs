//! Decaf448 keys, Schnorr signatures and cooperative signing.
//!
//! The group follows RFC 9496. The signature protocols are experimental and
//! unaudited. Do not use them to secure funds. See the protocol specification
//! and security notes in the repository before integrating.
//!
//! # Embedded targets
//!
//! This `no_std` crate supports 32-bit and 64-bit targets. Set `default-features = false`
//! for heap-free Schnorr signing and verification, including batch verification.
//! The `alloc` feature accelerates batch verification and is enabled by the default
//! `musig2` and `frost` features. On bare metal these features require the firmware
//! to provide a global allocator.
//!
//! The optional `compact-tables` feature uses an 8 KiB fixed-base table and a single
//! point accumulator. The default table uses 28 KiB and evaluates secret scalars with
//! eight accumulators and fewer doublings. Both variants reuse the table for the
//! low and high halves of Schnorr verification.
//!
//! Supply a [`rand_core::TryCryptoRng`] for key generation, signing and randomized
//! batch verification. The [embedded example] in the repository adapts an
//! ADC-backed ESP32 hardware TRNG to the re-exported `rand_core` 0.10 traits.
//!
//! [embedded example]: https://github.com/erskingardner/bitcoin-decaf-rs#embedded-targets
#![no_std]

#[cfg(not(any(target_pointer_width = "32", target_pointer_width = "64")))]
compile_error!("bitcoin-decaf supports 32-bit and 64-bit targets only");

#[cfg(feature = "alloc")]
extern crate alloc;

mod declassify;
pub mod ecdh;
mod field;
mod group;
mod hash;
mod keys;
mod point;
mod recoding;
mod scalar;
mod schnorr;
mod table;

pub use keys::{SigningKey, VerifyingKey};
pub use rand_core;
pub use schnorr::{BatchItem, Signature, verify_batch};
pub use zeroize::Zeroizing;

/// Encoded length of a scalar, secret key or public key in bytes.
pub const KEY_LEN: usize = 56;
/// Encoded length of a Schnorr signature in bytes.
pub const SIGNATURE_LEN: usize = 112;

/// A parsing, randomness, signing or verification error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Wrong length or noncanonical scalar.
    InvalidScalar,
    /// Zero is forbidden for this key, share, multiplicative tweak, nonce or coefficient.
    ZeroScalar,
    /// Wrong length, invalid encoding or forbidden identity point.
    InvalidPoint,
    /// Malformed signature, failed signature equation or zero batch coefficient.
    InvalidSignature,
    /// The caller's random number generator failed.
    Randomness,
    /// A required collection was empty or had the wrong size, or a threshold was outside 2..=n.
    InvalidCount,
    /// Unknown, duplicate or out-of-order participant.
    InvalidParticipant,
    /// The FROST aggregate nonce is the identity, or a secret nonce does not match the session.
    InvalidNonce,
    /// The supplied signing key or share does not match the public context.
    KeyMismatch,
    /// A partial signature failed verification. The number names its signer:
    /// the zero-based key-list slot in MuSig2, the participant identifier in FROST.
    InvalidPartial(usize),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidScalar => "invalid scalar encoding",
            Self::ZeroScalar => "unexpected zero scalar",
            Self::InvalidPoint => "invalid or identity group element",
            Self::InvalidSignature => "invalid signature",
            Self::Randomness => "random number generator failed",
            Self::InvalidCount => "invalid number of inputs",
            Self::InvalidParticipant => "invalid participant or participant order",
            Self::InvalidNonce => "invalid nonce or session mismatch",
            Self::KeyMismatch => "key does not match signing context",
            Self::InvalidPartial(i) => {
                return write!(f, "invalid partial signature from signer {i}");
            }
        })
    }
}
impl core::error::Error for Error {}

#[cfg(any(feature = "musig2", feature = "frost"))]
mod multiparty;
#[cfg(any(feature = "musig2", feature = "frost"))]
pub use multiparty::{PartialSignature, PublicNonce, SecretNonce};
#[cfg(feature = "frost")]
pub mod frost;
#[cfg(feature = "musig2")]
pub mod musig2;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::Error;

    #[test]
    fn error_display() {
        for (error, expected) in [
            (Error::InvalidScalar, "invalid scalar encoding"),
            (Error::ZeroScalar, "unexpected zero scalar"),
            (Error::InvalidPoint, "invalid or identity group element"),
            (Error::InvalidSignature, "invalid signature"),
            (Error::Randomness, "random number generator failed"),
            (Error::InvalidCount, "invalid number of inputs"),
            (
                Error::InvalidParticipant,
                "invalid participant or participant order",
            ),
            (Error::InvalidNonce, "invalid nonce or session mismatch"),
            (Error::KeyMismatch, "key does not match signing context"),
            (
                Error::InvalidPartial(17),
                "invalid partial signature from signer 17",
            ),
        ] {
            let error: &dyn core::error::Error = &error;
            assert_eq!(std::format!("{error}"), expected);
        }
    }
}
