//! The values computed from a secret that may decide a branch or a memory address.
//!
//! Code that handles a key, a share, a nonce, a tweak or the random output behind one of them
//! must not let the value decide which instructions run or which addresses they touch. The
//! seed of batch verification is not such a value: it protects no secret, and its coefficients
//! are recoded in variable time. A value listed in [`Public`] is exempt for one of two reasons:
//!
//! - it is public: the caller publishes it, or the library is about to release it;
//! - it is one bit that the returned error reveals anyway: an input is invalid, or a result
//!   is refused because it is zero, the identity or inconsistent.
//!
//! [`declassify`] marks the place where such a value starts to be treated as public. It does
//! nothing here. The Valgrind harness in `ctgrind` compiles these source files with its own
//! `declassify`, which tells Memcheck that the value is no longer secret, and fails on a
//! secret-dependent branch or address anywhere else. Each entry has one call, and a new entry
//! needs one of the two reasons.

/// What is declassified, and why that is acceptable.
pub enum Public {
    /// Validity: whether the bytes of an imported key, share or tweak are a canonical scalar.
    ScalarIsCanonical,
    /// Validity: whether a key, share, tweak, nonce or coefficient is zero.
    ScalarIsZero,
    /// Public: the encoding of a public key, a nonce commitment or a coefficient commitment.
    PointEncoding,
    /// Validity: whether that encoding decodes to the point it was made from. It always does.
    PointRoundTrip,
    /// Public: a signature's response, when released or passed to an explicit
    /// `*_checked` release check. That check is variable time and also runs on
    /// a response it then rejects. For a signer's own response only a fault
    /// leads to that. An aggregate of partial responses is a sum of public values either way.
    Response,
    /// Public: a signer's partial response, when released or passed to an
    /// explicit `sign_checked` release check. As for a signer's own response
    /// in [`Self::Response`], only a fault makes that check reject one.
    #[cfg(any(feature = "musig2", feature = "frost"))]
    PartialResponse,
    /// Validity: whether a key agreement result is the identity. It never is for a valid peer.
    SharedPointIsIdentity,
    /// Validity: whether an imported share matches the public package. A dealt share always does.
    #[cfg(feature = "frost")]
    ShareMatchesPackage,
}

/// From here on `value` is public.
#[inline(always)]
pub fn declassify<T>(_what: Public, _value: &mut T) {}
