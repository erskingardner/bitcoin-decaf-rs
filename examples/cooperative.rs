//! Simulate the participants in one process. Real deployments isolate each key
//! and authenticate all messages, identifiers and public packages.
use bitcoin_decaf::{Error, SecretNonce, SigningKey, frost, musig2};
use getrandom::SysRng;

fn main() -> Result<(), Error> {
    let msg = b"example message";
    let mut rng = SysRng;
    let alice = SigningKey::generate(&mut rng)?;
    let bob = SigningKey::generate(&mut rng)?;
    let keys = musig2::KeyAggContext::new(&[alice.verifying_key(), bob.verifying_key()])?;
    let nonces = [
        keys.commit(0, &alice, msg, &mut rng)?,
        keys.commit(1, &bob, msg, &mut rng)?,
    ];
    let public = nonces.each_ref().map(SecretNonce::public_nonce);
    let session = musig2::Session::new(&keys, &public, msg)?;
    let [a, b] = nonces;
    let parts = [session.sign(0, &alice, a)?, session.sign(1, &bob, b)?];
    let signature = session.aggregate(&parts)?;
    keys.verifying_key().verify(msg, &signature)?;

    let dealer = SigningKey::generate(&mut rng)?;
    let (package, shares) = frost::deal(&dealer, 2, 3, &mut rng)?;
    drop(dealer);
    let (first, third) = (&shares[0], &shares[2]);
    let a = first.commit(msg, &mut rng)?;
    let c = third.commit(msg, &mut rng)?;
    let commitments = [(1, a.public_nonce()), (3, c.public_nonce())];
    let session = frost::Session::new(&package, &commitments, msg)?;
    let parts = [(1, session.sign(first, a)?), (3, session.sign(third, c)?)];
    let signature = session.aggregate(&parts)?;
    package.verifying_key().verify(msg, &signature)?;
    println!("Verified a 2-of-2 MuSig2 signature and a 2-of-3 FROST signature.");
    Ok(())
}
