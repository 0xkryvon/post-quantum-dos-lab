//! leanSPHINCS, the post-quantum scheme in EIP-8141, in two implementations.
//!
//! [`Reth`] is the code Reth's draft branch depends on. [`Portable`] is an
//! independent library. Both hash one block at a time when verifying, and end with the top tree's authentication path, so a flip in the last byte
//! is only noticed once every hash has been computed.

use ::leansphincs as portable;
use lean_sphincs as reth;

use crate::{KeyPair, Scheme, SchemeInfo};

pub struct Portable;
pub struct Reth;

static PORTABLE: SchemeInfo = SchemeInfo {
    id: "leansphincs",
    name: "leanSPHINCS (portable)",
    library: "leansphincs 0.2.0",
    public_key_len: portable::PUBLIC_KEY_LEN,
    signature_len: portable::SIGNATURE_LEN,
    message_len: portable::MESSAGE_LEN,
    key_recovered: false,
    tamper_offset: portable::SIGNATURE_LEN - 1,
};

static RETH: SchemeInfo = SchemeInfo {
    id: "leansphincs-reth",
    name: "leanSPHINCS (Reth's)",
    library: "lean_sphincs, leanVM 9e2be15",
    public_key_len: reth::PUB_KEY_SIZE,
    signature_len: reth::SIG_SIZE,
    message_len: reth::MESSAGE_LEN,
    key_recovered: false,
    tamper_offset: reth::SIG_SIZE - 1,
};

fn seed(keys: &KeyPair) -> &[u8; 32] {
    keys.secret.as_slice().try_into().expect("made by keygen")
}

impl Scheme for Portable {
    fn info(&self) -> &'static SchemeInfo {
        &PORTABLE
    }

    fn keygen(&self, seed: &[u8; 32]) -> KeyPair {
        let key = portable::SigningKey::from_seed(seed, portable::Profile::Standard);
        KeyPair { public: key.verifying_key().to_bytes().to_vec(), secret: seed.to_vec() }
    }

    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8> {
        let key = portable::SigningKey::from_seed(seed(keys), portable::Profile::Standard);
        let message = message.try_into().expect("a 40-byte message");
        key.sign(message).expect("a randomizer is found").to_vec()
    }

    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(public), Ok(message), Ok(signature)) =
            (public.try_into(), message.try_into(), signature.try_into())
        else {
            return false;
        };
        portable::VerifyingKey::from_bytes(public).verify(message, signature).is_ok()
    }
}

impl Scheme for Reth {
    fn info(&self) -> &'static SchemeInfo {
        &RETH
    }

    fn keygen(&self, seed: &[u8; 32]) -> KeyPair {
        KeyPair { public: reth::key_gen(seed).to_bytes().to_vec(), secret: seed.to_vec() }
    }

    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8> {
        let message = message.try_into().expect("a 40-byte message");
        reth::sign(seed(keys), message).to_bytes().to_vec()
    }

    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(public), Ok(message), Ok(signature)) =
            (public.try_into(), message.try_into(), signature.try_into())
        else {
            return false;
        };
        let public = reth::LeanSphincsPublicKey::from_bytes(public);
        let signature = reth::LeanSphincsSignature::from_bytes(signature);
        reth::verify(&public, message, &signature)
    }
}
