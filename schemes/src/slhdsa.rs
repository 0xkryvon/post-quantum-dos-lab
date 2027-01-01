//! SLH-DSA-SHA2-128s (FIPS 205), the standard relative of leanSPHINCS.

use sha3::{Digest, Keccak256};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

use crate::{KeyPair, Scheme, SchemeInfo};

pub struct SlhDsa128s;

static INFO: SchemeInfo = SchemeInfo {
    id: "slhdsa128s",
    name: "SLH-DSA-SHA2-128s",
    library: "slh-dsa 0.2.0",
    public_key_len: 32,
    signature_len: 7856,
    message_len: 32,
    key_recovered: false,
    // The top tree's authentication path, used by the very last hashes.
    tamper_offset: 7855,
};

impl Scheme for SlhDsa128s {
    fn info(&self) -> &'static SchemeInfo {
        &INFO
    }

    fn keygen(&self, seed: &[u8; 32]) -> KeyPair {
        let public_seed = Keccak256::digest(seed);
        let key = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &seed[..16],
            &seed[16..],
            &public_seed[..16],
        );
        KeyPair { public: key.as_ref().to_vec(), secret: key.to_vec() }
    }

    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8> {
        SigningKey::<Sha2_128s>::try_from(keys.secret.as_slice())
            .expect("made by keygen")
            .try_sign_with_context(message, &[], None)
            .expect("an empty context is short enough")
            .to_vec()
    }

    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) =
            (VerifyingKey::<Sha2_128s>::try_from(public), Signature::try_from(signature))
        else {
            return false;
        };
        message.len() == INFO.message_len
            && key.try_verify_with_context(message, &[], &signature).is_ok()
    }
}
