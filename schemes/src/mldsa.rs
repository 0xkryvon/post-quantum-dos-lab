//! ML-DSA-44 (FIPS 204), from AWS-LC.

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_44, ML_DSA_44_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

use crate::{KeyPair, Scheme, SchemeInfo};

pub struct MlDsa44;

static INFO: SchemeInfo = SchemeInfo {
    id: "mldsa44",
    name: "ML-DSA-44",
    library: "aws-lc-rs 1.20.0",
    public_key_len: 1312,
    signature_len: 2420,
    message_len: 32,
    key_recovered: false,
    // The challenge hash, compared last. Flips in the hints fail while decoding.
    tamper_offset: 0,
};

fn key(seed: &[u8]) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, seed).expect("a 32-byte seed")
}

impl Scheme for MlDsa44 {
    fn info(&self) -> &'static SchemeInfo {
        &INFO
    }

    fn keygen(&self, seed: &[u8; 32]) -> KeyPair {
        KeyPair { public: key(seed).public_key().as_ref().to_vec(), secret: seed.to_vec() }
    }

    /// Randomised by the library, so two calls give different signatures.
    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; INFO.signature_len];
        let len = key(&keys.secret).sign(message, &mut signature).expect("the buffer fits");
        signature.truncate(len);
        signature
    }

    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        // AWS-LC also takes DER keys. Allowing one raw encoding keeps keys unique.
        // It would also sign longer messages, but a transaction hash has one length.
        public.len() == INFO.public_key_len
            && message.len() == INFO.message_len
            && UnparsedPublicKey::new(&ML_DSA_44, public).verify(message, signature).is_ok()
    }
}
