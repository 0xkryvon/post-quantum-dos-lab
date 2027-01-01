//! FN-DSA-512, better known as Falcon-512.
//!
//! The standard (FIPS 206) is unpublished, so this follows the library's reading
//! of the draft. Keys and signatures may not match the final version.

use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGenerator512, SigningKey,
    SigningKey512, VerifyingKey, VerifyingKey512, sign_key_size, signature_size, vrfy_key_size,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use sha3::{Digest, Keccak256};

use crate::{KeyPair, Scheme, SchemeInfo};

pub struct FnDsa512;

static INFO: SchemeInfo = SchemeInfo {
    id: "fndsa512",
    name: "Falcon-512 (FN-DSA)",
    library: "fn-dsa 0.4.0",
    public_key_len: vrfy_key_size(FN_DSA_LOGN_512),
    signature_len: signature_size(FN_DSA_LOGN_512),
    message_len: 32,
    key_recovered: false,
    // The nonce. Flips in the compressed part that follows can fail while decoding.
    tamper_offset: 1,
};

impl Scheme for FnDsa512 {
    fn info(&self) -> &'static SchemeInfo {
        &INFO
    }

    fn keygen(&self, seed: &[u8; 32]) -> KeyPair {
        let mut secret = vec![0; sign_key_size(FN_DSA_LOGN_512)];
        let mut public = vec![0; INFO.public_key_len];
        KeyPairGenerator512::default().keygen(
            FN_DSA_LOGN_512,
            &mut ChaCha20Rng::from_seed(*seed),
            &mut secret,
            &mut public,
        );
        KeyPair { public, secret }
    }

    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8> {
        // A nonce derived from the key and message keeps test runs repeatable.
        let seed = Keccak256::new().chain_update(&keys.secret).chain_update(message).finalize();
        let mut signature = vec![0; INFO.signature_len];
        SigningKey512::decode(&keys.secret)
            .expect("made by keygen")
            .sign(
                &mut ChaCha20Rng::from_seed(seed.into()),
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                message,
                &mut signature,
            )
            .expect("the buffer fits");
        signature
    }

    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        message.len() == INFO.message_len
            && VerifyingKey512::decode(public)
                .is_some_and(|key| key.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message))
    }
}
