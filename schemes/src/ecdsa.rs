//! ECDSA over secp256k1, checked the way Ethereum does: recover the signer's
//! key from the signature and compare its address.
//!
//! Signatures are `v (1) || r (32) || s (32)`, the encoding EIP-8141 uses.

use secp256k1::{
    Message, PublicKey, SECP256K1, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha3::{Digest, Keccak256};

use crate::{KeyPair, Scheme, SchemeInfo};

pub struct Ecdsa;

static INFO: SchemeInfo = SchemeInfo {
    id: "ecdsa",
    name: "ECDSA secp256k1",
    library: "secp256k1 0.29.100",
    public_key_len: 20,
    signature_len: 65,
    message_len: 32,
    key_recovered: true,
    // Low bit of `s`: still well formed, but recovers a different address.
    tamper_offset: 64,
};

fn address(key: &PublicKey) -> [u8; 20] {
    let hash = Keccak256::digest(&key.serialize_uncompressed()[1..]);
    hash[12..].try_into().expect("a 32-byte hash has 20 bytes after the twelfth")
}

fn recover(message: &[u8], signature: &[u8]) -> Option<[u8; 20]> {
    let message = Message::from_digest(message.try_into().ok()?);
    let signature: &[u8; 65] = signature.try_into().ok()?;
    let v = signature[0];
    if v > 1 {
        return None;
    }
    let recoverable =
        RecoverableSignature::from_compact(&signature[1..], RecoveryId::from_i32(v.into()).ok()?)
            .ok()?;
    // EIP-2: only the lower of the two equivalent `s` values is valid.
    let standard = recoverable.to_standard();
    let mut low_s = standard;
    low_s.normalize_s();
    if low_s != standard {
        return None;
    }
    SECP256K1.recover_ecdsa(&message, &recoverable).ok().map(|key| address(&key))
}

impl Scheme for Ecdsa {
    fn info(&self) -> &'static SchemeInfo {
        &INFO
    }

    fn keygen(&self, seed: &[u8; 32]) -> KeyPair {
        let secret = SecretKey::from_slice(seed).expect("test seeds are valid scalars");
        KeyPair { public: address(&secret.public_key(SECP256K1)).to_vec(), secret: seed.to_vec() }
    }

    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8> {
        let secret = SecretKey::from_slice(&keys.secret).expect("made by keygen");
        let message = Message::from_digest(message.try_into().expect("a 32-byte message"));
        let (v, rs) = SECP256K1.sign_ecdsa_recoverable(&message, &secret).serialize_compact();
        let v = u8::try_from(v.to_i32()).expect("a recovery id is at most 3");
        [&[v], rs.as_slice()].concat()
    }

    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        recover(message, signature).is_some_and(|signer| signer == public)
    }
}
