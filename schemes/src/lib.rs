//! Signature schemes behind one interface.
//!
//! [`Scheme::verify`] takes raw bytes, as a node receives them, so its cost
//! includes decoding the key and the signature. Nothing here is fit for
//! production: see `THREAT_MODEL.md`.

mod cases;
pub mod ecdsa;
pub mod fndsa;
pub mod leansphincs;
pub mod mldsa;
pub mod slhdsa;

pub use cases::{Case, Fixture, fixture};

/// Every scheme, baseline first.
pub fn all() -> [&'static dyn Scheme; 6] {
    [
        &ecdsa::Ecdsa,
        &leansphincs::Portable,
        &leansphincs::Reth,
        &mldsa::MlDsa44,
        &fndsa::FnDsa512,
        &slhdsa::SlhDsa128s,
    ]
}

/// What a scheme is, and how many bytes it puts on the wire.
#[derive(Debug)]
pub struct SchemeInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub library: &'static str,
    pub public_key_len: usize,
    pub signature_len: usize,
    pub message_len: usize,
    /// The sender is recovered from the signature, so no key is sent.
    pub key_recovered: bool,
    /// The signature byte whose lowest bit, once flipped, is slowest to reject.
    /// `benches/tamper_scan.rs` checks this by timing.
    pub tamper_offset: usize,
}

impl SchemeInfo {
    /// Bytes a transaction carries so that a node can authenticate its sender.
    pub fn auth_bytes(&self) -> usize {
        self.signature_len + if self.key_recovered { 0 } else { self.public_key_len }
    }
}

/// Test keys. `secret` is whatever the scheme needs to sign again.
pub struct KeyPair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}

pub trait Scheme: Sync {
    fn info(&self) -> &'static SchemeInfo;

    /// Derives a key pair from `seed`, so that runs are repeatable.
    fn keygen(&self, seed: &[u8; 32]) -> KeyPair;

    /// Signs `message`, which must be `message_len` bytes.
    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8>;

    /// Whether `signature` is valid. Returns `false`, and never panics, for
    /// inputs of any length or content.
    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool;
}
