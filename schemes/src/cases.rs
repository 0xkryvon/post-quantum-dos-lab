//! The inputs a node has to judge: one honest, four hostile.

use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};

use crate::Scheme;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    /// An honest transaction.
    Valid,
    /// One real signature with a single bit flipped where rejection is slowest.
    /// The attacker signs once and gets endless distinct bad signatures.
    Tampered,
    /// A real signature copied onto another transaction.
    WrongMessage,
    /// Random bytes of the right length.
    Random,
    /// A real signature, one byte short.
    Truncated,
}

impl Case {
    pub const ALL: [Self; 5] =
        [Self::Valid, Self::Tampered, Self::WrongMessage, Self::Random, Self::Truncated];

    pub fn id(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Tampered => "tampered",
            Self::WrongMessage => "wrong_message",
            Self::Random => "random",
            Self::Truncated => "truncated",
        }
    }
}

pub struct Fixture {
    pub public: Vec<u8>,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Builds `case` for `scheme` from fixed seeds.
pub fn fixture(scheme: &dyn Scheme, case: Case) -> Fixture {
    let info = scheme.info();
    let mut rng = ChaCha20Rng::from_seed([0x5a; 32]);
    let mut random = |len: usize| {
        let mut bytes = vec![0; len];
        rng.fill_bytes(&mut bytes);
        bytes
    };

    let keys = scheme.keygen(&[0x42; 32]);
    let mut message = random(info.message_len);
    let mut signature = scheme.sign(&keys, &message);
    match case {
        Case::Valid => {}
        Case::Tampered => signature[info.tamper_offset] ^= 1,
        Case::WrongMessage => message = random(info.message_len),
        Case::Random => signature = random(info.signature_len),
        Case::Truncated => signature.truncate(info.signature_len - 1),
    }
    Fixture { public: keys.public, message, signature }
}
