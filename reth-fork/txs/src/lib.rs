//! Accounts, genesis and transactions for every signature scheme.
//!
//! An account says which scheme it uses through EIP-8141's own rules: its code
//! delegates to the default account, and its storage names a verifier and a key.
//! These keys are public test keys. Use them on a private chain only.

use alloy_consensus::TxEip8141;
use alloy_eips::eip8141::{
    DEFAULT_ACCOUNT, DEFAULT_ACCOUNT_KEY_SLOT, EXPIRY_VERIFIER, EXPIRY_VERIFIER_RUNTIME, Frame,
    FrameLimits, FrameMode, LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER, TransactionFees,
};
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use pq_schemes::{
    Case, KeyPair, Scheme, ecdsa::Ecdsa, fndsa::FnDsa512, leansphincs::Reth, mldsa::MlDsa44,
    slhdsa::SlhDsa128s,
};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};

/// Not the ID of any public network, so nothing signed here is valid elsewhere.
pub const CHAIN_ID: u64 = 814_100;

/// Verifiers this lab adds. Addresses and prices are made up, and mean nothing elsewhere.
pub const MLDSA44_VERIFIER: Address = address!("0x00000000000000000000000000000000000081f1");
pub const FNDSA512_VERIFIER: Address = address!("0x00000000000000000000000000000000000081f2");
pub const SLHDSA128S_VERIFIER: Address = address!("0x00000000000000000000000000000000000081f3");

/// What transactions call: a contract that stops at once.
pub const RECIPIENT: Address = address!("0x1111111111111111111111111111111111111111");

/// Entering a frame costs this on top of the verifier's price.
const FRAME_ACCESS_GAS: u64 = 100;
const VERIFY_GAS: u64 = 10_000;
const SENDER_GAS: u64 = 30_000;
/// 0.1 ETH at most per transaction.
const MAX_FEE: u64 = 100_000_000_000_000_000;
const PRIORITY_FEE: u64 = 2_000_000_000;

/// How a scheme appears in a transaction.
struct Wire {
    scheme: &'static dyn Scheme,
    verifier: Address,
    gas: u64,
    key: KeyFormat,
}

enum KeyFormat {
    /// An address, padded to 32 bytes.
    Address,
    /// The public key itself.
    Key,
    /// The key's hash, because a claim holds 64 bytes at most. The key leads the proof.
    Hash,
}

static WIRES: [Wire; 5] = [
    Wire { scheme: &Ecdsa, verifier: SECP256K1_VERIFIER, gas: 3_000, key: KeyFormat::Address },
    Wire { scheme: &Reth, verifier: LEANSPHINCS_VERIFIER, gas: 23_500, key: KeyFormat::Key },
    Wire { scheme: &MlDsa44, verifier: MLDSA44_VERIFIER, gas: 1_800, key: KeyFormat::Hash },
    Wire { scheme: &FnDsa512, verifier: FNDSA512_VERIFIER, gas: 1_200, key: KeyFormat::Hash },
    Wire { scheme: &SlhDsa128s, verifier: SLHDSA128S_VERIFIER, gas: 12_300, key: KeyFormat::Key },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Funds {
    Full,
    None,
}

pub struct Account {
    pub scheme: &'static dyn Scheme,
    pub keys: KeyPair,
    pub address: Address,
    pub funds: Funds,
    wire: &'static Wire,
}

impl Account {
    /// The key as the claim and the account's storage hold it.
    fn claim_key(&self) -> Vec<u8> {
        match self.wire.key {
            KeyFormat::Address => self.address.into_word().to_vec(),
            KeyFormat::Key => self.keys.public.clone(),
            KeyFormat::Hash => keccak256(&self.keys.public).to_vec(),
        }
    }

    /// Code and storage for genesis. ECDSA accounts need neither.
    fn delegation(&self) -> Option<(Bytes, [(B256, B256); 3])> {
        if matches!(self.wire.key, KeyFormat::Address) {
            return None;
        }
        let code = [&[0xef, 0x01, 0x01], DEFAULT_ACCOUNT.as_slice()].concat();
        let key = self.claim_key();
        let mut stored = [0; 96];
        stored[..20].copy_from_slice(self.wire.verifier.as_slice());
        stored[20] = u8::try_from(key.len()).expect("a claim key is at most 64 bytes");
        stored[21..21 + key.len()].copy_from_slice(&key);
        let slots = std::array::from_fn(|index| {
            let slot = DEFAULT_ACCOUNT_KEY_SLOT + U256::from(index);
            (B256::from(slot), B256::from_slice(&stored[index * 32..][..32]))
        });
        Some((code.into(), slots))
    }
}

/// One account per scheme, from fixed seeds.
pub fn accounts(funds: Funds) -> Vec<Account> {
    WIRES
        .iter()
        .zip(1u8..)
        .map(|(wire, index)| {
            let seed = if funds == Funds::Full { index } else { 0x80 | index };
            let keys = wire.scheme.keygen(&[seed; 32]);
            let address = match wire.key {
                KeyFormat::Address => Address::from_slice(&keys.public),
                _ => {
                    Address::from_word(keccak256([wire.verifier.as_slice(), &keys.public].concat()))
                }
            };
            Account { scheme: wire.scheme, keys, address, funds, wire }
        })
        .collect()
}

/// A chain with every fork active from the start, holding `accounts`.
pub fn genesis(accounts: &[Account]) -> Genesis {
    let mut genesis: Genesis =
        serde_json::from_str(include_str!("../genesis-base.json")).expect("valid genesis");
    let contract = |code: &[u8]| GenesisAccount {
        nonce: Some(1),
        code: Some(Bytes::copy_from_slice(code)),
        ..Default::default()
    };
    genesis.alloc.insert(EXPIRY_VERIFIER, contract(&EXPIRY_VERIFIER_RUNTIME));
    genesis.alloc.insert(RECIPIENT, contract(&[0x00]));
    for account in accounts {
        let balance = match account.funds {
            Funds::Full => U256::from(1_000_000u64) * U256::from(10u64).pow(U256::from(18)),
            Funds::None => U256::ZERO,
        };
        let mut entry = GenesisAccount { balance, ..Default::default() };
        if let Some((code, slots)) = account.delegation() {
            entry.code = Some(code);
            entry.storage = Some(slots.into_iter().filter(|(_, value)| !value.is_zero()).collect());
        }
        genesis.alloc.insert(account.address, entry);
    }
    genesis
}

/// A transaction from `account` that calls [`RECIPIENT`], with its signature spoilt as `case` says.
pub fn transaction(account: &Account, nonce: u64, case: Case) -> TxEip8141 {
    let info = account.scheme.info();
    let sign = |tx: &TxEip8141| {
        account.scheme.sign(&account.keys, &tx.signing_hash_40()[..info.message_len])
    };
    let mut tx = unsigned(account, nonce);
    let mut signature = sign(&tx);
    match case {
        Case::Valid => {}
        Case::Tampered => signature[info.tamper_offset] ^= 1,
        Case::WrongMessage => signature = sign(&unsigned(account, nonce + 1)),
        Case::Random => ChaCha20Rng::from_seed([0x5a; 32]).fill_bytes(&mut signature),
        Case::Truncated => signature.truncate(signature.len() - 1),
    }
    set_signature(&mut tx, account, &signature);
    tx
}

/// Replaces the proof of `tx` with `account`'s key and `signature`.
fn set_signature(tx: &mut TxEip8141, account: &Account, signature: &[u8]) {
    let key = account.claim_key();
    let message_len = account.scheme.info().message_len;
    let lengths = [key.len(), message_len].map(|len| u8::try_from(len).expect("at most 64"));
    let sent_key: &[u8] =
        if matches!(account.wire.key, KeyFormat::Hash) { &account.keys.public } else { &[] };
    // A message of zeros stands for the transaction's own signing hash.
    tx.frames[0].data =
        [&lengths, key.as_slice(), &vec![0; message_len], sent_key, signature].concat().into();
}

fn unsigned(account: &Account, nonce: u64) -> TxEip8141 {
    let proof = Frame {
        mode: FrameMode::Proof,
        target: account.wire.verifier.into(),
        limits: FrameLimits { execution: account.wire.gas + FRAME_ACCESS_GAS, state: 0 },
        ..Default::default()
    };
    // The account approves both running and paying for the transaction.
    let verify = Frame {
        mode: FrameMode::Verify,
        flags: 3,
        limits: FrameLimits { execution: VERIFY_GAS, state: 0 },
        ..Default::default()
    };
    let call = Frame {
        mode: FrameMode::Sender,
        target: RECIPIENT.into(),
        limits: FrameLimits { execution: SENDER_GAS, state: 0 },
        ..Default::default()
    };
    let mut tx = TxEip8141 {
        chain_id: CHAIN_ID,
        nonce,
        sender: account.address,
        frames: vec![proof, verify, call],
        fees: TransactionFees {
            max_priority_fee_per_gas: U256::from(PRIORITY_FEE),
            max_fee: U256::from(MAX_FEE),
        },
        ..Default::default()
    };
    // The signing hash covers the proof's length, so it has to be right before signing.
    set_signature(&mut tx, account, &vec![0; account.scheme.info().signature_len]);
    tx
}

#[cfg(test)]
mod tests {
    use alloy_eips::eip8141::protocol_proof_length;

    use super::*;

    fn account(id: &str) -> Account {
        accounts(Funds::Full).into_iter().find(|account| account.scheme.info().id == id).unwrap()
    }

    #[test]
    fn every_scheme_has_a_distinct_account() {
        let mut addresses: Vec<_> =
            [Funds::Full, Funds::None].into_iter().flat_map(accounts).map(|a| a.address).collect();
        assert_eq!(addresses.len(), 10);
        addresses.sort();
        addresses.dedup();
        assert_eq!(addresses.len(), 10);
    }

    /// The layout `proves_default_account_key` reads: verifier, key length, key.
    #[test]
    fn genesis_names_the_scheme_in_the_account() {
        let account = account("leansphincs-reth");
        let genesis = genesis(&accounts(Funds::Full));
        let entry = &genesis.alloc[&account.address];
        assert_eq!(
            hex(entry.code.as_ref().unwrap()),
            "ef01010000000000000000000000000000000000008141"
        );

        let storage = entry.storage.as_ref().unwrap();
        let slot =
            |offset: u64| storage[&B256::from(DEFAULT_ACCOUNT_KEY_SLOT + U256::from(offset))];
        let stored = [slot(0).0, slot(1).0].concat();
        assert_eq!(hex(&stored[..20]), "00000000000000000000000000000000000081a3");
        assert_eq!(stored[20], 40);
        assert_eq!(&stored[21..61], account.keys.public);
        assert_eq!(stored[61..], [0; 3]);
    }

    #[test]
    fn ecdsa_accounts_are_plain_ones() {
        let account = account("ecdsa");
        let genesis = genesis(&accounts(Funds::Full));
        assert!(genesis.alloc[&account.address].code.is_none());
        assert_eq!(account.address.as_slice(), account.keys.public);
    }

    #[test]
    fn empty_accounts_have_no_balance() {
        let empty = accounts(Funds::None);
        let genesis = genesis(&empty);
        assert!(empty.iter().all(|account| genesis.alloc[&account.address].balance.is_zero()));
    }

    /// Junk has to fail for its signature, so nothing else may differ from a valid transaction.
    #[test]
    fn junk_differs_from_the_valid_one_only_in_its_proof() {
        for account in accounts(Funds::Full) {
            let valid = transaction(&account, 0, Case::Valid);
            for case in [Case::Tampered, Case::WrongMessage, Case::Random] {
                let mut junk = transaction(&account, 0, case);
                assert_ne!(junk, valid);
                assert_eq!(junk.signing_hash_40(), valid.signing_hash_40());
                junk.frames[0].data = valid.frames[0].data.clone();
                assert_eq!(junk, valid);
            }
        }
    }

    #[test]
    fn proofs_have_the_length_the_draft_expects() {
        for id in ["ecdsa", "leansphincs-reth"] {
            let frame = &transaction(&account(id), 0, Case::Valid).frames[0];
            assert_eq!(frame.mode, FrameMode::Proof);
            let proof = frame.proof().unwrap().proof.len();
            assert_eq!(protocol_proof_length(frame.target_address().unwrap()), Some(proof));
        }
    }

    #[test]
    fn long_keys_are_named_by_their_hash_and_sent_in_the_proof() {
        for id in ["mldsa44", "fndsa512"] {
            let account = account(id);
            let tx = transaction(&account, 0, Case::Valid);
            let claim = tx.frames[0].proof().unwrap();
            assert_eq!(claim.key, keccak256(&account.keys.public).as_slice());
            assert!(claim.proof.starts_with(&account.keys.public));
        }
    }

    fn hex(bytes: &[u8]) -> String {
        alloy_primitives::hex::encode(bytes)
    }
}
