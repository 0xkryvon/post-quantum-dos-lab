//! The worked example from EIP-155: a known key, signing hash and signature.

use pq_schemes::{Scheme, ecdsa::Ecdsa};

const ADDRESS: &str = "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f";
const HASH: &str = "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53";
const R: &str = "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276";
const S: &str = "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";
/// secp256k1 group order minus `S`: the mirrored signature EIP-2 forbids.
const HIGH_S: &str = "98341627668089e51348fccfb4c7ff31c55912f2d2e47ef09652acf665fad3be";

fn bytes(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn signature(v: u8, s: &str) -> Vec<u8> {
    [vec![v], bytes(R), bytes(s)].concat()
}

#[test]
fn reproduces_the_eip155_example() {
    let keys = Ecdsa.keygen(&[0x46; 32]);
    assert_eq!(keys.public, bytes(ADDRESS));
    assert_eq!(Ecdsa.sign(&keys, &bytes(HASH)), signature(0, S));
    assert!(Ecdsa.verify(&bytes(ADDRESS), &bytes(HASH), &signature(0, S)));
}

#[test]
fn rejects_another_senders_address() {
    let mut address = bytes(ADDRESS);
    address[0] ^= 1;
    assert!(!Ecdsa.verify(&address, &bytes(HASH), &signature(0, S)));
}

#[test]
fn ecdsa_rejects_malleable_signatures() {
    // (v = 1, n - s) recovers the same address, so only an explicit low-s rule stops it.
    assert!(!Ecdsa.verify(&bytes(ADDRESS), &bytes(HASH), &signature(1, HIGH_S)));
    for v in [2, 3, 27, 255] {
        assert!(!Ecdsa.verify(&bytes(ADDRESS), &bytes(HASH), &signature(v, S)), "v = {v}");
    }
}
