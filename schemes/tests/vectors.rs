//! Official test vectors. `tests/vectors/fetch.py` records where they come from.

use aws_lc_rs::signature::{ML_DSA_44, UnparsedPublicKey};
use pq_schemes::{
    Scheme,
    leansphincs::{Portable, Reth},
    mldsa::MlDsa44,
};
use slh_dsa::Sha2_128s;

struct Vector {
    name: String,
    public: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
    valid: bool,
}

fn load(json: &str) -> Vec<Vector> {
    let json: serde_json::Value = serde_json::from_str(json).unwrap();
    let tests = json["tests"].as_array().unwrap();
    tests
        .iter()
        .map(|test| {
            let bytes = |field: &str| hex::decode(test[field].as_str().unwrap_or("")).unwrap();
            Vector {
                name: format!("{} {}", test["id"], test["comment"]),
                public: bytes("public"),
                message: bytes("message"),
                context: bytes("context"),
                signature: bytes("signature"),
                valid: test["valid"].as_bool().unwrap(),
            }
        })
        .collect()
}

/// Runs every vector and returns how many were meant to pass and to fail, so
/// that each test also notices vectors going missing.
fn run(vectors: &[Vector], verify: impl Fn(&Vector) -> bool) -> (usize, usize) {
    for vector in vectors {
        assert_eq!(verify(vector), vector.valid, "{}", vector.name);
    }
    let valid = vectors.iter().filter(|vector| vector.valid).count();
    (valid, vectors.len() - valid)
}

fn wycheproof() -> Vec<Vector> {
    load(include_str!("vectors/mldsa44_wycheproof.json"))
}

fn rustcrypto_mldsa44(vector: &Vector) -> bool {
    let Ok(public) = vector.public.as_slice().try_into() else { return false };
    let Ok(signature) = vector.signature.as_slice().try_into() else { return false };
    ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(public).verify_with_context(
        &vector.message,
        &vector.context,
        &signature,
    )
}

#[test]
fn leansphincs_official_signatures() {
    let vectors = load(include_str!("vectors/leansphincs_python.json"));
    for scheme in [&Portable as &dyn Scheme, &Reth] {
        let counts = run(&vectors, |v| scheme.verify(&v.public, &v.message, &v.signature));
        assert_eq!(counts, (9, 27), "{}", scheme.info().id);
    }
}

/// AWS-LC offers contexts only behind an unstable feature, and this project uses none.
#[test]
fn mldsa44_wycheproof_aws_lc() {
    let mut vectors = wycheproof();
    vectors.retain(|vector| vector.context.is_empty());
    let counts = run(&vectors, |v| {
        UnparsedPublicKey::new(&ML_DSA_44, &v.public).verify(&v.message, &v.signature).is_ok()
    });
    assert!(counts.0 > 70 && counts.1 > 90, "{counts:?}");
}

#[test]
fn mldsa44_wycheproof_through_the_adapter() {
    let mut vectors = wycheproof();
    vectors.retain(|vector| vector.context.is_empty() && vector.message.len() == 32);
    let counts = run(&vectors, |v| MlDsa44.verify(&v.public, &v.message, &v.signature));
    assert_eq!(counts, (46, 5));
}

/// AWS-LC reads DER keys too. A node must not: the same key would have two encodings.
#[test]
fn mldsa44_adapter_rejects_der_keys() {
    let keys = MlDsa44.keygen(&[9; 32]);
    let message = [5; 32];
    let signature = MlDsa44.sign(&keys, &message);
    // SubjectPublicKeyInfo header for id-ml-dsa-44, then the raw key.
    let header = hex::decode("30820532300b06096086480165030403110382052100").unwrap();
    let der = [header, keys.public.clone()].concat();

    let library = UnparsedPublicKey::new(&ML_DSA_44, &der);
    assert!(library.verify(&message, &signature).is_ok(), "the DER key is well formed");
    assert!(MlDsa44.verify(&keys.public, &message, &signature));
    assert!(!MlDsa44.verify(&der, &message, &signature));
}

#[test]
fn mldsa44_wycheproof_rustcrypto() {
    let counts = run(&wycheproof(), rustcrypto_mldsa44);
    assert_eq!(counts.0 + counts.1, 180);
}

#[test]
fn slhdsa128s_acvp() {
    let vectors = load(include_str!("vectors/slhdsa128s_acvp.json"));
    let counts = run(&vectors, |v| {
        let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(v.public.as_slice()).unwrap();
        slh_dsa::Signature::try_from(v.signature.as_slice()).is_ok_and(|signature| {
            key.try_verify_with_context(&v.message, &v.context, &signature).is_ok()
        })
    });
    assert_eq!(counts, (2, 12));
}
