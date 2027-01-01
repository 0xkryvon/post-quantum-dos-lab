//! Two libraries per scheme, each checking the other's work.

use fips205::{
    slh_dsa_sha2_128s,
    traits::{SerDes, Verifier},
};
use pq_schemes::{
    Case, Scheme, fixture,
    leansphincs::{Portable, Reth},
    mldsa::MlDsa44,
    slhdsa::SlhDsa128s,
};

const SEEDS: [[u8; 32]; 3] = [[3; 32], [0x80; 32], [0xff; 32]];

#[test]
fn both_leansphincs_make_the_same_keys_and_signatures() {
    for seed in SEEDS {
        let (portable, reth) = (Portable.keygen(&seed), Reth.keygen(&seed));
        assert_eq!(portable.public, reth.public);
        let message = [seed[0]; 40];
        assert_eq!(Portable.sign(&portable, &message), Reth.sign(&reth, &message));
    }
}

#[test]
fn aws_lc_and_rustcrypto_agree_on_mldsa44() {
    for seed in SEEDS {
        let ours = MlDsa44.keygen(&seed);
        let theirs = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(&seed.into());
        let key = theirs.verifying_key();
        assert_eq!(ours.public, key.encode().as_slice());

        let message = [seed[0]; 32];
        let from_aws = MlDsa44.sign(&ours, &message);
        let parsed = from_aws.as_slice().try_into().unwrap();
        assert!(key.verify_with_context(&message, &[], &parsed));

        let from_rustcrypto = theirs.sign_deterministic(&message, &[]).unwrap().encode();
        assert!(MlDsa44.verify(&ours.public, &message, &from_rustcrypto));
    }
}

/// `slh-dsa` signs; `fips205` must agree with it about every case.
#[test]
fn slh_dsa_and_fips205_agree() {
    for case in Case::ALL {
        let it = fixture(&SlhDsa128s, case);
        let public = it.public.as_slice().try_into().unwrap();
        let key = slh_dsa_sha2_128s::PublicKey::try_from_bytes(public).unwrap();
        let accepted = it
            .signature
            .as_slice()
            .try_into()
            .is_ok_and(|signature| key.verify(&it.message, &signature, &[]));
        assert_eq!(accepted, case == Case::Valid, "{}", case.id());
    }
}
