//! What every scheme must do, whatever library is behind it.

use std::collections::HashSet;

use pq_schemes::{Case, Scheme, all, fixture};

fn for_each_scheme(check: impl Fn(&'static dyn Scheme) + Sync) {
    std::thread::scope(|scope| {
        for scheme in all() {
            let check = &check;
            std::thread::Builder::new()
                .name(scheme.info().id.into())
                .spawn_scoped(scope, move || check(scheme))
                .unwrap();
        }
    });
}

#[test]
fn ids_are_unique() {
    let ids: HashSet<_> = all().iter().map(|scheme| scheme.info().id).collect();
    assert_eq!(ids.len(), all().len());
}

#[test]
fn declared_lengths_are_the_real_ones() {
    for_each_scheme(|scheme| {
        let info = scheme.info();
        let valid = fixture(scheme, Case::Valid);
        assert_eq!(valid.public.len(), info.public_key_len);
        assert_eq!(valid.message.len(), info.message_len);
        assert_eq!(valid.signature.len(), info.signature_len);
        assert!(info.tamper_offset < info.signature_len);
    });
}

#[test]
fn only_the_valid_case_verifies() {
    for_each_scheme(|scheme| {
        for case in Case::ALL {
            let it = fixture(scheme, case);
            let accepted = scheme.verify(&it.public, &it.message, &it.signature);
            assert_eq!(accepted, case == Case::Valid, "{} {}", scheme.info().id, case.id());
        }
    });
}

#[test]
fn never_panics_on_odd_lengths() {
    for_each_scheme(|scheme| {
        let valid = fixture(scheme, Case::Valid);
        let resized = |bytes: &[u8]| {
            [0, 1, bytes.len() - 1, bytes.len() + 1, bytes.len() * 2].map(|len| {
                let mut out = bytes.to_vec();
                out.resize(len, 0);
                out
            })
        };
        for public in resized(&valid.public) {
            assert!(!scheme.verify(&public, &valid.message, &valid.signature));
        }
        for signature in resized(&valid.signature) {
            assert!(!scheme.verify(&valid.public, &valid.message, &signature));
        }
        for message in resized(&valid.message) {
            assert!(!scheme.verify(&valid.public, &message, &valid.signature));
        }
    });
}

#[test]
fn never_panics_on_uniform_bytes() {
    for_each_scheme(|scheme| {
        let info = scheme.info();
        for fill in [0x00, 0xff] {
            let public = vec![fill; info.public_key_len];
            let message = vec![fill; info.message_len];
            assert!(!scheme.verify(&public, &message, &vec![fill; info.signature_len]));
        }
    });
}

#[test]
fn keys_and_signatures_follow_the_seed() {
    for_each_scheme(|scheme| {
        let (a, again, b) =
            (scheme.keygen(&[1; 32]), scheme.keygen(&[1; 32]), scheme.keygen(&[2; 32]));
        assert_eq!(a.public, again.public);
        assert_ne!(a.public, b.public);

        let message = vec![7; scheme.info().message_len];
        let signature = scheme.sign(&a, &message);
        assert!(scheme.verify(&a.public, &message, &signature));
        assert!(!scheme.verify(&b.public, &message, &signature));
    });
}
