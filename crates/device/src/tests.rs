use super::*;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, Signature};

fn scope() -> Scope {
    Scope::new("example.org", "org_1", "d-5", "read").unwrap()
}

fn key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap()
}

fn approve(key: &EcdsaKeyPair) -> Enrollment {
    Enrollment::new(scope(), key.public_key().as_ref()).unwrap()
}

fn sign(key: &EcdsaKeyPair, nonce: &[u8; 32]) -> Signature {
    key.sign(&SystemRandom::new(), &scope().message(nonce))
        .unwrap()
}

#[test]
fn v1_message_has_exact_fields_and_raw_nonce() {
    let mut expected = b"Rivet/device/v1\0example.org\0org_1\0d-5\0read\0".to_vec();
    expected.extend(0..32);
    assert_eq!(scope().message(&std::array::from_fn(|i| i as u8)), expected);
}

#[test]
fn identifiers_are_bounded_and_cannot_extend_the_message() {
    assert!(Scope::new(&"a".repeat(64), "B", "2", "x").is_ok());
    for invalid in ["", "a\0b", "a b", "å", "a/b", &"x".repeat(65)] {
        for result in [
            Scope::new(invalid, "b", "c", "d"),
            Scope::new("a", invalid, "c", "d"),
            Scope::new("a", "b", invalid, "d"),
            Scope::new("a", "b", "c", invalid),
        ] {
            assert_eq!(result, Err(Error::InvalidScope));
        }
    }
}

#[test]
fn success_and_failure_both_consume_the_nonce() {
    let mut store = Challenges::default();
    let device = key();
    let approved = approve(&device);
    let one = store.issue(&approved).unwrap();
    let two = store.issue(&approved).unwrap();
    let proof = sign(&device, &one);
    assert_eq!(
        store.verify(&approved, &two, proof.as_ref()),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        store.verify(&approved, &two, sign(&device, &two).as_ref()),
        Err(Error::UnknownChallenge)
    );
    assert_eq!(store.verify(&approved, &one, proof.as_ref()), Ok(()));
    assert_eq!(
        store.verify(&approved, &one, proof.as_ref()),
        Err(Error::UnknownChallenge)
    );
}

#[test]
fn key_rotation_and_scope_changes_invalidate_outstanding_challenges() {
    let device = key();
    let approved = approve(&device);
    let mut store = Challenges::default();
    let mut changes = vec![approve(&key())];
    for other in [
        Scope::new("other", "org_1", "d-5", "read"),
        Scope::new("example.org", "other", "d-5", "read"),
        Scope::new("example.org", "org_1", "other", "read"),
        Scope::new("example.org", "org_1", "d-5", "other"),
    ] {
        changes.push(Enrollment::new(other.unwrap(), device.public_key().as_ref()).unwrap());
    }
    for changed in changes {
        let nonce = store.issue(&approved).unwrap();
        let proof = sign(&device, &nonce);
        assert_eq!(
            store.verify(&changed, &nonce, proof.as_ref()),
            Err(Error::EnrollmentChanged)
        );
        assert_eq!(
            store.verify(&approved, &nonce, proof.as_ref()),
            Err(Error::UnknownChallenge)
        );
    }
}

#[test]
fn reject_malformed_keys_invalid_points_wrong_signers_and_invalid_der() {
    for bad in [&[4; 64][..], &[4; 66], &[3; 65]] {
        assert_eq!(Enrollment::new(scope(), bad), Err(Error::InvalidPublicKey));
    }
    let mut off_curve = [0; 65];
    off_curve[0] = 4;
    let invalid_point = Enrollment::new(scope(), &off_curve).unwrap();
    let device = key();
    let approved = approve(&device);
    let mut store = Challenges::default();
    for approval in [invalid_point, approved.clone()] {
        let nonce = store.issue(&approval).unwrap();
        assert_eq!(
            store.verify(&approval, &nonce, sign(&key(), &nonce).as_ref()),
            Err(Error::InvalidSignature)
        );
    }
    let nonce = store.issue(&approved).unwrap();
    assert_eq!(
        store.verify(&approved, &nonce, &[0; 64]),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn deadline_and_capacity_fail_closed_and_free_expired_slots() {
    let device = key();
    let approved = approve(&device);
    let mut store = Challenges::default();
    let expired = store.issue(&approved).unwrap();
    store.pending.get_mut(&expired).unwrap().expires_at = Instant::now();
    assert_eq!(
        store.verify(&approved, &expired, sign(&device, &expired).as_ref()),
        Err(Error::Expired)
    );
    assert_eq!(
        store.verify(&approved, &expired, &[]),
        Err(Error::UnknownChallenge)
    );

    let first = store.issue(&approved).unwrap();
    for _ in 1..4096 {
        store.issue(&approved).unwrap();
    }
    assert_eq!(store.issue(&approved), Err(Error::Capacity));
    store.pending.get_mut(&first).unwrap().expires_at = Instant::now();
    assert!(store.issue(&approved).is_ok());
    assert_eq!(
        store.verify(&approved, &first, &[]),
        Err(Error::UnknownChallenge)
    );
}
