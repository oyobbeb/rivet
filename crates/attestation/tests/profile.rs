use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rivet_attestation::{Error, Tpm2, Tpm2Quote, Verifier, binding};

const AK: &[u8] = include_bytes!("vector/ak.bin");
const ATTEST: &[u8] = include_bytes!("vector/quote.bin");
const SIG: &[u8] = include_bytes!("vector/sig.bin");
const CHALLENGE: [u8; 32] = [0xab; 32];
const ZERO: [u8; 32] = [0; 32];

fn evidence() -> Tpm2Quote<'static> {
    Tpm2Quote {
        attest: ATTEST,
        signature_der: SIG,
    }
}

#[test]
fn binding_matches_an_independent_sha256_vector() {
    let mut message = b"Rivet/device/v1\0example.org\0acme\0device-1\0launch\0".to_vec();
    message.extend(0..32);
    let expected = [
        0xc8, 0x93, 0xeb, 0x02, 0x06, 0xd9, 0x36, 0x19, 0x5d, 0x06, 0x0d, 0xd1, 0x94, 0xb6, 0xb4,
        0xe6, 0x5d, 0x36, 0x83, 0x07, 0x6a, 0x93, 0x55, 0x4d, 0xe8, 0x5a, 0xea, 0x33, 0xbe, 0x62,
        0x6d, 0xdf,
    ];
    assert_eq!(binding(AK, &message), Ok(expected));
    for key in [&AK[..64], &[3; 65], &[4; 66]] {
        assert_eq!(binding(key, &message), Err(Error::InvalidKey));
        assert!(matches!(
            Tpm2::new(key, &ZERO, &ZERO),
            Err(Error::InvalidKey)
        ));
    }
}

#[test]
fn challenge_signature_and_both_measurements_are_required() {
    let policy = Tpm2::new(AK, &ZERO, &ZERO).unwrap();
    assert_eq!(policy.verify(&CHALLENGE, evidence()), Ok(()));
    assert_eq!(policy.verify(&ZERO, evidence()), Err(Error::WrongBinding));
    for (pcr0, pcr7) in [([1; 32], ZERO), (ZERO, [1; 32])] {
        let changed = Tpm2::new(AK, &pcr0, &pcr7).unwrap();
        assert_eq!(
            changed.verify(&CHALLENGE, evidence()),
            Err(Error::WrongMeasurements)
        );
    }
    for signature_der in [&SIG[..SIG.len() - 1], &[0; 73], &[0; 64]] {
        assert_eq!(
            policy.verify(
                &CHALLENGE,
                Tpm2Quote {
                    signature_der,
                    ..evidence()
                }
            ),
            Err(Error::InvalidSignature)
        );
    }
    let mut changed = ATTEST.to_vec();
    changed[76] ^= 1;
    assert_eq!(
        policy.verify(
            &CHALLENGE,
            Tpm2Quote {
                attest: &changed,
                ..evidence()
            }
        ),
        Err(Error::InvalidSignature)
    );
}

fn signing_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &rng).unwrap()
}

#[test]
fn pcrs_are_hashed_in_index_order() {
    let pair = signing_key();
    let ak = pair.public_key().as_ref();
    let pcr7 = [0xab; 32];
    let mut attest = ATTEST.to_vec();
    let digest = ring::digest::digest(&ring::digest::SHA256, &[ZERO, pcr7].concat());
    attest
        .last_chunk_mut::<32>()
        .unwrap()
        .copy_from_slice(digest.as_ref());
    let signature = pair.sign(&SystemRandom::new(), &attest).unwrap();
    let quote = || Tpm2Quote {
        attest: &attest,
        signature_der: signature.as_ref(),
    };
    let correct = Tpm2::new(ak, &ZERO, &pcr7).unwrap();
    assert_eq!(correct.verify(&CHALLENGE, quote()), Ok(()));
    let swapped = Tpm2::new(ak, &pcr7, &ZERO).unwrap();
    assert_eq!(
        swapped.verify(&CHALLENGE, quote()),
        Err(Error::WrongMeasurements)
    );
}

#[test]
fn valid_signatures_cannot_authorize_other_quote_encodings() {
    let rng = SystemRandom::new();
    let pair = signing_key();
    let policy = Tpm2::new(pair.public_key().as_ref(), &ZERO, &ZERO).unwrap();
    assert_eq!(
        policy.verify(&CHALLENGE, evidence()),
        Err(Error::InvalidSignature)
    );
    let check_signed = |attest: &[u8]| {
        let sig = pair.sign(&rng, attest).unwrap();
        policy.verify(
            &CHALLENGE,
            Tpm2Quote {
                attest,
                signature_der: sig.as_ref(),
            },
        )
    };
    assert_eq!(check_signed(ATTEST), Ok(()));
    for i in (0..10).chain([42, 43, 92]).chain(101..113) {
        let mut bytes = ATTEST.to_vec();
        bytes[i] ^= 0x80;
        assert_eq!(check_signed(&bytes), Err(Error::InvalidQuote), "byte {i}");
    }
    for len in 0..ATTEST.len() {
        assert_eq!(check_signed(&ATTEST[..len]), Err(Error::InvalidQuote));
    }
    let mut extra = ATTEST.to_vec();
    extra.push(0);
    assert_eq!(check_signed(&extra), Err(Error::InvalidQuote));
}
