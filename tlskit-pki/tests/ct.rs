//! The refusals of `tlskit_pki::ct`. The verification itself, over both kinds of log entry, is
//! `tlskit-cli/tests/detail.rs` (`an_sct_signature_is_verified_under_the_key_of_a_log_the_caller_names`).

use tlskit_pki::ct::{self, Entry, LogKey, Sct, Status};
use tlskit_pki::{pem, spki};

fn certificate(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.crt.pem", env!("CARGO_MANIFEST_DIR"));
    pem::parse_one(&std::fs::read_to_string(path).unwrap())
        .unwrap()
        .data
        .clone()
}

fn spki_of(name: &str) -> Vec<u8> {
    spki::spki_of_certificate(&certificate(name))
        .unwrap()
        .to_vec()
}

#[test]
fn a_log_key_is_p256_or_rsa_of_2048_bits() {
    for name in ["p256", "rsa"] {
        let key = LogKey::from_spki_der(&spki_of(name)).unwrap();
        assert_eq!(*key.id(), spki::fingerprint_sha256(&spki_of(name)));
    }
    for name in ["p384", "p521", "rsa1024", "pss", "mldsa44"] {
        assert!(LogKey::from_spki_der(&spki_of(name)).is_err(), "{name}");
    }
    let block = |label: &str, data: &[u8]| pem::encode(label, data).unwrap();
    let good = block("PUBLIC KEY", &spki_of("p256"));
    assert_eq!(ct::log_keys_from_pem(&good).unwrap().len(), 1);
    let mixed = format!("{good}{}", block("CERTIFICATE", &certificate("p256")));
    assert!(ct::log_keys_from_pem(&mixed).is_err());
    assert!(ct::log_keys_from_pem("no block").is_err());
}

#[test]
fn nothing_is_verified_without_the_log_or_the_list_to_remove() {
    let certificate = certificate("p256");
    // A certificate without the SCT list has no precertificate.
    assert!(ct::precertificate_tbs(&certificate).is_err());
    assert!(ct::precertificate_tbs(b"junk").is_err());
    let key = LogKey::from_spki_der(&spki_of("p256")).unwrap();
    let sct = Sct {
        log_id: &[0; 32],
        timestamp_ms: 0,
        extensions: &[],
        hash: 4,
        signature_algorithm: 3,
        signature: &[],
    };
    let entry = Entry::X509 {
        certificate: &certificate,
    };
    let keys = [key.clone()];
    assert_eq!(
        ct::check(&keys, &sct, entry, 1),
        Status::NotVerified("no key of this log was named")
    );
    let named = Sct {
        log_id: key.id(),
        ..sct
    };
    assert_eq!(
        ct::check(&keys, &named, entry, 1),
        Status::Failed("the signature does not verify")
    );
}
