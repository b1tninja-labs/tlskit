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
    // A usable key under another label is refused for its label.
    assert!(ct::log_keys_from_pem(&block("CERTIFICATE", &spki_of("p256"))).is_err());
    assert!(ct::log_keys_from_pem("no block").is_err());
}

/// A DER element of fewer than 65536 octets.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = u16::try_from(body.len()).unwrap().to_be_bytes();
    let mut v = match body.len() {
        0..0x80 => vec![tag, n[1]],
        0x80..0x100 => vec![tag, 0x81, n[1]],
        _ => vec![tag, 0x82, n[0], n[1]],
    };
    v.extend_from_slice(body);
    v
}

/// An `rsaEncryption` key whose modulus is 256 octets that begin with `top`.
fn rsa_of_256_octets(top: u8) -> Vec<u8> {
    let mut modulus = vec![0xff; 256];
    modulus[0] = top;
    if top >= 0x80 {
        modulus.insert(0, 0);
    }
    let key = [tlv(2, &modulus), tlv(2, &[1, 0, 1])].concat();
    let oid = tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
    let algorithm = tlv(0x30, &[oid, vec![5, 0]].concat());
    let bits = tlv(3, &[vec![0], tlv(0x30, &key)].concat());
    tlv(0x30, &[algorithm, bits].concat())
}

#[test]
fn a_log_rsa_key_is_measured_in_bits() {
    assert!(LogKey::from_spki_der(&rsa_of_256_octets(0x80)).is_ok());
    // 2041 and 2047 bits: as many octets as 2048, and too short.
    for top in [0x01, 0x7f] {
        assert!(LogKey::from_spki_der(&rsa_of_256_octets(top)).is_err());
    }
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
