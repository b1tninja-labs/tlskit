//! `EdDSA` keys (RFC 8410) loaded and read, and the Chinese-remainder form of a loaded RSA key.

#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::sigverify::{self, ED448, ED25519};
use tlskit::spki;
use tlskit_pki::Error;
use tlskit_pki::key::{self, PrivateKey};

/// RFC 8410 section 10.1: an Ed25519 public key.
const PUB_25519: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----
";
/// RFC 8410 section 10.3: the private key of that public key, without and with the public key.
const KEY_25519: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----
";
const KEY_25519_BOTH: &str = "-----BEGIN PRIVATE KEY-----
MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB
Z9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PRIVATE KEY-----
";

/// RFC 8032 section 7.4, "Blank": the Ed448 secret and public key.
const SEED_448: &str = "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3\
528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b";
const PUB_448: &str = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778\
edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180";

fn spki_der(pem: &str) -> Vec<u8> {
    tlskit_pki::pem::parse_one(pem).unwrap().data.clone()
}

#[test]
fn ed25519_keys_of_rfc_8410_load_sign_and_verify() {
    let der = spki_der(PUB_25519);
    let public = spki::public_key_of_spki_der(&der).unwrap();
    assert_eq!(public.describe(), "Ed25519");
    assert!(public.admits_scheme(ED25519) && !public.admits_scheme(ED448));
    for pem in [KEY_25519, KEY_25519_BOTH] {
        let PrivateKey::Ed25519(k) = key::from_pem(pem).unwrap() else {
            panic!()
        };
        let sig = k.sign(b"message");
        sigverify::verify(
            ED25519,
            &public.material(),
            b"message",
            &sig,
            tlskit::auth::ProtocolVersion::Tls13,
        )
        .unwrap();
    }
    assert_eq!(
        format!("{:?}", key::from_pem(KEY_25519).unwrap()),
        "PrivateKey::Ed25519(..)"
    );
}

#[test]
fn an_ed448_key_loads_and_derives_the_public_key_of_rfc_8032() {
    // PrivateKeyInfo and SubjectPublicKeyInfo of RFC 8410 with id-Ed448 (1.3.101.113).
    let mut der = unhex("3047020100300506032b6571043b0439");
    der.extend(unhex(SEED_448));
    let PrivateKey::Ed448(k) = key::from_pkcs8_der(&der).unwrap() else {
        panic!()
    };
    assert_eq!(k.public_key().to_vec(), unhex(PUB_448));
    let mut spki_bytes = unhex("3043300506032b6571033a00");
    spki_bytes.extend(unhex(PUB_448));
    let public = spki::public_key_of_spki_der(&spki_bytes).unwrap();
    assert_eq!(public.describe(), "Ed448");
    assert!(public.admits_scheme(ED448) && !public.admits_scheme(ED25519));
}

#[test]
fn an_eddsa_public_key_that_is_not_the_private_keys_is_refused() {
    let mut der = spki_der(KEY_25519_BOTH);
    *der.last_mut().unwrap() ^= 1;
    assert_eq!(
        key::from_pkcs8_der(&der).unwrap_err(),
        Error::Invalid("EdDSA publicKey does not match the private key")
    );
}

#[test]
fn a_loaded_rsa_key_takes_the_crt_path_and_wrong_crt_values_are_refused() {
    let PrivateKey::Rsa(k) = key::from_pem(RSA_PK8).unwrap() else {
        panic!()
    };
    assert!(k.has_crt());
    // Flip the low bit of qInv, the last INTEGER of the RSAPrivateKey.
    let mut der = spki_der(RSA_PK8);
    *der.last_mut().unwrap() ^= 1;
    assert_eq!(key::from_pkcs8_der(&der).unwrap_err(), Error::KeyRejected);
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(body.len()) {
        Ok(n) if n < 128 => out.push(n),
        Ok(n) => out.extend([0x81, n]),
        Err(_) => unreachable!("a short test certificate"),
    }
    out.extend_from_slice(body);
    out
}

/// A certificate with `spki` as its key and a signature of zeros: the match reads the key and validates nothing.
fn certificate_around(spki: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &unhex("06032b6570"));
    let time = tlv(0x17, b"260101000000Z");
    // CN=t, as issuer and subject.
    let name = unhex("300c310a300806035504030c0174");
    let tbs = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            alg.clone(),
            name.clone(),
            tlv(0x30, &[time.clone(), time].concat()),
            name.clone(),
            spki.to_vec(),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, alg, tlv(0x03, &[0; 65])].concat())
}

#[test]
fn an_eddsa_credential_checks_the_pair_and_signs_for_both_engines() {
    use tlskit::tls12_server::Signer as Signer12;
    use tlskit::tls13_server::Signer as Signer13;
    use tlskit_pki::credential::Credential;

    let spki_bytes = spki_der(PUB_25519);
    let cert = certificate_around(&spki_bytes);
    let public = spki::public_key_of_spki_der(&spki_bytes).unwrap();
    let credential =
        Credential::new(vec![cert.clone()], key::from_pem(KEY_25519).unwrap()).unwrap();
    let mut signer = credential.signer(Box::new(Zeros)).unwrap();
    assert!(signer.supports_tls12());
    assert_eq!(Signer13::scheme(&signer), ED25519);
    for sig in [
        Signer13::sign(&mut signer, b"message").unwrap(),
        Signer12::sign(&mut signer, ED25519, b"message").unwrap(),
    ] {
        sigverify::verify(
            ED25519,
            &public.material(),
            b"message",
            &sig,
            tlskit::auth::ProtocolVersion::Tls13,
        )
        .unwrap();
    }
    assert!(Signer12::sign(&mut signer, ED448, b"message").is_err());

    let mut seed = unhex("3047020100300506032b6571043b0439");
    seed.extend(unhex(SEED_448));
    let other = key::from_pkcs8_der(&seed).unwrap();
    assert_eq!(
        Credential::new(vec![cert], other).unwrap_err(),
        Error::KeyMismatch
    );
}

struct Zeros;

impl tlskit::tls::Random for Zeros {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        out.fill(0);
        Ok(())
    }
}
