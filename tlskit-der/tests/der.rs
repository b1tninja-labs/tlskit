//! The `tlskit-der` rows of `ROADMAP.md` (M11) in one end-to-end pass: a certificate and its key from PEM text to a
//! pin, a summary and a signature that verifies. The detail is in `pem.rs`, `spki.rs`, `key.rs`, `summary.rs`,
//! `oids.rs` and `hostile.rs`.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify;
use tlskit::tls13_server::Signer;
use tlskit_der::key::{self, PrivateKey};
use tlskit_der::{pem, spki, summary};

#[test]
fn der_and_pkcs_codecs_exist() {
    // PEM text -> DER -> SPKI -> pin; the same DER -> summary; the PKCS#8 key signs and the certificate's key verifies.
    let block = pem::decode_one(P256_CRT).unwrap();
    assert_eq!(block.label, "CERTIFICATE");
    let pin = spki::spki_fingerprint_of_certificate(&block.der).unwrap();
    assert_eq!(spki::pin_text(&pin), P256_PIN);
    assert_eq!(
        spki::colon_hex(&spki::fingerprint_sha256(&block.der)),
        P256_FP
    );
    let text = summary::summarize(&block.der).unwrap().to_string();
    assert!(
        text.contains("display only, not a trust decision") && text.contains("p256.example.test")
    );

    let PrivateKey::P256(secret) = key::from_pem(P256_PK8).unwrap() else {
        panic!("not a P-256 key")
    };
    let mut signer = EcdsaSigner::p256(secret);
    let content = b"end to end";
    let signature = signer.sign(content).unwrap();
    let public = spki::public_key(spki::spki_of_certificate(&block.der).unwrap()).unwrap();
    sigverify::verify(
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &public.material(),
        content,
        &signature,
        ProtocolVersion::Tls13,
    )
    .unwrap();
    // And back out: encoding the DER reproduces the PEM text modulo the openssl line ends.
    assert_eq!(
        pem::encode("CERTIFICATE", &block.der)
            .unwrap()
            .replace("\r\n", "\n"),
        P256_CRT.replace("\r\n", "\n")
    );
}
