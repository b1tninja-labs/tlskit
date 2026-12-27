//! The `pki` feature: `tlskit::spki` and `tlskit::pin` without any other crate of the workspace. `tlskit-pki/tests/{spki,
//! pin}.rs` run the same code through the adapter's re-exports, against more of what `openssl` printed; what is asserted
//! again here is what a change to these two core modules has to get past in the core's own tests, which are all that the
//! mutation run of the core runs (`docs/notes/assurance.md`).
//!
//! The certificate (`tests/data/pki/p256.crt.der`), its private scalar and the pin text are those of the P-256 fixture
//! of `tlskit-pki/tests/data`, made and computed with `openssl` (`docs/notes/oracles.md`); the other keys are read from
//! that directory.

#![cfg(feature = "pki")]
// Test code: narrowing casts on small test values.
#![allow(clippy::pedantic)]

use tlskit::Alert;
use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::mldsa::ParameterSet;
use tlskit::p256::SecretKey;
use tlskit::pin::{SpkiPin, SpkiPinAuthenticator};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit::spki::{self, Curve, Error, PssHash, PublicKey};
use tlskit::tls::{Client, Config, ConfigBuilder, Random, RandomError, Server, ServerTls13};
use tlskit::tls12_server::{Credential, ServerConfig as Config12};
use tlskit::tls13_server::ServerConfig as Config13;
use x509kit::{HashAlgorithm, MaskGen, PssParams};

const CERT: &[u8] = include_bytes!("data/pki/p256.crt.der");
const SCALAR: &str = "c90c7f56dc5e9c8dfdbee5874a4dceec70f6f785c6831377f4ea18a4c8a2124b";
/// `openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64` of the certificate's key.
const PIN: &str = "kL+DeBe/V2XCo7BEfjAcdr4GXpcSNKbm6O/XiAe2Ctw=";

fn key() -> SecretKey {
    let octets: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&SCALAR[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    SecretKey::from_bytes(&octets).unwrap()
}

#[test]
fn the_public_key_of_a_certificate_is_read_and_pinned_as_openssl_does() {
    let spki_der = spki::spki_of_certificate(CERT).unwrap();
    let point = key().public_key().to_sec1_uncompressed();
    let public = spki::public_key_of_certificate(CERT).unwrap();
    assert_eq!(
        public,
        PublicKey::Ec {
            curve: Curve::P256,
            point: &point
        }
    );
    assert_eq!(public.material(), PublicKeyMaterial::Ec(&point));
    assert_eq!(spki::public_key_of_spki_der(spki_der).unwrap(), public);

    let digest = spki::spki_fingerprint_of_certificate(CERT).unwrap();
    assert_eq!(digest, spki::fingerprint_sha256(spki_der));
    assert_eq!(spki::pin_text(&digest), PIN);
    let pin: SpkiPin = PIN.parse().unwrap();
    assert_eq!(pin, SpkiPin::of_certificate(CERT).unwrap());
    assert_eq!(pin, pin.to_string().parse().unwrap());
}

#[test]
fn errors_carry_no_input() {
    let marker = "not-a-pin-SECRETMARKER";
    let bad_pin = marker.parse::<SpkiPin>().unwrap_err();
    let bad_cert = spki::public_key_of_certificate(marker.as_bytes()).unwrap_err();
    assert!(matches!(bad_pin, Error::Invalid(_)));
    assert!(matches!(bad_cert, Error::Certificate(_)));
    for e in [bad_pin, bad_cert] {
        let text = format!("{e} {e:?}");
        assert!(!text.contains("SECRETMARKER"), "{text}");
    }
    assert_eq!(
        SpkiPinAuthenticator::new([]).unwrap_err(),
        Error::Invalid("the pin set is empty")
    );
}

/// Not random: a test generator.
struct Xorshift(u64);

impl Random for Xorshift {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
        Ok(())
    }
}

fn rng(seed: u64) -> Box<dyn Random + Send> {
    Box::new(Xorshift(0x9e37_79b9_7f4a_7c15 ^ seed))
}

/// The crate's client pinning `pin` against its server presenting the fixture and signing with `signing`; the client's
/// first error.
fn handshake(
    version: ProtocolVersion,
    signing: SecretKey,
    pin: SpkiPin,
) -> Result<(), tlskit::Error> {
    let chain = vec![CERT.to_vec()];
    let signer = EcdsaSigner::p256(signing);
    let (tls13, tls12) = if version == ProtocolVersion::Tls13 {
        let config = Config13 {
            certificate_chain: chain,
            ..Config13::default()
        };
        (Some(ServerTls13::new(config, signer)), None)
    } else {
        let config = Config12::new(vec![Credential::ecdhe(chain, Box::new(signer))]);
        (None, Some(config))
    };
    let mut server: Server<EcdsaSigner> = Server::new(tls13, tls12, rng(1)).unwrap();
    let config = ConfigBuilder {
        server_name: Some("dns.example".into()),
        ..Config::builder()
    };
    let auth = SpkiPinAuthenticator::new([pin]).unwrap();
    let mut client = Client::new(config.build().unwrap(), rng(2), auth).unwrap();
    for _ in 0..20 {
        let (to_server, to_client) = (client.take_output(), server.take_output());
        if to_server.is_empty() && to_client.is_empty() {
            assert!(client.is_established() && server.is_established());
            return Ok(());
        }
        // The server's own complaint is the client's alert coming back.
        let _ = server.handle_input(&to_server);
        client.handle_input(&to_client)?;
    }
    panic!("never quiet");
}

#[test]
fn a_pinned_server_completes_and_any_other_is_refused() {
    let pin: SpkiPin = PIN.parse().unwrap();
    let other = SpkiPin::new([0; 32]);
    let stranger = || SecretKey::from_random_octets(&[0x42; 32]).unwrap();
    for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        assert_eq!(handshake(v, key(), pin), Ok(()), "{v:?}");
        assert_eq!(
            handshake(v, key(), other),
            Err(tlskit::Error::Alert(Alert::CertificateUnknown)),
            "{v:?}"
        );
        assert_eq!(
            handshake(v, stranger(), pin),
            Err(tlskit::Error::Alert(Alert::DecryptError)),
            "{v:?}"
        );
    }
}

#[test]
fn a_pin_has_the_digest_of_the_key_and_matches_that_certificate_only() {
    let digest = spki::spki_fingerprint_of_certificate(CERT).unwrap();
    let pin = SpkiPin::of_certificate(CERT).unwrap();
    assert_eq!(pin.digest(), digest);
    assert!(pin.matches_certificate(CERT));
    assert!(!SpkiPin::new([0; 32]).matches_certificate(CERT));
    assert!(!pin.matches_certificate(&[0x30, 0x00]));
}

/// The DER of a PEM block of `tlskit-pki/tests/data` (`base64` of the core is private).
fn der(pem: &str) -> Vec<u8> {
    let (mut bits, mut held, mut out) = (0u32, 0, Vec::new());
    for c in pem
        .lines()
        .filter(|line| !line.starts_with('-'))
        .flat_map(str::bytes)
    {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = (bits << 6 | u32::from(value)) & 0x00ff_ffff;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    out
}

#[test]
fn the_keys_of_the_other_certificates_are_read_and_admit_their_own_schemes() {
    let rsa = der(include_str!("../tlskit-pki/tests/data/rsa.crt.pem"));
    let rsa = spki::public_key_of_certificate(&rsa).unwrap();
    assert!(matches!(rsa, PublicKey::Rsa { .. }), "{rsa:?}");
    assert_eq!(rsa.describe(), "RSA 2048 bits");
    assert!(rsa.admits_scheme(SignatureScheme(0x0804)));
    assert!(!rsa.admits_scheme(SignatureScheme(0x0809)));

    for (pem, want, len, text) in [
        (
            include_str!("../tlskit-pki/tests/data/p384.crt.pem"),
            Curve::P384,
            97,
            "EC P-384",
        ),
        (
            include_str!("../tlskit-pki/tests/data/p521.crt.pem"),
            Curve::P521,
            133,
            "EC P-521",
        ),
    ] {
        let cert = der(pem);
        let key = spki::public_key_of_certificate(&cert).unwrap();
        assert!(
            matches!(key, PublicKey::Ec { curve, point } if curve == want && point.len() == len),
            "{key:?}"
        );
        assert_eq!(key.describe(), text);
        assert!(!key.admits_scheme(SignatureScheme(0x0804)));
    }

    for (pem, want, scheme) in [
        (
            include_str!("../tlskit-pki/tests/data/mldsa44.crt.pem"),
            ParameterSet::MlDsa44,
            SignatureScheme::MLDSA44,
        ),
        (
            include_str!("../tlskit-pki/tests/data/mldsa65.crt.pem"),
            ParameterSet::MlDsa65,
            SignatureScheme::MLDSA65,
        ),
        (
            include_str!("../tlskit-pki/tests/data/mldsa87.crt.pem"),
            ParameterSet::MlDsa87,
            SignatureScheme::MLDSA87,
        ),
    ] {
        let cert = der(pem);
        let key = spki::public_key_of_certificate(&cert).unwrap();
        assert!(
            matches!(key, PublicKey::MlDsa { set, .. } if set == want),
            "{key:?}"
        );
        assert!(key.admits_scheme(scheme));
        assert!(!key.admits_scheme(SignatureScheme(0x0403)));
    }
}

#[test]
fn an_rsa_pss_key_is_read_and_admits_the_schemes_its_parameters_allow() {
    for (pem, want, own) in [
        (
            include_str!("../tlskit-pki/tests/data/pss.pub.pem"),
            None,
            &[0x0809, 0x080a, 0x080b][..],
        ),
        (
            include_str!("../tlskit-pki/tests/data/pss256.pub.pem"),
            Some(PssHash::Sha256),
            &[0x0809][..],
        ),
    ] {
        let spki_der = der(pem);
        let key = spki::public_key_of_spki_der(&spki_der).unwrap();
        assert!(
            matches!(key, PublicKey::RsaPss { hash, .. } if hash == want),
            "{key:?}"
        );
        assert_eq!(key.describe(), "RSA-PSS 2048 bits");
        for scheme in [0x0401, 0x0804, 0x0809, 0x080a, 0x080b] {
            assert_eq!(
                key.admits_scheme(SignatureScheme(scheme)),
                own.contains(&scheme),
                "{want:?} {scheme:#06x}"
            );
        }
    }
}

#[test]
fn rsa_pss_parameters_name_one_hash_the_same_mgf_hash_and_a_salt_no_longer_than_the_digest() {
    let params = |hash, mgf, salt_length| PssParams {
        hash,
        mask_gen: MaskGen::Mgf1(mgf),
        salt_length,
        trailer_field: 1,
        encoding: &[],
    };
    for (hash, want, len) in [
        (HashAlgorithm::Sha256, PssHash::Sha256, 32),
        (HashAlgorithm::Sha384, PssHash::Sha384, 48),
        (HashAlgorithm::Sha512, PssHash::Sha512, 64),
    ] {
        assert_eq!(want.digest_len(), len);
        for salt in [0, len as u64] {
            let got = spki::pss_restriction(Some(&params(hash, hash, salt)));
            assert_eq!(got, Ok(Some(want)), "{want:?} {salt}");
        }
        assert_eq!(
            spki::pss_restriction(Some(&params(hash, hash, len as u64 + 1))),
            Err(Error::Unsupported(
                "RSASSA-PSS key with a saltLength above the digest length"
            ))
        );
        let other = if hash == HashAlgorithm::Sha256 {
            HashAlgorithm::Sha384
        } else {
            HashAlgorithm::Sha256
        };
        assert_eq!(
            spki::pss_restriction(Some(&params(hash, other, 0))),
            Err(Error::Unsupported(
                "RSASSA-PSS key whose MGF1 hash differs from its message hash"
            ))
        );
    }
    assert_eq!(spki::pss_restriction(None), Ok(None));
}

/// One DER element with a short length.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    assert!(content.len() < 128);
    [&[tag, content.len() as u8][..], content].concat()
}

#[test]
fn a_refused_key_says_what_is_wrong_with_it() {
    const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const NULL: &[u8] = &[0x05, 0x00];
    let read = |oid: &[u8], params: &[u8], unused_bits: u8, key: &[u8]| {
        let algorithm = tlv(0x30, &[&tlv(0x06, oid)[..], params].concat());
        let bit_string = tlv(0x03, &[&[unused_bits][..], key].concat());
        let spki_der = tlv(0x30, &[algorithm, bit_string].concat());
        spki::public_key_of_spki_der(&spki_der).map(|_| ())
    };
    // RSAPublicKey { 0xc1, 3 }, then a negative modulus, then an OCTET STRING where the modulus belongs.
    let good = [0x30, 0x07, 0x02, 0x02, 0x00, 0xc1, 0x02, 0x01, 0x03];
    let negative = [0x30, 0x06, 0x02, 0x01, 0xc1, 0x02, 0x01, 0x03];
    let octets = [0x30, 0x06, 0x04, 0x01, 0x23, 0x02, 0x01, 0x03];
    assert_eq!(read(RSA, NULL, 0, &good), Ok(()));
    for (got, why) in [
        (
            read(RSA, &[], 0, &good),
            "rsaEncryption parameters must be NULL",
        ),
        (
            read(EC, &[], 0, &[4; 65]),
            "id-ecPublicKey needs a namedCurve",
        ),
        (
            read(EC, P256, 7, &[0x04, 0x80]),
            "subjectPublicKey is not a whole-octet BIT STRING",
        ),
        (read(EC, P256, 0, &[6; 65]), "EC point must start with 04"),
        (
            read(RSA, NULL, 0, &negative),
            "RSA modulus or exponent is not positive",
        ),
        (
            read(RSA, NULL, 0, &octets),
            "RSAPublicKey needs two positive INTEGERs",
        ),
    ] {
        assert_eq!(got, Err(Error::Invalid(why)));
    }
}

#[test]
fn errors_and_octets_have_their_texts() {
    assert_eq!(Error::Invalid("why").to_string(), "invalid structure: why");
    assert_eq!(Error::Unsupported("what").to_string(), "unsupported: what");
    let refused = spki::public_key_of_certificate(&[]).unwrap_err();
    let Error::Certificate(inner) = refused else {
        panic!("{refused:?}")
    };
    assert_eq!(refused.to_string(), format!("certificate: {inner}"));
    assert_eq!(
        Error::KeyEncoding(inner).to_string(),
        format!("public key encoding: {inner}")
    );
    assert_eq!(spki::colon_hex(&[0x0a, 0x00, 0xff]), "0A:00:FF");
    assert_eq!(spki::hex_upper(&[0x0a, 0x00, 0xff]), "0A00FF");
    // The bit length counts from the highest set bit of the first octet.
    let short = PublicKey::Rsa {
        modulus: &[0x03, 0x00, 0x01],
        exponent: &[0x03],
    };
    assert_eq!(short.describe(), "RSA 18 bits");
}
