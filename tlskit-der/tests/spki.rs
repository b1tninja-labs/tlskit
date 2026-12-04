//! SPKI extraction, public keys in the `sigverify` shape, fingerprints and pins.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use support::*;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit_der::spki::{self, Curve, PublicKey};
use tlskit_der::{Error, oids};

fn cert(pem: &str) -> Vec<u8> {
    der_of(pem)
}

fn b64(d: &[u8; 32]) -> String {
    spki::pin_text(d)
}

#[test]
fn fingerprints_match_openssl() {
    for (pem, fp, pin) in [
        (RSA_CRT, RSA_FP, RSA_PIN),
        (P256_CRT, P256_FP, P256_PIN),
        (P384_CRT, P384_FP, P384_PIN),
    ] {
        let der = cert(pem);
        assert_eq!(spki::colon_hex(&spki::fingerprint_sha256(&der)), fp);
        let spki_der = spki::spki_of_certificate(&der).unwrap();
        assert_eq!(b64(&spki::fingerprint_sha256(spki_der)), pin);
        assert_eq!(
            b64(&spki::spki_fingerprint_of_certificate(&der).unwrap()),
            pin
        );
    }
}

#[test]
fn the_spki_is_a_subslice_of_the_certificate() {
    let der = cert(RSA_CRT);
    let s = spki::spki_of_certificate(&der).unwrap();
    let off = s.as_ptr() as usize - der.as_ptr() as usize;
    assert!(off > 0 && off + s.len() <= der.len());
    assert_eq!(s[0], 0x30);
}

#[test]
fn rsa_modulus_and_exponent_match_openssl() {
    let der = cert(RSA_CRT);
    let s = spki::spki_of_certificate(&der).unwrap();
    match spki::public_key(s).unwrap() {
        PublicKey::Rsa { modulus, exponent } => {
            assert_eq!(modulus, unhex(RSA_N));
            assert_eq!(exponent, [0x01, 0x00, 0x01]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(spki::public_key(s).unwrap().describe(), "RSA 2048 bits");
}

#[test]
fn ec_points_match_openssl() {
    for (pem, curve, point, text) in [
        (P256_CRT, Curve::P256, P256_PUB, "EC P-256"),
        (P384_CRT, Curve::P384, P384_PUB, "EC P-384"),
    ] {
        let der = cert(pem);
        let s = spki::spki_of_certificate(&der).unwrap();
        let k = spki::public_key(s).unwrap();
        assert_eq!(
            k,
            PublicKey::Ec {
                curve,
                point: &unhex(point)
            }
        );
        assert_eq!(k.describe(), text);
        assert_eq!(k.material(), PublicKeyMaterial::Ec(&unhex(point)));
    }
}

#[test]
fn the_material_has_the_shape_sigverify_takes() {
    let der = cert(RSA_CRT);
    let k = spki::public_key(spki::spki_of_certificate(&der).unwrap()).unwrap();
    let n = unhex(RSA_N);
    assert_eq!(
        k.material(),
        PublicKeyMaterial::Rsa {
            modulus: &n,
            exponent: &[1, 0, 1]
        }
    );
}

#[test]
fn algorithm_and_key_bits_split() {
    let der = cert(P256_CRT);
    let s = spki::spki_of_certificate(&der).unwrap();
    let (alg, bits) = spki::subject_public_key(s).unwrap();
    assert!(oids::is(&alg, oids::EC_PUBLIC_KEY));
    assert_eq!(bits, unhex(P256_PUB));
    let parsed = spki::parse(s).unwrap();
    assert_eq!(parsed.raw, s);
    let params = parsed.parameters.unwrap();
    assert_eq!(
        params,
        [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
    );
    let _ = ObjectIdentifier::decode(oids::SECP256R1, Mode::Der).unwrap();
}

#[test]
fn rfc7468_figure_15_is_a_p384_key_on_the_curve() {
    // The public point is checked against the curve equation by tlskit, so this also validates the RFC
    // example against tlskit's P-384 constants.
    let der = der_of(RFC7468_FIG15);
    match spki::public_key(&der).unwrap() {
        PublicKey::Ec {
            curve: Curve::P384,
            point,
        } => {
            assert_eq!(point.len(), 97);
            assert_eq!(point[0], 4);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_rfc7468_certificate_in_figure_16_has_a_p256_key() {
    let der = der_of(RFC7468_FIG16);
    let s = spki::spki_of_certificate(&der).unwrap();
    assert!(matches!(
        spki::public_key(s).unwrap(),
        PublicKey::Ec {
            curve: Curve::P256,
            ..
        }
    ));
}

#[test]
fn a_certificate_key_verifies_a_signature_made_with_the_loaded_private_key() {
    // End to end through tlskit: PKCS#8 key -> signature -> verify with the SPKI of the certificate.
    use tlskit::auth::{ProtocolVersion, SignatureScheme};
    use tlskit::signer::EcdsaSigner;
    use tlskit::sigverify;
    use tlskit::tls13_server::Signer;
    use tlskit_der::key::{self, PrivateKey};

    let content = b"the content a CertificateVerify would cover";
    let PrivateKey::P256(sk) = key::from_pem(P256_PK8).unwrap() else {
        panic!()
    };
    let mut signer = EcdsaSigner::p256(sk);
    let sig = signer.sign(content).unwrap();
    let der = cert(P256_CRT);
    let k = spki::public_key(spki::spki_of_certificate(&der).unwrap()).unwrap();
    sigverify::verify(
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &k.material(),
        content,
        &sig,
        ProtocolVersion::Tls13,
    )
    .unwrap();
    // A different certificate's key refuses it.
    let other = cert(P384_CRT);
    let k2 = spki::public_key(spki::spki_of_certificate(&other).unwrap()).unwrap();
    assert!(
        sigverify::verify(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            &k2.material(),
            content,
            &sig,
            ProtocolVersion::Tls13
        )
        .is_err()
    );
}

/// Build an SPKI by hand: `30 len { 30 len { OID [params] } 03 len 00 key }`.
fn spki_of(alg: &[u8], params: Option<&[u8]>, key: &[u8]) -> Vec<u8> {
    let mut a = vec![0x06, alg.len() as u8];
    a.extend(alg);
    if let Some(p) = params {
        a.extend(p);
    }
    let mut body = vec![0x30, a.len() as u8];
    body.extend(a);
    body.extend([0x03, (key.len() + 1) as u8, 0x00]);
    body.extend(key);
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

#[test]
fn refusals() {
    let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let good = unhex(P256_PUB);
    let ok = spki_of(oids::EC_PUBLIC_KEY, Some(&p256_oid), &good);
    assert!(spki::public_key(&ok).is_ok());
    // Another curve (secp521r1 = 1.3.132.0.35), compressed point, bad prefix, wrong length, off curve.
    let p521 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    assert_eq!(
        spki::public_key(&spki_of(oids::EC_PUBLIC_KEY, Some(&p521), &good)),
        Err(Error::Unsupported(
            "elliptic curve other than secp256r1 and secp384r1"
        ))
    );
    let mut compressed = good[..33].to_vec();
    compressed[0] = 2;
    assert_eq!(
        spki::public_key(&spki_of(oids::EC_PUBLIC_KEY, Some(&p256_oid), &compressed)),
        Err(Error::Unsupported("compressed EC point"))
    );
    let mut bad_prefix = good.clone();
    bad_prefix[0] = 6; // the hybrid form RFC 5480 §2.2 forbids
    assert_eq!(
        spki::public_key(&spki_of(oids::EC_PUBLIC_KEY, Some(&p256_oid), &bad_prefix)),
        Err(Error::Invalid("EC point must start with 04"))
    );
    assert_eq!(
        spki::public_key(&spki_of(oids::EC_PUBLIC_KEY, Some(&p256_oid), &good[..64])),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    let mut off = good.clone();
    off[64] ^= 1;
    assert_eq!(
        spki::public_key(&spki_of(oids::EC_PUBLIC_KEY, Some(&p256_oid), &off)),
        Err(Error::Invalid("EC point is not on the curve"))
    );
    // Missing parameters.
    assert!(matches!(
        spki::public_key(&spki_of(oids::EC_PUBLIC_KEY, None, &good)),
        Err(Error::Invalid(_))
    ));
    // RSA without NULL parameters, and an unknown algorithm.
    let rsa_key = [0x30, 0x08, 0x02, 0x03, 0x00, 0xc1, 0x01, 0x02, 0x01, 0x03];
    assert!(
        spki::public_key(&spki_of(
            oids::RSA_ENCRYPTION,
            Some(&[0x05, 0x00]),
            &rsa_key
        ))
        .is_ok()
    );
    assert!(matches!(
        spki::public_key(&spki_of(oids::RSA_ENCRYPTION, None, &rsa_key)),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        spki::public_key(&spki_of(&[0x2b, 0x65, 0x70], None, &[0u8; 32])),
        Err(Error::Unsupported(_))
    ));
    // RSAPublicKey: negative modulus, zero exponent, trailing octet.
    let negative = [0x30, 0x06, 0x02, 0x01, 0xc1, 0x02, 0x01, 0x03];
    assert_eq!(
        spki::public_key(&spki_of(
            oids::RSA_ENCRYPTION,
            Some(&[0x05, 0x00]),
            &negative
        )),
        Err(Error::Invalid("RSA modulus is not a positive INTEGER"))
    );
    let zero_e = [0x30, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x00];
    assert!(
        spki::public_key(&spki_of(oids::RSA_ENCRYPTION, Some(&[0x05, 0x00]), &zero_e)).is_err()
    );
    let mut trailing = ok.clone();
    trailing.push(0);
    assert!(matches!(spki::public_key(&trailing), Err(Error::Der(_))));
    // A BIT STRING with unused bits is not a key.
    let mut unused = ok.clone();
    let at = unused.len() - 65 - 1;
    unused[at] = 3;
    assert!(spki::public_key(&unused).is_err());
}

#[test]
fn a_key_bit_string_with_unused_bits_is_refused_by_name() {
    // Last data octet 0x80 with seven unused bits is a valid DER BIT STRING for berkit (the unused bits are
    // zero), so only this crate's whole-octet rule refuses it.
    let mut spki_der = spki_of(
        oids::EC_PUBLIC_KEY,
        Some(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        &[0x04, 0x80],
    );
    let at = spki_der.len() - 3;
    assert_eq!(spki_der[at], 0x00);
    spki_der[at] = 7;
    assert_eq!(
        spki::parse(&spki_der).unwrap_err(),
        Error::Invalid("subjectPublicKey is not a whole-octet BIT STRING")
    );
}
