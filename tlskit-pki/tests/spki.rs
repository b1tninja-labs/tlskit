//! The public key of a certificate in the `sigverify` shape, and fingerprints and pins. x509kit reads the
//! certificate and splits the SPKI; what is tested here is what the adapter adds (the RSA key, the curve and the
//! on-curve check, the whole-octet rule) and the SHA-256 texts.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit_pki::Error;
use tlskit_pki::spki::{self, Curve, PublicKey};

fn cert(pem: &str) -> Vec<u8> {
    der_of(pem)
}

fn b64(d: &[u8; 32]) -> String {
    spki::pin_text(d)
}

/// The key of a certificate given as PEM text.
fn key_of(der: &[u8]) -> PublicKey<'_> {
    spki::public_key_of_certificate(der).unwrap()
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
    match key_of(&der) {
        PublicKey::Rsa { modulus, exponent } => {
            assert_eq!(modulus, unhex(RSA_N));
            assert_eq!(exponent, [0x01, 0x00, 0x01]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(key_of(&der).describe(), "RSA 2048 bits");
}

#[test]
fn ec_points_match_openssl() {
    for (pem, curve, point, text) in [
        (P256_CRT, Curve::P256, P256_PUB, "EC P-256"),
        (P384_CRT, Curve::P384, P384_PUB, "EC P-384"),
    ] {
        let der = cert(pem);
        let k = key_of(&der);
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
    let n = unhex(RSA_N);
    assert_eq!(
        key_of(&der).material(),
        PublicKeyMaterial::Rsa {
            modulus: &n,
            exponent: &[1, 0, 1]
        }
    );
}

#[test]
fn rfc7468_figure_15_is_a_p384_key_on_the_curve() {
    // The public point is checked against the curve equation by tlskit, so this also validates the RFC
    // example against tlskit's P-384 constants. The `PUBLIC KEY` block is a bare SPKI, carried in a minimal
    // certificate (x509kit has no stand-alone SPKI reader; see docs/notes/tlskit-pki.md).
    let wrapped = cert_around(&der_of(RFC7468_FIG15));
    match key_of(&wrapped) {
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
    assert!(matches!(
        key_of(&der),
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
    use tlskit_pki::key::{self, PrivateKey};

    let content = b"the content a CertificateVerify would cover";
    let PrivateKey::P256(sk) = key::from_pem(P256_PK8).unwrap() else {
        panic!()
    };
    let mut signer = EcdsaSigner::p256(sk);
    let sig = signer.sign(content).unwrap();
    let der = cert(P256_CRT);
    sigverify::verify(
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &key_of(&der).material(),
        content,
        &sig,
        ProtocolVersion::Tls13,
    )
    .unwrap();
    // A different certificate's key refuses it.
    let other = cert(P384_CRT);
    assert!(
        sigverify::verify(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            &key_of(&other).material(),
            content,
            &sig,
            ProtocolVersion::Tls13
        )
        .is_err()
    );
}

/// Build an SPKI by hand: `30 len { 30 len { OID [params] } 03 len 00 key }`, and carry it in a certificate.
fn spki_of(alg: &[u8], params: Option<&[u8]>, key: &[u8]) -> Vec<u8> {
    let mut a = vec![0x06, alg.len() as u8];
    a.extend(alg);
    if let Some(p) = params {
        a.extend(p);
    }
    let mut body = vec![0x30, a.len() as u8];
    body.extend(a);
    body.extend(tlv(0x03, &[&[0x00], key].concat()));
    cert_around(&tlv(0x30, &body))
}

/// The arcs of the OIDs as DER contents, for building keys by hand.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

#[test]
fn refusals() {
    let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let good = unhex(P256_PUB);
    let ok = spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &good);
    assert!(spki::public_key_of_certificate(&ok).is_ok());
    // Another curve (secp521r1 = 1.3.132.0.35), compressed point, bad prefix, wrong length, off curve.
    let p521 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p521), &good)),
        Err(Error::Unsupported(
            "elliptic curve other than secp256r1 and secp384r1"
        ))
    );
    let mut compressed = good[..33].to_vec();
    compressed[0] = 2;
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &compressed)),
        Err(Error::Unsupported("compressed EC point"))
    );
    let mut bad_prefix = good.clone();
    bad_prefix[0] = 6; // the hybrid form RFC 5480 §2.2 forbids
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &bad_prefix)),
        Err(Error::Invalid("EC point must start with 04"))
    );
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &good[..64])),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    let mut long = good.clone();
    long.push(0);
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &long)),
        Err(Error::Invalid("EC point has the wrong length"))
    );
    let mut off = good.clone();
    off[64] ^= 1;
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &off)),
        Err(Error::Invalid("EC point is not on the curve"))
    );
    // Missing parameters.
    assert!(matches!(
        spki::public_key_of_certificate(&spki_of(EC_PUBLIC_KEY, None, &good)),
        Err(Error::Invalid(_))
    ));
    // RSA without NULL parameters, and an unknown algorithm.
    let rsa_key = [0x30, 0x08, 0x02, 0x03, 0x00, 0xc1, 0x01, 0x02, 0x01, 0x03];
    assert!(
        spki::public_key_of_certificate(&spki_of(RSA_ENCRYPTION, Some(&[0x05, 0x00]), &rsa_key))
            .is_ok()
    );
    assert_eq!(
        spki::public_key_of_certificate(&spki_of(RSA_ENCRYPTION, None, &rsa_key)),
        Err(Error::Invalid("rsaEncryption parameters must be NULL"))
    );
    assert!(matches!(
        spki::public_key_of_certificate(&spki_of(&[0x2b, 0x65, 0x70], None, &[0u8; 32])),
        Err(Error::Unsupported(_))
    ));
    // RSAPublicKey: negative modulus, zero exponent, a third integer, a wrong tag, a SET instead of a SEQUENCE.
    let negative = [0x30, 0x06, 0x02, 0x01, 0xc1, 0x02, 0x01, 0x03];
    let rsa = |k: &[u8]| {
        spki::public_key_of_certificate(&spki_of(RSA_ENCRYPTION, Some(&[0x05, 0x00]), k))
            .map(|_| ())
    };
    assert_eq!(
        rsa(&negative),
        Err(Error::Invalid("RSA modulus or exponent is not positive"))
    );
    assert_eq!(
        rsa(&[0x30, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x00]),
        Err(Error::Invalid("RSA modulus or exponent is not positive"))
    );
    assert_eq!(
        rsa(&[
            0x30, 0x09, 0x02, 0x01, 0x23, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03
        ]),
        Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"))
    );
    assert_eq!(
        rsa(&[0x30, 0x06, 0x04, 0x01, 0x23, 0x02, 0x01, 0x03]),
        Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"))
    );
    assert_eq!(
        rsa(&[0x31, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x03]),
        Err(Error::Invalid("RSAPublicKey needs two positive INTEGERs"))
    );
    assert!(matches!(
        rsa(&[0x30, 0x06, 0x02, 0x01, 0x23, 0x02, 0x01, 0x03, 0x00]),
        Err(Error::Der(_))
    ));
}

#[test]
fn an_exponent_with_a_sign_pad_is_returned_without_it() {
    // modulus 0x23, exponent 0x00C1 (the pad octet keeps it positive): both magnitudes are the bare octets.
    let key = [0x30, 0x07, 0x02, 0x01, 0x23, 0x02, 0x02, 0x00, 0xc1];
    let der = spki_of(RSA_ENCRYPTION, Some(&[0x05, 0x00]), &key);
    assert_eq!(
        spki::public_key_of_certificate(&der),
        Ok(PublicKey::Rsa {
            modulus: &[0x23],
            exponent: &[0xc1]
        })
    );
}

#[test]
fn a_key_bit_string_with_unused_bits_is_refused_by_name() {
    // Last data octet 0x80 with seven unused bits is a valid DER BIT STRING for the DER reader (the unused bits are
    // zero), so only this crate's whole-octet rule refuses it.
    let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut carrier = spki_of(EC_PUBLIC_KEY, Some(&p256_oid), &[0x04, 0x80]);
    // The BIT STRING's unused-bit octet is the third octet from the end of the key, before the signature
    // BIT STRING of the carrier: find the key's `03 03 00 04 80` and set the 00 to 07.
    let needle = [0x03, 0x03, 0x00, 0x04, 0x80];
    let at = carrier.windows(5).position(|w| w == needle).unwrap() + 2;
    carrier[at] = 7;
    assert_eq!(
        spki::public_key_of_certificate(&carrier),
        Err(Error::Invalid(
            "subjectPublicKey is not a whole-octet BIT STRING"
        ))
    );
}

#[test]
fn a_public_key_block_is_read_without_a_certificate() {
    // The SPKI of each test certificate, read as a stand-alone `SubjectPublicKeyInfo`, gives the same key.
    for pem in [RSA_CRT, P256_CRT, P384_CRT] {
        let der = cert(pem);
        let spki_der = spki::spki_of_certificate(&der).unwrap();
        assert_eq!(
            spki::public_key_of_spki_der(spki_der).unwrap(),
            key_of(&der)
        );
    }
    // A stand-alone encoding is exactly one element: trailing octets, truncation and empty input are refused.
    let der = cert(P256_CRT);
    let good = spki::spki_of_certificate(&der).unwrap();
    let mut trailing = good.to_vec();
    trailing.push(0);
    assert!(matches!(
        spki::public_key_of_spki_der(&trailing),
        Err(Error::Certificate(_))
    ));
    assert!(matches!(
        spki::public_key_of_spki_der(&good[..good.len() - 1]),
        Err(Error::Certificate(_))
    ));
    assert!(matches!(
        spki::public_key_of_spki_der(&[]),
        Err(Error::Certificate(_))
    ));
    // The checks of `public_key` apply to this entry point too (off-curve point).
    let mut off = good.to_vec();
    let last = off.len() - 1;
    off[last] ^= 1;
    assert_eq!(
        spki::public_key_of_spki_der(&off),
        Err(Error::Invalid("EC point is not on the curve"))
    );
}
