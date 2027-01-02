//! [`TlskitVerifier`], [`scheme_of`] and [`TlskitDigests`], the public names of `tlskit_pki::verifier`: the table of
//! identifiers, what is refused (SHA-1 unless asked for), and real signatures of every family the fixtures hold.

use certpath::ocsp::DigestProvider;
use certpath::{CertView, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use tlskit::auth::SignatureScheme;
use tlskit::sigverify;
use tlskit_pki::pem;
use tlskit_pki::verifier::{TlskitDigests, TlskitVerifier, scheme_of};
use x509kit::algorithms_more::{ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87};
use x509kit::{AlgorithmIdentifier, HashAlgorithm, Policy, SubjectPublicKeyInfo, oids};

fn strict() -> TlskitVerifier {
    TlskitVerifier::default()
}

fn legacy() -> TlskitVerifier {
    TlskitVerifier::new().with_allow_legacy(true)
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => out.extend([0x81, u8::try_from(n).unwrap()]),
        n => out.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]),
    }
    out.extend(content);
    out
}

fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &a in &arcs[2..] {
        let mut chunk = vec![u8::try_from(a & 0x7f).unwrap()];
        let mut v = a >> 7;
        while v > 0 {
            chunk.push(0x80 | u8::try_from(v & 0x7f).unwrap());
            v >>= 7;
        }
        chunk.reverse();
        body.extend(chunk);
    }
    tlv(0x06, &body)
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// An `AlgorithmIdentifier`, with the parameters given.
fn alg(arcs: &[u64], params: Option<&[u8]>) -> Vec<u8> {
    match params {
        Some(p) => seq(&[&oid(arcs), p]),
        None => seq(&[&oid(arcs)]),
    }
}

const NULL: Option<&[u8]> = Some(&[0x05, 0x00]);

fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend(key);
    seq(&[algorithm, &tlv(0x03, &bits)])
}

/// A well formed RSA key of 2048 bits that belongs to no signature here.
fn rsa_spki() -> Vec<u8> {
    let mut n = vec![0x00, 0xC5];
    n.extend([0x5A; 255]);
    let key = seq(&[&tlv(0x02, &n), &tlv(0x02, &[0x01, 0x00, 0x01])]);
    spki(&alg(oids::RSA_ENCRYPTION, NULL), &key)
}

fn verdict(v: TlskitVerifier, spki_der: &[u8], alg_der: &[u8], sig: &[u8]) -> Verdict {
    let key = WorkingKey::from_spki(SubjectPublicKeyInfo::decode(spki_der).unwrap());
    v.verify(&SignatureRequest {
        key: &key,
        signature_algorithm: AlgorithmIdentifier::decode(alg_der).unwrap(),
        signed: b"signed octets",
        signature: sig,
    })
}

fn scheme(arcs: &[u64], allow_legacy: bool) -> Option<SignatureScheme> {
    let der = alg(arcs, None);
    scheme_of(
        &AlgorithmIdentifier::decode(&der).unwrap().oid,
        allow_legacy,
    )
}

#[test]
fn each_identifier_names_its_scheme_and_sha1_only_when_asked_for() {
    for (arcs, want) in [
        (
            oids::SHA256_WITH_RSA_ENCRYPTION,
            SignatureScheme::RSA_PKCS1_SHA256,
        ),
        (
            oids::SHA384_WITH_RSA_ENCRYPTION,
            SignatureScheme::RSA_PKCS1_SHA384,
        ),
        (
            oids::SHA512_WITH_RSA_ENCRYPTION,
            SignatureScheme::RSA_PKCS1_SHA512,
        ),
        (
            oids::ECDSA_WITH_SHA256,
            SignatureScheme::ECDSA_SECP256R1_SHA256,
        ),
        (
            oids::ECDSA_WITH_SHA384,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
        ),
        (
            oids::ECDSA_WITH_SHA512,
            SignatureScheme::ECDSA_SECP521R1_SHA512,
        ),
        (oids::ID_ED25519, sigverify::ED25519),
        (oids::ID_ED448, sigverify::ED448),
        (ID_ML_DSA_44, sigverify::MLDSA44),
        (ID_ML_DSA_65, sigverify::MLDSA65),
        (ID_ML_DSA_87, sigverify::MLDSA87),
    ] {
        assert_eq!(scheme(arcs, false), Some(want), "{arcs:?} strict");
        assert_eq!(scheme(arcs, true), Some(want), "{arcs:?} legacy");
    }
    assert_eq!(scheme(oids::SHA1_WITH_RSA_ENCRYPTION, false), None);
    assert_eq!(
        scheme(oids::SHA1_WITH_RSA_ENCRYPTION, true),
        Some(sigverify::RSA_PKCS1_SHA1)
    );
    for arcs in [
        oids::MD2_WITH_RSA_ENCRYPTION,
        oids::MD5_WITH_RSA_ENCRYPTION,
        oids::SHA224_WITH_RSA_ENCRYPTION,
        oids::SHA512_224_WITH_RSA_ENCRYPTION,
        oids::SHA512_256_WITH_RSA_ENCRYPTION,
        // Its scheme depends on the parameters and the key.
        oids::ID_RSASSA_PSS,
        oids::ECDSA_WITH_SHA224,
        oids::RSA_ENCRYPTION,
        oids::ID_EC_PUBLIC_KEY,
    ] {
        assert_eq!(scheme(arcs, false), None, "{arcs:?} strict");
        assert_eq!(scheme(arcs, true), None, "{arcs:?} legacy");
    }
}

#[test]
fn a_verifier_is_strict_unless_asked_otherwise() {
    assert!(!TlskitVerifier::default().allow_legacy);
    assert!(!TlskitVerifier::new().allow_legacy);
    assert!(legacy().allow_legacy);
    assert_eq!(legacy().with_allow_legacy(false), strict());
}

fn certificate(pem_text: &str) -> Vec<u8> {
    pem::parse_one(pem_text).unwrap().data.clone()
}

/// The verdicts on `child`'s signature under `issuer`'s key: as it is, and with its last octet changed.
fn signed_by(v: TlskitVerifier, child: &str, issuer: &str) -> (Verdict, Verdict) {
    let (child, issuer) = (certificate(child), certificate(issuer));
    let child = CertView::read(&child, &Policy::STRICT).unwrap();
    let issuer = CertView::read(&issuer, &Policy::STRICT).unwrap();
    let key = WorkingKey::from_spki(issuer.spki());
    let request = SignatureRequest {
        key: &key,
        signature_algorithm: child.signature_algorithm(),
        signed: child.tbs_der(),
        signature: child.signature().unwrap(),
    };
    let mut changed = request.signature.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    (
        v.verify(&request),
        v.verify(&SignatureRequest {
            signature: &changed,
            ..request
        }),
    )
}

macro_rules! data {
    ($n:literal) => {
        include_str!(concat!("data/", $n))
    };
}

#[test]
fn real_signatures_of_every_family_verify_and_changed_ones_are_rejected() {
    // Self-signed fixtures, and issuer with subject.
    for (child, issuer) in [
        (data!("rsa.crt.pem"), data!("rsa.crt.pem")),
        (data!("p256.crt.pem"), data!("p256.crt.pem")),
        (data!("p521.crt.pem"), data!("p521.crt.pem")),
        (data!("pss.crt.pem"), data!("pss.crt.pem")),
        (data!("pss256.crt.pem"), data!("pss256.crt.pem")),
        (data!("mldsa44.crt.pem"), data!("mldsa44.crt.pem")),
        (data!("mldsa65.crt.pem"), data!("mldsa65.crt.pem")),
        (data!("mldsa87.crt.pem"), data!("mldsa87.crt.pem")),
        (
            data!("chain/ed-leaf.crt.pem"),
            data!("chain/ed-root.crt.pem"),
        ),
        (
            data!("chain/sha384-leaf.crt.pem"),
            data!("chain/sha384-root.crt.pem"),
        ),
        (
            data!("chain/p521-leaf.crt.pem"),
            data!("chain/p521-root.crt.pem"),
        ),
    ] {
        assert_eq!(
            signed_by(strict(), child, issuer),
            (Verdict::Accepted, Verdict::Rejected),
            "{child}"
        );
    }
}

#[test]
fn sha1_and_a_hash_weaker_than_the_curve_are_refused_unless_opted_in() {
    for (child, issuer) in [
        (
            data!("chain/sha1-leaf.crt.pem"),
            data!("chain/sha1-root.crt.pem"),
        ),
        // ECDSA with SHA-256 under a P-384 key (OpenSSL's default hash).
        (data!("p384.crt.pem"), data!("p384.crt.pem")),
        (
            data!("chain/p384-leaf.crt.pem"),
            data!("chain/p384-root.crt.pem"),
        ),
    ] {
        assert_eq!(
            signed_by(strict(), child, issuer),
            (Verdict::Unsupported, Verdict::Unsupported),
            "{child}"
        );
        assert_eq!(
            signed_by(legacy(), child, issuer),
            (Verdict::Accepted, Verdict::Rejected),
            "{child}"
        );
    }
}

#[test]
fn what_cannot_be_verified_is_never_accepted() {
    let rsa = rsa_spki();
    let sha256 = alg(oids::SHA256_WITH_RSA_ENCRYPTION, NULL);
    // A mapped pair, a well formed key and a signature that does not verify.
    assert_eq!(
        verdict(strict(), &rsa, &sha256, &[0; 256]),
        Verdict::Rejected
    );
    // A key of a type the algorithm does not go with.
    let ecdsa = alg(oids::ECDSA_WITH_SHA256, None);
    assert_eq!(verdict(strict(), &rsa, &ecdsa, &[0; 64]), Verdict::Rejected);
    // Weak hashes stay out under the legacy switch.
    for arcs in [oids::MD2_WITH_RSA_ENCRYPTION, oids::MD5_WITH_RSA_ENCRYPTION] {
        assert_eq!(
            verdict(legacy(), &rsa, &alg(arcs, NULL), &[0; 256]),
            Verdict::Unsupported
        );
    }
    // RSASSA-PSS whose parameters are the defaults, SHA-1 (RFC 4055), and an identifier with no parameters.
    for params in [None, Some([0x30, 0x00].as_slice())] {
        let a = alg(oids::ID_RSASSA_PSS, params);
        for v in [strict(), legacy()] {
            assert_eq!(verdict(v, &rsa, &a, &[0; 256]), Verdict::Unsupported);
        }
    }
    // A key that does not decode, whatever the algorithm.
    let broken = spki(&alg(oids::RSA_ENCRYPTION, NULL), &[0x30, 0x02, 0x05, 0x00]);
    assert_eq!(
        verdict(strict(), &broken, &sha256, &[0; 256]),
        Verdict::Unsupported
    );
}

/// The identifier's parameters are read: a real ECDSA signature under an identifier that carries `NULL` is not taken
/// (RFC 5758 section 3.2: the parameters are absent), though its object identifier names the scheme.
#[test]
fn an_identifier_with_parameters_it_may_not_have_is_unsupported() {
    let der = certificate(data!("p256.crt.pem"));
    let cert = CertView::read(&der, &Policy::STRICT).unwrap();
    let key = WorkingKey::from_spki(cert.spki());
    let with_null = alg(oids::ECDSA_WITH_SHA256, NULL);
    let request = SignatureRequest {
        key: &key,
        signature_algorithm: AlgorithmIdentifier::decode(&with_null).unwrap(),
        signed: cert.tbs_der(),
        signature: cert.signature().unwrap(),
    };
    assert_eq!(strict().verify(&request), Verdict::Unsupported);
}

#[test]
fn the_digests_are_sha1_and_sha2_and_nothing_else() {
    // The first octets of the digest of "abc" (FIPS 180-4 examples), and the length.
    for (algorithm, first, length) in [
        (HashAlgorithm::Sha1, [0xa9, 0x99, 0x3e, 0x36], 20),
        (HashAlgorithm::Sha224, [0x23, 0x09, 0x7d, 0x22], 28),
        (HashAlgorithm::Sha256, [0xba, 0x78, 0x16, 0xbf], 32),
        (HashAlgorithm::Sha384, [0xcb, 0x00, 0x75, 0x3f], 48),
        (HashAlgorithm::Sha512, [0xdd, 0xaf, 0x35, 0xa1], 64),
    ] {
        let mut out = [0; 64];
        assert_eq!(
            TlskitDigests.digest(&algorithm, b"abc", &mut out),
            Some(length),
            "{algorithm:?}"
        );
        assert_eq!(out[..4], first, "{algorithm:?}");
    }
    assert_eq!(
        TlskitDigests.digest(&HashAlgorithm::Md5, b"abc", &mut [0; 64]),
        None
    );
}
