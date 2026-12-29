//! `credential`: a key is matched against its certificate, and one signer serves both server engines.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::auth::SignatureScheme as S;
use tlskit::mldsa::{MlDsaKey, ParameterSet};
use tlskit::pin::{SpkiPin, SpkiPinAuthenticator};
use tlskit::tls::{self, ConfigBuilder, ProtocolVersion, Random, RandomError};
use tlskit::{p256, p384, p521};
use tlskit_pki::Error;
use tlskit_pki::credential::Credential;
use tlskit_pki::key::{self, PrivateKey, PssHash};

const MLDSA44_PK8: &str = include_str!("data/mldsa44.pk8.pem");
const MLDSA44_CRT: &str = include_str!("data/mldsa44.crt.pem");
const MLDSA65_PK8: &str = include_str!("data/mldsa65.pk8.pem");
const MLDSA65_CRT: &str = include_str!("data/mldsa65.crt.pem");
const MLDSA87_PK8: &str = include_str!("data/mldsa87.seed.pk8.pem");
const MLDSA87_CRT: &str = include_str!("data/mldsa87.crt.pem");

/// Every key kind: a name, the certificate, the key.
const KINDS: [(&str, &str, &str); 10] = [
    ("rsa", RSA_CRT, RSA_PK8),
    ("pss", PSS_CRT, PSS_PK8),
    ("pss256", PSS256_CRT, PSS256_PK8),
    ("p256", P256_CRT, P256_PK8),
    ("p384", P384_CRT, P384_PK8),
    ("p521", P521_CRT, P521_PK8),
    ("mldsa44", MLDSA44_CRT, MLDSA44_PK8),
    ("mldsa65", MLDSA65_CRT, MLDSA65_PK8),
    ("mldsa87", MLDSA87_CRT, MLDSA87_PK8),
    ("pss384", PSS384_CRT, PSS384_PK8),
];

/// A source for a test: not random, only different from call to call.
struct Counter(u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(151);
            *b = self.0;
        }
        Ok(())
    }
}

fn rng(seed: u8) -> Box<dyn Random + Send> {
    Box::new(Counter(seed))
}

/// A handshake between `tls::Client`, which pins the leaf and verifies the signature under it, and the `tls::Server`
/// that [`Credential::server`] builds. `schemes` is what the client offers (`None`: all of them).
fn handshake(c: &Credential, version: ProtocolVersion, schemes: Option<&[S]>) -> bool {
    let all = [
        S::MLDSA44,
        S::MLDSA65,
        S::MLDSA87,
        S::ECDSA_SECP256R1_SHA256,
        S::ECDSA_SECP384R1_SHA384,
        tlskit::sigverify::ECDSA_SECP521R1_SHA512,
        tlskit::sigverify::RSA_PSS_PSS_SHA256,
        tlskit::sigverify::RSA_PSS_PSS_SHA384,
        tlskit::sigverify::RSA_PSS_PSS_SHA512,
        S::RSA_PSS_RSAE_SHA256,
        S::RSA_PSS_RSAE_SHA384,
        S::RSA_PSS_RSAE_SHA512,
        S::RSA_PKCS1_SHA256,
    ];
    let mut b = ConfigBuilder {
        server_name: Some("example.test".into()),
        floor: version,
        ceiling: version,
        groups: vec![0x001d, 0x0017, 0x0018, 0x0019],
        signature_schemes: schemes.map_or_else(|| all.to_vec(), <[S]>::to_vec),
        ..ConfigBuilder::default()
    };
    let tls13 = version == ProtocolVersion::Tls13;
    b.cipher_suites
        .retain(|s| (0x1301..=0x1303).contains(s) == tls13);
    if !tls13 {
        // TLS 1.2 defines no ML-DSA scheme.
        b.signature_schemes
            .retain(|s| !matches!(s.0, 0x0904..=0x0906));
    }
    let leaf = &c.chain()[0];
    let auth = SpkiPinAuthenticator::new([SpkiPin::of_certificate(leaf).unwrap()]).unwrap();
    let mut client = tls::Client::new(b.build().unwrap(), rng(1), auth).unwrap();

    let mut seed = 1;
    let mut server = c
        .server(|| {
            seed += 1;
            rng(seed)
        })
        .unwrap();

    for _ in 0..10 {
        let up = client.take_output();
        if !up.is_empty() && server.handle_input(&up).is_err() {
            return false;
        }
        let down = server.take_output();
        if !down.is_empty() && client.handle_input(&down).is_err() {
            return false;
        }
    }
    client.is_established() && server.is_established() && server.version() == Some(version)
}

#[test]
fn every_key_kind_completes_a_facade_handshake() {
    for (name, cert, key_text) in KINDS {
        let c = Credential::from_pem(cert, key_text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(handshake(&c, ProtocolVersion::Tls13, None), "{name} 1.3");
        // ML-DSA has no TLS 1.2 signature.
        let mldsa = c.mldsa_set().is_some();
        assert_eq!(c.signer(rng(5)).unwrap().supports_tls12(), !mldsa, "{name}");
        assert_eq!(
            handshake(&c, ProtocolVersion::Tls12, None),
            !mldsa,
            "{name} 1.2"
        );
    }
}

/// An `rsaEncryption` key serves a TLS 1.2 client that lists PKCS#1 v1.5 alone, and one that lists RSASSA-PSS alone.
#[test]
fn an_rsa_key_signs_tls12_with_either_padding() {
    let c = Credential::from_pem(RSA_CRT, RSA_PK1).unwrap();
    for schemes in [[S::RSA_PKCS1_SHA256], [S::RSA_PSS_RSAE_SHA256]] {
        assert!(
            handshake(&c, ProtocolVersion::Tls12, Some(&schemes)),
            "{schemes:?}"
        );
    }
}

/// A key with no `RSASSA-PSS-params` under a certificate that pins SHA-384 signs with SHA-384.
#[test]
fn a_pss_key_takes_the_hash_its_certificate_pins() {
    let PrivateKey::RsaPss { key, .. } = key::from_pem(PSS384_PK8).unwrap() else {
        panic!("not an RSASSA-PSS key")
    };
    let chain = vec![der_of(PSS384_CRT)];
    let c = Credential::new(chain, PrivateKey::RsaPss { key, hash: None }).unwrap();
    assert!(handshake(&c, ProtocolVersion::Tls13, None));
    assert!(handshake(&c, ProtocolVersion::Tls12, None));
}

fn mismatched(cert: &str, k: PrivateKey) -> bool {
    Credential::new(vec![der_of(cert)], k).err() == Some(Error::KeyMismatch)
}

#[test]
fn a_key_of_another_certificate_is_refused() {
    for (i, (cert_name, cert, _)) in KINDS.iter().enumerate() {
        for (j, (key_name, _, key_text)) in KINDS.iter().enumerate() {
            let k = key::from_pem(key_text).unwrap();
            let got = k.public_spki_matches(&der_of(cert));
            if i == j {
                assert_eq!(got, Ok(()), "{cert_name}");
            } else {
                assert_eq!(got, Err(Error::KeyMismatch), "{key_name} under {cert_name}");
            }
        }
    }
}

/// The same kind, another key: only the public key tells them apart.
#[test]
fn another_key_of_the_same_kind_is_refused() {
    let scalar = |n: usize| {
        let mut s = vec![0u8; n];
        s[n - 1] = 7;
        s
    };
    let k = p256::SecretKey::from_bytes(&scalar(p256::SCALAR_LEN)).unwrap();
    assert!(mismatched(P256_CRT, PrivateKey::P256(k)));
    let k = p384::SecretKey::from_bytes(&scalar(p384::SCALAR_LEN)).unwrap();
    assert!(mismatched(P384_CRT, PrivateKey::P384(k)));
    let k = p521::SecretKey::from_bytes(&scalar(p521::SCALAR_LEN)).unwrap();
    assert!(mismatched(P521_CRT, PrivateKey::P521(k)));
    let k = MlDsaKey::from_seed(ParameterSet::MlDsa44, &[9; 32]);
    assert!(mismatched(MLDSA44_CRT, PrivateKey::MlDsa(Box::new(k))));
    let PrivateKey::RsaPss { key, hash } = key::from_pem(PSS_PK8).unwrap() else {
        panic!("not an RSASSA-PSS key")
    };
    assert!(mismatched(RSA_CRT, PrivateKey::Rsa(key.clone())));
    assert!(mismatched(PSS256_CRT, PrivateKey::RsaPss { key, hash }));
}

/// The right numbers under the wrong algorithm or the wrong hash are refused: no peer would accept the signature.
#[test]
fn the_kind_and_the_pinned_hash_must_agree() {
    let PrivateKey::Rsa(k) = key::from_pem(RSA_PK8).unwrap() else {
        panic!("not an RSA key")
    };
    assert!(mismatched(
        RSA_CRT,
        PrivateKey::RsaPss { key: k, hash: None }
    ));
    let PrivateKey::RsaPss { key, .. } = key::from_pem(PSS256_PK8).unwrap() else {
        panic!("not an RSASSA-PSS key")
    };
    assert!(mismatched(PSS256_CRT, PrivateKey::Rsa(key.clone())));
    let hash = Some(PssHash::Sha384);
    assert!(mismatched(PSS256_CRT, PrivateKey::RsaPss { key, hash }));
}

#[test]
fn from_pem_takes_the_first_certificate_as_the_leaf() {
    let chain = format!("{P256_CRT}{RSA_CRT}");
    let c = Credential::from_pem(&chain, P256_PK8).unwrap();
    assert_eq!(c.chain(), [der_of(P256_CRT), der_of(RSA_CRT)]);
    assert_eq!(
        Credential::from_pem(&chain, RSA_PK8).err(),
        Some(Error::KeyMismatch)
    );
    assert!(matches!(
        Credential::from_pem(P256_PK8, P256_PK8),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        format!("{c:?}"),
        "Credential(2 certificates, PrivateKey::P256(..))"
    );
    assert_eq!(
        format!("{:?}", c.signer(rng(1)).unwrap()),
        "AnySigner(key redacted)"
    );
}

#[test]
fn from_pem_files_reads_the_two_files_and_refuses_a_wrong_pair() {
    let data = |n: &str| format!("{}/tests/data/{n}", env!("CARGO_MANIFEST_DIR"));
    let c = Credential::from_pem_files(data("p256.crt.pem"), data("p256.sec1.pem")).unwrap();
    assert_eq!(c.chain(), [der_of(P256_CRT)]);
    assert_eq!(
        Credential::from_pem_files(data("p256.crt.pem"), data("p384.pk8.pem")).err(),
        Some(Error::KeyMismatch)
    );
    assert_eq!(
        Credential::from_pem_files(data("p256.crt.pem"), data("no-such-file")).err(),
        Some(Error::Io(std::io::ErrorKind::NotFound))
    );
}

/// A server needs a 2048-bit RSA key (RFC 9325 section 4.5); the same chain and key still load, for a client.
#[test]
fn a_server_credential_refuses_a_1024_bit_rsa_key() {
    let small = Credential::from_pem(
        include_str!("data/rsa1024.crt.pem"),
        include_str!("data/rsa1024.pk8.pem"),
    )
    .unwrap();
    let refused = Error::Invalid("server RSA key below 2048 bits");
    assert_eq!(small.check_server_key(), Err(refused));
    assert_eq!(small.server(|| rng(1)).map(|_| ()), Err(refused));
    let signer = small.signer(rng(2)).unwrap();
    assert_eq!(
        tlskit::tls13_server::Signer::rsa_modulus_bits(&signer),
        Some(1024)
    );
    let full = Credential::from_pem(RSA_CRT, RSA_PK8).unwrap();
    assert_eq!(full.check_server_key(), Ok(()));
}
