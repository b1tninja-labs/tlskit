//! What `cryptokit` 0.2 unblocks: `EdDSA` signatures (RFC 8032), the `CCM` and `CCM_8` suites (RFC 9846 appendix B.4,
//! RFC 7251) and `x448` (RFC 7748), in TLS 1.3, TLS 1.2 and DTLS. Sources: `docs/sources.md`.
#![allow(clippy::pedantic, clippy::too_many_lines)]

mod common;
mod dtls13_support;

use common::Rng;
use dtls13_support::{ADDRESS, Net, SECRET, Sim, random as random13};
use tlskit::aead::Aead;
use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
use tlskit::ccm::{AesCcm, AesCcm8};
use tlskit::hkdf::expand_label;
use tlskit::record::{
    ContentType, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12Suite, Tls12WriteKeys,
    Tls13Receiver, Tls13Sender, Tls13Suite,
};
use tlskit::sha2::Sha256;
use tlskit::signer::EdDsaSigner;
use tlskit::sigverify::{self, ED448, ED25519, PublicKeyMaterial};
use tlskit::tls12_msg::{CipherSuite as Suite12, NamedGroup as Group12};
use tlskit::tls13::{CipherSuite, ExtraSecrets, NamedGroup};
use tlskit::{Alert, ed448, ed25519, tls, tls12, tls12_server, tls13};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ------------------------------------------------------------------------------------------- RFC 8032 known answers

/// (scheme, secret key, public key, message, signature).
struct Kat {
    scheme: SignatureScheme,
    secret: &'static str,
    public: &'static str,
    message: &'static str,
    signature: &'static str,
}

/// RFC 8032 section 7.1, tests 1 and 2; section 7.4, "Blank" and "1 octet".
const KATS: [Kat; 4] = [
    Kat {
        scheme: ED25519,
        secret: "9d61b19deffd5a60ba844af492ec2cc4 4449c5697b326919703bac031cae7f60",
        public: "d75a980182b10ab7d54bfed3c964073a 0ee172f3daa62325af021a68f707511a",
        message: "",
        signature: "e5564300c360ac729086e2cc806e828a 84877f1eb8e5d974d873e06522490155
                    5fb8821590a33bacc61e39701cf9b46b d25bf5f0595bbe24655141438e7a100b",
    },
    Kat {
        scheme: ED25519,
        secret: "4ccd089b28ff96da9db6c346ec114e0f 5b8a319f35aba624da8cf6ed4fb8a6fb",
        public: "3d4017c3e843895a92b70aa74d1b7ebc 9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "92a009a9f0d4cab8720e820b5f642540 a2b27b5416503f8fb3762223ebdb69da
                    085ac1e43e15996e458f3613d0f11d8c 387b2eaeb4302aeeb00d291612bb0c00",
    },
    Kat {
        scheme: ED448,
        secret: "6c82a562cb808d10d632be89c8513ebf 6c929f34ddfa8c9f63c9960ef6e348a3
                 528c8a3fcc2f044e39a3fc5b94492f8f 032e7549a20098f95b",
        public: "5fd7449b59b461fd2ce787ec616ad46a 1da1342485a70e1f8a0ea75d80e96778
                 edf124769b46c7061bd6783df1e50f6c d1fa1abeafe8256180",
        message: "",
        signature: "533a37f6bbe457251f023c0d88f976ae 2dfb504a843e34d2074fd823d41a591f
                    2b233f034f628281f2fd7a22ddd47d78 28c59bd0a21bfd3980ff0d2028d4b18a
                    9df63e006c5d1c2d345b925d8dc00b41 04852db99ac5c7cdda8530a113a0f4db
                    b61149f05a7363268c71d95808ff2e65 2600",
    },
    Kat {
        scheme: ED448,
        secret: "c4eab05d357007c632f3dbb48489924d 552b08fe0c353a0d4a1f00acda2c463a
                 fbea67c5e8d2877c5e3bc397a659949e f8021e954e0a12274e",
        public: "43ba28f430cdff456ae531545f7ecd0a c834a55d9358c0372bfa0c6c6798c086
                 6aea01eb00742802b8438ea4cb82169c 235160627b4c3a9480",
        message: "03",
        signature: "26b8f91727bd62897af15e41eb43c377 efb9c610d48f2335cb0bd0087810f435
                    2541b143c4b981b7e18f62de8ccdf633 fc1bf037ab7cd779805e0dbcc0aae1cb
                    cee1afb2e027df36bc04dcecbf154336 c19f0af7e0a6472905e799f1953d2a0f
                    f3348ab21aa4adafd1d234441cf807c0 3a00",
    },
];

fn signer_of(scheme: SignatureScheme, secret: &[u8]) -> EdDsaSigner {
    if scheme == ED25519 {
        EdDsaSigner::ed25519(ed25519::SecretKey::from_seed(secret.try_into().unwrap()))
    } else {
        EdDsaSigner::ed448(ed448::SecretKey::from_seed(secret.try_into().unwrap()))
    }
}

fn material(scheme: SignatureScheme, public: &[u8]) -> PublicKeyMaterial<'_> {
    if scheme == ED25519 {
        PublicKeyMaterial::Ed25519(public)
    } else {
        PublicKeyMaterial::Ed448(public)
    }
}

#[test]
fn eddsa_signer_and_verifier_reproduce_rfc_8032() {
    for k in &KATS {
        let (public, message, signature) = (hex(k.public), hex(k.message), hex(k.signature));
        let mut s = signer_of(k.scheme, &hex(k.secret));
        assert_eq!(s.sign_with(k.scheme, &message).unwrap(), signature);
        let key = material(k.scheme, &public);
        for version in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
            sigverify::verify(k.scheme, &key, &message, &signature, version).unwrap();
        }
        // A changed message, a changed signature, a short signature and the other scheme are refused.
        let v13 = ProtocolVersion::Tls13;
        let mut other = message.clone();
        other.push(0);
        assert!(sigverify::verify(k.scheme, &key, &other, &signature, v13).is_err());
        let mut bad = signature.clone();
        bad[0] ^= 1;
        assert!(sigverify::verify(k.scheme, &key, &message, &bad, v13).is_err());
        assert!(sigverify::verify(k.scheme, &key, &message, &signature[1..], v13).is_err());
        let wrong = if k.scheme == ED25519 { ED448 } else { ED25519 };
        assert!(sigverify::verify(wrong, &key, &message, &signature, v13).is_err());
        assert!(s.sign_with(wrong, &message).is_err());
        assert!(!format!("{s:?}").contains(&k.secret[..8]));
    }
}

// ------------------------------------------------------------------------------------------------------ handshakes

/// Verifies the server's signature under one `EdDSA` public key, through `sigverify`.
struct EdAuth {
    scheme: SignatureScheme,
    public: Vec<u8>,
    verified: usize,
}

impl Authenticator for EdAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let key = material(self.scheme, &self.public);
        if a.scheme == self.scheme
            && sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version).is_ok()
        {
            self.verified += 1;
            Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

fn pair(k: &Kat) -> (EdDsaSigner, EdAuth) {
    (
        signer_of(k.scheme, &hex(k.secret)),
        EdAuth {
            scheme: k.scheme,
            public: hex(k.public),
            verified: 0,
        },
    )
}

fn chain() -> Vec<Vec<u8>> {
    vec![vec![0x30, 0x03, 0x02, 0x01, 0x01]]
}

struct Facade(Box<Rng>);

impl tls::Random for Facade {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tls::RandomError> {
        out.copy_from_slice(&self.0.bytes(out.len()));
        Ok(())
    }
}

struct Plain(Rng);

impl tls12::Random for Plain {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        out.copy_from_slice(&self.0.bytes(out.len()));
        Ok(())
    }
}

#[test]
fn tls13_ccm_suites_x448_and_eddsa_through_the_facade() {
    for (suite, kat) in [(0x1304u16, &KATS[0]), (0x1305, &KATS[2])] {
        let (signer, auth) = pair(kat);
        let cfg = tls::ConfigBuilder {
            server_name: Some("example.test".into()),
            floor: ProtocolVersion::Tls13,
            cipher_suites: vec![suite],
            groups: vec![0x001e],
            signature_schemes: vec![kat.scheme],
            ..tls::Config::builder()
        }
        .build()
        .unwrap();
        let mut c = tls::Client::new(cfg, Box::new(Facade(Box::new(Rng(5)))), auth).unwrap();
        let scfg = tls13::ServerConfig {
            cipher_suites: vec![CipherSuite(suite)],
            groups: vec![NamedGroup::X448],
            certificate_chain: chain(),
            ..tls13::ServerConfig::default()
        };
        let inputs = tls13::ServerInputs {
            random: [9; 32],
            x25519_secret: None,
            p256_secret: None,
            p384_secret: None,
        };
        let mut extra = ExtraSecrets::default();
        extra.x448_secret = Some([0x44; 56]);
        let mut s = tls13::Server::new_with_groups(scfg, inputs, extra, signer).unwrap();
        for _ in 0..8 {
            let a = c.take_output();
            s.handle_input(&a).unwrap();
            let b = s.take_output();
            c.handle_input(&b).unwrap();
        }
        assert!(c.is_established() && s.is_connected(), "{suite:#06x}");
        assert_eq!(c.cipher_suite(), Some(suite));
        assert_eq!(c.named_group(), Some(0x001e));
        c.send_application_data(b"ping").unwrap();
        s.handle_input(&c.take_output()).unwrap();
        let mut got = Vec::new();
        while let Some(e) = s.poll_event() {
            if let tls13::Event::ApplicationData(d) = e {
                got.extend(d);
            }
        }
        assert_eq!(got, b"ping");
    }
}

/// RFC 7748 section 6.2: the client's key share under Alice's private key is Alice's public key.
#[test]
fn the_x448_key_share_is_the_rfc_7748_public_key() {
    let private = hex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d
                       d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
    let public = hex("9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c
                      22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0");
    let cfg = tls13::Config {
        supported_groups: vec![0x001e],
        key_share_groups: vec![NamedGroup::X448],
        ..tls13::Config::default()
    };
    let inputs = tls13::ClientInputs {
        random: [1; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: None,
        p256_secret: None,
        p384_secret: None,
    };
    let mut extra = ExtraSecrets::default();
    extra.x448_secret = Some(private.try_into().unwrap());
    let (_, auth) = pair(&KATS[0]);
    let mut c = tls13::Client::new_with_groups(cfg, inputs, extra, auth).unwrap();
    let hello = c.take_output();
    assert!(hello.windows(56).any(|w| w == public));
}

fn cfg12(suite: Suite12, scheme: SignatureScheme) -> tls12::Config {
    tls12::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![suite],
        groups: vec![Group12::X448],
        signature_schemes: vec![scheme],
        ..tls12::Config::default()
    }
}

fn server12_cfg(suite: Suite12, signer: EdDsaSigner) -> tls12_server::ServerConfig {
    let mut c = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(
        chain(),
        Box::new(signer),
    )]);
    c.cipher_suites = vec![suite];
    c.groups = vec![Group12::X448];
    c
}

const CCM12: [Suite12; 4] = [
    Suite12::ECDHE_ECDSA_AES_128_CCM,
    Suite12::ECDHE_ECDSA_AES_256_CCM,
    Suite12::ECDHE_ECDSA_AES_128_CCM_8,
    Suite12::ECDHE_ECDSA_AES_256_CCM_8,
];

#[test]
fn tls12_and_dtls12_ccm_suites_x448_and_eddsa() {
    for (i, suite) in CCM12.into_iter().enumerate() {
        let kat = &KATS[if i % 2 == 0 { 1 } else { 3 }];
        // TLS over a stream.
        let (signer, auth) = pair(kat);
        let mut c =
            tls12::Client::new(cfg12(suite, kat.scheme), Box::new(Plain(Rng(1))), auth).unwrap();
        let mut s = tls12_server::Server::new(server12_cfg(suite, signer), Box::new(Plain(Rng(2))))
            .unwrap();
        for _ in 0..8 {
            let a = c.take_output();
            s.handle_input(&a).unwrap();
            let b = s.take_output();
            c.handle_input(&b).unwrap();
        }
        assert!(c.is_established() && s.is_established(), "{suite:?}");
        assert_eq!(c.cipher_suite(), Some(suite));
        assert_eq!(s.handshake().cipher_suite(), Some(suite));

        // DTLS 1.2.
        let (signer, auth) = pair(kat);
        let cfg = tlskit::dtls::Config {
            tls: cfg12(suite, kat.scheme),
            ..tlskit::dtls::Config::default()
        };
        let mut c = tlskit::dtls::Client::new(cfg, Box::new(Plain(Rng(3))), auth, 0).unwrap();
        let scfg =
            tlskit::dtls_server::Config::new(server12_cfg(suite, signer), ADDRESS.to_vec(), SECRET);
        let mut s = tlskit::dtls_server::Server::new(scfg, Box::new(Plain(Rng(4)))).unwrap();
        for _ in 0..16 {
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(1, &d).unwrap();
            }
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(1, &d).unwrap();
            }
        }
        assert!(
            c.is_established() && s.is_established(),
            "DTLS 1.2 {suite:?}"
        );
    }
}

#[test]
fn dtls13_aes_128_ccm_x448_and_ccm_8_is_refused() {
    let kat = &KATS[0];
    let mut ccfg = tlskit::dtls13_client::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite::AES_128_CCM_SHA256],
        groups: vec![NamedGroup::X448],
        signature_algorithms: vec![0x0807],
        ..tlskit::dtls13_client::Config::default()
    };
    ccfg.pmtu = 1200;
    let mut scfg = tlskit::dtls13_server::Config::new(chain(), ADDRESS.to_vec(), SECRET);
    scfg.cipher_suites = vec![CipherSuite::AES_128_CCM_SHA256];
    scfg.groups = vec![NamedGroup::X448];

    let (signer, auth) = pair(kat);
    let mut c = tlskit::dtls13_client::Client::new(ccfg.clone(), random13(1), auth, 0).unwrap();
    let mut s = tlskit::dtls13_server::Server::new(scfg.clone(), random13(2), signer).unwrap();
    for _ in 0..16 {
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(1, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(1, &d).unwrap();
        }
    }
    assert!(c.is_established() && s.is_established());
    assert_eq!(c.cipher_suite(), Some(CipherSuite::AES_128_CCM_SHA256));

    // RFC 9147 section 4.5.3: TLS_AES_128_CCM_8_SHA256 MUST NOT be used without further safeguards.
    ccfg.cipher_suites = vec![CipherSuite::AES_128_CCM_8_SHA256];
    scfg.cipher_suites = vec![CipherSuite::AES_128_CCM_8_SHA256];
    let (signer, auth) = pair(kat);
    assert!(tlskit::dtls13_client::Client::new(ccfg, random13(1), auth, 0).is_err());
    assert!(tlskit::dtls13_server::Server::new(scfg, random13(2), signer).is_err());
    assert!(
        tlskit::dtls13::Dtls13Sender::new()
            .install_epoch(3, Tls13Suite::Aes128Ccm8Sha256, &[0; 32])
            .is_err()
    );
    let _ = (Net::default(), None::<Sim>);
}

#[test]
fn the_new_suites_schemes_and_group_are_not_offered_by_default() {
    let new13 = [0x1304u16, 0x1305];
    let c = tls::Config::builder();
    assert!(
        c.cipher_suites
            .iter()
            .all(|s| !new13.contains(s) && !(0xc0ac..=0xc0af).contains(s))
    );
    assert!(!c.groups.contains(&0x001e));
    assert!(
        !c.signature_schemes
            .iter()
            .any(|s| *s == ED25519 || *s == ED448)
    );
    let c = tls12::Config::default();
    assert!(c.cipher_suites.iter().all(|s| !CCM12.contains(s)));
    assert!(!c.groups.contains(&Group12::X448));
}

// --------------------------------------------------------------------------------------------------- record layers

/// Opens `body` (ciphertext, then a tag of `tag` octets) with AES-CCM itself.
fn open_ccm(key: &[u8], nonce: &[u8], aad: &[u8], body: &[u8], tag: usize) -> Vec<u8> {
    let mut buf = body.to_vec();
    let n = if tag == 8 {
        AesCcm8::new(key).unwrap().open(nonce, aad, &mut buf)
    } else {
        AesCcm::new(key).unwrap().open(nonce, aad, &mut buf)
    }
    .expect("CCM tag");
    buf.truncate(n);
    buf
}

#[test]
fn ccm_records_carry_the_tag_length_of_their_suite() {
    for (suite, tag) in [
        (Tls13Suite::Aes128CcmSha256, 16),
        (Tls13Suite::Aes128Ccm8Sha256, 8),
    ] {
        let (mut tx, mut rx) = (Tls13Sender::new(), Tls13Receiver::new());
        tx.install(suite, &[7; 32]).unwrap();
        rx.install(suite, &[7; 32]).unwrap();
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, b"hello", &mut wire)
            .unwrap();
        // Header, content, content type octet, tag.
        assert_eq!(wire.len(), 5 + 5 + 1 + tag);
        // RFC 9846 sections 5.2, 5.3 and 7.3: the header is the AAD, the nonce of record 0 is the write IV.
        let (mut key, mut iv) = ([0u8; 16], [0u8; 12]);
        expand_label::<Sha256>(&[7; 32], b"key", &[], &mut key).unwrap();
        expand_label::<Sha256>(&[7; 32], b"iv", &[], &mut iv).unwrap();
        let (header, body) = wire.split_at(5);
        let inner = open_ccm(&key, &iv, header, body, tag);
        assert_eq!(inner, b"hello\x17");
        assert_eq!(rx.read(&wire).unwrap().0.unwrap().data, b"hello");
    }
    for (suite, key_len, tag) in [
        (Tls12Suite::EcdheEcdsaAes128Ccm, 16, 16),
        (Tls12Suite::EcdheEcdsaAes256Ccm, 32, 16),
        (Tls12Suite::EcdheEcdsaAes128Ccm8, 16, 8),
        (Tls12Suite::EcdheEcdsaAes256Ccm8, 32, 8),
    ] {
        let protection: Tls12Protection = suite.protection();
        let lens = protection.key_lengths();
        assert_eq!((lens.0, lens.1, lens.2), (0, key_len, 4));
        let keys = Tls12WriteKeys::new(protection, &[], &vec![3; key_len], &[4; 4]).unwrap();
        let (mut tx, mut rx) = (Tls12Sender::new(), Tls12Receiver::new());
        tx.install(&keys).unwrap();
        rx.install(&keys).unwrap();
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, b"hello", &mut wire)
            .unwrap();
        // Header, explicit nonce (RFC 6655 section 3), content, tag.
        assert_eq!(wire.len(), 5 + 8 + 5 + tag);
        let nonce = [&[4u8; 4][..], &wire[5..13]].concat();
        let aad = [0, 0, 0, 0, 0, 0, 0, 0, 23, 3, 3, 0, 5];
        assert_eq!(
            open_ccm(&vec![3; key_len], &nonce, &aad, &wire[13..], tag),
            b"hello"
        );
        assert_eq!(rx.read(&wire).unwrap().0.data, b"hello");
    }
}
