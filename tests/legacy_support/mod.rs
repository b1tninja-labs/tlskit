//! Shared support of `tests/legacy_tls.rs` and `tests/legacy_tls_facade.rs`: the test credentials, the Authenticator that
//! verifies the legacy `ServerKeyExchange` signature through `sigverify`, and the drivers and wire readers.
#![allow(dead_code)]
#![allow(clippy::pedantic, clippy::type_complexity, clippy::result_large_err)]

use crate::common::{Rng, gen_key};
use std::sync::OnceLock;
use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, Verdict};
use tlskit::error::{Alert, Error};
use tlskit::p256;
use tlskit::rsa::{RsaPrivateKey, RsaPublicKey};
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls10::{Client, Config, Event, LegacyVersion};
use tlskit::tls10_server::{Credential, Server, ServerConfig, ServerKey};

pub struct TestRandom(Rng);

impl tlskit::tls12::Random for TestRandom {
    fn fill(&mut self, out: &mut [u8]) {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
    }
}

pub fn random(seed: u64) -> Box<dyn tlskit::tls12::Random + Send> {
    Box::new(TestRandom(Rng(seed)))
}

pub fn rsa_key() -> &'static crate::common::TestKey {
    static KEY: OnceLock<crate::common::TestKey> = OnceLock::new();
    KEY.get_or_init(|| gen_key(0x7154_0010, 1024, 65537))
}

pub fn rsa_private() -> RsaPrivateKey {
    let k = rsa_key();
    RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap()
}

pub fn rsa_public() -> RsaPublicKey {
    let k = rsa_key();
    RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap()
}

pub const EC_SECRET: [u8; 32] = [0x42; 32];

pub fn ec_point() -> Vec<u8> {
    p256::SecretKey::from_bytes(&EC_SECRET)
        .unwrap()
        .public_key()
        .to_sec1_uncompressed()
        .to_vec()
}

pub fn chain() -> Vec<Vec<u8>> {
    vec![b"\x30\x05legacy-leaf".to_vec()]
}

pub fn credential(rsa: bool) -> Credential {
    Credential {
        chain: chain(),
        key: if rsa {
            ServerKey::Rsa(rsa_private())
        } else {
            ServerKey::EcdsaP256(p256::SecretKey::from_bytes(&EC_SECRET).unwrap())
        },
    }
}

/// Verifies the `ServerKeyExchange` signature with the known keys through `sigverify`, the way a real Authenticator
/// does, and records what it was told.
#[derive(Default)]
pub struct Auth {
    pub seen: Vec<(ProtocolVersion, u16, Vec<u8>)>,
    pub reject: Option<Alert>,
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.seen
            .push((a.version, a.scheme.0, a.signed_content.to_vec()));
        if let Some(alert) = self.reject {
            return Verdict::Reject(alert);
        }
        let k = rsa_key();
        let pt = ec_point();
        let key = if a.scheme == sigverify::LEGACY_RSA_MD5_SHA1 {
            PublicKeyMaterial::Rsa {
                modulus: &k.n,
                exponent: &k.e,
            }
        } else {
            PublicKeyMaterial::Ec(&pt)
        };
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version) {
            Ok(()) => Verdict::Accept,
            Err(Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::InternalError),
        }
    }

    fn authenticate_rsa_key_transport(
        &mut self,
        _name: Option<&str>,
        _certs: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        Ok(rsa_public())
    }
}

pub fn client_config(min: LegacyVersion, max: LegacyVersion) -> Config {
    let mut c = Config::deprecated_opt_in().with_rsa_key_transport();
    c.min_version = min;
    c.max_version = max;
    c.server_name = Some("legacy.test".to_owned());
    c
}

pub fn server_config(rsa: bool, min: LegacyVersion, max: LegacyVersion) -> ServerConfig {
    let mut s = ServerConfig::new(credential(rsa));
    s.min_version = min;
    s.max_version = max;
    s.allow_rsa_key_transport = rsa;
    s
}

/// Moves octets between the two until both are quiet; returns the first error either reports.
pub fn pump(c: &mut Client<Auth>, s: &mut Server) -> Result<(), Error> {
    for _ in 0..40 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            return Ok(());
        }
        if !from_c.is_empty() {
            s.handle_input(&from_c)?;
        }
        if !from_s.is_empty() {
            c.handle_input(&from_s)?;
        }
    }
    panic!("the handshake did not settle");
}

pub fn drain(c: &mut Client<Auth>) -> Vec<Event> {
    std::iter::from_fn(|| c.poll_event()).collect()
}

pub fn connect(
    cc: Config,
    sc: ServerConfig,
    seed: u64,
) -> Result<(Client<Auth>, Server), (Client<Auth>, Server, Error)> {
    let mut c = Client::new(cc, random(seed), Auth::default()).unwrap();
    let mut s = Server::new(sc, random(seed ^ 0x5555)).unwrap();
    match pump(&mut c, &mut s) {
        Ok(()) => Ok((c, s)),
        Err(e) => Err((c, s, e)),
    }
}

/// The records of `bytes` as `(type, version, fragment)`.
pub fn records(mut bytes: &[u8]) -> Vec<(u8, u16, Vec<u8>)> {
    let mut v = Vec::new();
    while bytes.len() >= 5 {
        let len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        v.push((
            bytes[0],
            u16::from_be_bytes([bytes[1], bytes[2]]),
            bytes[5..5 + len].to_vec(),
        ));
        bytes = &bytes[5 + len..];
    }
    v
}

/// The application data in `events`, concatenated (TLS 1.0 sends the first octet of a write in a record of its own).
pub fn data_of(events: impl Iterator<Item = Event>) -> Vec<u8> {
    events
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d),
            _ => None,
        })
        .flatten()
        .collect()
}
