//! A server credential: a certificate chain with the private key of its leaf, checked to belong together, and one
//! signer that serves both server engines.
//!
//! ```no_run
//! use tlskit_pki::credential::Credential;
//! # fn demo(rng: Box<dyn tlskit::tls::Random + Send>) -> tlskit_pki::Result<()> {
//! let credential = Credential::from_pem_files("chain.pem", "key.pem")?;
//! let signer = credential.signer(rng)?; // a `tls13_server::Signer` and a `tls12_server::Signer`
//! # Ok(()) }
//! ```
//!
//! The match is a comparison of public keys and nothing more: the chain is not validated, and nothing is said about
//! the names, the dates or the usage of the leaf.

use std::path::Path;
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::key::{self, PrivateKey};
use crate::{pem, spki};
use spki::PublicKey;
use tlskit::auth::SignatureScheme;
use tlskit::mldsa::{MlDsaKey, ParameterSet};
use tlskit::rsa::RsaPublicKey;
use tlskit::signer::{EcdsaSigner, MlDsaSigner, RsaPkcs1Signer, RsaPssSigner};
use tlskit::sigverify;
use tlskit::spki::Curve;
use tlskit::tls::{self, Random};
use tlskit::tls12_server::{self, Signer as Signer12, SignerKind};
use tlskit::tls13_server::{self, Signer as Signer13};
use tlskit::{ct, p256, p384, p521};

impl PrivateKey {
    /// Checks that this key is the private half of the public key in the certificate `cert_der`, and of the kind the
    /// certificate names: an `rsaEncryption` key goes with an `rsaEncryption` certificate and an `id-RSASSA-PSS` key
    /// with an `id-RSASSA-PSS` one (and, where both pin a hash, with the same hash).
    ///
    /// # Errors
    ///
    /// [`Error::KeyMismatch`] when they do not belong together; the errors of
    /// [`spki::public_key_of_certificate`] when the certificate or its key cannot be read.
    pub fn public_spki_matches(&self, cert_der: &[u8]) -> Result<()> {
        let rsa = |key: &tlskit::rsa::RsaPrivateKey, n: &[u8], e: &[u8]| {
            RsaPublicKey::from_be_bytes(n, e).is_ok_and(|public| public == *key.public_key())
        };
        let same = match (self, spki::public_key_of_certificate(cert_der)?) {
            (Self::Rsa(k), PublicKey::Rsa { modulus, exponent }) => rsa(k, modulus, exponent),
            (
                Self::RsaPss { key, hash },
                PublicKey::RsaPss {
                    modulus,
                    exponent,
                    hash: pinned,
                },
            ) => {
                (hash.is_none() || pinned.is_none() || *hash == pinned)
                    && rsa(key, modulus, exponent)
            }
            (Self::P256(k), PublicKey::Ec { curve, point }) => {
                curve == Curve::P256 && k.public_key().to_sec1_uncompressed()[..] == *point
            }
            (Self::P384(k), PublicKey::Ec { curve, point }) => {
                curve == Curve::P384 && k.public_key().to_sec1_uncompressed()[..] == *point
            }
            (Self::P521(k), PublicKey::Ec { curve, point }) => {
                curve == Curve::P521 && k.public_key().to_sec1_uncompressed()[..] == *point
            }
            (Self::MlDsa(k), PublicKey::MlDsa { set, key }) => {
                set == k.parameter_set() && k.public_key().as_bytes() == key
            }
            (Self::Ed25519(k), PublicKey::Ed25519 { key }) => k.public_key()[..] == *key,
            (Self::Ed448(k), PublicKey::Ed448 { key }) => k.public_key()[..] == *key,
            _ => false,
        };
        if same {
            Ok(())
        } else {
            Err(Error::KeyMismatch)
        }
    }

    /// Turns the key into a signer for the server engines. `rng` salts RSASSA-PSS and ML-DSA signatures; an ECDSA
    /// signer does not use it.
    ///
    /// # Errors
    ///
    /// [`Error::KeyRejected`] if the core's signer refuses the key (never for a loaded key).
    pub fn into_signer(self, rng: Box<dyn Random + Send>) -> Result<AnySigner> {
        Ok(AnySigner(match self {
            Self::Rsa(k) => Inner::Rsa {
                pss: RsaPssSigner::new(k.clone(), rng),
                pkcs1: RsaPkcs1Signer::new(k),
            },
            Self::RsaPss { key, hash } => {
                let signer = RsaPssSigner::new_pss_pss(key, rng);
                Inner::RsaPss(match hash {
                    Some(h) => signer
                        .with_schemes(&[h.scheme()])
                        .map_err(|_| Error::KeyRejected)?,
                    None => signer,
                })
            }
            Self::P256(k) => Inner::Ec(EcdsaSigner::p256(k)),
            Self::P384(k) => Inner::Ec(EcdsaSigner::p384(k)),
            Self::P521(k) => Inner::Ec(EcdsaSigner::p521(k)),
            Self::MlDsa(k) => Inner::MlDsa(MlDsaSigner::new(*k, rng)),
            k @ (Self::Ed25519(_) | Self::Ed448(_)) => Inner::Ed(Arc::new(k)),
        }))
    }
}

/// A second copy of a key, for a second signer. The copy redacts and wipes itself like the first.
fn duplicate(key: &PrivateKey) -> Result<PrivateKey> {
    let rejected = |_| Error::KeyRejected;
    Ok(match key {
        PrivateKey::Rsa(k) => PrivateKey::Rsa(k.clone()),
        PrivateKey::RsaPss { key, hash } => PrivateKey::RsaPss {
            key: key.clone(),
            hash: *hash,
        },
        PrivateKey::P256(k) => {
            PrivateKey::P256(p256::SecretKey::from_bytes(&k.expose_bytes()[..]).map_err(rejected)?)
        }
        PrivateKey::P384(k) => {
            PrivateKey::P384(p384::SecretKey::from_bytes(&k.expose_bytes()[..]).map_err(rejected)?)
        }
        PrivateKey::P521(k) => {
            PrivateKey::P521(p521::SecretKey::from_bytes(&k.expose_bytes()[..]).map_err(rejected)?)
        }
        PrivateKey::MlDsa(k) => PrivateKey::MlDsa(Box::new(
            MlDsaKey::from_private_key_bytes(k.parameter_set(), k.private_key_bytes())
                .map_err(rejected)?,
        )),
        // An EdDSA key cannot be copied; `Credential::signer` shares it instead.
        PrivateKey::Ed25519(_) | PrivateKey::Ed448(_) => return Err(Error::KeyRejected),
    })
}

/// The signer of any loaded key: a [`tlskit::tls13_server::Signer`] and a [`tlskit::tls12_server::Signer`] (and so,
/// by the core's blanket implementation, a [`tlskit::auth::ClientSigner`]). `Debug` shows no key.
///
/// | Key | TLS 1.3 | TLS 1.2, most preferred first |
/// |---|---|---|
/// | `rsaEncryption` | `rsa_pss_rsae_sha256` | `rsa_pkcs1_sha256`, `_sha384`, `_sha512`, `rsa_pss_rsae_sha256`, `_sha384`, `_sha512` |
/// | `id-RSASSA-PSS` | the first of the next column | `rsa_pss_pss_*`, only the pinned hash if there is one |
/// | P-256, P-384, P-521 | the curve's ECDSA scheme | the same |
/// | Ed25519, Ed448 | `ed25519`, `ed448` | the same |
/// | ML-DSA | the set's scheme | none: the engine finds no common scheme ([`AnySigner::supports_tls12`]) |
pub struct AnySigner(Inner);

#[allow(clippy::large_enum_variant)] // one per connection
enum Inner {
    Rsa {
        pss: RsaPssSigner,
        pkcs1: RsaPkcs1Signer,
    },
    RsaPss(RsaPssSigner),
    Ec(EcdsaSigner),
    MlDsa(MlDsaSigner),
    /// An Ed25519 or Ed448 key, shared between the signers of one credential: the core cannot copy one.
    Ed(Arc<PrivateKey>),
}

/// The one scheme of an `Inner::Ed` key.
const fn eddsa_schemes(key: &PrivateKey) -> &'static [SignatureScheme] {
    match key {
        PrivateKey::Ed448(_) => &[sigverify::ED448],
        _ => &[sigverify::ED25519],
    }
}

fn eddsa_sign(key: &PrivateKey, content: &[u8]) -> tlskit::Result<Vec<u8>> {
    match key {
        PrivateKey::Ed25519(k) => Ok(k.sign(content).to_vec()),
        PrivateKey::Ed448(k) => Ok(k.sign(content).to_vec()),
        _ => Err(tlskit::Error::Unsupported("not an EdDSA key")),
    }
}

/// What an `rsaEncryption` key offers TLS 1.2: PKCS#1 v1.5 first, RSASSA-PSS for a peer that lists nothing else.
const RSA_TLS12: [SignatureScheme; 6] = [
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
];

impl AnySigner {
    /// Whether the key can sign a TLS 1.2 or DTLS 1.2 handshake: every kind but ML-DSA.
    #[must_use]
    pub const fn supports_tls12(&self) -> bool {
        !matches!(self.0, Inner::MlDsa(_))
    }
}

impl core::fmt::Debug for AnySigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AnySigner(key redacted)")
    }
}

impl AnySigner {
    fn modulus_bits(&self) -> Option<usize> {
        match &self.0 {
            Inner::Rsa { pss, .. } | Inner::RsaPss(pss) => Signer13::rsa_modulus_bits(pss),
            _ => None,
        }
    }
}

impl Signer13 for AnySigner {
    fn rsa_modulus_bits(&self) -> Option<usize> {
        self.modulus_bits()
    }

    fn scheme(&self) -> SignatureScheme {
        match &self.0 {
            Inner::Rsa { pss, .. } | Inner::RsaPss(pss) => Signer13::scheme(pss),
            Inner::Ec(s) => Signer13::scheme(s),
            Inner::MlDsa(s) => Signer13::scheme(s),
            Inner::Ed(k) => eddsa_schemes(k)[0],
        }
    }

    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        match &mut self.0 {
            Inner::Rsa { pss, .. } | Inner::RsaPss(pss) => Signer13::sign(pss, content),
            Inner::Ec(s) => Signer13::sign(s, content),
            Inner::MlDsa(s) => Signer13::sign(s, content),
            Inner::Ed(k) => eddsa_sign(k, content),
        }
    }
}

impl Signer12 for AnySigner {
    fn rsa_modulus_bits(&self) -> Option<usize> {
        self.modulus_bits()
    }

    fn kind(&self) -> SignerKind {
        match &self.0 {
            Inner::Rsa { .. } | Inner::RsaPss(_) => SignerKind::Rsa,
            // ML-DSA has no TLS 1.2 kind; no scheme of its list is usable there, so this is never acted on.
            Inner::Ec(_) | Inner::Ed(_) | Inner::MlDsa(_) => SignerKind::Ecdsa,
        }
    }

    fn schemes(&self) -> &[SignatureScheme] {
        match &self.0 {
            Inner::Rsa { .. } => &RSA_TLS12,
            Inner::RsaPss(s) => Signer12::schemes(s),
            Inner::Ec(s) => Signer12::schemes(s),
            Inner::Ed(k) => eddsa_schemes(k),
            Inner::MlDsa(s) => tlskit::auth::ClientSigner::schemes(s),
        }
    }

    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        match &mut self.0 {
            Inner::Rsa { pss, pkcs1 } => {
                if matches!(scheme.0, 0x0401 | 0x0501 | 0x0601) {
                    Signer12::sign(pkcs1, scheme, content)
                } else {
                    Signer12::sign(pss, scheme, content)
                }
            }
            Inner::RsaPss(s) => Signer12::sign(s, scheme, content),
            Inner::Ec(s) => Signer12::sign(s, scheme, content),
            Inner::Ed(k) if eddsa_schemes(k).contains(&scheme) => eddsa_sign(k, content),
            Inner::Ed(_) => Err(tlskit::Error::Unsupported(
                "signature scheme for this signer",
            )),
            Inner::MlDsa(s) => tlskit::auth::ClientSigner::sign(s, scheme, content),
        }
    }
}

/// A certificate chain, leaf first, with the private key of the leaf. Every constructor has checked that the two
/// belong together. `Debug` shows no key.
pub struct Credential {
    chain: Vec<Vec<u8>>,
    key: Arc<PrivateKey>,
}

impl core::fmt::Debug for Credential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Credential({} certificates, {:?})",
            self.chain.len(),
            self.key
        )
    }
}

impl Credential {
    /// A chain of DER certificates, leaf first, with its key. An `id-RSASSA-PSS` key that names no hash takes the one
    /// its certificate pins, since a peer accepts no other.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty chain, then as [`PrivateKey::public_spki_matches`] on the leaf.
    pub fn new(chain: Vec<Vec<u8>>, mut key: PrivateKey) -> Result<Self> {
        let leaf = chain
            .first()
            .ok_or(Error::Invalid("the certificate chain is empty"))?;
        key.public_spki_matches(leaf)?;
        if let PrivateKey::RsaPss { hash, .. } = &mut key {
            if let PublicKey::RsaPss { hash: pinned, .. } = spki::public_key_of_certificate(leaf)? {
                *hash = hash.or(pinned);
            }
        }
        Ok(Self {
            chain,
            key: Arc::new(key),
        })
    }

    /// From PEM texts: every `CERTIFICATE` block of `chain_pem` in order, leaf first, and the first private key of
    /// `key_pem` (see [`key::from_pem`]). The two may be the same combined text.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] for malformed PEM, [`Error::Invalid`] when there is no certificate, the errors of
    /// [`key::from_pem`], then as [`Credential::new`].
    pub fn from_pem(chain_pem: &str, key_pem: &str) -> Result<Self> {
        let chain = pem::parse_all(chain_pem)?
            .into_iter()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| b.data.clone())
            .collect();
        Self::new(chain, key::from_pem(key_pem)?)
    }

    /// As [`Credential::from_pem`], reading the two files. The octets of the key file are wiped after use.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when a file cannot be read, [`Error::Invalid`] when one is not UTF-8, then as
    /// [`Credential::from_pem`].
    pub fn from_pem_files(chain: impl AsRef<Path>, key: impl AsRef<Path>) -> Result<Self> {
        let read = |p: &Path| std::fs::read(p).map_err(|e| Error::Io(e.kind()));
        let text = |b| core::str::from_utf8(b).map_err(|_| Error::Invalid("the file is not PEM"));
        let chain = read(chain.as_ref())?;
        let mut key = read(key.as_ref())?;
        let out = text(&chain).and_then(|c| Self::from_pem(c, text(&key)?));
        ct::zeroize(&mut key);
        out
    }

    /// The chain, leaf first, as DER.
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The private key.
    #[must_use]
    pub fn key(&self) -> &PrivateKey {
        &self.key
    }

    /// Whether the key may authenticate a server: an RSA key needs a modulus of
    /// [`tlskit::signer::MIN_SERVER_RSA_BITS`] (RFC 9325 section 4.5). The constructors do not ask, since a client
    /// may hold the same kind of chain and key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a smaller RSA key.
    pub fn check_server_key(&self) -> Result<()> {
        match &*self.key {
            PrivateKey::Rsa(key) | PrivateKey::RsaPss { key, .. }
                if key.public_key().modulus_bits() < tlskit::signer::MIN_SERVER_RSA_BITS =>
            {
                Err(Error::Invalid("server RSA key below 2048 bits"))
            }
            _ => Ok(()),
        }
    }

    /// The parameter set of an ML-DSA key, which serves TLS 1.3 only; `None` for every other kind.
    #[must_use]
    pub fn mldsa_set(&self) -> Option<ParameterSet> {
        match &*self.key {
            PrivateKey::MlDsa(k) => Some(k.parameter_set()),
            _ => None,
        }
    }

    /// A new signer for the key, one per connection, without reading the key text again.
    ///
    /// # Errors
    ///
    /// [`Error::KeyRejected`] if the core refuses the key it produced (never for a loaded key).
    pub fn signer(&self, rng: Box<dyn Random + Send>) -> Result<AnySigner> {
        match &*self.key {
            PrivateKey::Ed25519(_) | PrivateKey::Ed448(_) => {
                Ok(AnySigner(Inner::Ed(Arc::clone(&self.key))))
            }
            key => duplicate(key)?.into_signer(rng),
        }
    }

    /// A server for one connection from this chain and key alone: TLS 1.3, and TLS 1.2 unless the key is ML-DSA,
    /// with the default configuration of each. `rng` is asked for a new source for each signer and for the server.
    ///
    /// [`tls::Server`] is a supported API that is not fully hardened (see the core's `tls13_server`).
    ///
    /// # Errors
    ///
    /// [`Error::Server`] when the core refuses to build the server (a failed random source), then as
    /// [`Credential::check_server_key`] and [`Credential::signer`].
    pub fn server(
        &self,
        mut rng: impl FnMut() -> Box<dyn Random + Send>,
    ) -> Result<tls::Server<AnySigner>> {
        self.check_server_key()?;
        let config = tls13_server::ServerConfig {
            certificate_chain: self.chain.clone(),
            ..tls13_server::ServerConfig::default()
        };
        let tls13 = tls::ServerTls13::new(config, self.signer(rng())?);
        let signer = self.signer(rng())?;
        let tls12 = signer.supports_tls12().then(|| {
            let credential = tls12_server::Credential::ecdhe(self.chain.clone(), Box::new(signer));
            tls12_server::ServerConfig::new(vec![credential])
        });
        tls::Server::new(Some(tls13), tls12, rng()).map_err(Error::Server)
    }
}
