//! The tlskit adapter over `pemkit` and `x509kit`. First-party only, no crates.io dependency, `unsafe`
//! forbidden.
//!
//! The certificate-key and pin code lives in the core, behind its `pki` feature, which this crate turns on:
//! [`tlskit::spki`] and [`tlskit::pin`]. They are re-exported here as [`spki`] and [`pin`].
//!
//! [`chain`] validates a chain to trust anchors, over the first-party path validator `certpath`; nothing else here
//! takes a trust decision from a certificate. The crate holds no parser of its own: PEM text, base64 and the
//! PKCS#8, PKCS#1 and SEC1 containers are read by `pemkit` into neutral structs; the certificate is read by
//! `x509kit`; the primitives are tlskit's. What is built here is the join:
//!
//! | Module | What |
//! |---|---|
//! | [`chain`] | [`chain::ChainAuthenticator`]: an [`tlskit::auth::Authenticator`] that builds and validates a path to the caller's anchors at the caller's time, matches the name, checks the handshake signature and any stapled OCSP response |
//! | [`credential`] | a certificate chain with its key, checked to belong together, and one signer for both server engines |
//! | [`pem`] | pemkit's RFC 7468 reader, re-exported so a tool needs no second dependency |
//! | [`key`] | pemkit's neutral private keys into tlskit's key types, with the arithmetic checks pemkit leaves out; encrypted keys refused |
//! | [`pin`] | [`tlskit::pin`]: an [`tlskit::auth::Authenticator`] that pins the leaf's public key and verifies the handshake signature under it |
//! | [`spki`] | [`tlskit::spki`] with this crate's errors: an x509kit `SubjectPublicKeyInfo` into [`tlskit::sigverify::PublicKeyMaterial`], SHA-256 fingerprints and pins |
//! | [`summary`] | a certificate summary for display from x509kit's typed accessors, **never a trust decision** |
//! | [`facts`] | the subject and issuer names of a certificate as octets, a DER name as text, and the SCT list a certificate embeds (RFC 6962 section 3.3), for a report; **nothing verified** |
//!
//! ```
//! let text = tlskit_pki::pem::encode("CERTIFICATE", &[0x30, 0x00]).unwrap();
//! let block = tlskit_pki::pem::parse_one(&text).unwrap();
//! assert_eq!(block.label, "CERTIFICATE");
//! assert_eq!(block.data, [0x30, 0x00]);
//! ```

// Library code returns an error where it could panic (ROADMAP.md D40). Unit tests, tests and examples may panic.
#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod chain;
pub mod credential;
pub mod error;
pub mod facts;
pub mod key;
pub use pemkit::pem;
pub use tlskit::pin;
pub mod spki;
pub mod summary;

pub use error::{Error, Result};

/// Compiles the code blocks of `README.md` under `cargo test --doc`; not part of the library.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
#[allow(dead_code)]
struct ReadmeDoctests;
