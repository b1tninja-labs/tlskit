//! PEM, key loading and certificate display for the tlskit tools, built on `tlskit`, `berkit` and
//! `x509read`. First-party only, no crates.io dependency, `unsafe` forbidden.
//!
//! This crate is **not a certificate validator** and parses no more X.509 than a command-line tool needs.
//! The DER reader is berkit's; the certificate reader is x509read's; the primitives are tlskit's. What is
//! built here:
//!
//! | Module | What |
//! |---|---|
//! | [`base64`], [`pem`] | strict base64 and RFC 7468 text, decode and encode |
//! | [`spki`] | `SubjectPublicKeyInfo` to [`tlskit::sigverify::PublicKeyMaterial`], SHA-256 fingerprints and pins |
//! | [`key`] | PKCS#8, PKCS#1 and SEC1 private keys into tlskit's key types; encrypted keys refused |
//! | [`summary`], [`name`], [`time`] | a certificate summary for display, **never a trust decision** |
//! | [`oids`] | the object identifiers used, as DER contents |
//!
//! ```
//! let text = tlskit_der::pem::encode("CERTIFICATE", &[0x30, 0x00]).unwrap();
//! let block = tlskit_der::pem::decode_one(&text).unwrap();
//! assert_eq!(block.label, "CERTIFICATE");
//! assert_eq!(block.der, [0x30, 0x00]);
//! ```

pub mod base64;
mod der;
pub mod error;
pub mod key;
pub mod name;
pub mod oids;
pub mod pem;
pub mod spki;
pub mod summary;
pub mod time;

pub use error::{Error, PemError, Result};
