//! A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no
//! third-party dependency.
//!
//! The crate is `no_std` with `alloc`. The caller moves octets, supplies the time and the randomness, and decides
//! trust through an `Authenticator` it implements; the crate parses no X.509. `PLAN.md` holds the design and the
//! ladder, `ROADMAP.md` the obligation matrix, `docs/sources.md` the specification spine.
//!
//! # Modules
//!
//! Built: `aead`, `aes`, `auth`, `bignum`, `cbc`, `chacha`, `ct`, `dtls`, `dtls_cookie`, `dtls_frag`, `dtls_timer`, `ecdsa`, `error`, `exporter`, `gcm`, `hash`, `hkdf`, `hmac`, `p256`, `p384`, `prf`, `record`, `resume`, `rsa`, `sha1`, `sha2`, `sigverify`, `tls`, `tls12`, `tls12_msg`, `tls12_server`, `tls13`, `tls13_server`, `wire`, `x25519`. `record`, `tls12`, `tls13` and `dtls` are being built (see `ROADMAP.md`); each module lands with its own `pub mod` line (see `docs/layout.md`, "Adding a module").
//! Declared so far: `auth`, `dtls`, `record`, `tls12`, `tls13`, `wire` (placeholders until their rows land), `resume`, `aead`, `aes`, `bignum`, `cbc`, `chacha`, `ct`, `ecdsa`, `error`, `gcm`, `hash`, `hkdf`, `hmac`, `p256`, `p384`, `prf`, `rsa`, `sha1`, `sha2`, `x25519`. Each further module lands with its own `pub mod` line (see `docs/layout.md`, "Adding a module").
//!
//! | Layer | Modules |
//! |---|---|
//! | Hashes and MACs | `hash`, `hmac`, `hkdf`, `prf` |
//! | Symmetric ciphers | `aes`, `cbc`, `gcm`, `chacha`, `aead` |
//! | Public key | `bignum`, `rsa` (verify), `x25519`, `p256`, `p384`, `ecdsa`, `sigverify` |
//! | Support | `ct`, `error`, `wire` |
//! | Record layer | `record` (TLS 1.2, TLS 1.3, DTLS 1.2) |
//! | Handshake engines | `tls12`, `tls12_server` (test peer), `tls13` (client, over handshake messages), `tls13_server` (test-peer server), `dtls`, `dtls_frag`, `dtls_timer`, `dtls_cookie` |
//! | Client front end | `tls` (one client for TLS 1.3 and TLS 1.2, one validated `Config`, one fallible `Random`) |
//! | Symmetric ciphers | `aes`, `gcm`, `chacha` |
//! | Public key | `bignum`, `rsa` (verify), `x25519`, `p256`, `p384`, `ecdsa` (verify) |
//! | Support | `ct` (constant-time helpers) |
//! | Record layer | `record` (TLS 1.2, TLS 1.3, DTLS 1.2; built, see its module documentation) |
//! | Handshake engines | `tls12`, `tls13`, `dtls` |
//! | Policy and extras | `auth` (the `Authenticator` trait), `resume`, `exporter` |
//!
//! `Error`, `Alert` and `Result` are re-exported at the root.

#![no_std]

extern crate alloc;

pub mod aead;
pub mod aes;
pub mod auth;
pub mod bignum;
pub mod cbc;
pub mod chacha;
pub mod ct;
pub mod dtls;
pub mod dtls_cookie;
pub mod dtls_frag;
pub mod dtls_timer;
pub mod ecdsa;
pub mod error;
pub mod exporter;
pub mod gcm;
pub mod hash;
pub mod hkdf;
pub mod hmac;
mod mont;
pub mod p256;
pub mod p384;
pub mod prf;
pub mod record;
mod record_dtls;
mod record_tls12;
mod record_tls13;
pub mod resume;
pub mod rsa;
pub mod sha1;
pub mod sha2;
pub mod sigverify;
pub mod tls;
pub mod tls12;
mod tls12_cbc;
mod tls12_events;
pub mod tls12_msg;
pub mod tls12_server;
pub mod tls12_server_resume;
pub mod tls13;
mod tls13_client;
mod tls13_keys;
mod tls13_msg;
mod tls13_resume;
pub mod tls13_server;
pub mod tls13_server_resume;
mod weier;
pub mod wire;
pub mod x25519;

pub use error::{Alert, Error, Result};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "tlskit");
    }
}
