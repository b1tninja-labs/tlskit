//! A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no
//! third-party dependency.
//!
//! The crate is `no_std` with `alloc`. The caller moves octets, supplies the time and the randomness, and decides
//! trust through an `Authenticator` it implements; the crate parses no X.509. `PLAN.md` holds the design and the
//! ladder, `ROADMAP.md` the obligation matrix, `docs/sources.md` the specification spine.
//!
//! # Planned modules
//!
//! Declared so far: `aead`, `aes`, `bignum`, `cbc`, `chacha`, `ct`, `error`, `gcm`, `hash`, `hkdf`, `hmac`, `prf`, `rsa`, `sha1`, `sha2`. Each further module lands with its own `pub mod` line (see `docs/layout.md`, "Adding a module").
//!
//! | Layer | Modules |
//! |---|---|
//! | Hashes and MACs | `hash`, `hmac`, `hkdf`, `prf` |
//! | Symmetric ciphers | `aes`, `gcm`, `chacha` |
//! | Public key | `bignum`, `rsa` (verify), `x25519`, `p256`, `p384`, `ecdsa` (verify) |
//! | Support | `ct` (constant-time helpers) |
//! | Record layer | `record` (TLS 1.2, TLS 1.3, DTLS 1.2) |
//! | Handshake engines | `tls12`, `tls13`, `dtls` |
//! | Policy and extras | `auth` (the `Authenticator` trait), `resume`, `exporter` |
//!
//! `Error`, `Alert` and `Result` are re-exported at the root.

#![no_std]

extern crate alloc;

pub mod aead;
pub mod aes;
pub mod bignum;
pub mod cbc;
pub mod chacha;
pub mod ct;
pub mod error;
pub mod gcm;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod prf;
pub mod rsa;
pub mod sha1;
pub mod sha2;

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
