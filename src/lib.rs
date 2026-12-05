//! A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no
//! third-party dependency.
//!
//! The crate is `no_std` with `alloc`. The caller moves octets, supplies the time and the randomness, and decides
//! trust through an `Authenticator` it implements; the crate parses no X.509. `PLAN.md` holds the design and the
//! ladder, `ROADMAP.md` the obligation matrix, `docs/sources.md` the specification spine.
//!
//! # What is built
//!
//! Clients for TLS 1.3 and TLS 1.2 (`tls` is the one front end for both, `tls13::Client` and `tls12::Client` are the
//! engines) over the record layer, with session resumption, the keying material exporter, and a signature helper for
//! an `Authenticator`. `tls13_server` and `tls12_server` are **test peers**, not hardened for internet exposure.
//! DTLS 1.2: the client engine `dtls` (datagrams in and out, the caller's clock on every call, retransmission by
//! deadline) over the DTLS record layer, handshake framing and reassembly, the cookie logic and the retransmission
//! timer state machine; the DTLS server is not built. `ROADMAP.md` is the authority on every row; `docs/usage.md` shows how to drive
//! a client, with examples that `cargo test` compiles and runs.
//!
//! Also built, **off by default and never reached by accident**: a TLS 1.0 and TLS 1.1 client (`tls10`; RFC 8996 says
//! both MUST NOT be used) for the one peer class that still speaks nothing newer, behind `tls::Config::legacy_tls`.
//!
//! Not provided: X.509, I/O, randomness, a clock, renegotiation. Client certificates, externally provisioned PSKs (with `psk_ke`) and 0-RTT early data
//! are built and off unless the caller asks (`tls13::PskConfig`, `tls13_server_resume::EarlyDataPolicy`; 0-RTT is replayable by nature).
//!
//! # Modules
//!
//! Every `pub mod` of this crate is in the table (`tests/docs_sync.rs` fails when one is missing). Each module lands
//! with its own `pub mod` line (see `docs/layout.md`, "Adding a module").
//!
//! | Layer | Modules |
//! |---|---|
//! | Hashes and MACs | `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `md5` (for TLS 1.0 and 1.1 only) |
//! | Symmetric ciphers | `aes`, `cbc`, `gcm`, `chacha`, `aead` |
//! | Public key | `bignum`, `rsa` (verify; PKCS#1 v1.5 encryption and decryption only for the flagged RSA key exchange), `x25519`, `ffdhe` (RFC 7919 groups), `p256`, `p384`, `p521`, `ecdsa`, `sigverify` (signature check for an Authenticator) |
//! | Support | `ct` (constant time, zeroise), `error`, `wire` (bounds-checked reader and writer) |
//! | Record layer | `record` (TLS 1.2, TLS 1.3 and DTLS 1.2 records, replay window, handshake reassembly) |
//! | Client front end | `tls` (one client for TLS 1.3 and TLS 1.2, one validated `Config`, one fallible `Random`) |
//! | Handshake engines | `tls13` (client, over handshake messages and over records), `tls12` (client), `tls12_msg` (TLS 1.2 message codecs), `tls10` (**deprecated** TLS 1.0 and 1.1 client, opt-in only, RFC 8996) |
//! | Server test peers | `tls13_server`, `tls12_server`, `tls13_server_resume`, `tls12_server_resume`, `dtls_server` (the resume modules hold the resumption settings of the two TLS servers), `tls10_server` (the deprecated TLS 1.0 and 1.1 peer), `signer` (ready-made RSA and ECDSA signers for them) |
//! | DTLS 1.2 | `dtls` (client engine over datagrams), `dtls_server` (server test peer), `dtls_frag`, `dtls_cookie`, `dtls_timer` |
//! | DTLS 1.3 | `dtls13` (record layer only: unified header, epochs and record numbers, record number encryption, AEAD protection, replay windows, usage limits; no handshake yet) |
//! | Policy and extras | `auth` (the `Authenticator` trait, client credentials, the request for a client certificate), `resume` (tickets, sessions, the store), `exporter` |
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
pub mod dtls13;
mod dtls13_keys;
pub mod dtls_cookie;
pub mod dtls_frag;
pub mod dtls_server;
pub mod dtls_timer;
pub mod ecdsa;
pub mod error;
pub mod exporter;
pub mod ffdhe;
pub mod gcm;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod md5;
mod mont;
pub mod p256;
pub mod p384;
pub mod p521;
pub mod prf;
pub mod record;
mod record_dtls;
mod record_tls10;
mod record_tls12;
mod record_tls13;
pub mod resume;
pub mod rsa;
pub mod sha1;
pub mod sha2;
pub mod signer;
pub mod sigverify;
pub mod tls;
pub mod tls10;
mod tls10_msg;
pub mod tls10_server;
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

/// Compiles and runs the code blocks of `docs/usage.md` under `cargo test --doc`; not part of the library.
#[cfg(doctest)]
#[doc = include_str!("../docs/usage.md")]
#[allow(dead_code)]
struct UsageDoctests;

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
