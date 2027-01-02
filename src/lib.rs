//! A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no
//! third-party dependency. The cryptographic primitives are those of `cryptokit`, the first-party crate published on
//! crates.io, re-exported under the module names below.
//!
//! The crate is `no_std` with `alloc`. The caller moves octets, supplies the time and the randomness, and decides
//! trust through an `Authenticator` it implements; the engines parse no X.509 (the optional `pki` feature, off by
//! default, adds `spki` and `pin` for an `Authenticator` that pins a certificate's public key). The usage guide is the
//! module [`guide`]. The files of the repository are not in the published package: the design and the ladder are in
//! [PLAN.md](https://github.com/b1tninja-labs/tlskit/blob/main/PLAN.md), the obligation matrix in [ROADMAP.md](https://github.com/b1tninja-labs/tlskit/blob/main/ROADMAP.md), the specification spine in
//! [docs/sources.md](https://github.com/b1tninja-labs/tlskit/blob/main/docs/sources.md).
//!
//! # Quick start
//!
//! A client is built from a configuration, a source of randomness and an [`auth::Authenticator`]. It owns no socket:
//! what `take_output` returns goes to the transport, what the transport read goes into `handle_input`, and
//! `poll_event` says what happened. [`guide`] has the whole loop against a server, with a real `Authenticator`.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ServerAuth, Verdict};
//! use tlskit::tls::{Client, Config, Random, RandomError};
//!
//! /// A counter, NOT entropy: a real caller draws from the operating system (`tlskit-io` has `OsRandom`).
//! struct Counter(u8);
//! impl Random for Counter {
//!     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
//!         for b in out {
//!             self.0 = self.0.wrapping_mul(37).wrapping_add(11);
//!             *b = self.0;
//!         }
//!         Ok(())
//!     }
//! }
//!
//! /// Trust is the caller's decision. This one refuses every server; a real one checks the certificate chain and
//! /// verifies the handshake signature (`sigverify`), as the example of the `auth` module does.
//! struct RefuseAll;
//! impl Authenticator for RefuseAll {
//!     fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
//!         Verdict::Reject(Alert::BadCertificate)
//!     }
//! }
//!
//! let config = Config::builder().build().expect("the default configuration is valid");
//! let mut client = Client::new(config, Box::new(Counter(1)), RefuseAll)?;
//! // Octets for the transport: the ClientHello, one TLS record (content type 22, handshake).
//! let hello = client.take_output();
//! assert_eq!(hello[0], 22);
//! assert!(!client.is_established());
//! # Ok::<(), tlskit::Error>(())
//! ```
//!
//! # Configuration types
//!
//! Every public configuration type is `#[non_exhaustive]`, so that a new setting is not a breaking change. Take its
//! constructor or `Default` and set what differs, with the `with_` setters or by assigning the public fields:
//!
//! ```
//! use tlskit::tls::Config;
//!
//! let mut builder = Config::builder().with_server_name(Some("example.test".into()));
//! builder.alpn = vec![b"h2".to_vec()];
//! assert!(builder.build().is_ok());
//! ```
//!
//! A struct literal does not compile outside the crate, with or without `..`:
//!
//! ```compile_fail,E0639
//! let settings = tlskit::dtls_timer::Config {
//!     initial_ms: 500,
//!     ..tlskit::dtls_timer::Config::default()
//! };
//! ```
//!
//! ```compile_fail,E0639
//! let builder = tlskit::tls::ConfigBuilder {
//!     middlebox_compatibility: true,
//!     ..tlskit::tls::Config::builder()
//! };
//! ```
//!
//! Events, errors and the other enums that may grow are `#[non_exhaustive]` too: a `match` on one needs a `_` arm.
//! The enums that carry a security decision or an instruction, [`auth::Verdict`] first, are not, so that a new case
//! cannot fall through unnoticed:
//!
//! ```compile_fail,E0004
//! fn closed(event: tlskit::tls::Event) {
//!     match event {
//!         tlskit::tls::Event::HandshakeComplete
//!         | tlskit::tls::Event::ApplicationData(_)
//!         | tlskit::tls::Event::PeerClosed
//!         | tlskit::tls::Event::AlertReceived(_)
//!         | tlskit::tls::Event::AlertSent(_)
//!         | tlskit::tls::Event::TruncatedClose
//!         | tlskit::tls::Event::AuthenticationNeeded
//!         | tlskit::tls::Event::LegacyProtocol(_)
//!         | tlskit::tls::Event::CertificateStatus { .. } => {}
//!     }
//! }
//! ```
//!
//! # What is built
//!
//! Clients for TLS 1.3 and TLS 1.2 (`tls` is the one front end for both, `tls13::Client` and `tls12::Client` are the
//! engines) over the record layer, with session resumption, the keying material exporter, and a signature helper for
//! an `Authenticator`. The TLS servers, `tls13_server`,
//! `tls12_server` and `tls::Server` (both versions), are a supported API, not fully hardened
//! ([the list](https://github.com/b1tninja-labs/tlskit/blob/main/docs/notes/server-hardening.md)).
//! The DTLS servers and `tls10_server` are **test peers**.
//! DTLS 1.2: the client engine `dtls` (datagrams in and out, the caller's clock on every call, retransmission by
//! deadline) over the DTLS record layer, handshake framing and reassembly, the cookie logic and the retransmission
//! timer state machine; `dtls_server` is a test-peer server. DTLS 1.3: the record layer `dtls13`, the engines
//! `dtls13_client` and `dtls13_server`, and `dtls_dual`, a client and a server that speak both DTLS versions.
//! [ROADMAP.md](https://github.com/b1tninja-labs/tlskit/blob/main/ROADMAP.md) is the authority on every row; [`guide`] shows how to drive
//! a client, with examples that `cargo test` compiles and runs.
//!
//! # Model, minimum Rust version, evidence
//!
//! *Sans-I/O:* an engine owns no socket, clock or entropy source. The caller feeds it octets (`handle_input`), writes
//! what it queued (`take_output`), reads its events (`poll_event`), passes the time where a call needs it and supplies
//! the randomness through the `tls::Random` trait; the sibling crate `tlskit-io` does all three with `std`. *`no_std`:*
//! this crate needs `alloc` only and depends on `cryptokit` and nothing else (`pki` adds the first-party `x509kit`). *MSRV:* Rust 1.85 (edition 2024).
//!
//! *Evidence:* the RFC 8448 traces byte for byte, the published vectors of every primitive, tests against the
//! specifications and against the crate's own client and server roles, and the
//! [conformance matrices](https://github.com/b1tninja-labs/tlskit/blob/main/docs/compliance/README.md) (RFC 9846, RFC 5246 and its updates, RFC 6347, RFC 9147), each row naming the test that would
//! fail on a regression. **No third-party peer** runs in a default `cargo test` (CI runs one gated test against
//! `openssl`); one-off hand runs against OpenSSL, Python `ssl`, Schannel and curl are recorded in [docs/notes/interop.md](https://github.com/b1tninja-labs/tlskit/blob/main/docs/notes/interop.md) and show agreement, not conformance. The
//! TLS servers are not fully hardened, the DTLS servers are test peers, and no third-party audit has been done.
//!
//! Also built, **off by default and never reached by accident**: a TLS 1.0 and TLS 1.1 client (`tls10`; RFC 8996 says
//! both MUST NOT be used) for the one peer class that still speaks nothing newer, behind `tls::Config::legacy_tls`.
//! Client certificates, externally provisioned PSKs (with `psk_ke`) and 0-RTT early data
//! are built and off unless the caller asks (`tls13::PskConfig`, `tls13_server_resume::EarlyDataPolicy`; 0-RTT is replayable by nature).
//!
//! Not provided: X.509 path validation, private-key loading, I/O, randomness, a clock, renegotiation.
//!
//! # Modules
//!
//! Every `pub mod` of this crate is in the table (a test of the repository fails when one is missing). Each module lands
//! with its own `pub mod` line (see [docs/layout.md](https://github.com/b1tninja-labs/tlskit/blob/main/docs/layout.md), "Adding a module").
//!
//! | Layer | Modules |
//! |---|---|
//! | Hashes and MACs | `hash`, `sha1`, `sha2`, `sha3` (FIPS 202: SHA3-224 to SHA3-512, SHAKE128, SHAKE256), `hmac`, `hkdf`, `prf`, `md5` (for TLS 1.0 and 1.1 only) |
//! | Symmetric ciphers | `aes`, `cbc`, `gcm`, `ccm`, `chacha`, `aead` |
//! | Public key | `bignum`, `rsa` (verify; PKCS#1 v1.5 encryption and decryption only for the flagged RSA key exchange), `x25519`, `x448`, `ed25519`, `ed448`, `ffdhe` (RFC 7919 groups), `mlkem` (FIPS 203: ML-KEM-512, ML-KEM-768, ML-KEM-1024), `p256`, `p384`, `p521`, `ecdsa`, `mldsa` (FIPS 204: ML-DSA-44, ML-DSA-65, ML-DSA-87), `sigverify` (signature check for an Authenticator), `lms` (RFC 8554 LM-OTS, LMS and HSS hash-based signatures), `xmss` (RFC 8391 XMSS and XMSS^MT) |
//! | Certificate keys and pins (feature `pki`) | `spki` (a certificate's public key in the `sigverify` shape, SHA-256 fingerprints and pins), `pin` (`SpkiPinAuthenticator`) |
//! | Support | `ct` (constant time, zeroise), `error`, `wire` (bounds-checked reader and writer) |
//! | Record layer | `record` (TLS 1.2, TLS 1.3 and DTLS 1.2 records, replay window, handshake reassembly) |
//! | Front end | `tls` (one client for TLS 1.3 and TLS 1.2, one validated `Config`, one fallible `Random`; the combined server) |
//! | Handshake engines | `tls13` (client, over handshake messages and over records), `tls12` (client), `tls12_msg` (TLS 1.2 message codecs), `tls10` (**deprecated** TLS 1.0 and 1.1 client, opt-in only, RFC 8996) |
//! | Servers | `tls13_server`, `tls12_server`, `tls13_server_resume`, `tls12_server_resume` (supported, D32; the resume modules hold the resumption settings of the two TLS servers); test peers: `dtls_server`, `tls10_server` (the deprecated TLS 1.0 and 1.1 peer), `signer` (ready-made RSA, ECDSA, `EdDSA` and ML-DSA signers for them) |
//! | DTLS 1.2 | `dtls` (client engine over datagrams), `dtls_server` (server test peer), `dtls_assoc` (the caller-side association table of RFC 6347 section 4.2.8), `dtls_frag`, `dtls_cookie`, `dtls_timer` |
//! | DTLS 1.3 | `dtls13` (the record layer: unified header, epochs and record numbers, record number encryption, AEAD protection, replay windows, usage limits), `dtls13_client` and `dtls13_server` (handshake engines over datagrams: cookie exchange, flights, ACK and retransmission, `KeyUpdate`, `NewSessionTicket`), `dtls13_assoc` (the caller-side association table of RFC 9147 section 5.11), `dtls_dual` (the dual-stack DTLS 1.2 / 1.3 client and server), `dtls13_psk` (PSKs, resumption from tickets, 0-RTT early data and the server's ticket and replay policy over those engines, all opt-in; the private `dtls13_flight` and `dtls13_handshake` hold the flight layer and the shared state) |
//! | Documentation | `guide` (the usage guide, with examples that are compiled and run as doctests) |
//! | DTLS-SRTP | `srtp` (the `use_srtp` extension of RFC 5764 and RFC 7714 in the DTLS engines, opt-in, and the exported SRTP keys; no SRTP packet protection) |
//! | Debugging | `keylog` (the opt-in key log hook for captures of test traffic, RFC 9850; off by default) |
//! | Policy and extras | `auth` (the `Authenticator` trait, client credentials, the request for a client certificate), `resume` (tickets, sessions, the store), `exporter`, `cnsa2` (CNSA 2.0 for the TLS 1.3 and DTLS 1.3 handshake: what the presets enforce and what they cannot) |
//!
//! `Error`, `Alert` and `Result` are re-exported at the root. The primitives return `cryptokit::Error`, which `?`
//! turns into [`Error`].

// Library code returns an error where it could panic (ROADMAP.md D40). Unit tests, tests and examples may panic.
#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![no_std]
// docs.rs builds with `--cfg docsrs` (`[package.metadata.docs.rs]`) on a nightly toolchain, so that the items behind
// the `pki` feature carry a note saying so.
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

// The cryptographic primitives, from `cryptokit`, under the paths this crate has always had. `cbc` and `hkdf` are
// modules of their own below: they re-export the primitive and add what is TLS's.
pub use cryptokit::{
    aead, aes, bignum, ccm, chacha, ct, ecdsa, ed448, ed25519, ffdhe, gcm, hash, hmac, lms, md5,
    mldsa, mlkem, p256, p384, p521, rsa, sha1, sha2, sha3, x448, x25519, xmss,
};

/// Builder setters for a public configuration type. Those types are `#[non_exhaustive]` (ROADMAP D33): a caller takes
/// a constructor or `Default` and sets what differs, so a new field breaks nobody.
macro_rules! setters {
    (const; $($setter:ident => $field:ident: $t:ty,)+) => {$(
        #[doc = concat!("Sets the field `", stringify!($field), "`.")]
        #[must_use]
        pub const fn $setter(mut self, value: $t) -> Self {
            self.$field = value;
            self
        }
    )+};
    ($($setter:ident => $field:ident: $t:ty,)+) => {$(
        #[doc = concat!("Sets the field `", stringify!($field), "`.")]
        #[must_use]
        pub fn $setter(mut self, value: $t) -> Self {
            self.$field = value;
            self
        }
    )+};
}
pub(crate) use setters;

pub mod auth;
#[cfg(feature = "pki")]
mod base64;
pub mod cbc;
pub mod cnsa2;
pub mod dtls;
pub mod dtls13;
pub mod dtls13_assoc;
mod dtls13_auth;
pub mod dtls13_client;
mod dtls13_flight;
mod dtls13_handshake;
mod dtls13_keys;
pub mod dtls13_psk;
pub mod dtls13_server;
pub mod dtls_assoc;
pub mod dtls_cookie;
pub mod dtls_dual;
pub mod dtls_frag;
pub mod dtls_server;
pub mod dtls_timer;
pub mod error;
pub mod exporter;
pub mod hkdf;
pub mod keylog;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod pin;
pub mod prf;
pub mod record;
mod record_dtls;
mod record_tls10;
mod record_tls12;
mod record_tls13;
pub mod resume;
pub mod signer;
pub mod sigverify;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod spki;
pub mod srtp;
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
mod tls13_kem;
mod tls13_keys;
mod tls13_msg;
mod tls13_resume;
pub mod tls13_server;
pub mod tls13_server_resume;
pub mod wire;

pub use error::{Alert, Error, Result};

/// The usage guide: `docs/usage.md` of the repository, rendered here. It holds no item.
///
/// Its code blocks are compiled and run by `cargo test --doc`, so an example that stops matching the API fails the
/// build. File names in it (`ROADMAP.md`, `docs/notes/...`) are files of the
/// [repository](https://github.com/b1tninja-labs/tlskit), which the published package does not carry.
///
#[doc = include_str!("../docs/usage.md")]
#[allow(clippy::doc_markdown)] // prose with protocol and product names (CertificateVerify, CredSSP) that are not code
pub mod guide {}

/// Compiles and runs the code blocks of `README.md` under `cargo test --doc`; not part of the library.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
#[allow(dead_code)]
struct ReadmeDoctests;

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
