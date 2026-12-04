//! Trust, left to the caller.
//!
//! The crate parses no X.509 and knows no trust anchor. When a server's authentication arrives, the engine hands the
//! raw octets to an [`Authenticator`] the caller wrote and acts on its [`Verdict`]: the caller parses the
//! certificates, checks the chain, the name and the validity period, takes the public key out of the leaf, and
//! verifies the signature over `signed_content` (the primitives in [`crate::rsa`] and [`crate::ecdsa`] are there to
//! help). Returning [`Verdict::Reject`] ends the handshake with that alert and no application data is accepted.

use alloc::vec::Vec;

use crate::error::Alert;

/// A TLS `SignatureScheme` code point (RFC 9846 section 4.2.3), carried as the wire value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    /// `rsa_pkcs1_sha256`.
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    /// `rsa_pkcs1_sha384`.
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    /// `rsa_pkcs1_sha512`.
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    /// `ecdsa_secp256r1_sha256`.
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    /// `ecdsa_secp384r1_sha384`.
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    /// `rsa_pss_rsae_sha256`.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// `rsa_pss_rsae_sha384`.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// `rsa_pss_rsae_sha512`.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
}

/// What the server presented, as opaque octets.
#[derive(Clone, Debug)]
pub struct ServerAuth<'a> {
    /// The name the caller asked to connect to, when it gave one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first, one DER octet string per entry. Never parsed here.
    pub certificates: Vec<&'a [u8]>,
    /// The signature scheme the server used.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: for TLS 1.3 the `CertificateVerify` content (64 spaces, the context string, a
    /// zero octet and the transcript hash); for TLS 1.2 `client_random || server_random || ServerKeyExchange` parameters.
    pub signed_content: &'a [u8],
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// The caller's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The chain, the name and the signature are acceptable.
    Accept,
    /// Not acceptable; the engine sends this alert (`bad_certificate`, `unknown_ca`, `certificate_expired`,
    /// `decrypt_error` for a bad signature, and the rest) and ends the handshake.
    Reject(Alert),
}

/// The caller's trust decision for a server. Implemented by the caller; the crate never supplies a default.
pub trait Authenticator {
    /// Judges the server's certificate chain and its signature. Called once per handshake, after the engine has
    /// decoded the messages and before any application data is accepted.
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict;
}
