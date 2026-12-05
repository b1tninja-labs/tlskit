//! Trust, left to the caller.
//!
//! The crate parses no X.509 and knows no trust anchor. When a server's authentication arrives, the engine hands the
//! raw octets to an [`Authenticator`] the caller wrote and acts on its [`Verdict`]: the caller parses the
//! certificates, checks the chain, the name and the validity period, takes the public key out of the leaf, and
//! verifies the signature over `signed_content` (the primitives in [`crate::rsa`] and [`crate::ecdsa`] are there to
//! help). Returning [`Verdict::Reject`] ends the handshake with that alert and no application data is accepted.

//!
//! # Example
//!
//! An Authenticator that pins the leaf certificate by its octets and checks the name. It does not verify the
//! signature, which a real one must (see [`crate::sigverify`]); it is called here by hand with a value built the way
//! an engine would build it.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
//!
//! struct PinLeaf {
//!     leaf: Vec<u8>,
//! }
//!
//! impl Authenticator for PinLeaf {
//!     fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
//!         if a.server_name != Some("example.test") {
//!             return Verdict::Reject(Alert::BadCertificate);
//!         }
//!         match a.certificates.first() {
//!             Some(leaf) if *leaf == self.leaf.as_slice() => Verdict::Accept,
//!             Some(_) => Verdict::Reject(Alert::UnknownCa),
//!             None => Verdict::Reject(Alert::BadCertificate),
//!         }
//!     }
//! }
//!
//! let mut auth = PinLeaf { leaf: vec![1, 2, 3] };
//! let chain = vec![&[1u8, 2, 3][..], &[9, 9][..]];
//! let mut server_auth = ServerAuth {
//!     version: ProtocolVersion::Tls13,
//!     server_name: Some("example.test"),
//!     certificates: chain,
//!     scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
//!     signed_content: b"the content the signature covers",
//!     signature: b"the signature as sent",
//! };
//! assert_eq!(auth.authenticate_server(&server_auth), Verdict::Accept);
//!
//! server_auth.server_name = Some("elsewhere.test");
//! assert_eq!(auth.authenticate_server(&server_auth), Verdict::Reject(Alert::BadCertificate));
//!
//! // TLS 1.2 RSA key transport is refused unless the Authenticator implements it.
//! assert_eq!(
//!     auth.authenticate_rsa_key_transport(Some("example.test"), &[]).unwrap_err(),
//!     Alert::UnsupportedCertificate
//! );
//! ```

use alloc::vec::Vec;

use crate::error::Alert;
use crate::rsa::RsaPublicKey;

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
    /// `ecdsa_secp521r1_sha512`.
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    /// `rsa_pss_rsae_sha256`.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// `rsa_pss_rsae_sha384`.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// `rsa_pss_rsae_sha512`.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
}

/// The protocol whose rules apply to a handshake. Ordered: `Tls10 < Tls11 < Tls12 < Tls13`. DTLS 1.2 is
/// [`ProtocolVersion::Tls12`] (the signature rules are the same). It is defined here so that [`ServerAuth::version`]
/// and [`crate::sigverify::verify`] share one type; it is re-exported as `sigverify::ProtocolVersion` and
/// `tls::ProtocolVersion`.
///
/// `Tls10` and `Tls11` exist only for the opt-in legacy engines (`tls10`, RFC 8996 says both MUST NOT be used): a
/// default [`crate::tls::Config`] never reaches them, and an Authenticator that never expects them can treat both as
/// "refuse" (`sigverify::verify` does not verify a TLS 1.2 or 1.3 scheme under them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    /// TLS 1.0 (RFC 2246, Historic): the `ServerKeyExchange` signature is `MD5 || SHA-1` for RSA and SHA-1 for ECDSA.
    Tls10,
    /// TLS 1.1 (RFC 4346, Historic): the same signatures as TLS 1.0.
    Tls11,
    /// TLS 1.2 or DTLS 1.2 (RFC 5246 wire text, with the deltas of RFC 9846 Appendix D).
    Tls12,
    /// TLS 1.3 (RFC 9846).
    Tls13,
}

/// What the server presented, as opaque octets.
#[derive(Clone, Debug)]
pub struct ServerAuth<'a> {
    /// The protocol version the handshake negotiated: the rules [`crate::sigverify::verify`] applies to `scheme`
    /// and `signed_content` (TLS 1.3 `CertificateVerify` versus TLS 1.2 `ServerKeyExchange`, DTLS 1.2 counting as
    /// TLS 1.2). Pass it on unchanged; do not infer it from the content.
    pub version: ProtocolVersion,
    /// The name the caller asked to connect to, when it gave one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first, one DER octet string per entry. Never parsed here.
    pub certificates: Vec<&'a [u8]>,
    /// The signature scheme the server used.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: for TLS 1.3 the `CertificateVerify` content (64 spaces, the context string, a
    /// zero octet and the transcript hash); for TLS 1.2 and for TLS 1.0 and 1.1
    /// `client_random || server_random || ServerKeyExchange` parameters (the hash is the scheme's, or `MD5 || SHA-1`
    /// for `sigverify::LEGACY_RSA_MD5_SHA1`).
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
    /// No decision yet (a prompt for a self-signed certificate cannot block a sans-I/O core). The engine stops at
    /// the certificate decision, sends no further handshake octets, raises its `AuthenticationNeeded` event and
    /// resumes when the caller answers with `resolve_authentication`, passing [`Verdict::Accept`] or
    /// [`Verdict::Reject`]. The Authenticator saw the whole [`ServerAuth`] in this call, so it keeps whatever
    /// copy it needs (the signature check included); the chain is also available from the client's
    /// `peer_certificates`. Not available for TLS 1.2 RSA key transport, whose method returns a key or an alert
    /// at once.
    Defer,
}

/// The caller's trust decision for a server. Implemented by the caller; the crate never supplies a default.
pub trait Authenticator {
    /// Judges the server's certificate chain and its signature. Called once per handshake, after the engine has
    /// decoded the messages and before any application data is accepted.
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict;

    /// TLS 1.2 RSA key transport only (refused by default, RFC 10015 section 4; the caller must opt in). No
    /// signature accompanies the server's certificate in that key exchange, so there is nothing for
    /// [`Authenticator::authenticate_server`] to check: the caller judges the chain and the name here and returns
    /// the leaf's RSA public key, which the engine encrypts the premaster secret to. The server proves possession
    /// of the matching private key by a correct Finished. The default rejects with `unsupported_certificate`, so an
    /// Authenticator that never expects this key exchange needs no code for it.
    ///
    /// # Errors
    ///
    /// The alert to send when the chain is not acceptable or the leaf key is not an RSA key.
    fn authenticate_rsa_key_transport(
        &mut self,
        server_name: Option<&str>,
        certificates: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        let _ = (server_name, certificates);
        Err(Alert::UnsupportedCertificate)
    }
}
