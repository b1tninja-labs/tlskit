//! [`ChainAuthenticator`]: an [`Authenticator`] that validates the peer's certificate chain to trust anchors the
//! caller supplies, through the first-party path validator `certpath` (`ROADMAP.md` D31).
//!
//! # What is checked
//!
//! For a **server** (a client engine calls [`Authenticator::authenticate_server`]), in this order:
//!
//! 1. A path is built from the first certificate sent, through any of the others, to an anchor (RFC 4158), and
//!    validated as RFC 5280 section 6.1 says at **the time the caller gave**: signatures, validity periods, issuer
//!    names, basic constraints and path length, key usage, name constraints, critical extensions. The constraints of an
//!    anchor certificate (name constraints, path length) are enforced (RFC 5937).
//! 2. The leaf is fit for server authentication: its `extKeyUsage`, when present, lists `id-kp-serverAuth`
//!    (`anyExtendedKeyUsage` alone is not enough, RFC 5280 section 4.2.1.12), and its `keyUsage`, when present, has
//!    `digitalSignature` (RFC 9846 section 4.5.1.2).
//! 3. The name matches the leaf's `subjectAltName` (RFC 9525 section 6): the name is the one given to
//!    [`ChainAuthenticator::expect_name`], else [`ServerAuth::server_name`]; an IP address literal is matched against
//!    `iPAddress` entries only. The subject's common name is never consulted. **A connection with no name is refused**
//!    unless [`ChainAuthenticator::accept_unnamed_server`] was called.
//! 4. Every stapled OCSP response about a certificate of the path is checked (RFC 6960, `certpath::ocsp`) and must say
//!    `good` (RFC 6066 section 8: otherwise `bad_certificate_status_response`).
//! 5. The handshake signature verifies under the leaf's key ([`tlskit::sigverify`], strict form); the
//!    [`tlskit::auth::Proof`] it returns is what the `Accept` carries (`ROADMAP.md` D34).
//!
//! For a **client** (a server engine calls [`Authenticator::authenticate_client`]): steps 1, 2 (with
//! `id-kp-clientAuth`) and 5. **No name is checked**: every client with a certificate that chains to an anchor is
//! admitted, so give it anchors that issue only the clients you mean, never the public roots.
//!
//! # What is not checked
//!
//! * **Revocation**, except by a stapled OCSP response: no CRL or OCSP response is fetched, a server that staples
//!   nothing is accepted, and the TLS Feature ("must staple") extension is not processed.
//! * **The anchor itself**: its validity period and signature are not examined (RFC 5280 section 6.1.1 (d)).
//! * An intermediate's `extKeyUsage` does not limit the certificates below it.
//! * A certificate given as an anchor is not accepted as the server's own certificate (pin a self-signed server with
//!   [`tlskit::pin`]).
//! * **A resumed handshake calls no Authenticator**: the trust is that of the full handshake that made the session.
//!   Do not share a session store between connections with different anchors.
//! * Raw public keys and TLS 1.2 RSA key transport are refused (the trait's defaults).
//!
//! # Time
//!
//! The library reads no clock here: [`ChainAuthenticator::new`] takes the time. Make one Authenticator per connection
//! (cloning [`TrustAnchors`] is cheap).
//!
//! # Alerts
//!
//! | Rejected because | Alert |
//! |---|---|
//! | no certificate, or one that cannot be read | `bad_certificate` |
//! | no path to an anchor, or the anchor's key did not sign the top of the path | `unknown_ca` |
//! | expired or not yet valid | `certificate_expired` |
//! | wrong purpose, or a signature algorithm that cannot be verified | `unsupported_certificate` |
//! | name mismatch, name constraint, any other failure of the path | `bad_certificate` |
//! | no name to match | `internal_error` |
//! | a stapled OCSP response that is not satisfactory | `bad_certificate_status_response` |
//! | the handshake signature | `decrypt_error` or `illegal_parameter` |
//!
//! # Example
//!
//! ```no_run
//! use tlskit::tls::{Client, ConfigBuilder, Random};
//! use tlskit_pki::chain::{ChainAuthenticator, TrustAnchors};
//!
//! # fn connect(rng: Box<dyn Random + Send>, roots_pem: &str, now: i64) -> Result<(), Box<dyn std::error::Error>> {
//! let anchors = TrustAnchors::from_pem(roots_pem)?;
//! let auth = ChainAuthenticator::new(anchors, now);
//! let why = auth.rejections();
//! let config = ConfigBuilder {
//!     server_name: Some("example.test".to_owned()),
//!     ..tlskit::tls::Config::builder()
//! };
//! let client = Client::new(config.build().map_err(tlskit::Error::from)?, rng, auth)?;
//! # let _ = client;
//! // After a failed handshake, `why.last()` says what was wrong.
//! # let _ = why.last();
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use certpath::hostname::{self, Reference};
use certpath::ocsp::{self, DigestProvider, Expected, Issuer};
use certpath::path_build::{self, Limits, NoPath};
use certpath::{
    AnchorConstraints, AssumeNotRevoked, CertView, Inputs, OcspStatus, Purpose, SignatureRequest,
    SignatureVerifier, TrustAnchor,
};
use tlskit::Alert;
use tlskit::auth::{
    Authenticator, CertificateStatus, ClientAuth, Proof, ProtocolVersion, ServerAuth,
    SignatureScheme, Verdict,
};
use tlskit::sigverify;
use tlskit::spki::{self, PublicKey};
use x509kit::extvals::KeyUsageBit;
use x509kit::{HashAlgorithm, MaskGen, MlDsaLevel, PssParams, SignatureScheme as Algorithm, oids};

/// The most certificates after the leaf that are offered to the path builder.
const MAX_POOL: usize = 32;
/// The most stapled responses kept for one handshake; a server that sends more is refused.
const MAX_STAPLES: usize = 32;

/// The trust anchors: certificates the caller trusts, each of them read once at construction. Cloning is cheap.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustAnchors(Arc<[Vec<u8>]>);

impl TrustAnchors {
    /// Anchors from DER certificates.
    ///
    /// # Errors
    ///
    /// [`crate::Error`] when there is none, or one is not a certificate `x509kit` reads (strictly).
    pub fn from_der(certificates: impl IntoIterator<Item = Vec<u8>>) -> crate::Result<Self> {
        let certificates: Vec<Vec<u8>> = certificates.into_iter().collect();
        if certificates.is_empty() {
            return Err(crate::Error::Invalid("no trust anchor"));
        }
        let policy = Inputs::new(0).read_policy;
        if certificates
            .iter()
            .any(|c| CertView::read(c, &policy).is_err())
        {
            return Err(crate::Error::Invalid(
                "a trust anchor is not a readable certificate",
            ));
        }
        Ok(Self(certificates.into()))
    }

    /// Anchors from a PEM text whose blocks are all `CERTIFICATE` blocks; text outside the blocks is ignored.
    ///
    /// # Errors
    ///
    /// As [`TrustAnchors::from_der`], and for a malformed text or a block with another label.
    pub fn from_pem(text: &str) -> crate::Result<Self> {
        let blocks = pemkit::pem::parse_all_with(text, pemkit::pem::Mode::Lenient)?;
        if blocks.iter().any(|b| b.label != "CERTIFICATE") {
            return Err(crate::Error::Invalid(
                "a trust anchor PEM holds CERTIFICATE blocks only",
            ));
        }
        Self::from_der(blocks.into_iter().map(|b| b.data.clone()))
    }

    /// The certificates, DER.
    pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(Vec::as_slice)
    }
}

impl fmt::Debug for TrustAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrustAnchors({} certificates)", self.0.len())
    }
}

/// Why a peer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// No certificate was sent.
    NoCertificate,
    /// The leaf is not a certificate that can be read.
    UnreadableCertificate,
    /// No path from the leaf reaches a trust anchor.
    UnknownIssuer,
    /// The path search ran past its bounds.
    ChainTooLong,
    /// Every path to an anchor failed validation; this is the failure that got furthest.
    Path {
        /// The certificate it is about, counted from the leaf (0).
        certificate: usize,
        /// `certpath`'s step, position (counted from the anchor) and reason.
        error: certpath::Error,
    },
    /// The connection has no name to match, and none is allowed to be missing.
    NoReferenceName,
    /// The name does not match the leaf.
    Name(hostname::Error),
    /// A stapled OCSP response is not satisfactory.
    StapledStatus {
        /// The certificate it is about, counted from the leaf (0).
        certificate: usize,
        /// Why the response was refused; `None` when it is valid and does not say `good`, or too many were sent.
        error: Option<ocsp::Error>,
        /// The status of a valid response.
        status: Option<OcspStatus>,
    },
    /// The handshake signature, with the alert.
    HandshakeSignature(Alert),
}

impl Rejection {
    /// The alert that refuses the handshake (see the module documentation).
    #[must_use]
    pub fn alert(&self) -> Alert {
        use certpath::Reason as R;
        match *self {
            Self::NoCertificate | Self::UnreadableCertificate | Self::Name(_) => {
                Alert::BadCertificate
            }
            Self::UnknownIssuer | Self::ChainTooLong => Alert::UnknownCa,
            Self::NoReferenceName => Alert::InternalError,
            Self::StapledStatus { .. } => Alert::BadCertificateStatusResponse,
            Self::HandshakeSignature(a) => a,
            Self::Path { error, .. } => match error.reason {
                R::Expired | R::NotYetValid => Alert::CertificateExpired,
                R::Revoked => Alert::CertificateRevoked,
                R::PurposeNotPermitted
                | R::SignatureUnsupported
                | R::AlgorithmNotAllowed
                | R::KeyNotAllowed => Alert::UnsupportedCertificate,
                R::SignatureRejected if error.index == 0 => Alert::UnknownCa,
                _ => Alert::BadCertificate,
            },
        }
    }

    /// A stable machine word for the reason.
    #[must_use]
    pub fn code(&self) -> &'static str {
        use certpath::Reason as R;
        match *self {
            Self::NoCertificate => "no_certificate",
            Self::UnreadableCertificate => "malformed_certificate",
            Self::UnknownIssuer => "unknown_issuer",
            Self::ChainTooLong => "chain_too_long",
            Self::NoReferenceName => "no_reference_name",
            Self::Name(hostname::Error::NoSubjectAltName) => "no_subject_alt_name",
            Self::Name(hostname::Error::Mismatch) => "name_mismatch",
            Self::Name(_) => "unusable_name",
            Self::StapledStatus { .. } => "bad_stapled_status",
            Self::HandshakeSignature(_) => "bad_handshake_signature",
            Self::Path { error, .. } => match error.reason {
                R::Expired => "expired",
                R::NotYetValid => "not_yet_valid",
                R::SignatureRejected if error.index == 0 => "unknown_issuer",
                R::SignatureRejected | R::MalformedSignature | R::UnsignedAlgorithm => {
                    "bad_signature"
                }
                R::SignatureUnsupported | R::AlgorithmNotAllowed | R::KeyNotAllowed => {
                    "unsupported_algorithm"
                }
                R::NotCa | R::KeyCertSignMissing => "not_a_ca",
                R::PathLengthExceeded => "path_length_exceeded",
                R::NameNotPermitted
                | R::NameExcluded
                | R::NameConstraintUnsupported
                | R::NameConstraintBaseDistance => "name_constraint_violation",
                R::PurposeNotPermitted => "wrong_purpose",
                R::UnrecognisedCriticalExtension | R::UnsupportedExtension => {
                    "unsupported_critical_extension"
                }
                R::Unreadable | R::UnparsedExtension | R::UndecodableExtension => {
                    "malformed_certificate"
                }
                _ => "path_invalid",
            },
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCertificate => f.write_str("no certificate was sent"),
            Self::UnreadableCertificate => f.write_str("the certificate cannot be read"),
            Self::UnknownIssuer => f.write_str("the chain does not reach a trust anchor"),
            Self::ChainTooLong => f.write_str("the chain is too long to search"),
            Self::Path { certificate, error } => write!(
                f,
                "certificate {certificate} (0 is the leaf) is not valid: {:?} in step {:?}",
                error.reason, error.step
            ),
            Self::NoReferenceName => f.write_str("no server name to check the certificate against"),
            Self::Name(e) => write!(f, "the server name does not match: {e}"),
            Self::StapledStatus {
                certificate,
                error,
                status,
            } => write!(
                f,
                "the stapled OCSP response about certificate {certificate} is not satisfactory: {}",
                match (error, status) {
                    (Some(e), _) => format!("{e:?}"),
                    (None, Some(s)) => format!("status {s:?}"),
                    (None, None) => "too many responses".to_owned(),
                }
            ),
            Self::HandshakeSignature(a) => write!(f, "the handshake signature was refused: {a:?}"),
        }
    }
}

impl std::error::Error for Rejection {}

/// Where an Authenticator that has been moved into an engine leaves its reason.
#[derive(Clone, Debug, Default)]
pub struct Rejections(Arc<Mutex<Option<Rejection>>>);

impl Rejections {
    /// Why the latest authentication was refused; `None` if it was not.
    #[must_use]
    pub fn last(&self) -> Option<Rejection> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, r: Option<Rejection>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = r;
    }
}

/// What a chain that passed was checked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Validated {
    /// The certificates between the anchor and the leaf, the leaf included.
    pub path_len: usize,
    /// A stapled OCSP response said `good` for the leaf. Without one, revocation was not checked.
    pub leaf_status_stapled: bool,
}

/// Which end of the connection the certificate is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Server,
    Client,
}

/// An [`Authenticator`] that accepts a peer only for a valid chain to a [`TrustAnchors`] and a handshake signature
/// made with the leaf's key. See the [module documentation](self).
#[derive(Debug)]
pub struct ChainAuthenticator {
    anchors: TrustAnchors,
    time: i64,
    name: Option<String>,
    accept_unnamed: bool,
    wildcards: bool,
    /// The stapled responses of the handshake in progress, each with the certificate it came with.
    staples: Vec<(Vec<u8>, Vec<u8>)>,
    too_many_staples: bool,
    rejections: Rejections,
}

impl ChainAuthenticator {
    /// Validates to `anchors` at `time`, in seconds since 1970-01-01T00:00:00Z.
    #[must_use]
    pub fn new(anchors: TrustAnchors, time: i64) -> Self {
        Self {
            anchors,
            time,
            name: None,
            accept_unnamed: false,
            wildcards: true,
            staples: Vec::new(),
            too_many_staples: false,
            rejections: Rejections::default(),
        }
    }

    /// The server's name (a DNS name or an IP address literal), instead of [`ServerAuth::server_name`].
    #[must_use]
    pub fn expect_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// **Drops the name check** for a connection that has no name: any server with a valid certificate from an anchor
    /// is then accepted, whoever it is.
    #[must_use]
    pub const fn accept_unnamed_server(mut self) -> Self {
        self.accept_unnamed = true;
        self
    }

    /// Ignores wildcard names in certificates (they count by default, as RFC 9525 section 6.3 allows).
    #[must_use]
    pub const fn without_wildcards(mut self) -> Self {
        self.wildcards = false;
        self
    }

    /// A handle that says why a peer was refused, to keep before the Authenticator is given to an engine.
    #[must_use]
    pub fn rejections(&self) -> Rejections {
        self.rejections.clone()
    }

    /// Steps 1 to 4 of the module documentation for a server's chain, leaf first, with the stapled OCSP responses as
    /// (index in `chain`, DER `OCSPResponse`). **The handshake signature is not checked**: the [`Authenticator`]
    /// methods do that, and a caller of this one must.
    ///
    /// # Errors
    ///
    /// The first check that failed.
    pub fn check_server(
        &self,
        chain: &[&[u8]],
        server_name: Option<&str>,
        stapled: &[(usize, &[u8])],
    ) -> Result<Validated, Rejection> {
        let responses: Vec<(&[u8], &[u8])> = stapled
            .iter()
            .filter_map(|(i, r)| chain.get(*i).map(|c| (*c, *r)))
            .collect();
        self.check(Role::Server, chain, server_name, &responses)
    }

    /// Steps 1 and 2 of the module documentation for a client's chain. **The handshake signature is not checked.**
    ///
    /// # Errors
    ///
    /// The first check that failed.
    pub fn check_client(&self, chain: &[&[u8]]) -> Result<Validated, Rejection> {
        self.check(Role::Client, chain, None, &[])
    }

    fn check(
        &self,
        role: Role,
        chain: &[&[u8]],
        server_name: Option<&str>,
        staples: &[(&[u8], &[u8])],
    ) -> Result<Validated, Rejection> {
        let mut inputs = Inputs::new(self.time);
        inputs.anchor_constraints = AnchorConstraints::Enforce;
        inputs.purpose = Purpose {
            key_usage: Some(KeyUsageBit::DigitalSignature),
            extended_key_usage: Some(match role {
                Role::Server => oids::KP_SERVER_AUTH,
                Role::Client => oids::KP_CLIENT_AUTH,
            }),
            allow_any_extended_key_usage: false,
        };
        let leaf = chain.first().ok_or(Rejection::NoCertificate)?;
        let leaf = CertView::read(leaf, &inputs.read_policy)
            .map_err(|_| Rejection::UnreadableCertificate)?;
        // Read at construction; a certificate that does not read here would only shrink the set of anchors.
        let anchors: Vec<TrustAnchor<'_>> = self
            .anchors
            .certificates()
            .filter_map(|c| CertView::read(c, &inputs.read_policy).ok())
            .map(|c| TrustAnchor::from_certificate(&c))
            .collect();
        // What the peer sent beyond the leaf is untrusted: candidates for a path and nothing more.
        let pool: Vec<CertView<'_>> = chain
            .iter()
            .skip(1)
            .take(MAX_POOL)
            .filter_map(|c| CertView::read(c, &inputs.read_policy).ok())
            .collect();
        let found = path_build::find(&leaf, &pool, &anchors, &inputs, &Limits::DEFAULT, |c| {
            let result = certpath::validate(
                &c.path(),
                &anchors[c.anchor],
                &inputs,
                &Verifier,
                &AssumeNotRevoked,
            );
            (result.map(|_| ()), ())
        });
        let found = match found {
            Ok(found) => found,
            Err(none) => {
                return Err(match none.best {
                    Some(f) => Rejection::Path {
                        certificate: f
                            .candidate
                            .certificates
                            .len()
                            .saturating_sub(f.error.index + 1),
                        error: f.error,
                    },
                    None if matches!(none.reason, NoPath::TooLong | NoPath::Exhausted) => {
                        Rejection::ChainTooLong
                    }
                    None => Rejection::UnknownIssuer,
                });
            }
        };
        if role == Role::Server {
            self.check_name(&leaf, server_name)?;
        }
        let path = &found.candidate.certificates;
        let anchor = &anchors[found.candidate.anchor];
        let mut leaf_status_stapled = false;
        for (certificate, response) in staples {
            // A response about a certificate that is not on the path says nothing about the path.
            let Some(at) = path.iter().position(|c| c.der() == *certificate) else {
                continue;
            };
            let issuer = if at == 0 {
                Issuer::from_anchor(anchor)
            } else {
                Issuer::from_certificate(&path[at - 1])
            };
            let from_leaf = path.len() - 1 - at;
            let refused = |error, status| Rejection::StapledStatus {
                certificate: from_leaf,
                error,
                status,
            };
            let expected = Expected::new(certificate, issuer, self.time);
            let verified = ocsp::check_response(response, &expected, &Verifier, &Digests)
                .map_err(|e| refused(Some(e), None))?;
            if verified.record.status != OcspStatus::Good {
                return Err(refused(None, Some(verified.record.status)));
            }
            leaf_status_stapled |= from_leaf == 0;
        }
        Ok(Validated {
            path_len: path.len(),
            leaf_status_stapled,
        })
    }

    fn check_name(&self, leaf: &CertView<'_>, server_name: Option<&str>) -> Result<(), Rejection> {
        let Some(name) = self.name.as_deref().or(server_name) else {
            return if self.accept_unnamed {
                Ok(())
            } else {
                Err(Rejection::NoReferenceName)
            };
        };
        let address: Vec<u8>;
        let reference = match name.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                address = a.octets().to_vec();
                Reference::Ip(&address)
            }
            Ok(IpAddr::V6(a)) => {
                address = a.octets().to_vec();
                Reference::Ip(&address)
            }
            // The reference identifier has no trailing period.
            Err(_) => Reference::DnsU(name.strip_suffix('.').unwrap_or(name)),
        };
        hostname::verify(
            leaf,
            &[reference],
            hostname::Options {
                wildcards: self.wildcards,
            },
        )
        .map(|_| ())
        .map_err(Rejection::Name)
    }

    fn verdict(&mut self, result: Result<Proof, Rejection>) -> Verdict {
        self.rejections.set(result.as_ref().err().copied());
        match result {
            Ok(proof) => Verdict::Accept(proof),
            Err(r) => Verdict::Reject(r.alert()),
        }
    }
}

/// The handshake signature under the leaf's key.
fn handshake_signature(
    chain: &[&[u8]],
    scheme: SignatureScheme,
    signed_content: &[u8],
    signature: &[u8],
    version: ProtocolVersion,
) -> Result<Proof, Rejection> {
    let refused = Rejection::HandshakeSignature;
    let leaf = chain.first().ok_or(Rejection::NoCertificate)?;
    let public = spki::public_key_of_certificate(leaf).map_err(|e| {
        refused(match e {
            spki::Error::Unsupported(_) => Alert::UnsupportedCertificate,
            _ => Alert::BadCertificate,
        })
    })?;
    // RFC 9846 section 4.3.3: the key MUST be of the type the scheme needs.
    if !public.admits_scheme(scheme) {
        return Err(refused(Alert::IllegalParameter));
    }
    sigverify::verify(
        scheme,
        &public.material(),
        signed_content,
        signature,
        version,
    )
    .map_err(|e| {
        refused(match e {
            tlskit::Error::Alert(a) => a,
            _ => Alert::IllegalParameter,
        })
    })
}

impl Authenticator for ChainAuthenticator {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let stored = std::mem::take(&mut self.staples);
        let staples: Vec<(&[u8], &[u8])> = stored
            .iter()
            .map(|(c, r)| (c.as_slice(), r.as_slice()))
            .collect();
        let result = if std::mem::take(&mut self.too_many_staples) {
            Err(Rejection::StapledStatus {
                certificate: 0,
                error: None,
                status: None,
            })
        } else {
            self.check(Role::Server, &a.certificates, a.server_name, &staples)
                .and_then(|_| {
                    handshake_signature(
                        &a.certificates,
                        a.scheme,
                        a.signed_content,
                        a.signature,
                        a.version,
                    )
                })
        };
        self.verdict(result)
    }

    /// Keeps the response: it can be judged only once the path, and so the issuer, is known, which
    /// [`Authenticator::authenticate_server`] does.
    fn on_certificate_status(&mut self, status: &CertificateStatus<'_>) -> Result<(), Alert> {
        match status.certificates.get(status.entry) {
            Some(c) if self.staples.len() < MAX_STAPLES => {
                self.staples.push((c.to_vec(), status.response.to_vec()));
            }
            _ => self.too_many_staples = true,
        }
        Ok(())
    }

    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        let result = self.check_client(&a.certificates).and_then(|_| {
            handshake_signature(
                &a.certificates,
                a.scheme,
                a.signed_content,
                a.signature,
                a.version,
            )
        });
        self.verdict(result)
    }
}

/// `certpath`'s signature verification, over [`tlskit::sigverify`]: RSASSA-PKCS1-v1_5 and ECDSA with SHA-256, SHA-384
/// and SHA-512, RSASSA-PSS (with MGF1 of the same hash and a salt of the digest length), Ed25519, Ed448 and ML-DSA.
/// SHA-1 and MD5 are never accepted.
struct Verifier;

fn pss_scheme(p: &PssParams<'_>, key_is_pss: bool) -> Option<SignatureScheme> {
    let (digest_len, rsae, pss) = match p.hash {
        HashAlgorithm::Sha256 => (
            32,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            sigverify::RSA_PSS_PSS_SHA256,
        ),
        HashAlgorithm::Sha384 => (
            48,
            SignatureScheme::RSA_PSS_RSAE_SHA384,
            sigverify::RSA_PSS_PSS_SHA384,
        ),
        HashAlgorithm::Sha512 => (
            64,
            SignatureScheme::RSA_PSS_RSAE_SHA512,
            sigverify::RSA_PSS_PSS_SHA512,
        ),
        _ => return None,
    };
    if p.check().is_err() || p.mask_gen != MaskGen::Mgf1(p.hash) || p.salt_length != digest_len {
        return None;
    }
    Some(if key_is_pss { pss } else { rsae })
}

impl SignatureVerifier for Verifier {
    fn verify(&self, request: &SignatureRequest<'_>) -> certpath::Verdict {
        use certpath::Verdict as V;
        let Ok(public) = spki::public_key(&request.key.spki) else {
            return V::Unsupported;
        };
        let Ok(algorithm) = request.signature_algorithm.signature_algorithm() else {
            return V::Unsupported;
        };
        let scheme = match algorithm.scheme {
            Algorithm::RsaPkcs1 { hash } => match hash {
                HashAlgorithm::Sha256 => Some(SignatureScheme::RSA_PKCS1_SHA256),
                HashAlgorithm::Sha384 => Some(SignatureScheme::RSA_PKCS1_SHA384),
                HashAlgorithm::Sha512 => Some(SignatureScheme::RSA_PKCS1_SHA512),
                _ => None,
            },
            Algorithm::RsaPss(p) => pss_scheme(&p, matches!(public, PublicKey::RsaPss { .. })),
            Algorithm::Ecdsa { hash } => match hash {
                HashAlgorithm::Sha256 => Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
                HashAlgorithm::Sha384 => Some(SignatureScheme::ECDSA_SECP384R1_SHA384),
                HashAlgorithm::Sha512 => Some(SignatureScheme::ECDSA_SECP521R1_SHA512),
                _ => None,
            },
            Algorithm::Ed25519 => Some(sigverify::ED25519),
            Algorithm::Ed448 => Some(sigverify::ED448),
            Algorithm::MlDsa(level) => match level {
                MlDsaLevel::L44 => Some(sigverify::MLDSA44),
                MlDsaLevel::L65 => Some(sigverify::MLDSA65),
                MlDsaLevel::L87 => Some(sigverify::MLDSA87),
            },
            _ => None,
        };
        let Some(scheme) = scheme else {
            return V::Unsupported;
        };
        if !public.admits_scheme(scheme) {
            return V::Rejected;
        }
        // A certificate signature is not bound to a TLS version. The TLS 1.2 rules let an ECDSA key sign with any of
        // the hashes; `allow_legacy` is what permits a hash weaker than the curve there (SHA-256 under a P-384 CA). It
        // also admits SHA-1, which no arm above produces. ML-DSA exists only under the TLS 1.3 rules.
        let version = if matches!(algorithm.scheme, Algorithm::MlDsa(_)) {
            ProtocolVersion::Tls13
        } else {
            ProtocolVersion::Tls12
        };
        let policy = sigverify::Policy {
            allow_legacy: true,
            ..sigverify::Policy::default()
        };
        match sigverify::verify_with_policy(
            scheme,
            &public.material(),
            request.signed,
            request.signature,
            version,
            policy,
        ) {
            Ok(_) => V::Accepted,
            Err(tlskit::Error::Alert(Alert::DecryptError | Alert::BadCertificate)) => V::Rejected,
            Err(_) => V::Unsupported,
        }
    }
}

/// SHA-1 and SHA-2 for the `CertID` and `KeyHash` of an OCSP response (RFC 6960 section 4.1.1). SHA-1 here names a
/// certificate and a key; it signs nothing.
struct Digests;

impl DigestProvider for Digests {
    fn digest(
        &self,
        algorithm: &HashAlgorithm<'_>,
        data: &[u8],
        out: &mut [u8; 64],
    ) -> Option<usize> {
        let mut put = |d: &[u8]| {
            out[..d.len()].copy_from_slice(d);
            Some(d.len())
        };
        match algorithm {
            HashAlgorithm::Sha1 => put(&tlskit::sha1::sha1(data)),
            HashAlgorithm::Sha224 => put(&tlskit::sha2::sha224(data)),
            HashAlgorithm::Sha256 => put(&tlskit::sha2::sha256(data)),
            HashAlgorithm::Sha384 => put(&tlskit::sha2::sha384(data)),
            HashAlgorithm::Sha512 => put(&tlskit::sha2::sha512(data)),
            _ => None,
        }
    }
}
