//! One TLS client for both versions: [`Client`] offers TLS 1.3 and TLS 1.2 in a single `ClientHello` and continues as
//! whichever the `ServerHello` selects, over a validated, caller-supplied [`Config`] and one fallible randomness seam
//! ([`Random`]).
//!
//! # Shape
//!
//! The engines stay what they were: [`crate::tls13::Client`] and [`crate::tls12::Client`] each own a handshake and the
//! record layer. This module adds the front end an application (RDP, in `docs/integration.md`) wants: one type with
//! `handle_input`, `take_output`, `poll_event`, `send_application_data` and `close`, whatever version results.
//!
//! * Ceiling TLS 1.3 and floor TLS 1.2 (the default): the TLS 1.3 engine builds the `ClientHello` with the TLS 1.2
//!   suites appended and `supported_versions` listing both versions (RFC 9846 Appendix E.1), and the TLS 1.2
//!   extensions (`extended_master_secret`, `renegotiation_info`, `ec_point_formats`) added as raw entries so a
//!   HelloRetryRequest's second `ClientHello` repeats them. The first server flight is then looked at (never
//!   interpreted) just far enough to see whether the `ServerHello` carries `supported_versions`: a TLS 1.3 server
//!   (or a HelloRetryRequest) goes to the TLS 1.3 engine, which already holds the transcript; anything else goes to
//!   [`crate::tls12::Handshake::continue_after_client_hello`], handed the `ClientHello` octets exactly as sent. All
//!   input received so far is then replayed into the chosen engine, so every check, alert and downgrade sentinel is
//!   that engine's.
//! * Floor TLS 1.3: only the TLS 1.3 engine, which answers a TLS 1.2 `ServerHello` with `protocol_version`.
//! * Ceiling TLS 1.2: only the TLS 1.2 engine, with a `ClientHello` built here (no `supported_versions`).
//!
//! # Downgrade protection
//!
//! A client whose ceiling is TLS 1.3 runs the TLS 1.2 engine with its `tls13_capable` policy, which refuses a
//! `ServerHello.random` ending in the sentinels `DOWNGRD\x01` or `DOWNGRD\x00` with `illegal_parameter` (RFC 9846
//! section 4.2.3, read; the TLS 1.3 engine does the same when no `supported_versions` is present). A client whose
//! ceiling is TLS 1.2 does not check: a TLS 1.3 server legitimately sets the sentinel when it negotiates TLS 1.2 with
//! such a client.
//!
//! # Randomness
//!
//! [`Random::fill`] can fail. Every use is checked. The `ClientHello` inputs (random, the optional compatibility
//! session id, the ephemeral secrets of every configured group, which makes a HelloRetryRequest answerable) are drawn
//! in [`Client::new`], which fails with an [`Error`] and sends nothing when the source fails. The TLS 1.2 engine
//! draws its ECDH secret later, through an adapter that remembers a failure: [`Client::handle_input`] then throws the
//! engine's output away, queues one fatal `internal_error` alert (unprotected: no key had been installed) and
//! returns an error; the engine is dropped. A failed draw never reaches the wire as a zero or repeated value.
//!
//! # Example
//!
//! Construction, the first flight and event polling; a whole handshake in memory is in `docs/usage.md`. The
//! [`Random`] below is a counter and **not** a random source.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ServerAuth, Verdict};
//! use tlskit::tls::{Client, Config, ConfigError, ProtocolVersion, Random, RandomError};
//!
//! struct Counter(u8);
//! impl Random for Counter {
//!     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
//!         for b in out {
//!             self.0 = self.0.wrapping_add(1);
//!             *b = self.0;
//!         }
//!         Ok(())
//!     }
//! }
//!
//! struct Refuse;
//! impl Authenticator for Refuse {
//!     fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
//!         Verdict::Reject(Alert::BadCertificate)
//!     }
//! }
//!
//! // One validated value: an invalid combination is refused before any connection exists.
//! let mut bad = Config::builder();
//! bad.floor = ProtocolVersion::Tls13;
//! bad.ceiling = ProtocolVersion::Tls12;
//! assert_eq!(bad.build().unwrap_err(), ConfigError::FloorAboveCeiling);
//!
//! let mut builder = Config::builder();
//! builder.server_name = Some("example.test".to_owned());
//! let config = builder.build().unwrap();
//! assert_eq!(config.ceiling(), ProtocolVersion::Tls13);
//!
//! let mut client = Client::new(config.clone(), Box::new(Counter(0)), Refuse).unwrap();
//! let hello = client.take_output();
//! assert_eq!(hello[0], 22, "a handshake record: the ClientHello is queued by `new`");
//! assert!(client.poll_event().is_none(), "nothing to report until the server answers");
//! assert_eq!(client.version(), None, "the ServerHello has not chosen a version yet");
//!
//! // A random source that fails ends `new` with an error and no output: never a zero or repeated value.
//! struct Broken;
//! impl Random for Broken {
//!     fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
//!         Err(RandomError)
//!     }
//! }
//! assert!(Client::new(config, Box::new(Broken), Refuse).is_err());
//! ```
//!
//! # Not built here
//!
//! Session id and ticket resumption: [`ConfigBuilder::resumption`] is a flag only and is off by default; nothing
//! uses it yet, so setting it changes no octet on the wire. The `server_name` extension is not sent for an IP
//! literal (RFC 6066 section 3: literal addresses are not permitted in `HostName`), but the name is still given to
//! the [`Authenticator`], which is where an address is matched against a certificate.
//!
//! The doc-comment protocol names are code points and message names, not code.
#![allow(clippy::doc_markdown)]

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;

use crate::auth::{Authenticator, SignatureScheme};
use crate::error::{Alert, Error, Result};
use crate::record::RecordVersionPolicy;
use crate::tls12::{self, Offered};
use crate::tls12_msg::{self as msg, KeyExchange, extension_type, handshake_type};
use crate::tls13::{self, ClientExtension, ClientInputs, LegacyOffer};
use crate::wire::{Reader, Writer};
use crate::{ct, p256, p384};

/// `application_layer_protocol_negotiation` (RFC 7301 section 3.1, read).
const ALPN: u16 = 16;
/// `supported_versions` as an extension type.
const SUPPORTED_VERSIONS: u16 = extension_type::SUPPORTED_VERSIONS;

const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;

// ---- randomness -------------------------------------------------------------------------------------------------

/// The random source failed. Carries no detail: the caller knows its own source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random source failed")
    }
}

/// The one place randomness enters the crate's clients: cryptographically secure octets, supplied by the caller.
pub trait Random {
    /// Fills `out` completely with random octets, or reports that it could not. A source that fails must not fill
    /// `out` with a value it would also give later.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the source cannot deliver.
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError>;
}

pub(crate) fn draw<const N: usize>(rng: &mut dyn Random) -> Result<[u8; N]> {
    let mut b = [0u8; N];
    rng.fill(&mut b)
        .map_err(|RandomError| Error::Invalid("random source failed"))?;
    Ok(b)
}

/// Rejection sampling of a private scalar: a draw the curve refuses is wiped and drawn again.
pub(crate) fn draw_scalar<const N: usize>(
    rng: &mut dyn Random,
    valid: impl Fn(&[u8; N]) -> bool,
) -> Result<[u8; N]> {
    for _ in 0..8 {
        let mut b: [u8; N] = draw(rng)?;
        if valid(&b) {
            return Ok(b);
        }
        ct::zeroize(&mut b);
    }
    Err(Error::Invalid("random source gave no valid scalar"))
}

/// One drawn group secret.
pub(crate) enum GroupSecret {
    X25519([u8; 32]),
    P256([u8; 32]),
    P384([u8; 48]),
}

/// The private scalar or secret of the group with this code point, drawn from `rng`.
pub(crate) fn draw_group_secret(rng: &mut dyn Random, group: u16) -> Result<GroupSecret> {
    match group {
        X25519 => Ok(GroupSecret::X25519(draw(rng)?)),
        SECP256R1 => Ok(GroupSecret::P256(draw_scalar::<32>(rng, |b| {
            p256::SecretKey::from_random_octets(b).is_ok()
        })?)),
        SECP384R1 => Ok(GroupSecret::P384(draw_scalar::<48>(rng, |b| {
            p384::SecretKey::from_random_octets(b).is_ok()
        })?)),
        _ => Err(Error::Invalid("unsupported group")),
    }
}

/// A [`Random`] that the TLS 1.2 and DTLS 1.2 engines, whose own trait cannot fail, can be driven with.
///
/// Those engines (`tls12::Client`, `tls12_server::Server`, `dtls::Client`, `dtls_server::Server`) take a
/// `Box<dyn tls12::Random>` whose `fill` returns nothing. This adapter wraps a fallible [`Random`] for them and
/// fails closed: when the source fails, the octets it was asked to fill are zeroed, the failure is remembered for
/// good, and every later fill is zeroed too, so the source is never asked again and a half-good value is never used.
/// The engine cannot see the failure, so **the caller must check [`RandomFailure::has_failed`] after every call into
/// the engine (construction and each input, send or timer call) and, once it is true, discard the engine and
/// everything it queued**: what it computed from the zeroed octets (a client random, an ECDHE secret) must never
/// reach the peer. [`Client`] does exactly this for you; the TLS 1.3 engines take their random values as
/// [`crate::tls13::ClientInputs::from_random`] and [`crate::tls13_server::ServerInputs::from_random`], which return
/// the error directly.
///
/// ```
/// use tlskit::tls::{FailClosedRandom, Random, RandomError};
///
/// struct Counter(u8);
/// impl Random for Counter {
///     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
///         if self.0 == 0 {
///             return Err(RandomError);
///         }
///         self.0 -= 1;
///         out.fill(0x5a);
///         Ok(())
///     }
/// }
///
/// let (adapter, failure) = FailClosedRandom::new(Box::new(Counter(1)));
/// let mut engine_side: Box<dyn tlskit::tls12::Random> = Box::new(adapter);
/// let mut buf = [0u8; 4];
/// engine_side.fill(&mut buf);
/// assert_eq!((buf, failure.has_failed()), ([0x5a; 4], false));
/// engine_side.fill(&mut buf); // the source fails here
/// assert_eq!((buf, failure.has_failed()), ([0; 4], true));
/// ```
pub struct FailClosedRandom {
    rng: Box<dyn Random>,
    failed: Rc<Cell<bool>>,
}

impl fmt::Debug for FailClosedRandom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FailClosedRandom(source redacted)")
    }
}

/// Tells whether the source behind a [`FailClosedRandom`] has failed. Clones share the verdict.
#[derive(Clone, Debug)]
pub struct RandomFailure(Rc<Cell<bool>>);

impl RandomFailure {
    /// True once the source failed to fill a request, for good.
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.0.get()
    }
}

impl FailClosedRandom {
    /// Wraps `rng` and returns the handle that reports its failure.
    #[must_use]
    pub fn new(rng: Box<dyn Random>) -> (Self, RandomFailure) {
        let failed = Rc::new(Cell::new(false));
        (Self::with_flag(rng, failed.clone()), RandomFailure(failed))
    }

    fn with_flag(rng: Box<dyn Random>, failed: Rc<Cell<bool>>) -> Self {
        Self { rng, failed }
    }
}

impl tls12::Random for FailClosedRandom {
    fn fill(&mut self, out: &mut [u8]) {
        if self.failed.get() || self.rng.fill(out).is_err() {
            // Nobody who checks `RandomFailure` uses these octets; the front end discards them.
            ct::zeroize(out);
            self.failed.set(true);
        }
    }
}

// ---- configuration ----------------------------------------------------------------------------------------------

/// A protocol version the client can speak (the same type as [`crate::auth::ProtocolVersion`]).
pub use crate::auth::ProtocolVersion;

/// The extended main secret policy (RFC 7627, renamed by RFC 9846 Appendix D); it concerns TLS 1.2 only, TLS 1.3's key
/// schedule always covers the transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ExtendedMainSecret {
    /// Offer it and abort a TLS 1.2 handshake whose server does not agree (the default).
    #[default]
    Required,
    /// Offer it and accept a server that does not agree: the classic derivation is then used, and
    /// [`Client::extended_main_secret`] reports `Some(false)`.
    OfferedAndTolerated,
    /// Do not offer it. A server that answers it anyway is refused (`unsupported_extension`).
    Off,
}

/// Why a [`ConfigBuilder`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The lowest acceptable version is above the highest.
    FloorAboveCeiling,
    /// No cipher suite listed at all.
    NoCipherSuite,
    /// A cipher suite code point this crate does not implement.
    UnknownCipherSuite(u16),
    /// The same cipher suite twice.
    DuplicateCipherSuite(u16),
    /// A TLS 1.3 suite is listed but the ceiling is TLS 1.2, which cannot use it.
    Tls13SuiteBelowCeiling(u16),
    /// A TLS 1.2 suite is listed but the floor is TLS 1.3, which cannot use it.
    Tls12SuiteAboveFloor(u16),
    /// A version inside the range has no cipher suite in the list.
    NoSuiteForVersion(ProtocolVersion),
    /// An RSA key transport suite is listed without [`ConfigBuilder::allow_rsa_key_transport`] (decision D9).
    RsaKeyTransportWithoutFlag(u16),
    /// No group listed.
    NoGroup,
    /// A group this crate has no key exchange for.
    UnsupportedGroup(u16),
    /// The same group twice.
    DuplicateGroup(u16),
    /// No signature scheme listed.
    NoSignatureScheme,
    /// A server name that is empty, longer than 255 octets, not ASCII, has a trailing dot or a control character.
    InvalidServerName,
    /// An ALPN protocol name that is empty or longer than 255 octets, or a list too long for the extension.
    InvalidAlpnProtocol,
}

impl ConfigError {
    /// A fixed description.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FloorAboveCeiling => "the lowest version is above the highest",
            Self::NoCipherSuite => "no cipher suite listed",
            Self::UnknownCipherSuite(_) => "unknown cipher suite",
            Self::DuplicateCipherSuite(_) => "duplicate cipher suite",
            Self::Tls13SuiteBelowCeiling(_) => {
                "TLS 1.3 cipher suite listed but the ceiling is TLS 1.2"
            }
            Self::Tls12SuiteAboveFloor(_) => "TLS 1.2 cipher suite listed but the floor is TLS 1.3",
            Self::NoSuiteForVersion(ProtocolVersion::Tls12) => {
                "the range includes TLS 1.2 but no TLS 1.2 cipher suite is listed"
            }
            Self::NoSuiteForVersion(ProtocolVersion::Tls13) => {
                "the range includes TLS 1.3 but no TLS 1.3 cipher suite is listed"
            }
            Self::RsaKeyTransportWithoutFlag(_) => {
                "RSA key transport suite without the explicit flag"
            }
            Self::NoGroup => "no group listed",
            Self::UnsupportedGroup(_) => "unsupported group",
            Self::DuplicateGroup(_) => "duplicate group",
            Self::NoSignatureScheme => "no signature scheme listed",
            Self::InvalidServerName => "invalid server name",
            Self::InvalidAlpnProtocol => "invalid ALPN protocol name",
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCipherSuite(c)
            | Self::DuplicateCipherSuite(c)
            | Self::Tls13SuiteBelowCeiling(c)
            | Self::Tls12SuiteAboveFloor(c)
            | Self::RsaKeyTransportWithoutFlag(c)
            | Self::UnsupportedGroup(c)
            | Self::DuplicateGroup(c) => write!(f, "{} ({c:#06x})", self.as_str()),
            _ => f.write_str(self.as_str()),
        }
    }
}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Self::Invalid(e.as_str())
    }
}

/// The TLS 1.3 suites this crate implements.
const SUITES_13: [u16; 3] = [0x1301, 0x1302, 0x1303];

fn suite_is_13(code: u16) -> bool {
    tls13::CipherSuite(code).hash().is_some()
}

/// Everything a connection offers and requires, as one value. Build it with [`Config::builder`]; the only way to
/// get a `Config` is [`ConfigBuilder::build`], which refuses invalid combinations.
#[derive(Clone, Debug)]
pub struct Config {
    floor: ProtocolVersion,
    ceiling: ProtocolVersion,
    cipher_suites: Vec<u16>,
    groups: Vec<u16>,
    signature_schemes: Vec<u16>,
    server_name: Option<String>,
    alpn: Vec<Vec<u8>>,
    ems: ExtendedMainSecret,
    allow_rsa_key_transport: bool,
    resumption: bool,
    middlebox_compatibility: bool,
    record_version_policy: RecordVersionPolicy,
}

/// The settings of a [`Config`] before validation. [`ConfigBuilder::default`] is the safe default: TLS 1.2 to TLS 1.3,
/// the AEAD suites, X25519, P-256 and P-384, extended main secret required, no RSA key transport, no resumption, no
/// server name, no ALPN. The fields are public so a caller can widen the offer for a legacy peer without a library
/// change; [`ConfigBuilder::build`] checks the result.
#[derive(Clone, Debug)]
pub struct ConfigBuilder {
    /// The lowest version accepted.
    pub floor: ProtocolVersion,
    /// The highest version offered.
    pub ceiling: ProtocolVersion,
    /// Cipher suite code points in preference order, TLS 1.3 and TLS 1.2 ones together.
    pub cipher_suites: Vec<u16>,
    /// `supported_groups` code points in preference order; the first gets the key share of the first `ClientHello`.
    pub groups: Vec<u16>,
    /// `signature_algorithms` in preference order; one list for both versions.
    pub signature_schemes: Vec<SignatureScheme>,
    /// The name of the server. Handed to the Authenticator; sent in `server_name` unless it is an IP literal.
    pub server_name: Option<String>,
    /// ALPN protocol names in preference order; the extension is sent only when this is not empty.
    pub alpn: Vec<Vec<u8>>,
    /// The extended main secret policy.
    pub extended_main_secret: ExtendedMainSecret,
    /// Permit TLS 1.2 RSA key transport suites in `cipher_suites` (decision D9).
    pub allow_rsa_key_transport: bool,
    /// Resumption by session id or ticket. Reserved: it enables nothing yet.
    pub resumption: bool,
    /// Middlebox compatibility mode (RFC 9846 Appendix E.4): a random 32-octet legacy session id and the dummy
    /// `ChangeCipherSpec`. Off by default.
    pub middlebox_compatibility: bool,
    /// How strictly the version field of every record the server sends is checked (default
    /// [`RecordVersionPolicy::Strict`]; `docs/notes/record-version.md` has the accepted values per state and the
    /// interoperability risk of `Strict`; `Lenient` ignores the minor octet).
    pub record_version_policy: RecordVersionPolicy,
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        let t13 = tls13::Config::default();
        let mut suites: Vec<u16> = t13.cipher_suites.iter().map(|s| s.0).collect();
        suites.extend(tls12::Config::default().cipher_suites.iter().map(|s| s.0));
        Self {
            floor: ProtocolVersion::Tls12,
            ceiling: ProtocolVersion::Tls13,
            cipher_suites: suites,
            groups: vec![X25519, SECP256R1, SECP384R1],
            signature_schemes: t13
                .signature_algorithms
                .iter()
                .map(|s| SignatureScheme(*s))
                .collect(),
            server_name: None,
            alpn: Vec::new(),
            extended_main_secret: ExtendedMainSecret::Required,
            allow_rsa_key_transport: false,
            resumption: false,
            middlebox_compatibility: false,
            record_version_policy: RecordVersionPolicy::Strict,
        }
    }
}

/// Whether `name` is an IPv4 dotted quad or contains a colon (an IPv6 literal, bracketed or not).
fn is_ip_literal(name: &str) -> bool {
    if name.contains(':') {
        return true;
    }
    let mut parts = 0;
    for p in name.split('.') {
        parts += 1;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u16>().map_or(true, |v| v > 255) {
            return false;
        }
    }
    parts == 4
}

impl ConfigBuilder {
    /// Validates and freezes the settings.
    ///
    /// # Errors
    ///
    /// The first [`ConfigError`] found: version range, then suites, groups, schemes, name, ALPN.
    pub fn build(self) -> core::result::Result<Config, ConfigError> {
        if self.floor > self.ceiling {
            return Err(ConfigError::FloorAboveCeiling);
        }
        if self.cipher_suites.is_empty() {
            return Err(ConfigError::NoCipherSuite);
        }
        let (mut any13, mut any12) = (false, false);
        for (i, &s) in self.cipher_suites.iter().enumerate() {
            if self.cipher_suites[..i].contains(&s) {
                return Err(ConfigError::DuplicateCipherSuite(s));
            }
            if suite_is_13(s) {
                if self.ceiling < ProtocolVersion::Tls13 {
                    return Err(ConfigError::Tls13SuiteBelowCeiling(s));
                }
                any13 = true;
            } else if let Some(p) = msg::CipherSuite(s).params() {
                if self.floor > ProtocolVersion::Tls12 {
                    return Err(ConfigError::Tls12SuiteAboveFloor(s));
                }
                if p.kx == KeyExchange::Rsa && !self.allow_rsa_key_transport {
                    return Err(ConfigError::RsaKeyTransportWithoutFlag(s));
                }
                any12 = true;
            } else {
                return Err(ConfigError::UnknownCipherSuite(s));
            }
        }
        if self.ceiling >= ProtocolVersion::Tls13 && !any13 {
            return Err(ConfigError::NoSuiteForVersion(ProtocolVersion::Tls13));
        }
        if self.floor <= ProtocolVersion::Tls12 && !any12 {
            return Err(ConfigError::NoSuiteForVersion(ProtocolVersion::Tls12));
        }
        if self.groups.is_empty() {
            return Err(ConfigError::NoGroup);
        }
        for (i, &g) in self.groups.iter().enumerate() {
            if ![X25519, SECP256R1, SECP384R1].contains(&g) {
                return Err(ConfigError::UnsupportedGroup(g));
            }
            if self.groups[..i].contains(&g) {
                return Err(ConfigError::DuplicateGroup(g));
            }
        }
        if self.signature_schemes.is_empty() {
            return Err(ConfigError::NoSignatureScheme);
        }
        if let Some(n) = &self.server_name {
            let bad = n.is_empty()
                || n.len() > 255
                || !n.is_ascii()
                || n.ends_with('.')
                || n.bytes().any(|b| b <= b' ' || b == 0x7f);
            if bad {
                return Err(ConfigError::InvalidServerName);
            }
        }
        let mut total = 0usize;
        for p in &self.alpn {
            if p.is_empty() || p.len() > 255 {
                return Err(ConfigError::InvalidAlpnProtocol);
            }
            total += 1 + p.len();
        }
        if total > 0xffff {
            return Err(ConfigError::InvalidAlpnProtocol);
        }
        Ok(Config {
            floor: self.floor,
            ceiling: self.ceiling,
            cipher_suites: self.cipher_suites,
            groups: self.groups,
            signature_schemes: self.signature_schemes.iter().map(|s| s.0).collect(),
            server_name: self.server_name,
            alpn: self.alpn,
            ems: self.extended_main_secret,
            allow_rsa_key_transport: self.allow_rsa_key_transport,
            resumption: self.resumption,
            middlebox_compatibility: self.middlebox_compatibility,
            record_version_policy: self.record_version_policy,
        })
    }
}

impl Config {
    /// The default settings, to be changed and then built.
    #[must_use]
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// The lowest version accepted.
    #[must_use]
    pub const fn floor(&self) -> ProtocolVersion {
        self.floor
    }

    /// The highest version offered.
    #[must_use]
    pub const fn ceiling(&self) -> ProtocolVersion {
        self.ceiling
    }

    /// The offered cipher suites, in order.
    #[must_use]
    pub fn cipher_suites(&self) -> &[u16] {
        &self.cipher_suites
    }

    /// The extended main secret policy.
    #[must_use]
    pub const fn extended_main_secret(&self) -> ExtendedMainSecret {
        self.ems
    }

    /// Whether the resumption flag is set (it enables nothing yet).
    #[must_use]
    pub const fn resumption(&self) -> bool {
        self.resumption
    }

    /// The name the `server_name` extension carries: `None` without a name or for an IP literal.
    #[must_use]
    pub fn sni_name(&self) -> Option<&str> {
        self.server_name.as_deref().filter(|n| !is_ip_literal(n))
    }

    /// The record version policy.
    #[must_use]
    pub const fn record_version_policy(&self) -> RecordVersionPolicy {
        self.record_version_policy
    }

    fn suites_13(&self) -> Vec<tls13::CipherSuite> {
        self.cipher_suites
            .iter()
            .filter(|s| SUITES_13.contains(s))
            .map(|s| tls13::CipherSuite(*s))
            .collect()
    }

    fn suites_12(&self) -> Vec<msg::CipherSuite> {
        self.cipher_suites
            .iter()
            .filter(|s| !SUITES_13.contains(s))
            .map(|s| msg::CipherSuite(*s))
            .collect()
    }

    fn any_ecdhe_12(&self) -> bool {
        self.suites_12()
            .iter()
            .filter_map(|s| s.params())
            .any(|p| p.kx != KeyExchange::Rsa)
    }

    fn alpn_data(&self) -> Option<Vec<u8>> {
        if self.alpn.is_empty() {
            return None;
        }
        let mut w = Writer::new();
        w.vec16(|w| {
            for p in &self.alpn {
                w.vec8(|w| {
                    w.bytes(p);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .ok()?;
        Some(w.into_vec())
    }

    fn tls12_config(&self, session_id: &[u8]) -> tls12::Config {
        tls12::Config {
            server_name: self.server_name.clone(),
            cipher_suites: self.suites_12(),
            groups: self.groups.iter().map(|g| msg::NamedGroup(*g)).collect(),
            signature_schemes: self
                .signature_schemes
                .iter()
                .map(|s| SignatureScheme(*s))
                .collect(),
            session_id: session_id.to_vec(),
            allow_rsa_key_transport: self.allow_rsa_key_transport,
            require_extended_master_secret: self.ems == ExtendedMainSecret::Required,
            tls13_capable: self.ceiling >= ProtocolVersion::Tls13,
        }
    }

    fn tls12_offered(&self) -> Offered {
        Offered {
            extended_master_secret: self.ems != ExtendedMainSecret::Off,
            extensions: if self.alpn.is_empty() {
                Vec::new()
            } else {
                vec![ALPN]
            },
        }
    }
}

// ---- events -----------------------------------------------------------------------------------------------------

/// What a [`Client`] reports, whatever version was negotiated.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// Decrypted application data from the server.
    ApplicationData(Vec<u8>),
    /// The server's `close_notify`: no more data will arrive.
    PeerClosed,
    /// The server sent a fatal alert (reported by the TLS 1.3 engine; the TLS 1.2 engine reports it only as the error
    /// of [`Client::handle_input`]).
    AlertReceived(Alert),
    /// The Authenticator answered `Verdict::Defer`: the engine waits, sending nothing, until
    /// [`Client::resolve_authentication`] or [`Client::abort_with_alert`].
    AuthenticationNeeded,
    /// The transport ended ([`Client::transport_closed`]) without the server's `close_notify`: never a clean close.
    TruncatedClose,
    /// A fatal alert, or the refusal of a HelloRequest, was queued for the server.
    AlertSent(Alert),
}

impl fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::PeerClosed => f.write_str("PeerClosed"),
            Self::AlertReceived(a) => f.debug_tuple("AlertReceived").field(a).finish(),
            Self::AuthenticationNeeded => f.write_str("AuthenticationNeeded"),
            Self::TruncatedClose => f.write_str("TruncatedClose"),
            Self::AlertSent(a) => f.debug_tuple("AlertSent").field(a).finish(),
        }
    }
}

// ---- the client -------------------------------------------------------------------------------------------------

enum Inner<A: Authenticator> {
    Tls13(Box<tls13::Client<A>>),
    Tls12(Box<tls12::Client<A>>),
    Failed,
}

/// What is kept until the first server message shows which engine continues.
struct Undecided {
    /// The `ClientHello` handshake message as sent.
    hello: Vec<u8>,
    /// Every octet received so far.
    buf: Vec<u8>,
    rng: Box<dyn Random>,
    config: Config,
    session_id: Vec<u8>,
}

enum Choice {
    NeedMore,
    Tls13,
    Tls12,
}

/// A TLS client for TLS 1.3 and TLS 1.2 behind one interface. See the module documentation.
pub struct Client<A: Authenticator> {
    inner: Inner<A>,
    undecided: Option<Box<Undecided>>,
    out: Vec<u8>,
    rng_failed: Rc<Cell<bool>>,
}

impl<A: Authenticator> fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match (&self.inner, &self.undecided) {
            (Inner::Failed, _) => "failed",
            (_, Some(_)) => "awaiting ServerHello",
            (Inner::Tls13(_), None) => "TLS 1.3",
            (Inner::Tls12(_), None) => "TLS 1.2",
        };
        write!(f, "tls::Client({state}, secrets redacted)")
    }
}

/// A ClientHello message from the one record the TLS 1.3 client queued.
fn hello_from_record(record: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(record);
    if r.u8()? != 22 {
        return Err(Error::Invalid("first record is not a handshake record"));
    }
    r.u16()?;
    let body = r.vec16()?;
    r.finish()?;
    Ok(body.peek_rest().to_vec())
}

fn plaintext_alert(alert: Alert) -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, alert.to_u8()]
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection and queues the `ClientHello`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the random source fails (nothing is queued), or the engine's refusal of a
    /// combination it cannot honour.
    pub fn new(config: Config, mut rng: Box<dyn Random>, auth: A) -> Result<Self> {
        let rng_failed = Rc::new(Cell::new(false));
        if config.ceiling < ProtocolVersion::Tls13 {
            return Self::new_tls12_only(&config, rng, auth, rng_failed);
        }
        let random: [u8; 32] = draw(&mut *rng)?;
        let session_id = if config.middlebox_compatibility {
            draw::<32>(&mut *rng)?.to_vec()
        } else {
            Vec::new()
        };
        let inputs = Self::draw_inputs(&config, random, &session_id, &mut *rng)?;
        let legacy = if config.floor <= ProtocolVersion::Tls12 {
            LegacyOffer {
                cipher_suites: config.suites_12().iter().map(|s| s.0).collect(),
            }
        } else {
            LegacyOffer::default()
        };
        let mut extensions = Vec::new();
        if config.sni_name().is_some() {
            extensions.push(ClientExtension::ServerName);
        }
        extensions.extend([
            ClientExtension::SupportedGroups,
            ClientExtension::KeyShare,
            ClientExtension::SupportedVersions,
            ClientExtension::SignatureAlgorithms,
            ClientExtension::Cookie,
        ]);
        if config.floor <= ProtocolVersion::Tls12 {
            if config.ems != ExtendedMainSecret::Off {
                extensions.push(ClientExtension::Raw {
                    typ: extension_type::EXTENDED_MASTER_SECRET,
                    data: Vec::new(),
                });
            }
            extensions.push(ClientExtension::Raw {
                typ: extension_type::RENEGOTIATION_INFO,
                data: vec![0],
            });
            if config.any_ecdhe_12() {
                extensions.push(ClientExtension::Raw {
                    typ: extension_type::EC_POINT_FORMATS,
                    data: vec![1, 0],
                });
            }
        }
        if let Some(data) = config.alpn_data() {
            extensions.push(ClientExtension::Raw { typ: ALPN, data });
        }
        let cfg13 = tls13::Config {
            server_name: config.server_name.clone(),
            cipher_suites: config.suites_13(),
            supported_groups: config.groups.clone(),
            key_share_groups: vec![tls13::NamedGroup(config.groups[0])],
            signature_algorithms: config.signature_schemes.clone(),
            extensions,
            compatibility_mode: config.middlebox_compatibility,
            certificate_request: tls13::CertificateRequestPolicy::SendEmptyCertificate,
        };
        let mut c13 = tls13::Client::new_combined(cfg13, inputs, auth, legacy)?;
        c13.set_record_version_policy(config.record_version_policy);
        let out = c13.take_output();
        let undecided = if config.floor <= ProtocolVersion::Tls12 {
            Some(Box::new(Undecided {
                hello: hello_from_record(&out)?,
                buf: Vec::new(),
                rng,
                config,
                session_id,
            }))
        } else {
            None
        };
        Ok(Self {
            inner: Inner::Tls13(Box::new(c13)),
            undecided,
            out,
            rng_failed,
        })
    }

    fn draw_inputs(
        config: &Config,
        random: [u8; 32],
        session_id: &[u8],
        rng: &mut dyn Random,
    ) -> Result<ClientInputs> {
        let mut inputs = ClientInputs {
            random,
            legacy_session_id: session_id.to_vec(),
            x25519_secret: None,
            p256_secret: None,
            p384_secret: None,
        };
        for &g in &config.groups {
            match draw_group_secret(rng, g)? {
                GroupSecret::X25519(k) => inputs.x25519_secret = Some(k),
                GroupSecret::P256(k) => inputs.p256_secret = Some(k),
                GroupSecret::P384(k) => inputs.p384_secret = Some(k),
            }
        }
        Ok(inputs)
    }

    fn new_tls12_only(
        config: &Config,
        mut rng: Box<dyn Random>,
        auth: A,
        rng_failed: Rc<Cell<bool>>,
    ) -> Result<Self> {
        let random: [u8; 32] = draw(&mut *rng)?;
        let hello = Self::encode_tls12_hello(config, &random)?;
        let engine_rng = Box::new(FailClosedRandom::with_flag(rng, rng_failed.clone()));
        let mut c12 = tls12::Client::continue_after_client_hello(
            config.tls12_config(&[]),
            config.tls12_offered(),
            engine_rng,
            auth,
            &hello,
        )?;
        c12.set_record_version_policy(config.record_version_policy);
        let mut out = Vec::new();
        crate::record::Tls12Sender::new().write(
            crate::record::ContentType::Handshake,
            &hello,
            &mut out,
        )?;
        Ok(Self {
            inner: Inner::Tls12(Box::new(c12)),
            undecided: None,
            out,
            rng_failed,
        })
    }

    /// The ClientHello of a client whose ceiling is TLS 1.2 (RFC 5246 section 7.4.1.2 and the extensions of RFC 6066
    /// section 3, RFC 7301 section 3.1, RFC 7627 section 5.1, RFC 5746 section 3.2, RFC 8422 section 5.1).
    fn encode_tls12_hello(config: &Config, random: &[u8; 32]) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u16(msg::TLS12_VERSION);
        w.bytes(random);
        w.vec8(|_| Ok(()))?;
        w.vec16(|w| {
            for s in &config.cipher_suites {
                w.u16(*s);
            }
            Ok(())
        })?;
        w.vec8(|w| {
            w.u8(0);
            Ok(())
        })?;
        w.vec16(|w| {
            if let Some(name) = config.sni_name() {
                w.u16(extension_type::SERVER_NAME);
                w.vec16(|w| {
                    w.vec16(|w| {
                        w.u8(0);
                        w.vec16(|w| {
                            w.bytes(name.as_bytes());
                            Ok(())
                        })
                    })
                })?;
            }
            if config.ems != ExtendedMainSecret::Off {
                w.u16(extension_type::EXTENDED_MASTER_SECRET);
                w.u16(0);
            }
            w.u16(extension_type::RENEGOTIATION_INFO);
            w.vec16(|w| w.vec8(|_| Ok(())))?;
            if config.any_ecdhe_12() {
                w.u16(extension_type::SUPPORTED_GROUPS);
                w.vec16(|w| {
                    w.vec16(|w| {
                        for g in &config.groups {
                            w.u16(*g);
                        }
                        Ok(())
                    })
                })?;
                w.u16(extension_type::EC_POINT_FORMATS);
                w.vec16(|w| {
                    w.vec8(|w| {
                        w.u8(0);
                        Ok(())
                    })
                })?;
            }
            w.u16(extension_type::SIGNATURE_ALGORITHMS);
            w.vec16(|w| {
                w.vec16(|w| {
                    for s in &config.signature_schemes {
                        w.u16(*s);
                    }
                    Ok(())
                })
            })?;
            if let Some(data) = config.alpn_data() {
                w.u16(ALPN);
                w.vec16(|w| {
                    w.bytes(&data);
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        msg::encode_handshake(handshake_type::CLIENT_HELLO, w.as_slice())
    }

    // ---- looking at the first server message ----

    /// Reads just enough of `buf` to see what the first handshake message is, without interpreting it: a
    /// `ServerHello` without `supported_versions` is a TLS 1.2 (or older) answer; everything else, including a record
    /// that is not a handshake record or does not parse, goes to the TLS 1.3 engine, which owns the alerts.
    fn classify(buf: &[u8]) -> Choice {
        let mut pos = 0;
        let mut hs: Vec<u8> = Vec::new();
        loop {
            let rest = &buf[pos..];
            let Some(h) = rest.get(..5) else {
                return Choice::NeedMore;
            };
            let typ = h[0];
            let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
            if typ != 22 || len > 16384 + 256 {
                return Choice::Tls13;
            }
            if rest.len() < 5 + len {
                return Choice::NeedMore;
            }
            hs.extend_from_slice(&rest[5..5 + len]);
            pos += 5 + len;
            if hs.len() >= 4 {
                let need = 4
                    + ((usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]));
                if need > 1 << 16 {
                    return Choice::Tls13;
                }
                if hs.len() >= need {
                    return Self::classify_message(&hs[..need]);
                }
            }
        }
    }

    fn classify_message(m: &[u8]) -> Choice {
        if m[0] != handshake_type::SERVER_HELLO {
            return Choice::Tls13;
        }
        let parsed = (|| -> Result<bool> {
            let mut r = Reader::new(&m[4..]);
            r.u16()?;
            r.take(32)?;
            r.vec8()?;
            r.u16()?;
            r.u8()?;
            if r.remaining() == 0 {
                return Ok(false);
            }
            let mut exts = r.vec16()?;
            r.finish()?;
            while exts.remaining() > 0 {
                let t = exts.u16()?;
                exts.vec16()?;
                if t == SUPPORTED_VERSIONS {
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        match parsed {
            Ok(false) => Choice::Tls12,
            Ok(true) | Err(_) => Choice::Tls13,
        }
    }

    // ---- the common interface ----

    /// The octets to send, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        let mut o = core::mem::take(&mut self.out);
        match &mut self.inner {
            Inner::Tls13(c) => o.extend_from_slice(&c.take_output()),
            Inner::Tls12(c) => o.extend_from_slice(&c.take_output()),
            Inner::Failed => {}
        }
        o
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        match &mut self.inner {
            Inner::Tls13(c) => c.poll_event().map(|e| match e {
                tls13::Event::HandshakeComplete => Event::HandshakeComplete,
                tls13::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls13::Event::PeerClosed => Event::PeerClosed,
                tls13::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls13::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls13::Event::TruncatedClose => Event::TruncatedClose,
                tls13::Event::AlertSent(a) => Event::AlertSent(a),
            }),
            Inner::Tls12(c) => c.poll_event().map(|e| match e {
                tls12::Event::HandshakeComplete => Event::HandshakeComplete,
                tls12::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls12::Event::Closed => Event::PeerClosed,
                tls12::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls12::Event::TruncatedClose => Event::TruncatedClose,
                tls12::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls12::Event::AlertSent(a) => Event::AlertSent(a),
            }),
            Inner::Failed => None,
        }
    }

    /// Consumes octets from the server: any amount, split anywhere.
    ///
    /// # Errors
    ///
    /// Any protocol, record or Authenticator failure, as the engine reports it; the fatal alert, if one is to be
    /// sent, is already in [`Client::take_output`]. Also [`Error::Invalid`] when the random source failed while the
    /// TLS 1.2 engine needed it (see the module documentation).
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        if matches!(self.inner, Inner::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        let Some(mut u) = self.undecided.take() else {
            return self.forward(data);
        };
        u.buf.extend_from_slice(data);
        match Self::classify(&u.buf) {
            Choice::NeedMore => {
                self.undecided = Some(u);
                Ok(())
            }
            Choice::Tls13 => self.forward(&u.buf),
            Choice::Tls12 => {
                let Undecided {
                    hello,
                    buf,
                    rng,
                    config,
                    session_id,
                } = *u;
                let Inner::Tls13(c13) = core::mem::replace(&mut self.inner, Inner::Failed) else {
                    return Err(Error::Invalid("connection is closed"));
                };
                let auth = (*c13).into_authenticator();
                let engine_rng =
                    Box::new(FailClosedRandom::with_flag(rng, self.rng_failed.clone()));
                let mut c12 = tls12::Client::continue_after_client_hello(
                    config.tls12_config(&session_id),
                    config.tls12_offered(),
                    engine_rng,
                    auth,
                    &hello,
                )?;
                c12.set_record_version_policy(config.record_version_policy);
                self.inner = Inner::Tls12(Box::new(c12));
                self.forward(&buf)
            }
        }
    }

    fn forward(&mut self, data: &[u8]) -> Result<()> {
        let r = match &mut self.inner {
            Inner::Tls13(c) => c.handle_input(data),
            Inner::Tls12(c) => c.handle_input(data),
            Inner::Failed => return Err(Error::Invalid("connection is closed")),
        };
        if self.rng_failed.get() {
            // Whatever the engine did with the failed draw never leaves: drop it and its output, say so.
            self.inner = Inner::Failed;
            self.out
                .extend_from_slice(&plaintext_alert(Alert::InternalError));
            return Err(Error::Invalid("random source failed"));
        }
        r
    }

    /// Supplies the verdict of a deferred authentication ([`Event::AuthenticationNeeded`]).
    ///
    /// # Errors
    ///
    /// As the engine's `resolve_authentication`: no verdict pending, or the connection is over.
    pub fn resolve_authentication(&mut self, verdict: crate::auth::Verdict) -> Result<()> {
        match &mut self.inner {
            Inner::Tls13(c) => c.resolve_authentication(verdict),
            Inner::Tls12(c) => c.resolve_authentication(verdict),
            Inner::Failed => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Ends the connection with a fatal alert of the caller's choosing.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn abort_with_alert(&mut self, alert: Alert) -> Result<()> {
        match &mut self.inner {
            Inner::Tls13(c) => c.abort_with_alert(alert),
            Inner::Tls12(c) => c.abort_with_alert(alert),
            Inner::Failed => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Tells the client the transport ended; without a `close_notify` that is [`Event::TruncatedClose`].
    pub fn transport_closed(&mut self) {
        match &mut self.inner {
            Inner::Tls13(c) => c.transport_closed(),
            Inner::Tls12(c) => c.transport_closed(),
            Inner::Failed => {}
        }
    }

    /// Sends application data, fragmented as the record layer needs; a write that fits one record is one record.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.undecided.is_some() {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        match &mut self.inner {
            Inner::Tls13(c) => c.send_application_data(data),
            Inner::Tls12(c) => c.send_application_data(data),
            Inner::Failed => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Closes: queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        self.undecided = None;
        match &mut self.inner {
            Inner::Tls13(c) => {
                c.close();
                Ok(())
            }
            Inner::Tls12(c) => c.close(),
            Inner::Failed => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The negotiated version, once the `ServerHello` has chosen one.
    #[must_use]
    pub fn version(&self) -> Option<ProtocolVersion> {
        if self.undecided.is_some() {
            return None;
        }
        match self.inner {
            Inner::Tls13(_) => Some(ProtocolVersion::Tls13),
            Inner::Tls12(_) => Some(ProtocolVersion::Tls12),
            Inner::Failed => None,
        }
    }

    /// The negotiated cipher suite code point, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().cipher_suite().map(|s| s.0),
            Inner::Tls12(c) => c.handshake().cipher_suite().map(|s| s.0),
            Inner::Failed => None,
        }
    }

    /// Whether the extended main secret is in effect, once the handshake is complete: `Some(true)` for TLS 1.3 (its
    /// key schedule always covers the transcript) and for a TLS 1.2 handshake that agreed to it, `Some(false)` for a
    /// TLS 1.2 handshake with the classic derivation (policy [`ExtendedMainSecret::OfferedAndTolerated`] or `Off`),
    /// `None` before that.
    #[must_use]
    pub fn extended_main_secret(&self) -> Option<bool> {
        if !self.is_established() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(_) => Some(true),
            Inner::Tls12(c) => Some(c.handshake().extended_master_secret()),
            Inner::Failed => None,
        }
    }

    /// The protocol the server selected in ALPN, when the caller listed protocols and the server answered one.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let list: &[(u16, Vec<u8>)] = match &self.inner {
            Inner::Tls13(c) => c.handshake().server_extensions(),
            Inner::Tls12(c) => c.handshake().server_extensions(),
            Inner::Failed => return None,
        };
        let (_, data) = list.iter().find(|(t, _)| *t == ALPN)?;
        let mut r = Reader::new(data);
        let names = r.vec16().ok()?;
        r.finish().ok()?;
        let mut names = names;
        let name = names.vec8().ok()?;
        (names.remaining() == 0).then(|| name.peek_rest().to_vec())
    }

    /// The server's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first; the crate parses
    /// none of it), the same value the engine under this client reports. Empty until the server's `Certificate`
    /// message has been accepted, so it is also available while a deferred verdict is pending
    /// ([`Event::AuthenticationNeeded`], answered by [`Client::resolve_authentication`]). A resumed TLS 1.3
    /// handshake has no `Certificate`, so the chain stays empty. What the engines keep after a failed handshake
    /// differs (TLS 1.3 clears it), so an Authenticator that wants the chain of a handshake that failed records it
    /// itself.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.inner {
            Inner::Tls13(c) => c.peer_certificates(),
            Inner::Tls12(c) => c.peer_certificates(),
            Inner::Failed => &[],
        }
    }

    /// The TLS 1.3 secrets derived so far (a view whose `Debug` redacts), `None` for a TLS 1.2 connection or before
    /// the `ServerHello` chose a version. They are keys: for a key-log file the caller asked for and nothing else.
    #[must_use]
    pub fn tls13_secrets(&self) -> Option<&tls13::Secrets> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => Some(c.handshake().secrets()),
            _ => None,
        }
    }

    /// The TLS 1.2 main secret, once derived (see [`tls12::Handshake::main_secret`]); `None` for TLS 1.3.
    #[must_use]
    pub fn tls12_main_secret(&self) -> Option<&[u8]> {
        match &self.inner {
            Inner::Tls12(c) if self.undecided.is_none() => c.handshake().main_secret(),
            _ => None,
        }
    }

    /// The caller's Authenticator.
    #[must_use]
    pub fn authenticator(&self) -> Option<&A> {
        match &self.inner {
            Inner::Tls13(c) => Some(c.handshake().authenticator()),
            Inner::Tls12(c) => Some(c.authenticator()),
            Inner::Failed => None,
        }
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_connected(),
            Inner::Tls12(c) => c.is_established(),
            Inner::Failed => false,
        }
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_dead() || c.handshake().peer_closed(),
            Inner::Tls12(c) => c.is_closed(),
            Inner::Failed => true,
        }
    }
}
