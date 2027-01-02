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
//! # Resumption
//!
//! Off unless the caller asks, per connection: [`ConfigBuilder::resumption`] (default `false`) together with a
//! [`SessionStoreHandle`] ([`ConfigBuilder::session_store`]) and a server name, and the connection is started with
//! [`Client::new_at`], which supplies the clock. The one `ClientHello` then offers the stored TLS 1.3 ticket for the
//! name (single use, `psk_dhe_ke`) and the stored TLS 1.2 session (by id or ticket), and asks for new tickets; the
//! `ServerHello` decides which version resumes, or that a full handshake follows. With legacy TLS allowed, a stored
//! TLS 1.0 or 1.1 session is offered by id too when no TLS 1.2 session is (the hello carries one id); in a hello that
//! also serves TLS 1.2 or later only a session with the extended main secret is (`tls10`, "Resumption"). What a handshake produces is
//! kept in the store by [`Client::handle_input`]. `docs/notes/tls-facade2.md` has the design and the tests.
//!
//! # Not built here
//!
//! The `server_name` extension is not sent for an IP literal (RFC 6066 section 3: literal addresses are not permitted
//! in `HostName`), but the name is still given to the [`Authenticator`], which is where an address is matched against
//! a certificate. `tls-unique` has no entry here: it needs the first `Finished`, which the TLS 1.2 engine does not
//! expose (see [`crate::exporter::tls_unique`] for the function over a value you hold).
//!
//! The doc-comment protocol names are code points and message names, not code.
#![allow(clippy::doc_markdown)]

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub use crate::auth::CertificateRequestPolicy;
use crate::auth::{
    Authenticator, CertificateType, ClientCredential, SignatureScheme, tls13_only_scheme,
};
use crate::error::{Alert, Error, Result};
use crate::exporter::{self, CertSignatureHash};
use crate::hash::Digest;
use crate::keylog::KeyLog;
use crate::record::{MAX_PLAINTEXT_LEN, RecordVersionPolicy};
use crate::resume::{ExternalPsk, Policy12, PskKind, SessionStore};
use crate::tls10;
use crate::tls12::{self, Offered, Resume12, ResumePlan, resume_plan};
use crate::tls12_msg::{
    self as msg, KeyExchange, MaxFragmentLength, extension_type, handshake_type,
};
use crate::tls13::{self, ClientExtension, ClientInputs, EarlyDataStatus, LegacyOffer};
use crate::tls13_kem::KemGroup;
use crate::wire::{Reader, Writer};
use crate::{ct, ffdhe, p256, p384, p521};
use crate::{
    tls12_server, tls12_server_resume::Resumption12, tls13_server,
    tls13_server_resume::Resumption13,
};

/// `application_layer_protocol_negotiation` (RFC 7301 section 3.1, read).
const ALPN: u16 = 16;
/// `supported_versions` as an extension type.
const SUPPORTED_VERSIONS: u16 = extension_type::SUPPORTED_VERSIONS;
/// `session_ticket` (RFC 5077 section 3.2, as read for `resume12.md`).
const SESSION_TICKET: u16 = 35;
/// `signed_certificate_timestamp` (IANA TLS ExtensionType Values, value 18; RFC 6962 section 3.3.1, read).
const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 18;

const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;
const X448: u16 = 0x001e;

/// A group only TLS 1.3 defines: an RFC 7919 finite-field group, or an ML-KEM group (pure, `draft-ietf-tls-mlkem`, or
/// hybrid, RFC 10024). TLS 1.2 never offers one, and the facade never lists one unless the caller does.
fn tls13_only_group(g: u16) -> bool {
    ffdhe::Group::from_code_point(g).is_some() || KemGroup::from_code_point(g).is_some()
}

// ---- randomness -------------------------------------------------------------------------------------------------

pub use cryptokit::random::{Random, RandomError};

/// What every engine reports when the caller's [`Random`] fails; the alert that goes with it is `internal_error`.
pub(crate) const RANDOM_FAILED: Error = Error::Invalid("random source failed");

/// [`Random::fill`] with the failure as the engines' error. `out` is wiped on failure: a source may have written part
/// of it, and it often becomes a key.
pub(crate) fn fill(rng: &mut dyn Random, out: &mut [u8]) -> Result<()> {
    rng.fill(out).map_err(|RandomError| {
        ct::zeroize(out);
        RANDOM_FAILED
    })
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

/// One drawn group secret, wiped on drop: a use site copies from it or takes its buffer, and lets the rest drop.
pub(crate) enum GroupSecret {
    X25519([u8; 32]),
    P256([u8; 32]),
    P384([u8; 48]),
    P521([u8; 66]),
    X448([u8; 56]),
    Ffdhe(ffdhe::Group, Vec<u8>),
    /// An ML-KEM group (pure or hybrid): the traditional key, if any, then the ML-KEM seed.
    Kem(u16, Vec<u8>),
}

impl Drop for GroupSecret {
    fn drop(&mut self) {
        match self {
            Self::X25519(k) | Self::P256(k) => ct::zeroize(k),
            Self::X448(k) => ct::zeroize(k),
            Self::P384(k) => ct::zeroize(k),
            Self::P521(k) => ct::zeroize(k),
            Self::Ffdhe(_, v) | Self::Kem(_, v) => ct::zeroize(v),
        }
    }
}

/// The private scalar or secret of the group with this code point, drawn from `rng`.
pub(crate) fn draw_group_secret(rng: &mut dyn Random, group: u16) -> Result<GroupSecret> {
    match group {
        X25519 => Ok(GroupSecret::X25519(draw(rng)?)),
        X448 => Ok(GroupSecret::X448(draw(rng)?)),
        SECP256R1 => Ok(GroupSecret::P256(draw_scalar::<32>(rng, |b| {
            p256::SecretKey::from_random_octets(b).is_ok()
        })?)),
        SECP384R1 => Ok(GroupSecret::P384(draw_scalar::<48>(rng, |b| {
            p384::SecretKey::from_random_octets(b).is_ok()
        })?)),
        SECP521R1 => Ok(GroupSecret::P521(draw_scalar::<66>(rng, |b| {
            p521::SecretKey::from_random_octets(b).is_ok()
        })?)),
        g if KemGroup::from_code_point(g).is_some() => {
            let kg = KemGroup::from_code_point(g).ok_or(Error::Invalid("unsupported group"))?;
            Ok(GroupSecret::Kem(g, crate::tls13_kem::draw_secret(rng, kg)?))
        }
        g => {
            // RFC 7919 groups: a short exponent of `exponent_len` octets, every value usable (the top bit is forced).
            let group =
                ffdhe::Group::from_code_point(g).ok_or(Error::Invalid("unsupported group"))?;
            let mut v = alloc::vec![0u8; group.exponent_len()];
            if let Err(RandomError) = rng.fill(&mut v) {
                ct::zeroize(&mut v);
                return Err(Error::Invalid("random source failed"));
            }
            Ok(GroupSecret::Ffdhe(group, v))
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

/// Whether the client may negotiate TLS 1.0 or TLS 1.1.
///
/// RFC 8996 (BCP 195) says both MUST NOT be used and that negotiating either from any version of TLS MUST NOT be
/// permitted, so the default is [`LegacyTls::Refused`] and it is the only value a default [`ConfigBuilder`] holds. A
/// floor below TLS 1.2 is a [`ConfigError::LegacyTlsNotAllowed`] unless this is [`LegacyTls::Allowed`]; a connection
/// that does negotiate one reports [`Event::LegacyProtocol`] before anything else and answers
/// [`Client::version`] with `Tls10` or `Tls11`. See `tls10` for what is and is not built (decision D12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum LegacyTls {
    /// TLS 1.0 and 1.1 are never offered, accepted or negotiated (the default).
    #[default]
    Refused,
    /// A floor of [`ProtocolVersion::Tls10`] or [`ProtocolVersion::Tls11`] is permitted.
    Allowed,
}

/// Why a [`ConfigBuilder`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
    /// The floor is TLS 1.0 or TLS 1.1 (RFC 8996: MUST NOT be used) but [`ConfigBuilder::legacy_tls`] is not
    /// [`LegacyTls::Allowed`].
    LegacyTlsNotAllowed,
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
    /// [`ConfigBuilder::record_size_limit`] is outside 64 to 2^14 + 1, or set with a floor of TLS 1.0 or 1.1, whose
    /// engine does not speak it.
    RecordSizeLimit,
    /// An ALPN protocol name that is empty or longer than 255 octets, or a list too long for the extension.
    InvalidAlpnProtocol,
    /// [`ConfigBuilder::resumption`] is set but no [`ConfigBuilder::session_store`] was supplied: there is nowhere to
    /// keep or find a session.
    ResumptionWithoutStore,
    /// [`ConfigBuilder::resumption`] is set but there is no [`ConfigBuilder::server_name`]: a session is kept per name.
    ResumptionWithoutServerName,
    /// External PSKs beside certificates ([`ConfigBuilder::external_psks_with_certificate`]) that cannot be offered;
    /// the reason says why.
    ExternalPsk(&'static str),
    /// [`ConfigBuilder::early_data`] cannot be offered; the reason says why.
    EarlyData(&'static str),
    /// [`ConfigBuilder::max_fragment_length`] is set and the floor or the ceiling is not TLS 1.2: only the TLS 1.2
    /// engine speaks it (TLS 1.3 has [`ConfigBuilder::record_size_limit`]).
    MaxFragmentLength,
    /// [`ConfigBuilder::fallback_scsv`] is set with a TLS 1.3 ceiling: a hello that offers the client's highest
    /// version MUST NOT carry `TLS_FALLBACK_SCSV` (RFC 7507 section 4). A retry lowers the ceiling first.
    FallbackScsvAtHighestVersion,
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
            Self::NoSuiteForVersion(_) => {
                "the range includes TLS 1.0 or 1.1 but no AES-CBC-SHA suite of those versions is listed"
            }
            Self::LegacyTlsNotAllowed => {
                "the floor is TLS 1.0 or 1.1 (RFC 8996: MUST NOT be used) and legacy_tls is not Allowed"
            }
            Self::RsaKeyTransportWithoutFlag(_) => {
                "RSA key transport suite without the explicit flag"
            }
            Self::NoGroup => "no group listed",
            Self::UnsupportedGroup(_) => "unsupported group",
            Self::DuplicateGroup(_) => "duplicate group",
            Self::NoSignatureScheme => "no signature scheme listed",
            Self::InvalidServerName => "invalid server name",
            Self::RecordSizeLimit => {
                "record_size_limit must be 64 to 2^14 + 1, with a floor of TLS 1.2 or later"
            }
            Self::InvalidAlpnProtocol => "invalid ALPN protocol name",
            Self::ResumptionWithoutStore => "resumption is on but no session store was supplied",
            Self::ResumptionWithoutServerName => "resumption is on but no server name was set",
            Self::ExternalPsk(why) | Self::EarlyData(why) => why,
            Self::MaxFragmentLength => "max_fragment_length needs a TLS 1.2 floor and ceiling",
            Self::FallbackScsvAtHighestVersion => {
                "TLS_FALLBACK_SCSV with a TLS 1.3 ceiling (RFC 7507 section 4: not in a first attempt)"
            }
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

fn suite_is_13(code: u16) -> bool {
    tls13::CipherSuite(code).hash().is_some()
}

/// A [`SessionStore`] that several connections, and the code that persists it, may reach from different threads.
///
/// The crate is `no_std` and holds no lock, so the lock is the caller's: implement this over a `Mutex` (the
/// `tlskit-io` crate has `LockedStore`) or over a store that is thread safe in its own right. The facade only ever
/// holds the store inside one call of [`SharedSessionStore::with`], never across a call into the engine's `Authenticator`
/// or `Random`.
///
/// ```
/// use std::sync::Mutex;
/// use tlskit::resume::{MemorySessionStore, SessionStore};
/// use tlskit::tls::SharedSessionStore;
///
/// struct Locked(Mutex<MemorySessionStore>);
///
/// impl SharedSessionStore for Locked {
///     fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
///         match self.0.try_lock() {
///             Ok(mut store) => {
///                 f(&mut *store);
///                 true
///             }
///             Err(_) => false,
///         }
///     }
/// }
/// ```
pub trait SharedSessionStore: Send + Sync {
    /// Runs `f` once with exclusive access to the store and returns `true`, or returns `false` without running it
    /// when the store is busy (a `try_lock` that failed). The facade does not wait: a busy store fails
    /// [`Client::new_at`] and is skipped by [`Client::handle_input`], which keeps the ticket for a later call.
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool;
}

/// The caller's [`SessionStore`], shared by every connection built from a [`Config`] that carries it. The handle is a
/// reference-counted [`SharedSessionStore`], so a [`Config`] and a [`Client`] built from it are `Send` (and a
/// `Config` is `Sync`): the connection reaches the store only inside [`Client::new_at`] (to find a ticket or session)
/// and inside [`Client::handle_input`] (to keep what the handshake produced); a store that is busy at those moments
/// makes `new_at` fail and is skipped by `handle_input` (the ticket stays in the engine and is stored by a later call).
#[derive(Clone)]
pub struct SessionStoreHandle(Arc<dyn SharedSessionStore>);

impl SessionStoreHandle {
    /// Wraps `store`, which the handle then owns. Use [`SessionStoreHandle::shared`] to keep access to it.
    #[must_use]
    pub fn new(store: impl SharedSessionStore + 'static) -> Self {
        Self(Arc::new(store))
    }

    /// Wraps a store the caller also holds (a clone of the same `Arc`), say to inspect or persist it.
    #[must_use]
    pub fn shared(store: Arc<dyn SharedSessionStore>) -> Self {
        Self(store)
    }

    /// Runs `f` on the store, or fails when the store is busy.
    fn with<R>(&self, f: impl FnOnce(&mut dyn SessionStore) -> R) -> Result<R> {
        let mut f = Some(f);
        let mut out = None;
        self.0.with(&mut |store| {
            if let Some(f) = f.take() {
                out = Some(f(store));
            }
        });
        out.ok_or(Error::Invalid("the session store is in use"))
    }
}

impl fmt::Debug for SessionStoreHandle {
    /// A store holds keys: nothing of it is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionStoreHandle(..)")
    }
}

/// Everything a connection offers and requires, as one value. Build it with [`Config::builder`]; the only way to
/// get a `Config` is [`ConfigBuilder::build`], which refuses invalid combinations.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches, each read separately
pub struct Config {
    floor: ProtocolVersion,
    ceiling: ProtocolVersion,
    cipher_suites: Vec<u16>,
    groups: Vec<u16>,
    signature_schemes: Vec<u16>,
    signature_schemes_cert: Option<Vec<u16>>,
    certificate_authorities: Vec<Vec<u8>>,
    server_name: Option<String>,
    alpn: Vec<Vec<u8>>,
    ems: ExtendedMainSecret,
    allow_rsa_key_transport: bool,
    resumption: bool,
    session_store: Option<SessionStoreHandle>,
    session_policy: Policy12,
    middlebox_compatibility: bool,
    record_version_policy: RecordVersionPolicy,
    legacy_tls: LegacyTls,
    post_handshake_auth: bool,
    certificate_status: bool,
    server_certificate_types: Vec<CertificateType>,
    client_certificate_types: Vec<CertificateType>,
    certificate_request: CertificateRequestPolicy,
    fallback_scsv: bool,
    legacy_ems: ExtendedMainSecret,
    /// Made by [`Cnsa2Builder::build`] (see [`crate::cnsa2`]); no setter exists.
    cnsa2: bool,
    external_psks_with_certificate: Vec<ExternalPsk>,
    external_psks: Vec<ExternalPsk>,
    early_data: bool,
    max_fragment_length: Option<MaxFragmentLength>,
    /// Set by [`Config::with_signed_certificate_timestamps`].
    signed_certificate_timestamps: bool,
    key_log: Option<KeyLog>,
    record_size_limit: Option<u16>,
}

/// The settings of a [`Config`] before validation. [`ConfigBuilder::default`] is the safe default: TLS 1.2 to TLS 1.3,
/// the AEAD suites, X25519, P-256 and P-384, extended main secret required, no RSA key transport, no resumption, no
/// server name, no ALPN. The fields are public so a caller can widen the offer for a legacy peer without a library
/// change; [`ConfigBuilder::build`] checks the result.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches, each read separately
#[non_exhaustive]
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
    /// The schemes accepted in the signatures of the certificates, when that differs from `signature_schemes`: sent
    /// as `signature_algorithms_cert` in the TLS 1.3 ClientHello (RFC 9846 section 4.3.3, mandatory to implement,
    /// section 9.2), so that a server with several chains can pick one the client verifies. `None` (the default): one
    /// list for both, no extension. A list equal to `signature_schemes` sends nothing. The same rules as for
    /// `signature_schemes` (no MD5, SHA-224 or DSA scheme, SHA-1 last) are checked when the connection starts.
    pub certificate_signature_schemes: Option<Vec<SignatureScheme>>,
    /// The DER distinguished names of the CAs this client supports, sent as `certificate_authorities` in the TLS 1.3
    /// ClientHello (RFC 9846 section 4.3.4) so that a server with several chains can pick one issued under a listed
    /// CA. Opaque octets (nothing is parsed); empty (the default): no extension. Each name must be non-empty and the
    /// list at most 65533 octets with its length prefixes, checked when the connection starts.
    pub certificate_authorities: Vec<Vec<u8>>,
    /// The name of the server. Handed to the Authenticator; sent in `server_name` unless it is an IP literal.
    pub server_name: Option<String>,
    /// ALPN protocol names in preference order; the extension is sent only when this is not empty.
    pub alpn: Vec<Vec<u8>>,
    /// The extended main secret policy.
    pub extended_main_secret: ExtendedMainSecret,
    /// Permit TLS 1.2 RSA key transport suites in `cipher_suites` (decision D9).
    pub allow_rsa_key_transport: bool,
    /// Resumption by TLS 1.3 ticket, TLS 1.2 session id or TLS 1.2 ticket for this connection: the per-connection
    /// switch, **off by default** (a CredSSP connection must not resume, `docs/notes/rdp-needs.md` N8). Setting it
    /// requires [`ConfigBuilder::session_store`] and a [`ConfigBuilder::server_name`]; the connection must then be
    /// started with [`Client::new_at`], which supplies the clock. A `Config` with a store and this flag off never
    /// offers anything and never keeps anything, so one template can serve connections that do and do not resume.
    pub resumption: bool,
    /// Where tickets and sessions are found and kept; see [`SessionStoreHandle`]. `None` (the default) means there is
    /// nothing to resume from.
    pub session_store: Option<SessionStoreHandle>,
    /// How long a TLS 1.2 session or ticket is kept and whether a session without the extended main secret may be
    /// offered ([`Policy12`], default: no legacy resumption, 24 hours).
    pub session_policy: Policy12,
    /// Middlebox compatibility mode (RFC 9846 Appendix E.4): a random 32-octet legacy session id and the dummy
    /// `ChangeCipherSpec`. Off by default.
    pub middlebox_compatibility: bool,
    /// How strictly the version field of every record the server sends is checked (default
    /// [`RecordVersionPolicy::Strict`]; `docs/notes/record-version.md` has the accepted values per state and the
    /// interoperability risk of `Strict`; `Lenient` ignores the minor octet).
    pub record_version_policy: RecordVersionPolicy,
    /// Whether a floor of TLS 1.0 or TLS 1.1 is permitted (RFC 8996: MUST NOT be used). Default
    /// [`LegacyTls::Refused`]; see [`ConfigBuilder::with_legacy_tls`] for the usual way to set it.
    pub legacy_tls: LegacyTls,
    /// Offer `post_handshake_auth` (RFC 9846 section 4.3.6) in the TLS 1.3 `ClientHello`, so that a server may
    /// request a client certificate after the handshake (section 4.7.2). Off by default; it has an effect only with
    /// credentials ([`Client::set_client_credentials`]) and a TLS 1.3 ceiling.
    pub post_handshake_auth: bool,
    /// Ask the server to staple an OCSP response (`status_request`, RFC 6066 section 8) in the `ClientHello`. A
    /// response that arrives goes to [`Authenticator::on_certificate_status`] (whose default accepts: an Authenticator
    /// that asks for stapling has to judge it) and is reported as [`Event::CertificateStatus`]; the crate parses no
    /// OCSP response. Off by default. In TLS 1.3 the response comes in a `CertificateEntry` and may cover any entry
    /// of the chain; in TLS 1.2 it comes in a `CertificateStatus` message after the `Certificate` (entry 0, the leaf).
    /// TLS 1.0 and 1.1 are not asked to staple: the legacy engine does not read the message.
    pub request_certificate_status: bool,
    /// The certificate types accepted from the server, most preferred first (RFC 7250), sent in the TLS 1.3 ClientHello
    /// unless the list holds nothing but X.509. A raw public key reaches the Authenticator as
    /// [`Authenticator::authenticate_server_raw_public_key`], whose default rejects: an Authenticator that wants them
    /// implements it and binds the key to the server out of band. Only TLS 1.3 negotiates them here: a connection that
    /// may fall back to TLS 1.2 fails closed if a TLS 1.2 server selects a raw key. Empty (the default): X.509.
    pub server_certificate_types: Vec<CertificateType>,
    /// The certificate types this client can provide when the server asks for a certificate (RFC 7250); list only the
    /// types some credential of [`Client::set_client_credentials`] serves (a [`ClientCredential::raw`] for
    /// [`CertificateType::RAW_PUBLIC_KEY`]). Empty (the default): X.509.
    pub client_certificate_types: Vec<CertificateType>,
    /// What to do with a server's CertificateRequest when no credential of [`Client::set_client_credentials`] fits
    /// it: an empty Certificate (the default) or an alert. Both versions.
    pub certificate_request: CertificateRequestPolicy,
    /// Add `TLS_FALLBACK_SCSV` after the cipher suites (RFC 7507 section 4: a client that sends a version below its
    /// highest SHOULD). The library keeps no record of earlier attempts: the caller that retries after a failed
    /// attempt at a higher version lowers [`ConfigBuilder::ceiling`] and sets this. Default `false`. A TLS 1.3
    /// ceiling is refused ([`ConfigError::FallbackScsvAtHighestVersion`]: a hello at the client's highest version
    /// MUST NOT carry it), and a client that would offer a cached session for resumption fails to start (the RFC
    /// forbids the value in a resumption). A server that answers `inappropriate_fallback` reaches the caller as
    /// [`Error::Alert`].
    pub fallback_scsv: bool,
    /// The extended main secret policy for a TLS 1.0 or TLS 1.1 handshake of the connection (default
    /// [`ExtendedMainSecret::Required`]; [`ConfigBuilder::with_legacy_tls`] relaxes it to `OfferedAndTolerated`
    /// because the peers that need those versions do not know the extension). It does not touch
    /// [`ConfigBuilder::extended_main_secret`], so a TLS 1.2 handshake of the same connection keeps its own policy.
    pub legacy_extended_main_secret: ExtendedMainSecret,
    /// External PSKs to use **together with certificates** (`tls_cert_with_extern_psk`, RFC 9973); empty, the default,
    /// is off. The server still authenticates with its certificate chain, the PSK goes into the key schedule beside the
    /// (EC)DHE secret, and a server that does not take it up is refused with `handshake_failure`. It needs the floor at
    /// TLS 1.3, excludes [`ConfigBuilder::resumption`], and each PSK is at least 16 octets of a key with that much
    /// entropy (section 7). [`Client::external_psk_with_certificate`] says it took.
    pub external_psks_with_certificate: Vec<ExternalPsk>,
    /// The opt-in key log hook ([`crate::keylog`]), for decrypting captures of test traffic: the TLS 1.3 and TLS 1.2
    /// secrets of every connection made from this configuration go to this sink. A connection that negotiates TLS 1.0
    /// or 1.1 logs nothing. `None` (the default): no secret leaves the engine this way.
    pub key_log: Option<KeyLog>,
    /// Advertise `record_size_limit` (RFC 8449), 64 to 2^14 + 1: the longest plaintext taken in a protected record
    /// (TLS 1.2 caps it at 2^14). Needs a floor of TLS 1.2 or later. `None` (the default) offers nothing.
    pub record_size_limit: Option<u16>,
    /// External PSKs offered **instead of** certificates (RFC 9846 section 4.3.11), TLS 1.3 only, with `psk_dhe_ke`;
    /// empty, the default, is off. It needs the floor at TLS 1.3 and excludes
    /// [`ConfigBuilder::external_psks_with_certificate`]. A server that takes none up runs a full handshake with a
    /// certificate, which the [`Authenticator`] judges: [`Client::accepted_psk`] says what happened.
    pub external_psks: Vec<ExternalPsk>,
    /// Offer 0-RTT early data (decision D23: **off by default**; the data can be replayed, RFC 9846 appendix F.5),
    /// sent with [`Client::send_early_data`] under the first PSK offered that allows it: the stored ticket, else the
    /// first of [`ConfigBuilder::external_psks`]. It needs the floor at TLS 1.3 and one of the two.
    pub early_data: bool,
    /// Ask a TLS 1.2 server to limit record fragments (`max_fragment_length`, RFC 6066 section 4). It needs the floor
    /// and the ceiling at TLS 1.2. `None` (the default) offers nothing.
    pub max_fragment_length: Option<MaxFragmentLength>,
}

impl ConfigBuilder {
    crate::setters! {
        with_floor => floor: ProtocolVersion,
        with_ceiling => ceiling: ProtocolVersion,
        with_cipher_suites => cipher_suites: Vec<u16>,
        with_groups => groups: Vec<u16>,
        with_signature_schemes => signature_schemes: Vec<SignatureScheme>,
        with_certificate_signature_schemes => certificate_signature_schemes: Option<Vec<SignatureScheme>>,
        with_certificate_authorities => certificate_authorities: Vec<Vec<u8>>,
        with_server_name => server_name: Option<String>,
        with_alpn => alpn: Vec<Vec<u8>>,
        with_extended_main_secret => extended_main_secret: ExtendedMainSecret,
        with_allow_rsa_key_transport => allow_rsa_key_transport: bool,
        with_resumption => resumption: bool,
        with_session_store => session_store: Option<SessionStoreHandle>,
        with_session_policy => session_policy: Policy12,
        with_middlebox_compatibility => middlebox_compatibility: bool,
        with_record_version_policy => record_version_policy: RecordVersionPolicy,
        with_legacy_tls_policy => legacy_tls: LegacyTls,
        with_post_handshake_auth => post_handshake_auth: bool,
        with_request_certificate_status => request_certificate_status: bool,
        with_server_certificate_types => server_certificate_types: Vec<CertificateType>,
        with_client_certificate_types => client_certificate_types: Vec<CertificateType>,
        with_certificate_request => certificate_request: CertificateRequestPolicy,
        with_fallback_scsv => fallback_scsv: bool,
        with_legacy_extended_main_secret => legacy_extended_main_secret: ExtendedMainSecret,
        with_external_psks_with_certificate => external_psks_with_certificate: Vec<ExternalPsk>,
        with_key_log => key_log: Option<KeyLog>,
        with_record_size_limit => record_size_limit: Option<u16>,
        with_external_psks => external_psks: Vec<ExternalPsk>,
        with_early_data => early_data: bool,
        with_max_fragment_length => max_fragment_length: Option<MaxFragmentLength>,
    }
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
            certificate_signature_schemes: None,
            certificate_authorities: Vec::new(),
            server_name: None,
            alpn: Vec::new(),
            extended_main_secret: ExtendedMainSecret::Required,
            allow_rsa_key_transport: false,
            resumption: false,
            session_store: None,
            session_policy: Policy12::default(),
            middlebox_compatibility: false,
            record_version_policy: RecordVersionPolicy::Strict,
            legacy_tls: LegacyTls::Refused,
            post_handshake_auth: false,
            request_certificate_status: false,
            server_certificate_types: Vec::new(),
            client_certificate_types: Vec::new(),
            certificate_request: CertificateRequestPolicy::SendEmptyCertificate,
            fallback_scsv: false,
            legacy_extended_main_secret: ExtendedMainSecret::Required,
            external_psks_with_certificate: Vec::new(),
            key_log: None,
            record_size_limit: None,
            external_psks: Vec::new(),
            early_data: false,
            max_fragment_length: None,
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
    /// Opts in to the deprecated TLS 1.0 and TLS 1.1 (RFC 8996: MUST NOT be used; decision D12): sets
    /// [`ConfigBuilder::legacy_tls`] to [`LegacyTls::Allowed`], the floor to `floor` (which must be
    /// [`ProtocolVersion::Tls10`] or [`ProtocolVersion::Tls11`]), appends the `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA`
    /// suites after the current list (they are the suites those versions can use here; the `TLS_RSA_WITH_AES_*_CBC_SHA`
    /// ones stay off unless the caller adds them with [`ConfigBuilder::allow_rsa_key_transport`]) and relaxes the
    /// legacy extended main secret policy ([`ConfigBuilder::legacy_extended_main_secret`]) to
    /// [`ExtendedMainSecret::OfferedAndTolerated`], because the peers that need this do not know the extension. The
    /// relaxation applies to TLS 1.0 and 1.1 handshakes only: a TLS 1.2 handshake of the same connection keeps
    /// [`ConfigBuilder::extended_main_secret`] (default `Required`). Nothing else changes: TLS 1.3 and the AEAD suites stay first, so a peer that can do better does.
    #[must_use]
    pub fn with_legacy_tls(mut self, floor: ProtocolVersion) -> Self {
        self.floor = floor;
        self.legacy_tls = LegacyTls::Allowed;
        for s in msg::CipherSuite::CBC_SUITES {
            if tls10::suite_params(s).is_some() && !self.cipher_suites.contains(&s.0) {
                self.cipher_suites.push(s.0);
            }
        }
        if self.legacy_extended_main_secret == ExtendedMainSecret::Required {
            self.legacy_extended_main_secret = ExtendedMainSecret::OfferedAndTolerated;
        }
        self
    }

    /// The server name, the ALPN list and the resumption switch (the last part of [`ConfigBuilder::build`]).
    fn check_names_and_resumption(&self) -> core::result::Result<(), ConfigError> {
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
        if self.record_size_limit.is_some()
            && (crate::record::check_record_size_setting(self.record_size_limit).is_err()
                || self.floor < ProtocolVersion::Tls12)
        {
            return Err(ConfigError::RecordSizeLimit);
        }
        if self.resumption {
            if self.session_store.is_none() {
                return Err(ConfigError::ResumptionWithoutStore);
            }
            if self.server_name.is_none() {
                return Err(ConfigError::ResumptionWithoutServerName);
            }
        }
        Ok(())
    }

    /// What [`ConfigBuilder::external_psks_with_certificate`] needs.
    fn check_external_psks(&self) -> core::result::Result<(), ConfigError> {
        let psks = &self.external_psks_with_certificate;
        if psks.is_empty() {
            return Ok(());
        }
        let why = if self.floor < ProtocolVersion::Tls13 {
            "an external PSK with certificates needs the floor at TLS 1.3"
        } else if self.resumption {
            "an external PSK with certificates excludes resumption (RFC 9973 section 5.1)"
        } else if psks
            .iter()
            .any(|p| p.secret().len() < crate::resume::MIN_CERTIFICATE_PSK_LEN)
        {
            "an external PSK used with certificates is at least 16 octets (RFC 9973 section 7)"
        } else {
            return Ok(());
        };
        Err(ConfigError::ExternalPsk(why))
    }

    /// What [`ConfigBuilder::external_psks`], [`ConfigBuilder::early_data`] and
    /// [`ConfigBuilder::max_fragment_length`] need.
    fn check_offers(&self) -> core::result::Result<(), ConfigError> {
        if !self.external_psks.is_empty() {
            if self.floor < ProtocolVersion::Tls13 {
                return Err(ConfigError::ExternalPsk(
                    "an external PSK needs the floor at TLS 1.3",
                ));
            }
            if !self.external_psks_with_certificate.is_empty() {
                return Err(ConfigError::ExternalPsk(
                    "external PSKs are offered with certificates or without them, not both",
                ));
            }
        }
        if self.early_data {
            if self.floor < ProtocolVersion::Tls13 {
                // RFC 9846 appendix E.3: a client that sent 0-RTT cannot fall back to TLS 1.2.
                return Err(ConfigError::EarlyData(
                    "early data needs the floor at TLS 1.3",
                ));
            }
            if !self.resumption && self.external_psks.is_empty() {
                return Err(ConfigError::EarlyData(
                    "early data needs resumption or an external PSK",
                ));
            }
        }
        if self.max_fragment_length.is_some()
            && (self.floor != ProtocolVersion::Tls12 || self.ceiling != ProtocolVersion::Tls12)
        {
            return Err(ConfigError::MaxFragmentLength);
        }
        Ok(())
    }

    /// Whether every listed group is one TLS 1.2 cannot use: an RFC 7919 finite-field group or an ML-KEM group.
    fn only_tls13_groups(&self) -> bool {
        self.groups.iter().all(|g| tls13_only_group(*g))
    }

    /// A scheme is listed, and one the highest version can use: the ML-DSA schemes are TLS 1.3 only, so a client that
    /// stops at TLS 1.2 needs another one.
    fn has_scheme_for_the_ceiling(&self) -> bool {
        self.signature_schemes
            .iter()
            .any(|s| self.ceiling >= ProtocolVersion::Tls13 || !tls13_only_scheme(s.0))
    }

    /// Validates and freezes the settings.
    ///
    /// # Errors
    ///
    /// The first [`ConfigError`] found: version range, then suites, groups, schemes, name, ALPN.
    #[allow(clippy::too_many_lines)]
    pub fn build(self) -> core::result::Result<Config, ConfigError> {
        if self.floor > self.ceiling {
            return Err(ConfigError::FloorAboveCeiling);
        }
        if self.floor < ProtocolVersion::Tls12 && self.legacy_tls != LegacyTls::Allowed {
            return Err(ConfigError::LegacyTlsNotAllowed);
        }
        if self.fallback_scsv && self.ceiling >= ProtocolVersion::Tls13 {
            return Err(ConfigError::FallbackScsvAtHighestVersion);
        }
        if self.cipher_suites.is_empty() {
            return Err(ConfigError::NoCipherSuite);
        }
        let (mut any13, mut any12, mut any_legacy) = (false, false, false);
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
                any_legacy |= tls10::suite_params(msg::CipherSuite(s)).is_some();
            } else if tls10::suite_params(msg::CipherSuite(s)).is_some()
                && self.legacy_tls == LegacyTls::Allowed
            {
                // The RSA key transport suites of TLS 1.0 and 1.1 (`TLS_RSA_WITH_AES_{128,256}_CBC_SHA`), which the TLS 1.2
                // engine does not implement: listable only behind both opt-ins (D9 and `legacy_tls`).
                if !self.allow_rsa_key_transport {
                    return Err(ConfigError::RsaKeyTransportWithoutFlag(s));
                }
                any_legacy = true;
            } else {
                return Err(ConfigError::UnknownCipherSuite(s));
            }
        }
        if self.ceiling >= ProtocolVersion::Tls13 && !any13 {
            return Err(ConfigError::NoSuiteForVersion(ProtocolVersion::Tls13));
        }
        if self.floor <= ProtocolVersion::Tls12 && self.ceiling >= ProtocolVersion::Tls12 && !any12
        {
            return Err(ConfigError::NoSuiteForVersion(ProtocolVersion::Tls12));
        }
        if self.floor < ProtocolVersion::Tls12 && !any_legacy {
            return Err(ConfigError::NoSuiteForVersion(self.floor));
        }
        if self.groups.is_empty() {
            return Err(ConfigError::NoGroup);
        }
        // A client that stops at TLS 1.2 cannot use a list of finite-field groups alone (RFC 10015, decision D9).
        if self.ceiling < ProtocolVersion::Tls13 && self.only_tls13_groups() {
            return Err(ConfigError::NoGroup);
        }
        for (i, &g) in self.groups.iter().enumerate() {
            if ![X25519, SECP256R1, SECP384R1, SECP521R1, X448].contains(&g) && !tls13_only_group(g)
            {
                return Err(ConfigError::UnsupportedGroup(g));
            }
            if self.groups[..i].contains(&g) {
                return Err(ConfigError::DuplicateGroup(g));
            }
        }
        if !self.has_scheme_for_the_ceiling() {
            return Err(ConfigError::NoSignatureScheme);
        }
        self.check_names_and_resumption()?;
        self.check_external_psks()?;
        self.check_offers()?;
        Ok(Config {
            floor: self.floor,
            ceiling: self.ceiling,
            cipher_suites: self.cipher_suites,
            groups: self.groups,
            signature_schemes: self.signature_schemes.iter().map(|s| s.0).collect(),
            signature_schemes_cert: self
                .certificate_signature_schemes
                .map(|l| l.iter().map(|s| s.0).collect()),
            certificate_authorities: self.certificate_authorities,
            server_name: self.server_name,
            alpn: self.alpn,
            ems: self.extended_main_secret,
            allow_rsa_key_transport: self.allow_rsa_key_transport,
            resumption: self.resumption,
            session_store: self.session_store,
            session_policy: self.session_policy,
            middlebox_compatibility: self.middlebox_compatibility,
            record_version_policy: self.record_version_policy,
            legacy_tls: self.legacy_tls,
            post_handshake_auth: self.post_handshake_auth,
            certificate_status: self.request_certificate_status,
            server_certificate_types: self.server_certificate_types,
            client_certificate_types: self.client_certificate_types,
            certificate_request: self.certificate_request,
            fallback_scsv: self.fallback_scsv,
            legacy_ems: self.legacy_extended_main_secret,
            external_psks_with_certificate: self.external_psks_with_certificate,
            cnsa2: false,
            signed_certificate_timestamps: false,
            key_log: self.key_log,
            record_size_limit: self.record_size_limit,
            external_psks: self.external_psks,
            early_data: self.early_data,
            max_fragment_length: self.max_fragment_length,
        })
    }
}

/// The settings of the CNSA 2.0 client preset (see [`crate::cnsa2`] for what it enforces and what it leaves to the
/// [`Authenticator`]), made by [`Config::cnsa2`]. It holds only the settings that cannot weaken the profile: TLS 1.3,
/// `TLS_AES_256_GCM_SHA384`, `MLKEM1024` as the only group and key share, `mldsa87`, X.509, no early data, no external
/// PSK without certificates, and an abort when a requested client certificate cannot be answered with ML-DSA-87 are fixed.
///
/// ```
/// use tlskit::tls::{Config, ProtocolVersion};
///
/// let mut preset = Config::cnsa2();
/// preset.server_name = Some("example.test".to_owned());
/// let config = preset.build().unwrap();
/// assert_eq!((config.floor(), config.ceiling()), (ProtocolVersion::Tls13, ProtocolVersion::Tls13));
/// assert_eq!(config.cipher_suites(), [0x1302]);
/// assert!(config.is_cnsa2());
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Cnsa2Builder {
    /// As [`ConfigBuilder::server_name`].
    pub server_name: Option<String>,
    /// As [`ConfigBuilder::alpn`].
    pub alpn: Vec<Vec<u8>>,
    /// Where tickets are found and kept: `Some` turns resumption on (it needs a server name and
    /// [`Client::new_at`]). Only a ticket that a preset connection received is offered, with `psk_dhe_ke` and
    /// ML-KEM-1024.
    pub session_store: Option<SessionStoreHandle>,
    /// As [`ConfigBuilder::middlebox_compatibility`].
    pub middlebox_compatibility: bool,
    /// As [`ConfigBuilder::record_version_policy`].
    pub record_version_policy: RecordVersionPolicy,
    /// As [`ConfigBuilder::request_certificate_status`].
    pub request_certificate_status: bool,
    /// As [`ConfigBuilder::post_handshake_auth`].
    pub post_handshake_auth: bool,
    /// As [`ConfigBuilder::external_psks_with_certificate`], on the profile's terms (draft section 9): each is at
    /// least [`crate::cnsa2::MIN_EXTERNAL_PSK_LEN`] octets and made with SHA-384, the key exchange stays
    /// ML-KEM-1024, and the certificates stay required. Excludes [`Cnsa2Builder::session_store`].
    pub external_psks_with_certificate: Vec<ExternalPsk>,
    /// As [`ConfigBuilder::key_log`].
    pub key_log: Option<KeyLog>,
}

impl Cnsa2Builder {
    crate::setters! {
        with_server_name => server_name: Option<String>,
        with_alpn => alpn: Vec<Vec<u8>>,
        with_session_store => session_store: Option<SessionStoreHandle>,
        with_middlebox_compatibility => middlebox_compatibility: bool,
        with_record_version_policy => record_version_policy: RecordVersionPolicy,
        with_request_certificate_status => request_certificate_status: bool,
        with_post_handshake_auth => post_handshake_auth: bool,
        with_external_psks_with_certificate => external_psks_with_certificate: Vec<ExternalPsk>,
        with_key_log => key_log: Option<KeyLog>,
    }
}

impl Cnsa2Builder {
    /// Validates and freezes the settings.
    ///
    /// # Errors
    ///
    /// As [`ConfigBuilder::build`] for the server name, the ALPN list, resumption without a name and external PSKs
    /// with certificates; [`ConfigError::ExternalPsk`] also for one the profile does not admit.
    pub fn build(self) -> core::result::Result<Config, ConfigError> {
        if self.external_psks_with_certificate.iter().any(|p| {
            p.secret().len() < crate::cnsa2::MIN_EXTERNAL_PSK_LEN
                || p.hash() != crate::resume::KdfHash::Sha384
        }) {
            return Err(ConfigError::ExternalPsk(
                "CNSA 2.0: an external PSK is at least 256 bits and uses SHA-384",
            ));
        }
        let b = ConfigBuilder {
            floor: ProtocolVersion::Tls13,
            ceiling: ProtocolVersion::Tls13,
            cipher_suites: vec![crate::cnsa2::CIPHER_SUITE],
            groups: vec![crate::cnsa2::GROUP],
            signature_schemes: vec![crate::cnsa2::SIGNATURE_SCHEME],
            certificate_request: CertificateRequestPolicy::Abort(Alert::HandshakeFailure),
            server_name: self.server_name,
            alpn: self.alpn,
            resumption: self.session_store.is_some(),
            session_store: self.session_store,
            middlebox_compatibility: self.middlebox_compatibility,
            record_version_policy: self.record_version_policy,
            request_certificate_status: self.request_certificate_status,
            post_handshake_auth: self.post_handshake_auth,
            external_psks_with_certificate: self.external_psks_with_certificate,
            key_log: self.key_log,
            ..ConfigBuilder::default()
        };
        let mut config = b.build()?;
        config.cnsa2 = true;
        Ok(config)
    }
}

impl Config {
    /// The default settings, to be changed and then built.
    #[must_use]
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// The CNSA 2.0 preset (`draft-becker-cnsa2-tls-profile-07`, work in progress), to be filled in and built: see
    /// [`Cnsa2Builder`] and [`crate::cnsa2`].
    #[must_use]
    pub fn cnsa2() -> Cnsa2Builder {
        Cnsa2Builder {
            server_name: None,
            alpn: Vec::new(),
            session_store: None,
            middlebox_compatibility: false,
            record_version_policy: RecordVersionPolicy::Strict,
            request_certificate_status: false,
            post_handshake_auth: false,
            external_psks_with_certificate: Vec::new(),
            key_log: None,
        }
    }

    /// Whether this is the CNSA 2.0 preset.
    #[must_use]
    pub const fn is_cnsa2(&self) -> bool {
        self.cnsa2
    }

    /// Offers `signed_certificate_timestamp` (RFC 6962 section 3.3.1: a ClientHello extension with empty
    /// `extension_data`), so that a server may send Signed Certificate Timestamps in the handshake: in an extension of
    /// its `ServerHello` in TLS 1.2 and below, in an extension of a `CertificateEntry` in TLS 1.3 (RFC 9846 section
    /// 4.5.1.1). Off unless this is called.
    ///
    /// **The crate does nothing with the answer.** It parses no SCT, knows no log and verifies no SCT signature; the
    /// octets are the caller's to read, from [`Client::server_hello_extensions`] or
    /// [`Client::certificate_entry_extensions`], and a caller that does not read them gains nothing by asking. A
    /// handshake of TLS 1.1 or below that this client starts with a ceiling at those versions is not asked (the legacy
    /// engine builds that hello).
    #[must_use]
    pub const fn with_signed_certificate_timestamps(mut self) -> Self {
        self.signed_certificate_timestamps = true;
        self
    }

    /// Whether `signed_certificate_timestamp` is offered ([`Config::with_signed_certificate_timestamps`]).
    #[must_use]
    pub const fn signed_certificate_timestamps(&self) -> bool {
        self.signed_certificate_timestamps
    }

    /// The extension types the hello carries whose answer the TLS 1.2 and legacy engines keep without interpreting.
    fn uninterpreted_extensions(&self) -> Vec<u16> {
        let mut v = Vec::new();
        if !self.alpn.is_empty() {
            v.push(ALPN);
        }
        if self.signed_certificate_timestamps {
            v.push(SIGNED_CERTIFICATE_TIMESTAMP);
        }
        v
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

    /// Whether TLS 1.0 and TLS 1.1 may be negotiated (default [`LegacyTls::Refused`]).
    #[must_use]
    pub const fn legacy_tls(&self) -> LegacyTls {
        self.legacy_tls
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

    /// The extended main secret policy of TLS 1.0 and TLS 1.1 handshakes.
    #[must_use]
    pub const fn legacy_extended_main_secret(&self) -> ExtendedMainSecret {
        self.legacy_ems
    }

    /// Whether the hello carries `TLS_FALLBACK_SCSV` (RFC 7507 section 4).
    #[must_use]
    pub const fn fallback_scsv(&self) -> bool {
        self.fallback_scsv
    }

    /// Whether the per-connection resumption switch is set.
    #[must_use]
    pub const fn resumption(&self) -> bool {
        self.resumption
    }

    /// True when connections built from this configuration offer and keep sessions: the switch is set (a store and a
    /// server name are then guaranteed by [`ConfigBuilder::build`]).
    #[must_use]
    pub fn resumption_active(&self) -> bool {
        self.resumption && self.session_store.is_some()
    }

    /// The caller's session store, if any.
    #[must_use]
    pub const fn session_store(&self) -> Option<&SessionStoreHandle> {
        self.session_store.as_ref()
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
            .filter(|s| suite_is_13(**s))
            .map(|s| tls13::CipherSuite(*s))
            .collect()
    }

    /// The TLS 1.2 suites of the offer: the ones the TLS 1.2 engine implements.
    fn suites_12(&self) -> Vec<msg::CipherSuite> {
        self.cipher_suites
            .iter()
            .filter(|s| !suite_is_13(**s))
            .map(|s| msg::CipherSuite(*s))
            .filter(|s| s.params().is_some())
            .collect()
    }

    /// Every suite below TLS 1.3 that the hello lists: the TLS 1.2 ones and, when the caller allowed them, the two RSA
    /// key transport suites of TLS 1.0 and 1.1 that only the legacy engine can serve.
    fn suites_pre13(&self) -> Vec<u16> {
        self.cipher_suites
            .iter()
            .copied()
            .filter(|s| !suite_is_13(*s))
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

    /// The groups TLS 1.2 may use: the list without the finite-field groups (RFC 10015, decision D9) and without the
    /// ML-KEM groups, which are defined for TLS 1.3 only.
    fn groups_12(&self) -> impl Iterator<Item = u16> + '_ {
        self.groups
            .iter()
            .copied()
            .filter(|g| !tls13_only_group(*g))
    }

    /// The signature schemes TLS 1.2 may use: the list without the TLS 1.3 only ones (ML-DSA).
    fn schemes_12(&self) -> impl Iterator<Item = u16> + '_ {
        self.signature_schemes
            .iter()
            .copied()
            .filter(|s| !tls13_only_scheme(*s))
    }

    fn tls12_config(&self, session_id: &[u8]) -> tls12::Config {
        tls12::Config {
            server_name: self.server_name.clone(),
            cipher_suites: self.suites_12(),
            groups: self.groups_12().map(msg::NamedGroup).collect(),
            signature_schemes: self.schemes_12().map(SignatureScheme).collect(),
            session_id: session_id.to_vec(),
            allow_rsa_key_transport: self.allow_rsa_key_transport,
            require_extended_master_secret: self.ems == ExtendedMainSecret::Required,
            tls13_capable: self.ceiling >= ProtocolVersion::Tls13,
            // The facade builds its own ClientHello (`encode_tls12_hello`); this records what it offered.
            fallback_scsv: self.fallback_scsv,
            certificate_request: self.certificate_request,
            alpn: self.alpn.clone(),
            request_certificate_status: self.certificate_status,
            max_fragment_length: self.max_fragment_length,
            key_log: self.key_log.clone(),
            record_size_limit: self.record_size_limit,
        }
    }

    /// The legacy engine's configuration for this offer: only the suites TLS 1.0 and 1.1 can use, the floor and the
    /// ceiling clamped to those versions. `combined` says the `ClientHello` also offered TLS 1.2 or later (the downgrade
    /// sentinel is then enforced).
    fn legacy_config(&self, combined: bool) -> tls10::Config {
        let mut c = tls10::Config::deprecated_opt_in();
        c.server_name.clone_from(&self.server_name);
        c.min_version = if self.floor == ProtocolVersion::Tls10 {
            tls10::LegacyVersion::Tls10
        } else {
            tls10::LegacyVersion::Tls11
        };
        c.max_version = if self.ceiling == ProtocolVersion::Tls10 {
            tls10::LegacyVersion::Tls10
        } else {
            tls10::LegacyVersion::Tls11
        };
        c.cipher_suites = self
            .cipher_suites
            .iter()
            .map(|s| msg::CipherSuite(*s))
            .filter(|s| tls10::suite_params(*s).is_some())
            .collect();
        c.groups = self.groups.iter().map(|g| msg::NamedGroup(*g)).collect();
        c.allow_rsa_key_transport = self.allow_rsa_key_transport;
        c.require_extended_master_secret = self.legacy_ems == ExtendedMainSecret::Required;
        c.certificate_request = self.certificate_request;
        c.fallback_scsv = self.fallback_scsv;
        c.offered_tls12_or_later = combined;
        c
    }

    fn tls12_offered(&self, send_ems: bool) -> Offered {
        Offered {
            extended_master_secret: self.ems != ExtendedMainSecret::Off && send_ems,
            extensions: self.uninterpreted_extensions(),
            alpn: self.alpn_data(),
            status_request: self.certificate_status,
        }
    }
}

// ---- events -----------------------------------------------------------------------------------------------------

/// What a [`Client`] reports, whatever version was negotiated.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// Decrypted application data from the server.
    ApplicationData(Vec<u8>),
    /// The server's `close_notify`: no more data will arrive.
    PeerClosed,
    /// TLS 1.3 only: the server stapled an OCSP response to the certificate at `entry` of its chain and the
    /// Authenticator accepted it ([`Authenticator::on_certificate_status`]); requested with
    /// [`ConfigBuilder::request_certificate_status`]. It comes before [`Event::HandshakeComplete`].
    CertificateStatus {
        /// The index in the chain of the certificate the response is for (0 is the leaf).
        entry: usize,
        /// The complete DER `OCSPResponse`; the crate does not parse it.
        response: Vec<u8>,
    },
    /// The server sent a fatal alert (every engine reports it; it is also the error of [`Client::handle_input`]).
    AlertReceived(Alert),
    /// The Authenticator answered `Verdict::Defer`: the engine waits, sending nothing, until
    /// [`Client::resolve_authentication`] or [`Client::abort_with_alert`].
    AuthenticationNeeded,
    /// The transport ended ([`Client::transport_closed`]) without the server's `close_notify`: never a clean close.
    TruncatedClose,
    /// A fatal alert, or the refusal of a HelloRequest, was queued for the server.
    AlertSent(Alert),
    /// **Warning.** The server negotiated TLS 1.0 or TLS 1.1, which RFC 8996 says MUST NOT be used, because the
    /// caller allowed it ([`LegacyTls::Allowed`]). It is the first event of such a connection, before any application
    /// data; the version is the one [`Client::version`] reports. A caller that does not expect a downgrade should
    /// close the connection when it sees this.
    LegacyProtocol(ProtocolVersion),
}

impl fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::PeerClosed => f.write_str("PeerClosed"),
            Self::CertificateStatus { entry, response } => write!(
                f,
                "CertificateStatus {{ entry: {entry}, response: {} octets }}",
                response.len()
            ),
            Self::AlertReceived(a) => f.debug_tuple("AlertReceived").field(a).finish(),
            Self::AuthenticationNeeded => f.write_str("AuthenticationNeeded"),
            Self::TruncatedClose => f.write_str("TruncatedClose"),
            Self::AlertSent(a) => f.debug_tuple("AlertSent").field(a).finish(),
            Self::LegacyProtocol(v) => f.debug_tuple("LegacyProtocol").field(v).finish(),
        }
    }
}

// ---- the client -------------------------------------------------------------------------------------------------

enum Inner<A: Authenticator> {
    Tls13(Box<tls13::Client<A>>),
    Tls12(Box<tls12::Client<A>>),
    /// TLS 1.0 or 1.1, chosen by the `ServerHello` of a caller that allowed them ([`LegacyTls::Allowed`]).
    Legacy(Box<tls10::Client<A>>),
    /// A TLS 1.2 ceiling with legacy versions allowed: the engine is chosen by the `ServerHello`, so for now the
    /// Authenticator waits here.
    Pending(Option<A>),
    Failed,
}

/// The largest first handshake message (without its header) the client reads itself to choose the engine: a header
/// that announces more is not waited for, the engine it goes to has its own limit.
const MAX_FIRST_SERVER_MESSAGE: usize = 1 << 16;

/// What the server sent before its first message showed which engine continues.
///
/// A server that has proved nothing fills `buf`, so what it can make the client keep is limited: no record is empty
/// and none is longer than 2^14 (either ends the wait), so the records of a message of at most
/// [`MAX_FIRST_SERVER_MESSAGE`] octets take at most six times that, and one unfinished record follows them.
#[derive(Default)]
struct FirstFlight {
    /// Every octet received so far (the chosen engine reads them again from the start).
    buf: Vec<u8>,
    /// The handshake octets of the complete records of `buf` read so far.
    message: Vec<u8>,
    /// Where the next record starts in `buf`, so that each octet is looked at once however the server cuts its records
    /// and the transport cuts the stream.
    pos: usize,
}

/// What is kept until the first server message shows which engine continues.
struct Undecided {
    /// The `ClientHello` handshake message as sent.
    hello: Vec<u8>,
    /// The octets received so far.
    first: FirstFlight,
    rng: Box<dyn Random + Send>,
    config: Config,
    session_id: Vec<u8>,
    /// The TLS 1.2 resumption decision made when the `ClientHello` was built (the hello carries its session id and
    /// ticket); `None` when resumption is off or the floor is TLS 1.3.
    plan: Option<ResumePlan>,
    /// The TLS 1.0 or 1.1 session the hello offers, with `session_id` as its id.
    legacy: Option<tls10::Session>,
}

enum Choice {
    NeedMore,
    Tls13,
    Tls12,
    /// The `ServerHello` has `server_version` TLS 1.0 or 1.1 and no `supported_versions`.
    Legacy(u16),
}

/// A TLS client for TLS 1.3 and TLS 1.2 behind one interface. See the module documentation.
pub struct Client<A: Authenticator> {
    inner: Inner<A>,
    undecided: Option<Box<Undecided>>,
    out: Vec<u8>,
    /// The caller's clock (milliseconds on any monotonic scale; the one the stored sessions use).
    now_ms: u64,
    /// Where this connection keeps what its handshake produced; `Some` only when resumption is active.
    store: Option<SessionStoreHandle>,
    /// Credentials given before the first server message showed which engine continues.
    credentials: Vec<ClientCredential>,
}

impl<A: Authenticator> fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match (&self.inner, &self.undecided) {
            (Inner::Failed | Inner::Pending(_), _) => "failed",
            (_, Some(_)) => "awaiting ServerHello",
            (Inner::Tls13(_), None) => "TLS 1.3",
            (Inner::Tls12(_), None) => "TLS 1.2",
            (Inner::Legacy(_), None) => "legacy TLS (RFC 8996: MUST NOT be used)",
        };
        write!(f, "tls::Client({state}, secrets redacted)")
    }
}

/// The protocol the server selected, from the extensions it answered (RFC 7301 section 3.1, read: a `ProtocolNameList`
/// holding exactly one name). `None` when ALPN was not answered or the answer is malformed.
pub(crate) fn alpn_answer(extensions: &[(u16, Vec<u8>)]) -> Option<Vec<u8>> {
    let (_, data) = extensions.iter().find(|(t, _)| *t == ALPN)?;
    let mut r = Reader::new(data);
    let mut names = r.vec16().ok()?;
    r.finish().ok()?;
    let name = names.vec8().ok()?;
    (names.remaining() == 0).then(|| name.peek_rest().to_vec())
}

/// True when `answer`, the `extension_data` of a server's ALPN answer, holds exactly one protocol name and that name is
/// in `offered`, the `extension_data` the client sent (RFC 7301 section 3.1; RFC 9325 section 3.8 paragraph 4: a client
/// SHOULD abort when the server acknowledges ALPN without selecting a protocol from the client's list).
pub(crate) fn alpn_answer_was_offered(offered: &[u8], answer: &[u8]) -> bool {
    let Some(name) = alpn_answer(&[(ALPN, answer.to_vec())]) else {
        return false;
    };
    let mut r = Reader::new(offered);
    let Ok(mut names) = r.vec16() else {
        return false;
    };
    if r.finish().is_err() {
        return false;
    }
    while names.remaining() > 0 {
        match names.vec8() {
            Ok(n) if n.peek_rest() == name.as_slice() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// The name of a `NamedGroup` code point (RFC 9846 Appendix B.3.1.4, read). The crate implements `x25519`,
/// `secp256r1`, `secp384r1`, `secp521r1`, `x448` and the five RFC 7919 groups.
#[must_use]
pub const fn group_name(code: u16) -> Option<&'static str> {
    match code {
        X25519 => Some("x25519"),
        SECP256R1 => Some("secp256r1"),
        SECP384R1 => Some("secp384r1"),
        SECP521R1 => Some("secp521r1"),
        X448 => Some("x448"),
        0x0100 => Some("ffdhe2048"),
        0x0101 => Some("ffdhe3072"),
        0x0102 => Some("ffdhe4096"),
        0x0103 => Some("ffdhe6144"),
        0x0104 => Some("ffdhe8192"),
        0x0200 => Some("MLKEM512"),
        0x0201 => Some("MLKEM768"),
        0x0202 => Some("MLKEM1024"),
        0x11EB => Some("SecP256r1MLKEM768"),
        0x11EC => Some("X25519MLKEM768"),
        0x11ED => Some("SecP384r1MLKEM1024"),
        _ => None,
    }
}

/// The name of a `SignatureScheme` code point (RFC 9846 Appendix B.3.1.3, read).
#[must_use]
pub const fn signature_scheme_name(code: u16) -> Option<&'static str> {
    match code {
        0x0401 => Some("rsa_pkcs1_sha256"),
        0x0501 => Some("rsa_pkcs1_sha384"),
        0x0601 => Some("rsa_pkcs1_sha512"),
        0x0403 => Some("ecdsa_secp256r1_sha256"),
        0x0503 => Some("ecdsa_secp384r1_sha384"),
        0x0603 => Some("ecdsa_secp521r1_sha512"),
        0x0804 => Some("rsa_pss_rsae_sha256"),
        0x0805 => Some("rsa_pss_rsae_sha384"),
        0x0806 => Some("rsa_pss_rsae_sha512"),
        0x0807 => Some("ed25519"),
        0x0808 => Some("ed448"),
        0x0809 => Some("rsa_pss_pss_sha256"),
        0x080a => Some("rsa_pss_pss_sha384"),
        0x080b => Some("rsa_pss_pss_sha512"),
        0x0904 => Some("mldsa44"),
        0x0905 => Some("mldsa65"),
        0x0906 => Some("mldsa87"),
        0x0201 => Some("rsa_pkcs1_sha1"),
        0x0203 => Some("ecdsa_sha1"),
        _ => None,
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

/// The [`ProtocolVersion`] of a legacy wire value.
fn version_of(wire: u16) -> Option<ProtocolVersion> {
    tls10::LegacyVersion::from_wire(wire).map(tls10::LegacyVersion::protocol)
}

fn plaintext_alert(alert: Alert) -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, alert.to_u8()]
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection and queues the `ClientHello`. For a configuration with resumption active use
    /// [`Client::new_at`], which supplies the clock resumption needs.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the random source fails (nothing is queued), when resumption is active (it needs a
    /// clock), or the engine's refusal of a combination it cannot honour.
    pub fn new(config: Config, rng: Box<dyn Random + Send>, auth: A) -> Result<Self> {
        if config.resumption_active() {
            return Err(Error::Invalid(
                "resumption needs a clock: use Client::new_at",
            ));
        }
        Self::new_at(config, rng, auth, 0)
    }

    /// As [`Client::new`], telling the connection the time (`now_ms`, milliseconds on any monotonic scale of the
    /// caller's choosing, the one its [`SessionStore`] uses). With resumption active ([`ConfigBuilder::resumption`])
    /// the stored TLS 1.3 ticket for the server name (single use: it leaves the store now, whatever the server
    /// answers) and the stored TLS 1.2 session (it stays) are offered in the one `ClientHello`: the ticket as a
    /// `pre_shared_key` with `psk_dhe_ke`, the session by its id and ticket (RFC 5246 section 7.3, RFC 5077), the
    /// `legacy_session_id` of the combined hello being the session's. A server that does not resume gets, and gives,
    /// a full handshake on the same connection. Without a stored entry the hello only asks for tickets
    /// (`psk_key_exchange_modes`, an empty `session_ticket`), so the handshake leaves something to resume.
    ///
    /// # Errors
    ///
    /// As [`Client::new`], except that a clock is given; also when the session store is borrowed elsewhere.
    #[allow(clippy::too_many_lines)] // one connection start, branch by branch
    pub fn new_at(
        config: Config,
        mut rng: Box<dyn Random + Send>,
        auth: A,
        now_ms: u64,
    ) -> Result<Self> {
        let store = config
            .resumption_active()
            .then(|| config.session_store.clone())
            .flatten();
        if config.ceiling < ProtocolVersion::Tls12 {
            return Self::new_legacy_only(&config, rng, auth, store, now_ms);
        }
        if config.ceiling < ProtocolVersion::Tls13 {
            return Self::new_tls12_only(&config, rng, auth, store, now_ms);
        }
        let random: [u8; 32] = draw(&mut *rng)?;
        let session_id = if config.middlebox_compatibility {
            draw::<32>(&mut *rng)?.to_vec()
        } else {
            Vec::new()
        };
        let legacy_session = Self::stored_legacy(&config, true, store.as_ref(), now_ms)?;
        let compat_id = legacy_session
            .as_ref()
            .map_or(&session_id, |s| &s.state.session_id);
        let plan = Self::plan_tls12(&config, &mut *rng, compat_id, store.as_ref(), now_ms)?;
        let hello_id = plan.as_ref().map_or(&session_id, |p| &p.session_id);
        let (inputs, extra) = Self::draw_inputs(&config, random, hello_id, &mut *rng)?;
        let legacy = if config.floor <= ProtocolVersion::Tls12 {
            LegacyOffer {
                cipher_suites: config.suites_pre13(),
                older_versions: [ProtocolVersion::Tls11, ProtocolVersion::Tls10]
                    .into_iter()
                    .filter(|v| *v >= config.floor)
                    .map(tls10::LegacyVersion::wire_of)
                    .collect(),
            }
        } else {
            LegacyOffer::default()
        };
        let extensions = Self::combined_extensions(&config, plan.as_ref(), store.is_some());
        let cfg13 = tls13::Config {
            server_name: config.server_name.clone(),
            cipher_suites: config.suites_13(),
            supported_groups: config.groups.clone(),
            key_share_groups: vec![tls13::NamedGroup(config.groups[0])],
            signature_algorithms: config.signature_schemes.clone(),
            signature_algorithms_cert: config.signature_schemes_cert.clone(),
            server_certificate_types: config.server_certificate_types.clone(),
            client_certificate_types: config.client_certificate_types.clone(),
            extensions,
            // A non-empty session id (a cached TLS 1.2 session's) makes the TLS 1.3 handshake look like a TLS 1.2
            // resumption, so the dummy `ChangeCipherSpec` goes with it (RFC 9846 Appendix E.4, read).
            compatibility_mode: config.middlebox_compatibility || !hello_id.is_empty(),
            certificate_request: config.certificate_request,
            key_log: config.key_log.clone(),
            record_size_limit: config.record_size_limit,
        };
        let resume = match (&store, config.server_name.as_deref()) {
            (Some(handle), Some(name)) => tls13::ResumeConfig {
                // A CNSA 2.0 connection resumes only what a CNSA 2.0 connection received.
                ticket: handle
                    .with(|store| store.take(name, now_ms))?
                    .filter(|t| !config.cnsa2 || t.is_cnsa2(crate::resume::Transport::Tls)),
                now_ms,
                store_tickets: true,
            },
            _ => tls13::ResumeConfig::off(),
        };
        let with_certificate = !config.external_psks_with_certificate.is_empty();
        let mut c13 = tls13::Client::new_facade(
            cfg13,
            inputs,
            extra,
            auth,
            legacy,
            resume,
            tls13::PskConfig {
                external: if with_certificate {
                    config.external_psks_with_certificate.clone()
                } else {
                    config.external_psks.clone()
                },
                with_certificate,
                early_data: config.early_data,
                ..tls13::PskConfig::default()
            },
        )?;
        c13.set_record_version_policy(config.record_version_policy);
        if config.cnsa2 {
            c13.set_cnsa2();
        }
        let out = c13.take_output();
        let undecided = if config.floor <= ProtocolVersion::Tls12 {
            Some(Box::new(Undecided {
                hello: hello_from_record(&out)?,
                first: FirstFlight::default(),
                rng,
                config,
                session_id: plan.as_ref().map_or(session_id, |p| p.session_id.clone()),
                plan,
                legacy: legacy_session,
            }))
        } else {
            None
        };
        Ok(Self {
            inner: Inner::Tls13(Box::new(c13)),
            undecided,
            out,
            now_ms,
            store,
            credentials: Vec::new(),
        })
    }

    /// The extensions of the combined `ClientHello` for the TLS 1.3 engine: its own, the TLS 1.2 ones as raw entries
    /// (so a HelloRetryRequest repeats them), ALPN. `tickets` asks for TLS 1.3 tickets (`psk_key_exchange_modes`).
    fn combined_extensions(
        config: &Config,
        plan: Option<&ResumePlan>,
        tickets: bool,
    ) -> Vec<ClientExtension> {
        let mut extensions = Vec::new();
        if config.sni_name().is_some() {
            extensions.push(ClientExtension::ServerName);
        }
        if config.post_handshake_auth {
            extensions.push(ClientExtension::PostHandshakeAuth);
        }
        extensions.extend([
            ClientExtension::SupportedGroups,
            ClientExtension::KeyShare,
            ClientExtension::SupportedVersions,
            ClientExtension::SignatureAlgorithms,
        ]);
        if config.signature_schemes_cert.is_some() {
            extensions.push(ClientExtension::SignatureAlgorithmsCert);
        }
        if !config.certificate_authorities.is_empty() {
            extensions.push(ClientExtension::CertificateAuthorities(
                config.certificate_authorities.clone(),
            ));
        }
        if config.certificate_status {
            extensions.push(ClientExtension::StatusRequest);
        }
        extensions.push(ClientExtension::ServerCertificateType);
        extensions.push(ClientExtension::ClientCertificateType);
        extensions.push(ClientExtension::Cookie);
        // Always listed, with or without a session store: a server issues tickets only to a client that lists a PSK
        // mode (RFC 9846 section 4.3.9), and Windows Server 2025 (Schannel) answers a hello without it by completing
        // the handshake and then sending `internal_error` (probe evidence in `docs/notes/interop.md`). Only
        // `psk_dhe_ke` is ever offered; a ticket the server sends without a store is read and dropped.
        let _ = tickets;
        extensions.push(ClientExtension::PskKeyExchangeModes(vec![1]));
        if config.floor <= ProtocolVersion::Tls12 {
            let send_ems = plan.is_none_or(|p| p.send_ems);
            if config.ems != ExtendedMainSecret::Off && send_ems {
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
            if let Some(ticket) = plan.and_then(|p| p.ticket_extension.clone()) {
                extensions.push(ClientExtension::Raw {
                    typ: SESSION_TICKET,
                    data: ticket,
                });
            }
        }
        if let Some(data) = config.alpn_data() {
            extensions.push(ClientExtension::Raw { typ: ALPN, data });
        }
        if config.signed_certificate_timestamps {
            // RFC 6962 section 3.3.1: empty `extension_data`.
            extensions.push(ClientExtension::Raw {
                typ: SIGNED_CERTIFICATE_TIMESTAMP,
                data: Vec::new(),
            });
        }
        extensions
    }

    /// What a TLS 1.2 resumption puts in the `ClientHello`: the stored session for the server name (if any, it
    /// stays in the store), the ticket request, and the engine state that answers the `ServerHello`. `None` unless
    /// resumption is active and TLS 1.2 is in range. A session that has the extended main secret is not offered when
    /// the policy is `Off` (the hello then would not carry the extension, which RFC 7627 section 5.3 requires of it).
    /// A session that lacks it is not offered when the policy is `Required` (its hello would omit the extension, so
    /// neither the resumption nor the fallback full handshake could satisfy the policy): the hello is an ordinary one.
    fn plan_tls12(
        config: &Config,
        rng: &mut dyn Random,
        compat_id: &[u8],
        store: Option<&SessionStoreHandle>,
        now_ms: u64,
    ) -> Result<Option<ResumePlan>> {
        let (Some(handle), Some(name)) = (store, config.server_name.as_deref()) else {
            return Ok(None);
        };
        if config.floor > ProtocolVersion::Tls12 {
            return Ok(None);
        }
        let session = handle
            .with(|store| store.get12(name, now_ms))?
            .filter(|s| !(s.extended_main_secret && config.ems == ExtendedMainSecret::Off));
        let session = session
            .filter(|s| s.extended_main_secret || config.ems != ExtendedMainSecret::Required);
        let mut resume = Resume12::new(config.session_policy, now_ms);
        if let Some(s) = session {
            resume = resume.with_session(s);
        }
        let plan = resume_plan(
            resume,
            || Ok(draw::<32>(rng)?.to_vec()),
            compat_id,
            Some(name),
            &config.suites_12(),
        )?;
        Ok(Some(plan))
    }

    fn draw_inputs(
        config: &Config,
        random: [u8; 32],
        session_id: &[u8],
        rng: &mut dyn Random,
    ) -> Result<(ClientInputs, tls13::ExtraSecrets)> {
        let mut extra = tls13::ExtraSecrets::default();
        let mut inputs = ClientInputs {
            random,
            legacy_session_id: session_id.to_vec(),
            x25519_secret: None,
            p256_secret: None,
            p384_secret: None,
        };
        for &g in &config.groups {
            match draw_group_secret(rng, g)? {
                GroupSecret::X25519(ref k) => inputs.x25519_secret = Some(*k),
                GroupSecret::P256(ref k) => inputs.p256_secret = Some(*k),
                GroupSecret::P384(ref k) => inputs.p384_secret = Some(*k),
                GroupSecret::P521(ref k) => extra.p521_secret = Some(*k),
                GroupSecret::X448(ref k) => extra.x448_secret = Some(*k),
                GroupSecret::Ffdhe(g, ref mut k) => {
                    extra.ffdhe_secrets.push((g, core::mem::take(k)));
                }
                GroupSecret::Kem(g, ref mut k) => extra.kem_secrets.push((g, core::mem::take(k))),
            }
        }
        Ok((inputs, extra))
    }

    /// A client whose ceiling is TLS 1.1 or below: the legacy engine builds and sends its own `ClientHello`.
    fn new_legacy_only(
        config: &Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        store: Option<SessionStoreHandle>,
        now_ms: u64,
    ) -> Result<Self> {
        let c10_config = config.legacy_config(false);
        let mut c10 = if store.is_some() {
            let mut resume = tls10::Resume::new(config.session_policy, now_ms);
            if let Some(s) = Self::stored_legacy(config, false, store.as_ref(), now_ms)? {
                resume = resume.with_session(s);
            }
            tls10::Client::new_resuming(c10_config, rng, auth, resume)?
        } else {
            tls10::Client::new(c10_config, rng, auth)?
        };
        let out = c10.take_output();
        Ok(Self {
            inner: Inner::Legacy(Box::new(c10)),
            undecided: None,
            credentials: Vec::new(),
            out,
            now_ms,
            store,
        })
    }

    /// The stored TLS 1.0 or 1.1 session this connection may offer. A `combined` hello also serves TLS 1.2 and later,
    /// whose handshakes need `extended_master_secret` in it, so only a session that used the extension goes there
    /// (RFC 7627 section 5.3 forbids offering the other kind with it).
    fn stored_legacy(
        config: &Config,
        combined: bool,
        store: Option<&SessionStoreHandle>,
        now_ms: u64,
    ) -> Result<Option<tls10::Session>> {
        let (Some(handle), Some(name)) = (store, config.server_name.as_deref()) else {
            return Ok(None);
        };
        if config.floor >= ProtocolVersion::Tls12 {
            return Ok(None);
        }
        let legacy = config.legacy_config(combined);
        Ok(handle
            .with(|store| store.get_legacy(name, now_ms))?
            .filter(|s| {
                tls10::may_offer(&legacy, s, config.session_policy, now_ms)
                    && (!combined
                        || (s.state.extended_main_secret && config.ems != ExtendedMainSecret::Off))
            }))
    }

    fn new_tls12_only(
        config: &Config,
        mut rng: Box<dyn Random + Send>,
        auth: A,
        store: Option<SessionStoreHandle>,
        now_ms: u64,
    ) -> Result<Self> {
        let random: [u8; 32] = draw(&mut *rng)?;
        let legacy_session = Self::stored_legacy(config, true, store.as_ref(), now_ms)?;
        let compat_id = legacy_session
            .as_ref()
            .map_or(&[][..], |s| &s.state.session_id);
        let plan = Self::plan_tls12(config, &mut *rng, compat_id, store.as_ref(), now_ms)?;
        if config.fallback_scsv
            && (legacy_session.is_some() || plan.as_ref().is_some_and(ResumePlan::offers_session))
        {
            // RFC 7507 section 4: a resumption at the negotiated version MUST NOT carry the value.
            return Err(Error::Invalid("TLS_FALLBACK_SCSV with a resumption"));
        }
        let hello = Self::encode_tls12_hello(config, &random, plan.as_ref())?;
        if config.floor < ProtocolVersion::Tls12 {
            // TLS 1.0 and 1.1 are allowed: the `ServerHello` decides which engine takes over, so the Authenticator
            // and the random source wait (`Client::handle_input`).
            let mut out = Vec::new();
            crate::record::Tls12Sender::new().write(
                crate::record::ContentType::Handshake,
                &hello,
                &mut out,
            )?;
            let session_id = plan.as_ref().map_or(Vec::new(), |p| p.session_id.clone());
            return Ok(Self {
                // (A legacy session is offered only below a TLS 1.2 floor, so this is where it goes.)
                inner: Inner::Pending(Some(auth)),
                credentials: Vec::new(),
                undecided: Some(Box::new(Undecided {
                    hello,
                    first: FirstFlight::default(),
                    rng,
                    config: config.clone(),
                    session_id,
                    plan,
                    legacy: legacy_session,
                })),
                out,
                now_ms,
                store,
            });
        }
        let sid = plan.as_ref().map_or(&[][..], |p| p.session_id.as_slice());
        let tls12_config = config.tls12_config(sid);
        let offered = config.tls12_offered(plan.as_ref().is_none_or(|p| p.send_ems));
        let mut c12 = match plan {
            Some(plan) => {
                tls12::Client::continue_resuming(tls12_config, offered, rng, auth, &hello, plan)?
            }
            None => tls12::Client::continue_after_client_hello(
                tls12_config,
                offered,
                rng,
                auth,
                &hello,
            )?,
        };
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
            now_ms,
            store,
            credentials: Vec::new(),
        })
    }

    /// The ClientHello of a client whose ceiling is TLS 1.2 (RFC 5246 section 7.4.1.2 and the extensions of RFC 6066
    /// section 3, RFC 7301 section 3.1, RFC 7627 section 5.1, RFC 5746 section 3.2, RFC 8422 section 5.1).
    #[allow(clippy::too_many_lines)] // one ClientHello, field by field
    fn encode_tls12_hello(
        config: &Config,
        random: &[u8; 32],
        plan: Option<&ResumePlan>,
    ) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u16(msg::TLS12_VERSION);
        w.bytes(random);
        w.vec8(|w| {
            if let Some(p) = plan {
                w.bytes(&p.session_id);
            }
            Ok(())
        })?;
        w.vec16(|w| {
            for s in &config.cipher_suites {
                w.u16(*s);
            }
            if config.fallback_scsv {
                // Last, after every suite the client means to negotiate (RFC 7507 section 4).
                w.u16(msg::TLS_FALLBACK_SCSV);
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
            if config.ems != ExtendedMainSecret::Off && plan.is_none_or(|p| p.send_ems) {
                w.u16(extension_type::EXTENDED_MASTER_SECRET);
                w.u16(0);
            }
            w.u16(extension_type::RENEGOTIATION_INFO);
            w.vec16(|w| w.vec8(|_| Ok(())))?;
            if config.any_ecdhe_12() {
                w.u16(extension_type::SUPPORTED_GROUPS);
                w.vec16(|w| {
                    w.vec16(|w| {
                        // RFC 10015: finite-field groups are never offered for TLS 1.2 (decision D9).
                        for g in config.groups_12() {
                            w.u16(g);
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
                    for s in config.schemes_12() {
                        w.u16(s);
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
            if let Some(length) = config.max_fragment_length {
                // RFC 6066 section 4: one octet, the code of the length.
                w.u16(extension_type::MAX_FRAGMENT_LENGTH);
                w.vec16(|w| {
                    w.u8(length.code());
                    Ok(())
                })?;
            }
            if let Some(limit) = config.record_size_limit {
                // RFC 8449 section 4 paragraph 6: 2^14 at most in a hello that offers no TLS 1.3.
                w.u16(extension_type::RECORD_SIZE_LIMIT);
                w.vec16(|w| {
                    w.u16(limit.min(1 << 14));
                    Ok(())
                })?;
            }
            if config.certificate_status {
                w.u16(extension_type::STATUS_REQUEST);
                w.vec16(|w| {
                    w.bytes(&msg::OCSP_STATUS_REQUEST);
                    Ok(())
                })?;
            }
            if config.signed_certificate_timestamps {
                // RFC 6962 section 3.3.1: empty `extension_data`.
                w.u16(SIGNED_CERTIFICATE_TIMESTAMP);
                w.u16(0);
            }
            if let Some(ticket) = plan.and_then(|p| p.ticket_extension.as_deref()) {
                w.u16(SESSION_TICKET);
                w.vec16(|w| {
                    w.bytes(ticket);
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        msg::encode_handshake(handshake_type::CLIENT_HELLO, w.as_slice())
    }

    // ---- looking at the first server message ----

    /// Reads just enough of the buffered records to see what the first handshake message is, without interpreting it:
    /// a `ServerHello` without `supported_versions` is a TLS 1.2 (or older) answer; everything else, including a record
    /// that is not a handshake record or does not parse, goes to the TLS 1.3 engine, which owns the alerts.
    ///
    /// So does a handshake record that is empty or longer than 2^14 (RFC 9846 section 5.1 paragraphs 4 and 8), at its
    /// header: empty records would otherwise be buffered for ever, adding nothing to the message whose size is
    /// limited. `u.buf` only grows from one call to the next, and `u.pos` says how much of it has been read.
    fn classify(u: &mut FirstFlight) -> Choice {
        loop {
            let Some(header) = u.buf.get(u.pos..u.pos + 5) else {
                return Choice::NeedMore;
            };
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if header[0] != 22 || len == 0 || len > MAX_PLAINTEXT_LEN {
                return Choice::Tls13;
            }
            let Some(fragment) = u.buf.get(u.pos + 5..u.pos + 5 + len) else {
                return Choice::NeedMore;
            };
            u.message.extend_from_slice(fragment);
            u.pos += 5 + len;
            if let [_, a, b, c, ..] = u.message[..] {
                let need = 4 + ((usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c));
                if need > 4 + MAX_FIRST_SERVER_MESSAGE {
                    return Choice::Tls13;
                }
                if u.message.len() >= need {
                    return Self::classify_message(&u.message[..need]);
                }
            }
        }
    }

    fn classify_message(m: &[u8]) -> Choice {
        if m[0] != handshake_type::SERVER_HELLO {
            return Choice::Tls13;
        }
        let parsed = (|| -> Result<(u16, bool)> {
            let mut r = Reader::new(&m[4..]);
            let version = r.u16()?;
            r.take(32)?;
            r.vec8()?;
            r.u16()?;
            r.u8()?;
            if r.remaining() == 0 {
                return Ok((version, false));
            }
            let mut exts = r.vec16()?;
            r.finish()?;
            while exts.remaining() > 0 {
                let t = exts.u16()?;
                exts.vec16()?;
                if t == SUPPORTED_VERSIONS {
                    return Ok((version, true));
                }
            }
            Ok((version, false))
        })();
        match parsed {
            Ok((v, false)) if tls10::LegacyVersion::from_wire(v).is_some() => Choice::Legacy(v),
            Ok((_, false)) => Choice::Tls12,
            Ok((_, true)) | Err(_) => Choice::Tls13,
        }
    }

    // ---- the common interface ----

    /// The octets to send, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        let engine = match &mut self.inner {
            Inner::Tls13(c) => c.take_output(),
            Inner::Tls12(c) => c.take_output(),
            Inner::Legacy(c) => c.take_output(),
            Inner::Failed | Inner::Pending(_) => Vec::new(),
        };
        after(core::mem::take(&mut self.out), engine)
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
                tls13::Event::CertificateStatus { entry, response } => {
                    Event::CertificateStatus { entry, response }
                }
            }),
            Inner::Tls12(c) => c.poll_event().map(|e| match e {
                tls12::Event::HandshakeComplete => Event::HandshakeComplete,
                tls12::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls12::Event::Closed => Event::PeerClosed,
                tls12::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls12::Event::TruncatedClose => Event::TruncatedClose,
                tls12::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls12::Event::AlertSent(a) => Event::AlertSent(a),
                tls12::Event::CertificateStatus { entry, response } => {
                    Event::CertificateStatus { entry, response }
                }
            }),
            Inner::Legacy(c) => c.poll_event().map(|e| match e {
                tls10::Event::LegacyProtocol(v) => Event::LegacyProtocol(v.protocol()),
                tls10::Event::HandshakeComplete => Event::HandshakeComplete,
                tls10::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls10::Event::Closed => Event::PeerClosed,
                tls10::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls10::Event::TruncatedClose => Event::TruncatedClose,
                tls10::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls10::Event::AlertSent(a) => Event::AlertSent(a),
            }),
            Inner::Failed | Inner::Pending(_) => None,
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
        u.first.buf.extend_from_slice(data);
        let choice = match Self::classify(&mut u.first) {
            // A TLS 1.2 ceiling with legacy versions allowed has no TLS 1.3 engine: what is not a plain TLS 1.2 or
            // older `ServerHello` goes to the TLS 1.2 engine, whose checks give the alert.
            Choice::Tls13 if matches!(self.inner, Inner::Pending(_)) => Choice::Tls12,
            other => other,
        };
        match choice {
            Choice::NeedMore => {
                self.undecided = Some(u);
                Ok(())
            }
            Choice::Tls13 => self.forward(&u.first.buf),
            Choice::Legacy(v)
                if u.config.legacy_tls == LegacyTls::Allowed
                    && version_of(v).is_some_and(|v| v >= u.config.floor) =>
            {
                self.switch_to_legacy(*u)
            }
            Choice::Tls12 | Choice::Legacy(_) => {
                let Undecided {
                    hello,
                    first,
                    rng,
                    config,
                    session_id,
                    plan,
                    legacy: _,
                } = *u;
                let auth = match core::mem::replace(&mut self.inner, Inner::Failed) {
                    Inner::Tls13(c13) => (*c13).into_authenticator(),
                    Inner::Pending(Some(a)) => a,
                    _ => return Err(Error::Invalid("connection is closed")),
                };
                let offered = config.tls12_offered(plan.as_ref().is_none_or(|p| p.send_ems));
                let mut c12 = match plan {
                    Some(plan) => tls12::Client::continue_resuming(
                        config.tls12_config(&session_id),
                        offered,
                        rng,
                        auth,
                        &hello,
                        plan,
                    )?,
                    None => tls12::Client::continue_after_client_hello(
                        config.tls12_config(&session_id),
                        offered,
                        rng,
                        auth,
                        &hello,
                    )?,
                };
                c12.set_record_version_policy(config.record_version_policy);
                self.inner = Inner::Tls12(Box::new(c12));
                self.forward(&first.buf)
            }
        }
    }

    /// The `ServerHello` chose TLS 1.0 or 1.1 and the caller allowed it: the legacy engine takes over the connection
    /// with the `ClientHello` that was sent and the octets received so far.
    fn switch_to_legacy(&mut self, u: Undecided) -> Result<()> {
        let Undecided {
            hello,
            first,
            rng,
            config,
            legacy,
            ..
        } = u;
        let auth = match core::mem::replace(&mut self.inner, Inner::Failed) {
            Inner::Tls13(c13) => (*c13).into_authenticator(),
            Inner::Pending(Some(a)) => a,
            _ => return Err(Error::Invalid("connection is closed")),
        };
        let offered = tls10::Offered {
            extended_master_secret: config.ems != ExtendedMainSecret::Off,
            extensions: config.uninterpreted_extensions(),
            alpn: config.alpn_data(),
        };
        let c10 = if self.store.is_some() {
            let mut resume = tls10::Resume::new(config.session_policy, self.now_ms);
            if let Some(s) = legacy {
                resume = resume.with_session(s);
            }
            tls10::Client::continue_resuming(
                config.legacy_config(true),
                offered,
                rng,
                auth,
                &hello,
                resume,
            )?
        } else {
            tls10::Client::continue_after_client_hello(
                config.legacy_config(true),
                offered,
                rng,
                auth,
                &hello,
            )?
        };
        self.inner = Inner::Legacy(Box::new(c10));
        self.forward(&first.buf)
    }

    /// Gives the connection the credentials it may answer a CertificateRequest with, in order of preference (both
    /// versions; see [`tls13::Handshake::set_client_credentials`] and [`tls12::Handshake::set_client_credentials`]
    /// for how one is chosen). Call it right after the constructor and before the first server octets; a later call
    /// replaces the list. For post-handshake authentication (TLS 1.3, [`ConfigBuilder::post_handshake_auth`]) the
    /// credentials stay for the life of the connection.
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.credentials = credentials;
        if self.undecided.is_none() {
            self.pass_credentials();
        }
    }

    fn pass_credentials(&mut self) {
        // Moved only into an engine that can use them: a connection whose version is not yet decided keeps them
        // (`Pending`).
        match &mut self.inner {
            Inner::Tls13(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
            Inner::Tls12(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
            Inner::Legacy(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
            Inner::Failed | Inner::Pending(_) => {}
        }
    }

    /// The signature scheme of the client's most recent `CertificateVerify`, `None` while the client has sent none.
    #[must_use]
    pub fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().client_signature_scheme(),
            Inner::Tls12(c) => c.client_signature_scheme(),
            Inner::Legacy(c) => c.client_signature_scheme(),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    fn forward(&mut self, data: &[u8]) -> Result<()> {
        if !self.credentials.is_empty() {
            self.pass_credentials();
        }
        let now = self.now_ms;
        let r = match &mut self.inner {
            Inner::Tls13(c) => c.handle_input_at(data, now),
            Inner::Tls12(c) => {
                c.set_time(now);
                c.handle_input(data)
            }
            Inner::Legacy(c) => {
                c.set_time(now);
                c.handle_input(data)
            }
            Inner::Failed | Inner::Pending(_) => {
                return Err(Error::Invalid("connection is closed"));
            }
        };
        self.sync_store();
        r
    }

    /// Keeps in the session store what the handshake produced since the last call: TLS 1.3 tickets as they arrive, a
    /// TLS 1.2 session once the handshake completed, and the removal of a TLS 1.2 session that a failed connection
    /// had used (RFC 5246 section 7.2.2). Skipped while the caller holds the store: nothing is lost, the engine keeps
    /// it until the next call.
    fn sync_store(&mut self) {
        let Some(handle) = &self.store else {
            return;
        };
        let now = self.now_ms;
        let inner = &mut self.inner;
        // A busy store is skipped: nothing is lost, the engine keeps what it has until the next call.
        let _ = handle.with(|store| match inner {
            Inner::Tls13(c) => {
                if c.is_connected() {
                    c.store_tickets(store, now);
                }
            }
            Inner::Tls12(c) => c.update_store(store, now),
            Inner::Legacy(c) => c.update_store(store, now),
            Inner::Failed | Inner::Pending(_) => {}
        });
    }

    /// Tells the client the time (see [`Client::new_at`]): a ticket or session received from now on is stamped with
    /// it, and so is the age of what is kept. Values must not go backwards.
    pub fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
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
            Inner::Legacy(c) => c.resolve_authentication(verdict),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Ends the connection with a fatal alert of the caller's choosing.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn abort_with_alert(&mut self, alert: Alert) -> Result<()> {
        let r = match &mut self.inner {
            Inner::Tls13(c) => c.abort_with_alert(alert),
            Inner::Tls12(c) => c.abort_with_alert(alert),
            Inner::Legacy(c) => c.abort_with_alert(alert),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        };
        self.sync_store();
        r
    }

    /// Tells the client the transport ended; without a `close_notify` that is [`Event::TruncatedClose`].
    pub fn transport_closed(&mut self) {
        match &mut self.inner {
            Inner::Tls13(c) => c.transport_closed(),
            Inner::Tls12(c) => c.transport_closed(),
            Inner::Legacy(c) => c.transport_closed(),
            Inner::Failed | Inner::Pending(_) => {}
        }
        self.sync_store();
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
            Inner::Legacy(c) => c.send_application_data(data),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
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
            Inner::Legacy(c) => c.close(),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The negotiated version, once the `ServerHello` has chosen one.
    #[must_use]
    pub fn version(&self) -> Option<ProtocolVersion> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(_) => Some(ProtocolVersion::Tls13),
            Inner::Tls12(_) => Some(ProtocolVersion::Tls12),
            Inner::Legacy(c) => c.version().map(tls10::LegacyVersion::protocol),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The negotiated cipher suite code point, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().cipher_suite().map(|s| s.0),
            Inner::Tls12(c) => c.handshake().cipher_suite().map(|s| s.0),
            Inner::Legacy(c) => c.cipher_suite().map(|s| s.0),
            Inner::Failed | Inner::Pending(_) => None,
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
            Inner::Legacy(c) => Some(c.extended_master_secret()),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The `supported_groups` a TLS 1.3 server sent in its EncryptedExtensions (RFC 9846 section 4.3.7): every group it
    /// supports, most preferred first, sent when it prefers a group other than the one this connection's key share
    /// used. `None` when it sent none, for TLS 1.2 and below, and before EncryptedExtensions. Nothing acts on it; a
    /// caller may use it once the handshake has completed to choose the groups of later connections.
    #[must_use]
    pub fn server_supported_groups(&self) -> Option<Vec<u16>> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().server_supported_groups(),
            _ => None,
        }
    }

    /// The protocol the server selected in ALPN, when the caller listed protocols and the server answered one.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let list: &[(u16, Vec<u8>)] = match &self.inner {
            Inner::Tls13(c) => c.handshake().server_extensions(),
            Inner::Tls12(c) => c.handshake().server_extensions(),
            Inner::Legacy(c) => c.server_extensions(),
            Inner::Failed | Inner::Pending(_) => return None,
        };
        alpn_answer(list)
    }

    /// Sends 0-RTT early data ([`ConfigBuilder::early_data`]), after the constructor and before the handshake is
    /// complete. The data can be replayed (RFC 9846 appendix F.5); see [`tls13::Client::send_early_data`].
    ///
    /// # Errors
    ///
    /// As [`tls13::Client::send_early_data`]: early data was not offered or was rejected, the limit of the PSK would be
    /// passed, or the connection is over (nothing is sent then). [`Error::Invalid`] on a connection without TLS 1.3.
    pub fn send_early_data(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.inner {
            Inner::Tls13(c) if self.undecided.is_none() => c.send_early_data(data),
            _ => Err(Error::Invalid("early data was not offered")),
        }
    }

    /// Where the early data attempt stands (RFC 9846 section 4.3.10). Rejected data is never resent: the caller sends
    /// it again with [`Client::send_application_data`] if it is still wanted.
    #[must_use]
    pub fn early_data_status(&self) -> EarlyDataStatus {
        match &self.inner {
            Inner::Tls13(c) if self.undecided.is_none() => c.early_data_status(),
            _ => EarlyDataStatus::NotOffered,
        }
    }

    /// The kind of PSK the server selected: [`PskKind::Resumption`] for a ticket, [`PskKind::External`] for one of
    /// [`ConfigBuilder::external_psks`] or [`ConfigBuilder::external_psks_with_certificate`]. `None` when it selected
    /// none, before its `ServerHello`, and below TLS 1.3.
    #[must_use]
    pub fn accepted_psk(&self) -> Option<PskKind> {
        match &self.inner {
            Inner::Tls13(c) if self.undecided.is_none() => c.handshake().accepted_psk(),
            _ => None,
        }
    }

    /// The `max_fragment_length` in effect on a TLS 1.2 connection ([`ConfigBuilder::max_fragment_length`], or the one
    /// of the resumed session): `None` while the server has not agreed to one.
    #[must_use]
    pub fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        match &self.inner {
            Inner::Tls12(c) if self.undecided.is_none() => c.handshake().max_fragment_length(),
            _ => None,
        }
    }

    /// The server's `record_size_limit` (RFC 8449), once it answered [`ConfigBuilder::record_size_limit`]: no
    /// protected record sent to it holds more. `None` while not negotiated.
    #[must_use]
    pub fn peer_record_size_limit(&self) -> Option<u16> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().peer_record_size_limit(),
            Inner::Tls12(c) => c.handshake().peer_record_size_limit(),
            Inner::Legacy(_) | Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// True when the server took up `tls_cert_with_extern_psk` (RFC 9973): see
    /// [`ConfigBuilder::external_psks_with_certificate`].
    #[must_use]
    pub fn external_psk_with_certificate(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.external_psk_with_certificate(),
            Inner::Tls12(_) | Inner::Legacy(_) | Inner::Failed | Inner::Pending(_) => false,
        }
    }

    /// True when the server resumed: a TLS 1.3 handshake whose `ServerHello` accepted the offered ticket (no
    /// `Certificate` followed), or a TLS 1.2 handshake whose `ServerHello` echoed the offered session. `false` for a
    /// full handshake, including one that followed a refused offer (the fallback).
    #[must_use]
    pub fn resumed(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_resumed(),
            Inner::Tls12(c) => c.resumed(),
            Inner::Legacy(c) => c.resumed(),
            Inner::Failed | Inner::Pending(_) => false,
        }
    }

    /// The group of the key exchange, as a code point (`0x001d` is X25519): TLS 1.3 the `key_share` of the
    /// `ServerHello` (after a HelloRetryRequest the group it asked for), TLS 1.2 the curve of the `ServerKeyExchange`.
    /// `None` before the key exchange was accepted and for a resumed TLS 1.2 session (no key exchange happens).
    #[must_use]
    pub fn named_group(&self) -> Option<u16> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => c.named_group().map(|g| g.0),
            Inner::Tls12(c) => c.named_group().map(|g| g.0),
            Inner::Legacy(c) => c.named_group().map(|g| g.0),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The name of [`Client::named_group`] (see [`group_name`]): `None` before the exchange, `Some("unknown")` for a
    /// code point without a name.
    #[must_use]
    pub fn named_group_name(&self) -> Option<&'static str> {
        self.named_group()
            .map(|g| group_name(g).unwrap_or("unknown"))
    }

    /// The signature scheme the server used to prove its key: the `CertificateVerify` of TLS 1.3 or the
    /// `ServerKeyExchange` of TLS 1.2 (the Authenticator checked the signature). `None` before that message and for a
    /// resumed handshake, which has none.
    #[must_use]
    pub fn signature_scheme(&self) -> Option<SignatureScheme> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => c.server_signature_scheme(),
            Inner::Tls12(c) => c.server_signature_scheme(),
            Inner::Legacy(c) => c.server_signature_scheme(),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The name of [`Client::signature_scheme`] (see [`signature_scheme_name`]).
    #[must_use]
    pub fn signature_scheme_name(&self) -> Option<&'static str> {
        self.signature_scheme()
            .map(|s| signature_scheme_name(s.0).unwrap_or("unknown"))
    }

    /// Keying material bound to this connection (RFC 5705, RFC 9846 section 7.5): `length` octets for `label` and
    /// `context`, once the handshake is complete. TLS 1.3 treats an absent context as an empty one; TLS 1.2
    /// and the legacy versions distinguish them. A TLS 1.2 (or 1.0 or 1.1) session without the extended main secret is refused (RFC 7627 section 5.4); use
    /// [`Client::export_keying_material_without_ems`] to take the risk knowingly.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete; [`Error::Unsupported`] for the missing extended main
    /// secret; the exporter's own checks (reserved or malformed label, oversize context or length).
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(false, label, context, length)
    }

    /// As [`Client::export_keying_material`] without the extended main secret gate (TLS 1.2 and earlier; identical
    /// for TLS 1.3).
    ///
    /// # Errors
    ///
    /// As [`Client::export_keying_material`] except for the gate.
    pub fn export_keying_material_without_ems(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(true, label, context, length)
    }

    fn exporter(
        &self,
        legacy: bool,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        if self.undecided.is_some() || !self.is_established() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        match &self.inner {
            Inner::Tls13(c) => c.export_keying_material(label, context.unwrap_or(&[]), length),
            Inner::Tls12(c) if legacy => {
                c.export_keying_material_without_ems(label, context, length)
            }
            Inner::Tls12(c) => c.export_keying_material(label, context, length),
            Inner::Legacy(c) if legacy => {
                c.export_keying_material_without_ems(label, context, length)
            }
            Inner::Legacy(c) => c.export_keying_material(label, context, length),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The `tls-exporter` channel binding (RFC 9266): 32 octets from the exporter with the label
    /// `EXPORTER-Channel-Binding` and an empty context. TLS 1.2 gives it only with the extended main secret.
    ///
    /// # Errors
    ///
    /// As [`Client::export_keying_material`].
    pub fn tls_exporter_channel_binding(&self) -> Result<[u8; exporter::CHANNEL_BINDING_LEN]> {
        let v = self.export_keying_material(
            exporter::CHANNEL_BINDING_LABEL,
            Some(&[]),
            exporter::CHANNEL_BINDING_LEN,
        )?;
        <[u8; exporter::CHANNEL_BINDING_LEN]>::try_from(v.as_slice())
            .map_err(|_| Error::Invalid("exporter length"))
    }

    /// The `tls-server-end-point` channel binding (RFC 5929 section 4.1): the digest of the server's leaf certificate
    /// as received. The engines parse no certificate, so the caller says which hash the certificate's signature
    /// algorithm uses ([`CertSignatureHash`]). `None` when there is no certificate (before the `Certificate`
    /// message, or in a resumed handshake).
    #[must_use]
    pub fn tls_server_end_point(&self, signature_hash: CertSignatureHash) -> Option<Digest> {
        let leaf = self.peer_certificates().first()?;
        Some(exporter::tls_server_end_point(leaf, signature_hash))
    }

    /// Updates this side's sending keys (RFC 9846 section 4.7.3) and, when `request_peer` is true, asks the server to
    /// update its own. TLS 1.3 only: TLS 1.2 has no such message and renegotiation is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete or when the connection is over; [`Error::Unsupported`] on
    /// TLS 1.2; the engine's refusal of a second outstanding request.
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        if self.undecided.is_some() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        match &mut self.inner {
            Inner::Tls13(c) => c.key_update(request_peer),
            Inner::Tls12(_) => Err(Error::Unsupported("TLS 1.2 has no KeyUpdate")),
            Inner::Legacy(_) => Err(Error::Unsupported("TLS 1.0 and 1.1 have no KeyUpdate")),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The extensions of the `ServerHello` the handshake went on with, in the order received, as
    /// `(type, extension_data)`, whatever version it selected; empty before it. For TLS 1.3 these are the few that
    /// message may carry (the selected version, the server's key share, a selected PSK index); the rest of a TLS 1.3
    /// server's answers are in [`Client::encrypted_extensions`]. The crate has checked them; this is for a caller that
    /// reports what a server sent, or reads the answer to an extension the crate offers without interpreting
    /// ([`Config::with_signed_certificate_timestamps`]).
    #[must_use]
    pub fn server_hello_extensions(&self) -> &[(u16, Vec<u8>)] {
        if self.undecided.is_some() {
            return &[];
        }
        match &self.inner {
            Inner::Tls13(c) => c.handshake().server_hello_extensions(),
            Inner::Tls12(c) => c.handshake().server_hello_extensions(),
            Inner::Legacy(c) => c.server_hello_extensions(),
            Inner::Failed | Inner::Pending(_) => &[],
        }
    }

    /// TLS 1.3: the extensions of the server's `EncryptedExtensions`, in the order received, as
    /// `(type, extension_data)`. Empty before that message and for TLS 1.2 and below, which have no such message.
    #[must_use]
    pub fn encrypted_extensions(&self) -> &[(u16, Vec<u8>)] {
        match &self.inner {
            Inner::Tls13(c) if self.undecided.is_none() => c.handshake().server_extensions(),
            _ => &[],
        }
    }

    /// TLS 1.3: the extensions of the `HelloRetryRequest`, when the server sent one before its `ServerHello` (the
    /// group it asked a key share for, a cookie). `None` when the handshake had no retry, and for TLS 1.2 and below.
    #[must_use]
    pub fn hello_retry_request_extensions(&self) -> Option<&[(u16, Vec<u8>)]> {
        match &self.inner {
            Inner::Tls13(c) if self.undecided.is_none() => {
                c.handshake().hello_retry_request_extensions()
            }
            _ => None,
        }
    }

    /// TLS 1.3: the extensions of each `CertificateEntry` of the server's `Certificate`, one list per certificate of
    /// [`Client::peer_certificates`] in the same order. A stapled OCSP response is among them (and is also given to the
    /// Authenticator); Signed Certificate Timestamps are, for a client that asked
    /// ([`Config::with_signed_certificate_timestamps`]). Empty for TLS 1.2 and below.
    #[must_use]
    pub fn certificate_entry_extensions(&self) -> &[Vec<(u16, Vec<u8>)>] {
        match &self.inner {
            Inner::Tls13(c) if self.undecided.is_none() => {
                c.handshake().certificate_entry_extensions()
            }
            _ => &[],
        }
    }

    /// The server's request for a client certificate, as received: the signature schemes, the names of the acceptable
    /// CAs and, for TLS 1.2 and below, the certificate types (TLS 1.0 and 1.1 send no scheme list, so theirs is
    /// empty). `None` when the server asked for none. The engine has answered the request from
    /// [`Client::set_client_credentials`]; this is for showing it.
    #[must_use]
    pub fn certificate_request_info(&self) -> Option<&crate::auth::CertificateRequestInfo> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => c.handshake().certificate_request_info(),
            Inner::Tls12(c) => c.handshake().certificate_request_info(),
            Inner::Legacy(c) => c.certificate_request_info(),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The facts of the session tickets the server has sent so far, oldest first, without the tickets: lifetime, the
    /// early data limit (TLS 1.3) and length. TLS 1.3 tickets arrive after the handshake, so the list grows as input is
    /// handled, and at most 16 are kept ([`Client::tickets_received`] counts all); a TLS 1.2 server sends at most one,
    /// in the handshake, and only to a client that offered `session_ticket` (which this client does with
    /// [`ConfigBuilder::resumption`]). They are recorded whether or not resumption is on.
    #[must_use]
    pub fn ticket_info(&self) -> Vec<crate::resume::TicketInfo> {
        if self.undecided.is_some() {
            return Vec::new();
        }
        match &self.inner {
            Inner::Tls13(c) => c.handshake().ticket_info().to_vec(),
            Inner::Tls12(c) => c.handshake().ticket_info().into_iter().collect(),
            Inner::Legacy(_) | Inner::Failed | Inner::Pending(_) => Vec::new(),
        }
    }

    /// How many session ticket messages the server has sent so far.
    #[must_use]
    pub fn tickets_received(&self) -> usize {
        if self.undecided.is_some() {
            return 0;
        }
        match &self.inner {
            Inner::Tls13(c) => c.handshake().tickets_received(),
            Inner::Tls12(c) => usize::from(c.handshake().ticket_info().is_some()),
            Inner::Legacy(_) | Inner::Failed | Inner::Pending(_) => 0,
        }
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
            Inner::Legacy(c) => c.peer_certificates(),
            Inner::Failed | Inner::Pending(_) => &[],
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

    /// The master secret of a TLS 1.0 or 1.1 connection, once derived (see `tls10::Client::main_secret`); `None`
    /// for every other version. It is a key: for a key-log file the caller asked for and nothing else.
    #[must_use]
    pub fn legacy_main_secret(&self) -> Option<&[u8]> {
        match &self.inner {
            Inner::Legacy(c) if self.undecided.is_none() => c.main_secret(),
            _ => None,
        }
    }

    /// The caller's Authenticator.
    #[must_use]
    pub fn authenticator(&self) -> Option<&A> {
        match &self.inner {
            Inner::Tls13(c) => Some(c.handshake().authenticator()),
            Inner::Tls12(c) => Some(c.authenticator()),
            Inner::Legacy(c) => Some(c.authenticator()),
            Inner::Pending(a) => a.as_ref(),
            Inner::Failed => None,
        }
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_connected(),
            Inner::Tls12(c) => c.is_established(),
            Inner::Legacy(c) => c.is_established(),
            Inner::Failed | Inner::Pending(_) => false,
        }
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_dead() || c.handshake().peer_closed(),
            Inner::Tls12(c) => c.is_closed(),
            Inner::Legacy(c) => c.is_closed(),
            Inner::Pending(_) => false,
            Inner::Failed => true,
        }
    }
}

// ---- the server -------------------------------------------------------------------------------------------------

/// The TLS 1.3 half of a [`Server`]: the engine's configuration and the credentials it chooses from (one per
/// [`tls13_server::ServerCredential`]; see [`tls13_server::CredentialSelector`] for how one is picked).
pub struct ServerTls13<S: tls13_server::Signer> {
    config: tls13_server::ServerConfig,
    credentials: Vec<tls13_server::ServerCredential<S>>,
    /// The CNSA 2.0 preset: see [`crate::cnsa2`].
    cnsa2: bool,
}

impl<S: tls13_server::Signer> ServerTls13<S> {
    /// One credential, as [`tls13_server::ServerHandshake::new`] takes it: the chain of
    /// [`tls13_server::ServerConfig::certificate_chain`] and `signer`.
    #[must_use]
    pub fn new(mut config: tls13_server::ServerConfig, signer: S) -> Self {
        let chain = core::mem::take(&mut config.certificate_chain);
        let mut credential = tls13_server::ServerCredential::new(chain, signer);
        credential.server_names.clone_from(&config.server_names);
        Self {
            config,
            credentials: vec![credential],
            cnsa2: false,
        }
    }

    /// Several credentials, chosen from per connection; see
    /// [`tls13_server::ServerHandshake::new_with_credentials`].
    #[must_use]
    pub fn with_credentials(
        config: tls13_server::ServerConfig,
        credentials: Vec<tls13_server::ServerCredential<S>>,
    ) -> Self {
        Self {
            config,
            credentials,
            cnsa2: false,
        }
    }

    /// The CNSA 2.0 server preset (see [`crate::cnsa2`]; see [`tls13_server`] for what is not hardened): TLS 1.3,
    /// `TLS_AES_256_GCM_SHA384`, `MLKEM1024`, the chain and an `mldsa87` signer, no early data, no external PSK.
    /// Nothing about those can be changed afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the signer's scheme is not `mldsa87` or the chain is empty.
    pub fn cnsa2(chain: Vec<Vec<u8>>, signer: S) -> Result<Self> {
        Self::cnsa2_with_credentials(vec![tls13_server::ServerCredential::new(chain, signer)])
    }

    /// As [`ServerTls13::cnsa2`] with several credentials (for names or a stapled OCSP response).
    ///
    /// # Errors
    ///
    /// As [`ServerTls13::cnsa2`], for any credential; a raw public key is refused.
    pub fn cnsa2_with_credentials(
        credentials: Vec<tls13_server::ServerCredential<S>>,
    ) -> Result<Self> {
        if credentials.is_empty()
            || credentials.iter().any(|c| {
                c.signer.scheme() != crate::cnsa2::SIGNATURE_SCHEME
                    || c.raw_public_key.is_some()
                    || c.chain.is_empty()
            })
        {
            return Err(Error::Invalid(
                "CNSA 2.0: every credential is a certificate chain with an mldsa87 signer",
            ));
        }
        let config = tls13_server::ServerConfig {
            cipher_suites: vec![tls13::CipherSuite(crate::cnsa2::CIPHER_SUITE)],
            groups: vec![tls13::NamedGroup(crate::cnsa2::GROUP)],
            ..tls13_server::ServerConfig::default()
        };
        Ok(Self {
            config,
            credentials,
            cnsa2: true,
        })
    }

    /// Requires a client certificate (give [`Server::with_client_authenticator`] the judge), naming the acceptable CAs
    /// (empty: no guidance). On the CNSA 2.0 preset the request lists `mldsa87` alone.
    #[must_use]
    pub fn require_client_certificate(mut self, certificate_authorities: Vec<Vec<u8>>) -> Self {
        let mut request = if self.cnsa2 {
            crate::cnsa2::client_auth_request()
        } else {
            crate::auth::ClientAuthConfig::required()
        };
        request.certificate_authorities = certificate_authorities;
        self.config.client_auth = Some(request);
        self
    }

    /// Gives the secrets of every connection to `log` ([`tls13_server::ServerConfig::key_log`], [`crate::keylog`]):
    /// test traffic only.
    #[must_use]
    pub fn with_key_log(mut self, log: KeyLog) -> Self {
        self.config.key_log = Some(log);
        self
    }

    /// Sets the ALPN protocols accepted ([`tls13_server::ServerConfig::alpn`]).
    #[must_use]
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.config.alpn = protocols;
        self
    }

    /// Lowers the handshake data buffered from a client ([`tls13_server::ServerConfig::max_handshake_size`]). The
    /// [`Server`] front end reads it for the first ClientHello as well. It changes none of the suites, groups or schemes
    /// of the CNSA 2.0 preset; a value too small for its post-quantum messages fails every handshake.
    #[must_use]
    pub fn with_max_handshake_size(mut self, octets: usize) -> Self {
        self.config.max_handshake_size = octets;
        self
    }

    /// The record-level engine for one connection, with its ephemeral secrets drawn from `rng`. On the CNSA 2.0 preset
    /// the engine stays a preset one: [`tls13_server::Server::with_resumption`] then seals tickets no other server
    /// opens (and refuses `psk_ke`), [`tls13_server::Server::with_early_data`] is an error and
    /// [`tls13_server::Server::with_external_psks`] makes the connection fail.
    ///
    /// # Errors
    ///
    /// The errors of [`tls13_server::Server::new_with_credentials`], or a failing random source.
    pub fn into_server(self, rng: &mut dyn Random) -> Result<tls13_server::Server<S>> {
        // ServerInputs holds the three classical groups; ExtraSecrets everything else (P-521, X448, FFDHE, ML-KEM).
        let classical: Vec<tls13::NamedGroup> = self
            .config
            .groups
            .iter()
            .copied()
            .filter(|g| [X25519, SECP256R1, SECP384R1].contains(&g.0))
            .collect();
        let inputs = tls13_server::ServerInputs::from_random(rng, &classical)?;
        let group_codes: Vec<u16> = self.config.groups.iter().map(|g| g.0).collect();
        let extra = tls13::ExtraSecrets::from_random(rng, &group_codes)?;
        let mut server = tls13_server::Server::new_with_credentials(
            self.config,
            inputs,
            extra,
            self.credentials,
        )?;
        if self.cnsa2 {
            server.enable_cnsa2()?;
        }
        Ok(server)
    }
}

enum ServerState<S: tls13_server::Signer> {
    /// The first ClientHello has not been read yet; both engines are built and wait.
    Undecided {
        tls13: Option<Box<tls13_server::Server<S>>>,
        tls12: Option<Box<tls12_server::Server>>,
    },
    Tls13(Box<tls13_server::Server<S>>),
    Tls12(Box<tls12_server::Server>),
    Failed,
}

/// Which engine a ClientHello belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelloDecision {
    NeedMore,
    Tls13,
    Tls12,
    /// Neither: the alert to send.
    Refuse(Alert),
}

/// The largest handshake message the server buffers to read the first ClientHello, whatever the engines accept. A
/// configuration with a lower `max_handshake_size` lowers it.
const MAX_FIRST_HELLO: usize = 1 << 17;

/// How far the records of the first ClientHello have been read, so that each octet is looked at once however the
/// client cuts its records and the transport cuts the stream.
#[derive(Default)]
struct FirstHello {
    /// The handshake octets of the records read so far.
    message: Vec<u8>,
    /// Where the next record starts in the buffered input.
    pos: usize,
}

/// Reads the first ClientHello out of the plaintext records in `buf` (without consuming them) and decides, by RFC 9846
/// section 4.3.1 and appendix E.2 with erratum 9040 (read), which engine serves it:
///
/// * `supported_versions` present: only it decides (4.3.1 paragraph 4); TLS 1.3 when it lists 0x0304 and a TLS 1.3 engine
///   exists, else TLS 1.2 when it lists 0x0303 and a TLS 1.2 engine exists, else `protocol_version`. Unknown versions
///   are ignored.
/// * Absent: TLS 1.2 when `legacy_version` is 0x0303 and a TLS 1.2 engine exists; anything else is `protocol_version`
///   (erratum 9040: TLS 1.2 or abort; RFC 9846 4.3.1 paragraph 3 lets a server abort a hello of 0x0304 or later).
/// * A hello that cannot be read goes to the TLS 1.3 engine when there is one, else the TLS 1.2 engine: their own
///   checks give the right alert.
///
/// A record of the hello that is empty or longer than 2^14 is refused here (RFC 9846 section 5.1; RFC 5246 section
/// 6.2.1): empty records would otherwise be buffered for ever, adding nothing to the message whose size is limited.
/// `buf` only grows from one call to the next, and `seen` says how much of it has been read.
fn decide_engine(
    buf: &[u8],
    seen: &mut FirstHello,
    limit: usize,
    has13: bool,
    has12: bool,
) -> HelloDecision {
    // The handshake message, across as many handshake records as it takes.
    let FirstHello { message, pos } = seen;
    loop {
        let Some(header) = buf.get(*pos..*pos + 5) else {
            return HelloDecision::NeedMore;
        };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != 22 || len == 0 {
            return HelloDecision::Refuse(Alert::UnexpectedMessage);
        }
        if len > MAX_PLAINTEXT_LEN {
            return HelloDecision::Refuse(Alert::RecordOverflow);
        }
        let Some(fragment) = buf.get(*pos + 5..*pos + 5 + len) else {
            return HelloDecision::NeedMore;
        };
        message.extend_from_slice(fragment);
        *pos += 5 + len;
        if message.len() >= 4 {
            if message[0] != 1 {
                return HelloDecision::Refuse(Alert::UnexpectedMessage);
            }
            let need = 4
                + (usize::from(message[1]) << 16
                    | usize::from(message[2]) << 8
                    | usize::from(message[3]));
            if need > limit {
                return HelloDecision::Refuse(Alert::IllegalParameter);
            }
            if message.len() >= need {
                message.truncate(need);
                break;
            }
        }
    }
    let unreadable = if has13 {
        HelloDecision::Tls13
    } else {
        HelloDecision::Tls12
    };
    let Ok((legacy_version, versions)) = read_hello_versions(&message[4..]) else {
        return unreadable;
    };
    match versions {
        Some(list) => {
            if has13 && list.contains(&0x0304) {
                HelloDecision::Tls13
            } else if has12 && list.contains(&0x0303) {
                HelloDecision::Tls12
            } else {
                HelloDecision::Refuse(Alert::ProtocolVersion)
            }
        }
        None if has12 && legacy_version == 0x0303 => HelloDecision::Tls12,
        None => HelloDecision::Refuse(Alert::ProtocolVersion),
    }
}

/// `legacy_version` and the versions of `supported_versions`, when the extension is there, of a ClientHello body.
fn read_hello_versions(body: &[u8]) -> Result<(u16, Option<Vec<u16>>)> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    r.take(32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    if r.is_empty() {
        return Ok((legacy_version, None));
    }
    let mut exts = r.vec16()?;
    r.finish()?;
    while !exts.is_empty() {
        let typ = exts.u16()?;
        let data = exts.vec16()?;
        if typ == SUPPORTED_VERSIONS {
            let mut d = data;
            let mut list = d.vec8()?;
            d.finish()?;
            let mut out = Vec::new();
            while !list.is_empty() {
                out.push(list.u16()?);
            }
            return Ok((legacy_version, Some(out)));
        }
    }
    Ok((legacy_version, None))
}

/// A TLS server for TLS 1.3 and TLS 1.2 behind one interface: it reads the first `ClientHello`, decides the version by
/// RFC 9846 section 4.3.1 and appendix E.2 (see [`Server::new`]) and continues as the TLS 1.3 server
/// ([`tls13_server::Server`]) or the TLS 1.2 server ([`tls12_server::Server`]), handed every octet received so far, so
/// every check and alert after the choice is that engine's. A supported API like the
/// engines (owner decision D32), and no more hardened than they are: see [`tls13_server`] and [`tls12_server`].
///
/// A TLS 1.3 server that negotiates TLS 1.2 sets the last eight octets of `ServerHello.random` to `DOWNGRD\x01`
/// (RFC 9846 section 4.2.3, read): the TLS 1.2 engine does it because [`Server::new`] marks it `tls13_capable` when a TLS
/// 1.3 configuration is given. The events are those of [`Client`] ([`Event`]).
pub struct Server<S: tls13_server::Signer> {
    state: ServerState<S>,
    /// Octets received before the version was decided.
    input: Vec<u8>,
    /// How much of them has been read.
    first_hello: FirstHello,
    /// Octets queued here: the alert of a refusal made before an engine took over.
    out: Vec<u8>,
    events: VecDeque<Event>,
    authenticator: Option<Box<dyn Authenticator + Send>>,
}

impl<S: tls13_server::Signer> fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match &self.state {
            ServerState::Undecided { .. } => "awaiting the ClientHello",
            ServerState::Tls13(_) => "TLS 1.3",
            ServerState::Tls12(_) => "TLS 1.2",
            ServerState::Failed => "failed",
        };
        write!(f, "tls::Server({state}, secrets redacted)")
    }
}

impl<S: tls13_server::Signer> Server<S> {
    /// Builds both engines and waits for the `ClientHello`. `tls13` and `tls12` say which versions this server speaks:
    /// with only one, a client that offers nothing else gets `protocol_version`. The randomness for the TLS 1.3 key
    /// shares is drawn now; the TLS 1.2 engine draws its own as it goes, and a failure of the
    /// source then ends the connection with `internal_error` ([`Server::handle_input`]).
    /// [`tls12_server::ServerConfig::tls13_capable`] is set when a TLS 1.3 configuration is present, which is what makes
    /// the TLS 1.2 side set the downgrade sentinel.
    ///
    /// A client that has proved nothing makes the server buffer what it sends of a handshake message. The limit is
    /// [`tls13_server::ServerConfig::max_handshake_size`] ([`ServerTls13::with_max_handshake_size`]) and
    /// [`tls12_server::ServerConfig::max_handshake_size`]; lower **both**. Until the version is decided the larger of
    /// the two holds, and never more than 128 KiB; a longer first ClientHello is `illegal_parameter`. Cut into
    /// one-octet records, the front end holds about six octets of records per octet of that message.
    ///
    /// For a server that requires the name set [`tls13_server::ServerConfig::require_server_name`] and
    /// [`tls12_server::ServerConfig::require_server_name`] (a TLS 1.3 ClientHello without it is `missing_extension`).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when neither version is given or the random source fails; any error of the engines'
    /// constructors (no credential, an unusable configuration).
    pub fn new(
        tls13: Option<ServerTls13<S>>,
        tls12: Option<tls12_server::ServerConfig>,
        mut rng: Box<dyn Random + Send>,
    ) -> Result<Self> {
        if tls13.is_none() && tls12.is_none() {
            return Err(Error::Invalid("no protocol version"));
        }
        let has13 = tls13.is_some();
        if tls12.is_some() && tls13.as_ref().is_some_and(|t| t.cnsa2) {
            return Err(Error::Invalid("CNSA 2.0 is TLS 1.3 only"));
        }
        let engine13 = match tls13 {
            Some(t) => Some(Box::new(t.into_server(&mut *rng)?)),
            None => None,
        };
        let engine12 = match tls12 {
            Some(mut c) => {
                c.tls13_capable = has13;
                Some(Box::new(tls12_server::Server::new(c, rng)?))
            }
            None => None,
        };
        Ok(Self {
            state: ServerState::Undecided {
                tls13: engine13,
                tls12: engine12,
            },
            input: Vec::new(),
            first_hello: FirstHello::default(),
            out: Vec::new(),
            events: VecDeque::new(),
            authenticator: None,
        })
    }

    /// Gives the server the Authenticator that judges a client's certificate, for the engine that ends up serving the
    /// connection (needed when the configuration requests client authentication; see
    /// [`tls13_server::ServerHandshake::with_client_authenticator`]).
    #[must_use]
    pub fn with_client_authenticator(mut self, auth: Box<dyn Authenticator + Send>) -> Self {
        self.authenticator = Some(auth);
        self
    }

    /// Switches resumption on, per version, before any input (`None`: that version issues and takes no tickets or
    /// sessions, the default). The keys, ledger and cache of the values are what connections share; see
    /// [`tls13_server::Server::with_resumption`] and [`tls12_server::Server::with_resumption`]. Give each connection
    /// the time with [`Server::set_time`] or the `now_ms` of the values, from one clock of the whole server.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] after input was consumed, for a version this server was not built with, or as the TLS 1.3
    /// engine refuses the settings.
    pub fn with_resumption(
        mut self,
        tls13: Option<Resumption13>,
        tls12: Option<Resumption12>,
    ) -> Result<Self> {
        if !self.input.is_empty() {
            return Err(Error::Invalid("resumption must be set before any input"));
        }
        let ServerState::Undecided {
            tls13: engine13,
            tls12: engine12,
        } = &mut self.state
        else {
            return Err(Error::Invalid("resumption must be set before any input"));
        };
        if (tls13.is_some() && engine13.is_none()) || (tls12.is_some() && engine12.is_none()) {
            return Err(Error::Invalid(
                "resumption for a version that is not served",
            ));
        }
        if let Some(r) = tls13 {
            if let Some(s) = engine13.take() {
                *engine13 = Some(Box::new((*s).with_resumption(r)?));
            }
        }
        if let Some(r) = tls12 {
            if let Some(s) = engine12.take() {
                *engine12 = Some(Box::new((*s).with_resumption(r)));
            }
        }
        Ok(self)
    }

    /// Tells the server the time (milliseconds, the clock of [`Resumption13::now_ms`] and [`Resumption12::now_ms`]): it
    /// ages tickets and sessions. No effect without resumption. Values must not go backwards.
    pub fn set_time(&mut self, now_ms: u64) {
        match &mut self.state {
            ServerState::Undecided { tls13, tls12 } => {
                if let Some(s) = tls13 {
                    s.set_time(now_ms);
                }
                if let Some(s) = tls12 {
                    s.set_time(now_ms);
                }
            }
            ServerState::Tls13(s) => s.set_time(now_ms),
            ServerState::Tls12(s) => s.set_time(now_ms),
            ServerState::Failed => {}
        }
    }

    /// The octets to send, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        let engine = match &mut self.state {
            ServerState::Tls13(s) => s.take_output(),
            ServerState::Tls12(s) => s.take_output(),
            ServerState::Undecided { .. } | ServerState::Failed => Vec::new(),
        };
        after(core::mem::take(&mut self.out), engine)
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        if let Some(e) = self.events.pop_front() {
            return Some(e);
        }
        match &mut self.state {
            ServerState::Tls13(s) => s.poll_event().map(event_of_tls13),
            ServerState::Tls12(s) => s.poll_event().map(event_of_tls12),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// Consumes octets from the client: any amount, split anywhere.
    ///
    /// # Errors
    ///
    /// Any protocol, record or Authenticator failure, as the engine reports it; the fatal alert, if one is to be sent,
    /// is already in [`Server::take_output`]. A first flight that fits neither version is `protocol_version`
    /// (RFC 9846 appendix E.2), one that does not start with a ClientHello record is `unexpected_message`, one longer
    /// than the first ClientHello may be is `illegal_parameter`, an empty record of it `unexpected_message`, a record
    /// over 2^14 `record_overflow`: each ends the connection with that alert, unprotected.
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        if matches!(self.state, ServerState::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        if !matches!(self.state, ServerState::Undecided { .. }) {
            return self.forward(data);
        }
        self.input.extend_from_slice(data);
        // Before the version is known the larger of the two limits holds; the chosen engine then applies its own.
        let (has13, has12, limit) = match &self.state {
            ServerState::Undecided { tls13, tls12 } => {
                let limit13 = tls13.as_ref().map_or(0, |s| s.handshake_limit());
                let limit12 = tls12.as_ref().map_or(0, |s| s.handshake_limit());
                (
                    tls13.is_some(),
                    tls12.is_some(),
                    limit13.max(limit12).min(MAX_FIRST_HELLO),
                )
            }
            _ => (false, false, 0),
        };
        match decide_engine(&self.input, &mut self.first_hello, limit, has13, has12) {
            HelloDecision::NeedMore => Ok(()),
            HelloDecision::Refuse(a) => Err(self.refuse(a)),
            decision @ (HelloDecision::Tls13 | HelloDecision::Tls12) => {
                let want13 = decision == HelloDecision::Tls13;
                self.first_hello = FirstHello::default();
                let ServerState::Undecided { tls13, tls12 } =
                    core::mem::replace(&mut self.state, ServerState::Failed)
                else {
                    return Err(Error::Invalid("connection is closed"));
                };
                let auth = self.authenticator.take();
                self.state = if want13 {
                    let mut s = tls13.ok_or(Error::Invalid("no TLS 1.3 engine"))?;
                    if let Some(a) = auth {
                        *s = (*s).with_client_authenticator(a);
                    }
                    ServerState::Tls13(s)
                } else {
                    let mut s = tls12.ok_or(Error::Invalid("no TLS 1.2 engine"))?;
                    if let Some(a) = auth {
                        *s = (*s).with_client_authenticator(a);
                    }
                    ServerState::Tls12(s)
                };
                let all = core::mem::take(&mut self.input);
                self.forward(&all)
            }
        }
    }

    fn forward(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.state {
            ServerState::Tls13(s) => s.handle_input(data),
            ServerState::Tls12(s) => s.handle_input(data),
            ServerState::Undecided { .. } | ServerState::Failed => {
                Err(Error::Invalid("connection is closed"))
            }
        }
    }

    /// Ends the connection with `a` before any engine took over: the alert goes out in the clear.
    fn refuse(&mut self, a: Alert) -> Error {
        self.state = ServerState::Failed;
        self.input = Vec::new();
        self.first_hello = FirstHello::default();
        self.out.extend_from_slice(&plaintext_alert(a));
        self.events.push_back(Event::AlertSent(a));
        Error::Alert(a)
    }

    /// Sends application data once the handshake is complete.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.state {
            ServerState::Tls13(s) => s.send_application_data(data),
            ServerState::Tls12(s) => s.send_application_data(data),
            ServerState::Undecided { .. } | ServerState::Failed => Err(Error::Invalid(
                "application data before the handshake is complete",
            )),
        }
    }

    /// Queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the connection is over.
    pub fn close(&mut self) -> Result<()> {
        match &mut self.state {
            ServerState::Tls13(s) => {
                s.close();
                Ok(())
            }
            ServerState::Tls12(s) => s.close(),
            ServerState::Undecided { .. } | ServerState::Failed => {
                Err(Error::Invalid("connection is closed"))
            }
        }
    }

    /// The negotiated version, once the ClientHello has been read.
    #[must_use]
    pub fn version(&self) -> Option<ProtocolVersion> {
        match &self.state {
            ServerState::Tls13(_) => Some(ProtocolVersion::Tls13),
            ServerState::Tls12(_) => Some(ProtocolVersion::Tls12),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// The protocol selected by ALPN, once chosen; `None` without one.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().alpn().map(<[u8]>::to_vec),
            ServerState::Tls12(s) => s.handshake().alpn_protocol().map(<[u8]>::to_vec),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// The group of the key exchange, as a code point; `None` before it and for a resumed TLS 1.2 session.
    #[must_use]
    pub fn named_group(&self) -> Option<u16> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().named_group().map(|g| g.0),
            ServerState::Tls12(s) => s.handshake().group().map(|g| g.0),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// True when the handshake resumed a session or ticket: no certificate was sent or checked.
    #[must_use]
    pub fn resumed(&self) -> bool {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().is_resumed(),
            ServerState::Tls12(s) => s.handshake().resumed(),
            ServerState::Undecided { .. } | ServerState::Failed => false,
        }
    }

    /// As [`Client::extended_main_secret`].
    #[must_use]
    pub fn extended_main_secret(&self) -> Option<bool> {
        if !self.is_established() {
            return None;
        }
        match &self.state {
            ServerState::Tls13(_) => Some(true),
            ServerState::Tls12(s) => Some(s.handshake().extended_master_secret()),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// The client's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first), once
    /// [`Server::client_authenticated`]; empty otherwise, and on a resumed connection (see
    /// [`Server::resumed_client_certificate_sha256`]).
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().client_certificates(),
            ServerState::Tls12(s) => s.handshake().client_certificates(),
            ServerState::Undecided { .. } | ServerState::Failed => &[],
        }
    }

    /// True once the client proved a certificate in this connection and the Authenticator accepted it; see
    /// [`tls13_server::ServerHandshake::client_authenticated`]. False on a resumed connection.
    #[must_use]
    pub fn client_authenticated(&self) -> bool {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().client_authenticated(),
            ServerState::Tls12(s) => s.handshake().client_authenticated(),
            ServerState::Undecided { .. } | ServerState::Failed => false,
        }
    }

    /// For a resumed connection, once the handshake is complete: the SHA-256 of the leaf certificate (or raw public
    /// key) the client proved in the session's original handshake. `None` for a full handshake and for a session
    /// without an authenticated client.
    #[must_use]
    pub fn resumed_client_certificate_sha256(&self) -> Option<[u8; 32]> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().resumed_client_certificate_sha256(),
            ServerState::Tls12(s) => s.handshake().resumed_client_certificate_sha256(),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// The scheme of the client's accepted `CertificateVerify`, `None` when it sent none.
    #[must_use]
    pub fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().client_signature_scheme(),
            ServerState::Tls12(s) => s.handshake().client_signature_scheme(),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// Asks the client for a certificate after the handshake (RFC 9846 section 4.7.2); see
    /// [`tls13_server::ServerHandshake::request_client_authentication`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] on TLS 1.2; [`Error::Invalid`] before the version is decided; the engine's refusals.
    pub fn request_client_authentication(&mut self, context: &[u8]) -> Result<()> {
        match &mut self.state {
            ServerState::Tls13(s) => s.request_client_authentication(context),
            ServerState::Tls12(_) => Err(Error::Unsupported(
                "TLS 1.2 has no post-handshake authentication",
            )),
            ServerState::Undecided { .. } | ServerState::Failed => {
                Err(Error::Invalid("the handshake is not complete"))
            }
        }
    }

    /// How the client answered the request with `context`; see
    /// [`tls13_server::ServerHandshake::post_handshake_auth_outcome`].
    #[must_use]
    pub fn post_handshake_auth_outcome(
        &self,
        context: &[u8],
    ) -> Option<tls13_server::PostHandshakeAuthOutcome> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().post_handshake_auth_outcome(context),
            _ => None,
        }
    }

    /// As [`Client::export_keying_material`].
    ///
    /// # Errors
    ///
    /// As [`Client::export_keying_material`].
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(false, label, context, length)
    }

    /// As [`Client::export_keying_material_without_ems`].
    ///
    /// # Errors
    ///
    /// As [`Client::export_keying_material_without_ems`].
    pub fn export_keying_material_without_ems(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(true, label, context, length)
    }

    fn exporter(
        &self,
        legacy: bool,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        if !self.is_established() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        match &self.state {
            ServerState::Tls13(s) => {
                s.handshake()
                    .export_keying_material(label, context.unwrap_or(&[]), length)
            }
            ServerState::Tls12(s) if legacy => s
                .handshake()
                .export_keying_material_without_ems(label, context, length),
            ServerState::Tls12(s) => s.handshake().export_keying_material(label, context, length),
            ServerState::Undecided { .. } | ServerState::Failed => {
                Err(Error::Invalid("connection is closed"))
            }
        }
    }

    /// As [`Client::tls_exporter_channel_binding`].
    ///
    /// # Errors
    ///
    /// As [`Server::export_keying_material`].
    pub fn tls_exporter_channel_binding(&self) -> Result<[u8; exporter::CHANNEL_BINDING_LEN]> {
        let v = self.export_keying_material(
            exporter::CHANNEL_BINDING_LABEL,
            Some(&[]),
            exporter::CHANNEL_BINDING_LEN,
        )?;
        <[u8; exporter::CHANNEL_BINDING_LEN]>::try_from(v.as_slice())
            .map_err(|_| Error::Invalid("exporter length"))
    }

    /// Updates this side's sending keys and, when `request_peer` is true, asks the client to do the same. TLS 1.3 only.
    ///
    /// # Errors
    ///
    /// As [`Client::key_update`].
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        if !self.is_established() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        match &mut self.state {
            ServerState::Tls13(s) => s.key_update(request_peer),
            ServerState::Tls12(_) => Err(Error::Unsupported("TLS 1.2 has no KeyUpdate")),
            ServerState::Undecided { .. } | ServerState::Failed => {
                Err(Error::Invalid("connection is closed"))
            }
        }
    }

    /// The client's `record_size_limit` (RFC 8449), once negotiated with a configured
    /// `record_size_limit` of the engine that took the connection.
    #[must_use]
    pub fn peer_record_size_limit(&self) -> Option<u16> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().peer_record_size_limit(),
            ServerState::Tls12(s) => s.handshake().peer_record_size_limit(),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// The negotiated cipher suite code point, once chosen.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<u16> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().cipher_suite().map(|c| c.0),
            ServerState::Tls12(s) => s.handshake().cipher_suite().map(|c| c.0),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// The host name of the client's `server_name`, when it sent one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        match &self.state {
            ServerState::Tls13(s) => s.handshake().server_name(),
            ServerState::Tls12(s) => s.handshake().client_server_name(),
            ServerState::Undecided { .. } | ServerState::Failed => None,
        }
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.state {
            ServerState::Tls13(s) => s.is_connected(),
            ServerState::Tls12(s) => s.is_established(),
            ServerState::Undecided { .. } | ServerState::Failed => false,
        }
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.state {
            ServerState::Tls13(s) => s.is_dead() || s.handshake().peer_closed(),
            ServerState::Tls12(s) => s.is_closed(),
            ServerState::Undecided { .. } => false,
            ServerState::Failed => true,
        }
    }
}

/// What the facade has queued itself, then what the engine has. With nothing of its own (every send of an established
/// connection) the engine's buffer is handed on as it is, not copied.
fn after(mut own: Vec<u8>, engine: Vec<u8>) -> Vec<u8> {
    if own.is_empty() {
        return engine;
    }
    own.extend_from_slice(&engine);
    own
}

fn event_of_tls13(e: tls13::Event) -> Event {
    match e {
        tls13::Event::HandshakeComplete => Event::HandshakeComplete,
        tls13::Event::ApplicationData(d) => Event::ApplicationData(d),
        tls13::Event::PeerClosed => Event::PeerClosed,
        tls13::Event::AlertReceived(a) => Event::AlertReceived(a),
        tls13::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
        tls13::Event::TruncatedClose => Event::TruncatedClose,
        tls13::Event::AlertSent(a) => Event::AlertSent(a),
        tls13::Event::CertificateStatus { entry, response } => {
            Event::CertificateStatus { entry, response }
        }
    }
}

fn event_of_tls12(e: tls12::Event) -> Event {
    match e {
        tls12::Event::HandshakeComplete => Event::HandshakeComplete,
        tls12::Event::ApplicationData(d) => Event::ApplicationData(d),
        tls12::Event::Closed => Event::PeerClosed,
        tls12::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
        tls12::Event::TruncatedClose => Event::TruncatedClose,
        tls12::Event::AlertReceived(a) => Event::AlertReceived(a),
        tls12::Event::AlertSent(a) => Event::AlertSent(a),
        tls12::Event::CertificateStatus { entry, response } => {
            Event::CertificateStatus { entry, response }
        }
    }
}

#[cfg(test)]
mod retained_capacity_tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{Client, Config, ProtocolVersion, Server, ServerState, ServerTls13};
    use super::{Random, RandomError};
    use crate::auth::{Authenticator, ServerAuth, Verdict};
    use crate::signer::EcdsaSigner;
    use crate::{p256, tls12_server, tls13_server};

    /// What a drained input buffer may keep.
    const KEPT: usize = 4096;

    struct Counter(u8);

    impl Random for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for b in out {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
            Ok(())
        }
    }

    struct Refuse;

    impl Authenticator for Refuse {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Defer
        }
    }

    fn key() -> EcdsaSigner {
        EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap())
    }

    /// A ClientHello of some 60,000 octets, in one-octet records, read in one call.
    fn capacity_kept_after_a_large_hello(version: ProtocolVersion, suite: u16) {
        let config = Config::builder()
            .with_floor(version)
            .with_ceiling(version)
            .with_cipher_suites(vec![suite])
            .with_alpn(vec![vec![b'a'; 250]; 240])
            .build()
            .unwrap();
        let hello = Client::new(config, Box::new(Counter(9)), Refuse)
            .unwrap()
            .take_output();
        let mut wire = Vec::new();
        // The records of the hello, each cut to one octet of payload.
        let mut rest = &hello[..];
        while let [_, _, _, high, low, tail @ ..] = rest {
            let (body, next) = tail.split_at(usize::from(*high) << 8 | usize::from(*low));
            for &octet in body {
                wire.extend_from_slice(&[22, 3, 3, 0, 1, octet]);
            }
            rest = next;
        }
        assert!(wire.len() > 300_000, "{}", wire.len());

        let chain = vec![vec![0x30; 500]];
        let tls13 = ServerTls13::new(
            tls13_server::ServerConfig::default().with_certificate_chain(chain.clone()),
            key(),
        );
        let tls12 = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(
            chain,
            Box::new(key()),
        )]);
        let mut server = Server::new(Some(tls13), Some(tls12), Box::new(Counter(1))).unwrap();
        server.handle_input(&wire).unwrap();
        assert!(!server.take_output().is_empty(), "the server answered");

        assert_eq!(server.first_hello.message.capacity(), 0);
        assert!(server.input.capacity() <= KEPT);
        let engine = match &server.state {
            ServerState::Tls13(s) => s.input_capacity(),
            ServerState::Tls12(s) => s.input_capacity(),
            ServerState::Undecided { .. } | ServerState::Failed => panic!("no engine"),
        };
        assert!(engine <= KEPT, "the engine keeps {engine}");
    }

    #[test]
    fn a_tls13_server_gives_back_what_it_read_the_hello_into() {
        capacity_kept_after_a_large_hello(ProtocolVersion::Tls13, 0x1301);
    }

    #[test]
    fn a_tls12_server_gives_back_what_it_read_the_hello_into() {
        capacity_kept_after_a_large_hello(ProtocolVersion::Tls12, 0xc02b);
    }
}
