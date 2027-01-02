//! The TLS 1.2 server handshake engine (RFC 5246 with RFC 5288, RFC 5289, RFC 7905, RFC 7627, RFC 5746 and the
//! ECC messages of RFC 8422), sans I/O.
//!
//! A supported API (owner decision D32), **not fully hardened**: no external audit, no timeout, rate limit or connection
//! limit (the caller must set them), side channels not assessed. The list is in
//! [`docs/notes/server-hardening.md`](https://github.com/b1tninja-labs/tlskit/blob/main/docs/notes/server-hardening.md).
//! Resumption (session id cache and tickets, see
//! [`crate::tls12_server_resume`]) is off unless the caller passes a [`Resumption12`]; there is no
//! renegotiation, no client authentication and no CBC suites; a `ClientHello` after the handshake is answered with
//! a `no_renegotiation` warning, and over TLS a second one is fatal. Timing of the ECDHE and RSA operations is as constant as the underlying key types
//! are; nothing here has been measured.
//!
//! # Shape
//!
//! [`ServerHandshake`] works on handshake *messages* exactly like [`crate::tls12::Handshake`] and answers with the
//! same [`Output`]s, in order of effect: the server's flight (`ServerHello`, `Certificate`, `ServerKeyExchange`,
//! `ServerHelloDone`) after the `ClientHello`; [`Output::ReadKeys`] when the client's `ChangeCipherSpec` arrives; and
//! after the client's `Finished` verifies, [`Output::ChangeCipherSpec`], [`Output::WriteKeys`], the server's
//! `Finished` and [`Output::Established`]. [`Server`] joins the engine to the record layer like
//! [`crate::tls12::Client`] does and is what the loopback tests drive.
//!
//! # Trust and keys
//!
//! The engines parse no X.509. The caller supplies each [`Credential`]: the certificate chain as opaque octets, a
//! [`Signer`] that signs the `ServerKeyExchange` content, and, only for the opt-in RSA key transport, the RSA
//! private key that decrypts the premaster secret. The engine never looks inside the chain.
//!
//! # Selection
//!
//! The server's own suite order wins. A suite is eligible when the client offered it, a credential fits its key
//! exchange, and for ECDHE a group is common with `supported_groups` and a scheme the credential's signer can
//! produce is in the client's `signature_algorithms` (RFC 5246 section 7.4.3 says the server MUST check candidate
//! suites against that extension). An MD5 or SHA-1 pair is never one of them, whatever the signer lists, and a hello
//! without the extension, which stands for the SHA-1 pairs, gets no ECDHE suite (RFC 9155 sections 2 and 4). RSA key
//! transport suites are never selected unless [`ServerConfig::allow_rsa_key_transport`] is set (RFC 10015 deprecates
//! them) and a credential carries a decryption key. Failing all of that the handshake ends with `handshake_failure`.
//!
//! Before all of that the client's `server_name` narrows the credentials by the rule of
//! [`crate::tls13_server::NameSelector`] (only the rule: a caller's own selector is a TLS 1.3 server's). When a
//! credential names hosts and the name guided the choice, the `ServerHello` of the full handshake carries an empty
//! `server_name` (RFC 6066 section 3); an abbreviated one never does.
//!
//! # ALPN
//!
//! With [`ServerConfig::alpn`] set the server picks its first preference that the client offers, in full and
//! abbreviated handshakes alike, and answers no overlap with `no_application_protocol` (RFC 7301 section 3.2).
//! # Randomness
//!
//! The caller supplies a [`Random`]; the engine draws `ServerHello.random`, the ephemeral ECDH secret and, for RSA key
//! transport, the 46 fallback premaster octets.
//!
//! # Failure
//!
//! As the client engine: any error is fatal, the engine forgets its secrets, [`ServerHandshake::take_alert`]
//! returns the alert to send, and every later call is an error. The one exception is a malformed RSA premaster
//! secret, which never causes an alert (RFC 5246 section 7.4.7.1) and shows up only as a Finished that does not
//! verify.

use alloc::boxed::Box;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientAuthMode, ProtocolVersion, SignatureScheme,
    Verdict, settle, tls13_only_scheme,
};
use crate::dtls_frag;
use crate::error::{Alert, Error, Result};
use crate::exporter::Tls12Exporter;
use crate::hash::{Digest, Hash};
use crate::keylog::{self, KeyLog};
use crate::record::{
    ContentType, DTLS12_VERSION, Endpoint, HandshakeBuffer as RecordHandshakeBuffer, Received,
    RecordVersionPolicy, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
};
use crate::record::{check_record_size_setting, parse_record_size_limit};
use crate::rsa::RsaPrivateKey;
use crate::sha2::{Sha256, Sha384};
use crate::tls12::{
    DOWNGRADE_TLS12, Event, Output, Random, TrafficKeys, alert_body, derive_key_block,
    derive_master_secret, finished_verify_data,
};
use crate::tls12_msg::{
    self as msg, Bulk, CipherSuite, KeyExchange, MaxFragmentLength, NamedGroup, PrfHash,
    SuiteParams, extension_type, handshake_type,
};
use crate::tls12_server_resume::{ClientBinding, Found, Resumption12, server_names_match};
use crate::tls13_server::{UnrecognizedNamePolicy, name_pool};
use crate::tls13_server_resume::{ClientHash, ClientMode, client_hash};
use crate::wire::{Reader, Writer};
use crate::{ct, p256, p384, p521, x448, x25519};

/// `session_ticket` extension type and `NewSessionTicket` message type (RFC 5077 sections 3.2 and 3.3).
const SESSION_TICKET_EXT: u16 = 35;
const NEW_SESSION_TICKET: u8 = 4;
/// `verify_data_length`: 12 for every suite implemented (RFC 5246 section 7.4.9).
const VERIFY_DATA_LEN: usize = 12;
/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 section 3.3).
const SCSV_EMPTY_RENEGOTIATION_INFO: u16 = 0x00ff;
/// `no_renegotiation(100)` (RFC 5246 section 7.2), TLS 1.2 only.
const NO_RENEGOTIATION: Alert = Alert::NoRenegotiation;

/// A pair whose `HashAlgorithm` octet is `md5(1)` or `sha1(2)` (RFC 5246 section 7.4.1.4.1; the hash is the first
/// octet of the pair, so the high octet of the code point). RFC 9155 takes both hashes out of the signatures of TLS
/// 1.2: a server MUST NOT use them in a `ServerKeyExchange` (section 4), SHOULD NOT list them in a
/// `CertificateRequest` (section 3) and MUST answer a `CertificateVerify` that carries one with `illegal_parameter`
/// (section 5).
fn md5_or_sha1(scheme: u16) -> bool {
    matches!(scheme >> 8, 1 | 2)
}

/// A scheme a signed TLS 1.2 handshake message of this server may carry or ask for: not one defined for TLS 1.3
/// only, and not an MD5 or SHA-1 pair.
fn usable_scheme(scheme: u16) -> bool {
    !tls13_only_scheme(scheme) && !md5_or_sha1(scheme)
}

/// What kind of key a [`Signer`] holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKind {
    /// An ECDSA key: serves the `ECDHE_ECDSA` suites.
    Ecdsa,
    /// An RSA key: serves the `ECDHE_RSA` suites.
    Rsa,
}

/// Signs the `ServerKeyExchange` content with the server's certificate key. Supplied by the caller.
pub trait Signer {
    /// The kind of key.
    fn kind(&self) -> SignerKind;

    /// The schemes this signer can produce, most preferred first. An MD5 or SHA-1 pair in the list is never used
    /// (RFC 9155 section 4).
    fn schemes(&self) -> &[SignatureScheme];

    /// The modulus length in bits of an RSA key, `None` (the default) for any other key. A server refuses a signer
    /// below [`crate::signer::MIN_SERVER_RSA_BITS`] when it is built; a signer of an RSA key that keeps the default
    /// is not checked (the crate parses no certificate), so implement it.
    fn rsa_modulus_bits(&self) -> Option<usize> {
        None
    }

    /// Signs `content` (`client_random || server_random || ServerECDHParams`) with `scheme`, which is one of
    /// [`Signer::schemes`]. The signer hashes as the scheme says and returns the signature as it goes on the wire
    /// (DER for ECDSA).
    ///
    /// # Errors
    ///
    /// Any error ends the handshake with `internal_error`.
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>>;
}

/// Every [`Signer`] signs for a client certificate as well: the same schemes and the same `sign` (the content is
/// the handshake messages of RFC 5246 section 7.4.8 here, not a `ServerKeyExchange`).
impl<T: Signer + ?Sized> crate::auth::ClientSigner for T {
    fn schemes(&self) -> &[SignatureScheme] {
        Signer::schemes(self)
    }

    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        Signer::sign(self, scheme, content)
    }
}

/// A certificate chain with the keys that go with it.
#[non_exhaustive]
pub struct Credential {
    /// The chain as sent, leaf first, one opaque DER string per entry. Never parsed here.
    pub chain: Vec<Vec<u8>>,
    /// The signer for the `ECDHE_*` suites; `None` for a credential used only for RSA key transport.
    pub signer: Option<Box<dyn Signer + Send>>,
    /// The RSA private key matching the leaf, used only when [`ServerConfig::allow_rsa_key_transport`] is set.
    pub rsa_decryption_key: Option<RsaPrivateKey>,
    /// A complete DER OCSP response for the leaf, sent in a `CertificateStatus` message after the `Certificate` to a
    /// client that sent `status_request` (RFC 6066 section 8). Never parsed here; the caller keeps it fresh. `None`:
    /// nothing is stapled (the server then does not answer the extension).
    pub ocsp_response: Option<Vec<u8>>,
    /// A `SignedCertificateTimestampList` for the leaf (RFC 6962 section 3.3), sent as the `extension_data` of a
    /// `signed_certificate_timestamp` extension of the `ServerHello` to a client that offered that extension (RFC 6962
    /// section 3.3.1: only to such a client). Never parsed here. `None`, or an empty list: nothing is sent.
    pub sct_list: Option<Vec<u8>>,
    /// The names this chain serves, matched as [`ServerCredential::server_names`](crate::tls13_server::ServerCredential::server_names)
    /// says (`*.` for one label). Empty: a catch-all credential. The client's `server_name` picks among the
    /// credentials before the suite and scheme do ([`crate::tls13_server::NameSelector`]).
    pub server_names: Vec<String>,
}

impl Credential {
    /// A chain with no key yet: give it a `signer` (see [`Credential::ecdhe`]), an RSA decryption key, or both.
    #[must_use]
    pub fn new(chain: Vec<Vec<u8>>) -> Self {
        Self {
            chain,
            signer: None,
            rsa_decryption_key: None,
            ocsp_response: None,
            sct_list: None,
            server_names: Vec::new(),
        }
    }
}

impl Credential {
    crate::setters! {
        with_chain => chain: Vec<Vec<u8>>,
        with_signer => signer: Option<Box<dyn Signer + Send>>,
        with_sct_list => sct_list: Option<Vec<u8>>,
    }
}

impl Credential {
    /// A credential for the ECDHE suites.
    #[must_use]
    pub fn ecdhe(chain: Vec<Vec<u8>>, signer: Box<dyn Signer + Send>) -> Self {
        Self {
            chain,
            signer: Some(signer),
            rsa_decryption_key: None,
            ocsp_response: None,
            sct_list: None,
            server_names: Vec::new(),
        }
    }

    /// The names this chain serves, as [`ServerCredential::server_names`](crate::tls13_server::ServerCredential::server_names):
    /// see [`Credential::with_server_names`].
    #[must_use]
    pub fn with_server_names(mut self, names: &[&str]) -> Self {
        self.server_names = names.iter().map(|n| (*n).into()).collect();
        self
    }

    /// Sets [`Credential::sct_list`].
    #[must_use]
    pub fn with_signed_certificate_timestamps(mut self, list: Vec<u8>) -> Self {
        self.sct_list = Some(list);
        self
    }

    /// Sets [`Credential::ocsp_response`].
    #[must_use]
    pub fn with_ocsp_response(mut self, response: Vec<u8>) -> Self {
        self.ocsp_response = Some(response);
        self
    }

    /// Adds the RSA private key that makes this credential usable for RSA key transport.
    #[must_use]
    pub fn with_rsa_decryption_key(mut self, key: RsaPrivateKey) -> Self {
        self.rsa_decryption_key = Some(key);
        self
    }
}

impl core::fmt::Debug for Credential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Credential({} certificates, keys redacted)",
            self.chain.len()
        )
    }
}

/// What the server offers and requires.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches, each read separately
#[non_exhaustive]
pub struct ServerConfig {
    /// The credentials; the first one that fits the selected suite is used, among those the client's `server_name`
    /// leaves in play ([`Credential::server_names`]).
    pub credentials: Vec<Credential>,
    /// Cipher suites in the server's order of preference. Defaults to the six ECDHE AEAD suites.
    pub cipher_suites: Vec<CipherSuite>,
    /// Groups for the ephemeral key in the server's order of preference. Defaults to X25519, P-256, P-384.
    pub groups: Vec<NamedGroup>,
    /// Permit the RSA key transport suites in [`ServerConfig::cipher_suites`] (off by default; RFC 10015 deprecates
    /// them). Without the flag such a suite makes [`ServerHandshake::new`] fail.
    pub allow_rsa_key_transport: bool,
    /// Refuse a client that does not send `extended_master_secret` with `handshake_failure` (RFC 7627 section 5.2
    /// lets a server abort). Default `true`; when `false` the handshake continues with the classic master secret and
    /// no extension in the `ServerHello`.
    pub require_extended_master_secret: bool,
    /// The server also supports TLS 1.3: set the downgrade sentinel in `ServerHello.random` (RFC 9846 section
    /// 4.2.3). Default `false`.
    pub tls13_capable: bool,
    /// Refuse a `ClientHello` without a `server_name` extension with `missing_extension` (RFC 9846 section 9.2 lets a server
    /// require it and says to answer so; the alert is the TLS 1.3 one and a TLS 1.2 client has no other for it). Default
    /// `false`. Checked before anything else about the hello is judged but its framing.
    pub require_server_name: bool,
    /// The application protocols the server accepts, in its order of preference (RFC 7301 section 3.2). Empty (the
    /// default): ALPN is ignored. When the client offers ALPN and none matches, the handshake fails with
    /// `no_application_protocol`; a client that offers none is accepted and [`ServerHandshake::alpn_protocol`] is
    /// `None`. It is negotiated on every handshake and kept in no session or ticket (section 3.1).
    pub alpn: Vec<Vec<u8>>,
    /// What to do when every credential names its hosts ([`Credential::server_names`]) and none serves the client's
    /// `server_name`. Default: abort with `unrecognized_name`.
    pub unrecognized_name: UnrecognizedNamePolicy,
    /// Request a client certificate (RFC 5246 section 7.4.4). `None` (the default): never. Needs an Authenticator,
    /// see [`ServerHandshake::with_client_authenticator`]; without one the handshake fails with `internal_error`
    /// when the request is due.
    pub client_auth: Option<ClientAuthConfig>,
    /// The opt-in key log hook ([`crate::keylog`]): test traffic only. `None` (the default): no secret leaves the
    /// engine this way.
    pub key_log: Option<KeyLog>,
    /// Answer `record_size_limit` (RFC 8449) with this limit, the longest plaintext this server takes in a protected
    /// record, 64 to 2^14 (a larger value up to 2^14 + 1 is capped). Only a client that offers the extension gets an
    /// answer; its own limit then bounds what this server sends, and its `max_fragment_length` is ignored. A longer
    /// record is `record_overflow` (a DTLS server discards it). `None` (the default): the extension is ignored.
    pub record_size_limit: Option<u16>,
    /// The most handshake data the record-level [`Server`] buffers from a client, in octets: one handshake message with
    /// its 4-octet header, and whatever shares the record that completes it. It holds for the whole connection, so for
    /// the `ClientHello` and for the flight that follows the server's (unauthenticated until its Finished). A longer
    /// message is refused with `record_overflow` when its length is read.
    ///
    /// Default and ceiling: [`crate::record::DEFAULT_HANDSHAKE_LIMIT`] (256 KiB). A larger value behaves as the
    /// default, so this setting only lowers. A value too small for the clients' hellos (a few hundred octets to a few
    /// KiB) makes every handshake fail, as does one too small for a client certificate chain the server asks for;
    /// nothing rejects the value itself. The record being read is buffered besides, up to about 16 KiB, whatever the
    /// limit.
    ///
    /// Ignored by the message-level [`ServerHandshake`], whose caller does the buffering, and by the DTLS servers.
    pub max_handshake_size: usize,
}

impl ServerConfig {
    crate::setters! {
        with_credentials => credentials: Vec<Credential>,
        with_cipher_suites => cipher_suites: Vec<CipherSuite>,
        with_groups => groups: Vec<NamedGroup>,
        with_allow_rsa_key_transport => allow_rsa_key_transport: bool,
        with_require_extended_master_secret => require_extended_master_secret: bool,
        with_tls13_capable => tls13_capable: bool,
        with_require_server_name => require_server_name: bool,
        with_alpn => alpn: Vec<Vec<u8>>,
        with_unrecognized_name => unrecognized_name: UnrecognizedNamePolicy,
        with_client_auth => client_auth: Option<ClientAuthConfig>,
        with_key_log => key_log: Option<KeyLog>,
        with_record_size_limit => record_size_limit: Option<u16>,
        with_max_handshake_size => max_handshake_size: usize,
    }
}

impl ServerConfig {
    /// The default configuration with `credentials`.
    #[must_use]
    pub fn new(credentials: Vec<Credential>) -> Self {
        Self {
            credentials,
            cipher_suites: vec![
                CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256,
                CipherSuite::ECDHE_RSA_AES_128_GCM_SHA256,
                CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
                CipherSuite::ECDHE_RSA_CHACHA20_POLY1305_SHA256,
                CipherSuite::ECDHE_ECDSA_AES_256_GCM_SHA384,
                CipherSuite::ECDHE_RSA_AES_256_GCM_SHA384,
            ],
            groups: vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
            ],
            allow_rsa_key_transport: false,
            require_extended_master_secret: true,
            tls13_capable: false,
            require_server_name: false,
            alpn: Vec::new(),
            unrecognized_name: UnrecognizedNamePolicy::default(),
            client_auth: None,
            key_log: None,
            record_size_limit: None,
            max_handshake_size: crate::record::DEFAULT_HANDSHAKE_LIMIT,
        }
    }

    /// Sets [`ServerConfig::allow_rsa_key_transport`] and appends the two RSA key transport suites last.
    #[must_use]
    pub fn with_rsa_key_transport(mut self) -> Self {
        self.allow_rsa_key_transport = true;
        self.cipher_suites.push(CipherSuite::RSA_AES_128_GCM_SHA256);
        self.cipher_suites.push(CipherSuite::RSA_AES_256_GCM_SHA384);
        self
    }
}

/// A failure: the alert to send and the reason to report.
struct Fail {
    alert: Alert,
    error: Error,
}

type Step<T> = core::result::Result<T, Fail>;

fn fail<T>(alert: Alert, why: &'static str) -> Step<T> {
    Err(Fail {
        alert,
        error: Error::Invalid(why),
    })
}

fn dec<T>(r: Result<T>) -> Step<T> {
    r.map_err(|error| Fail {
        alert: Alert::DecodeError,
        error,
    })
}

/// A byte string wiped on drop.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    WaitClientHello,
    /// A `CertificateRequest` was sent: the client's Certificate is next.
    WaitClientCertificate,
    WaitClientKeyExchange,
    /// The client presented a certificate: its `CertificateVerify` follows the `ClientKeyExchange`.
    WaitCertificateVerify,
    WaitChangeCipherSpec,
    WaitFinished,
    Established,
    /// We sent `close_notify` and wait for the peer's.
    Closing,
    Closed,
    Failed,
}

/// The server's ephemeral key.
enum Ephemeral {
    X25519(x25519::SecretKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
    X448(x448::SecretKey),
}

/// What the `ClientHello` said, after structural checks.
#[allow(clippy::struct_excessive_bools)] // independent facts of the hello, each read separately
struct Hello<'a> {
    version: u16,
    random: [u8; 32],
    suites: Vec<u16>,
    compression: &'a [u8],
    server_name: Option<String>,
    /// The `ProtocolNameList` of `application_layer_protocol_negotiation`; empty when the client sent none.
    alpn: Vec<&'a [u8]>,
    groups: Option<Vec<u16>>,
    point_formats: Option<&'a [u8]>,
    sig_algs: Option<Vec<u16>>,
    versions: Option<Vec<u16>>,
    ems: bool,
    renegotiation_info: bool,
    session_id: &'a [u8],
    ticket: Option<&'a [u8]>,
    /// `status_request` with the status type `ocsp` (RFC 6066 section 8).
    status_ocsp: bool,
    /// `max_fragment_length` (RFC 6066 section 4).
    max_fragment: Option<MaxFragmentLength>,
    /// The `extension_data` of `record_size_limit` (RFC 8449 section 4), read only by a server with a limit.
    record_size_limit: Option<&'a [u8]>,
    /// `signed_certificate_timestamp` was offered (RFC 6962 section 3.3.1).
    sct: bool,
    /// The `extension_data` of `connection_id` (RFC 9146 section 3), checked only by a DTLS server that offers CIDs.
    connection_id: Option<&'a [u8]>,
    /// The `extension_data` of `rrc` (RFC 9853 section 3), checked only by a DTLS server that offers it.
    rrc: Option<&'a [u8]>,
    /// The `extension_data` of `use_srtp` (RFC 5764 section 4.1.1), read only by a DTLS server with a policy.
    use_srtp: Option<&'a [u8]>,
}

/// What selection chose.
struct Choice {
    suite: CipherSuite,
    params: SuiteParams,
    credential: usize,
    group: Option<NamedGroup>,
    scheme: Option<SignatureScheme>,
}

fn digest_of(prf_hash: PrfHash, data: &[u8]) -> Digest {
    match prf_hash {
        PrfHash::Sha256 => Sha256::digest(data),
        PrfHash::Sha384 => Sha384::digest(data),
    }
}

fn read_u16_list(mut r: Reader<'_>) -> Result<Vec<u16>> {
    if r.remaining() < 2 || r.remaining() % 2 != 0 {
        return Err(Error::Invalid("list of 16-bit values"));
    }
    let mut v = Vec::with_capacity(r.remaining() / 2);
    while !r.is_empty() {
        v.push(r.u16()?);
    }
    Ok(v)
}

/// The `ServerHello` extension with exactly one `ProtocolName` (RFC 7301 section 3.1).
fn write_alpn_answer(w: &mut Writer, protocol: &[u8]) -> Result<()> {
    w.u16(extension_type::ALPN);
    w.vec16(|w| {
        w.vec16(|w| {
            w.vec8(|w| {
                w.bytes(protocol);
                Ok(())
            })
        })
    })
}

/// Decodes a `ClientHello` body (RFC 5246 section 7.4.1.2) with the extensions this server reads.
fn parse_client_hello(body: &[u8], dtls: bool) -> Step<Hello<'_>> {
    let mut r = Reader::new(body);
    let version = dec(r.u16())?;
    let random: [u8; 32] = dec(r.take(32))?.try_into().map_err(|_| Fail {
        alert: Alert::DecodeError,
        error: Error::Invalid("client random"),
    })?;
    let sid = dec(r.vec8())?;
    if sid.remaining() > 32 {
        return fail(Alert::DecodeError, "session id over 32 octets");
    }
    if dtls {
        // The DTLS cookie (RFC 6347 section 4.2.1); the caller has verified it, the engine only steps over it.
        dec(r.vec8())?;
    }
    let suites = dec(read_u16_list(dec(r.vec16())?))?;
    let comps = dec(r.vec8())?;
    if comps.is_empty() {
        return fail(Alert::DecodeError, "no compression method");
    }
    let mut hello = Hello {
        version,
        random,
        suites,
        compression: comps.peek_rest(),
        server_name: None,
        alpn: Vec::new(),
        groups: None,
        point_formats: None,
        sig_algs: None,
        versions: None,
        ems: false,
        renegotiation_info: false,
        session_id: sid.peek_rest(),
        ticket: None,
        status_ocsp: false,
        max_fragment: None,
        record_size_limit: None,
        sct: false,
        connection_id: None,
        rrc: None,
        use_srtp: None,
    };
    // Extensions are present exactly when octets follow the compression methods (RFC 5246 section 7.4.1.2).
    if !r.is_empty() {
        let mut ext = dec(r.vec16())?;
        dec(r.finish())?;
        // A set, not a list: a hello has room for 16000 extensions.
        let mut seen = BTreeSet::new();
        while !ext.is_empty() {
            let t = dec(ext.u16())?;
            let data = dec(ext.vec16())?;
            if !seen.insert(t) {
                return fail(Alert::IllegalParameter, "duplicate extension");
            }
            parse_extension(&mut hello, t, data)?;
        }
    }
    Ok(hello)
}

/// The names of a client's `ProtocolNameList` (RFC 7301 section 3.1: `protocol_name_list<2..2^16-1>` of
/// `opaque ProtocolName<1..2^8-1>`).
fn parse_alpn(mut data: Reader<'_>) -> Step<Vec<&[u8]>> {
    let mut list = dec(data.vec16())?;
    dec(data.finish())?;
    if list.is_empty() {
        return fail(Alert::DecodeError, "empty ProtocolNameList");
    }
    let mut names = Vec::new();
    while !list.is_empty() {
        let name = dec(list.vec8())?.rest();
        if name.is_empty() {
            return fail(Alert::DecodeError, "empty ProtocolName");
        }
        names.push(name);
    }
    Ok(names)
}

fn parse_extension<'a>(h: &mut Hello<'a>, t: u16, mut data: Reader<'a>) -> Step<()> {
    match t {
        extension_type::MAX_FRAGMENT_LENGTH => {
            // RFC 6066 section 4: any value but the four defined MUST be illegal_parameter.
            let code = dec(data.u8())?;
            dec(data.finish())?;
            let Some(length) = MaxFragmentLength::from_code(code) else {
                return fail(Alert::IllegalParameter, "max_fragment_length value");
            };
            h.max_fragment = Some(length);
        }
        extension_type::RECORD_SIZE_LIMIT => h.record_size_limit = Some(data.peek_rest()),
        extension_type::SERVER_NAME => {
            let mut list = dec(data.vec16())?;
            dec(data.finish())?;
            if list.is_empty() {
                return fail(Alert::DecodeError, "empty server name list");
            }
            let mut host: Option<String> = None;
            let mut types: Vec<u8> = Vec::new();
            while !list.is_empty() {
                let name_type = dec(list.u8())?;
                let name = dec(list.vec16())?;
                if name.is_empty() {
                    return fail(Alert::DecodeError, "empty server name");
                }
                if types.contains(&name_type) {
                    return fail(Alert::IllegalParameter, "two server names of one type");
                }
                types.push(name_type);
                if name_type == 0 {
                    // RFC 6066 section 3: the name is ASCII. Controls and spaces are no part of a DNS name and would
                    // reach whatever the application writes the name into.
                    let name = name.peek_rest();
                    if !name.iter().all(u8::is_ascii_graphic) {
                        return fail(Alert::IllegalParameter, "host name is not ASCII");
                    }
                    host = Some(name.iter().copied().map(char::from).collect());
                }
            }
            h.server_name = host;
        }
        extension_type::ALPN => h.alpn = parse_alpn(data)?,
        extension_type::SUPPORTED_GROUPS => {
            let list = dec(data.vec16())?;
            dec(data.finish())?;
            h.groups = Some(dec(read_u16_list(list))?);
        }
        extension_type::EC_POINT_FORMATS => {
            let list = dec(data.vec8())?;
            dec(data.finish())?;
            if list.is_empty() {
                return fail(Alert::DecodeError, "empty ec_point_formats");
            }
            // RFC 8422 section 5.1.2: a list without the uncompressed format is illegal_parameter.
            if !list.peek_rest().contains(&0) {
                return fail(
                    Alert::IllegalParameter,
                    "ec_point_formats lacks uncompressed",
                );
            }
            h.point_formats = Some(list.peek_rest());
        }
        extension_type::SIGNATURE_ALGORITHMS => {
            let list = dec(data.vec16())?;
            dec(data.finish())?;
            h.sig_algs = Some(dec(read_u16_list(list))?);
        }
        extension_type::SUPPORTED_VERSIONS => {
            let list = dec(data.vec8())?;
            dec(data.finish())?;
            h.versions = Some(dec(read_u16_list(list))?);
        }
        extension_type::EXTENDED_MASTER_SECRET => {
            if !data.is_empty() {
                return fail(
                    Alert::DecodeError,
                    "extended_master_secret data is not empty",
                );
            }
            h.ems = true;
        }
        extension_type::RENEGOTIATION_INFO => {
            let info = dec(data.vec8())?;
            dec(data.finish())?;
            // On an initial handshake the field is empty; anything else aborts (RFC 5746 section 3.6).
            if !info.is_empty() {
                return fail(
                    Alert::HandshakeFailure,
                    "renegotiation_info is not the empty value",
                );
            }
            h.renegotiation_info = true;
        }
        extension_type::STATUS_REQUEST => {
            h.status_ocsp = dec(crate::tls13_server::parse_status_request(data.peek_rest()))?;
        }
        // The ticket (empty: the client asks for one), RFC 5077 section 3.2.
        SESSION_TICKET_EXT => h.ticket = Some(data.peek_rest()),
        // `signed_certificate_timestamp` (IANA value 18, RFC 6962 section 3.3.1).
        18 => h.sct = true,
        extension_type::CONNECTION_ID => h.connection_id = Some(data.peek_rest()),
        crate::dtls13_handshake::EXT_RRC => h.rrc = Some(data.peek_rest()),
        crate::srtp::EXTENSION => h.use_srtp = Some(data.peek_rest()),
        // Unknown extensions are ignored (RFC 5746 section 3.6).
        _ => {}
    }
    Ok(())
}

/// What the configuration fixed for the whole handshake.
#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // independent switches, each read separately
struct Policy {
    allow_rsa: bool,
    require_ems: bool,
    tls13: bool,
    require_server_name: bool,
}

/// The TLS 1.2 server handshake. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol facts, each read separately
pub struct ServerHandshake {
    state: State,
    credentials: Vec<Credential>,
    suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    policy: Policy,
    rng: Box<dyn Random + Send>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    client_version: u16,
    client_server_name: Option<String>,
    /// [`ServerConfig::alpn`].
    alpn: Vec<Vec<u8>>,
    /// The protocol of this connection's `ServerHello`.
    selected_alpn: Option<Vec<u8>>,
    unrecognized_name: UnrecognizedNamePolicy,
    /// DTLS: the CID this server issues in `connection_id` (RFC 9146 section 3), when it is willing to use CIDs.
    cid_offer: Option<Vec<u8>>,
    /// DTLS: `(own, peer)` once the client offered `connection_id` and the server answered it: the CID this server
    /// receives with and the CID it sends with (the client's).
    cids: Option<(Vec<u8>, Vec<u8>)>,
    /// DTLS: willing to answer `rrc` (RFC 9853 section 3), and it was answered.
    rrc_offer: bool,
    rrc_agreed: bool,
    /// DTLS: the `use_srtp` policy, and what was answered.
    srtp_policy: Option<crate::srtp::Policy>,
    srtp: Option<crate::srtp::Negotiated>,
    transcript: Vec<u8>,
    choice: Option<(Choice, bool)>,
    ephemeral: Option<Ephemeral>,
    secure_renegotiation: bool,
    /// A `ClientHello` after the handshake has been answered with `no_renegotiation`.
    renegotiation_refused: bool,
    master: Secret,
    key_log: Option<KeyLog>,
    read_keys: Option<TrafficKeys>,
    write_keys: Option<TrafficKeys>,
    expected_client_finished: Vec<u8>,
    pending_alert: Option<Alert>,
    dtls: Option<DtlsMode>,
    resumption: Option<Box<Resumption12>>,
    resumed: bool,
    issue_ticket: bool,
    new_session_id: Vec<u8>,
    used_session_id: Vec<u8>,
    client_auth: Option<ClientAuthConfig>,
    authenticator: Option<Box<dyn Authenticator + Send>>,
    client_chain: Vec<Vec<u8>>,
    client_scheme: Option<SignatureScheme>,
    client_authenticated: bool,
    /// The client the resumed session recorded.
    resumed_client: Option<ClientHash>,
    /// The `max_fragment_length` in effect: agreed to in this handshake, or the resumed session's.
    fragment: Option<MaxFragmentLength>,
    /// [`ServerConfig::record_size_limit`], and once negotiated, this side's and the client's.
    record_size_limit: Option<u16>,
    record_limits: Option<(u16, u16)>,
}

/// What the engine needs to speak DTLS 1.2 instead of TLS 1.2 (see [`ServerHandshake::new_dtls`]).
struct DtlsMode {
    /// `message_seq` of the next message this engine sends (RFC 6347 section 4.2.2).
    send_seq: u16,
}

impl core::fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "tls12_server::ServerHandshake({:?}, secrets redacted)",
            self.state
        )
    }
}

impl ServerHandshake {
    /// Creates the engine, waiting for a `ClientHello`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for no credential, an empty or oversize chain, an empty or unknown suite list, an RSA key
    /// transport suite without [`ServerConfig::allow_rsa_key_transport`], an unsupported group, or an ECDHE suite
    /// with no group.
    #[allow(clippy::too_many_lines)]
    pub fn new(config: ServerConfig, rng: Box<dyn Random + Send>) -> Result<Self> {
        if config.credentials.is_empty() {
            return Err(Error::Invalid("no credential"));
        }
        for c in &config.credentials {
            let total: usize = c.chain.iter().map(|e| e.len() + 3).sum();
            if c.chain.is_empty() || c.chain.iter().any(Vec::is_empty) || total >= 1 << 24 {
                return Err(Error::Invalid("certificate chain"));
            }
            crate::signer::check_server_rsa(c.signer.as_ref().and_then(|s| s.rsa_modulus_bits()))?;
            crate::signer::check_server_rsa(
                c.rsa_decryption_key
                    .as_ref()
                    .map(|k| k.public_key().modulus_bits()),
            )?;
        }
        if config.cipher_suites.is_empty() {
            return Err(Error::Invalid("no cipher suite"));
        }
        check_record_size_setting(config.record_size_limit)?;
        if let Some(ca) = &config.client_auth {
            let total: usize = ca.certificate_authorities.iter().map(|n| n.len() + 2).sum();
            // A request must name a scheme TLS 1.2 may carry: the ML-DSA schemes are TLS 1.3 only, and the MD5 and
            // SHA-1 pairs are left out of the request (RFC 9155 section 3).
            if !ca.signature_algorithms.iter().any(|s| usable_scheme(s.0))
                || ca.post_handshake_only
                || ca.signature_algorithms.len() > 0x7ff0
                || ca.certificate_authorities.iter().any(Vec::is_empty)
                || total > 0xffff
            {
                return Err(Error::Invalid("client authentication request"));
            }
        }
        if config.alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(Error::Invalid("ALPN protocol name"));
        }
        let mut any_ecdhe = false;
        for s in &config.cipher_suites {
            let p = s.params().ok_or(Error::Invalid("unknown cipher suite"))?;
            if p.kx == KeyExchange::Rsa {
                if !config.allow_rsa_key_transport {
                    return Err(Error::Invalid(
                        "RSA key transport suite without the allow flag",
                    ));
                }
            } else {
                any_ecdhe = true;
            }
        }
        for g in &config.groups {
            if ![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
                NamedGroup::SECP521R1,
                NamedGroup::X448,
            ]
            .contains(g)
            {
                return Err(Error::Invalid("unsupported group"));
            }
        }
        if any_ecdhe && config.groups.is_empty() {
            return Err(Error::Invalid("ECDHE suite without a group"));
        }
        Ok(Self {
            state: State::WaitClientHello,
            credentials: config.credentials,
            suites: config.cipher_suites,
            groups: config.groups,
            policy: Policy {
                allow_rsa: config.allow_rsa_key_transport,
                require_ems: config.require_extended_master_secret,
                tls13: config.tls13_capable,
                require_server_name: config.require_server_name,
            },
            rng,
            client_random: [0; 32],
            server_random: [0; 32],
            client_version: 0,
            client_server_name: None,
            alpn: config.alpn,
            selected_alpn: None,
            unrecognized_name: config.unrecognized_name,
            cid_offer: None,
            cids: None,
            rrc_offer: false,
            rrc_agreed: false,
            srtp_policy: None,
            srtp: None,
            transcript: Vec::new(),
            choice: None,
            ephemeral: None,
            secure_renegotiation: false,
            renegotiation_refused: false,
            master: Secret(Vec::new()),
            key_log: config.key_log,
            read_keys: None,
            write_keys: None,
            expected_client_finished: Vec::new(),
            pending_alert: None,
            dtls: None,
            resumption: None,
            resumed: false,
            issue_ticket: false,
            new_session_id: Vec::new(),
            used_session_id: Vec::new(),
            client_auth: config.client_auth,
            authenticator: None,
            client_chain: Vec::new(),
            client_scheme: None,
            client_authenticated: false,
            resumed_client: None,
            fragment: None,
            record_size_limit: config.record_size_limit,
            record_limits: None,
        })
    }

    /// Gives the engine the Authenticator that judges a client's chain and `CertificateVerify`
    /// ([`Authenticator::authenticate_client`]); needed when [`ServerConfig::client_auth`] is set.
    #[must_use]
    pub fn with_client_authenticator(mut self, auth: Box<dyn Authenticator + Send>) -> Self {
        self.authenticator = Some(auth);
        self
    }

    /// The client's `record_size_limit` (RFC 8449 section 4), once negotiated: the longest plaintext of a protected
    /// record sent to it. [`Server`] applies it.
    #[must_use]
    pub fn peer_record_size_limit(&self) -> Option<u16> {
        self.record_limits.map(|(_, peer)| peer)
    }

    /// This server's `record_size_limit`, once negotiated: what the client's protected records are held to.
    #[must_use]
    pub fn record_size_limit(&self) -> Option<u16> {
        self.record_limits.map(|(own, _)| own)
    }

    /// Agrees to `record_size_limit` when both sides speak it (RFC 8449 section 4).
    fn negotiate_record_size(&mut self, h: &Hello<'_>) -> Step<()> {
        self.record_limits = match (self.record_size_limit, h.record_size_limit) {
            (Some(own), Some(data)) => {
                let peer = parse_record_size_limit(data).map_err(|error| Fail {
                    alert: match error {
                        Error::Alert(a) => a,
                        _ => Alert::DecodeError,
                    },
                    error,
                })?;
                // A client's larger value is not refused (paragraph 6); TLS 1.2 has 2^14.
                Some((own.min(1 << 14), peer.min(1 << 14)))
            }
            _ => None,
        };
        Ok(())
    }

    /// The `record_size_limit` of a `ServerHello`, when negotiated.
    fn write_record_size_answer(&self, w: &mut Writer) -> Result<()> {
        if let Some((own, _)) = self.record_limits {
            w.u16(extension_type::RECORD_SIZE_LIMIT);
            w.vec16(|w| {
                w.u16(own);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// The `max_fragment_length` in effect once the `ClientHello` is accepted: the server agrees to every legal
    /// request over TLS (never over DTLS), and a resumed session keeps the length it was made with. [`Server`]
    /// applies it to its records; a caller that frames the engine's messages itself must honour it (RFC 6066
    /// section 4).
    #[must_use]
    pub const fn max_fragment_length(&self) -> Option<MaxFragmentLength> {
        self.fragment
    }

    /// The client's chain exactly as the Authenticator saw it (opaque DER, leaf first), once
    /// [`ServerHandshake::client_authenticated`] is true; empty otherwise.
    #[must_use]
    pub fn client_certificates(&self) -> &[Vec<u8>] {
        if self.client_authenticated {
            &self.client_chain
        } else {
            &[]
        }
    }

    /// True while the client presented a certificate and its `CertificateVerify` is the next handshake message
    /// (after the `ClientKeyExchange`). A datagram transport uses it to hold a `ChangeCipherSpec` that overtook the
    /// `CertificateVerify`.
    #[must_use]
    pub const fn expects_certificate_verify(&self) -> bool {
        matches!(self.state, State::WaitCertificateVerify)
    }

    /// True once the Authenticator accepted the client's Certificate and `CertificateVerify` and its Finished
    /// verified; false again when the connection fails.
    #[must_use]
    pub const fn client_authenticated(&self) -> bool {
        self.client_authenticated
    }

    /// For a resumed connection, once the handshake is complete: the SHA-256 of the leaf certificate the client proved
    /// in the session's original handshake. No certificate is checked again on resumption, so
    /// [`ServerHandshake::client_authenticated`] stays false and [`ServerHandshake::client_certificates`] empty. `None`
    /// for a full handshake, for a session without an authenticated client and once the connection has failed.
    #[must_use]
    pub fn resumed_client_certificate_sha256(&self) -> Option<[u8; 32]> {
        self.resumed_client
            .filter(|_| self.state == State::Established)
    }

    /// The scheme of the client's accepted `CertificateVerify`, once [`ServerHandshake::client_authenticated`].
    #[must_use]
    pub const fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        if self.client_authenticated {
            self.client_scheme
        } else {
            None
        }
    }

    /// The client's Certificate (RFC 5246 section 7.4.6): a chain, or none (`handshake_failure` under
    /// [`ClientAuthMode::Required`], RFC 5246 section 7.4.6).
    fn on_client_certificate(&mut self, body: &[u8]) -> Step<()> {
        let mut r = Reader::new(body);
        let mut list = dec(r.vec24())?;
        dec(r.finish())?;
        let mut chain = Vec::new();
        while !list.is_empty() {
            let c = dec(list.vec24())?.rest();
            if c.is_empty() {
                return fail(Alert::DecodeError, "empty certificate");
            }
            chain.push(c.to_vec());
        }
        if chain.is_empty()
            && self
                .client_auth
                .as_ref()
                .is_some_and(|a| a.mode == ClientAuthMode::Required)
        {
            return fail(Alert::HandshakeFailure, "the client sent no certificate");
        }
        self.client_chain = chain;
        self.state = State::WaitClientKeyExchange;
        Ok(())
    }

    /// The client's `CertificateVerify` (RFC 5246 section 7.4.8) over `content`, the handshake messages before it.
    fn on_certificate_verify(&mut self, body: &[u8], content: &[u8]) -> Step<()> {
        let mut r = Reader::new(body);
        let scheme = dec(r.u16())?;
        let signature = dec(r.vec16())?.rest();
        dec(r.finish())?;
        let listed = self
            .client_auth
            .as_ref()
            .is_some_and(|a| a.signature_algorithms.iter().any(|s| s.0 == scheme));
        // RFC 9155 section 5: MD5 or SHA-1 here is illegal_parameter, whatever the caller's list says (such a pair is
        // never in the request either).
        if !listed || !usable_scheme(scheme) {
            return fail(
                Alert::IllegalParameter,
                "CertificateVerify scheme was not requested",
            );
        }
        let Some(auth) = self.authenticator.as_mut() else {
            return fail(Alert::InternalError, "no client authenticator");
        };
        let certificates: Vec<&[u8]> = self.client_chain.iter().map(Vec::as_slice).collect();
        let verdict = auth.authenticate_client(&ClientAuth {
            version: ProtocolVersion::Tls12,
            server_name: self.client_server_name.as_deref(),
            certificates,
            scheme: SignatureScheme(scheme),
            signed_content: content,
            signature,
        });
        let digest = crate::sigverify::handshake_digest(
            ProtocolVersion::Tls12,
            SignatureScheme(scheme),
            content,
            signature,
        );
        match settle(
            verdict,
            &digest,
            self.client_chain.first().map(Vec::as_slice),
        ) {
            Verdict::Accept(_) => {}
            Verdict::Reject(alert) => {
                return fail(alert, "the Authenticator rejected the client");
            }
            Verdict::Defer => {
                return fail(
                    Alert::InternalError,
                    "a deferred client verdict is not supported",
                );
            }
        }
        // Reported only once the Finished verifies too (`on_client_finished`).
        self.client_scheme = Some(SignatureScheme(scheme));
        Ok(())
    }

    /// Creates the engine in DTLS 1.2 mode (RFC 6347), as [`ServerHandshake::new`] otherwise.
    ///
    /// In this mode every handshake message, in both directions, is in its DTLS form: the 12-octet header with
    /// `message_seq`, fragment offset 0 and fragment length equal to the length, which is what the `Finished` hash
    /// covers (RFC 6347 section 4.2.6). [`ServerHandshake::handle_handshake`] takes such a message and
    /// [`Output::Handshake`] carries one. The `ServerHello` carries `{254, 253}` and the first message the engine
    /// sends is numbered like the `ClientHello` it answers (RFC 6347 section 4.2.1, with the erratum on that
    /// paragraph read as `message_seq`); the next ones count up from there. The caller handles the cookie exchange
    /// before the `ClientHello` reaches the engine, so the transcript starts with the `ClientHello` that carried
    /// the cookie (section 4.2.1). Resumption is not offered in this mode.
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::new`], and [`Error::Invalid`] when [`ServerConfig::tls13_capable`] is set (DTLS 1.3 is
    /// a different protocol) or a suite is not AEAD (the DTLS record layer here protects with AEAD only).
    pub fn new_dtls(config: ServerConfig, rng: Box<dyn Random + Send>) -> Result<Self> {
        if config.tls13_capable {
            return Err(Error::Invalid(
                "a DTLS 1.2 server cannot be TLS 1.3 capable",
            ));
        }
        for suite in &config.cipher_suites {
            if suite.params().is_some_and(|p| !p.bulk.is_aead()) {
                return Err(Error::Invalid("a DTLS 1.2 server offers AEAD suites only"));
            }
        }
        let mut engine = Self::new(config, rng)?;
        engine.dtls = Some(DtlsMode { send_seq: 0 });
        Ok(engine)
    }

    /// Splits one complete message into type, body and `message_seq` (0 in TLS mode).
    fn split_message<'a>(&self, message: &'a [u8]) -> Result<(u8, &'a [u8], u16)> {
        if self.dtls.is_none() {
            let (t, body) = msg::split_handshake(message)?;
            return Ok((t, body, 0));
        }
        let f = dtls_frag::Fragment::parse(message)?;
        if f.fragment_offset != 0 || f.body.len() != f.length as usize {
            return Err(Error::Invalid("handshake message is fragmented"));
        }
        Ok((f.msg_type, f.body, f.message_seq))
    }

    /// Frames a message this engine sends: TLS header, or in DTLS mode the next `message_seq`.
    fn frame_message(&mut self, msg_type: u8, body: &[u8]) -> Result<Vec<u8>> {
        match self.dtls.as_mut() {
            None => msg::encode_handshake(msg_type, body),
            Some(mode) => {
                let m = dtls_frag::transcript_form(msg_type, mode.send_seq, body)?;
                mode.send_seq = mode.send_seq.wrapping_add(1);
                Ok(m)
            }
        }
    }

    /// The version the `ServerHello` carries.
    fn wire_version(&self) -> u16 {
        if self.dtls.is_some() {
            DTLS12_VERSION
        } else {
            msg::TLS12_VERSION
        }
    }

    /// Switches on session resumption by id and by ticket as `resumption` says (see
    /// [`crate::tls12_server_resume`]); without it every handshake is a full one.
    #[must_use]
    pub fn with_resumption(mut self, resumption: Resumption12) -> Self {
        self.resumption = Some(Box::new(resumption));
        self
    }

    /// Sets the caller's clock for sessions and tickets; no effect without resumption.
    pub fn set_time(&mut self, now_ms: u64) {
        if let Some(r) = self.resumption.as_mut() {
            r.now_ms = now_ms;
        }
    }

    /// True when the handshake was an abbreviated one: a session id or a ticket resumed.
    #[must_use]
    pub const fn resumed(&self) -> bool {
        self.resumed
    }

    /// The session found for the `ClientHello`, when the server resumes it (RFC 5246 section 7.3, RFC 7627 section
    /// 5.3, RFC 5077 section 3.4).
    fn find_session(&self, h: &Hello<'_>) -> Step<Option<Found>> {
        let Some(r) = self.resumption.as_deref() else {
            return Ok(None);
        };
        let mode = ClientMode::of(self.client_auth.as_ref());
        let Some(found) = r.find(h.ticket, h.session_id, mode) else {
            return Ok(None);
        };
        // RFC 6066 section 3: a different server_name is a full handshake, never an abort.
        if !server_names_match(found.server_name.as_deref(), h.server_name.as_deref()) {
            return Ok(None);
        }
        let suite = CipherSuite(found.suite);
        if !h.suites.contains(&found.suite)
            || !self.suites.contains(&suite)
            || suite.params().is_none()
        {
            return Ok(None);
        }
        match (found.ems, h.ems) {
            // The original session lacked the extension but the hello has it: a full handshake (RFC 7627 5.3).
            (false, true) => Ok(None),
            (true, false) => fail(
                Alert::HandshakeFailure,
                "abbreviated handshake of an extended main secret session without the extension",
            ),
            (false, false) if !r.allow_legacy_without_ems => fail(
                Alert::HandshakeFailure,
                "abbreviated handshake without the extended main secret",
            ),
            _ => Ok(Some(found)),
        }
    }

    /// The server's side of an abbreviated handshake (RFC 5246 section 7.3, figure 2): `ServerHello`, an optional
    /// renewed ticket, `ChangeCipherSpec` and `Finished`; the client's follow.
    fn resume_flight(&mut self, h: &Hello<'_>, found: &Found) -> Step<Vec<Output>> {
        let suite = CipherSuite(found.suite);
        let Some(params) = suite.params() else {
            return fail(Alert::InternalError, "unknown suite");
        };
        let ems = found.ems;
        self.client_random = h.random;
        self.client_version = h.version;
        self.client_server_name.clone_from(&h.server_name);
        self.secure_renegotiation =
            h.renegotiation_info || h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_INFO);
        let mut random = [0u8; 32];
        self.draw_into(&mut random)?;
        if self.policy.tls13 {
            random[24..].copy_from_slice(&DOWNGRADE_TLS12);
        }
        self.server_random = random;
        // RFC 6066 section 1.1: the hello's extension is ignored and not echoed; the session's length applies, unless
        // `record_size_limit` replaces it (RFC 8449 section 5).
        self.negotiate_record_size(h)?;
        self.fragment = found.max_fragment.filter(|_| self.record_limits.is_none());
        let renew = found.by_ticket
            && self
                .resumption
                .as_deref()
                .is_some_and(|r| r.renew_tickets && r.ticket_keys.is_some());
        // The session id is echoed as sent: that is how the client tells resumption from a full handshake
        // (RFC 5246 section 7.3; with a ticket, RFC 5077 section 3.4).
        let mut w = Writer::new();
        w.u16(self.wire_version());
        w.bytes(&random);
        dec(w.vec8(|w| {
            w.bytes(h.session_id);
            Ok(())
        }))?;
        w.u16(suite.0);
        w.u8(0);
        dec(w.vec16(|w| {
            if self.secure_renegotiation {
                w.u16(extension_type::RENEGOTIATION_INFO);
                w.vec16(|w| w.vec8(|_| Ok(())))?;
            }
            if ems {
                w.u16(extension_type::EXTENDED_MASTER_SECRET);
                w.u16(0);
            }
            if let Some(protocol) = &self.selected_alpn {
                write_alpn_answer(w, protocol)?;
            }
            self.write_record_size_answer(w)?;
            if renew {
                w.u16(SESSION_TICKET_EXT);
                w.u16(0);
            }
            Ok(())
        }))?;
        let mut out = vec![self.record_msg(handshake_type::SERVER_HELLO, w.as_slice())?];
        if renew {
            let Some(r) = self.resumption.as_deref() else {
                return fail(Alert::InternalError, "no resumption state");
            };
            // The same main secret, so the same creation time: the age limit bounds the session, not the ticket.
            let body = r.renew(&mut *self.rng, found).map_err(|error| Fail {
                alert: Alert::InternalError,
                error,
            })?;
            out.push(self.record_msg(NEW_SESSION_TICKET, &body)?);
        }
        let prf = params.prf;
        let (client_keys, server_keys) = derive_key_block(
            suite,
            params.bulk,
            prf,
            &found.master,
            &self.client_random,
            &self.server_random,
        );
        self.master = Secret(found.master.to_vec());
        self.log_main_secret();
        let verify = finished_verify_data(prf, &found.master, false, &self.transcript);
        let finished = dec(self.frame_message(handshake_type::FINISHED, &verify))?;
        self.transcript.extend_from_slice(&finished);
        self.expected_client_finished =
            finished_verify_data(prf, &found.master, true, &self.transcript).to_vec();
        if !found.by_ticket {
            self.used_session_id = h.session_id.to_vec();
        }
        self.read_keys = Some(client_keys);
        out.push(Output::ChangeCipherSpec);
        out.push(Output::WriteKeys(server_keys));
        out.push(Output::Handshake(finished));
        self.choice = Some((
            Choice {
                suite,
                params,
                credential: 0,
                group: None,
                scheme: None,
            },
            ems,
        ));
        self.resumed = true;
        self.resumed_client = found.client.leaf;
        self.state = State::WaitChangeCipherSpec;
        Ok(out)
    }

    /// DTLS: the `use_srtp` policy of [`crate::dtls_server::Config::use_srtp`].
    pub(crate) fn set_use_srtp(&mut self, policy: Option<crate::srtp::Policy>) -> Result<()> {
        crate::srtp::check_policy(policy.as_ref())?;
        self.srtp_policy = policy;
        Ok(())
    }

    /// DTLS: what was answered to `use_srtp`.
    pub(crate) const fn use_srtp(&self) -> Option<&crate::srtp::Negotiated> {
        self.srtp.as_ref()
    }

    /// The application protocol the server selected in ALPN ([`ServerConfig::alpn`]; RFC 7301 section 3.1): `None`
    /// when the client offered none or the server lists none.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.selected_alpn.as_deref()
    }

    /// The exporter value of RFC 5705 for this connection, equal to the client's
    /// ([`crate::tls12::Handshake::export_keying_material`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete or after the connection ended; the errors of
    /// [`Tls12Exporter::export`], including [`Error::Unsupported`] when the session has no extended main secret.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(false, label, context, length)
    }

    /// As [`ServerHandshake::export_keying_material`] for a session without the extended main secret too (RFC 7627
    /// section 5.4 forbids such keys for application-level authentication).
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::export_keying_material`] except for the extended main secret gate.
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
        if !self.accepts_application_data() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        let (Some((choice, ems)), Ok(mut master)) =
            (&self.choice, <[u8; 48]>::try_from(self.master.0.as_slice()))
        else {
            return Err(Error::Invalid("no main secret"));
        };
        macro_rules! run {
            ($h:ty) => {{
                let e =
                    Tls12Exporter::<$h>::new(&master, self.client_random, self.server_random, *ems);
                let e = if legacy {
                    e.allow_without_extended_master_secret()
                } else {
                    e
                };
                e.export(label, context, length)
            }};
        }
        let out = match choice.params.prf {
            PrfHash::Sha256 => run!(Sha256),
            PrfHash::Sha384 => run!(Sha384),
        };
        ct::zeroize(&mut master);
        out
    }

    /// Picks the protocol of this handshake: the server's first preference that the client offers.
    fn select_alpn(&mut self, h: &Hello<'_>) -> Step<()> {
        if self.alpn.is_empty() || h.alpn.is_empty() {
            return Ok(());
        }
        let Some(p) = self.alpn.iter().find(|p| h.alpn.contains(&p.as_slice())) else {
            // RFC 7301 section 3.2: the server SHALL answer with a fatal no_application_protocol.
            return fail(
                Alert::NoApplicationProtocol,
                "no common application protocol",
            );
        };
        self.selected_alpn = Some(p.clone());
        Ok(())
    }

    /// True once the handshake is complete and until the connection closes or fails.
    #[must_use]
    pub fn accepts_application_data(&self) -> bool {
        self.state == State::Established
    }

    /// True once the connection is over, by closure or by failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    /// The negotiated cipher suite, once the `ClientHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.choice.as_ref().map(|(c, _)| c.suite)
    }

    /// The group of the ephemeral key, for an ECDHE suite.
    #[must_use]
    pub fn group(&self) -> Option<NamedGroup> {
        self.choice.as_ref().and_then(|(c, _)| c.group)
    }

    /// The scheme the `ServerKeyExchange` was signed with, for an ECDHE suite.
    #[must_use]
    pub fn signature_scheme(&self) -> Option<SignatureScheme> {
        self.choice.as_ref().and_then(|(c, _)| c.scheme)
    }

    /// Whether the extended master secret was negotiated.
    #[must_use]
    pub fn extended_master_secret(&self) -> bool {
        self.choice.as_ref().is_some_and(|(_, e)| *e)
    }

    /// Whether the client signalled secure renegotiation (the extension or the SCSV), so the `ServerHello` carried
    /// an empty `renegotiation_info`.
    #[must_use]
    pub const fn secure_renegotiation(&self) -> bool {
        self.secure_renegotiation
    }

    /// The host name from the client's `server_name`, if it sent one.
    #[must_use]
    pub fn client_server_name(&self) -> Option<&str> {
        self.client_server_name.as_deref()
    }

    /// DTLS 1.2: makes the server willing to use Connection IDs (RFC 9146 section 3): a client that sends
    /// `connection_id` is answered with `cid`, the value the server wants the client to send with (empty: the server
    /// will send with the client's CID but wants none sent to it). A client that does not offer the extension gets none.
    /// Call before the `ClientHello` arrives.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] outside DTLS mode or for a CID over 255 octets.
    pub(crate) fn offer_connection_id(&mut self, cid: &[u8]) -> Result<()> {
        if self.dtls.is_none() {
            return Err(Error::Invalid("connection_id is for DTLS only"));
        }
        if cid.len() > usize::from(u8::MAX) {
            return Err(Error::Invalid("connection id over 255 octets"));
        }
        self.cid_offer = Some(cid.to_vec());
        Ok(())
    }

    /// DTLS 1.2: answers `rrc` (RFC 9853 section 3) when the client offered it and `connection_id` is answered too.
    /// Call before the `ClientHello` arrives.
    pub(crate) const fn offer_rrc(&mut self) {
        self.rrc_offer = true;
    }

    /// DTLS 1.2: both sides exchanged `rrc`, and so `connection_id`.
    pub(crate) const fn rrc_negotiated(&self) -> bool {
        self.rrc_agreed
    }

    /// The fresh random cookie of a `path_challenge` (RFC 9853 section 4 paragraph 3).
    pub(crate) fn rrc_cookie(&mut self) -> Result<[u8; 8]> {
        let mut cookie = [0u8; 8];
        crate::tls::fill(&mut *self.rng, &mut cookie)?;
        Ok(cookie)
    }

    /// DTLS 1.2: `(own, peer)` once `connection_id` was exchanged (RFC 9146 section 3): the CID this server receives
    /// with and the CID it sends with. Either may be empty (that direction keeps the RFC 6347 record). `None` when
    /// the client did not offer the extension or the server was not willing.
    #[must_use]
    pub fn connection_ids(&self) -> Option<(&[u8], &[u8])> {
        self.cids
            .as_ref()
            .map(|(o, p)| (o.as_slice(), p.as_slice()))
    }

    /// Fails the connection from outside the engine (a record-layer error): the keys are forgotten and the caller
    /// sends `alert` itself.
    pub fn fail_with(&mut self, alert: Alert) {
        if !self.is_closed() {
            self.abort(alert);
            self.pending_alert = None;
        }
    }

    /// The fatal alert to send after a failure, once.
    pub fn take_alert(&mut self) -> Option<Alert> {
        self.pending_alert.take()
    }

    fn abort(&mut self, alert: Alert) {
        self.state = State::Failed;
        self.pending_alert = Some(alert);
        self.forget();
    }

    /// Forgets keys and secrets (RFC 5246 section 7.2.2).
    fn forget(&mut self) {
        // The identifier of a failed connection is forgotten (RFC 5246 section 7.2.2).
        if self.state == State::Failed && !self.used_session_id.is_empty() {
            if let Some(c) = self.resumption.as_deref().and_then(|r| r.cache.as_ref()) {
                c.remove(&self.used_session_id);
            }
        }
        // A failed connection reports no client.
        if self.state == State::Failed {
            self.client_chain.clear();
            self.client_scheme = None;
            self.client_authenticated = false;
            self.resumed_client = None;
        }
        self.master = Secret(Vec::new());
        self.read_keys = None;
        self.write_keys = None;
        ct::zeroize(&mut self.expected_client_finished);
        self.expected_client_finished.clear();
        self.ephemeral = None;
    }

    fn guarded<T>(&mut self, f: impl FnOnce(&mut Self) -> Step<T>) -> Result<T> {
        if matches!(self.state, State::Closed | State::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        match f(self) {
            Ok(v) => Ok(v),
            Err(Fail { alert, error }) => {
                self.abort(alert);
                Err(error)
            }
        }
    }

    /// Feeds one complete handshake message (header included).
    ///
    /// # Errors
    ///
    /// Any protocol violation or refused parameter. The engine is then failed; see
    /// [`ServerHandshake::take_alert`].
    pub fn handle_handshake(&mut self, message: &[u8]) -> Result<Vec<Output>> {
        self.guarded(|e| e.on_handshake(message))
    }

    /// Feeds a `ChangeCipherSpec` record body; installs the client's write keys for reading.
    ///
    /// # Errors
    ///
    /// `unexpected_message` outside the point where the client's `ChangeCipherSpec` belongs, `illegal_parameter`
    /// for a body other than the single octet 1.
    pub fn handle_change_cipher_spec(&mut self, body: &[u8]) -> Result<Vec<Output>> {
        self.guarded(|e| {
            if e.state != State::WaitChangeCipherSpec {
                return fail(Alert::UnexpectedMessage, "unexpected ChangeCipherSpec");
            }
            if body != [1] {
                return fail(Alert::IllegalParameter, "ChangeCipherSpec body is not 1");
            }
            let Some(keys) = e.read_keys.take() else {
                return fail(Alert::InternalError, "no read keys");
            };
            e.state = State::WaitFinished;
            Ok(vec![Output::ReadKeys(keys)])
        })
    }

    /// Feeds a received alert record body, with the rules of [`crate::tls12::Handshake::handle_alert`]: a fatal
    /// alert fails the engine without an answer, `close_notify` is answered and ends the connection, the warnings
    /// `user_canceled`, `no_renegotiation` and `unrecognized_name` are ignored and any other warning is an error.
    ///
    /// # Errors
    ///
    /// A fatal or unacceptable alert, or a malformed alert body.
    pub fn handle_alert(&mut self, body: &[u8]) -> Result<Vec<Output>> {
        if self.is_closed() {
            return Err(Error::Invalid("connection is closed"));
        }
        let [level, description] = *body else {
            self.abort(Alert::DecodeError);
            return Err(Error::Invalid("alert body is not two octets"));
        };
        let alert = Alert::from_u8(description);
        match level {
            1 => match alert {
                Alert::CloseNotify => {
                    let reply = self.state != State::Closing;
                    self.state = State::Closed;
                    self.forget();
                    let mut out = Vec::new();
                    if reply {
                        out.push(Output::Alert {
                            fatal: false,
                            alert: Alert::CloseNotify,
                        });
                    }
                    out.push(Output::Closed);
                    Ok(out)
                }
                Alert::UserCanceled | Alert::UnrecognizedName | Alert::NoRenegotiation => {
                    Ok(Vec::new())
                }
                other => {
                    self.state = State::Failed;
                    self.forget();
                    Err(Error::Alert(other))
                }
            },
            2 => {
                self.state = State::Failed;
                self.forget();
                Err(Error::Alert(alert))
            }
            _ => {
                self.abort(Alert::IllegalParameter);
                Err(Error::Invalid("alert level"))
            }
        }
    }

    /// Closes the connection: queues a warning-level `close_notify`, forgets the keys and waits for the peer's.
    ///
    /// # Errors
    ///
    /// When the connection is already closed or failed.
    pub fn close(&mut self) -> Result<Vec<Output>> {
        if matches!(self.state, State::Closed | State::Failed | State::Closing) {
            return Err(Error::Invalid("connection is closed"));
        }
        self.state = State::Closing;
        self.forget();
        Ok(vec![Output::Alert {
            fatal: false,
            alert: Alert::CloseNotify,
        }])
    }

    fn on_handshake(&mut self, message: &[u8]) -> Step<Vec<Output>> {
        let (t, body, seq) = dec(self.split_message(message))?;
        match (self.state, t) {
            (State::WaitClientHello, handshake_type::CLIENT_HELLO) => {
                if let Some(mode) = self.dtls.as_mut() {
                    mode.send_seq = seq;
                }
                self.transcript.extend_from_slice(message);
                self.on_client_hello(body)
            }
            (State::WaitClientCertificate, handshake_type::CERTIFICATE) => {
                self.transcript.extend_from_slice(message);
                self.on_client_certificate(body)?;
                Ok(Vec::new())
            }
            (State::WaitClientKeyExchange, handshake_type::CLIENT_KEY_EXCHANGE) => {
                self.transcript.extend_from_slice(message);
                self.on_client_key_exchange(body)?;
                Ok(Vec::new())
            }
            (State::WaitCertificateVerify, handshake_type::CERTIFICATE_VERIFY) => {
                // The signature covers the messages before this one (RFC 5246 section 7.4.8).
                let content = core::mem::take(&mut self.transcript);
                let judged = self.on_certificate_verify(body, &content);
                self.transcript = content;
                judged?;
                self.transcript.extend_from_slice(message);
                self.after_certificate_verify()?;
                Ok(Vec::new())
            }
            (State::WaitFinished, handshake_type::FINISHED) => {
                if body.len() != VERIFY_DATA_LEN {
                    return fail(Alert::DecodeError, "Finished length");
                }
                if !ct::eq(body, &self.expected_client_finished) {
                    return fail(Alert::DecryptError, "client Finished does not verify");
                }
                self.transcript.extend_from_slice(message);
                self.on_client_finished()
            }
            // Renegotiation is not supported: refuse politely and carry on (RFC 5246 section 7.2.2). Over TLS a client
            // that asks again is cut off (the arm below): one record holds thousands of empty hellos and each would
            // be answered with an alert. DTLS keeps answering: there a repeat may be a retransmission.
            (State::Established, handshake_type::CLIENT_HELLO)
                if self.dtls.is_some() || !self.renegotiation_refused =>
            {
                self.renegotiation_refused = true;
                Ok(vec![Output::Alert {
                    fatal: false,
                    alert: NO_RENEGOTIATION,
                }])
            }
            _ => fail(Alert::UnexpectedMessage, "handshake message out of order"),
        }
    }

    /// Chooses suite, credential, group and scheme (module documentation, "Selection").
    fn select(&self, h: &Hello<'_>, pool: &[usize]) -> Step<Choice> {
        for &suite in &self.suites {
            if !h.suites.contains(&suite.0) {
                continue;
            }
            let Some(params) = suite.params() else {
                continue;
            };
            if params.kx == KeyExchange::Rsa {
                if !self.policy.allow_rsa {
                    continue;
                }
                if let Some(i) = pool
                    .iter()
                    .copied()
                    .find(|&i| self.credentials[i].rsa_decryption_key.is_some())
                {
                    return Ok(Choice {
                        suite,
                        params,
                        credential: i,
                        group: None,
                        scheme: None,
                    });
                }
                continue;
            }
            // RFC 8422 section 5.1: an ECC suite only when the client's curves allow the handshake.
            let Some(client_groups) = h.groups.as_deref() else {
                continue;
            };
            let Some(group) = self
                .groups
                .iter()
                .copied()
                .find(|g| client_groups.contains(&g.0))
            else {
                continue;
            };
            // Without `signature_algorithms` the client is taken to offer {sha1, rsa} or {sha1, ecdsa} (RFC 5246
            // section 7.4.1.4.1), and a server MUST NOT sign a ServerKeyExchange with SHA-1 or MD5 (RFC 9155 section
            // 4; its section 2 makes the extension mandatory for clients): no signed suite is eligible.
            let Some(sig_list) = h.sig_algs.as_deref() else {
                continue;
            };
            let kind = if params.kx == KeyExchange::EcdheEcdsa {
                SignerKind::Ecdsa
            } else {
                SignerKind::Rsa
            };
            for &i in pool {
                let c = &self.credentials[i];
                let Some(signer) = c.signer.as_deref() else {
                    continue;
                };
                if signer.kind() != kind {
                    continue;
                }
                if let Some(scheme) = signer
                    .schemes()
                    .iter()
                    .copied()
                    .find(|s| usable_scheme(s.0) && sig_list.contains(&s.0))
                {
                    return Ok(Choice {
                        suite,
                        params,
                        credential: i,
                        group: Some(group),
                        scheme: Some(scheme),
                    });
                }
            }
        }
        // RFC 7919 section 4: a client that offers a finite-field group (a code point from 256 to 511, known or not)
        // and gets no suite it proposed is told insufficient_security. No finite-field suite is ever selected (D9).
        let ffdhe_offered = h
            .groups
            .as_deref()
            .is_some_and(|g| g.iter().any(|c| (256..=511).contains(c)));
        if ffdhe_offered {
            return fail(
                Alert::InsufficientSecurity,
                "no acceptable cipher suite for a client that offered finite-field groups",
            );
        }
        fail(Alert::HandshakeFailure, "no acceptable cipher suite")
    }

    /// Fills `out` from the caller's source; a failure is `internal_error`, and `out` is left zero.
    fn draw_into(&mut self, out: &mut [u8]) -> Step<()> {
        crate::tls::fill(&mut *self.rng, out).map_err(|error| Fail {
            alert: Alert::InternalError,
            error,
        })
    }

    fn draw_p256(&mut self) -> Step<p256::SecretKey> {
        for _ in 0..8 {
            let mut buf = [0u8; p256::SCALAR_LEN];
            self.draw_into(&mut buf)?;
            let k = p256::SecretKey::from_random_octets(&buf);
            ct::zeroize(&mut buf);
            if let Ok(k) = k {
                return Ok(k);
            }
        }
        fail(
            Alert::InternalError,
            "random source gave no valid P-256 scalar",
        )
    }

    fn draw_p521(&mut self) -> Step<p521::SecretKey> {
        for _ in 0..8 {
            let mut buf = [0u8; p521::SCALAR_LEN];
            self.draw_into(&mut buf)?;
            let k = p521::SecretKey::from_random_octets(&buf);
            ct::zeroize(&mut buf);
            if let Ok(k) = k {
                return Ok(k);
            }
        }
        fail(
            Alert::InternalError,
            "random source gave no valid P-521 scalar",
        )
    }

    fn draw_p384(&mut self) -> Step<p384::SecretKey> {
        for _ in 0..8 {
            let mut buf = [0u8; p384::SCALAR_LEN];
            self.draw_into(&mut buf)?;
            let k = p384::SecretKey::from_random_octets(&buf);
            ct::zeroize(&mut buf);
            if let Ok(k) = k {
                return Ok(k);
            }
        }
        fail(
            Alert::InternalError,
            "random source gave no valid P-384 scalar",
        )
    }

    #[allow(clippy::too_many_lines)]
    fn on_client_hello(&mut self, body: &[u8]) -> Step<Vec<Output>> {
        let h = parse_client_hello(body, self.dtls.is_some())?;
        if self.policy.require_server_name && h.server_name.is_none() {
            return fail(Alert::MissingExtension, "server_name is required");
        }
        // A client_version below 1.2 cannot be served; one above it is served at 1.2 (RFC 5246 section 7.4.1.3, RFC
        // 5746 section 3.6). When supported_versions is present it decides (RFC 9846 appendix E.2).
        // DTLS version numbers count down: DTLS 1.0 is 0xFEFF, 1.2 is 0xFEFD, and anything not 0xFE.. is no DTLS.
        let too_low = if self.dtls.is_some() {
            h.version >> 8 != 0xfe || h.version > DTLS12_VERSION
        } else {
            h.version < msg::TLS12_VERSION
        };
        // RFC 9846 section 4.3.1 paragraph 4: with `supported_versions` present the server MUST NOT use legacy_version
        // for version negotiation, so a low value there is no reason to refuse (DTLS has no such extension).
        if too_low && (self.dtls.is_some() || h.versions.is_none()) {
            return fail(Alert::ProtocolVersion, "client_version below TLS 1.2");
        }
        if let Some(v) = &h.versions {
            if self.dtls.is_none() && !v.contains(&msg::TLS12_VERSION) {
                return fail(Alert::ProtocolVersion, "client does not offer TLS 1.2");
            }
        }
        // RFC 7507 section 3: a client that signals a fallback retry, to a version below the highest this server
        // supports, is refused. Only a TLS 1.3 capable TLS server has a higher version than the one it serves here (DTLS
        // 1.2 is the only DTLS version, and a server without TLS 1.3 tops out at 1.2, which `too_low` already covers).
        if self.dtls.is_none()
            && self.policy.tls13
            && h.suites.contains(&msg::TLS_FALLBACK_SCSV)
            && h.version < msg::TLS13_VERSION
            && !h
                .versions
                .as_ref()
                .is_some_and(|v| v.contains(&msg::TLS13_VERSION))
        {
            return fail(
                Alert::InappropriateFallback,
                "TLS_FALLBACK_SCSV below the server's highest version",
            );
        }
        if !h.compression.contains(&0) {
            return fail(
                Alert::IllegalParameter,
                "client does not offer null compression",
            );
        }
        let ems = h.ems;
        if !ems && self.policy.require_ems {
            return fail(
                Alert::HandshakeFailure,
                "client did not offer extended_master_secret",
            );
        }
        if let Some(found) = self.find_session(&h)? {
            self.select_alpn(&h)?;
            return self.resume_flight(&h, &found);
        }
        // The client's name narrows the credentials by the rule of the TLS 1.3 selector
        // ([`crate::tls13_server::NameSelector`]); suite, key type and scheme are then chosen among those.
        let names: Vec<&[String]> = self
            .credentials
            .iter()
            .map(|c| c.server_names.as_slice())
            .collect();
        let any_names = names.iter().any(|n| !n.is_empty());
        let (pool, name_used) = name_pool(&names, h.server_name.as_deref(), self.unrecognized_name)
            .map_err(|alert| Fail {
                alert,
                error: Error::Invalid("no credential serves the server_name"),
            })?;
        // RFC 6066 section 3: a server that used the name to choose answers with an empty `server_name`.
        let acknowledge_name = any_names && name_used;
        self.select_alpn(&h)?;
        let choice = self.select(&h, &pool)?;
        // A ticket is issued to a client that sent the extension; otherwise a session id is assigned when a cache
        // is configured (RFC 5077 section 3.4: with a ticket the server SHOULD send an empty id).
        let (issue_ticket, cached) = self.resumption.as_deref().map_or((false, false), |r| {
            (
                r.ticket_keys.is_some() && h.ticket.is_some(),
                r.cache.is_some(),
            )
        });
        let mut session_id = Vec::new();
        if cached && !issue_ticket {
            session_id = vec![0u8; 32];
            self.draw_into(&mut session_id)?;
        }
        self.issue_ticket = issue_ticket;
        self.new_session_id.clone_from(&session_id);
        self.client_random = h.random;
        self.client_version = h.version;
        self.client_server_name.clone_from(&h.server_name);
        self.secure_renegotiation =
            h.renegotiation_info || h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_INFO);
        // RFC 9146 section 3: the answer is the server's own CID, sent only to a client that offered the extension.
        let cid_answer = match (&self.cid_offer, h.connection_id) {
            (Some(own), Some(data)) => {
                let mut r = Reader::new(data);
                let peer = dec(r.vec8())?;
                dec(r.finish())?;
                self.cids = Some((own.clone(), peer.peek_rest().to_vec()));
                Some(own.clone())
            }
            _ => None,
        };
        // RFC 9853 section 3: the server MUST NOT answer `rrc` to a client that omitted `connection_id`.
        if let (true, true, Some(data)) = (self.rrc_offer, cid_answer.is_some(), h.rrc) {
            if !data.is_empty() {
                return fail(Alert::DecodeError, "rrc data is not empty");
            }
            self.rrc_agreed = true;
        }

        let mut srtp_answer = None;
        if let (Some(policy), Some(data)) = (&self.srtp_policy, h.use_srtp) {
            let chosen = crate::srtp::select(policy, data).map_err(|alert| Fail {
                alert,
                error: Error::Invalid("use_srtp"),
            })?;
            if let Some((agreed, answer)) = chosen {
                self.srtp = Some(agreed);
                srtp_answer = Some(answer);
            }
        }

        let mut random = [0u8; 32];
        self.draw_into(&mut random)?;
        if self.policy.tls13 {
            random[24..].copy_from_slice(&DOWNGRADE_TLS12);
        }
        self.server_random = random;
        self.negotiate_record_size(&h)?;
        // RFC 8449 section 5: with `record_size_limit` negotiated, `max_fragment_length` is ignored.
        self.fragment = h
            .max_fragment
            .filter(|_| self.dtls.is_none() && self.record_limits.is_none());

        let ecc = choice.params.kx != KeyExchange::Rsa;
        // A stapled response, only for a client that asked (RFC 6066 section 8: a server MUST NOT send the message
        // otherwise) and only when the caller supplied one.
        let staple = self.credentials[choice.credential]
            .ocsp_response
            .clone()
            .filter(|r| h.status_ocsp && !r.is_empty());
        let sct = self.credentials[choice.credential]
            .sct_list
            .clone()
            .filter(|l| h.sct && !l.is_empty());
        let mut out = Vec::new();
        // ServerHello (RFC 5246 section 7.4.1.3): a session id only when a cache is configured and no ticket is issued.
        let mut w = Writer::new();
        w.u16(self.wire_version());
        w.bytes(&random);
        dec(w.vec8(|w| {
            w.bytes(&session_id);
            Ok(())
        }))?;
        w.u16(choice.suite.0);
        w.u8(0);
        dec(w.vec16(|w| {
            if self.secure_renegotiation {
                w.u16(extension_type::RENEGOTIATION_INFO);
                w.vec16(|w| w.vec8(|_| Ok(())))?;
            }
            if acknowledge_name {
                w.u16(extension_type::SERVER_NAME);
                w.u16(0);
            }
            if let Some(protocol) = &self.selected_alpn {
                write_alpn_answer(w, protocol)?;
            }
            if let Some(answer) = &srtp_answer {
                w.u16(crate::srtp::EXTENSION);
                w.vec16(|w| {
                    w.bytes(answer);
                    Ok(())
                })?;
            }
            self.write_record_size_answer(w)?;
            if let Some(length) = self.fragment {
                w.u16(extension_type::MAX_FRAGMENT_LENGTH);
                w.vec16(|w| {
                    w.u8(length.code());
                    Ok(())
                })?;
            }
            if ems {
                w.u16(extension_type::EXTENDED_MASTER_SECRET);
                w.u16(0);
            }
            if issue_ticket {
                w.u16(SESSION_TICKET_EXT);
                w.u16(0);
            }
            if staple.is_some() {
                // RFC 6066 section 8: the CertificateStatus message needs this extension, with empty data.
                w.u16(extension_type::STATUS_REQUEST);
                w.u16(0);
            }
            if let Some(list) = &sct {
                w.u16(18);
                w.vec16(|w| {
                    w.bytes(list);
                    Ok(())
                })?;
            }
            if ecc && h.point_formats.is_some() {
                w.u16(extension_type::EC_POINT_FORMATS);
                w.vec16(|w| {
                    w.vec8(|w| {
                        w.u8(0);
                        Ok(())
                    })
                })?;
            }
            if self.rrc_agreed {
                w.u16(crate::dtls13_handshake::EXT_RRC);
                w.u16(0);
            }
            if let Some(cid) = &cid_answer {
                w.u16(extension_type::CONNECTION_ID);
                w.vec16(|w| {
                    w.vec8(|w| {
                        w.bytes(cid);
                        Ok(())
                    })
                })?;
            }
            Ok(())
        }))?;
        out.push(self.record_msg(handshake_type::SERVER_HELLO, w.as_slice())?);

        // Certificate (RFC 5246 section 7.4.2).
        let mut w = Writer::new();
        let chain = &self.credentials[choice.credential].chain;
        dec(w.vec24(|w| {
            for c in chain {
                w.vec24(|w| {
                    w.bytes(c);
                    Ok(())
                })?;
            }
            Ok(())
        }))?;
        out.push(self.record_msg(handshake_type::CERTIFICATE, w.as_slice())?);
        // CertificateStatus (RFC 6066 section 8): right after the Certificate, before any ServerKeyExchange or
        // CertificateRequest; `status_type` ocsp(1) and an `OCSPResponse<1..2^24-1>`.
        if let Some(response) = &staple {
            let mut w = Writer::new();
            w.u8(1);
            dec(w.vec24(|w| {
                w.bytes(response);
                Ok(())
            }))?;
            out.push(self.record_msg(handshake_type::CERTIFICATE_STATUS, w.as_slice())?);
        }

        if let (Some(group), Some(scheme)) = (choice.group, choice.scheme) {
            let ske = self.server_key_exchange(choice.credential, group, scheme)?;
            out.push(self.record_msg(handshake_type::SERVER_KEY_EXCHANGE, &ske)?);
        }
        if let Some(ca) = &self.client_auth {
            if self.authenticator.is_none() {
                return fail(Alert::InternalError, "no client authenticator");
            }
            // RFC 5246 section 7.4.4 (the RSA and ECDSA signing types of RFC 8422 section 5.5) and the schemes
            // and CAs the caller configured, without the MD5 and SHA-1 pairs (RFC 9155 section 3).
            let body = dec(msg::encode_certificate_request(&msg::CertificateRequest {
                certificate_types: vec![msg::CERT_TYPE_RSA_SIGN, msg::CERT_TYPE_ECDSA_SIGN],
                signature_algorithms: ca
                    .signature_algorithms
                    .iter()
                    .map(|s| s.0)
                    .filter(|s| usable_scheme(*s))
                    .collect(),
                certificate_authorities: ca.certificate_authorities.clone(),
            }))?;
            out.push(self.record_msg(handshake_type::CERTIFICATE_REQUEST, &body)?);
        }
        out.push(self.record_msg(handshake_type::SERVER_HELLO_DONE, &[])?);
        self.state = if self.client_auth.is_some() {
            State::WaitClientCertificate
        } else {
            State::WaitClientKeyExchange
        };
        self.choice = Some((choice, ems));
        Ok(out)
    }

    /// Builds a handshake message, adds it to the transcript and wraps it as an output.
    fn record_msg(&mut self, t: u8, body: &[u8]) -> Step<Output> {
        let m = dec(self.frame_message(t, body))?;
        self.transcript.extend_from_slice(&m);
        Ok(Output::Handshake(m))
    }

    /// The `ServerKeyExchange` body: `ServerECDHParams` and the signature (RFC 8422 section 5.4).
    fn server_key_exchange(
        &mut self,
        credential: usize,
        group: NamedGroup,
        scheme: SignatureScheme,
    ) -> Step<Vec<u8>> {
        let (eph, public): (Ephemeral, Vec<u8>) = match group {
            NamedGroup::X25519 => {
                let mut buf = [0u8; 32];
                self.draw_into(&mut buf)?;
                let sk = x25519::SecretKey::from_random_octets(buf);
                ct::zeroize(&mut buf);
                let public = sk.public_key().to_vec();
                (Ephemeral::X25519(sk), public)
            }
            NamedGroup::X448 => {
                let mut buf = [0u8; 56];
                self.draw_into(&mut buf)?;
                let sk = x448::SecretKey::from_random_octets(buf);
                ct::zeroize(&mut buf);
                let public = sk.public_key().to_vec();
                (Ephemeral::X448(sk), public)
            }
            NamedGroup::SECP256R1 => {
                let sk = self.draw_p256()?;
                let public = sk.public_key().to_sec1_uncompressed().to_vec();
                (Ephemeral::P256(sk), public)
            }
            NamedGroup::SECP384R1 => {
                let sk = self.draw_p384()?;
                let public = sk.public_key().to_sec1_uncompressed().to_vec();
                (Ephemeral::P384(sk), public)
            }
            NamedGroup::SECP521R1 => {
                let sk = self.draw_p521()?;
                let public = sk.public_key().to_sec1_uncompressed().to_vec();
                (Ephemeral::P521(sk), public)
            }
            _ => return fail(Alert::InternalError, "unsupported group"),
        };
        self.ephemeral = Some(eph);
        let mut params = Writer::new();
        params.u8(3); // named_curve
        params.u16(group.0);
        dec(params.vec8(|w| {
            w.bytes(&public);
            Ok(())
        }))?;
        let mut content = Vec::with_capacity(64 + params.len());
        content.extend_from_slice(&self.client_random);
        content.extend_from_slice(&self.server_random);
        content.extend_from_slice(params.as_slice());
        let Some(signer) = self.credentials[credential].signer.as_deref_mut() else {
            return fail(Alert::InternalError, "no signer");
        };
        let Ok(signature) = signer.sign(scheme, &content) else {
            return fail(Alert::InternalError, "signing failed");
        };
        let mut w = Writer::new();
        w.bytes(params.as_slice());
        w.u16(scheme.0);
        dec(w.vec16(|w| {
            w.bytes(&signature);
            Ok(())
        }))?;
        Ok(w.into_vec())
    }

    /// The premaster secret from a `ClientKeyExchange` body.
    fn premaster(&mut self, body: &[u8], choice: &Choice) -> Step<Secret> {
        let mut r = Reader::new(body);
        if choice.params.kx == KeyExchange::Rsa {
            let ct_bytes = dec(r.vec16())?;
            dec(r.finish())?;
            // RFC 5246 section 7.4.7.1, first construction: on any defect continue with client_version || R. The
            // version of a well-formed message is overwritten by the ClientHello's, so a wrong version only
            // makes the master secret differ. Nothing here depends on the decrypted octets.
            let mut fallback = Secret(vec![0u8; 48]);
            fallback.0[..2].copy_from_slice(&self.client_version.to_be_bytes());
            self.draw_into(&mut fallback.0[2..])?;
            let Some(key) = self.credentials[choice.credential]
                .rsa_decryption_key
                .as_ref()
            else {
                return fail(Alert::InternalError, "no RSA key");
            };
            let mut pms = Secret(key.decrypt_pkcs1_v15_fixed(ct_bytes.peek_rest(), &fallback.0));
            pms.0[..2].copy_from_slice(&self.client_version.to_be_bytes());
            return Ok(pms);
        }
        // ClientECDiffieHellmanPublic: ECPoint public<1..2^8-1> (RFC 8422 section 5.7).
        let point = dec(r.vec8())?;
        dec(r.finish())?;
        if point.is_empty() {
            return fail(Alert::DecodeError, "empty EC point");
        }
        let point = point.peek_rest();
        let Some(eph) = self.ephemeral.take() else {
            return fail(Alert::InternalError, "no ephemeral key");
        };
        match eph {
            Ephemeral::X25519(sk) => {
                let Ok(u) = <[u8; 32]>::try_from(point) else {
                    return fail(Alert::IllegalParameter, "X25519 share length");
                };
                // RFC 8422 section 5.11: an all-zero shared secret aborts the handshake.
                let Ok(shared) = x25519::diffie_hellman(&sk, &u) else {
                    return fail(Alert::IllegalParameter, "all-zero X25519 shared secret");
                };
                Ok(Secret(shared.as_bytes().to_vec()))
            }
            Ephemeral::X448(sk) => {
                let Ok(u) = <[u8; 56]>::try_from(point) else {
                    return fail(Alert::IllegalParameter, "X448 share length");
                };
                // RFC 8422 section 5.11: an all-zero shared secret aborts the handshake.
                let Ok(shared) = x448::diffie_hellman(&sk, &u) else {
                    return fail(Alert::IllegalParameter, "all-zero X448 shared secret");
                };
                Ok(Secret(shared.as_bytes().to_vec()))
            }
            Ephemeral::P256(sk) => {
                let Ok(peer) = p256::PublicKey::from_sec1_uncompressed(point) else {
                    return fail(Alert::IllegalParameter, "invalid P-256 point");
                };
                let Ok(shared) = p256::ecdh(&sk, &peer) else {
                    return fail(
                        Alert::IllegalParameter,
                        "P-256 shared point is the identity",
                    );
                };
                Ok(Secret(shared.as_bytes().to_vec()))
            }
            Ephemeral::P384(sk) => {
                let Ok(peer) = p384::PublicKey::from_sec1_uncompressed(point) else {
                    return fail(Alert::IllegalParameter, "invalid P-384 point");
                };
                let Ok(shared) = p384::ecdh(&sk, &peer) else {
                    return fail(
                        Alert::IllegalParameter,
                        "P-384 shared point is the identity",
                    );
                };
                Ok(Secret(shared.as_bytes().to_vec()))
            }
            Ephemeral::P521(sk) => {
                let Ok(peer) = p521::PublicKey::from_sec1_uncompressed(point) else {
                    return fail(Alert::IllegalParameter, "invalid P-521 point");
                };
                let Ok(shared) = p521::ecdh(&sk, &peer) else {
                    return fail(
                        Alert::IllegalParameter,
                        "P-521 shared point is the identity",
                    );
                };
                Ok(Secret(shared.as_bytes().to_vec()))
            }
        }
    }

    fn on_client_key_exchange(&mut self, body: &[u8]) -> Step<()> {
        let Some((choice, ems)) = self.choice.take() else {
            return fail(Alert::InternalError, "no suite");
        };
        let result = self.finish_key_exchange(body, &choice, ems);
        self.choice = Some((choice, ems));
        result
    }

    fn log_main_secret(&self) {
        keylog::emit(
            self.key_log.as_ref(),
            &self.client_random,
            &[(keylog::TLS12_MAIN, &self.master.0)],
        );
    }

    fn finish_key_exchange(&mut self, body: &[u8], choice: &Choice, ems: bool) -> Step<()> {
        let pms = self.premaster(body, choice)?;
        let prf = choice.params.prf;
        // The session hash covers the messages up to and including ClientKeyExchange (RFC 7627 section 3).
        let session_hash = digest_of(prf, &self.transcript);
        let mut master = derive_master_secret(
            prf,
            &pms.0,
            &self.client_random,
            &self.server_random,
            ems.then(|| session_hash.as_bytes()),
        );
        drop(pms);
        self.master = Secret(master.to_vec());
        self.log_main_secret();
        let (client_keys, server_keys) = derive_key_block(
            choice.suite,
            choice.params.bulk,
            prf,
            &master,
            &self.client_random,
            &self.server_random,
        );
        self.read_keys = Some(client_keys);
        self.write_keys = Some(server_keys);
        self.expected_client_finished =
            finished_verify_data(prf, &master, true, &self.transcript).to_vec();
        ct::zeroize(&mut master);
        // A client that presented a certificate proves its key next; its Finished then covers the
        // CertificateVerify too (`after_certificate_verify` recomputes what is expected).
        self.state = if self.client_chain.is_empty() {
            State::WaitChangeCipherSpec
        } else {
            State::WaitCertificateVerify
        };
        Ok(())
    }

    /// After an accepted `CertificateVerify` (already in the transcript): the client's Finished is now expected over
    /// the transcript including it.
    fn after_certificate_verify(&mut self) -> Step<()> {
        let Some((choice, _)) = &self.choice else {
            return fail(Alert::InternalError, "no suite");
        };
        let Ok(mut master) = <[u8; 48]>::try_from(self.master.0.as_slice()) else {
            return fail(Alert::InternalError, "no master secret");
        };
        self.expected_client_finished =
            finished_verify_data(choice.params.prf, &master, true, &self.transcript).to_vec();
        ct::zeroize(&mut master);
        self.state = State::WaitChangeCipherSpec;
        Ok(())
    }

    fn on_client_finished(&mut self) -> Step<Vec<Output>> {
        // An abbreviated handshake: the server's flight went out with the ServerHello.
        if self.resumed {
            self.transcript = Vec::new();
            self.state = State::Established;
            return Ok(vec![Output::Established]);
        }
        let Some((choice, ems)) = &self.choice else {
            return fail(Alert::InternalError, "no suite");
        };
        let (prf, suite, ems) = (choice.params.prf, choice.suite, *ems);
        let Ok(mut master) = <[u8; 48]>::try_from(self.master.0.as_slice()) else {
            return fail(Alert::InternalError, "no master secret");
        };
        let mut out = Vec::new();
        // What a session made now records: only a client whose CertificateVerify and Finished verified.
        let client = ClientBinding {
            mode: ClientMode::of(self.client_auth.as_ref()),
            leaf: self
                .client_scheme
                .and_then(|_| client_hash(&self.client_chain)),
        };
        // The ticket follows the client's Finished and is part of the hash the server's Finished covers (RFC 5077
        // section 3.3); the session id is cached now that the client's Finished verified.
        if self.issue_ticket {
            if let Some(r) = self.resumption.as_deref() {
                let body = r.issue(
                    &mut *self.rng,
                    &master,
                    suite.0,
                    ems,
                    self.client_server_name.as_deref(),
                    self.fragment,
                    client,
                );
                match body {
                    Ok(body) => out.push(self.record_msg(NEW_SESSION_TICKET, &body)?),
                    Err(e) => {
                        ct::zeroize(&mut master);
                        return Err(Fail {
                            alert: Alert::InternalError,
                            error: e,
                        });
                    }
                }
            }
        }
        if !self.new_session_id.is_empty() {
            if let Some(r) = self.resumption.as_deref() {
                if let Some(c) = &r.cache {
                    c.insert_limited(
                        &self.new_session_id,
                        &master,
                        suite.0,
                        ems,
                        r.now_ms,
                        self.client_server_name.as_deref(),
                        self.fragment,
                        client,
                    );
                }
            }
            self.used_session_id.clone_from(&self.new_session_id);
        }
        let verify = finished_verify_data(prf, &master, false, &self.transcript);
        ct::zeroize(&mut master);
        let finished = dec(self.frame_message(handshake_type::FINISHED, &verify))?;
        self.transcript.extend_from_slice(&finished);
        let Some(write_keys) = self.write_keys.take() else {
            return fail(Alert::InternalError, "no write keys");
        };
        self.state = State::Established;
        self.client_authenticated = self.client_scheme.is_some();
        // Nothing hashes the handshake again, and the client chose its size (a hello may be a quarter megabyte).
        self.transcript = Vec::new();
        out.push(Output::ChangeCipherSpec);
        out.push(Output::WriteKeys(write_keys));
        out.push(Output::Handshake(finished));
        out.push(Output::Established);
        Ok(out)
    }
}

// ---- the server over the record layer ---------------------------------------------------------------------------

const fn protection_of(bulk: Bulk) -> Result<Tls12Protection> {
    match bulk {
        Bulk::Aes128Gcm => Ok(Tls12Protection::AesGcm128),
        Bulk::Aes256Gcm => Ok(Tls12Protection::AesGcm256),
        Bulk::ChaCha20Poly1305 => Ok(Tls12Protection::ChaCha20Poly1305),
        Bulk::Aes128Ccm => Ok(Tls12Protection::Aes128Ccm),
        Bulk::Aes256Ccm => Ok(Tls12Protection::Aes256Ccm),
        Bulk::Aes128Ccm8 => Ok(Tls12Protection::Aes128Ccm8),
        Bulk::Aes256Ccm8 => Ok(Tls12Protection::Aes256Ccm8),
        // The test-peer server never selects a CBC suite (decision D2: the client side offers them).
        _ => Err(Error::Unsupported("cbc suites in the tls 1.2 server")),
    }
}

fn write_keys_of(keys: &TrafficKeys) -> Result<Tls12WriteKeys> {
    let params = keys
        .suite()
        .params()
        .ok_or(Error::Invalid("unknown suite"))?;
    Tls12WriteKeys::new(
        protection_of(params.bulk)?,
        &[],
        keys.key(),
        keys.fixed_iv(),
    )
}

/// The sans-I/O TLS 1.2 server: the [`ServerHandshake`] engine joined to the record layer. See the module
/// documentation for what is not hardened.
///
/// Feed octets from the transport to [`Server::handle_input`], send whatever [`Server::take_output`] returns, and
/// read [`Server::poll_event`]. Any error is fatal: the fatal alert is queued in the output, the keys are forgotten
/// and every further call is an error.
pub struct Server {
    hs: ServerHandshake,
    tx: Tls12Sender,
    rx: Tls12Receiver,
    reassembly: RecordHandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    events: VecDeque<Event>,
    dead: bool,
    /// We sent `close_notify` on an established connection: application data still arriving is dropped.
    closing: bool,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "tls12_server::Server({:?})", self.hs)
    }
}

impl Server {
    /// Starts a connection; the server speaks after the `ClientHello` arrives.
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::new`].
    pub fn new(config: ServerConfig, rng: Box<dyn Random + Send>) -> Result<Self> {
        let mut rx = Tls12Receiver::new();
        rx.set_endpoint(Endpoint::Server);
        let reassembly = RecordHandshakeBuffer::lowered(config.max_handshake_size);
        Ok(Self {
            hs: ServerHandshake::new(config, rng)?,
            tx: Tls12Sender::new(),
            rx,
            reassembly,
            input: Vec::new(),
            output: Vec::new(),
            events: VecDeque::new(),
            dead: false,
            closing: false,
        })
    }

    /// Chooses how the record version field of what the client sends is checked (default
    /// [`RecordVersionPolicy::Strict`]; see `docs/notes/record-version.md`). Call it before feeding input.
    pub fn set_record_version_policy(&mut self, policy: RecordVersionPolicy) {
        self.rx.set_version_policy(policy);
    }

    #[cfg(test)]
    pub(crate) fn input_capacity(&self) -> usize {
        self.input.capacity()
    }

    /// The handshake buffer limit in force.
    pub(crate) fn handshake_limit(&self) -> usize {
        self.reassembly.limit()
    }

    /// The engine, for inspection (negotiated suite, group, extended master secret).
    #[must_use]
    pub const fn handshake(&self) -> &ServerHandshake {
        &self.hs
    }

    /// Gives the engine the Authenticator for client certificates; see
    /// [`ServerHandshake::with_client_authenticator`].
    #[must_use]
    pub fn with_client_authenticator(mut self, auth: Box<dyn Authenticator + Send>) -> Self {
        self.hs = self.hs.with_client_authenticator(auth);
        self
    }

    /// Switches on session resumption; see [`ServerHandshake::with_resumption`].
    #[must_use]
    pub fn with_resumption(mut self, resumption: Resumption12) -> Self {
        self.hs = self.hs.with_resumption(resumption);
        self
    }

    /// Sets the caller's clock for sessions and tickets; see [`ServerHandshake::set_time`].
    pub fn set_time(&mut self, now_ms: u64) {
        self.hs.set_time(now_ms);
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.hs.accepts_application_data()
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.dead || self.hs.is_closed()
    }

    /// The octets to send to the client, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Consumes octets received from the client: any number, split anywhere.
    ///
    /// # Errors
    ///
    /// Any protocol or record error. It is fatal; the alert to send is already in [`Server::take_output`].
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        self.input.extend_from_slice(data);
        // The records are read in place and the consumed octets dropped once at the end: dropping them one record at a
        // time moves the rest of the buffer for every record, which a flood of small records makes quadratic.
        let mut input = core::mem::take(&mut self.input);
        let mut consumed = 0;
        loop {
            if self.hs.is_closed() {
                // Anything after a closure alert is ignored (RFC 5246 section 7.2.1).
                return Ok(());
            }
            match self.rx.read(&input[consumed..]) {
                Err(Error::Truncated) => break,
                Err(e) => return Err(self.fail(e, None)),
                Ok((rec, used)) => {
                    consumed += used;
                    if let Err(e) = self.on_record(rec) {
                        return Err(self.fail(e, None));
                    }
                }
            }
        }
        input.drain(..consumed);
        crate::record::release_spare(&mut input);
        self.input = input;
        Ok(())
    }

    /// Sends application data, fragmented as the record layer needs.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.dead || !self.hs.accepts_application_data() {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        self.tx
            .write(ContentType::ApplicationData, data, &mut self.output)
    }

    /// Closes: queues a `close_notify` and forgets the keys; the client's `close_notify` then yields
    /// [`Event::Closed`]. Application data and handshake messages the client sent before it saw ours are dropped
    /// until then: they are not delivered or answered and they are not an error (RFC 5246 section 7.2.1).
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        // Only an established connection has data in flight; before that, data stays an unexpected message.
        let established = self.hs.accepts_application_data();
        let outs = self.hs.close()?;
        self.closing = established;
        self.apply(outs)
    }

    fn fail(&mut self, e: Error, engine_alert: Option<Alert>) -> Error {
        if !self.dead {
            let alert = engine_alert
                .or_else(|| self.hs.take_alert())
                .unwrap_or(match e {
                    Error::Alert(a) => a,
                    Error::TooLong(_) => Alert::RecordOverflow,
                    crate::tls::RANDOM_FAILED => Alert::InternalError,
                    _ => Alert::DecodeError,
                });
            self.hs.fail_with(alert);
            let _ = self.tx.write(
                ContentType::Alert,
                &alert_body(true, alert),
                &mut self.output,
            );
        }
        self.dead = true;
        self.input.clear();
        e
    }

    fn on_record(&mut self, rec: Received) -> Result<()> {
        self.reassembly.reject_interleaving(rec.content_type)?;
        match rec.content_type {
            ContentType::Handshake => {
                if self.closing {
                    // As for application data below: a handshake message the client sent before it saw our
                    // close_notify (a ClientHello that asks to renegotiate, say) was in flight like any data. The
                    // engine has forgotten its keys and cannot act on it, and a fatal alert would follow our
                    // close_notify. The record was authenticated, and it is ignored.
                    return Ok(());
                }
                self.reassembly.push(&rec.data)?;
                while let Some(m) = self.reassembly.next_message()? {
                    let outs = self.engine(|hs| hs.handle_handshake(&m.encoded))?;
                    if m.msg_type == handshake_type::CLIENT_HELLO {
                        // The ClientHello record may carry any {3,XX} (RFC 5246 appendix E.1); the rest 0x0303.
                        self.rx.set_version_negotiated();
                        // Before the flight goes out: the ServerHello's answer is fragmented to the new length.
                        if let Some(length) = self.hs.max_fragment_length() {
                            self.tx.set_max_fragment(length.octets())?;
                            self.rx.set_max_fragment(length.octets())?;
                        }
                        if let Some(limit) = self.hs.peer_record_size_limit() {
                            self.tx.set_record_size_limit(limit)?;
                        }
                        if let Some(limit) = self.hs.record_size_limit() {
                            self.rx.set_record_size_limit(limit)?;
                        }
                    }
                    self.apply(outs)?;
                }
                Ok(())
            }
            ContentType::ChangeCipherSpec => {
                let outs = self.engine(|hs| hs.handle_change_cipher_spec(&rec.data))?;
                self.apply(outs)
            }
            ContentType::Alert => {
                let outs = self.engine(|hs| hs.handle_alert(&rec.data))?;
                self.apply(outs)
            }
            ContentType::ApplicationData => {
                if self.closing {
                    // We closed first and need not wait for the answer (RFC 5246 section 7.2.1), so the client may
                    // still have been sending: the record was authenticated, and it is ignored. A fatal alert here
                    // would follow our close_notify and turn a clean close into an error.
                    return Ok(());
                }
                if !self.hs.accepts_application_data() {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                self.events.push_back(Event::ApplicationData(rec.data));
                Ok(())
            }
        }
    }

    /// Runs an engine call; on failure the engine's alert is queued here and the error is passed up as is.
    fn engine(
        &mut self,
        f: impl FnOnce(&mut ServerHandshake) -> Result<Vec<Output>>,
    ) -> Result<Vec<Output>> {
        match f(&mut self.hs) {
            Ok(o) => Ok(o),
            Err(e) => {
                let alert = self.hs.take_alert();
                if alert.is_none() {
                    // A fatal alert from the peer: nothing to send back.
                    self.dead = true;
                    self.input.clear();
                    if let Error::Alert(a) = e {
                        self.events.push_back(Event::AlertReceived(a));
                    }
                    return Err(e);
                }
                Err(self.fail(e, alert))
            }
        }
    }

    fn apply(&mut self, outs: Vec<Output>) -> Result<()> {
        for o in outs {
            match o {
                Output::Handshake(m) => {
                    self.tx
                        .write(ContentType::Handshake, &m, &mut self.output)?;
                }
                Output::ChangeCipherSpec => {
                    self.tx
                        .write(ContentType::ChangeCipherSpec, &[1], &mut self.output)?;
                }
                Output::WriteKeys(k) => self.tx.install(&write_keys_of(&k)?)?,
                Output::ReadKeys(k) => {
                    self.reassembly.require_aligned()?;
                    self.rx.install(&write_keys_of(&k)?)?;
                }
                Output::Alert { fatal, alert } => {
                    self.tx.write(
                        ContentType::Alert,
                        &alert_body(fatal, alert),
                        &mut self.output,
                    )?;
                }
                Output::Established => self.events.push_back(Event::HandshakeComplete),
                Output::Closed => self.events.push_back(Event::Closed),
            }
        }
        Ok(())
    }
}
