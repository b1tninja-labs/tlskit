//! **Deprecated protocols, opt-in only, test peer.** A TLS 1.0 and TLS 1.1 server (RFC 2246, RFC 4346), sans I/O,
//! built through the same code as the legacy client ([`crate::tls10`]) so that the client's loopback tests have a peer
//! to talk to. RFC 8996 says both versions MUST NOT be used; this server is **not hardened for internet exposure**
//! (owner decision D32 keeps it a test peer) and exists for tests and for the one-time interop check of `docs/notes/interop.md`.
//!
//! It serves the suites of the client: `TLS_ECDHE_{RSA,ECDSA}_WITH_AES_{128,256}_CBC_SHA` and, only when
//! [`ServerConfig::allow_rsa_key_transport`] is set, `TLS_RSA_WITH_AES_{128,256}_CBC_SHA`. It speaks the lower of the
//! client's version and its own ceiling, never below its floor (a lower client gets `protocol_version`), signs the
//! `ServerKeyExchange` as RFC 2246 section 7.4.3 and RFC 4492 section 5.4 say, agrees to the extended master secret
//! (RFC 7627) and secure renegotiation signalling (RFC 5746) when the client asks, and has no renegotiation (a
//! `ClientHello` after the handshake is refused with `no_renegotiation`) and no compression. The random source is the
//! caller's.
//!
//! **Hostile input.** The checks the TLS 1.2 server makes on a `ClientHello` are made here too: an extension type that
//! appears twice (RFC 4366 section 2.3), a `renegotiation_info` that is not the empty value (RFC 5746 section 3.6), an
//! `extended_master_secret` with data (RFC 7627 section 5.1) and `TLS_FALLBACK_SCSV` below the ceiling (RFC 7507
//! section 3) end the handshake; `ec_point_formats` is answered only when the client sent it (RFC 8422 section 5.2); a
//! client that asks to renegotiate a second time is cut off; and the RSA premaster secret is built without a branch on
//! what was decrypted (RFC 5246 section 7.4.7.1, the first construction). That does not make the versions safe to
//! serve.
//!
//! **Resumption** (RFC 2246 section 7.3, by session id): the server keeps no cache. The caller takes
//! [`Server::session`] from one connection and gives it to the next with [`Server::with_session`]; a `ClientHello` that
//! names it, at the same version and with its suite offered, gets the abbreviated handshake, under the rules of RFC
//! 7627 section 5.3.
//!
//! **Client authentication** (RFC 2246 sections 7.4.4, 7.4.6 and 7.4.8): [`ServerConfig::client_auth`] with
//! [`Server::with_client_authenticator`]. These versions send no algorithm field, so the configuration names the one
//! signature the server verifies: [`ClientAuthConfig::signature_algorithms`] is exactly `[LEGACY_RSA_MD5_SHA1]` or
//! `[ECDSA_SHA1]` (of `sigverify`).

use alloc::boxed::Box;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use crate::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientAuthMode, SignatureScheme, Verdict, settle,
};
use crate::error::{Alert, Error, Result};
use crate::hash::Hash;
use crate::md5::Md5;
use crate::record::{ContentType, HandshakeBuffer, Received};
use crate::record_tls10::{LegacyKeys, LegacyReceiver, LegacySender};
use crate::rsa::RsaPrivateKey;
use crate::sha1::Sha1;
use crate::sigverify::{ECDSA_SHA1, LEGACY_RSA_MD5_SHA1};
use crate::tls10::{
    Event, LegacyKx, LegacyVersion, RSA_AES_128_CBC_SHA, RSA_AES_256_CBC_SHA, Random,
    derive_master_secret, finished_verify_data, handshake_hash, key_block, suite_params,
};
use crate::tls10_msg::{self as m10, SCSV_EMPTY_RENEGOTIATION_INFO};
use crate::tls12::alert_body;
use crate::tls12_msg::{
    self as msg, CipherSuite, NamedGroup, encode_handshake, extension_type, handshake_type,
};
use crate::wire::{Reader, Writer};
use crate::{ct, ecdsa, p256, p384};

const VERIFY_DATA_LEN: usize = 12;

/// The key of a server credential.
pub enum ServerKey {
    /// An RSA key: signs the `ServerKeyExchange` of the `ECDHE_RSA` suites and decrypts the premaster secret of the
    /// RSA key transport suites.
    Rsa(RsaPrivateKey),
    /// A P-256 key: signs the `ServerKeyExchange` of the `ECDHE_ECDSA` suites (ECDSA over SHA-1, RFC 4492 section 5.4).
    EcdsaP256(p256::SecretKey),
}

impl core::fmt::Debug for ServerKey {
    /// A private key: only its kind is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Rsa(_) => "ServerKey::Rsa(..)",
            Self::EcdsaP256(_) => "ServerKey::EcdsaP256(..)",
        })
    }
}

/// A certificate chain with its key.
#[non_exhaustive]
pub struct Credential {
    /// The chain as sent, leaf first, opaque DER. Never parsed here.
    pub chain: Vec<Vec<u8>>,
    /// The key that goes with the leaf.
    pub key: ServerKey,
}

impl Credential {
    /// A chain and its key.
    #[must_use]
    pub fn new(chain: Vec<Vec<u8>>, key: ServerKey) -> Self {
        Self { chain, key }
    }
}

impl Credential {
    crate::setters! {
        with_chain => chain: Vec<Vec<u8>>,
        with_key => key: ServerKey,
    }
}

impl core::fmt::Debug for Credential {
    /// The chain is public but the key is not: the key is never shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Credential({} certificates, {:?})",
            self.chain.len(),
            self.key
        )
    }
}

/// Fills `out` from the caller's source; a failure is `internal_error`, and `out` is left zero.
fn draw_into(rng: &mut dyn Random, out: &mut [u8]) -> Step<()> {
    crate::tls::fill(rng, out).map_err(|_| Fail(Alert::InternalError, "random source failed"))
}

/// What the server offers.
#[non_exhaustive]
pub struct ServerConfig {
    /// The credential.
    pub credential: Credential,
    /// The lowest version served.
    pub min_version: LegacyVersion,
    /// The highest version served.
    pub max_version: LegacyVersion,
    /// Serve the RSA key transport suites too (decision D9). Needs an RSA credential.
    pub allow_rsa_key_transport: bool,
    /// Agree to the extended master secret when the client offers it (default `true`).
    pub extended_master_secret: bool,
    /// Ask the client for a certificate (default `None`); see the module documentation.
    pub client_auth: Option<ClientAuthConfig>,
    /// Resume a session that had no extended master secret for a hello without the extension (legacy, insecure
    /// resumption, RFC 7627 section 5.3, which says a server SHOULD abort). Default `false`: abort.
    pub resume_without_extended_master_secret: bool,
}

impl ServerConfig {
    crate::setters! {
        with_credential => credential: Credential,
        with_min_version => min_version: LegacyVersion,
        with_max_version => max_version: LegacyVersion,
        with_allow_rsa_key_transport => allow_rsa_key_transport: bool,
        with_extended_master_secret => extended_master_secret: bool,
        with_client_auth => client_auth: Option<ClientAuthConfig>,
        with_resume_without_extended_master_secret => resume_without_extended_master_secret: bool,
    }
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("credential", &self.credential)
            .field("min_version", &self.min_version)
            .field("max_version", &self.max_version)
            .field("allow_rsa_key_transport", &self.allow_rsa_key_transport)
            .field("extended_master_secret", &self.extended_master_secret)
            .field("client_auth", &self.client_auth)
            .field(
                "resume_without_extended_master_secret",
                &self.resume_without_extended_master_secret,
            )
            .finish()
    }
}

impl ServerConfig {
    /// A server for `credential` serving TLS 1.0 and 1.1.
    #[must_use]
    pub fn new(credential: Credential) -> Self {
        Self {
            credential,
            min_version: LegacyVersion::Tls10,
            max_version: LegacyVersion::Tls11,
            allow_rsa_key_transport: false,
            extended_master_secret: true,
            client_auth: None,
            resume_without_extended_master_secret: false,
        }
    }
}

/// A session this server can resume, taken from one connection for another. `Debug` shows no secret and no id.
pub struct ServerSession {
    id: Vec<u8>,
    version: LegacyVersion,
    suite: CipherSuite,
    extended_master_secret: bool,
    master: Secret,
}

impl core::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ServerSession({:?}, {:#06x}, secrets redacted)",
            self.version, self.suite.0
        )
    }
}

struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    WaitClientHello,
    WaitClientCertificate,
    WaitClientKeyExchange,
    WaitCertificateVerify,
    WaitChangeCipherSpec,
    WaitFinished,
    Established,
    Closed,
    Failed,
}

enum Ephemeral {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

struct Fail(Alert, &'static str);

type Step<T> = core::result::Result<T, Fail>;

fn fail<T>(a: Alert, why: &'static str) -> Step<T> {
    Err(Fail(a, why))
}

fn dec<T>(r: Result<T>) -> Step<T> {
    r.map_err(|_| Fail(Alert::DecodeError, "malformed message"))
}

/// The sans-I/O legacy server. See the module documentation.
#[allow(
    clippy::struct_field_names,
    reason = "the field names of the RFC (server_random, server keys)"
)]
#[allow(clippy::struct_excessive_bools)] // independent protocol flags
pub struct Server {
    cfg: ServerConfig,
    rng: Box<dyn Random + Send>,
    state: State,
    version: Option<LegacyVersion>,
    client_version: u16,
    client_random: [u8; 32],
    server_random: [u8; 32],
    suite: Option<(CipherSuite, LegacyKx, usize)>,
    ems: bool,
    transcript: Vec<u8>,
    ephemeral: Option<Ephemeral>,
    master: Secret,
    read_keys: Option<LegacyKeys>,
    authenticator: Option<Box<dyn Authenticator + Send>>,
    peer_certificates: Vec<Vec<u8>>,
    /// The client's Finished verified: only then is `peer_certificates` reported.
    verified: bool,
    offer: Option<ServerSession>,
    session_id: Vec<u8>,
    resumed: bool,
    server_keys: Option<LegacyKeys>,
    tx: LegacySender,
    rx: LegacyReceiver,
    reassembly: HandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    events: VecDeque<Event>,
    pending_alert: Option<Alert>,
    /// One renegotiating `ClientHello` has been answered with `no_renegotiation`; the next ends the connection.
    renegotiation_refused: bool,
    dead: bool,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "tls10_server::Server({:?}, secrets redacted)",
            self.state
        )
    }
}

/// A decoded `ClientHello`.
struct Hello {
    version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    suites: Vec<u16>,
    groups: Vec<u16>,
    ems: bool,
    renegotiation: bool,
    /// The client sent `ec_point_formats`, so the server may answer with it.
    point_formats: bool,
}

fn decode_client_hello(body: &[u8]) -> Step<Hello> {
    let mut r = Reader::new(body);
    let version = dec(r.u16())?;
    let Ok(random) = <[u8; 32]>::try_from(dec(r.take(32))?) else {
        return fail(Alert::DecodeError, "client random");
    };
    let sid = dec(r.vec8())?;
    if sid.remaining() > 32 {
        return fail(Alert::DecodeError, "session id over 32 octets");
    }
    let mut suites_r = dec(r.vec16())?;
    let mut suites = Vec::new();
    while !suites_r.is_empty() {
        suites.push(dec(suites_r.u16())?);
    }
    // `cipher_suites<2..2^16-1>` (RFC 2246 section 7.4.1.2): below the floor is out of the specified range.
    if suites.is_empty() {
        return fail(Alert::DecodeError, "empty cipher_suites");
    }
    let comp = dec(r.vec8())?;
    if !comp.peek_rest().contains(&0) {
        return fail(Alert::DecodeError, "no null compression offered");
    }
    let mut hello = Hello {
        version,
        random,
        session_id: sid.peek_rest().to_vec(),
        suites,
        groups: Vec::new(),
        ems: false,
        renegotiation: false,
        point_formats: false,
    };
    if !r.is_empty() {
        let mut ext = dec(r.vec16())?;
        dec(r.finish())?;
        // RFC 4366 section 2.3: no more than one extension of a type. A set, not a list: a hello has room for 16000.
        let mut seen = BTreeSet::new();
        while !ext.is_empty() {
            let t = dec(ext.u16())?;
            let d = dec(ext.vec16())?;
            if !seen.insert(t) {
                return fail(Alert::IllegalParameter, "duplicate extension");
            }
            parse_extension(&mut hello, t, d)?;
        }
    }
    Ok(hello)
}

fn parse_extension(h: &mut Hello, t: u16, mut data: Reader<'_>) -> Step<()> {
    match t {
        extension_type::SUPPORTED_GROUPS => {
            let mut l = dec(data.vec16())?;
            dec(data.finish())?;
            while !l.is_empty() {
                h.groups.push(dec(l.u16())?);
            }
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
            h.point_formats = true;
        }
        extension_type::EXTENDED_MASTER_SECRET => {
            // RFC 7627 section 5.1: the extension data is empty.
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
            h.renegotiation = true;
        }
        _ => {}
    }
    Ok(())
}

impl Server {
    /// Starts a connection; the server speaks after the `ClientHello` arrives.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the floor is above the ceiling, RSA key transport is allowed without an RSA key, or
    /// [`ServerConfig::client_auth`] does not name exactly one legacy signature or asks for post-handshake
    /// authentication.
    pub fn new(cfg: ServerConfig, rng: Box<dyn Random + Send>) -> Result<Self> {
        if cfg.min_version > cfg.max_version {
            return Err(Error::Invalid("minimum version above the maximum"));
        }
        if cfg.allow_rsa_key_transport && !matches!(cfg.credential.key, ServerKey::Rsa(_)) {
            return Err(Error::Invalid("RSA key transport needs an RSA key"));
        }
        if let Some(a) = &cfg.client_auth {
            if a.post_handshake_only
                || !matches!(
                    a.signature_algorithms[..],
                    [LEGACY_RSA_MD5_SHA1 | ECDSA_SHA1]
                )
            {
                return Err(Error::Invalid("unusable client authentication request"));
            }
        }
        let top = cfg.max_version;
        let rx = LegacyReceiver::new(crate::tls10::iv_mode_of(top));
        Ok(Self {
            tx: LegacySender::new(crate::tls10::iv_mode_of(top), top.wire()),
            rx,
            cfg,
            rng,
            state: State::WaitClientHello,
            version: None,
            client_version: 0,
            client_random: [0; 32],
            server_random: [0; 32],
            suite: None,
            ems: false,
            transcript: Vec::new(),
            ephemeral: None,
            master: Secret(Vec::new()),
            read_keys: None,
            authenticator: None,
            peer_certificates: Vec::new(),
            verified: false,
            offer: None,
            session_id: Vec::new(),
            resumed: false,
            server_keys: None,
            reassembly: HandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            events: VecDeque::new(),
            pending_alert: None,
            renegotiation_refused: false,
            dead: false,
        })
    }

    /// The judge of client certificates ([`Authenticator::authenticate_client`]).
    #[must_use]
    pub fn with_client_authenticator(mut self, auth: Box<dyn Authenticator + Send>) -> Self {
        self.authenticator = Some(auth);
        self
    }

    /// A session of an earlier connection, resumed if the `ClientHello` names it.
    #[must_use]
    pub fn with_session(mut self, session: ServerSession) -> Self {
        self.offer = Some(session);
        self
    }

    /// The session of this connection, once established.
    #[must_use]
    pub fn session(&self) -> Option<ServerSession> {
        let (version, (suite, _, _)) = (self.version?, self.suite?);
        self.is_established().then(|| ServerSession {
            id: self.session_id.clone(),
            version,
            suite,
            extended_master_secret: self.ems,
            master: Secret(self.master.0.clone()),
        })
    }

    /// True when this connection resumed a session.
    #[must_use]
    pub const fn resumed(&self) -> bool {
        self.resumed
    }

    /// The client's certificate chain, once the handshake is complete; empty before that, after a failure and when
    /// it sent none (or was not asked).
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        if self.verified && self.state != State::Failed {
            &self.peer_certificates
        } else {
            &[]
        }
    }

    /// The negotiated version.
    #[must_use]
    pub const fn version(&self) -> Option<LegacyVersion> {
        self.version
    }

    /// The negotiated suite.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite.map(|(s, _, _)| s)
    }

    /// Whether the extended master secret is in effect.
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.ems
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == State::Established && !self.dead
    }

    /// True once the connection is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.dead || matches!(self.state, State::Closed | State::Failed)
    }

    /// The octets to send to the client, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Consumes octets received from the client.
    ///
    /// # Errors
    ///
    /// Any protocol or record error; fatal, the alert is queued in [`Server::take_output`].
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
            if matches!(self.state, State::Closed | State::Failed) {
                // Anything after the end of the connection is dropped with the buffer.
                return Ok(());
            }
            match self.rx.read(&input[consumed..]) {
                Err(Error::Truncated) => break,
                Err(e) => return Err(self.fail_connection(e)),
                Ok((rec, used)) => {
                    consumed += used;
                    if let Err(e) = self.on_record(rec) {
                        return Err(self.fail_connection(e));
                    }
                }
            }
        }
        input.drain(..consumed);
        self.input = input;
        Ok(())
    }

    /// Sends application data.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.dead || self.state != State::Established {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        let r = self.write_record(ContentType::ApplicationData, data);
        self.end_if_random_failed(r)
    }

    /// Queues a `close_notify` and forgets the keys.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        if self.dead || matches!(self.state, State::Closed | State::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        self.state = State::Closed;
        self.master = Secret(Vec::new());
        let r = self.write_record(ContentType::Alert, &alert_body(false, Alert::CloseNotify));
        self.end_if_random_failed(r)
    }

    fn write_record(&mut self, ct: ContentType, data: &[u8]) -> Result<()> {
        self.tx.write(
            ct,
            data,
            &mut self.output,
            &mut crate::tls12_cbc::Lent(&mut *self.rng),
        )
    }

    /// A write the caller asked for found the random source failed (the CBC explicit IV): the connection is over.
    fn end_if_random_failed(&mut self, r: Result<()>) -> Result<()> {
        match r {
            Err(e) if e == crate::tls::RANDOM_FAILED => Err({
                self.pending_alert = Some(Alert::InternalError);
                self.fail_connection(e)
            }),
            r => r,
        }
    }

    fn fail_connection(&mut self, e: Error) -> Error {
        if !self.dead {
            let alert = self.pending_alert.take().unwrap_or(match e {
                Error::Alert(a) => a,
                Error::TooLong(_) => Alert::RecordOverflow,
                crate::tls::RANDOM_FAILED => Alert::InternalError,
                _ => Alert::DecodeError,
            });
            self.state = State::Failed;
            self.master = Secret(Vec::new());
            let _ = self.write_record(ContentType::Alert, &alert_body(true, alert));
        }
        self.dead = true;
        self.input.clear();
        e
    }

    fn step<T>(&mut self, f: impl FnOnce(&mut Self) -> Step<T>) -> Result<T> {
        match f(self) {
            Ok(v) => Ok(v),
            Err(Fail(alert, why)) => {
                self.pending_alert = Some(alert);
                Err(Error::Invalid(why))
            }
        }
    }

    fn on_record(&mut self, rec: Received) -> Result<()> {
        self.reassembly.reject_interleaving(rec.content_type)?;
        match rec.content_type {
            ContentType::Handshake => {
                self.reassembly.push(&rec.data)?;
                while let Some(m) = self.reassembly.next_message()? {
                    self.step(|s| s.on_handshake(&m.encoded))?;
                }
                Ok(())
            }
            ContentType::ChangeCipherSpec => self.step(|s| s.on_change_cipher_spec(&rec.data)),
            ContentType::Alert => {
                let [level, d] = *rec.data else {
                    return Err(Error::Alert(Alert::DecodeError));
                };
                let alert = Alert::from_u8(d);
                if level == 1 && alert == Alert::CloseNotify {
                    let reply = self.state != State::Closed;
                    self.state = State::Closed;
                    self.master = Secret(Vec::new());
                    if reply {
                        self.write_record(
                            ContentType::Alert,
                            &alert_body(false, Alert::CloseNotify),
                        )?;
                    }
                    self.events.push_back(Event::Closed);
                    return Ok(());
                }
                if level == 1 && matches!(alert, Alert::UserCanceled | Alert::NoRenegotiation) {
                    return Ok(());
                }
                self.state = State::Failed;
                self.dead = true;
                self.events.push_back(Event::AlertReceived(alert));
                Err(Error::Alert(alert))
            }
            ContentType::ApplicationData => {
                if self.state != State::Established {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                self.events.push_back(Event::ApplicationData(rec.data));
                Ok(())
            }
        }
    }

    fn on_change_cipher_spec(&mut self, body: &[u8]) -> Step<()> {
        if self.state != State::WaitChangeCipherSpec || body != [1] {
            return fail(Alert::UnexpectedMessage, "unexpected ChangeCipherSpec");
        }
        if self.reassembly.require_aligned().is_err() {
            return fail(
                Alert::UnexpectedMessage,
                "ChangeCipherSpec inside a message",
            );
        }
        let Some(keys) = self.read_keys.take() else {
            return fail(Alert::InternalError, "no read keys");
        };
        if self.rx.install(&keys).is_err() {
            return fail(Alert::InternalError, "read keys");
        }
        self.state = State::WaitFinished;
        Ok(())
    }

    fn on_handshake(&mut self, message: &[u8]) -> Step<()> {
        let (t, body) = dec(msg::split_handshake(message))?;
        match (self.state, t) {
            (State::WaitClientHello, handshake_type::CLIENT_HELLO) => {
                self.transcript.extend_from_slice(message);
                self.on_client_hello(body)
            }
            (State::WaitClientCertificate, handshake_type::CERTIFICATE) => {
                self.transcript.extend_from_slice(message);
                self.on_client_certificate(body)
            }
            (State::WaitCertificateVerify, handshake_type::CERTIFICATE_VERIFY) => {
                // The signature covers the messages before this one, so it is checked before this one is added.
                self.on_certificate_verify(body)?;
                self.transcript.extend_from_slice(message);
                Ok(())
            }
            (State::WaitClientKeyExchange, handshake_type::CLIENT_KEY_EXCHANGE) => {
                self.transcript.extend_from_slice(message);
                self.on_client_key_exchange(body)
            }
            (State::WaitFinished, handshake_type::FINISHED) => {
                if body.len() != VERIFY_DATA_LEN {
                    return fail(Alert::DecodeError, "Finished length");
                }
                let expected = self.finished(true)?;
                if !ct::eq(body, &expected) {
                    return fail(Alert::DecryptError, "client Finished does not verify");
                }
                self.transcript.extend_from_slice(message);
                self.finish()
            }
            // Renegotiation is not supported: refuse once with the warning (RFC 4346 section 7.2.2) and carry on. A
            // client that asks again is cut off (the arm below): one record holds thousands of empty hellos and each
            // would be answered with an alert.
            (State::Established, handshake_type::CLIENT_HELLO) if !self.renegotiation_refused => {
                self.renegotiation_refused = true;
                self.queue(
                    ContentType::Alert,
                    &alert_body(false, Alert::NoRenegotiation),
                )?;
                Ok(())
            }
            _ => fail(Alert::UnexpectedMessage, "handshake message out of order"),
        }
    }

    fn pick_suite(&self, h: &Hello) -> Option<(CipherSuite, LegacyKx, usize)> {
        let rsa = matches!(self.cfg.credential.key, ServerKey::Rsa(_));
        let mut order = vec![
            CipherSuite::ECDHE_ECDSA_AES_128_CBC_SHA,
            CipherSuite::ECDHE_RSA_AES_128_CBC_SHA,
            CipherSuite::ECDHE_ECDSA_AES_256_CBC_SHA,
            CipherSuite::ECDHE_RSA_AES_256_CBC_SHA,
        ];
        if self.cfg.allow_rsa_key_transport {
            order.push(RSA_AES_128_CBC_SHA);
            order.push(RSA_AES_256_CBC_SHA);
        }
        order.into_iter().find_map(|s| {
            let (kx, k) = suite_params(s)?;
            let fits = match kx {
                LegacyKx::EcdheEcdsa => !rsa,
                LegacyKx::EcdheRsa | LegacyKx::Rsa => rsa,
            };
            let groups_ok = kx == LegacyKx::Rsa
                || h.groups.is_empty()
                || h.groups.contains(&NamedGroup::SECP256R1.0)
                || h.groups.contains(&NamedGroup::SECP384R1.0);
            (fits && groups_ok && h.suites.contains(&s.0)).then_some((s, kx, k))
        })
    }

    fn on_client_hello(&mut self, body: &[u8]) -> Step<()> {
        let h = decode_client_hello(body)?;
        // The lower of the client's version and ours (RFC 2246 section 7.4.1.3); a client below our floor is refused.
        let top = self.cfg.max_version.wire();
        let chosen = h.version.min(top);
        let Some(version) = LegacyVersion::from_wire(chosen).filter(|v| *v >= self.cfg.min_version)
        else {
            return fail(Alert::ProtocolVersion, "client version below the floor");
        };
        // RFC 7507 section 3: a client that signals a fallback retry at a version below the highest this server serves
        // is refused. The alert's record carries the client's version, as the ServerHello would have.
        if h.suites.contains(&msg::TLS_FALLBACK_SCSV) && h.version < top {
            self.tx
                .negotiate(version.wire(), crate::tls10::iv_mode_of(version));
            return fail(
                Alert::InappropriateFallback,
                "TLS_FALLBACK_SCSV below the server's highest version",
            );
        }
        let resumed = self.resumable(&h, version)?;
        let picked = match &resumed {
            Some(s) => suite_params(s.suite).map(|(kx, k)| (s.suite, kx, k)),
            None => self.pick_suite(&h),
        };
        let Some((suite, kx, key_len)) = picked else {
            return fail(Alert::HandshakeFailure, "no common cipher suite");
        };
        self.client_version = h.version;
        self.client_random = h.random;
        draw_into(&mut *self.rng, &mut self.server_random)?;
        self.version = Some(version);
        self.suite = Some((suite, kx, key_len));
        self.ems = resumed
            .as_ref()
            .map_or(h.ems && self.cfg.extended_master_secret, |s| {
                s.extended_master_secret
            });
        self.session_id = if let Some(s) = &resumed {
            s.id.clone()
        } else {
            let mut sid = [0u8; 32];
            draw_into(&mut *self.rng, &mut sid)?;
            sid.to_vec()
        };
        self.tx
            .negotiate(version.wire(), crate::tls10::iv_mode_of(version));
        self.rx
            .set_negotiated(version.wire(), crate::tls10::iv_mode_of(version));
        self.send_server_hello(&h, suite, kx, version)?;
        if let Some(session) = resumed {
            return self.send_resumed_flight(&session, version, key_len);
        }
        self.send_certificate_flight(&h, kx)
    }

    fn send_server_hello(
        &mut self,
        h: &Hello,
        suite: CipherSuite,
        kx: LegacyKx,
        version: LegacyVersion,
    ) -> Step<()> {
        let secure_reneg = h.renegotiation || h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_INFO);
        let mut w = Writer::new();
        w.u16(version.wire());
        w.bytes(&self.server_random);
        dec(w.vec8(|w| {
            w.bytes(&self.session_id);
            Ok(())
        }))?;
        w.u16(suite.0);
        w.u8(0);
        // RFC 8422 section 5.2: in answer to a hello that carried the extension, for an ECC suite.
        let point_formats = kx != LegacyKx::Rsa && h.point_formats;
        let mut ext = Writer::new();
        if secure_reneg {
            ext.u16(extension_type::RENEGOTIATION_INFO);
            dec(ext.vec16(|w| w.vec8(|_| Ok(()))))?;
        }
        if self.ems {
            ext.u16(extension_type::EXTENDED_MASTER_SECRET);
            ext.u16(0);
        }
        if point_formats {
            ext.u16(extension_type::EC_POINT_FORMATS);
            dec(ext.vec16(|w| {
                w.vec8(|w| {
                    w.u8(0);
                    Ok(())
                })
            }))?;
        }
        // A hello that asked for nothing is answered without the extensions field: a client from before extensions
        // does not expect one.
        if !ext.as_slice().is_empty() {
            dec(w.vec16(|w| {
                w.bytes(ext.as_slice());
                Ok(())
            }))?;
        }
        let sh = dec(encode_handshake(handshake_type::SERVER_HELLO, w.as_slice()))?;
        self.transcript.extend_from_slice(&sh);
        self.queue(ContentType::Handshake, &sh)
    }

    /// The rest of a full handshake's flight: `Certificate`, `ServerKeyExchange`, `CertificateRequest`,
    /// `ServerHelloDone`.
    fn send_certificate_flight(&mut self, h: &Hello, kx: LegacyKx) -> Step<()> {
        let mut cw = Writer::new();
        dec(cw.vec24(|w| {
            for c in &self.cfg.credential.chain {
                w.vec24(|w| {
                    w.bytes(c);
                    Ok(())
                })?;
            }
            Ok(())
        }))?;
        let cert = dec(encode_handshake(handshake_type::CERTIFICATE, cw.as_slice()))?;
        self.transcript.extend_from_slice(&cert);
        self.queue(ContentType::Handshake, &cert)?;

        if kx != LegacyKx::Rsa {
            let ske = self.server_key_exchange(h)?;
            self.transcript.extend_from_slice(&ske);
            self.queue(ContentType::Handshake, &ske)?;
        }
        if let Some(a) = &self.cfg.client_auth {
            let typ = if a.signature_algorithms.first() == Some(&ECDSA_SHA1) {
                m10::CERT_TYPE_ECDSA_SIGN
            } else {
                m10::CERT_TYPE_RSA_SIGN
            };
            let cr = dec(m10::encode_certificate_request(
                &[typ],
                &a.certificate_authorities,
            ))?;
            self.transcript.extend_from_slice(&cr);
            self.queue(ContentType::Handshake, &cr)?;
        }
        let done = dec(encode_handshake(handshake_type::SERVER_HELLO_DONE, &[]))?;
        self.transcript.extend_from_slice(&done);
        self.queue(ContentType::Handshake, &done)?;
        self.state = if self.cfg.client_auth.is_some() {
            State::WaitClientCertificate
        } else {
            State::WaitClientKeyExchange
        };
        Ok(())
    }

    /// The offered session when this hello resumes it (RFC 7627 section 5.3 decides between resuming, a full
    /// handshake and aborting).
    fn resumable(&mut self, h: &Hello, version: LegacyVersion) -> Step<Option<ServerSession>> {
        let Some(s) = self.offer.take().filter(|s| {
            !h.session_id.is_empty()
                && s.id == h.session_id
                && s.version == version
                && h.suites.contains(&s.suite.0)
        }) else {
            return Ok(None);
        };
        match (s.extended_master_secret, h.ems) {
            (true, true) => Ok(Some(s)),
            (false, true) => Ok(None),
            (false, false) if self.cfg.resume_without_extended_master_secret => Ok(Some(s)),
            _ => fail(
                Alert::HandshakeFailure,
                "resumption without extended_master_secret",
            ),
        }
    }

    /// The server's half of the abbreviated handshake: `ChangeCipherSpec` and `Finished` first.
    fn send_resumed_flight(
        &mut self,
        session: &ServerSession,
        version: LegacyVersion,
        key_len: usize,
    ) -> Step<()> {
        self.master = Secret(session.master.0.clone());
        let Ok(mut master) = <[u8; 48]>::try_from(self.master.0.as_slice()) else {
            return fail(Alert::InternalError, "no master secret");
        };
        let (client_keys, server_keys) = key_block(
            version,
            key_len,
            &master,
            &self.client_random,
            &self.server_random,
        );
        ct::zeroize(&mut master);
        self.read_keys = Some(client_keys);
        self.server_keys = Some(server_keys);
        self.resumed = true;
        self.send_finished()?;
        self.state = State::WaitChangeCipherSpec;
        Ok(())
    }

    fn on_client_certificate(&mut self, body: &[u8]) -> Step<()> {
        let certs = dec(msg::decode_certificate(body))?;
        if certs.is_empty()
            && self
                .cfg
                .client_auth
                .as_ref()
                .is_some_and(|a| a.mode == ClientAuthMode::Required)
        {
            return fail(Alert::HandshakeFailure, "a client certificate is required");
        }
        self.peer_certificates = certs.iter().map(|c| c.to_vec()).collect();
        self.state = State::WaitClientKeyExchange;
        Ok(())
    }

    fn on_certificate_verify(&mut self, body: &[u8]) -> Step<()> {
        let mut r = Reader::new(body);
        let signature = dec(r.vec16())?;
        dec(r.finish())?;
        let (Some(version), Some(scheme)) = (
            self.version,
            self.cfg
                .client_auth
                .as_ref()
                .and_then(|a| a.signature_algorithms.first().copied()),
        ) else {
            return fail(Alert::InternalError, "no client authentication state");
        };
        self.judge_client(version, scheme, signature.peek_rest())?;
        self.state = State::WaitChangeCipherSpec;
        Ok(())
    }

    fn judge_client(
        &mut self,
        version: LegacyVersion,
        scheme: SignatureScheme,
        signature: &[u8],
    ) -> Step<()> {
        let Some(auth) = self.authenticator.as_mut() else {
            return fail(Alert::BadCertificate, "no client authenticator");
        };
        let digest = crate::sigverify::handshake_digest(
            version.protocol(),
            scheme,
            &self.transcript,
            signature,
        );
        let verdict = auth.authenticate_client(&ClientAuth {
            version: version.protocol(),
            server_name: None,
            certificates: self.peer_certificates.iter().map(Vec::as_slice).collect(),
            scheme,
            signed_content: &self.transcript,
            signature,
        });
        let leaf = self.peer_certificates.first().map(Vec::as_slice);
        match settle(verdict, &digest, leaf) {
            Verdict::Accept(_) => Ok(()),
            Verdict::Reject(alert) => fail(alert, "client authentication rejected"),
            Verdict::Defer => fail(Alert::InternalError, "client verdict cannot be deferred"),
        }
    }

    fn queue(&mut self, ct: ContentType, data: &[u8]) -> Step<()> {
        self.write_record(ct, data).map_err(|e| {
            let why = if e == crate::tls::RANDOM_FAILED {
                "random source failed"
            } else {
                "record"
            };
            Fail(Alert::InternalError, why)
        })
    }

    fn server_key_exchange(&mut self, h: &Hello) -> Step<Vec<u8>> {
        let want_384 = h.groups.first() == Some(&NamedGroup::SECP384R1.0);
        let (group, public) =
            if want_384 || (!h.groups.is_empty() && !h.groups.contains(&NamedGroup::SECP256R1.0)) {
                let mut sk = None;
                for _ in 0..8 {
                    let mut b = [0u8; p384::SCALAR_LEN];
                    draw_into(&mut *self.rng, &mut b)?;
                    if let Ok(k) = p384::SecretKey::from_random_octets(&b) {
                        sk = Some(k);
                        break;
                    }
                }
                let Some(sk) = sk else {
                    return fail(Alert::InternalError, "random source");
                };
                let p = sk.public_key().to_sec1_uncompressed().to_vec();
                self.ephemeral = Some(Ephemeral::P384(sk));
                (NamedGroup::SECP384R1, p)
            } else {
                let mut sk = None;
                for _ in 0..8 {
                    let mut b = [0u8; p256::SCALAR_LEN];
                    draw_into(&mut *self.rng, &mut b)?;
                    if let Ok(k) = p256::SecretKey::from_random_octets(&b) {
                        sk = Some(k);
                        break;
                    }
                }
                let Some(sk) = sk else {
                    return fail(Alert::InternalError, "random source");
                };
                let p = sk.public_key().to_sec1_uncompressed().to_vec();
                self.ephemeral = Some(Ephemeral::P256(sk));
                (NamedGroup::SECP256R1, p)
            };
        let mut params = Writer::new();
        params.u8(3);
        params.u16(group.0);
        dec(params.vec8(|w| {
            w.bytes(&public);
            Ok(())
        }))?;
        let mut signed = Vec::new();
        signed.extend_from_slice(&self.client_random);
        signed.extend_from_slice(&self.server_random);
        signed.extend_from_slice(params.as_slice());
        let signature = self.sign(&signed)?;
        let mut w = Writer::new();
        w.bytes(params.as_slice());
        dec(w.vec16(|w| {
            w.bytes(&signature);
            Ok(())
        }))?;
        dec(encode_handshake(
            handshake_type::SERVER_KEY_EXCHANGE,
            w.as_slice(),
        ))
    }

    /// RSA: PKCS #1 block type 1 over `MD5 || SHA-1` (RFC 2246 section 7.4.3); ECDSA: SHA-1 (RFC 4492 section 5.4).
    fn sign(&mut self, content: &[u8]) -> Step<Vec<u8>> {
        match &self.cfg.credential.key {
            ServerKey::Rsa(k) => {
                let mut block = [0u8; 36];
                block[..16].copy_from_slice(Md5::digest(content).as_bytes());
                block[16..].copy_from_slice(Sha1::digest(content).as_bytes());
                k.sign_pkcs1_v15_raw(&block)
                    .map_err(|_| Fail(Alert::InternalError, "signing"))
            }
            ServerKey::EcdsaP256(k) => {
                let digest = Sha1::digest(content);
                for _ in 0..8 {
                    let mut nonce = [0u8; p256::SCALAR_LEN];
                    draw_into(&mut *self.rng, &mut nonce)?;
                    if let Ok(raw) = ecdsa::p256::sign_with_nonce(k, digest.as_bytes(), &nonce) {
                        return ecdsa::p256::encode_der(&raw)
                            .map_err(|_| Fail(Alert::InternalError, "signing"));
                    }
                }
                fail(Alert::InternalError, "random source")
            }
        }
    }

    fn on_client_key_exchange(&mut self, body: &[u8]) -> Step<()> {
        let (Some((_, kx, key_len)), Some(version)) = (self.suite, self.version) else {
            return fail(Alert::InternalError, "no suite");
        };
        let mut r = Reader::new(body);
        let pms: Secret = if kx == LegacyKx::Rsa {
            let ct_bytes = dec(r.vec16())?;
            dec(r.finish())?;
            let ServerKey::Rsa(key) = &self.cfg.credential.key else {
                return fail(Alert::InternalError, "no RSA key");
            };
            // RFC 5246 section 7.4.7.1, first construction (the one it recommends; RFC 2246 and RFC 4346 only say to
            // go on with a random premaster secret): on any defect continue with client_version || R. The version of
            // a well-formed block is overwritten by the ClientHello's, so a wrong version only makes the master secret
            // differ. Nothing here depends on the decrypted octets.
            let mut fallback = Secret(vec![0u8; 48]);
            fallback.0[..2].copy_from_slice(&self.client_version.to_be_bytes());
            draw_into(&mut *self.rng, &mut fallback.0[2..])?;
            let mut p = Secret(key.decrypt_pkcs1_v15_fixed(ct_bytes.peek_rest(), &fallback.0));
            p.0[..2].copy_from_slice(&self.client_version.to_be_bytes());
            p
        } else {
            let point = dec(r.vec8())?;
            dec(r.finish())?;
            let Some(eph) = self.ephemeral.take() else {
                return fail(Alert::InternalError, "no ephemeral key");
            };
            match eph {
                Ephemeral::P256(sk) => {
                    let Ok(peer) = p256::PublicKey::from_sec1_uncompressed(point.peek_rest())
                    else {
                        return fail(Alert::IllegalParameter, "invalid P-256 point");
                    };
                    let Ok(z) = p256::ecdh(&sk, &peer) else {
                        return fail(Alert::IllegalParameter, "shared point is the identity");
                    };
                    Secret(z.as_bytes().to_vec())
                }
                Ephemeral::P384(sk) => {
                    let Ok(peer) = p384::PublicKey::from_sec1_uncompressed(point.peek_rest())
                    else {
                        return fail(Alert::IllegalParameter, "invalid P-384 point");
                    };
                    let Ok(z) = p384::ecdh(&sk, &peer) else {
                        return fail(Alert::IllegalParameter, "shared point is the identity");
                    };
                    Secret(z.as_bytes().to_vec())
                }
            }
        };
        let session_hash = handshake_hash(&self.transcript);
        let mut master = derive_master_secret(
            &pms.0,
            &self.client_random,
            &self.server_random,
            self.ems.then_some(&session_hash),
        );
        drop(pms);
        self.master = Secret(master.to_vec());
        let (client_keys, server_keys) = key_block(
            version,
            key_len,
            &master,
            &self.client_random,
            &self.server_random,
        );
        self.read_keys = Some(client_keys);
        self.server_keys = Some(server_keys);
        ct::zeroize(&mut master);
        self.state = if self.peer_certificates.is_empty() {
            State::WaitChangeCipherSpec
        } else {
            State::WaitCertificateVerify
        };
        Ok(())
    }

    /// The `verify_data` of the client's or the server's `Finished` over the transcript so far.
    fn finished(&self, from_client: bool) -> Step<[u8; VERIFY_DATA_LEN]> {
        let Ok(mut master) = <[u8; 48]>::try_from(self.master.0.as_slice()) else {
            return fail(Alert::InternalError, "no master secret");
        };
        let verify = finished_verify_data(&master, from_client, &self.transcript);
        ct::zeroize(&mut master);
        Ok(verify)
    }

    /// The server's `ChangeCipherSpec` and `Finished`; the `Finished` joins the transcript (the client's covers it in
    /// an abbreviated handshake).
    fn send_finished(&mut self) -> Step<()> {
        let verify = self.finished(false)?;
        let finished = dec(encode_handshake(handshake_type::FINISHED, &verify))?;
        self.queue(ContentType::ChangeCipherSpec, &[1])?;
        let Some(keys) = self.server_keys.take() else {
            return fail(Alert::InternalError, "no write keys");
        };
        if self.tx.install(&keys).is_err() {
            return fail(Alert::InternalError, "write keys");
        }
        self.queue(ContentType::Handshake, &finished)?;
        self.transcript.extend_from_slice(&finished);
        Ok(())
    }

    fn finish(&mut self) -> Step<()> {
        if !self.resumed {
            self.send_finished()?;
        }
        self.state = State::Established;
        self.verified = true;
        self.events.push_back(Event::HandshakeComplete);
        Ok(())
    }
}
