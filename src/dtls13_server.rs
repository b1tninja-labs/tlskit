//! The DTLS 1.3 server handshake engine (RFC 9147), sans I/O, as a **test peer**.
//!
//! Like [`crate::dtls_server`] it serves one association, is not hardened for internet exposure (D32 covers the TLS servers, not this one) and
//! exists so that the crate's own [`crate::dtls13_client::Client`] has a real implementation of the other role to run
//! against. It shares the flight layer, the key schedule and the post-handshake machinery with the client and has the
//! same shape: [`Server::handle_datagram`], [`Server::poll_transmit`], [`Server::next_deadline`],
//! [`Server::handle_timeout`], [`Server::poll_event`].
//!
//! # The cookie exchange keeps no state
//!
//! While no ClientHello has been accepted the server holds no handshake state (RFC 9147 section 5.1). A ClientHello
//! without a cookie is answered, when [`Config::require_cookie`] is set or the client sent no share for the group the
//! server selects, with a HelloRetryRequest whose `cookie` extension is `version || cipher_suite || selected_group ||
//! Hash(ClientHello1) || HMAC(secret, time bucket, client address, those fields)`. That is everything the second
//! ClientHello needs (section 5.1 paragraph 10: the first ClientHello enters the transcript as a `message_hash`, and
//! the whole HelloRetryRequest is rebuilt from the cookie), so nothing is kept between the two. The one
//! thing kept before a ClientHello verifies is a scratch buffer, bounded to 16 KiB, for a ClientHello that arrives in
//! several fragments; it holds no key, no transcript and no timer. The HelloRetryRequest is sent once and never
//! retransmitted by the server (the client's ClientHello timer does that), and it is smaller than any ClientHello
//! datagram a client can send except a fragmented one, so the server is no amplifier.
//!
//! Not even the record counter is kept. An answer sent in this phase (a HelloRetryRequest, the alert for a cookie that
//! does not verify) carries the record sequence number of the ClientHello record it answers, and the flight that
//! follows a cookie that verified starts at the number of that second ClientHello's record (further on by the records
//! a HelloRetryRequest longer than one datagram took). A client numbers its second ClientHello after its first, so the
//! ServerHello never repeats the number of the HelloRetryRequest even when another engine sent it, as happens behind
//! an [`AssociationTable`](crate::dtls13_assoc::AssociationTable): a client that refuses a repeated number in epoch 0
//! (section 4.5.1 paragraph 2) reads both, and an ACK that names one does not name the other. With one record each
//! way this is the numbering of section 6.1 Figure 13 (HelloRetryRequest in record 0, ServerHello in record 1). The
//! rule itself is this crate's (RFC 9147 gives none for a stateless server); RFC 6347 section 4.2.1 paragraphs 17 and
//! 21 have the same one for DTLS 1.2.
//!
//! # What an unproven address can and cannot do
//!
//! Anyone can send a datagram with any source address, so nothing that arrives before a cookie verified ends the
//! engine or stays in it:
//!
//! * A ClientHello fragment that does not fit the scratch buffer (another length, other octets in a range already
//!   held) replaces it: the buffer starts again with that fragment, so a forged fragment cannot keep the genuine
//!   ClientHello out.
//! * With [`Config::require_cookie`] set, a ClientHello without a cookie that does not parse, breaks a rule or shares
//!   no parameter with the server is dropped: no alert (section 4.5.2 paragraph 1), no error, and the next ClientHello
//!   is read as if it were the first. Without `require_cookie` the caller has vouched for the path and such a
//!   ClientHello ends the handshake with its alert.
//! * A cookie that does not verify is answered with `illegal_parameter` (section 5.1 paragraph 15), sent once and kept
//!   nowhere: the server stays ready for a ClientHello without a cookie, which is what the paragraph is for.
//! * A ClientHello whose cookie verifies comes from an address that receives: from there on an error is fatal, with
//!   its alert, and that includes a cookie that does not fit the ClientHello it came in.
//!
//! # Epochs and the end of the handshake
//!
//! The server's flight is ServerHello (epoch 0) then EncryptedExtensions, Certificate, CertificateVerify and Finished
//! (epoch 2). Epoch 3 is installed in both directions at once, but application data from the client that arrives
//! before its Finished verified is held (a few records, section 5.8.1 paragraph 10) and none is sent before. The
//! client's Finished is acknowledged in epoch 3 (the highest, section 7 paragraph 7); for twice the MSL
//! ([`dtls_timer::Config::hold_ms`]) the receive keys of epoch 2 are kept, and a retransmitted final client flight
//! is answered with a new ACK (section 5.8.1 paragraph 9). What is not built is listed in the client's module
//! documentation.

#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::auth::{Authenticator, ClientAuthConfig};
use crate::ct;
use crate::dtls_frag::{Fragment, HEADER_LEN, Limits, Message, Reassembler};
use crate::dtls_timer::{self, LIFETIME_EXPIRED, Lifetime};
use crate::dtls13::{ContentType13, PLAINTEXT_HEADER_LEN, Record13, split_datagram};
use crate::dtls13_auth::{self, PhaServer, ServerAuthState};
use crate::dtls13_flight::{self, Kind, Link, LinkConfig, Rx};
use crate::dtls13_handshake::{
    Conn, HT_CERTIFICATE, HT_CERTIFICATE_VERIFY, HT_CLIENT_HELLO, HT_ENCRYPTED_EXTENSIONS,
    HT_FINISHED, HT_NEW_SESSION_TICKET, HT_SERVER_HELLO, Phase, Schedule, TranscriptBuf, alg_of,
    alpn_list, certificate_body, client_shares, offers_dtls13, parse_client_hello, put_ext,
    server_hello_body, server_name_of, u16_list, whole,
};
use crate::dtls13_handshake::{EXT_CONNECTION_ID, EXT_RRC, HT_CERTIFICATE_REQUEST};
pub use crate::dtls13_handshake::{Event, PathOutcome, SessionTicket};
use crate::dtls13_psk::{self, AcceptInput, ServerPsk};
use crate::error::{Alert, Error, Result};
use crate::hmac::Hmac;
use crate::keylog::{self, KeyLog};
use crate::record::Tls13Suite;
use crate::record::{check_record_size_setting, parse_record_size_limit};
use crate::sha2::Sha256;
use crate::srtp;
use crate::tls::{GroupSecret, Random, draw, draw_group_secret};
use crate::tls13::{CipherSuite, Ephemeral, NamedGroup};
use crate::tls13_keys::certificate_verify_content;
use crate::tls13_msg::{HELLO_RETRY_REQUEST_RANDOM, client_cert_with_extern_psk, ext, find};
pub use crate::tls13_server::Signer;
use crate::tls13_server_resume::{Accepted, CertificatePsk, parse_modes};
use crate::tls13_server_resume::{ClientHash, ClientMode, client_hash};
use crate::wire::Writer;

/// The smallest `pmtu` the engines accept.
pub const MIN_PMTU: usize = dtls13_flight::MIN_PMTU;

/// The largest ClientHello the stateless scratch buffer takes.
const HELLO_BUFFER: usize = 1 << 14;

/// Version octet of the cookie format.
const COOKIE_VERSION: u8 = 1;

/// What the server is and how it behaves.
#[derive(Clone)]
#[non_exhaustive]
pub struct Config {
    /// The suites the server accepts, most preferred first (the server's preference decides).
    pub cipher_suites: Vec<CipherSuite>,
    /// The groups the server accepts, most preferred first.
    pub groups: Vec<NamedGroup>,
    /// The certificate chain, leaf first, as opaque DER (the engines parse no X.509).
    pub certificate_chain: Vec<Vec<u8>>,
    /// The ALPN protocols the server speaks, most preferred first (empty: ALPN is not used). When the client offers
    /// ALPN and none matches, the handshake fails with `no_application_protocol`.
    pub alpn: Vec<Vec<u8>>,
    /// The connection ID this server wants the client to send with (RFC 9146 section 3), used only when the client offers
    /// the `connection_id` extension; `Some(vec![])` answers with an empty one (the client then sends with none). `None`
    /// (the default) never answers it. All connection IDs this server issues later have this length.
    pub connection_id: Option<Vec<u8>>,
    /// Answer the `rrc` extension (RFC 9853 section 3) when the client offered it together with `connection_id` and this
    /// server negotiated a connection ID too (the extension is never answered otherwise).
    pub rrc: bool,
    /// How long a return routability check waits for its answer, in milliseconds (the default is one second, section 5.5).
    pub rrc_timer_ms: u64,
    /// The octets of the peer's transport address as the caller sees them; the cookie is bound to it (RFC 9147
    /// section 11 paragraph 4).
    pub client_address: Vec<u8>,
    /// The secret the cookies are made with (random octets from the caller).
    pub cookie_secret: [u8; 32],
    /// Run the cookie exchange for every handshake (RFC 9147 section 5.1 paragraph 14: the default SHOULD be that it
    /// is; turn it off only where amplification is no problem).
    pub require_cookie: bool,
    /// The length of one cookie time bucket in milliseconds; a cookie verifies in its bucket and the next.
    pub cookie_period_ms: u64,
    /// The largest datagram payload the caller can send. At least [`MIN_PMTU`].
    pub pmtu: usize,
    /// The smallest size the back-off may reach (default 512).
    pub min_pmtu: usize,
    /// Timers, retransmission budget and the hold time of the final flight.
    pub timer: dtls_timer::Config,
    /// Bounds on the memory the reassembly of the client's messages may use.
    pub reassembly: Limits,
    /// Answer `use_srtp` (RFC 5764; opt-in, `None` ignores the extension). See [`Server::use_srtp`] and
    /// [`Server::srtp_keying_material`]. Not in the CNSA 2.0 preset.
    pub use_srtp: Option<srtp::Policy>,
    /// The opt-in key log hook ([`crate::keylog`]): test traffic only. `None` (the default): no secret leaves the
    /// engine this way.
    pub key_log: Option<KeyLog>,
    /// Answer `record_size_limit` (RFC 8449): the longest `DTLSInnerPlaintext` (content, type and padding) taken in a
    /// protected record, 64 to 2^14 + 1, independent of the path MTU. Only a client that offers the extension gets an answer; its limit then bounds what is sent, and longer
    /// records from it are discarded. `None` (the default) ignores the extension.
    pub record_size_limit: Option<u16>,
}

impl Config {
    crate::setters! {
        with_cipher_suites => cipher_suites: Vec<CipherSuite>,
        with_groups => groups: Vec<NamedGroup>,
        with_certificate_chain => certificate_chain: Vec<Vec<u8>>,
        with_alpn => alpn: Vec<Vec<u8>>,
        with_connection_id => connection_id: Option<Vec<u8>>,
        with_rrc => rrc: bool,
        with_rrc_timer_ms => rrc_timer_ms: u64,
        with_client_address => client_address: Vec<u8>,
        with_cookie_secret => cookie_secret: [u8; 32],
        with_require_cookie => require_cookie: bool,
        with_cookie_period_ms => cookie_period_ms: u64,
        with_pmtu => pmtu: usize,
        with_min_pmtu => min_pmtu: usize,
        with_timer => timer: dtls_timer::Config,
        with_reassembly => reassembly: Limits,
        with_use_srtp => use_srtp: Option<srtp::Policy>,
        with_key_log => key_log: Option<KeyLog>,
        with_record_size_limit => record_size_limit: Option<u16>,
    }
}

impl core::fmt::Debug for Config {
    /// The cookie secret and the chain are not printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("dtls13_server::Config")
            .field("require_cookie", &self.require_cookie)
            .field("pmtu", &self.pmtu)
            .field("certificates", &self.certificate_chain.len())
            .finish_non_exhaustive()
    }
}

impl Config {
    /// The CNSA 2.0 preset (`draft-becker-cnsa2-tls-profile-07` section 13, work in progress): see [`crate::cnsa2`]. The
    /// other settings start as in [`Config::new`].
    #[must_use]
    pub fn cnsa2(
        certificate_chain: Vec<Vec<u8>>,
        client_address: Vec<u8>,
        cookie_secret: [u8; 32],
    ) -> Cnsa2Config {
        let d = Self::new(Vec::new(), Vec::new(), [0; 32]);
        Cnsa2Config {
            record_size_limit: None,
            certificate_chain,
            client_address,
            cookie_secret,
            alpn: Vec::new(),
            connection_id: None,
            rrc: false,
            rrc_timer_ms: d.rrc_timer_ms,
            require_cookie: d.require_cookie,
            cookie_period_ms: d.cookie_period_ms,
            pmtu: d.pmtu,
            min_pmtu: d.min_pmtu,
            timer: d.timer,
            reassembly: d.reassembly,
            key_log: None,
        }
    }

    /// A configuration with the defaults: the three suites, X25519, secp256r1 and secp384r1, a cookie exchange for
    /// every handshake with 60 s buckets, a 1200 octet datagram.
    #[must_use]
    pub fn new(
        certificate_chain: Vec<Vec<u8>>,
        client_address: Vec<u8>,
        cookie_secret: [u8; 32],
    ) -> Self {
        Self {
            cipher_suites: alloc::vec![
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
                CipherSuite::CHACHA20_POLY1305_SHA256,
            ],
            groups: alloc::vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1
            ],
            certificate_chain,
            alpn: Vec::new(),
            connection_id: None,
            rrc: false,
            rrc_timer_ms: crate::dtls13_handshake::RRC_DEFAULT_TIMER_MS,
            client_address,
            cookie_secret,
            require_cookie: true,
            cookie_period_ms: 60_000,
            pmtu: 1200,
            min_pmtu: 512,
            timer: dtls_timer::Config::default(),
            reassembly: Limits::default(),
            use_srtp: None,
            key_log: None,
            record_size_limit: None,
        }
    }
}

/// The settings of a CNSA 2.0 DTLS 1.3 server (see [`crate::cnsa2`]), made by [`Config::cnsa2`] and used with
/// [`Server::new_cnsa2`]. The version, cipher suite, group, signature scheme and the absence of early data are fixed;
/// see [`Server::with_psks`] for the PSKs it takes.
#[derive(Clone)]
#[non_exhaustive]
pub struct Cnsa2Config {
    /// As [`Config::certificate_chain`].
    pub certificate_chain: Vec<Vec<u8>>,
    /// As [`Config::client_address`].
    pub client_address: Vec<u8>,
    /// As [`Config::cookie_secret`].
    pub cookie_secret: [u8; 32],
    /// As [`Config::alpn`].
    pub alpn: Vec<Vec<u8>>,
    /// As [`Config::connection_id`].
    pub connection_id: Option<Vec<u8>>,
    /// As [`Config::rrc`].
    pub rrc: bool,
    /// As [`Config::rrc_timer_ms`].
    pub rrc_timer_ms: u64,
    /// As [`Config::require_cookie`].
    pub require_cookie: bool,
    /// As [`Config::cookie_period_ms`].
    pub cookie_period_ms: u64,
    /// As [`Config::pmtu`].
    pub pmtu: usize,
    /// As [`Config::min_pmtu`].
    pub min_pmtu: usize,
    /// As [`Config::timer`].
    pub timer: dtls_timer::Config,
    /// As [`Config::reassembly`].
    pub reassembly: Limits,
    /// As [`Config::key_log`].
    pub key_log: Option<KeyLog>,
    /// As [`Config::record_size_limit`].
    pub record_size_limit: Option<u16>,
}

impl Cnsa2Config {
    crate::setters! {
        with_certificate_chain => certificate_chain: Vec<Vec<u8>>,
        with_client_address => client_address: Vec<u8>,
        with_cookie_secret => cookie_secret: [u8; 32],
        with_alpn => alpn: Vec<Vec<u8>>,
        with_connection_id => connection_id: Option<Vec<u8>>,
        with_rrc => rrc: bool,
        with_rrc_timer_ms => rrc_timer_ms: u64,
        with_require_cookie => require_cookie: bool,
        with_cookie_period_ms => cookie_period_ms: u64,
        with_pmtu => pmtu: usize,
        with_min_pmtu => min_pmtu: usize,
        with_timer => timer: dtls_timer::Config,
        with_reassembly => reassembly: Limits,
        with_key_log => key_log: Option<KeyLog>,
        with_record_size_limit => record_size_limit: Option<u16>,
    }
}

impl core::fmt::Debug for Cnsa2Config {
    /// The cookie secret and the chain are not printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cnsa2Config")
            .field("require_cookie", &self.require_cookie)
            .field("pmtu", &self.pmtu)
            .finish_non_exhaustive()
    }
}

impl Drop for Cnsa2Config {
    fn drop(&mut self) {
        ct::zeroize(&mut self.cookie_secret);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    /// No ClientHello accepted yet: no state.
    Start,
    WaitClientCertificate,
    WaitClientCertificateVerify,
    WaitFinished,
    Established,
}

/// What vouches for the source address of the ClientHello being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// Nothing: it carries no cookie.
    None,
    /// Nothing: it carries a cookie that did not verify.
    BadCookie,
    /// Its cookie verified, or the server began a handshake without asking for one.
    Shown,
}

/// A cookie that verified, as it came, and what it holds: `(suite, group or 0, Hash(ClientHello1))`.
type ProvenCookie<'a> = (&'a [u8], (u16, u16, Vec<u8>));

/// What a ClientHello made the server choose.
struct Choice<'a> {
    suite: Tls13Suite,
    group: u16,
    share: Option<&'a [u8]>,
    alpn: Option<Vec<u8>>,
    /// What `use_srtp` gets, with the `extension_data` of the answer.
    srtp: Option<(srtp::Negotiated, Vec<u8>)>,
    /// The client's `record_size_limit`, when this server answers it.
    record_limit: Option<u16>,
}

/// The DTLS 1.3 test-peer server. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol flags
pub struct Server<S: Signer> {
    conn: Conn,
    lifetime: Lifetime,
    signer: S,
    cfg: Config,
    previous_secret: Option<[u8; 32]>,
    rng: Box<dyn Random + Send>,
    st: St,
    scratch: Option<(u16, Reassembler)>,
    /// The record sequence number of the record that completed the ClientHello being answered.
    hello_record: u64,
    transcript: TranscriptBuf,
    hold_until: Option<u64>,
    start_bytes: u64,
    sni: Option<String>,
    group: Option<NamedGroup>,
    alpn: Option<Vec<u8>>,
    srtp: Option<srtp::Negotiated>,
    psk: Option<ServerPsk>,
    /// The key schedule, kept until the client's Finished verified when tickets may follow.
    schedule: Option<Schedule>,
    /// What the client's `psk_key_exchange_modes` listed `(psk_ke, psk_dhe_ke)`.
    psk_modes: Option<(bool, bool)>,
    psk_used: bool,
    early_accepted: bool,
    client_auth: Option<ServerAuthState>,
    client_pha_offered: bool,
    client_chain: Vec<Vec<u8>>,
    /// The client the resumed session recorded.
    resumed_client: Option<ClientHash>,
    client_entries: Vec<Vec<(u16, Vec<u8>)>>,
    /// The entry extension types the handshake's CertificateRequest asked for.
    asked: Vec<u16>,
    client_scheme_pending: Option<u16>,
    client_scheme: Option<u16>,
    client_hs: Option<crate::tls13_keys::Secret>,
    psk_external: bool,
    /// The handshake took up `tls_cert_with_extern_psk` (RFC 9973).
    cert_with_psk: bool,
    /// A later call asked a CNSA 2.0 server for something the profile forbids.
    refused: bool,
}

impl<S: Signer> core::fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "dtls13_server::Server({:?}, {:?})",
            self.conn.phase, self.st
        )
    }
}

impl<S: Signer> Drop for Server<S> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.cfg.cookie_secret);
        if let Some(p) = self.previous_secret.as_mut() {
            ct::zeroize(p);
        }
    }
}

impl<S: Signer> Server<S> {
    /// Creates the server; it speaks only after a ClientHello arrives.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a configuration the engine refuses (no suite, group or certificate, a suite or group not
    /// implemented, a scheme a CertificateVerify may not carry, a `pmtu` below [`MIN_PMTU`], a zero cookie period or
    /// zero timers).
    pub fn new(config: Config, rng: Box<dyn Random + Send>, signer: S) -> Result<Self> {
        if config.cipher_suites.is_empty()
            || config
                .cipher_suites
                .iter()
                .any(|s| s.hash().is_none() || *s == CipherSuite::AES_128_CCM_8_SHA256)
            || config.groups.is_empty()
            || config
                .groups
                .iter()
                .any(|g| !crate::dtls13_client::dtls13_group(g.0))
            || config.certificate_chain.is_empty()
            || config.cookie_period_ms == 0
            || matches!(
                signer.scheme().0,
                0x0401 | 0x0501 | 0x0601 | 0x0201 | 0x0203 | 0x0202
            )
        {
            return Err(Error::Invalid("DTLS 1.3 server configuration"));
        }
        crate::signer::check_server_rsa(signer.rsa_modulus_bits())?;
        srtp::check_policy(config.use_srtp.as_ref())?;
        check_record_size_setting(config.record_size_limit)?;
        let link = Link::new(LinkConfig {
            pmtu: config.pmtu,
            min_pmtu: config.min_pmtu.min(config.pmtu),
            timer: config.timer,
            reassembly: config.reassembly,
        })?;
        let lifetime = Lifetime::new(&config.timer)?;
        Ok(Self {
            conn: Conn::new(link, false),
            lifetime,
            signer,
            cfg: config,
            previous_secret: None,
            rng,
            st: St::Start,
            scratch: None,
            hello_record: 0,
            transcript: TranscriptBuf::new(),
            hold_until: None,
            start_bytes: 0,
            sni: None,
            group: None,
            alpn: None,
            srtp: None,
            psk: None,
            schedule: None,
            psk_modes: None,
            psk_used: false,
            early_accepted: false,
            client_auth: None,
            client_pha_offered: false,
            client_chain: Vec::new(),
            resumed_client: None,
            client_entries: Vec::new(),
            asked: Vec::new(),
            client_scheme_pending: None,
            client_scheme: None,
            client_hs: None,
            psk_external: false,
            cert_with_psk: false,
            refused: false,
        })
    }

    /// A CNSA 2.0 server (see [`crate::cnsa2`]). On it [`Server::with_psks`] with anything that weakens the profile,
    /// and [`Server::with_client_auth`] with a
    /// request that is not [`crate::cnsa2::client_auth_request`]'s (optional, or another scheme), make the next
    /// datagram fail.
    ///
    /// # Errors
    ///
    /// As [`Server::new`], and `Error::Invalid` for a signer whose scheme is not `mldsa87`.
    pub fn new_cnsa2(
        mut config: Cnsa2Config,
        rng: Box<dyn Random + Send>,
        signer: S,
    ) -> Result<Self> {
        if signer.scheme() != crate::cnsa2::SIGNATURE_SCHEME {
            return Err(Error::Invalid("CNSA 2.0: the signer's scheme is mldsa87"));
        }
        let mut c = Config::new(
            core::mem::take(&mut config.certificate_chain),
            core::mem::take(&mut config.client_address),
            config.cookie_secret,
        );
        c.cipher_suites = alloc::vec![CipherSuite(crate::cnsa2::CIPHER_SUITE)];
        c.groups = alloc::vec![NamedGroup(crate::cnsa2::GROUP)];
        c.alpn = core::mem::take(&mut config.alpn);
        c.connection_id = config.connection_id.take();
        c.rrc = config.rrc;
        c.rrc_timer_ms = config.rrc_timer_ms;
        c.require_cookie = config.require_cookie;
        c.cookie_period_ms = config.cookie_period_ms;
        c.pmtu = config.pmtu;
        c.min_pmtu = config.min_pmtu;
        c.timer = config.timer;
        c.reassembly = config.reassembly;
        c.key_log = config.key_log.take();
        c.record_size_limit = config.record_size_limit;
        let mut s = Self::new(c, rng, signer)?;
        s.conn.cnsa2 = true;
        Ok(s)
    }

    /// Asks clients for a certificate: in the main handshake (a `CertificateRequest` after the EncryptedExtensions,
    /// unless `config.post_handshake_only` or a PSK is used) and, with [`Server::request_client_authentication`], after
    /// it (RFC 9846 sections 4.4.2 and 4.7.2). `auth` judges the chain and the CertificateVerify signature
    /// ([`Authenticator::authenticate_client`]); an empty Certificate is the policy of `config.mode`.
    #[must_use]
    pub fn with_client_auth(
        mut self,
        config: ClientAuthConfig,
        auth: Box<dyn Authenticator + Send>,
    ) -> Self {
        if self.conn.cnsa2 && crate::cnsa2::check_client_auth(&config).is_err() {
            self.refused = true;
        }
        self.client_auth = Some(ServerAuthState {
            config,
            auth,
            server_name: None,
        });
        self
    }

    /// For a resumed association, once established: the SHA-256 of the leaf certificate the client proved in the
    /// session's original handshake. No certificate is checked again on resumption, so
    /// [`Server::client_certificates`] is empty. `None` for a full handshake and for a session without an
    /// authenticated client.
    #[must_use]
    pub fn resumed_client_certificate_sha256(&self) -> Option<[u8; 32]> {
        self.resumed_client.filter(|_| self.is_established())
    }

    /// The certificate chain the client authenticated with (leaf first), when it did.
    #[must_use]
    pub fn client_certificates(&self) -> &[Vec<u8>] {
        // Only what a verified CertificateVerify and Finished confirmed counts as the client's identity.
        if self.client_signature_scheme().is_some() {
            &self.client_chain
        } else {
            &[]
        }
    }

    /// The entry extensions of the chain in [`Server::client_certificates`], one list per certificate, each as
    /// `(type, extension_data)`: only types the Authenticator asked for
    /// ([`Authenticator::certificate_request_extensions`]). Those of a post-handshake answer reach
    /// [`Authenticator::on_client_certificate_extensions`] only, as its chain reaches the event only.
    #[must_use]
    pub fn client_certificate_entry_extensions(&self) -> &[Vec<(u16, Vec<u8>)>] {
        if self.client_certificates().is_empty() {
            &[]
        } else {
            &self.client_entries
        }
    }

    /// The scheme of the client's CertificateVerify, once its Finished verified; `None` after a failure.
    #[must_use]
    pub const fn client_signature_scheme(&self) -> Option<u16> {
        if matches!(self.conn.phase, Phase::Dead) {
            return None;
        }
        self.client_scheme
    }

    /// True when both sides exchanged `rrc` (RFC 9853 section 3).
    #[must_use]
    pub const fn rrc_negotiated(&self) -> bool {
        self.conn.rrc.is_some()
    }

    /// Starts a return routability check; see [`crate::dtls13_client::Client::begin_path_validation`].
    ///
    /// # Errors
    ///
    /// As there.
    pub fn begin_path_validation(&mut self, now_ms: u64, enhanced: bool) -> Result<()> {
        let cookie: [u8; 8] = draw(self.rng.as_mut())?;
        self.conn.rrc_begin(now_ms, cookie, enhanced)
    }

    /// The next datagram to send to the **new** address; see [`crate::dtls13_client::Client::poll_path_probe`].
    pub fn poll_path_probe(&mut self) -> Option<Vec<u8>> {
        self.conn.rrc.as_mut()?.probe_out.pop_front()
    }

    /// The next datagram answering a `path_challenge`, for the source address of the datagram that brought it; see
    /// [`crate::dtls13_client::Client::poll_path_response`].
    pub fn poll_path_response(&mut self) -> Option<Vec<u8>> {
        self.conn.rrc.as_mut()?.reply_out.pop_front()
    }

    /// Whether the path a `path_challenge` arrives on is the preferred one; see
    /// [`crate::dtls13_client::Client::set_current_path_preferred`].
    pub fn set_current_path_preferred(&mut self, preferred: bool) {
        if let Some(r) = self.conn.rrc.as_mut() {
            r.prefer_current = preferred;
        }
    }

    /// The connection IDs in use: `(received with, sent with)`, or `None` when none was negotiated.
    #[must_use]
    pub fn connection_ids(&self) -> Option<(&[u8], &[u8])> {
        self.conn
            .cid
            .as_ref()
            .map(|s| (s.own.as_slice(), s.peer.as_slice()))
    }

    /// Every connection ID this server receives with, for the association table.
    pub(crate) fn receive_cids(&self) -> Option<(&[u8], &[Vec<u8>])> {
        self.conn.link.rx.connection_ids()
    }

    /// Sends `NewConnectionId` (RFC 9147 section 9); see [`crate::dtls13_client::Client::send_new_connection_ids`].
    ///
    /// # Errors
    ///
    /// As there.
    pub fn send_new_connection_ids(
        &mut self,
        now_ms: u64,
        cids: &[Vec<u8>],
        immediate: bool,
    ) -> Result<()> {
        self.conn.send_new_cids(now_ms, cids, immediate)
    }

    /// Sends `RequestConnectionId`; see [`crate::dtls13_client::Client::request_connection_ids`].
    ///
    /// # Errors
    ///
    /// As there.
    pub fn request_connection_ids(&mut self, now_ms: u64, num_cids: u8) -> Result<()> {
        self.conn.request_cids(now_ms, num_cids)
    }

    /// Sends with the next spare connection ID the client supplied; see
    /// [`crate::dtls13_client::Client::use_spare_connection_id`].
    ///
    /// # Errors
    ///
    /// As there.
    pub fn use_spare_connection_id(&mut self) -> Result<bool> {
        self.conn.use_spare_cid()
    }

    /// Sends a post-handshake `CertificateRequest` (RFC 9846 section 4.7.2 over RFC 9147 section 5.8.4): several may be
    /// outstanding, each answered by its own response. The client must have offered `post_handshake_auth`, and no
    /// external PSK may have been used. The answer arrives as [`Event::PostHandshakeAuth`].
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the handshake is not complete, client authentication is not configured, the client did not
    /// offer the extension, an external PSK was used, or too many requests are outstanding.
    pub fn request_client_authentication(&mut self, now_ms: u64) -> Result<()> {
        if self.conn.phase != Phase::Established {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        if !self.client_pha_offered || self.psk_external {
            return Err(Error::Invalid(
                "the client did not offer post_handshake_auth or an external PSK is in use",
            ));
        }
        let context: [u8; 16] = draw(self.rng.as_mut())?;
        let th = self
            .conn
            .base_transcript
            .clone()
            .ok_or(Error::Invalid("no transcript"))?;
        let epoch = self.conn.link.active_tx;
        let pha = self
            .conn
            .pha_server
            .as_mut()
            .ok_or(Error::Invalid("client authentication is not configured"))?;
        let (extra, asked) = pha.state.request_extensions()?;
        let body = dtls13_auth::certificate_request_body(&context, &pha.state.config, &extra)?;
        let seq = self.conn.link.next_message_seq();
        pha.add_request(
            &context,
            th,
            &whole(HT_CERTIFICATE_REQUEST, &body)?,
            seq,
            asked,
        )?;
        self.conn.link.start_flight(
            Kind::Auth,
            alloc::vec![(HT_CERTIFICATE_REQUEST, body, epoch)],
            now_ms,
        )?;
        Ok(())
    }

    /// Serves PSK handshakes, resumption from the tickets it issues, and (only when `psk.early_data` is set) early
    /// data (RFC 9147 sections 5.1, 5.6 and 6.1 with RFC 9846 sections 4.3.9 to 4.3.11, 4.7.1 and 8). Without this a
    /// `pre_shared_key` is ignored and no `NewSessionTicket` is sent.
    ///
    /// On a CNSA 2.0 server (see [`crate::cnsa2`]) only resumption without `psk_ke` and external PSKs used beside
    /// certificates are taken: early data, `psk_ke` or PSKs that would replace the certificate make the first datagram
    /// fail, and the tickets are sealed under contexts no other server opens.
    #[must_use]
    pub fn with_psks(mut self, psk: ServerPsk) -> Self {
        let weakens = psk.early_data.is_some()
            || psk.resumption.as_ref().is_some_and(|r| r.allow_psk_ke)
            || psk
                .external
                .as_ref()
                .is_some_and(|x| x.certificate == CertificatePsk::Off);
        if self.conn.cnsa2 && weakens {
            self.refused = true;
        } else {
            self.psk = Some(psk);
        }
        self
    }

    /// True when the handshake took up `tls_cert_with_extern_psk` (RFC 9973): the external PSK is in the key schedule
    /// and the server authenticated with its certificate.
    #[must_use]
    pub const fn external_psk_with_certificate(&self) -> bool {
        self.cert_with_psk
    }

    /// True when the handshake used a PSK: a resumption or an external key, and then no certificate, unless
    /// [`Server::external_psk_with_certificate`].
    #[must_use]
    pub const fn psk_used(&self) -> bool {
        self.psk_used
    }

    /// True when this server accepted the client's early data (0-RTT).
    #[must_use]
    pub const fn early_data_accepted(&self) -> bool {
        self.early_accepted
    }

    /// Installs a new cookie secret; the one it replaces still verifies cookies already handed out (RFC 9147 section
    /// 5.1 paragraph 12: keys with overlapping lifetimes).
    pub fn rotate_cookie_secret(&mut self, secret: [u8; 32]) {
        if let Some(p) = self.previous_secret.as_mut() {
            ct::zeroize(p);
        }
        self.previous_secret = Some(core::mem::replace(&mut self.cfg.cookie_secret, secret));
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.conn.phase == Phase::Established
    }

    /// True once the association is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    /// True while no ClientHello has been accepted: the server holds no handshake state.
    #[must_use]
    pub fn is_stateless(&self) -> bool {
        self.st == St::Start
    }

    /// True while part of a ClientHello that no cookie has vouched for is buffered.
    pub(crate) const fn holds_partial_hello(&self) -> bool {
        self.scratch.is_some()
    }

    /// The negotiated cipher suite.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.conn.suite.map(|s| CipherSuite(s.code()))
    }

    /// The negotiated group.
    #[must_use]
    pub const fn named_group(&self) -> Option<NamedGroup> {
        self.group
    }

    /// The `server_name` the client sent, if any.
    #[must_use]
    pub fn client_server_name(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    /// The ALPN protocol selected.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The client's `record_size_limit` (RFC 8449), once negotiated: no protected record sent to it is longer.
    #[must_use]
    pub fn peer_record_size_limit(&self) -> Option<u16> {
        self.conn.link.record_limits.map(|(_, peer)| peer)
    }

    /// This server's `record_size_limit`, once negotiated.
    #[must_use]
    pub fn record_size_limit(&self) -> Option<u16> {
        self.conn.link.record_limits.map(|(own, _)| own)
    }

    /// The SRTP protection profile and MKI this server answered; `None` when the client did not offer `use_srtp`, no
    /// profile was in common or no policy was configured.
    #[must_use]
    pub const fn use_srtp(&self) -> Option<&srtp::Negotiated> {
        self.srtp.as_ref()
    }

    /// The SRTP master keys and salts (RFC 5764 section 4.2).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when `use_srtp` was not negotiated, else as [`Server::export_keying_material`].
    pub fn srtp_keying_material(&self) -> Result<srtp::KeyingMaterial> {
        srtp::keying_material(self.use_srtp(), |label, n| {
            self.export_keying_material(label, &[], n)
        })
    }

    /// The epoch records are sent in now.
    #[must_use]
    pub fn send_epoch(&self) -> u64 {
        self.conn.link.active_tx
    }

    /// The datagram size the server packs to now.
    #[must_use]
    pub fn current_pmtu(&self) -> usize {
        self.conn.link.pmtu()
    }

    /// Tells the engine the path MTU changed (RFC 9147 section 4.4).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` below [`MIN_PMTU`].
    pub fn set_pmtu(&mut self, pmtu: usize) -> Result<()> {
        self.conn.link.set_pmtu(pmtu)
    }

    /// The keying material exporter; see [`crate::dtls13_client::Client::export_keying_material`].
    ///
    /// # Errors
    ///
    /// As there: in particular, `Error::Invalid` until the client's Finished verified.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        self.conn.export_keying_material(label, context, length)
    }

    /// See [`crate::dtls13_client::Client::received_newest_record`].
    #[must_use]
    pub const fn received_newest_record(&self) -> bool {
        self.conn.link.newest_in_datagram()
    }

    /// How the last return routability check ended, once.
    pub(crate) fn take_path_outcome(&mut self) -> Option<PathOutcome> {
        self.conn.path_result.take()
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.conn.link.poll_transmit()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.conn.events.pop_front()
    }

    /// The time at which [`Server::handle_timeout`] must be called, if a timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if self.is_closed() {
            return None;
        }
        [
            self.conn.link.next_deadline(),
            self.hold_until,
            self.conn.rrc_deadline(),
            self.lifetime.deadline(self.st == St::Established),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The caller's clock reached [`Server::next_deadline`].
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when a flight's retransmission budget is spent (no alert is sent).
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        if self.lifetime.expired(self.st == St::Established, now_ms) {
            return Err(self.expire());
        }
        self.conn.rrc_timeout(now_ms);
        if self.hold_until.is_some_and(|t| now_ms >= t) {
            self.hold_until = None;
            self.conn.link.rx.retire_epochs_before(3);
        }
        match self.conn.link.handle_timeout(now_ms) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.conn.phase = Phase::Dead;
                self.conn.link.clear();
                Err(e)
            }
        }
    }

    /// Consumes one received datagram at time `now_ms`.
    ///
    /// # Errors
    ///
    /// A protocol violation by the peer or a refused parameter (fatal; the alert is already queued); a fatal alert
    /// from the client as `Error::Alert` with [`Event::Alert`] queued. What an address that has not answered a cookie
    /// sends is not an error and ends nothing: see the module documentation.
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        self.conn.link.clear_newest();
        if self.is_closed() {
            self.conn.repeat_alert();
            return Ok(());
        }
        if self.lifetime.expired(self.st == St::Established, now_ms) {
            return Err(self.expire());
        }
        if self.refused {
            return Err(self.conn.fail(Error::Alert(Alert::InternalError)));
        }
        let r = if self.st == St::Start {
            self.start(now_ms, datagram)
        } else {
            self.process(now_ms, datagram)
        };
        if !self.is_stateless() {
            self.lifetime.start(now_ms);
        }
        match r {
            Ok(()) => match self.conn.peer_alert.take() {
                Some(a) => Err(Error::Alert(a)),
                None => Ok(()),
            },
            Err(e) => Err(self.conn.fail(e)),
        }
    }

    /// The handshake lifetime ran out: the association ends and nothing is sent, as when the budget is spent.
    fn expire(&mut self) -> Error {
        self.conn.phase = Phase::Dead;
        self.conn.link.clear();
        LIFETIME_EXPIRED
    }

    /// The stateless phase: epoch-0 ClientHello fragments only.
    fn start(&mut self, now: u64, datagram: &[u8]) -> Result<()> {
        // A preset server's tickets are its own. Bound here, when every builder call is made.
        // Every server's tickets record what it asks of clients.
        let mode = ClientMode::of(self.client_auth.as_ref().map(|a| &a.config));
        if let Some(r) = self.psk.as_mut().and_then(|p| p.resumption.as_mut()) {
            if self.conn.cnsa2 {
                r.bind_cnsa2();
            }
            r.bind_client_auth(mode);
        }
        self.start_bytes = self.start_bytes.saturating_add(datagram.len() as u64);
        for rec in split_datagram(datagram, 0) {
            let Ok(Record13::Plaintext(p)) = rec else {
                continue;
            };
            if p.content_type != ContentType13::Handshake {
                continue;
            }
            let Ok(frags) = Fragment::parse_all(p.fragment) else {
                continue;
            };
            for f in frags {
                if f.msg_type != HT_CLIENT_HELLO || f.message_seq > 1 {
                    continue;
                }
                if let Some(body) = self.hello_fragment(f) {
                    self.hello_record = p.sequence;
                    return self.on_client_hello(now, f.message_seq, &body);
                }
            }
        }
        Ok(())
    }

    /// One ClientHello fragment into the bounded scratch buffer; the body once it is complete.
    ///
    /// The buffer belongs to no one yet: every fragment in it came from an address nothing has vouched for. A fragment
    /// it cannot take (another `message_seq`, another length, other octets where it already has some) therefore does
    /// not lose to what is held. The buffer is dropped and starts again with that fragment, so the newest ClientHello
    /// that agrees with itself is the one that completes (RFC 9147 section 5.1 paragraph 3: a spoofed initiation costs
    /// the server nothing, and here it cannot cost the genuine client its handshake either).
    fn hello_fragment(&mut self, f: Fragment<'_>) -> Option<Vec<u8>> {
        let at0 = Fragment {
            message_seq: 0,
            ..f
        };
        let buffered = match self.scratch.as_mut() {
            Some((seq, held)) if *seq == f.message_seq => {
                matches!(held.accept(&at0), Ok(crate::dtls_frag::Accepted::Buffered))
            }
            _ => false,
        };
        if !buffered {
            self.scratch = None;
            let limits = Limits {
                max_message_len: HELLO_BUFFER,
                max_buffered_bytes: HELLO_BUFFER,
                max_future_messages: 1,
            };
            let mut fresh = Reassembler::new(limits).ok()?;
            if !matches!(fresh.accept(&at0), Ok(crate::dtls_frag::Accepted::Buffered)) {
                return None;
            }
            self.scratch = Some((f.message_seq, fresh));
        }
        let (_, held) = self.scratch.as_mut()?;
        let message = held.pop()?;
        self.scratch = None;
        Some(message.body)
    }

    fn mac(secret: &[u8; 32], bucket: u64, addr: &[u8], fields: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(b"dtls13 cookie");
        w.bytes(&bucket.to_be_bytes());
        w.u16(u16::try_from(addr.len()).unwrap_or(u16::MAX));
        w.bytes(addr);
        w.bytes(fields);
        Hmac::<Sha256>::mac(secret, w.as_slice())
            .as_bytes()
            .to_vec()
    }

    fn make_cookie(&self, now: u64, suite: u16, group: u16, hello_hash: &[u8]) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.push(COOKIE_VERSION);
        fields.extend_from_slice(&suite.to_be_bytes());
        fields.extend_from_slice(&group.to_be_bytes());
        fields.extend_from_slice(hello_hash);
        let bucket = now / self.cfg.cookie_period_ms;
        let tag = Self::mac(
            &self.cfg.cookie_secret,
            bucket,
            &self.cfg.client_address,
            &fields,
        );
        fields.extend_from_slice(&tag);
        fields
    }

    /// Verifies a cookie; returns `(suite, group or 0, Hash(ClientHello1))`.
    fn check_cookie(&self, now: u64, cookie: &[u8]) -> Option<(u16, u16, Vec<u8>)> {
        let split = cookie.len().checked_sub(32)?;
        let (fields, tag) = cookie.split_at(split);
        let [v, s1, s2, g1, g2, hash @ ..] = fields else {
            return None;
        };
        if *v != COOKIE_VERSION {
            return None;
        }
        let suite = u16::from_be_bytes([*s1, *s2]);
        let group = u16::from_be_bytes([*g1, *g2]);
        let alg = alg_of(Tls13Suite::from_code(suite)?);
        if hash.len() != alg.len() {
            return None;
        }
        let bucket = now / self.cfg.cookie_period_ms;
        let mut ok = false;
        for secret in core::iter::once(&self.cfg.cookie_secret).chain(self.previous_secret.as_ref())
        {
            for b in [bucket, bucket.saturating_sub(1)] {
                let expected = Self::mac(secret, b, &self.cfg.client_address, fields);
                ok |= ct::eq(&expected, tag);
            }
        }
        ok.then(|| (suite, group, hash.to_vec()))
    }

    fn choose<'a>(
        &self,
        view: &'a crate::dtls13_handshake::ClientHelloView<'a>,
    ) -> Result<Choice<'a>> {
        let exts = &view.extensions;
        let versions =
            find(exts, ext::SUPPORTED_VERSIONS).ok_or(Error::Alert(Alert::MissingExtension))?;
        if !offers_dtls13(versions)? {
            return Err(Error::Alert(Alert::ProtocolVersion));
        }
        let suite = self
            .cfg
            .cipher_suites
            .iter()
            .find(|s| view.suites.contains(&s.0))
            .and_then(|s| Tls13Suite::from_code(s.0))
            .ok_or(Error::Alert(Alert::HandshakeFailure))?;
        let sigs = u16_list(
            find(exts, ext::SIGNATURE_ALGORITHMS).ok_or(Error::Alert(Alert::MissingExtension))?,
        )?;
        if !sigs.contains(&self.signer.scheme().0) {
            return Err(Error::Alert(Alert::HandshakeFailure));
        }
        let groups = u16_list(
            find(exts, ext::SUPPORTED_GROUPS).ok_or(Error::Alert(Alert::MissingExtension))?,
        )?;
        let shares = client_shares(
            find(exts, ext::KEY_SHARE).ok_or(Error::Alert(Alert::MissingExtension))?,
        )?;
        let group = self
            .cfg
            .groups
            .iter()
            .find(|g| groups.contains(&g.0))
            .map(|g| g.0)
            .ok_or(Error::Alert(Alert::HandshakeFailure))?;
        let share = shares.iter().find(|(g, _)| *g == group).map(|(_, k)| *k);
        let alpn = match (find(exts, ext::ALPN), self.cfg.alpn.is_empty()) {
            (Some(d), false) => {
                let offered = alpn_list(d)?;
                let hit = self
                    .cfg
                    .alpn
                    .iter()
                    .find(|p| offered.iter().any(|o| o == &p.as_slice()))
                    .ok_or(Error::Alert(Alert::NoApplicationProtocol))?;
                Some(hit.clone())
            }
            _ => None,
        };
        let srtp = match (find(exts, ext::USE_SRTP), &self.cfg.use_srtp) {
            (Some(d), Some(policy)) => srtp::select(policy, d).map_err(Error::Alert)?,
            _ => None,
        };
        // RFC 8449 section 4: a larger value than this version has is not refused (paragraph 6).
        let record_limit = match (
            find(exts, ext::RECORD_SIZE_LIMIT),
            self.cfg.record_size_limit,
        ) {
            (Some(d), Some(_)) => Some(parse_record_size_limit(d)?.min((1 << 14) + 1)),
            _ => None,
        };
        Ok(Choice {
            suite,
            group,
            share,
            alpn,
            srtp,
            record_limit,
        })
    }

    /// A whole ClientHello arrived while the server holds nothing. How far it got before an error decides what the
    /// error does (the module documentation has the rules).
    fn on_client_hello(&mut self, now: u64, ch_seq: u16, body: &[u8]) -> Result<()> {
        let mut proof = Proof::None;
        let Err(e) = self.client_hello(now, ch_seq, body, &mut proof) else {
            return Ok(());
        };
        match proof {
            // RFC 9147 section 5.1 paragraph 15: illegal_parameter, and the client may start again without a cookie.
            // The alert goes out once, like a HelloRetryRequest, and the server keeps nothing of it.
            Proof::BadCookie => {
                self.stateless(|link| link.send_alert(Alert::IllegalParameter, true));
                Ok(())
            }
            // Nothing vouches for the source address. A server that asks for cookies neither answers (section 4.5.2
            // paragraph 1: a fatal alert over a forgeable transport is NOT RECOMMENDED) nor ends.
            Proof::None if self.cfg.require_cookie => Ok(()),
            // The address answered a cookie, the handshake began without one, or the caller vouches for the path
            // (no cookie exchange): the error is the association's.
            Proof::Shown | Proof::None => Err(e),
        }
    }

    /// Sends an answer of the stateless phase: its records are numbered from the record of the ClientHello it
    /// answers, and the record counter of the engine does not move (the module documentation has the reason).
    fn stateless<T>(&mut self, send: impl FnOnce(&mut Link) -> T) -> T {
        let mut numbered = crate::dtls13::Dtls13Sender::new();
        // A new sender is at 0 in epoch 0, so no number is behind it.
        let _ = numbered.fast_forward_sequence(0, self.hello_record);
        let kept = core::mem::replace(&mut self.conn.link.tx, numbered);
        let result = send(&mut self.conn.link);
        self.conn.link.tx = kept;
        result
    }

    fn client_hello(
        &mut self,
        now: u64,
        ch_seq: u16,
        body: &[u8],
        proof: &mut Proof,
    ) -> Result<()> {
        let view = parse_client_hello(body)?;
        // The cookie is looked at before anything else in the ClientHello is judged: once it verifies, the address
        // is known to receive and every later error is answered.
        let proven = match find(&view.extensions, ext::COOKIE) {
            Some(cd) => {
                *proof = Proof::BadCookie;
                let mut r = crate::wire::Reader::new(cd);
                let cookie = r.vec16()?.rest();
                r.finish()?;
                let fields = self
                    .check_cookie(now, cookie)
                    .ok_or(Error::Alert(Alert::IllegalParameter))?;
                *proof = Proof::Shown;
                Some((cookie, fields))
            }
            None => None,
        };
        self.judged_client_hello(now, ch_seq, body, &view, proven, proof)
    }

    /// The rest of [`Self::client_hello`]: `proven` is the cookie that verified, when the ClientHello has one.
    fn judged_client_hello(
        &mut self,
        now: u64,
        ch_seq: u16,
        body: &[u8],
        view: &crate::dtls13_handshake::ClientHelloView<'_>,
        proven: Option<ProvenCookie<'_>>,
        proof: &mut Proof,
    ) -> Result<()> {
        if view.compression != [0] {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        // RFC 9147 section 5.3: any other value in legacy_cookie ends the handshake with illegal_parameter.
        if !view.cookie.is_empty() {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        // CNSA 2.0 (`draft-becker-cnsa2-tls-profile-07` section 12): a client does not include `early_data`.
        if self.conn.cnsa2 && find(&view.extensions, ext::EARLY_DATA).is_some() {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let choice = self.choose(view)?;
        let ch = whole(HT_CLIENT_HELLO, body)?;
        let alg = alg_of(choice.suite);

        let Some((cookie, (suite, group, first_hash))) = proven else {
            if ch_seq != 0 {
                // A second ClientHello without the cookie it was sent: not a message of this exchange.
                return Ok(());
            }
            // RFC 9147 section 5.1 paragraph 14: a ClientHello whose PSK binder verifies may skip the cookie exchange
            // when the caller allows it, and a `psk_ke` one needs no key share. Looking spends nothing.
            let peek = if self.psk.is_some()
                && (self.cfg.require_cookie || choice.share.is_none())
                && find(&view.extensions, ext::PRE_SHARED_KEY).is_some()
            {
                match self.peek_psk(now, view, &ch, alg, choice.share.is_some()) {
                    Ok(seen) => seen,
                    // A server that asks for cookies does not judge the offer of an unproven address: it runs the
                    // cookie exchange, and the binder is checked again, and answered, in the second ClientHello.
                    Err(_) if self.cfg.require_cookie => None,
                    Err(e) => return Err(e),
                }
            } else {
                None
            };
            let skip = peek.is_some() && self.psk.as_ref().is_some_and(|p| p.skip_cookie_for_psk);
            let needs_share = !peek.as_ref().is_some_and(|a| a.ke);
            if (self.cfg.require_cookie && !skip) || (choice.share.is_none() && needs_share) {
                let group = if choice.share.is_none() {
                    choice.group
                } else {
                    0
                };
                let cookie = self.make_cookie(now, choice.suite.code(), group, &alg.digest(&ch));
                let hrr = server_hello_body(
                    &HELLO_RETRY_REQUEST_RANDOM,
                    choice.suite.code(),
                    None,
                    (group != 0).then_some(group),
                    Some(&cookie),
                    None,
                    false,
                    None,
                    false,
                )?;
                // Stateless: send it once, keep nothing.
                return self.stateless(|link| link.send_oneshot(HT_SERVER_HELLO, 0, &hrr));
            }
            // From here the server keeps state for this ClientHello.
            *proof = Proof::Shown;
            self.transcript.set_hash(alg);
            self.transcript.push(&ch);
            // No cookie exchange: the address is unproven, so at most three times what the client sent goes out
            // until its Finished verifies (section 5.1 paragraph 14).
            self.conn
                .link
                .set_amplification_limit(true, self.start_bytes);
            return self.accept_hello(now, 0, view, &choice, &ch, &[]);
        };

        // A ClientHello with a cookie that verified: the second one of the exchange.
        if ch_seq != 1
            || suite != choice.suite.code()
            || (group != 0 && group != choice.group)
            || choice.share.is_none()
        {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let hrr = server_hello_body(
            &HELLO_RETRY_REQUEST_RANDOM,
            suite,
            None,
            (group != 0).then_some(group),
            Some(cookie),
            None,
            false,
            None,
            false,
        )?;
        let hrr_msg = whole(HT_SERVER_HELLO, &hrr)?;
        self.transcript.restart_with_hrr(alg, &first_hash, &hrr_msg);
        self.transcript.push(&ch);
        // The binder transcript of ClientHello2 starts with `message_hash(ClientHello1) || HelloRetryRequest`
        // (RFC 9846 section 4.3.11.2).
        let mut prefix = alloc::vec![
            crate::tls13_msg::ht::MESSAGE_HASH,
            0,
            0,
            u8::try_from(first_hash.len()).unwrap_or(u8::MAX)
        ];
        prefix.extend_from_slice(&first_hash);
        prefix.extend_from_slice(&hrr_msg);
        // The HelloRetryRequest was numbered from the first ClientHello's record, perhaps by another engine, and the
        // client numbered this ClientHello after that one: starting here, the flight repeats no number of it.
        let room = self
            .conn
            .link
            .pmtu()
            .saturating_sub(PLAINTEXT_HEADER_LEN + HEADER_LEN)
            .max(1);
        let extra = (hrr.len().div_ceil(room).max(1) - 1) as u64;
        let from = self
            .hello_record
            .saturating_add(extra)
            .max(self.conn.link.tx.next_sequence(0).unwrap_or(0));
        self.conn.link.tx.fast_forward_sequence(0, from)?;
        self.accept_hello(now, 1, view, &choice, &ch, &prefix)
    }

    /// Looks at the PSK offer of a ClientHello without spending a ticket or recording anything.
    fn peek_psk(
        &mut self,
        now: u64,
        view: &crate::dtls13_handshake::ClientHelloView<'_>,
        ch: &[u8],
        alg: crate::tls13_keys::HashAlg,
        dhe_ok: bool,
    ) -> Result<Option<Accepted>> {
        let min = self.min_certificate_psk();
        let Some(p) = self.psk.as_mut() else {
            return Ok(None);
        };
        p.set_time(now);
        let offered_certificate = client_cert_with_extern_psk(&view.extensions)?;
        p.accept(&AcceptInput {
            raw: ch,
            extensions: &view.extensions,
            alg,
            prefix: &[],
            dhe_ok,
            commit: false,
            offered_certificate,
            min_certificate_psk: min,
        })
    }

    /// The shortest external PSK taken beside a certificate (RFC 9973 section 7; the CNSA 2.0 profile asks for 256
    /// bits).
    const fn min_certificate_psk(&self) -> usize {
        if self.conn.cnsa2 {
            crate::cnsa2::MIN_EXTERNAL_PSK_LEN
        } else {
            crate::resume::MIN_CERTIFICATE_PSK_LEN
        }
    }

    /// The ClientHello is accepted: the server's first flight.
    #[allow(clippy::too_many_lines)] // the server's whole first flight, in order
    fn accept_hello(
        &mut self,
        now: u64,
        ch_seq: u16,
        view: &crate::dtls13_handshake::ClientHelloView<'_>,
        choice: &Choice<'_>,
        ch: &[u8],
        prefix: &[u8],
    ) -> Result<()> {
        let alg = alg_of(choice.suite);
        let offered_certificate = client_cert_with_extern_psk(&view.extensions)?;
        let min = self.min_certificate_psk();
        let accepted = match self.psk.as_mut() {
            Some(p) => {
                p.set_time(now);
                p.accept(&AcceptInput {
                    raw: ch,
                    extensions: &view.extensions,
                    alg,
                    prefix,
                    dhe_ok: choice.share.is_some(),
                    commit: true,
                    offered_certificate,
                    min_certificate_psk: min,
                })?
            }
            None => None,
        };
        // A required external PSK beside the certificate: no connection without one.
        if accepted.is_none()
            && self
                .psk
                .as_ref()
                .is_some_and(|p| p.certificate_psk() == CertificatePsk::Required)
        {
            return Err(Error::Alert(Alert::UnknownPskIdentity));
        }
        let cert_with_psk = accepted.as_ref().is_some_and(|a| a.with_certificate);
        // A Certificate follows unless a PSK stands in for it.
        let by_certificate = accepted.is_none() || cert_with_psk;
        self.psk_modes =
            find(&view.extensions, ext::PSK_KEY_EXCHANGE_MODES).and_then(|m| parse_modes(m).ok());
        // RFC 9146 section 3: answer a connection_id the client offered with this server's own.
        let cid = match (
            find(&view.extensions, EXT_CONNECTION_ID),
            &self.cfg.connection_id,
        ) {
            (Some(d), Some(own)) => {
                let mut r = crate::wire::Reader::new(d);
                let theirs = r.vec8()?.rest().to_vec();
                r.finish()?;
                Some((own.clone(), theirs))
            }
            _ => None,
        };
        let rrc = self.cfg.rrc && cid.is_some() && find(&view.extensions, EXT_RRC).is_some();
        let share = match (&accepted, choice.share) {
            (Some(a), _) if a.ke => None,
            (_, Some(s)) => Some(s),
            _ => return Err(Error::Alert(Alert::IllegalParameter)),
        };
        if let Some(n) = find(&view.extensions, ext::SERVER_NAME) {
            if let Some(name) = server_name_of(n)? {
                self.sni = core::str::from_utf8(name).ok().map(String::from);
            }
        }
        self.client_pha_offered = find(&view.extensions, ext::POST_HANDSHAKE_AUTH).is_some();
        if let Some(a) = self.client_auth.as_mut() {
            a.server_name.clone_from(&self.sni);
        }
        let suite = choice.suite;
        let alg = alg_of(suite);
        self.conn.suite = Some(suite);
        self.conn.link.skip_receive_to(ch_seq + 1)?;
        self.conn.link.set_next_message_seq(ch_seq);

        let (shared, key_share) = if let Some(share) = share {
            let eph = match draw_group_secret(self.rng.as_mut(), choice.group)? {
                GroupSecret::X25519(ref s) => {
                    Ephemeral::X25519(crate::x25519::SecretKey::from_random_octets(*s))
                }
                GroupSecret::X448(ref s) => {
                    Ephemeral::X448(crate::x448::SecretKey::from_random_octets(*s))
                }
                GroupSecret::P256(ref s) => {
                    Ephemeral::P256(crate::p256::SecretKey::from_random_octets(s)?)
                }
                GroupSecret::P384(ref s) => {
                    Ephemeral::P384(crate::p384::SecretKey::from_random_octets(s)?)
                }
                GroupSecret::Kem(g, ref mut s) => {
                    crate::tls13_kem::ephemeral(g, core::mem::take(s), true)?
                }
                _ => return Err(Error::Alert(Alert::InternalError)),
            };
            // For a KEM the server's share (the ciphertext) exists only once the client's key is in hand.
            let (public, s) = eph.respond(share)?;
            (s, Some((choice.group, public)))
        } else {
            // psk_ke: `Hash.length` zero octets in place of the (EC)DHE output (RFC 9846 section 7.1).
            (crate::tls13_keys::Secret::zeros(alg.len()), None)
        };
        // 0-RTT (RFC 9147 section 5.6): decided with the replay defence asked last; never after a retry.
        let early_limit = match (self.psk.as_mut(), accepted.as_ref()) {
            (Some(p), Some(a)) => p.early_decision(
                find(&view.extensions, ext::EARLY_DATA).is_some(),
                ch_seq != 0,
                a,
                CipherSuite(suite.code()),
                choice.alpn.as_deref(),
                now,
            ),
            _ => None,
        };
        let random: [u8; 32] = draw(self.rng.as_mut())?;
        let sh_body = server_hello_body(
            &random,
            suite.code(),
            key_share.as_ref().map(|(g, k)| (*g, k.as_slice())),
            None,
            None,
            accepted.as_ref().map(|a| a.index),
            cert_with_psk,
            cid.as_ref().map(|(own, _)| own.as_slice()),
            rrc,
        )?;
        let sh = whole(HT_SERVER_HELLO, &sh_body)?;
        self.transcript.push(&sh);
        let mut sched = Schedule::with_psk(
            alg,
            accepted.as_ref().map(|a| a.psk.as_bytes()),
            shared.as_bytes(),
        )?;
        let (c_hs, s_hs) = sched.handshake_secrets(&self.transcript.current()?)?;
        keylog::emit(
            self.cfg.key_log.as_ref(),
            &view.random,
            &[
                (keylog::CLIENT_HANDSHAKE, c_hs.as_bytes()),
                (keylog::SERVER_HANDSHAKE, s_hs.as_bytes()),
            ],
        );
        if let (Some(limit), Some(a)) = (early_limit, accepted.as_ref()) {
            // Epoch 1 receive keys, installed before epochs 2 and 3 (they only increase).
            let secret = dtls13_psk::early_traffic_secret(alg, a.psk.as_bytes(), ch)?;
            keylog::emit(
                self.cfg.key_log.as_ref(),
                &view.random,
                &[(keylog::CLIENT_EARLY, secret.as_bytes())],
            );
            self.conn.link.install_rx(1, suite, secret.as_bytes())?;
            self.conn.early_budget = Some((0, u64::from(limit)));
            self.early_accepted = true;
        }

        let mut messages: Vec<(u8, Vec<u8>, u64)> = alloc::vec![(HT_SERVER_HELLO, sh_body, 0)];
        let mut ee = Writer::new();
        ee.vec16(|w| {
            if self.early_accepted {
                put_ext(w, ext::EARLY_DATA, |_| Ok(()))?;
            }
            if let Some(p) = &choice.alpn {
                put_ext(w, ext::ALPN, |w| {
                    w.vec16(|w| {
                        w.vec8(|w| {
                            w.bytes(p);
                            Ok(())
                        })
                    })
                })?;
            }
            if let (Some(_), Some(own)) = (choice.record_limit, self.cfg.record_size_limit) {
                put_ext(w, ext::RECORD_SIZE_LIMIT, |w| {
                    w.u16(own);
                    Ok(())
                })?;
            }
            if let Some((_, answer)) = &choice.srtp {
                put_ext(w, ext::USE_SRTP, |w| {
                    w.bytes(answer);
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        let mut push = |t: &mut TranscriptBuf, typ: u8, body: Vec<u8>| -> Result<()> {
            t.push(&whole(typ, &body)?);
            messages.push((typ, body, 2));
            Ok(())
        };
        push(&mut self.transcript, HT_ENCRYPTED_EXTENSIONS, ee.into_vec())?;
        // A PSK handshake has no Certificate, CertificateVerify or CertificateRequest (RFC 9846 appendix F.1 and
        // section 4.4.2 paragraph 6); a client certificate is asked for here unless the caller asked later.
        // RFC 9973 section 5.2: with a certificate beside an external PSK all three are sent as usual.
        let ask = by_certificate
            && self
                .client_auth
                .as_ref()
                .is_some_and(|a| !a.config.post_handshake_only);
        if ask {
            let cr = {
                let a = self.client_auth.as_mut().ok_or(Error::Invalid("auth"))?;
                let (extra, asked) = a.request_extensions()?;
                self.asked = asked;
                dtls13_auth::certificate_request_body(&[], &a.config, &extra)?
            };
            push(&mut self.transcript, HT_CERTIFICATE_REQUEST, cr)?;
        }
        if by_certificate {
            push(
                &mut self.transcript,
                HT_CERTIFICATE,
                certificate_body(&[], &self.cfg.certificate_chain)?,
            )?;
            let content = certificate_verify_content(true, &self.transcript.current()?);
            let sig = self
                .signer
                .sign(&content)
                .map_err(|_| Error::Alert(Alert::InternalError))?;
            let mut cv = Writer::new();
            cv.u16(self.signer.scheme().0);
            cv.vec16(|w| {
                w.bytes(&sig);
                Ok(())
            })?;
            push(&mut self.transcript, HT_CERTIFICATE_VERIFY, cv.into_vec())?;
        }
        let verify = sched.finished(s_hs.as_bytes(), &self.transcript.current()?)?;
        push(&mut self.transcript, HT_FINISHED, verify)?;
        let th = self.transcript.current()?;
        let (c_ap, s_ap) = sched.application_secrets(&th)?;
        let exporter = sched.exporter_secret(&th)?;
        keylog::emit(
            self.cfg.key_log.as_ref(),
            &view.random,
            &[
                (keylog::CLIENT_APPLICATION, c_ap.as_bytes()),
                (keylog::SERVER_APPLICATION, s_ap.as_bytes()),
                (keylog::EXPORTER, exporter.as_bytes()),
            ],
        );
        self.conn.exporter_secret = Some(exporter);

        self.conn.link.install_tx(2, suite, s_hs.as_bytes())?;
        self.conn.link.install_rx(2, suite, c_hs.as_bytes())?;
        self.conn.install_application(s_ap, c_ap)?;
        self.conn.link.active_tx = 2;
        if let Some((own, theirs)) = cid {
            // Our records carry the client's connection ID, and the client's carry ours, from epoch 2 on (the flight
            // below is sealed with it).
            self.conn.negotiate_cid(own, theirs)?;
            if rrc {
                self.conn.enable_rrc(self.cfg.rrc_timer_ms);
            }
        }
        // Before the flight is cut into records.
        if let (Some(peer), Some(own)) = (choice.record_limit, self.cfg.record_size_limit) {
            self.conn.link.set_record_limits(own, peer)?;
        }
        self.conn.link.start_flight(Kind::Main, messages, now)?;
        self.group = key_share.is_some().then_some(NamedGroup(choice.group));
        self.alpn.clone_from(&choice.alpn);
        self.srtp = choice.srtp.as_ref().map(|(n, _)| n.clone());
        self.psk_used = accepted.is_some();
        self.cert_with_psk = cert_with_psk;
        self.resumed_client = accepted.as_ref().and_then(|a| a.client);
        // An external PSK standing alone, which no certificate authentication may follow.
        self.psk_external = !cert_with_psk
            && accepted
                .as_ref()
                .is_some_and(|a| a.kind == crate::resume::PskKind::External);
        self.client_hs = Some(c_hs);
        self.schedule = Some(sched);
        self.st = if ask {
            St::WaitClientCertificate
        } else {
            St::WaitFinished
        };
        Ok(())
    }

    fn process(&mut self, now: u64, datagram: &[u8]) -> Result<()> {
        self.conn.link.begin_datagram(datagram.len());
        let mut duplicate = false;
        let mut handshake_seen = false;
        let mut overtaken = false;
        let mut rest = datagram;
        while !rest.is_empty() {
            let (got, used) = self.conn.link.receive_record(now, rest)?;
            rest = &rest[used..];
            duplicate |= got.duplicate;
            handshake_seen |= got.duplicate;
            for item in got.items {
                if matches!(item, Rx::Handshake { .. }) {
                    handshake_seen = true;
                }
                // Application data under the application keys while the client's Finished is still missing.
                overtaken |= matches!(item, Rx::Data { epoch, .. } if epoch >= 3);
                if let Some((msg, epoch)) = self.conn.dispatch(now, item)? {
                    self.on_message(now, &msg, epoch)?;
                }
                if self.is_closed() {
                    return Ok(());
                }
            }
        }
        self.conn.link.end_datagram(now);
        if self.conn.phase == Phase::Established
            && handshake_seen
            && self.conn.link.pending_acks() > 0
        {
            self.conn.link.request_ack();
        }
        let awaiting_finished = matches!(
            self.st,
            St::WaitClientCertificate | St::WaitClientCertificateVerify | St::WaitFinished
        );
        if duplicate && awaiting_finished {
            self.conn.link.retransmit_main(now)?;
        }
        // RFC 9147 section 5.8.1 paragraph 10: that data is evidence of loss. The flight goes again at once, with an ACK
        // (empty, or of the part of the client's flight that arrived) so that the client does not wait for its timer.
        if overtaken && awaiting_finished && self.conn.link.shortcut_main(now)? {
            self.conn.link.request_ack();
        }
        self.conn.after_receive(now)
    }

    fn on_message(&mut self, now: u64, msg: &Message, epoch: u64) -> Result<()> {
        if epoch != 2 {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        match (self.st, msg.msg_type) {
            (St::WaitClientCertificate, HT_CERTIFICATE) => self.on_client_certificate(msg),
            (St::WaitClientCertificateVerify, HT_CERTIFICATE_VERIFY) => {
                self.on_client_certificate_verify(msg)
            }
            (St::WaitFinished, HT_FINISHED) => self.on_client_finished(now, msg),
            _ => Err(Error::Alert(Alert::UnexpectedMessage)),
        }
    }

    /// The client's Certificate (RFC 9846 section 4.5.1): a chain to be proved by a CertificateVerify, or empty, which
    /// the policy of [`ClientAuthConfig::mode`] accepts or answers with `certificate_required`.
    fn on_client_certificate(&mut self, msg: &Message) -> Result<()> {
        let state = self
            .client_auth
            .as_mut()
            .ok_or(Error::Alert(Alert::InternalError))?;
        let chain =
            dtls13_auth::read_client_certificate(&[], &msg.body, state.config.mode, &self.asked)?;
        if let Some(chain) = &chain {
            state.judge_entries(chain)?;
        }
        self.transcript.push(&whole(HT_CERTIFICATE, &msg.body)?);
        match chain {
            Some((chain, entries)) => {
                self.client_chain = chain;
                self.client_entries = entries;
                self.st = St::WaitClientCertificateVerify;
            }
            None => self.st = St::WaitFinished,
        }
        Ok(())
    }

    /// The client's CertificateVerify (RFC 9846 section 4.5.2) over the context through its Certificate, judged by the
    /// caller's Authenticator.
    fn on_client_certificate_verify(&mut self, msg: &Message) -> Result<()> {
        let th = self.transcript.snapshot()?;
        let chain = self.client_chain.clone();
        let state = self
            .client_auth
            .as_mut()
            .ok_or(Error::Alert(Alert::InternalError))?;
        self.client_scheme_pending = Some(state.judge(&th, &chain, &msg.body)?);
        self.transcript
            .push(&whole(HT_CERTIFICATE_VERIFY, &msg.body)?);
        self.st = St::WaitFinished;
        Ok(())
    }

    fn on_client_finished(&mut self, now: u64, msg: &Message) -> Result<()> {
        let expected = {
            let sched = self
                .schedule
                .as_ref()
                .ok_or(Error::Alert(Alert::InternalError))?;
            let c_hs = self
                .client_hs
                .as_ref()
                .ok_or(Error::Alert(Alert::InternalError))?;
            sched.finished(c_hs.as_bytes(), &self.transcript.current()?)?
        };
        if !ct::eq(&expected, &msg.body) {
            return Err(Error::Alert(Alert::DecryptError));
        }
        // What the CertificateVerify proved counts now that the Finished confirmed the handshake.
        if let Some(s) = self.client_scheme_pending.take() {
            self.client_scheme = Some(s);
        } else {
            self.client_chain.clear();
        }
        self.transcript.push(&whole(HT_FINISHED, &msg.body)?);
        self.conn.base_transcript = Some(self.transcript.snapshot()?);
        self.conn.pha_server = self.client_auth.take().map(PhaServer::new);
        // The client that authenticated now, else the one the resumed session recorded.
        let client = self
            .client_scheme
            .and_then(|_| client_hash(&self.client_chain))
            .or(self.resumed_client);
        // Tickets (RFC 9846 section 4.7.1): the resumption secret covers `ClientHello..client Finished`.
        let mut tickets = Vec::new();
        if let (Some(mut sched), Some(p), Some(suite)) =
            (self.schedule.take(), self.psk.as_mut(), self.conn.suite)
        {
            let res = sched.resumption_secret(&self.transcript.current()?)?;
            tickets = p.tickets(
                res.as_bytes(),
                alg_of(suite),
                CipherSuite(suite.code()),
                self.alpn.as_deref(),
                self.psk_modes,
                client,
            )?;
        }
        // The client's flight answers ours: the implicit acknowledgement (RFC 9147 section 7.2).
        self.conn.link.implicit_ack_main(now);
        self.conn.link.set_amplification_limit(false, 0);
        self.conn.link.active_tx = 3;
        self.conn.establish();
        // The ACK of the final client flight is sent by `process` (the record of the Finished is on the list).
        self.conn.link.retire_tx_before_when_idle(3);
        self.hold_until = Some(now.saturating_add(self.cfg.timer.hold_ms));
        self.client_hs = None;
        self.st = St::Established;
        for body in tickets {
            let epoch = self.conn.link.active_tx;
            self.conn.link.start_flight(
                Kind::Ticket,
                alloc::vec![(HT_NEW_SESSION_TICKET, body, epoch)],
                now,
            )?;
        }
        Ok(())
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete; `Error::TooLong` when it does not fit one datagram.
    pub fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        self.conn.send_application_data(now_ms, data)
    }

    /// Starts a `KeyUpdate` (RFC 9147 section 8).
    ///
    /// # Errors
    ///
    /// As [`crate::dtls13_client::Client::key_update`].
    pub fn key_update(&mut self, now_ms: u64, request_peer: bool) -> Result<()> {
        self.conn.key_update(now_ms, request_peer)
    }

    /// Sends a `NewSessionTicket` in epoch 3 (or the current one): several may be outstanding (RFC 9147 section
    /// 5.8.4 paragraph 4). Nothing here makes the ticket resumable: the crate has no DTLS 1.3 PSK path yet.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or for an empty ticket.
    pub fn send_new_session_ticket(
        &mut self,
        now_ms: u64,
        lifetime: u32,
        age_add: u32,
        nonce: &[u8],
        ticket: &[u8],
    ) -> Result<()> {
        if self.conn.phase != Phase::Established {
            return Err(Error::Invalid("ticket before the handshake is complete"));
        }
        if ticket.is_empty() {
            return Err(Error::Invalid("empty ticket"));
        }
        let mut w = Writer::new();
        w.u32(lifetime);
        w.u32(age_add);
        w.vec8(|w| {
            w.bytes(nonce);
            Ok(())
        })?;
        w.vec16(|w| {
            w.bytes(ticket);
            Ok(())
        })?;
        w.vec16(|_| Ok(()))?;
        let epoch = self.conn.link.active_tx;
        self.conn.link.start_flight(
            Kind::Ticket,
            alloc::vec![(HT_NEW_SESSION_TICKET, w.into_vec(), epoch)],
            now_ms,
        )?;
        Ok(())
    }

    /// Closes: queues a `close_notify`.
    ///
    /// # Errors
    ///
    /// When the association is already over or closing.
    pub fn close(&mut self) -> Result<()> {
        self.conn.close()
    }
}
