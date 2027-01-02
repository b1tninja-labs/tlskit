//! A dual-stack DTLS 1.2 / 1.3 client and server (RFC 9147 section 5.2 paragraph 8: "A dual-stack DTLS 1.2 / DTLS 1.3
//! client MUST, however, be prepared to interact with a DTLS 1.2 server"), the datagram counterpart of the combined
//! [`crate::tls::Client`] and [`crate::tls::Server`].
//!
//! # The client
//!
//! [`Client`] sends one ClientHello that both protocols can answer: `legacy_version` {254,253}, `supported_versions`
//! listing DTLS 1.3 (0xfefc) and DTLS 1.2 (0xfefd), the DTLS 1.3 suites and key share beside the DTLS 1.2 suites and
//! extensions (RFC 9147 section 5.3). A **ServerHello or HelloRetryRequest** decides which engine takes over:
//!
//! * one that names 0xfefc in `supported_versions`: the DTLS 1.3 client carries on;
//! * a ServerHello without it: the server speaks DTLS 1.2, and the DTLS 1.2 client **adopts the ClientHello already
//!   sent** (its transcript starts with exactly the octets the server saw). The downgrade sentinel in the server's
//!   random is enforced (RFC 9147 section 5.3, `random`): a DTLS 1.2 ServerHello that carries it ends the handshake.
//!
//! A **`HelloVerifyRequest` decides nothing**, because anyone can send one. The client answers it with the DTLS 1.2
//! ClientHello that carries the cookie (RFC 6347 section 4.2.1), keeps the DTLS 1.3 handshake beside it (both
//! retransmit, their records numbered by one counter), and still takes a DTLS 1.3 ServerHello or HelloRetryRequest.
//! The `message_seq` of a DTLS 1.2 ServerHello says which ClientHello it answers (section 4.2.2), so the transcript is
//! that one, whatever cookie was sent last.
//!
//! The limit of that: a DTLS 1.3 server that receives the ClientHello with the cookie in `legacy_cookie` MUST abort
//! with `illegal_parameter` (RFC 9147 section 5.3; section 5.1 paragraph 4 of the same document says the field is
//! ignored). [`crate::dtls13_server::Server`] ignores it while it keeps no state, as it does anything an unproven
//! address sends, and aborts once it has state (no cookie exchange). Against a server that aborts, a forged
//! `HelloVerifyRequest` still ends the handshake.
//!
//! Only a well-formed message of epoch 0 counts: a ServerHello at `message_seq` 0 (or, after the cookie exchange
//! began, that of a ClientHello sent), or a `HelloVerifyRequest`. A protected record or a later piece of a DTLS 1.2
//! flight that overtakes it is kept (at most sixteen datagrams before and sixteen after a `HelloVerifyRequest`) and
//! given to the chosen engine after it, and anything no server sends before its first answer is discarded, so a forged
//! datagram of that kind neither ends nor commits the handshake. A forged **ServerHello** that is well formed still
//! does: the version is chosen on an unprotected message. The Authenticator and the client credentials the caller gave
//! go to whichever engine runs.
//!
//! # Paths
//!
//! Both types have the Connection ID and return routability calls of the single-version engines (RFC 9146 section 6,
//! RFC 9853), in whichever version was chosen; [`crate::dtls13_assoc::PeerAddress`] drives them, and an
//! [`crate::dtls13_assoc::AssociationTable`] routes a server that chose DTLS 1.3 by its Connection ID.
//!
//! # The server
//!
//! [`Server`] holds a [`crate::dtls13_server::Server`] and a [`crate::dtls_server::Server`], either of which may be
//! absent, and chooses from the first ClientHello it can read whole (fragments are reassembled, bounded): a ClientHello
//! that lists 0xfefc in `supported_versions` goes to DTLS 1.3 when the server has it, anything else to DTLS 1.2 when the
//! server has that (a client without `supported_versions` is a DTLS 1.2 client). Both engines are stateless until a
//! ClientHello arrives, so the buffered datagrams are replayed to the chosen one and nothing is lost. It implements
//! [`crate::dtls13_assoc::Peer`], so a caller-side [`crate::dtls13_assoc::AssociationTable`] can hold it.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::auth::{Authenticator, ClientCredential, ServerAuth, Verdict as AuthVerdict};
use crate::dtls::{self, Client as Client12};
use crate::dtls_cookie::HelloVerifyRequest;
use crate::dtls_frag::{Accepted, Fragment, Limits, Reassembler};
use crate::dtls_server::Server as Server12;
use crate::dtls13::{ContentType13, Record13, split_datagram};
use crate::dtls13_client::{Client as Client13, Config as Config13, V12Offer};
use crate::dtls13_handshake::PathOutcome;
use crate::dtls13_server::{Server as Server13, Signer};
use crate::error::{Alert, Error, Result};
use crate::srtp;
use crate::tls::Random;
use crate::tls12::Offered;
use crate::tls13_msg::{self, ext};

/// How many datagrams are kept before the version is known.
const HOLD: usize = 16;
/// The largest ClientHello the server reassembles to choose the version.
const HELLO_LIMIT: usize = 1 << 14;

/// The protocol a dual-stack association runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// DTLS 1.2 (RFC 6347 and the updates).
    Dtls12,
    /// DTLS 1.3 (RFC 9147).
    Dtls13,
}

/// What a dual-stack engine reports.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The handshake is complete, in this version.
    HandshakeComplete {
        /// The version that was negotiated.
        version: Version,
    },
    /// One application data record from the peer.
    ApplicationData(Vec<u8>),
    /// The peer sent a fatal alert: the association is over.
    Alert(Alert),
    /// The peer's `close_notify` arrived.
    Closed,
    /// Any other event of a DTLS 1.3 association (tickets, key updates, early data, authentication), and the outcome of
    /// a return routability check (`PathValidation`) in either version.
    Dtls13(crate::dtls13_handshake::Event),
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HandshakeComplete { version } => f
                .debug_struct("HandshakeComplete")
                .field("version", version)
                .finish(),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::Alert(a) => f.debug_tuple("Alert").field(a).finish(),
            Self::Closed => f.write_str("Closed"),
            Self::Dtls13(e) => f.debug_tuple("Dtls13").field(e).finish(),
        }
    }
}

fn from13(e: crate::dtls13_handshake::Event) -> Event {
    use crate::dtls13_handshake::Event as E;
    match e {
        E::HandshakeComplete => Event::HandshakeComplete {
            version: Version::Dtls13,
        },
        E::ApplicationData(d) => Event::ApplicationData(d),
        E::Alert(a) => Event::Alert(a),
        E::Closed => Event::Closed,
        other => Event::Dtls13(other),
    }
}

fn from12(e: dtls::Event) -> Event {
    match e {
        dtls::Event::HandshakeComplete => Event::HandshakeComplete {
            version: Version::Dtls12,
        },
        dtls::Event::ApplicationData(d) => Event::ApplicationData(d),
        dtls::Event::Alert(a) => Event::Alert(a),
        dtls::Event::Closed => Event::Closed,
        // One event for the check in either version.
        dtls::Event::PathValidation(o) => {
            Event::Dtls13(crate::dtls13_handshake::Event::PathValidation(o))
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The client.

/// What the dual-stack client offers: the DTLS 1.3 settings and the DTLS 1.2 ones. The DTLS 1.2 `session_id` must be
/// empty and no CBC suite may be listed (the DTLS record layer is AEAD only).
/// The one ClientHello carries one `use_srtp`, one `record_size_limit` and one `connection_id`: that of `v13`, else that
/// of `v12`. It carries `rrc` when either sets it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// The DTLS 1.3 client's configuration (its `v12` field is set by [`Client::new`]).
    pub v13: Config13,
    /// The DTLS 1.2 client's configuration (its `tls.tls13_capable` is set by [`Client::new`]).
    pub v12: dtls::Config,
}

impl Config {
    /// The DTLS 1.3 and DTLS 1.2 settings of one dual-stack client.
    #[must_use]
    pub fn new(v13: Config13, v12: dtls::Config) -> Self {
        Self { v13, v12 }
    }
}

impl Config {
    crate::setters! {
        with_v13 => v13: Config13,
        with_v12 => v12: dtls::Config,
    }
}

enum Which<A: Authenticator> {
    /// The ClientHello is out and no answer has said which version the server speaks.
    Probe(Box<Probe<A>>),
    V13(Box<Client13<A>>),
    V12(Box<Client12<A>>),
    /// Only while the engine of the answered version is being built.
    Switching,
}

struct Probe<A: Authenticator> {
    c13: Client13<A>,
    cfg12: dtls::Config,
    /// Taken by the DTLS 1.2 engine when it is built.
    rng12: Option<Box<dyn crate::tls12::Random + Send>>,
    /// The DTLS 1.2 side of a cookie exchange, from the first `HelloVerifyRequest` until a ServerHello decides.
    c12: Option<Box<Client12<NoAuth>>>,
    /// The cookie of the DTLS 1.2 ClientHello sent at each `message_seq` (0: none).
    cookies: Vec<Vec<u8>>,
    reassembly: Reassembler,
    held: Vec<Vec<u8>>,
    /// What was held when the first `HelloVerifyRequest` arrived: a DTLS 1.2 server sends nothing before it.
    early: Vec<Vec<u8>>,
    started: u64,
}

/// The Authenticator of the DTLS 1.2 engine before a ServerHello has chosen it: it sees only `HelloVerifyRequest`s, so
/// it is never asked, and refuses if it is. The caller's takes its place with the ServerHello.
struct NoAuth;

impl Authenticator for NoAuth {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> AuthVerdict {
        AuthVerdict::Reject(Alert::InternalError)
    }
}

impl<A: Authenticator> Probe<A> {
    /// The DTLS 1.2 engine, built from the ClientHello on the wire the first time it is wanted.
    fn engine12(&mut self) -> Result<Box<Client12<NoAuth>>> {
        if let Some(c) = self.c12.take() {
            return Ok(c);
        }
        let rng = self
            .rng12
            .take()
            .ok_or(Error::Invalid("the DTLS 1.2 configuration was refused"))?;
        let hello = self.c13.first_hello_tls_form()?;
        // The list of the hello that is on the wire: the engine refuses an answer that is not one of its names.
        let alpn = offered_alpn(&hello)?;
        let offered = Offered {
            extended_master_secret: true,
            status_request: false,
            extensions: alpn.iter().map(|_| ext::ALPN).collect(),
            alpn,
        };
        let mut c = Client12::continue_after_client_hello(
            self.cfg12.clone(),
            offered,
            rng,
            NoAuth,
            self.started,
            &hello,
        )?;
        // The ClientHello is already on the wire: what the engine queued for it is a repeat.
        let _ = c.take_datagrams();
        Ok(Box::new(c))
    }
}

/// The records of `datagram` that hold a piece of a `HelloVerifyRequest`: all the DTLS 1.2 engine is shown of it while
/// DTLS 1.3 is still possible.
fn hello_verify_records(mut datagram: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(&[hi, lo]) = datagram.get(11..13) {
        let n = 13 + usize::from(u16::from_be_bytes([hi, lo]));
        let Some((record, rest)) = datagram.split_at_checked(n) else {
            break;
        };
        if has_fragment(record, 3) {
            out.extend_from_slice(record);
        }
        datagram = rest;
    }
    out
}

/// The sans-I/O dual-stack client. See the module documentation.
pub struct Client<A: Authenticator> {
    which: Which<A>,
    events: VecDeque<Event>,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.which {
            Which::Probe(_) | Which::Switching => f.write_str("dtls_dual::Client(probing)"),
            Which::V13(c) => write!(f, "dtls_dual::Client({c:?})"),
            Which::V12(c) => write!(f, "dtls_dual::Client({c:?})"),
        }
    }
}

/// What a datagram that arrives before the version is known says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// A DTLS 1.3 ServerHello or HelloRetryRequest.
    V13,
    /// A DTLS 1.2 ServerHello at this `message_seq`.
    V12(u16),
    /// A HelloVerifyRequest: it is answered and decides nothing.
    HelloVerify,
    /// Nothing yet, but a server can have sent it: hold it for the engine.
    Wait,
    /// No server sends this before its first answer.
    Discard,
}

/// Reassembles a fragmented ServerHello or HelloVerifyRequest at `message_seq` 0.
fn probe_reassembler() -> Result<Reassembler> {
    Reassembler::new(Limits {
        max_message_len: HELLO_LIMIT,
        max_buffered_bytes: HELLO_LIMIT,
        max_future_messages: 1,
    })
}

/// Whether a plaintext handshake record of `datagram` holds a fragment of message type `t`.
fn has_fragment(datagram: &[u8], t: u8) -> bool {
    split_datagram(datagram, 0).any(|rec| match rec {
        Ok(Record13::Plaintext(p)) if p.content_type == ContentType13::Handshake => {
            Fragment::parse_all(p.fragment).is_ok_and(|fs| fs.iter().any(|f| f.msg_type == t))
        }
        _ => false,
    })
}

/// Starts the probe's reassembly again, and lets go of the held pieces of the ServerHello it had been given.
fn start_again(reasm: &mut Reassembler, held: &mut Vec<Vec<u8>>) {
    if let Ok(fresh) = probe_reassembler() {
        *reasm = fresh;
    }
    held.retain(|d| !has_fragment(d, 2));
}

/// What one datagram says before the version is known. Nothing in it is authenticated, so it ends and decides nothing
/// unless it is a well-formed first answer, and anything no server sends at that point is discarded (RFC 6347 section
/// 4.1.2.7, RFC 9147 section 4.5.2): a record that is neither protected, an ACK nor a handshake record of epoch 0, and
/// a message other than a ServerHello or HelloVerifyRequest at `message_seq` 0 or a later piece of a DTLS 1.2 flight.
/// A protected record or a piece of a flight may overtake the ServerHello: it is held and decides nothing.
/// `max_seq` is the highest `message_seq` of a ClientHello sent: 0 until a cookie was answered.
fn classify_server(
    datagram: &[u8],
    reasm: &mut Reassembler,
    held: &mut Vec<Vec<u8>>,
    max_seq: u16,
) -> Verdict {
    let mut junk = false;
    for rec in split_datagram(datagram, 0) {
        // A record that cannot be framed here may be one protected under a Connection ID: the engines judge it.
        let Ok(Record13::Plaintext(p)) = rec else {
            continue;
        };
        if p.content_type == ContentType13::Ack {
            continue;
        }
        let frags = match Fragment::parse_all(p.fragment) {
            Ok(f) if p.content_type == ContentType13::Handshake && p.epoch == 0 => f,
            _ => {
                junk = true;
                continue;
            }
        };
        for f in frags {
            match f.msg_type {
                2 | 3 if f.message_seq <= max_seq => {
                    // A whole message needs no buffer, so an earlier forged piece cannot stand in its way.
                    let whole = f.body.len() == f.length as usize;
                    let message = if whole {
                        Some((f.msg_type, f.body.to_vec()))
                    } else {
                        let at0 = Fragment {
                            message_seq: 0,
                            ..f
                        };
                        let mut got = reasm.accept(&at0);
                        if got.is_err() {
                            // It disagrees with what is buffered, and either may be the forged one.
                            start_again(reasm, held);
                            got = reasm.accept(&at0);
                        }
                        junk |= !matches!(got, Ok(Accepted::Buffered));
                        reasm.pop().map(|m| (m.msg_type, m.body))
                    };
                    let Some((msg_type, body)) = message else {
                        continue;
                    };
                    match first_answer(msg_type, &body, f.message_seq) {
                        Some(v) => return v,
                        None => junk = true,
                    }
                    if !whole {
                        start_again(reasm, held);
                    }
                }
                // Certificate to ServerHelloDone and CertificateStatus follow the ServerHello, so never at 0.
                11..=14 | 22 if f.message_seq > 0 => {}
                _ => junk = true,
            }
        }
    }
    if junk {
        Verdict::Discard
    } else {
        Verdict::Wait
    }
}

/// The verdict of a whole first message, `None` when it does not decode. DTLS 1.3 names 0xfefc in the
/// `supported_versions` of its ServerHello and HelloRetryRequest; a DTLS 1.2 ServerHello has no such extension (and may
/// have no extension block at all).
fn first_answer(msg_type: u8, body: &[u8], message_seq: u16) -> Option<Verdict> {
    if msg_type == 3 {
        return HelloVerifyRequest::parse(body)
            .ok()
            .map(|_| Verdict::HelloVerify);
    }
    let v13 = tls13_msg::parse_server_hello(body).is_ok_and(|sh| {
        sh.extensions
            .iter()
            .any(|e| e.typ == ext::SUPPORTED_VERSIONS && e.data == [0xFE, 0xFC])
    });
    if v13 {
        // The DTLS 1.3 client has sent its first ClientHello only, so its server's first message is number 0.
        return (message_seq == 0).then_some(Verdict::V13);
    }
    crate::tls12_msg::decode_server_hello(body)
        .ok()
        .map(|_| Verdict::V12(message_seq))
}

impl<A: Authenticator> Client<A> {
    /// Starts an association at `now_ms` and queues the dual ClientHello (read it with [`Client::poll_transmit`]).
    /// `rng13` and `rng12` are the randomness of the two engines (only the one that runs is drawn from after the
    /// ClientHello).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a configuration the DTLS 1.3 engine refuses, a non-empty DTLS 1.2 `session_id` or a failing
    /// random source. A DTLS 1.2 configuration that engine refuses is found when the server turns out to speak DTLS 1.2.
    pub fn new(
        config: Config,
        rng13: Box<dyn Random + Send>,
        rng12: Box<dyn crate::tls12::Random + Send>,
        auth: A,
        now_ms: u64,
    ) -> Result<Self> {
        let Config { mut v13, mut v12 } = config;
        if !v12.tls.session_id.is_empty() {
            return Err(Error::Invalid(
                "a dual-stack ClientHello carries no DTLS 1.2 session id",
            ));
        }
        // One ClientHello, so one `use_srtp`: the DTLS 1.3 setting, else the DTLS 1.2 one.
        if v13.use_srtp.is_none() {
            v13.use_srtp.clone_from(&v12.use_srtp);
        }
        // One `record_size_limit` for the one hello, as for `use_srtp`.
        v13.record_size_limit = v13.record_size_limit.or(v12.tls.record_size_limit);
        v12.tls.record_size_limit = v13.record_size_limit;
        v13.v12 = Some(V12Offer {
            cipher_suites: v12.tls.cipher_suites.iter().map(|s| s.0).collect(),
            groups: v12.tls.groups.iter().map(|g| g.0).collect(),
            signature_schemes: v12.tls.signature_schemes.iter().map(|s| s.0).collect(),
        });
        // One `connection_id` and one `rrc` (RFC 9146 section 3, RFC 9853 section 3) in the one hello, so one setting of
        // each for the two engines: the DTLS 1.3 connection ID, else the DTLS 1.2 one; `rrc` when either asks.
        v13.connection_id = v13.connection_id.or_else(|| v12.connection_id.clone());
        v12.connection_id.clone_from(&v13.connection_id);
        v13.rrc |= v12.rrc;
        v12.rrc = v13.rrc;
        // One association, so one lifetime: the shorter of the two that are set, whichever version answers.
        let lifetime = [
            v13.timer.handshake_lifetime_ms,
            v12.timer.handshake_lifetime_ms,
        ]
        .into_iter()
        .flatten()
        .min();
        v13.timer.handshake_lifetime_ms = lifetime;
        v12.timer.handshake_lifetime_ms = lifetime;
        // The engine enforces the downgrade sentinel of a DTLS 1.3 capable client (RFC 9147 section 5.3, `random`).
        v12.tls.tls13_capable = true;
        let c13 = Client13::new(v13, rng13, auth, now_ms)?;
        let reassembly = probe_reassembler()?;
        Ok(Self {
            which: Which::Probe(Box::new(Probe {
                c13,
                cfg12: v12,
                rng12: Some(rng12),
                c12: None,
                cookies: alloc::vec![Vec::new()],
                reassembly,
                held: Vec::new(),
                early: Vec::new(),
                started: now_ms,
            })),
            events: VecDeque::new(),
        })
    }

    /// The version of the association, once the server's first answer has said.
    #[must_use]
    pub const fn version(&self) -> Option<Version> {
        match &self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(_) => Some(Version::Dtls13),
            Which::V12(_) => Some(Version::Dtls12),
        }
    }

    /// Gives the credentials an engine may answer a `CertificateRequest` with (see
    /// [`crate::dtls13_client::Client::set_client_credentials`] and [`crate::dtls::Client::set_client_credentials`]).
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        match &mut self.which {
            Which::Probe(p) => p.c13.set_client_credentials(credentials),
            Which::Switching => {}
            Which::V13(c) => c.set_client_credentials(credentials),
            Which::V12(c) => c.set_client_credentials(credentials),
        }
    }

    /// The application protocol the server selected in ALPN, once known.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        match &self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.alpn_protocol().map(<[u8]>::to_vec),
            Which::V12(c) => c.alpn_protocol(),
        }
    }

    /// The SRTP protection profile and MKI agreed, once known (RFC 5764).
    #[must_use]
    pub fn use_srtp(&self) -> Option<&srtp::Negotiated> {
        match &self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.use_srtp(),
            Which::V12(c) => c.use_srtp(),
        }
    }

    /// The SRTP master keys and salts (RFC 5764 section 4.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `use_srtp` was not negotiated, else the engine's.
    pub fn srtp_keying_material(&self) -> Result<srtp::KeyingMaterial> {
        match &self.which {
            Which::Probe(_) | Which::Switching => {
                Err(Error::Invalid("the handshake is not complete"))
            }
            Which::V13(c) => c.srtp_keying_material(),
            Which::V12(c) => c.srtp_keying_material(),
        }
    }

    /// The keying material exporter of whichever version the association settled on: RFC 9846 section 7.5 for DTLS
    /// 1.3, where an absent context is the empty one, and RFC 5705 for DTLS 1.2.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete; the errors of the engine's exporter, including
    /// [`Error::Unsupported`] for a DTLS 1.2 association without the extended main secret.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        match &self.which {
            Which::Probe(_) | Which::Switching => {
                Err(Error::Invalid("the handshake is not complete"))
            }
            Which::V13(c) => c.export_keying_material(label, context.unwrap_or(&[]), length),
            Which::V12(c) => c.export_keying_material(label, context, length),
        }
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.which {
            Which::Probe(_) | Which::Switching => false,
            Which::V13(c) => c.is_established(),
            Which::V12(c) => c.is_established(),
        }
    }

    /// True once the association is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.which {
            Which::Probe(p) => p.c12.is_none() && p.c13.is_closed(),
            Which::Switching => false,
            Which::V13(c) => c.is_closed(),
            Which::V12(c) => c.is_closed(),
        }
    }

    /// True when both sides exchanged `rrc`, and so `connection_id` (RFC 9853 section 3), in either version.
    #[must_use]
    pub fn rrc_negotiated(&self) -> bool {
        match &self.which {
            Which::Probe(_) | Which::Switching => false,
            Which::V13(c) => c.rrc_negotiated(),
            Which::V12(c) => c.rrc_negotiated(),
        }
    }

    /// Starts a return routability check at `now_ms` (RFC 9853 section 5), basic or `enhanced`, with the rules of
    /// [`crate::dtls13_client::Client::begin_path_validation`] and [`crate::dtls::Client::begin_path_validation`]. The
    /// outcome is `Event::Dtls13` with `PathValidation`, in either version.
    /// [`crate::dtls13_assoc::PeerAddress`] drives this type and keeps the address rule.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete, when `rrc` was not negotiated or a check is under way; the
    /// error of the random source.
    pub fn begin_path_validation(&mut self, now_ms: u64, enhanced: bool) -> Result<()> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => {
                Err(Error::Invalid("the handshake is not complete"))
            }
            Which::V13(c) => c.begin_path_validation(now_ms, enhanced),
            Which::V12(c) => c.begin_path_validation(now_ms, enhanced),
        }
    }

    /// The next datagram to send to the **new** address (a basic check's `path_challenge`).
    pub fn poll_path_probe(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.poll_path_probe(),
            Which::V12(c) => c.poll_path_probe(),
        }
    }

    /// The next datagram answering a `path_challenge`: it goes to the source address of the datagram that brought the
    /// challenge (RFC 9853 section 5.4).
    pub fn poll_path_response(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.poll_path_response(),
            Which::V12(c) => c.poll_path_response(),
        }
    }

    /// Whether the path a `path_challenge` arrives on is the preferred one (the default): `path_response`, otherwise
    /// `path_drop` (RFC 9853 section 5.2). Ignored until `rrc` is negotiated.
    pub fn set_current_path_preferred(&mut self, preferred: bool) {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => {}
            Which::V13(c) => c.set_current_path_preferred(preferred),
            Which::V12(c) => c.set_current_path_preferred(preferred),
        }
    }

    /// The Connection IDs of the association, `(own, peer)`, once `connection_id` was negotiated (RFC 9146 section 3,
    /// RFC 9147 section 9).
    #[must_use]
    pub fn connection_ids(&self) -> Option<(&[u8], &[u8])> {
        match &self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.connection_ids(),
            Which::V12(c) => c.connection_ids(),
        }
    }

    /// Whether the last datagram carried an authentic record newer than every one before it (RFC 9146 section 6).
    #[must_use]
    pub fn received_newest_record(&self) -> bool {
        match &self.which {
            Which::Probe(_) | Which::Switching => false,
            Which::V13(c) => c.received_newest_record(),
            Which::V12(c) => c.received_newest_record(),
        }
    }

    pub(crate) fn take_path_outcome(&mut self) -> Option<PathOutcome> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.take_path_outcome(),
            Which::V12(c) => c.take_path_outcome(),
        }
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            Which::Probe(p) => p
                .c13
                .poll_transmit()
                .or_else(|| p.c12.as_mut().and_then(|c| c.poll_transmit())),
            Which::Switching => None,
            Which::V13(c) => c.poll_transmit(),
            Which::V12(c) => c.poll_transmit(),
        }
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        if let Some(e) = self.events.pop_front() {
            return Some(e);
        }
        match &mut self.which {
            Which::Probe(_) | Which::Switching => None,
            Which::V13(c) => c.poll_event().map(from13),
            Which::V12(c) => c.poll_event().map(from12),
        }
    }

    /// When [`Client::handle_timeout`] must be called, if a timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        match &self.which {
            Which::Probe(p) => [
                p.c13.next_deadline(),
                p.c12.as_ref().and_then(|c| c.next_deadline()),
            ]
            .into_iter()
            .flatten()
            .min(),
            Which::Switching => None,
            Which::V13(c) => c.next_deadline(),
            Which::V12(c) => c.next_deadline(),
        }
    }

    /// The caller's clock reached [`Client::next_deadline`].
    ///
    /// # Errors
    ///
    /// The engine's: a flight's retransmission budget is spent.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        match &mut self.which {
            Which::Probe(p) => {
                let Some(c12) = p.c12.as_mut() else {
                    return p.c13.handle_timeout(now_ms);
                };
                c12.skip_epoch0_sequence_to(p.c13.epoch0_sequence())?;
                if let Err(e) = c12.handle_timeout(now_ms) {
                    self.give_up12();
                    return Err(e);
                }
                p.c13.skip_epoch0_sequence_to(c12.epoch0_sequence())?;
                // A spent DTLS 1.3 budget is not the association's end while the cookie exchange runs.
                let _ = p.c13.handle_timeout(now_ms);
                Ok(())
            }
            Which::Switching => Ok(()),
            Which::V13(c) => c.handle_timeout(now_ms),
            Which::V12(c) => c.handle_timeout(now_ms),
        }
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete; `Error::TooLong` when the data does not fit one datagram.
    pub fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => Err(Error::Invalid(
                "application data before the handshake is complete",
            )),
            Which::V13(c) => c.send_application_data(now_ms, data),
            Which::V12(c) => c.send_application_data(data),
        }
    }

    /// Closes the association with a `close_notify`.
    ///
    /// # Errors
    ///
    /// When the association is already over or the version is not known yet.
    pub fn close(&mut self) -> Result<()> {
        match &mut self.which {
            Which::Probe(_) | Which::Switching => {
                Err(Error::Invalid("the handshake has not begun"))
            }
            Which::V13(c) => c.close(),
            Which::V12(c) => c.close(),
        }
    }

    /// Consumes one received datagram. Until a ServerHello or HelloRetryRequest says which version the server speaks,
    /// a datagram is held when a server can have sent it ahead of that answer, and discarded otherwise; a
    /// `HelloVerifyRequest` is answered without deciding.
    ///
    /// # Errors
    ///
    /// The engine's: a protocol violation (fatal; the alert is queued) or a fatal alert from the server.
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let Which::Probe(p) = &mut self.which else {
            return match &mut self.which {
                Which::V13(c) => c.handle_datagram(now_ms, datagram),
                Which::V12(c) => c.handle_datagram(now_ms, datagram),
                Which::Probe(_) | Which::Switching => Ok(()),
            };
        };
        if p.c13.lifetime_expired(now_ms) || (p.c12.is_none() && p.c13.is_closed()) {
            let Some(c12) = p.c12.as_mut() else {
                return p.c13.handle_datagram(now_ms, datagram);
            };
            let r = c12.handle_datagram(now_ms, datagram);
            self.give_up12();
            return r;
        }
        let max_seq = u16::try_from(p.cookies.len().saturating_sub(1)).unwrap_or(u16::MAX);
        match classify_server(datagram, &mut p.reassembly, &mut p.held, max_seq) {
            Verdict::Discard => Ok(()),
            Verdict::Wait => {
                if p.held.len() < HOLD {
                    p.held.push(datagram.to_vec());
                }
                Ok(())
            }
            Verdict::HelloVerify => self.on_hello_verify(now_ms, datagram),
            // The DTLS 1.3 handshake gave up (its budget ran out during the cookie exchange).
            Verdict::V13 if p.c13.is_closed() => Ok(()),
            Verdict::V13 => self.choose13(now_ms, datagram),
            Verdict::V12(seq) => self.choose12(now_ms, seq, datagram),
        }
    }

    /// Answers a `HelloVerifyRequest` with the DTLS 1.2 engine, and leaves the version open.
    fn on_hello_verify(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let Which::Probe(p) = &mut self.which else {
            return Ok(());
        };
        let first = p.c12.is_none();
        let mut c12 = p.engine12()?;
        // The datagram that completed the request, then the pieces of it that were held: a forged piece among them
        // then arrives after the request it disagrees with.
        let mut pieces = Vec::from([hello_verify_records(datagram)]);
        p.held.retain(|d| {
            let piece = has_fragment(d, 3);
            if piece {
                pieces.push(hello_verify_records(d));
            }
            !piece
        });
        if first {
            p.early = core::mem::take(&mut p.held);
        }
        let mut result = c12.skip_epoch0_sequence_to(p.c13.epoch0_sequence());
        for d in &pieces {
            if result.is_err() {
                break;
            }
            result = c12.handle_datagram(now_ms, d);
        }
        if usize::from(c12.hello_seq()) >= p.cookies.len() {
            p.cookies.push(c12.cookie().to_vec());
        }
        p.c12 = Some(c12);
        if result.is_err() {
            self.give_up12();
        }
        result
    }

    /// The DTLS 1.2 engine failed during the cookie exchange: the association is its, with the alert it queued.
    fn give_up12(&mut self) {
        let Which::Probe(p) = core::mem::replace(&mut self.which, Which::Switching) else {
            return;
        };
        let Probe { c13, c12, .. } = *p;
        if let Some(c12) = c12 {
            let (auth, _, _) = c13.into_parts();
            self.which = Which::V12(Box::new(c12.with_auth(auth)));
        }
    }

    fn choose13(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let Which::Probe(p) = core::mem::replace(&mut self.which, Which::Switching) else {
            return Ok(());
        };
        let Probe {
            c13,
            c12,
            held,
            early,
            ..
        } = *p;
        let mut c = Box::new(c13);
        let numbered = c12.map_or(0, |c12| c12.epoch0_sequence());
        let mut r = c.skip_epoch0_sequence_to(numbered);
        // The answer first: what overtook it is read after it, as the engine would have read it in order.
        let later = early.iter().chain(&held).filter(|d| !has_fragment(d, 3));
        for d in core::iter::once(datagram).chain(later.map(Vec::as_slice)) {
            if r.is_err() {
                break;
            }
            r = c.handle_datagram(now_ms, d);
        }
        self.which = Which::V13(c);
        r
    }

    fn choose12(&mut self, now_ms: u64, seq: u16, datagram: &[u8]) -> Result<()> {
        let Which::Probe(p) = &mut self.which else {
            return Ok(());
        };
        let mut c12 = p.engine12()?;
        // The transcript is that of the ClientHello the ServerHello answers, by its number.
        let cookie = p.cookies.get(usize::from(seq)).cloned().unwrap_or_default();
        let adopted = c12
            .answered_hello(seq, &cookie)
            .and_then(|()| c12.skip_epoch0_sequence_to(p.c13.epoch0_sequence()));
        let Which::Probe(p) = core::mem::replace(&mut self.which, Which::Switching) else {
            return Ok(());
        };
        let Probe {
            c13, held, early, ..
        } = *p;
        let (auth, credentials, _policy) = c13.into_parts();
        let mut c = Box::new(c12.with_auth(auth));
        c.set_client_credentials(credentials);
        let mut r = adopted;
        // A ServerHello numbered 0 says the server never asked for a cookie, so what was held before a (forged)
        // request is its as well.
        let early = if seq == 0 { early } else { Vec::new() };
        for d in core::iter::once(datagram).chain(held.iter().chain(&early).map(Vec::as_slice)) {
            if r.is_err() {
                break;
            }
            r = c.handle_datagram(now_ms, d);
        }
        self.which = Which::V12(c);
        r
    }
}

/// The `extension_data` of the ALPN extension of a `ClientHello` body, when it carries one: the one extension a DTLS 1.2
/// server may answer that the DTLS 1.2 engine does not know as its own. A hello that cannot be read is an error, so an
/// answer is never left unchecked.
fn offered_alpn(hello_body: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut r = crate::wire::Reader::new(hello_body);
    r.u16()?;
    r.take(32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    let mut e = r.vec16()?;
    while !e.is_empty() {
        let t = e.u16()?;
        let data = e.vec16()?;
        if t == ext::ALPN {
            return Ok(Some(data.peek_rest().to_vec()));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------------------------
// The server.

enum SWhich<S: Signer> {
    Undecided(Box<Undecided<S>>),
    V13(Box<Server13<S>>),
    V12(Box<Server12>),
}

struct Undecided<S: Signer> {
    s13: Option<Server13<S>>,
    s12: Option<Server12>,
    reasm: Option<(u16, Reassembler)>,
    held: Vec<(u64, Vec<u8>)>,
}

/// The sans-I/O dual-stack server. See the module documentation.
pub struct Server<S: Signer> {
    which: SWhich<S>,
    events: VecDeque<Event>,
}

impl<S: Signer> core::fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.which {
            SWhich::Undecided(_) => f.write_str("dtls_dual::Server(undecided)"),
            SWhich::V13(s) => write!(f, "dtls_dual::Server({s:?})"),
            SWhich::V12(s) => write!(f, "dtls_dual::Server({s:?})"),
        }
    }
}

/// Whether a ClientHello body lists DTLS 1.3 in `supported_versions`.
fn offers_dtls13(body: &[u8]) -> Option<bool> {
    let mut hello = crate::wire::Reader::new(body);
    hello.u16().ok()?;
    hello.take(32).ok()?;
    hello.vec8().ok()?;
    hello.vec8().ok()?;
    hello.vec16().ok()?;
    hello.vec8().ok()?;
    let mut exts = hello.vec16().ok()?;
    while !exts.is_empty() {
        let typ = exts.u16().ok()?;
        let data = exts.vec16().ok()?.rest();
        if typ == ext::SUPPORTED_VERSIONS {
            let mut versions = crate::wire::Reader::new(data);
            let list = versions.vec8().ok()?.rest();
            return Some(list.chunks_exact(2).any(|v| v == [0xFE, 0xFC]));
        }
    }
    Some(false)
}

impl<S: Signer> Server<S> {
    /// A server that serves DTLS 1.3 with `s13`, DTLS 1.2 with `s12`, or both. Each engine keeps its own Connection ID
    /// and `rrc` settings.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when neither is given.
    pub fn new(s13: Option<Server13<S>>, s12: Option<Server12>) -> Result<Self> {
        if s13.is_none() && s12.is_none() {
            return Err(Error::Invalid("a dual-stack server needs an engine"));
        }
        Ok(Self {
            which: SWhich::Undecided(Box::new(Undecided {
                s13,
                s12,
                reasm: None,
                held: Vec::new(),
            })),
            events: VecDeque::new(),
        })
    }

    /// The version of the association, once a ClientHello has been read whole.
    #[must_use]
    pub const fn version(&self) -> Option<Version> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(_) => Some(Version::Dtls13),
            SWhich::V12(_) => Some(Version::Dtls12),
        }
    }

    /// The application protocol selected in ALPN, once known.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.alpn_protocol(),
            SWhich::V12(s) => s.alpn_protocol(),
        }
    }

    /// The SRTP protection profile and MKI agreed, once known (RFC 5764).
    #[must_use]
    pub fn use_srtp(&self) -> Option<&srtp::Negotiated> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.use_srtp(),
            SWhich::V12(s) => s.use_srtp(),
        }
    }

    /// The SRTP master keys and salts (RFC 5764 section 4.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `use_srtp` was not negotiated, else the engine's.
    pub fn srtp_keying_material(&self) -> Result<srtp::KeyingMaterial> {
        match &self.which {
            SWhich::Undecided(_) => Err(Error::Invalid("the handshake is not complete")),
            SWhich::V13(s) => s.srtp_keying_material(),
            SWhich::V12(s) => s.srtp_keying_material(),
        }
    }

    /// The keying material exporter of whichever version the association settled on: RFC 9846 section 7.5 for DTLS
    /// 1.3, where an absent context is the empty one, and RFC 5705 for DTLS 1.2.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete; the errors of the engine's exporter, including
    /// [`Error::Unsupported`] for a DTLS 1.2 association without the extended main secret.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        match &self.which {
            SWhich::Undecided(_) => Err(Error::Invalid("the handshake is not complete")),
            SWhich::V13(s) => s.export_keying_material(label, context.unwrap_or(&[]), length),
            SWhich::V12(s) => s.export_keying_material(label, context, length),
        }
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => false,
            SWhich::V13(s) => s.is_established(),
            SWhich::V12(s) => s.is_established(),
        }
    }

    /// True once the association is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => false,
            SWhich::V13(s) => s.is_closed(),
            SWhich::V12(s) => s.is_closed(),
        }
    }

    /// True when both sides exchanged `rrc`, and so `connection_id` (RFC 9853 section 3), in either version.
    #[must_use]
    pub fn rrc_negotiated(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => false,
            SWhich::V13(s) => s.rrc_negotiated(),
            SWhich::V12(s) => s.rrc_negotiated(),
        }
    }

    /// Starts a return routability check at `now_ms` (RFC 9853 section 5), basic or `enhanced`, with the rules of
    /// [`crate::dtls13_client::Client::begin_path_validation`] and [`crate::dtls::Client::begin_path_validation`]. The
    /// outcome is `Event::Dtls13` with `PathValidation`, in either version.
    /// [`crate::dtls13_assoc::PeerAddress`] drives this type and keeps the address rule.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete, when `rrc` was not negotiated or a check is under way; the
    /// error of the random source.
    pub fn begin_path_validation(&mut self, now_ms: u64, enhanced: bool) -> Result<()> {
        match &mut self.which {
            SWhich::Undecided(_) => Err(Error::Invalid("the handshake is not complete")),
            SWhich::V13(s) => s.begin_path_validation(now_ms, enhanced),
            SWhich::V12(s) => s.begin_path_validation(now_ms, enhanced),
        }
    }

    /// The next datagram to send to the **new** address (a basic check's `path_challenge`).
    pub fn poll_path_probe(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.poll_path_probe(),
            SWhich::V12(s) => s.poll_path_probe(),
        }
    }

    /// The next datagram answering a `path_challenge`: it goes to the source address of the datagram that brought the
    /// challenge (RFC 9853 section 5.4).
    pub fn poll_path_response(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.poll_path_response(),
            SWhich::V12(s) => s.poll_path_response(),
        }
    }

    /// Whether the path a `path_challenge` arrives on is the preferred one (the default): `path_response`, otherwise
    /// `path_drop` (RFC 9853 section 5.2). Ignored until `rrc` is negotiated.
    pub fn set_current_path_preferred(&mut self, preferred: bool) {
        match &mut self.which {
            SWhich::Undecided(_) => {}
            SWhich::V13(s) => s.set_current_path_preferred(preferred),
            SWhich::V12(s) => s.set_current_path_preferred(preferred),
        }
    }

    /// The Connection IDs of the association, `(own, peer)`, once `connection_id` was negotiated (RFC 9146 section 3,
    /// RFC 9147 section 9).
    #[must_use]
    pub fn connection_ids(&self) -> Option<(&[u8], &[u8])> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.connection_ids(),
            SWhich::V12(s) => s.connection_ids(),
        }
    }

    /// Whether the last datagram carried an authentic record newer than every one before it (RFC 9146 section 6).
    #[must_use]
    pub fn received_newest_record(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => false,
            SWhich::V13(s) => s.received_newest_record(),
            SWhich::V12(s) => s.received_newest_record(),
        }
    }

    pub(crate) fn take_path_outcome(&mut self) -> Option<PathOutcome> {
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.take_path_outcome(),
            SWhich::V12(s) => s.take_path_outcome(),
        }
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.poll_transmit(),
            SWhich::V12(s) => s.poll_transmit(),
        }
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        if let Some(e) = self.events.pop_front() {
            return Some(e);
        }
        match &mut self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.poll_event().map(from13),
            SWhich::V12(s) => s.poll_event().map(from12),
        }
    }

    /// When [`Server::handle_timeout`] must be called, if a timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        match &self.which {
            SWhich::Undecided(_) => None,
            SWhich::V13(s) => s.next_deadline(),
            SWhich::V12(s) => s.next_deadline(),
        }
    }

    /// The caller's clock reached [`Server::next_deadline`].
    ///
    /// # Errors
    ///
    /// The engine's.
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        match &mut self.which {
            SWhich::Undecided(_) => Ok(()),
            SWhich::V13(s) => s.handle_timeout(now_ms),
            SWhich::V12(s) => s.handle_timeout(now_ms),
        }
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete.
    pub fn send_application_data(&mut self, now_ms: u64, data: &[u8]) -> Result<()> {
        match &mut self.which {
            SWhich::Undecided(_) => Err(Error::Invalid(
                "application data before the handshake is complete",
            )),
            SWhich::V13(s) => s.send_application_data(now_ms, data),
            SWhich::V12(s) => s.send_application_data(data),
        }
    }

    /// Closes the association with a `close_notify`.
    ///
    /// # Errors
    ///
    /// When the association is already over or no ClientHello has been read whole yet.
    pub fn close(&mut self) -> Result<()> {
        match &mut self.which {
            SWhich::Undecided(_) => Err(Error::Invalid("the handshake has not begun")),
            SWhich::V13(s) => s.close(),
            SWhich::V12(s) => s.close(),
        }
    }

    /// Consumes one received datagram. Until a ClientHello has been read whole, datagrams are held.
    ///
    /// # Errors
    ///
    /// The engine's.
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let SWhich::Undecided(u) = &mut self.which else {
            return match &mut self.which {
                SWhich::V13(s) => s.handle_datagram(now_ms, datagram),
                SWhich::V12(s) => s.handle_datagram(now_ms, datagram),
                SWhich::Undecided(_) => Ok(()),
            };
        };
        if u.held.len() < HOLD {
            u.held.push((now_ms, datagram.to_vec()));
        }
        let Some(body) = Self::read_hello(u, datagram) else {
            return Ok(());
        };
        let offers13 = offers_dtls13(&body);
        let SWhich::Undecided(u) = core::mem::replace(
            &mut self.which,
            SWhich::Undecided(Box::new(Undecided {
                s13: None,
                s12: None,
                reasm: None,
                held: Vec::new(),
            })),
        ) else {
            return Ok(());
        };
        let Undecided { s13, s12, held, .. } = *u;
        // DTLS 1.3 when the client lists it and this server has it; otherwise DTLS 1.2 when the server has that. A
        // server with only DTLS 1.3 answers a client without it with its own protocol_version alert.
        let use13 = match (s13.is_some(), s12.is_some(), offers13) {
            (true, _, Some(true)) | (true, false, _) => true,
            (_, true, _) => false,
            _ => true,
        };
        let mut result = Ok(());
        if use13 {
            let mut s = Box::new(s13.ok_or(Error::Invalid("no DTLS 1.3 engine"))?);
            for (t, d) in &held {
                if let Err(e) = s.handle_datagram(*t, d) {
                    result = Err(e);
                    break;
                }
            }
            self.which = SWhich::V13(s);
        } else {
            let mut s = Box::new(s12.ok_or(Error::Invalid("no DTLS 1.2 engine"))?);
            for (t, d) in &held {
                if let Err(e) = s.handle_datagram(*t, d) {
                    result = Err(e);
                    break;
                }
            }
            self.which = SWhich::V12(s);
        }
        result
    }

    /// Reassembles the first ClientHello out of the plaintext handshake records of `datagram`.
    ///
    /// The buffer belongs to no one: every fragment in it came from an address nothing has vouched for. A fragment it
    /// cannot take (another `message_seq`, another length, other octets where it already has some) does not lose to
    /// what is held: the buffer starts again with that fragment, as the scratch buffer of
    /// [`crate::dtls13_server::Server`] does, so a forged fragment cannot keep the genuine ClientHello of an address
    /// out (RFC 9147 section 5.1 paragraph 3).
    fn read_hello(u: &mut Undecided<S>, datagram: &[u8]) -> Option<Vec<u8>> {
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
                if f.msg_type != 1 || f.message_seq > 1 {
                    continue;
                }
                let at0 = Fragment {
                    message_seq: 0,
                    ..f
                };
                let buffered = match u.reasm.as_mut() {
                    Some((seq, held)) if *seq == f.message_seq => {
                        matches!(held.accept(&at0), Ok(Accepted::Buffered))
                    }
                    _ => false,
                };
                if !buffered {
                    u.reasm = None;
                    let limits = Limits {
                        max_message_len: HELLO_LIMIT,
                        max_buffered_bytes: HELLO_LIMIT,
                        max_future_messages: 1,
                    };
                    let mut fresh = Reassembler::new(limits).ok()?;
                    if !matches!(fresh.accept(&at0), Ok(Accepted::Buffered)) {
                        continue;
                    }
                    u.reasm = Some((f.message_seq, fresh));
                }
                if let Some(m) = u.reasm.as_mut().and_then(|(_, held)| held.pop()) {
                    u.reasm = None;
                    return Some(m.body);
                }
            }
        }
        None
    }
}

impl<S: Signer> crate::dtls13_assoc::Peer for Server<S> {
    type Event = Event;

    fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        Self::handle_datagram(self, now_ms, datagram)
    }

    fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        Self::poll_transmit(self)
    }

    fn poll_event(&mut self) -> Option<Event> {
        Self::poll_event(self)
    }

    fn next_deadline(&self) -> Option<u64> {
        Self::next_deadline(self)
    }

    fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        Self::handle_timeout(self, now_ms)
    }

    fn is_established(&self) -> bool {
        Self::is_established(self)
    }

    fn is_closed(&self) -> bool {
        Self::is_closed(self)
    }

    /// Before the version is chosen the server holds no handshake state (the datagrams it held are worth nothing
    /// without the ClientHello they wait for); after, the engine of that version answers.
    fn is_stateless(&self) -> bool {
        match &self.which {
            SWhich::Undecided(_) => true,
            SWhich::V13(s) => s.is_stateless(),
            SWhich::V12(s) => s.is_stateless(),
        }
    }

    fn holds_partial_hello(&self) -> bool {
        match &self.which {
            SWhich::Undecided(u) => u.reasm.is_some(),
            SWhich::V13(s) => s.holds_partial_hello(),
            SWhich::V12(s) => s.holds_partial_hello(),
        }
    }

    /// DTLS 1.3 only: the table reads the Connection ID of the DTLS 1.3 record format.
    fn receive_connection_ids(&self) -> Option<(&[u8], &[Vec<u8>])> {
        match &self.which {
            SWhich::V13(s) => crate::dtls13_assoc::Peer::receive_connection_ids(s.as_ref()),
            SWhich::Undecided(_) | SWhich::V12(_) => None,
        }
    }

    fn path(&mut self) -> Option<&mut dyn crate::dtls13_assoc::PathPeer> {
        Some(self)
    }
}
