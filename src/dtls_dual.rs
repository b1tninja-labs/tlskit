//! A dual-stack DTLS 1.2 / 1.3 client and server (RFC 9147 section 5.2 paragraph 8: "A dual-stack DTLS 1.2 / DTLS 1.3
//! client MUST, however, be prepared to interact with a DTLS 1.2 server"), the datagram counterpart of the combined
//! [`crate::tls::Client`] and [`crate::tls::Server`].
//!
//! # The client
//!
//! [`Client`] sends one ClientHello that both protocols can answer: `legacy_version` {254,253}, `supported_versions`
//! listing DTLS 1.3 (0xfefc) and DTLS 1.2 (0xfefd), the DTLS 1.3 suites and key share beside the DTLS 1.2 suites and
//! extensions (RFC 9147 section 5.3). The first answer decides which engine takes over:
//!
//! * a DTLS 1.3 ServerHello or HelloRetryRequest (it names 0xfefc in `supported_versions`): the DTLS 1.3 client
//!   carries on;
//! * a `HelloVerifyRequest` or a ServerHello without that extension: the server speaks DTLS 1.2, and the DTLS 1.2
//!   client **adopts the ClientHello already sent** (its
//!   transcript starts with exactly the octets the server saw), answers the `HelloVerifyRequest` with the cookie and
//!   goes on. The downgrade sentinel in the server's random is enforced (RFC 9147 section 5.3, `random`): a DTLS 1.2
//!   ServerHello that carries it ends the handshake.
//!
//! Only a well-formed ServerHello or HelloVerifyRequest of epoch 0 at `message_seq` 0 decides: a protected record or a
//! later piece of a DTLS 1.2 flight that overtakes it is kept (at most sixteen datagrams) and given to the chosen engine
//! after it, and anything no server sends before its first answer is discarded, so a forged datagram of that kind neither
//! ends nor commits the handshake. A forged answer that is well formed still does: the version is chosen on an
//! unprotected message. The Authenticator and the client credentials the caller gave go to whichever engine runs.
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

use crate::auth::{Authenticator, ClientCredential};
use crate::dtls::{self, Client as Client12};
use crate::dtls_cookie::HelloVerifyRequest;
use crate::dtls_frag::{Accepted, Fragment, Limits, Reassembler};
use crate::dtls_server::Server as Server12;
use crate::dtls13::{ContentType13, Record13, split_datagram};
use crate::dtls13_client::{Client as Client13, Config as Config13, V12Offer};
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
    /// Any other event of a DTLS 1.3 association (tickets, key updates, early data, authentication).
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
        // The dual-stack engines neither offer nor answer `rrc` for DTLS 1.2.
        dtls::Event::PathValidation(o) => {
            Event::Dtls13(crate::dtls13_handshake::Event::PathValidation(o))
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The client.

/// What the dual-stack client offers: the DTLS 1.3 settings and the DTLS 1.2 ones. The DTLS 1.2 `session_id` must be
/// empty and no CBC suite may be listed (the DTLS record layer is AEAD only).
/// The one ClientHello carries one `use_srtp`: that of `v13`, else that of `v12`.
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
    rng12: Box<dyn crate::tls12::Random + Send>,
    reassembly: Reassembler,
    held: Vec<Vec<u8>>,
    started: u64,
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
    /// A DTLS 1.2 ServerHello.
    V12,
    /// A HelloVerifyRequest: DTLS 1.2, from a server that has sent nothing else.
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
fn classify_server(datagram: &[u8], reasm: &mut Reassembler, held: &mut Vec<Vec<u8>>) -> Verdict {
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
                2 | 3 if f.message_seq == 0 => {
                    // A whole message needs no buffer, so an earlier forged piece cannot stand in its way.
                    let whole = f.body.len() == f.length as usize;
                    let message = if whole {
                        Some((f.msg_type, f.body.to_vec()))
                    } else {
                        let mut got = reasm.accept(&f);
                        if got.is_err() {
                            // It disagrees with what is buffered, and either may be the forged one.
                            start_again(reasm, held);
                            got = reasm.accept(&f);
                        }
                        junk |= !matches!(got, Ok(Accepted::Buffered));
                        reasm.pop().map(|m| (m.msg_type, m.body))
                    };
                    let Some((msg_type, body)) = message else {
                        continue;
                    };
                    match first_answer(msg_type, &body) {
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
fn first_answer(msg_type: u8, body: &[u8]) -> Option<Verdict> {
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
        return Some(Verdict::V13);
    }
    crate::tls12_msg::decode_server_hello(body)
        .ok()
        .map(|_| Verdict::V12)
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
                rng12,
                reassembly,
                held: Vec::new(),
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
            Which::Probe(p) => p.c13.is_closed(),
            Which::Switching => false,
            Which::V13(c) => c.is_closed(),
            Which::V12(c) => c.is_closed(),
        }
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        match &mut self.which {
            Which::Probe(p) => p.c13.poll_transmit(),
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
            Which::Probe(p) => p.c13.next_deadline(),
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
            Which::Probe(p) => p.c13.handle_timeout(now_ms),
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

    /// Consumes one received datagram. Until the first answer says which version the server speaks, a datagram is held
    /// when a server can have sent it ahead of that answer, and discarded otherwise.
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
        if p.c13.is_closed() || p.c13.lifetime_expired(now_ms) {
            return p.c13.handle_datagram(now_ms, datagram);
        }
        let verdict = classify_server(datagram, &mut p.reassembly, &mut p.held);
        match verdict {
            Verdict::Discard => return Ok(()),
            Verdict::Wait => {
                if p.held.len() < HOLD {
                    p.held.push(datagram.to_vec());
                }
                return Ok(());
            }
            // A server asks for a cookie before it sends anything else (RFC 6347 section 4.2.1): of what is held, only
            // the pieces of a fragmented HelloVerifyRequest can be its.
            Verdict::HelloVerify => p.held.retain(|d| has_fragment(d, 3)),
            Verdict::V13 | Verdict::V12 => {}
        }
        let Which::Probe(p) = core::mem::replace(&mut self.which, Which::Switching) else {
            return Ok(());
        };
        let Probe {
            c13,
            cfg12,
            rng12,
            held,
            started,
            ..
        } = *p;
        // The answer first: what overtook it is read after it, as the engine would have read it in order.
        let mut datagrams = Vec::from([datagram.to_vec()]);
        datagrams.extend(held);
        if verdict == Verdict::V13 {
            let mut c = Box::new(c13);
            let r = Self::replay13(&mut c, now_ms, &datagrams);
            self.which = Which::V13(c);
            r
        } else {
            let hello = c13.first_hello_tls_form()?;
            let (auth, credentials, _policy) = c13.into_parts();
            // The list of the hello that is on the wire: the engine refuses an answer that is not one of its names.
            let alpn = offered_alpn(&hello)?;
            let offered = Offered {
                extended_master_secret: true,
                status_request: false,
                extensions: alpn.iter().map(|_| ext::ALPN).collect(),
                alpn,
            };
            let mut c = Client12::continue_after_client_hello(
                cfg12, offered, rng12, auth, started, &hello,
            )?;
            c.set_client_credentials(credentials);
            // The ClientHello is already on the wire: what the engine queued for it is a repeat.
            let _ = c.take_datagrams();
            let mut c = Box::new(c);
            let mut r = Ok(());
            for d in &datagrams {
                if let Err(e) = c.handle_datagram(now_ms, d) {
                    r = Err(e);
                    break;
                }
            }
            self.which = Which::V12(c);
            r
        }
    }

    fn replay13(c: &mut Client13<A>, now_ms: u64, datagrams: &[Vec<u8>]) -> Result<()> {
        for d in datagrams {
            c.handle_datagram(now_ms, d)?;
        }
        Ok(())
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
    /// A server that serves DTLS 1.3 with `s13`, DTLS 1.2 with `s12`, or both. The dual-stack engines offer no
    /// return routability check for DTLS 1.2: [`crate::dtls_server::Config::rrc`] of `s12` is not answered.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when neither is given.
    pub fn new(s13: Option<Server13<S>>, s12: Option<Server12>) -> Result<Self> {
        if s13.is_none() && s12.is_none() {
            return Err(Error::Invalid("a dual-stack server needs an engine"));
        }
        let mut s12 = s12;
        if let Some(s) = s12.as_mut() {
            s.forgo_rrc();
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
}
