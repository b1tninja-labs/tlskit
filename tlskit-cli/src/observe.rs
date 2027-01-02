//! Looking at a server without deciding anything about it: one handshake, the chain and the negotiated parameters
//! recorded, the connection closed. `cert HOST:PORT`, `expiry` and `diff` are built on [`observe`].
//!
//! Nothing here is a trust decision. The chain is not validated, no name is compared and nothing is pinned, so the
//! result says what a server presented and never that it is the right server. For that reason this module has no way
//! to send application data: the engine is driven through the handshake and then closed, and neither a payload nor a
//! reader of standard input exists in it. The one check that is made is the handshake signature under the leaf key
//! ([`crate::trust::Observer`]): it says that the peer holds the private key of the certificate it showed.

use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tlskit::rsa::RsaVerifyPolicy;
use tlskit::tls::{self, ProtocolVersion};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

use crate::args::{Args, Flag};
use crate::common::{ClientSettings, Failure, chain_json, classify};
use crate::detail::{self, Detail};
use crate::json::Json;
use crate::names;
use crate::out::exit;
use crate::reach::{AddressSource, Reach, address_json};
use crate::show::Connection;
use crate::trust::{Observer, Signature};

/// The signature schemes an observation adds to the library's default list, so that a server whose key needs one of
/// them (a P-521 key, an `id-RSASSA-PSS` key) can still be looked at. `probe` offers the same ones.
pub const EXTRA_SCHEMES: [u16; 4] = [0x0603, 0x0809, 0x080a, 0x080b];

/// What one handshake showed.
#[derive(Clone, Debug)]
pub struct Observation {
    /// The address the connection went to.
    pub peer: SocketAddr,
    /// Where that address came from.
    pub source: AddressSource,
    /// The pre-TLS steps that ran.
    pub pre_tls: Vec<&'static str>,
    /// How long the TCP connection took.
    pub connect_ms: f64,
    /// How long the handshake took.
    pub handshake_ms: f64,
    /// The name sent in `server_name`, if one was.
    pub sni: Option<String>,
    /// The negotiated version.
    pub version: Option<ProtocolVersion>,
    /// The negotiated cipher suite.
    pub suite: Option<u16>,
    /// The key exchange group.
    pub group: Option<u16>,
    /// The scheme of the server's handshake signature.
    pub scheme: Option<u16>,
    /// How the handshake signature was treated: verified under the leaf key, or not checked and why.
    pub signature: Signature,
    /// The ALPN protocol the server chose.
    pub alpn: Option<Vec<u8>>,
    /// The chain as presented, leaf first, DER.
    pub chain: Vec<Vec<u8>>,
    /// The stapled OCSP responses, as (certificate entry, octets); counted, never read.
    pub ocsp: Vec<(usize, usize)>,
    /// What else the handshake showed ([`crate::detail`]).
    pub detail: Detail,
}

/// An observation that did not complete.
#[derive(Clone, Debug)]
pub struct ObserveError {
    /// What went wrong, with the exit code.
    pub failure: Failure,
    /// The address, when the TCP connection was made.
    pub peer: Option<(SocketAddr, AddressSource)>,
    /// The chain, when the server got as far as presenting one.
    pub chain: Vec<Vec<u8>>,
}

impl Observation {
    /// The connection facts `--show` prints.
    #[must_use]
    pub fn connection(&self) -> Connection {
        Connection {
            version: self.version,
            suite: self.suite,
            group: self.group,
            scheme: self.scheme,
            alpn: self.alpn.clone(),
            peer: self.peer,
            detail: Some(self.detail.clone()),
        }
    }

    /// `verified`, `unchecked` or `not_applicable`, as in the `handshake` event of `connect`.
    #[must_use]
    pub const fn signature_word(&self) -> &'static str {
        match self.signature {
            Signature::Verified => "verified",
            Signature::Unchecked(_) => "unchecked",
            Signature::Failed(_) => "failed",
            Signature::NotChecked => "not_applicable",
        }
    }

    /// The `observation` event: what the handshake negotiated and the chain, with `trust` always `none`.
    #[must_use]
    pub fn json(&self) -> Json {
        let mut v = vec![
            ("event", Json::str("observation")),
            ("trust", Json::str("none")),
        ];
        v.extend(address_json(self.peer, self.source));
        v.extend([
            (
                "version",
                Json::opt_str(self.version.map(names::version_name)),
            ),
            ("suite", Json::opt_str(self.suite.map(names::suite_name))),
            (
                "suite_id",
                self.suite.map_or(Json::Null, |s| Json::UInt(u64::from(s))),
            ),
            ("group", Json::opt_str(self.group.map(names::group_name))),
            (
                "group_id",
                self.group.map_or(Json::Null, |g| Json::UInt(u64::from(g))),
            ),
            (
                "signature_scheme",
                Json::opt_str(self.scheme.map(names::scheme_name)),
            ),
            ("signature", Json::str(self.signature_word())),
            (
                "alpn",
                Json::opt_str(self.alpn.as_deref().map(names::printable)),
            ),
            ("sni", Json::opt_str(self.sni.clone())),
            (
                "ocsp",
                Json::Arr(
                    self.ocsp
                        .iter()
                        .map(|(i, n)| {
                            Json::obj(vec![
                                ("entry", Json::UInt(*i as u64)),
                                ("bytes", Json::UInt(*n as u64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("connect_ms", Json::UInt(self.connect_ms as u64)),
            ("handshake_ms", Json::UInt(self.handshake_ms as u64)),
            ("chain", chain_json(&self.chain)),
            ("detail", Json::obj(self.detail.json_members())),
            ("tickets", self.detail.tickets_json()),
        ]);
        Json::obj(v)
    }
}

/// The settings of an observation: those of the flags, with [`EXTRA_SCHEMES`] added to the default scheme list when
/// the user named none.
#[must_use]
pub fn widened(mut settings: ClientSettings) -> ClientSettings {
    if settings.sigalgs.is_empty() && !settings.cnsa2 {
        let mut list: Vec<u16> = tls::Config::builder()
            .signature_schemes
            .iter()
            .map(|s| s.0)
            .collect();
        for s in EXTRA_SCHEMES {
            if !list.contains(&s) {
                list.push(s);
            }
        }
        settings.sigalgs = list;
    }
    settings
}

/// The flags by which a command that only looks (`cert HOST:PORT`, `diff`) declines what it asks a server for by
/// default.
#[must_use]
pub fn looking_flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "no-ocsp",
            value: None,
            help: "do not ask the server to staple an OCSP response (a server is asked by default; with --legacy-tls only when --ocsp is given)",
        },
        Flag {
            name: "no-sct",
            value: None,
            help: "do not ask the server for Signed Certificate Timestamps in the handshake (a server is asked by default)",
        },
    ]
}

/// The offer of a command that only looks: the stapled OCSP response and the signed certificate timestamps are asked
/// for unless `--no-ocsp` or `--no-sct` says otherwise. `cert HOST:PORT` and `diff` share this, so that an observation
/// `cert --json` saved and the one `diff --against` makes are of the same hello.
///
/// The staple is not asked of a legacy peer unless `--ocsp` says so: the TLS 1.0 and 1.1 engine does not read a
/// `CertificateStatus` message.
///
/// # Errors
///
/// `--ocsp` with `--no-ocsp`, or `--sct` with `--no-sct`.
pub fn looking(args: &Args, mut settings: ClientSettings) -> Result<ClientSettings, String> {
    for (yes, no) in [("ocsp", "no-ocsp"), ("sct", "no-sct")] {
        if args.flag(yes) && args.flag(no) {
            return Err(format!("--{yes} and --{no} exclude each other"));
        }
    }
    settings.ocsp = args.flag("ocsp") || (!args.flag("no-ocsp") && settings.legacy_floor.is_none());
    settings.sct = !args.flag("no-sct");
    Ok(settings)
}

/// Connects, runs one handshake and closes. No application data is sent or read.
///
/// # Errors
///
/// The server cannot be reached (exit 4), the handshake fails (exit 1), or the handshake signature does not verify
/// under the leaf key (exit 1, `signature_failed`); the chain is in the error when the server presented one.
pub fn observe(
    reach: &Reach,
    settings: &ClientSettings,
    timeout: Duration,
) -> Result<Observation, Box<ObserveError>> {
    observe_with(reach, settings, timeout, None)
}

/// As [`observe`], and after a TLS 1.3 handshake waits up to `ticket_wait` for the session tickets the server sends
/// after it, so that their facts are in [`Observation::detail`]. Nothing is sent meanwhile, and application data that
/// arrives is dropped.
///
/// # Errors
///
/// As [`observe`].
pub fn observe_with(
    reach: &Reach,
    settings: &ClientSettings,
    timeout: Duration,
    ticket_wait: Option<Duration>,
) -> Result<Observation, Box<ObserveError>> {
    let fail = |failure: Failure, peer, chain| {
        Box::new(ObserveError {
            failure,
            peer,
            chain,
        })
    };
    let config = settings
        .config()
        .map_err(|e| fail(Failure::usage(e), None, Vec::new()))?;
    let sni = config.sni_name().map(str::to_owned);
    let reached = reach.open(timeout).map_err(|f| fail(f, None, Vec::new()))?;
    let peer = Some((reached.peer, reached.source));
    let (auth, rec) = Observer::new(RsaVerifyPolicy::Strict);
    let mut client = tls::Client::new(config, random::boxed(), auth).map_err(|e| {
        fail(
            Failure::io(format!("cannot start the handshake: {e:?}")),
            peer,
            Vec::new(),
        )
    })?;
    let flight = client.take_output();
    let mut stream = reached.stream;
    stream
        .write_all(&flight)
        .and_then(|()| stream.flush())
        .map_err(|e| {
            fail(
                Failure::io(format!("sending the ClientHello: {e}")),
                peer,
                Vec::new(),
            )
        })?;
    let mut driver = TcpDriver::new(client, stream, MonotonicClock::new())
        .map_err(|e| fail(Failure::io(format!("socket setup: {e}")), peer, Vec::new()))?;
    let started = Instant::now();
    if let Err(e) = driver.handshake(timeout) {
        let rec = rec.borrow();
        let failure = match &rec.signature {
            Signature::Failed(a) => Failure {
                code: exit::FAILURE,
                kind: "signature_failed",
                message: format!(
                    "the handshake signature does NOT verify under the key of the leaf certificate: the peer did not prove it holds that key ({})",
                    names::alert_name(*a)
                ),
                alert: Some(names::alert_name(*a)),
            },
            _ => classify(&e, &rec, true),
        };
        return Err(fail(failure, peer, rec.chain.clone()));
    }
    let handshake_ms = started.elapsed().as_secs_f64() * 1000.0;
    let waited = ticket_wait
        .filter(|w| !w.is_zero() && driver.engine().version() == Some(ProtocolVersion::Tls13));
    if let Some(wait) = waited {
        detail::await_tickets(&mut driver, wait, tls::Client::tickets_received);
    }
    let engine = driver.engine();
    let (version, suite, group, alpn) = (
        engine.version(),
        engine.cipher_suite(),
        engine.named_group(),
        engine.alpn_protocol(),
    );
    let facts = detail::Engine::of(engine);
    // The observation is over: say goodbye and drop the connection. Nothing was sent on it.
    let _ = driver.close();
    let rec = rec.borrow();
    Ok(Observation {
        peer: reached.peer,
        source: reached.source,
        pre_tls: reached.pre_tls,
        connect_ms: reached.connect_ms,
        handshake_ms,
        sni,
        version,
        suite,
        group,
        scheme: rec.scheme,
        signature: rec.signature.clone(),
        alpn,
        chain: rec.chain.clone(),
        ocsp: rec.ocsp.clone(),
        detail: Detail {
            version,
            group,
            engine: facts,
            asked_ocsp: settings.ocsp_offered(),
            asked_sct: settings.sct_offered(),
            staples: rec.staples.clone(),
            chain: rec.chain.clone(),
            ticket_wait_ms: waited.map(|w| u64::try_from(w.as_millis()).unwrap_or(u64::MAX)),
            checks: detail::Checks::now(),
        },
    })
}
