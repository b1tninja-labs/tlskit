//! `tlskit connect HOST:PORT`: a TCP and TLS client over `tlskit-io`.

use std::io::{IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

use tlskit::auth::{Authenticator, ProtocolVersion};
use tlskit::resume::{
    KdfHash, MemorySessionStore, Policy12, Secret, Session12, SessionStore, Ticket12, Ticket13,
};
use tlskit::tls;
use tlskit::tls12::{self, Resume12};
use tlskit::tls12_msg;
use tlskit::tls13::{self, ClientExtension, NamedGroup, ResumeConfig};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;

use crate::args::{Args, Flag, Spec};
use crate::common::{
    ClientSettings, Failure, chain_json, classify, client_flags, is_ip_literal, now_unix_ms,
    result_json, split_host_port, timeout_secs, trust_flags, trust_mode,
};
use crate::json::Json;
use crate::keylog::{self, Tls13Secrets};
use crate::names;
use crate::out::{Out, exit};
use crate::session::{self, Stored};
use crate::trust::{CliAuth, SharedRecord, Signature, Trust};

/// The `--help` of `connect`.
#[must_use]
pub fn spec() -> Spec {
    let mut flags = client_flags();
    flags.extend(trust_flags());
    flags.extend([
        Flag { name: "send", value: Some("TEXT"), help: "send TEXT after the handshake (default: pipe stdin when it is not a terminal)" },
        Flag { name: "send-file", value: Some("PATH"), help: "send the contents of a file after the handshake" },
        Flag { name: "no-wait", value: None, help: "do not wait for a reply after sending" },
        Flag { name: "idle", value: Some("MS"), help: "after data arrived, stop waiting for more after MS milliseconds (default 1000)" },
        Flag { name: "session-file", value: Some("PATH"), help: "resume from, and store the new ticket in, this file (TLS 1.3 unless --max-version 1.2)" },
        Flag { name: "keylog", value: Some("PATH"), help: "append the traffic secrets in NSS key-log format (a packet analyser reads it); the only place secrets are written" },
    ]);
    Spec {
        name: "connect",
        summary: "Open a TCP connection, run the TLS handshake (1.3 and 1.2), print a readable report on stderr and exchange data on stdin/stdout.\nTrust: --pin sha256:<hex> | --pin spki-sha256:<hex> | --insecure (lab only). With none of them the server is refused: no trust store exists yet.\nExit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without close_notify.",
        positionals: &["HOST:PORT"],
        flags,
    }
}

/// What the report needs from a client engine, whichever it is.
pub trait View: StreamEngine {
    /// The negotiated version.
    fn version(&self) -> Option<ProtocolVersion>;
    /// The negotiated suite.
    fn suite(&self) -> Option<u16>;
    /// Whether the extended main secret is in use.
    fn ems(&self) -> Option<bool>;
    /// The ALPN protocol the server chose.
    fn alpn(&self) -> Option<Vec<u8>>;
    /// Whether the handshake resumed a session.
    fn resumed(&self) -> bool;
    /// The key-log lines for this connection.
    fn key_log(&self, random: &[u8; 32]) -> Vec<String>;
}

fn alpn_of(list: &[(u16, Vec<u8>)]) -> Option<Vec<u8>> {
    let (_, data) = list.iter().find(|(t, _)| *t == 16)?;
    let mut r = tlskit::wire::Reader::new(data);
    let mut names = r.vec16().ok()?;
    r.finish().ok()?;
    let name = names.vec8().ok()?;
    (names.remaining() == 0).then(|| name.peek_rest().to_vec())
}

fn lines13(random: &[u8; 32], s: &tls13::Secrets) -> Vec<String> {
    keylog::tls13_lines(
        random,
        &Tls13Secrets {
            client_handshake: s.client_handshake_traffic_secret(),
            server_handshake: s.server_handshake_traffic_secret(),
            client_application: s.client_application_traffic_secret(),
            server_application: s.server_application_traffic_secret(),
            exporter: s.exporter_secret(),
        },
    )
}

impl<A: Authenticator> View for tls::Client<A> {
    fn version(&self) -> Option<ProtocolVersion> {
        tls::Client::version(self)
    }
    fn suite(&self) -> Option<u16> {
        self.cipher_suite()
    }
    fn ems(&self) -> Option<bool> {
        self.extended_main_secret()
    }
    fn alpn(&self) -> Option<Vec<u8>> {
        self.alpn_protocol()
    }
    fn resumed(&self) -> bool {
        false
    }
    fn key_log(&self, random: &[u8; 32]) -> Vec<String> {
        if let Some(s) = self.tls13_secrets() {
            lines13(random, s)
        } else if let Some(m) = self.tls12_main_secret() {
            vec![keylog::tls12_line(random, m)]
        } else {
            Vec::new()
        }
    }
}

impl<A: Authenticator> View for tls13::Client<A> {
    fn version(&self) -> Option<ProtocolVersion> {
        Some(ProtocolVersion::Tls13)
    }
    fn suite(&self) -> Option<u16> {
        self.handshake().cipher_suite().map(|s| s.0)
    }
    fn ems(&self) -> Option<bool> {
        Some(true)
    }
    fn alpn(&self) -> Option<Vec<u8>> {
        alpn_of(self.handshake().server_extensions())
    }
    fn resumed(&self) -> bool {
        self.is_resumed()
    }
    fn key_log(&self, random: &[u8; 32]) -> Vec<String> {
        lines13(random, self.handshake().secrets())
    }
}

impl<A: Authenticator> View for tls12::Client<A> {
    fn version(&self) -> Option<ProtocolVersion> {
        Some(ProtocolVersion::Tls12)
    }
    fn suite(&self) -> Option<u16> {
        self.handshake().cipher_suite().map(|s| s.0)
    }
    fn ems(&self) -> Option<bool> {
        Some(self.handshake().extended_master_secret())
    }
    fn alpn(&self) -> Option<Vec<u8>> {
        alpn_of(self.handshake().server_extensions())
    }
    fn resumed(&self) -> bool {
        tls12::Client::resumed(self)
    }
    fn key_log(&self, random: &[u8; 32]) -> Vec<String> {
        self.handshake()
            .main_secret()
            .map(|m| vec![keylog::tls12_line(random, m)])
            .unwrap_or_default()
    }
}

/// Everything one run carries around.
struct Ctx<'a> {
    out: &'a Out,
    rec: SharedRecord,
    trust: Trust,
    keylog: Option<String>,
    payload: Vec<u8>,
    wait: bool,
    idle: Duration,
    timeout: Duration,
    clock: MonotonicClock,
    client_random: Option<[u8; 32]>,
    extra: Vec<(&'static str, Json)>,
    wants_tickets: bool,
    connect_ms: f64,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Runs `connect`; the return value is the process exit code.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let mut extra: Vec<(&'static str, Json)> = Vec::new();
    let failure = run_inner(args, &out, &mut extra).err();
    if let Some(f) = &failure {
        out.error(&f.message);
    }
    out.event(&result_json(failure.as_ref(), extra));
    failure.map_or(exit::OK, |f| f.code)
}

fn run_inner(args: &Args, out: &Out, extra: &mut Vec<(&'static str, Json)>) -> Result<(), Failure> {
    let target = &args.positionals[0];
    let (host, port) = split_host_port(target).map_err(Failure::usage)?;
    let settings = ClientSettings::from_args(args, &host).map_err(Failure::usage)?;
    let trust = trust_mode(args).map_err(Failure::usage)?;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(Failure::usage)?);
    let idle = Duration::from_millis(
        args.number("idle")
            .map_err(|e| Failure::usage(e.0))?
            .unwrap_or(1000),
    );
    if args.value("send").is_some() && args.value("send-file").is_some() {
        return Err(Failure::usage("--send and --send-file exclude each other"));
    }
    // Validate the offer before touching the network.
    settings.config().map_err(Failure::usage)?;
    let payload = read_payload(args)?;
    let stored = match args.value("session-file") {
        Some(p) => session::read(Path::new(p)).map_err(Failure::usage)?,
        None => None,
    };

    if trust == Trust::Insecure {
        out.warn("--insecure: the server's certificate chain is NOT validated. Anyone on the path can impersonate this server. Pin it with --pin for a real check.");
    }

    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| Failure::io(format!("cannot resolve {host}: {e}")))?
        .next()
        .ok_or_else(|| Failure::io(format!("{host} has no address")))?;
    let clock = MonotonicClock::new();
    let t0 = Instant::now();
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| Failure::io(format!("cannot connect to {addr}: {e}")))?;
    let connect_ms = ms(t0.elapsed());
    out.event(&Json::obj(vec![
        ("event", Json::str("connected")),
        ("peer", Json::str(addr.to_string())),
        ("connect_ms", Json::UInt(connect_ms as u64)),
    ]));
    extra.push(("peer", Json::str(addr.to_string())));

    let (auth, rec) = CliAuth::new(trust.clone());
    let mut ctx = Ctx {
        out,
        rec,
        trust,
        keylog: args.value("keylog").map(str::to_owned),
        payload,
        wait: !args.flag("no-wait"),
        idle,
        timeout,
        clock,
        client_random: None,
        extra: Vec::new(),
        wants_tickets: args.value("session-file").is_some(),
        connect_ms,
    };
    out.info(&format!("tlskit connect {target}  (peer {addr})"));
    let result = if let Some(path) = args.value("session-file") {
        run_resumable(&settings, auth, stream, &mut ctx, Path::new(path), stored)
    } else {
        let config = settings.config().map_err(Failure::usage)?;
        match tls::Client::new(config, random::boxed(), auth) {
            Ok(client) => drive(client, stream, &mut ctx).0,
            Err(e) => Err(Failure::io(format!("cannot start the handshake: {e:?}"))),
        }
    };
    extra.append(&mut ctx.extra);
    result
}

fn read_payload(args: &Args) -> Result<Vec<u8>, Failure> {
    if let Some(t) = args.value("send") {
        return Ok(t.as_bytes().to_vec());
    }
    if let Some(p) = args.value("send-file") {
        return std::fs::read(p).map_err(|e| Failure::usage(format!("--send-file {p}: {e}")));
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Ok(Vec::new());
    }
    let mut v = Vec::new();
    stdin
        .lock()
        .read_to_end(&mut v)
        .map_err(|e| Failure::io(format!("reading stdin: {e}")))?;
    Ok(v)
}

/// Runs the handshake and the data exchange over `stream`; gives the engine back for ticket collection.
fn drive<E: View>(
    mut engine: E,
    mut stream: TcpStream,
    ctx: &mut Ctx<'_>,
) -> (Result<(), Failure>, Option<E>) {
    let flight = engine.take_output();
    ctx.client_random = keylog::client_random_of_first_flight(&flight);
    if let Err(e) = stream.write_all(&flight).and_then(|()| stream.flush()) {
        return (
            Err(Failure::io(format!("sending the ClientHello: {e}"))),
            Some(engine),
        );
    }
    let mut driver = match TcpDriver::new(engine, stream, ctx.clock) {
        Ok(d) => d,
        Err(e) => return (Err(Failure::io(format!("socket setup: {e}"))), None),
    };
    let r = session_phase(&mut driver, ctx);
    (r, Some(driver.into_engine()))
}

fn session_phase<E: View>(d: &mut TcpDriver<E>, ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let t = Instant::now();
    if let Err(e) = d.handshake(ctx.timeout) {
        print_chain_after_failure(ctx);
        return Err(classify(&e, &ctx.rec.borrow(), true));
    }
    let hs_ms = ms(t.elapsed());
    report(ctx, d.engine(), hs_ms);
    write_keylog(ctx, d.engine());
    exchange(d, ctx)
}

fn print_chain_after_failure(ctx: &Ctx<'_>) {
    let rec = ctx.rec.borrow();
    if rec.chain.is_empty() {
        return;
    }
    ctx.out
        .info("certificate chain the server sent (display only, not validated):");
    for (i, der) in rec.chain.iter().enumerate() {
        ctx.out.info(&format!("  [{i}]"));
        for l in crate::certs::describe(der).lines() {
            ctx.out.info(&format!("      {l}"));
        }
    }
    if rec.trust_failure.is_some() {
        let leaf = crate::certs::describe(&rec.chain[0]);
        ctx.out.info("to trust this server, pin it:");
        ctx.out.info(&format!("  --pin {}", leaf.pin()));
        if let Some(k) = leaf.spki_sha256 {
            ctx.out.info(&format!(
                "  --pin spki-sha256:{}   (its public key; survives re-issued certificates)",
                names::hex(&k)
            ));
        }
    }
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("chain")),
        ("chain", chain_json(&rec.chain)),
    ]));
}

fn report<E: View>(ctx: &mut Ctx<'_>, e: &E, hs_ms: f64) {
    let rec = ctx.rec.borrow().clone();
    let version = e.version().map(|v| match v {
        ProtocolVersion::Tls12 => "TLS 1.2",
        ProtocolVersion::Tls13 => "TLS 1.3",
    });
    let suite = e.suite();
    let alpn = e.alpn().map(|a| String::from_utf8_lossy(&a).into_owned());
    let sig_text = match (&rec.scheme, &rec.signature) {
        (Some(s), Signature::Verified) => {
            format!("{} (verified under the leaf key)", names::scheme(*s))
        }
        (Some(s), Signature::Unchecked(why)) => {
            format!("{} (NOT verified: {why})", names::scheme(*s))
        }
        (Some(s), _) => names::scheme(*s),
        (None, _) => "none (no certificate was used)".to_owned(),
    };
    let trust_text = match (&ctx.trust, e.resumed()) {
        (_, true) => "resumed session (no certificate exchanged)",
        (Trust::Pins(_), _) => "pinned (the leaf matches a pin)",
        (Trust::Insecure, _) => "INSECURE: chain not validated",
        (Trust::Refuse, _) => "refused",
    };
    ctx.out
        .info(&format!("  connected    {:.1} ms", ctx.connect_ms));
    ctx.out.info(&format!("  handshake    {hs_ms:.1} ms"));
    ctx.out
        .info(&format!("  version      {}", version.unwrap_or("?")));
    ctx.out.info(&format!(
        "  suite        {}",
        suite.map_or_else(|| "?".to_owned(), names::suite)
    ));
    ctx.out
        .info("  group        (the engine does not report the negotiated group)");
    ctx.out.info(&format!("  signature    {sig_text}"));
    ctx.out.info(&format!(
        "  ems          {}",
        e.ems().map_or("?", |b| if b { "yes" } else { "no" })
    ));
    ctx.out.info(&format!(
        "  resumed      {}",
        if e.resumed() { "yes" } else { "no" }
    ));
    ctx.out.info(&format!(
        "  alpn         {}",
        alpn.as_deref().unwrap_or("none")
    ));
    ctx.out.info(&format!("  trust        {trust_text}"));
    if rec.chain.is_empty() {
        ctx.out.info("  certificates none");
    } else {
        ctx.out
            .info("  certificate chain (display only, never a trust decision):");
        for (i, der) in rec.chain.iter().enumerate() {
            ctx.out.info(&format!("    [{i}]"));
            for l in crate::certs::describe(der).lines() {
                ctx.out.info(&format!("        {l}"));
            }
        }
    }
    if ctx.trust == Trust::Insecure {
        for (i, der) in rec.chain.iter().enumerate() {
            ctx.out.always(&format!(
                "WARNING: [{i}] sha256:{}",
                names::hex(&crate::certs::describe(der).sha256)
            ));
        }
    }
    let sig_json = match &rec.signature {
        Signature::Verified => "verified",
        Signature::Unchecked(_) => "unchecked",
        Signature::Failed(_) => "failed",
        Signature::NotChecked => "not_applicable",
    };
    let trust_json = match (&ctx.trust, e.resumed()) {
        (_, true) => "resumed",
        (Trust::Pins(_), _) => "pinned",
        (Trust::Insecure, _) => "insecure",
        (Trust::Refuse, _) => "refused",
    };
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("version", Json::opt_str(version)),
        ("suite", Json::opt_str(suite.map(names::suite))),
        (
            "suite_id",
            suite.map_or(Json::Null, |s| Json::UInt(u64::from(s))),
        ),
        ("group", Json::Null),
        (
            "signature_scheme",
            Json::opt_str(rec.scheme.map(names::scheme)),
        ),
        ("signature", Json::str(sig_json)),
        ("ems", e.ems().map_or(Json::Null, Json::Bool)),
        ("resumed", Json::Bool(e.resumed())),
        ("alpn", Json::opt_str(alpn.clone())),
        ("trust", Json::str(trust_json)),
        ("connect_ms", Json::UInt(ctx.connect_ms as u64)),
        ("handshake_ms", Json::UInt(hs_ms as u64)),
        ("chain", chain_json(&rec.chain)),
    ]));
    ctx.extra.push(("version", Json::opt_str(version)));
    ctx.extra
        .push(("suite", Json::opt_str(suite.map(names::suite))));
    ctx.extra.push(("resumed", Json::Bool(e.resumed())));
    ctx.extra.push(("trust", Json::str(trust_json)));
    ctx.extra.push(("certificates", chain_json(&rec.chain)));
}

fn write_keylog<E: View>(ctx: &Ctx<'_>, e: &E) {
    let Some(path) = &ctx.keylog else { return };
    let Some(random) = ctx.client_random else {
        ctx.out
            .warn("--keylog: the ClientHello random could not be read; nothing written");
        return;
    };
    let lines = e.key_log(&random);
    match keylog::append(Path::new(path), &lines) {
        Ok(()) => {
            ctx.out.info(&format!(
                "  keylog       {} line(s) appended to {path}",
                lines.len()
            ));
            ctx.out.event(&Json::obj(vec![
                ("event", Json::str("keylog")),
                ("lines", Json::UInt(lines.len() as u64)),
            ]));
        }
        Err(err) => ctx
            .out
            .warn(&format!("--keylog: cannot write {path}: {err}")),
    }
}

fn exchange<E: View>(d: &mut TcpDriver<E>, ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let fail = |e: &tlskit_io::DriveError, ctx: &Ctx<'_>| classify(e, &ctx.rec.borrow(), false);
    let mut received = 0u64;
    let mut peer_closed = false;
    if ctx.wants_tickets && d.engine().version() == Some(ProtocolVersion::Tls13) {
        // Tickets follow the server's Finished; give them a moment to arrive.
        let end = Instant::now() + Duration::from_millis(250);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match d.next_event(left) {
                Ok(tlskit::tls::Event::ApplicationData(b)) => {
                    received += b.len() as u64;
                    ctx.out.data(&b);
                }
                Ok(tlskit::tls::Event::PeerClosed) => {
                    peer_closed = true;
                    break;
                }
                Ok(_) => {}
                Err(tlskit_io::DriveError::Timeout) => break,
                Err(e) => return Err(fail(&e, ctx)),
            }
        }
    }
    let payload = std::mem::take(&mut ctx.payload);
    let sent = payload.len() as u64;
    for chunk in payload.chunks(8192) {
        if let Err(e) = d.send(chunk) {
            return Err(fail(&e, ctx));
        }
    }
    if sent > 0 {
        ctx.out.event(&Json::obj(vec![
            ("event", Json::str("data_sent")),
            ("bytes", Json::UInt(sent)),
        ]));
    }
    if ctx.wait && !peer_closed {
        loop {
            let t = if received == 0 && sent > 0 {
                ctx.timeout
            } else {
                ctx.idle
            };
            match d.recv(t) {
                Ok(Some(b)) => {
                    received += b.len() as u64;
                    ctx.out.data(&b);
                }
                Ok(None) => {
                    peer_closed = true;
                    break;
                }
                Err(tlskit_io::DriveError::Timeout) if received > 0 || sent == 0 => break,
                Err(e) => {
                    finish_counts(ctx, sent, received);
                    return Err(fail(&e, ctx));
                }
            }
        }
    }
    if !peer_closed {
        let _ = d.close();
        // Collect the peer's close_notify if it comes promptly; nothing here is an error.
        while let Ok(Some(b)) = d.recv(Duration::from_millis(300)) {
            received += b.len() as u64;
            ctx.out.data(&b);
        }
    }
    finish_counts(ctx, sent, received);
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("closed")),
        ("clean", Json::Bool(true)),
    ]));
    Ok(())
}

fn finish_counts(ctx: &mut Ctx<'_>, sent: u64, received: u64) {
    ctx.out.event(&Json::obj(vec![
        ("event", Json::str("data_received")),
        ("bytes", Json::UInt(received)),
    ]));
    ctx.extra.push(("bytes_sent", Json::UInt(sent)));
    ctx.extra.push(("bytes_received", Json::UInt(received)));
}

// ---- resumption: the engines are driven directly, because the front end has no resumption yet ----

const BIAS_MS: u64 = 1 << 40;

fn groups_of(s: &ClientSettings) -> Vec<u16> {
    if s.groups.is_empty() {
        vec![0x001d, 0x0017, 0x0018]
    } else {
        s.groups.clone()
    }
}

fn run_resumable(
    s: &ClientSettings,
    auth: CliAuth,
    stream: TcpStream,
    ctx: &mut Ctx<'_>,
    path: &Path,
    stored: Option<Stored>,
) -> Result<(), Failure> {
    let unix_now = now_unix_ms();
    let cfg_now = ctx.clock.now_ms() + BIAS_MS;
    let stored = stored.filter(|st| st.server().eq_ignore_ascii_case(&s.server_name));
    let t13_ok = s.ceiling >= ProtocolVersion::Tls13;
    let t12_ok = s.floor <= ProtocolVersion::Tls12;
    let plan13 = match &stored {
        Some(Stored::Tls13 { .. }) if t13_ok => true,
        Some(Stored::Tls12 { .. }) if t12_ok => false,
        _ => t13_ok,
    };
    let had_stored = stored.is_some();
    let (result, saved): (Result<(), Failure>, Option<Stored>) = if plan13 {
        let ticket = match stored {
            Some(Stored::Tls13 {
                server,
                suite,
                sha384,
                identity,
                psk,
                lifetime_secs,
                age_add,
                received_unix_ms,
            }) => {
                let age = unix_now.saturating_sub(received_unix_ms);
                if age > u64::from(lifetime_secs) * 1000 {
                    ctx.out.info(
                        "  session-file the stored ticket has expired; doing a full handshake",
                    );
                    None
                } else {
                    Ticket13::from_parts(
                        &identity,
                        &psk,
                        lifetime_secs,
                        age_add,
                        cfg_now.saturating_sub(age),
                        suite,
                        if sha384 {
                            KdfHash::Sha384
                        } else {
                            KdfHash::Sha256
                        },
                        &server,
                    )
                    .ok()
                }
            }
            _ => None,
        };
        let client = build13(s, auth, ticket, cfg_now)?;
        let (r, engine) = drive(client, stream, ctx);
        let saved = engine.and_then(|mut e| {
            let mut store = MemorySessionStore::new(8, Policy12::default());
            let now = ctx.clock.now_ms();
            e.store_tickets(&mut store, now);
            let t = store.take(&s.server_name, now)?;
            let age = now.saturating_sub(t.received_at_ms());
            Some(Stored::Tls13 {
                server: t.server_name().to_owned(),
                suite: t.suite(),
                sha384: t.hash() == KdfHash::Sha384,
                identity: t.identity().to_vec(),
                psk: t.psk().to_vec(),
                lifetime_secs: t.lifetime_secs(),
                age_add: t.age_add(),
                received_unix_ms: unix_now.saturating_sub(age),
            })
        });
        (r, saved)
    } else {
        let session = match stored {
            Some(Stored::Tls12 {
                server,
                suite,
                session_id,
                main_secret,
                ems,
                created_unix_ms,
                ticket,
            }) => {
                let age = unix_now.saturating_sub(created_unix_ms);
                let created = cfg_now.saturating_sub(age);
                let ticket = ticket.and_then(|t| {
                    let mut body = vec![0, 0, 0, 0];
                    body.extend_from_slice(&u16::try_from(t.len()).ok()?.to_be_bytes());
                    body.extend_from_slice(&t);
                    Ticket12::decode(&body, created).ok().flatten()
                });
                Some(Session12 {
                    session_id,
                    main_secret: Secret::new(main_secret),
                    suite,
                    extended_main_secret: ems,
                    created_at_ms: created,
                    server_name: server,
                    ticket,
                })
            }
            _ => None,
        };
        let (client, failure) = build12(s, auth, session, cfg_now)?;
        let (r, engine) = drive(client, stream, ctx);
        let r = match (r, failure.has_failed()) {
            (Ok(()), true) => Err(Failure::io("the operating-system random source failed")),
            (r, _) => r,
        };
        let saved = engine.and_then(|e| {
            let s12 = e.session()?;
            Some(Stored::Tls12 {
                server: s12.server_name.clone(),
                suite: s12.suite,
                session_id: s12.session_id.clone(),
                main_secret: s12.main_secret.as_bytes().to_vec(),
                ems: s12.extended_main_secret,
                created_unix_ms: unix_now,
                ticket: s12.ticket.as_ref().map(|t| t.as_bytes().to_vec()),
            })
        });
        (r, saved)
    };
    // Persist: the new session replaces the old one; a spent TLS 1.3 ticket with no successor is removed.
    match saved {
        Some(st) if result.is_ok() => match session::write(path, &st) {
            Ok(()) => ctx.out.info(&format!(
                "  session-file new session stored in {}",
                path.display()
            )),
            Err(e) => ctx.out.warn(&format!(
                "--session-file: cannot write {}: {e}",
                path.display()
            )),
        },
        _ if had_stored && plan13 => {
            let _ = std::fs::remove_file(path);
        }
        _ => {}
    }
    result
}

fn alpn_ext(s: &ClientSettings) -> Option<ClientExtension> {
    if s.alpn.is_empty() {
        return None;
    }
    let mut w = tlskit::wire::Writer::new();
    w.vec16(|w| {
        for p in &s.alpn {
            w.vec8(|w| {
                w.bytes(p);
                Ok(())
            })?;
        }
        Ok(())
    })
    .ok()?;
    Some(ClientExtension::Raw {
        typ: 16,
        data: w.into_vec(),
    })
}

fn build13(
    s: &ClientSettings,
    auth: CliAuth,
    ticket: Option<Ticket13>,
    cfg_now: u64,
) -> Result<tls13::Client<CliAuth>, Failure> {
    let groups = groups_of(s);
    let mut cfg = tls13::Config {
        server_name: Some(s.server_name.clone()),
        supported_groups: groups.clone(),
        key_share_groups: vec![NamedGroup(groups[0])],
        ..tls13::Config::default()
    };
    let suites: Vec<tls13::CipherSuite> = s
        .suites
        .iter()
        .filter(|c| (0x1301..=0x1305).contains(*c))
        .map(|c| tls13::CipherSuite(*c))
        .collect();
    if !suites.is_empty() {
        cfg.cipher_suites = suites;
    }
    if !s.sigalgs.is_empty() {
        cfg.signature_algorithms.clone_from(&s.sigalgs);
    }
    cfg.extensions = vec![
        ClientExtension::SupportedGroups,
        ClientExtension::KeyShare,
        ClientExtension::SupportedVersions,
        ClientExtension::SignatureAlgorithms,
        ClientExtension::Cookie,
        // Asking for tickets: a server issues none to a client that does not list a PSK mode (RFC 9846 4.3.9).
        ClientExtension::PskKeyExchangeModes(vec![1]),
    ];
    if !is_ip_literal(&s.server_name) {
        cfg.extensions.insert(0, ClientExtension::ServerName);
    }
    cfg.extensions.extend(alpn_ext(s));
    let all: Vec<NamedGroup> = groups.iter().map(|g| NamedGroup(*g)).collect();
    let inputs = random::client_inputs(&all, false)
        .map_err(|e| Failure::io(format!("cannot draw the handshake secrets: {e:?}")))?;
    let resume = ResumeConfig {
        ticket,
        now_ms: cfg_now,
        store_tickets: true,
    };
    let mut c = tls13::Client::new_with_resumption(cfg, inputs, auth, resume)
        .map_err(|e| Failure::usage(format!("the TLS 1.3 offer is refused: {e:?}")))?;
    c.set_record_version_policy(s.record_versions);
    Ok(c)
}

fn build12(
    s: &ClientSettings,
    auth: CliAuth,
    session: Option<Session12>,
    cfg_now: u64,
) -> Result<(tls12::Client<CliAuth>, tlskit::tls::RandomFailure), Failure> {
    if !s.alpn.is_empty() {
        return Err(Failure::usage(
            "--alpn is not supported together with --session-file on TLS 1.2 (the resuming TLS 1.2 engine builds its own ClientHello)",
        ));
    }
    let mut cfg = tls12::Config {
        server_name: Some(s.server_name.clone()),
        require_extended_master_secret: s.ems == tlskit::tls::ExtendedMainSecret::Required,
        tls13_capable: false,
        ..tls12::Config::default()
    };
    let suites: Vec<tls12_msg::CipherSuite> = s
        .suites
        .iter()
        .filter(|c| !(0x1301..=0x1305).contains(*c))
        .map(|c| tls12_msg::CipherSuite(*c))
        .collect();
    if !suites.is_empty() {
        cfg.cipher_suites = suites;
    }
    if !s.groups.is_empty() {
        cfg.groups = s.groups.iter().map(|g| tls12_msg::NamedGroup(*g)).collect();
    }
    if !s.sigalgs.is_empty() {
        cfg.signature_schemes = s
            .sigalgs
            .iter()
            .map(|x| tlskit::auth::SignatureScheme(*x))
            .collect();
    }
    let (rng, failure) = random::fail_closed();
    let mut resume = Resume12::new(Policy12::default(), cfg_now);
    if let Some(sess) = session {
        resume = resume.with_session(sess);
    }
    let mut c = tls12::Client::new_resuming(cfg, Box::new(rng), auth, resume)
        .map_err(|e| Failure::usage(format!("the TLS 1.2 offer is refused: {e:?}")))?;
    c.set_record_version_policy(s.record_versions);
    Ok((c, failure))
}
