//! `tlskit dtls connect` (DTLS 1.2, or DTLS 1.3 with `--dtls-version 1.3`) and `tlskit dtls listen` (the DTLS 1.2
//! test-peer server) over UDP.

use std::io::IsTerminal;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use tlskit::auth::{Authenticator, ProtocolVersion};
use tlskit::dtls::{self, Config as DtlsConfig};
use tlskit::dtls_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::dtls13_client::{self, Config as Dtls13Config};
use tlskit::tls12::Config as Config12;
use tlskit::tls12_msg::{CipherSuite as Suite12, NamedGroup as Group12};
use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::DatagramEngine;
use tlskit_io::udp::UdpDriver;
use tlskit_io::{DriveError, random};

use tlskit_pki::credential::Credential as PemCredential;

use crate::args::{Args, Flag, Spec};
use crate::certs;
use crate::common::{
    Failure, chain_json, classify, ems, groups, now_unix_ms, result_json, sigalgs, suites,
    timeout_secs, trust_flags, trust_mode,
};
use crate::json::Json;
use crate::names;
use crate::out::{Out, exit};
use crate::reach::{Reach, address_json, reach_flags};
use crate::secrets::Guarded;
use crate::show::{self, Field, ShowOpts, Stdout};
use crate::trust::{CliAuth, Signature, Trust};

const DEFAULT_MTU: u64 = 1200;

/// The `--help` of `dtls connect`.
#[must_use]
pub fn connect_spec() -> Spec {
    let mut flags = vec![
        Flag {
            name: "dtls-version",
            value: Some("1.2|1.3"),
            help: "the protocol version offered, one only (default 1.2)",
        },
        Flag {
            name: "sni",
            value: Some("NAME"),
            help: "server name to send and to show (default: HOST)",
        },
        Flag {
            name: "suites",
            value: Some("a,b"),
            help: "cipher suites of the version offered, by name or 0xNNNN",
        },
        Flag {
            name: "groups",
            value: Some("a,b"),
            help: "groups by name, as for `connect --groups` (default x25519, secp256r1, secp384r1; secp521r1, ffdhe and ML-KEM are not for DTLS 1.2)",
        },
        Flag {
            name: "sigalgs",
            value: Some("a,b"),
            help: "signature schemes to offer, by name (as for `connect --sigalgs`)",
        },
        Flag {
            name: "ems",
            value: Some("required|offered|off"),
            help: "extended main secret policy of DTLS 1.2 (default required); excludes --dtls-version 1.3",
        },
        Flag {
            name: "mtu",
            value: Some("BYTES"),
            help: "largest datagram payload (default 1200; handshake messages are fragmented to fit)",
        },
        Flag {
            name: "timeout",
            value: Some("SECONDS"),
            help: "limit for the handshake and for waiting for data (default 10)",
        },
        Flag {
            name: "send",
            value: Some("TEXT"),
            help: "send TEXT as one datagram after the handshake (default: stdin when not a terminal)",
        },
        Flag {
            name: "send-file",
            value: Some("PATH"),
            help: "send a file, split into datagrams",
        },
        Flag {
            name: "no-wait",
            value: None,
            help: "do not wait for a reply",
        },
        Flag {
            name: "idle",
            value: Some("MS"),
            help: "stop waiting for more data after MS milliseconds (default 1000)",
        },
        Flag {
            name: "json",
            value: None,
            help: "JSON lines on stdout",
        },
        Flag {
            name: "quiet",
            value: None,
            help: "no handshake report",
        },
    ];
    flags.extend(show::show_flags());
    flags.extend(trust_flags());
    flags.extend(reach_flags());
    Spec {
        name: "dtls connect",
        summary: "DTLS 1.2 client over UDP, or DTLS 1.3 with --dtls-version 1.3 (the engine retransmits and fragments by itself).\nTrust and exit codes are those of `tlskit connect`.",
        positionals: &["HOST:PORT"],
        flags,
    }
}

/// The `--help` of `dtls listen`.
#[must_use]
pub fn listen_spec() -> Spec {
    Spec {
        name: "dtls listen",
        summary: "DTLS 1.2 test-peer server (LAB USE ONLY). Serves one association (the first datagram's sender), echoes or answers --reply, then exits.",
        positionals: &["PORT"],
        flags: vec![
            Flag {
                name: "cert",
                value: Some("PEM"),
                help: "certificate chain, leaf first - required",
            },
            Flag {
                name: "key",
                value: Some("PEM"),
                help: "private key of the leaf (PKCS#8, PKCS#1 or SEC1 PEM file, unencrypted) - required",
            },
            Flag {
                name: "bind",
                value: Some("ADDR"),
                help: "address to bind (default 127.0.0.1)",
            },
            Flag {
                name: "mtu",
                value: Some("BYTES"),
                help: "largest datagram payload (default 1200)",
            },
            Flag {
                name: "reply",
                value: Some("TEXT"),
                help: "answer the first datagram with TEXT (default: echo)",
            },
            Flag {
                name: "timeout",
                value: Some("SECONDS"),
                help: "handshake and idle limit (default 10)",
            },
            Flag {
                name: "json",
                value: None,
                help: "JSON lines on stdout",
            },
            Flag {
                name: "quiet",
                value: None,
                help: "no report",
            },
        ],
    }
}

fn mtu(args: &Args) -> Result<usize, String> {
    let n = args.number("mtu").map_err(|e| e.0)?.unwrap_or(DEFAULT_MTU);
    if !(tlskit::dtls::MIN_PMTU as u64..=65_000).contains(&n) {
        return Err(format!(
            "--mtu must be between {} and 65000",
            tlskit::dtls::MIN_PMTU
        ));
    }
    Ok(usize::try_from(n).unwrap_or(1200))
}

/// Runs `dtls connect`.
#[must_use]
pub fn run_connect(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    let mut extra = Vec::new();
    let f = connect_inner(args, &out, &mut extra).err();
    if let Some(f) = &f {
        out.error(&f.message);
    }
    out.event(&result_json(f.as_ref(), extra));
    f.map_or(exit::OK, |f| f.code)
}

fn payload(args: &Args) -> Result<Vec<u8>, Failure> {
    if let Some(t) = args.value("send") {
        return Ok(t.as_bytes().to_vec());
    }
    if let Some(p) = args.value("send-file") {
        let file =
            std::fs::File::open(p).map_err(|e| Failure::usage(format!("--send-file {p}: {e}")))?;
        return crate::connect::read_capped(
            file,
            crate::connect::MAX_SEND,
            &format!("--send-file {p}"),
        )
        .map_err(Failure::usage);
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Ok(Vec::new());
    }
    crate::connect::read_capped(stdin.lock(), crate::connect::MAX_SEND, "stdin")
        .map_err(Failure::usage)
}

/// What both DTLS client engines say about the connection they made.
trait Negotiated: DatagramEngine {
    fn suite(&self) -> Option<u16>;
    /// The DTLS 1.2 engine draws from a source that cannot report an error (the DTLS 1.3 one takes it itself).
    fn random_failed(&self) -> bool {
        false
    }
}

impl<A: Authenticator> Negotiated for Guarded<dtls::Client<A>> {
    fn suite(&self) -> Option<u16> {
        self.inner().cipher_suite().map(|s| s.0)
    }
    fn random_failed(&self) -> bool {
        Guarded::random_failed(self)
    }
}

impl<A: Authenticator> Negotiated for dtls13_client::Client<A> {
    fn suite(&self) -> Option<u16> {
        self.cipher_suite().map(|s| s.0)
    }
}

/// What one `dtls connect` run was asked to do, whichever version it offers.
struct Run {
    reach: Reach,
    host: String,
    trust: Trust,
    timeout: Duration,
    idle: Duration,
    pmtu: usize,
    show: ShowOpts,
    version: &'static str,
}

/// The fields of `--show` that no DTLS engine can answer: it does not report its key exchange group or the
/// server's extensions, and an empty line would read as "none".
fn show_opts(args: &Args) -> Result<ShowOpts, Failure> {
    let show = ShowOpts::from_args(args, true, Stdout::PeerData).map_err(Failure::usage)?;
    let unknown = show.fields.iter().flatten().any(|f| match f {
        Field::Group => true,
        Field::Detail(fact) => fact.needs_connection(),
        _ => false,
    });
    if unknown {
        return Err(Failure::usage(
            "--show: `dtls connect` cannot tell the key exchange group or what the server's handshake messages carried; it shows the certificate fields, version, suite, sigalg, alpn, chain-length and address",
        ));
    }
    if show.fields.is_some() {
        if let Some(n) = ["send", "send-file"]
            .iter()
            .find(|n| args.value(n).is_some())
        {
            return Err(Failure::usage(format!(
                "--show prints values after the handshake and exchanges no data: it excludes --{n}"
            )));
        }
    }
    Ok(show)
}

fn connect_inner(
    args: &Args,
    out: &Out,
    extra: &mut Vec<(&'static str, Json)>,
) -> Result<(), Failure> {
    let dtls13 = match args.value("dtls-version") {
        None | Some("1.2") => false,
        Some("1.3") => true,
        Some(v) => {
            return Err(Failure::usage(format!(
                "--dtls-version: `{v}` is not 1.2 or 1.3"
            )));
        }
    };
    if dtls13 && args.value("ems").is_some() {
        return Err(Failure::usage(
            "--ems is a DTLS 1.2 policy: it excludes --dtls-version 1.3",
        ));
    }
    let reach = Reach::from_args(args, &args.positionals[0]).map_err(Failure::usage)?;
    let host = reach.target.host.clone();
    let server_name = args.value("sni").unwrap_or(&host).to_owned();
    let run = Run {
        trust: trust_mode(args)?,
        timeout: Duration::from_secs(timeout_secs(args).map_err(Failure::usage)?),
        idle: Duration::from_millis(
            args.number("idle")
                .map_err(|e| Failure::usage(e.0))?
                .unwrap_or(1000),
        ),
        pmtu: mtu(args).map_err(Failure::usage)?,
        show: show_opts(args)?,
        version: if dtls13 { "DTLS 1.3" } else { "DTLS 1.2" },
        reach,
        host,
    };
    let offered_suites = suites(args).map_err(Failure::usage)?;
    let offered_groups = groups(args).map_err(Failure::usage)?;
    let offered_sigalgs = sigalgs(args).map_err(Failure::usage)?;
    let pmtu = run.pmtu;
    if dtls13 {
        let mut cfg = Dtls13Config {
            server_name: Some(server_name),
            pmtu,
            ..Dtls13Config::default()
        };
        if let Some(s) = offered_suites {
            cfg.cipher_suites = s.into_iter().map(tlskit::tls13::CipherSuite).collect();
        }
        if let Some(g) = offered_groups {
            cfg.groups = g.into_iter().map(tlskit::tls13::NamedGroup).collect();
        }
        if let Some(s) = offered_sigalgs {
            cfg.signature_algorithms = s;
        }
        session(args, out, extra, &run, |auth, now| {
            dtls13_client::Client::new(cfg.clone(), random::boxed(), auth, now)
        })
    } else {
        let mut tls = Config12 {
            server_name: Some(server_name),
            require_extended_master_secret: ems(args).map_err(Failure::usage)?
                == tlskit::tls::ExtendedMainSecret::Required,
            ..Config12::default()
        };
        if let Some(s) = offered_suites {
            tls.cipher_suites = s.into_iter().map(Suite12).collect();
        }
        if let Some(g) = offered_groups {
            tls.groups = g.into_iter().map(Group12).collect();
        }
        if let Some(s) = offered_sigalgs {
            tls.signature_schemes = s.into_iter().map(tlskit::auth::SignatureScheme).collect();
        }
        session(args, out, extra, &run, |auth, now| {
            let cfg = DtlsConfig {
                tls: tls.clone(),
                pmtu,
                ..DtlsConfig::default()
            };
            let (rng, failure) = random::fail_closed();
            let client = dtls::Client::new(cfg, Box::new(rng), auth, now)?;
            // The source hands out zeros once it has failed: nothing computed after that may be sent.
            Ok(Guarded::new(client, failure))
        })
    }
}

/// The handshake with each address in turn, the report, and the data.
fn session<E: Negotiated>(
    args: &Args,
    out: &Out,
    extra: &mut Vec<(&'static str, Json)>,
    run: &Run,
    mut engine: impl FnMut(CliAuth, u64) -> tlskit::Result<E>,
) -> Result<(), Failure> {
    let Run {
        reach,
        host,
        trust,
        timeout,
        idle,
        pmtu,
        show,
        version,
    } = run;
    let (timeout, idle, pmtu) = (*timeout, *idle, *pmtu);
    // With --show stdout carries the values and nothing else: the run is a handshake, not an exchange.
    let show_only = show.fields.is_some();
    let data = if show_only {
        Vec::new()
    } else {
        payload(args)?
    };
    if *trust == Trust::Insecure {
        out.warn("--insecure: the server's certificate chain is NOT validated. Anyone on the path can impersonate this server. Pin it with --pin for a real check.");
    }
    // UDP has no connection to try, so a handshake is: each address in turn, with an equal share of what is left of
    // --timeout, until one answers. An address that answered anything that counts ends the search, whatever it said.
    let (candidates, source) = reach.candidates()?;
    let deadline = Instant::now() + timeout;
    let mut tried = None;
    let mut unanswered = Failure::io(format!("{host}: no address could be tried"));
    let mut found = None;
    for (i, &addr) in candidates.iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        let share = left / u32::try_from(candidates.len() - i).unwrap_or(u32::MAX);
        if share.is_zero() {
            break;
        }
        tried = Some(addr);
        let local = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local)
            .map_err(|e| Failure::io(format!("bind: {e}")))
            .and_then(|s| {
                s.connect(addr)
                    .map_err(|e| Failure::io(format!("connect {addr}: {e}")))?;
                Ok(s)
            });
        let socket = match socket {
            Ok(s) => s,
            Err(f) => {
                unanswered = f;
                continue;
            }
        };
        let clock = MonotonicClock::new();
        let (auth, rec) = CliAuth::new(trust.clone());
        let client = engine(auth, clock.now_ms())
            .map_err(|e| Failure::usage(format!("the DTLS offer is refused: {e:?}")))?;
        let mut d =
            UdpDriver::new(client, socket, clock).map_err(|e| Failure::io(e.to_string()))?;
        out.info(&format!(
            "tlskit dtls connect {}  (peer {addr}, {}, mtu {pmtu})",
            args.positionals[0],
            source.phrase()
        ));
        let t = Instant::now();
        match d.handshake(share) {
            Ok(()) => {
                found = Some((d, rec, t.elapsed()));
                break;
            }
            Err(e @ (DriveError::Io(_) | DriveError::Timeout)) if rec.borrow().chain.is_empty() => {
                unanswered = classify(&e, &rec.borrow(), true);
            }
            Err(e) => {
                extra.extend(address_json(addr, source));
                extra.extend(print_failed_chain(out, &rec.borrow()));
                return Err(classify(&e, &rec.borrow(), true));
            }
        }
    }
    if let Some(addr) = tried {
        extra.extend(address_json(addr, source));
    }
    let Some((mut d, rec, elapsed)) = found else {
        return Err(unanswered);
    };
    if d.engine().random_failed() {
        return Err(Failure::io("the operating-system random source failed"));
    }
    let hs_ms = elapsed.as_secs_f64() * 1000.0;
    let rec_b = rec.borrow().clone();
    let suite = d.engine().suite();
    out.info(&format!("  handshake    {hs_ms:.1} ms"));
    out.info(&format!("  version      {version}"));
    out.info(&format!(
        "  suite        {}",
        suite.map_or_else(|| "?".into(), names::suite)
    ));
    out.info(&format!(
        "  signature    {}",
        rec_b.scheme.map_or_else(
            || "none".into(),
            |s| match &rec_b.signature {
                Signature::Verified =>
                    format!("{} (verified under the leaf key)", names::scheme(s)),
                Signature::Unchecked(w) => format!("{} (NOT verified: {w})", names::scheme(s)),
                _ => names::scheme(s),
            }
        )
    ));
    out.info(&format!(
        "  trust        {}",
        match trust {
            Trust::Pins(_) => "pinned (the leaf matches a pin)",
            Trust::Insecure => "INSECURE: chain not validated",
            Trust::Refuse => "refused",
            Trust::Chain { .. } if rec_b.status_stapled => {
                "chain and name validated; stapled OCSP response says good"
            }
            Trust::Chain { .. } => "chain and name validated; revocation NOT checked",
        }
    ));
    out.info("  certificate chain (display only, never a trust decision):");
    for (i, der) in rec_b.chain.iter().enumerate() {
        out.info(&format!("    [{i}]"));
        for l in certs::describe(der).lines() {
            out.info(&format!("        {l}"));
        }
        if *trust == Trust::Insecure {
            out.always(&format!(
                "WARNING: [{i}] sha256:{}",
                names::hex(&certs::describe(der).sha256)
            ));
        }
    }
    let trust_json = match trust {
        Trust::Pins(_) => "pinned",
        Trust::Insecure => "insecure",
        Trust::Refuse => "refused",
        Trust::Chain { .. } => "validated",
    };
    if let Trust::Chain { .. } = trust {
        let revocation = if rec_b.status_stapled {
            "stapled_good"
        } else {
            "not_checked"
        };
        extra.push(("revocation", Json::str(revocation)));
    }
    out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("version", Json::str(*version)),
        ("suite", Json::opt_str(suite.map(names::suite))),
        (
            "signature_scheme",
            Json::opt_str(rec_b.scheme.map(names::scheme)),
        ),
        ("trust", Json::str(trust_json)),
        ("mtu", Json::UInt(pmtu as u64)),
        ("handshake_ms", Json::UInt(hs_ms as u64)),
        ("chain", chain_json(&rec_b.chain)),
    ]));
    extra.push(("version", Json::str(*version)));
    extra.push(("suite", Json::opt_str(suite.map(names::suite))));
    extra.push(("trust", Json::str(trust_json)));
    let shown = show::emit(
        show,
        &rec_b.chain,
        Some(&show::Connection {
            version: Some(if *version == "DTLS 1.3" {
                ProtocolVersion::Tls13
            } else {
                ProtocolVersion::Tls12
            }),
            suite,
            group: None,
            scheme: rec_b.scheme,
            alpn: None,
            peer: tried.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
            detail: None,
        }),
        i64::try_from(now_unix_ms() / 1000).unwrap_or(i64::MAX),
    );
    let fail = |e: &DriveError| classify(e, &rec.borrow(), false);
    let chunk = pmtu.saturating_sub(100).clamp(64, 16_000);
    let mut sent = 0u64;
    for c in data.chunks(chunk) {
        d.send(c).map_err(|e| fail(&e))?;
        sent += c.len() as u64;
    }
    let mut received = 0u64;
    if !show_only && !args.flag("no-wait") {
        loop {
            let t = if received == 0 && sent > 0 {
                timeout
            } else {
                idle
            };
            match d.recv(t) {
                Ok(Some(b)) => {
                    received += b.len() as u64;
                    out.data(&b);
                }
                Ok(None) => break,
                Err(DriveError::Timeout) if received > 0 || sent == 0 => break,
                Err(e) => return Err(fail(&e)),
            }
        }
    }
    let _ = d.close();
    out.event(&Json::obj(vec![
        ("event", Json::str("data_sent")),
        ("bytes", Json::UInt(sent)),
    ]));
    out.event(&Json::obj(vec![
        ("event", Json::str("data_received")),
        ("bytes", Json::UInt(received)),
    ]));
    extra.push(("bytes_sent", Json::UInt(sent)));
    extra.push(("bytes_received", Json::UInt(received)));
    shown.map_err(|m| Failure {
        code: exit::FAILURE,
        kind: "output_failed",
        message: m,
        alert: None,
    })
}

fn print_failed_chain(out: &Out, rec: &crate::trust::AuthRecord) -> Vec<(&'static str, Json)> {
    if rec.chain.is_empty() {
        return Vec::new();
    }
    out.info("certificate chain the server sent (display only, not validated):");
    for (i, der) in rec.chain.iter().enumerate() {
        out.info(&format!("  [{i}]"));
        for l in certs::describe(der).lines() {
            out.info(&format!("      {l}"));
        }
    }
    // A chain that failed validation is not answered with a pin to copy.
    if rec.trust_failure.is_some() && rec.refusal.is_none() {
        let leaf = certs::describe(&rec.chain[0]);
        out.info("to trust this server, pin it:");
        out.info(&format!("  --pin {}", leaf.pin()));
    }
    let refused = crate::common::refusal_json(rec);
    let mut event = vec![("event", Json::str("chain"))];
    event.extend(refused.clone());
    event.push(("chain", chain_json(&rec.chain)));
    out.event(&Json::obj(event));
    refused
}

/// Runs `dtls listen`.
#[must_use]
pub fn run_listen(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    match listen_inner(args, &out) {
        Ok(()) => exit::OK,
        Err((code, m)) => {
            out.error(&m);
            out.event(&result_json(Some(&Failure::of_code(code, m)), Vec::new()));
            code
        }
    }
}

fn listen_inner(args: &Args, out: &Out) -> Result<(), (i32, String)> {
    let usage = |m: String| (exit::USAGE, m);
    let port: u16 = args.positionals[0]
        .parse()
        .map_err(|_| usage("PORT is not a port number".into()))?;
    let cert_path = args
        .value("cert")
        .ok_or_else(|| usage("--cert is required".into()))?;
    let key_path = args
        .value("key")
        .ok_or_else(|| usage("--key is required".into()))?;
    let chain = certs::load_chain(
        &std::fs::read_to_string(cert_path).map_err(|e| usage(format!("--cert: {e}")))?,
    )
    .map_err(usage)?;
    let key = certs::load_private_key(
        &std::fs::read_to_string(key_path).map_err(|e| usage(format!("--key: {e}")))?,
    )
    .map_err(usage)?;
    // Before any socket: the key must be the leaf's.
    let credential = PemCredential::new(chain, key)
        .and_then(|c| c.check_server_key().map(|()| c))
        .map_err(|e| usage(format!("--cert {cert_path}, --key {key_path}: {e}")))?;
    let chain = credential.chain().to_vec();
    let signer = credential
        .signer(random::boxed())
        .map_err(|e| usage(format!("--key {key_path}: {e}")))?;
    if !signer.supports_tls12() {
        return Err(usage(
            "an ML-DSA key signs TLS 1.3 only, not TLS 1.2 or DTLS 1.2".into(),
        ));
    }
    let pmtu = mtu(args).map_err(usage)?;
    let timeout = Duration::from_secs(timeout_secs(args).map_err(usage)?);
    let bind = args.value("bind").unwrap_or("127.0.0.1");
    let socket = UdpSocket::bind((bind, port))
        .map_err(|e| (exit::IO, format!("cannot bind {bind}:{port}: {e}")))?;
    let local = socket.local_addr().map_err(|e| (exit::IO, e.to_string()))?;
    out.always(&format!(
        "listening on {local}  (UDP, test peer, not hardened: lab use only)"
    ));
    out.event(&Json::obj(vec![
        ("event", Json::str("listening")),
        ("address", Json::str(local.to_string())),
    ]));
    socket
        .set_read_timeout(None)
        .map_err(|e| (exit::IO, e.to_string()))?;
    let mut buf = vec![0u8; 65_536];
    let (n, peer) = socket
        .recv_from(&mut buf)
        .map_err(|e| (exit::IO, format!("receive: {e}")))?;
    socket
        .connect(peer)
        .map_err(|e| (exit::IO, format!("connect {peer}: {e}")))?;
    let mut secret = [0u8; 32];
    tlskit_io::os::fill_random(&mut secret).map_err(|e| (exit::IO, format!("{e}")))?;
    let tls = ServerConfig12::new(vec![Credential::ecdhe(chain, Box::new(signer))]);
    let mut cfg = DtlsServerConfig::new(tls, peer.to_string().into_bytes(), secret);
    cfg.pmtu = pmtu;
    let clock = MonotonicClock::new();
    // The engine's random source cannot fail: it is watched, and the association is dropped if it does.
    let (rng, failure) = random::fail_closed();
    let engine =
        DtlsServer::new(cfg, Box::new(rng)).map_err(|e| (exit::FAILURE, format!("{e:?}")))?;
    let mut engine = Guarded::new(engine, failure);
    let first = DatagramEngine::handle_datagram(&mut engine, clock.now_ms(), &buf[..n]);
    let mut d = UdpDriver::new(engine, socket, clock).map_err(|e| (exit::IO, e.to_string()))?;
    if let Err(e) = first {
        return Err((exit::FAILURE, format!("first datagram refused: {e:?}")));
    }
    d.handshake(timeout)
        .map_err(|e| (exit::FAILURE, format!("handshake failed: {e}")))?;
    out.info(&format!("  {peer}: handshake complete"));
    out.event(&Json::obj(vec![
        ("event", Json::str("handshake")),
        ("peer", Json::str(peer.to_string())),
    ]));
    let reply = args.value("reply").map(|r| r.as_bytes().to_vec());
    loop {
        match d.recv(timeout) {
            Ok(Some(data)) => {
                let answer = reply.clone().unwrap_or(data);
                d.send(&answer)
                    .map_err(|e| (exit::FAILURE, e.to_string()))?;
                if reply.is_some() {
                    let _ = d.close();
                    return Ok(());
                }
            }
            Ok(None) => return Ok(()),
            Err(DriveError::Timeout) => return Ok(()),
            Err(e) => return Err((exit::FAILURE, e.to_string())),
        }
    }
}
