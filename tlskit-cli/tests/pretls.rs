//! `--starttls PROTOCOL` and `--proxy URL`: the exchanges before the TLS handshake.
//!
//! The peers are fakes written here, one per protocol and per proxy type: a scripted cleartext exchange on a loopback
//! socket which, when it gave its go-ahead, relays the connection octet for octet to a `tlskit listen` of this
//! workspace, so that the handshake that follows is a real one. No third-party server or proxy is involved, and none
//! is claimed: what these tests show is that the tool sends what the specifications say and survives what a hostile
//! peer can answer.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::format_collect,
    clippy::doc_markdown
)]

mod support;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{HANG, HANG_SECS, J, Listener, Run, json_lines, pin_of, run};
use tlskit_cli::pretls;
use tlskit_cli::proxy::{self, Proxy, Scheme};
use tlskit_cli::starttls::{PROTOCOLS, Protocol};

const P256_SHA256: &str = "c373557f1daa42c878e497c9374c3154d93509650f6ac90775144bcfb80bac7c";
const TLS_NS: &str = "urn:ietf:params:xml:ns:xmpp-tls";
const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

// ---- the fakes ----

/// One accepted connection of a fake, and the record of what the client sent on it.
struct Conn {
    s: TcpStream,
    log: Arc<Mutex<Vec<String>>>,
}

impl Conn {
    fn note(&self, what: String) {
        self.log.lock().unwrap().push(what);
    }

    fn send(&mut self, data: impl AsRef<[u8]>) {
        let _ = self.s.write_all(data.as_ref());
    }

    /// Octets up to and including `end`, one at a time: what follows may be the client's `ClientHello`.
    fn until(&mut self, end: u8) -> Vec<u8> {
        let mut v = Vec::new();
        let mut b = [0u8; 1];
        while self.s.read(&mut b).unwrap_or(0) == 1 {
            v.push(b[0]);
            if b[0] == end {
                break;
            }
        }
        v
    }

    /// A line the client sent, recorded without its CRLF.
    fn line(&mut self) -> String {
        let l = String::from_utf8_lossy(&self.until(b'\n')).into_owned();
        let l = l.trim_end_matches(['\r', '\n']).to_owned();
        self.note(l.clone());
        l
    }

    /// An XML tag the client sent, recorded as it came.
    fn tag(&mut self) -> String {
        let t = String::from_utf8_lossy(&self.until(b'>')).into_owned();
        self.note(t.clone());
        t
    }

    /// Exactly `n` octets, recorded in hex; zeros, and no record, when the client left before sending them.
    fn exact(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        if n > 0 && self.s.read_exact(&mut v).is_ok() {
            self.note(hex(&v));
        }
        v
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What a fake does with a connection when its script is over.
enum Next {
    /// Relay every octet to and from this address: the TLS server behind the fake.
    Relay(SocketAddr),
    /// The fake has nothing more to say: it ends its side of the connection and reads until the client ends its own.
    /// Whatever the client still sends is recorded as `EXTRA`. A client that wrongly goes on finds the end at once.
    Close,
    /// Say nothing and keep the connection open until the client leaves (recording `EXTRA` in the same way).
    Stall,
}

/// A fake server on loopback. It serves every connection made to it, each on its own thread, for as long as the test
/// process lives.
struct Fake {
    addr: SocketAddr,
    log: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

impl Fake {
    fn start(script: impl Fn(&mut Conn) -> Next + Send + Sync + 'static) -> Self {
        Self::start_on(TcpListener::bind("127.0.0.1:0").unwrap(), script)
    }

    /// As [`Fake::start`] on a listener the test bound itself (another loopback address).
    fn start_on(
        l: TcpListener,
        script: impl Fn(&mut Conn) -> Next + Send + Sync + 'static,
    ) -> Self {
        let addr = l.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (the_log, count, script) = (log.clone(), connections.clone(), Arc::new(script));
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { break };
                count.fetch_add(1, Ordering::SeqCst);
                let (log, script) = (the_log.clone(), script.clone());
                std::thread::spawn(move || {
                    s.set_read_timeout(Some(HANG)).unwrap();
                    let mut c = Conn { s, log };
                    match script(&mut c) {
                        Next::Relay(to) => relay(c.s, to),
                        next => {
                            if matches!(next, Next::Close) {
                                let _ = c.s.shutdown(Shutdown::Write);
                            }
                            let mut rest = Vec::new();
                            let _ = c.s.read_to_end(&mut rest);
                            if !rest.is_empty() {
                                c.note(format!("EXTRA {}", hex(&rest)));
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            log,
            connections,
        }
    }

    fn target(&self) -> String {
        self.addr.to_string()
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

/// Copies both directions until either side ends.
fn relay(client: TcpStream, to: SocketAddr) {
    let Ok(server) = TcpStream::connect(to) else {
        return;
    };
    let _ = client.set_read_timeout(Some(HANG));
    let _ = server.set_read_timeout(Some(HANG));
    let (mut c2, mut s2) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let back = std::thread::spawn(move || {
        let _ = std::io::copy(&mut s2, &mut c2);
        let _ = c2.shutdown(Shutdown::Write);
    });
    let (mut c, mut s) = (client, server);
    let _ = std::io::copy(&mut c, &mut s);
    let _ = s.shutdown(Shutdown::Write);
    let _ = back.join();
}

/// How a fake behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The exchange of the specification; then the TLS server.
    Good,
    /// The server does not advertise the upgrade (or, where there is no advertisement, declines it).
    NoOffer,
    /// The server advertises the upgrade and refuses the command.
    Refuse,
    /// The go-ahead and, in the same write, more cleartext; then the TLS server.
    Inject,
}

const INJECTED: &str = "250 INJECTED-CLEARTEXT\r\n";

fn mysql_handshake(with_ssl: bool) -> Vec<u8> {
    let mut p = vec![10u8];
    p.extend_from_slice(b"8.0.99-fake\0");
    p.extend_from_slice(&[7, 0, 0, 0]);
    p.extend_from_slice(b"abcdefgh");
    p.push(0);
    // The lower capability flags: everything, with or without CLIENT_SSL (0x0800).
    p.extend_from_slice(&if with_ssl { [0xff, 0xff] } else { [0xff, 0xf7] });
    p.push(0x21);
    p.extend_from_slice(&[2, 0]);
    p.extend_from_slice(&[0xff, 0xff]);
    p.push(21);
    p.extend_from_slice(&[0u8; 10]);
    p.extend_from_slice(b"ijklmnopqrst\0");
    p.extend_from_slice(b"mysql_native_password\0");
    let mut packet = vec![p.len() as u8, 0, 0, 0];
    packet.extend_from_slice(&p);
    packet
}

fn ldap_response(result_code: u8, diagnostic: &str, with_name: bool) -> Vec<u8> {
    let mut op = vec![
        0x0a,
        0x01,
        result_code,
        0x04,
        0x00,
        0x04,
        diagnostic.len() as u8,
    ];
    op.extend_from_slice(diagnostic.as_bytes());
    if with_name {
        op.extend_from_slice(&[0x8a, STARTTLS_OID.len() as u8]);
        op.extend_from_slice(STARTTLS_OID.as_bytes());
    }
    let mut m = vec![
        0x30,
        (op.len() + 5) as u8,
        0x02,
        0x01,
        0x01,
        0x78,
        op.len() as u8,
    ];
    m.extend_from_slice(&op);
    m
}

/// The server side of the upgrade exchange of `p`. Returns whether the go-ahead was given.
fn speak(p: Protocol, mode: Mode, c: &mut Conn) -> bool {
    let go = |c: &mut Conn, ahead: &str, refusal: &str| -> bool {
        match mode {
            Mode::Refuse => {
                c.send(refusal);
                false
            }
            Mode::Inject => {
                c.send(format!("{ahead}{INJECTED}"));
                true
            }
            _ => {
                c.send(ahead);
                true
            }
        }
    };
    let offer = mode != Mode::NoOffer;
    match p {
        Protocol::Smtp | Protocol::Lmtp => {
            c.send("220-mx.example.test ESMTP\r\n220 ready\r\n");
            c.line();
            c.send("250-mx.example.test greets you\r\n250-PIPELINING\r\n");
            c.send(if offer {
                "250-STARTTLS\r\n250 SIZE 1000\r\n"
            } else {
                "250 SIZE 1000\r\n"
            });
            if !offer {
                return false;
            }
            c.line();
            go(
                c,
                "220 Ready to start TLS\r\n",
                "454 TLS not available due to temporary reason\r\n",
            )
        }
        Protocol::Imap => {
            c.send("* OK IMAP4rev2 server ready\r\n");
            c.line();
            c.send(if offer {
                "* CAPABILITY IMAP4rev2 STARTTLS LOGINDISABLED\r\nt1 OK CAPABILITY completed\r\n"
            } else {
                "* CAPABILITY IMAP4rev2 AUTH=PLAIN\r\nt1 OK CAPABILITY completed\r\n"
            });
            if !offer {
                return false;
            }
            c.line();
            go(
                c,
                "t2 OK Begin TLS negotiation now\r\n",
                "t2 NO TLS negotiation can't be initiated\r\n",
            )
        }
        Protocol::Pop3 => {
            c.send("+OK POP3 server ready\r\n");
            c.line();
            c.send("+OK Capability list follows\r\nTOP\r\nUSER\r\n");
            c.send(if offer { "STLS\r\n.\r\n" } else { ".\r\n" });
            if !offer {
                return false;
            }
            c.line();
            go(
                c,
                "+OK Begin TLS negotiation\r\n",
                "-ERR Command not permitted\r\n",
            )
        }
        Protocol::Ftp => {
            c.send("220-Welcome\r\n free text, 220 is not the end\r\n220 FTP ready\r\n");
            c.line();
            if !offer {
                c.send("502 Command not implemented\r\n");
                return false;
            }
            go(
                c,
                "234 AUTH TLS OK\r\n",
                "431 Need some unavailable resource\r\n",
            )
        }
        Protocol::Nntp => {
            c.send("200 news.example.test ready\r\n");
            c.line();
            c.send("101 Capability list:\r\nVERSION 2\r\nREADER\r\n");
            c.send(if offer { "STARTTLS\r\n.\r\n" } else { ".\r\n" });
            if !offer {
                return false;
            }
            c.line();
            go(
                c,
                "382 Continue with TLS negotiation\r\n",
                "580 Can not initiate TLS negotiation\r\n",
            )
        }
        Protocol::Sieve => {
            c.send("\"IMPLEMENTATION\" \"Example1 ManageSieved v001\"\r\n\"SIEVE\" \"fileinto vacation\"\r\n");
            if offer {
                c.send("\"StaRTTLS\"\r\n");
            }
            c.send("\"VERSION\" \"1.0\"\r\nOK\r\n");
            if !offer {
                return false;
            }
            c.line();
            go(c, "oK\r\n", "NO \"TLS is not available\"\r\n")
        }
        Protocol::Ldap => {
            c.exact(31);
            match mode {
                Mode::NoOffer => {
                    c.send(ldap_response(2, "unsupported extended operation", false));
                    false
                }
                Mode::Refuse => {
                    c.send(ldap_response(52, "TLS not available", true));
                    false
                }
                Mode::Inject => {
                    let mut m = ldap_response(0, "", true);
                    m.extend_from_slice(INJECTED.as_bytes());
                    c.send(m);
                    true
                }
                Mode::Good => {
                    c.send(ldap_response(0, "", true));
                    true
                }
            }
        }
        Protocol::Xmpp | Protocol::XmppServer => {
            c.until(b'>');
            c.tag();
            let ns = if p == Protocol::Xmpp {
                "jabber:client"
            } else {
                "jabber:server"
            };
            c.send(format!(
                "<?xml version='1.0'?><stream:stream from='im.example.test' id='t7AMCin9' version='1.0' xml:lang='en' xmlns='{ns}' xmlns:stream='http://etherx.jabber.org/streams'>"
            ));
            c.send("<stream:features>");
            if offer {
                c.send(format!("<starttls xmlns='{TLS_NS}'><required/></starttls>"));
            }
            c.send("<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>");
            if !offer {
                return false;
            }
            c.tag();
            match mode {
                Mode::Refuse => {
                    c.send(format!("<failure xmlns='{TLS_NS}'/></stream:stream>"));
                    false
                }
                Mode::Inject => {
                    c.send(format!("<proceed xmlns='{TLS_NS}'/>{INJECTED}"));
                    true
                }
                _ => {
                    c.send(format!("<proceed xmlns='{TLS_NS}'/>"));
                    true
                }
            }
        }
        Protocol::Postgres => {
            c.exact(8);
            match mode {
                Mode::NoOffer | Mode::Refuse => {
                    c.send("N");
                    false
                }
                Mode::Inject => {
                    c.send(format!("S{INJECTED}"));
                    true
                }
                Mode::Good => {
                    c.send("S");
                    true
                }
            }
        }
        Protocol::Mysql => {
            match mode {
                Mode::NoOffer => {
                    c.send(mysql_handshake(false));
                    return false;
                }
                Mode::Refuse => {
                    // An ERR packet instead of the handshake packet.
                    c.send([3u8, 0, 0, 0, 0xff, 0x10, 0x04]);
                    return false;
                }
                Mode::Inject => {
                    // There is no reply to the SSLRequest: the cleartext that must not be there comes behind the
                    // handshake packet, and is still unread when the request has been sent.
                    let mut m = mysql_handshake(true);
                    m.extend_from_slice(INJECTED.as_bytes());
                    c.send(m);
                }
                Mode::Good => c.send(mysql_handshake(true)),
            }
            c.exact(36);
            true
        }
    }
}

/// A fake of `p` in front of the TLS server at `backend`.
fn front(p: Protocol, mode: Mode, backend: SocketAddr) -> Fake {
    Fake::start(move |c| {
        if speak(p, mode, c) {
            Next::Relay(backend)
        } else {
            Next::Close
        }
    })
}

/// A fake that writes `script` and has nothing more to say.
fn scripted(script: &'static [u8]) -> Fake {
    Fake::start(move |c| {
        c.send(script);
        Next::Close
    })
}

/// A fake that writes `script` and then stays silent, the connection open.
fn stalled(script: &'static [u8]) -> Fake {
    Fake::start(move |c| {
        c.send(script);
        Next::Stall
    })
}

// ---- reading what the tool said ----

fn event<'a>(lines: &'a [J], name: &str, step: Option<&str>) -> &'a J {
    lines
        .iter()
        .find(|l| {
            l.get("event").and_then(J::str) == Some(name)
                && step.is_none_or(|s| l.get("step").and_then(J::str) == Some(s))
        })
        .unwrap_or_else(|| panic!("no {name} event ({step:?}) in {lines:?}"))
}

fn text<'a>(j: &'a J, k: &str) -> &'a str {
    j.get(k)
        .and_then(J::str)
        .unwrap_or_else(|| panic!("no string `{k}` in {j:?}"))
}

fn strings(j: &J, k: &str) -> Vec<String> {
    match j.get(k) {
        Some(J::Arr(a)) => a.iter().map(|x| x.str().unwrap().to_owned()).collect(),
        other => panic!("`{k}` is not an array: {other:?}"),
    }
}

/// `tlskit cert TARGET --json ARGS`, with a limit that only ends a hung test.
fn observe(target: &str, args: &[&str]) -> (Run, Vec<J>) {
    let mut all = vec!["cert", target, "--json"];
    all.extend_from_slice(args);
    if !args.contains(&"--timeout") {
        all.extend(["--timeout", HANG_SECS]);
    }
    let r = run(&all, None);
    let lines = json_lines(&r.stdout);
    (r, lines)
}

/// The outcome, the exit code and the message of the final result.
fn outcome(r: &Run, lines: &[J]) -> (String, i32, String) {
    let res = event(lines, "result", None);
    let code = res.get("exit_code").and_then(J::num).unwrap() as i32;
    assert_eq!(code, r.code, "the result says the exit code");
    (
        text(res, "outcome").to_owned(),
        code,
        res.get("error")
            .and_then(J::str)
            .unwrap_or_default()
            .to_owned(),
    )
}

fn observed_leaf(lines: &[J]) -> String {
    let o = event(lines, "observation", None);
    match o.get("chain") {
        Some(J::Arr(c)) => text(&c[0], "sha256").to_owned(),
        other => panic!("no chain: {other:?}"),
    }
}

fn temp_file(name: &str, content: &[u8]) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "tlskit-pretls-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(&p, content).unwrap();
    p.to_string_lossy().into_owned()
}

// ---- STARTTLS ----

/// What the report must say of a good exchange with the fake of each protocol, and what the fake must have received.
fn expected(
    p: Protocol,
) -> (
    Option<&'static str>,
    Vec<&'static str>,
    &'static str,
    Vec<String>,
) {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    match p {
        Protocol::Smtp => (
            Some("220 mx.example.test ESMTP"),
            vec!["PIPELINING", "STARTTLS", "SIZE 1000"],
            "220 Ready to start TLS",
            s(&["EHLO [127.0.0.1]", "STARTTLS"]),
        ),
        Protocol::Lmtp => (
            Some("220 mx.example.test ESMTP"),
            vec!["PIPELINING", "STARTTLS", "SIZE 1000"],
            "220 Ready to start TLS",
            s(&["LHLO [127.0.0.1]", "STARTTLS"]),
        ),
        Protocol::Imap => (
            Some("* OK IMAP4rev2 server ready"),
            vec!["IMAP4rev2", "STARTTLS", "LOGINDISABLED"],
            "OK Begin TLS negotiation now",
            s(&["t1 CAPABILITY", "t2 STARTTLS"]),
        ),
        Protocol::Pop3 => (
            Some("+OK POP3 server ready"),
            vec!["TOP", "USER", "STLS"],
            "+OK Begin TLS negotiation",
            s(&["CAPA", "STLS"]),
        ),
        Protocol::Ftp => (
            Some("220 Welcome"),
            vec![],
            "234 AUTH TLS OK",
            s(&["AUTH TLS"]),
        ),
        Protocol::Nntp => (
            Some("200 news.example.test ready"),
            vec!["VERSION 2", "READER", "STARTTLS"],
            "382 Continue with TLS negotiation",
            s(&["CAPABILITIES", "STARTTLS"]),
        ),
        Protocol::Sieve => (
            Some("OK"),
            vec![
                "IMPLEMENTATION Example1 ManageSieved v001",
                "SIEVE fileinto vacation",
                "StaRTTLS",
                "VERSION 1.0",
            ],
            "oK",
            s(&["STARTTLS"]),
        ),
        Protocol::Ldap => (
            None,
            vec![],
            "resultCode 0 (success)",
            // SEQUENCE { INTEGER 1, [APPLICATION 23] { [0] "1.3.6.1.4.1.1466.20037" } }
            vec![format!(
                "301d02010177188016{}",
                hex(STARTTLS_OID.as_bytes())
            )],
        ),
        Protocol::Xmpp => (
            Some(
                "<stream:stream from='im.example.test' id='t7AMCin9' version='1.0' xml:lang='en' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>",
            ),
            vec!["starttls (required)", "mechanisms"],
            "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
            s(&[
                "<stream:stream to='localhost' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>",
                "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
            ]),
        ),
        Protocol::XmppServer => (
            Some(
                "<stream:stream from='im.example.test' id='t7AMCin9' version='1.0' xml:lang='en' xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams'>",
            ),
            vec!["starttls (required)", "mechanisms"],
            "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
            s(&[
                "<stream:stream to='localhost' version='1.0' xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams'>",
                "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
            ]),
        ),
        Protocol::Postgres => (
            None,
            vec![],
            "S",
            // Int32(8) and Int32(80877103) = 0x04d2162f, most significant octet first.
            s(&["0000000804d2162f"]),
        ),
        Protocol::Mysql => (
            Some("MySQL protocol 10, server version 8.0.99-fake"),
            vec!["capability flags 0xffffffff", "CLIENT_SSL"],
            "none: the handshake follows the SSLRequest",
            // Length 32, sequence 1; CLIENT_SSL | CLIENT_PROTOCOL_41 = 0x00000a00, the maximum packet size 2^24, the
            // server's character set 0x21, 23 octets of zero: every integer least significant octet first.
            vec![format!("20000001000a00000000000121{}", "00".repeat(23))],
        ),
    }
}

#[test]
fn every_protocol_upgrades_and_the_handshake_that_follows_is_the_servers() {
    let tls = Listener::p256(&[]);
    for p in PROTOCOLS {
        let fake = front(p, Mode::Good, tls.addr);
        // The name is `localhost`: the XMPP stream header carries it, and it is not sent as the EHLO argument.
        let target = format!("localhost:{}", fake.addr.port());
        let (r, lines) = observe(&target, &["--starttls", p.word(), "--ipv4"]);
        assert_eq!(r.code, 0, "{}: {}", p.word(), r.stdout);
        let (greeting, capabilities, reply, sent) = expected(p);
        let note = event(&lines, "pre_tls", Some("starttls"));
        assert_eq!(text(note, "protocol"), p.word());
        assert_eq!(note.get("upgraded"), Some(&J::Bool(true)), "{}", p.word());
        assert_eq!(
            note.get("trusted"),
            Some(&J::Bool(false)),
            "what the server said in the clear is never called trusted"
        );
        assert_eq!(
            note.get("greeting").and_then(J::str),
            greeting,
            "{}",
            p.word()
        );
        assert_eq!(strings(note, "capabilities"), capabilities, "{}", p.word());
        assert_eq!(text(note, "reply"), reply, "{}", p.word());
        assert_eq!(fake.log(), sent, "what the {} fake received", p.word());
        assert_eq!(
            strings(event(&lines, "connected", None), "pre_tls"),
            ["starttls"]
        );
        // The handshake ran with the server behind the fake, and the upgrade exchange was not part of it.
        assert_eq!(observed_leaf(&lines), P256_SHA256, "{}", p.word());
        assert_eq!(
            text(event(&lines, "observation", None), "sni"),
            "localhost",
            "{}",
            p.word()
        );
    }
}

#[test]
fn the_report_names_the_upgrade_and_what_the_server_said() {
    let tls = Listener::p256(&[]);
    let fake = front(Protocol::Smtp, Mode::Good, tls.addr);
    let r = run(
        &[
            "cert",
            &fake.target(),
            "--starttls",
            "smtp",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    for want in [
        "  before TLS   starttls",
        "  starttls     smtp: greeting \"220 mx.example.test ESMTP\"; offers PIPELINING, STARTTLS, SIZE 1000; go-ahead \"220 Ready to start TLS\"",
        "  version      TLS 1.3",
    ] {
        assert!(
            r.stdout.contains(want),
            "missing {want:?} in:\n{}",
            r.stdout
        );
    }
    // `connect` decides trust as it always does, says the same on stderr, and the data is exchanged under TLS.
    let tls = Listener::p256(&["--reply", "PONG"]);
    let fake = front(Protocol::Imap, Mode::Good, tls.addr);
    let pin = pin_of("p256.crt.pem", false);
    let r = run(
        &[
            "connect",
            &fake.target(),
            "--starttls",
            "imap",
            "--pin",
            &pin,
            "--send",
            "PING",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "PONG");
    assert!(
        r.stderr.contains("  starttls     imap: greeting \"* OK IMAP4rev2 server ready\"; offers IMAP4rev2, STARTTLS, LOGINDISABLED; go-ahead \"OK Begin TLS negotiation now\""),
        "{}",
        r.stderr
    );
    assert_eq!(
        fake.log(),
        ["t1 CAPABILITY", "t2 STARTTLS"],
        "PING went to the TLS server, not to the fake"
    );
    // Without a pin the server is refused exactly as without --starttls.
    let r = run(
        &[
            "connect",
            &fake.target(),
            "--starttls",
            "imap",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 3, "{}", r.stderr);
}

#[test]
fn a_server_that_does_not_offer_tls_is_refused_and_is_sent_nothing_more() {
    // The backend is a port nothing listens on: no refusal may get as far as relaying.
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    for p in PROTOCOLS {
        let fake = front(p, Mode::NoOffer, nowhere);
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word()]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("starttls_refused", 1),
            "{}: {error}",
            p.word()
        );
        assert!(
            error.contains(&format!("the {} server does not offer TLS", p.word())),
            "{}: {error}",
            p.word()
        );
        let log = fake.log();
        assert!(
            !log.iter().any(|l| l.starts_with("EXTRA")),
            "{}: nothing follows a refusal, least of all a ClientHello: {log:?}",
            p.word()
        );
        // Where the protocol advertises the upgrade, the command is not even tried.
        let command = match p {
            Protocol::Smtp | Protocol::Lmtp | Protocol::Nntp | Protocol::Sieve => Some("STARTTLS"),
            Protocol::Imap => Some("t2 STARTTLS"),
            Protocol::Pop3 => Some("STLS"),
            Protocol::Xmpp | Protocol::XmppServer => {
                Some("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
            }
            // No advertisement: the request is the question (ftp, ldap, postgres); mysql sends nothing at all.
            _ => None,
        };
        if let Some(c) = command {
            assert!(!log.iter().any(|l| l == c), "{}: {log:?}", p.word());
        }
        if p == Protocol::Mysql {
            assert!(log.is_empty(), "{log:?}");
        }
        let note = event(&lines, "pre_tls", Some("starttls"));
        assert_eq!(note.get("upgraded"), Some(&J::Bool(false)));
    }
    // The capabilities that were offered instead are in the message.
    let fake = front(Protocol::Smtp, Mode::NoOffer, nowhere);
    let (r, lines) = observe(&fake.target(), &["--starttls", "smtp"]);
    assert!(
        outcome(&r, &lines)
            .2
            .contains("no STARTTLS keyword in its EHLO reply (it offers: PIPELINING, SIZE 1000)"),
        "{}",
        r.stdout
    );
}

#[test]
fn a_refused_upgrade_command_ends_the_run() {
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    for (p, want) in [
        (
            Protocol::Smtp,
            "refused STARTTLS: 454 TLS not available due to temporary reason",
        ),
        (Protocol::Lmtp, "refused STARTTLS: 454 "),
        (
            Protocol::Imap,
            "refused STARTTLS: NO TLS negotiation can't be initiated",
        ),
        (Protocol::Pop3, "refused STLS: -ERR Command not permitted"),
        (
            Protocol::Ftp,
            "it answered AUTH TLS with 431 Need some unavailable resource",
        ),
        (
            Protocol::Nntp,
            "refused STARTTLS: 580 Can not initiate TLS negotiation",
        ),
        (
            Protocol::Sieve,
            "refused STARTTLS: NO \"TLS is not available\"",
        ),
        (
            Protocol::Ldap,
            "resultCode 52 (unavailable): TLS not available",
        ),
        (Protocol::Xmpp, "refused STARTTLS with <failure/>"),
        (Protocol::XmppServer, "refused STARTTLS with <failure/>"),
        (Protocol::Postgres, "answered the SSLRequest with N"),
        (
            Protocol::Mysql,
            "answered the connection with an error packet",
        ),
    ] {
        let fake = front(p, Mode::Refuse, nowhere);
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word()]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("starttls_refused", 1),
            "{}: {error}",
            p.word()
        );
        assert!(error.contains(want), "{}: {error}", p.word());
        assert!(
            !fake.log().iter().any(|l| l.starts_with("EXTRA")),
            "{}: {:?}",
            p.word(),
            fake.log()
        );
    }
    // A greeting that is not the protocol's go, each in its own words.
    for (p, script, want) in [
        (
            Protocol::Smtp,
            &b"554 No SMTP service here\r\n"[..],
            "greeting is not 220: 554 No SMTP service here",
        ),
        (
            Protocol::Imap,
            b"* BYE overloaded\r\n",
            "greeting is not OK: * BYE overloaded",
        ),
        (
            Protocol::Imap,
            b"* PREAUTH IMAP4rev2 server logged in as Smith\r\n",
            "greeted with PREAUTH",
        ),
        (Protocol::Pop3, b"-ERR go away\r\n", "greeting is not +OK"),
        (
            Protocol::Ftp,
            b"421 Service not available, closing control connection.\r\n",
            "greeting is not 220: 421 ",
        ),
        (
            Protocol::Nntp,
            b"502 Service permanently unavailable\r\n",
            "greeting is not 200 or 201",
        ),
        (
            Protocol::Sieve,
            b"BYE \"too many connections\"\r\n",
            "greeting is not OK",
        ),
        (
            Protocol::Postgres,
            b"E\x00\x00\x00\x10SFATAL\x00secret-text\x00\x00",
            "an error message (not shown",
        ),
        // messageID 0: an unsolicited notification, not the answer, whatever result code it carries.
        (
            Protocol::Ldap,
            b"\x30\x0c\x02\x01\x00\x78\x07\x0a\x01\x00\x04\x00\x04\x00",
            "did not answer the StartTLS request (message 0, an unsolicited notification)",
        ),
        (
            Protocol::Ldap,
            b"\x30\x0c\x02\x01\x02\x78\x07\x0a\x01\x00\x04\x00\x04\x00",
            "did not answer the StartTLS request (message with another ID)",
        ),
    ] {
        let fake = scripted(script);
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word()]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("starttls_refused", 1),
            "{}: {error}",
            p.word()
        );
        assert!(error.contains(want), "{}: {error}", p.word());
        assert!(!r.stdout.contains("secret-text"), "{}", r.stdout);
    }
}

#[test]
fn an_imap_greeting_with_capabilities_saves_the_capability_command() {
    let tls = Listener::p256(&[]);
    let backend = tls.addr;
    let fake = Fake::start(move |c| {
        c.send("* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN] ready\r\n");
        c.line();
        // An untagged line before the tagged reply is not the reply.
        c.send("* OK still here\r\nt2 OK go\r\n");
        Next::Relay(backend)
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "imap"]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(fake.log(), ["t2 STARTTLS"]);
    let note = event(&lines, "pre_tls", Some("starttls"));
    assert_eq!(
        strings(note, "capabilities"),
        ["IMAP4rev1", "STARTTLS", "AUTH=PLAIN"]
    );
    assert_eq!(observed_leaf(&lines), P256_SHA256);
}

/// The STARTTLS injection (RFC 7457 section 2.2). The fake gives its go-ahead and more cleartext in one write, then
/// relays to a real TLS server: a client that skipped, discarded or buffered the extra octets would complete the
/// handshake. The tool must end the run instead, and say why.
#[test]
fn cleartext_behind_the_go_ahead_is_refused_and_never_read_as_protocol_data() {
    let tls = Listener::p256(&[]);
    for p in PROTOCOLS {
        let fake = front(p, Mode::Inject, tls.addr);
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word()]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("protocol_error", 1),
            "{}: {error}",
            p.word()
        );
        assert!(
            error.contains(&format!(
                "the peer sent more data in the clear after the go-ahead of the {} upgrade",
                p.word()
            )),
            "{}: {error}",
            p.word()
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.get("event").and_then(J::str) == Some("observation")),
            "{}: no handshake may be reported",
            p.word()
        );
        assert!(
            !r.stdout.contains("INJECTED") && !r.stderr.contains("INJECTED"),
            "{}: the injected text is not read, so it cannot be shown",
            p.word()
        );
        assert_eq!(
            event(&lines, "pre_tls", Some("starttls")).get("upgraded"),
            Some(&J::Bool(false))
        );
    }
}

/// The same attack, timed so that the cleartext arrives after the tool looked: the fake waits for the first octet of
/// the `ClientHello` and only then answers in the clear. Those octets reach the TLS engine as a record, which they are
/// not, and the handshake fails; they are never taken for a reply of the cleartext protocol.
#[test]
fn cleartext_that_arrives_after_the_client_hello_fails_the_handshake() {
    let fake = Fake::start(|c| {
        c.send("220 mx.example.test ESMTP\r\n");
        c.line();
        c.send("250-mx.example.test\r\n250 STARTTLS\r\n");
        c.line();
        c.send("220 Ready to start TLS\r\n");
        c.exact(1);
        c.send("250 INJECTED-CLEARTEXT and more of it, enough to look like a record body\r\n");
        Next::Stall
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "smtp"]);
    let (kind, code, _) = outcome(&r, &lines);
    assert_eq!(code, 1, "{}", r.stdout);
    assert_ne!(kind, "ok");
    assert!(
        !lines
            .iter()
            .any(|l| l.get("event").and_then(J::str) == Some("observation")),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("INJECTED"), "{}", r.stdout);
    assert_eq!(
        fake.log()[..3],
        ["EHLO [127.0.0.1]", "STARTTLS", "16"],
        "the first octet after the go-ahead was a handshake record (type 22)"
    );
    // The upgrade itself had succeeded: the failure is the handshake's.
    assert_eq!(
        event(&lines, "pre_tls", Some("starttls")).get("upgraded"),
        Some(&J::Bool(true))
    );
}

#[test]
fn malformed_and_oversized_replies_end_the_run_without_echoing_them() {
    static LONG_LINE: [u8; 70_000] = [b'A'; 70_000];
    fn many_lines(prefix: &str, n: usize) -> &'static [u8] {
        let mut v = Vec::new();
        for _ in 0..n {
            v.extend_from_slice(prefix.as_bytes());
        }
        v.leak()
    }
    let cases: Vec<(Protocol, &'static [u8], &str)> = vec![
        // Not the protocol at all.
        (Protocol::Smtp, b"hello there\r\n", "does not start with a three-digit reply code"),
        (Protocol::Smtp, b"220mx no separator\r\n", "not followed by a space or a hyphen"),
        (Protocol::Ftp, b"SSH-2.0-OpenSSH\r\n", "three-digit reply code"),
        (Protocol::Nntp, b"\x16\x03\x01\x00\x05hello\n", "three-digit response code"),
        (Protocol::Pop3, b"220 not pop3\r\n", "neither +OK nor -ERR"),
        (Protocol::Imap, b"220 not imap\r\n", "not an IMAP greeting"),
        (Protocol::Imap, b"* OK ready\r\n+ go on\r\n", "neither untagged nor the tagged reply"),
        (Protocol::Imap, b"* OK ready\r\n* CAPABILITY {5}\r\n", "sent a literal"),
        (Protocol::Sieve, b"\"IMPLEMENTATION\" {4}\r\n", "sent a literal string"),
        (Protocol::Ldap, b"HTTP/1.1 400 Bad Request\r\n\r\n", "not an LDAP extended response"),
        // A length in the long form with four octets is legal (X.690 clause 8.1.3.5); this one is refused for its size.
        (Protocol::Ldap, b"\x30\x84\x7f\xff\xff\xff", "longer than 4096 octets"),
        (Protocol::Ldap, b"\x30\x82\x10\x01", "longer than 4096 octets"),
        // A search result where the extended response belongs, and a truncated element.
        (Protocol::Ldap, b"\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x00\x04\x00\x04\x00", "not an LDAP extended response"),
        (Protocol::Ldap, b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x7f\x04\x00", "not an LDAP extended response"),
        (Protocol::Xmpp, b"<html><body>no</body></html>", "did not answer with an XMPP stream header"),
        (Protocol::Xmpp, b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>", "did not answer with an XMPP stream header"),
        (Protocol::Postgres, b"X", "neither S nor N"),
        (Protocol::Mysql, b"\x05\x00\x00\x00\x09abcd", "not a MySQL handshake packet"),
        (Protocol::Mysql, b"\x0a\x00\x00\x00\x0aabcdefghi", "not a MySQL handshake packet"),
        (Protocol::Mysql, b"\x05\x00\x00\x01\x0aabc\x00", "not a MySQL handshake packet"),
        (Protocol::Mysql, b"\xff\xff\xff\x00\x0a", "longer than 1024 octets"),
        // Too long, too many.
        (Protocol::Smtp, &LONG_LINE, "a line of more than 4096 octets"),
        (Protocol::Pop3, &LONG_LINE, "a line of more than 4096 octets"),
        (Protocol::Xmpp, &LONG_LINE, "more than 65536 octets"),
        (Protocol::Smtp, many_lines("220-and more\r\n", 400), "more than 128 lines"),
        (Protocol::Imap, many_lines("* OK noise\r\n", 400), "more than 128 lines"),
    ];
    for (p, script, want) in cases {
        let fake = scripted(script);
        let t = Instant::now();
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word()]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("protocol_error", 1),
            "{}: {error}",
            p.word()
        );
        assert!(error.contains(want), "{}: {error}", p.word());
        assert!(!error.contains("AAAA"), "what was read is not echoed");
        assert!(t.elapsed() < HANG, "bounded in time as well");
    }
    // A list that never ends is cut at the line bound.
    for (p, head, line) in [
        (Protocol::Pop3, "+OK hello\r\n+OK list\r\n", "X-CAP\r\n"),
        (Protocol::Nntp, "200 hello\r\n101 list\r\n", "X-CAP\r\n"),
        (Protocol::Sieve, "", "\"X-CAP\"\r\n"),
        (Protocol::Xmpp, "<stream:stream><stream:features>", "<x/>"),
    ] {
        let mut script = head.as_bytes().to_vec();
        script.extend_from_slice(many_lines(line, 400));
        let fake = scripted(script.leak());
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word()]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("protocol_error", 1),
            "{}: {error}",
            p.word()
        );
        assert!(error.contains("more than 128"), "{}: {error}", p.word());
    }
}

#[test]
fn a_silent_or_dripping_server_is_cut_off_at_the_timeout() {
    // Silence after half a greeting.
    for p in [
        Protocol::Smtp,
        Protocol::Imap,
        Protocol::Xmpp,
        Protocol::Mysql,
        Protocol::Postgres,
    ] {
        let fake = stalled(b"22");
        let (r, lines) = observe(&fake.target(), &["--starttls", p.word(), "--timeout", "1"]);
        let (kind, code, error) = outcome(&r, &lines);
        // `22` is half a line for some of them and a wrong answer for others; none of them may hang.
        if matches!(p, Protocol::Postgres) {
            assert_eq!((kind.as_str(), code), ("protocol_error", 1), "{error}");
        } else {
            assert_eq!(
                (kind.as_str(), code),
                ("timeout", 4),
                "{}: {error}",
                p.word()
            );
        }
    }
    // One octet at a time, each well inside any per-read timeout, for far longer than the limit: the limit is on the
    // exchange, not on a read. The fake records how long the client stayed.
    let stayed = Arc::new(Mutex::new(None));
    let record = stayed.clone();
    let fake = Fake::start(move |c| {
        let t = Instant::now();
        loop {
            if c.s.write_all(b"2").is_err() || t.elapsed() > Duration::from_secs(90) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        *record.lock().unwrap() = Some(t.elapsed());
        Next::Stall
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "smtp", "--timeout", "2"]);
    let (kind, code, _) = outcome(&r, &lines);
    assert_eq!((kind.as_str(), code), ("timeout", 4), "{}", r.stdout);
    let t = Instant::now();
    let stayed = loop {
        if let Some(d) = *stayed.lock().unwrap() {
            break d;
        }
        assert!(t.elapsed() < HANG, "the fake never saw the client leave");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        stayed < Duration::from_secs(60),
        "the client left at its deadline, not when the line was full: {stayed:?}"
    );
}

#[test]
fn what_the_server_said_is_escaped_and_cut_before_it_is_shown() {
    let tls = Listener::p256(&[]);
    let backend = tls.addr;
    let fake = Fake::start(move |c| {
        // An escape sequence, a right-to-left override, and a greeting far longer than a report line.
        let mut g = b"220 mx \x1b[31mRED\x1b[0m \xe2\x80\xaeevil ".to_vec();
        g.extend_from_slice(&[b'g'; 1000]);
        g.extend_from_slice(b"\r\n");
        c.send(g);
        c.line();
        c.send("250-mx\r\n250-X\x07BELL\r\n250 STARTTLS\r\n");
        c.line();
        c.send("220 go\r\n");
        Next::Relay(backend)
    });
    let r = run(
        &[
            "cert",
            &fake.target(),
            "--starttls",
            "smtp",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        !r.stdout.contains('\u{1b}')
            && !r.stdout.contains('\u{7}')
            && !r.stdout.contains('\u{202e}'),
        "no control or bidirectional character reaches the terminal"
    );
    let line = r
        .stdout
        .lines()
        .find(|l| l.starts_with("  starttls "))
        .expect("the starttls line");
    assert!(
        line.contains("220 mx \\u{001b}[31mRED\\u{001b}[0m \\u{202e}evil ggg"),
        "{line}"
    );
    assert!(line.contains("X\\u{0007}BELL"), "{line}");
    assert!(
        line.len() < 600,
        "the greeting is cut: {} characters",
        line.len()
    );
    // JSON carries the same text, cut, and a parser gives the characters back.
    let (r, lines) = observe(&fake.target(), &["--starttls", "smtp"]);
    assert_eq!(r.code, 0);
    assert!(!r.stdout.contains('\u{1b}'));
    let note = event(&lines, "pre_tls", Some("starttls"));
    let g = text(note, "greeting");
    assert!(
        g.starts_with("220 mx \u{1b}[31mRED\u{1b}[0m \u{202e}evil ggg"),
        "{g:?}"
    );
    assert_eq!(g.chars().count(), pretls::MAX_SHOWN);
    assert_eq!(strings(note, "capabilities"), ["X\u{7}BELL", "STARTTLS"]);
}

#[test]
fn starttls_name_is_the_name_in_the_exchange() {
    let tls = Listener::p256(&[]);
    let fake = front(Protocol::Smtp, Mode::Good, tls.addr);
    let (r, _) = observe(
        &fake.target(),
        &[
            "--starttls",
            "smtp",
            "--starttls-name",
            "client.example.test",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(fake.log(), ["EHLO client.example.test", "STARTTLS"]);
    let fake = front(Protocol::Xmpp, Mode::Good, tls.addr);
    let (r, lines) = observe(
        &fake.target(),
        &["--starttls", "xmpp", "--starttls-name", "im.example.test"],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(
        fake.log()[0],
        "<stream:stream to='im.example.test' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"
    );
    // The name of the exchange is not the name of the handshake: that is still the target's (here an address).
    assert_eq!(
        event(&lines, "observation", None).get("sni"),
        Some(&J::Null)
    );
}

#[test]
fn usage_errors_are_found_before_any_connection() {
    let fake = Fake::start(|_| Next::Close);
    let t = fake.target();
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["cert", &t, "--starttls", "gopher"],
            "is not one of smtp, lmtp, imap, pop3, ftp, ldap, xmpp, xmpp-server, postgres, mysql, nntp, sieve",
        ),
        (
            vec!["cert", &t, "--starttls-name", "a.example"],
            "--starttls-name needs --starttls",
        ),
        (
            vec![
                "cert",
                &t,
                "--starttls",
                "imap",
                "--starttls-name",
                "a.example",
            ],
            "the imap upgrade carries no name",
        ),
        (
            vec!["cert", &t, "--starttls", "smtp", "--starttls-name", "a b"],
            "is not a host name or an IP address",
        ),
        (
            vec![
                "cert",
                &t,
                "--starttls",
                "smtp",
                "--starttls-name",
                "x\r\nRSET",
            ],
            "is not a host name or an IP address",
        ),
        (
            vec![
                "cert",
                &t,
                "--starttls",
                "xmpp",
                "--starttls-name",
                "x'/><a",
            ],
            "is not a host name or an IP address",
        ),
        (
            vec![
                "connect",
                &t,
                "--insecure",
                "--proxy",
                "https://proxy.example:443",
            ],
            "a proxy over TLS (https://) is not supported",
        ),
        (
            vec![
                "connect",
                &t,
                "--insecure",
                "--proxy",
                "ftp://proxy.example",
            ],
            "the scheme is http, socks5 or socks5h",
        ),
        (
            vec!["connect", &t, "--insecure", "--proxy", "proxy.example:3128"],
            "expected http://HOST[:PORT]",
        ),
        (
            vec![
                "connect",
                &t,
                "--insecure",
                "--proxy",
                "http://user:pw@proxy.example:3128",
            ],
            "credentials do not go in the URL",
        ),
        (
            vec![
                "connect",
                &t,
                "--insecure",
                "--proxy",
                "http://proxy.example:3128/path",
            ],
            "no path, query or fragment",
        ),
        (
            vec![
                "connect",
                &t,
                "--insecure",
                "--proxy",
                "http://proxy.example:0",
            ],
            "the port is a number from 1 to 65535",
        ),
        (
            vec!["connect", &t, "--insecure", "--proxy", "http://::1:3128"],
            "IPv6 in brackets",
        ),
        (
            vec!["probe", &t, "--proxy-auth-file", "x"],
            "--proxy-auth-file needs --proxy",
        ),
        (
            vec!["probe", &t, "--proxy-header", "A: b"],
            "--proxy-header needs --proxy",
        ),
        (
            vec![
                "expiry",
                &t,
                "--proxy",
                "socks5://127.0.0.1:1",
                "--proxy-header",
                "A: b",
            ],
            "only an http:// proxy takes header fields",
        ),
        (
            vec![
                "expiry",
                &t,
                "--proxy",
                "http://127.0.0.1:1",
                "--proxy-header",
                "Host: evil",
            ],
            "the tool writes Host itself",
        ),
        (
            vec![
                "expiry",
                &t,
                "--proxy",
                "http://127.0.0.1:1",
                "--proxy-header",
                "Proxy-Authorization: Basic eDp5",
            ],
            "use --proxy-auth-file",
        ),
        (
            vec![
                "expiry",
                &t,
                "--proxy",
                "http://127.0.0.1:1",
                "--proxy-header",
                "A b: c",
            ],
            "the field name is not a token",
        ),
        (
            vec![
                "expiry",
                &t,
                "--proxy",
                "http://127.0.0.1:1",
                "--proxy-header",
                "A: b\r\nX: y",
            ],
            "a control character is not allowed",
        ),
        (
            vec![
                "expiry",
                &t,
                "--proxy",
                "http://127.0.0.1:1",
                "--proxy-header",
                "no colon",
            ],
            "expected `NAME: VALUE`",
        ),
        (
            vec!["dtls", "connect", &t, "--insecure", "--starttls", "smtp"],
            "unknown flag `--starttls`",
        ),
        (
            vec![
                "dtls",
                "connect",
                &t,
                "--insecure",
                "--proxy",
                "http://127.0.0.1:1",
            ],
            "unknown flag `--proxy`",
        ),
    ];
    for (args, want) in cases {
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains(want), "{args:?}: {}", r.stderr);
    }
    // A flag of a connection given with a file is refused, as the other connection flags are.
    let r = run(
        &["cert", &support::data("p256.crt.pem"), "--starttls", "smtp"],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    // A host that cannot be written into a CONNECT request line.
    let r = run(
        &[
            "connect",
            "bad host:443",
            "--insecure",
            "--proxy",
            "http://127.0.0.1:1",
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("cannot be named to a proxy"),
        "{}",
        r.stderr
    );
    assert_eq!(
        fake.connections.load(Ordering::SeqCst),
        0,
        "no usage error may reach the network"
    );
    // The credentials file: unusable ones are usage errors, and the content is in no message.
    for (content, want) in [
        (
            &b"no-colon-here-SECRETWORD\n"[..],
            "expected one line USER:PASSWORD",
        ),
        (
            b"user:SECRETWORD\nsecond:line\n",
            "expected exactly one line",
        ),
        (b":SECRETWORD\n", "the user is empty"),
        (
            b"user:SECRET\x07WORD\n",
            "a control character is not allowed",
        ),
        (b"user:\xff\xfeSECRETWORD\n", "--proxy-auth-file"),
    ] {
        let path = temp_file("bad-auth", content);
        let r = run(
            &[
                "cert",
                &t,
                "--proxy",
                "http://127.0.0.1:1",
                "--proxy-auth-file",
                &path,
            ],
            None,
        );
        assert_eq!(r.code, 2, "{}", r.stderr);
        assert!(r.stderr.contains(want), "{}", r.stderr);
        assert!(!r.stderr.contains("SECRET"), "{}", r.stderr);
        let _ = std::fs::remove_file(path);
    }
    let r = run(
        &[
            "cert",
            &t,
            "--proxy",
            "http://127.0.0.1:1",
            "--proxy-auth-file",
            "no-such-file.txt",
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    let long = temp_file("long-auth", &[b'a'; 5000]);
    let r = run(
        &[
            "cert",
            &t,
            "--proxy",
            "socks5://127.0.0.1:1",
            "--proxy-auth-file",
            &long,
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    let _ = std::fs::remove_file(long);
    // SOCKS5 carries a user and a password of at most 255 octets each.
    let mut big = b"u:".to_vec();
    big.extend_from_slice(&[b'p'; 256]);
    let path = temp_file("big-auth", &big);
    let r = run(
        &[
            "cert",
            &t,
            "--proxy",
            "socks5://127.0.0.1:1",
            "--proxy-auth-file",
            &path,
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("1 to 255 octets each"), "{}", r.stderr);
    let _ = std::fs::remove_file(path);
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
}

// ---- the proxies ----

/// How an HTTP proxy fake answers a CONNECT request.
#[derive(Clone, Copy)]
enum Answer {
    /// These octets, then a tunnel to the backend.
    Tunnel(&'static str),
    /// These octets, and no tunnel.
    Only(&'static [u8]),
    /// These octets, then silence.
    Stall(&'static [u8]),
}

/// An HTTP proxy: reads the request up to the empty line, answers, and tunnels to `backend` whatever name the request
/// gave (the names used here do not resolve: only a proxy can have reached the backend).
fn http_proxy(answer: Answer, backend: SocketAddr) -> Fake {
    Fake::start(move |c| {
        while !c.line().is_empty() {}
        match answer {
            Answer::Tunnel(head) => {
                c.send(head);
                Next::Relay(backend)
            }
            Answer::Only(octets) => {
                c.send(octets);
                Next::Close
            }
            Answer::Stall(octets) => {
                c.send(octets);
                Next::Stall
            }
        }
    })
}

const OK_200: &str = "HTTP/1.1 200 Connection established\r\nProxy-Agent: fake\r\n\r\n";

#[test]
fn an_http_proxy_tunnels_with_connect_and_the_handshake_is_the_targets() {
    let tls = Listener::p256(&[]);
    let proxy = http_proxy(Answer::Tunnel(OK_200), tls.addr);
    let url = format!("http://{}", proxy.target());
    let target = format!("name.invalid:{}", tls.addr.port());
    let (r, lines) = observe(&target, &["--proxy", &url]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(
        proxy.log(),
        [
            format!("CONNECT {target} HTTP/1.1"),
            format!("Host: {target}"),
            String::new()
        ],
        "the request names the target and carries nothing else"
    );
    let connected = event(&lines, "connected", None);
    assert_eq!(strings(connected, "pre_tls"), ["proxy"]);
    assert_eq!(
        text(connected, "peer"),
        proxy.target(),
        "the TCP connection went to the proxy"
    );
    assert_eq!(text(connected, "name"), "name.invalid");
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(text(note, "scheme"), "http");
    assert_eq!(text(note, "proxy"), url);
    assert_eq!(text(note, "target"), target);
    assert_eq!(text(note, "auth"), "none");
    assert_eq!(text(note, "reply"), "HTTP/1.1 200 Connection established");
    let o = event(&lines, "observation", None);
    assert_eq!(
        text(o, "sni"),
        "name.invalid",
        "the handshake is with the target, by its name"
    );
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    // The human report says that a tunnel was used.
    let r = run(
        &["cert", &target, "--proxy", &url, "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let want = format!(
        "  proxy        tunnel through {url} to {target} (HTTP/1.1 200 Connection established)"
    );
    assert!(
        r.stdout.contains(&want),
        "missing {want:?} in:\n{}",
        r.stdout
    );
    assert!(r.stdout.contains("  before TLS   proxy"), "{}", r.stdout);

    // Any 2xx opens the tunnel; Content-Length and Transfer-Encoding in it are ignored (RFC 9110 section 9.3.6), an
    // interim answer before it is skipped, and a bare LF ends a line.
    for head in [
        "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.0 200 \r\n\r\n",
        "HTTP/1.1 200\n\n",
        "HTTP/1.1 100 Continue\r\nX: y\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        // As many interim answers as the reference says are taken (`proxy::MAX_INTERIM`, four), then the final one.
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
    ] {
        let proxy = http_proxy(Answer::Tunnel(head), tls.addr);
        let (r, lines) = observe(&target, &["--proxy", &format!("http://{}", proxy.target())]);
        assert_eq!(r.code, 0, "{head:?}: {}", r.stdout);
        assert_eq!(observed_leaf(&lines), P256_SHA256, "{head:?}");
    }
}

#[test]
fn proxy_credentials_come_from_a_file_and_appear_nowhere_else() {
    let tls = Listener::p256(&[]);
    let proxy = http_proxy(Answer::Tunnel(OK_200), tls.addr);
    let url = format!("http://{}", proxy.target());
    let target = format!("name.invalid:{}", tls.addr.port());
    // The example of RFC 7617 section 2: user-id "Aladdin", password "open sesame".
    let auth = temp_file("auth", b"Aladdin:open sesame\r\n");
    for json in [true, false] {
        let mut args = vec![
            "cert",
            &target,
            "--proxy",
            &url,
            "--proxy-auth-file",
            &auth,
            "--proxy-header",
            "X-Trace:  abc def ",
            "--timeout",
            HANG_SECS,
        ];
        if json {
            args.push("--json");
        }
        let r = run(&args, None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        for secret in ["open sesame", "QWxhZGRpbjpvcGVuIHNlc2FtZQ", "Aladdin"] {
            assert!(
                !r.stdout.contains(secret) && !r.stderr.contains(secret),
                "{secret:?} must not be shown"
            );
        }
        if json {
            let lines = json_lines(&r.stdout);
            assert_eq!(
                text(event(&lines, "pre_tls", Some("proxy")), "auth"),
                "basic"
            );
        } else {
            assert!(
                r.stdout
                    .contains("credentials were sent to the proxy in the clear"),
                "{}",
                r.stdout
            );
        }
    }
    assert_eq!(
        proxy.log()[..5],
        [
            format!("CONNECT {target} HTTP/1.1"),
            format!("Host: {target}"),
            "Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==".to_owned(),
            "X-Trace: abc def".to_owned(),
            String::new()
        ]
    );
    // A password may hold a colon and spaces at its ends: only the line ending is removed.
    let auth2 = temp_file("auth2", b"hello: wor:ld \n");
    let proxy = http_proxy(Answer::Tunnel(OK_200), tls.addr);
    let (r, _) = observe(
        &target,
        &[
            "--proxy",
            &format!("http://{}", proxy.target()),
            "--proxy-auth-file",
            &auth2,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(
        proxy.log()[2],
        format!(
            "Proxy-Authorization: Basic {}",
            proxy::base64(b"hello: wor:ld ")
        )
    );
    let _ = std::fs::remove_file(auth);
    let _ = std::fs::remove_file(auth2);
}

#[test]
fn base64_is_the_encoding_of_the_specifications() {
    // RFC 7617 section 2 and RFC 9110 section 9.3.6 give these two credentials.
    assert_eq!(
        proxy::base64(b"Aladdin:open sesame"),
        "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );
    assert_eq!(proxy::base64(b"hello:world"), "aGVsbG86d29ybGQ=");
    assert_eq!(proxy::base64(b""), "");
    assert_eq!(proxy::base64(b"abc"), "YWJj");
    // The last two values of the alphabet of RFC 4648 section 4: 62 is `+`, 63 is `/`.
    assert_eq!(proxy::base64(&[0xfb, 0xff]), "+/8=");
}

#[test]
fn an_http_proxy_that_refuses_or_misbehaves_ends_the_run() {
    static LONG: [u8; 70_000] = [b'h'; 70_000];
    fn headers(n: usize) -> &'static [u8] {
        let mut v = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..n {
            v.extend_from_slice(format!("X-{i}: y\r\n").as_bytes());
        }
        v.leak()
    }
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let cases: Vec<(&'static [u8], &str, i32, &str)> = vec![
        (b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
         "proxy_refused", 4, "the proxy wants authentication (HTTP/1.1 407 Proxy Authentication Required; Proxy-Authenticate: Basic realm=\"corp\"): give Basic credentials with --proxy-auth-file"),
        (b"HTTP/1.1 403 Forbidden\r\n\r\nno", "proxy_refused", 4, "the proxy did not open a tunnel to name.invalid:443: HTTP/1.1 403 Forbidden"),
        (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", "proxy_refused", 4, "HTTP/1.1 502 Bad Gateway"),
        (b"HTTP/1.1 301 Moved\r\nLocation: http://elsewhere/\r\n\r\n", "proxy_refused", 4, "HTTP/1.1 301 Moved"),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "proxy_refused", 4, "HTTP/1.1 101"),
        (b"220 mail.example ESMTP\r\n", "protocol_error", 1, "did not answer the CONNECT request with an HTTP status line"),
        (b"HTTP/2 200\r\n\r\n", "protocol_error", 1, "HTTP status line"),
        (b"HTTP/1.1 2000 OK\r\n\r\n", "protocol_error", 1, "HTTP status line"),
        (b"HTTP/1.1 20 OK\r\n\r\n", "protocol_error", 1, "HTTP status line"),
        (b"HTTP/1.1  200 OK\r\n\r\n", "protocol_error", 1, "HTTP status line"),
        (b"\x05\x00", "timeout", 4, "timed out"),
        (&LONG, "protocol_error", 1, "a line of more than 4096 octets"),
        (headers(200), "protocol_error", 1, "more than 128 header lines"),
        // One interim answer more than `proxy::MAX_INTERIM`: the final answer behind it is not waited for.
        (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
         "protocol_error", 1, "interim answers and no final one (more than 4 of them)"),
        (b"HTTP/1.1 200 OK\r\nX: unfinished", "timeout", 4, "timed out"),
    ];
    for (answer, kind, code, want) in cases {
        let (how, timeout) = if kind == "timeout" {
            (Answer::Stall(answer), "1")
        } else {
            (Answer::Only(answer), HANG_SECS)
        };
        let proxy = http_proxy(how, nowhere);
        let (r, lines) = observe(
            "name.invalid:443",
            &[
                "--proxy",
                &format!("http://{}", proxy.target()),
                "--timeout",
                timeout,
            ],
        );
        let (k, c, error) = outcome(&r, &lines);
        assert_eq!((k.as_str(), c), (kind, code), "{want}: {error}");
        assert!(error.contains(want), "{error}");
        assert!(!error.contains("hhhh"));
        assert!(
            !proxy.log().iter().any(|l| l.starts_with("EXTRA")),
            "nothing follows a refusal: {:?}",
            proxy.log()
        );
    }
    // With credentials given, a 407 says that they were not accepted, and still shows none of them.
    let auth = temp_file("auth407", b"user:SECRETWORD\n");
    let proxy = http_proxy(
        Answer::Only(b"HTTP/1.1 407 Nope\r\nProxy-Authenticate: Negotiate\r\n\r\n"),
        nowhere,
    );
    let (r, lines) = observe(
        "name.invalid:443",
        &[
            "--proxy",
            &format!("http://{}", proxy.target()),
            "--proxy-auth-file",
            &auth,
        ],
    );
    let (k, c, error) = outcome(&r, &lines);
    assert_eq!((k.as_str(), c), ("proxy_refused", 4));
    assert!(
        error.contains("were not accepted, or it wants another scheme than Basic"),
        "{error}"
    );
    assert!(
        !r.stdout.contains("SECRETWORD") && !r.stdout.contains(&proxy::base64(b"user:SECRETWORD"))
    );
    let _ = std::fs::remove_file(auth);
    // A hostile status line is escaped where it is shown.
    let proxy = http_proxy(Answer::Only(b"HTTP/1.1 403 \x1b[2Jgone\r\n\r\n"), nowhere);
    let r = run(
        &[
            "cert",
            "name.invalid:443",
            "--proxy",
            &format!("http://{}", proxy.target()),
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 4);
    assert!(!r.stderr.contains('\u{1b}'), "{:?}", r.stderr);
    assert!(
        r.stderr.contains("HTTP/1.1 403 \\u{001b}[2Jgone"),
        "{}",
        r.stderr
    );
}

/// How a SOCKS5 fake behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Socks {
    /// No authentication, a reply with an IPv4 bound address.
    Open,
    /// The username/password method; a reply with a DOMAINNAME bound address (variable length).
    Password,
    /// No acceptable method.
    NoMethod,
    /// The username/password method, and the credentials are refused.
    BadPassword,
    /// The request is answered with this reply code.
    Reply(u8),
    /// A method the client did not offer.
    OddMethod,
}

/// A SOCKS5 server (RFC 1928). It records the method list, the credentials and the request in hex, and relays to
/// `backend` whatever address the request names.
fn socks_proxy(how: Socks, backend: SocketAddr) -> Fake {
    Fake::start(move |c| {
        let head = c.exact(2);
        c.exact(usize::from(head[1]));
        match how {
            Socks::NoMethod => {
                c.send([5, 0xff]);
                return Next::Close;
            }
            Socks::OddMethod => {
                c.send([5, 1]);
                return Next::Close;
            }
            Socks::Password | Socks::BadPassword => {
                c.send([5, 2]);
                let v = c.exact(2);
                c.exact(usize::from(v[1]));
                let p = c.exact(1);
                c.exact(usize::from(p[0]));
                if how == Socks::BadPassword {
                    c.send([1, 1]);
                    return Next::Close;
                }
                c.send([1, 0]);
            }
            _ => c.send([5, 0]),
        }
        let request = c.exact(4);
        match request.get(3) {
            Some(1) => c.exact(4 + 2),
            Some(4) => c.exact(16 + 2),
            Some(3) => {
                let n = c.exact(1);
                c.exact(usize::from(n[0]) + 2)
            }
            _ => return Next::Close,
        };
        match how {
            Socks::Reply(code) => {
                c.send([5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
                Next::Close
            }
            Socks::Password => {
                c.send(b"\x05\x00\x00\x03\x0bbound.local\x1f\x90");
                Next::Relay(backend)
            }
            _ => {
                c.send([5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90]);
                Next::Relay(backend)
            }
        }
    })
}

#[test]
fn a_socks5_proxy_tunnels_by_name_or_by_address() {
    let tls = Listener::p256(&[]);
    let port = tls.addr.port();
    let port_hex = hex(&port.to_be_bytes());
    // socks5h: the proxy gets the name (address type 3). The name does not resolve here, so nothing else can work.
    let proxy = socks_proxy(Socks::Open, tls.addr);
    let url = format!("socks5h://{}", proxy.target());
    let target = format!("name.invalid:{port}");
    let (r, lines) = observe(&target, &["--proxy", &url]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(
        proxy.log(),
        [
            "0501".to_owned(),
            "00".to_owned(),
            "05010003".to_owned(),
            "0c".to_owned(),
            format!("{}{port_hex}", hex(b"name.invalid")),
        ],
        "version 5, one method (none); CONNECT, DOMAINNAME, the name and the port"
    );
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(text(note, "scheme"), "socks5h");
    assert_eq!(text(note, "proxy"), url);
    assert_eq!(text(note, "auth"), "none");
    assert_eq!(text(note, "reply"), "SOCKS5 reply 0, succeeded");
    assert_eq!(
        text(event(&lines, "observation", None), "sni"),
        "name.invalid"
    );
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    let r = run(
        &["cert", &target, "--proxy", &url, "--timeout", HANG_SECS],
        None,
    );
    assert!(
        r.stdout.contains(&format!(
            "  proxy        tunnel through {url} to {target} (SOCKS5 reply 0, succeeded)"
        )),
        "{}",
        r.stdout
    );

    // socks5: the name is resolved here and the proxy gets an address (type 1 or 4), never the name.
    let proxy = socks_proxy(Socks::Open, tls.addr);
    let (r, _) = observe(
        &format!("localhost:{port}"),
        &["--proxy", &format!("socks5://{}", proxy.target())],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let log = proxy.log();
    assert!(
        log[2] == "05010001" && log[3] == format!("7f000001{port_hex}")
            || log[2] == "05010004"
                && log[3] == format!("{}{port_hex}", hex(&std::net::Ipv6Addr::LOCALHOST.octets())),
        "{log:?}"
    );
    // A name that does not resolve fails here, before the proxy is asked for anything.
    let proxy = socks_proxy(Socks::Open, tls.addr);
    let (r, lines) = observe(
        &target,
        &["--proxy", &format!("socks5://{}", proxy.target())],
    );
    let (kind, code, error) = outcome(&r, &lines);
    assert_eq!((kind.as_str(), code), ("io_error", 4), "{error}");
    assert!(error.contains("cannot resolve name.invalid"), "{error}");
    assert!(proxy.log().is_empty(), "{:?}", proxy.log());
    // An address literal is sent as one under both schemes.
    for scheme in ["socks5", "socks5h"] {
        let proxy = socks_proxy(Socks::Open, tls.addr);
        let (r, _) = observe(
            &tls.target(),
            &["--proxy", &format!("{scheme}://{}", proxy.target())],
        );
        assert_eq!(r.code, 0, "{}", r.stdout);
        assert_eq!(
            proxy.log()[2..],
            ["05010001".to_owned(), format!("7f000001{port_hex}")]
        );
    }

    // Username and password (RFC 1929), from the file; the reply's bound address is a name of variable length, and
    // the handshake must start exactly behind it.
    let auth = temp_file("socks-auth", b"sockuser:sock pass\n");
    let proxy = socks_proxy(Socks::Password, tls.addr);
    let url = format!("socks5h://{}", proxy.target());
    let (r, lines) = observe(&target, &["--proxy", &url, "--proxy-auth-file", &auth]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(
        proxy.log()[..6],
        [
            "0502".to_owned(),
            "0002".to_owned(),
            "0108".to_owned(),
            hex(b"sockuser"),
            "09".to_owned(),
            hex(b"sock pass"),
        ],
        "two methods offered; the subnegotiation is version 1, the lengths, the octets"
    );
    assert_eq!(
        text(event(&lines, "pre_tls", Some("proxy")), "auth"),
        "username-password"
    );
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    assert!(!r.stdout.contains("sock pass") && !r.stdout.contains("sockuser"));
    // A proxy that asks for no authentication is not sent the credentials.
    let proxy = socks_proxy(Socks::Open, tls.addr);
    let (r, _) = observe(
        &target,
        &[
            "--proxy",
            &format!("socks5h://{}", proxy.target()),
            "--proxy-auth-file",
            &auth,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(proxy.log()[..3], ["0502", "0002", "05010003"]);
    let _ = std::fs::remove_file(auth);
}

#[test]
fn a_socks5_proxy_that_refuses_or_misbehaves_ends_the_run() {
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let auth = temp_file("socks-auth-bad", b"user:SECRETWORD\n");
    let cases: Vec<(Socks, bool, &str, i32, &str)> = vec![
        (
            Socks::NoMethod,
            false,
            "proxy_refused",
            4,
            "wants authentication: give a user and password with --proxy-auth-file",
        ),
        (
            Socks::NoMethod,
            true,
            "proxy_refused",
            4,
            "accepts neither no authentication nor a user and password",
        ),
        (
            Socks::BadPassword,
            true,
            "proxy_refused",
            4,
            "did not accept the credentials",
        ),
        (
            Socks::Password,
            false,
            "protocol_error",
            1,
            "did not answer as a SOCKS version 5 server",
        ),
        (
            Socks::OddMethod,
            false,
            "protocol_error",
            1,
            "did not answer as a SOCKS version 5 server",
        ),
        (
            Socks::Reply(5),
            false,
            "proxy_refused",
            4,
            "did not open a connection to name.invalid:443: connection refused (reply 5)",
        ),
        (
            Socks::Reply(2),
            false,
            "proxy_refused",
            4,
            "connection not allowed by ruleset (reply 2)",
        ),
        (
            Socks::Reply(4),
            false,
            "proxy_refused",
            4,
            "host unreachable (reply 4)",
        ),
        (
            Socks::Reply(8),
            false,
            "proxy_refused",
            4,
            "address type not supported (reply 8)",
        ),
        (
            Socks::Reply(0xee),
            false,
            "proxy_refused",
            4,
            "an unassigned reply code (reply 238)",
        ),
    ];
    for (how, with_auth, kind, code, want) in cases {
        let proxy = socks_proxy(how, nowhere);
        let url = format!("socks5h://{}", proxy.target());
        let mut args = vec!["--proxy", url.as_str()];
        if with_auth {
            args.extend(["--proxy-auth-file", auth.as_str()]);
        }
        let (r, lines) = observe("name.invalid:443", &args);
        let (k, c, error) = outcome(&r, &lines);
        assert_eq!((k.as_str(), c), (kind, code), "{want}: {error}");
        assert!(error.contains(want), "{error}");
        assert!(!r.stdout.contains("SECRETWORD"));
        assert!(
            !proxy.log().iter().any(|l| l.starts_with("EXTRA")),
            "{:?}",
            proxy.log()
        );
    }
    let _ = std::fs::remove_file(auth);
    // Not SOCKS at all, a wrong version in the reply, an address type that does not exist, and silence.
    for (script, kind, code) in [
        (
            &b"HTTP/1.1 400 Bad Request\r\n\r\n"[..],
            "protocol_error",
            1,
        ),
        (b"\x04\x00", "protocol_error", 1),
        (
            b"\x05\x00\x04\x00\x00\x01\x00\x00\x00\x00\x00\x00",
            "protocol_error",
            1,
        ),
        (
            b"\x05\x00\x05\x00\x00\x09\x00\x00\x00\x00\x00\x00",
            "protocol_error",
            1,
        ),
        (b"\x05", "timeout", 4),
        (b"\x05\x00\x05\x00\x00\x01\x7f\x00", "timeout", 4),
        (b"\x05\x00\x05\x00\x00\x03\xff short", "timeout", 4),
    ] {
        let (proxy, timeout) = if kind == "timeout" {
            (stalled(script), "1")
        } else {
            (scripted(script), HANG_SECS)
        };
        let (r, lines) = observe(
            "name.invalid:443",
            &[
                "--proxy",
                &format!("socks5h://{}", proxy.target()),
                "--timeout",
                timeout,
            ],
        );
        let (k, c, error) = outcome(&r, &lines);
        assert_eq!((k.as_str(), c), (kind, code), "{script:?}: {error}");
    }
}

#[test]
fn a_tunnel_and_an_upgrade_compose_and_every_connecting_command_takes_them() {
    let tls = Listener::p256(&["--reply", "PONG"]);
    let pin = pin_of("p256.crt.pem", true);
    // tool -> HTTP proxy -> SMTP server -> (STARTTLS) -> TLS
    let smtp = front(Protocol::Smtp, Mode::Good, tls.addr);
    let proxy = http_proxy(Answer::Tunnel(OK_200), smtp.addr);
    let url = format!("http://{}", proxy.target());
    let r = run(
        &[
            "connect",
            "mail.invalid:25",
            "--proxy",
            &url,
            "--starttls",
            "smtp",
            "--pin",
            &pin,
            "--send",
            "PING",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    assert_eq!(
        strings(event(&lines, "connected", None), "pre_tls"),
        ["proxy", "starttls"],
        "the tunnel first, then the upgrade"
    );
    let order: Vec<&str> = lines
        .iter()
        .filter(|l| l.get("event").and_then(J::str) == Some("pre_tls"))
        .map(|l| text(l, "step"))
        .collect();
    assert_eq!(order, ["proxy", "starttls"]);
    assert_eq!(proxy.log()[0], "CONNECT mail.invalid:25 HTTP/1.1");
    assert_eq!(
        smtp.log(),
        ["EHLO [127.0.0.1]", "STARTTLS"],
        "the upgrade ran inside the tunnel"
    );
    // tool -> SOCKS5 proxy -> IMAP server, with `expiry`.
    let imap = front(Protocol::Imap, Mode::Good, tls.addr);
    let socks = socks_proxy(Socks::Open, imap.addr);
    let r = run(
        &[
            "expiry",
            "imap.invalid:143",
            "--proxy",
            &format!("socks5h://{}", socks.target()),
            "--starttls",
            "imap",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    assert_eq!(text(event(&lines, "expiry", None), "status"), "ok");
    assert_eq!(imap.log(), ["t1 CAPABILITY", "t2 STARTTLS"]);
    // A refusal on the way is an unchecked target, with the reason.
    let pop = front(Protocol::Pop3, Mode::NoOffer, tls.addr);
    let r = run(
        &[
            "expiry",
            &pop.target(),
            "--starttls",
            "pop3",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 7, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let row = event(&lines, "expiry", None);
    assert_eq!(text(row, "error_kind"), "starttls_refused");
    // `probe` makes every one of its attempts through the upgrade.
    let nntp = front(Protocol::Nntp, Mode::Good, tls.addr);
    let r = run(
        &[
            "probe",
            &nntp.target(),
            "--starttls",
            "nntp",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    assert_eq!(
        text(event(&lines, "pre_tls", Some("starttls")), "protocol"),
        "nntp"
    );
    let made = nntp.connections.load(Ordering::SeqCst);
    assert!(made > 3, "{made} connections");
    let log = nntp.log();
    assert_eq!(
        log.iter().filter(|l| *l == "STARTTLS").count(),
        made,
        "every attempt was upgraded: {made} connections"
    );
}

#[test]
fn the_values_of_the_flags_parse_as_documented() {
    for p in PROTOCOLS {
        assert_eq!(Protocol::parse(p.word()), Ok(p));
    }
    assert!(Protocol::parse("SMTP").is_err(), "the words are lower case");
    let p = Proxy::parse("http://proxy.example").unwrap();
    assert_eq!(
        (p.scheme, p.host.as_str(), p.port),
        (Scheme::Http, "proxy.example", 80)
    );
    let p = Proxy::parse("socks5://10.0.0.1/").unwrap();
    assert_eq!(
        (p.scheme, p.host.as_str(), p.port),
        (Scheme::Socks5, "10.0.0.1", 1080)
    );
    let p = Proxy::parse("socks5h://[::1]:9050").unwrap();
    assert_eq!(
        (p.scheme, p.host.as_str(), p.port),
        (Scheme::Socks5h, "::1", 9050)
    );
    assert_eq!(p.url(), "socks5h://[::1]:9050");
    let p = Proxy::parse("http://[2001:db8::1]").unwrap();
    assert_eq!((p.host.as_str(), p.port), ("2001:db8::1", 80));
    for bad in [
        "http://",
        "http://:80",
        "http://[::1",
        "http://[::1]x",
        "http://[name]:80",
        "http://a b:80",
        "http://host:port",
        "http://host:65536",
        "HTTP://host:80",
        "socks4://host:1080",
        "host",
    ] {
        assert!(Proxy::parse(bad).is_err(), "{bad}");
    }
    assert!(pretls::plain_host("a-b.example_1"));
    assert!(pretls::plain_host("::1") && pretls::plain_host("192.0.2.1"));
    for bad in ["", "a b", "a\r\n", "a'b", "a\"b", "a<b", "a/b", "a:b"] {
        assert!(!pretls::plain_host(bad), "{bad:?}");
    }
    assert_eq!(pretls::shown("ok \u{1b}[0m"), "ok \\u{001b}[0m");
    let long = "x".repeat(pretls::MAX_SHOWN + 1);
    assert_eq!(
        pretls::shown(&long),
        format!("{}...", "x".repeat(pretls::MAX_SHOWN))
    );
    // A credentials value never shows itself.
    let path = temp_file("debug-auth", b"user:SECRETWORD");
    let c = proxy::load_credentials(&path).unwrap();
    assert_eq!(format!("{c:?}"), "Credentials(redacted)");
    let mut p = Proxy::parse("http://proxy.example").unwrap();
    p.credentials = Some(c);
    assert!(!format!("{p:?}").contains("SECRETWORD"));
    let _ = std::fs::remove_file(path);
}

// ---- with the other commands: diff, the handshake detail, one value, a saved chain, roots ----

fn result_of(lines: &[J]) -> &J {
    event(lines, "result", None)
}

fn events_named<'a>(lines: &'a [J], name: &str) -> Vec<&'a J> {
    lines
        .iter()
        .filter(|l| l.get("event").and_then(J::str) == Some(name))
        .collect()
}

#[test]
fn diff_compares_servers_through_the_upgrade_and_the_tunnel() {
    let p256 = Listener::p256(&[]);
    let p384 = Listener::with("p384", &[]);
    // Two mail servers with different certificates, each behind STARTTLS.
    let a = front(Protocol::Smtp, Mode::Good, p256.addr);
    let b = front(Protocol::Smtp, Mode::Good, p384.addr);
    let r = run(
        &[
            "diff",
            &a.target(),
            &b.target(),
            "--starttls",
            "smtp",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(events_named(&lines, "observation").len(), 2);
    assert!(
        strings(result_of(&lines), "differing").contains(&"cert[0].fingerprint".to_owned()),
        "{}",
        r.stdout
    );
    assert_eq!(a.log(), ["EHLO [127.0.0.1]", "STARTTLS"]);
    assert_eq!(b.log(), ["EHLO [127.0.0.1]", "STARTTLS"]);

    // The same server twice, by a name only the proxy can reach, the upgrade inside the tunnel: no difference.
    let mail = front(Protocol::Smtp, Mode::Good, p256.addr);
    let proxy = http_proxy(Answer::Tunnel(OK_200), mail.addr);
    let url = format!("http://{}", proxy.target());
    let r = run(
        &[
            "diff",
            "mx1.invalid:25",
            "mx2.invalid:25",
            "--proxy",
            &url,
            "--starttls",
            "smtp",
            "--concurrency",
            "1",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(text(result_of(&lines), "outcome"), "ok");
    let connects: Vec<String> = proxy
        .log()
        .into_iter()
        .filter(|l| l.starts_with("CONNECT "))
        .collect();
    assert_eq!(
        connects,
        [
            "CONNECT mx1.invalid:25 HTTP/1.1",
            "CONNECT mx2.invalid:25 HTTP/1.1"
        ],
        "each target has a tunnel of its own, under its own name"
    );
    assert_eq!(
        mail.log().iter().filter(|l| *l == "STARTTLS").count(),
        2,
        "each observation was upgraded inside its tunnel"
    );

    // A server that does not offer the upgrade is a target that could not be observed, with the reason; the other
    // side alone is nothing to compare, so the run is 7 and never 0.
    let pop_good = front(Protocol::Pop3, Mode::Good, p256.addr);
    let pop_bad = front(Protocol::Pop3, Mode::NoOffer, p256.addr);
    let r = run(
        &[
            "diff",
            &pop_good.target(),
            &pop_bad.target(),
            "--starttls",
            "pop3",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 7, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    let unchecked = events_named(&lines, "unchecked");
    assert_eq!(unchecked.len(), 1);
    assert_eq!(text(unchecked[0], "target"), pop_bad.target());
    assert_eq!(text(unchecked[0], "error_kind"), "starttls_refused");
    assert!(
        !pop_bad.log().iter().any(|l| l == "STLS"),
        "the command is not sent to a server that does not offer it: {:?}",
        pop_bad.log()
    );

    // A baseline saved through the upgrade, compared with the server through the upgrade.
    let imap = front(Protocol::Imap, Mode::Good, p256.addr);
    let (r, _) = observe(&imap.target(), &["--starttls", "imap"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let saved = temp_file("saved.json", r.stdout.as_bytes());
    let r = run(
        &[
            "diff",
            "--against",
            &saved,
            &imap.target(),
            "--starttls",
            "imap",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert!(r.stdout.contains("no difference"), "{}", r.stdout);
    // Without the upgrade the same target is not a TLS server at all: unchecked, and the run says so.
    let r = run(
        &[
            "diff",
            "--against",
            &saved,
            &imap.target(),
            "--timeout",
            "3",
        ],
        None,
    );
    assert_eq!(r.code, 7, "{}{}", r.stdout, r.stderr);
}

#[test]
fn diff_of_every_address_takes_the_upgrade_and_refuses_a_proxy() {
    let tls = Listener::p256(&[]);
    let smtp = front(Protocol::Smtp, Mode::Good, tls.addr);
    // Every address of a literal is the literal: one observation, through the upgrade.
    let r = run(
        &[
            "diff",
            &smtp.target(),
            "--all-addresses",
            "--starttls",
            "smtp",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(events_named(&lines, "observation").len(), 1);
    assert_eq!(smtp.log(), ["EHLO [127.0.0.1]", "STARTTLS"]);

    // Through a proxy the addresses this machine finds would never be dialled: refused, and nothing is connected.
    let proxy = http_proxy(Answer::Tunnel(OK_200), smtp.addr);
    let before = smtp.connections.load(Ordering::SeqCst);
    let url = format!("http://{}", proxy.target());
    for extra in [&[][..], &["--starttls", "smtp"][..]] {
        let mut args = vec!["diff", "localhost:25", "--all-addresses", "--proxy", &url];
        args.extend_from_slice(extra);
        args.push("--json");
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        assert_eq!(text(result_of(&lines), "outcome"), "usage");
        let said = text(result_of(&lines), "error");
        assert!(
            said.contains("--all-addresses and --proxy exclude each other")
                && said.contains("--sni localhost"),
            "{said}"
        );
    }
    assert_eq!(proxy.connections.load(Ordering::SeqCst), 0);
    assert_eq!(smtp.connections.load(Ordering::SeqCst), before);
}

#[test]
fn cert_through_an_upgrade_gives_the_detail_one_value_and_a_chain_that_roots_and_diff_read() {
    let tls = Listener::p256(&[]);
    let smtp = front(Protocol::Smtp, Mode::Good, tls.addr);
    let proxy = http_proxy(Answer::Tunnel(OK_200), smtp.addr);
    let url = format!("http://{}", proxy.target());

    // The report: the tunnel, the upgrade and the handshake detail, in that order, in one command.
    let r = run(
        &[
            "cert",
            "mail.invalid:25",
            "--proxy",
            &url,
            "--starttls",
            "smtp",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let at = |needle: &str| {
        r.stdout
            .find(needle)
            .unwrap_or_else(|| panic!("no `{needle}` in {}", r.stdout))
    };
    assert!(at("  proxy ") < at("  starttls "));
    assert!(at("  starttls ") < at("handshake detail (as received"));
    assert!(at("handshake detail (as received") < at("certificate chain, 1 certificate(s)"));
    assert!(r.stdout.contains("  session tickets "), "{}", r.stdout);

    // The JSON: the pre-TLS events, then one observation with the detail inside it.
    let (r, lines) = observe("mail.invalid:25", &["--proxy", &url, "--starttls", "smtp"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let names: Vec<&str> = lines.iter().map(|l| text(l, "event")).collect();
    assert_eq!(
        names,
        ["connected", "pre_tls", "pre_tls", "observation", "result"]
    );
    let o = event(&lines, "observation", None);
    assert!(matches!(o.get("detail"), Some(J::Obj(_))), "{o:?}");
    assert!(matches!(o.get("tickets"), Some(J::Obj(_))), "{o:?}");

    // One value: nothing but the fingerprint on stdout, whatever ran before the handshake.
    let r = run(
        &[
            "cert",
            "mail.invalid:25",
            "--proxy",
            &url,
            "--starttls",
            "smtp",
            "--show",
            "fingerprint,server-extensions",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout.lines().collect::<Vec<_>>(),
        [
            P256_SHA256,
            "key_share(51),supported_versions(43),server_name(0)"
        ]
    );

    // The chain saved through the upgrade is a file `roots` loads and `diff --against` compares with.
    let chain = temp_file("chain.pem", b"");
    let r = run(
        &[
            "cert",
            &smtp.target(),
            "--starttls",
            "smtp",
            "--save-chain",
            &chain,
            "--quiet",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(&["roots", &chain, "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let listed = event(&lines, "roots", None);
    assert_eq!(listed.get("count").and_then(J::num), Some(1.0));
    assert_eq!(listed.get("validated"), Some(&J::Bool(false)));
    let r = run(
        &[
            "diff",
            "--against",
            &chain,
            &smtp.target(),
            "--starttls",
            "smtp",
            "--json",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(text(event(&lines, "baseline", None), "format"), "pem");
}

#[test]
fn roots_beside_a_tunnel_and_an_upgrade_are_refused_before_any_connection() {
    let tls = Listener::p256(&[]);
    let smtp = front(Protocol::Smtp, Mode::Good, tls.addr);
    let proxy = http_proxy(Answer::Tunnel(OK_200), smtp.addr);
    let url = format!("http://{}", proxy.target());
    let pin = pin_of("p256.crt.pem", true);
    let roots = support::data("p256.crt.pem");
    // The pin matches and the roots file holds the very certificate the server presents: still refused, because the
    // validation that was asked for cannot be done, and a pin does not stand in for it.
    for trust in [
        &["--roots", roots.as_str()][..],
        &["--system-roots"][..],
        &["--roots", roots.as_str(), "--pin", pin.as_str()][..],
        &["--roots", roots.as_str(), "--insecure"][..],
    ] {
        let mut args = vec![
            "connect",
            "mail.invalid:25",
            "--proxy",
            &url,
            "--starttls",
            "smtp",
            "--json",
        ];
        args.extend_from_slice(trust);
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{trust:?}: {}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        assert_eq!(text(result_of(&lines), "outcome"), "usage");
        assert!(events_named(&lines, "pre_tls").is_empty(), "{}", r.stdout);
        assert!(events_named(&lines, "connected").is_empty(), "{}", r.stdout);
    }
    assert_eq!(
        proxy.connections.load(Ordering::SeqCst),
        0,
        "no tunnel was asked for"
    );
    assert_eq!(smtp.connections.load(Ordering::SeqCst), 0);
    // The same line with the pin alone is the connection that works: the refusal above was about the roots.
    let r = run(
        &[
            "connect",
            "mail.invalid:25",
            "--proxy",
            &url,
            "--starttls",
            "smtp",
            "--pin",
            &pin,
            "--show",
            "version",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.trim(), "TLS 1.3");
    // The observing commands have no trust flag to refuse: `--roots` is not a flag of theirs.
    for cmd in ["cert", "expiry", "diff", "probe"] {
        let r = run(&[cmd, "mail.invalid:25", "--roots", &roots], None);
        assert_eq!(r.code, 2, "{cmd}: {}", r.stderr);
        assert!(
            r.stderr.contains("unknown flag `--roots`"),
            "{cmd}: {}",
            r.stderr
        );
    }
}

// ---- what a second look found ----

fn ber_long(tag: u8, contents: &[u8]) -> Vec<u8> {
    // The length in the long form with four subsequent octets, whatever its value (X.690 clause 8.1.3.5, NOTE 2).
    let mut v = vec![tag, 0x84];
    v.extend_from_slice(&(contents.len() as u32).to_be_bytes());
    v.extend_from_slice(contents);
    v
}

/// A server may write every length in the long form, with more octets than the value needs (X.690 clause 8.1.3.5,
/// NOTE 2; RFC 4511 section 5.1 only excludes the indefinite form). Such an answer is an answer.
#[test]
fn an_ldap_answer_with_long_form_lengths_upgrades() {
    let tls = Listener::p256(&[]);
    let backend = tls.addr;
    let answer = |code: u8| {
        let mut op = ber_long(0x0a, &[code]);
        op.extend(ber_long(0x04, b""));
        op.extend(ber_long(0x04, b"long form"));
        let mut body = ber_long(0x02, &[1]);
        body.extend(ber_long(0x78, &op));
        ber_long(0x30, &body)
    };
    assert_eq!(answer(0)[..6], [0x30, 0x84, 0x00, 0x00, 0x00, 0x29]);
    let fake = Fake::start(move |c| {
        c.exact(31);
        c.send(answer(0));
        Next::Relay(backend)
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "ldap"]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let note = event(&lines, "pre_tls", Some("starttls"));
    assert_eq!(note.get("upgraded"), Some(&J::Bool(true)));
    assert_eq!(text(note, "reply"), "resultCode 0 (success): long form");
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    // The same encoding of a refusal is read as the refusal it is, and one length octet (`81`) as well.
    let fake = Fake::start(move |c| {
        c.exact(31);
        c.send(answer(52));
        Next::Close
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "ldap"]);
    let (kind, code, error) = outcome(&r, &lines);
    assert_eq!((kind.as_str(), code), ("starttls_refused", 1), "{error}");
    assert!(error.contains("resultCode 52 (unavailable)"), "{error}");
    let fake = Fake::start(move |c| {
        c.exact(31);
        c.send(b"\x30\x81\x0e\x02\x01\x01\x78\x81\x08\x0a\x81\x01\x00\x04\x00\x04\x00");
        Next::Relay(backend)
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "ldap"]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    // What is not a length this tool reads: the indefinite form (RFC 4511 section 5.1 excludes it), the value 8.1.3.5
    // forbids, five length octets, and a long form inside the message that runs past its end. And a length that is
    // one, in four octets, is still held to the size bound.
    let cases: [(&'static [u8], &str); 5] = [
        (b"\x30\x80\x02\x01\x01", "not an LDAP extended response"),
        (b"\x30\xff\x02\x01\x01", "not an LDAP extended response"),
        (
            b"\x30\x85\x00\x00\x00\x00\x0c",
            "not an LDAP extended response",
        ),
        (
            b"\x30\x0c\x02\x01\x01\x78\x84\x00\x00\x00\x09\x0a\x01\x00",
            "not an LDAP extended response",
        ),
        (b"\x30\x84\x00\x00\x10\x01", "longer than 4096 octets"),
    ];
    for (script, want) in cases {
        let fake = scripted(script);
        let (r, lines) = observe(&fake.target(), &["--starttls", "ldap"]);
        let (kind, code, error) = outcome(&r, &lines);
        assert_eq!(
            (kind.as_str(), code),
            ("protocol_error", 1),
            "{script:?}: {error}"
        );
        assert!(error.contains(want), "{script:?}: {error}");
    }
}

/// The list of capabilities in the report is cut at 64. Whether the server offers STARTTLS is not decided from that
/// list: a server that names it as its seventieth capability offers it.
#[test]
fn an_imap_server_with_more_capabilities_than_the_report_keeps_still_offers_starttls() {
    let tls = Listener::p256(&[]);
    let backend = tls.addr;
    let many: String = (1..70).map(|i| format!("X-CAP{i} ")).collect();
    // In the greeting.
    let caps = many.clone();
    let fake = Fake::start(move |c| {
        c.send(format!(
            "* OK [CAPABILITY IMAP4rev2 {caps}STARTTLS] ready\r\n"
        ));
        c.line();
        c.send("t2 OK go\r\n");
        Next::Relay(backend)
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "imap"]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(fake.log(), ["t2 STARTTLS"]);
    let shown = strings(event(&lines, "pre_tls", Some("starttls")), "capabilities");
    assert_eq!(shown.len(), pretls::MAX_CAPABILITIES);
    assert!(!shown.iter().any(|c| c == "STARTTLS"), "the report is cut");
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    // In the answer to CAPABILITY.
    let caps = many.clone();
    let fake = Fake::start(move |c| {
        c.send("* OK ready\r\n");
        c.line();
        c.send(format!(
            "* CAPABILITY IMAP4rev2 {caps}starttls\r\nt1 OK done\r\n"
        ));
        c.line();
        c.send("t2 OK go\r\n");
        Next::Relay(backend)
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "imap"]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(fake.log(), ["t1 CAPABILITY", "t2 STARTTLS"]);
    assert_eq!(observed_leaf(&lines), P256_SHA256);
    // And a server with as many capabilities and no STARTTLS among them is still refused, and sent nothing more.
    let fake = Fake::start(move |c| {
        c.send(format!(
            "* OK [CAPABILITY IMAP4rev2 {many}AUTH=PLAIN] ready\r\n"
        ));
        Next::Close
    });
    let (r, lines) = observe(&fake.target(), &["--starttls", "imap"]);
    let (kind, code, _) = outcome(&r, &lines);
    assert_eq!((kind.as_str(), code), ("starttls_refused", 1));
    assert!(fake.log().is_empty(), "{:?}", fake.log());
}

/// RFC 5321 section 4.1.1.1: the argument of EHLO is a domain or an address literal, and sections 4.1.2 and 4.1.3
/// give the literal its brackets and, for IPv6, its tag. An address given with `--starttls-name` is sent as one.
#[test]
fn an_address_as_starttls_name_is_sent_as_an_address_literal() {
    let tls = Listener::p256(&[]);
    for (p, name, want) in [
        (Protocol::Smtp, "192.0.2.4", "EHLO [192.0.2.4]"),
        (Protocol::Smtp, "2001:db8::4", "EHLO [IPv6:2001:db8::4]"),
        (Protocol::Lmtp, "192.0.2.4", "LHLO [192.0.2.4]"),
        (
            Protocol::Smtp,
            "client.example.test",
            "EHLO client.example.test",
        ),
    ] {
        let fake = front(p, Mode::Good, tls.addr);
        let (r, _) = observe(
            &fake.target(),
            &["--starttls", p.word(), "--starttls-name", name],
        );
        assert_eq!(r.code, 0, "{name}: {}", r.stdout);
        assert_eq!(fake.log(), [want, "STARTTLS"], "{name}");
    }
    use std::net::IpAddr;
    use tlskit_cli::starttls::helo_name;
    let local: IpAddr = "198.51.100.23".parse().unwrap();
    assert_eq!(
        helo_name(Some("192.0.2.4"), Some(local), false),
        "[192.0.2.4]"
    );
    assert_eq!(
        helo_name(Some("mx.example"), Some(local), true),
        "mx.example"
    );
}

/// Through a proxy the local address of the socket is this machine's address as the proxy sees it: the thing the
/// user of a proxy keeps from the target. EHLO goes to the target, in the clear, so it must not carry it.
#[test]
fn ehlo_through_a_proxy_does_not_tell_the_target_this_machines_address() {
    use std::net::IpAddr;
    use tlskit_cli::starttls::{TUNNELLED_NAME, helo_name};
    assert_eq!(TUNNELLED_NAME, "[127.0.0.1]");
    for local in ["198.51.100.23", "2001:db8::23"] {
        let ip: IpAddr = local.parse().unwrap();
        let said = helo_name(None, Some(ip), true);
        assert_eq!(said, TUNNELLED_NAME);
        assert!(!said.contains(local), "{said}");
        // Without a proxy the server sees the address anyway, and it is the literal RFC 5321 asks for.
        assert!(helo_name(None, Some(ip), false).contains(local));
    }
    assert_eq!(helo_name(None, None, false), TUNNELLED_NAME);
    // A name the user gave is what the user chose to say, with or without a proxy.
    assert_eq!(
        helo_name(Some("probe.example"), None, true),
        "probe.example"
    );

    // The whole way: tool -> proxy -> SMTP server. The proxy listens on the IPv6 loopback address where there is one,
    // so that the local address of the tool's socket (`::1`) is not the address the fixed literal names.
    let tls = Listener::p256(&[]);
    for bind in ["[::1]:0", "127.0.0.1:0"] {
        let Ok(l) = TcpListener::bind(bind) else {
            eprintln!("{bind} cannot be bound here: that half is covered by `helo_name` above");
            continue;
        };
        let smtp = front(Protocol::Smtp, Mode::Good, tls.addr);
        let to = smtp.addr;
        let proxy = Fake::start_on(l, move |c| {
            while !c.line().is_empty() {}
            c.send(OK_200);
            Next::Relay(to)
        });
        let (r, lines) = observe(
            "mail.invalid:25",
            &[
                "--proxy",
                &format!("http://{}", proxy.target()),
                "--starttls",
                "smtp",
            ],
        );
        assert_eq!(r.code, 0, "{bind}: {}", r.stdout);
        assert_eq!(smtp.log(), ["EHLO [127.0.0.1]", "STARTTLS"], "{bind}");
        assert_eq!(observed_leaf(&lines), P256_SHA256);
    }
}

/// A reader that hands out as much as it is asked for and counts it.
struct Endless {
    given: usize,
    limit: usize,
}

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.limit - self.given);
        buf[..n].fill(b'a');
        self.given += n;
        Ok(n)
    }
}

/// The credentials file is read with a bound, not after asking for its size: a pipe or a device reports 0 and then
/// gives as much as is read from it.
#[test]
fn the_credentials_file_is_read_with_a_bound_whatever_it_is() {
    let mut source = Endless {
        given: 0,
        limit: 1 << 20,
    };
    let e = proxy::read_credentials(&mut source, "pipe").unwrap_err();
    assert_eq!(
        e,
        "--proxy-auth-file pipe: larger than 4096 octets: not a credentials file"
    );
    assert_eq!(
        source.given as u64,
        proxy::MAX_CREDENTIALS_FILE + 1,
        "one octet past the bound is enough to know"
    );
    // Exactly the bound is still read.
    let mut exact = b"u:".to_vec();
    exact.resize(4096, b'p');
    assert!(proxy::read_credentials(&exact[..], "f").is_ok());
    exact.push(b'p');
    assert!(proxy::read_credentials(&exact[..], "f").is_err());
    assert_eq!(
        proxy::read_credentials(&b"\xff\xfeu\x00"[..], "f").unwrap_err(),
        "--proxy-auth-file f: not UTF-8"
    );
}

/// The credentials leave this machine in the clear. That is said before the first connection, once, by every command
/// that takes the flag, whatever the proxy then answers; and the `pre_tls` event of a refused run says whether they
/// had gone out by then.
#[test]
fn credentials_in_the_clear_are_warned_of_before_they_are_sent_and_reported_when_the_proxy_refuses()
{
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let auth = temp_file("warn-auth", b"user:SECRETWORD\n");
    let pin = format!("sha256:{}", "00".repeat(32));
    let refusing = || http_proxy(Answer::Only(b"HTTP/1.1 403 Forbidden\r\n\r\n"), nowhere);
    let commands: Vec<(Vec<&str>, i32)> = vec![
        (vec!["cert", "a.invalid:443"], 4),
        (vec!["connect", "a.invalid:443", "--pin", &pin], 4),
        (vec!["probe", "a.invalid:443"], 4),
        (
            vec!["expiry", "a.invalid:443", "b.invalid:443", "c.invalid:443"],
            7,
        ),
        (
            vec!["diff", "a.invalid:443", "b.invalid:443", "c.invalid:443"],
            7,
        ),
    ];
    for (command, code) in &commands {
        for json in [false, true] {
            let proxy = refusing();
            let url = format!("http://{}", proxy.target());
            let mut args = command.clone();
            args.extend([
                "--proxy",
                &url,
                "--proxy-auth-file",
                &auth,
                "--timeout",
                HANG_SECS,
            ]);
            if json {
                args.push("--json");
            } else {
                // The warning is not part of the report: --quiet does not drop it.
                args.push("--quiet");
            }
            let r = run(&args, None);
            assert_eq!(r.code, *code, "{args:?}: {}{}", r.stdout, r.stderr);
            let want = format!(
                "WARNING: --proxy-auth-file: the user and the password are sent to the proxy {url} in the clear, in the CONNECT request (HTTP Basic)"
            );
            assert_eq!(
                r.stderr.lines().filter(|l| *l == want).count(),
                1,
                "{args:?}: once for the run, however many targets:\n{}",
                r.stderr
            );
            assert!(
                !r.stdout.contains("SECRETWORD") && !r.stderr.contains("SECRETWORD"),
                "{args:?}"
            );
            if json {
                let lines = json_lines(&r.stdout);
                let warnings: Vec<&J> = events_named(&lines, "warning");
                assert_eq!(warnings.len(), 1, "{args:?}: {}", r.stdout);
                assert!(text(warnings[0], "message").contains("in the clear"));
                assert_eq!(
                    lines[0].get("event").and_then(J::str),
                    Some("warning"),
                    "{args:?}: before anything else"
                );
            }
        }
    }
    // No credentials, no warning.
    let proxy = refusing();
    let r = run(
        &[
            "cert",
            "a.invalid:443",
            "--proxy",
            &format!("http://{}", proxy.target()),
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 4);
    assert!(!r.stderr.contains("WARNING"), "{}", r.stderr);

    // Refused after the request: the Basic credentials were in it, and the event says so.
    let proxy = refusing();
    let (r, lines) = observe(
        "a.invalid:443",
        &[
            "--proxy",
            &format!("http://{}", proxy.target()),
            "--proxy-auth-file",
            &auth,
        ],
    );
    assert_eq!(r.code, 4, "{}", r.stdout);
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(note.get("opened"), Some(&J::Bool(false)));
    assert_eq!(text(note, "auth"), "basic");
    assert_eq!(note.get("credentials_sent"), Some(&J::Bool(true)));
    assert_eq!(note.get("reply"), Some(&J::Null));
    // SOCKS5: the warning says "if it asks", and a proxy that refuses every method was sent none.
    let proxy = socks_proxy(Socks::NoMethod, nowhere);
    let url = format!("socks5h://{}", proxy.target());
    let (r, lines) = observe(
        "a.invalid:443",
        &["--proxy", &url, "--proxy-auth-file", &auth],
    );
    assert_eq!(r.code, 4, "{}", r.stdout);
    assert!(
        r.stderr.contains(&format!(
            "WARNING: --proxy-auth-file: the user and the password are sent to the proxy {url} in the clear if it asks for them (SOCKS5 username/password)"
        )),
        "{}",
        r.stderr
    );
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(note.get("opened"), Some(&J::Bool(false)));
    assert_eq!(text(note, "auth"), "none");
    assert_eq!(note.get("credentials_sent"), Some(&J::Bool(false)));
    // One that takes them and refuses them had them.
    let proxy = socks_proxy(Socks::BadPassword, nowhere);
    let (r, lines) = observe(
        "a.invalid:443",
        &[
            "--proxy",
            &format!("socks5h://{}", proxy.target()),
            "--proxy-auth-file",
            &auth,
        ],
    );
    assert_eq!(r.code, 4, "{}", r.stdout);
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(text(note, "auth"), "username-password");
    assert_eq!(note.get("credentials_sent"), Some(&J::Bool(true)));

    // A SOCKS5 proxy that selects "no authentication" (RFC 1928 section 3) is not sent the credentials, and the report
    // does not say it was: `auth` is the method the proxy selected, not the one that was configured.
    let tls = Listener::p256(&[]);
    let target = format!("name.invalid:{}", tls.addr.port());
    let proxy = socks_proxy(Socks::Open, tls.addr);
    let url = format!("socks5h://{}", proxy.target());
    let (r, lines) = observe(&target, &["--proxy", &url, "--proxy-auth-file", &auth]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(proxy.log()[..3], ["0502", "0002", "05010003"]);
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(note.get("opened"), Some(&J::Bool(true)));
    assert_eq!(text(note, "auth"), "none");
    assert_eq!(note.get("credentials_sent"), Some(&J::Bool(false)));
    let r = run(
        &[
            "cert",
            &target,
            "--proxy",
            &url,
            "--proxy-auth-file",
            &auth,
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let line = r
        .stdout
        .lines()
        .find(|l| l.starts_with("  proxy "))
        .expect("the proxy line");
    assert!(!line.contains("credentials were sent"), "{line}");
    assert!(
        line.ends_with(
            "(SOCKS5 reply 0, succeeded; the proxy asked for no authentication: the credentials of --proxy-auth-file were NOT sent)"
        ),
        "{line}"
    );
    // One that asks for them gets them, and the report says that they went out.
    let proxy = socks_proxy(Socks::Password, tls.addr);
    let url = format!("socks5h://{}", proxy.target());
    let (r, lines) = observe(&target, &["--proxy", &url, "--proxy-auth-file", &auth]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let note = event(&lines, "pre_tls", Some("proxy"));
    assert_eq!(note.get("opened"), Some(&J::Bool(true)));
    assert_eq!(text(note, "auth"), "username-password");
    assert_eq!(note.get("credentials_sent"), Some(&J::Bool(true)));
    let _ = std::fs::remove_file(auth);
}

/// RFC 9110 section 15.2: a client MUST be able to parse one or more interim answers before the final one. The tool
/// takes as many as the reference says, `proxy::MAX_INTERIM`, and then the final answer; one more is not waited out.
#[test]
fn as_many_interim_answers_as_documented_are_taken_before_the_final_one() {
    assert_eq!(proxy::MAX_INTERIM, 4);
    let tls = Listener::p256(&[]);
    let target = format!("name.invalid:{}", tls.addr.port());
    let interim = "HTTP/1.1 100 Continue\r\nX: y\r\n\r\n";
    let answer = |n: usize| -> &'static str {
        let mut s = interim.repeat(n);
        s.push_str("HTTP/1.1 200 OK\r\n\r\n");
        s.leak()
    };
    for n in 0..=proxy::MAX_INTERIM {
        let p = http_proxy(Answer::Tunnel(answer(n)), tls.addr);
        let (r, lines) = observe(&target, &["--proxy", &format!("http://{}", p.target())]);
        assert_eq!(r.code, 0, "{n} interim answers: {}", r.stdout);
        assert_eq!(observed_leaf(&lines), P256_SHA256, "{n}");
    }
    let p = http_proxy(Answer::Tunnel(answer(proxy::MAX_INTERIM + 1)), tls.addr);
    let (r, lines) = observe(&target, &["--proxy", &format!("http://{}", p.target())]);
    let (kind, code, error) = outcome(&r, &lines);
    assert_eq!((kind.as_str(), code), ("protocol_error", 1), "{error}");
    assert!(
        error.contains("interim answers and no final one (more than 4 of them)"),
        "{error}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.get("event").and_then(J::str) == Some("observation")),
        "no handshake through a tunnel that was not opened"
    );
}
