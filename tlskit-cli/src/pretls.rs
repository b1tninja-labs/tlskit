//! What happens on a connection before the TLS handshake: `--proxy URL` (a tunnel through an HTTP or SOCKS5 proxy,
//! [`crate::proxy`]) and `--starttls PROTOCOL` (the upgrade exchange of a protocol that starts in the clear,
//! [`crate::starttls`]). Both are [`PreTls`](crate::reach::PreTls) steps of the [`Reach`]; [`apply`] turns the flags
//! into steps, the tunnel first and the upgrade second, so the two compose.
//!
//! Everything a step reads comes from a peer that has proven nothing. The rules, kept by [`Wire`], the only way a
//! step reads:
//!
//! - one octet at a time from the socket, never through a buffer: an octet that is not the step's own stays in the
//!   socket for the TLS engine;
//! - a line is at most [`MAX_LINE`] octets, an exchange at most [`MAX_EXCHANGE`] octets and [`MAX_LINES`] lines;
//! - every read ends at the deadline the steps share (`--timeout`);
//! - what the peer sent reaches a terminal only through [`shown`] (cut to [`MAX_SHOWN`] characters, control and
//!   bidirectional formatting characters escaped) and JSON only through the encoder, which escapes the same.
//!
//! What a step learned (the greeting, the capabilities, the reply) is a [`Note`] in the [`Notes`] of the reach: the
//! commands print the notes as report lines and as `pre_tls` events.

use std::io::Read;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::args::{Args, Flag};
use crate::common::Failure;
use crate::json::Json;
use crate::names;
use crate::out::{Out, exit};
use crate::proxy::{self, Proxy};
use crate::reach::{self, Reach, Target};
use crate::starttls::{Protocol, StartTls};

/// The most octets of one line a step reads. The line protocols here set 512 for a reply line (RFC 5321 section
/// 4.5.3.1.5, RFC 2449 section 3, RFC 3977 section 3.1); the bound is wider because an IMAP capability line and an
/// HTTP field line have no such limit, and narrower than anything that could hurt.
pub const MAX_LINE: usize = 4096;
/// The most lines of one reply (an EHLO reply, a capability list, the header section of a proxy's answer).
pub const MAX_LINES: usize = 128;
/// The most octets a step reads in all.
pub const MAX_EXCHANGE: usize = 64 * 1024;
/// The most characters of a peer's text that a report line or a message shows.
pub const MAX_SHOWN: usize = 200;
/// The most capabilities kept for the report.
pub const MAX_CAPABILITIES: usize = 64;

/// The flags of the commands that connect over TCP.
#[must_use]
pub fn flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "starttls",
            value: Some("PROTOCOL"),
            help: "upgrade a cleartext connection before the handshake: smtp, lmtp, imap, pop3, ftp, ldap, xmpp, xmpp-server, postgres, mysql, nntp or sieve. A server that does not offer TLS is refused (exit 1); nothing is ever sent in the clear but the upgrade exchange",
        },
        Flag {
            name: "starttls-name",
            value: Some("NAME"),
            help: "the name the upgrade exchange carries: this client's name in EHLO/LHLO (smtp, lmtp; default: the local address as a literal, and through --proxy the fixed literal [127.0.0.1], so that the target is not told this machine's address; an IP address is sent as a literal), the server's domain in the stream header (xmpp, xmpp-server; default: HOST)",
        },
        Flag {
            name: "proxy",
            value: Some("URL"),
            help: "reach the server through a proxy: http://HOST[:PORT] (CONNECT, default port 80), socks5://HOST[:PORT] (the name is resolved here) or socks5h://HOST[:PORT] (the proxy resolves it; default port 1080). --address, --ipv4 and --ipv6 then apply to the proxy. No credentials in the URL",
        },
        Flag {
            name: "proxy-auth-file",
            value: Some("PATH"),
            help: "a file with one line USER:PASSWORD for the proxy (HTTP Basic, or SOCKS5 username/password); sent to the proxy IN THE CLEAR (a warning says so before the connection), never taken from the command line",
        },
        Flag {
            name: "proxy-header",
            value: Some("NAME: VALUE"),
            help: "one more header field for the CONNECT request (http proxy only); not for credentials, which every process on the machine could read from the command line",
        },
    ]
}

/// One thing a pre-TLS step learned, for the report.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    /// The step: `proxy` or `starttls`.
    pub step: &'static str,
    /// The members of the `pre_tls` event after `event` and `step`.
    pub fields: Vec<(&'static str, Json)>,
    /// The report line, already safe for a terminal.
    pub line: String,
}

/// The notes of the steps of one [`Reach`], shared with the steps. A reach that connects several times (`probe`)
/// keeps the note of the latest connection of each step.
#[derive(Clone, Debug, Default)]
pub struct Notes(Arc<Mutex<Vec<Note>>>);

impl Notes {
    /// Records `note`, replacing the earlier note of the same step.
    pub fn put(&self, note: Note) {
        if let Ok(mut v) = self.0.lock() {
            v.retain(|n| n.step != note.step);
            v.push(note);
        }
    }

    /// The notes, the tunnel before the upgrade.
    #[must_use]
    pub fn all(&self) -> Vec<Note> {
        let mut v = self.0.lock().map(|v| v.clone()).unwrap_or_default();
        v.sort_by_key(|n| n.step != "proxy");
        v
    }

    /// The report lines, indented as the lines of a handshake report are.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.all()
            .iter()
            .map(|n| format!("  {:<12} {}", n.step, n.line))
            .collect()
    }

    /// One `pre_tls` event per note.
    #[must_use]
    pub fn events(&self) -> Vec<Json> {
        self.all()
            .into_iter()
            .map(|n| {
                let mut v = vec![("event", Json::str("pre_tls")), ("step", Json::str(n.step))];
                v.extend(n.fields);
                Json::obj(v)
            })
            .collect()
    }

    /// Prints the notes: report lines on stderr, or events in `--json` mode.
    pub fn emit(&self, out: &Out) {
        for l in self.lines() {
            out.info(&l);
        }
        for e in self.events() {
            out.event(&e);
        }
    }
}

/// Text a peer sent, for a report line or a message: at most [`MAX_SHOWN`] characters, then made safe for a terminal.
#[must_use]
pub fn shown(text: &str) -> String {
    let cut: String = text.chars().take(MAX_SHOWN).collect();
    let mut s = names::safe_text(&cut);
    if cut.len() < text.len() {
        s.push_str("...");
    }
    s
}

/// Text a peer sent, for a JSON member: cut to [`MAX_SHOWN`] characters (the encoder escapes it).
#[must_use]
pub fn kept(text: &str) -> String {
    text.chars().take(MAX_SHOWN).collect()
}

/// Whether `host` may be written into a request line, a command or an XML attribute as it stands: a DNS name
/// (letters, digits, `-`, `.`, `_`) or an IP address literal. Anything else (a space, a quote, a line break) would
/// let a command line shape the request.
#[must_use]
pub fn plain_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && (host.parse::<std::net::IpAddr>().is_ok()
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')))
}

/// The peer did not speak the protocol that was expected (exit 1, `protocol_error`).
#[must_use]
pub fn protocol_error(message: impl Into<String>) -> Failure {
    Failure {
        code: exit::FAILURE,
        kind: "protocol_error",
        message: message.into(),
        alert: None,
    }
}

fn timed_out() -> Failure {
    Failure {
        code: exit::IO,
        kind: "timeout",
        message: "timed out waiting for the peer before the TLS handshake".to_owned(),
        alert: None,
    }
}

/// The connection as a pre-TLS step reads and writes it: bounded in octets and in time, and never ahead of what it
/// was asked for.
pub struct Wire<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
    left: usize,
}

impl<'a> Wire<'a> {
    /// A wire over `stream` that gives up at `deadline` and after [`MAX_EXCHANGE`] octets.
    pub fn new(stream: &'a mut TcpStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            left: MAX_EXCHANGE,
        }
    }

    /// The socket, for its addresses.
    #[must_use]
    pub fn stream(&self) -> &TcpStream {
        self.stream
    }

    /// Writes all of `data` by the deadline.
    ///
    /// # Errors
    ///
    /// As [`reach::write_all`].
    pub fn send(&mut self, data: &[u8]) -> Result<(), Failure> {
        reach::write_all(self.stream, data, self.deadline)
    }

    /// The next octet.
    ///
    /// # Errors
    ///
    /// The exchange is over [`MAX_EXCHANGE`] octets (exit 1), the deadline passed (exit 4, `timeout`), the peer closed
    /// or the read failed (exit 4).
    pub fn octet(&mut self) -> Result<u8, Failure> {
        if self.left == 0 {
            return Err(protocol_error(format!(
                "the peer sent more than {MAX_EXCHANGE} octets before the TLS handshake"
            )));
        }
        let mut octet = [0u8; 1];
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            self.stream
                .set_read_timeout(Some(left))
                .map_err(|e| Failure::io(format!("socket setup: {e}")))?;
            match self.stream.read(&mut octet) {
                Ok(0) => {
                    return Err(Failure::io(
                        "the peer closed the connection before the TLS handshake",
                    ));
                }
                Ok(_) => {
                    self.left -= 1;
                    return Ok(octet[0]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timed_out());
                }
                Err(e) => {
                    return Err(Failure::io(format!(
                        "reading before the TLS handshake: {e}"
                    )));
                }
            }
        }
    }

    /// Exactly `n` octets.
    ///
    /// # Errors
    ///
    /// As [`Wire::octet`].
    pub fn exact(&mut self, n: usize) -> Result<Vec<u8>, Failure> {
        let mut v = Vec::with_capacity(n.min(MAX_LINE));
        for _ in 0..n {
            v.push(self.octet()?);
        }
        Ok(v)
    }

    /// One line without its line ending (CRLF, or a bare LF), at most [`MAX_LINE`] octets. Octets that are not UTF-8
    /// become U+FFFD: the text is for comparison with ASCII words and for display.
    ///
    /// # Errors
    ///
    /// A longer line (exit 1, `protocol_error`; what was read is not in the message), or as [`Wire::octet`].
    pub fn line(&mut self) -> Result<String, Failure> {
        let mut line = Vec::new();
        loop {
            let b = self.octet()?;
            if b == b'\n' {
                break;
            }
            if line.len() >= MAX_LINE {
                return Err(protocol_error(format!(
                    "the peer sent a line of more than {MAX_LINE} octets before the TLS handshake"
                )));
            }
            line.push(b);
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    /// The next XML tag, from `<` to the `>` that closes it (a `>` inside a quoted attribute value does not), at
    /// most [`MAX_LINE`] octets. Whatever comes before the `<` is skipped.
    ///
    /// # Errors
    ///
    /// A longer tag (exit 1, `protocol_error`), or as [`Wire::octet`].
    pub fn tag(&mut self) -> Result<String, Failure> {
        while self.octet()? != b'<' {}
        let mut tag = vec![b'<'];
        let mut quote: Option<u8> = None;
        loop {
            let b = self.octet()?;
            if tag.len() >= MAX_LINE {
                return Err(protocol_error(format!(
                    "the peer sent an XML tag of more than {MAX_LINE} octets before the TLS handshake"
                )));
            }
            tag.push(b);
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => break,
                None => {}
            }
        }
        Ok(String::from_utf8_lossy(&tag).into_owned())
    }

    /// Fails when the peer has already sent something that the step did not read. After a go-ahead the next octets on
    /// the connection belong to the TLS handshake, and the client speaks first: an octet that is already there was
    /// sent in the clear, by the server or by someone on the path (RFC 7457 section 2.2). It is not read, not handed
    /// to the TLS engine and not treated as protocol data: the run ends.
    ///
    /// # Errors
    ///
    /// Octets are waiting (exit 1, `protocol_error`), or the peer closed (exit 4).
    pub fn nothing_pending(&mut self, after: &str) -> Result<(), Failure> {
        let io = |e: std::io::Error| Failure::io(format!("socket setup: {e}"));
        self.stream.set_nonblocking(true).map_err(io)?;
        let mut one = [0u8; 1];
        let seen = self.stream.peek(&mut one);
        self.stream.set_nonblocking(false).map_err(io)?;
        match seen {
            Ok(0) => Err(Failure::io(format!(
                "the peer closed the connection after {after}, before the TLS handshake"
            ))),
            Ok(_) => Err(protocol_error(format!(
                "the peer sent more data in the clear after {after}, before the TLS handshake started: refused (this is what a STARTTLS injection looks like; nothing of it was read or used)"
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(Failure::io(format!(
                "reading before the TLS handshake: {e}"
            ))),
        }
    }
}

/// The flags `--proxy`, `--proxy-auth-file`, `--proxy-header`, `--starttls` and `--starttls-name`, read once. A
/// command that reaches many targets (`expiry`, `diff`) reads them once and applies them to each target, so the
/// credentials file is opened once however many targets there are.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    proxy: Option<Proxy>,
    protocol: Option<Protocol>,
    name: Option<String>,
}

impl Plan {
    /// Reads the flags.
    ///
    /// # Errors
    ///
    /// A value that does not parse, a flag without the one it belongs to, or a credentials file that cannot be used.
    pub fn from_args(args: &Args) -> Result<Self, String> {
        let mut proxy = args.value("proxy").map(Proxy::parse).transpose()?;
        let auth = args.value("proxy-auth-file");
        let header = args.value("proxy-header");
        let protocol = args.value("starttls").map(Protocol::parse).transpose()?;
        let name = args.value("starttls-name");
        match &mut proxy {
            None => {
                if let Some(n) = [("proxy-auth-file", auth), ("proxy-header", header)]
                    .iter()
                    .find_map(|(n, v)| v.map(|_| *n))
                {
                    return Err(format!("--{n} needs --proxy"));
                }
            }
            Some(proxy) => {
                if let Some(path) = auth {
                    proxy.credentials = Some(proxy::load_credentials(path)?);
                }
                if let Some(h) = header {
                    proxy.set_header(h)?;
                }
            }
        }
        match (protocol, name) {
            (None, Some(_)) => return Err("--starttls-name needs --starttls".to_owned()),
            (Some(protocol), Some(n)) => {
                if !protocol.takes_name() {
                    return Err(format!(
                        "--starttls-name: the {} upgrade carries no name (smtp, lmtp, xmpp and xmpp-server do)",
                        protocol.word()
                    ));
                }
                if !plain_host(n) {
                    return Err(format!(
                        "--starttls-name: `{}` is not a host name or an IP address",
                        names::safe_text(n)
                    ));
                }
            }
            _ => {}
        }
        Ok(Self {
            proxy,
            protocol,
            name: name.map(str::to_owned),
        })
    }

    /// Adds the steps to `reach`: the tunnel first, then the upgrade. A plan without flags leaves it as it is.
    ///
    /// # Errors
    ///
    /// A target name that cannot be written into a request, or that the proxy protocol cannot carry.
    pub fn apply(&self, reach: &mut Reach) -> Result<(), String> {
        if let Some(proxy) = &self.proxy {
            let mut proxy = proxy.clone();
            if !plain_host(&reach.target.host) {
                return Err(format!(
                    "`{}` cannot be named to a proxy: a host is letters, digits, `-`, `.` and `_`, or an IP address",
                    names::safe_text(&reach.target.host)
                ));
            }
            proxy.check(&reach.target)?;
            proxy.notes = reach.notes.clone();
            reach.warnings.extend(proxy.credentials_warning());
            reach.dial = Some(Target {
                host: proxy.host.clone(),
                port: proxy.port,
            });
            reach.steps.push(Box::new(proxy));
        }
        if let Some(protocol) = self.protocol {
            if self.name.is_none() && protocol.names_server() && !plain_host(&reach.target.host) {
                return Err(format!(
                    "`{}` cannot be written into a stream header: give the domain with --starttls-name",
                    names::safe_text(&reach.target.host)
                ));
            }
            reach.steps.push(Box::new(StartTls {
                protocol,
                name: self.name.clone(),
                tunnelled: reach.dial.is_some(),
                notes: reach.notes.clone(),
            }));
        }
        Ok(())
    }
}

/// Reads `--proxy`, `--proxy-auth-file`, `--proxy-header`, `--starttls` and `--starttls-name` and adds their steps
/// to `reach`: [`Plan::from_args`], then [`Plan::apply`].
///
/// # Errors
///
/// As the two.
pub fn apply(args: &Args, reach: &mut Reach) -> Result<(), String> {
    Plan::from_args(args)?.apply(reach)
}

/// Prints what a command must say before it connects (`reach.warnings`): today, that the credentials of
/// `--proxy-auth-file` leave this machine in the clear. Always on stderr, and a `warning` event with `--json`.
pub fn warn(out: &Out, reach: &Reach) {
    for w in &reach.warnings {
        out.warn(w);
    }
}
