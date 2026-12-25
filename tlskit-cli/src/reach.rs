//! Reaching a server: the one place where a command turns `HOST:PORT` and the flags `--address`, `--ipv4` and `--ipv6`
//! into a connected socket. Every command that connects goes through [`Reach`]: `connect`, `cert`, `expiry` and `probe`
//! over TCP with [`Reach::open`], `dtls connect` over UDP with [`Reach::candidates`].
//!
//! The name and the address are separate things here. The name ([`Target::host`]) is what the handshake carries in
//! `server_name` and what the report shows; the address is where the octets go. `--address` replaces only the second.
//!
//! # The pre-TLS seam
//!
//! Between the TCP connection and the first octet of the TLS handshake a protocol may need an exchange of its own: an
//! upgrade command on a mail or directory connection, or a tunnel request to a proxy. That is a [`PreTls`] step.
//! [`Reach::open`] runs the steps of [`Reach::steps`] in order on the connected stream and hands the stream on only
//! when all of them returned `Ok`; the commands never see a stream on which a step is unfinished. A step that sends the
//! connection somewhere else than the target (a proxy) also sets [`Reach::dial`]. The steps of this crate are `--proxy`
//! ([`crate::proxy`]) and `--starttls` ([`crate::starttls`]); [`Reach::from_args`] adds them through
//! [`crate::pretls::apply`].
//!
//! What a step reads comes from a peer that has proven nothing, so the helpers here are the way to read it:
//! [`read_line`] takes one octet at a time (the octets after the line belong to TLS and must stay in the socket),
//! bounds the line, and gives up at the deadline.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::args::{Args, Flag};
use crate::common::{Failure, split_host_port};
use crate::json::Json;
use crate::out::exit;

/// The most addresses of one name that are tried, in the resolver's order.
pub const MAX_CANDIDATES: usize = 8;

/// The flags of every command that connects.
#[must_use]
pub fn reach_flags() -> Vec<Flag> {
    vec![
        Flag {
            name: "address",
            value: Some("IP[:PORT]"),
            help: "connect to this address instead of resolving HOST; HOST stays the name for SNI and the report (an IPv6 address with a port is [::1]:443)",
        },
        Flag {
            name: "ipv4",
            value: None,
            help: "use only IPv4 addresses of HOST",
        },
        Flag {
            name: "ipv6",
            value: None,
            help: "use only IPv6 addresses of HOST",
        },
    ]
}

/// A server as the user names it: a host name or an IP literal (without brackets), and a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The name, or the IP literal.
    pub host: String,
    /// The port, never 0.
    pub port: u16,
}

impl Target {
    /// Parses `HOST:PORT`, `v4:PORT` or `[v6]:PORT`.
    ///
    /// # Errors
    ///
    /// As [`split_host_port`].
    pub fn parse(text: &str) -> Result<Self, String> {
        split_host_port(text).map(|(host, port)| Self { host, port })
    }

    /// `HOST:PORT`, an IPv6 literal in brackets.
    #[must_use]
    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Which address families may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Whatever the resolver gives, in its order.
    Any,
    /// `--ipv4`.
    V4,
    /// `--ipv6`.
    V6,
}

impl Family {
    const fn admits(self, ip: &IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Any => "IP",
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

/// Where the address that was used came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressSource {
    /// The name was resolved.
    Resolved,
    /// The target was an IP literal.
    Literal,
    /// `--address`.
    Flag,
}

impl AddressSource {
    /// The word of the JSON field `address_source`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Literal => "literal",
            Self::Flag => "--address",
        }
    }

    /// The words of the report line.
    #[must_use]
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::Resolved => "resolved from the name",
            Self::Literal => "given as the target",
            Self::Flag => "given with --address",
        }
    }
}

/// An exchange on the connected stream that has to finish before the TLS handshake starts.
///
/// The step owns the stream for the length of [`PreTls::run`]. It must leave in the socket every octet that is not its
/// own (read with [`read_line`], never with a buffered reader), bound whatever it reads, and return by `deadline`.
pub trait PreTls: Send + Sync {
    /// A short name for messages and for the `pre_tls` list of the `connected` event.
    fn name(&self) -> &'static str;

    /// Runs the exchange. `target` is the server the TLS handshake is meant for (not the proxy).
    ///
    /// # Errors
    ///
    /// The peer refused, answered something else, was too slow, or closed: the connection is then dropped.
    fn run(
        &self,
        stream: &mut TcpStream,
        target: &Target,
        deadline: Instant,
    ) -> Result<(), Failure>;
}

/// How to reach one server.
pub struct Reach {
    /// The server: its name goes into the handshake and the report.
    pub target: Target,
    /// Where the TCP connection goes when that is not the target itself (a proxy). `None`: the target.
    pub dial: Option<Target>,
    /// `--address`: the address, and the port when one was given.
    pub address: Option<(IpAddr, Option<u16>)>,
    /// `--ipv4` or `--ipv6`.
    pub family: Family,
    /// The steps between the TCP connection and the TLS handshake, in order.
    pub steps: Vec<Box<dyn PreTls>>,
    /// What the steps of `--proxy` and `--starttls` learned, for the report ([`crate::pretls`]).
    pub notes: crate::pretls::Notes,
    /// What the command has to say before the first connection ([`crate::pretls::warn`]).
    pub warnings: Vec<String>,
}

/// A connected stream on which every pre-TLS step has finished.
#[derive(Debug)]
pub struct Reached {
    /// The stream: the next octet written is the first of the TLS handshake.
    pub stream: TcpStream,
    /// The address the connection went to.
    pub peer: SocketAddr,
    /// Where that address came from.
    pub source: AddressSource,
    /// How long the TCP connection took, in milliseconds.
    pub connect_ms: f64,
    /// The names of the steps that ran.
    pub pre_tls: Vec<&'static str>,
}

/// The address and where it came from, as members of a JSON object: `peer` (`ADDR:PORT`), `address`, `port`,
/// `address_source`.
#[must_use]
pub fn address_json(peer: SocketAddr, source: AddressSource) -> Vec<(&'static str, Json)> {
    vec![
        ("peer", Json::str(peer.to_string())),
        ("address", Json::str(peer.ip().to_string())),
        ("port", Json::UInt(u64::from(peer.port()))),
        ("address_source", Json::str(source.word())),
    ]
}

/// As [`address_json`] for a row that may have no address (a target that did not resolve): the same four members,
/// `null` then, so that a reader finds the same names in every row.
#[must_use]
pub fn address_json_or_null(
    peer: Option<(SocketAddr, AddressSource)>,
) -> Vec<(&'static str, Json)> {
    match peer {
        Some((p, s)) => address_json(p, s),
        None => vec![
            ("peer", Json::Null),
            ("address", Json::Null),
            ("port", Json::Null),
            ("address_source", Json::Null),
        ],
    }
}

/// Parses the value of `--address`: `1.2.3.4`, `1.2.3.4:443`, `::1`, `[::1]` or `[::1]:443`. Never a name.
///
/// # Errors
///
/// Anything else, with what the flag takes.
pub fn parse_address(text: &str) -> Result<(IpAddr, Option<u16>), String> {
    let bad = || {
        let text = crate::names::safe_text(text);
        format!(
            "--address: `{text}` is not an IP address with an optional port (1.2.3.4, 1.2.3.4:443, ::1, [::1]:443); a name goes in the target"
        )
    };
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok((ip, None));
    }
    if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| (IpAddr::V6(ip), None))
            .map_err(|_| bad());
    }
    let sa: SocketAddr = text.parse().map_err(|_| bad())?;
    if sa.port() == 0 {
        return Err("--address: port 0 is not connectable".to_owned());
    }
    Ok((sa.ip(), Some(sa.port())))
}

impl Reach {
    /// A plain connection to `target`: no `--address`, any family, no step.
    #[must_use]
    pub fn to(target: Target) -> Self {
        Self {
            target,
            dial: None,
            address: None,
            family: Family::Any,
            steps: Vec::new(),
            notes: crate::pretls::Notes::default(),
            warnings: Vec::new(),
        }
    }

    /// Reads the target and the flags of [`reach_flags`].
    ///
    /// # Errors
    ///
    /// A target that is not `HOST:PORT`, a bad `--address`, `--ipv4` with `--ipv6`, an address or an IP literal of the
    /// other family than the one asked for, or what [`crate::pretls::apply`] refuses.
    pub fn from_args(args: &Args, target: &str) -> Result<Self, String> {
        Self::build(args, target, None)
    }

    /// As [`Reach::from_args`], with the pre-TLS flags already read: for a command with many targets.
    ///
    /// # Errors
    ///
    /// As [`Reach::from_args`].
    pub fn from_plan(
        args: &Args,
        target: &str,
        plan: &crate::pretls::Plan,
    ) -> Result<Self, String> {
        Self::build(args, target, Some(plan))
    }

    fn build(
        args: &Args,
        target: &str,
        plan: Option<&crate::pretls::Plan>,
    ) -> Result<Self, String> {
        let target = Target::parse(target)?;
        let family = match (args.flag("ipv4"), args.flag("ipv6")) {
            (true, true) => return Err("--ipv4 and --ipv6 exclude each other".to_owned()),
            (true, false) => Family::V4,
            (false, true) => Family::V6,
            (false, false) => Family::Any,
        };
        let address = args.value("address").map(parse_address).transpose()?;
        if let Some((ip, _)) = &address {
            if !family.admits(ip) {
                return Err(format!(
                    "--address {ip} is not an {} address",
                    family.name()
                ));
            }
        }
        let mut reach = Self {
            target,
            dial: None,
            address,
            family,
            steps: Vec::new(),
            notes: crate::pretls::Notes::default(),
            warnings: Vec::new(),
        };
        // `--proxy` and `--starttls`, for the commands that have them: the tunnel, then the upgrade.
        match plan {
            Some(p) => p.apply(&mut reach)?,
            None => crate::pretls::apply(args, &mut reach)?,
        }
        // An IP literal that is dialled (the target, or the proxy) is checked against the family here, with the
        // flags, and not when the connection is made: a command with many targets would otherwise have connected to
        // some of them before it found the mistake on its own command line.
        if reach.address.is_none() {
            let dial = reach.dial.as_ref().unwrap_or(&reach.target);
            if let Ok(ip) = dial.host.parse::<IpAddr>() {
                if !family.admits(&ip) {
                    return Err(format!("{ip} is not an {} address", family.name()));
                }
            }
        }
        Ok(reach)
    }

    /// The addresses to try, in order, and where they came from: `--address` alone when it was given, an IP literal as
    /// it is, otherwise what the resolver gives for the name, restricted to the family asked for and to the first
    /// [`MAX_CANDIDATES`].
    ///
    /// # Errors
    ///
    /// The name does not resolve, or has no address of the family asked for (exit 4); an IP literal of the other
    /// family (usage).
    pub fn candidates(&self) -> Result<(Vec<SocketAddr>, AddressSource), Failure> {
        let dial = self.dial.as_ref().unwrap_or(&self.target);
        if let Some((ip, port)) = self.address {
            let addr = SocketAddr::new(ip, port.unwrap_or(dial.port));
            return Ok((vec![addr], AddressSource::Flag));
        }
        if let Ok(ip) = dial.host.parse::<IpAddr>() {
            if !self.family.admits(&ip) {
                return Err(Failure::usage(format!(
                    "{ip} is not an {} address",
                    self.family.name()
                )));
            }
            return Ok((vec![SocketAddr::new(ip, dial.port)], AddressSource::Literal));
        }
        let host = dial.host.as_str();
        let mut found: Vec<SocketAddr> = Vec::new();
        for a in (host, dial.port)
            .to_socket_addrs()
            .map_err(|e| Failure::io(format!("cannot resolve {host}: {e}")))?
        {
            if self.family.admits(&a.ip()) && !found.contains(&a) && found.len() < MAX_CANDIDATES {
                found.push(a);
            }
        }
        if found.is_empty() {
            return Err(Failure::io(format!(
                "{host} has no {} address",
                self.family.name()
            )));
        }
        Ok((found, AddressSource::Resolved))
    }

    /// Connects over TCP, trying each candidate address until one answers or `timeout` has passed, and runs the
    /// pre-TLS steps.
    ///
    /// # Errors
    ///
    /// No address, no connection within `timeout` (exit 4), or a step that failed.
    pub fn open(&self, timeout: Duration) -> Result<Reached, Failure> {
        let (candidates, source) = self.candidates()?;
        let started = Instant::now();
        let deadline = started + timeout;
        let mut last: Option<String> = None;
        for addr in candidates {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&addr, left) {
                Ok(stream) => return self.after_connect(stream, addr, source, started, timeout),
                Err(e) => last = Some(format!("cannot connect to {addr}: {e}")),
            }
        }
        Err(Failure::io(last.unwrap_or_else(|| {
            format!("cannot connect to {}: timed out", self.target.display())
        })))
    }

    /// As [`Reach::open`] for one address that an earlier [`Reach::open`] chose (`probe` makes many connections to
    /// the same address).
    ///
    /// # Errors
    ///
    /// No connection within `timeout`, or a step that failed.
    pub fn open_at(
        &self,
        addr: SocketAddr,
        source: AddressSource,
        timeout: Duration,
    ) -> Result<Reached, Failure> {
        let started = Instant::now();
        let stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| Failure::io(format!("cannot connect to {addr}: {e}")))?;
        self.after_connect(stream, addr, source, started, timeout)
    }

    fn after_connect(
        &self,
        mut stream: TcpStream,
        peer: SocketAddr,
        source: AddressSource,
        started: Instant,
        timeout: Duration,
    ) -> Result<Reached, Failure> {
        let connect_ms = started.elapsed().as_secs_f64() * 1000.0;
        let mut pre_tls = Vec::new();
        if !self.steps.is_empty() {
            // The steps share one allowance of `timeout`, counted from the connection.
            let deadline = Instant::now() + timeout;
            for step in &self.steps {
                step.run(&mut stream, &self.target, deadline)?;
                pre_tls.push(step.name());
            }
            // A step sets socket timeouts for its own reads; the TLS driver starts from none.
            stream
                .set_read_timeout(None)
                .and_then(|()| stream.set_write_timeout(None))
                .map_err(|e| Failure::io(format!("socket setup: {e}")))?;
        }
        Ok(Reached {
            stream,
            peer,
            source,
            connect_ms,
            pre_tls,
        })
    }
}

fn timed_out(what: &str) -> Failure {
    Failure {
        code: exit::IO,
        kind: "timeout",
        message: format!("timed out {what} before the TLS handshake"),
        alert: None,
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Writes all of `data` before `deadline`, for a [`PreTls`] step.
///
/// # Errors
///
/// The deadline passed (exit 4, `timeout`) or the write failed (exit 4).
pub fn write_all(stream: &mut TcpStream, data: &[u8], deadline: Instant) -> Result<(), Failure> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(timed_out("sending"));
    }
    stream
        .set_write_timeout(Some(left))
        .map_err(|e| Failure::io(format!("socket setup: {e}")))?;
    stream
        .write_all(data)
        .and_then(|()| stream.flush())
        .map_err(|e| {
            if is_timeout(&e) {
                timed_out("sending")
            } else {
                Failure::io(format!("sending before the TLS handshake: {e}"))
            }
        })
}

/// Reads one line for a [`PreTls`] step: the octets up to and including the first LF, at most `max` of them, by
/// `deadline`. It takes one octet at a time from the socket, so nothing after the LF is consumed: what follows may be
/// the first octets of the TLS handshake.
///
/// # Errors
///
/// No LF within `max` octets (exit 1, `protocol_error`: the peer is not speaking the expected protocol), the deadline
/// passed (exit 4, `timeout`), the peer closed, or the read failed (exit 4). The message never carries what was read.
pub fn read_line(
    stream: &mut TcpStream,
    max: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Failure> {
    let mut line = Vec::new();
    let mut octet = [0u8; 1];
    loop {
        if line.len() >= max {
            return Err(Failure {
                code: exit::FAILURE,
                kind: "protocol_error",
                message: format!(
                    "the peer sent a line of more than {max} octets before the TLS handshake"
                ),
                alert: None,
            });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(timed_out("waiting for the peer"));
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| Failure::io(format!("socket setup: {e}")))?;
        match stream.read(&mut octet) {
            Ok(0) => {
                return Err(Failure::io(
                    "the peer closed the connection before the TLS handshake",
                ));
            }
            Ok(_) => {
                line.push(octet[0]);
                if octet[0] == b'\n' {
                    return Ok(line);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => return Err(timed_out("waiting for the peer")),
            Err(e) => {
                return Err(Failure::io(format!(
                    "reading before the TLS handshake: {e}"
                )));
            }
        }
    }
}
