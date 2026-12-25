//! `--proxy URL`: a tunnel to the server through a proxy, as a [`PreTls`] step. The TCP connection goes to the proxy
//! ([`crate::reach::Reach::dial`]); the step asks it for a connection to the target and, when the proxy agrees, the
//! next octet on the stream is the target's.
//!
//! - `http://HOST[:PORT]`: the CONNECT method (RFC 9110 section 9.3.6) with the target in authority-form (RFC 9112
//!   section 3.2.3). Any 2xx answer opens the tunnel right after the header section; `Content-Length` and
//!   `Transfer-Encoding` in it are ignored, as section 9.3.6 says a client must. Credentials go in
//!   `Proxy-Authorization` (RFC 9110 section 11.7.2) with the Basic scheme (RFC 7617 section 2).
//! - `socks5://` and `socks5h://`: SOCKS version 5 (RFC 1928 sections 3 to 6), the CONNECT command, with no
//!   authentication or the username/password method (RFC 1929 section 2). `socks5h` sends the name to the proxy
//!   (address type DOMAINNAME); `socks5` resolves it here and sends an address. The two scheme names are the
//!   convention of other tools, not of a specification.
//!
//! A proxy over TLS (`https://`) is not built: it needs a TLS session inside which the tunnel request travels, and
//! then a second one through it.
//!
//! The proxy is a peer that has proven nothing: its answer is read through [`Wire`]. The credentials are read from a
//! file, never from the command line, are sent to the proxy in the clear (that is what both schemes do), and appear
//! in no message, report or `Debug` text.

use std::io::Read;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Instant;

use crate::common::Failure;
use crate::json::Json;
use crate::names;
use crate::out::exit;
use crate::pretls::{MAX_LINES, Note, Notes, Wire, kept, plain_host, protocol_error, shown};
use crate::reach::{PreTls, Target};

/// How the proxy is spoken to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `http://`: CONNECT.
    Http,
    /// `socks5://`: SOCKS 5, the name resolved by this tool.
    Socks5,
    /// `socks5h://`: SOCKS 5, the name resolved by the proxy.
    Socks5h,
}

impl Scheme {
    /// The scheme as the URL writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }
}

/// A user name and a password for the proxy. `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    user: String,
    password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(redacted)")
    }
}

/// The largest credentials file that is read.
pub const MAX_CREDENTIALS_FILE: u64 = 4096;
/// The most interim (1xx) answers an HTTP proxy may send before its final answer to CONNECT.
pub const MAX_INTERIM: usize = 4;

/// Reads the file of `--proxy-auth-file`: one line `USER:PASSWORD`. The first colon separates the two (RFC 7617
/// section 2: a user-id cannot contain one); only the line ending is removed, so a password may start or end with a
/// space.
///
/// # Errors
///
/// The file cannot be read, is larger than [`MAX_CREDENTIALS_FILE`], is not one line of UTF-8 with a colon, has an
/// empty user, or has a control character (RFC 7617 section 2 forbids them). The message never carries the content.
pub fn load_credentials(path: &str) -> Result<Credentials, String> {
    let shown = names::safe_text(path);
    let file = std::fs::File::open(path).map_err(|e| format!("--proxy-auth-file {shown}: {e}"))?;
    read_credentials(file, &shown)
}

/// Reads the credentials from `source`, which is the file named `path` in the messages. At most
/// [`MAX_CREDENTIALS_FILE`] octets and one more are taken from it, whatever it is: the size a file system reports is
/// not a bound (it is 0 for a pipe or a device, and a file can grow between the question and the read).
///
/// # Errors
///
/// As [`load_credentials`].
pub fn read_credentials(source: impl Read, path: &str) -> Result<Credentials, String> {
    let bad = |why: &str| format!("--proxy-auth-file {path}: {why}");
    let mut raw = Vec::new();
    source
        .take(MAX_CREDENTIALS_FILE + 1)
        .read_to_end(&mut raw)
        .map_err(|e| bad(&e.to_string()))?;
    if raw.len() as u64 > MAX_CREDENTIALS_FILE {
        return Err(bad("larger than 4096 octets: not a credentials file"));
    }
    let text = String::from_utf8(raw).map_err(|_| bad("not UTF-8"))?;
    let line = text
        .strip_suffix('\n')
        .map_or(text.as_str(), |t| t.strip_suffix('\r').unwrap_or(t));
    if line.contains(['\n', '\r']) {
        return Err(bad("expected exactly one line USER:PASSWORD"));
    }
    let Some((user, password)) = line.split_once(':') else {
        return Err(bad("expected one line USER:PASSWORD"));
    };
    if user.is_empty() {
        return Err(bad("the user is empty"));
    }
    if line.chars().any(char::is_control) {
        return Err(bad(
            "a control character is not allowed in a user or a password",
        ));
    }
    Ok(Credentials {
        user: user.to_owned(),
        password: password.to_owned(),
    })
}

/// Base64 with padding (RFC 4648 section 4), for the Basic credentials.
#[must_use]
pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for group in data.chunks(3) {
        let n = u32::from(group[0]) << 16
            | u32::from(group.get(1).copied().unwrap_or(0)) << 8
            | u32::from(group.get(2).copied().unwrap_or(0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= group.len() {
                s.push(char::from(ALPHABET[(n >> shift & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The step of `--proxy`.
#[derive(Clone, Debug)]
pub struct Proxy {
    /// How the proxy is spoken to.
    pub scheme: Scheme,
    /// The proxy's host, a name or an IP literal without brackets.
    pub host: String,
    /// The proxy's port.
    pub port: u16,
    /// `--proxy-auth-file`.
    pub credentials: Option<Credentials>,
    /// `--proxy-header`: a field name and its value.
    pub header: Option<(String, String)>,
    /// Where the step says what happened.
    pub notes: Notes,
}

/// What one run of the step did with the credentials: which method carried them, and whether they left the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Told {
    /// `none`, `basic` or `username-password`: the method that was used, not the one that was configured.
    auth: &'static str,
    /// The user and the password were written to the connection.
    sent: bool,
}

/// The proxy refused, or could not reach the target (exit 4, `proxy_refused`: the server was not reached).
fn refused(message: String) -> Failure {
    Failure {
        code: exit::IO,
        kind: "proxy_refused",
        message,
        alert: None,
    }
}

/// A field name of HTTP: a token (RFC 9110 section 5.6.2), written here as the characters this tool lets through.
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

impl Proxy {
    /// Parses the value of `--proxy`: `http://HOST[:PORT]`, `socks5://HOST[:PORT]` or `socks5h://HOST[:PORT]`, an
    /// IPv6 address in brackets, an optional final `/`.
    ///
    /// # Errors
    ///
    /// Another scheme (`https` is named as not built), credentials in the URL, a path, a bad host or port.
    pub fn parse(url: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("--proxy: {why}");
        let (scheme, rest) = url.split_once("://").ok_or_else(|| {
            bad("expected http://HOST[:PORT], socks5://HOST[:PORT] or socks5h://HOST[:PORT]")
        })?;
        let (scheme, default_port) = match scheme {
            "http" => (Scheme::Http, 80),
            "socks5" => (Scheme::Socks5, 1080),
            "socks5h" => (Scheme::Socks5h, 1080),
            "https" => {
                return Err(bad(
                    "a proxy over TLS (https://) is not supported; http://, socks5:// and socks5h:// are",
                ));
            }
            _ => return Err(bad("the scheme is http, socks5 or socks5h")),
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains('@') {
            return Err(bad(
                "credentials do not go in the URL, where every process on the machine can read them: use --proxy-auth-file",
            ));
        }
        if authority.contains(['/', '?', '#']) {
            return Err(bad("a proxy URL has no path, query or fragment"));
        }
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let (inner, after) = inner
                .split_once(']')
                .ok_or_else(|| bad("the bracket is not closed"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => Some(p),
                None if after.is_empty() => None,
                None => return Err(bad("unexpected text after the bracket")),
            };
            if inner.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(bad("only an IPv6 address goes in brackets"));
            }
            (inner, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        if !plain_host(host) || host.contains(':') != authority.starts_with('[') {
            return Err(bad(
                "the host is a name or an IP address (IPv6 in brackets)",
            ));
        }
        let port = match port {
            None => default_port,
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n != 0 => n,
                _ => return Err(bad("the port is a number from 1 to 65535")),
            },
        };
        Ok(Self {
            scheme,
            host: host.to_owned(),
            port,
            credentials: None,
            header: None,
            notes: Notes::default(),
        })
    }

    /// Sets the field of `--proxy-header`, `NAME: VALUE`.
    ///
    /// # Errors
    ///
    /// Not a field line, a control character in the value, or one of the fields the tool writes itself.
    pub fn set_header(&mut self, text: &str) -> Result<(), String> {
        let bad = |why: &str| format!("--proxy-header: {why}");
        if self.scheme != Scheme::Http {
            return Err(bad("only an http:// proxy takes header fields"));
        }
        let (name, value) = text
            .split_once(':')
            .ok_or_else(|| bad("expected `NAME: VALUE`"))?;
        let value = value.trim_matches([' ', '\t']);
        if !is_token(name) {
            return Err(bad("the field name is not a token"));
        }
        if value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(bad("a control character is not allowed in the value"));
        }
        if name.eq_ignore_ascii_case("host") {
            return Err(bad("the tool writes Host itself"));
        }
        if name.eq_ignore_ascii_case("proxy-authorization") {
            return Err(bad(
                "credentials do not go on the command line: use --proxy-auth-file",
            ));
        }
        self.header = Some((name.to_owned(), value.to_owned()));
        Ok(())
    }

    /// Checks what can be checked before a connection is made.
    ///
    /// # Errors
    ///
    /// SOCKS credentials that do not fit the one-octet lengths of RFC 1929 section 2, or a name longer than the
    /// one-octet length of RFC 1928 section 5.
    pub fn check(&self, target: &Target) -> Result<(), String> {
        if self.scheme == Scheme::Http {
            return Ok(());
        }
        if let Some(c) = &self.credentials {
            let fits = |s: &str| (1..=255).contains(&s.len());
            if !fits(&c.user) || !fits(&c.password) {
                return Err(
                    "--proxy-auth-file: a SOCKS5 user and password are 1 to 255 octets each"
                        .to_owned(),
                );
            }
        }
        if target.host.len() > 255 {
            return Err(
                "the target name is longer than the 255 octets SOCKS5 can carry".to_owned(),
            );
        }
        Ok(())
    }

    /// `SCHEME://HOST:PORT`.
    #[must_use]
    pub fn url(&self) -> String {
        let t = Target {
            host: self.host.clone(),
            port: self.port,
        };
        format!("{}://{}", self.scheme.word(), t.display())
    }

    /// The warning a command prints before it connects when credentials are configured: they leave this machine
    /// unprotected, and that is said before it happens, whatever the proxy then answers.
    #[must_use]
    pub fn credentials_warning(&self) -> Option<String> {
        self.credentials.as_ref()?;
        Some(match self.scheme {
            Scheme::Http => format!(
                "--proxy-auth-file: the user and the password are sent to the proxy {} in the clear, in the CONNECT request (HTTP Basic)",
                self.url()
            ),
            Scheme::Socks5 | Scheme::Socks5h => format!(
                "--proxy-auth-file: the user and the password are sent to the proxy {} in the clear if it asks for them (SOCKS5 username/password)",
                self.url()
            ),
        })
    }

    /// Records what happened: `reply` is the proxy's answer when the tunnel is open, `None` when it is not.
    fn note(&self, target: &Target, reply: Option<&str>, told: Told) {
        let credentials = match (told.sent, self.credentials.is_some(), reply.is_some()) {
            (true, _, _) => "; credentials were sent to the proxy in the clear",
            (false, true, true) => {
                "; the proxy asked for no authentication: the credentials of --proxy-auth-file were NOT sent"
            }
            (false, true, false) => "; the credentials of --proxy-auth-file were NOT sent",
            (false, false, _) => "",
        };
        self.notes.put(Note {
            step: "proxy",
            fields: vec![
                ("scheme", Json::str(self.scheme.word())),
                ("proxy", Json::str(self.url())),
                ("target", Json::str(target.display())),
                ("opened", Json::Bool(reply.is_some())),
                ("auth", Json::str(told.auth)),
                ("credentials_sent", Json::Bool(told.sent)),
                ("reply", Json::opt_str(reply.map(kept))),
            ],
            line: match reply {
                Some(r) => format!(
                    "tunnel through {} to {} ({}{credentials})",
                    self.url(),
                    target.display(),
                    shown(r),
                ),
                None => format!(
                    "NO tunnel through {} to {}{credentials}",
                    self.url(),
                    target.display(),
                ),
            },
        });
    }

    fn connect(
        &self,
        wire: &mut Wire<'_>,
        target: &Target,
        told: &mut Told,
    ) -> Result<String, Failure> {
        let authority = target.display();
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(c) = &self.credentials {
            // Said before the write: a write that fails half way has still sent what it sent.
            *told = Told {
                auth: "basic",
                sent: true,
            };
            let pair = format!("{}:{}", c.user, c.password);
            request.push_str("Proxy-Authorization: Basic ");
            request.push_str(&base64(pair.as_bytes()));
            request.push_str("\r\n");
        }
        if let Some((name, value)) = &self.header {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        wire.send(request.as_bytes())?;
        // Interim (1xx) answers may come before the final one (RFC 9110 section 15.2: a client MUST be able to parse
        // one or more): up to `MAX_INTERIM` of them, then the final one. More is not an answer.
        for _ in 0..=MAX_INTERIM {
            let status = wire.line()?;
            let code = status_code(&status).ok_or_else(|| {
                protocol_error(
                    "the proxy did not answer the CONNECT request with an HTTP status line",
                )
            })?;
            let mut challenge: Option<String> = None;
            let mut lines = 0;
            loop {
                let field = wire.line()?;
                if field.is_empty() {
                    break;
                }
                lines += 1;
                if lines > MAX_LINES {
                    return Err(protocol_error(format!(
                        "the proxy's answer has more than {MAX_LINES} header lines"
                    )));
                }
                if let Some((name, value)) = field.split_once(':') {
                    if name.eq_ignore_ascii_case("proxy-authenticate") && challenge.is_none() {
                        challenge = Some(value.trim().to_owned());
                    }
                }
            }
            match code {
                200..=299 => return Ok(status),
                100 | 102..=199 => {}
                407 => {
                    return Err(refused(format!(
                        "the proxy wants authentication ({}{}): {}",
                        shown(&status),
                        challenge
                            .map(|c| format!("; Proxy-Authenticate: {}", shown(&c)))
                            .unwrap_or_default(),
                        if self.credentials.is_some() {
                            "the credentials of --proxy-auth-file were not accepted, or it wants another scheme than Basic"
                        } else {
                            "give Basic credentials with --proxy-auth-file"
                        }
                    )));
                }
                _ => {
                    return Err(refused(format!(
                        "the proxy did not open a tunnel to {authority}: {}",
                        shown(&status)
                    )));
                }
            }
        }
        Err(protocol_error(format!(
            "the proxy sent interim answers and no final one (more than {MAX_INTERIM} of them)"
        )))
    }

    fn socks(
        &self,
        wire: &mut Wire<'_>,
        target: &Target,
        told: &mut Told,
    ) -> Result<String, Failure> {
        const VERSION: u8 = 5;
        const NO_AUTH: u8 = 0;
        const USER_PASS: u8 = 2;
        const NONE_ACCEPTABLE: u8 = 0xff;
        let not_socks = || protocol_error("the proxy did not answer as a SOCKS version 5 server");
        // The address is settled before anything is sent, so that a name that does not resolve costs the proxy nothing.
        let address = self.socks_address(target)?;
        if self.credentials.is_some() {
            wire.send(&[VERSION, 2, NO_AUTH, USER_PASS])?;
        } else {
            wire.send(&[VERSION, 1, NO_AUTH])?;
        }
        let choice = wire.exact(2)?;
        if choice[0] != VERSION {
            return Err(not_socks());
        }
        match (choice[1], &self.credentials) {
            // The server selected "no authentication" (RFC 1928 section 3): there is no sub-negotiation, and
            // credentials that were configured stay here.
            (NO_AUTH, _) => {}
            (USER_PASS, Some(c)) => {
                *told = Told {
                    auth: "username-password",
                    sent: true,
                };
                let mut m = vec![1u8, c.user.len() as u8];
                m.extend_from_slice(c.user.as_bytes());
                m.push(c.password.len() as u8);
                m.extend_from_slice(c.password.as_bytes());
                wire.send(&m)?;
                let status = wire.exact(2)?;
                if status[0] != 1 {
                    return Err(not_socks());
                }
                if status[1] != 0 {
                    return Err(refused(
                        "the SOCKS5 proxy did not accept the credentials of --proxy-auth-file"
                            .to_owned(),
                    ));
                }
            }
            (NONE_ACCEPTABLE, None) => {
                return Err(refused(
                    "the SOCKS5 proxy wants authentication: give a user and password with --proxy-auth-file".to_owned(),
                ));
            }
            (NONE_ACCEPTABLE, Some(_)) => {
                return Err(refused(
                    "the SOCKS5 proxy accepts neither no authentication nor a user and password"
                        .to_owned(),
                ));
            }
            // A method that was not offered.
            _ => return Err(not_socks()),
        }
        let mut request = vec![VERSION, 1, 0];
        request.extend_from_slice(&address);
        request.extend_from_slice(&target.port.to_be_bytes());
        wire.send(&request)?;
        let head = wire.exact(4)?;
        if head[0] != VERSION {
            return Err(not_socks());
        }
        // The bound address is read to its end and not used: the next octet must be the target's.
        let bound = match head[3] {
            1 => 4,
            4 => 16,
            3 => usize::from(wire.octet()?),
            _ => return Err(not_socks()),
        };
        if head[1] != 0 {
            return Err(refused(format!(
                "the SOCKS5 proxy did not open a connection to {}: {} (reply {})",
                target.display(),
                socks_reply(head[1]),
                head[1]
            )));
        }
        wire.exact(bound + 2)?;
        Ok("SOCKS5 reply 0, succeeded".to_owned())
    }

    /// ATYP and DST.ADDR of the request (RFC 1928 sections 4 and 5).
    fn socks_address(&self, target: &Target) -> Result<Vec<u8>, Failure> {
        let literal = |ip: IpAddr| match ip {
            IpAddr::V4(a) => [&[1u8][..], &a.octets()].concat(),
            IpAddr::V6(a) => [&[4u8][..], &a.octets()].concat(),
        };
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            return Ok(literal(ip));
        }
        if self.scheme == Scheme::Socks5h {
            let name = target.host.as_bytes();
            let len = u8::try_from(name.len())
                .map_err(|_| Failure::usage("the target name is longer than 255 octets"))?;
            return Ok([&[3u8, len][..], name].concat());
        }
        let host = target.host.as_str();
        (host, target.port)
            .to_socket_addrs()
            .map_err(|e| Failure::io(format!("cannot resolve {host}: {e}")))?
            .next()
            .map(|a| literal(a.ip()))
            .ok_or_else(|| Failure::io(format!("{host} has no address")))
    }
}

/// The status code of an HTTP/1.x status line (RFC 9112 section 4): `HTTP/1.` and a digit, a space, three digits,
/// then a space or the end.
fn status_code(line: &str) -> Option<u16> {
    let b = line.as_bytes();
    let rest = b.strip_prefix(b"HTTP/1.")?;
    let (version, rest) = rest.split_first()?;
    let rest = rest.strip_prefix(b" ")?;
    if !version.is_ascii_digit() || rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !matches!(rest.get(3), None | Some(b' ')) {
        return None;
    }
    Some(
        rest[..3]
            .iter()
            .fold(0, |n, d| n * 10 + u16::from(d - b'0')),
    )
}

/// The words of a reply code (RFC 1928 section 6).
const fn socks_reply(code: u8) -> &'static str {
    match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "an unassigned reply code",
    }
}

impl PreTls for Proxy {
    fn name(&self) -> &'static str {
        "proxy"
    }

    fn run(
        &self,
        stream: &mut TcpStream,
        target: &Target,
        deadline: Instant,
    ) -> Result<(), Failure> {
        let mut wire = Wire::new(stream, deadline);
        let mut told = Told {
            auth: "none",
            sent: false,
        };
        let done = match self.scheme {
            Scheme::Http => self.connect(&mut wire, target, &mut told),
            Scheme::Socks5 | Scheme::Socks5h => self.socks(&mut wire, target, &mut told),
        };
        // Also when the proxy refused or was no proxy at all: by then the credentials may have gone out.
        self.note(target, done.as_deref().ok(), told);
        done.map(|_| ())
    }
}
