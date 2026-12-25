//! `--starttls PROTOCOL`: the exchange that turns a cleartext connection into one on which a TLS handshake may
//! start, as a [`PreTls`] step. Each protocol gets the least that its specification asks for: the greeting, the
//! capability check where the protocol has one, the upgrade command and its reply.
//!
//! | word | exchange | read in |
//! |---|---|---|
//! | `smtp`, `lmtp` | 220 greeting, `EHLO`/`LHLO`, keyword `STARTTLS`, `STARTTLS`, 220 | RFC 3207 sections 2 and 4, RFC 5321 sections 4.1.1.1 and 4.2, RFC 2033 section 4.1 |
//! | `imap` | `* OK` greeting, `CAPABILITY` unless the greeting carried it, `STARTTLS`, tagged `OK` | RFC 9051 sections 6.2.1, 7.1.4 and 9 |
//! | `pop3` | `+OK` greeting, `CAPA`, capability `STLS`, `STLS`, `+OK` | RFC 2595 section 4, RFC 2449 sections 3 and 5 |
//! | `ftp` | 220 greeting, `AUTH TLS`, 234 | RFC 4217 section 4, RFC 959 section 4.2 |
//! | `ldap` | the `StartTLS` extended request, an extended response with `resultCode` success | RFC 4511 sections 4.12 and 4.14 |
//! | `xmpp`, `xmpp-server` | stream header, stream features with `<starttls/>`, `<starttls/>`, `<proceed/>` | RFC 6120 sections 4.7, 5.4.1 and 5.4.2 |
//! | `postgres` | `SSLRequest`, the single octet `S` | PostgreSQL documentation, "SSL Session Encryption" and "Message Formats" |
//! | `mysql` | the server's `HandshakeV10` with `CLIENT_SSL`, `SSLRequest` | MySQL source documentation, "Connection Phase" |
//! | `nntp` | 200 or 201 greeting, `CAPABILITIES`, capability `STARTTLS`, `STARTTLS`, 382 | RFC 4642 section 2.2, RFC 3977 sections 3.1 and 5 |
//! | `sieve` | capabilities and `OK`, capability `STARTTLS`, `STARTTLS`, `OK` | RFC 5804 sections 1.7, 2.2 and 4 |
//!
//! The server is not trusted for anything it says here: the greeting and the capabilities are shown and then
//! forgotten (RFC 3207 section 4.2 and its siblings: knowledge from before the handshake is discarded), and a server
//! that does not offer the upgrade is refused, never spoken to in the clear.
//!
//! After the go-ahead the client speaks first. An octet that is already waiting then was sent in the clear behind
//! the go-ahead (RFC 7457 section 2.2, the STARTTLS injection): [`Wire::nothing_pending`] ends the run without
//! reading it. Whatever arrives later than that check is read by the TLS engine as a TLS record and fails there
//! (the first of the two behaviours RFC 9051 section 6.2.1 allows); at no point is it treated as protocol data.

use std::net::{IpAddr, TcpStream};
use std::time::Instant;

use crate::common::Failure;
use crate::json::Json;
use crate::out::exit;
use crate::pretls::{MAX_CAPABILITIES, MAX_LINES, Note, Notes, Wire, kept, protocol_error, shown};
use crate::reach::{PreTls, Target};

/// A protocol with an upgrade exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// SMTP (`EHLO`).
    Smtp,
    /// LMTP (`LHLO`).
    Lmtp,
    /// IMAP.
    Imap,
    /// POP3 (`STLS`).
    Pop3,
    /// FTP (`AUTH TLS`).
    Ftp,
    /// LDAP (the `StartTLS` extended operation).
    Ldap,
    /// XMPP, client to server (`jabber:client`).
    Xmpp,
    /// XMPP, server to server (`jabber:server`).
    XmppServer,
    /// PostgreSQL (`SSLRequest`).
    Postgres,
    /// MySQL (`SSLRequest` after the server's handshake packet).
    Mysql,
    /// NNTP.
    Nntp,
    /// `ManageSieve`.
    Sieve,
}

/// Every protocol, in the order the help names them.
pub const PROTOCOLS: [Protocol; 12] = [
    Protocol::Smtp,
    Protocol::Lmtp,
    Protocol::Imap,
    Protocol::Pop3,
    Protocol::Ftp,
    Protocol::Ldap,
    Protocol::Xmpp,
    Protocol::XmppServer,
    Protocol::Postgres,
    Protocol::Mysql,
    Protocol::Nntp,
    Protocol::Sieve,
];

impl Protocol {
    /// The word of `--starttls`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Lmtp => "lmtp",
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Ftp => "ftp",
            Self::Ldap => "ldap",
            Self::Xmpp => "xmpp",
            Self::XmppServer => "xmpp-server",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Nntp => "nntp",
            Self::Sieve => "sieve",
        }
    }

    /// Parses the value of `--starttls`.
    ///
    /// # Errors
    ///
    /// An unknown word; the message lists the known ones.
    pub fn parse(word: &str) -> Result<Self, String> {
        PROTOCOLS
            .into_iter()
            .find(|p| p.word() == word)
            .ok_or_else(|| {
                format!(
                    "--starttls: `{}` is not one of {}",
                    crate::names::safe_text(word),
                    PROTOCOLS.map(Self::word).join(", ")
                )
            })
    }

    /// Whether the exchange carries a name (`--starttls-name`).
    #[must_use]
    pub const fn takes_name(self) -> bool {
        matches!(
            self,
            Self::Smtp | Self::Lmtp | Self::Xmpp | Self::XmppServer
        )
    }

    /// Whether the name the exchange carries is the server's (the target host by default).
    #[must_use]
    pub const fn names_server(self) -> bool {
        matches!(self, Self::Xmpp | Self::XmppServer)
    }
}

/// The step of `--starttls`.
#[derive(Clone, Debug)]
pub struct StartTls {
    /// The protocol.
    pub protocol: Protocol,
    /// `--starttls-name`.
    pub name: Option<String>,
    /// The connection goes through a proxy (`--proxy`): the socket's local address is the one the proxy sees and the
    /// target must not be told it.
    pub tunnelled: bool,
    /// Where the step says what it saw.
    pub notes: Notes,
}

/// What the server said in the clear. Display only.
#[derive(Clone, Debug, Default)]
struct Seen {
    greeting: Option<String>,
    capabilities: Vec<String>,
    reply: Option<String>,
}

impl Seen {
    fn capability(&mut self, text: &str) {
        if self.capabilities.len() < MAX_CAPABILITIES {
            self.capabilities.push(kept(text));
        }
    }
}

/// The server does not offer the upgrade, or refused it (exit 1, `starttls_refused`).
fn refused(message: String) -> Failure {
    Failure {
        code: exit::FAILURE,
        kind: "starttls_refused",
        message,
        alert: None,
    }
}

fn not_offered(protocol: Protocol, what: &str, seen: &Seen) -> Failure {
    refused(format!(
        "the {} server does not offer TLS: {what}{}",
        protocol.word(),
        if seen.capabilities.is_empty() {
            String::new()
        } else {
            format!(" (it offers: {})", shown(&seen.capabilities.join(", ")))
        }
    ))
}

/// The three digits a reply line starts with, when it does.
fn code_of(line: &str) -> Option<u16> {
    let b = line.as_bytes();
    (b.len() >= 3 && b[..3].iter().all(u8::is_ascii_digit))
        .then(|| b[..3].iter().fold(0, |n, d| n * 10 + u16::from(d - b'0')))
}

/// A reply of SMTP, LMTP or FTP: a code, and one line or several. A line with `-` after the code is followed by
/// more; the reply ends with a line that has the same code and a space (or nothing) after it (RFC 5321 section 4.2,
/// RFC 959 section 4.2). The lines are returned without the code and the separator.
fn reply(wire: &mut Wire<'_>) -> Result<(u16, Vec<String>), Failure> {
    let first = wire.line()?;
    let code = code_of(&first).ok_or_else(|| {
        protocol_error("the server's line does not start with a three-digit reply code")
    })?;
    let rest = |l: &str| l.get(4..).unwrap_or("").to_owned();
    let mut lines = vec![rest(&first)];
    let mut more = first.as_bytes().get(3) == Some(&b'-');
    if !more && !matches!(first.as_bytes().get(3), None | Some(b' ')) {
        return Err(protocol_error(
            "the server's reply code is not followed by a space or a hyphen",
        ));
    }
    while more {
        if lines.len() >= MAX_LINES {
            return Err(protocol_error(format!(
                "the server's reply has more than {MAX_LINES} lines"
            )));
        }
        let l = wire.line()?;
        // FTP lets a middle line be free text; only a line with the same code ends the reply.
        if code_of(&l) == Some(code) && matches!(l.as_bytes().get(3), None | Some(b' ')) {
            more = false;
        }
        lines.push(if code_of(&l) == Some(code) {
            rest(&l)
        } else {
            l
        });
    }
    Ok((code, lines))
}

fn first_line(code: u16, lines: &[String]) -> String {
    format!("{code} {}", lines.first().map_or("", String::as_str))
        .trim_end()
        .to_owned()
}

/// The lines of a multi-line block that ends with a line holding one dot (RFC 2449 section 5, RFC 3977 section
/// 3.1.1).
fn dot_block(wire: &mut Wire<'_>) -> Result<Vec<String>, Failure> {
    let mut lines = Vec::new();
    loop {
        let l = wire.line()?;
        if l == "." {
            return Ok(lines);
        }
        if lines.len() >= MAX_LINES {
            return Err(protocol_error(format!(
                "the server's capability list has more than {MAX_LINES} lines"
            )));
        }
        lines.push(l);
    }
}

fn has_word(lines: &[String], word: &str) -> bool {
    lines.iter().any(|l| {
        l.split([' ', '\t'])
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case(word))
    })
}

/// What `EHLO` and `LHLO` say when the connection goes through a proxy and no `--starttls-name` was given: an address
/// literal that names nobody.
pub const TUNNELLED_NAME: &str = "[127.0.0.1]";

/// An address as the argument of `EHLO`: `[192.0.2.4]`, `[IPv6:2001:db8::4]` (RFC 5321 sections 4.1.2 and 4.1.3,
/// `address-literal`).
fn address_literal(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => format!("[{a}]"),
        IpAddr::V6(a) => format!("[IPv6:{a}]"),
    }
}

/// The name this client gives in `EHLO` or `LHLO` (RFC 5321 section 4.1.1.1: a domain or an address literal).
///
/// * `--starttls-name`: the name as given; an IP address in its literal form, because a bare address is neither.
/// * Through a proxy (`tunnelled`): [`TUNNELLED_NAME`]. The local address of the socket is this machine's address as
///   the proxy sees it, which is what a user of a proxy is keeping from the target; it is never sent.
/// * Otherwise the local address of the connection as a literal, which the server sees anyway.
#[must_use]
pub fn helo_name(name: Option<&str>, local: Option<IpAddr>, tunnelled: bool) -> String {
    match (name, local) {
        (Some(n), _) => n
            .parse::<IpAddr>()
            .map_or_else(|_| n.to_owned(), address_literal),
        (None, Some(ip)) if !tunnelled => address_literal(ip),
        (None, _) => TUNNELLED_NAME.to_owned(),
    }
}

impl StartTls {
    fn client_name(&self, wire: &Wire<'_>) -> String {
        helo_name(
            self.name.as_deref(),
            wire.stream().local_addr().ok().map(|a| a.ip()),
            self.tunnelled,
        )
    }

    fn smtp(&self, wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        let p = self.protocol;
        let (code, lines) = reply(wire)?;
        seen.greeting = Some(first_line(code, &lines));
        if code != 220 {
            return Err(refused(format!(
                "the {} server's greeting is not 220: {}",
                p.word(),
                shown(&first_line(code, &lines))
            )));
        }
        let verb = if p == Protocol::Lmtp { "LHLO" } else { "EHLO" };
        wire.send(format!("{verb} {}\r\n", self.client_name(wire)).as_bytes())?;
        let (code, lines) = reply(wire)?;
        if code != 250 {
            return Err(refused(format!(
                "the {} server refused {verb}, so it has no extensions and no STARTTLS: {}",
                p.word(),
                shown(&first_line(code, &lines))
            )));
        }
        // The first line is the server's domain and greeting; the keywords follow.
        let keywords = lines.get(1..).unwrap_or(&[]);
        for k in keywords {
            seen.capability(k);
        }
        if !has_word(keywords, "STARTTLS") {
            return Err(not_offered(
                p,
                &format!("no STARTTLS keyword in its {verb} reply"),
                seen,
            ));
        }
        wire.send(b"STARTTLS\r\n")?;
        let (code, lines) = reply(wire)?;
        seen.reply = Some(first_line(code, &lines));
        if code != 220 {
            return Err(refused(format!(
                "the {} server refused STARTTLS: {}",
                p.word(),
                shown(&first_line(code, &lines))
            )));
        }
        Ok(())
    }

    fn ftp(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        let (mut code, mut lines) = reply(wire)?;
        if code == 120 {
            // "Service ready in nnn minutes": the 220 follows.
            (code, lines) = reply(wire)?;
        }
        seen.greeting = Some(first_line(code, &lines));
        if code != 220 {
            return Err(refused(format!(
                "the ftp server's greeting is not 220: {}",
                shown(&first_line(code, &lines))
            )));
        }
        wire.send(b"AUTH TLS\r\n")?;
        let (code, lines) = reply(wire)?;
        seen.reply = Some(first_line(code, &lines));
        if code != 234 {
            return Err(refused(format!(
                "the ftp server does not offer TLS: it answered AUTH TLS with {}",
                shown(&first_line(code, &lines))
            )));
        }
        Ok(())
    }

    fn nntp(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        let single = |wire: &mut Wire<'_>| -> Result<(u16, String), Failure> {
            let l = wire.line()?;
            let code = code_of(&l).ok_or_else(|| {
                protocol_error("the server's line does not start with a three-digit response code")
            })?;
            Ok((code, l))
        };
        let (code, line) = single(wire)?;
        seen.greeting = Some(kept(&line));
        if !matches!(code, 200 | 201) {
            return Err(refused(format!(
                "the nntp server's greeting is not 200 or 201: {}",
                shown(&line)
            )));
        }
        wire.send(b"CAPABILITIES\r\n")?;
        let (code, line) = single(wire)?;
        if code != 101 {
            return Err(refused(format!(
                "the nntp server has no capability list, so it does not advertise STARTTLS: {}",
                shown(&line)
            )));
        }
        let capabilities = dot_block(wire)?;
        for c in &capabilities {
            seen.capability(c);
        }
        if !has_word(&capabilities, "STARTTLS") {
            return Err(not_offered(
                Protocol::Nntp,
                "no STARTTLS in its capability list",
                seen,
            ));
        }
        wire.send(b"STARTTLS\r\n")?;
        let (code, line) = single(wire)?;
        seen.reply = Some(kept(&line));
        if code != 382 {
            return Err(refused(format!(
                "the nntp server refused STARTTLS: {}",
                shown(&line)
            )));
        }
        Ok(())
    }

    fn pop3(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        let ok = |l: &str| l == "+OK" || l.starts_with("+OK ");
        let status = |wire: &mut Wire<'_>| -> Result<String, Failure> {
            let l = wire.line()?;
            if ok(&l) || l == "-ERR" || l.starts_with("-ERR ") {
                Ok(l)
            } else {
                Err(protocol_error("the server's line is neither +OK nor -ERR"))
            }
        };
        let greeting = status(wire)?;
        seen.greeting = Some(kept(&greeting));
        if !ok(&greeting) {
            return Err(refused(format!(
                "the pop3 server's greeting is not +OK: {}",
                shown(&greeting)
            )));
        }
        wire.send(b"CAPA\r\n")?;
        let answer = status(wire)?;
        if !ok(&answer) {
            return Err(refused(format!(
                "the pop3 server has no CAPA command, so it does not advertise STLS: {}",
                shown(&answer)
            )));
        }
        let capabilities = dot_block(wire)?;
        for c in &capabilities {
            seen.capability(c);
        }
        if !has_word(&capabilities, "STLS") {
            return Err(not_offered(
                Protocol::Pop3,
                "no STLS in its capability list",
                seen,
            ));
        }
        wire.send(b"STLS\r\n")?;
        let answer = status(wire)?;
        seen.reply = Some(kept(&answer));
        if !ok(&answer) {
            return Err(refused(format!(
                "the pop3 server refused STLS: {}",
                shown(&answer)
            )));
        }
        Ok(())
    }

    /// Reads IMAP response lines up to the one tagged `tag`; untagged `CAPABILITY` data goes into `seen`, and
    /// `offered` is set when `STARTTLS` is among it. The decision rests on `offered`, never on the list of `seen`,
    /// which is cut for display.
    fn imap_until(
        wire: &mut Wire<'_>,
        tag: &str,
        seen: &mut Seen,
        offered: &mut bool,
    ) -> Result<String, Failure> {
        for _ in 0..MAX_LINES {
            let l = imap_line(wire)?;
            if let Some(rest) = l.strip_prefix(tag).and_then(|r| r.strip_prefix(' ')) {
                return Ok(rest.to_owned());
            }
            let Some(untagged) = l.strip_prefix("* ") else {
                return Err(protocol_error(
                    "the server's line is neither untagged nor the tagged reply that was expected",
                ));
            };
            let mut words = untagged.split(' ');
            match words.next() {
                Some(w) if w.eq_ignore_ascii_case("CAPABILITY") => {
                    for c in words.filter(|w| !w.is_empty()) {
                        *offered |= c.eq_ignore_ascii_case("STARTTLS");
                        seen.capability(c);
                    }
                }
                Some(w) if w.eq_ignore_ascii_case("BYE") => {
                    return Err(refused(format!(
                        "the imap server ended the session: {}",
                        shown(&l)
                    )));
                }
                _ => {}
            }
        }
        Err(protocol_error(format!(
            "the server sent more than {MAX_LINES} lines without the tagged reply"
        )))
    }

    fn imap(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        let greeting = imap_line(wire)?;
        seen.greeting = Some(kept(&greeting));
        let Some(rest) = greeting.strip_prefix("* ") else {
            return Err(protocol_error(
                "the server's first line is not an IMAP greeting",
            ));
        };
        let (word, text) = rest.split_once(' ').unwrap_or((rest, ""));
        if word.eq_ignore_ascii_case("PREAUTH") {
            // RFC 9051 section 7.1.4: the connection is already authenticated, STARTTLS cannot be used any more.
            return Err(refused(
                "the imap server greeted with PREAUTH on a cleartext connection: STARTTLS is not possible in that state".to_owned(),
            ));
        }
        if !word.eq_ignore_ascii_case("OK") {
            return Err(refused(format!(
                "the imap server's greeting is not OK: {}",
                shown(&greeting)
            )));
        }
        // The greeting may carry the capabilities as a response code: `* OK [CAPABILITY ...] text`.
        let in_greeting = text
            .strip_prefix('[')
            .and_then(|t| t.split_once(']'))
            .map(|(code, _)| code)
            .filter(|code| {
                code.split(' ')
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case("CAPABILITY"))
            });
        let mut offered = false;
        if let Some(code) = in_greeting {
            for c in code.split(' ').skip(1).filter(|w| !w.is_empty()) {
                offered |= c.eq_ignore_ascii_case("STARTTLS");
                seen.capability(c);
            }
        } else {
            wire.send(b"t1 CAPABILITY\r\n")?;
            let status = Self::imap_until(wire, "t1", seen, &mut offered)?;
            if !status
                .split(' ')
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("OK"))
            {
                return Err(refused(format!(
                    "the imap server refused CAPABILITY: {}",
                    shown(&status)
                )));
            }
        }
        if !offered {
            return Err(not_offered(Protocol::Imap, "no STARTTLS capability", seen));
        }
        wire.send(b"t2 STARTTLS\r\n")?;
        let status = Self::imap_until(wire, "t2", &mut Seen::default(), &mut false)?;
        seen.reply = Some(kept(&status));
        if !status
            .split(' ')
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("OK"))
        {
            return Err(refused(format!(
                "the imap server refused STARTTLS: {}",
                shown(&status)
            )));
        }
        Ok(())
    }

    fn sieve(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        // A response line: `OK`, `NO` or `BYE`, then a space or the end (RFC 5804 section 4, response-oknobye).
        let status = |l: &str| -> Option<&'static str> {
            ["OK", "NO", "BYE"].into_iter().find(|w| {
                l.get(..w.len()).is_some_and(|h| h.eq_ignore_ascii_case(w))
                    && matches!(l.as_bytes().get(w.len()), None | Some(b' '))
            })
        };
        let line = |wire: &mut Wire<'_>| -> Result<String, Failure> {
            let l = wire.line()?;
            // A literal string (`{12}` and then that many octets) is legal here and not read by this tool: its octets
            // would be taken for the next line, or for the handshake.
            if l.ends_with('}') {
                return Err(protocol_error(
                    "the sieve server sent a literal string, which this tool does not read",
                ));
            }
            Ok(l)
        };
        let mut names = Vec::new();
        let greeting = loop {
            let l = line(wire)?;
            if status(&l).is_some() {
                break l;
            }
            if names.len() >= MAX_LINES {
                return Err(protocol_error(format!(
                    "the server's capability list has more than {MAX_LINES} lines"
                )));
            }
            // `"NAME"` or `"NAME" "value"`: shown without the quotes.
            let plain = l.replace('"', "");
            seen.capability(&plain);
            names.push(plain);
        };
        seen.greeting = Some(kept(&greeting));
        if status(&greeting) != Some("OK") {
            return Err(refused(format!(
                "the sieve server's greeting is not OK: {}",
                shown(&greeting)
            )));
        }
        if !has_word(&names, "STARTTLS") {
            return Err(not_offered(Protocol::Sieve, "no STARTTLS capability", seen));
        }
        wire.send(b"STARTTLS\r\n")?;
        let answer = line(wire)?;
        seen.reply = Some(kept(&answer));
        match status(&answer) {
            Some("OK") => Ok(()),
            Some(_) => Err(refused(format!(
                "the sieve server refused STARTTLS: {}",
                shown(&answer)
            ))),
            None => Err(protocol_error(
                "the sieve server's answer to STARTTLS is not OK, NO or BYE",
            )),
        }
    }

    fn ldap(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        /// `LDAPMessage { messageID 1, extendedReq [APPLICATION 23] { requestName [0] "1.3.6.1.4.1.1466.20037" } }`
        /// (RFC 4511 sections 4.1.1, 4.12 and 4.14.1; the module has IMPLICIT TAGS, so `[0]` replaces the OCTET
        /// STRING tag; BER identifier and length octets as in X.690 clauses 8.1.2 and 8.1.3).
        const OID: &[u8] = b"1.3.6.1.4.1.1466.20037";
        let mut request = vec![0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16];
        request.extend_from_slice(OID);
        wire.send(&request)?;
        let malformed = || protocol_error("the server's answer is not an LDAP extended response");
        // SEQUENCE, definite length (RFC 4511 section 5.1), at most what a refusal with a diagnostic needs.
        if wire.octet()? != 0x30 {
            return Err(malformed());
        }
        let initial = wire.octet()?;
        let len = match ber_length_octets(initial).ok_or_else(malformed)? {
            0 => usize::from(initial),
            n => ber_length_value(&wire.exact(n)?),
        };
        if len > crate::pretls::MAX_LINE {
            return Err(protocol_error(format!(
                "the server's LDAP message is longer than {} octets",
                crate::pretls::MAX_LINE
            )));
        }
        let body = wire.exact(len)?;
        let mut r = Ber(&body);
        let id = r.element(0x02).ok_or_else(malformed)?;
        let mut op = Ber(r.element(0x78).ok_or_else(malformed)?);
        let code = op.element(0x0a).ok_or_else(malformed)?;
        let _matched_dn = op.element(0x04).ok_or_else(malformed)?;
        let diagnostic = op.element(0x04).ok_or_else(malformed)?;
        let code = match code {
            [c] => u32::from(*c),
            [0, c] => u32::from(*c),
            _ => return Err(malformed()),
        };
        let name = match code {
            0 => "success",
            1 => "operationsError",
            2 => "protocolError",
            52 => "unavailable",
            _ => "another result code",
        };
        let diagnostic = String::from_utf8_lossy(diagnostic);
        let summary = format!(
            "resultCode {code} ({name}){}",
            if diagnostic.is_empty() {
                String::new()
            } else {
                format!(": {diagnostic}")
            }
        );
        seen.reply = Some(kept(&summary));
        // messageID 0 is an unsolicited notification (RFC 4511 section 4.4), such as the Notice of Disconnection.
        if id != [1] {
            return Err(refused(format!(
                "the ldap server did not answer the StartTLS request (message {}): {}",
                if id == [0] {
                    "0, an unsolicited notification"
                } else {
                    "with another ID"
                },
                shown(&summary)
            )));
        }
        if code != 0 {
            return Err(refused(format!(
                "the ldap server does not offer TLS: {}{}",
                shown(&summary),
                if code == 2 {
                    " (protocolError is what a server without StartTLS answers)"
                } else {
                    ""
                }
            )));
        }
        Ok(())
    }

    fn xmpp(&self, wire: &mut Wire<'_>, target: &Target, seen: &mut Seen) -> Result<(), Failure> {
        const TLS_NS: &str = "urn:ietf:params:xml:ns:xmpp-tls";
        let p = self.protocol;
        let domain = self.name.as_deref().unwrap_or(&target.host);
        let content = if p == Protocol::XmppServer {
            "jabber:server"
        } else {
            "jabber:client"
        };
        wire.send(
            format!(
                "<?xml version='1.0'?><stream:stream to='{domain}' version='1.0' xmlns='{content}' xmlns:stream='http://etherx.jabber.org/streams'>"
            )
            .as_bytes(),
        )?;
        let element = |tag: &str| -> String {
            tag.trim_start_matches(['<', '/'])
                .split(|c: char| c.is_whitespace() || c == '/' || c == '>')
                .next()
                .unwrap_or("")
                .to_owned()
        };
        // Up to the stream features: the XML declaration, the response stream header, then the features.
        let mut tags = 0;
        let mut next = |wire: &mut Wire<'_>| -> Result<String, Failure> {
            tags += 1;
            if tags > MAX_LINES {
                return Err(protocol_error(format!(
                    "the server sent more than {MAX_LINES} XML tags before the TLS handshake"
                )));
            }
            wire.tag()
        };
        let features = loop {
            let tag = next(wire)?;
            match element(&tag).as_str() {
                n if n.starts_with('?') => {}
                "stream:stream" => seen.greeting = Some(kept(&tag)),
                "stream:features" if seen.greeting.is_some() => break tag,
                "stream:error" => {
                    let condition = next(wire)?;
                    return Err(refused(format!(
                        "the {} server closed the stream with an error: {}",
                        p.word(),
                        shown(&element(&condition))
                    )));
                }
                _ => {
                    return Err(protocol_error(
                        "the server did not answer with an XMPP stream header and stream features",
                    ));
                }
            }
        };
        let mut offered = false;
        if !features.ends_with("/>") {
            // The children of <stream:features>, one level deep, are the features.
            let mut depth = 0usize;
            loop {
                let tag = next(wire)?;
                if tag.starts_with("</") {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    continue;
                }
                let name = element(&tag);
                if depth == 0 {
                    if name == "starttls" && tag.contains(TLS_NS) {
                        offered = true;
                    }
                    seen.capability(&name);
                } else if name == "required"
                    && seen.capabilities.last().is_some_and(|c| c == "starttls")
                {
                    seen.capabilities.pop();
                    seen.capability("starttls (required)");
                }
                if !tag.ends_with("/>") {
                    depth += 1;
                }
            }
        }
        if !offered {
            return Err(not_offered(
                p,
                "no <starttls/> in its stream features",
                seen,
            ));
        }
        wire.send(format!("<starttls xmlns='{TLS_NS}'/>").as_bytes())?;
        let answer = wire.tag()?;
        seen.reply = Some(kept(&answer));
        match element(&answer).as_str() {
            "proceed" if answer.contains(TLS_NS) => {
                // The handshake starts after the `>` that closes the element (RFC 6120 section 5.4.2.3): of
                // `<proceed .../>`, or of the end tag when the server wrote the element in two tags.
                if !answer.ends_with("/>") && wire.tag()? != "</proceed>" {
                    return Err(protocol_error(
                        "the server's <proceed> element is not empty",
                    ));
                }
                Ok(())
            }
            "failure" => Err(refused(format!(
                "the {} server refused STARTTLS with <failure/>",
                p.word()
            ))),
            _ => Err(protocol_error(
                "the server's answer to <starttls/> is neither <proceed/> nor <failure/>",
            )),
        }
    }

    fn postgres(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        // SSLRequest: Int32(8), the length including itself, and Int32(80877103), the request code (decimal 1234 in the
        // upper sixteen bits and 5679 in the lower).
        let mut request = 8u32.to_be_bytes().to_vec();
        request.extend_from_slice(&80_877_103u32.to_be_bytes());
        wire.send(&request)?;
        // Exactly one octet is read: whatever follows it is not this step's.
        let answer = wire.octet()?;
        seen.reply = Some(crate::names::printable(&[answer]));
        match answer {
            b'S' => Ok(()),
            b'N' => Err(refused(
                "the postgres server does not offer TLS: it answered the SSLRequest with N".to_owned(),
            )),
            // An ErrorMessage. Its text comes from a server that has not been authenticated and is not shown.
            b'E' => Err(refused(
                "the postgres server answered the SSLRequest with an error message (not shown: the server is not authenticated)".to_owned(),
            )),
            _ => Err(protocol_error(
                "the server's answer to the SSLRequest is neither S nor N",
            )),
        }
    }

    fn mysql(wire: &mut Wire<'_>, seen: &mut Seen) -> Result<(), Failure> {
        const CLIENT_PROTOCOL_41: u32 = 512;
        const CLIENT_SSL: u32 = 2048;
        /// The largest first packet that is read; a handshake packet is around a hundred octets.
        const MAX_PACKET: usize = 1024;
        let malformed =
            || protocol_error("the server's first packet is not a MySQL handshake packet");
        // A packet: the payload length in three octets, least significant first, and a sequence number.
        let head = wire.exact(4)?;
        let len = usize::from(head[0]) | usize::from(head[1]) << 8 | usize::from(head[2]) << 16;
        if len > MAX_PACKET {
            return Err(protocol_error(format!(
                "the server's first packet is longer than {MAX_PACKET} octets"
            )));
        }
        if head[3] != 0 {
            return Err(malformed());
        }
        let p = wire.exact(len)?;
        match p.first() {
            Some(10) => {}
            Some(0xff) => {
                return Err(refused(
                    "the mysql server answered the connection with an error packet (not shown: the server is not authenticated)".to_owned(),
                ));
            }
            _ => return Err(malformed()),
        }
        // HandshakeV10: version 10, the server version up to a NUL, a thread id (4), scramble (8), a filler (1), the
        // lower capability flags (2), the character set (1), the status flags (2), the upper capability flags (2).
        let nul = p[1..].iter().position(|b| *b == 0).ok_or_else(malformed)?;
        let version = String::from_utf8_lossy(&p[1..=nul]).into_owned();
        seen.greeting = Some(kept(&format!(
            "MySQL protocol 10, server version {version}"
        )));
        let rest = p.get(nul + 2..).ok_or_else(malformed)?;
        let fixed = rest.get(4 + 8 + 1..).ok_or_else(malformed)?;
        let &[lo0, lo1, charset, ..] = fixed else {
            return Err(malformed());
        };
        let upper = fixed
            .get(5..7)
            .map_or(0, |u| u32::from(u[0]) | u32::from(u[1]) << 8);
        let capabilities = u32::from(lo0) | u32::from(lo1) << 8 | upper << 16;
        seen.capability(&format!("capability flags 0x{capabilities:08x}"));
        if capabilities & CLIENT_SSL == 0 {
            return Err(not_offered(
                Protocol::Mysql,
                "CLIENT_SSL is not among its capability flags",
                &Seen::default(),
            ));
        }
        seen.capability("CLIENT_SSL");
        if capabilities & CLIENT_PROTOCOL_41 == 0 {
            return Err(refused(
                "the mysql server does not speak the 4.1 protocol: its SSLRequest is not built here".to_owned(),
            ));
        }
        // SSLRequest: the client flags (4), the maximum packet size (4), the character set (1), 23 octets of zero;
        // sequence number 1, after the server's 0.
        let mut request = vec![32, 0, 0, 1];
        request.extend_from_slice(&(CLIENT_SSL | CLIENT_PROTOCOL_41).to_le_bytes());
        request.extend_from_slice(&(1u32 << 24).to_le_bytes());
        request.push(charset);
        request.extend_from_slice(&[0u8; 23]);
        wire.send(&request)?;
        seen.reply = Some("none: the handshake follows the SSLRequest".to_owned());
        Ok(())
    }

    fn note(&self, seen: &Seen, upgraded: bool) {
        let p = self.protocol.word();
        let mut line = format!("{p}:");
        if let Some(g) = &seen.greeting {
            line.push_str(&format!(" greeting \"{}\";", shown(g)));
        }
        if !seen.capabilities.is_empty() {
            line.push_str(&format!(
                " offers {};",
                shown(&seen.capabilities.join(", "))
            ));
        }
        match (&seen.reply, upgraded) {
            (Some(r), true) => line.push_str(&format!(" go-ahead \"{}\"", shown(r))),
            (Some(r), false) => line.push_str(&format!(" NOT upgraded, reply \"{}\"", shown(r))),
            (None, _) => line.push_str(" NOT upgraded"),
        }
        self.notes.put(Note {
            step: "starttls",
            fields: vec![
                ("protocol", Json::str(p)),
                ("upgraded", Json::Bool(upgraded)),
                (
                    "greeting",
                    Json::opt_str(seen.greeting.as_deref().map(kept)),
                ),
                (
                    "capabilities",
                    Json::Arr(seen.capabilities.iter().map(Json::str).collect()),
                ),
                ("reply", Json::opt_str(seen.reply.as_deref().map(kept))),
                ("trusted", Json::Bool(false)),
            ],
            line,
        });
    }
}

/// One IMAP response line. A line that ends in a literal (`{12}` and then that many octets) is refused: this tool
/// does not read literals, and their octets would be taken for the next line.
fn imap_line(wire: &mut Wire<'_>) -> Result<String, Failure> {
    let l = wire.line()?;
    if l.ends_with('}') {
        return Err(protocol_error(
            "the imap server sent a literal, which this tool does not read",
        ));
    }
    Ok(l)
}

/// How many length octets follow the initial one (X.690 clauses 8.1.3.4 and 8.1.3.5): none in the short form, where
/// the octet is the length itself, and one to four in the long form. A sender may use more octets than the length
/// needs (8.1.3.5, NOTE 2), so `84 00 00 00 28` is read as 40. `None` for the indefinite form (`80`, which RFC 4511
/// section 5.1 excludes), for the value `ff` that 8.1.3.5 forbids, and for more than four octets: nothing this tool
/// reads before a handshake is that long.
const fn ber_length_octets(initial: u8) -> Option<usize> {
    match initial {
        0..=0x7f => Some(0),
        0x81..=0x84 => Some((initial & 0x7f) as usize),
        _ => None,
    }
}

/// The length the subsequent octets of the long form give: an unsigned integer, the first octet the most significant
/// (X.690 clause 8.1.3.5). At most four octets ([`ber_length_octets`]), so it fits.
fn ber_length_value(octets: &[u8]) -> usize {
    octets.iter().fold(0usize, |n, b| n << 8 | usize::from(*b))
}

/// A reader of BER elements with a one-octet identifier and a definite length.
struct Ber<'a>(&'a [u8]);

impl<'a> Ber<'a> {
    /// The contents of the next element when its identifier octet is `tag`.
    fn element(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&t, rest) = self.0.split_first()?;
        let (&l, rest) = rest.split_first()?;
        let (len, rest) = match ber_length_octets(l)? {
            0 => (usize::from(l), rest),
            n => (ber_length_value(rest.get(..n)?), rest.get(n..)?),
        };
        if t != tag || rest.len() < len {
            return None;
        }
        let (contents, after) = rest.split_at(len);
        self.0 = after;
        Some(contents)
    }
}

impl PreTls for StartTls {
    fn name(&self) -> &'static str {
        "starttls"
    }

    fn run(
        &self,
        stream: &mut TcpStream,
        target: &Target,
        deadline: Instant,
    ) -> Result<(), Failure> {
        let mut wire = Wire::new(stream, deadline);
        let mut seen = Seen::default();
        let done = match self.protocol {
            Protocol::Smtp | Protocol::Lmtp => self.smtp(&mut wire, &mut seen),
            Protocol::Imap => Self::imap(&mut wire, &mut seen),
            Protocol::Pop3 => Self::pop3(&mut wire, &mut seen),
            Protocol::Ftp => Self::ftp(&mut wire, &mut seen),
            Protocol::Ldap => Self::ldap(&mut wire, &mut seen),
            Protocol::Xmpp | Protocol::XmppServer => self.xmpp(&mut wire, target, &mut seen),
            Protocol::Postgres => Self::postgres(&mut wire, &mut seen),
            Protocol::Mysql => Self::mysql(&mut wire, &mut seen),
            Protocol::Nntp => Self::nntp(&mut wire, &mut seen),
            Protocol::Sieve => Self::sieve(&mut wire, &mut seen),
        }
        .and_then(|()| {
            wire.nothing_pending(&format!(
                "the go-ahead of the {} upgrade",
                self.protocol.word()
            ))
        });
        self.note(&seen, done.is_ok());
        done
    }
}
