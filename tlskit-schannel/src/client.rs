//! The connection state machine over the calls of `windows`. No `unsafe` and no foreign declaration here.

use std::fmt;
use std::hint::black_box;

use crate::windows::{self, Context, Credentials, Step};
use crate::{Config, Error, Trust, Versions};

/// The most this holds of a message that is not complete yet.
const MAX_PENDING: usize = 256 * 1024;

/// `SCH_CRED_MANUAL_CRED_VALIDATION`.
const CRED_MANUAL_VALIDATION: u32 = 0x0000_0008;
/// `SCH_CRED_NO_DEFAULT_CREDS`: no client certificate is supplied behind the caller's back.
const CRED_NO_DEFAULT_CREDS: u32 = 0x0000_0010;
/// `SCH_CRED_AUTO_CRED_VALIDATION`.
const CRED_AUTO_VALIDATION: u32 = 0x0000_0020;
/// `SCH_USE_STRONG_CRYPTO`.
const CRED_STRONG_CRYPTO: u32 = 0x0040_0000;

/// `ISC_REQ_REPLAY_DETECT`, `ISC_REQ_SEQUENCE_DETECT`, `ISC_REQ_CONFIDENTIALITY`, `ISC_REQ_USE_SUPPLIED_CREDS`,
/// `ISC_REQ_ALLOCATE_MEMORY`, `ISC_REQ_EXTENDED_ERROR` and `ISC_REQ_STREAM`.
const REQUEST: u32 = 0x0004 | 0x0008 | 0x0010 | 0x0080 | 0x0100 | 0x4000 | 0x8000;
/// `ISC_REQ_MANUAL_CRED_VALIDATION`.
const REQUEST_MANUAL_VALIDATION: u32 = 0x0008_0000;
/// The `ISC_RET_` attributes a connection must have: replay and sequence detection, confidentiality, stream.
const REQUIRED: u32 = 0x0004 | 0x0008 | 0x0010 | 0x8000;

/// `SP_PROT_TLS1_2_CLIENT` and `SP_PROT_TLS1_3_CLIENT`.
const PROTOCOL_TLS12: u32 = 0x0800;
const PROTOCOL_TLS13: u32 = 0x2000;

/// `TLS1_ALERT_CERTIFICATE_UNKNOWN`.
const ALERT_CERTIFICATE_UNKNOWN: u32 = 46;

const fn allowed_protocols(versions: Versions) -> u32 {
    match versions {
        Versions::Tls12AndTls13 => PROTOCOL_TLS12 | PROTOCOL_TLS13,
        Versions::Tls12 => PROTOCOL_TLS12,
        Versions::Tls13 => PROTOCOL_TLS13,
    }
}

/// The credential flags and the context requirements for `trust`. Validation is switched off for [`Trust::Caller`]
/// and for nothing else.
const fn flags(trust: &Trust) -> (u32, u32) {
    let common = CRED_NO_DEFAULT_CREDS | CRED_STRONG_CRYPTO;
    match trust {
        Trust::Platform => (common | CRED_AUTO_VALIDATION, REQUEST),
        Trust::Caller(_) => (
            common | CRED_MANUAL_VALIDATION,
            REQUEST | REQUEST_MANUAL_VALIDATION,
        ),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// The first handshake.
    Handshaking,
    Established,
    /// A TLS 1.3 message after the handshake is being processed by the handshake function.
    PostHandshake,
    Failed,
}

/// A TLS client connection run by Schannel. See the crate documentation.
pub struct Client {
    context: Context,
    trust: Trust,
    server_name: String,
    allowed: u32,
    state: State,
    protocol: u32,
    input: Vec<u8>,
    output: Vec<u8>,
    plaintext: Vec<u8>,
    closed: bool,
    peer_closed: bool,
    /// [`MAX_PENDING`], a field so that a test can lower it.
    max_pending: usize,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.state {
            State::Handshaking => "handshaking",
            State::Established | State::PostHandshake => "established",
            State::Failed => "failed",
        };
        write!(f, "schannel::Client({state}, data redacted)")
    }
}

/// Overwrites what `v` holds and empties it, as far as safe code can insist on that.
fn wipe(v: &mut Vec<u8>) {
    v.fill(0);
    black_box(v.as_slice());
    v.clear();
}

impl Drop for Client {
    fn drop(&mut self) {
        wipe(&mut self.plaintext);
        wipe(&mut self.input);
    }
}

impl Client {
    /// A client for `config`, with its `ClientHello` waiting in [`Client::take_output`].
    ///
    /// # Errors
    ///
    /// [`Error::Platform`] when Schannel refuses the configuration.
    pub fn new(config: &Config) -> Result<Self, Error> {
        let allowed = allowed_protocols(config.versions);
        let (credential_flags, request) = flags(&config.trust);
        let credentials = Credentials::client(credential_flags, !allowed)?;
        let mut client = Self {
            context: Context::new(credentials, &config.server_name, request),
            trust: config.trust.clone(),
            server_name: config.server_name.clone(),
            allowed,
            state: State::Handshaking,
            protocol: 0,
            input: Vec::new(),
            output: Vec::new(),
            plaintext: Vec::new(),
            closed: false,
            peer_closed: false,
            max_pending: MAX_PENDING,
        };
        client.handshake()?;
        Ok(client)
    }

    /// Takes octets from the server: any amount, split anywhere.
    ///
    /// # Errors
    ///
    /// Any failure, after which the connection is over: what was decrypted and not yet taken is discarded, and
    /// [`Client::take_output`] may hold an alert to send.
    pub fn read_tls(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::Closed);
        }
        if self.peer_closed {
            return Ok(());
        }
        self.input.extend_from_slice(data);
        self.drive().map_err(|e| self.fail(e))
    }

    fn drive(&mut self) -> Result<(), Error> {
        loop {
            if self.input.is_empty() || self.peer_closed {
                return Ok(());
            }
            let before = (self.input.len(), self.state);
            match self.state {
                State::Handshaking | State::PostHandshake => self.handshake()?,
                State::Established => self.decrypt()?,
                State::Failed => return Err(Error::Closed),
            }
            if (self.input.len(), self.state) == before {
                // Not a whole message yet.
                return if self.input.len() > self.max_pending {
                    Err(Error::TooMuchInput)
                } else {
                    Ok(())
                };
            }
        }
    }

    /// One call of the handshake function on what is waiting.
    fn handshake(&mut self) -> Result<(), Error> {
        let step = self.context.step(&mut self.input);
        let (done, token) = match step {
            Step::Incomplete => return Ok(()),
            Step::Continue(token) => (false, token),
            Step::Done(token) => (true, token),
            Step::Failed { error, alert } => {
                self.output.extend_from_slice(&alert);
                return Err(error);
            }
        };
        if done && self.state == State::Handshaking {
            // The last octets of this side are sent only to a server that has passed every check. A verifier that
            // panics leaves a failed connection behind.
            self.state = State::Failed;
            self.check()?;
            self.state = State::Established;
        } else if done {
            self.state = State::Established;
        }
        self.output.extend_from_slice(&token);
        Ok(())
    }

    /// What must hold of a new connection, the verifier's decision included.
    fn check(&mut self) -> Result<(), Error> {
        let attributes = self.context.attributes();
        if attributes & REQUIRED != REQUIRED {
            return Err(Error::Unmet("confidentiality or replay protection"));
        }
        let protocol = self.context.protocol()?;
        if protocol == 0 || protocol & !self.allowed != 0 {
            return Err(Error::Unmet("a protocol version that was offered"));
        }
        self.protocol = protocol;
        if let Trust::Caller(verifier) = &self.trust {
            let (leaf, others) = self.context.peer_certificates()?;
            if !verifier.accepts(&self.server_name, &leaf, &others) {
                // TLS 1.3: Schannel would protect an alert with keys the server does not read before this side's
                // Finished, which is withheld. So there is an alert to send under TLS 1.2 only.
                if protocol == PROTOCOL_TLS12 {
                    self.output
                        .extend(self.context.alert(ALERT_CERTIFICATE_UNKNOWN));
                }
                return Err(Error::Refused);
            }
        }
        Ok(())
    }

    fn decrypt(&mut self) -> Result<(), Error> {
        let record = self.context.decrypt(&mut self.input)?;
        match record {
            windows::Record::Incomplete => {}
            windows::Record::Data(mut data) => {
                self.plaintext.extend_from_slice(&data);
                wipe(&mut data);
            }
            windows::Record::Closed => {
                self.peer_closed = true;
                wipe(&mut self.input);
            }
            windows::Record::PostHandshake => {
                // TLS 1.2 would be a renegotiation, with a certificate nobody has judged.
                if self.protocol != PROTOCOL_TLS13 {
                    return Err(Error::Renegotiation);
                }
                self.state = State::PostHandshake;
            }
        }
        Ok(())
    }

    fn fail(&mut self, error: Error) -> Error {
        self.state = State::Failed;
        wipe(&mut self.input);
        wipe(&mut self.plaintext);
        error
    }

    /// The octets to send to the server, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// The application data received so far, emptied by the call. It is the caller's to wipe.
    pub fn take_plaintext(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.plaintext)
    }

    /// Whether the handshake is complete and the connection has not failed.
    #[must_use]
    pub fn is_established(&self) -> bool {
        matches!(self.state, State::Established | State::PostHandshake)
    }

    /// Whether the server has sent its `close_notify`.
    #[must_use]
    pub fn peer_has_closed(&self) -> bool {
        self.peer_closed
    }

    /// The negotiated version, once established: `0x0303` for TLS 1.2, `0x0304` for TLS 1.3.
    #[must_use]
    pub fn protocol_version(&self) -> Option<u16> {
        match self.protocol {
            PROTOCOL_TLS12 => Some(0x0303),
            PROTOCOL_TLS13 => Some(0x0304),
            _ => None,
        }
    }

    /// Protects `data` for the server, to be had from [`Client::take_output`].
    ///
    /// # Errors
    ///
    /// [`Error::NotEstablished`] before the handshake is complete, [`Error::Closed`] after [`Client::close`] or a
    /// failure, [`Error::Platform`] when Schannel fails, which ends the connection.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        match self.state {
            State::Failed => return Err(Error::Closed),
            State::Established | State::PostHandshake if self.closed => return Err(Error::Closed),
            State::Handshaking | State::PostHandshake => return Err(Error::NotEstablished),
            State::Established => {}
        }
        match self.context.encrypt(data) {
            Ok(records) => {
                self.output.extend(records);
                Ok(())
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Queues this side's `close_notify`.
    ///
    /// # Errors
    ///
    /// As [`Client::write`].
    pub fn close(&mut self) -> Result<(), Error> {
        match self.state {
            State::Failed => return Err(Error::Closed),
            State::Handshaking => return Err(Error::NotEstablished),
            State::Established | State::PostHandshake if self.closed => return Ok(()),
            State::Established | State::PostHandshake => {}
        }
        match self.context.shutdown() {
            Ok(token) => {
                self.closed = true;
                self.output.extend(token);
                Ok(())
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Says that the transport has ended.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] unless the server's `close_notify` came first: what was received may be cut short.
    pub fn read_eof(&mut self) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::Closed);
        }
        if self.peer_closed {
            return Ok(());
        }
        self.state = State::Failed;
        wipe(&mut self.input);
        Err(Error::Truncated)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::Verifier;

    struct Never;
    impl Verifier for Never {
        fn accepts(&self, _: &str, _: &[u8], _: &[Vec<u8>]) -> bool {
            false
        }
    }

    #[test]
    fn an_unfinished_message_is_not_held_without_bound() {
        let config = Config::new("server.example", Trust::Caller(Arc::new(Never))).unwrap();
        let mut client = Client::new(&config).unwrap();
        client.max_pending = 8;
        // The head of a handshake record that says 512 octets follow.
        assert_eq!(client.read_tls(&[22, 3, 3, 2, 0, 2, 0, 1]), Ok(()));
        assert_eq!(client.read_tls(&[0]), Err(Error::TooMuchInput));
        assert_eq!(client.read_tls(&[0]), Err(Error::Closed));
    }

    #[test]
    fn only_a_caller_verifier_switches_validation_off() {
        let (credential, request) = flags(&Trust::Platform);
        assert_eq!(credential & CRED_MANUAL_VALIDATION, 0);
        // SCH_CRED_NO_SERVERNAME_CHECK and the two flags that ignore revocation failures.
        assert_eq!(credential & (0x0004 | 0x0800 | 0x1000), 0);
        assert_eq!(request & REQUEST_MANUAL_VALIDATION, 0);
        assert_ne!(credential & CRED_AUTO_VALIDATION, 0);
        let (credential, request) = flags(&Trust::Caller(Arc::new(Never)));
        assert_ne!(credential & CRED_MANUAL_VALIDATION, 0);
        assert_eq!(credential & CRED_AUTO_VALIDATION, 0);
        assert_ne!(request & REQUEST_MANUAL_VALIDATION, 0);
    }
}
