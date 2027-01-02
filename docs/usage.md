# Driving tlskit

How a caller uses the client engines. Every code block below is compiled and run by `cargo test --doc`
(`src/lib.rs` includes this file as the documentation of the module `tlskit::guide`), so an example that stops matching the API fails the build.
What is built and what is not is decided by `ROADMAP.md`; this file only describes the call pattern.

There are seven client types (`tests/docs_sync.rs` fails when a module with a `Client` is missing from this table). The stream clients share one shape; the DTLS clients have their own (section 8):

| Type | Use it for |
|---|---|
| `tlskit::tls::Client` | The front end: offers TLS 1.3 and TLS 1.2 in one `ClientHello` and continues as whichever the server picks. One validated `tls::Config`, one fallible `tls::Random`. |
| `tlskit::tls13::Client` | TLS 1.3 only, with the engine's own `tls13::Config` and `ClientInputs` (the randomness you draw yourself). Also has resumption and the exporter. |
| `tlskit::tls12::Client` | TLS 1.2 only, with `tls12::Config` and an infallible `tls12::Random`. Also has resumption and the exporter. |
| `tlskit::tls10::Client` | TLS 1.0 and TLS 1.1 only. **Deprecated** (RFC 8996 says both MUST NOT be used) and never reached by a default configuration: `tls::Client` hands a connection to it only under `tls::Config::legacy_tls`, and reports `Event::LegacyProtocol` first. |
| `tlskit::dtls::Client` | DTLS 1.2 over datagrams (section 8): a different call pattern, with the time passed on every call. |
| `tlskit::dtls13_client::Client` | DTLS 1.3 over datagrams, the same call pattern as the DTLS 1.2 client (section 8), with ACKs and selective retransmission, `KeyUpdate`, and, each opt-in, PSKs, resumption and Connection IDs. |
| `tlskit::dtls_dual::Client` | The DTLS front end: one `ClientHello` that a DTLS 1.3 and a DTLS 1.2 server can both answer, continuing as whichever answers. |

The server roles (`tls13_server::Server`, `tls12_server::Server`, `tls10_server::Server`, the combined `tls::Server`, `dtls_server::Server`, `dtls13_server::Server` and `dtls_dual::Server`) are driven like the client of the same transport: the stream servers by the call pattern of section 1, the DTLS servers (`dtls_server::Server`, `dtls13_server::Server`, `dtls_dual::Server`) by the datagram pattern of section 8. `tls::Server`, `tls13_server` and `tls12_server` are a supported API that is **not fully hardened**: section 11 is what a caller must do before exposing one to an untrusted network. The other server roles are **test peers**, not hardened for internet exposure.

Each is **sans-I/O**: it owns no socket, no clock and no entropy source. Your code moves octets.

Configuration types are `#[non_exhaustive]`: take the constructor or `Default` (`tls::Config::builder()`,
`tls13::Config::default()`, `dtls_server::Config::new(..)`) and set what differs, with the `with_` setters or by
assigning the public fields. A struct literal of one does not compile outside its crate, with or without `..`. Events
and errors are `#[non_exhaustive]` too, so a `match` on one needs a `_` arm; `auth::Verdict` is not.

## 1. The call pattern

```text
let mut c = Client::new(config, random, authenticator)?;   // queues the ClientHello
loop {
    socket.write_all(&c.take_output());                    // whatever is queued, possibly nothing
    while let Some(event) = c.poll_event() { ... }         // handshake done, data, alerts, close
    c.handle_input(&socket.read()?)?;                      // any slicing, down to one octet
}
c.send_application_data(b"...")?;                          // after HandshakeComplete
socket.write_all(&c.take_output());
c.close()?;                                                // close_notify
```

`take_output` returns every octet queued since the last call. After any call that can queue something
(`new`, `handle_input`, `send_application_data`, `close`, `resolve_authentication`, `abort_with_alert`) take the output
and send it before you wait for more input. A fatal error is returned from `handle_input` as an `Error`; if an alert
is to be sent it is already in `take_output`, so send it and then drop the connection.

The example below runs a whole TLS 1.3 handshake in memory against the crate's own server
(`tls13::Server`, not fully hardened: `docs/notes/server-hardening.md`), moves application data both ways and closes. The
`DemoRandom` is **not** a random source: it is a counter, there to keep the example short and deterministic. The
`Pinned` authenticator is a real one (section 3): it verifies the server's signature against a key it already knows.

```rust
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls::{Client, Config, Event, Random, RandomError};
use tlskit::tls13::{Event as ServerEvent, Server, ServerConfig, ServerInputs};
use tlskit::{Alert, Error, p256};

/// A counter, not entropy. A real caller draws from the operating system.
struct DemoRandom(u8);
impl Random for DemoRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
}

/// Trust by pinning: accept exactly the server that proves possession of this P-256 key.
struct Pinned([u8; 65]);
impl Authenticator for Pinned {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let key = PublicKeyMaterial::Ec(&self.0);
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, ProtocolVersion::Tls13) {
            // `Accept` carries the proof that the signature was verified.
            Ok(proof) => Verdict::Accept(proof),
            Err(Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::HandshakeFailure),
        }
    }
}

fn main() -> tlskit::Result<()> {
    let key = p256::SecretKey::from_random_octets(&[0x42; 32])?;
    let public_key = key.public_key().to_sec1_uncompressed();
    let pinned = Pinned(public_key);

    let config = Config::builder().build().expect("the default configuration is valid");
    let mut client = Client::new(config, Box::new(DemoRandom(1)), pinned)?;

    // A stand-in for a certificate: the engines parse none, but one must hold the key the signature verifies under.
    let server_config = ServerConfig::default().with_certificate_chain(vec![public_key.to_vec()]);
    let inputs = ServerInputs::new([0x5a; 32])
        .with_x25519_secret(Some([0x21; 32]))
        .with_p256_secret(Some([0x22; 32]))
        .with_p384_secret(Some([0x23; 48]));
    // The test peer signs with the crate's `EcdsaSigner`, whose nonces are derived per message (RFC 6979). A signer
    // of your own implements the server's `Signer` trait; if it calls `ecdsa::p256::sign_with_nonce`, the nonce must
    // be fresh, secret and uniformly random for every signature: two signatures under one nonce reveal the key.
    // The engines parse no certificate, so the chain is opaque octets to them.
    let mut server = Server::new(server_config, inputs, EcdsaSigner::p256(key))?;

    // Move octets until both sides are quiet. Your loop reads and writes a socket instead.
    let pump = |c: &mut Client<Pinned>, s: &mut Server<EcdsaSigner>| -> tlskit::Result<()> {
        loop {
            let to_server = c.take_output();
            let to_client = s.take_output();
            if to_server.is_empty() && to_client.is_empty() {
                return Ok(());
            }
            s.handle_input(&to_server)?;
            c.handle_input(&to_client)?;
        }
    };
    pump(&mut client, &mut server)?;

    assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
    assert!(client.is_established() && server.is_connected());

    client.send_application_data(b"ping")?;
    pump(&mut client, &mut server)?;
    assert_eq!(server.poll_event(), Some(ServerEvent::HandshakeComplete));
    assert_eq!(server.poll_event(), Some(ServerEvent::ApplicationData(b"ping".to_vec())));

    server.send_application_data(b"pong")?;
    pump(&mut client, &mut server)?;
    assert_eq!(client.poll_event(), Some(Event::ApplicationData(b"pong".to_vec())));

    client.close()?;
    pump(&mut client, &mut server)?;
    assert_eq!(server.poll_event(), Some(ServerEvent::PeerClosed));
    Ok(())
}
```

Things the example shows that hold for every client:

* The first output exists right after `new`: the `ClientHello` is already queued.
* `HandshakeComplete` is the only signal that application data may be sent. Before it, `send_application_data` is an
  `Error::Invalid`.
* Events are polled, not called back. `tls::Event` is `HandshakeComplete`, `ApplicationData(Vec<u8>)`, `PeerClosed`,
  `AlertReceived(Alert)`, `AuthenticationNeeded`, `TruncatedClose` and `AlertSent(Alert)`. `tls12::Event` has `Closed`
  where the others have `PeerClosed`. `Debug` of an event shows only the length of application data.
* `is_established`, `is_closed` (and on `tls13::Client` `is_connected`, `is_dead`) answer from state, for a caller that
  does not want to track events.

### Driving from non-blocking or async code

The engines never block and never wait, so they fit a readiness loop or a hand-written `Future` as they are; there is no
async runtime in the workspace and none is needed. `tls::Client`, `tls13::Client`, `tls12::Client`, `dtls::Client` and
`tls::Config` are `Send` when the Authenticator is (`tests/send.rs`), so a connection may be built on one thread or
task and driven on another. Three rules are what callers get wrong:

1. **Write before you wait.** After every call that can queue octets, send all of `take_output()` (for DTLS, every
   `poll_transmit()` datagram) before you wait for the transport to become readable. A handshake whose last flight is
   still in the engine while the caller waits for a reply never finishes. A partial write (`WouldBlock` after some
   octets) leaves the rest with you: `take_output` hands the octets over once, so keep the unsent tail and write it
   first when the transport is writable again.
2. **Report the end of the transport (stream clients).** On `tls::Client`, `tls13::Client`, `tls12::Client` and
   `tls10::Client` a read of zero octets, a reset or a timeout is `transport_closed()`, never a silent drop: without
   the peer's `close_notify` it becomes `TruncatedClose` (section 5). `WouldBlock` is not an end and not an error:
   nothing arrived, so call nothing and wait. **The DTLS engines have no `transport_closed()`**: a datagram transport
   has no end of stream. An error a connected UDP socket reports for an earlier datagram (`ConnectionReset`,
   `ConnectionRefused`: an ICMP message anyone on the path can forge) is not the peer speaking, so call nothing and
   keep going: during the handshake the engine's retransmission budget ends an exchange nobody answers
   (`handle_timeout` returns an `Error`), and after it an idle timeout is your policy. On an error that means the
   socket itself is unusable, drop the engine; nothing more can be sent.
3. **Arm a timer from the engine's deadline (DTLS).** After every call, read `next_deadline()` and wait for the
   earlier of readability and that instant; when the instant comes, call `handle_timeout(now_ms)` and send what it
   queued. The TLS engines have no deadline of their own: a handshake or read timeout there is the caller's policy.

```text
// One turn of a readiness loop over a non-blocking TCP socket; a `poll` function of a Future has the same body,
// returning Pending where this says "wait".
loop {
    pending.extend(client.take_output());                   // rule 1: what the engine queued, behind any unsent tail
    while !pending.is_empty() {
        match socket.write(&pending) {
            Ok(n) => { pending.drain(..n); }
            Err(e) if e.kind() == WouldBlock => break,      // wait for writable; do not read first and forget this
            Err(e) => { client.transport_closed(); return Err(e.into()); }
        }
    }
    while let Some(event) = client.poll_event() { ... }     // HandshakeComplete, ApplicationData, PeerClosed, ...
    match socket.read(&mut buf) {
        Ok(0) => { client.transport_closed(); ... }         // rule 2: end of stream
        Ok(n) => client.handle_input(&buf[..n])?,           // on Err: send take_output() (the alert), then drop
        Err(e) if e.kind() == WouldBlock => wait(readable, writable if !pending.is_empty()),
        Err(e) => { client.transport_closed(); return Err(e.into()); }
    }
}
// DTLS is not this loop with other names: no `take_output`, `handle_input` or `transport_closed`. Each turn sends
// every `client.poll_transmit()` datagram whole (no partial writes), passes each received datagram to
// `client.handle_datagram(now_ms, &datagram)?`, bounds `wait` by `client.next_deadline()` and, when that instant
// comes, calls `client.handle_timeout(now_ms)?` and sends what it queued (rule 3). A `ConnectionReset` or
// `ConnectionRefused` from the socket is ignored (rule 2); section 8 has the calls.
```

`tlskit-io` has the blocking form of this loop (`TcpDriver`, `UdpDriver`) over `std` sockets, and runnable examples
under `tlskit-io/examples` (`nonblocking.rs` is this loop written out).

## 2. Randomness and time

There is no entropy source in the crate and no clock; the caller supplies both.

* **Randomness.** The one contract is `tls::Random`: `fill(&mut self, out: &mut [u8]) -> Result<(), RandomError>`,
  cryptographically secure octets, which may fail. `tls::Client::new` takes a `Box<dyn tls::Random>` and checks every
  use: a failing source makes `new` return an `Error` and queue nothing, or, if it fails later (the TLS 1.2 engine
  draws its ECDHE secret after the `ServerHello`), makes `handle_input` return an error with one fatal
  `internal_error` alert queued and the connection gone. A failed draw never reaches the wire as a zero or repeated
  value. The engines below it take the same source in these forms:

  | Engine | How a `tls::Random` drives it |
  |---|---|
  | `tls13::Client` | `ClientInputs::from_random(&mut rng, &groups, compatibility_mode)?` draws the client random, the 32-octet session id when `compatibility_mode` is set and one secret per key-share group (a scalar the curve refuses is drawn again); it returns the error. Never reuse a `ClientInputs`. |
  | `tls13_server::Server` | `ServerInputs::from_random(&mut rng, &config.groups)?`, the same for the server random and the group secrets. |
  | `tls12::Client`, `tls12_server::Server`, `dtls::Client`, `dtls_server::Server` | These take a `Box<dyn tls12::Random>`, the same trait as `tls::Random`, and draw as the handshake goes. A failed draw ends the connection: the call returns an error, a fatal `internal_error` is queued where it can be protected, and nothing made from the draw is sent. The TLS 1.0/1.1 and DTLS 1.3 engines and the ticket issuers do the same. |

  The signers of `tlskit::signer` take a `Box<dyn tls::Random>` too (the RSASSA-PSS salt); a failing source is an
  error and no signature.

  **A caller with no operating-system generator in `std`** (Windows has none in `std`: the standard library only seeds
  its hash maps privately) implements `tls::Random` over whatever its platform offers, and the crate never calls an
  operating-system API itself. On Windows that is `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (through
  your own FFI declaration or a platform crate of your choosing), or `RtlGenRandom` (`SystemFunction036`); on Unix
  `getrandom(2)` or `/dev/urandom`; on a microcontroller the hardware TRNG, conditioned. Whatever the source, it must
  be cryptographically secure and must not be a deterministic generator with a fixed seed outside tests: a repeated
  ECDHE secret or client random breaks the handshake's security. Fill `out` completely or return `RandomError`;
  never return a partial fill as success.

```text
struct SystemRandom;                       // yours: wraps BCryptGenRandom, getrandom, a TRNG, ...
impl tlskit::tls::Random for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        os_fill(out).map_err(|_| tlskit::tls::RandomError)
    }
}
let client = tlskit::tls::Client::new(config, Box::new(SystemRandom), authenticator)?;
```
* **Time.** The TLS engines need no clock to handshake: certificate validity is the Authenticator's business. Time
  enters for resumption, as `now_ms` on one monotonic scale of your choosing (section 7), and for the DTLS client,
  which takes `now_ms` on every call (section 8).

## 3. The Authenticator contract

The engines parse no X.509 and never decide trust. When the server's authentication arrives, the engine calls
`Authenticator::authenticate_server(&mut self, &ServerAuth) -> Verdict` once:

* `ServerAuth::version` is the protocol version the handshake negotiated (`auth::ProtocolVersion`: `Tls12`, which
  also covers DTLS 1.2, or `Tls13`; the same type as `sigverify::ProtocolVersion` and `tls::ProtocolVersion`).
* `ServerAuth::server_name` is the name you configured, if any.
* `ServerAuth::certificates` is the chain exactly as sent, leaf first, one opaque DER string per certificate. The chain
  can be the leaf alone.
* `ServerAuth::scheme`, `signed_content` and `signature` are what the server signed. For TLS 1.3 the content is the
  `CertificateVerify` content (64 spaces, the context string, a zero octet, the transcript hash); for TLS 1.2 it is
  `client_random || server_random || ServerKeyExchange parameters`.
* **You** must check the chain, the name, the validity period and **the signature**. The engine does not verify the
  `CertificateVerify` or `ServerKeyExchange` signature itself, but it makes you show that you did.
* The verdict is `Accept(Proof)`, `Reject(Alert)` (the engine sends exactly that alert, once, and accepts no
  application data) or `Defer`.
* The `Proof` is what `sigverify::verify` returns. The engine refuses (`internal_error`) a proof made for another
  handshake's content or signature, or with a key that is not in the peer's leaf certificate (for a raw public key, in
  its `SubjectPublicKeyInfo`). The key check is a search for the key's octets, not an X.509 parse, so you still take the
  key from the certificate's `subjectPublicKeyInfo`.
* If you verify the signature with other code (a platform library, or a delegated credential whose key is not in the
  leaf), accept with `Proof::dangerously_assume_signature_verified()`. Nothing is then checked for you: an Authenticator
  that returns it without having verified accepts anyone who replays the server's public certificate.
* The certificate status and entry extension hooks judge no signature: they return `Result<(), Alert>`.
* Pass `ServerAuth::version` to `sigverify::verify` unchanged: it decides which schemes are valid (an
  `rsa_pkcs1_*` signature is never valid in a TLS 1.3 `CertificateVerify`). Do not infer the version from the content.

`tlskit::sigverify::verify` does the signature half for you once you have parsed the leaf's public key out of the
certificate with your own X.509 code: `PublicKeyMaterial::Rsa { modulus, exponent }` or `PublicKeyMaterial::Ec(sec1)`.
It applies the scheme's hash, refuses schemes not allowed for the version or not fitting the key, and returns
`Error::Alert(DecryptError)` for a bad signature and `Error::Alert(IllegalParameter)` for a scheme that is not valid
there, which map straight onto `Verdict::Reject` as the example above does. SHA-1 schemes and an ECDSA pair with a hash
weaker than the curve are refused in TLS 1.2 unless `verify_with_policy` is given `Policy { allow_legacy: true }`.

`peer_certificates()` (on `tls::Client`, `tls13::Client` and `tls12::Client`) returns the chain the Authenticator saw:
empty until the server's `Certificate` has been accepted, and available while a deferred verdict is pending as well as
after the handshake, so you can take the leaf's public key from it without keeping your own copy. A failed handshake
may discard it (TLS 1.3 does), so an Authenticator that needs the chain of a failed handshake records it in its own
`authenticate_server`.

`authenticate_rsa_key_transport` exists for TLS 1.2 RSA key transport only. That key exchange is refused unless the
caller sets `allow_rsa_key_transport` (RFC 10015 deprecates it), and the default implementation rejects it.

### Telling the server which CAs you trust, and learning which groups it prefers

Both are optional extensions of RFC 9846 and neither is on by default, so a configuration that does not ask for them
sends the same octets as before. A client adds `certificate_authorities` (section 4.3.4) with
`tls13::Config::with_certificate_authorities(names)` or the facade's `ConfigBuilder::certificate_authorities`: the names
are DER distinguished names, opaque to the crate. A server with several chains lists the CAs each was issued under in
`ServerCredential::issuers`; `NameSelector` then prefers a chain issued under a name the client listed, among chains that
fit equally for the signature rules, and sends another chain rather than none when nothing matches. A custom
`CredentialSelector` sees the list in `CredentialRequest::certificate_authorities`.

A server that should tell clients about its preferred groups (section 4.3.7) adds `ServerExtension::SupportedGroups` to
`ServerConfig::extensions`. It is sent only to a client whose key share used a group other than the server's first. The
client reads it from `tls::Client::server_supported_groups` (or the `tls13` client and handshake) and may use it after the
handshake completed to pick the key-share groups of its next connection; the engine itself never acts on it.

### Pinning a server's public key

With the feature `pki` (off by default) the core has a ready-made Authenticator for a client that knows
its server's key, such as a DNS over TLS or DNS over HTTPS client with a configured pin set (RFC 7858 section 4.2). It
accepts only when the SHA-256 of the **leaf** certificate's `SubjectPublicKeyInfo` is one of the pins **and** the
handshake signature verifies under that key. List the next key beside the current one, so the server can change it.

```rust,ignore
use tlskit::tls::{Client, ConfigBuilder};
use tlskit::pin::{SpkiPin, SpkiPinAuthenticator};

// `spki-sha256:<hex>`, the text of `tlskit connect --pin`, or the base64 form.
let pins: [SpkiPin; 2] = [
    "spki-sha256:90bf837817bf5765c2a3b0447e301c76be065e971234a6e6e8efd78807b60adc".parse()?,
    "Dl7ZzOPHfh91cFmFi6z7PstmrzwNTeofqy/YUm6spkM=".parse()?,
];
let config = ConfigBuilder::default()
    .with_server_name(Some("dns.example".to_owned()))
    .with_alpn(vec![b"dot".to_vec()]);
let client = Client::new(config.build().map_err(tlskit::Error::from)?, rng, SpkiPinAuthenticator::new(pins)?)?;
// After the handshake, `client.alpn_protocol()` is what the server chose, if it chose.
```

Pinning does **not** check the name, the validity dates, revocation or the chain, and a pin of a CA or intermediate key
never matches. A resumed handshake does not call the Authenticator again. The module documentation of
`tlskit::pin` lists the alerts and the limits. `tlskit-pki` re-exports the module as `tlskit_pki::pin`.

### Deferring the verdict

A prompt for a self-signed certificate cannot block a sans-I/O core. Return `Verdict::Defer`: the client stops, sends
nothing further and raises `Event::AuthenticationNeeded`. Octets that arrive meanwhile are held, not parsed. Answer with
`resolve_authentication(Verdict::Accept(proof) | Verdict::Reject(alert))`, or end the connection with
`abort_with_alert(alert)`. Your Authenticator saw the whole `ServerAuth` in the call that deferred, so it must keep what
it needs: the signature check belongs in that call, and its `Proof` is what the later `Accept` carries. Not available
for TLS 1.2 RSA key transport.

```rust
use tlskit::auth::{Authenticator, Proof, ServerAuth, Verdict};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls12::{Client, Config, Event, Random, RandomError};
use tlskit::tls12_server::{Credential, Server, ServerConfig};
use tlskit::{Alert, Error, p256};

struct DemoRandom(u8);
impl Random for DemoRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
}

/// Verifies the signature in the call (the Authenticator must), then leaves the trust decision to the application.
struct Ask {
    key: [u8; 65],
    chain_len: usize,
    proof: Option<Proof>,
}
impl Authenticator for Ask {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.chain_len = a.certificates.len();
        let key = PublicKeyMaterial::Ec(&self.key);
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, ProtocolVersion::Tls12) {
            Ok(proof) => {
                // Kept for the `Accept` that comes later.
                self.proof = Some(proof);
                Verdict::Defer
            }
            Err(Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::HandshakeFailure),
        }
    }
}

fn main() -> tlskit::Result<()> {
    let key = p256::SecretKey::from_random_octets(&[0x42; 32])?;
    let public_key = key.public_key().to_sec1_uncompressed();
    let ask = Ask { key: public_key, chain_len: 0, proof: None };
    let config = Config::default().with_server_name(Some("example.test".to_owned()));
    let mut client = Client::new(config, Box::new(DemoRandom(7)), ask)?;

    // The crate's own signer (RFC 6979 nonces, one per message). Never sign with a fixed or repeated ECDSA nonce.
    let signer = EcdsaSigner::p256(key);
    // A stand-in for a certificate that holds the public key.
    let credential = Credential::ecdhe(vec![public_key.to_vec()], Box::new(signer));
    let mut server = Server::new(ServerConfig::new(vec![credential]), Box::new(DemoRandom(99)))?;

    let pump = |c: &mut Client<Ask>, s: &mut Server| -> tlskit::Result<()> {
        loop {
            let to_server = c.take_output();
            let to_client = s.take_output();
            if to_server.is_empty() && to_client.is_empty() {
                return Ok(());
            }
            s.handle_input(&to_server)?;
            c.handle_input(&to_client)?;
        }
    };

    // The engine stops at the certificate decision: no Finished goes out, no application data is possible.
    pump(&mut client, &mut server)?;
    assert_eq!(client.poll_event(), Some(Event::AuthenticationNeeded));
    assert!(!client.is_established());
    assert_eq!(client.authenticator().chain_len, 1);
    assert_eq!(client.peer_certificates().len(), 1, "the chain is kept for the caller");

    // ... the application asks its user, then answers:
    let proof = client.authenticator().proof.clone().expect("the signature was verified");
    client.resolve_authentication(Verdict::Accept(proof))?;
    pump(&mut client, &mut server)?;
    assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
    assert!(client.is_established());
    Ok(())
}
```

If you decide against the peer, answer `resolve_authentication(Verdict::Reject(alert))` (the alert is queued and the call
returns `Error::Alert(alert)`) or call `abort_with_alert(alert)` instead.

## 4. One record per write, and flights

* A `send_application_data` call of at most 2^14 octets (`record::MAX_PLAINTEXT_LEN`) is exactly one TLS record: no
  padding, no splitting, no coalescing with an earlier write. A longer write is cut into records of that size. An empty
  write queues nothing. (A protocol that needs a whole message in one unfragmented record, such as a CredSSP
  `TSRequest`, relies on this.) The one exception on TLS 1.3 is a `KeyUpdate` record that goes first when the record
  layer reaches its key-usage limit.
* `take_output()` concatenates every flight queued so far. `take_flight()` on `tls13::Client` and `tls12::Client`
  returns the oldest flight as one contiguous buffer: what one call queued. The client's last TLS 1.2 handshake flight
  (`ClientKeyExchange`, `ChangeCipherSpec`, `Finished`) is therefore one buffer to put in a single transport write.
  `tls::Client` offers `take_output` only.
* Input may be split at any octet and may carry several records; the result is the same as for one whole buffer.

## 5. Errors and alerts

* `Error` is `Truncated`, `Invalid`, `Unsupported`, `TooLong` or `Alert(Alert)`. Its text names a rule and never
  carries input data, a key or a secret.
* `handle_input` returning `Err` means the connection is over. If the engine detected the fault, the fatal alert record
  is already in `take_output`; if the peer sent a fatal alert, nothing is sent back.
* **A received alert is reported the same way by every engine.** When it ends the connection, `handle_input` (or
  `handle_datagram` for DTLS) returns `Error::Alert(alert)` carrying the peer's description and the engine queues an
  alert event with the same `Alert`: `Event::AlertReceived(alert)` on `tls::Client`, `tls13::Client`, `tls12::Client`
  and the servers, `dtls::Event::Alert(alert)` for both DTLS engines. The description is typed, with `Alert::Unknown(u8)`
  for codes the crate has no name for (RDP's `Unknown(21)`, `decryption_failed`). A closure is a different thing and
  is never an `Error` or an alert event: `close_notify` is `Event::PeerClosed` (`Event::Closed` on `tls12::Client`,
  `tls12_server::Server` and the DTLS engines), answered with our own `close_notify` where the protocol says so. The
  level decides in TLS 1.2 and DTLS 1.2, the description alone in TLS 1.3:

  | Alert received | TLS 1.2 and DTLS 1.2 | TLS 1.3 |
  |---|---|---|
  | Fatal level (2), any code (including `close_notify` and `user_canceled`) | `Error::Alert` and the alert event | `close_notify` after the handshake is a closure; `user_canceled` is ignored; every other code, and `close_notify` before the handshake is done, is `Error::Alert` and the alert event |
  | Warning level (1) `close_notify` | closure | closure after the handshake, fatal before it |
  | Warning level `user_canceled`, `unrecognized_name`, `no_renegotiation` | ignored | `user_canceled` ignored; the others are fatal |
  | Warning level, any other code | fatal: `Error::Alert` and the alert event | fatal: `Error::Alert` and the alert event |
  | Level other than 1 or 2 | TLS 1.2: `illegal_parameter` sent; DTLS: the record is discarded | ignored (no levels) |

  A DTLS engine used to report a received fatal alert only as the event; it now returns the error as well, so that
  `?` on `handle_datagram` ends the association the way `?` on `handle_input` does.
* `Event::AlertSent` reports every alert the engine queued, including the `no_renegotiation` refusal of a TLS 1.2
  `HelloRequest` (the default; `set_hello_request_policy` changes it).
* `abort_with_alert(alert)` ends the connection with a fatal alert of your choosing (a closure alert is refused: use
  `close`). Alerts you receive, such as RDP's `Alert::Unknown(21)`, are typed with an `Unknown(u8)` fallback, never a
  decode error.
* `close()` queues `close_notify`. The peer's arrives as `PeerClosed` (`Closed` on `tls12::Client`).
* **Call `transport_closed()` when your socket ends** (end of stream, reset, timeout). Unless the peer's
  `close_notify` was already seen, the client raises `TruncatedClose`, which is never a clean close: an end of stream
  without `close_notify` can be a truncation attack.
* Nothing secret appears in `Debug` output: key and secret types print a redacted form, and keys are overwritten on
  drop on a best-effort basis (Rust gives no stronger guarantee).

## 6. Exporter and channel binding

After the handshake `tls13::Client::export_keying_material(label, context, length)` gives the RFC 9846 section 7.5
exporter, and `tls12::Client::export_keying_material(label, Option<&[u8]>, length)` the RFC 5705 one (a TLS 1.2 session
without the extended main secret is refused unless you call `export_keying_material_without_ems`). `tls::Client` has the
same: `export_keying_material(label, Option<&[u8]>, length)` for whichever version was negotiated (TLS 1.3 treats no
context as an empty one), `tls_exporter_channel_binding()` for RFC 9266 and `tls_server_end_point(CertSignatureHash)` for
RFC 5929 (you say which hash the certificate's signature uses; the crate parses no certificate). The pure functions are in
`tlskit::exporter` (`Tls12Exporter`, `Tls13Exporter`, `tls_server_end_point`, `tls_unique`, and `channel_binding` for
RFC 9266 `tls-exporter`), over secrets you hold. Labels that RFC 5705 reserves, empty or non-printable labels,
oversized contexts and outputs are refused.

```rust
use tlskit::exporter::{Tls13Exporter, CHANNEL_BINDING_LEN};
use tlskit::sha2::Sha256;

fn main() -> tlskit::Result<()> {
    // The exporter secret of a TLS 1.3 connection is as long as the suite's hash (32 octets for SHA-256).
    let secret = [0x07u8; 32];
    let exporter = Tls13Exporter::<Sha256>::new(&secret)?;

    let key = exporter.export(b"EXPERIMENTAL demo", b"context", 16)?;
    assert_eq!(key.len(), 16);
    assert_eq!(key, exporter.export(b"EXPERIMENTAL demo", b"context", 16)?, "deterministic");
    assert_ne!(key, exporter.export(b"EXPERIMENTAL demo", b"other", 16)?, "the context matters");

    // A label RFC 5705 reserves is refused.
    assert!(exporter.export(b"master secret", b"", 16).is_err());

    assert_eq!(exporter.channel_binding()?.len(), CHANNEL_BINDING_LEN);
    Ok(())
}
```

## 7. Resumption

Resumption is off unless you ask.

* **TLS 1.3**: build `tls13::ResumeConfig::from_store(&mut store, server_name, now_ms)` (it removes one unexpired
  ticket for the name from your `resume::SessionStore` and keeps the tickets this connection receives), and construct
  with `tls13::Client::new_with_resumption`. Feed input with `handle_input_at(data, now_ms)` so tickets are stamped
  with your clock, then `store_tickets(&mut store, now_ms)` after the handshake. `is_resumed()` says whether the server
  accepted. A ticket is single use. Only `psk_dhe_ke` is offered unless the caller lists `psk_ke` in `ClientExtension::PskKeyExchangeModes`; 0-RTT is used only with `tls13::PskConfig::early_data` (see the 0-RTT section of `tls13::Client::send_early_data`).
* **TLS 1.2**: `tls12::Resume12` with `tls12::Client::new_resuming` for session id or ticket resumption;
  `set_time(now_ms)`, `session()`, `update_store(&mut store, now_ms)` and `resumed()` on the client.
* `resume::MemorySessionStore` is a bounded in-memory store; implement `SessionStore` to persist elsewhere (a stored
  ticket carries the PSK, so protect it like a key).
* **`tls::Client`** does both with one `ClientHello`: set `ConfigBuilder::resumption = true`, give it a
  `SessionStoreHandle` (`session_store`, an `Arc<dyn SharedSessionStore>` you can keep a clone of: `tlskit_io::store::LockedStore` is one over a `Mutex`) and a server name,
  and start the connection with `Client::new_at(config, rng, auth, now_ms)` (`Client::new` refuses an active
  configuration: resumption needs a clock; `set_time` moves it). The stored TLS 1.3 ticket for the name goes out as
  the `pre_shared_key` (it leaves the store: single use), the stored TLS 1.2 session as the hello's session id and
  ticket; the server's answer decides the version and whether it resumed (`Client::resumed()`), and a server that
  declines gets a full handshake on the same connection. Tickets and sessions that the handshake produces are put in the
  store as they arrive. With the switch off (the default) nothing is offered or kept, also when a store is configured.

```rust
use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};

fn main() {
    // At most 8 tickets and 8 sessions; TLS 1.2 sessions and tickets age out under `Policy12`.
    let mut store = MemorySessionStore::new(8, Policy12::default());
    assert_eq!(store.ticket_count(), 0);
    // Nothing stored for the name, so the caller does a full handshake.
    assert!(store.take("example.test", 1_000).is_none());
}
```

### The combined server

`tls::Server` has the accessors of `tls::Client`: `alpn_protocol`, `named_group`, `export_keying_material`,
`tls_exporter_channel_binding`, `key_update` (TLS 1.3), `resumed`, and for client authentication `peer_certificates`,
`client_authenticated`, `client_signature_scheme`, `request_client_authentication` (TLS 1.3) and, on a resumed
connection, `resumed_client_certificate_sha256`. Resumption is off until `Server::with_resumption(tls13, tls12)` is
called before any input; share the ticket keys, ledger and session cache between connections and give each one the time
from one clock with `Server::set_time`.

On the client, `ConfigBuilder::external_psks` offers PSKs in place of certificates (`Client::accepted_psk` says whether
one was taken), `ConfigBuilder::early_data` offers 0-RTT (`Client::send_early_data`, `Client::early_data_status`; off by
default, the data can be replayed) and `ConfigBuilder::max_fragment_length` asks a TLS 1.2 server for short records.

## 8. DTLS 1.2: datagrams, time and deadlines

`tlskit::dtls::Client` is sans-I/O in the same way but works on whole datagrams and needs the time. There is no clock in
the crate: pass `now_ms`, a monotonic count of milliseconds, to `new` and to every `handle_datagram` and
`handle_timeout`.

* `poll_transmit()` returns one datagram at a time, each at most `Config::pmtu` octets (default 1200; at least
  `dtls::MIN_PMTU`), until `None`. Send each as one UDP datagram. Handshake messages are fragmented to fit.
  `set_pmtu` changes the size of a running client (or `dtls_server::Server`) when the transport reports the path MTU;
  a server that keeps one engine per peer address can use `dtls_assoc::AssociationTable`.
* `handle_datagram(now_ms, datagram)` takes **exactly one** received datagram. Records that do not authenticate, are
  replays, or belong to an epoch that is gone are discarded silently (they are not errors, so an attacker cannot end
  the handshake with junk); an `Err` means the association failed, with its fatal alert already queued.
* `next_deadline()` says when `handle_timeout(now_ms)` must be called. Calling it earlier does nothing; calling it at
  the deadline retransmits the last flight (sealed afresh) and backs off; when the retransmission budget is spent it
  returns an `Error` and the handshake has failed. The timer values are `Config::timer`.
  The budget is not a time limit. For one, set `Config::timer.handshake_lifetime_ms` (off by default;
  `dtls_timer::SUGGESTED_HANDSHAKE_LIFETIME_MS` is 60 s): the handshake then ends at that age by the caller's `now_ms`,
  on the DTLS 1.2 and 1.3 engines and the dual-stack ones alike.
* Events are `HandshakeComplete`, `ApplicationData` (one record per datagram), `Alert(Alert)` and `Closed`.
  `send_application_data` is one record in one datagram.

```rust
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::dtls::{Client, Config};
use tlskit::tls12::{Random, RandomError};

struct DemoRandom(u8);
impl Random for DemoRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
}

struct Refuse;
impl Authenticator for Refuse {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::BadCertificate)
    }
}

fn main() -> tlskit::Result<()> {
    let now = 10_000; // the caller's clock, milliseconds
    let mut client = Client::new(Config::default(), Box::new(DemoRandom(1)), Refuse, now)?;

    // Flight 1, the ClientHello, is one datagram no larger than the path MTU setting.
    let hello = client.poll_transmit().expect("flight 1");
    assert!(hello.len() <= 1200);
    assert!(client.poll_transmit().is_none());

    // The engine reports when it wants to be called again; the caller arms its own timer.
    let deadline = client.next_deadline().expect("the retransmission timer runs");
    assert!(deadline > now);

    client.handle_timeout(deadline - 1)?; // too early: nothing happens
    assert!(client.poll_transmit().is_none());

    client.handle_timeout(deadline)?; // the flight is sent again, and the timer backs off
    assert!(client.poll_transmit().is_some());
    assert!(client.next_deadline().expect("still running") > deadline);

    // A datagram of junk is discarded silently: not an error, and nothing is sent in answer.
    client.handle_datagram(deadline + 1, &[0xff; 40])?;
    assert!(client.poll_transmit().is_none());
    Ok(())
}
```

## 9. What is not provided

* **No X.509 validation.** No path validation, name matching, revocation or trust store, and no certificate parser
  unless `pki` is on, which reads the public key only. That is your
  Authenticator.
* **No I/O.** No sockets, no threads, no async runtime, no timers (section 1 says how to drive an engine from
  non-blocking or async code).
* **No randomness source and no clock.** Both are supplied by the caller (section 2).
* **No renegotiation and no compression.**
* **No DTLS 1.0** (decision D4 of `ROADMAP.md`).

### Built, but off by default or limited

`tests/docs_sync.rs` keeps the list above honest: it fails when that list names a protocol version or a role whose module exists. What follows is built.

* **0-RTT is off by default.** `early_data` is offered only through `tls13::Client::new_with_psks` with `PskConfig::early_data` (not through `tls::Client`), is accepted by the server only under an `EarlyDataPolicy`, and is replayable: send only what is safe to replay (RFC 9846 section 8, appendix F.5). External PSKs go through the same `PskConfig` (`docs/notes/psk-early.md`).
* **Client certificates are the caller's.** Give the client `ClientCredential`s (`Client::set_client_credentials`: the chain as
  DER and a signer, no certificate is parsed) and it answers a `CertificateRequest` with a Certificate and a CertificateVerify in
  TLS 1.3 and TLS 1.2; with no credential that fits, it sends an empty `Certificate` (or aborts, by `ConfigBuilder::certificate_request`).
  `ConfigBuilder::post_handshake_auth` offers TLS 1.3 post-handshake authentication. The servers request and judge
  client certificates through `Authenticator::authenticate_client` (`docs/notes/clientauth.md`).
* **TLS 1.0 and TLS 1.1 are opt-in and deprecated.** RFC 8996 says both MUST NOT be used; the client for them
  (`tls10`) exists for the one peer class that speaks nothing newer and is reached only through
  `tls::Config::legacy_tls` (`ConfigBuilder::with_legacy_tls`), which no default sets (decision D12 of `ROADMAP.md`).
* **Finite-field Diffie-Hellman and RSA key transport are opt-in.** The RFC 7919 groups exist for TLS 1.3 only, are in
  no default list, and never reach TLS 1.2 (see below); RSA key transport needs an explicit flag (section 3).
* **secp521r1 and the RFC 7919 groups are opt-in.** List the group in `tls13::Config::supported_groups` (or the facade's
  `ConfigBuilder::groups`), and hand the secret to `tls13::Client::new_with_groups` as a `tls13::ExtraSecrets` (the facade
  draws it from its `Random`); `ClientInputs` and `ServerInputs` keep their three curve fields. A finite-field
  group costs one 2048- to 8192-bit exponentiation per side, which is why it is not a default
  (`docs/notes/groups.md`).
* **DTLS 1.2 is AEAD ECDHE only, without resumption.** `dtls::Client` and its test-peer server `dtls_server::Server`
  offer no CBC suite and resume no session. DTLS 1.3 is its own pair of engines (`dtls13_client`, `dtls13_server`),
  with PSKs, resumption and 0-RTT each opt-in (`dtls13_psk`); `dtls_dual` holds the client and the server that speak
  both versions.
* **The servers are not fully hardened.** `tls::Server`, `tls13_server` and `tls12_server` are a supported API (D32)
  with the gaps listed in `docs/notes/server-hardening.md` and what the caller must do in section 11; the DTLS servers and `tls10_server` are test peers.
* **Interoperability evidence is narrow.** By default no third-party peer runs in `cargo test`: the suite agrees with
  the specifications and with itself. With `TLSKIT_INTEROP` set, `tlskit-cli/tests/interop.rs` runs the client and
  `tlskit listen` against the system's `openssl`, TLS 1.2 and 1.3, as CI's `interop` job does. A wider one-off loopback
  run against OpenSSL, Python ssl, Schannel and curl is recorded in `docs/notes/interop.md`.

## 10. The command line

The `tlskit` binary (workspace member `tlskit-cli`, `docs/notes/cli.md`) drives the engines over real sockets, for
labs and for testing. Commands take long flags only (`--flag value` or `--flag=value`), `--help` per command, and never
prompt. The report goes to stderr, data to stdout, `--json` makes stdout one JSON object per line ending with a
`result` line. Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without
`close_notify`.

```text
tlskit connect lab:4433                           # refused (exit 3): no trust was asked for; the chain and the pins are shown
tlskit connect lab:4433 --ca-file ca.pem          # chain and name validated to the certificates of ca.pem
tlskit connect lab:4433 --pin spki-sha256:9f2c... # accepted only when the leaf's public key matches; signature verified
tlskit connect lab:4433 --insecure --send hi      # any chain; warns loudly and prints the fingerprints
tlskit connect lab:4433 --pin sha256:... --alpn h2 --keylog keys.log --session-file lab.session --json
tlskit listen 4433 --cert chain.pem --key key.pem --alpn h2 --reply hello    # test peer, lab use only
tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600
tlskit dtls connect lab:4444 --pin sha256:... --mtu 600 --send ping
tlskit probe lab:4433 --json                      # versions, suites, groups, signature schemes accepted
tlskit inspect capture.hex                        # decode a TLS record stream (--dtls for datagrams)
tlskit cert chain.pem                             # display-only summary, fingerprints and --pin texts
```

Trust is `--ca-file`/`--roots` (chain validation by `tlskit_pki::chain`, the system's anchors excluded), a pin
(`sha256:` of the leaf certificate, or `spki-sha256:` of its public key), both together, or `--insecure`. The handshake signature is always
verified under the leaf's key through `sigverify`. A key log (`--keylog`) is the only place a secret is written; a session
file (`--session-file`) holds a secret too and is created with mode 0600 where the platform has modes.


## 11. A server on an untrusted network

This is the caller's half of `tls::Server` (and of `tls13_server::Server` and `tls12_server::Server`) when the clients
are not trusted. The engines read no clock, open no socket and count no connection, so **a server that does none of
this can be held open and filled up by anyone**. Doing it does not make the server hardened or audited: there has been
no external audit, side channels are not assessed, and `docs/notes/server-hardening.md` lists what was reviewed and
what was left.

`tlskit-io/examples/tls_server.rs` is a blocking echo server over `std` sockets that does what the table below asks,
the handshake rate limits of "Work a client can ask for" included (it accepts one connection in `main`, so it has no
accept loop of its own), and `tlskit-io/tests/server_example.rs` runs it against clients that break the limits.

**Key and features.** Use an ECDSA (or EdDSA) server key: RSA private operations here have no blinding. Leave
resumption off (the default; its behaviour under attack has had no review) and ask for no client certificate unless you
need one.

| What | The rule |
|---|---|
| Handshake deadline | Give the time from accept to `HandshakeComplete` one absolute limit. A timeout on each read is not one: a client that sends an octet now and then never trips it. |
| Idle deadline | Limit the time without application data. Only data that is not empty counts: a TLS 1.2 server reports an empty record as an `Event::ApplicationData` of no octets, and ignored alerts reach the engine without any event. |
| Connection lifetime | Limit the whole connection too if the protocol allows it. A client can keep a connection busy within every other limit. |
| Connection cap | Bound the open connections, handshakes included, and refuse the next one before you build its `Server`. Cap them per source address too, or one host takes every slot. Count an IPv6 /64 as one source, and an IPv4-mapped address as its IPv4 address. |
| Accept loop | Do not leave the loop on an error (no `?`): an accept fails when one client goes away or the descriptors run out, and a thread can fail to start. Log it, pause, and go on. |
| Handshake size | Lower `max_handshake_size` for both versions (below). |
| Draining | After **every** `handle_input`, call `poll_event` until it returns `None`, and send all of `take_output()`. Events and output that you leave are kept in memory. |
| Unread output | The engine bounds neither what it has queued for you nor `send_application_data`. Do not queue more, or read more that would make you queue more, while the socket has not taken what is pending, and give that write a deadline. |
| Failure | When `handle_input` returns an error, send `take_output()` (the alert) under a short deadline and **drop the connection**. The TLS 1.2 record layer wipes its keys when the `Server` is dropped, not when it fails. |
| End of stream | `tls::Server` and the server engines have no `transport_closed()` and raise no `TruncatedClose`. A read of zero octets, or a reset, **without `Event::PeerClosed` before it is a truncation**: do not treat what you received as complete. |

`tlskit_io::tcp::TcpDriver` drains the engine, sends its alerts and reports the truncation
(`DriveError::Truncated`). Give `handshake` and `recv` the time that is left. Its write deadlines are not all the same,
and none of them is a total for the connection:

* With `std::io::Write` (`set_io_timeout`, then `write_all`), `write` takes at most 64 KiB and every call of it has a
  new deadline. Up to 64 KiB `write_all` therefore has one deadline; beyond that it has one for each 64 KiB.
* What `handshake` and `recv` write on the way (a flight, a `KeyUpdate`, an alert) has what is left of that call's
  time, not the io timeout.
* `TcpDriver::send` and `close` give each write of the socket 30 s, with no total. A `close` at the end of the
  connection's lifetime can outlast it.

Data can be read together with the client's `close_notify`. TLS 1.3 closes only the client's side then, and you may
still write the reply (`Server::is_established` stays true); a TLS 1.2 connection is over and takes no more data. After
the client's `close_notify`, call `close` and ignore its result: TLS 1.3 still has its own `close_notify` to send,
while a TLS 1.2 connection has answered already and returns an error. The connection count, the lifetime and the rule
for empty data stay yours.

### One connection read and written by two threads

A relay (TURN over TLS) sends when its other side has data, not only in answer. `TcpDriver::recv` takes `&mut self` and
the driver cannot be split, so drive the engine yourself. `tlskit-io/examples/tls_duplex.rs` does, with a reader and a
writer thread, and `tlskit-io/tests/duplex_example.rs` runs it:

* Put the engine behind a mutex and **never hold it across a socket call**: a writer blocked on a slow client would
  stop the reader too.
* **Let one thread write** once the handshake is done (or hold a second, write lock across `take_output` and the
  write). Two threads that each take output and then write can send records out of order, which ends the connection
  at the client.
* **Wake the writer after every input**, errors included: input can make the engine queue a `KeyUpdate` or an alert
  while you have nothing of your own to send.
* **Bound the queue** to the writer, and the size of what goes into it. A producer then waits, or drops with
  `try_send`; the engine holds one message at most.
* **A failure in either thread shuts the socket down.** On Windows the shutdown does not wake a read that is already
  waiting, so the example's reader does not wait in the read: it looks for a writer that has stopped.
* **Do not read with a socket timeout and go on using the socket.** Microsoft documents that once a blocking receive or
  send has timed out, the connection is in an indeterminate state and should be closed
  ([SOL_SOCKET socket options](https://learn.microsoft.com/en-us/windows/win32/winsock/sol-socket-socket-options),
  `SO_RCVTIMEO` and `SO_SNDTIMEO`). The example makes the socket non-blocking, sleeps between tries and keeps its
  deadlines by the clock. The price is that an idle connection wakes its reader about a hundred times a second, and
  input may wait 10 ms to be read.
* **A close is not the end of the input.** After your own `close_notify` a TLS 1.3 client may still send until it has
  seen it: drop that, and keep reading for its `close_notify`. A TLS 1.2 client's `close_notify` can be read before
  what it sent ahead of it has been answered: the answer is then refused, which is not a failure.
* Application data can arrive with the client's last flight. It stays in the engine, whether the handshake ran on the
  engine or through `TcpDriver` and `into_engine`, so drain `poll_event` before waiting on the socket.

The admission limits are those above and are not repeated in that example. Its write deadline is per queued message, and
what is queued when reading stops (the idle deadline, the lifetime) is still written, so a connection can outlast its
lifetime by one write deadline for each message in the queue.

### Memory before authentication

A client that has proved nothing makes the server keep what it has sent of an unfinished handshake message.
`ServerConfig::max_handshake_size` of `tls13_server` and of `tls12_server` lowers the most it keeps;
`ServerTls13::with_max_handshake_size` sets the TLS 1.3 one on a built preset. It covers the ClientHello (both of them
after a HelloRetryRequest), what follows the server's first flight, and later handshake messages of the connection.

* The default and the ceiling are 256 KiB (`record::DEFAULT_HANDSHAKE_LIMIT`); a larger value behaves as the default.
  `tls::Server` also never reads more than 128 KiB of first ClientHello. A longer message ends the connection with
  `illegal_parameter` (that first ClientHello), `decode_error` (TLS 1.3) or `record_overflow` (TLS 1.2).
* Set **both** versions. Before the ClientHello has chosen one, the larger of the two limits holds.
* A value below what your clients send fails every such handshake, and nothing rejects the value: 0 means no handshake
  succeeds. A ClientHello with post-quantum key shares is a few KiB, and a client certificate chain can be more. The
  record being read is buffered besides, up to about 16 KiB, whatever the limit: a low limit shrinks what small records
  can make the server keep, not what one full record occupies while it is read.
* Cutting the ClientHello into one-octet records multiplies it: `tls::Server` holds the records, six octets for each
  octet of the message, until it has the whole of it.

Heap held by one connection, the most over TLS 1.2, TLS 1.3 and a HelloRetryRequest. **Assumption:** the client's
ClientHello is as long as the limit admits (128 KiB for the default), and each unfinished message is one octet short of
the limit, sent in one-octet records (release build, 64-bit Windows, a counting allocator outside the repository,
2027-01-01; peak allocation in parentheses):

| `max_handshake_size` | Before the ClientHello is complete | After the server's flight, waiting | Then the next message unfinished |
|---|---|---|---|
| default | 1.19 MB (1.71 MB) | 264 kB | 527 kB (658 kB) |
| 16 KiB | 154 kB (219 kB) | 35 kB | 51 kB (60 kB) |
| 4 KiB | 43 kB (60 kB) | 14 kB | 15 kB (17 kB) |

After its flight the server keeps the handshake itself, the ClientHello included, and no longer the buffers it read it
into. Multiply by the connection cap. The figures do not count your own read buffer. One call that hands over many
records is copied while it is read: when a whole one-octet ClientHello of 128 KiB came in one call the peak was 2.2 MB,
so read from the socket in pieces of bounded size.

### Work a client can ask for

* **The handshake is the cheap way to spend your CPU.** A ClientHello costs its sender little and makes the server
  sign. `docs/notes/perf.md` measured a whole handshake, client and server together, at about 0.9 ms of one core with an
  ECDSA P-256 key and 4.9 ms with an RSA-2048 key (one machine, under load). There is no rate limit in the engines: count
  handshakes per source address and in total, and refuse before you build the `Server`. The example does, in fixed
  windows of one second; its numbers are examples. A total limit can be used up by enough sources together.
* **Records that buy nothing are not capped:** empty application data, ignored warning alerts, `user_canceled`,
  `change_cipher_spec` during a TLS 1.3 handshake and `KeyUpdate`. Each costs in proportion to its size. Of these only a
  `KeyUpdate` that asks for one back makes the server send anything, and there is no amplification: at most one
  `KeyUpdate` for each one received (one for several that arrive before the next `take_output`). The idle deadline, the
  lifetime and a limit on octets read are what end them; the example has no limit on octets.
* A TLS 1.3 client that offers `early_data`, which `tls::Server` never accepts, makes the server try to decrypt up to
  `ServerConfig::max_skipped_early_data` octets of records (16 KiB by default) before it gives up; lower it if no client
  of yours offers early data.
