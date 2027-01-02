# tlskit-pki

The adapter between [`tlskit`](https://github.com/b1tninja-labs/tlskit) and the first-party `pemkit` (PEM and private-key
containers), `x509kit` (the X.509 reader) and `certpath` (path validation): a private key into tlskit's key types, a certificate's public key into
the material `tlskit::sigverify` checks a handshake signature with, SHA-256 certificate and public-key pins, a
**display-only** certificate summary, and (`facts`) a few facts a report shows beside it: the subject and issuer names of a
certificate as octets, a DER name as text, and the signed certificate timestamp list a certificate embeds, none of them verified.
`ct` verifies Signed Certificate Timestamps under log keys the caller names, and `ocsp` decodes a stapled OCSP response
and judges it for one certificate; neither validates the chain, and the issuer they use is not a trusted one.

`chain::ChainAuthenticator` validates a chain to trust anchors (below), with `verifier::TlskitVerifier`. Everything else is not validation: `summary` is
for showing a person what a server sent, never for deciding trust. Encrypted private keys are refused
(`Error::EncryptedKey`): decrypt them first.

## Validate a server's chain

`chain::ChainAuthenticator` is an `Authenticator` that builds a path from what the server sent to one of the caller's
anchors and validates it (RFC 5280) at the time the caller gives, requires `serverAuth`, matches the name against
`subjectAltName` (RFC 9525), checks the handshake signature, and judges a stapled OCSP response. A connection with no
name is refused unless `accept_unnamed_server` is called. **No CRL or OCSP responder is consulted**: without a staple,
revocation is not checked. It does the same for a client's chain when a server is given one. The example is compiled but
not run (it reads files).

```rust,no_run
use tlskit_pki::chain::{ChainAuthenticator, TrustAnchors};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let anchors = TrustAnchors::from_pem(&std::fs::read_to_string("ca.pem")?)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let auth = ChainAuthenticator::new(anchors, now);
    // Why the last chain was refused, after the handshake failed.
    let _why = auth.rejections();
    // Hand `auth` to `tlskit::tls::Client::new`.
    Ok(())
}
```

## The operating system's trust anchors (feature `system-trust`)

With the feature `system-trust`, off by default, `trust::load` reads the anchors of the system, only when you ask:

* **Windows:** the `Root` store of the current user or the local machine, read only.
* **macOS:** the system's anchor certificates through the Security framework. Never compiled or run on macOS by its
  authors.
* **Linux and the BSDs:** the documented certificate bundle or directory, or `SSL_CERT_FILE` and `SSL_CERT_DIR`.

```rust,no_run
use tlskit_pki::chain::ChainAuthenticator;
use tlskit_pki::trust::{Purpose, Store, load};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let system = load(Store::Files, Purpose::ServerAuth)?;
    println!("{} ({} left out)", system.source, system.excluded.total());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let _auth = ChainAuthenticator::new(system.anchors, now);
    Ok(())
}
```

It loads and validates nothing. A root the platform trusts only until a date, or only for some names or uses, is left
out unless it is allowed for the purpose with no such condition, so the set is smaller than the platform's own, and a
chain the platform accepts may be refused. It is a snapshot: later distrust, revocation and roots the platform fetches
on demand are not in it. Linux means the Debian locations; where none exists, set `SSL_CERT_FILE` or read a bundle with
`trust::files::load`.

## Run certpath yourself

`verifier::TlskitVerifier` is `certpath`'s signature verifier over tlskit's primitives, and `verifier::TlskitDigests`
the digests it needs for OCSP. The default is strict: SHA-1, and an ECDSA hash weaker than the signing key's curve
(SHA-256 under a P-384 certificate authority), are refused unless you ask: `with_allow_weak_ecdsa_hash(true)` for the weak hash alone, `with_allow_legacy(true)` for
both. Give the verifier to `ChainAuthenticator::with_verifier`.
`ChainAuthenticator` uses the strict form and has no switch.

```rust
use tlskit_pki::verifier::TlskitVerifier;

assert!(!TlskitVerifier::default().allow_legacy);
let _legacy = TlskitVerifier::new().with_allow_legacy(true);
```

## Pin a server

`pin::SpkiPinAuthenticator` (the core's `tlskit::pin`, behind its `pki` feature, re-exported here) is an `Authenticator` that accepts only the server whose leaf public key matches one of the
configured pins and that proves possession of it. It does not check the name, validity dates, revocation or the chain
(the module documentation says what that means). The example is compiled but not run (it reads files).

```rust,no_run
use tlskit_pki::pin::{SpkiPin, SpkiPinAuthenticator};
use tlskit_pki::{key, pem};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A private key (PKCS#8, PKCS#1 or SEC1 PEM) into tlskit's key types, e.g. for a test-peer server.
    let _key = key::from_pem(&std::fs::read_to_string("key.pem")?)?;
    // The pin of a certificate, to print, and a second one for the key that will replace it.
    let cert = pem::parse_one(&std::fs::read_to_string("cert.pem")?)?;
    let current = SpkiPin::of_certificate(&cert.data)?;
    println!("{current}");
    let next: SpkiPin = std::fs::read_to_string("next.pin")?.trim().parse()?;
    // Hand this to `tlskit::tls::Client::new`.
    let _auth = SpkiPinAuthenticator::new([current, next])?;
    Ok(())
}
```

## A server credential

`credential::Credential::from_pem_files(chain, key)` loads a chain and its key and refuses a key that is not the leaf's
(`Error::KeyMismatch`). `Credential::signer` then gives an `AnySigner` for the TLS 1.3 and TLS 1.2 server engines, and
`Credential::server` a `tls::Server` that speaks both (supported, not fully hardened). No
chain is validated.
`Credential::server` a `tls::Server` that speaks both (a test peer, like every server here). Loading
a credential validates no chain.

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate unless `system-trust` is on (then only in its two platform modules); no third-party dependency of any kind.
* Published on crates.io as `tlskit-pki`, with the same version number as `tlskit` (`ROADMAP.md` D1 and `CHANGELOG.md` in the repository).
* There is no third-party peer in the test suite. Interoperability was checked by hand, once, against OpenSSL, Python `ssl`, Schannel and curl (`docs/notes/interop.md` in the repository): agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
