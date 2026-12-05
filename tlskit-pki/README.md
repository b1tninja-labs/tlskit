# tlskit-pki

The adapter between [`tlskit`](https://github.com/b1tninja-labs/tlskit) and the first-party `pemkit` (PEM and private-key
containers) and `x509kit` (the X.509 reader): a private key into tlskit's key types, a certificate's public key into
the material `tlskit::sigverify` checks a handshake signature with, SHA-256 certificate and public-key pins, and a
**display-only** certificate summary.

**This is not a certificate validator.** It checks no chain, name, validity period or revocation; `summary` is for showing
a person what a server sent, never for deciding trust. Encrypted private keys are refused (`Error::EncryptedKey`):
decrypt them first.

## Pin a server

An `Authenticator` that accepts only the server whose leaf public key matches a pin and that proves possession of it.
The example is compiled but not run (it reads files).

```rust,no_run
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::{Alert, ct, sigverify};
use tlskit_pki::{key, pem, spki};

struct SpkiPin([u8; 32]);

impl Authenticator for SpkiPin {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let Some(leaf) = a.certificates.first() else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        match spki::spki_fingerprint_of_certificate(leaf) {
            Ok(digest) if ct::eq(&digest, &self.0) => {}
            _ => return Verdict::Reject(Alert::BadCertificate),
        }
        let Ok(public) = spki::public_key_of_certificate(leaf) else {
            return Verdict::Reject(Alert::BadCertificate);
        };
        match sigverify::verify(a.scheme, &public.material(), a.signed_content, a.signature, a.version) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A private key (PKCS#8, PKCS#1 or SEC1 PEM) into tlskit's key types, e.g. for a test-peer server.
    let _key = key::from_pem(&std::fs::read_to_string("key.pem")?)?;
    // The pin of a certificate: print it, then hand its digest to `SpkiPin`.
    let cert = pem::parse_one(&std::fs::read_to_string("cert.pem")?)?;
    println!("spki pin: {}", spki::pin_text(&spki::spki_fingerprint_of_certificate(&cert.data)?));
    let _auth = SpkiPin(spki::spki_fingerprint_of_certificate(&cert.data)?);
    Ok(())
}
```

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate; no third-party dependency of any kind.
* Not published: `publish = false`, and the name is not cleared (`ROADMAP.md` D1 in the repository).
* There is no third-party peer in the test suite. Interoperability was checked by hand, once, against OpenSSL, Python `ssl`, Schannel and curl (`docs/notes/interop.md` in the repository): agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
