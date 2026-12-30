# tlskit-schannel

A TLS client that Windows Schannel runs, behind a sans-I/O API, for [`tlskit`](https://github.com/b1tninja-labs/tlskit)
users who choose the platform's engine. `tlskit`'s native engines stay the default. No dependency; the foreign
functions are declared by hand. On systems other than Windows the crate holds the configuration types only.

* The caller owns the transport: `read_tls` takes what arrived, `take_output` gives what to send.
* TLS 1.2 and, where the Windows build has it, TLS 1.3. TLS 1.0 and 1.1 cannot be asked for.
* Trust is chosen by the caller, with no default: `Trust::Platform` (Schannel validates chain and name) or
  `Trust::Caller` (a verifier of yours decides alone, and Schannel validates nothing).

```rust,no_run
# #[cfg(windows)]
# fn f() -> Result<(), tlskit_schannel::Error> {
use tlskit_schannel::{Client, Config, Trust};

let mut tls = Client::new(&Config::new("example.com", Trust::Platform)?)?;
let hello = tls.take_output(); // send it, then pass what comes back to `tls.read_tls`
# let _ = hello;
# Ok(())
# }
```

## Limits

* Client only: no server, no DTLS.
* No client certificate, no ALPN, no session or key export, no renegotiation (a `HelloRequest` under TLS 1.2 ends the
  connection), no keys held by CNG, no revocation setting beyond Schannel's default.
* Under `Trust::Caller` with TLS 1.2 the verifier runs after this side's `Finished` has left, so a refused server has
  completed its side; no application data is sent. Under TLS 1.3 the `Finished` is withheld and no alert is sent.
* Tested on Windows 11 against `tlskit`'s own server over in-memory buffers. That `Trust::Platform` accepts a good
  chain is not tested: it would take a certificate added to a trust store.

## Licence

Apache-2.0.
