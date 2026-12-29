# tlskit-trust

The operating system's trust anchors for [`tlskit`](https://github.com/b1tninja-labs/tlskit), as
`tlskit_pki::chain::TrustAnchors`, loaded only when you ask.

* **Windows:** the `Root` store of the current user or the local machine, read only.
* **macOS:** the system's anchor certificates through the Security framework. Never compiled or run on macOS by its
  authors.
* **Linux and the BSDs:** the documented certificate bundle or directory, or `SSL_CERT_FILE` and `SSL_CERT_DIR`.

```rust,no_run
use tlskit_pki::chain::ChainAuthenticator;
use tlskit_trust::{Purpose, Store, load};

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

## Limits

* This crate loads and validates nothing.
* A root the platform trusts only until a date, or only for some names or uses, is left out unless it is allowed for the
  purpose with no such condition. So the set is smaller than the platform's own, and a chain the platform accepts may be
  refused.
* It is a snapshot: later distrust, revocation and roots the platform fetches on demand are not in it.
* Linux means the Debian locations. Where none exists, set `SSL_CERT_FILE` or read a bundle with `files::load`.

Licence: Apache-2.0.
