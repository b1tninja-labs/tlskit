# tlskit-cli

The `tlskit` command line: a TLS and DTLS client, a lab test-peer server, a server prober and two decoders, built on
[`tlskit`](https://github.com/b1tninja-labs/tlskit), `tlskit-io` and `tlskit-pki`. `std` only, no argument-parsing
crate, no prompt anywhere.

```text
tlskit connect example.org:443 --pin spki-sha256:9f2c...    # report on stderr, data on stdout
tlskit connect lab:4433 --insecure --json                   # one JSON object per line; the last is the result
tlskit listen 4433 --cert chain.pem --key key.pem           # test peer, LAB USE ONLY (alias: serve)
tlskit dtls connect lab:4444 --insecure --send ping
tlskit dtls connect lab:4444 --dtls-version 1.3 --insecure  # DTLS 1.3 (the default is 1.2)
tlskit probe lab:4433                                       # versions, suites, groups, signature schemes accepted
tlskit inspect capture.hex                                  # decode a captured record stream (nothing is decrypted)
tlskit cert chain.pem                                       # display-only summary, fingerprints, the --pin text
tlskit cert example.org:443                                 # the chain a server presents: observed, NOT trusted
tlskit cert example.org:443 --show expiry,spki-pin          # bare values for a script, one per line
tlskit cert example.org:443 --show chain-order,sct-count    # is the chain in order (by name), how many SCTs
tlskit expiry a.example:443 b.example:443 --within 14d      # exit 6 when a certificate is expiring, 7 when unchecked
tlskit diff www.example:443 --all-addresses                 # every address of the name compared: exit 8 when they differ
tlskit diff --against saved.json www.example:443            # against a saved `cert HOST:PORT --json`
tlskit diff mx1.example:25 mx2.example:25 --starttls smtp   # --starttls and --proxy work on cert, expiry, diff, probe, connect
tlskit connect example.org:443 --pin ... --address 192.0.2.7   # that address, the name stays for SNI
tlskit cert mail.example.org:25 --starttls smtp             # also imap, pop3, ftp, ldap, xmpp, postgres, mysql, nntp, sieve
tlskit cert example.org:443 --proxy socks5h://127.0.0.1:9050   # or http://proxy:3128 with --proxy-auth-file
tlskit suites                                               # also groups, sigalgs, versions: what the build supports
tlskit help connect                                         # the help of one command
```

**Trust.** A server is refused unless you say what to trust: `--ca-file FILE` (or `--roots PATH`, which also takes a
directory) validates its chain and name to those certificates, `--pin sha256:<hex>` or `--pin spki-sha256:<hex>` holds it
to one leaf or key (beside anchors both must hold), and `--insecure` accepts anything, with a warning. The system's
anchors are not used (`--system-roots` is refused), and no CRL or OCSP responder is consulted: only a stapled response is
checked. `tlskit roots PATH...` and `tlskit roots --system-roots` list the anchors of a bundle, a directory or the system
without validating anything.

**Secrets.** No key or password is ever taken from the command line: `--key` names a PEM **file** (unencrypted), and there
is no password flag; `--keylog` and `--session-file` write secrets to the file you name (mode 0600 where the platform has
modes; an existing wider file is narrowed or replaced). A stored session is resumed only under the trust setting that made it.

**The library.** The package also builds `tlskit_cli`, which exists for the binary and its tests: it has no stable API, and
it holds authenticators that check nothing (`InsecureAcceptAny`, `Observer`).

**Off by default.** 0-RTT is never offered or accepted. TLS 1.0 and 1.1 need `--legacy-tls`, an RSA signature without the
NULL hash parameters needs `--allow-missing-digest-null`.

**Exit codes.** 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O error or timeout, 5 the peer ended
the transport without `close_notify`; `expiry` adds 6 (a certificate has expired or is expiring) and 7 (a target could not
be checked).

The reference with every flag and example is `docs/cli.md` in the repository.

## Status and limits

* Rust 1.85 or newer (edition 2024); `unsafe` is forbidden in this crate; no third-party dependency of any kind.
* Published on crates.io as `tlskit-cli`, with the same version number as `tlskit` (`ROADMAP.md` D1 and `CHANGELOG.md` in the repository).
* No third-party peer runs in a default `cargo test`; CI runs one gated test of `tlskit connect` and `tlskit listen` against `openssl`. A wider hand run, once, against OpenSSL, Python `ssl`, Schannel and curl is in `docs/notes/interop.md` in the repository: agreement, not a conformance certificate. The conformance matrices are in `docs/compliance`. No third-party audit has been done.
* Report a vulnerability privately, see `SECURITY.md` in the repository.

Source, notes and the full test suite: <https://github.com/b1tninja-labs/tlskit>. Apache-2.0.
