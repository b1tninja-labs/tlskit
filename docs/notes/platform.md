# Platform capabilities: a design sketch

2026-12-12, at the owner's request: optional use of what the operating system offers, on the same principle as
`cryptokit`'s backends (`cryptokit` `docs/backends.md`). The system trust anchors and a Schannel client are built (below). The obligations are `ROADMAP.md`
M15; the open decisions are D24 to D26.

## System trust anchors, as built (2026-12-29, D37: `tlskit-trust`)

Since 2027-01-01 (D42) the loading is not a crate of its own: it is the module `tlskit_pki::trust`, behind the feature
`system-trust` of `tlskit-pki`, off by default. The names and behaviour are unchanged.

The rest of this file is the sketch it was built from. **Path validation:** D37 says it "stays in `certpath`" for system
roots (D26). Read here as: the library hands the anchors to the caller as `tlskit_pki::chain::TrustAnchors`, which the
caller may give to the `certpath`-based `ChainAuthenticator` it chooses; no command of `tlskit-cli` validates to the
system's roots, `connect --system-roots` stays refused, and `tlskit roots --system-roots` still reads files only.

**Windows.** `Root` of the location named, read only. Left out, and counted: certificates also in either `Disallowed`
store; uses (`CertGetEnhancedKeyUsage`: extension and property together) without the purpose; the root program's
properties 84, 104, 122, 126, 127 and 128 as `select::restricts` reads them; what `CertGetCertificateChain` reports
against the root, run without network retrieval or automatic root update (this is where the disallowed certificate
trust list applies); what `x509kit` does not read. "NotBefore" limited to other uses leaves server authentication alone;
"NotBefore" for this purpose excludes, because an anchor cannot carry the date. The meaning and encoding of 122 and 127
are **unverified** (Microsoft's release notes name "NotBefore" and "Disable" by use; the property pages do not describe
them). Property 105 (`CERT_ROOT_PROGRAM_CHAIN_POLICIES_PROP_ID`) is not interpreted. On the development machine
(Windows 11): 53 anchors for server authentication, 12 left out for purpose, 14 restricted, none unreadable.

**macOS.** `SecTrustCopyAnchorCertificates`; a root with any trust setting in the user or administrator domain is left
out (empty settings excepted), and an unexpected status fails the load. Administrator- or user-added roots are not
loaded. Apple's own date-based distrust is not visible through these calls. **Never compiled for or run on macOS.**

**Linux and the BSDs.** `tlskit_pki::trust::files`, moved from `tlskit-cli` (`docs/notes/cli-trust-roots.md`).

## The Schannel client, as built (2026-12-29, D37: `tlskit-schannel`)

**Slice.** A client only, TLS 1.2 and 1.3, with `read_tls` and `take_output` in the shape of the native engines.
`SCH_CREDENTIALS` with one `TLS_PARAMETERS` that disables every protocol not asked for; `SCH_USE_STRONG_CRYPTO`,
`SCH_CRED_NO_DEFAULT_CREDS` and `ISC_REQ_USE_SUPPLIED_CREDS`, so that no client certificate is supplied unasked.

**Trust.** `Trust::Platform` leaves validation to Schannel (`SCH_CRED_AUTO_CRED_VALIDATION`, the server name as target).
`Trust::Caller` sets the two manual-validation flags and asks the caller's `Verifier` when the handshake function is
satisfied, before the last token is released and before any application data. It is not `tlskit::auth::Authenticator`:
that trait is given the handshake signature, which Schannel does not hand out. Observed against the crate's server: with
validation off Schannel still refuses a server that does not hold the certificate's key; under TLS 1.2 the client's
`Finished` has left before the verifier can run; under TLS 1.3 an alert made after a refusal is protected with keys the
server does not yet read (`bad_record_mac` there), so none is sent.

**After the handshake.** `DecryptMessage` gives `SEC_I_RENEGOTIATE` for a TLS 1.3 ticket or `KeyUpdate`; the buffer as
it left it (not as it arrived, which fails with `SEC_E_DECRYPT_FAILURE`) goes back to `InitializeSecurityContext`. Under
TLS 1.2 it is a renegotiation and is refused.

**Client certificates.** A server that requires one gets none and refuses; `SEC_I_INCOMPLETE_CREDENTIALS` was not seen.

**Left out.** A server (Schannel takes the server's key from a key store, and no test here may write one), DTLS, ALPN,
client certificates, CNG keys, resumption control, key export, revocation flags, and a common front-end trait with the
native engines. **Not tested:** that platform validation accepts a good chain, the TLS 1.2 renegotiation refusal, the
refusals for missing context attributes or an unasked-for version (defensive), and any Windows other than the
development machine's (Windows 11). The loopback tests run in `platforms.yml` (weekly), not in the required Linux CI.

## Principle

The native, first-party implementation is the default and needs no platform library. A platform capability is a
separate crate that a consumer names, not a cargo feature (one exception, D42: the trust anchors are the feature
`system-trust` of `tlskit-pki`, which only adds a module that is called explicitly and changes no behaviour): features unify across a build, so two dependents could
otherwise change each other's engine. A backend asked for something it lacks returns an error. The core `tlskit`
stays `no_std`, without `unsafe` and without platform code.

## Four different things

| Capability | Where it plugs in | Change to the core |
|---|---|---|
| System certificate authorities | the caller's `Authenticator`, through a path validator (`certpath`) | none |
| Keys the OS holds (CNG, smart card, TPM through a key storage provider) | the `Signer` trait | none |
| OS cryptography (CNG) | provider values threaded through the engines | large; needs `cryptokit`'s provider traits |
| The OS TLS engine (Schannel) | a second implementation of the sans-I/O front end | a common front-end trait, not yet designed |

The first two need no new abstraction and are the recommended start.

## System trust anchors

Loading a root is not the same as trusting what the platform trusts. Points to settle before code:

- **Store location (Windows).** `msdocs:nf-wincrypt-certopensystemstorew` says only current user certificates are
  accessible that way; `msdocs:local-machine-and-current-user-certificate-stores` says current user stores, except
  Personal, inherit the local machine's. Check what an enumeration returns before choosing the call.
- **Untrusted certificates (Windows).** The trusted and untrusted lists are separate certificate trust lists
  (`msdocs:certificate-trust`). Enumerating `ROOT` does not by itself apply the untrusted one.
- **Completeness (Windows).** The local store need not hold every root Windows would trust:
  `msdocs:automatic-root-certificates-update` says a root that is missing is looked for on Windows Update when a
  certificate that needs it is presented, and added. That page is historical (Windows Server 2008 R2) and no current
  page saying so was found. An enumeration is therefore best treated as a snapshot (an inference).
  `authroots` in this workspace is a related reading project.
- **A platform verifier as the alternative.** Instead of extracting anchors, an `Authenticator` could ask Windows to
  build and check the chain (`CertGetCertificateChain`, `CertVerifyCertificateChainPolicy`, both unread here), which
  applies the platform's own lists. It gives up one validator across platforms. Undecided.
- **Purpose restrictions.** A platform may restrict a root to some uses; an anchor loaded as bare DER loses that
  unless the loader applies it.
- **Unix.** No standard names the bundle locations; they are distribution conventions, unread here.
- **macOS.** `SecTrustCopyAnchorCertificates` returns the system's anchors; per-user and administrator trust settings
  are a separate interface, unread.

The loader returns DER and does not parse or judge certificates: `certpath` does that. Its
`anchor::TrustAnchor::from_certificate` uses a certificate's subject and key only.

## Engine backend (Schannel)

Microsoft's page for creating an Schannel security context has the client call `InitializeSecurityContext` and the
server `AcceptSecurityContext`, exchanging tokens until `SEC_E_OK`, with `SEC_E_INCOMPLETE_MESSAGE` asking for more
input. That is a token-passing, sans-I/O shape, close to the native engines'. A client keeps Schannel from validating the server's chain, so that the caller's
`Authenticator` decides, with `SCH_CRED_MANUAL_CRED_VALIDATION` (`msdocs:ns-schannel-sch_credentials`, client only).
Not read: how credentials select protocol versions and suites, the record functions, and the server side of the
validation question. DTLS is not planned here.

A platform engine on the development machine would also be the first peer in the dev set that is not this crate. It
would be evidence about interoperating with that Windows build only.

## What was read

See `docs/sources.md`, "Platform capabilities". The Microsoft pages are in `primarysource`'s `msdocs` collection.
The Apple and Unix documents are added by b1tninja-labs/primarysource pull request 6, not merged when this was written;
re-cite them through `primarysource` when a row is built.
