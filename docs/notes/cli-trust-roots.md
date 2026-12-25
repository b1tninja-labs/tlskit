# Trust anchors for the command line: `tlskit roots`, `--roots`, `--system-roots` (branch `cli-trust-roots`, 2026-12-25)

The goal of the branch was a verified connection as the normal case of `tlskit connect`: a chain built and validated to
trust anchors the caller names, the server's name matched, and a specific reason when it is refused. **Half of that is
built. The half that decides trust is not, and the reason is a dependency rule, not missing code.**

## What stopped the validating half

Path validation exists first-party: `certpath` (`D:\code\certpath`, version 0.1.0, on crates.io: `cargo search certpath`
on 2026-12-25 lists it). Read there, read-only: `certpath::validate` (RFC 5280 section 6.1 with validity, basic constraints,
path length, key usage, name constraints, policies), `certpath::path_build::find` (building a path from the chain a server
sent and a pool of anchors), `certpath::usage::check_purpose` (extended key usage of the target), `certpath::hostname::verify`
(RFC 9525, wildcards as an option of the caller) and the trait `certpath::SignatureVerifier`, whose implementation over
`tlskit::sigverify` is the unpublished extra `certpath-tlskit`.

`tlskit-cli` may not name it. `tests/smoke.rs` allows a non-core member exactly two crates outside the workspace
(`SIBLINGS`: `pemkit` and `x509kit`, by the paths `../../pemkit` and `../../x509kit`), CI checks out exactly `berkit`, `pemkit`
and `x509kit` beside the repository (`CI_CHECKOUTS`), and `ROADMAP.md` D26 is the open owner decision about precisely this:
whether a validating command line lives in `tlskit-cli` with `certpath` as a dependency, or in `certpath`. Its
recommendation is the second. So this branch did not add the dependency and did not write a second validator inside the
command line: a path validator that only the tool has, with a fraction of `certpath`'s tests, would be the thing that prints
"trusted".

What the owner has to decide for `connect --roots` to validate (any one of these):

1. **`certpath` becomes an allowed sibling of `tlskit-cli`.** Then: `("certpath", "../../certpath")` in `SIBLINGS` and
   `"certpath"` in `CI_CHECKOUTS` of `tests/smoke.rs`; a checkout step for `b1tninja-labs/certpath` in every workflow job
   that runs cargo (the repository is private today, `docs/notes/workspace.md`, so either it is made public as `pemkit`
   and `x509kit` were, or the jobs get a token); `certpath = { version = "0.1.0", path = "../../certpath" }` in
   `tlskit-cli/Cargo.toml`; AGENTS.md invariant 1 and `docs/notes/workspace.md` reworded. Cargo then reads the manifests of
   `certpath`'s own workspace members too (`extras/*`), which name `../../../tlskit`: the layout already satisfies that.
   The signature adapter is about fifty lines over `tlskit::sigverify` and can live in `tlskit-cli` (the extra
   `certpath-tlskit` is `publish = false` and would be a second new dependency).
2. **The validating command lives in `certpath`** (`extras/certpath-cli` already exists), as D26 recommends, and
   `tlskit connect` keeps pins only. Then the `[open]` rows below are closed as "not here" and the two refused flags are
   removed from `connect`.
3. **A new member** (`tlskit-trust` of D25) that owns anchors and validation, with the same sibling question.

The five `#[ignore = "not implemented: ..."]` stubs in `tlskit-cli/tests/roots.rs` are the `[open]` rows of `ROADMAP.md` M11
that wait for this.

## What is built

**Loading (`tlskit-cli/src/roots.rs`).** A source is a path. A file is a PEM text whose blocks are all `CERTIFICATE`
blocks (RFC 7468 section 5.1), or one DER certificate; a directory is a set of such files, the ones directly in it. Text
outside the PEM blocks is the explanatory text of RFC 7468 section 5.2 and is ignored (`pemkit`'s `Mode::Lenient`: the
bundle Mozilla's list is distributed as has a comment before each certificate). Every certificate must be read by
`x509kit` (through `tlskit_pki::summary::summarize`); a certificate found twice is kept once (a hash link beside a file, a
bundle beside its parts), in the order first seen, files of a directory in name order.

It fails closed, and whole: one bad entry fails the source, one bad source fails the run, and nothing is returned of what
loaded before it.

| Reason code | Exit | When |
|---|---|---|
| `roots_missing` | 4 | the path does not exist; a link in a directory that leads nowhere |
| `roots_unreadable` | 4 | the path exists and cannot be read, or is neither a file nor a directory |
| `roots_empty` | 1 | a file with no content or only blank lines; a directory with no file in it |
| `roots_not_a_certificate` | 1 | a PEM block with another label (a key, a CRL, OpenSSL's `TRUSTED CERTIFICATE`); malformed PEM; PEM that is not UTF-8; octets `x509kit` does not read as a certificate, a truncated one and one with trailing octets included; any other file in a directory |
| `roots_too_large` | 1 | a file over 16 MiB, over 4096 PEM blocks (both are `pemkit`'s bounds), a directory with more than 4096 entries, more than 8192 certificates or 64 MiB in one run |
| `roots_unavailable` | 2 | `--system-roots` on Windows, macOS or an unknown system |
| `roots_no_system_source` | 4 | `--system-roots` where no documented location exists |

The code is the `outcome` of the JSON result line. A message names the path the caller gave (escaped by `names::safe_text`:
a file name is text somebody else chose) and the position of the entry (`PEM block 3`). It never repeats anything read
from a file, the label of a block included: a private key given by mistake stays unseen.

Decisions taken here, each of which the owner may reverse:

* **A directory is strict.** Every file in it must be a certificate file; a `README` is an error. A lenient reader that
  skips what it does not understand also skips the truncated certificate, and then the trust set is smaller than the
  caller thinks without anyone being told. Subdirectories are not entered and are counted in the report.
* **No judgement of an anchor.** A certificate that is not a CA, is expired or is self-signed with a weak key is loaded:
  the caller named it. The list says how many are outside their validity period at this machine's clock; a validator
  decides what that means.
* **`TRUSTED CERTIFICATE` is refused.** It is OpenSSL's own container with trust settings after the certificate; reading
  only the certificate out of it would drop a distrust mark.

**`tlskit roots PATH... [--system-roots] [--json] [--quiet]`.** Lists what the sources hold, on stdout, under a line that
says nothing was validated. It exists because the loading half is useful and checkable by itself ("what is in this bundle,
is every entry a certificate, which of them have expired") and because it shows what `--system-roots` would read. With
`--quiet` the exit code is the answer. It trusts nothing and its result line says `"trust":"none"`.

**`--system-roots`** reads the documented location of the system and says which. No platform interface is called.

| System | Tried in order | Document (`docs/sources.md`) |
|---|---|---|
| Linux | `/etc/ssl/certs/ca-certificates.crt`, then `/etc/ssl/certs` | Debian `update-ca-certificates(8)`, FILES and DESCRIPTION |
| FreeBSD | `/etc/ssl/cert.pem`, then `/etc/ssl/certs` | `certctl(8)`, ENVIRONMENT (`BUNDLE`, `TRUSTDESTDIR`) |
| OpenBSD | `/etc/ssl/cert.pem`, then `/etc/ssl/certs` | `X509_STORE_load_locations(3)`, FILES |
| NetBSD | `/etc/openssl/certs/ca-certificates.crt`, then `/etc/openssl/certs` | `certctl(8)`, FILES |
| Windows, macOS, anything else | nothing: usage error (exit 2, `roots_unavailable`) | D25 |

* The bundle before the directory: one file, one read, no hash links.
* The first location that exists is the source. If it exists and does not load, that is the failure; the next location is
  never a fallback, because it may hold a different set.
* **Linux means the Debian locations**, because that is the one Linux document in the `truststore` collection that names
  a path. The Fedora and Red Hat bundle is produced by `trust extract-compat`, whose manual says where it writes is
  "distribution or site specific" and names no path, so no path of theirs is in the table. There `--system-roots` exits 4
  with `roots_no_system_source` and says to use `--roots PATH` or `SSL_CERT_FILE` (unless the Debian path exists, as it
  does on Arch Linux, where it was run by hand: 113 certificates).
* **`SSL_CERT_FILE` and `SSL_CERT_DIR`** are honoured on those four systems: OpenSSL documents them
  (`openssl-env(7)`, `SSL_CTX_load_verify_locations(3)`) as overriding its default file and directory, `SSL_CERT_DIR` being
  a colon-separated list. When either is set and not empty, exactly what they name is read (the file, then each
  directory) and no system location, and the report says so. Differences from OpenSSL, on purpose: OpenSSL would still
  use its default directory when only the file variable is set (here the variables replace everything, the smaller set);
  OpenSSL looks a certificate up in a directory by hash name (here every file is read); a variable that names something
  unreadable is an error here, not an empty store. An environment variable that changes the trust set is the kind of
  thing OpenSSL itself calls security-sensitive: it is reported in the list and in the JSON (`"origin":"SSL_CERT_FILE"`).
* On Windows and macOS the flag is refused whatever the environment says. `--system-roots` means the system's anchors;
  a file named by a variable is `--roots "$SSL_CERT_FILE"`.

**`connect --roots PATH` and `connect --system-roots` (and on `dtls connect`) are refused**: exit 2, before any
connection, with the message `roots::CONNECT_NOT_BUILT`. They are in the flag table so that the answer is specific
("not available yet, D26, pin instead") rather than "unknown flag", and so that the refusal is tested: with a matching
`--pin` beside it the command still exits 2. A trust flag that cannot be honoured must never be dropped, or the weaker
flag beside it decides alone.

**System roots are not the default.** `connect` without a trust flag still refuses every server (exit 3). Making
`--system-roots` the default once validation exists is the owner's decision.

## Designed, not built (for whoever closes the `[open]` rows)

* **Order of checks in the Authenticator:** build a path from the presented chain to an anchor (`path_build::find`, the
  server's extra certificates as the untrusted pool), validate it at the current time (`validate`, with
  `Purpose` = TLS server authentication), match the name, verify the handshake signature under the leaf key (already
  done by `CliAuth`), then the pins if `--pin` was given as well. Both must hold; a pin never excuses a failed chain.
* **Name matching (RFC 9525, read 2026-12-25).** The reference identifier is what the user typed as HOST (or `--sni`
  when given: that is the name the user says they are talking to), never an address a name resolved to (section 6.1.1 ¶5)
  and never `--address`. A name is a DNS-ID, an IP literal is an IP-ID (section 6.1.1 ¶8). A DNS-ID is compared label by
  label, case-insensitively in ASCII (section 6.3 ¶2), a U-label converted to an A-label first (¶3). A wildcard in a
  presented identifier counts only when it is the single wildcard and the whole left-most label, and matches exactly one
  label (¶4 to ¶7); otherwise that identifier is ignored. An IP-ID matches an `iPAddress` entry octet for octet, with no
  network matching (sections 6.2 ¶3 and 6.4 ¶1). The subject's common name is not consulted.
* **Reason codes of a refused chain** (stable words for the JSON `reason`, exit 3; the right column is what `certpath`
  reports, as read in its source, not verified by running it):

  | Code | Source |
  |---|---|
  | `unknown_issuer` | `path_build::NoPath::NoIssuer`, `AllFailed` with no better reason |
  | `expired`, `not_yet_valid` | `Reason::Expired`, `Reason::NotYetValid` (with the position: leaf, intermediate, anchor) |
  | `bad_signature` | `Reason::SignatureRejected`, `MalformedSignature` |
  | `unsupported_algorithm` | `Reason::SignatureUnsupported`, `AlgorithmNotAllowed`, `KeyNotAllowed` |
  | `not_a_ca` | `Reason::NotCa`, `KeyCertSignMissing` |
  | `path_length_exceeded` | `Reason::PathLengthExceeded` |
  | `name_constraint_violation` | `Reason::NameNotPermitted`, `NameExcluded` |
  | `wrong_purpose` | `Reason::PurposeNotPermitted` (key usage, extended key usage) |
  | `unsupported_critical_extension` | `Reason::UnrecognisedCriticalExtension`, `UnsupportedExtension` |
  | `malformed_certificate` | `Reason::Unreadable`, `UnparsedExtension`, `UndecodableExtension` |
  | `name_mismatch` | `hostname::Error::Mismatch` |
  | `no_subject_alt_name` | `hostname::Error::NoSubjectAltName` |
  | `chain_too_long` | `path_build::NoPath::TooLong`, `Exhausted` |
  | `pin_mismatch` | the existing pin check |

* **Revocation is not checked** and the report of a validated connection has to say so in words and in JSON
  (`"revocation":"not_checked"`), every time, not only on request. `certpath` has CRL and OCSP inputs; fetching them is
  I/O the tool does not have.
* **Tests** need chains the workspace can make. Today the fixtures of `tlskit-cli/tests/data` are self-signed leaves made
  outside the repository; there is no certificate *issuer* in this workspace (`x509kit` reads, it does not write; the fixtures were made with OpenSSL). The validating tests either need a small DER writer in the test support, or committed fixtures for every reason
  code (expired, wrong name, unknown issuer, not a CA, name constraint, wrong purpose), each with a note of how it was made.

## Evidence

`tlskit-cli/tests/roots.rs`: 11 tests that run (12 on Unix) and 5 ignored stubs. The certificates are the fixtures of
`tests/data`; the peer of the `connect` test is `tlskit listen` and a socket that counts connections. No third-party peer.

Run by hand, outside the suite: the bundle Git for Windows ships (`ca-bundle.crt`, 150 certificates, all read; its
`ca-bundle.trust.crt` is refused as `roots_not_a_certificate`, being `TRUSTED CERTIFICATE` blocks), and on Arch Linux under
WSL `tlskit roots --system-roots` (113 certificates from `/etc/ssl/certs/ca-certificates.crt`) and the whole test file
(12 passed, the Unix-only test among them). FreeBSD, OpenBSD and NetBSD were not run: their rows of the table are tested
against a planted tree only.

### Mutation checks (2026-12-25, 20 of them, one at a time, each restored; `cargo test -p tlskit-cli --test roots`; all caught)

| Mutation | Caught by |
|---|---|
| a PEM block with another label is skipped instead of refused | `every_way_a_source_can_fail_is_an_error_with_its_reason_and_no_list`, `a_failure_names_the_path_and_never_what_the_file_holds` |
| a certificate is not parsed when loaded | `every_way_a_source_can_fail_...`, `a_failure_names_the_path_...`, `system_roots_reads_the_first_documented_location_that_exists_and_says_which` |
| a file of a directory that fails is skipped | `every_way_a_source_can_fail_...`, `the_bounds_on_a_source_are_errors_and_not_truncations` |
| a subdirectory is read as a file | `a_directory_reads_every_file_in_name_order_and_enters_no_subdirectory`, `every_way_a_source_can_fail_...`, `the_bounds_on_a_source_...` |
| the files of a directory are taken in reverse name order | `a_directory_reads_every_file_...` |
| duplicates are kept | `a_bundle_lists_every_certificate_once_in_the_order_of_the_file`, `a_directory_reads_every_file_...`, `the_bounds_on_a_source_...` |
| the label of the refused block is echoed | `a_failure_names_the_path_...` |
| the path is printed without escaping | `a_failure_names_the_path_...` |
| the empty-file check is off | `every_way_a_source_can_fail_...` |
| explanatory text between blocks is refused (strict PEM) | `a_bundle_lists_every_certificate_once_...` |
| the bound on a file is off | `the_bounds_on_a_source_...` |
| the bound on PEM blocks is off | `the_bounds_on_a_source_...` |
| the bound on certificates is off | `the_bounds_on_a_source_...` |
| the bound on directory entries is off | `the_bounds_on_a_source_...` |
| a source that fails is skipped and the rest is listed | `every_way_a_source_can_fail_...` and four more |
| the directory is tried before the bundle | `system_roots_reads_the_first_documented_location_...` |
| the environment is ignored | `the_environment_names_the_sources_instead_of_the_system_location` |
| the environment is honoured where the flag is unavailable | `system_roots_is_refused_where_the_anchors_are_behind_a_platform_interface` |
| `tlskit roots` ignores `--system-roots` | `system_roots_is_refused_...` (run on Windows) |
| `connect` ignores `--roots` and `--system-roots` | `connect_refuses_roots_before_any_connection_and_never_lets_a_pin_stand_in` |

Not mutated: removing the sort of a directory listing altogether (NTFS lists in name order, so the test could not tell
on the machine the checks ran on; the reversed order above is what was tried), and the exit code of each reason (the table
of `every_way_a_source_can_fail_...` pins code and reason together for every case it has; `roots_unreadable` is pinned only by
the Unix test, which ran under WSL).

## Sources read

`docs/sources.md`, section "Trust anchors for the command line". RFC 7468 sections 5.1 to 5.3, RFC 9525 section 6, RFC 5280
section 6.1 ¶1 to ¶4 through `rfc_read`; the system locations and the two environment variables through `truststore_read`.
