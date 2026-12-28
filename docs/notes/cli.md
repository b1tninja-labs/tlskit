# The `tlskit` command line (branch `cli`)

Crate `tlskit-cli/` (binary `tlskit`, library `tlskit_cli` so the parser, the encoders and the file formats are tested
directly). std only, no third-party dependency, `unsafe` forbidden. Built on `tlskit` (engines), `tlskit-io` (drivers,
entropy, clock) and `tlskit-pki` (PEM, key loading, certificate display, fingerprints). Rows: `ROADMAP.md` M11.

**Branch `mvp` (2026-12-05):** the user-facing reference is now `docs/cli.md`; the polish of that branch (the `sni`,
`early_data`, `signature_scheme`, `serial`, `public_key` and `sans` fields of `connect --json`, the `serve` alias, `help <command>`
with per-command exit codes and examples, `--max-receive`, the 64 MiB cap on what is sent, the hostile-server test) is in
`tlskit-cli/tests/mvp.rs` and `docs/notes/mutations-cli-polish.md`. Nothing about trust or the opt-ins changed.

## Design

The owner dislikes `openssl s_client`'s design, so: subcommands, a readable report, structured output, sane defaults and
**no interactive prompt anywhere**. The parser (`src/args.rs`) is strict and written here: long flags only,
`--flag value` and `--flag=value`, `--help` per subcommand, `--` ends flags, `-` alone is a positional; an unknown or short
flag, a missing value, a value given to a switch, a repeated flag and a wrong positional count are usage errors (exit 2).

| Command | What |
|---|---|
| `tlskit connect HOST:PORT` | TCP + TLS client over the facade `tls::Client` (TLS 1.3 and 1.2) and `TcpDriver`; an IPv6 target is `[::1]:443` (unbracketed IPv6 is a usage error) |
| `tlskit listen PORT --cert chain.pem --key key.pem` | the test-peer servers (`tls13_server`, `tls12_server`), **lab use only, not hardened (D3)** |
| `tlskit dtls connect HOST:PORT` / `tlskit dtls listen PORT` | `dtls::Client` (or `dtls13_client::Client` with `--dtls-version 1.3`) / `dtls_server::Server` over `UdpDriver`, `--mtu` |
| `tlskit probe HOST:PORT` | which versions, suites, groups and signature schemes a server accepts |
| `tlskit inspect FILE\|-` | decode a captured TLS record stream or DTLS datagrams |
| `tlskit cert FILE` | display-only summary and fingerprints of a PEM or DER certificate |
| `tlskit cert HOST:PORT`, `tlskit expiry HOST:PORT...` | an observation of a server: one handshake, no data, no trust decision (branch `cli-foundation`, below) |
| `tlskit suites`, `groups`, `sigalgs`, `versions` | what the build supports, asked of the library (branch `cli-foundation`, below) |

### Examples

    tlskit connect example.org:443                      # refused: no trust store yet; prints the chain and the pins
    tlskit connect example.org:443 --pin spki-sha256:9f2c...   # pinned: accepted, handshake signature verified
    tlskit connect 10.0.0.5:4433 --insecure --send 'GET / HTTP/1.0\r\n\r\n'
    echo hello | tlskit connect lab:4433 --pin sha256:... --alpn h2,http/1.1 --keylog keys.log
    tlskit connect lab:4433 --pin sha256:... --session-file lab.session      # twice: the second run resumes
    tlskit connect lab:4433 --pin sha256:... --json | jq -c 'select(.event=="result")'
    tlskit listen 4433 --cert chain.pem --key key.pem --alpn h2 --reply 'hello'
    tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600
    tlskit dtls connect lab:4444 --insecure --mtu 600 --send ping
    tlskit probe lab:4433 --json --concurrency 4
    tlskit inspect capture.hex          # hex text or raw octets, auto-detected; --dtls for datagrams
    tlskit cert chain.pem               # also prints the --pin text

### `connect`

Flags: `--sni NAME` (default HOST, not sent for an IP literal, still shown and given to the Authenticator), `--alpn a,b`,
`--min-version`/`--max-version 1.2|1.3`, `--suites`, `--groups`, `--sigalgs`, `--ems required|offered|off`,
`--record-versions strict|lenient`, trust (`--pin`, `--insecure`), `--session-file`, `--keylog`, `--json`, `--send TEXT`,
`--send-file PATH`, `--no-wait`, `--idle MS`, `--timeout SECONDS`, `--quiet`. A suite list that fits only one version
narrows the version range when the user gave none.

Opt-ins for the peers the defaults refuse (branch `facadeopts`, 2026-12-05; tests `tlskit-cli/tests/legacy.rs`):

| Flag | What it does | Facade setting |
|---|---|---|
| `--legacy-tls 1.0\|1.1` | the floor: TLS 1.0 or 1.1 may be negotiated (RFC 8996 says they MUST NOT be used). Excludes `--min-version`; `--max-version 1.0\|1.1` is accepted only with it. A negotiated 1.0 or 1.1 is shown in the report and warned about on stderr. `--suites` replaces the whole list, so a legacy floor with a suite list needs a `TLS_ECDHE_*_WITH_AES_*_CBC_SHA` suite in it. | `ConfigBuilder::with_legacy_tls(floor)`: the CBC-SHA ECDHE suites are appended after the default ones, and the legacy extended main secret policy becomes `OfferedAndTolerated`. `--ems` still governs TLS 1.2 only. |
| `--fallback-scsv` | `TLS_FALLBACK_SCSV` last among the suites (RFC 7507 section 4: for a retry at a lower version). A usage error unless the ceiling is TLS 1.2 or lower (`--max-version 1.2`): a hello at the highest version MUST NOT carry it. | `ConfigBuilder::fallback_scsv` |
| `--allow-missing-digest-null` | a TLS 1.2 RSA PKCS#1 v1.5 handshake signature whose DigestInfo has no NULL hash parameters verifies (RFC 5246 section 4.7 says it MUST be accepted; the default refuses it, D23). | `RsaVerifyPolicy::AcceptMissingNullParameters` in the leaf check (`certs::verify_leaf_with`, `CliAuth::with_rsa_policy`) |
| `--groups` | now also `secp521r1` and `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` (the ffdhe groups are TLS 1.3 only: with a TLS 1.2 ceiling they are refused before connecting, RFC 10015). `listen --groups` shares the parser and (branch `clikeys`) now serves `secp521r1` and the ffdhe groups when they are named, drawing their secrets through `ExtraSecrets`; the ffdhe groups are dropped from the TLS 1.2 server (RFC 10015). | `ConfigBuilder::groups` |
| `probe --legacy-tls` | also probes TLS 1.1 and 1.0, with their four CBC-SHA ECDHE suites and the x25519, secp256r1, secp384r1 groups (no signature schemes: those versions have none). `probe` now also tries secp521r1 for TLS 1.2 and 1.3 and the ffdhe groups for TLS 1.3. | |

`inspect` already named every version and group in `names` (`TLS 1.0`, `TLS 1.1`, `secp521r1`, `ffdhe2048` to `ffdhe8192`); a test now pins that for a
hello that offers them. `connect` against an in-process TLS 1.0/1.1 server (the core crate's `tls10_server`) and against a TLS 1.2 server whose RSA signer
writes the DigestInfo without NULL is in the tests; no third-party peer was run for these flags.

Data: `--send`, `--send-file`, or stdin when it is not a terminal (nothing is read from a terminal, so there is no
interactive mode). After sending, the tool waits for the first reply up to `--timeout`, then for more until `--idle`
milliseconds of silence, or until the peer's `close_notify`; then it sends `close_notify` itself. It does **not**
half-close first: the TLS 1.2 engine forgets its keys when it closes, so a reply sent after our `close_notify` would be
lost (a TLS 1.3 half-close would work; one behaviour for both versions was chosen). Data goes to stdout; the report to
stderr.

The report (stderr, `--quiet` removes it): connect and handshake time, version, suite, group, signature scheme (and
whether it was verified), extended main secret, resumed, ALPN, trust decision, and the chain with subject, issuer,
validity, key, serial, names and SHA-256 fingerprints of the certificate and of its public key, all **display only**.
The negotiated group is reported (`tls::Client::named_group`, added in the second facade pass; a resumed TLS 1.2 session has no
key exchange and says so), in the text and as `group` and `group_id` in the JSON. On a trust failure the chain and the `--pin` lines that would admit it are printed.

### Trust (`src/trust.rs`)

* default: **refuse** (exit 3), with the message that real trust-store validation is not implemented yet (the first-party
  path validator `certpath` is not a dependency this tool may take yet, `ROADMAP.md` D26 and `cli-trust-roots.md`) and how to pin;
* `--pin sha256:<hex>` (the leaf certificate) or `--pin spki-sha256:<hex>` (its `subjectPublicKeyInfo`), comma separated,
  `:` separators allowed, compared with `tlskit::ct::eq`; any matching pin admits the leaf;
* `--insecure`: accept any chain. **Always** a warning on stderr (also under `--quiet` and in `--json` as an event) and a
  `WARNING: [i] sha256:...` line per certificate. It never changes the exit code of a failed handshake.

Whatever the mode, the handshake signature (CertificateVerify, or ServerKeyExchange in TLS 1.2) is verified through
`tlskit::sigverify` under the key `tlskit-pki` reads from the leaf; a mismatch is the alert from `sigverify` (exit 1), also
under `--insecure`. Only `--insecure` accepts a leaf whose key cannot be read (an opaque or unsupported certificate) and
says "NOT verified". `sigverify`'s strict policy refuses SHA-256 on a P-384 key in TLS 1.2, which an OpenSSL server
chooses for a P-384 certificate when the client lists `ecdsa_secp256r1_sha256` first; the CLI uses
`Policy { allow_legacy }` for every TLS 1.2 scheme except the two SHA-1 schemes (found by the manual interop run below;
`formats::leaf_signature_check_admits_sha256_on_a_p384_key_in_tls12_only`). Names, validity and revocation are not
checked anywhere.

### Exit codes

| Code | Meaning | `--json` outcome |
|---|---|---|
| 0 | ok | `ok` |
| 1 | handshake or peer failure (a fatal alert received or sent, protocol error, closed during the handshake, a signature that does not verify) | `alert_received`, `protocol_error`, `closed_during_handshake` |
| 2 | usage | `usage` |
| 3 | trust failure | `trust_failure` |
| 4 | I/O error or timeout (also: nothing listens) | `io_error`, `timeout` |
| 5 | the peer ended the transport without `close_notify` after the handshake (what arrived is still written) | `truncated_close` |

A peer that closes with unread data makes the operating system send a **reset** (RST), which `tlskit-io` maps to a truncation: exit 5
(`truncated_close`) after the handshake and exit 1 (`closed_during_handshake`) before it. A platform that reports the reset as an I/O
error before the driver can tell gives exit 4 (`io_error`); the test accepts both and prints which it saw (on Windows: 5 and 1).

### `--json`

One JSON object per line on stdout; the human report is not printed, application data is only counted (never written), and
no secret appears. Events: `warning`, `connected`, `chain` (on a failure), `handshake`, `keylog` (a count), `data_sent`,
`data_received`, `closed`; the **last** line is always `{"event":"result","outcome":...,"exit_code":N,"error":...,"alert":...}`
plus `version`, `suite`, `resumed`, `trust`, `certificates`, `bytes_sent`, `bytes_received`, `peer` on a success. The encoder
(`src/json.rs`) escapes `"`, `\`, every control character below U+0020 and U+007F as `\u00XX` (short forms for
`\n \r \t \b \f`) and U+2028/U+2029. `probe` prints one `probe` line per candidate and the result; `listen` prints
`listening`, `handshake`, `connection_failed`; `inspect` and `cert` one object.

### `--keylog PATH` (`src/keylog.rs`)

Appends NSS key-log lines `LABEL <client_random hex> <secret hex>` (file mode 0600 where the platform has modes; an
existing file with access for group or others is narrowed to 0600 first, and nothing is written when that is refused;
on Windows the file has the access rules of its directory). Written right
after the handshake (so the `_0` application secrets are the first generation). The only place the CLI writes a secret.
TLS 1.3: `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`,
`SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`; TLS 1.2: `CLIENT_RANDOM` with the 48-octet main secret. The client random is
read from the first flight the engine queued (the CLI writes that flight itself before handing the socket to the driver).
The secrets come from the engines' redacting `Secrets` view and, for the facade, from two accessors added to the core
(below). A key log that cannot be written is a warning.

### `--session-file PATH` (`src/session.rs`)

A first-party text file, one session, mode 0600 (format in the module documentation; strict parse, 64 KiB limit, secrets
redacted in `Debug` and wiped on drop). It is written as a new file and renamed over the old one, so the permissions and
links of an existing file are not kept; on Windows it has the access rules of its directory. A resumed handshake calls no
Authenticator, so the file records the trust setting (`trust insecure`, or `trust pinned <digest of the set of pins>`,
with `missing-digest-null` after it under that flag) and a session is offered only to a run with the same one; the default
refusal offers none, and a file without the line is not resumed. **The run goes through the facade** (`tls::Client::new_at` over a `MemorySessionStore` filled from the file,
resumption switched on), so the server chooses the version and nothing is decided by the file: a stored TLS 1.2 session meets a TLS
1.3 server with a full handshake and the file then holds a TLS 1.3 ticket, a stored TLS 1.3 ticket meets a TLS 1.2 only server with a
full TLS 1.2 handshake and the file then holds a session, and `--alpn` works on a resumed TLS 1.2 session (the facade's hello carries
it). (Before the second facade pass the CLI drove the engines directly, had no version fallback and refused `--alpn` on TLS 1.2.)
Times are Unix milliseconds in the file; the facade, the store and the driver count in one scale (the monotonic clock plus 2^40 so a
stored age can be subtracted, through a `Biased` wrapper around the engine). A TLS 1.3 ticket is single use, so each run replaces
the file with the new ticket (or removes it when none came or the connection failed after offering it); a TLS 1.2 session is reusable
and is kept when a connection fails for another reason (a pin that does not match another server), dropped when the facade removed it
after a fatal failure of a connection that used it. The file holds one session: a TLS 1.3 connection leaves a ticket, a TLS 1.2 one a
session. Needs `psk_key_exchange_modes` in the offer (a server issues no ticket otherwise; the facade sends it whenever it resumes).

### `listen` and `dtls listen`

`tls13_server`/`tls12_server` with the signers of `tlskit::signer` (RSA key: PSS in TLS 1.3, PKCS#1 v1.5 in TLS 1.2; EC key:
ECDSA). The first record is read to see whether the `ClientHello` offers TLS 1.3 (`supported_versions`), then the matching
engine is built and fed those octets; a client offering nothing the listener serves gets a plaintext fatal
`protocol_version`. Tickets are on by default (a fresh key per run, single-use ledger, session cache for TLS 1.2),
`--no-resume` turns them off. Connections are served one at a time; `--once` exits after the first. The default bind is
127.0.0.1 (`--bind ::1` works; the client target is then `[::1]:PORT`). `--alpn` holds for both TLS versions. Every flag the spec lists (`--alpn`, `--reply`, `--min-version`, `--max-version`, `--suites`, `--groups`, `--no-resume`, `--once`, `--bind`, `--timeout`) reaches the engines and has a test (`commands::listen_command`, `commands::listen_flags_limit_what_is_negotiated`); `--keylog` and `--session-file` are `connect` flags (a server-side key log would need the TLS 1.2 test peer to expose its main secret, which it does not). `dtls listen` serves one association (the sender of the
first datagram), echoes or answers `--reply`, and exits.

The TLS 1.2 and DTLS 1.2 engines and the ticket sealing take a random source that cannot report a failure: it hands out
zeros and raises a flag. Both commands put each engine behind `secrets::Guarded`, so a connection during which the source
failed sends nothing more and is dropped. This is a stopgap; a fallible source in the library is the full fix. The ticket
key of a run is held once (`secrets::TicketSecret`, wiped); each connection makes its own `TicketKey` from it, because
the engines take one by value.

`dtls connect` has no connection to try, so it tries a handshake with each resolved address in turn, each with an equal
share of what is left of `--timeout`, and goes on only when an address gave no answer. `probe` and the TCP commands try
the TCP connections (`src/reach.rs`).

### `probe`

One handshake attempt per candidate, each offering only that candidate, `--timeout` each (default 5 s), `--concurrency 1`
by default (at most 16, threads). Stage 1 offers TLS 1.3 and TLS 1.2 alone (and TLS 1.1 and 1.0 with `--legacy-tls`); for every accepted version stage 2 offers each
suite, each group (secp521r1 from TLS 1.2 on, the ffdhe groups for TLS 1.3 only) and each signature scheme (none for TLS 1.0 and 1.1) alone. EMS is "offered and tolerated" and record versions lenient so a quirk does
not read as a refusal. No certificate is validated. Exit 0 if some version completed, 1 if none, 4 if the server cannot be
reached. "rejected" is a fatal alert or a close; "failed" a local or protocol error; "timeout" no answer.

### `inspect` and `cert`

`inspect` frames records with `record::parse_tls_header` / `parse_dtls_header` and handshake messages with the 4-octet
header (TLS) or `dtls_frag::Fragment` (DTLS), decodes `ClientHello` and `ServerHello` through `tlskit::wire::Reader` with
every extension by name where its layout is known (`server_name`, `supported_groups`, `signature_algorithms`, ALPN,
`supported_versions`, `key_share`, `psk_key_exchange_modes`, `ec_point_formats`, `renegotiation_info`, EMS), certificates
through `tlskit-pki` (display only), alerts, and shows protected records as encrypted (after a `ChangeCipherSpec`, application
data, DTLS epoch above 0). Nothing is decrypted. Input hex or raw (auto: only hex digits and whitespace means hex), at most
16 MiB, never a panic. `cert` accepts PEM (every `CERTIFICATE` block) or one DER certificate.

## Branch `cli-foundation` (2026-12-25): observing, one value, expiry, reaching a server, local lists

The user reference is `docs/cli.md`; this is the design and the evidence. Rows: `ROADMAP.md` M11, the nine rows after the
`probe` one. No change to the core, `tlskit-io` or `tlskit-pki`.

### What was built and where

| File | What |
|---|---|
| `src/reach.rs` | the one place a connection is made: `Target`, `--address`, `--ipv4`, `--ipv6`, resolution, the TCP connection, and the pre-TLS seam |
| `src/observe.rs` | `observe()`: one handshake over a `Reach`, the chain and the negotiated parameters recorded, `close_notify`; it has no payload and no reader of stdin |
| `src/trust.rs` (`Observer`) | the Authenticator of an observation: records, verifies the handshake signature under the leaf key, decides nothing about trust |
| `src/show.rs` | `--show`, `--cert-index`, `--save-chain`: the fields, their rendering, the PEM writer |
| `src/cert.rs` | `cert FILE` (moved from `inspect.rs`, output unchanged) and `cert HOST:PORT` |
| `src/expiry.rs` | `expiry`: the window arithmetic, the work queue, the table and the JSON |
| `src/facts.rs` | `suites`, `groups`, `sigalgs`, `versions` |

### Decisions

* **An observation completes the handshake and then closes.** The alternative, refusing in the Authenticator once the chain is
  seen, ends with a fatal alert that reads as an error in the server's log, and in TLS 1.2 it would stop before the client knew
  whether the server's Finished verifies. Completing costs nothing a client does not do anyway; what makes it safe is that the
  code path has nothing to send: `observe()` takes no payload, and `cert` and `expiry` have no `--send`, no stdin reader, no
  `--pin` and no `--insecure` (a test enumerates the refusals, and a library-built server checks that it received
  `close_notify` and no application data).
* **The signature check stays.** Without it the report could show a certificate the peer merely copied. With it the report
  says: the peer holds this key. That is not trust, and the line says so in words (`that is not trust`).
* **`cert` prints its report on stdout** in both modes, unlike `connect`, whose stdout is the peer's data. For `cert` the
  report is the answer (`tlskit cert host:443 | grep subject` works). `--save-chain -` moves the report to stderr. `expiry`
  prints its table on stdout for the same reason, and since the review of 2026-12-25 so does `probe` (one line stays on
  stderr: the target, the address, and that nothing is validated).
* **File or server by form, not by lookup.** Asking the file system would make the meaning of a command line depend on the
  directory it runs in. A file that is named like `host:443` needs `--file`; on Windows such a name is an alternate data stream
  anyway.
* **`--show` never prints half an answer.** All values are computed before the first is written; a value that does not exist
  is exit 1 and empty stdout. A field with no value (no ALPN) is an empty line, so a script can count lines.
* **`connect --show` is a handshake, not an exchange.** stdout cannot carry both the values and the peer's data, so the
  data is given up: nothing is sent, and what the server sends unasked is dropped. Trust is decided as always.
* **`expiry` codes 6 and 7 are new numbers**, not 1 and 4, so that a wrapper can tell "expiring" from every failure of the
  tool itself, and 6 wins over 7. An unreadable certificate anywhere in the chain makes the target `unchecked`: fail closed.
* **`probe` has no `--show`.** Its answer is a set of outcomes per category.
* **`--address` is an address, never a name**, and is refused with several `expiry` targets: "the certificate of every one of
  these names, asked of one machine" is a possible reading, but a wrong guess here sends handshakes to the wrong place.
* **A name's addresses are tried in turn** (at most 8, all within `--timeout`). Before, only the first was used, so a name
  with an unreachable first address failed.
* **The wall clock** is `common::now_unix_ms()` (`SystemTime`), the one the session file already used. `tlskit-io` has a
  monotonic clock only (`clock::MonotonicClock`), which cannot date a certificate; adding a wall clock there is the owner's call.
* **The lists of `facts.rs` are derived.** The candidates for suites are the tool's name table (there is no name table for
  suites in the library), for groups and schemes the code points the library names. Each candidate is listed only for the
  versions the library accepts it with. The test that offers all 65536 values found, on its first run, that
  `TLS_RSA_WITH_AES_128_GCM_SHA256` (0x009c) and `TLS_RSA_WITH_AES_256_GCM_SHA384` (0x009d) were in the table of suites "the
  crate does not implement": the TLS 1.2 engine implements both behind `allow_rsa_key_transport`. They moved to the
  implemented table (IANA names checked, `docs/sources.md`). `--suites` now knows them by name and the offer is refused as for
  the two CBC ones, because the tool never sets that flag.
* **Escaping.** x509kit already writes C0 controls of a name as `\1B`; it lets U+202E through. `names::safe_text` is applied in
  `CertDisplay::lines()` (so `connect`'s report gains it too) and to every `--show` value; the JSON encoder now also escapes
  C1 controls and the bidirectional formatting characters (`tests/audit.rs::json_escapes_what_must_be_escaped_and_nothing_else`
  pinned U+202A as unescaped; that assertion was changed with this decision and now pins the neighbours instead).

### The pre-TLS seam

`Reach::open(timeout)` is the only call that makes a TCP connection in `connect`, `cert`, `expiry` and `probe` (`probe` uses
`open` once and `open_at` for each attempt, to the address the first one chose). Between `TcpStream::connect_timeout` and the
return it runs `Reach::steps`, a `Vec<Box<dyn PreTls>>`:

    pub trait PreTls: Send + Sync {
        fn name(&self) -> &'static str;
        fn run(&self, stream: &mut TcpStream, target: &Target, deadline: Instant) -> Result<(), Failure>;
    }

* The steps run in order; one `Err` drops the connection and is the command's failure (its `code` and `kind` are the step's).
* All steps share one allowance of `--timeout`, counted from the connection; socket timeouts are cleared afterwards.
* `target` is the server the handshake is for. `Reach::dial`, `None` today, is where the TCP connection goes instead (a
  proxy); `--address` and the family flags apply to whichever is dialled. A tunnel step and an upgrade step then compose as
  `steps = [tunnel, upgrade]`.
* A step must read with `reach::read_line(stream, max, deadline)`: one octet at a time, so the octets after the line stay in
  the socket for the TLS driver; at most `max` octets (more is exit 1, `protocol_error`, and what was read is never echoed);
  the deadline is exit 4, `timeout`. `reach::write_all` is the bounded write.
* The names of the steps that ran are `Reached::pre_tls`, shown as `before TLS` by `cert` and as the `pre_tls` array of
  the `connected` event of `connect` and `cert`.
* What a later branch adds: a flag, a `PreTls` implementation, and one `reach.steps.push(...)` (plus `reach.dial` for a
  proxy) after `Reach::from_args`. `dtls connect` uses `Reach::candidates()` only: UDP has no stream to run a step on.

The steps are `--proxy` and `--starttls` (branch `cli-starttls-proxy`, `docs/notes/cli-starttls-proxy.md`); `Reach::from_args`
adds them. The seam itself is tested with steps written in the test (`tests/observe.rs`): an upgrade-like exchange whose
answer arrives in one segment with the octets that follow it, a refusal, an endless line, silence, an early close, and an
observation that goes through a step.

### Tests (`tlskit-cli/tests/observe.rs` 21, `expiry.rs` 8, `facts.rs` 7)

Peers: `tlskit listen` on 127.0.0.1, TLS 1.3 servers built in the test from `tlskit::tls13_server` (to see what the client
did after the handshake, and to sign with a key that is not the certificate's), and scripted sockets. **No third-party peer.**
The fixtures are valid until 2036 (`leaf.crt.pem` until 2027-12-04): the tests that depend on the wall clock use windows of
one day and of a hundred years, and the chain test holds from 2026 until 2031.

### Mutation checks (2026-12-25, one at a time, each restored; `cargo test -p tlskit-cli --test <file> <filter>`)

| Mutant | Caught by |
|---|---|
| `observe`: no `close_notify` after the handshake | `observe::cert_of_a_server_observes_the_chain_trusts_nothing_and_sends_no_data` |
| `trust::Observer`: a signature that fails is accepted | `observe::cert_of_a_server_reports_a_handshake_signature_that_does_not_verify` |
| `connect`: `--show` still sends standard input | `observe::connect_show_prints_values_of_a_trusted_server_and_exchanges_no_data` (not caught at first: the test only looked at stdout; it now asks the server what arrived) |
| `reach`: the family filter ignored | `observe::ipv4_and_ipv6_restrict_the_addresses_and_bad_combinations_are_usage_errors` |
| `reach`: `--address` ignored | `observe::address_says_where_to_connect_and_the_name_stays_for_sni_and_the_report` |
| `reach::read_line`: no length bound | `observe::a_pre_tls_step_that_fails_ends_the_run_and_hostile_lines_are_bounded` |
| `reach`: the steps skipped | both `a_pre_tls_step_*` tests |
| `probe`: the attempts ignore `--address` | `observe::probe_and_dtls_connect_take_the_same_reach_flags` |
| `expiry::classify`: `<=` to `<` at the end of the window | `expiry::the_window_is_closed_at_both_ends` |
| `expiry`: as many workers as targets | `expiry::concurrency_bounds_the_connections_in_flight` |
| `expiry`: unchecked wins over expiring | `expiry::the_exit_code_says_expiring_or_unchecked_and_the_table_says_which_target` |
| `expiry`: only the leaf decides the status | `expiry::the_chain_is_checked_beyond_the_leaf` |
| `expiry`: `--address` allowed with several targets | `expiry::usage_errors_are_found_before_any_connection` |
| `args`: the open-ended positional takes none | `expiry::targets_come_from_arguments_and_from_a_file_in_order` |
| `facts`: `secp384r1` not marked default | `facts::the_group_list_is_exactly_what_the_engines_accept` |
| `names::SUITES`: one name removed | `facts::the_suite_list_is_exactly_what_the_engines_accept` (and, unplanned, the two missing RSA GCM names) |
| `facts`: the legacy signature label not a candidate | `facts::the_sigalg_list_is_exactly_what_the_verifier_admits` |
| `facts`: TLS 1.0 and 1.1 shown as default | `facts::the_version_list_is_what_the_library_builds` |
| `show`: the values in reverse order | `observe::show_prints_bare_values_one_per_line_in_the_order_asked` |
| `show::days_left`: division that truncates toward zero | `observe::show_expiry_is_the_whole_days_left_by_the_wall_clock` |
| `show`: `--cert-index` ignored | `observe::cert_index_selects_the_certificate_of_the_chain` |
| `show`: `--save-chain` writes the leaf only | `observe::save_chain_writes_the_presented_chain_as_pem` |
| `cert`: `--file` ignored | `observe::the_form_of_the_argument_decides_between_a_file_and_a_server` |
| `names::safe_text`: nothing escaped | `observe::a_hostile_name_in_a_certificate_stays_one_harmless_line` |

### Not built

* No STARTTLS and no proxy in this branch: only the seam. They are built in the branch `cli-starttls-proxy`
  (`docs/notes/cli-starttls-proxy.md`).
* `expiry` cannot evaluate at another time than now (no `--at`).
* `cert FILE --json` is still one object with no `result` line (unchanged, a test parses stdout as one object).
* The list of bidirectional formatting characters is from memory, unverified (`docs/sources.md`).

## Branch `cli-handshake-detail` (2026-12-25): the handshake detail

`connect` and `cert HOST:PORT` also print what the server sent beyond the negotiated parameters: its extensions by name and code
point, the stapled OCSP response (octets only, marked not decoded and not verified), signed certificate timestamps (decoded, marked
not verified), a request for a client certificate, `supported_groups`, a HelloRetryRequest, session ticket facts and the order of
the chain by name. `cert HOST:PORT` asks for the staple and the timestamps by default. The reading record, the decisions, the core
accessors that were added and the mutation table are in `docs/notes/cli-handshake-detail.md`; the code is `src/detail.rs` and
`src/sct.rs`, the tests `tests/detail.rs` (10, and 2 ignored stubs of open rows).

## Branch `cli-features` (2026-12-25): the features together

The branches `cli-starttls-proxy`, `cli-handshake-detail`, `cli-diff` and `cli-trust-roots` were built side by side on
`cli-foundation` and merged in that order. This section is what the merge added so that they are one tool.

**What had to change.**

* `diff` had no `--starttls` and no `--proxy`: the flags are in its table now, and `Reach::from_args` applies them, as for
  every other command. `--all-addresses` refuses `--proxy` (exit 2): the address it puts on the reach is the address the TCP
  connection goes to, which under a proxy is the proxy's.
* `diff` and `cert HOST:PORT` did not make the same offer. `cert` (after `cli-handshake-detail`) asks for the stapled OCSP
  response and for timestamps by default; `diff` did not. A server that staples therefore differed, in `ocsp`, from the
  observation `cert --json` had saved of it, which is the documented way to make a baseline. The offer is now one function,
  `observe::looking`, with the flags `--no-ocsp` and `--no-sct` (`observe::looking_flags`) on both commands. `expiry` is
  left as it was: it shows neither, so it asks for neither unless told.
* The result line. `probe`, `inspect`, `listen`, `dtls listen`, the four lists and the usage error of the parser wrote a
  line of their own make, without `alert`; `inspect` said `error` for a usage error. All go through
  `common::result_json` now. `listen`, `dtls listen` and `inspect` keep the word `error` for their other failures
  (`tests/audit.rs` pins it for a port in use).
* `--sni` had two help texts (`probe` and the rest); it has one.
* `docs/cli.md` opens with the common tasks, has one exit-code table that includes `diff` and `roots`, and no longer says
  that nothing is spoken before the handshake.

**What did not have to change**, and is now tested: `cert`, `expiry` and `probe` through a tunnel and an upgrade; the
handshake detail, `--show` and `--save-chain` after a pre-TLS step; `tlskit roots` and `diff --against` reading a chain
saved that way; `connect --roots` refused before the proxy is connected.

**Tests.** `tests/compose.rs` (7: flags, fields, result lines, the examples of the reference and of `help` parsed by the
real parser, the common tasks), four tests at the end of `tests/pretls.rs` (they need its fakes) and one at the end of
`tests/diff.rs` (a listener with `--ocsp-file`). The peers are `tlskit listen` and the fakes of `tests/pretls.rs`; **no
third-party server or proxy was used or is claimed.**

**Mutations** (2026-12-25, one at a time, each restored, all caught):

| Mutation | Caught by |
|---|---|
| `diff` does not take the offer of `cert`; `looking` ignores `--no-ocsp`; does not ask for timestamps; takes `--ocsp` with `--no-ocsp` | `diff::a_baseline_cert_saved_matches_a_server_that_staples_because_diff_asks_as_cert_does` |
| `diff --all-addresses` takes `--proxy` | `pretls::diff_of_every_address_takes_the_upgrade_and_refuses_a_proxy` |
| `diff` has no `--starttls` and `--proxy` | `pretls::diff_compares_servers_through_the_upgrade_and_the_tunnel`; `compose::every_command_that_connects_takes_the_same_reach_and_pre_tls_flags` |
| `connect` ignores `--roots`; `--insecure` excuses `--roots` | `pretls::roots_beside_a_tunnel_and_an_upgrade_are_refused_before_any_connection` |
| the usage line of the parser, the failure line of `probe`, the line of the lists without `alert`; `inspect` says `error` for a usage error | `compose::the_result_line_starts_with_the_same_members_in_every_command` |
| `probe` words `--sni` its own way; `--ipv4` of `expiry` takes a value | `compose::a_flag_means_the_same_in_every_command_that_has_it` |
| `diff` compares a field `--show` does not have | `compose::the_fields_diff_compares_are_fields_show_prints` |
| a `help` example the parser refuses; a reference example the parser refuses | `compose::every_example_of_the_reference_and_of_help_is_a_command_line_the_parser_takes` |
| the common tasks lose the proxy example; are not the first section | `compose::the_reference_opens_with_the_common_tasks_and_each_is_one_command` |
| `cert` drops the detail when a step ran before the handshake | `pretls::cert_through_an_upgrade_gives_the_detail_one_value_and_a_chain_that_roots_and_diff_read` |

**Left as they are, for the owner.** `--legacy-tls` takes a version on `connect`, `cert`, `expiry` and `diff` and is a
switch on `probe` (the test lists it as the one flag with two shapes). `cert` and `connect` still print the foundation's
`ocsp [0] N octets` line beside the `OCSP staple` line of the detail block. `expiry` and `diff` print no line and no event
for what `--starttls` or `--proxy` learned (they do print the warning for `--proxy-auth-file`). `cert FILE --json` ends
with a result line since the review of 2026-12-25. The exit of `listen`, `dtls listen`
and `inspect` for a failure that is not usage is still the word `error`, where the other commands say `io_error`.

**Review of 2026-12-25 (three reviewers), what changed outside the pre-TLS steps** (those are in
`cli-starttls-proxy.md`): `expiry` prints a `NOT TRUSTED` line, names the target and the line of `--targets-file` in a
usage error with the text escaped, skips a byte order mark and lost `--ocsp` and `--sct`; an IP literal of the excluded
family is a usage error found in `Reach::from_args` for every command; a row without a connection has the four address
members as `null`; `cert HOST:PORT --save PATH` writes the observation and a UTF-16 baseline is refused by name;
`cert FILE --json` has a result line; the saved-file reader keeps the names of an object in a set; `probe` prints its
table on stdout and its JSON has the address members; `diff::run_with` lets a test hand `--all-addresses` two
addresses; a directory of roots with a pipe, socket or device in it fails without opening it; the reference says which
commands take `--quiet`. Mutants tried, each alone and each caught by the test named in the `ROADMAP.md` rows of this
review: the family check left to connect time (seen by `expiry` and by `diff`); the target text, the port text and the
file's target echoed raw; the byte order mark kept; lines counted from zero; no `NOT TRUSTED` line; the address
members left out of a row without a peer (both commands); `--ocsp` and `--sct` kept on `expiry`; a repeated member name
found by scanning the members (45 s instead of under one); UTF-16 not named; `--save` taken for a file argument, written
without its line end, `--save -` accepted; no result line for `cert FILE --json`; the probe table on stderr; stapled
attempts not counted as accepted; the probe result without `address` and `port`, its `connected` without `pre_tls`;
`--all-addresses` dropping the port of an address, and dialling the first address for every job; the `--quiet` help of
`expiry` left as the handshake-report one. **Not run here:** the roots test for a directory entry that is no file is
`#[cfg(unix)]` (it binds a Unix socket and makes a FIFO), and this review ran on Windows; the change is three lines and
the same rule the path of a source already had.

## Core changes (the core stays unchanged except for these accessors; the second facade pass added more, see `tls-facade2.md`)

| Change | Why |
|---|---|
| `tls12::Handshake::main_secret() -> Option<&[u8]>` | the TLS 1.2 key-log line; no accessor existed |
| `tls::Client::tls13_secrets()` and `tls::Client::tls12_main_secret()` | the facade hid its engine, so a key log was impossible through it |
| `resume::Ticket13::from_parts`, `age_add()`, `received_at_ms()` | a TLS 1.3 ticket could not be written to a file and read back: `ticket_age_add` was private and there was no constructor from stored parts |

Missing and **not** added (owner decisions) in the first pass, built in the second (`tls-facade2.md`): the negotiated group, the
facade's resumption, ALPN with a resumed TLS 1.2 session.

## Sources read (2026-12-04)

* NSS key-log format: `draft-ietf-tls-keylogfile-02` (https://www.ietf.org/archive/id/draft-ietf-tls-keylogfile-02.txt, through WebFetch).
  The Mozilla page `firefox-source-docs.mozilla.org/security/nss/legacy/key_log_format/index.html` returned 404; the Wireshark
  wiki page `wiki.wireshark.org/TLS` only points at the same draft and names no labels. The labels above are the draft's;
  "verified against Wireshark's documented labels" is therefore **not** done: Wireshark's own documentation was not read.
* RFC 9846 Appendix B.3 through `rfc_read` (`RFC9846§B.3`): `HandshakeType`, `ExtensionType`, `SignatureScheme`, `NamedGroup`
  code points and the `ClientHello`/`ServerHello` layouts used by `names.rs` and `hello.rs`. The TLS 1.2 handshake type
  names (`server_key_exchange`, `server_hello_done`, `client_key_exchange`, `hello_verify_request`) are those that appendix
  gives its reserved code points.
* **Not read:** the extension code point 35 (`session_ticket`) is not in `names.rs` (shown as `unknown_extension(35)`); cipher
  suite names are those of `tlskit`'s own constants; `ChangeCipherSpec` semantics follow `record.rs`; DTLS handshake framing
  is `dtls_frag.rs` (RFC 6347 as read by the DTLS work); the DTLS `HelloVerifyRequest` body is not decoded.

## Interop (one-off manual checks on loopback, outside the test suite; nothing here is run by `cargo test`)

2026-12-04, Windows, Git for Windows `openssl.exe` 3.5.6 (`C:\Program Files\Git\usr\bin`) and Python 3.14 `ssl` (OpenSSL 3.0.18),
fixtures `tlskit-cli/tests/data` (P-256, P-384, RSA-2048 self-signed leaves), `target/debug/tlskit`:

| Check | Result |
|---|---|
| `tlskit connect --insecure` to `openssl s_server -tls1_3` and `-tls1_2`, P-256 and RSA | data reversed by `-rev` and returned; signatures verified (ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256 in both versions) |
| `openssl s_client -tls1_3`/`-tls1_2` to `tlskit listen`, P-256, P-384, RSA | handshake and echo; OpenSSL reports the signature types ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256 (1.3), rsa_pkcs1_sha256 (1.2) |
| `tlskit connect` to a Python `ssl` server, P-256/P-384/RSA, 1.3/1.2 | worked; exit 5 because that script never sent `close_notify` (correct); the first run of P-384 with TLS 1.2 failed with `illegal_parameter`: the `sigverify` policy point above, fixed in the CLI |
| Python `ssl` client to `tlskit listen`, 3 keys, 1.3/1.2 | echo, versions and suites as expected |
| `--session-file` against `openssl s_server -naccept 2`, TLS 1.3 and TLS 1.2 | second run `resumed yes` in both |
| `tlskit dtls connect --mtu 400` to `openssl s_server -dtls1_2` | handshake and data (the server printed `hello`); the client then timed out waiting for a reply the server never sends (s_server needs an open stdin: with stdin at EOF it exits at once) |
| `openssl s_client -dtls1_2` to `tlskit dtls listen` | handshake (through the cookie exchange) and echo |

These show agreement with one other implementation each, not conformance; a test peer is not hardened and `--insecure`
runs checked nothing about trust. The fixtures were produced by the `tlskit-pki` work (see its notes).

## Tests (`tlskit-cli/tests/`)

`commands.rs` (11), `policy.rs` (5), `session.rs` (3), `formats.rs` (8), run the built binary (`CARGO_BIN_EXE_tlskit`) against
`tlskit listen` on 127.0.0.1 and the library directly. `support/mod.rs` has the listener harness and a tiny JSON parser that is
not the encoder. The `keylog` test puts a relay between the client and the listener to compare the key-log random with the
`ClientHello.random` on the wire. The `inspect` tests capture flights from the engines' `take_output`. The hostile sweep runs
every prefix and three single-octet changes of a real hello in both framings, 3000 random buffers, and handshake messages
with lying lengths.

## Mutation checks

2026-12-04, one mutant at a time, `CARGO_TARGET_DIR=D:/temp/claude/mut-cli`, 120 s cap per run, each reverted with `git checkout`.

| Mutant | Caught by |
|---|---|
| `trust`: the pin comparison always true | `policy::pin_trust` |
| `certs`: a signature failure treated as verified | `policy::pin_trust` (the p256 certificate with a p384 key) |
| `connect`: the `--insecure` warning demoted to the report | `policy::insecure_flag` |
| `connect`: the per-certificate fingerprint warning off | `policy::insecure_flag` |
| `keylog`: client and server application labels swapped | `commands::keylog_command` |
| `keylog`: the random read one octet late | `commands::keylog_command` (the relay compares it with the wire) |
| `tls12::Handshake::main_secret` always `None` | `commands::keylog_command` |
| `tls::Client::tls13_secrets` always `None`; `tls12_main_secret` always `None` | `commands::keylog_command` |
| `json`: control-character threshold one too low; U+2028 not escaped | `formats::json_encoder_escapes_strictly` |
| `args`: repeated flags allowed | `formats::parser_accepts_both_value_forms_and_rejects_the_rest` |
| `common`: truncated close classified as exit 1 | `policy::exit_codes` |
| `session`: unknown keys accepted | `formats::session_file_round_trips_and_is_strict` |
| `connect`: the stored `age_add` written as 0 | `session::session_resumption_tls13_and_tls12` |
| `resume::Ticket13::from_parts`: `age_add` dropped; lifetime not clamped | `resume::ticket13_from_parts_rebuilds_the_ticket_the_accessors_describe` |
| `inspect`: warning level shown as fatal | `commands::inspect_command` (survived until the warning-level alert was added to the test) |
| `probe`: an alert counted as accepted | `commands::probe_command` |
| `listen`: `--reply` ignored | `commands::listen_command` |
| `dtls listen`: `--mtu` not applied | `commands::dtls_command` (after the relay that measures datagram sizes was added; the first version could not see it) |
| `connect`: a key-log line added to the report | `policy::no_secret_reaches_stdout_or_stderr` |

Not mutation-checked: the Windows-only and Unix-only file-mode code (0600 is not set on Windows; the Unix branch was not
compiled here), `listen --alpn`, `--record-versions`, `--ems`, `--sigalgs`, and the `probe --concurrency` threading beyond
the two-worker run. The second pass exercised the `ConnectionReset`-as-truncation path (`commands::a_reset_is_a_truncation_not_a_clean_close`) and IPv6
targets (`commands::connect_over_ipv6_loopback`, `formats::host_and_port_split_with_brackets_for_ipv6`).
