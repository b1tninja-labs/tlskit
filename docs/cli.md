# The `tlskit` command line

Reference for the binary `tlskit` (package `tlskit-cli`, `cargo build --workspace` or `cargo run -p tlskit-cli --
<args>`). The design, the evidence and the manual interop runs are `docs/notes/cli.md`; `tlskit help <command>` prints
the flags of one command with its exit codes and examples (the same text as `<command> --help`).

`std` only, no argument-parsing crate, **no interactive prompt anywhere**. Long flags only (`--flag value` or
`--flag=value`), `--` ends the flags, an unknown or repeated flag, a missing value or a wrong number of positional arguments
is a usage error (exit 2). The human report goes to stderr, data to stdout; with `--json` stdout carries one JSON object
per line and nothing else.

| Command | What |
|---|---|
| `tlskit connect HOST:PORT` | TLS 1.3 and 1.2 client: report, then data from stdin to the peer and the reply to stdout |
| `tlskit listen PORT` (alias `serve`) | the crate's test-peer server, **lab use only, not hardened** |
| `tlskit dtls connect HOST:PORT`, `tlskit dtls listen PORT` | DTLS 1.2 client and test-peer server over UDP |
| `tlskit probe HOST:PORT` | which versions, suites, groups and signature schemes a server accepts |
| `tlskit inspect FILE\|-` | decode a captured TLS record stream or DTLS datagrams (nothing is decrypted) |
| `tlskit cert FILE\|-` | display-only summary and fingerprints of a PEM or DER certificate |
| `tlskit cert HOST:PORT` | the chain a server presents, with the negotiated version, suite and group: **an observation, nothing is trusted** |
| `tlskit expiry HOST:PORT...` | when the certificates of some servers expire, as a table, with an exit code for a scheduled job |
| `tlskit roots PATH...` | the trust anchors a PEM bundle, a directory or the system holds, read and checked: **a list, nothing is validated** |
| `tlskit suites`, `groups`, `sigalgs`, `versions` | what this build supports: code point, name, versions, whether it is in the default offer and why not (no network) |
| `tlskit help [COMMAND]`, `--help`, `--version` | help; the version is the package version (no commit hash: that needs a build script) |

## Exit codes

| Code | `connect`, `dtls connect` | `listen`, `dtls listen` | `probe` | `inspect`, `cert` |
|---|---|---|---|---|
| 0 | ok | served; with `--once` the connection succeeded | some handshake succeeded | ok |
| 1 | handshake or peer failure (alert received or sent, protocol error, closed during the handshake, a signature that does not verify) | the connection failed (with `--once`) | no handshake succeeded | `inspect`: the input could not be decoded; `cert`: it is not a certificate |
| 2 | usage | usage (a bad flag, a missing or unreadable `--cert` or `--key`, an encrypted key) | usage | usage |
| 3 | trust failure (the chain is not pinned and not `--insecure`) | | | |
| 4 | I/O error or timeout, also nothing listens, also more than `--max-receive` octets | cannot bind, I/O error | the server cannot be reached | the input could not be read |
| 5 | the peer ended the transport without `close_notify` after the handshake (what arrived is still written) | | | |

With `--json` the last line is `{"event":"result","outcome":...,"exit_code":N,...}`; `outcome` is one of `ok`,
`alert_received`, `protocol_error`, `closed_during_handshake`, `usage`, `trust_failure`, `io_error`, `timeout`,
`truncated_close`, and from the commands below `signature_failed`, `output_failed`, `expiring` and `unchecked`.

| Code | `cert HOST:PORT` | `expiry` | `suites`, `groups`, `sigalgs`, `versions` |
|---|---|---|---|
| 0 | the server was observed, whatever it presented | every certificate of every target is valid for longer than `--within` | ok |
| 1 | the handshake failed, or its signature does not verify under the leaf key (`signature_failed`), or a `--show` value does not exist or `--save-chain` could not write (`output_failed`) | | |
| 2 | usage | usage (found before any connection is made) | usage |
| 4 | the server could not be reached, or timed out | | |
| 6 | | some certificate has expired, expires within `--within`, or is not valid yet | |
| 7 | | none of that, but some target could not be checked: not reached, handshake failed, a certificate that cannot be read | |

`roots` exits 0 when every source loaded and every entry is a certificate, 1 when a source is empty, too large or holds
something else, 2 for usage (and for `--system-roots` on a platform without a documented location), 4 when a source does not
exist or cannot be read; its `outcome` words are in the section on trust anchors below.

`cert` has no exit 3: it makes no trust decision, so it cannot fail one. `expiry` reports a target's own failure in its row
and never exits 1 or 4 for it; 6 wins over 7, because an expiring certificate is a definite answer.

## Reaching the server: `--address`, `--ipv4`, `--ipv6`

Every command that connects (`connect`, `cert`, `expiry`, `probe`, `dtls connect`) takes the same three flags.

```text
tlskit connect example.org:443 --pin spki-sha256:<hex> --address 192.0.2.7
tlskit cert example.org:443 --address [2001:db8::7]:8443
tlskit probe example.org:443 --ipv4
```

* `--address IP[:PORT]` connects to that address. The host of the target stays the **name**: it is what `server_name` carries
  and what the report shows. This is how to ask one machine behind a load balancer, or a server that DNS does not point at
  yet, for the certificate it would give `example.org`. The value is an IP address, never a name (`1.2.3.4`, `1.2.3.4:443`,
  `::1`, `[::1]:443`); without a port it takes the target's. `--sni` still overrides the name.
* `--ipv4` and `--ipv6` use only the addresses of that family. They exclude each other, and an address or a target literal of
  the other family is a usage error.
* Without `--address` the name's addresses are tried in the resolver's order (at most 8) until one accepts the connection or
  `--timeout` has passed. `dtls connect` uses the first: UDP has no connection to try.

The report says which address was used and where it came from: `(peer 192.0.2.7:443, given with --address)`, or `resolved from
the name`, or `given as the target`. In `--json` the `connected` event and the `result` carry `peer` (`IP:PORT`), `address`,
`port` and `address_source` (`--address`, `resolved` or `literal`); `connected` also has `name`, and `pre_tls`, the
exchanges that ran on the connection before the handshake (always empty today).

## `cert HOST:PORT`: looking at a server

```text
tlskit cert example.org:443
tlskit cert example.org:443 --json
tlskit cert example.org:443 --save-chain chain.pem
tlskit cert example.org:443 --save-chain - > chain.pem
```

One handshake, then `close_notify`. **No application data is sent and none is read**: the command has no flag that sends
(`--send` is an unknown flag here) and it never reads standard input. **Nothing is trusted**: the chain is not validated, no
name is compared, nothing is pinned, and the first line of the report says so. There is no `--pin` and no `--insecure`,
because there is no decision for them to change. `tlskit connect` is the command that decides trust.

One thing is checked, because it says whether the report is about this server at all: the handshake signature under the leaf
certificate's key. When it does not verify, the command exits 1 (`signature_failed`) and still shows the chain that was
presented. A leaf whose key the tool cannot read is reported as `NOT verified`, with the reason.

The report goes to **stdout** (as for a file: the report is what you asked for): the address, the `NOT TRUSTED` line,
`version`, `suite`, `group`, `signature`, `alpn`, `sni`, then every certificate with subject, issuer, validity, key, signature
algorithm, serial, names, the SHA-256 fingerprints of the certificate and of its public key, and the two `--pin` texts.
`--json` writes `connected`, `observation` and `result`; `observation` has `trust: "none"`, the fields of the `handshake`
event of `connect` (`version`, `suite`, `suite_id`, `group`, `group_id`, `signature_scheme`, `signature`, `alpn`, `sni`,
`ocsp`, `connect_ms`, `handshake_ms`) and the `chain`, whose entries now also carry `not_before_unix` and `not_after_unix`.

The offer is the default one plus `ecdsa_secp521r1_sha512` and `rsa_pss_pss_sha256/384/512`, so that a server with such a key
can be looked at; the flags of `connect` that shape the hello (`--sni`, `--alpn`, `--min-version`, `--max-version`,
`--legacy-tls`, `--suites`, `--groups`, `--sigalgs`, `--ocsp`, `--timeout`) work here too.

**A file or a server?** The form of the argument decides, and the file system is not asked: `-` is standard input; an argument
that reads as `HOST:PORT` (a host of letters, digits, `-`, `.` and `_`, or a bracketed IPv6 address, and a port from 1 to 65535)
is a server; everything else is a file, so `chain.pem`, `C:\certs\a.pem` and `./a:443` are files. For a file whose name reads
as `HOST:PORT`, say `--file`. A name without a port is a file (`tlskit cert example.org` says so and shows the server form).

## One value for a script: `--show`, `--cert-index`, `--save-chain`

```text
tlskit cert example.org:443 --show expiry                    # 61
tlskit cert example.org:443 --show not-after,spki-pin
tlskit cert chain.pem --show fingerprint --cert-index 1
tlskit connect example.org:443 --pin spki-sha256:<hex> --show version,suite,alpn
```

`--show FIELD[,FIELD]` prints only those values on stdout, one per line, in the order asked, with no label. On `cert` (a file
or a server) and on `connect`.

| Field | Value |
|---|---|
| `fingerprint`, `spki-fingerprint` | SHA-256 of the certificate, and of its `subjectPublicKeyInfo`: 64 hex digits |
| `pin`, `spki-pin` | the texts `--pin` takes: `sha256:<hex>` and `spki-sha256:<hex>` |
| `subject`, `issuer`, `serial`, `key` | as in the report |
| `not-before`, `not-after` | the validity period, `2036-12-01T20:28:36Z` |
| `expiry` | whole days left until `not-after`, rounded down: 0 on the last day, negative once it has passed |
| `sans` | the DNS names and IP addresses of the subject alternative name, comma separated |
| `chain-length` | how many certificates were presented (or the file holds) |
| `version`, `suite`, `group`, `sigalg`, `alpn`, `address` | of the connection: `TLS 1.3`, `TLS_AES_128_GCM_SHA256`, `x25519`, `ecdsa_secp256r1_sha256`, the protocol, `IP:PORT` |

* The certificate fields are about the leaf; `--cert-index N` picks another certificate of the chain (0 is the leaf).
* A field that has no value on this connection (no ALPN protocol was chosen) is an **empty line**, so line N is always field N.
* A value that cannot be computed is an error, exit 1, with **nothing** on stdout: an index past the end of the chain, a
  certificate that does not parse. A script never reads half an answer.
* An unknown field, a field named twice, a connection field for a file, `--show` with `--json`, and `--cert-index` without
  `--show` are usage errors (exit 2); the message for an unknown field lists the valid ones.
* On `cert HOST:PORT` the `NOT TRUSTED` line goes to stderr beside the values (`--quiet` drops it).
* On `connect` the trust decision is made first: a server that is not pinned exits 3 and prints no value. `connect --show`
  **exchanges no data**: standard input is not read, `--send`, `--send-file` and `--session-file` are refused, and whatever the
  server sends unasked is counted and dropped, because stdout belongs to the values.
* `probe` has no `--show`: its answer is a set per category, not one value. `expiry` has its own table.

`--save-chain PATH` writes the chain as it was presented, leaf first, one `CERTIFICATE` block each (RFC 7468). `--save-chain -`
writes it to stdout where nothing else is written there: on `cert` without `--show` and `--json` (the report then moves to
stderr); on `connect` it is refused, because stdout carries the peer's data. `connect --save-chain PATH` saves the chain of the
server it accepted.

Every value that came from a certificate is made safe before it is printed: control characters and the bidirectional
formatting characters appear as `\u{202e}`, so a name cannot start a line of its own or drive the terminal. JSON strings
escape the same characters as `\u202e`.

## `expiry`

```text
tlskit expiry example.org:443
tlskit expiry a.example:443 b.example:8443 --within 14d
tlskit expiry --targets-file hosts.txt --within 12h --json --concurrency 16
```

```text
TARGET            STATUS         LEAF EXPIRES            DAYS  FIRST IN CHAIN               DAYS  ADDRESS
a.example:443     ok             2027-03-01T12:00:00Z      66  [0] 2027-03-01T12:00:00Z       66  192.0.2.7:443
b.example:8443    expiring       2027-01-02T00:00:00Z       7  [0] 2027-01-02T00:00:00Z        7  192.0.2.9:8443
c.example:443     unchecked      cannot connect to 192.0.2.11:443: ...
```

Each target is observed as `cert HOST:PORT` observes it: one handshake, no application data, **nothing trusted or
validated**. The dates are read as they stand in the certificates and compared with this machine's clock; this is arithmetic
for a reminder, not certificate validation.

* `--within DURATION`: a whole number and a unit, `s`, `m`, `h`, `d` or `w` (`90s`, `30m`, `12h`, `30d`, `4w`); default `30d`,
  at most 100 years. A certificate whose `notAfter` is within the window counts as `expiring`; exactly the window away is within.
* The status of a target is the worst of its chain: `ok`, `expiring`, `not_yet_valid` (`notBefore` is in the future),
  `expired`. `LEAF EXPIRES` is the leaf; `FIRST IN CHAIN` is the certificate that ends first, with its index, so an
  intermediate that expires before the leaf is seen.
* `unchecked` is a target that could not be checked, with the reason in its row: it could not be reached, the handshake
  failed, or a certificate of the chain could not be read (a chain with an unreadable certificate is not called good).
* Targets are arguments, and lines of `--targets-file PATH` (blank lines and `#` lines skipped, `-` is stdin; at most 1 MiB and
  10,000 targets in all). Rows come out in the order given.
* `--concurrency N` targets are checked at once (default 8, at most 64); `--timeout SECONDS` (10) bounds each one.
* `--address` and `--sni` are about one server and need exactly one target; `--ipv4` and `--ipv6` apply to all.
* The table is on stdout, the summary line of a non-zero exit on stderr. `--json` writes one `expiry` object per target
  (`target`, `status`, `peer`, `address`, `address_source`, `leaf`, `soonest`, `chain`, `error`, `error_kind`; each
  certificate has `index`, `subject`, `not_before`, `not_after`, `not_after_unix`, `days_left`, `status`) and a `result` with
  `targets`, `ok`, `expiring`, `unchecked`, `within_seconds` and `now_unix`.

Exit 0 when everything is `ok`, 6 when some target is not, 7 when nothing is expiring but some target is `unchecked`:

```text
tlskit expiry --targets-file hosts.txt --within 21d --quiet || notify "certificates: exit $?"
```

## `suites`, `groups`, `sigalgs`, `versions`

```text
tlskit suites
tlskit groups --json
tlskit sigalgs
tlskit versions
```

What this build can negotiate, with no network: `CODE` (the IANA code point; for a version the value of the wire's version
field), `NAME`, `VERSIONS` (for `versions`: the commands that speak it), `DEFAULT` (whether the default offer of this tool
includes it) and for everything else a `NOTE` that starts with its class and says how to ask for it:

| Class | Meaning |
|---|---|
| `legacy` | for TLS 1.0 and 1.1 peers (RFC 8996: those versions MUST NOT be used): the CBC-SHA suites and the versions themselves need `--legacy-tls` |
| `post-quantum` | the ML-KEM groups and the ML-DSA schemes, TLS 1.3 only; named with `--groups` or `--sigalgs` |
| `opt-in` | implemented, not offered unless `--suites`, `--groups` or `--sigalgs` names it |
| `library` | in the library, with no flag of this tool: the RSA key transport suites, DTLS 1.3 |

The lists are **asked of the library, not kept by hand**: a suite or group is listed for a version when the library builds
an offer of that one value for that version and starts a client on it; a signature scheme when `tlskit::sigverify` admits it
under the policy this tool verifies with (so `rsa_pkcs1_sha1` is absent: the tool never accepts it); the default column is
`tlskit::tls::Config::builder()`. A test offers all 65536 values of each kind to the engines and fails when the lists differ,
and compares the default column with the `ClientHello` a default client sends. `sigalgs` lists one value that is not an IANA
code point, `rsa_md5_sha1` (0xfe01): the library's label for the signature of TLS 1.0 and 1.1 (`"iana": false` in JSON).
`--json` writes one object per line (`event` `suite`, `group`, `sigalg` or `version`; `code`, `code_hex`, `name`, `versions` or
`commands`, `default`, `class`, `note`, `iana`) and a `result` with `count`.

## `connect`

```text
tlskit connect example.org:443 --pin spki-sha256:<hex>
tlskit connect 10.0.0.5:4433 --insecure --send 'GET / HTTP/1.0\r\n\r\n'
echo hello | tlskit connect lab:4433 --pin sha256:<hex> --alpn h2,http/1.1 --keylog keys.log
tlskit connect lab:4433 --pin sha256:<hex> --session-file lab.session     # run twice: the second run resumes
tlskit connect lab:4433 --pin sha256:<hex> --cert client.pem --key client.key
tlskit connect lab:4433 --pin sha256:<hex> --json | jq -c 'select(.event=="result")'
```

An IPv6 target is `[::1]:443`. `--sni NAME` overrides the name (default the host; **not sent for an IP literal**). Version
range `--min-version`/`--max-version 1.2|1.3`, `--suites`, `--groups`, `--sigalgs`, `--ems`, `--record-versions`,
`--timeout SECONDS` (10), `--idle MS` (1000), `--no-wait`, `--quiet`. Run `tlskit help connect` for every flag.

`--ocsp` sends `status_request` (RFC 6066 section 8, OCSP, no responder IDs, no extensions): a response the server staples (TLS 1.3
in the certificate entry, TLS 1.2 in a `CertificateStatus` message) is counted and shown as `ocsp [entry] N octets (NOT validated:
the tool parses no OCSP response)`, and is the `ocsp` array of the `handshake` event (`entry`, `bytes`). `none stapled` says the
server sent none. Nothing is checked against it: this tool has no OCSP parser, so the line is information, not a trust decision.

**Trust.** No trust store exists yet: the default is to refuse (exit 3) and print the chain and the `--pin` lines that would
admit it. `--pin sha256:<hex>` (the leaf certificate) or `--pin spki-sha256:<hex>` (its public key), comma separated;
`--insecure` accepts any chain, always with a warning (also under `--quiet` and as a `warning` event in `--json`). Whatever
the mode, the handshake signature is verified under the leaf key. Names, validity and revocation are not checked anywhere.

### `connect --json`

One object per line: `warning` (`--insecure`, a legacy version), `connected`, `chain` (on a failure), `handshake`,
`keylog`, `data_sent`, `data_received`, `closed`, and always last `result`. The `handshake` event:

| Field | Meaning |
|---|---|
| `version`, `suite`, `suite_id` | negotiated protocol version and cipher suite |
| `group`, `group_id` | key exchange group (null for a resumed TLS 1.2 session) |
| `signature_scheme`, `signature` | the scheme of the server's handshake signature and whether it `verified`, `unchecked` or `failed` |
| `ems`, `resumed` | extended main secret in use; whether a session was resumed |
| `alpn` | the protocol the server chose, or null |
| `sni` | the name sent in `server_name`, or null (an IP literal sends none) |
| `early_data` | always `"not_offered"`: this tool never offers 0-RTT |
| `trust` | `pinned`, `insecure`, `resumed` or `refused` |
| `client_signature_scheme` | when a client certificate was sent |
| `ocsp` | the stapled OCSP responses, each `{entry, bytes}` (empty unless `--ocsp` was given and the server stapled) |
| `connect_ms`, `handshake_ms` | timings |
| `chain` | the certificates, each with `index`, `sha256`, `spki_sha256`, `subject`, `issuer`, `not_before`, `not_after`, `serial`, `public_key`, `sans` and `display_only: true` |

The `result` line repeats `version`, `suite`, `group`, `signature_scheme`, `alpn`, `sni`, `early_data`, `resumed`, `trust`,
`certificates`, `bytes_sent`, `bytes_received` and `peer` on a success. Application data is counted, never written, in
`--json` mode, and no secret appears. The certificate fields are **display only**, from `tlskit-pki`'s summary, never a trust decision.

### Bounds

* What is sent (stdin, `--send-file`, `--send`) is held in memory: at most 64 MiB (`MAX_SEND`); more is a usage error (exit 2).
  `dtls connect` has the same limit.
* What is received is written as it arrives and counted; at most `--max-receive BYTES` (default 256 MiB) of application data
  is accepted: at the limit the output stops, the connection is dropped and the run ends with exit 4 and the counts.
* A peer that sends nothing is bounded by `--timeout`, a slow one by `--idle`; every record is bounded by the record layer
  (no length from the peer is trusted); `inspect` reads at most 16 MiB.
* The binary is run against scripted hostile servers (noise, an HTTP answer, plaintext alerts, an oversized record, a lying
  handshake length, a truncated record, an unknown content type, an immediate close, silence): it exits 1, 4 or 5 and prints a
  result line, never a panic (`tlskit-cli/tests/mvp.rs`).

### Keys and passwords

Nothing secret is ever given on the command line. `--key PATH` names a PEM **file** (PKCS#8, PKCS#1 or SEC1,
**unencrypted**); there is no password, passphrase, token or key-value flag in any command, and a test enumerates every flag of every
command to keep it so (an external PSK is named by file, `--external-psk-file`, below). An encrypted key (`ENCRYPTED PRIVATE KEY`, or a legacy `Proc-Type: 4,ENCRYPTED` block) is refused
with a usage error that does not print the file. Reading a password from a file, an environment variable or standard input
would be the way to add decryption; it is **not built**: the decryption extra `pemkit-crypt` could be used by `tlskit-pki`
without a crate cycle, but that is a new dependency edge awaiting the owner's decision (`docs/notes/packaging.md`).
Decrypt a key first with a tool of your choice (for example `openssl pkcs8 -in enc.pem -out plain.pem`) and keep the result
mode 0600. `--keylog PATH` and `--session-file PATH` write secrets to the file you name (0600 where the platform has modes).

## CNSA 2.0 and ML-DSA

`connect --cnsa2` and `listen --cnsa2` run the CNSA 2.0 presets of the library (`draft-becker-cnsa2-tls-profile`, an Internet-Draft, work in progress): TLS 1.3, `TLS_AES_256_GCM_SHA384`, `MLKEM1024`, `mldsa87`, no early data. The tool does **not** check the certificate chain or revocation status against the profile: trust is `--pin`, as everywhere in this tool.

* `connect --cnsa2` refuses (exit 2) `--min-version`, `--max-version`, `--legacy-tls`, `--fallback-scsv`, `--suites`, `--groups`, `--sigalgs`, `--ems`, `--insecure`, `--allow-missing-digest-null` and `--session-file`. A `--cert`/`--key` must be ML-DSA-87. A certificate request that cannot be answered with it fails the handshake.
* `listen --cnsa2` needs an ML-DSA-87 `--key` and refuses `--min-version`, `--max-version`, `--suites`, `--groups` and `--request-client-cert` (a requested certificate is required: use `--require-client-cert`).

ML-DSA keys are PKCS #8 PEM files (`seed`, `expandedKey` or both, RFC 9881), named by path, never given on the command line. Without the preset a client must list the schemes (`--sigalgs mldsa87`), and a listener with an ML-DSA key serves TLS 1.3 only. The `dtls` commands speak DTLS 1.2 only: they have no preset, and `dtls listen` refuses an ML-DSA key (DTLS 1.2 has no such scheme).

## An external PSK beside certificates (RFC 9973)

`connect --external-psk-file PATH` and `listen --external-psk-file PATH` use the key in `PATH` **together with**
certificate authentication (`tls_cert_with_extern_psk`): the server still proves its certificate, and the PSK is mixed into
the key schedule beside the ephemeral exchange. It is required on both: no handshake without it, TLS 1.3 only, and no
ticket is issued or kept (`--session-file` is refused). The file has one line `IDENTITY HEXKEY [sha256|sha384]` (blank and
`#` lines aside); the key is at least 16 octets, with `--cnsa2` at least 32 and SHA-384. Give the file the same protection
as a private key. Make the key with a cryptographic generator, one per pair of peers, for example
`openssl rand -hex 32`. The identity goes on the wire in clear. `listen` serves only the cipher suites of the key's hash.
These commands are the only external-PSK options; there is no PSK-only mode in the tool.

## `listen` (alias `serve`) and `dtls listen`

```text
tlskit listen 4433 --cert chain.pem --key key.pem --reply hello
tlskit serve 4433 --cert chain.pem --key key.pem --once --json
tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600
```

The crate's test-peer servers: they echo what they receive, or answer `--reply TEXT`. One connection at a time, bound to
127.0.0.1 unless `--bind`. **Lab use only, not hardened for an untrusted network.** `listen` prints `listening on ADDR:PORT`
on stderr (`0` picks a free port).

`listen --ocsp-file PATH` staples the DER OCSP response in `PATH` (not parsed, not refreshed, an empty file is a usage error)
for the leaf, to a client that sent `status_request`: in the certificate entry in TLS 1.3 and in a `CertificateStatus` message in
TLS 1.2 (`dtls listen` has no such flag; the DTLS 1.2 engines share the TLS 1.2 code and are tested through the library).

## `probe`

```text
tlskit probe lab:4433
tlskit probe lab:4433 --json --concurrency 4 --legacy-tls
```

One handshake attempt per candidate (version, suite, group, signature scheme, certificate status), each offering only that
candidate; no certificate is validated. `--timeout` per attempt (5), `--concurrency` (1, at most 16).

The output is bounded: one line per candidate. Against a server that speaks TLS 1.3 and 1.2 that is 47 attempts (2 versions;
for TLS 1.3 3 suites, 9 groups with `secp521r1` and the five ffdhe groups, 9 signature schemes, 1 status; for TLS 1.2 6 suites,
4 groups, 12 signature schemes, 1 status). `--legacy-tls` adds TLS 1.1 and 1.0 with their four AES-CBC-SHA suites and three groups
(the legacy engine has no `secp521r1`, no `signature_algorithms` and no status request). The signature schemes include
`ecdsa_secp521r1_sha512` and `rsa_pss_pss_sha256/384/512`, and every attempt other than the signature ones offers the whole
list, so that a server with a P-521 or `id-RSASSA-PSS` key is found to speak the version at all. The `certificate status`
attempt sends `status_request` and reports `stapled (N octets, not validated)` when the handshake completed with an OCSP
response, or `rejected (no response stapled)`; the response is never parsed.

## `inspect` and `cert`

```text
tlskit inspect capture.hex            # hex text or raw octets, auto-detected
tlskit inspect datagrams.bin --dtls
tlskit cert chain.pem                 # every certificate, fingerprints, the --pin text
tlskit cert server.der --json
tlskit cert chain.pem --show pin      # one value (see `--show` above)
```

## Trust anchors: `roots`, `--roots`, `--system-roots`

**`connect` does not validate a chain yet.** The loading of trust anchors is built and the validation is not: the
first-party path validator (`certpath`) is not a crate this tool may depend on until the owner decides `ROADMAP.md` D26
(`docs/notes/cli-trust-roots.md` says exactly what has to be allowed). Until then:

* `tlskit connect HOST:PORT --roots PATH` and `--system-roots` (also on `dtls connect`) are **refused with exit 2 before
  any connection**, with or without `--pin` beside them. Nothing is connected and nothing is trusted.
* `--pin` is still the only trust, and `connect` without a trust flag still refuses every server (exit 3).
* Revocation is not checked by any command.

`tlskit roots` reads the same sources and lists them:

    tlskit roots ca-bundle.pem                 # every certificate of a PEM bundle
    tlskit roots corporate-ca.der extra/       # several sources are one set; a directory is the files directly in it
    tlskit roots --system-roots                # the documented bundle or directory of this system, and which one it was
    tlskit roots /etc/ssl/certs --quiet        # only the exit code: does every entry load?
    tlskit roots ca-bundle.pem --json          # one `roots` object, then the result

The list is on stdout: the sources (path, file or directory, who named it), how many certificates, how many were
duplicates, how many are outside their validity period at this machine's clock, the line `NOT A TRUST DECISION: ...`, then
each certificate as `cert FILE` shows it, with the file it came from when there is more than one. With `--json`: one object
`{"event":"roots","validated":false,"sources":[{"path","kind","origin","documented_by","files","skipped_directories"}],"count","duplicates","expired","not_yet_valid","now_unix","certificates":[...]}`
(a certificate as in `cert --json`, plus `file`), then the result with `"trust":"none"`.

A source is a file (a PEM text whose blocks are all `CERTIFICATE` blocks, text outside the blocks ignored; or one DER
certificate) or a directory of such files (subdirectories are not entered). A certificate found twice is listed once.
**Loading fails closed and whole**: one entry that is not a certificate fails the source, one source that fails fails the
run, and nothing is listed. The `outcome` of the result is the reason:

| `outcome` | Exit | When |
|---|---|---|
| `roots_missing` | 4 | the path does not exist (also a link in a directory that leads nowhere) |
| `roots_unreadable` | 4 | it exists and cannot be read, or is neither a file nor a directory |
| `roots_empty` | 1 | an empty file, a file of blank lines, a directory with no file in it |
| `roots_not_a_certificate` | 1 | a PEM block that is not `CERTIFICATE` (a key, a CRL, `TRUSTED CERTIFICATE`), malformed PEM, octets that are not one X.509 certificate, any other file in a directory |
| `roots_too_large` | 1 | a file over 16 MiB or 4096 PEM blocks, a directory over 4096 entries, a run over 8192 certificates or 64 MiB |
| `roots_unavailable` | 2 | `--system-roots` on Windows, macOS or an unknown system |
| `roots_no_system_source` | 4 | `--system-roots` and no documented location exists |

A message names the path and the position of the entry (`PEM block 3`), never what the file holds.

`--system-roots` calls no platform interface. It reads the first location that exists, the bundle before the directory:
Linux `/etc/ssl/certs/ca-certificates.crt` then `/etc/ssl/certs` (the Debian locations; other distributions: `--roots PATH`
or `SSL_CERT_FILE`), FreeBSD and OpenBSD `/etc/ssl/cert.pem` then `/etc/ssl/certs`, NetBSD
`/etc/openssl/certs/ca-certificates.crt` then `/etc/openssl/certs`. A location that exists and does not load is the failure;
the next one is never a fallback. When `SSL_CERT_FILE` or `SSL_CERT_DIR` (a colon-separated list) is set and not empty,
exactly what they name is read instead and the list says so (`"origin":"SSL_CERT_FILE"`). On **Windows and macOS** the anchors
are behind platform interfaces the tool does not call (`ROADMAP.md` D25): the flag is a usage error there, whatever the
environment says; name a bundle with a path.

## Off by default

The command line never offers or accepts **0-RTT**, and has no flag for it (a test checks every flag name). TLS 1.0 and 1.1
need `--legacy-tls 1.0|1.1` (RFC 8996: MUST NOT be used; a warning is printed when one is negotiated), an RSA PKCS#1 v1.5
signature without the NULL parameters needs `--allow-missing-digest-null`, and `--suites`/`--groups` carry the non-default
suites and groups. Externally provisioned PSKs are library-only.

## What remains

* **No chain validation**: pin or `--insecure`. `tlskit roots` loads and checks trust anchors (`--roots`-style sources, `--system-roots` on Linux and the BSDs), but `connect --roots` is refused until the owner decides D26: the first-party path validator `certpath` (0.1.0 on crates.io) is not a dependency this tool may take. Name matching, validity, key usage, name constraints and revocation are therefore checked nowhere. `--system-roots` does not exist for Windows and macOS (D25).
* Encrypted private keys are refused (above); no password input path exists.
* `listen` serves one connection at a time and is a test peer; `dtls listen` serves one association; the TLS 1.2 test
  server has no ALPN; `listen --groups` serves `secp521r1` (TLS 1.3 and 1.2) and the ffdhe groups (TLS 1.3 only, RFC 10015),
  each only when named (the defaults are unchanged).
* Keys: `--key` of `listen`, `dtls listen` and `connect --cert` reads RSA, **RSASSA-PSS** (`id-RSASSA-PSS` PKCS#8, signed with
  `rsa_pss_pss_*`, and only with the hash its parameters name), P-256, P-384 and **P-521** keys. A leaf with such a key is
  verified by `connect` and `dtls connect` (strictly: an `rsaEncryption` key never goes with `rsa_pss_pss_*`, an `id-RSASSA-PSS`
  key only with them). The default hello does not offer `ecdsa_secp521r1_sha512` or `rsa_pss_pss_*`: name them with `--sigalgs`.
  `listen --require-client-cert` asks over a list that includes both. TLS 1.2 with an `id-RSASSA-PSS` key uses the same
  `rsa_pss_pss_*` values (OpenSSL does too).
* `inspect` names code points only from the RFC that defines them; GREASE values (RFC 8701) are shown as `GREASE(0x0a0a)`; the
  hybrid ML-KEM groups (0x11ec) and the ML-DSA schemes have no RFC in the corpus and stay `unknown_*`.
* `--version` prints the package version only (a commit hash would need a build script).
* No `tlskit connect` reuse of one connection for several requests, no HTTP layer, no client-side `--cert` for DTLS.
* Between the TCP connection and the handshake nothing is spoken yet: no upgrade command of a mail or directory protocol and
  no proxy tunnel. The place for both exists (`tlskit-cli/src/reach.rs`, the pre-TLS step) and is empty.
* `expiry` reads this machine's clock and has no flag to evaluate at another time; `cert FILE --json` is still one object
  without a `result` line (as before this change).
* Interop evidence is the hand runs in `docs/notes/cli.md` against OpenSSL, Python `ssl`, Schannel and curl; the polish of
  this change (`--json` fields, `serve`, `help`, the bounds) was tested against the crate's own peers and scripted servers only.
* A man page file is not generated: `tlskit help <command>` is the manual.
