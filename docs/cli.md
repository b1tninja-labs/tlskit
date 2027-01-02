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
| `tlskit dtls connect HOST:PORT`, `tlskit dtls listen PORT` | DTLS client (1.2, or 1.3 with `--dtls-version 1.3`) and DTLS 1.2 test-peer server over UDP |
| `tlskit probe HOST:PORT` | which versions, suites, groups and signature schemes a server accepts |
| `tlskit inspect FILE\|-` | decode a captured TLS record stream or DTLS datagrams (nothing is decrypted) |
| `tlskit cert FILE\|-` | display-only summary and fingerprints of a PEM or DER certificate |
| `tlskit cert HOST:PORT` | the chain a server presents, with the negotiated version, suite and group: **an observation, nothing is trusted** |
| `tlskit expiry HOST:PORT...` | when the certificates of some servers expire, as a table, with an exit code for a scheduled job |
| `tlskit diff HOST:PORT...` | what two or more servers present, compared: also every address of one name (`--all-addresses`) and a saved observation (`--against FILE`), with an exit code for a scheduled job |
| `tlskit roots PATH...` | the trust anchors a PEM bundle, a directory or the system holds, read and checked: **a list, nothing is validated** |
| `tlskit suites`, `groups`, `sigalgs`, `versions` | what this build supports: code point, name, versions, whether it is in the default offer and why not (no network) |
| `tlskit help [COMMAND]`, `--help`, `--version` | help; the version is the package version (no commit hash: that needs a build script) |

## Common tasks

Each task is one command. Nothing is piped in, nothing is prompted for, and the answer is on stdout. `cert`, `expiry`,
`diff` and `probe` only look: they trust nothing, and each says so in a line of its own (`NOT TRUSTED: ...` on stderr for
`expiry` and `diff` and at the head of the report for `cert`; `no certificate is validated` on stderr for `probe`).

```text
# Show a server's certificate: the chain, what was negotiated, the handshake detail
tlskit cert example.org:443

# Get one fingerprint and nothing else (any --show field works the same way)
tlskit cert example.org:443 --show fingerprint
tlskit cert example.org:443 --show spki-pin              # the text --pin takes

# Check the expiry of many hosts (exit 6: something expires within the window; 7: a host could not be checked)
tlskit expiry --targets-file hosts.txt --within 21d
tlskit expiry a.example:443 b.example:8443 --json

# See what a server supports, and what it chose for this client
tlskit probe example.org:443
tlskit cert example.org:443 --show version,suite,group,alpn,server-extensions

# A mail server (or LDAP, XMPP, PostgreSQL, MySQL, FTP, NNTP, ManageSieve) via STARTTLS
tlskit cert mail.example.org:25 --starttls smtp
tlskit expiry imap.example.org:143 --starttls imap

# Through a proxy
tlskit cert example.org:443 --proxy http://proxy.example:3128
tlskit cert example.org:443 --proxy socks5h://127.0.0.1:1080 --proxy-auth-file proxy.txt

# Compare two servers, or every address of one name (exit 8: they differ)
tlskit diff a.example:443 b.example:443
tlskit diff www.example:443 --all-addresses

# Notice a change: save what a server presents, compare later
tlskit cert www.example:443 --save saved.json --quiet
tlskit diff --against saved.json www.example:443 --quiet

# A root file: what is in it, and does every entry load
tlskit roots ca-bundle.pem
```

**Verifying a server against a root file** is `tlskit connect HOST:PORT --ca-file ca-bundle.pem`: the chain and the name
are validated to the certificates of the file ([Trust anchors](#trust-anchors-roots---roots---system-roots)).
`--system-roots` is refused with exit 2 before any connection. Without anchors the trust decision is a pin:
`tlskit cert example.org:443 --show spki-pin` prints it, and `tlskit connect example.org:443 --pin spki-sha256:<hex>` holds
the server to it.

These compose. `--starttls`, `--proxy`, `--address`, `--ipv4`, `--ipv6`, `--sni` and `--timeout` are the same flags on every
command that connects over TCP (`connect`, `cert`, `expiry`, `diff`, `probe`); `--show` and `--save-chain` are on `cert`,
`connect` and `dtls connect`, `--save` on `cert HOST:PORT`; `--json` is on every command. `--quiet` is on `connect`, `cert`, `expiry`, `diff`, `probe`, `roots`, `listen` and the two `dtls` commands: the ones with a
report or a table to leave out (`suites`, `groups`, `sigalgs`, `versions` and `inspect` print nothing but their answer and
do not take it). So a mail server behind a proxy is
`tlskit cert mail.example.org:25 --proxy http://proxy.example:3128 --starttls smtp`, and its expiry, its comparison with a
second server and its saved chain are the same line with another first word.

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
`truncated_close`, and from the commands below `signature_failed`, `output_failed`, `expiring`, `unchecked`, `different`,
`baseline_unreadable`, `not_a_certificate` (`cert FILE`), `no_handshake_succeeded` (`probe`) and the `roots_*` words of `roots`; with `--starttls` and `--proxy`
also `starttls_refused` (exit 1) and `proxy_refused` (exit 4). `listen`, `dtls listen` and `inspect` say `error` for a
failure that has no word of its own. **The result line of every command starts with the same five members**, `event`,
`outcome`, `exit_code`, `error` and `alert` (the last two `null` when there is none), also for a usage error; what follows
them is the command's own. A command that reports several targets (`expiry`, `diff`) puts a target's failure in the
target's own line, as `error` and `error_kind` (the `outcome` word that `cert` would have ended with; `expiry` adds
`unreadable_certificate` for a chain it was given and could not read the dates of). Such a line has the same address
members as every other, `peer`, `address`, `port` and `address_source`, and they are `null` when no connection was made.

| Code | `cert HOST:PORT` | `expiry` | `diff` | `roots` | `suites`, `groups`, `sigalgs`, `versions` |
|---|---|---|---|---|---|
| 0 | the server was observed, whatever it presented | every certificate of every target is valid for longer than `--within` | every target was observed and no compared field differs | every source loaded and every entry is a certificate | ok |
| 1 | the handshake failed (also: the upgrade of `--starttls` was refused), or its signature does not verify under the leaf key (`signature_failed`), or a `--show` value does not exist or `--save-chain` could not write (`output_failed`) | | the file of `--against` is not a saved observation or chain | a source is empty, too large or holds something that is not a certificate | |
| 2 | usage | usage (found before any connection is made) | usage (found before the file is opened or any connection made) | usage; `--system-roots` where no location is documented | usage |
| 4 | the server could not be reached, or timed out, or the proxy refused | | the file of `--against` could not be read; the name of `--all-addresses` does not resolve | a source does not exist or cannot be read | |
| 6 | | some certificate has expired, expires within `--within`, or is not valid yet | | | |
| 7 | | none of that, but some target could not be checked: not reached, handshake failed, a certificate that cannot be read | no compared field differs, but some target could not be observed | | |
| 8 | | | some compared field differs | | |

`cert` has no exit 3: it makes no trust decision, so it cannot fail one. `expiry` and `diff` report a target's own failure in
its row and never exit 1 or 4 for it; 6 wins over 7 and 8 wins over 7, because an expiring certificate and a difference are
definite answers. The `outcome` words of `roots` are in the section on trust anchors below.

## Reaching the server: `--address`, `--ipv4`, `--ipv6`

Every command that connects (`connect`, `cert`, `expiry`, `diff`, `probe`, `dtls connect`) takes the same three flags.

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
  the other family is a usage error, found with the other flags before any connection is made (in `expiry` and `diff` too:
  one such target among many ends the run with exit 2, not with an unchecked row).
* Without `--address` the name's addresses are tried in the resolver's order (at most 8) until one accepts the connection or
  `--timeout` has passed. `dtls connect` uses the first: UDP has no connection to try.

The report says which address was used and where it came from: `(peer 192.0.2.7:443, given with --address)`, or `resolved from
the name`, or `given as the target`. In `--json` the `connected` event and the `result` carry `peer` (`IP:PORT`), `address`,
`port` and `address_source` (`--address`, `resolved` or `literal`); `connected` also has `name`, and `pre_tls`, the
exchanges that ran on the connection before the handshake (`proxy`, `starttls`; the next section).

## Before the handshake: `--starttls`, `--proxy`

`connect`, `cert`, `expiry`, `diff` and `probe` take them; `dtls connect` does not (there is no stream to upgrade or to
tunnel). Both run on the connection after TCP and before the first octet of the handshake, inside the one `--timeout`. With
both, the tunnel comes first and the upgrade runs through it. `expiry` and `diff` apply them to every target alike, and
`probe` to every attempt.

```text
tlskit cert mail.example.org:25 --starttls smtp
tlskit connect imap.example.org:143 --starttls imap --pin spki-sha256:<hex>
tlskit expiry db.example.org:5432 --starttls postgres
tlskit cert example.org:443 --proxy http://proxy.corp.example:3128 --proxy-auth-file proxy.txt
tlskit cert mail.example.org:25 --proxy socks5h://127.0.0.1:9050 --starttls smtp
tlskit diff mx1.example.org:25 mx2.example.org:25 --starttls smtp
tlskit connect mail.example.org:587 --starttls smtp --pin spki-sha256:<hex> --show version,suite
```

Everything after the handshake is as without them: the report and the JSON of `cert` carry the same handshake detail, `--show`
prints the same values, `--save-chain` writes the same file, `--pin` decides as before. `cert` and `connect` print what the
step learned (the `starttls` and `proxy` lines, the `pre_tls` events); `expiry` and `diff` print no such line, and a refusal
there is the target's `unchecked` row with `error_kind` `starttls_refused` or `proxy_refused`. `--roots` beside them is
refused as everywhere (exit 2, nothing connected). The one thing every one of the five says, once per run and before the
first connection, is the warning that the credentials of `--proxy-auth-file` leave this machine in the clear (below).

### `--starttls PROTOCOL`

| `PROTOCOL` | What the tool sends | The go-ahead | Refused when |
|---|---|---|---|
| `smtp`, `lmtp` | `EHLO NAME` (`LHLO NAME`), then `STARTTLS` | `220` | the greeting is not `220`, `EHLO` is refused, the reply has no `STARTTLS` keyword, or `STARTTLS` is not answered `220` |
| `imap` | `t1 CAPABILITY` unless the greeting carried the capabilities, then `t2 STARTTLS` | tagged `OK` | the greeting is `BYE` or `PREAUTH`, no `STARTTLS` capability, or a tagged `NO` or `BAD` |
| `pop3` | `CAPA`, then `STLS` | `+OK` | `-ERR` to the greeting or to `CAPA`, no `STLS` capability, or `-ERR` to `STLS` |
| `ftp` | `AUTH TLS` | `234` | the greeting is not `220`, or any other reply (there is no capability to check first: `FEAT` is optional) |
| `ldap` | the StartTLS extended request (`1.3.6.1.4.1.1466.20037`, message 1) | an extended response to message 1 with `resultCode` 0 | any other `resultCode` (`protocolError` is what a server without it answers), or a notification instead of the answer |
| `xmpp`, `xmpp-server` | a stream header (`jabber:client` or `jabber:server`, `to='NAME'`), then `<starttls/>` | `<proceed/>` | a stream error, stream features without `<starttls/>`, or `<failure/>` |
| `postgres` | `SSLRequest` | the single octet `S` | `N`, or an error message (which is not shown: the server is not authenticated) |
| `mysql` | `SSLRequest`, after the server's handshake packet | none: the handshake follows | the server's capability flags lack `CLIENT_SSL`, or it sends an error packet |
| `nntp` | `CAPABILITIES`, then `STARTTLS` | `382` | the greeting is not `200` or `201`, no capability list, no `STARTTLS` in it, or another reply |
| `sieve` | `STARTTLS` (the capabilities come with the greeting) | `OK` | the greeting is not `OK`, no `STARTTLS` capability, or `NO` or `BYE` |

* **A server that does not offer TLS is refused** (exit 1, `starttls_refused`), and the message says what it offered
  instead. Where the protocol advertises the upgrade the command is not even sent. Nothing but the exchange above ever goes
  out in the clear: no data, no authentication, no fallback.
* `--starttls-name NAME` is the name inside the exchange, for the protocols that have one. For `smtp` and `lmtp` it is this
  client's name in `EHLO`; the default is the local address as a literal (`[192.0.2.4]`, `[IPv6:2001:db8::4]`), which the
  server sees anyway. **Through `--proxy` the default is the fixed literal `[127.0.0.1]`**: the local address is then
  this machine's address as the proxy sees it, the very thing a proxy keeps from the target, and `EHLO` would hand it
  over in the clear. For `xmpp` and `xmpp-server` it is the server's domain in `to=`; the default is the host of the
  target. It is not the TLS name: `server_name` is still the target's host, or `--sni`. The value must be a host name or
  an IP address; an address is sent in `EHLO` as the literal the protocol asks for (`--starttls-name 192.0.2.4` sends
  `EHLO [192.0.2.4]`).
* **What the server said is shown, and is not evidence.** The report has a line with the greeting, what the server offers
  and its go-ahead, and `--json` has a `pre_tls` event with `step`, `protocol`, `upgraded`, `greeting`, `capabilities`,
  `reply` and `"trusted":false`. All of it was sent in the clear by a server that had proven nothing; it is cut to 200
  characters and control characters are escaped. Ask again after the handshake for anything that matters.
* **Cleartext behind the go-ahead ends the run** (exit 1, `protocol_error`). After the go-ahead the client speaks first, so
  an octet that is already waiting was sent in the clear behind it, by the server or by someone on the path: this is the
  STARTTLS injection. The tool does not read it, does not hand it to the TLS engine and does not treat it as a reply.
  Cleartext that arrives later, when the ClientHello is on its way, is read by the TLS engine as a record and fails the
  handshake. In neither case is it taken for protocol data.
* The reply bounds: a line of at most 4096 octets, a reply or list of at most 128 lines, an exchange of at most 65536
  octets, an LDAP message of at most 4096 and a MySQL first packet of at most 1024. More is exit 1, `protocol_error`, and
  what was read is not echoed. An IMAP or ManageSieve literal (`{12}`) in these replies is refused: the tool does not read
  literals. The capabilities kept for the report are the first 64; whether the upgrade is offered is decided from all of
  them. The lengths of an LDAP answer are read in the short form and in the long form with one to four length octets,
  also where a server uses more octets than the value needs; the indefinite form is refused.

### `--proxy URL`

| URL | How |
|---|---|
| `http://HOST[:PORT]` (default port 80) | `CONNECT HOST:PORT HTTP/1.1` with a `Host` field; any `2xx` answer opens the tunnel |
| `socks5h://HOST[:PORT]` (default port 1080) | SOCKS version 5, the CONNECT command; **the proxy resolves the name** |
| `socks5://HOST[:PORT]` | the same, but the name is resolved here and the proxy gets an address |

* The TCP connection goes to the proxy, so `--address`, `--ipv4` and `--ipv6` apply to the proxy, and `peer` and `address` in
  the report are the proxy's. The TLS handshake is with the target, under the target's name; the proxy sees the name and the
  port and nothing of what is inside the tunnel. **A proxy is not a trust decision**: `--pin` is checked as without one.
* `--proxy-auth-file PATH` gives credentials: a file with one line `USER:PASSWORD` (the first colon separates; only the line
  ending is removed). For `http://` they go in `Proxy-Authorization` with the Basic scheme, in the CONNECT request itself.
  For SOCKS5 they go in the username/password method (1 to 255 octets each), which is offered beside "no authentication"
  and used only if the proxy chooses it. Both send them **in the clear to the proxy**. Every command says so before it
  connects, once per run, whatever `--quiet` says and whatever the proxy then answers: `WARNING: --proxy-auth-file: the
  user and the password are sent to the proxy URL in the clear ...` on stderr, and a `warning` event with `--json`. The
  report then says what happened: `credentials were sent to the proxy in the clear`, or, for a SOCKS5 proxy that chose
  "no authentication", that they were **not** sent. They are never taken from the command line or from the URL
  (`http://user:pw@host` is a usage error), and they appear in no message. The file is read once per run and at most
  4096 octets of it, whatever kind of file it is.
* `--proxy-header 'NAME: VALUE'` adds one field to the CONNECT request (`http://` only). It is not for credentials.
* The report has a line `proxy   tunnel through URL to HOST:PORT (the proxy's answer)`, and `--json` a `pre_tls` event with
  `step`, `scheme`, `proxy`, `target`, `opened` (whether the tunnel is open), `auth` (`none`, `basic` or
  `username-password`: the method that was used, which for SOCKS5 is the one the proxy selected), `credentials_sent`
  (whether the user and the password left this machine) and `reply` (`null` when the tunnel was not opened). The event is
  written for a refused tunnel too, so a reader of the JSON knows whether credentials had gone out by then.
* A proxy that refuses is exit 4, `proxy_refused`, with its status line or its SOCKS reply in words (the server was not
  reached); `407` says to give `--proxy-auth-file`. An answer that is not the protocol is exit 1, `protocol_error`. The
  bounds of the previous section hold: at most 128 header lines, four interim (`1xx`) answers before the final one, 4096
  octets a line.
* `diff --all-addresses` refuses `--proxy` (exit 2): the addresses are found by this machine's resolver, and through a proxy
  the connection goes to the proxy. Name the addresses as targets instead and send the name with `--sni`:
  `tlskit diff 192.0.2.1:443 192.0.2.2:443 --sni www.example --proxy http://proxy.example:3128`.
* Not built: a proxy over TLS (`https://`), which is refused by name; any authentication other than Basic and SOCKS5
  username/password; SOCKS4.

## `cert HOST:PORT`: looking at a server

```text
tlskit cert example.org:443
tlskit cert example.org:443 --json
tlskit cert example.org:443 --save-chain chain.pem
tlskit cert example.org:443 --save-chain - > chain.pem
tlskit cert example.org:443 --save saved.json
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
`--json` writes `connected`, a `pre_tls` event per step of `--proxy` and `--starttls`, `observation` and `result`; `observation` has `trust: "none"`, the fields of the `handshake`
event of `connect` (`version`, `suite`, `suite_id`, `group`, `group_id`, `signature_scheme`, `signature`, `alpn`, `sni`,
`ocsp`, `connect_ms`, `handshake_ms`) and the `chain`, whose entries now also carry `not_before_unix` and `not_after_unix`,
and the two members `detail` and `tickets` described under [The handshake detail](#the-handshake-detail).

The offer is the default one plus `ecdsa_secp521r1_sha512` and `rsa_pss_pss_sha256/384/512`, so that a server with such a key
can be looked at; the flags of `connect` that shape the hello (`--sni`, `--alpn`, `--min-version`, `--max-version`,
`--legacy-tls`, `--suites`, `--groups`, `--sigalgs`, `--ocsp`, `--sct`, `--timeout`) work here too.

**`cert HOST:PORT` asks for the stapled OCSP response and for signed certificate timestamps by default**, because looking is
what it is for: the hello carries `status_request` and `signed_certificate_timestamp`. `--no-ocsp` and `--no-sct` leave them
out (each excludes its positive twin). With `--legacy-tls` the staple is asked for only when `--ocsp` is given, because the
TLS 1.0 and 1.1 engine does not read a `CertificateStatus` message. `--ticket-wait MS` (default 250, at most 60000, 0 does not
wait) is how long the command reads after a TLS 1.3 handshake for the session tickets the server sends then; the wait ends
40 ms after the first ticket, or when the server closes. It is skipped when nothing would show the tickets (`--quiet`, or a
`--show` without a ticket field).

**`--save PATH` writes the observation**: the `observation` object of `--json`, alone, on one line, which is what
`tlskit diff --against PATH` reads. The file is written by the tool itself, as UTF-8, when the server was observed and
everything else that was asked for was printed; a run that fails writes no file, so nothing that looks like a baseline is
left behind. It goes beside the report, `--json`, `--show` and `--quiet` alike, and the result line says `saved`. This is
the way to keep a baseline: a shell redirect of `--json` works where the shell leaves the text alone, and Windows
PowerShell 5.1 does not (it writes UTF-16, which `--against` refuses by name). `--save -` is a usage error: stdout is
`--json`'s.

**A file or a server?** The form of the argument decides, and the file system is not asked: `-` is standard input; an argument
that reads as `HOST:PORT` (a host of letters, digits, `-`, `.` and `_`, or a bracketed IPv6 address, and a port from 1 to 65535)
is a server; everything else is a file, so `chain.pem`, `C:\certs\a.pem` and `./a:443` are files. For a file whose name reads
as `HOST:PORT`, say `--file`. A name without a port is a file (`tlskit cert example.org` says so and shows the server form).

## The handshake detail

`connect` (on stderr, after the negotiated parameters) and `cert HOST:PORT` (on stdout, before the chain) print a block
headed `handshake detail (as received; nothing in this block is a trust decision)`:

```text
handshake detail (as received; nothing in this block is a trust decision)
  ServerHello extensions      key_share(51) [69], supported_versions(43) [2]
  EncryptedExtensions         server_name(0) [0]
  HelloRetryRequest           yes: the server asked for a key share of secp256r1 (0x0017), with a cookie of 10 octets (key_share(51) [2], cookie(44) [12], supported_versions(43) [2])
  key share group             secp256r1 (0x0017)
  server supported_groups     not sent
  record size limit           none negotiated: this tool offers neither record_size_limit nor max_fragment_length, so the protocol maximum applies
  OCSP staple                 for certificate [0]: 1812 octets, sha256 3f0c...
      responder: key hash <40 hex digits>
      produced at             2026-12-04T20:00:00Z
      entry for serial 04d2: status good, this update 2026-12-04T20:00:00Z, next update 2026-12-11T20:00:00Z (as written)
      signature verified, by the issuer itself, against certificate [1] as the server sent it, which nothing here trusts
      binding to the certificate verified (issuer name hash, issuer key hash, serial number)
      certificate status      good (signature and binding verified, current now; not a trust decision)
      der 3082070f0a0100a08207083082070406092b0601050507300101048206f5... (--show ocsp-staple prints all of it)
  SCTs (TLS extension)        asked for (signed_certificate_timestamp); none sent
  SCTs (in certificate)       2 for certificate [0], signatures NOT verified: this tool knows no log and checks no SCT signature
      v1  log <64 hex digits>  2026-12-04T20:28:36.007Z  ecdsa+sha256 (0x0403)
      v1  log <64 hex digits>  2026-12-04T20:28:36.512Z  ecdsa+sha256 (0x0403)
  client certificate request  none
  chain order                 ok: each certificate is issued by the next (by name only; no certificate signature was checked)
  root certificate            not sent (no certificate is self-issued)
  session tickets             2 received within 250 ms of the handshake: lifetime 7200 s, no early data, ticket 233 octets, ... (the tickets themselves are not shown)
```

| Line | What it is, and what it is not |
|---|---|
| `ServerHello extensions`, `EncryptedExtensions` | every extension of the message as received, in the order sent, as `name(code point) [octets of extension_data]`; a type without a name is `unknown_extension(N)`. `EncryptedExtensions` is shown for TLS 1.3 only; the TLS 1.2 (and 1.0, 1.1) list is its `ServerHello`. At most 64 are listed, the rest counted. |
| `HelloRetryRequest` | TLS 1.3 only: whether the server answered the first ClientHello with one, the group it asked a key share for and the length of its cookie. |
| `key share group` | the group of the key exchange, with its code point (after a retry, the group asked for). |
| `server supported_groups` | the list a TLS 1.3 server may send in `EncryptedExtensions` when it prefers another group than the one used; `not sent` otherwise. |
| `record size limit` | always `none negotiated`: the tool offers neither `record_size_limit` nor `max_fragment_length`, so no server can answer one (the library has `record_size_limit`; the tool has no option for it). |
| `OCSP staple` | the stapled response (RFC 6960): its length, its SHA-256, what it says (responder, `producedAt`, and for the entries with the certificate's serial number the status, `thisUpdate`, `nextUpdate`, each entry marked `(as written)` because the line itself verifies nothing) and what was verified of it: the signature (the issuer's, or a responder's the issuer delegated to), the binding to the certificate (issuer name hash, issuer key hash, serial number) and, only when both hold and the response is current, the certificate status. **The issuer is not validated**: it is the next certificate the server sent, or the one of `--leaf-issuer`, and it must have signed the certificate. Without it, or without a `nextUpdate`, no status is established. A response that does not decode is `NOT decoded`, `signature NOT verified`, `binding to the certificate NOT verified`. `--show ocsp-staple` prints the whole response as hex. `not asked for` and `asked for (status_request); none stapled` are the other two states. |
| `SCTs (TLS extension)`, `SCTs (in certificate)` | signed certificate timestamps (RFC 6962) from the `signed_certificate_timestamp` extension (the `ServerHello` in TLS 1.2 and below, the leaf's `CertificateEntry` in TLS 1.3) and from the certificate extension 1.3.6.1.4.1.11129.2.4.2, kept apart. Each version 1 SCT is shown with its log id (the SHA-256 of the log's key), its timestamp and the hash and signature algorithm of its signature. Without `--sct-log-keys` **none is verified** and the line says `signatures NOT verified`; with it see below. An SCT of another version is counted and not decoded; a list that does not decode is reported as octets that do not decode. At most 32 per list are shown. SCTs inside an OCSP response are not looked for. |
| `client certificate request` | whether the server asked this client to authenticate, with the signature schemes (and, TLS 1.3, the schemes it accepts in certificates), the certificate types (TLS 1.2 and below), the names of the acceptable CAs as RFC 4514 text (a name that does not parse is shown as hex) and the extensions of the TLS 1.3 request. A TLS 1.0 or 1.1 request has no signature scheme list, and the line says so. |
| `chain order` | `ok`, or `NOT in order` with the first certificate that is not issued by the one after it. **By name only**: the issuer of a certificate is compared, as octets, with the subject of the next; no certificate signature is checked, and the line says so. `out-of-order` means the same certificates in another order would chain by name; `unlinked` means some certificate is not on the issuer path from the leaf. |
| `root certificate` | whether a self-issued certificate (subject equals issuer) was among those sent. Its signature is not checked, and a root a server sends is never a reason to trust it. |
| `session tickets` | how many session tickets arrived, and for each (at most 64) its lifetime in seconds, the early data limit when it allows 0-RTT, and its length. **The ticket itself, its nonce and `ticket_age_add` are never shown or stored by this report.** `cert` says how long it waited; `connect` prints the line when the exchange is over. A TLS 1.2 server sends a ticket only to a client that offers `session_ticket`, which this tool does with `--session-file`. |

`connect` asks for the staple with `--ocsp` and for the timestamps with `--sct`; `cert HOST:PORT` asks for both unless told not
to. A `cert FILE` report ends with `chain facts (by name only: nothing here is validated)`: the `chain order`, `root
certificate` and `SCTs (in certificate)` lines for the certificates of the file.

**Checking SCTs and the staple.** `cert` (a file or a server) and `connect` take two files; nothing is fetched.

* `--sct-log-keys FILE`: the public keys of the logs you rely on, PEM, one `PUBLIC KEY` block per log (ECDSA P-256 or RSA
  of 2048 bits or more, the two RFC 6962 section 2.1.4 allows); text outside the blocks is ignored, so the names of the
  logs can stand there. The tool has no list of its own. Each SCT then ends with `signature verified (x509_entry)` or
  `(precert_entry)`, `FAILED (...)` with the reason (the signature, the algorithm, a timestamp in the future) or
  `NOT verified` with the reason (a log not in the file, another version, no issuer certificate). An SCT of the TLS
  extension is checked over the certificate; an embedded one over the certificate without the SCT list and the SHA-256 of
  the issuer's key. A file that cannot be used is exit 2 before any connection. No inclusion proof is checked.
* `--leaf-issuer FILE`: the certificate of the issuer of certificate `[0]` (PEM or DER), used instead of the next
  certificate of the chain, for a server that sends the leaf alone or a file that holds it alone. It is not validated; a
  file that holds something other than certificates is exit 2.

Neither changes what `connect` trusts or any exit code: read the report, or the JSON members below.

**JSON.** `cert HOST:PORT --json` carries the detail as the members `detail` and `tickets` of its `observation` event;
`connect --json` writes a `detail` event after `handshake` and a `tickets` event before `result`, whose `tickets` member is
the count. `cert FILE --json` gains `chain_order` and `embedded_scts`. The members of `detail`:

| Member | Value |
|---|---|
| `server_hello_extensions`, `encrypted_extensions` | arrays of `{type, name, bytes, data, truncated}` (`data` is hex, cut at 16384 octets); `encrypted_extensions` is null below TLS 1.3 |
| `hello_retry_request` | null, or `{group: {id, name}, cookie_bytes, extensions}` |
| `key_share_group` | `{id, name}` or null |
| `server_supported_groups` | null, or an array of `{id, name}` |
| `record_size_limit` | `{offered: false, negotiated: null}` |
| `ocsp` | `{asked, stapled: [{certificate, bytes, sha256, decoded, signature, binding, status, reason, issuer, responder, produced_at, entries_total, entries_match_serial, entries: [{serial, status, revoked_at, this_update, next_update}], der, truncated}]}`; `signature` and `binding` are `verified` or `not_verified`, `status` is `good`, `revoked`, `unknown` or null (not established, `reason` says why), `issuer` is `chain`, `leaf_issuer_file` or null; the members from `responder` to `entries` are absent when the response does not decode, and the `entries` are as written, not verified |
| `scts` | `{asked, verified, from_extension_count, from_extension, from_certificate_count, from_certificate, errors}`; an SCT is `{source, certificate, verified, status, reason, entry_type, version, log_id, timestamp_ms, timestamp, signature_algorithm, signature_algorithm_id, signature_bytes, extensions_bytes}` |
| `certificate_request` | null, or `{signature_schemes, signature_schemes_cert, certificate_types, certificate_authorities_count, certificate_authorities: [{name, der, truncated}], extensions}` |
| `chain_order` | `{order, checked: "names_only", signatures_verified: false, first_break, off_path, root_sent, self_issued, reason}` |

`tickets` is `{count, waited_ms, list: [{lifetime_seconds, early_data_limit, bytes}]}`.

Everything in the block came from the peer: names and text are escaped as for certificates, lists are bounded, and a value that
does not decode is shown as octets.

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
| `server-extensions` | the extensions the server sent (HelloRetryRequest, ServerHello, EncryptedExtensions), each once, as `name(code)`, comma separated |
| `ocsp-staple` | the stapled OCSP response for the leaf as hex, empty when none (the octets only, nothing about them): `tlskit cert h:443 --show ocsp-staple \| xxd -r -p > staple.der` |
| `scts`, `sct-count` | the signed certificate timestamps of the handshake and of the chain (**not verified**), each `source:certificate:log-id:time:0xHHSS`, comma separated; and how many there are. For a file: the embedded ones |
| `client-cert-requested`, `client-cert-sigalgs`, `client-cert-types` | `yes` or `no`; the signature schemes of the request (empty for TLS 1.0 and 1.1); its certificate types (TLS 1.2 and below) |
| `server-groups` | the server's `supported_groups`, comma separated, empty when it sent none |
| `tickets`, `ticket-lifetime`, `early-data-limit` | how many session tickets arrived; the lifetime of the first in seconds; the early data limit of the first that allows 0-RTT. `connect --show` with one of these waits 250 ms for TLS 1.3 tickets |
| `hello-retry` | `yes` or `no` |
| `record-size-limit` | always empty (the tool does not offer the extension) |
| `chain-order`, `root-sent` | `ok`, `out-of-order`, `unlinked` or `unknown` (by name only); `yes`, `no` or `unknown`. Also for a file |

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

Each target is observed with one handshake, as `cert HOST:PORT` does it (no application data, **nothing trusted or
validated**), but without the two questions `cert` adds: the staple and the timestamps are not asked for, and `expiry` has
no `--ocsp` and no `--sct`, because it would show nothing of the answer. The dates are read as they stand in the
certificates and compared with this machine's clock; this is arithmetic for a reminder, not certificate validation.
**`ok` is a statement about dates**: a self-signed chain, a chain for another name and the chain of whoever intercepts the
connection are all `ok` when their dates are far off. Every run says so on stderr, above the table:

```text
NOT TRUSTED: the dates are read as the servers present them. No chain was validated, no name was checked and nothing was pinned; `ok` means not expiring within the window, not that the certificate is the right one.
```

* `--within DURATION`: a whole number and a unit, `s`, `m`, `h`, `d` or `w` (`90s`, `30m`, `12h`, `30d`, `4w`); default `30d`,
  at most 100 years. A certificate whose `notAfter` is within the window counts as `expiring`; exactly the window away is within.
* The status of a target is the worst of its chain: `ok`, `expiring`, `not_yet_valid` (`notBefore` is in the future),
  `expired`. `LEAF EXPIRES` is the leaf; `FIRST IN CHAIN` is the certificate that ends first, with its index, so an
  intermediate that expires before the leaf is seen.
* `unchecked` is a target that could not be checked, with the reason in its row: it could not be reached, the handshake
  failed, or a certificate of the chain could not be read (a chain with an unreadable certificate is not called good).
* Targets are arguments, and lines of `--targets-file PATH` (blank lines and `#` lines skipped, `-` is stdin; at most 1 MiB and
  10,000 targets in all; UTF-8, a byte order mark at the start is skipped). Rows come out in the order given. Every target
  is checked before the first connection: one that is not `HOST:PORT`, or not a name the handshake can carry, ends the run
  with exit 2 and a message that names the target and its line (``target `x` (line 7 of hosts.txt): ...``), with control
  characters of the line escaped.
* `--concurrency N` targets are checked at once (default 8, at most 64); `--timeout SECONDS` (10) bounds each one.
* `--address` and `--sni` are about one server and need exactly one target; `--ipv4` and `--ipv6` apply to all.
* The table is on stdout; the `NOT TRUSTED` line and the summary line of a non-zero exit are on stderr. `--quiet` prints
  neither the table nor the `NOT TRUSTED` line: the exit code is the answer. `--json` writes one `expiry` object per target
  (`target`, `status`, `peer`, `address`, `port`, `address_source` (the four `null` for a target that was never connected
  to), `leaf`, `soonest`, `chain`, `error`, `error_kind`; each
  certificate has `index`, `subject`, `not_before`, `not_after`, `not_after_unix`, `days_left`, `status`) and a `result` with
  `targets`, `ok`, `expiring`, `unchecked`, `within_seconds` and `now_unix`.

Exit 0 when everything is `ok`, 6 when some target is not, 7 when nothing is expiring but some target is `unchecked`:

```text
tlskit expiry --targets-file hosts.txt --within 21d --quiet || notify "certificates: exit $?"
```

## `diff`

```text
tlskit diff a.example:443 b.example:443                      # two or more servers
tlskit diff www.example:443 --all-addresses                  # every address of one name, IPv4 and IPv6
tlskit diff 192.0.2.1:443 192.0.2.2:443 --sni www.example    # two nodes by address, one name sent to both
tlskit diff --against saved.json www.example:443             # a server against what was saved earlier
tlskit diff mx1.example:25 mx2.example:25 --starttls smtp    # two mail servers, each upgraded first
```

```text
TARGET              STATUS     ADDRESS
192.0.2.1:443       observed   192.0.2.1:443
192.0.2.2:443       observed   192.0.2.2:443
[2001:db8::3]:443   observed   [2001:db8::3]:443

FIELD                VALUE                                                             TARGETS
cert[0].fingerprint  c373557f1daa42c878e497c9374c3154d93509650f6ac90775144bcfb80bac7c  192.0.2.1:443, 192.0.2.2:443
                     096688b37840e54f1bb328ecd8590ddf2d17c3f0c7a5f4d9f4bd864fcc66d40d  [2001:db8::3]:443
cert[0].not-after    2027-03-01T12:00:00Z                                              192.0.2.1:443, 192.0.2.2:443
                     2026-01-02T00:00:00Z                                              [2001:db8::3]:443

2 of 16 compared field(s) differ (--all shows the equal ones too)
```

Each target is observed as `cert HOST:PORT` observes it: one handshake with the same offer (the staple and the timestamps
are asked for; `--no-ocsp` and `--no-sct` decline, as there), no application data, **nothing trusted or validated**. That
the offer is the same is what makes a file `cert --json` wrote a fair baseline for `--against`. Equal means the servers present the same; it does not mean that either is the right server. The table shows
only the fields on which the sides differ, each distinct value on a line of its own with the targets that presented it (the
value of the first side first). `--all` shows the equal fields too, with `all` under `TARGETS`.

**The fields**, in the order of the table. Their names are the ones `--show` uses.

| Field | What |
|---|---|
| `version`, `suite`, `group`, `sigalg` | the negotiated protocol version, cipher suite, key exchange group and the scheme of the handshake signature |
| `alpn` | the ALPN protocol the server chose (`-`: none) |
| `ocsp` | `stapled` when the server stapled an OCSP response (it is asked for one unless `--no-ocsp`); the response is not read or compared, only whether there is one |
| `chain-length` | the number of certificates presented |
| `cert[N].fingerprint`, `cert[N].spki-fingerprint` | SHA-256 of certificate N (0 is the leaf) and of its public key, lower-case hex |
| `cert[N].subject`, `.issuer`, `.serial`, `.not-before`, `.not-after`, `.key`, `.sans` | as `cert` prints them; `.sans` is the names joined with `, ` |

A value of `-` is "none" (no ALPN, no names, a certificate that could not be read); `(no certificate)` is a field of a
certificate that a shorter chain does not have. What is **not** compared: the address, the name sent in `server_name`, the
timings, the size of a stapled response, and the handshake detail and tickets (the `detail` and `tickets` members are in
each `observation` of `--json`, uncompared; `diff` does not wait for tickets). The hello flags (`--alpn`, `--max-version`,
`--groups`, `--no-ocsp`, ...) and `--starttls` and `--proxy` shape every observation of the run alike.

* `--all-addresses` takes exactly one `HOST:PORT`, resolves the name and observes every address it has (IPv4 and IPv6;
  `--ipv4` or `--ipv6` restricts), each with HOST in `server_name`. The targets of the table are then the addresses. A name
  with more than 64 addresses is refused (exit 4) rather than compared in part. A name with one address is exit 0 with a
  warning that there was nothing to compare. This is the resolver's answer on this machine at this moment: a load balancer
  that hands out different addresses to different clients shows only the ones it gave here.
* `--sni NAME` sends the same name to every target, which is how two nodes are compared by address
  (`tlskit diff 192.0.2.1:443 192.0.2.2:443 --sni www.example`). `--address` needs exactly one target (so it goes with
  `--against`) and excludes `--all-addresses`.
* `--chain-only` compares the certificates only (`chain-length` and the `cert[N]` fields).
* `--concurrency N` targets are observed at once (default 8, at most 64); `--timeout SECONDS` (10) bounds each one. At most
  256 targets. The same target given twice is observed twice and the second is labelled `HOST:PORT (2)`.
* A target that could not be observed (not reached, handshake failed, timed out) has the status `unchecked` and its reason in
  its row, and takes no part in the comparison.

### `--against FILE`: a saved observation

```text
tlskit cert www.example:443 --save saved.json --quiet        # once: save what the server presents today
tlskit diff --against saved.json www.example:443 --quiet || notify "www.example changed: exit $?"
tlskit diff --against chain.pem www.example:443 --all-addresses     # every node still serves the saved chain?
```

The saved side is the first side of the comparison, labelled `baseline`; one or more targets (or `--all-addresses`) are
compared with it and with each other. **The saved format is what the tool already writes**, and `-` reads it from stdin:

| File | Written by | What it knows |
|---|---|---|
| a saved observation | `tlskit cert HOST:PORT --save FILE` (the `observation` object alone); also the whole output of `tlskit cert HOST:PORT --json` (the `connected`, `observation` and `result` lines; the `observation` object is the one that is read, and it may be reformatted over several lines) | the connection and the chain |
| saved certificates | `tlskit cert FILE --json` (the `cert` object with `certificates`; the `result` line after it is skipped) | the chain only |
| a PEM chain | `--save-chain PATH`, or any file of `CERTIFICATE` blocks, leaf first | the chain only |
| one DER certificate | | the chain only (a chain of one) |

Of the `observation` object these members are read: `version`, `suite`, `group`, `signature_scheme`, `alpn` (strings or
`null`), `ocsp` (an array; empty is "none stapled"), and `chain`, an array of objects with `sha256` (required, 64 hex
digits), `spki_sha256`, `subject`, `issuer`, `serial`, `not_before`, `not_after`, `public_key` (strings or `null`) and `sans`
(an array of strings). A member that is missing is not known and is not compared; every other member is ignored
(`peer`, `sni`, the timings, `suite_id`). A file that knows the chain only is compared on the chain only. Save and compare
with the same hello flags: a baseline saved with `--alpn h2` differs in `alpn` from a run without it.

The file is not trusted to be well formed: at most 4 MiB, JSON nested at most 32 deep, at most 64 certificates, exactly one
`observation` (or `cert`) object, no object that names a member twice, no number that is not a whole number. A file that
does not hold up is exit 1 (`baseline_unreadable`), a file that cannot be read is exit 4, and either ends the run before a
name is resolved or a connection made. A `cert` run that failed wrote no `observation`, so its output is refused as a
baseline. A file in UTF-16 (what `> saved.json` leaves in Windows PowerShell 5.1) is refused with that reason and the way
out, `--save`.

### Output and exit codes of `diff`

The table is on stdout; the statement that nothing was trusted and the summary line of a non-zero exit are on stderr.
`--quiet` prints nothing but warnings and that summary line: the exit code is the answer. `--json` writes, in order: `resolved`
(`name`, `addresses`; with `--all-addresses`), `baseline` (`target`, `source`, `format` `observation`/`certificates`/`pem`/`der`,
`certificates`, `fields`), then per target an `observation` (the object `cert HOST:PORT --json` writes, with `target` added) or
an `unchecked` (`target`, `peer`, `address`, `port`, `address_source` (the four `null` when no connection was made), `error`, `error_kind`), then one `field` per field that
differs (every compared field with `--all`: `field`, `differs`, `values`, each value with `value` (a string or `null`),
`absent` and `targets`), then the `result` (`outcome` `ok`/`different`/`unchecked`, `targets`, `observed`, `unchecked`,
`baseline`, `fields`, `differing`).

| Code | `diff` |
|---|---|
| 0 | every target was observed and no compared field differs |
| 1 | the file of `--against` is not a saved observation or chain (`baseline_unreadable`) |
| 2 | usage (found before the file is opened, a name resolved or a connection made) |
| 4 | the file of `--against` could not be read; the name of `--all-addresses` does not resolve or has more than 64 addresses |
| 7 | no compared field differs, but some target could not be observed |
| 8 | some compared field differs |

8 wins over 7: a difference among the targets that answered is a definite answer, and the summary line still says how many
did not answer. When fewer than two sides are left nothing was compared, which is 7 and never 0.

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
| `opt-in` | implemented, not offered unless `--suites`, `--groups` or `--sigalgs` (DTLS 1.3: `--dtls-version 1.3`) names it |
| `library` | in the library, with no flag of this tool: the RSA key transport suites |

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
in the certificate entry, TLS 1.2 in a `CertificateStatus` message) is counted and shown as `ocsp [entry] N octets (NOT validated
on this line: see OCSP staple)`, and is the `ocsp` array of the `handshake` event (`entry`, `bytes`). `none stapled` says the
server sent none. The response is decoded and judged in the handshake detail (above); that changes neither what is trusted
nor the exit code.
`--sct` sends `signed_certificate_timestamp` (RFC 6962 section 3.3.1) so that a server may send timestamps in the handshake;
they are decoded and shown in the handshake detail, and verified only under the log keys of
`--sct-log-keys`. A hello whose ceiling is TLS 1.1 or lower carries neither.

**Trust.** The default is to refuse (exit 3) and print the chain and the `--pin` lines that would admit it.
`--ca-file FILE` or `--roots PATH` validates the chain and the name to those certificates
([Trust anchors](#trust-anchors-roots---roots---system-roots)). `--pin sha256:<hex>` (the leaf certificate) or
`--pin spki-sha256:<hex>` (its public key), comma separated; beside anchors both must hold.
`--insecure` accepts any chain, always with a warning (also under `--quiet` and as a `warning` event in `--json`). Whatever
the mode, the handshake signature is verified under the leaf key. Without anchors, names, validity and revocation are not checked.

### `connect --json`

One object per line: `warning` (`--insecure`, a legacy version), `connected`, `chain` (on a failure), `handshake`, `detail`,
`keylog`, `data_sent`, `data_received`, `closed`, `tickets`, and always last `result`. `detail` and `tickets` are described
under [The handshake detail](#the-handshake-detail). The `handshake` event:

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
`certificates`, `bytes_sent`, `bytes_received`, `tickets` (how many session tickets arrived) and `peer` on a success. Application data is counted, never written, in
`--json` mode, and no secret appears. The certificate fields are **display only**, from `tlskit-pki`'s summary, never a trust decision.

### Bounds

* What is sent (stdin, `--send-file`, `--send`) is held in memory: at most 64 MiB (`MAX_SEND`); more is a usage error (exit 2).
  `dtls connect` has the same limit.
* What is received is written as it arrives and counted; at most `--max-receive BYTES` (default 256 MiB) of application data
  is accepted: at the limit the output stops, the connection is dropped and the run ends with exit 4 and the counts.
* A peer that sends nothing is bounded by `--timeout`, a slow one by `--idle`; every record is bounded by the record layer
  (no length from the peer is trusted); `inspect` reads at most 16 MiB.
* The handshake detail lists at most 64 extensions, schemes, CA names and tickets and 32 timestamps per list and counts the
  rest; the facts of at most 16 tickets and 16 stapled responses are kept; hex in the JSON is cut at 16384 octets per value
  (`truncated` says so); at most 32 certificates are examined for order and embedded timestamps.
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
A key log lets whoever holds it read the connection: `--keylog` is for test traffic only (RFC 9850 section 1.1).

## CNSA 2.0 and ML-DSA

`connect --cnsa2` and `listen --cnsa2` run the CNSA 2.0 presets of the library (`draft-becker-cnsa2-tls-profile`, an Internet-Draft, work in progress): TLS 1.3, `TLS_AES_256_GCM_SHA384`, `MLKEM1024`, `mldsa87`, no early data. The tool does **not** check the certificate chain or revocation status against the profile: trust is `--pin`, as everywhere in this tool.

* `connect --cnsa2` refuses (exit 2) `--min-version`, `--max-version`, `--legacy-tls`, `--fallback-scsv`, `--suites`, `--groups`, `--sigalgs`, `--ems`, `--insecure`, `--allow-missing-digest-null` and `--session-file`. A `--cert`/`--key` must be ML-DSA-87. A certificate request that cannot be answered with it fails the handshake.
* `listen --cnsa2` needs an ML-DSA-87 `--key` and refuses `--min-version`, `--max-version`, `--suites`, `--groups` and `--request-client-cert` (a requested certificate is required: use `--require-client-cert`).

ML-DSA keys are PKCS #8 PEM files (`seed`, `expandedKey` or both, RFC 9881), named by path, never given on the command line. Without the preset a client must list the schemes (`--sigalgs mldsa87`), and a listener with an ML-DSA key serves TLS 1.3 only. The `dtls` commands have no preset (`dtls connect --dtls-version 1.3` can name an ML-DSA scheme with `--sigalgs`), and `dtls listen` refuses an ML-DSA key (DTLS 1.2 has no such scheme).

## An external PSK beside certificates (RFC 9973)

`connect --external-psk-file PATH` and `listen --external-psk-file PATH` use the key in `PATH` **together with**
certificate authentication (`tls_cert_with_extern_psk`): the server still proves its certificate, and the PSK is mixed into
the key schedule beside the ephemeral exchange. It is required on both: no handshake without it, TLS 1.3 only, and no
ticket is issued or kept (`--session-file` is refused). The file has one line `IDENTITY HEXKEY [sha256|sha384]` (blank and
`#` lines aside); the key is at least 16 octets, with `--cnsa2` at least 32 and SHA-384. Give the file the same protection
as a private key. Make the key with a cryptographic generator, one per pair of peers, for example
`openssl rand -hex 32`. The identity goes on the wire in clear. `listen` serves only the cipher suites of the key's hash.
These commands are the only external-PSK options; there is no PSK-only mode in the tool.

## `dtls connect`

```text
tlskit dtls connect lab:4444 --pin sha256:<hex> --send ping
tlskit dtls connect lab:4444 --dtls-version 1.3 --pin sha256:<hex> --show version,suite,pin
tlskit dtls connect lab:4444 --insecure --save-chain peer.pem
```

`--keylog PATH` appends the secrets in the `SSLKEYLOGFILE` format (RFC 9850), for test traffic only: `CLIENT_RANDOM` in
DTLS 1.2, the handshake, `_0` application and exporter labels in DTLS 1.3. The file is as for `connect --keylog`.

`--dtls-version 1.2|1.3` offers that one version (default 1.2). It does not fall back: a server that speaks only the other
version fails the handshake. `--suites`, `--groups` and `--sigalgs` are those of the version offered (`--groups` with
`x448` in both, the ML-KEM groups in 1.3 only); `--ems` is a DTLS 1.2 policy and is refused with 1.3. Trust, exit codes and
`--timeout` are those of `connect`. `--save-chain PATH` and `--show` work as on `connect` (a `--show` run exchanges no data,
so it excludes `--send` and `--send-file`), except that `group` and the fields that come from the server's handshake
messages (`server-extensions`, `ocsp-staple`, `client-cert-*`, `server-groups`, `tickets`, `ticket-lifetime`,
`early-data-limit`, `hello-retry`, `record-size-limit`) are refused before anything is sent: the DTLS engines do not report
them here. There is no `--cert`/`--key`, no resumption, no ALPN and no connection ID flag.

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

One handshake attempt per candidate (version, suite, group, signature scheme, certificate status), each offering that
candidate alone in its own category and every probed value of the other two (the ffdhe and ML-KEM groups aside); no certificate is validated. `--timeout` per attempt (5), `--concurrency` (1, at most 16).

The table is on **stdout**, one heading per category and one line per candidate, so `tlskit probe h:443 > report.txt` and
`| grep` work as they do for `cert`, `expiry` and `diff`. One line stays on stderr: the target, the address that was
used, and that no certificate is validated. `--quiet` prints no table. `--json` writes `connected` (`peer`, `address`,
`port`, `address_source`, `name`, `connect_ms`, `pre_tls`), a `pre_tls` event per step of `--proxy` and `--starttls`, one
`probe` object per candidate (`category`, `name`, `version`, `outcome` `accepted`/`rejected`/`failed`/`timeout`, `detail`)
and a `result` with the same four address members, `attempts` and `accepted` (the number of lines whose `outcome` is
`accepted`).

The output is bounded: one line per candidate. Against a server that speaks TLS 1.3 and 1.2 that is 65 attempts (2 versions;
for TLS 1.3 5 suites with the two CCM ones, 5 groups from `x25519` to `secp521r1` and `x448`, the five ffdhe and six ML-KEM
groups, 11 signature schemes, 1 status; for TLS 1.2 10 suites with the four `ECDHE_ECDSA` CCM ones, 5 groups, 14 signature
schemes, 1 status). `--legacy-tls` adds TLS 1.1 and 1.0 with their four AES-CBC-SHA suites and three groups (the legacy
engine has no `secp521r1`, no `x448`, no `signature_algorithms` and no status request). The signature schemes include
`ed25519`, `ed448`, `ecdsa_secp521r1_sha512` and `rsa_pss_pss_sha256/384/512`. The version attempts offer all of the
probed suites, groups (ffdhe and ML-KEM aside) and schemes, so that a server limited to CCM, to `x448`, or with an EdDSA,
P-521 or `id-RSASSA-PSS` key is found to speak the version at all; a server that accepts only ffdhe or ML-KEM groups is
not found this way. The `certificate status` attempt sends `status_request` and reports `stapled (N octets, not validated)`
when the handshake completed with an OCSP response, or `rejected (no response stapled)`; the response is never parsed.

## `inspect` and `cert`

```text
tlskit inspect capture.hex            # hex text or raw octets, auto-detected
tlskit inspect datagrams.bin --dtls
tlskit cert chain.pem                 # every certificate, fingerprints, the --pin text
tlskit cert server.der --json
tlskit cert chain.pem --show pin      # one value (see `--show` above)
```

`cert FILE --json` writes one `cert` object (`certificates`, `chain_order`, `embedded_scts`) and then the `result` line of
every command (`trust: "none"`, `certificates`); a file that cannot be read (exit 4, `io_error`), PEM text without a
certificate (exit 1, `not_a_certificate`) and a usage error (exit 2) end with a `result` line alone. The message is on
stderr in every case.

## Trust anchors: `roots`, `--roots`, `--system-roots`

`tlskit connect HOST:PORT --ca-file FILE` (or `--roots PATH`, which also takes a directory; both also on `dtls connect`)
validates the chain the server sends to those certificates, at this machine's clock:

* a path to an anchor, signatures, validity periods, basic constraints, key usage, `serverAuth`, name constraints and
  unknown critical extensions (RFC 5280);
* the name against `subjectAltName` (RFC 9525): `--sni`, or else the HOST as typed, an address against `iPAddress`;
* a stapled OCSP response, when the server sends one. **No CRL and no OCSP responder is fetched**: the report says
  `revocation NOT checked` (JSON `"revocation":"not_checked"`), or that the stapled response says good.

A refused chain is exit 3 with a `reason` in the JSON (`unknown_issuer`, `expired`, `not_yet_valid`, `bad_signature`,
`name_mismatch`, `not_a_ca`, `wrong_purpose`, `name_constraint_violation`, `bad_stapled_status`, `pin_mismatch`, ...) and
the `certificate` it is about. `--pin` beside the anchors means both. A leaf certificate given as its own anchor is
refused: pin it.

`--system-roots` is **refused with exit 2 before any connection**: validating to the system's anchors belongs to
`certpath` (`ROADMAP.md` D37).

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
| `roots_unreadable` | 4 | it exists and cannot be read, or is neither a file nor a directory (also an entry of a directory: a pipe, a socket or a device is never opened) |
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

* **No system trust store** for `connect` (`--system-roots` is refused; D37), no CRL or OCSP fetching, and no must-staple
  (RFC 7633). `tlskit roots --system-roots` does not exist for Windows and macOS (D25).
* **A stapled OCSP response is not decoded in the report**: it is shown as octets and marked as such. Only chain
  validation (`--ca-file`, `--roots`) concludes anything from it. **Signed certificate timestamps are decoded and not verified** (no list of logs). **No record
  size limit** is offered (the tool has no option for the library's `record_size_limit`). The certificate request of a TLS 1.0 or 1.1 server is not
  reported. `ROADMAP.md` has an open row for each.
* Encrypted private keys are refused (above); no password input path exists.
* `listen` serves one connection at a time and is a test peer; `dtls listen` serves one association; `listen --groups` serves `secp521r1` (TLS 1.3 and 1.2) and the ffdhe groups (TLS 1.3 only, RFC 10015),
  each only when named (the defaults are unchanged).
* Keys: `connect --cert` refuses (exit 2, before connecting) a `--key` that is not the key of the first certificate, as
  `listen` and `dtls listen` do.
* Keys: `--key` of `listen`, `dtls listen` and `connect --cert` reads RSA, **RSASSA-PSS** (`id-RSASSA-PSS` PKCS#8, signed with
  `rsa_pss_pss_*`, and only with the hash its parameters name), P-256, P-384 and **P-521** keys. A leaf with such a key is
  verified by `connect` and `dtls connect` (strictly: an `rsaEncryption` key never goes with `rsa_pss_pss_*`, an `id-RSASSA-PSS`
  key only with them). The default hello does not offer `ecdsa_secp521r1_sha512` or `rsa_pss_pss_*`: name them with `--sigalgs`.
  `listen --require-client-cert` asks over a list that includes both. TLS 1.2 with an `id-RSASSA-PSS` key uses the same
  `rsa_pss_pss_*` values (OpenSSL does too).
* `inspect` names code points only from the RFC that defines them; GREASE values (RFC 8701) are shown as `GREASE(0x0a0a)`; the
  hybrid ML-KEM groups (0x11ec) and the ML-DSA schemes have no RFC in the corpus and stay `unknown_*`.
* `--version` prints the package version only (a commit hash would need a build script).
* No `tlskit connect` reuse of one connection for several requests, no HTTP layer, no client-side `--cert` for DTLS, and no DTLS 1.3 in
  `dtls listen`.
* `--starttls` and `--proxy`: no proxy over TLS (`https://`), no proxy authentication but Basic and SOCKS5
  username/password, no SOCKS4, no proxy from the environment; IMAP and ManageSieve literals in the upgrade replies are
  refused. **No real server of the twelve protocols and no real proxy was contacted**: the peers of the tests are fakes
  written from the same specifications as the client (`docs/notes/cli-starttls-proxy.md`).
* One flag has two shapes: `--legacy-tls 1.0|1.1` on `connect`, `cert`, `expiry` and `diff` (the floor), and the switch
  `--legacy-tls` on `probe` (try both). `expiry` and `diff` print no line for what `--starttls` or `--proxy` learned.
* `diff` compares what one resolver answer and one handshake per address show: it does not ask every name server, does not
  repeat a handshake to find a node behind one address, and has no flag to leave single fields out (only `--chain-only`).
* `expiry` reads this machine's clock and has no flag to evaluate at another time. Its status word for a chain whose dates
  are fine is `ok`, beside the `NOT TRUSTED` line; another word is the owner's to choose.
* `cert FILE` shows octets that are not PEM as one DER certificate that could not be read, and exits 0 (as before this
  change); `not_a_certificate` is for PEM text without a `CERTIFICATE` block.
* Interop evidence is the hand runs in `docs/notes/cli.md` against OpenSSL, Python `ssl`, Schannel and curl; the polish of
  this change (`--json` fields, `serve`, `help`, the bounds) was tested against the crate's own peers and scripted servers only.
* A man page file is not generated: `tlskit help <command>` is the manual.
