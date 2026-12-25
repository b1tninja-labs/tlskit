# `--starttls` and `--proxy` of the command line (branch `cli-starttls-proxy`, 2026-12-25)

The reference is `docs/cli.md`, section "Before the handshake". This note records what was built, why it is shaped this
way, what the evidence is and is not, and what is left. The sources are in `docs/sources.md`, section "The command line's
`--starttls` and `--proxy`".

## What was built and where

| File | What |
|---|---|
| `tlskit-cli/src/pretls.rs` | the five flags, `apply` (flags to steps), `Wire` (the only way a step reads), `Notes` (what the steps learned, for the report), `shown`/`kept` (peer text for a terminal and for JSON), `plain_host` |
| `tlskit-cli/src/starttls.rs` | `Protocol` (twelve words) and the step `StartTls`: one function per exchange |
| `tlskit-cli/src/proxy.rs` | the step `Proxy`: HTTP CONNECT and SOCKS5, `Credentials` (redacting `Debug`), `load_credentials`, `base64` |
| `tlskit-cli/tests/pretls.rs` | 20 tests against fakes written in the file |

Both are `PreTls` steps of the seam the branch `cli-foundation` left in `reach.rs` (`docs/notes/cli.md`, "The pre-TLS seam").
The changes to shared files are small: `Reach` has a field `notes`; `Reach::from_args` calls `pretls::apply`, which does
nothing for a command whose `Spec` lacks the flags (`dtls connect`); `connect`, `cert`, `expiry` and `probe` add
`pretls::flags()` to their flags; `connect`, `cert` and `probe` print the notes after `Reach::open`, on success and on
failure. No command builds a step itself.

## Decisions

* **The upgrade is all or nothing.** A server that does not advertise the upgrade is refused before the command is sent; a
  refused command ends the run. There is no flag to continue in the clear: the tool is for looking at TLS, and a fallback
  is the downgrade RFC 7457 section 2.2 ¶2 describes.
* **One flag, twelve words.** `--starttls PROTOCOL` rather than a flag per protocol; `lmtp` and `xmpp-server` are words of
  their own because the exchange differs in one token (`LHLO`, `jabber:server`).
* **`--starttls-name` has two meanings by protocol** and the help says so: the client's name in `EHLO`/`LHLO`, the server's
  domain in the XMPP `to`. One flag was asked for; the alternative is two flags of which each protocol takes one. The
  default `EHLO` argument is the local address as an address literal (RFC 5321 section 4.1.3), because the standard library
  has no host name and a made-up domain would be a false statement to the server.
* **Nothing is read ahead.** `Wire` takes one octet at a time from the socket (a system call each; the exchanges are a few
  hundred octets). A buffered reader would be faster and would be the injection bug: what it had read beyond the go-ahead
  would either be lost or have to be handed to the TLS engine.
* **The injection guard is a look, not a read.** After the go-ahead `Wire::nothing_pending` peeks the socket without
  blocking. An octet there ends the run (exit 1, `protocol_error`, with a message that names the attack). Nothing can make
  the check complete, since cleartext may arrive a moment later; what arrives later is in the socket when the TLS driver
  reads, is parsed as a record and fails the handshake. That is the first of the two behaviours RFC 9051 section 6.2.1 ¶4
  allows a server; for a client both outcomes are a failed run, and in neither is the cleartext interpreted. The
  PostgreSQL documentation asks for exactly this (read one byte, or treat more as a violation).
* **The same guard runs for `mysql`**, which has no go-ahead: after the SSLRequest is written nothing may be waiting.
* **What the server said is displayed and marked.** The `pre_tls` event carries `"trusted":false`, and the report line is
  under `before TLS`. RFC 3207 section 4.2 and its siblings require a client to discard what it learned before the
  handshake; the tool holds on to it only long enough to print it.
* **A proxy refusal is exit 4, a STARTTLS refusal exit 1.** A proxy that says no means the server was not reached, which is
  what 4 means everywhere else. A server that has no TLS was reached and failed to do what was asked: 1, with its own
  `outcome` word so that a script can tell it from a handshake failure. `expiry` counts both as `unchecked` (7).
* **Credentials come from a file and go nowhere else.** `--proxy-auth-file`; a URL with `user:pw@` is refused rather than
  parsed, so that nobody learns to put them there. The Basic header is sent with the first request rather than after a 407:
  the user asked for it by giving the file, and a second connection would double every bound. The report says that the
  credentials went to the proxy in the clear.
* **`--proxy-header` is one field**, because the parser refuses a repeated flag. `Host` and `Proxy-Authorization` are
  refused.
* **The peer address in the report is the proxy's** (`peer`, `address`, `address_source` describe the TCP connection). The
  target is in the `proxy` line and in `name`. `--address`, `--ipv4` and `--ipv6` apply to the proxy, as the seam defined.
  With `socks5://` the target's name is resolved by the standard resolver and the first address is used; the family flags
  do not reach that lookup.
* **No `FEAT` for FTP.** RFC 4217 section 6 makes it a statement by servers that support `FEAT`, so its absence proves
  nothing; `AUTH TLS` is the question.
* **IMAP and ManageSieve literals are refused**, not read. They are legal in the replies concerned and no server in the
  examples of the specifications sends one there; reading them would be a second parser for a case with no evidence.
* **XMPP is read as tags, not as XML.** `Wire::tag` finds `<...>` with quoted attribute values respected, and the step
  matches element names with the prefix `stream` (RFC 6120 section 4.8.5 ¶4 allows insisting on it). No entity, comment or
  CDATA handling: a server that needs one before `<proceed/>` gets a `protocol_error`.

## Evidence, and what it is not

**No third-party server or proxy was used, and none is claimed.** Every peer is a fake in `tests/pretls.rs`, written from
the same readings as the client, in front of `tlskit listen`. The tests therefore show that the tool sends the octets the
specifications give (the fakes record them and the tests compare them literally: the 31 octets of the LDAP request, the 8 of
the SSLRequest, the 36 of the MySQL one, each command line), that the handshake after the exchange is with the server
behind it (the leaf fingerprint), and that it survives what a hostile peer can answer. They do not show that any real
server accepts it. The two database exchanges are the weakest in that respect, since their sources are documentation
pages rather than a specification with examples (`docs/sources.md` marks what is unverified).

The fakes:

* `front(protocol, mode, backend)`: the upgrade exchange of one protocol in one of four modes (`Good`, `NoOffer`, `Refuse`,
  `Inject`), then a relay of every octet to and from `backend`.
* `http_proxy` and `socks_proxy`: read the request, record it, answer, relay to the backend whatever name was asked for.
  The targets are names under `.invalid`, so a run can only succeed through the proxy.
* `scripted` (write these octets and end) and `stalled` (write and stay silent), for malformed input and for timeouts.
* A fake that has nothing more to say ends its side of the connection and records whatever the client still sends as
  `EXTRA`: a client that wrongly goes on fails at once instead of waiting, and the tests assert that no refusal is followed
  by anything.

## Mutation checks (2026-12-25, one at a time, each restored; `cargo test -p tlskit-cli --test pretls <filter>`)

46 mutants, all caught.

| Mutant | Caught by |
|---|---|
| no check for pending cleartext after the go-ahead | `cleartext_behind_the_go_ahead_is_refused_and_never_read_as_protocol_data` |
| pending cleartext is read away and the handshake goes on | the same |
| `Wire::line` without its bound; `Wire::octet` without the exchange bound | `malformed_and_oversized_replies_end_the_run_without_echoing_them` |
| a timeout per read instead of one deadline | `a_silent_or_dripping_server_is_cut_off_at_the_timeout` |
| `shown` without escaping; without the cut; the greeting in JSON not cut | `what_the_server_said_is_escaped_and_cut_before_it_is_shown` |
| `plain_host` accepts anything | `usage_errors_are_found_before_any_connection` |
| smtp, pop3, xmpp: the command sent although not advertised; mysql: SSLRequest without `CLIENT_SSL` offered; xmpp: another feature taken for `<starttls/>` | `a_server_that_does_not_offer_tls_is_refused_and_is_sent_nothing_more` |
| imap: PREAUTH not refused; ldap: any `resultCode` accepted; ldap: a notification taken for the answer; postgres: `N` accepted; xmpp: `<failure/>` accepted; ftp: any reply below 500 accepted; nntp: 580 accepted | `a_refused_upgrade_command_ends_the_run` |
| mysql: SSLRequest without the `CLIENT_SSL` flag; ldap: `requestName` with the universal tag; lmtp says `EHLO`; `apply` not called | `every_protocol_upgrades_and_the_handshake_that_follows_is_the_servers` |
| imap: a literal read as a line; no bound on the lines of a reply | `malformed_and_oversized_replies_end_the_run_without_echoing_them` |
| http: 3xx and 4xx open the tunnel; no bound on header lines; a four-digit status read as its first three | `an_http_proxy_that_refuses_or_misbehaves_ends_the_run` |
| http: an interim answer taken as final | `an_http_proxy_tunnels_with_connect_and_the_handshake_is_the_targets` |
| the content of the credentials file in an error; any text as a field name; credentials in the URL accepted; `cert FILE` takes `--starttls` silently | `usage_errors_are_found_before_any_connection` |
| `Debug` of `Credentials` shows them | `the_values_of_the_flags_parse_as_documented` |
| base64 with the URL-safe alphabet; without padding | `base64_is_the_encoding_of_the_specifications` |
| `socks5` and `socks5h` swapped; a DOMAINNAME bound address read as four octets | `a_socks5_proxy_tunnels_by_name_or_by_address` |
| socks: a failure reply opens the tunnel; the version of the method reply unchecked; refused credentials accepted | `a_socks5_proxy_that_refuses_or_misbehaves_ends_the_run` |
| http: the credentials in `Authorization` | `proxy_credentials_come_from_a_file_and_appear_nowhere_else` |
| the upgrade runs before the tunnel | `a_tunnel_and_an_upgrade_compose_and_every_connecting_command_takes_them` |

## Not built

* A proxy over TLS (`https://`): it needs a TLS session to the proxy, the CONNECT inside it, and a second session through
  the first. The drivers of `tlskit-io` run an engine over a socket, not over another engine. The scheme is refused by name.
* Proxy authentication other than Basic and SOCKS5 username/password (no Digest, Negotiate or GSSAPI, although RFC 1928
  section 3 says a compliant implementation MUST support GSSAPI: this client is not one in that respect); SOCKS4; proxy
  settings from the environment (`HTTP_PROXY`), on purpose: the tool does nothing that the command line does not say.
* A second `--proxy-header`; a chain of proxies.
* `--starttls` for other protocols with an upgrade (ACAP, MUPDATE, IRC, Telnet), and LDAP or XMPP checks beyond the one
  exchange (no root DSE query, no `supportedExtension`).
* The upgrade facts as `--show` fields, and a column for them in the `expiry` table.
* There are no `#[ignore]` stubs in this change: nothing was left half-built behind a test name.

## For the owner

1. Is exit 4 right for a proxy refusal and exit 1 for a STARTTLS refusal, with the outcome words `proxy_refused` and
   `starttls_refused`?
2. `--starttls-name` means the client's name for SMTP and the server's domain for XMPP. Keep one flag, or split it?
3. The default `EHLO` argument is the local address literal. Some servers score that as spam-like; the alternative is to
   require `--starttls-name` for SMTP.
4. Credentials are sent to an HTTP proxy with the first request. The alternative is to wait for a 407 and reconnect.
5. Should `peer` in the report be the proxy (as now) or should a tunnelled run say `peer` differently?
6. A real-server check of each exchange is the missing evidence. It cannot be a test here (no third-party peer in the dev
   set); a one-off manual run recorded in `docs/notes/cli.md` under "Interop" is the existing pattern.
