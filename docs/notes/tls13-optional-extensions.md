# The B6 leftovers: `supported_groups` in EncryptedExtensions and `certificate_authorities` in a ClientHello

Branch `tls13-optional-extensions`, 2026-12-19. Code: `src/tls13_server.rs`, `src/tls13.rs`, `src/tls13_client.rs`, `src/tls.rs`.
Tests: `compliance_rfc9846::server_supported_groups_and_certificate_authorities_not_implemented` (the filled stub of the ROADMAP row),
`tls_facade::the_facade_sends_certificate_authorities_and_reports_the_servers_groups`. Specification text read: RFC 9846 4.3.4 and 4.3.7
(`docs/sources.md`).

## What the row asked for, and what was already there

The row (`The small optional extensions left over from backlog B6`) names two things: a server that prefers another group
sends `supported_groups`, and `certificate_authorities` is carried in a ClientHello and used for a server's chain choice.
The other directions were built in B1 (`docs/notes/clientauth.md`): a server's CertificateRequest carries
`ClientAuthConfig::certificate_authorities`, and a client's `select_credential` / `ClientCredential::issuers` use that list.
Nothing there changed.

## `supported_groups` in EncryptedExtensions (4.3.7 paragraph 7)

* `ServerExtension::SupportedGroups` is a new entry of `ServerConfig::extensions`. It is **in no default list**, so the
  EncryptedExtensions of every existing configuration are the same octets (the RFC 8448 traces are untouched).
* What it sends: every group of `ServerConfig::groups`, in the server's order ("this extension SHOULD contain all groups the
  server supports"). Each configured group needs its secret, so the configured list is the supported list.
* When it sends it: only when the group of the key exchange is not `groups[0]` (the server "has a group it prefers to the
  ones in the `key_share` extension but is still willing to accept the ClientHello"). Not sent when the first group was used
  (nothing to update), not for a `psk_ke` handshake (no key exchange, no group), and not after a HelloRetryRequest that
  selected the first group. It is sent also when the server's preferred group is one this client does not support: the
  paragraph's trigger is the server's preference, and the client may add the group later. A caller that wants it
  unconditionally still has `ServerExtension::Raw { typ: 10, .. }` (unchanged); the entry and a raw entry together are a
  duplicate-extension error.
* The client (`tls13::Handshake`, `tls13::Client`, `tls::Client`): `server_supported_groups() -> Option<Vec<u16>>`. The
  engine validates the list when EncryptedExtensions arrive (`NamedGroup named_group_list<2..2^16-1>`: an odd length or an
  empty list is `decode_error`; a repeated group is `illegal_parameter`, which paragraph 6 allows a recipient to do and a
  fail-closed client does) and then only records it. "Clients MUST NOT act upon any information found in `supported_groups`
  prior to successful completion of the handshake" holds because nothing in the engine reads it; row 4.3.7-p7-s1 stays as it was.
* Not done: an unsolicited `supported_groups` is accepted only by a client that offered the extension (the existing
  `classify` rule). A client that sends no `supported_groups` is a PSK-only `psk_ke` client, to which this server sends none
  (no group was used), so allowing it unasked in the client was left out rather than added untested.

## `certificate_authorities` in a ClientHello (4.3.4)

* Client: `ClientExtension::CertificateAuthorities(Vec<Vec<u8>>)` (names, DER, opaque: decision D8, nothing is parsed),
  `Config::with_certificate_authorities` (puts it after `signature_algorithms` and `signature_algorithms_cert`, replaces an
  earlier entry), the facade's `ConfigBuilder::certificate_authorities` (empty: no extension; TLS 1.3 part of the combined
  hello only, as the other TLS 1.3 extensions). Validation: at least one name, no empty name, the list at most 2^16-1 octets
  with its length prefixes. The second ClientHello after a HelloRetryRequest repeats it because the extension list is replayed.
* Server: the ClientHello's list is parsed (a malformed list, an empty name or trailing octets is `decode_error`, as for
  `signature_algorithms_cert`) and given to the selector as `CredentialRequest::certificate_authorities` (`None`: none sent).
* Selection: `ServerCredential::issuers` (the caller states them, like `ClientCredential::issuers`; `with_issuers`) reach the
  selector as `CredentialInfo::issuers`. `NameSelector` keeps its order: the name pool, the signer's scheme, the certificate
  type, then the chain-signature fit (`Fits`, else `Fallback`). Inside each fit class a chain **trusted** by the list (it states
  no issuers, or one of them is listed; octet equality; no list sent counts as trusted) comes before one that is not. The CA
  list never refuses a chain: it is a SHOULD, and a chain the client does not trust fails in the client's own validation anyway.
  The signature rules outrank it (4.5.1.2: a chain whose signatures the client cannot verify is no use even when issued under
  a trusted CA); the test pins that order. With no list in the ClientHello, or no issuers stated, the choice is exactly the old one.

## Evidence and limits

No third-party peer was run: the evidence is the crate's own client and server (loopback in the tests) and the specification
text. Mutations tried (each restored): always sending `supported_groups`; no duplicate check in the client; the server ignoring the
list in selection; the server never passing the list to the selector; accepting an empty name in the server's parse and in the
client's validation; dropping the untrusted-chain fallback (a chain is then refused); placing the extension before
`signature_algorithms`; hiding the `SupportedGroups` entry from the duplicate-extension check. Each failed the test named above.

Decisions left to the owner: whether `ServerExtension::SupportedGroups` should be in the default list (the SHOULD would then
hold by default, at the price of changing every default EncryptedExtensions that follows a non-first share); whether the CA
list should one day be a hard filter for a server that has issuers stated on every credential (today: a preference).
