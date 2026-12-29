# DTLS-SRTP (`srtp`)

`use_srtp` in the DTLS 1.2 and DTLS 1.3 engines and the export of the SRTP keys. `tests/srtp.rs`.

| Source | Status | Facts confirmed |
|---|---|---|
| RFC 5764 §4.1, §4.1.1, §4.1.2, §4.1.3, §4.2, §9 (Proposed Standard, updated by RFC 7983 and RFC 9443) | read | layout of `UseSRTPData`; one profile in the answer, never one not offered; no answer without a common profile; MKI echo or empty; exporter label and the order of the four values |
| RFC 5764 errata 3971, 4788 (verified) | read | a wrong MKI is `illegal_parameter`; the exporter uses no context value |
| RFC 7714 §12, §14.2 | read | `{0x00,0x07}`, `{0x00,0x08}`, key 128 or 256 bits, salt 96 bits |
| RFC 3711 §8.2 | read | master key 128 bits by default |
| RFC 9846 §4.3 | read | an unoffered response is `unsupported_extension` |
| IANA TLS ExtensionType Values (14: ClientHello and EncryptedExtensions), TLS Exporter Labels | read | the registrations |
| IANA DTLS SRTPProtectionProfile registry | not read | `primarysource` does not hold it; later registrations than the two RFCs are unverified |
| RFC 7983, RFC 9443 (demultiplexing) | not read | the caller's work |

## Decisions

- Negotiation and keys only. SRTP and SRTCP protection, the SRTP key derivation and packet demultiplexing are not here.
- Four profiles. The NULL profiles of RFC 5764 are left out: they give no confidentiality and the section states
  `cipher_key_length: 0` and no master key length, so what to export for them is not settled by what was read.
- The server chooses by its own preference. With no common profile it omits the extension and completes the
  handshake (§4.1.1: SHOULD); a server that requires SRTP reads `use_srtp()` and closes.
- A server answers a client's MKI only when its `Policy::use_mki` is set.
- `send_application_data` stays usable after `use_srtp`: data channels share the association. RFC 5764 §4.1 describes
  RTP and RTCP as protected by SRTP only; that routing is the caller's.
- The dual-stack client sends one ClientHello, so one offer: the DTLS 1.3 setting, else the DTLS 1.2 one. The DTLS 1.2
  engine that continues it reads the offer from the hello it was given.
- The CNSA 2.0 presets have no `use_srtp`.
