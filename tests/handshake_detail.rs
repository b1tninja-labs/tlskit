//! What a `tls::Client` reports of the server's handshake messages, for a caller that shows them: the extensions of
//! the ServerHello, of EncryptedExtensions, of a HelloRetryRequest and of each CertificateEntry, the request for a
//! client certificate, the facts of session tickets, and the `signed_certificate_timestamp` offer
//! (`Config::with_signed_certificate_timestamps`, RFC 6962 section 3.3.1; RFC 9846 section 4.5.1.1). The peers are
//! this crate's own server engines over in-memory queues: no third-party peer is involved.
#![allow(clippy::pedantic)]

use tlskit::Alert;
use tlskit::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ProtocolVersion, ServerAuth, SignatureScheme,
    Verdict,
};
use tlskit::p256;
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{self, Config, ConfigBuilder};
use tlskit::tls12_msg::CipherSuite as Suite12;
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls13::{ExtraSecrets, NamedGroup};
use tlskit::tls13_server::{
    Server as Server13, ServerConfig as ServerConfig13, ServerCredential, ServerInputs,
};
use tlskit::tls13_server_resume::{Resumption13, TicketKey};
use tlskit::wire::Reader;

const SCT: u16 = 18;
const KEY_SHARE: u16 = 51;
const SUPPORTED_VERSIONS: u16 = 43;
const COOKIE: u16 = 44;
const SERVER_NAME: u16 = 0;
const STATUS_REQUEST: u16 = 5;
const NAME: &str = "example.test";

/// An opaque "SCT list": the engines carry it and never read it.
const SCT_LIST: &[u8] = b"\x00\x06\x00\x04list";

/// A small deterministic generator for both randomness traits.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as u8
    }
}

impl tls::Random for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tls::RandomError> {
        for b in out {
            *b = self.next();
        }
        Ok(())
    }
}

/// These tests are about what is reported, not about trust: every server and every client certificate is accepted.
struct Any;

impl Authenticator for Any {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
    fn authenticate_client(&mut self, _: &ClientAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
}

fn chain() -> Vec<Vec<u8>> {
    vec![b"\x30\x04leaf".to_vec(), b"\x30\x05inter".to_vec()]
}

fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&[0x42; 32]).unwrap())
}

fn builder(floor: ProtocolVersion, ceiling: ProtocolVersion) -> ConfigBuilder {
    let mut b = Config::builder()
        .with_server_name(Some(NAME.into()))
        .with_floor(floor)
        .with_ceiling(ceiling);
    b.cipher_suites.retain(|s| {
        let is13 = (0x1301..=0x1305).contains(s);
        (!is13 || ceiling == ProtocolVersion::Tls13) && (is13 || floor <= ProtocolVersion::Tls12)
    });
    b
}

fn client(config: Config) -> tls::Client<Any> {
    tls::Client::new(config, Box::new(Rng(0x1234_5678_9abc)), Any).unwrap()
}

fn config13() -> ServerConfig13 {
    ServerConfig13::default().with_certificate_chain(chain())
}

fn inputs() -> ServerInputs {
    ServerInputs::new([0x5a; 32])
        .with_x25519_secret(Some([0x21; 32]))
        .with_p256_secret(Some([0x22; 32]))
        .with_p384_secret(Some([0x23; 48]))
}

fn server13(cfg: ServerConfig13) -> Server13<EcdsaSigner> {
    Server13::new(cfg, inputs(), signer()).unwrap()
}

fn server12(credential: Credential) -> Server12 {
    let mut cfg = ServerConfig12::new(vec![credential]);
    cfg.cipher_suites = vec![Suite12(0xc02b)];
    Server12::new(cfg, Box::new(Rng(0x77))).unwrap()
}

fn credential12() -> Credential {
    Credential::ecdhe(chain(), Box::new(signer()))
}

/// Moves octets between the two ends until both are quiet.
macro_rules! pump {
    ($c:expr, $s:expr) => {
        for _ in 0..40 {
            let (a, b) = ($c.take_output(), $s.take_output());
            if a.is_empty() && b.is_empty() {
                break;
            }
            let _ = $s.handle_input(&a);
            let _ = $c.handle_input(&b);
        }
    };
}

fn types(list: &[(u16, Vec<u8>)]) -> Vec<u16> {
    let mut v: Vec<u16> = list.iter().map(|(t, _)| *t).collect();
    v.sort_unstable();
    v
}

fn data_of(list: &[(u16, Vec<u8>)], t: u16) -> Option<&[u8]> {
    list.iter()
        .find(|(x, _)| *x == t)
        .map(|(_, d)| d.as_slice())
}

/// The `extension_data` of extension `t` in the ClientHello that starts `flight` (one record).
fn hello_extension(flight: &[u8], t: u16) -> Option<Vec<u8>> {
    let mut r = Reader::new(&flight[5 + 4..]);
    r.take(2 + 32).unwrap();
    r.vec8().unwrap();
    r.vec16().unwrap();
    r.vec8().unwrap();
    let mut exts = r.vec16().unwrap();
    while !exts.is_empty() {
        let typ = exts.u16().unwrap();
        let data = exts.vec16().unwrap().rest().to_vec();
        if typ == t {
            return Some(data);
        }
    }
    None
}

#[test]
fn a_tls13_handshake_reports_the_extensions_of_each_server_message() {
    let mut c = client(
        builder(ProtocolVersion::Tls12, ProtocolVersion::Tls13)
            .build()
            .unwrap(),
    );
    // Nothing is reported before the server answered.
    assert!(c.server_hello_extensions().is_empty());
    assert!(c.encrypted_extensions().is_empty());
    assert_eq!(c.tickets_received(), 0);
    let mut s = server13(config13());
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    // ServerHello: the selected version and the key share, with the octets that were sent.
    let sh = c.server_hello_extensions();
    assert_eq!(types(sh), [SUPPORTED_VERSIONS, KEY_SHARE]);
    assert_eq!(data_of(sh, SUPPORTED_VERSIONS), Some(&[0x03, 0x04][..]));
    let share = data_of(sh, KEY_SHARE).unwrap();
    assert_eq!(&share[..4], [0x00, 0x1d, 0x00, 0x20], "x25519, 32 octets");
    assert_eq!(share.len(), 36);
    // EncryptedExtensions: the server_name acknowledgement, and it is not mixed into the ServerHello list.
    assert_eq!(types(c.encrypted_extensions()), [SERVER_NAME]);
    assert!(data_of(sh, SERVER_NAME).is_none());
    // No retry, no request, and one (empty) extension list per certificate.
    assert_eq!(c.hello_retry_request_extensions(), None);
    assert_eq!(c.certificate_request_info(), None);
    assert_eq!(c.certificate_entry_extensions(), [vec![], vec![]]);
    assert_eq!(c.peer_certificates(), chain());
}

#[test]
fn a_hello_retry_request_is_reported_with_the_group_and_the_cookie_it_carried() {
    // The server takes secp256r1 only; the client's first share is x25519.
    let mut cfg = config13();
    cfg.groups = vec![NamedGroup::SECP256R1];
    cfg.retry_cookie = Some(b"cookie-octets".to_vec());
    let mut c = client(
        builder(ProtocolVersion::Tls13, ProtocolVersion::Tls13)
            .build()
            .unwrap(),
    );
    let mut s = server13(cfg);
    pump!(c, s);
    assert!(c.is_established());
    let hrr = c
        .hello_retry_request_extensions()
        .expect("a retry happened");
    assert_eq!(types(hrr), [SUPPORTED_VERSIONS, COOKIE, KEY_SHARE]);
    assert_eq!(data_of(hrr, KEY_SHARE), Some(&[0x00, 0x17][..]));
    let cookie = data_of(hrr, COOKIE).unwrap();
    assert_eq!(&cookie[..2], [0, 13]);
    assert_eq!(&cookie[2..], b"cookie-octets");
    // The ServerHello that followed is reported apart from it, with the share of the group asked for.
    let share = data_of(c.server_hello_extensions(), KEY_SHARE).unwrap();
    assert_eq!(&share[..2], [0x00, 0x17]);
    assert_eq!(c.named_group(), Some(0x0017));
}

#[test]
fn signed_certificate_timestamps_are_asked_for_only_on_request_and_arrive_with_the_tls13_certificate()
 {
    let credential = || {
        vec![
            ServerCredential::new(chain(), signer())
                .with_signed_certificate_timestamps(SCT_LIST.to_vec())
                .with_ocsp_response(b"ocsp".to_vec()),
        ]
    };
    let server = || {
        Server13::new_with_credentials(
            ServerConfig13::default(),
            inputs(),
            ExtraSecrets::default(),
            credential(),
        )
        .unwrap()
    };
    // Asked: the hello carries the extension with empty data, and the leaf's entry carries the list as sent.
    let config = builder(ProtocolVersion::Tls12, ProtocolVersion::Tls13)
        .build()
        .unwrap()
        .with_signed_certificate_timestamps();
    assert!(config.signed_certificate_timestamps());
    let mut c = client(config);
    let mut s = server();
    let flight = c.take_output();
    assert_eq!(hello_extension(&flight, SCT), Some(Vec::new()));
    assert_eq!(hello_extension(&flight, STATUS_REQUEST), None);
    s.handle_input(&flight).unwrap();
    pump!(c, s);
    assert!(c.is_established());
    let entries = c.certificate_entry_extensions();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], [(SCT, SCT_LIST.to_vec())]);
    assert!(entries[1].is_empty());
    assert!(data_of(c.encrypted_extensions(), SCT).is_none());
    // Not asked: the hello has no such extension and the same server sends none.
    let config = builder(ProtocolVersion::Tls12, ProtocolVersion::Tls13)
        .build()
        .unwrap();
    assert!(!config.signed_certificate_timestamps());
    let mut c = client(config);
    let mut s = server();
    let flight = c.take_output();
    assert_eq!(hello_extension(&flight, SCT), None);
    s.handle_input(&flight).unwrap();
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(c.certificate_entry_extensions(), [vec![], vec![]]);
    // Asked together with a staple: both are in the leaf's entry.
    let mut b = builder(ProtocolVersion::Tls13, ProtocolVersion::Tls13);
    b.request_certificate_status = true;
    let mut c = client(b.build().unwrap().with_signed_certificate_timestamps());
    let mut s = server();
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(
        types(&c.certificate_entry_extensions()[0]),
        [STATUS_REQUEST, SCT]
    );
}

#[test]
fn a_tls12_handshake_reports_every_server_hello_extension_and_the_timestamps_in_it() {
    let hello_types = |c: &tls::Client<Any>| types(c.server_hello_extensions());
    // Asked: the TLS 1.2 ServerHello answers with the list (RFC 6962 section 3.3.1).
    for ceiling in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
        let mut c = client(
            builder(ProtocolVersion::Tls12, ceiling)
                .build()
                .unwrap()
                .with_signed_certificate_timestamps(),
        );
        let mut s = server12(credential12().with_signed_certificate_timestamps(SCT_LIST.to_vec()));
        let flight = c.take_output();
        assert_eq!(
            hello_extension(&flight, SCT),
            Some(Vec::new()),
            "{ceiling:?}"
        );
        s.handle_input(&flight).unwrap();
        pump!(c, s);
        assert!(c.is_established(), "{ceiling:?}");
        assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
        // ec_point_formats (11), signed_certificate_timestamp (18), extended_master_secret (23),
        // renegotiation_info (0xff01): the ones the engine interprets are reported with the one it does not.
        assert_eq!(hello_types(&c), [11, SCT, 23, 0xff01], "{ceiling:?}");
        assert_eq!(data_of(c.server_hello_extensions(), SCT), Some(SCT_LIST));
        assert_eq!(data_of(c.server_hello_extensions(), 0xff01), Some(&[0][..]));
        // TLS 1.2 has no EncryptedExtensions, no retry and no entry extensions.
        assert!(c.encrypted_extensions().is_empty());
        assert_eq!(c.hello_retry_request_extensions(), None);
        assert!(c.certificate_entry_extensions().is_empty());
    }
    // Not asked: the same server sends none.
    let mut c = client(
        builder(ProtocolVersion::Tls12, ProtocolVersion::Tls12)
            .build()
            .unwrap(),
    );
    let mut s = server12(credential12().with_signed_certificate_timestamps(SCT_LIST.to_vec()));
    let flight = c.take_output();
    assert_eq!(hello_extension(&flight, SCT), None);
    s.handle_input(&flight).unwrap();
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(hello_types(&c), [11, 23, 0xff01]);
}

#[test]
fn a_request_for_a_client_certificate_is_reported_as_received() {
    let ca = b"\x30\x0b\x31\x09\x30\x07\x06\x03\x55\x04\x03\x0c\x00".to_vec();
    let mut request = ClientAuthConfig::optional();
    request.certificate_authorities = vec![ca.clone()];
    // TLS 1.3: extensions of the CertificateRequest.
    let mut cfg = config13();
    cfg.client_auth = Some(request.clone());
    let mut c = client(
        builder(ProtocolVersion::Tls13, ProtocolVersion::Tls13)
            .build()
            .unwrap(),
    );
    let mut s = server13(cfg).with_client_authenticator(Box::new(Any));
    pump!(c, s);
    assert!(c.is_established());
    let r = c
        .certificate_request_info()
        .expect("a request was received");
    assert_eq!(r.version, ProtocolVersion::Tls13);
    assert!(r.certificate_types.is_empty());
    assert_eq!(r.certificate_authorities, std::slice::from_ref(&ca));
    // TLS 1.3 drops the schemes a CertificateVerify may not carry (PKCS#1 v1.5).
    let expected: Vec<u16> = request
        .signature_algorithms
        .iter()
        .map(|s| s.0)
        .filter(|s| ![0x0401, 0x0501, 0x0601].contains(s))
        .collect();
    assert_eq!(r.signature_algorithms, expected);
    assert!(
        r.signature_algorithms
            .contains(&SignatureScheme::ECDSA_SECP256R1_SHA256.0)
    );
    let request_types = types(&r.extensions);
    assert!(
        request_types.contains(&13) && request_types.contains(&47),
        "{request_types:?}"
    );
    // TLS 1.2: the three fields of its message.
    let mut cfg = ServerConfig12::new(vec![credential12()]);
    cfg.cipher_suites = vec![Suite12(0xc02b)];
    cfg.client_auth = Some(request.clone());
    let mut c = client(
        builder(ProtocolVersion::Tls12, ProtocolVersion::Tls12)
            .build()
            .unwrap(),
    );
    let mut s = Server12::new(cfg, Box::new(Rng(0x99)))
        .unwrap()
        .with_client_authenticator(Box::new(Any));
    pump!(c, s);
    assert!(c.is_established());
    let r = c
        .certificate_request_info()
        .expect("a request was received");
    assert_eq!(r.version, ProtocolVersion::Tls12);
    assert!(!r.certificate_types.is_empty());
    assert_eq!(r.certificate_authorities, [ca]);
    assert_eq!(
        r.signature_algorithms,
        request
            .signature_algorithms
            .iter()
            .map(|s| s.0)
            .collect::<Vec<_>>()
    );
    assert_eq!(r.signature_algorithms_cert, None);
    assert!(r.extensions.is_empty());
    // A server that asks for none reports none.
    let mut c = client(
        builder(ProtocolVersion::Tls12, ProtocolVersion::Tls12)
            .build()
            .unwrap(),
    );
    let mut s = server12(credential12());
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(c.certificate_request_info(), None);
}

#[test]
fn session_ticket_facts_are_counted_without_resumption_and_carry_no_ticket() {
    let mut resumption = Resumption13::new(TicketKey::new([0x7e; 32]), Box::new(Rng(0x55)));
    resumption.tickets = 3;
    resumption.lifetime_secs = 4321;
    let mut c = client(
        builder(ProtocolVersion::Tls13, ProtocolVersion::Tls13)
            .build()
            .unwrap(),
    );
    let mut s = server13(config13()).with_resumption(resumption).unwrap();
    pump!(c, s);
    assert!(c.is_established());
    // The client did not switch resumption on: the tickets are not kept, their facts are.
    assert_eq!(c.tickets_received(), 3);
    let info = c.ticket_info();
    assert_eq!(info.len(), 3);
    for t in &info {
        assert_eq!(t.lifetime_secs, 4321);
        assert_eq!(t.max_early_data_size, None);
        assert!(t.ticket_len > 0);
    }
    // The facts hold three numbers and nothing of the ticket.
    assert_eq!(
        format!("{:?}", info[0]),
        format!(
            "TicketInfo {{ lifetime_secs: 4321, max_early_data_size: None, ticket_len: {} }}",
            info[0].ticket_len
        )
    );
    // A server that sends none reports none.
    let mut c = client(
        builder(ProtocolVersion::Tls13, ProtocolVersion::Tls13)
            .build()
            .unwrap(),
    );
    let mut s = server13(config13());
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(c.tickets_received(), 0);
    assert!(c.ticket_info().is_empty());
}

#[test]
fn timestamps_a_tls12_server_sends_unasked_are_an_unsupported_extension() {
    // The server answers `signed_certificate_timestamp` to a client that did not offer it: the handshake ends with
    // unsupported_extension. (The server engine sends the list only when asked, so the hello is rewritten here.)
    let mut c = client(
        builder(ProtocolVersion::Tls12, ProtocolVersion::Tls12)
            .build()
            .unwrap(),
    );
    let mut s = server12(credential12());
    let flight = c.take_output();
    s.handle_input(&flight).unwrap();
    let answer = s.take_output();
    // Insert an SCT extension at the end of the ServerHello's extension block and fix the three lengths.
    let record_len = usize::from(u16::from_be_bytes([answer[3], answer[4]]));
    let hello_len = usize::from(answer[7]) << 8 | usize::from(answer[8]);
    assert_eq!(answer[5], 2, "the first message is the ServerHello");
    let hello_end = 5 + 4 + hello_len;
    let mut body = answer[9..hello_end].to_vec();
    let session = usize::from(body[34]);
    let exts_at = 35 + session + 3;
    let exts_len = usize::from(u16::from_be_bytes([body[exts_at], body[exts_at + 1]]));
    let extra = [0, 18, 0, 2, 0xaa, 0xbb];
    body.extend_from_slice(&extra);
    let new_exts = u16::try_from(exts_len + extra.len()).unwrap().to_be_bytes();
    body[exts_at..exts_at + 2].copy_from_slice(&new_exts);
    let mut forged = vec![22, 3, 3];
    let rest_of_record = &answer[hello_end..5 + record_len];
    let new_record = u16::try_from(4 + body.len() + rest_of_record.len()).unwrap();
    forged.extend_from_slice(&new_record.to_be_bytes());
    forged.extend_from_slice(&[2, 0]);
    forged.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    forged.extend_from_slice(&body);
    forged.extend_from_slice(rest_of_record);
    forged.extend_from_slice(&answer[5 + record_len..]);
    assert!(c.handle_input(&forged).is_err());
    assert!(!c.is_established());
    let alert = c.take_output();
    assert!(
        alert.ends_with(&[2, Alert::UnsupportedExtension.to_u8()]),
        "{alert:?}"
    );
    // The same octets are accepted by a client that asked.
    let mut c = client(
        builder(ProtocolVersion::Tls12, ProtocolVersion::Tls12)
            .build()
            .unwrap()
            .with_signed_certificate_timestamps(),
    );
    let mut s = server12(credential12().with_signed_certificate_timestamps(vec![0xaa, 0xbb]));
    pump!(c, s);
    assert!(c.is_established());
    assert_eq!(
        data_of(c.server_hello_extensions(), SCT),
        Some(&[0xaa, 0xbb][..])
    );
}

#[test]
fn a_legacy_handshake_reports_its_server_hello_extensions() {
    use tlskit::tls10_server::{
        Credential as Credential10, Server as Server10, ServerConfig as ServerConfig10, ServerKey,
    };
    let credential = Credential10::new(
        chain(),
        ServerKey::EcdsaP256(p256::SecretKey::from_bytes(&[0x42; 32]).unwrap()),
    );
    let mut c = client(
        Config::builder()
            .with_legacy_tls(ProtocolVersion::Tls10)
            .build()
            .unwrap()
            .with_signed_certificate_timestamps(),
    );
    let mut s = Server10::new(ServerConfig10::new(credential), Box::new(Rng(0x31))).unwrap();
    pump!(c, s);
    assert!(c.is_established());
    assert!(c.version().unwrap() < ProtocolVersion::Tls12);
    // The server's answers as received, the ones the legacy engine interprets included (renegotiation_info).
    let sh = c.server_hello_extensions();
    assert!(data_of(sh, 0xff01).is_some(), "{sh:?}");
    // What only later versions have is empty, and this server asked for no certificate.
    assert!(c.encrypted_extensions().is_empty());
    assert_eq!(c.hello_retry_request_extensions(), None);
    assert!(c.certificate_entry_extensions().is_empty());
    assert_eq!(c.certificate_request_info(), None);
    assert_eq!(c.tickets_received(), 0);
}

// ---- stubs of the rows that stay open (ROADMAP.md, M11) -----------------------------------------------------------

#[test]
fn a_record_size_limit_is_negotiated_applied_and_reported() {
    // RFC 8449 section 4: offered by the client, answered in the TLS 1.3 EncryptedExtensions or the TLS 1.2
    // ServerHello, applied to what is sent and reported on both ends.
    for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
        let mut b = builder(version, version);
        b.record_size_limit = Some(100);
        let mut c = client(b.build().unwrap());
        let mut s = if version == ProtocolVersion::Tls13 {
            let mut cfg = config13();
            cfg.record_size_limit = Some(200);
            tls::Server::new(
                Some(tls::ServerTls13::new(cfg, signer())),
                None,
                Box::new(Rng(0x55)),
            )
        } else {
            let mut cfg = ServerConfig12::new(vec![credential12()]);
            cfg.cipher_suites = vec![Suite12(0xc02b)];
            cfg.record_size_limit = Some(200);
            tls::Server::new(None, Some(cfg), Box::new(Rng(0x55)))
        }
        .unwrap();
        pump!(c, s);
        assert_eq!(c.peer_record_size_limit(), Some(200), "{version:?}");
        assert_eq!(s.peer_record_size_limit(), Some(100), "{version:?}");
        c.send_application_data(&[7; 1000]).unwrap();
        let mut wire = c.take_output();
        let mut records = 0;
        while !wire.is_empty() {
            let n = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            assert!(n <= 200 + 24, "{version:?}: {n}");
            wire.drain(..5 + n);
            records += 1;
        }
        assert!(records >= 5, "{version:?}");
    }
}

#[test]
fn a_legacy_certificate_request_is_reported_as_received() {
    // RFC 2246 and RFC 4346 section 7.4.4: certificate types and CA names, no scheme list.
    use tlskit::sigverify::ECDSA_SHA1;
    use tlskit::tls10::LegacyVersion;
    use tlskit::tls10_server::{
        Credential as Credential10, Server as Server10, ServerConfig as ServerConfig10, ServerKey,
    };
    let names = vec![
        b"\x30\x0b\x31\x09\x30\x07\x06\x03\x55\x04\x03\x0c\x00".to_vec(),
        b"\x30\x00".to_vec(),
    ];
    for (version, reported) in [
        (LegacyVersion::Tls10, ProtocolVersion::Tls10),
        (LegacyVersion::Tls11, ProtocolVersion::Tls11),
    ] {
        for cas in [names.clone(), Vec::new()] {
            let mut request = ClientAuthConfig::optional();
            request.signature_algorithms = vec![ECDSA_SHA1];
            request.certificate_authorities = cas.clone();
            let mut cfg = ServerConfig10::new(Credential10::new(
                chain(),
                ServerKey::EcdsaP256(p256::SecretKey::from_bytes(&[0x42; 32]).unwrap()),
            ));
            cfg.max_version = version;
            cfg.client_auth = Some(request);
            let mut c = client(
                Config::builder()
                    .with_legacy_tls(ProtocolVersion::Tls10)
                    .build()
                    .unwrap(),
            );
            let mut s = Server10::new(cfg, Box::new(Rng(0x31)))
                .unwrap()
                .with_client_authenticator(Box::new(Any));
            assert_eq!(c.certificate_request_info(), None);
            pump!(c, s);
            assert!(c.is_established(), "{version:?}");
            assert_eq!(c.version(), Some(reported));
            let r = c
                .certificate_request_info()
                .expect("a request was received");
            assert_eq!(r.version, reported);
            // ecdsa_sign.
            assert_eq!(r.certificate_types, [64]);
            assert_eq!(r.certificate_authorities, cas);
            assert!(r.signature_algorithms.is_empty());
            assert_eq!(r.signature_algorithms_cert, None);
            assert!(r.extensions.is_empty());
        }
    }
}

/// One list of extensions per certificate of a chain.
type PerEntry = Vec<Vec<(u16, Vec<u8>)>>;

/// Accepts every server, records what the entry extension hook was given and answers it as told.
#[derive(Default)]
struct Entries {
    seen: Vec<PerEntry>,
    reject: Option<Alert>,
}

impl Authenticator for Entries {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
    fn on_server_certificate_extensions(
        &mut self,
        e: &tlskit::auth::CertificateEntryExtensions<'_>,
    ) -> Result<(), Alert> {
        assert_eq!(e.certificates, chain());
        assert_eq!(e.server_name, Some(NAME));
        self.seen.push(e.entries.to_vec());
        self.reject.map_or(Ok(()), Err)
    }
}

#[test]
fn a_tls13_client_shows_its_authenticator_the_server_certificate_entry_extensions() {
    let run = |ask: bool, reject: Option<Alert>| {
        let mut config = builder(ProtocolVersion::Tls13, ProtocolVersion::Tls13)
            .build()
            .unwrap();
        if ask {
            config = config.with_signed_certificate_timestamps();
        }
        let auth = Entries {
            reject,
            ..Entries::default()
        };
        let mut c = tls::Client::new(config, Box::new(Rng(5)), auth).unwrap();
        let mut s = Server13::new_with_credentials(
            ServerConfig13::default(),
            inputs(),
            ExtraSecrets::default(),
            vec![
                ServerCredential::new(chain(), signer())
                    .with_signed_certificate_timestamps(SCT_LIST.to_vec()),
            ],
        )
        .unwrap();
        pump!(c, s);
        c
    };
    let c = run(true, None);
    assert!(c.is_established());
    let asked = vec![vec![(SCT, SCT_LIST.to_vec())], vec![]];
    assert_eq!(c.authenticator().unwrap().seen, [asked]);
    // Called even when nothing was sent, so that an absence can be refused.
    let c = run(false, None);
    assert_eq!(c.authenticator().unwrap().seen, [vec![vec![], vec![]]]);
    let c = run(true, Some(Alert::AccessDenied));
    assert!(!c.is_established());
    assert_eq!(c.authenticator().unwrap().seen.len(), 1);
}
