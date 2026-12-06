//! Stubs for the open rows of the RFC 5246 conformance matrix (`docs/compliance/rfc5246.tsv`,
//! `docs/compliance/rfc5246-updates.tsv`) and one check that reads the tree.
//!
//! Each `#[ignore]`d test is the first test of an `[open]` row of `ROADMAP.md` (milestone M12a) and is named by the
//! matrix rows that wait for it. Fill a stub in when its row is built; never delete it.

mod common;

use std::fs;
use std::path::Path;

/// RFC 5246 section 7.2.2: `decryption_failed_RESERVED` (21), `no_certificate_RESERVED` (41) and
/// `export_restriction_RESERVED` (60) "MUST NOT be sent by compliant implementations". No engine builds an alert
/// from a bare code point: every alert it sends is a named `Alert`, and the three reserved values have no name, so
/// they can only arrive as `Alert::Unknown`. This test reads the sources: no code point 21, 41 or 60 is named in the
/// decoder of `src/error.rs`, and `Alert::Unknown` is constructed nowhere else (the engines call `Alert::from_u8`
/// only on an alert they received).
#[test]
fn reserved_alert_codes_are_never_sent() {
    let error_rs = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/error.rs"))
        .expect("error.rs");
    for code in ["21", "41", "60"] {
        let named = error_rs.lines().any(|l| {
            let t = l.trim_start();
            t.strip_prefix(code)
                .is_some_and(|rest| rest.trim_start().starts_with("=>"))
        });
        assert!(
            !named,
            "{code} has a name in src/error.rs: a code that RFC 5246 reserves could now be sent by name"
        );
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&src).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|e| e != "rs")
            || path.file_name().is_some_and(|n| n == "error.rs")
        {
            continue;
        }
        let text = fs::read_to_string(&path).expect("source");
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if code.contains("Alert::Unknown(") {
                offenders.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "an alert is built from a bare code point (`Alert::Unknown`), which could be a reserved one:\n{}",
        offenders.join("\n")
    );
}

// TLS 1.2 client authentication, client role (RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8; RFC 8422 sections 3 and 3.1).
// The engines answer a CertificateRequest with an empty Certificate; they never send a client certificate or a
// CertificateVerify. A first design needs the `Authenticator` shape for "which certificate, signed by whom": a
// `Signer` for the client key (as the server engines already take) and a caller callback that picks the chain from
// the request's types, signature algorithms and authorities.
#[test]
#[ignore = "not implemented: TLS 1.2 client authentication (client Certificate and CertificateVerify); see ROADMAP row TLS 1.2 client authentication, client role"]
fn tls12_client_authentication_client_role() {
    unimplemented!("TLS 1.2 client authentication, client role");
}

// TLS 1.2 client authentication, server role (RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8): the test-peer server never
// sends a CertificateRequest and so never verifies a client's CertificateVerify.
#[test]
#[ignore = "not implemented: TLS 1.2 server role CertificateRequest and CertificateVerify check; see ROADMAP row TLS 1.2 client authentication, server role"]
fn tls12_client_authentication_server_role() {
    unimplemented!("TLS 1.2 client authentication, server role");
}

// RFC 6066 section 4: negotiating a smaller maximum fragment length. The record layer already fragments to a
// configured size (`set_max_fragment`); the extension that agrees the size is not sent, answered or checked.
#[test]
#[ignore = "not implemented: max_fragment_length extension (RFC 6066 section 4); see ROADMAP row TLS 1.2 max_fragment_length"]
fn tls12_max_fragment_length_negotiation() {
    unimplemented!("max_fragment_length");
}

/// RFC 6066 section 8 (built 2026-12-06, branch `smallfixes`; the stub of this row is filled in here): the TLS 1.2 client
/// asks for a certificate status with `status_request`, the server staples a response in a `CertificateStatus` message
/// after its `Certificate`, and the client hands it to the Authenticator, which judges it (the crate parses no OCSP
/// response): an unsatisfactory one aborts with `bad_certificate_status_response`. The message rules, the unsolicited
/// cases and the DTLS 1.2 and combined-client paths are `tests/smallfixes.rs`.
#[test]
fn tls12_status_request_ocsp_stapling() {
    use tlskit::auth::{Authenticator, CertificateStatus, ServerAuth, Verdict};
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls12::{Client, Config, Event, Random};
    use tlskit::tls12_server::{Credential, Server, ServerConfig};
    use tlskit::{Alert, p256};
    struct Counter(u8);
    impl Random for Counter {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                self.0 = self.0.wrapping_add(13);
                *b = self.0;
            }
        }
    }
    struct Judge {
        verdict: Verdict,
        seen: Vec<Vec<u8>>,
    }
    impl Authenticator for Judge {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
        fn on_certificate_status(&mut self, s: &CertificateStatus<'_>) -> Verdict {
            self.seen.push(s.response.to_vec());
            match self.verdict {
                Verdict::Reject(a) => Verdict::Reject(a),
                _ => Verdict::Accept,
            }
        }
    }
    let response = b"\x30\x03\x0a\x01\x00 a DER OCSPResponse the crate never parses".to_vec();
    let run = |verdict: Verdict, ask: bool| {
        let key = p256::SecretKey::from_random_octets(&[0x61; 32]).unwrap();
        let credential =
            Credential::ecdhe(vec![vec![1, 2, 3, 4]], Box::new(EcdsaSigner::p256(key)))
                .with_ocsp_response(response.clone());
        let mut server_cfg = ServerConfig::new(vec![credential]);
        server_cfg.cipher_suites = vec![tlskit::tls12_msg::CipherSuite(0xc02b)];
        let mut server = Server::new(server_cfg, Box::new(Counter(1))).unwrap();
        let cfg = Config {
            cipher_suites: vec![tlskit::tls12_msg::CipherSuite(0xc02b)],
            request_certificate_status: ask,
            ..Config::default()
        };
        let mut client = Client::new(
            cfg,
            Box::new(Counter(77)),
            Judge {
                verdict,
                seen: Vec::new(),
            },
        )
        .unwrap();
        let mut failed = false;
        for _ in 0..20 {
            let (co, so) = (client.take_output(), server.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            failed |= server.handle_input(&co).is_err();
            failed |= client.handle_input(&so).is_err();
        }
        let mut events = Vec::new();
        while let Some(e) = client.poll_event() {
            events.push(e);
        }
        (failed, client.authenticator().seen.clone(), events)
    };
    // Asked and satisfactory: the Authenticator saw the response, the event precedes the end of the handshake.
    let (failed, seen, events) = run(Verdict::Accept, true);
    assert!(!failed);
    assert_eq!(seen, vec![response.clone()]);
    assert_eq!(
        events,
        vec![
            Event::CertificateStatus {
                entry: 0,
                response: response.clone()
            },
            Event::HandshakeComplete
        ]
    );
    // Not asked: nothing is stapled.
    let (failed, seen, events) = run(Verdict::Accept, false);
    assert!(!failed && seen.is_empty());
    assert_eq!(events, vec![Event::HandshakeComplete]);
    // Asked and unsatisfactory: the handshake is aborted with the alert RFC 6066 section 8 names.
    let (failed, seen, events) = run(Verdict::Reject(Alert::BadCertificateStatusResponse), true);
    assert!(failed);
    assert_eq!(seen.len(), 1);
    assert!(events.contains(&Event::AlertSent(Alert::BadCertificateStatusResponse)));
    assert!(!events.contains(&Event::HandshakeComplete));
}

/// RFC 7507 section 4 for the combined client of `tls`: its `ClientHello` is built outside `tls12`, so the option
/// (`tls::ConfigBuilder::fallback_scsv`, default off) adds `TLS_FALLBACK_SCSV` after every suite of the retry's hello.
/// The fuller tests (legacy hellos, server answers, resumption, the TLS 1.3 ceiling) are `tests/facade_options.rs`.
#[test]
fn tls_facade_fallback_scsv_option() {
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    use tlskit::error::Alert;
    use tlskit::tls::{self, ProtocolVersion, RandomError};

    struct NoAuth;
    impl Authenticator for NoAuth {
        fn authenticate_server(&mut self, _a: &ServerAuth<'_>) -> Verdict {
            Verdict::Reject(Alert::BadCertificate)
        }
    }
    struct Fixed;
    impl tls::Random for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            out.fill(0x5a);
            Ok(())
        }
    }
    let suites = |fallback: bool| -> Vec<u16> {
        let mut b = tls::Config::builder();
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|s| !(0x1301..=0x1303).contains(s));
        b.fallback_scsv = fallback;
        let mut c = tls::Client::new(b.build().unwrap(), Box::new(Fixed), NoAuth).unwrap();
        let out = c.take_output();
        // record header (5), handshake header (4), version (2), random (32), session id.
        let body = &out[9..];
        let p = 34 + 1 + usize::from(body[34]);
        let n = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        body[p + 2..p + 2 + n]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    };
    let off = suites(false);
    let on = suites(true);
    assert!(!off.contains(&0x5600), "off by default");
    assert_eq!(on.last(), Some(&0x5600), "after every suite");
    assert_eq!(&on[..on.len() - 1], &off[..], "the suites are as before");
    // The highest version never carries it.
    let mut b = tls::Config::builder();
    b.fallback_scsv = true;
    assert!(b.build().is_err());
}

/// RFC 5246 section 4.7 says an implementation MUST accept a PKCS#1 v1.5 `DigestInfo` with the hash parameters absent as
/// well as with NULL. The owner decision (2026-12-05, D23): the default stays strict (the absent form, Wycheproof
/// `MissingNull`, is refused) and `RsaVerifyPolicy::AcceptMissingNullParameters` is the explicit opt-in that
/// complies, on `RsaPublicKey::verify_pkcs1_v15_with_policy` and through `sigverify::Policy::rsa` for TLS 1.2. The
/// detailed tests are `rsa::digestinfo_without_null_is_refused_by_default_and_accepted_by_the_opt_in`,
/// `rsa::the_opt_in_admits_no_other_digestinfo_deviation`, `sigverify::rsa_pkcs1_without_null_parameters_follows_the_policy`
/// and the Wycheproof `*_accepting_missing_null` tests; this one pins the default and the matrix claim.
#[test]
fn digestinfo_without_null_parameters_is_an_owner_decision() {
    use tlskit::auth::SignatureScheme;
    use tlskit::error::{Alert, Error};
    use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
    use tlskit::sigverify::{self, Policy, PublicKeyMaterial};

    assert_eq!(RsaVerifyPolicy::default(), RsaVerifyPolicy::Strict);
    assert_eq!(Policy::default().rsa, RsaVerifyPolicy::Strict);
    let k = common::gen_key(0x5246_0407, 1024, 65537);
    let private = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap();
    let public = RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap();
    let content = b"ServerKeyExchange signed parameters";
    let digest = common::sha256(content);
    // DigestInfo for SHA-256 with the parameters absent (30 2f 30 0b 06 09 <oid> 04 20 <digest>), from the ASN.1 shape.
    let mut info = vec![0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09];
    info.extend([
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20,
    ]);
    info.extend(&digest);
    let absent = private.sign_pkcs1_v15_raw(&info).unwrap();
    let with_null = private.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    let strict = RsaVerifyPolicy::Strict;
    let accept = RsaVerifyPolicy::AcceptMissingNullParameters;
    let v = |sig: &[u8], p| public.verify_pkcs1_v15_with_policy(HashAlg::Sha256, &digest, sig, p);
    assert!(v(&with_null, strict).is_ok() && v(&with_null, accept).is_ok());
    assert!(
        v(&absent, strict).is_err(),
        "documented deviation by default"
    );
    assert!(
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &digest, &absent)
            .is_err()
    );
    assert!(
        v(&absent, accept).is_ok(),
        "RFC 5246 section 4.7 with the opt-in"
    );
    // Through the TLS 1.2 signature helper.
    let key = PublicKeyMaterial::Rsa {
        modulus: &k.n,
        exponent: &k.e,
    };
    let s = SignatureScheme::RSA_PKCS1_SHA256;
    let v12 = tlskit::auth::ProtocolVersion::Tls12;
    let accepting = Policy {
        rsa: accept,
        ..Policy::default()
    };
    assert_eq!(
        sigverify::verify(s, &key, content, &absent, v12),
        Err(Error::Alert(Alert::DecryptError))
    );
    assert_eq!(
        sigverify::verify_with_policy(s, &key, content, &absent, v12, accepting),
        Ok(())
    );
}

/// RFC 6066 section 9: the four alerts of that document (`certificate_unobtainable` (111), `unrecognized_name`,
/// `bad_certificate_status_response`, `bad_certificate_hash_value` (114)) are not sent to a peer that has not sent an
/// extended hello. No TLS 1.2 engine ever builds one: the only mentions are the match arms that classify a *received*
/// alert (`unrecognized_name` is one of the warnings the engines tolerate). `Alert` has no name for 111 and 114, so those
/// could only be built as `Alert::Unknown`, which `reserved_alert_codes_are_never_sent` rules out.
#[test]
fn the_tls12_engines_never_send_the_rfc_6066_alerts() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = [
        "tls12.rs",
        "tls12_msg.rs",
        "tls12_cbc.rs",
        "tls12_resume.rs",
        "tls12_server.rs",
        "tls12_server_resume.rs",
        "record_tls12.rs",
    ];
    let names = [
        "Alert::UnrecognizedName",
        "Alert::BadCertificateStatusResponse",
    ];
    let mut seen = 0;
    for f in files {
        let text = fs::read_to_string(src.join(f)).expect("source");
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if names.iter().any(|n| code.contains(n)) {
                seen += 1;
                assert!(
                    code.contains("Alert::UserCanceled | "),
                    "{f}:{}: an alert of RFC 6066 section 9 is built outside the received-alert match: {line}",
                    i + 1
                );
            }
        }
    }
    assert!(
        seen >= 2,
        "the scan found the two classification arms ({seen})"
    );
}

/// The RFC 5246 matrices exist, carry their columns and a status on every row; `compliance_sync` checks each row's tests,
/// this test names the two files themselves so deleting or truncating one fails here.
#[test]
fn the_rfc_5246_matrices_are_present_and_well_shaped() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/compliance");
    for (name, at_least) in [("rfc5246.tsv", 100usize), ("rfc5246-updates.tsv", 150)] {
        let text = std::fs::read_to_string(root.join(name)).unwrap();
        let mut lines = text.lines();
        assert_eq!(
            lines
                .next()
                .unwrap()
                .split('\t')
                .take(6)
                .collect::<Vec<_>>(),
            ["id", "level", "role", "requirement", "status", "test"],
            "{name} header"
        );
        let rows: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
        assert!(rows.len() >= at_least, "{name} has {} rows", rows.len());
        for r in rows {
            let c: Vec<&str> = r.split('\t').collect();
            assert!(c.len() >= 6, "{name}: {r}");
            assert!(
                ["ok", "partial", "open", "na", "deviation"].contains(&c[4]),
                "{name}: status of {}",
                c[0]
            );
        }
    }
}
