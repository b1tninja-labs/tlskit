//! Stubs for the open rows of the RFC 5246 conformance matrix (`docs/compliance/rfc5246.tsv`,
//! `docs/compliance/rfc5246-updates.tsv`) and one check that reads the tree.
//!
//! Each `#[ignore]`d test is the first test of an `[open]` row of `ROADMAP.md` (milestone M12a) and is named by the
//! matrix rows that wait for it. Fill a stub in when its row is built; never delete it.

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

// RFC 6066 section 8: asking for a certificate status (OCSP stapling) and checking the CertificateStatus message
// the server returns. The client never sends status_request, so a server never answers with one.
#[test]
#[ignore = "not implemented: status_request extension and CertificateStatus message (RFC 6066 section 8); see ROADMAP row TLS 1.2 status_request"]
fn tls12_status_request_ocsp_stapling() {
    unimplemented!("status_request");
}

// RFC 7507 section 4 for the combined client of `tls`: its own ClientHello is built outside `tls12`, which has the
// option (`tls12::Config::fallback_scsv`); the facade offers none.
#[test]
#[ignore = "not implemented: TLS_FALLBACK_SCSV option on the tls facade (RFC 7507 section 4); see ROADMAP row TLS_FALLBACK_SCSV on the facade"]
fn tls_facade_fallback_scsv_option() {
    unimplemented!("TLS_FALLBACK_SCSV on the facade");
}

// RFC 5246 section 4.7 says an implementation MUST accept a PKCS#1 v1.5 DigestInfo with the hash parameters absent as
// well as with NULL. `rsa::RsaPublicKey::verify_pkcs1_v15` rebuilds the block with NULL and compares, so it refuses
// the absent form (Wycheproof `MissingNull`, refused by documented policy: docs/notes/wycheproof.md). Accepting both
// is a relaxation of a verifier that the owner has not decided.
#[test]
#[ignore = "not implemented: owner decision pending (RFC 5246 section 4.7 asks to accept a DigestInfo without NULL parameters); see ROADMAP row RSA PKCS#1 v1.5 DigestInfo without NULL"]
fn digestinfo_without_null_parameters_is_an_owner_decision() {
    unimplemented!("owner decision pending");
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
