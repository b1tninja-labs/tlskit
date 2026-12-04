//! PEM and base64: RFC 7468 and RFC 4648 §10 vectors, tolerances, refusals.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit_der::PemError;
use tlskit_der::base64;
use tlskit_der::pem::{self, Block};

fn err(text: &str) -> PemError {
    pem::decode_all(text).unwrap_err()
}

#[test]
fn rfc4648_section_10_base64_vectors() {
    // RFC 4648 §10¶1 to ¶7.
    for (plain, coded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64::encode(plain.as_bytes()), coded);
        assert_eq!(base64::decode(coded.as_bytes()).unwrap(), plain.as_bytes());
    }
}

#[test]
fn base64_is_strict() {
    // Non-canonical trailing bits (RFC 4648 §3.5¶2 lets a decoder refuse): "Zh==" would also decode to "f".
    assert_eq!(base64::decode(b"Zh=="), Err(PemError::NonCanonical));
    assert_eq!(base64::decode(b"Zm9="), Err(PemError::NonCanonical));
    // Length, padding and alphabet.
    assert_eq!(base64::decode(b"Zg="), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Zg"), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Z==="), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Zg==Zg=="), Err(PemError::BadBase64));
    assert_eq!(base64::decode(b"Zm9v\n"), Err(PemError::BadPadding));
    assert_eq!(base64::decode(b"Zm 9"), Err(PemError::BadBase64));
    assert_eq!(base64::decode(b"Zm-_"), Err(PemError::BadBase64));
    assert_eq!(base64::decode(b"=Zg="), Err(PemError::BadBase64));
}

#[test]
fn rfc7468_examples_decode_and_re_encode_byte_for_byte() {
    // The RFC prints 64-column text; encode must reproduce each figure exactly.
    for (text, label) in [
        (RFC7468_FIG12, "PRIVATE KEY"),
        (RFC7468_FIG13, "ENCRYPTED PRIVATE KEY"),
        (RFC7468_FIG15, "PUBLIC KEY"),
        (RFC7468_FIG16, "X509 CERTIFICATE"),
    ] {
        let block = pem::decode_one(text).unwrap();
        assert_eq!(block.label, label);
        assert_eq!(pem::encode(&block.label, &block.der).unwrap(), text);
    }
    // Figure 12 starts with the SEQUENCE header the base64 "MIGE" spells: 30 81 84.
    assert_eq!(
        &pem::decode_one(RFC7468_FIG12).unwrap().der[..3],
        [0x30, 0x81, 0x84]
    );
}

#[test]
fn line_ends_blanks_and_a_missing_final_newline_are_tolerated() {
    let lf = RFC7468_FIG15;
    let want = pem::decode_one(lf).unwrap();
    let crlf = lf.replace('\n', "\r\n");
    let cr = lf.replace('\n', "\r");
    let blanks = lf.replace('\n', " \t\n"); // blanks at line ends, RFC 7468 §2¶7
    let no_final = lf.trim_end();
    for variant in [crlf.as_str(), cr.as_str(), blanks.as_str(), no_final] {
        assert_eq!(pem::decode_one(variant).unwrap(), want, "{variant:?}");
    }
}

#[test]
fn other_line_widths_are_accepted_in_whole_groups() {
    // RFC 7468 §2¶8: "Parsers MAY handle other line sizes". 76-character (MIME) lines.
    let der = vec![0xa5u8; 200];
    let b64 = base64::encode(&der);
    let mut text = String::from("-----BEGIN DATA-----\n");
    for c in b64.as_bytes().chunks(76) {
        text.push_str(std::str::from_utf8(c).unwrap());
        text.push('\n');
    }
    text.push_str("-----END DATA-----\n");
    assert_eq!(pem::decode_one(&text).unwrap().der, der);
    // A short line that is not last is refused.
    let bad = "-----BEGIN DATA-----\nQUJD\nQU\nQUJD\n-----END DATA-----\n";
    assert_eq!(err(bad), PemError::BadLine);
}

#[test]
fn text_before_the_first_block_is_ignored_but_not_between_or_after() {
    let one = RFC7468_FIG15;
    let with_preamble = format!("Subject: something\nIssuer: else\n\n{one}");
    assert_eq!(pem::decode_all(&with_preamble).unwrap().len(), 1);
    // Blank lines between blocks and after the last are fine.
    let two = format!("{one}\n\n{}\n\n", RFC7468_FIG12);
    let blocks = pem::decode_all(&two).unwrap();
    assert_eq!(
        blocks.iter().map(|b| b.label.as_str()).collect::<Vec<_>>(),
        ["PUBLIC KEY", "PRIVATE KEY"]
    );
    // Garbage between and after is refused.
    assert_eq!(
        err(&format!("{one}# comment\n{}", RFC7468_FIG12)),
        PemError::Garbage
    );
    assert_eq!(err(&format!("{one}trailing\n")), PemError::Garbage);
    // decode_one refuses a second block.
    assert_eq!(pem::decode_one(&two).unwrap_err(), PemError::Garbage);
}

#[test]
fn malformed_boundaries_labels_and_bodies_are_refused() {
    assert_eq!(err(""), PemError::NoBlock);
    assert_eq!(err("nothing here\n"), PemError::NoBlock);
    assert_eq!(err("-----BEGIN X-----\nQUJD\n"), PemError::MissingEnd);
    assert_eq!(
        err("-----BEGIN X-----\nQUJD\n-----END Y-----\n"),
        PemError::LabelMismatch
    );
    assert_eq!(
        err("-----BEGIN X----\nQUJD\n-----END X-----\n"),
        PemError::BadBegin
    );
    assert_eq!(
        err("-----BEGIN X-----\n-----END X-----\n"),
        PemError::EmptyBody
    );
    // Label rules, RFC 7468 §3¶8, ¶9: no double space or hyphen, none at the ends, no lower-case rule.
    assert_eq!(
        err("-----BEGIN A  B-----\nQUJD\n-----END A  B-----\n"),
        PemError::BadLabel
    );
    assert_eq!(
        err("-----BEGIN -A-----\nQUJD\n-----END -A-----\n"),
        PemError::BadLabel
    );
    assert!(pem::decode_all("-----BEGIN A-B C-----\nQUJD\n-----END A-B C-----\n").is_ok());
    // Case matters (RFC 7468 errata 4508 note): lower-case "begin" is not a boundary.
    assert_eq!(
        err("-----begin X-----\nQUJD\n-----end X-----\n"),
        PemError::NoBlock
    );
    // Headers of legacy PEM (RFC 7468 §2¶5 forbids them).
    assert_eq!(
        err(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nQUJD\n-----END RSA PRIVATE KEY-----\n"
        ),
        PemError::EncapsulatedHeader
    );
    // Blank line or inner space inside the base64.
    assert_eq!(
        err("-----BEGIN X-----\nQUJD\n\nQUJD\n-----END X-----\n"),
        PemError::BadLine
    );
    assert_eq!(
        err("-----BEGIN X-----\nQU JD\n-----END X-----\n"),
        PemError::BadBase64
    );
    // Padding in the middle.
    assert_eq!(
        err("-----BEGIN X-----\nQQ==QUJD\n-----END X-----\n"),
        PemError::BadBase64
    );
}

#[test]
fn encode_wraps_at_64_and_round_trips_every_length() {
    for len in 1..=200usize {
        let der: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let text = pem::encode("TEST DATA", &der).unwrap();
        let body: Vec<&str> = text.lines().collect();
        assert_eq!(body.first(), Some(&"-----BEGIN TEST DATA-----"));
        assert_eq!(body.last(), Some(&"-----END TEST DATA-----"));
        let lines = &body[1..body.len() - 1];
        assert!(lines.iter().all(|l| l.len() <= 64));
        assert!(
            lines[..lines.len() - 1].iter().all(|l| l.len() == 64),
            "len {len}"
        );
        assert!(text.ends_with('\n') && !text.contains('\r'));
        let b: Block = pem::decode_one(&text).unwrap();
        assert_eq!(b.der, der);
    }
    assert_eq!(pem::encode("bad  label", b"x"), Err(PemError::BadLabel));
}

#[test]
fn a_block_shows_no_octets_in_debug() {
    let b = pem::decode_one(RFC7468_FIG12).unwrap();
    let shown = format!("{b:?}");
    assert!(
        shown.contains("PRIVATE KEY") && shown.contains("135 octets"),
        "{shown}"
    );
    assert!(!shown.contains("304") && !shown.contains("0x"));
}

#[test]
fn oversized_and_overfull_inputs_are_bounded() {
    let big = " ".repeat(pem::MAX_INPUT + 1);
    assert_eq!(err(&big), PemError::TooLarge);
    let many = RFC7468_FIG15.repeat(pem::MAX_BLOCKS + 1);
    assert_eq!(err(&many), PemError::TooLarge);
    let long_line = format!(
        "-----BEGIN X-----\n{}\n-----END X-----\n",
        "QUJD".repeat(300)
    );
    assert_eq!(err(&long_line), PemError::BadLine);
}
