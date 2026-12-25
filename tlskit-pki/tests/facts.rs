//! `tlskit_pki::facts`: the names of a certificate as octets, a DER name as text, the one DER header read here (an
//! OCTET STRING, Rec. ITU-T X.690 8.1.2, 8.1.3, 10.1, 10.2) and the SCT list a certificate embeds (RFC 6962 section
//! 3.3). DISPLAY ONLY: nothing here verifies anything.

#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit_pki::Error;
use tlskit_pki::facts::{self, SCT_LIST_EXTENSION};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match body.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(body);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

fn name(cn: &str) -> Vec<u8> {
    let atv = tlv(
        0x30,
        &cat(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, cn.as_bytes())]),
    );
    tlv(0x30, &tlv(0x31, &atv))
}

/// The extension 1.3.6.1.4.1.11129.2.4.2 whose `extnValue` holds `inner` (which should be an OCTET STRING).
fn sct_extension(inner: &[u8]) -> Vec<u8> {
    extension_with_last_arc(2, inner)
}

/// An extension under 1.3.6.1.4.1.11129.2.4 with the given last arc.
fn extension_with_last_arc(arc: u8, inner: &[u8]) -> Vec<u8> {
    // 11129 is 86 * 128 + 121: the base-128 digits 0xd6 0x79.
    let oid = [
        0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, arc,
    ];
    tlv(0x30, &cat(&[&oid, &tlv(0x04, inner)]))
}

/// A version 3 certificate over the key of the P-256 fixture, unsigned (nothing here reads the signature).
fn cert(subject: &str, issuer: &str, extensions: &[Vec<u8>]) -> Vec<u8> {
    let sigalg = tlv(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let time = tlv(0x17, b"250101000000Z");
    let validity = tlv(0x30, &cat(&[&time, &time]));
    let spki = tlskit_pki::spki::spki_of_certificate(&der_of(P256_CRT))
        .unwrap()
        .to_vec();
    let mut tbs = cat(&[
        &[0xa0, 0x03, 0x02, 0x01, 0x02],
        &[0x02, 0x01, 0x01],
        &sigalg,
        &name(issuer),
        &validity,
        &name(subject),
        &spki,
    ]);
    if !extensions.is_empty() {
        let all: Vec<u8> = extensions.iter().flatten().copied().collect();
        tbs.extend(tlv(0xa3, &tlv(0x30, &all)));
    }
    tlv(
        0x30,
        &cat(&[&tlv(0x30, &tbs), &sigalg, &[0x03, 0x02, 0x00, 0x00]]),
    )
}

#[test]
fn names_are_the_octets_of_subject_and_issuer() {
    let leaf = facts::names(&cert("leaf", "ca", &[])).unwrap();
    let ca = facts::names(&cert("ca", "ca", &[])).unwrap();
    // The contents of each Name, without the outer SEQUENCE header.
    assert_eq!(leaf.subject, name("leaf")[2..]);
    assert_eq!(leaf.issuer, name("ca")[2..]);
    assert_eq!(leaf.issuer, ca.subject);
    assert_ne!(leaf.subject, leaf.issuer);
    assert!(!leaf.self_issued());
    assert!(ca.self_issued());
    // The fixture is self-signed.
    assert!(facts::names(&der_of(P256_CRT)).unwrap().self_issued());
    // Not a certificate.
    assert!(matches!(
        facts::names(b"\x30\x03\x02\x01\x05"),
        Err(Error::Certificate(_))
    ));
}

#[test]
fn an_empty_subject_is_never_self_issued() {
    let n = facts::Names {
        subject: Vec::new(),
        issuer: Vec::new(),
    };
    assert!(!n.self_issued());
}

#[test]
fn a_der_name_is_rendered_as_text_and_garbage_is_refused() {
    assert_eq!(
        facts::distinguished_name_text(&name("Example CA")).unwrap(),
        "CN=Example CA"
    );
    // A control character does not reach the text as it is.
    let text = facts::distinguished_name_text(&name("a\u{1b}[2Jb")).unwrap();
    assert!(!text.chars().any(char::is_control), "{text:?}");
    for bad in [&b""[..], b"\x30", b"\x04\x02ab", b"\x30\x00\x00"] {
        assert!(
            facts::distinguished_name_text(bad).is_err(),
            "{bad:02x?} is not one Name"
        );
    }
}

#[test]
fn exactly_one_primitive_definite_minimal_octet_string_is_read() {
    let ok = |der: &[u8]| facts::octet_string_contents(der).unwrap().to_vec();
    assert_eq!(ok(&[0x04, 0x00]), b"");
    assert_eq!(ok(&[0x04, 0x03, 1, 2, 3]), [1, 2, 3]);
    // 127 octets is the last short form, 128 the first long form.
    assert_eq!(ok(&tlv(0x04, &[7; 127])).len(), 127);
    let long = tlv(0x04, &[7; 128]);
    assert_eq!(&long[..3], [0x04, 0x81, 0x80]);
    assert_eq!(ok(&long).len(), 128);
    assert_eq!(ok(&tlv(0x04, &[9; 300])).len(), 300);
    let refused: &[(&[u8], &str)] = &[
        (&[], "empty"),
        (&[0x04], "no length"),
        (&[0x30, 0x00], "a SEQUENCE"),
        (&[0x24, 0x00], "a constructed octet string (X.690 10.2)"),
        (&[0x03, 0x01, 0x00], "a BIT STRING"),
        (&[0x04, 0x80], "the indefinite form (10.1)"),
        (
            &[0x04, 0x81, 0x03, 1, 2, 3],
            "a long form for a length below 128 (10.1)",
        ),
        (
            &[0x04, 0x82, 0x00, 0x80],
            "a leading zero length octet (10.1)",
        ),
        (&[0x04, 0x85, 0, 0, 0, 0, 1, 0], "five length octets"),
        (&[0x04, 0xff], "0xff (8.1.3.5)"),
        (&[0x04, 0x02, 1], "contents shorter than the length"),
        (&[0x04, 0x01, 1, 2], "octets after the string"),
        (&[0x04, 0x82, 0x01], "a truncated length"),
    ];
    for (der, what) in refused {
        assert!(
            matches!(facts::octet_string_contents(der), Err(Error::Invalid(_))),
            "{what}: {der:02x?}"
        );
    }
    // A leading zero length octet with contents of exactly that length: refused for the length form alone (10.1).
    let padded = cat(&[&[0x04, 0x82, 0x00, 0x80], &[7; 128]]);
    assert!(matches!(
        facts::octet_string_contents(&padded),
        Err(Error::Invalid("length is not minimal"))
    ));
    // The same length in the fewest octets is accepted, so the refusal above is about the form.
    assert_eq!(ok(&cat(&[&[0x04, 0x81, 0x80], &[7; 128]])).len(), 128);
    // A long form whose contents are 128 octets short by one.
    let mut short = tlv(0x04, &[7; 128]);
    short.pop();
    assert!(facts::octet_string_contents(&short).is_err());
}

#[test]
fn the_embedded_sct_list_is_found_by_its_oid_and_unwrapped() {
    assert_eq!(SCT_LIST_EXTENSION, [1, 3, 6, 1, 4, 1, 11129, 2, 4, 2]);
    let list = b"\x00\x04\x00\x02\x07\x07";
    // Present: the octets inside the inner OCTET STRING.
    let with = cert("leaf", "ca", &[sct_extension(&tlv(0x04, list))]);
    assert_eq!(
        facts::embedded_sct_list(&with).unwrap(),
        Some(list.to_vec())
    );
    // Absent: a certificate without extensions, and one with another extension only.
    assert_eq!(
        facts::embedded_sct_list(&cert("leaf", "ca", &[])).unwrap(),
        None
    );
    assert_eq!(facts::embedded_sct_list(&der_of(P256_CRT)).unwrap(), None);
    // A neighbouring OID (the last arc 3 in place of 2) is not it.
    let other = extension_with_last_arc(3, &tlv(0x04, list));
    assert_eq!(
        facts::embedded_sct_list(&cert("leaf", "ca", &[other])).unwrap(),
        None
    );
    // Present but not one OCTET STRING inside: an error, never a guess.
    for inner in [
        &list[..],
        &tlv(0x30, list),
        &cat(&[&tlv(0x04, list), &[0x00]]),
    ] {
        let bad = cert("leaf", "ca", &[sct_extension(inner)]);
        assert!(
            matches!(facts::embedded_sct_list(&bad), Err(Error::Invalid(_))),
            "{inner:02x?}"
        );
    }
    assert!(matches!(
        facts::embedded_sct_list(b"junk"),
        Err(Error::Certificate(_))
    ));
}

#[test]
fn a_millisecond_time_is_rendered_and_an_absurd_one_is_not() {
    assert_eq!(
        facts::iso_time_ms(0).as_deref(),
        Some("1970-01-01T00:00:00.000Z")
    );
    // 2026-12-04T20:28:36Z, from x509kit's own day count.
    let secs = x509kit::days_from_civil(2026, 12, 4) * 86_400 + 20 * 3600 + 28 * 60 + 36;
    let ms = u64::try_from(secs).unwrap() * 1000 + 7;
    assert_eq!(
        facts::iso_time_ms(ms).as_deref(),
        Some("2026-12-04T20:28:36.007Z")
    );
    assert_eq!(
        facts::iso_time_ms(253_402_300_799_999).as_deref(),
        Some("9999-12-31T23:59:59.999Z")
    );
    assert_eq!(facts::iso_time_ms(253_402_300_800_000), None);
    assert_eq!(facts::iso_time_ms(u64::MAX), None);
}
