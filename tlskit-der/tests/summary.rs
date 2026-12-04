//! The display summary and its parts: names, dates, SAN, basic constraints. DISPLAY ONLY.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use std::net::IpAddr;
use support::*;
use tlskit_der::name;
use tlskit_der::summary::{self, BasicConstraints, SanEntry};
use tlskit_der::time::{DateTime, days_from_civil};

fn dt(y: u16, mo: u8, d: u8, h: u8, mi: u8, s: u8) -> DateTime {
    DateTime {
        year: y,
        month: mo,
        day: d,
        hour: h,
        minute: mi,
        second: s,
    }
}

#[test]
fn the_rsa_certificate_summary_matches_openssl() {
    let s = summary::summarize(&der_of(RSA_CRT)).unwrap();
    assert_eq!(s.version, 3);
    assert_eq!(s.serial_hex, "3E75C2D226085EF213CB677E9D52F5F344B8C0B0");
    // `openssl x509 -subject -nameopt RFC2253` printed exactly this string.
    assert_eq!(
        s.subject,
        r"CN=rsa.example.test,OU=Test\+Dev,O=Acme\, Inc.,C=US"
    );
    assert_eq!(s.issuer, s.subject);
    assert_eq!(s.not_before, dt(2026, 12, 4, 20, 28, 36));
    assert_eq!(s.not_after, dt(2036, 12, 1, 20, 28, 36));
    assert_eq!(s.signature_algorithm, "1.2.840.113549.1.1.11"); // sha256WithRSAEncryption
    assert_eq!(s.public_key, "RSA 2048 bits");
    assert_eq!(spki_hex(&s.fingerprint_sha256), RSA_FP);
    assert_eq!(
        s.san,
        vec![
            SanEntry::Dns("rsa.example.test".into()),
            SanEntry::Dns("*.example.test".into()),
            SanEntry::Ip("192.0.2.7".parse::<IpAddr>().unwrap()),
            SanEntry::Ip("2001:db8::1".parse::<IpAddr>().unwrap()),
        ]
    );
    assert_eq!(s.san_other, 1); // the rfc822Name a@example.test
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: true,
            path_len: Some(2),
            critical: true
        })
    );
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

fn spki_hex(d: &[u8; 32]) -> String {
    tlskit_der::spki::colon_hex(d)
}

#[test]
fn ec_certificates_summarise() {
    let s = summary::summarize(&der_of(P256_CRT)).unwrap();
    assert_eq!(s.serial_hex, "552FD7D7D13E99E6F07DA22F7DDF86F2C8255427");
    assert_eq!(s.public_key, "EC P-256");
    assert_eq!(s.signature_algorithm, "1.2.840.10045.4.3.2"); // ecdsa-with-SHA256
    assert_eq!(s.san, vec![SanEntry::Dns("p256.example.test".into())]);
    // A multi-valued RDN: both attributes, joined by '+', in encoded order (RFC 4514 §2.2 "any order").
    assert_eq!(s.subject, "OU=Unit+CN=p256.example.test");
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: true,
            path_len: None,
            critical: true
        })
    );
    let s = summary::summarize(&der_of(P384_CRT)).unwrap();
    assert_eq!(s.subject, "CN=p384.example.test,L=Mitte,ST=Berlin,C=DE");
    assert_eq!(s.public_key, "EC P-384");
    assert_eq!(s.not_before, dt(2026, 12, 4, 20, 28, 27));
    assert!(s.san.is_empty() && s.san_other == 0);
}

#[test]
fn the_rfc7468_figure_16_certificate() {
    // RFC 7468 Appendix A Figure 16: a v3 certificate whose subject is CN=PKIX! as a TeletexString, which
    // RFC 4514 §2.4¶1 prints as `#` and the hex of the encoding.
    let s = summary::summarize(&der_of(RFC7468_FIG16)).unwrap();
    assert_eq!(s.version, 3);
    assert_eq!(s.serial_hex, "1CC7");
    assert_eq!(s.subject, "CN=#1405504B495821");
    assert_eq!(s.not_before, dt(2014, 9, 14, 6, 15, 50));
    assert_eq!(s.not_after, dt(2024, 9, 14, 6, 15, 50));
    assert_eq!(s.signature_algorithm, "1.2.840.10045.4.1"); // ecdsa-with-SHA1
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: false,
            path_len: None,
            critical: true
        })
    );
}

#[test]
fn display_text_has_the_disclaimer_and_every_field() {
    let text = summary::summarize(&der_of(RSA_CRT)).unwrap().to_string();
    for needle in [
        "display only, not a trust decision",
        "subject:     CN=rsa.example.test",
        "not after:   2036-12-01T20:28:36Z",
        "sha256:      7A:66:18",
        "san dns:     *.example.test",
        "san ip:      2001:db8::1",
        "san other:   1 entries not shown",
        "basic constraints: CA=TRUE, pathlen 2 (critical)",
    ] {
        assert!(text.contains(needle), "{needle}\n{text}");
    }
}

#[test]
fn escapes_follow_rfc_4514_and_hide_control_characters() {
    // RFC 4514 §2.4¶3-¶6: leading space or '#', trailing space, and the seven specials.
    assert_eq!(name::escape_value(" a"), "\\ a");
    assert_eq!(name::escape_value("#a"), "\\#a");
    assert_eq!(name::escape_value("a "), "a\\ ");
    assert_eq!(name::escape_value("a b"), "a b");
    assert_eq!(name::escape_value("\"+,;<>\\"), r#"\"\+\,\;\<\>\\"#);
    // Controls (and C1) are written as \XX per UTF-8 octet, §2.4¶8.
    assert_eq!(
        name::escape_value("a\x00b\x1b[2Jc\x7fd"),
        "a\\00b\\1B[2Jc\\7Fd"
    );
    assert_eq!(name::escape_value("\u{85}"), "\\C2\\85");
    assert_eq!(name::escape_value("é"), "é");
}

#[test]
fn time_arithmetic_known_values() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(dt(1970, 1, 1, 0, 0, 0).unix_seconds(), 0);
    assert_eq!(dt(2000, 3, 1, 0, 0, 0).unix_seconds(), 951_868_800);
    assert_eq!(dt(2038, 1, 19, 3, 14, 7).unix_seconds(), 2_147_483_647);
    assert_eq!(dt(9999, 12, 31, 23, 59, 59).unix_seconds(), 253_402_300_799);
    assert_eq!(dt(1969, 12, 31, 23, 59, 59).unix_seconds(), -1);
    assert_eq!(dt(1950, 1, 1, 0, 0, 0).unix_seconds(), -631_152_000);
}

#[test]
fn day_numbers_agree_with_a_day_by_day_calendar() {
    // An independent method: walk the calendar one day at a time with the leap-year rule and compare.
    let (mut y, mut m, mut d) = (1970i64, 1i64, 1i64);
    let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    for n in 0..=(10_000 * 366) {
        assert_eq!(days_from_civil(y, m, d), n, "{y}-{m}-{d}");
        let len = match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            _ if leap(y) => 29,
            _ => 28,
        };
        d += 1;
        if d > len {
            d = 1;
            m += 1;
            if m > 12 {
                m = 1;
                y += 1;
            }
        }
        if y > 9999 {
            break;
        }
    }
    // And backwards across 1900 (not a leap year) and 2000 (a leap year).
    assert_eq!(
        days_from_civil(1900, 3, 1) - days_from_civil(1900, 2, 28),
        1
    );
    assert_eq!(
        days_from_civil(2000, 3, 1) - days_from_civil(2000, 2, 28),
        2
    );
}

#[test]
fn time_text_is_the_rfc_5280_profile() {
    use tlskit_der::Error;
    use x509read::{Time, TimeKind};
    let utc = |s: &str| {
        DateTime::from_time(&Time {
            kind: TimeKind::Utc,
            content: s.as_bytes(),
        })
    };
    let gen_ = |s: &str| {
        DateTime::from_time(&Time {
            kind: TimeKind::Generalized,
            content: s.as_bytes(),
        })
    };
    // RFC 5280 §4.1.2.5.1: YY >= 50 is 19YY, YY < 50 is 20YY.
    assert_eq!(utc("500101000000Z").unwrap(), dt(1950, 1, 1, 0, 0, 0));
    assert_eq!(utc("491231235959Z").unwrap(), dt(2049, 12, 31, 23, 59, 59));
    assert_eq!(gen_("20500101000000Z").unwrap(), dt(2050, 1, 1, 0, 0, 0));
    assert_eq!(
        gen_("99991231235959Z").unwrap(),
        dt(9999, 12, 31, 23, 59, 59)
    );
    // Leap day only in leap years.
    assert!(utc("000229000000Z").is_ok());
    assert!(matches!(utc("010229000000Z"), Err(Error::Invalid(_))));
    assert!(gen_("19000229000000Z").is_err());
    assert!(gen_("20000229000000Z").is_ok());
    // Not the profile: no seconds, a zone offset, a fraction, a bad month, seconds 60.
    for bad in [
        "9912312359Z",
        "991231235959+0100",
        "991231235959",
        "991301000000Z",
        "991231235960Z",
        "99123123595Z",
    ] {
        assert!(utc(bad).is_err(), "{bad}");
    }
    assert!(gen_("20240101000000.5Z").is_err());
    assert!(gen_("20240101000060Z").is_err());
}

#[test]
fn a_hostile_name_cannot_inject_terminal_controls() {
    // Build a certificate-less Name: SEQUENCE { SET { SEQUENCE { CN, UTF8String "a\x1b[31mb" } } } is inside a
    // certificate in real use; here the renderer is exercised through a summary of a modified fixture.
    let mut der = der_of(P384_CRT);
    let needle = b"p384.example.test";
    let hits: Vec<usize> = (0..der.len() - needle.len())
        .filter(|&i| &der[i..i + needle.len()] == needle)
        .collect();
    assert!(hits.len() >= 2);
    for at in hits {
        der[at] = 0x1b; // ESC replaces the first character, in both the issuer and the subject
    }
    let s = summary::summarize(&der).unwrap();
    assert!(s.subject.contains("\\1B"), "{}", s.subject);
    assert!(!s.to_string().contains('\u{1b}'));
}

#[test]
fn a_leaf_has_its_own_subject_and_its_issuers_name() {
    // Signed by the RSA certificate: issuer and subject differ, so a swap shows.
    let s = summary::summarize(&der_of(LEAF_CRT)).unwrap();
    assert_eq!(s.subject, "CN=leaf.example.test,O=Leaf Org");
    assert_eq!(
        s.issuer,
        r"CN=rsa.example.test,OU=Test\+Dev,O=Acme\, Inc.,C=US"
    );
    assert_eq!(s.serial_hex, LEAF_SERIAL);
    assert_eq!(spki_hex(&s.fingerprint_sha256), LEAF_FP);
    assert_eq!(s.not_before, dt(2026, 12, 4, 20, 45, 50));
    assert_eq!(s.not_after, dt(2027, 12, 4, 20, 45, 50));
    assert_eq!(s.signature_algorithm, "1.2.840.113549.1.1.11");
    assert_eq!(s.public_key, "EC P-256");
    assert_eq!(
        s.basic_constraints,
        Some(BasicConstraints {
            ca: false,
            path_len: None,
            critical: true
        })
    );
    assert_eq!(s.san, vec![SanEntry::Dns("leaf.example.test".into())]);
}

#[test]
fn a_dns_name_that_is_not_ia5_is_a_warning_not_a_name() {
    // Replace "p2" in the SAN (the last occurrence) by U+00E9, valid UTF-8 but not IA5String.
    let mut der = der_of(P256_CRT);
    let needle = b"p256.example.test";
    let at = (0..der.len() - needle.len())
        .rev()
        .find(|&i| &der[i..i + needle.len()] == needle)
        .unwrap();
    der[at] = 0xc3;
    der[at + 1] = 0xa9;
    let s = summary::summarize(&der).unwrap();
    assert!(s.san.is_empty());
    assert_eq!(s.warnings, ["dNSName is not IA5String"]);
}
