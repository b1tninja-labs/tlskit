//! The OID constants against the dotted arcs the RFCs print, encoded by berkit (X.690 §8.19).

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

use berkit::Mode;
use berkit::oid::{ObjectIdentifier, encode_object_identifier_u64};
use tlskit_der::oids;

fn enc(arcs: &[u64]) -> Vec<u8> {
    let mut buf = [0u8; 32];
    let n = encode_object_identifier_u64(arcs, &mut buf).unwrap();
    buf[..n].to_vec()
}

#[test]
fn constants_equal_the_encoding_of_the_published_arcs() {
    let cases: [(&[u8], &[u64]); 14] = [
        // RFC 8017 Appendix C: pkcs-1 = 1.2.840.113549.1.1; rsaEncryption = { pkcs-1 1 } (A.1).
        (oids::RSA_ENCRYPTION, &[1, 2, 840, 113_549, 1, 1, 1]),
        // RFC 5480 §2.1.1 and §2.1.1.1.
        (oids::EC_PUBLIC_KEY, &[1, 2, 840, 10045, 2, 1]),
        (oids::SECP256R1, &[1, 2, 840, 10045, 3, 1, 7]),
        (oids::SECP384R1, &[1, 3, 132, 0, 34]),
        // RFC 5280 §4.2.1 id-ce = 2.5.29, §4.2.1.6 (17), §4.2.1.9 (19); Appendix A.1 id-at = 2.5.4.
        (oids::SUBJECT_ALT_NAME, &[2, 5, 29, 17]),
        (oids::BASIC_CONSTRAINTS, &[2, 5, 29, 19]),
        (oids::AT_COMMON_NAME, &[2, 5, 4, 3]),
        (oids::AT_COUNTRY, &[2, 5, 4, 6]),
        (oids::AT_LOCALITY, &[2, 5, 4, 7]),
        (oids::AT_STATE, &[2, 5, 4, 8]),
        (oids::AT_ORGANIZATION, &[2, 5, 4, 10]),
        (oids::AT_ORGANIZATIONAL_UNIT, &[2, 5, 4, 11]),
        (
            oids::DOMAIN_COMPONENT,
            &[0, 9, 2342, 19_200_300, 100, 1, 25],
        ),
        // RFC 4514 §3: streetAddress (2.5.4.9) and userId (0.9.2342.19200300.100.1.1), used in `name`.
        (&[0x55, 0x04, 0x09], &[2, 5, 4, 9]),
    ];
    for (constant, arcs) in cases {
        assert_eq!(constant, enc(arcs).as_slice(), "{arcs:?}");
    }
    assert_eq!(
        enc(&[0, 9, 2342, 19_200_300, 100, 1, 1]),
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01]
    );
}

#[test]
fn rfc8017_prints_the_der_of_pkcs_1() {
    // RFC 8017 Appendix C¶10: "06 08 2A 86 48 86 F7 0D 01 01" is pkcs-1; rsaEncryption appends one arc.
    assert_eq!(
        &oids::RSA_ENCRYPTION[..8],
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01]
    );
}

#[test]
fn dotted_text_round_trips_the_constants() {
    for (constant, text) in [
        (oids::RSA_ENCRYPTION, "1.2.840.113549.1.1.1"),
        (oids::EC_PUBLIC_KEY, "1.2.840.10045.2.1"),
        (oids::SECP384R1, "1.3.132.0.34"),
        (oids::DOMAIN_COMPONENT, "0.9.2342.19200300.100.1.25"),
    ] {
        let oid = ObjectIdentifier::decode(constant, Mode::Der).unwrap();
        assert_eq!(oids::dotted(&oid), text);
        assert!(oids::is(&oid, constant));
    }
    let other = ObjectIdentifier::decode(oids::SECP256R1, Mode::Der).unwrap();
    assert!(!oids::is(&other, oids::SECP384R1));
}
