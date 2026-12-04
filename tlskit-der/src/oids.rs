//! The object identifiers this crate recognises, as DER contents octets (X.690 §8.19), and a dotted
//! rendering for the rest.
//!
//! Each constant is checked against the dotted arcs the RFC prints by `tests/oids.rs`, which encodes the
//! arcs with berkit and compares. Sources: RFC 8017 Appendix C (`pkcs-1`, which also prints the DER
//! `2A 86 48 86 F7 0D 01 01`), `rsaEncryption` = `{ pkcs-1 1 }` (RFC 8017 A.1); RFC 5480 §2.1.1
//! (`id-ecPublicKey`), §2.1.1.1 (`secp256r1`, `secp384r1`); RFC 5280 §4.2.1 (`id-ce` = 2.5.29),
//! §4.2.1.6 (subjectAltName = id-ce 17), §4.2.1.9 (basicConstraints = id-ce 19), Appendix A.1 (`id-at`
//! = 2.5.4 and the attribute numbers, `id-domainComponent`, `pkcs-9` and `id-emailAddress`).

use berkit::oid::ObjectIdentifier;

/// `rsaEncryption`, 1.2.840.113549.1.1.1.
pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `id-ecPublicKey`, 1.2.840.10045.2.1.
pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `secp256r1`, 1.2.840.10045.3.1.7.
pub const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1`, 1.3.132.0.34.
pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `id-ce-subjectAltName`, 2.5.29.17.
pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// `id-ce-basicConstraints`, 2.5.29.19.
pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// `id-at-commonName`, 2.5.4.3.
pub const AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `id-at-countryName`, 2.5.4.6.
pub const AT_COUNTRY: &[u8] = &[0x55, 0x04, 0x06];
/// `id-at-localityName`, 2.5.4.7.
pub const AT_LOCALITY: &[u8] = &[0x55, 0x04, 0x07];
/// `id-at-stateOrProvinceName`, 2.5.4.8.
pub const AT_STATE: &[u8] = &[0x55, 0x04, 0x08];
/// `id-at-organizationName`, 2.5.4.10.
pub const AT_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
/// `id-at-organizationalUnitName`, 2.5.4.11.
pub const AT_ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 0x04, 0x0b];
/// `id-domainComponent`, 0.9.2342.19200300.100.1.25.
pub const DOMAIN_COMPONENT: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];

/// True if `oid` has exactly the contents octets `known`.
#[must_use]
pub fn is(oid: &ObjectIdentifier<'_>, known: &[u8]) -> bool {
    oid.contents() == known
}

/// The dotted-decimal text of `oid` (RFC 4514 §2.3 `numericoid`). An arc beyond 128 bits is shown as `?`.
#[must_use]
pub fn dotted(oid: &ObjectIdentifier<'_>) -> String {
    let mut s = String::new();
    for arc in oid.arcs() {
        if !s.is_empty() {
            s.push('.');
        }
        match arc.to_u128() {
            Some(v) => s.push_str(&v.to_string()),
            None => s.push('?'),
        }
    }
    s
}
