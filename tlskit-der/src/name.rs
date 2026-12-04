//! A distinguished name as RFC 4514 §2 text, for display.
//!
//! RDNs are written last to first, joined by `,`; the attributes of a multi-valued RDN are joined by `+`
//! in the order they were encoded (§2.1, §2.2: "in any order"). An attribute type with a short name in
//! RFC 4514 §3 (`CN L ST O OU C STREET DC UID`) uses it, every other type its dotted-decimal OID; a value
//! of a dotted-decimal type, or of a string type other than `UTF8String`, `PrintableString` and `IA5String`, is
//! `#` and the hex of its whole encoding (§2.4¶1). The escapes of §2.4 are applied, and every control
//! character (U+0000 to U+001F, U+007F, U+0080 to U+009F) is written as `\XX` per UTF-8 octet so a hostile
//! name cannot move a terminal cursor. DISPLAY ONLY: two names that print the same are not thereby equal.

use crate::der;
use crate::oids;
use berkit::oid::ObjectIdentifier;
use berkit::strings::{StringType, validate};
use berkit::tag::{Class, Tag};
use core::fmt::Write;
use x509read::Name;

/// Short names of RFC 4514 §3 ¶16 (`O` is organizationName, 2.5.4.10: the line sits between `ST` and `OU`
/// in the RFC's list), by DER contents.
fn short_name(oid: &ObjectIdentifier<'_>) -> Option<&'static str> {
    let table: [(&[u8], &str); 6] = [
        (oids::AT_COMMON_NAME, "CN"),
        (oids::AT_LOCALITY, "L"),
        (oids::AT_STATE, "ST"),
        (oids::AT_ORGANIZATION, "O"),
        (oids::AT_ORGANIZATIONAL_UNIT, "OU"),
        (oids::AT_COUNTRY, "C"),
    ];
    for (k, n) in table {
        if oids::is(oid, k) {
            return Some(n);
        }
    }
    if oids::is(oid, oids::DOMAIN_COMPONENT) {
        return Some("DC");
    }
    // 2.5.4.9 streetAddress and 0.9.2342.19200300.100.1.1 userId: not in `oids` because nothing else needs them.
    if oid.contents() == [0x55, 0x04, 0x09] {
        return Some("STREET");
    }
    if oid.contents() == [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01] {
        return Some("UID");
    }
    None
}

/// Escape `s` for the value part of an attribute (RFC 4514 §2.4) and for display (control characters).
#[must_use]
pub fn escape_value(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        let lead = i == 0 && (c == ' ' || c == '#');
        let trail = i + 1 == chars.len() && c == ' ';
        let special = matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\');
        let control = c.is_control();
        if lead || trail || special {
            out.push('\\');
            out.push(c);
        } else if control {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                let _ = write!(out, "\\{b:02X}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The text of an attribute value given its complete encoding.
fn value_text(encoding: &[u8]) -> Option<String> {
    let tlv = der::parse_exact(encoding).ok()?;
    let t: Tag = tlv.tag();
    if t.class != Class::Universal || t.constructed {
        return None;
    }
    let ty = match t.number {
        12 => StringType::Utf8,
        19 => StringType::Printable,
        22 => StringType::Ia5,
        _ => return None,
    };
    validate(ty, tlv.content()).ok()?;
    let s = core::str::from_utf8(tlv.content()).ok()?;
    Some(escape_value(s))
}

/// Render `name`. An empty name is the empty string. A malformed attribute is shown as `?` so that a
/// damaged name still prints.
#[must_use]
pub fn render(name: &Name<'_>) -> String {
    let rdns: Vec<_> = name.rdns().collect();
    let mut parts: Vec<String> = Vec::with_capacity(rdns.len());
    for rdn in rdns.iter().rev() {
        let attrs: Vec<String> = rdn
            .attributes()
            .map(|a| {
                let short = short_name(&a.oid);
                let ty = short.map_or_else(|| oids::dotted(&a.oid), str::to_owned);
                let val = if short.is_some() {
                    value_text(a.value)
                } else {
                    None
                };
                format!(
                    "{ty}={}",
                    val.unwrap_or_else(|| format!("#{}", crate::spki::hex_upper(a.value)))
                )
            })
            .collect();
        parts.push(attrs.join("+"));
    }
    parts.join(",")
}
