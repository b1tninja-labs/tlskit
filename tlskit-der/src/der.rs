//! Thin helpers over berkit's DER reader. This crate has no DER parser of its own: framing, minimal lengths,
//! minimal INTEGERs, BIT STRING and OID content rules all come from berkit in `Mode::Der`.

use crate::error::{Error, Result};
use berkit::Mode;
use berkit::bitstring::BitString;
use berkit::integer;
use berkit::oid::ObjectIdentifier;
use berkit::tag::{Class, Tag};
use berkit::tlv::{Limits, Tlv};

/// Nesting and length bounds for everything this crate reads: a certificate nests about seven levels, so
/// 32 is generous, and no structure read here is larger than a few kilobytes, so 16 MiB is a hard stop.
pub(crate) const LIMITS: Limits = Limits {
    max_depth: 32,
    max_content_length: 1 << 24,
};

pub(crate) const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);
pub(crate) const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
pub(crate) const BIT_STRING: Tag = Tag::new(Class::Universal, false, 3);
pub(crate) const OCTET_STRING: Tag = Tag::new(Class::Universal, false, 4);
pub(crate) const NULL: Tag = Tag::new(Class::Universal, false, 5);
pub(crate) const OID: Tag = Tag::new(Class::Universal, false, 6);

/// `[n]` constructed (an EXPLICIT tag).
pub(crate) const fn ctx_constructed(n: u64) -> Tag {
    Tag::new(Class::ContextSpecific, true, n)
}

/// `[n]` primitive (an IMPLICIT tag on a primitive type).
pub(crate) const fn ctx_primitive(n: u64) -> Tag {
    Tag::new(Class::ContextSpecific, false, n)
}

/// Parse exactly one top-level DER element: trailing octets are an error.
pub(crate) fn parse_exact(der: &[u8]) -> Result<Tlv<'_>> {
    Ok(Tlv::parse_exact(der, Mode::Der, &LIMITS)?)
}

/// The children of a constructed element, which must carry `tag`.
pub(crate) fn children<'a>(tlv: &Tlv<'a>, tag: Tag, what: &'static str) -> Result<Vec<Tlv<'a>>> {
    if tlv.tag() != tag {
        return Err(Error::Invalid(what));
    }
    tlv.children().map(|c| c.map_err(Error::Der)).collect()
}

/// A `SEQUENCE`'s children.
pub(crate) fn sequence<'a>(tlv: &Tlv<'a>, what: &'static str) -> Result<Vec<Tlv<'a>>> {
    children(tlv, SEQUENCE, what)
}

/// The contents of a primitive element that must carry `tag`.
pub(crate) fn primitive<'a>(tlv: &Tlv<'a>, tag: Tag, what: &'static str) -> Result<&'a [u8]> {
    if tlv.tag() == tag {
        Ok(tlv.content())
    } else {
        Err(Error::Invalid(what))
    }
}

/// A non-negative INTEGER as its big-endian magnitude without a pad octet (zero is `[0]`).
pub(crate) fn unsigned<'a>(tlv: &Tlv<'a>, what: &'static str) -> Result<&'a [u8]> {
    let content = primitive(tlv, INTEGER, what)?;
    integer::decode(content, Mode::Der)?
        .unsigned_bytes()
        .ok_or(Error::Invalid(what))
}

/// An INTEGER small enough for `u64` and not negative.
pub(crate) fn small_unsigned(tlv: &Tlv<'_>, what: &'static str) -> Result<u64> {
    let content = primitive(tlv, INTEGER, what)?;
    integer::decode(content, Mode::Der)?
        .to_u64()
        .ok_or(Error::Invalid(what))
}

/// An OBJECT IDENTIFIER element.
pub(crate) fn oid<'a>(tlv: &Tlv<'a>, what: &'static str) -> Result<ObjectIdentifier<'a>> {
    Ok(ObjectIdentifier::decode(
        primitive(tlv, OID, what)?,
        Mode::Der,
    )?)
}

/// A BIT STRING whose unused-bit count is zero (a key, never a flag set): the data octets.
pub(crate) fn whole_octets_bit_string<'a>(tlv: &Tlv<'a>, what: &'static str) -> Result<&'a [u8]> {
    let content = primitive(tlv, BIT_STRING, what)?;
    let bits = BitString::decode(content, Mode::Der, false)?;
    if bits.unused_bits() != 0 || bits.is_empty() {
        return Err(Error::Invalid(what));
    }
    Ok(bits.data())
}
