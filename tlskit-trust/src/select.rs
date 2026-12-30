//! Which of a platform's certificates become trust anchors. No I/O and no foreign call: the platform modules say what
//! they read, and this module decides, so that every rule can be tested on any machine.
//!
//! Every doubt excludes. A [`tlskit_pki::chain::TrustAnchors`] cannot say "trusted only for certificates issued before
//! a date" or "only for these names", so a root the platform restricts in such a way is left out.

use std::collections::BTreeSet;

use tlskit_pki::chain::TrustAnchors;

use crate::{Error, Purpose};

/// `id-kp-serverAuth` (RFC 5280 section 4.2.1.12).
pub const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
/// `id-kp-clientAuth` (RFC 5280 section 4.2.1.12).
pub const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";

/// The object identifier of a purpose.
#[must_use]
pub const fn oid(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::ServerAuth => SERVER_AUTH,
        Purpose::ClientAuth => CLIENT_AUTH,
    }
}

/// The uses a platform allows a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Usage {
    /// Not restricted.
    All,
    /// Only the listed object identifiers. An empty list allows nothing.
    Only(Vec<String>),
    /// The platform could not be asked.
    Unknown,
}

/// A property a platform keeps beside a trusted certificate to restrict it: the Windows property identifier and its
/// value. Identifier 0 stands for a restriction of any other kind (macOS trust settings).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Condition {
    /// The property identifier.
    pub property: u32,
    /// The property's octets.
    pub value: Vec<u8>,
}

impl Condition {
    /// One property of a certificate.
    #[must_use]
    pub fn new(property: u32, value: Vec<u8>) -> Self {
        Self { property, value }
    }
}

/// `CERT_ROOT_PROGRAM_NAME_CONSTRAINTS_PROP_ID`.
pub const PROP_NAME_CONSTRAINTS: u32 = 84;
/// `CERT_DISALLOWED_FILETIME_PROP_ID`: the root program's "Disable".
pub const PROP_DISABLED: u32 = 104;
/// `CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID`: uses taken away.
pub const PROP_DISALLOWED_USES: u32 = 122;
/// `CERT_NOT_BEFORE_FILETIME_PROP_ID`: certificates issued after the date are distrusted (`NotBefore`).
pub const PROP_NOT_BEFORE: u32 = 126;
/// `CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID`: the uses `NotBefore` is limited to.
pub const PROP_NOT_BEFORE_USES: u32 = 127;
/// `CERT_DISALLOWED_CA_FILETIME_PROP_ID`.
pub const PROP_DISABLED_CA: u32 = 128;

/// The octets of the object identifiers of a DER `SEQUENCE OF OBJECT IDENTIFIER` in short form, or `None` for anything
/// else, an empty list included.
fn identifiers(der: &[u8]) -> Option<Vec<&[u8]>> {
    // One length octet, or the long form with one: a list of uses is never longer.
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, mut body) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => (usize::from(*rest.first()?), rest.get(1..)?),
        _ => return None,
    };
    if tag != 0x30 || body.len() != length {
        return None;
    }
    let mut out = Vec::new();
    while let [0x06, n, rest @ ..] = body {
        let n = usize::from(*n);
        if n == 0 || n > 0x7f || rest.len() < n {
            return None;
        }
        out.push(&rest[..n]);
        body = &rest[n..];
    }
    (body.is_empty() && !out.is_empty()).then_some(out)
}

/// The content octets of the object identifier of a purpose.
const fn encoded(purpose: Purpose) -> &'static [u8] {
    match purpose {
        Purpose::ServerAuth => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        Purpose::ClientAuth => &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02],
    }
}

/// Whether `conditions` restrict a root for `purpose` in a way an anchor cannot say. A list of uses that names other
/// purposes only leaves this one alone; a date (`NotBefore`) with no list of uses is for every purpose; a property
/// this function does not know, and a list it cannot read, restrict.
#[must_use]
pub fn restricts(conditions: &[Condition], purpose: Purpose) -> bool {
    let names_purpose =
        |list: &[u8]| identifiers(list).is_none_or(|ids| ids.contains(&encoded(purpose)));
    let scoped = conditions
        .iter()
        .any(|c| c.property == PROP_NOT_BEFORE_USES);
    conditions.iter().any(|c| match c.property {
        PROP_DISALLOWED_USES | PROP_NOT_BEFORE_USES => names_purpose(&c.value),
        PROP_NOT_BEFORE => !scoped,
        _ => true,
    })
}

/// What a platform said about one certificate of its trusted store.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Candidate {
    /// The certificate, DER.
    pub der: Vec<u8>,
    /// The uses it is allowed.
    pub usage: Usage,
    /// What the platform keeps beside it to restrict it ([`restricts`]).
    pub conditions: Vec<Condition>,
    /// The platform's own check of the certificate refuses it.
    pub refused: bool,
}

impl Candidate {
    /// A certificate with no conditions and not refused.
    #[must_use]
    pub fn new(der: Vec<u8>, usage: Usage) -> Self {
        Self {
            der,
            usage,
            conditions: Vec::new(),
            refused: false,
        }
    }
}

/// How many certificates of the trusted store were left out, each counted once, under the first rule that applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Excluded {
    /// Also in the platform's untrusted store.
    pub distrusted: usize,
    /// Not allowed for the purpose asked for.
    pub purpose: usize,
    /// Restricted in a way an anchor cannot express.
    pub restricted: usize,
    /// Refused by the platform's own check.
    pub refused: usize,
    /// Not read by the certificate reader that validation uses, so that it could never anchor a path.
    pub unreadable: usize,
    /// Seen before.
    pub duplicates: usize,
}

impl Excluded {
    /// Every certificate left out.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.distrusted
            + self.purpose
            + self.restricted
            + self.refused
            + self.unreadable
            + self.duplicates
    }
}

/// The anchors among `candidates` for `purpose`, without those in `distrusted` (certificates, DER).
///
/// # Errors
///
/// [`Error::Empty`] when nothing is left: an empty trust set is never a success.
pub fn select(
    candidates: Vec<Candidate>,
    distrusted: &BTreeSet<Vec<u8>>,
    purpose: Purpose,
) -> Result<(TrustAnchors, Excluded), Error> {
    let wanted = oid(purpose);
    let mut excluded = Excluded::default();
    let mut seen = BTreeSet::new();
    let mut kept = Vec::new();
    for c in candidates {
        let allowed = match &c.usage {
            Usage::All => true,
            Usage::Only(uses) => uses.iter().any(|u| u == wanted),
            Usage::Unknown => false,
        };
        if distrusted.contains(&c.der) {
            excluded.distrusted += 1;
        } else if !allowed {
            excluded.purpose += 1;
        } else if restricts(&c.conditions, purpose) {
            excluded.restricted += 1;
        } else if c.refused {
            excluded.refused += 1;
        } else if TrustAnchors::from_der([c.der.clone()]).is_err() {
            excluded.unreadable += 1;
        } else if seen.insert(c.der.clone()) {
            kept.push(c.der);
        } else {
            excluded.duplicates += 1;
        }
    }
    if kept.is_empty() {
        return Err(Error::Empty);
    }
    Ok((TrustAnchors::from_der(kept)?, excluded))
}

/// `errSecSuccess`.
pub const MACOS_SUCCESS: i32 = 0;
/// `errSecItemNotFound`: `SecTrustSettingsCopyTrustSettings` found no settings for the certificate.
pub const MACOS_ITEM_NOT_FOUND: i32 = -25300;

/// Whether one domain of macOS trust settings (user or administrator) changes what a system anchor may be used for.
/// `status` is what `SecTrustSettingsCopyTrustSettings` returned and `entries` the length of the array it gave on
/// success. No settings, or an empty array (trust for everything), changes nothing. Any entry is a restriction this
/// crate does not read, a denial among them, so the certificate is left out.
///
/// # Errors
///
/// [`Error::Platform`] for any other status: whether the certificate is distrusted cannot then be told.
pub fn macos_restricted(status: i32, entries: usize) -> Result<bool, Error> {
    match status {
        MACOS_ITEM_NOT_FOUND => Ok(false),
        MACOS_SUCCESS => Ok(entries > 0),
        other => Err(Error::Platform {
            what: "SecTrustSettingsCopyTrustSettings",
            code: i64::from(other),
        }),
    }
}
