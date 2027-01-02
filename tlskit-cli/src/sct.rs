//! Signed Certificate Timestamps as a server presents them (RFC 6962 sections 3.2 and 3.3, read; that RFC is
//! Experimental and obsoleted by RFC 9162, whose `transparency_info` is another extension, but its
//! `signed_certificate_timestamp` extension and certificate extension are the ones in use).
//!
//! **Decoding only.** An SCT is a log's promise to include a certificate, and it means something only when its
//! signature verifies under the key of a log the reader trusts. This module verifies nothing: `crate::detail` does,
//! with `tlskit_pki::ct`, under the log keys of `--sct-log-keys`. The tool has no list of logs of its own.
//!
//! Everything here is hostile-input parsing: the list is at most 65535 octets by its own length field, each entry is
//! bounded by the list, at most [`MAX_ENTRIES`] entries are kept (all are counted), and nothing panics.

use tlskit::wire::Reader;

/// How many entries of one list are kept for display; the rest are counted.
pub const MAX_ENTRIES: usize = 32;

/// A version 1 `SignedCertificateTimestamp` (RFC 6962 section 3.2), including its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sct {
    /// `LogID.key_id`: the SHA-256 of the log's public key.
    pub log_id: [u8; 32],
    /// `timestamp`: milliseconds since 1970-01-01T00:00:00Z.
    pub timestamp_ms: u64,
    /// The length of `CtExtensions` (none are specified for v1).
    pub extensions_len: usize,
    /// The `SignatureAndHashAlgorithm` of the `digitally-signed` element (RFC 5246 sections 4.7 and 7.4.1.4.1): the
    /// hash octet and the signature octet.
    pub hash: u8,
    /// See [`Sct::hash`].
    pub signature: u8,
    /// The length of the signature.
    pub signature_len: usize,
    /// The contents of `CtExtensions`.
    pub extensions: Vec<u8>,
    /// The signature.
    pub signature_octets: Vec<u8>,
}

/// One `SerializedSCT` of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A version 1 SCT.
    V1(Sct),
    /// An SCT of a version this tool does not know (RFC 6962 section 3.3: a client skips those); its version octet
    /// and its length.
    UnknownVersion(u8, usize),
    /// An entry that claims version 1 and does not parse as one; its length and what was wrong.
    Malformed(usize, &'static str),
}

/// A decoded `SignedCertificateTimestampList`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SctList {
    /// The first [`MAX_ENTRIES`] entries, in order.
    pub entries: Vec<Entry>,
    /// How many entries the list holds.
    pub total: usize,
}

/// The name RFC 5246 section 7.4.1.4.1 gives a `HashAlgorithm` value.
#[must_use]
pub const fn hash_name(h: u8) -> Option<&'static str> {
    Some(match h {
        0 => "none",
        1 => "md5",
        2 => "sha1",
        3 => "sha224",
        4 => "sha256",
        5 => "sha384",
        6 => "sha512",
        _ => return None,
    })
}

/// The name RFC 5246 section 7.4.1.4.1 gives a `SignatureAlgorithm` value.
#[must_use]
pub const fn signature_name(s: u8) -> Option<&'static str> {
    Some(match s {
        0 => "anonymous",
        1 => "rsa",
        2 => "dsa",
        3 => "ecdsa",
        _ => return None,
    })
}

impl Sct {
    /// The algorithm as text: `ecdsa+sha256 (0x0403)`; an octet without a name is shown as a number.
    #[must_use]
    pub fn algorithm_text(&self) -> String {
        let part = |name: Option<&'static str>, v: u8| {
            name.map_or_else(|| format!("unknown({v})"), str::to_owned)
        };
        format!(
            "{}+{} (0x{:02x}{:02x})",
            part(signature_name(self.signature), self.signature),
            part(hash_name(self.hash), self.hash),
            self.hash,
            self.signature
        )
    }

    /// The two algorithm octets as one number, hash first, as they are on the wire.
    #[must_use]
    pub fn algorithm_id(&self) -> u16 {
        u16::from_be_bytes([self.hash, self.signature])
    }
}

fn truncated<T>(r: tlskit::Result<T>) -> Result<T, &'static str> {
    r.map_err(|_| "truncated")
}

/// One `SerializedSCT`: `Version sct_version; LogID id; uint64 timestamp; CtExtensions extensions;` and the
/// `digitally-signed` element, a `SignatureAndHashAlgorithm` and `opaque signature<0..2^16-1>`.
fn parse_sct(data: &[u8]) -> Entry {
    let Some(&version) = data.first() else {
        return Entry::Malformed(0, "empty");
    };
    // `enum { v1(0), (255) } Version`.
    if version != 0 {
        return Entry::UnknownVersion(version, data.len());
    }
    let parsed = (|| -> Result<Sct, &'static str> {
        let mut r = Reader::new(&data[1..]);
        let mut log_id = [0u8; 32];
        log_id.copy_from_slice(truncated(r.take(32))?);
        let mut ts = [0u8; 8];
        ts.copy_from_slice(truncated(r.take(8))?);
        let extensions = truncated(r.vec16())?.rest().to_vec();
        let hash = truncated(r.u8())?;
        let signature = truncated(r.u8())?;
        let signature_octets = truncated(r.vec16())?.rest().to_vec();
        if !r.is_empty() {
            return Err("octets after the signature");
        }
        Ok(Sct {
            log_id,
            timestamp_ms: u64::from_be_bytes(ts),
            extensions_len: extensions.len(),
            hash,
            signature,
            signature_len: signature_octets.len(),
            extensions,
            signature_octets,
        })
    })();
    match parsed {
        Ok(s) => Entry::V1(s),
        Err(why) => Entry::Malformed(data.len(), why),
    }
}

/// Decodes a `SignedCertificateTimestampList` (RFC 6962 section 3.3): `SerializedSCT sct_list<1..2^16-1>`, each
/// `opaque SerializedSCT<1..2^16-1>`. The same octets are the `extension_data` of the TLS extension and the contents
/// of the OCTET STRING in the certificate extension.
///
/// # Errors
///
/// What is wrong with the framing of the list: it is truncated, has octets after it, is empty, or holds an empty
/// entry. An entry that is framed correctly and does not parse is not an error: it is [`Entry::Malformed`].
pub fn parse_list(data: &[u8]) -> Result<SctList, &'static str> {
    let mut r = Reader::new(data);
    let mut list = r.vec16().map_err(|_| "the list is truncated")?;
    if !r.is_empty() {
        return Err("octets after the list");
    }
    if list.is_empty() {
        return Err("the list is empty");
    }
    let mut entries = Vec::new();
    let mut total = 0usize;
    while !list.is_empty() {
        let mut entry = list.vec16().map_err(|_| "an entry is truncated")?;
        let body = entry.rest();
        if body.is_empty() {
            return Err("an entry is empty");
        }
        total += 1;
        if entries.len() < MAX_ENTRIES {
            entries.push(parse_sct(body));
        }
    }
    Ok(SctList { entries, total })
}
