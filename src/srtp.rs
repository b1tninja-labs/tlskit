//! DTLS-SRTP: the `use_srtp` extension (RFC 5764 section 4.1) with the AEAD protection profiles of RFC 7714 section
//! 14.2, and the split of the exported keying material (RFC 5764 section 4.2). Negotiation and keys only: SRTP packet
//! protection, its key derivation (RFC 3711 section 4.3) and the demultiplexing of RTP, STUN and DTLS on one port
//! (RFC 7983, RFC 9443) are the caller's. Opt-in and DTLS only (RFC 5764 section 9): the DTLS 1.2 and DTLS 1.3 engines
//! take an [`Offer`] (client) or a [`Policy`] (server), and nothing changes on the wire without one.
//!
//! The NULL profiles of RFC 5764 section 4.1.2 are not offered or accepted: they give no confidentiality, and that
//! section states no master key length for them. See `docs/notes/srtp.md`.

use alloc::vec::Vec;

use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::wire::Reader;

/// The `use_srtp` extension type (RFC 5764 section 9).
pub(crate) const EXTENSION: u16 = 14;

/// The exporter label (RFC 5764 section 4.2). No context value is used (erratum 4788).
pub const EXPORTER_LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

/// An SRTP protection profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectionProfile {
    /// `SRTP_AES128_CM_HMAC_SHA1_80`, `{0x00, 0x01}` (RFC 5764 section 4.1.2).
    Aes128CmHmacSha1_80,
    /// `SRTP_AES128_CM_HMAC_SHA1_32`, `{0x00, 0x02}` (RFC 5764 section 4.1.2).
    Aes128CmHmacSha1_32,
    /// `SRTP_AEAD_AES_128_GCM`, `{0x00, 0x07}` (RFC 7714 section 14.2).
    AeadAes128Gcm,
    /// `SRTP_AEAD_AES_256_GCM`, `{0x00, 0x08}` (RFC 7714 section 14.2).
    AeadAes256Gcm,
}

impl ProtectionProfile {
    /// The two octets of the profile, as one number.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Aes128CmHmacSha1_80 => 0x0001,
            Self::Aes128CmHmacSha1_32 => 0x0002,
            Self::AeadAes128Gcm => 0x0007,
            Self::AeadAes256Gcm => 0x0008,
        }
    }

    /// The profile of a code point, `None` for one this crate does not take.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::Aes128CmHmacSha1_80),
            0x0002 => Some(Self::Aes128CmHmacSha1_32),
            0x0007 => Some(Self::AeadAes128Gcm),
            0x0008 => Some(Self::AeadAes256Gcm),
            _ => None,
        }
    }

    /// The SRTP master key length in octets (RFC 3711 section 8.2 for the AES-CM profiles, RFC 7714 section 12 for
    /// the AEAD ones).
    #[must_use]
    pub const fn master_key_len(self) -> usize {
        match self {
            Self::Aes128CmHmacSha1_80 | Self::Aes128CmHmacSha1_32 | Self::AeadAes128Gcm => 16,
            Self::AeadAes256Gcm => 32,
        }
    }

    /// The SRTP master salt length in octets (RFC 5764 section 4.1.2: 112 bits; RFC 7714 section 12: 96 bits).
    #[must_use]
    pub const fn master_salt_len(self) -> usize {
        match self {
            Self::Aes128CmHmacSha1_80 | Self::Aes128CmHmacSha1_32 => 14,
            Self::AeadAes128Gcm | Self::AeadAes256Gcm => 12,
        }
    }

    /// The octets to export: both keys and both salts (RFC 5764 section 4.2).
    const fn exported_len(self) -> usize {
        2 * (self.master_key_len() + self.master_salt_len())
    }
}

/// What a client offers (RFC 5764 section 4.1.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offer {
    /// The profiles, most preferred first. At least one.
    pub profiles: Vec<ProtectionProfile>,
    /// `srtp_mki`: empty for none, else at most 255 octets (section 4.1.3 asks for a value distinct from the last one
    /// used).
    pub mki: Vec<u8>,
}

impl Offer {
    crate::setters! {
        with_profiles => profiles: Vec<ProtectionProfile>,
        with_mki => mki: Vec<u8>,
    }
}

/// How a server answers an offer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// The profiles the server takes, most preferred first: the first one the client offered is chosen. With none in
    /// common the extension is not answered (RFC 5764 section 4.1.1), so a server that requires SRTP must look at the
    /// negotiated value and close. At least one.
    pub profiles: Vec<ProtectionProfile>,
    /// Answer a client's `srtp_mki` with the same value, promising that the SRTP stack will use it; off by default,
    /// which answers an empty one (section 4.1.3).
    pub use_mki: bool,
}

impl Policy {
    crate::setters! {
        with_profiles => profiles: Vec<ProtectionProfile>,
        with_use_mki => use_mki: bool,
    }
}

/// What was negotiated.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiated {
    /// The profile the server chose.
    pub profile: ProtectionProfile,
    /// The MKI in use; empty when none is.
    pub mki: Vec<u8>,
}

/// The SRTP master keys and salts of RFC 5764 section 4.2. `client_*` protect what the client sends, `server_*` what
/// the server sends. Wiped when dropped; `Debug` shows the profile only.
pub struct KeyingMaterial {
    profile: ProtectionProfile,
    block: Vec<u8>,
}

impl KeyingMaterial {
    fn part(&self, offset: usize, len: usize) -> &[u8] {
        &self.block[offset..offset + len]
    }

    /// The profile the lengths follow.
    #[must_use]
    pub const fn profile(&self) -> ProtectionProfile {
        self.profile
    }

    /// `client_write_SRTP_master_key`.
    #[must_use]
    pub fn client_master_key(&self) -> &[u8] {
        self.part(0, self.profile.master_key_len())
    }

    /// `server_write_SRTP_master_key`.
    #[must_use]
    pub fn server_master_key(&self) -> &[u8] {
        let k = self.profile.master_key_len();
        self.part(k, k)
    }

    /// `client_write_SRTP_master_salt`.
    #[must_use]
    pub fn client_master_salt(&self) -> &[u8] {
        let k = self.profile.master_key_len();
        self.part(2 * k, self.profile.master_salt_len())
    }

    /// `server_write_SRTP_master_salt`.
    #[must_use]
    pub fn server_master_salt(&self) -> &[u8] {
        let (k, s) = (
            self.profile.master_key_len(),
            self.profile.master_salt_len(),
        );
        self.part(2 * k + s, s)
    }
}

impl core::fmt::Debug for KeyingMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyingMaterial({:?}, redacted)", self.profile)
    }
}

impl Drop for KeyingMaterial {
    fn drop(&mut self) {
        ct::zeroize(&mut self.block);
    }
}

/// The keying material of `negotiated`, from an engine's exporter (which is given the label and the length).
pub(crate) fn keying_material(
    negotiated: Option<&Negotiated>,
    export: impl FnOnce(&[u8], usize) -> Result<Vec<u8>>,
) -> Result<KeyingMaterial> {
    let profile = negotiated
        .ok_or(Error::Invalid("use_srtp was not negotiated"))?
        .profile;
    let block = export(EXPORTER_LABEL, profile.exported_len())?;
    Ok(KeyingMaterial { profile, block })
}

fn encode(profiles: &[ProtectionProfile], mki: &[u8]) -> Result<Vec<u8>> {
    let mki_len =
        u8::try_from(mki.len()).map_err(|_| Error::Invalid("srtp_mki over 255 octets"))?;
    let list_len = u16::try_from(profiles.len() * 2)
        .ok()
        .filter(|n| *n != 0)
        .ok_or(Error::Invalid("use_srtp needs a protection profile"))?;
    let mut v = Vec::with_capacity(profiles.len() * 2 + mki.len() + 3);
    v.extend_from_slice(&list_len.to_be_bytes());
    for p in profiles {
        v.extend_from_slice(&p.code().to_be_bytes());
    }
    v.push(mki_len);
    v.extend_from_slice(mki);
    Ok(v)
}

/// The `extension_data` of a client's `use_srtp`.
///
/// # Errors
///
/// [`Error::Invalid`] for no profile or an MKI over 255 octets.
pub(crate) fn encode_offer(offer: &Offer) -> Result<Vec<u8>> {
    encode(&offer.profiles, &offer.mki)
}

/// Refuses a [`Policy`] that could never answer.
pub(crate) fn check_policy(policy: Option<&Policy>) -> Result<()> {
    if policy.is_some_and(|p| p.profiles.is_empty()) {
        return Err(Error::Invalid("use_srtp needs a protection profile"));
    }
    Ok(())
}

/// `UseSRTPData` (RFC 5764 section 4.1.1): the profile code points, two octets each, and the MKI.
fn parse(data: &[u8]) -> Option<(Vec<u16>, &[u8])> {
    let mut r = Reader::new(data);
    let mut list = r.vec16().ok()?;
    let mki = r.vec8().ok()?.rest();
    r.finish().ok()?;
    if list.is_empty() || list.remaining() % 2 != 0 {
        return None;
    }
    let mut codes = Vec::with_capacity(list.remaining() / 2);
    while !list.is_empty() {
        codes.push(list.u16().ok()?);
    }
    Some((codes, mki))
}

/// The server's side: what to do with a client's `extension_data`. `None` when there is no profile in common; else
/// the result and the `extension_data` of the answer.
pub(crate) fn select(
    policy: &Policy,
    data: &[u8],
) -> core::result::Result<Option<(Negotiated, Vec<u8>)>, Alert> {
    let (codes, mki) = parse(data).ok_or(Alert::DecodeError)?;
    let Some(&profile) = policy.profiles.iter().find(|p| codes.contains(&p.code())) else {
        return Ok(None);
    };
    let mki = if policy.use_mki {
        mki.to_vec()
    } else {
        Vec::new()
    };
    let answer = encode(&[profile], &mki).map_err(|_| Alert::InternalError)?;
    Ok(Some((Negotiated { profile, mki }, answer)))
}

/// The client's side: checks a server's `extension_data` against the `extension_data` it sent. Exactly one profile,
/// one that was offered, and an MKI that is empty or the offered one (RFC 5764 sections 4.1.1 and 4.1.3, erratum
/// 3971).
pub(crate) fn check_answer(offered: &[u8], data: &[u8]) -> core::result::Result<Negotiated, Alert> {
    let (offered, offered_mki) = parse(offered).ok_or(Alert::InternalError)?;
    let (codes, mki) = parse(data).ok_or(Alert::DecodeError)?;
    let [code] = codes[..] else {
        return Err(Alert::IllegalParameter);
    };
    let profile = ProtectionProfile::from_code(code)
        .filter(|_| offered.contains(&code))
        .ok_or(Alert::IllegalParameter)?;
    if !mki.is_empty() && mki != offered_mki {
        return Err(Alert::IllegalParameter);
    }
    Ok(Negotiated {
        profile,
        mki: mki.to_vec(),
    })
}

/// The `use_srtp` `extension_data` of a `ClientHello` body in TLS form (no DTLS cookie), when it carries one.
pub(crate) fn offered_in_hello(body: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut r = Reader::new(body);
    r.u16()?;
    r.take(32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    if r.is_empty() {
        return Ok(None);
    }
    let mut extensions = r.vec16()?;
    while !extensions.is_empty() {
        let typ = extensions.u16()?;
        let data = extensions.vec16()?;
        if typ == EXTENSION {
            return Ok(Some(data.peek_rest().to_vec()));
        }
    }
    Ok(None)
}
