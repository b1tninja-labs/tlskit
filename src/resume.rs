//! Session resumption building blocks, independent of any handshake engine.
//!
//! TLS 1.3 (RFC 9846): the `NewSessionTicket` decoder, the ticket-to-PSK derivation (`resumption`), the binder key
//! (`res binder`) and the PSK binder, the obfuscated ticket age with a caller clock, the `pre_shared_key` and
//! `psk_key_exchange_modes` extension bodies, and the client's checks of the server's `selected_identity`.
//! TLS 1.2: [`Session12`] and [`Ticket12`] with the abbreviated-handshake rules, including the extended main secret
//! rule (RFC 7627 section 5.3, obsoleted by RFC 9846 which renames the extension but restates no resumption text).
//!
//! 0-RTT is never used by this crate (decision D5): no early traffic secret is derived here, and the
//! `early_data` extension of a ticket is framed but ignored.
//!
//! The crate has no clock and no randomness. Every time is a caller-supplied count of milliseconds on one
//! monotonic clock of the caller's choosing, and a [`SessionStore`] is a trait the caller implements;
//! [`MemorySessionStore`] is a bounded in-memory implementation. Secrets are overwritten on drop (best effort, see
//! [`crate::ct`]), never appear in `Debug`, and are not in any [`Error`].

//!
//! # Example
//!
//! A ticket goes into a store with the caller's clock and comes out once.
//!
//! ```
//! use tlskit::resume::{KdfHash, MemorySessionStore, NewSessionTicket, Policy12, SessionStore, Ticket13};
//!
//! let issued = NewSessionTicket {
//!     lifetime: 3600, // seconds
//!     age_add: 0x1234_5678,
//!     nonce: vec![0],
//!     ticket: b"opaque ticket octets".to_vec(),
//! };
//! // `resumption_secret` comes from the finished connection (`Handshake::secrets`); fixed here.
//! let ticket = Ticket13::new(&issued, &[0x07; 32], KdfHash::Sha256, 0x1301, "example.test", 1_000)
//!     .unwrap()
//!     .expect("a non-zero lifetime");
//!
//! let mut store = MemorySessionStore::new(4, Policy12::default());
//! store.insert(ticket, 1_000);
//! assert_eq!(store.ticket_count(), 1);
//!
//! // Names compare case-insensitively; a ticket is handed out at most once, whether or not it is accepted.
//! let taken = store.take("EXAMPLE.TEST", 2_000).expect("unexpired");
//! assert_eq!(taken.identity(), b"opaque ticket octets");
//! assert!(store.take("example.test", 2_000).is_none());
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::hash::{Digest, Hash, MAX_OUTPUT_LEN};
use crate::hkdf;
use crate::hmac::Hmac;
use crate::sha2::{Sha256, Sha384};
use crate::wire::{Reader, Writer};

/// The longest lifetime a TLS 1.3 ticket may be used for: 7 days in seconds (RFC 9846 section 4.7.1).
pub const MAX_TICKET_LIFETIME_SECS: u32 = 604_800;

/// A secret octet string, overwritten on drop; `Debug` shows only the length.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Take ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The secret octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} octets)", self.0.len())
    }
}

/// The KDF hash of a cipher suite, the hash a PSK is bound to (RFC 9846 section 4.3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfHash {
    /// SHA-256 (32 octets).
    Sha256,
    /// SHA-384 (48 octets).
    Sha384,
}

impl KdfHash {
    /// `Hash.length`.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Never empty; present because `len` is.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TLS 1.3 key schedule pieces.

/// The PSK of a ticket: `HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce, Hash.length)`
/// (RFC 9846 section 4.7.1).
///
/// # Errors
///
/// [`Error::Invalid`] when `resumption_secret` is not `H::OUTPUT_LEN` octets; the errors of
/// [`hkdf::expand_label`] otherwise (the nonce is at most 255 octets on the wire).
pub fn resumption_psk<H: Hash>(resumption_secret: &[u8], ticket_nonce: &[u8]) -> Result<Secret> {
    if resumption_secret.len() != H::OUTPUT_LEN {
        return Err(Error::Invalid(
            "resumption secret is not Hash.length octets",
        ));
    }
    let mut psk = alloc::vec![0u8; H::OUTPUT_LEN];
    if let Err(e) =
        hkdf::expand_label::<H>(resumption_secret, b"resumption", ticket_nonce, &mut psk)
    {
        ct::zeroize(&mut psk);
        return Err(e);
    }
    Ok(Secret(psk))
}

/// The Early Secret of a PSK: `HKDF-Extract(0, PSK)` (RFC 9846 section 7.1, figure 5).
fn early_secret<H: Hash>(psk: &[u8]) -> Digest {
    let zeros = [0u8; MAX_OUTPUT_LEN];
    hkdf::extract::<H>(&zeros[..H::OUTPUT_LEN], psk)
}

/// The binder key of a resumption PSK: `Derive-Secret(Early Secret, "res binder", "")` (RFC 9846 section 7.1).
///
/// # Errors
///
/// [`Error::Invalid`] when `psk` is not `H::OUTPUT_LEN` octets (a PSK from [`resumption_psk`] always is).
pub fn resumption_binder_key<H: Hash>(psk: &[u8]) -> Result<Secret> {
    if psk.len() != H::OUTPUT_LEN {
        return Err(Error::Invalid("PSK is not Hash.length octets"));
    }
    // `Digest` overwrites itself on drop, so the Early Secret does not outlive this call.
    let early = early_secret::<H>(psk);
    let key = hkdf::derive_secret_from_messages::<H>(early.as_bytes(), b"res binder", b"")?;
    Ok(Secret(key.as_bytes().to_vec()))
}

/// A PSK binder from a binder key and `Transcript-Hash(Truncate(ClientHello))`: the construction of Finished
/// (RFC 9846 sections 4.3.11.2 and 4.5.3): `HMAC(finished_key, transcript_hash)` with
/// `finished_key = HKDF-Expand-Label(binder_key, "finished", "", Hash.length)`.
///
/// # Errors
///
/// [`Error::Invalid`] when `binder_key` or `transcript_hash` is not `H::OUTPUT_LEN` octets.
pub fn binder_from_transcript_hash<H: Hash>(
    binder_key: &[u8],
    transcript_hash: &[u8],
) -> Result<Digest> {
    if binder_key.len() != H::OUTPUT_LEN || transcript_hash.len() != H::OUTPUT_LEN {
        return Err(Error::Invalid("binder input is not Hash.length octets"));
    }
    let mut finished_key = [0u8; MAX_OUTPUT_LEN];
    let fk = &mut finished_key[..H::OUTPUT_LEN];
    let r = hkdf::expand_label::<H>(binder_key, b"finished", b"", fk);
    let out = r.map(|()| Hmac::<H>::mac(fk, transcript_hash));
    ct::zeroize(&mut finished_key);
    out
}

/// The PSK binder over a truncated `ClientHello`.
///
/// The transcript is `transcript_prefix || truncated_client_hello`, hashed with `H`. `truncated_client_hello` is
/// the `ClientHello` handshake message (4-octet header included) cut just before the `binders` list of the
/// `pre_shared_key` extension, with every length field set as if the binders were present
/// (RFC 9846 section 4.3.11.2). `transcript_prefix` is empty for the first `ClientHello`; after a `HelloRetryRequest`
/// it is the `message_hash` message of `ClientHello1` followed by the `HelloRetryRequest` message, both as encoded
/// for the transcript (section 4.3.11.2, "Transcript-Hash(`ClientHello1`, `HelloRetryRequest`, Truncate(`ClientHello2`))"
/// with the section 4.1 replacement); building that prefix is the engine's job.
///
/// # Errors
///
/// [`Error::Invalid`] when `psk` is not `H::OUTPUT_LEN` octets.
pub fn psk_binder<H: Hash>(
    psk: &[u8],
    transcript_prefix: &[u8],
    truncated_client_hello: &[u8],
) -> Result<Digest> {
    let binder_key = resumption_binder_key::<H>(psk)?;
    let mut h = H::new();
    h.update(transcript_prefix);
    h.update(truncated_client_hello);
    let th = h.finalize();
    binder_from_transcript_hash::<H>(binder_key.as_bytes(), th.as_bytes())
}

/// Check a binder in constant time (the server's side, RFC 9846 section 4.3.11).
///
/// # Errors
///
/// [`Error::Alert`]`(DecryptError)` when it does not match (the handshake must abort); the errors of
/// [`psk_binder`] otherwise.
pub fn verify_psk_binder<H: Hash>(
    psk: &[u8],
    transcript_prefix: &[u8],
    truncated_client_hello: &[u8],
    binder: &[u8],
) -> Result<()> {
    let expected = psk_binder::<H>(psk, transcript_prefix, truncated_client_hello)?;
    if ct::eq(expected.as_bytes(), binder) {
        Ok(())
    } else {
        Err(Error::Alert(Alert::DecryptError))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Ticket age.

/// `obfuscated_ticket_age`: the age in milliseconds plus `ticket_age_add`, modulo 2^32
/// (RFC 9846 section 4.3.11.1).
#[must_use]
pub const fn obfuscate_age(age_ms: u32, age_add: u32) -> u32 {
    age_ms.wrapping_add(age_add)
}

/// The age a server recovers from an `obfuscated_ticket_age` it issued the `age_add` for.
#[must_use]
pub const fn deobfuscate_age(obfuscated: u32, age_add: u32) -> u32 {
    obfuscated.wrapping_sub(age_add)
}

// ---------------------------------------------------------------------------------------------------------------
// `NewSessionTicket` (TLS 1.3).

/// A decoded TLS 1.3 `NewSessionTicket` message body (RFC 9846 section 4.7.1).
///
/// The `ticket` is an opaque label, not a secret, but it is a linkable identifier, so `Debug` shows only lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct NewSessionTicket {
    /// `ticket_lifetime` in seconds as sent (it may exceed [`MAX_TICKET_LIFETIME_SECS`]).
    pub lifetime: u32,
    /// `ticket_age_add`.
    pub age_add: u32,
    /// `ticket_nonce`, 0 to 255 octets.
    pub nonce: Vec<u8>,
    /// `ticket`, 1 to 65535 octets: the PSK identity.
    pub ticket: Vec<u8>,
}

impl fmt::Debug for NewSessionTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSessionTicket")
            .field("lifetime", &self.lifetime)
            .field("nonce_len", &self.nonce.len())
            .field("ticket_len", &self.ticket.len())
            .finish_non_exhaustive()
    }
}

impl NewSessionTicket {
    /// Decode the body of a `NewSessionTicket` handshake message (the 4-octet handshake header already removed).
    ///
    /// The extensions block is checked for framing (each extension is a `uint16` type and a `uint16`-prefixed
    /// body) and otherwise ignored: unrecognised extensions must be ignored, and `early_data` is never acted on
    /// (decision D5).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] on a malformed body, including an empty ticket (the ticket
    /// vector is 1 to 2^16-1 octets) and trailing octets.
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let lifetime = r.u32()?;
        let age_add = r.u32()?;
        let nonce = r.vec8()?.rest().to_vec();
        let ticket = r.vec16()?.rest().to_vec();
        if ticket.is_empty() {
            return Err(Error::Invalid("NewSessionTicket ticket is empty"));
        }
        let mut exts = r.vec16()?;
        r.finish()?;
        while !exts.is_empty() {
            let _extension_type = exts.u16()?;
            let _body = exts.vec16()?;
        }
        Ok(Self {
            lifetime,
            age_add,
            nonce,
            ticket,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The caller-held TLS 1.3 ticket.

/// A TLS 1.3 resumption ticket as the client keeps it: the PSK identity, the PSK itself, and what is needed to
/// decide whether and how it may be offered.
///
/// It is deliberately not `Clone`: a TLS 1.3 ticket is used at most once (RFC 9846 section 8.1 describes the server
/// side of that; a client that reuses a ticket wastes it and links its connections), so a [`SessionStore`] hands it
/// out by value. The PSK is overwritten on drop and `Debug` redacts it.
pub struct Ticket13 {
    ticket: Vec<u8>,
    psk: Secret,
    lifetime_secs: u32,
    age_add: u32,
    received_at_ms: u64,
    suite: u16,
    hash: KdfHash,
    server_name: String,
}

impl fmt::Debug for Ticket13 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket13")
            .field("server_name", &self.server_name)
            .field("suite", &self.suite)
            .field("hash", &self.hash)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("ticket_len", &self.ticket.len())
            .field("psk", &self.psk)
            .finish_non_exhaustive()
    }
}

impl Ticket13 {
    /// Build the record for a received `NewSessionTicket`.
    ///
    /// `resumption_secret` is the connection's `resumption_secret` (`Derive-Secret(Main Secret, "res master", ClientHello...client Finished)`), `hash` and `suite` the KDF hash and cipher suite code point of that
    /// connection (a ticket may only be resumed with a suite of the same KDF hash, RFC 9846 section 4.7.1),
    /// `server_name` the SNI the connection used (clients should store it with the PSK, section 4.3.11), and
    /// `now_ms` the time the message was received: the ticket's age counts from there (section 4.3.11.1).
    ///
    /// Returns `Ok(None)` when the ticket must be discarded at once: a `ticket_lifetime` of zero. A lifetime
    /// above 7 days is kept but clamped to [`MAX_TICKET_LIFETIME_SECS`]: servers must not send it and clients must
    /// not use a ticket for longer.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `resumption_secret` is not `hash.len()` octets.
    pub fn new(
        nst: &NewSessionTicket,
        resumption_secret: &[u8],
        hash: KdfHash,
        suite: u16,
        server_name: &str,
        now_ms: u64,
    ) -> Result<Option<Self>> {
        let psk = match hash {
            KdfHash::Sha256 => resumption_psk::<Sha256>(resumption_secret, &nst.nonce)?,
            KdfHash::Sha384 => resumption_psk::<Sha384>(resumption_secret, &nst.nonce)?,
        };
        if nst.lifetime == 0 {
            return Ok(None);
        }
        Ok(Some(Self {
            ticket: nst.ticket.clone(),
            psk,
            lifetime_secs: nst.lifetime.min(MAX_TICKET_LIFETIME_SECS),
            age_add: nst.age_add,
            received_at_ms: now_ms,
            suite,
            hash,
            server_name: String::from(server_name),
        }))
    }

    /// Rebuilds a ticket from its stored parts (a ticket a tool wrote to a file and reads back): the inverse of
    /// the accessors [`Ticket13::identity`], [`Ticket13::psk`], [`Ticket13::lifetime_secs`],
    /// [`Ticket13::age_add`], [`Ticket13::received_at_ms`], [`Ticket13::suite`], [`Ticket13::hash`] and
    /// [`Ticket13::server_name`]. The lifetime is clamped to [`MAX_TICKET_LIFETIME_SECS`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the identity is empty or the PSK is not `hash.len()` octets.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        identity: &[u8],
        psk: &[u8],
        lifetime_secs: u32,
        age_add: u32,
        received_at_ms: u64,
        suite: u16,
        hash: KdfHash,
        server_name: &str,
    ) -> Result<Self> {
        if identity.is_empty() {
            return Err(Error::Invalid("empty ticket identity"));
        }
        if psk.len() != hash.len() {
            return Err(Error::Invalid("PSK length does not match the hash"));
        }
        Ok(Self {
            ticket: identity.to_vec(),
            psk: Secret::new(psk.to_vec()),
            lifetime_secs: lifetime_secs.min(MAX_TICKET_LIFETIME_SECS),
            age_add,
            received_at_ms,
            suite,
            hash,
            server_name: String::from(server_name),
        })
    }

    /// The `ticket_age_add` the server sent with the ticket.
    #[must_use]
    pub const fn age_add(&self) -> u32 {
        self.age_add
    }

    /// The time the ticket was received, on the caller's clock.
    #[must_use]
    pub const fn received_at_ms(&self) -> u64 {
        self.received_at_ms
    }

    /// The PSK identity to put in `PskIdentity.identity`.
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        &self.ticket
    }

    /// The PSK. Feed it to [`psk_binder`] and to the key schedule's Early Secret.
    #[must_use]
    pub fn psk(&self) -> &[u8] {
        self.psk.as_bytes()
    }

    /// The KDF hash the PSK is bound to.
    #[must_use]
    pub const fn hash(&self) -> KdfHash {
        self.hash
    }

    /// The cipher suite of the connection that issued the ticket.
    #[must_use]
    pub const fn suite(&self) -> u16 {
        self.suite
    }

    /// The SNI stored with the ticket.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// The usable lifetime in seconds, at most 7 days.
    #[must_use]
    pub const fn lifetime_secs(&self) -> u32 {
        self.lifetime_secs
    }

    /// The age in milliseconds at `now_ms`, or `None` when the clock has gone backwards past the receipt time.
    #[must_use]
    pub const fn age_ms(&self, now_ms: u64) -> Option<u64> {
        now_ms.checked_sub(self.received_at_ms)
    }

    /// True when the ticket may no longer be used at `now_ms`: its age exceeds its lifetime (RFC 9846 section
    /// 4.3.11.1) or the clock went backwards (then the age is unknowable).
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        match self.age_ms(now_ms) {
            Some(age) => age > self.lifetime_secs as u64 * 1000,
            None => true,
        }
    }

    /// The `obfuscated_ticket_age` for a `ClientHello` sent at `now_ms`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the ticket is [expired](Self::is_expired); the caller falls back to a full
    /// handshake.
    pub fn obfuscated_age(&self, now_ms: u64) -> Result<u32> {
        let age = match self.age_ms(now_ms) {
            Some(age) if age <= u64::from(self.lifetime_secs) * 1000 => age,
            _ => return Err(Error::Invalid("ticket is expired")),
        };
        // At most 7 days in milliseconds, which fits in 32 bits (section 4.3.11.1).
        let age = u32::try_from(age).map_err(|_| Error::Invalid("ticket is expired"))?;
        Ok(obfuscate_age(age, self.age_add))
    }
}

impl Drop for Ticket13 {
    fn drop(&mut self) {
        // The identity is a linkable label rather than a key, but nothing needs it once the ticket is gone.
        ct::zeroize(&mut self.ticket);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The pre_shared_key and psk_key_exchange_modes extension bodies.

/// `PskKeyExchangeMode` (RFC 9846 section 4.3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PskKeyExchangeMode {
    /// `psk_ke` (0): PSK-only key establishment; the server must not send a `key_share`.
    PskKe,
    /// `psk_dhe_ke` (1): PSK with (EC)DHE; both sides send `key_share`.
    PskDheKe,
}

impl PskKeyExchangeMode {
    /// The wire code point.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::PskKe => 0,
            Self::PskDheKe => 1,
        }
    }
}

/// The `extension_data` of `psk_key_exchange_modes`: `ke_modes<1..255>` (RFC 9846 section 4.3.9).
///
/// # Errors
///
/// [`Error::Invalid`] when `modes` is empty; [`Error::TooLong`] beyond 255 entries.
pub fn encode_psk_key_exchange_modes(modes: &[PskKeyExchangeMode]) -> Result<Vec<u8>> {
    if modes.is_empty() {
        return Err(Error::Invalid("ke_modes is empty"));
    }
    let mut w = Writer::new();
    w.vec8(|w| {
        for m in modes {
            w.u8(m.to_u8());
        }
        Ok(())
    })?;
    Ok(w.into_vec())
}

/// One `PskIdentity` to offer.
#[derive(Clone, Copy)]
pub struct PskIdentity<'a> {
    /// `identity`, 1 to 65535 octets (a ticket, see [`Ticket13::identity`]).
    pub identity: &'a [u8],
    /// `obfuscated_ticket_age` (see [`Ticket13::obfuscated_age`]).
    pub obfuscated_age: u32,
}

impl fmt::Debug for PskIdentity<'_> {
    /// The identity is a ticket, a linkable identifier: only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PskIdentity")
            .field("identity_len", &self.identity.len())
            .field("obfuscated_age", &self.obfuscated_age)
            .finish()
    }
}

/// The `extension_data` of a `ClientHello` `pre_shared_key` (`OfferedPsks`, RFC 9846 section 4.3.11), built with
/// zeroed binders so the truncated `ClientHello` can be hashed, then completed with [`set_binders`](Self::set_binders).
///
/// The extension must be the last one in the `ClientHello` (section 4.3.11); the engine appends it there.
#[derive(Clone, PartialEq, Eq)]
pub struct OfferedPsks {
    bytes: Vec<u8>,
    binders_at: usize,
    binder_lens: Vec<usize>,
}

impl fmt::Debug for OfferedPsks {
    /// The extension carries ticket identities and binders: only lengths are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfferedPsks")
            .field("len", &self.bytes.len())
            .field("binders", &self.binder_lens.len())
            .finish_non_exhaustive()
    }
}

impl OfferedPsks {
    /// Encode `identities` and room for one binder of `binder_lens[i]` octets (the PSK's `Hash.length`) per
    /// identity.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the lists are empty or of different lengths, an identity is empty, or a binder length
    /// is outside 32 to 255; [`Error::TooLong`] when a vector exceeds its limit.
    pub fn encode(identities: &[PskIdentity<'_>], binder_lens: &[usize]) -> Result<Self> {
        if identities.is_empty() || identities.len() != binder_lens.len() {
            return Err(Error::Invalid("one binder per identity is required"));
        }
        let mut w = Writer::new();
        w.vec16(|w| {
            for id in identities {
                if id.identity.is_empty() {
                    return Err(Error::Invalid("PskIdentity.identity is empty"));
                }
                w.vec16(|w| {
                    w.bytes(id.identity);
                    Ok(())
                })?;
                w.u32(id.obfuscated_age);
            }
            Ok(())
        })?;
        // identities<7..2^16-1>: the smallest identity is 2 + 1 + 4 = 7 octets.
        let binders_at = w.len();
        w.vec16(|w| {
            for &n in binder_lens {
                if !(32..=255).contains(&n) {
                    return Err(Error::Invalid("binder length outside 32..255"));
                }
                w.vec8(|w| {
                    w.bytes(&alloc::vec![0u8; n]);
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(Self {
            bytes: w.into_vec(),
            binders_at,
            binder_lens: binder_lens.to_vec(),
        })
    }

    /// The whole `extension_data`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The offset in [`as_bytes`](Self::as_bytes) where the `binders` list (its length prefix included) starts: the
    /// truncated `ClientHello` ends there.
    #[must_use]
    pub const fn binders_offset(&self) -> usize {
        self.binders_at
    }

    /// The number of octets the `binders` list occupies, which is what the `ClientHello` loses when truncated.
    #[must_use]
    pub fn binders_wire_len(&self) -> usize {
        self.bytes.len() - self.binders_at
    }

    /// Replace the zero placeholders with the real binders.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the count or a length differs from what was encoded.
    pub fn set_binders(&mut self, binders: &[&[u8]]) -> Result<()> {
        if binders.len() != self.binder_lens.len()
            || binders
                .iter()
                .zip(&self.binder_lens)
                .any(|(b, &n)| b.len() != n)
        {
            return Err(Error::Invalid("binders do not match the encoded lengths"));
        }
        let mut at = self.binders_at + 2;
        for b in binders {
            at += 1;
            self.bytes[at..at + b.len()].copy_from_slice(b);
            at += b.len();
        }
        Ok(())
    }
}

/// A decoded `ClientHello` `OfferedPsks` (the server side, and tests).
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedOfferedPsks {
    /// `(identity, obfuscated_ticket_age)` in order.
    pub identities: Vec<(Vec<u8>, u32)>,
    /// The binders, in the order of `identities`.
    pub binders: Vec<Vec<u8>>,
    /// Offset of the `binders` list in the input: the truncated `ClientHello` ends there.
    pub binders_offset: usize,
}

impl fmt::Debug for DecodedOfferedPsks {
    /// Identities are tickets and binders are MACs under the PSK: only counts are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedOfferedPsks")
            .field("identities", &self.identities.len())
            .field("binders", &self.binders.len())
            .field("binders_offset", &self.binders_offset)
            .finish()
    }
}

/// Decode a `ClientHello` `pre_shared_key` `extension_data`.
///
/// # Errors
///
/// [`Error::Truncated`] or [`Error::Invalid`] on a malformed body, a short or empty list, a binder outside 32 to
/// 255 octets, a different number of binders and identities, or trailing octets.
pub fn decode_offered_psks(ext: &[u8]) -> Result<DecodedOfferedPsks> {
    let mut r = Reader::new(ext);
    let mut ids = r.vec16()?;
    if ids.remaining() < 7 {
        return Err(Error::Invalid("identities shorter than 7 octets"));
    }
    let binders_offset = ext.len() - r.remaining();
    let mut identities = Vec::new();
    while !ids.is_empty() {
        let id = ids.vec16()?.rest().to_vec();
        if id.is_empty() {
            return Err(Error::Invalid("PskIdentity.identity is empty"));
        }
        identities.push((id, ids.u32()?));
    }
    let mut bs = r.vec16()?;
    r.finish()?;
    if bs.remaining() < 33 {
        return Err(Error::Invalid("binders shorter than 33 octets"));
    }
    let mut binders = Vec::new();
    while !bs.is_empty() {
        let b = bs.vec8()?.rest();
        if b.len() < 32 {
            return Err(Error::Invalid("binder shorter than 32 octets"));
        }
        binders.push(b.to_vec());
    }
    if binders.len() != identities.len() {
        return Err(Error::Invalid("binder count differs from identity count"));
    }
    Ok(DecodedOfferedPsks {
        identities,
        binders,
        binders_offset,
    })
}

/// The client's checks of a `ServerHello` `pre_shared_key` (RFC 9846 section 4.3.11): `selected_identity` must be
/// within the offered range, the server's cipher suite must use the hash the selected PSK is bound to, and a
/// `key_share` must be present when the offered modes require one (always, when only `psk_dhe_ke` was offered).
///
/// `psk_hashes[i]` is the KDF hash of offered identity `i`; `suite_hash` is the KDF hash of the server's chosen suite.
/// On success the index of the PSK to use is returned.
///
/// # Errors
///
/// [`Error::Alert`]`(IllegalParameter)` on any inconsistency, as the specification requires.
pub fn check_selected_identity(
    selected_identity: u16,
    psk_hashes: &[KdfHash],
    suite_hash: KdfHash,
    key_share_required: bool,
    key_share_present: bool,
) -> Result<usize> {
    let idx = usize::from(selected_identity);
    let Some(&psk_hash) = psk_hashes.get(idx) else {
        return Err(Error::Alert(Alert::IllegalParameter));
    };
    if psk_hash != suite_hash || (key_share_required && !key_share_present) {
        return Err(Error::Alert(Alert::IllegalParameter));
    }
    Ok(idx)
}

// ---------------------------------------------------------------------------------------------------------------
// TLS 1.2.

/// What the abbreviated-handshake rules need of the caller's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy12 {
    /// Offer and accept an abbreviated handshake for a session that did not use the extended main secret
    /// (legacy, insecure resumption, RFC 7627 section 5.3). The default is `false`.
    pub allow_legacy_without_ems: bool,
    /// The longest a session or ticket is kept, in seconds, whatever the server's hint said.
    pub max_age_secs: u32,
}

impl Default for Policy12 {
    fn default() -> Self {
        Self {
            allow_legacy_without_ems: false,
            max_age_secs: 86_400,
        }
    }
}

/// A TLS 1.2 `NewSessionTicket` the client holds (RFC 5077 sections 3.2 and 3.3; that RFC is obsoleted by RFC 9846,
/// which restates no TLS 1.2 ticket text).
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket12 {
    ticket: Vec<u8>,
    lifetime_hint_secs: u32,
    received_at_ms: u64,
}

impl fmt::Debug for Ticket12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket12")
            .field("ticket_len", &self.ticket.len())
            .field("lifetime_hint_secs", &self.lifetime_hint_secs)
            .finish_non_exhaustive()
    }
}

impl Ticket12 {
    /// Decode a TLS 1.2 `NewSessionTicket` body: `ticket_lifetime_hint` (`uint32`) and `ticket<0..2^16-1>`, the
    /// 4-octet handshake header already removed. Returns `Ok(None)` for a zero-length ticket, which means the
    /// server decided not to issue one. The caller must not treat the ticket as valid until it has verified the
    /// server's Finished message (RFC 5077 section 3.3).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] on a malformed body.
    pub fn decode(body: &[u8], now_ms: u64) -> Result<Option<Self>> {
        let mut r = Reader::new(body);
        let lifetime_hint_secs = r.u32()?;
        let ticket = r.vec16()?.rest().to_vec();
        r.finish()?;
        if ticket.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            ticket,
            lifetime_hint_secs,
            received_at_ms: now_ms,
        }))
    }

    /// The ticket octets for the `SessionTicket` extension of the next `ClientHello`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.ticket
    }

    /// True when the ticket should be deleted at `now_ms`: its age reaches the server's hint (a hint of zero means
    /// unspecified, so only the policy bound applies) or the policy bound, or the clock went backwards.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64, policy: &Policy12) -> bool {
        let Some(age) = now_ms.checked_sub(self.received_at_ms) else {
            return true;
        };
        let bound = if self.lifetime_hint_secs == 0 {
            policy.max_age_secs
        } else {
            self.lifetime_hint_secs.min(policy.max_age_secs)
        };
        age >= u64::from(bound) * 1000
    }
}

/// What a `ClientHello` of a TLS 1.2 resumption attempt carries.
#[derive(Clone, PartialEq, Eq)]
pub struct Offer12 {
    /// The `session_id` to send: the cached session's id (empty when resuming by ticket alone).
    pub session_id: Vec<u8>,
    /// The ticket for the `SessionTicket` extension, when one is held.
    pub ticket: Option<Vec<u8>>,
    /// The `ClientHello` must carry the `extended_master_secret` extension (RFC 7627 section 5.3).
    pub send_extended_main_secret: bool,
}

impl fmt::Debug for Offer12 {
    /// The session id and the ticket are linkable identifiers: only their lengths are shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Offer12")
            .field("session_id_len", &self.session_id.len())
            .field("ticket_len", &self.ticket.as_ref().map(Vec::len))
            .field("send_extended_main_secret", &self.send_extended_main_secret)
            .finish()
    }
}

/// A cached TLS 1.2 session: what an abbreviated handshake resumes. The main secret is overwritten on drop and
/// `Debug` redacts it. A session is reusable (unlike a TLS 1.3 ticket) until it expires or a fatal alert ends a
/// connection that used it (RFC 5246 section 7.2.2: such a session must not be resumed), for which the caller
/// calls [`SessionStore::remove12`].
#[derive(Clone)]
pub struct Session12 {
    /// The `session_id` the server assigned (0 to 32 octets).
    pub session_id: Vec<u8>,
    /// The 48-octet main (master) secret.
    pub main_secret: Secret,
    /// The negotiated cipher suite code point.
    pub suite: u16,
    /// True when the session was established with the extended main secret (RFC 7627).
    pub extended_main_secret: bool,
    /// When the session was created, on the caller's clock.
    pub created_at_ms: u64,
    /// The server name the session was established for.
    pub server_name: String,
    /// The ticket for resumption by ticket, when the server issued one.
    pub ticket: Option<Ticket12>,
}

impl fmt::Debug for Session12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session12")
            .field("server_name", &self.server_name)
            .field("suite", &self.suite)
            .field("extended_main_secret", &self.extended_main_secret)
            .field("session_id_len", &self.session_id.len())
            .field("main_secret", &self.main_secret)
            .finish_non_exhaustive()
    }
}

impl Session12 {
    /// Build a session record.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `main_secret` is not 48 octets; [`Error::TooLong`] when `session_id` exceeds 32.
    pub fn new(
        session_id: &[u8],
        main_secret: &[u8],
        suite: u16,
        extended_main_secret: bool,
        server_name: &str,
        created_at_ms: u64,
    ) -> Result<Self> {
        if main_secret.len() != 48 {
            return Err(Error::Invalid("main secret is not 48 octets"));
        }
        if session_id.len() > 32 {
            return Err(Error::TooLong("session_id"));
        }
        Ok(Self {
            session_id: session_id.to_vec(),
            main_secret: Secret::new(main_secret.to_vec()),
            suite,
            extended_main_secret,
            created_at_ms,
            server_name: String::from(server_name),
            ticket: None,
        })
    }

    /// True when the session is too old to offer at `now_ms` (or the clock went backwards).
    #[must_use]
    pub fn is_expired(&self, now_ms: u64, policy: &Policy12) -> bool {
        match now_ms.checked_sub(self.created_at_ms) {
            Some(age) => age >= u64::from(policy.max_age_secs) * 1000,
            None => true,
        }
    }

    /// The resumption offer for a new `ClientHello` at `now_ms`, or `None` when a full handshake is the right
    /// choice: the session is expired, has neither an id nor a usable ticket, or did not use the extended main
    /// secret (a client SHOULD NOT offer an abbreviated handshake for such a session, RFC 7627 section 5.3, unless
    /// the policy allows legacy resumption). An offered abbreviated handshake always sends `extended_master_secret`
    /// (the same section), except for a legacy session that never had it, where sending it would make every
    /// compliant server refuse.
    #[must_use]
    pub fn offer(&self, now_ms: u64, policy: &Policy12) -> Option<Offer12> {
        if self.is_expired(now_ms, policy) {
            return None;
        }
        if !self.extended_main_secret && !policy.allow_legacy_without_ems {
            return None;
        }
        let ticket = self
            .ticket
            .as_ref()
            .filter(|t| !t.is_expired(now_ms, policy))
            .map(|t| t.as_bytes().to_vec());
        if self.session_id.is_empty() && ticket.is_none() {
            return None;
        }
        Some(Offer12 {
            session_id: self.session_id.clone(),
            ticket,
            send_extended_main_secret: self.extended_main_secret,
        })
    }

    /// The client's checks once a `ServerHello` has resumed the session (RFC 5246 section 7.4.1.3: the same cipher
    /// suite; RFC 7627 section 5.3: the extended main secret state must be the same as in the original session).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the suite differs, when the original session did not use the extension but the
    /// `ServerHello` carries it, when the original session used it and the `ServerHello` does not, or when neither did
    /// and the policy does not allow legacy resumption. The engine aborts the handshake.
    pub fn check_resumed(
        &self,
        server_hello_suite: u16,
        server_hello_has_ems: bool,
        policy: &Policy12,
    ) -> Result<()> {
        if server_hello_suite != self.suite {
            return Err(Error::Invalid("resumed session changed the cipher suite"));
        }
        match (self.extended_main_secret, server_hello_has_ems) {
            (false, true) => Err(Error::Invalid(
                "ServerHello adds the extended main secret to a session without it",
            )),
            (true, false) => Err(Error::Invalid(
                "ServerHello drops the extended main secret of the resumed session",
            )),
            (false, false) if !policy.allow_legacy_without_ems => Err(Error::Invalid(
                "legacy resumption without the extended main secret is not allowed",
            )),
            _ => Ok(()),
        }
    }

    /// Decide from a `ServerHello` whether the offered session was resumed, and check it if so.
    ///
    /// The server resumes by echoing the non-empty `session_id` the client sent (RFC 5246 section 7.4.1.3; with a
    /// ticket and a client-chosen id, RFC 5077 section 3.4). `Ok(true)` means resumed (the checks of
    /// [`check_resumed`](Self::check_resumed) passed), `Ok(false)` means the server chose a full handshake. When the
    /// client sent an empty id (ticket only), the engine learns of resumption from the message flow instead and
    /// calls [`check_resumed`](Self::check_resumed) itself.
    ///
    /// # Errors
    ///
    /// As [`check_resumed`](Self::check_resumed).
    pub fn accept_server_hello(
        &self,
        offered_session_id: &[u8],
        server_hello_session_id: &[u8],
        server_hello_suite: u16,
        server_hello_has_ems: bool,
        policy: &Policy12,
    ) -> Result<bool> {
        let resumed =
            !offered_session_id.is_empty() && server_hello_session_id == offered_session_id;
        if resumed {
            self.check_resumed(server_hello_suite, server_hello_has_ems, policy)?;
        }
        Ok(resumed)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Session stores.

/// Where the caller keeps resumption state between connections.
///
/// The crate never owns a clock or a global: every method takes the caller's `now_ms`. Server names are compared
/// ASCII case-insensitively. Implementations may persist anything (the PSK is in the ticket), so a store that writes
/// to disk must protect it as a key.
pub trait SessionStore {
    /// Keep a TLS 1.3 ticket.
    fn insert(&mut self, ticket: Ticket13, now_ms: u64);

    /// Remove and return one unexpired TLS 1.3 ticket for `server_name`, or `None`. A ticket is handed out at most
    /// once: it is gone from the store after this call, whether or not the server accepts it.
    fn take(&mut self, server_name: &str, now_ms: u64) -> Option<Ticket13>;

    /// Keep a TLS 1.2 session, replacing one with the same server name and session id.
    fn insert12(&mut self, session: Session12, now_ms: u64);

    /// A copy of one unexpired TLS 1.2 session for `server_name`, or `None`; sessions stay in the store.
    fn get12(&mut self, server_name: &str, now_ms: u64) -> Option<Session12>;

    /// Forget the TLS 1.2 session with this id (after a fatal alert on a connection that used it, or a refusal).
    fn remove12(&mut self, server_name: &str, session_id: &[u8]);
}

/// A bounded in-memory [`SessionStore`]. When full, the entry that was stored earliest is dropped.
pub struct MemorySessionStore {
    max_entries: usize,
    policy: Policy12,
    tickets: Vec<Ticket13>,
    sessions: Vec<Session12>,
}

impl fmt::Debug for MemorySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySessionStore")
            .field("max_entries", &self.max_entries)
            .field("tickets", &self.tickets.len())
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

impl MemorySessionStore {
    /// A store holding at most `max_entries` TLS 1.3 tickets and at most as many TLS 1.2 sessions (a bound of zero
    /// stores nothing). `policy` bounds the age of TLS 1.2 sessions and tickets.
    #[must_use]
    pub const fn new(max_entries: usize, policy: Policy12) -> Self {
        Self {
            max_entries,
            policy,
            tickets: Vec::new(),
            sessions: Vec::new(),
        }
    }

    /// The number of TLS 1.3 tickets held.
    #[must_use]
    pub fn ticket_count(&self) -> usize {
        self.tickets.len()
    }

    /// The number of TLS 1.2 sessions held.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

impl SessionStore for MemorySessionStore {
    fn insert(&mut self, ticket: Ticket13, now_ms: u64) {
        self.tickets.retain(|t| !t.is_expired(now_ms));
        if self.max_entries == 0 {
            return;
        }
        while self.tickets.len() >= self.max_entries {
            self.tickets.remove(0);
        }
        self.tickets.push(ticket);
    }

    fn take(&mut self, server_name: &str, now_ms: u64) -> Option<Ticket13> {
        self.tickets.retain(|t| !t.is_expired(now_ms));
        // The newest matching ticket has the longest life left.
        let i = self
            .tickets
            .iter()
            .rposition(|t| t.server_name.eq_ignore_ascii_case(server_name))?;
        Some(self.tickets.remove(i))
    }

    fn insert12(&mut self, session: Session12, now_ms: u64) {
        let policy = self.policy;
        self.sessions.retain(|s| {
            let same = s.server_name.eq_ignore_ascii_case(&session.server_name)
                && s.session_id == session.session_id;
            !(s.is_expired(now_ms, &policy) || same)
        });
        if self.max_entries == 0 {
            return;
        }
        while self.sessions.len() >= self.max_entries {
            self.sessions.remove(0);
        }
        self.sessions.push(session);
    }

    fn get12(&mut self, server_name: &str, now_ms: u64) -> Option<Session12> {
        let policy = self.policy;
        self.sessions.retain(|s| !s.is_expired(now_ms, &policy));
        self.sessions
            .iter()
            .rev()
            .find(|s| s.server_name.eq_ignore_ascii_case(server_name))
            .cloned()
    }

    fn remove12(&mut self, server_name: &str, session_id: &[u8]) {
        self.sessions.retain(|s| {
            !(s.server_name.eq_ignore_ascii_case(server_name) && s.session_id == session_id)
        });
    }
}
