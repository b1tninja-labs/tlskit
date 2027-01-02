//! DTLS 1.2 records (RFC 6347 section 4.1): the 13-octet header with epoch and 48-bit sequence number, record
//! protection shared with TLS 1.2 (the 64-bit value `epoch || sequence_number` plays the part of the TLS sequence
//! number in the nonce and in the MAC or additional data, RFC 6347 sections 4.1.2.1 and 4.1.2.4; RFC 7905 section 2
//! says the same for ChaCha20-Poly1305), the anti-replay window (section 4.1.2.6) and the mapping to datagrams
//! (section 4.1.1).
//!
//! RFC 6347 is obsolete by RFC 9147, which specifies DTLS 1.3 only: no current document restates DTLS 1.2, so this
//! module is built from the obsolete text. Invalid records are silently discarded and counted (section 4.1.2.7);
//! this module never produces an alert.
//!
//! # Connection IDs (RFC 9146)
//!
//! [`DtlsSender::set_connection_id`] and [`DtlsReceiver::set_connection_id`] switch the protected epochs (1 and up) to
//! the `tls12_cid` record of RFC 9146 sections 4 and 5: the outer type 25, the CID before the length field, the real
//! content type and optional zero padding inside the encryption (the `DTLSInnerPlaintext`), and the CID in the MAC input
//! or additional data. Plaintext records never carry one. The negotiation of the `connection_id` extension is the
//! engines' (`docs/notes/dtls12-cid.md`).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::record::{
    ContentType, DTLS_HEADER_LEN, DTLS12_VERSION, Entropy, MAX_PLAINTEXT_LEN,
    RECORD_SIZE_LIMIT_MIN, RecordVersionPolicy, TLS12_MAX_CIPHERTEXT_LEN, dtls_version_accepted,
};
use crate::record_tls12::{
    Aad, RETURN_ROUTABILITY_CHECK, TLS12_CID, Tls12Cipher, Tls12WriteKeys, entropy_ref,
};

/// The largest 48-bit sequence number.
const MAX_SEQUENCE: u64 = (1 << 48) - 1;

/// A parsed DTLS record header (RFC 6347 section 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtlsHeader {
    /// The content type.
    pub content_type: ContentType,
    /// The version field as received (`0xFEFD` for DTLS 1.2; a `ClientHello` may use an older value).
    pub version: u16,
    /// The epoch.
    pub epoch: u16,
    /// The 48-bit sequence number.
    pub sequence: u64,
    /// The length of the fragment that follows.
    pub length: u16,
}

/// Parses the 13-octet DTLS record header at the start of `buf`.
///
/// # Errors
///
/// [`Error::Truncated`] when fewer than 13 octets are present; `Error::Invalid` for an undefined content type or a
/// major version octet other than 254.
pub fn parse_dtls_header(buf: &[u8]) -> Result<DtlsHeader> {
    let Some(h) = buf.first_chunk::<DTLS_HEADER_LEN>() else {
        return Err(Error::Truncated);
    };
    let content_type = ContentType::from_u8(h[0]).ok_or(Error::Invalid("DTLS content type"))?;
    if h[1] != 0xFE {
        return Err(Error::Invalid("DTLS record version"));
    }
    let mut seq = [0u8; 8];
    seq[2..].copy_from_slice(&h[5..11]);
    Ok(DtlsHeader {
        content_type,
        version: u16::from_be_bytes([h[1], h[2]]),
        epoch: u16::from_be_bytes([h[3], h[4]]),
        sequence: u64::from_be_bytes(seq),
        length: u16::from_be_bytes([h[11], h[12]]),
    })
}

/// The records of one datagram, in order (RFC 6347 section 4.1.1: records are simply encoded consecutively, the
/// first octet of the datagram begins a record, and no record spans datagrams). Each item is a header and the
/// fragment it frames. After the first `Err` the iterator ends: the rest of the datagram cannot be framed.
#[derive(Clone, Debug)]
pub struct DtlsRecords<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for DtlsRecords<'a> {
    type Item = Result<(DtlsHeader, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let r = parse_dtls_header(self.rest).and_then(|h| {
            let end = DTLS_HEADER_LEN + usize::from(h.length);
            let fragment = self
                .rest
                .get(DTLS_HEADER_LEN..end)
                .ok_or(Error::Truncated)?;
            Ok((h, fragment, end))
        });
        match r {
            Ok((h, fragment, end)) => {
                self.rest = &self.rest[end..];
                Some(Ok((h, fragment)))
            }
            Err(e) => {
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}

/// Splits a datagram into its records without deprotecting them.
#[must_use]
pub const fn split_datagram(datagram: &[u8]) -> DtlsRecords<'_> {
    DtlsRecords { rest: datagram }
}

/// The verdict of [`ReplayWindow::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayCheck {
    /// Not seen and not too old: go on to authenticate it.
    Fresh,
    /// Already received (and authenticated): discard.
    Duplicate,
    /// Left of the window: discard.
    TooOld,
}

/// The sliding anti-replay window of RFC 6347 section 4.1.2.6, one per epoch.
///
/// The right edge is the highest sequence number whose record authenticated. [`ReplayWindow::check`] is called
/// first for every record (to reject duplicates cheaply); [`ReplayWindow::mark`] only after the record has been
/// authenticated, so a forged record never moves the window. The default size is 64, the RFC's preferred value;
/// the minimum accepted size is 64 (the RFC requires support for at least 32).
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    size: usize,
    highest: Option<u64>,
    seen: Vec<bool>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// An empty window of 64 records.
    #[must_use]
    pub fn new() -> Self {
        Self {
            size: 64,
            highest: None,
            seen: vec![false; 64],
        }
    }

    /// An empty window of `size` records.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `size` is between 64 and 65536.
    pub fn with_size(size: usize) -> Result<Self> {
        if !(64..=65_536).contains(&size) {
            return Err(Error::Invalid("replay window size"));
        }
        Ok(Self {
            size,
            highest: None,
            seen: vec![false; size],
        })
    }

    /// The window size.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// The highest authenticated sequence number so far.
    #[must_use]
    pub const fn highest(&self) -> Option<u64> {
        self.highest
    }

    fn slot(&self, seq: u64) -> usize {
        // The remainder is below `size`, which is an usize.
        usize::try_from(seq % (self.size as u64)).unwrap_or(0)
    }

    /// Whether a record with sequence number `seq` may go on to authentication. Does not change the window.
    #[must_use]
    pub fn check(&self, seq: u64) -> ReplayCheck {
        match self.highest {
            Some(h) if seq > h => ReplayCheck::Fresh,
            Some(h) if h - seq >= self.size as u64 => ReplayCheck::TooOld,
            Some(_) if self.seen[self.slot(seq)] => ReplayCheck::Duplicate,
            None | Some(_) => ReplayCheck::Fresh,
        }
    }

    /// Records that `seq` authenticated: slides the window right when `seq` is above the right edge and sets its
    /// bit. A `seq` that is a duplicate or too old is ignored.
    pub fn mark(&mut self, seq: u64) {
        if self.check(seq) != ReplayCheck::Fresh {
            return;
        }
        match self.highest {
            Some(h) if seq > h => {
                if seq - h >= self.size as u64 {
                    self.seen.fill(false);
                } else {
                    for t in h + 1..=seq {
                        let s = self.slot(t);
                        self.seen[s] = false;
                    }
                }
                self.highest = Some(seq);
            }
            None => {
                self.seen.fill(false);
                self.highest = Some(seq);
            }
            Some(_) => {}
        }
        let s = self.slot(seq);
        self.seen[s] = true;
    }
}

struct TxEpoch {
    epoch: u16,
    cipher: Option<Tls12Cipher>,
    seq: u64,
}

/// The sending half of a DTLS 1.2 association.
///
/// It keeps one state per epoch, each with its own keys and 48-bit sequence number (restarting at zero in every
/// epoch, RFC 6347 section 4.1), because a flight is retransmitted in the epochs it was first sent in: the
/// `ChangeCipherSpec` and `Finished` flight spans epochs 0 and 1. Epoch 0 is the plaintext epoch. The engine calls
/// [`DtlsSender::advance_epoch`] right after writing its `ChangeCipherSpec` record in the old epoch, and
/// [`DtlsSender::retire_epochs_before`] when old epochs can no longer be retransmitted.
pub struct DtlsSender {
    epochs: Vec<TxEpoch>,
    pmtu: Option<usize>,
    plaintext_version: u16,
    entropy: Option<Box<dyn Entropy + Send>>,
    /// The CID protected records carry (RFC 9146), when one was negotiated for this direction.
    cid: Option<Vec<u8>>,
    /// Zero octets appended to each `tls12_cid` record's inner plaintext (RFC 9146 section 4, `zeros`).
    cid_padding: usize,
    /// `record_size_limit` (RFC 8449 section 4) for protected records, once negotiated: the peer's.
    record_limit: Option<usize>,
}

impl core::fmt::Debug for DtlsSender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsSender")
            .field("current_epoch", &self.current_epoch())
            .field("pmtu", &self.pmtu)
            .finish_non_exhaustive()
    }
}

impl Default for DtlsSender {
    fn default() -> Self {
        Self::new()
    }
}

impl DtlsSender {
    /// A sender in epoch 0 (plaintext), record version `{254,253}`, with no path MTU set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            record_limit: None,
            epochs: vec![TxEpoch {
                epoch: 0,
                cipher: None,
                seq: 0,
            }],
            pmtu: None,
            plaintext_version: DTLS12_VERSION,
            entropy: None,
            cid: None,
            cid_padding: 0,
        }
    }

    /// Makes every record of a protected epoch (1 and up) a `tls12_cid` record carrying `cid` (RFC 9146 sections 3
    /// paragraph 10, 4 and 5); an empty `cid` goes back to the RFC 6347 record, which is what a zero-length CID
    /// negotiated for this direction means (section 3 paragraph 9). Epoch 0 is never affected. Call it before the first
    /// protected record is written: it applies to every record written afterwards, in any epoch.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a CID over 255 octets (`opaque cid<0..2^8-1>`).
    pub fn set_connection_id(&mut self, cid: &[u8]) -> Result<()> {
        if cid.len() > usize::from(u8::MAX) {
            return Err(Error::Invalid("connection id over 255 octets"));
        }
        self.cid = if cid.is_empty() {
            None
        } else {
            Some(cid.to_vec())
        };
        Ok(())
    }

    /// The CID protected records carry, if any.
    #[must_use]
    pub fn connection_id(&self) -> Option<&[u8]> {
        self.cid.as_deref()
    }

    /// Appends `n` zero octets to the inner plaintext of every `tls12_cid` record from now on (RFC 9146 section 4,
    /// `zeros`; the record size limits of section 5 still hold: the inner plaintext stays within 2^14). Has no effect
    /// without a CID. The default is 0.
    pub fn set_cid_padding(&mut self, n: usize) {
        self.cid_padding = n;
    }

    /// The octets a `tls12_cid` record adds to the plaintext: the real content type and the padding.
    fn inner_extra(&self) -> usize {
        if self.cid.is_some() {
            1 + self.cid_padding
        } else {
            0
        }
    }

    /// The record header length for a record in a protected epoch.
    fn header_len(&self) -> usize {
        DTLS_HEADER_LEN + self.cid.as_ref().map_or(0, Vec::len)
    }

    /// Supplies the random source for CBC explicit IVs.
    pub fn set_entropy(&mut self, entropy: Box<dyn Entropy + Send>) {
        self.entropy = Some(entropy);
    }

    /// Sets the path MTU available to a datagram's DTLS records (RFC 6347 section 4.1.1.1): the caller subtracts
    /// the IP and UDP headers. [`DtlsSender::write`] then refuses a record that would not fit in it. `None`
    /// removes the limit (only 2^14 applies; for DTLS over a stream-like transport).
    pub fn set_pmtu(&mut self, pmtu: Option<usize>) {
        self.pmtu = pmtu;
    }

    /// Sets the version field of epoch 0 records (a `ClientHello` may use `0xFEFF`). Protected records always
    /// carry `0xFEFD`.
    pub fn set_plaintext_version(&mut self, version: u16) {
        self.plaintext_version = version;
    }

    /// The newest epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u16 {
        self.epochs.last().map_or(0, |e| e.epoch)
    }

    /// Starts the next epoch with `keys`, sequence number zero, and returns its number. The previous epochs stay
    /// usable for [`DtlsSender::write`] until retired.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the epoch would wrap (RFC 6347 section 4.1: a new association is needed);
    /// `Error::Invalid` when the keys cannot build a cipher.
    pub fn advance_epoch(&mut self, keys: &Tls12WriteKeys) -> Result<u16> {
        let epoch = self
            .current_epoch()
            .checked_add(1)
            .ok_or(Error::TooLong("epoch would wrap"))?;
        let cipher = Tls12Cipher::new(keys)?;
        self.epochs.push(TxEpoch {
            epoch,
            cipher: Some(cipher),
            seq: 0,
        });
        Ok(epoch)
    }

    /// Forgets (and wipes the keys of) every epoch below `epoch`, keeping the newest one in any case.
    pub fn retire_epochs_before(&mut self, epoch: u16) {
        let newest = self.current_epoch();
        self.epochs
            .retain(|e| e.epoch >= epoch || e.epoch == newest);
    }

    /// The sequence number the next record in `epoch` will use, or `None` for an unknown epoch.
    #[must_use]
    pub fn next_sequence(&self, epoch: u16) -> Option<u64> {
        self.epochs.iter().find(|e| e.epoch == epoch).map(|e| e.seq)
    }

    /// Moves the sequence number of `epoch` forward to `seq`, so that a test can reach the 48-bit limit without
    /// writing 2^48 records. It never moves backwards (that would reuse a nonce). Hidden from the documentation:
    /// it is not part of the API.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an unknown epoch or when `seq` is below the current sequence number.
    #[doc(hidden)]
    pub fn fast_forward_sequence(&mut self, epoch: u16, seq: u64) -> Result<()> {
        let e = self
            .epochs
            .iter_mut()
            .find(|e| e.epoch == epoch)
            .ok_or(Error::Invalid("unknown epoch"))?;
        if seq < e.seq {
            return Err(Error::Invalid("sequence number cannot move backwards"));
        }
        e.seq = seq;
        Ok(())
    }

    fn pmtu_room(&self) -> usize {
        self.pmtu
            .map_or(usize::MAX, |p| p.saturating_sub(DTLS_HEADER_LEN))
    }

    /// The total length (header included) of a record carrying `plaintext_len` octets in `epoch`.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an unknown epoch.
    pub fn record_len(&self, epoch: u16, plaintext_len: usize) -> Result<usize> {
        let e = self
            .epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .ok_or(Error::Invalid("unknown epoch"))?;
        Ok(e.cipher
            .as_ref()
            .map_or(DTLS_HEADER_LEN + plaintext_len, |c| {
                self.header_len()
                    + c.protection()
                        .fragment_len(plaintext_len + self.inner_extra())
            }))
    }

    /// Holds every protected record to the peer's `record_size_limit` (RFC 8449 section 4), independently of the
    /// path MTU (paragraph 13). With a connection ID the content type and padding count, as they are encrypted.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a limit below 64.
    pub fn set_record_size_limit(&mut self, limit: u16) -> Result<()> {
        if limit < RECORD_SIZE_LIMIT_MIN {
            return Err(Error::Invalid("record size limit"));
        }
        self.record_limit = Some(usize::from(limit).min(MAX_PLAINTEXT_LEN));
        Ok(())
    }

    /// The largest plaintext one record in `epoch` can carry within the path MTU and 2^14. The handshake engine
    /// sizes its handshake message fragments with it.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an unknown epoch; `Error::TooLong` when the path MTU is too small for any record.
    pub fn max_plaintext_len(&self, epoch: u16) -> Result<usize> {
        let e = self
            .epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .ok_or(Error::Invalid("unknown epoch"))?;
        let room = self.pmtu_room();
        let p = match &e.cipher {
            None => Some(room.min(MAX_PLAINTEXT_LEN)),
            Some(c) => {
                // A `tls12_cid` record spends octets on its CID, the real content type and the padding.
                let room = room.saturating_sub(self.header_len() - DTLS_HEADER_LEN);
                c.protection()
                    .max_plaintext_for_fragment(room)
                    .and_then(|p| p.checked_sub(self.inner_extra()))
                    .map(|p| match self.record_limit {
                        Some(n) => p.min(n.saturating_sub(self.inner_extra())),
                        None => p,
                    })
            }
        };
        match p {
            Some(p) if p > 0 => Ok(p),
            _ => Err(Error::TooLong("path MTU too small for a record")),
        }
    }

    /// Appends one record of `ct` carrying `data` in `epoch` to `out`. A datagram may hold several records:
    /// concatenate the outputs and keep the sum within the path MTU. Nothing is appended on error.
    ///
    /// DTLS records are not fragmented here: `data` must fit in one record
    /// ([`DtlsSender::max_plaintext_len`]); the handshake layer fragments handshake messages itself.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an unknown epoch, empty non-application data, or a CBC suite without an entropy
    /// source; `Error::TooLong` when `data` exceeds 2^14, the record would exceed the path MTU, or the 48-bit
    /// sequence number of the epoch is exhausted (the association must end).
    pub fn write(
        &mut self,
        epoch: u16,
        ct: ContentType,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        self.write_typed(epoch, Some(ct), data, out)
    }

    /// Appends one `return_routability_check` record (RFC 9853 section 4) in `epoch`, which must be a protected one.
    ///
    /// # Errors
    ///
    /// As [`DtlsSender::write`]; `Error::Invalid` for a plaintext epoch (the message MUST be encrypted).
    pub(crate) fn write_return_routability(
        &mut self,
        epoch: u16,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if epoch == 0 {
            return Err(Error::Invalid("a return routability check is protected"));
        }
        self.write_typed(epoch, None, data, out)
    }

    /// [`DtlsSender::write`], `None` being `return_routability_check`.
    fn write_typed(
        &mut self,
        epoch: u16,
        ct: Option<ContentType>,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let type_octet = ct.map_or(RETURN_ROUTABILITY_CHECK, ContentType::to_u8);
        if data.is_empty() && ct != Some(ContentType::ApplicationData) {
            return Err(Error::Invalid("zero-length fragment"));
        }
        if data.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("record plaintext exceeds 2^14"));
        }
        if epoch != 0
            && self
                .record_limit
                .is_some_and(|n| data.len() + self.inner_extra() > n)
        {
            return Err(Error::TooLong("record exceeds the record size limit"));
        }
        let total = self.record_len(epoch, data.len())?;
        let header_len = if epoch == 0 {
            DTLS_HEADER_LEN
        } else {
            self.header_len()
        };
        if total - header_len
            > self
                .pmtu
                .map_or(usize::MAX, |p| p.saturating_sub(header_len))
        {
            return Err(Error::TooLong("record exceeds the path MTU"));
        }
        let plaintext_version = self.plaintext_version;
        let (cid, padding) = (self.cid.as_deref(), self.cid_padding);
        let Some(e) = self.epochs.iter_mut().find(|e| e.epoch == epoch) else {
            return Err(Error::Invalid("unknown epoch"));
        };
        if e.seq > MAX_SEQUENCE {
            return Err(Error::TooLong("sequence number would wrap"));
        }
        let protected_cid = cid.filter(|_| e.cipher.is_some());
        let (outer, record_cid) = protected_cid.map_or((type_octet, &[][..]), |c| (TLS12_CID, c));
        let version = if e.cipher.is_some() {
            DTLS12_VERSION
        } else {
            plaintext_version
        };
        // The record is built straight into `out`, its length written last; a failure cuts `out` back.
        let start = out.len();
        out.reserve(total);
        out.push(outer);
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&e.seq.to_be_bytes()[2..]);
        out.extend_from_slice(record_cid);
        out.extend_from_slice(&[0, 0]);
        let body = out.len();
        let sealed = if let Some(c) = &e.cipher {
            let seq64 = (u64::from(epoch) << 48) | e.seq;
            if let Some(cid) = cid {
                // RFC 9146 section 4: DTLSInnerPlaintext = content, real_type, zeros; the CID joins the MAC input or
                // additional data (section 5), and the outer type is tls12_cid.
                let mut inner = Vec::with_capacity(data.len() + 1 + padding);
                inner.extend_from_slice(data);
                inner.push(type_octet);
                inner.resize(inner.len() + padding, 0);
                c.seal_aad(
                    &Aad::Cid {
                        seq: seq64,
                        version: DTLS12_VERSION,
                        cid,
                    },
                    &inner,
                    entropy_ref(&mut self.entropy),
                    out,
                )
            } else if let Some(ct) = ct {
                c.seal(
                    seq64,
                    ct,
                    DTLS12_VERSION,
                    data,
                    entropy_ref(&mut self.entropy),
                    out,
                )
            } else {
                let aad = Aad::Rrc {
                    seq: seq64,
                    version: DTLS12_VERSION,
                };
                c.seal_aad(&aad, data, entropy_ref(&mut self.entropy), out)
            }
        } else {
            out.extend_from_slice(data);
            Ok(())
        };
        let len = sealed
            .and_then(|()| u16::try_from(out.len() - body).map_err(|_| Error::TooLong("record")));
        match len {
            Ok(len) => out[body - 2..body].copy_from_slice(&len.to_be_bytes()),
            Err(err) => {
                out.truncate(start);
                return Err(err);
            }
        }
        e.seq += 1;
        Ok(())
    }
}

struct RxEpoch {
    epoch: u16,
    cipher: Option<Tls12Cipher>,
    window: ReplayWindow,
    /// Epoch 0 only: the last [`EPOCH0_RECENT`] sequence numbers delivered, a hint and never a filter.
    recent: Vec<u64>,
}

/// How many epoch-0 sequence numbers are remembered to flag a repeat ([`DtlsReceived::repeat`]).
const EPOCH0_RECENT: usize = 64;

/// A record accepted by [`DtlsReceiver`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DtlsReceived {
    /// The epoch it arrived in.
    pub epoch: u16,
    /// Its 48-bit sequence number.
    pub sequence: u64,
    /// The content type.
    pub content_type: ContentType,
    /// The version field as received.
    pub version: u16,
    /// The plaintext fragment.
    pub data: Vec<u8>,
    /// Epoch 0 only: this sequence number was delivered before (among the last 64). The record is delivered all
    /// the same, because nothing in epoch 0 is authenticated and a spoofed copy of a number must not be able to
    /// suppress the genuine record; an engine uses the flag only to avoid taking a network duplicate for a
    /// retransmission of the peer's flight. Always `false` in an authenticated epoch, where the window refuses
    /// duplicates ([`DiscardReason::Replay`]).
    pub repeat: bool,
}

impl core::fmt::Debug for DtlsReceived {
    /// The plaintext is application data or a decrypted handshake fragment: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsReceived")
            .field("epoch", &self.epoch)
            .field("sequence", &self.sequence)
            .field("content_type", &self.content_type)
            .field("version", &self.version)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Why a record was discarded (RFC 6347 section 4.1.2.7: silently, preserving the association). For logging and
/// for the engine's buffering decisions only; nothing here is ever sent to the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscardReason {
    /// The header or framing was invalid, or the datagram ended inside a record.
    Malformed,
    /// An epoch newer than any installed: the peer's `ChangeCipherSpec` has not been processed yet. The engine
    /// may buffer the datagram and retry after [`DtlsReceiver::advance_epoch`] (section 4.1: MAY buffer or discard).
    FutureEpoch,
    /// An epoch that was retired.
    StaleEpoch,
    /// A fragment longer than the limit.
    Overflow,
    /// The version field is not one the [`RecordVersionPolicy`] allows in this epoch.
    BadVersion,
    /// A duplicate sequence number.
    Replay,
    /// A sequence number left of the replay window.
    TooOld,
    /// Authentication or decryption failed (every cause alike), or the verified plaintext was over-long.
    AuthenticationFailed,
    /// A `tls12_cid` record whose CID is not the one this receiver issued (RFC 9146 section 3 paragraph 11). The rest of
    /// the datagram is discarded with it: its records belong to whatever association that CID names.
    WrongConnectionId,
    /// A record of a protected epoch without the `tls12_cid` type, on an association that expects a non-zero-length CID
    /// (RFC 9146 section 3 paragraph 11: invalid), or a `tls12_cid` record where none is expected or in epoch 0
    /// (section 3 paragraph 10: plaintext never uses the new format).
    ConnectionIdMismatch,
}

/// The result of [`DtlsReceiver::open_datagram`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatagramOutput {
    /// The accepted records, in datagram order.
    pub records: Vec<DtlsReceived>,
    /// One entry per discarded record (a malformed tail counts once).
    pub discarded: Vec<DiscardReason>,
    /// The `return_routability_check` messages (RFC 9853), accepted only by a receiver an engine told that `rrc` was
    /// negotiated; they are not among `records`.
    pub(crate) return_routability: Vec<RrcMessage>,
}

/// The plaintext of a `return_routability_check` record. Its `Debug` shows the length only.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RrcMessage(pub(crate) Vec<u8>);

impl core::fmt::Debug for RrcMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RrcMessage({} octets)", self.0.len())
    }
}

impl DatagramOutput {
    fn accept(&mut self, (record, rrc): (DtlsReceived, bool)) {
        if rrc {
            self.return_routability.push(RrcMessage(record.data));
        } else {
            self.records.push(record);
        }
    }
}

/// The receiving half of a DTLS 1.2 association: per-epoch keys and replay windows.
///
/// Epoch 0 is plaintext and has **no replay window in effect**: a record nobody authenticated must not be able to
/// move a window (one forged record with a huge sequence number would otherwise make every genuine epoch-0 record
/// `TooOld`). [`DtlsReceiver::advance_epoch`] installs the keys of the next epoch when the peer's
/// `ChangeCipherSpec` arrives; the old epoch stays until [`DtlsReceiver::retire_epochs_before`] (RFC 6347
/// section 4.1: records of the old epoch MUST be accepted until the handshake completes, and MAY be retained for
/// the maximum segment lifetime after).
pub struct DtlsReceiver {
    epochs: Vec<RxEpoch>,
    window_size: usize,
    policy: RecordVersionPolicy,
    negotiated: bool,
    /// The CID this receiver issued (RFC 9146): protected records must carry it.
    cid: Option<Vec<u8>>,
    /// The greatest `(epoch, sequence number)` of a protected record that authenticated.
    newest: Option<(u16, u64)>,
    /// The last datagram carried a protected record that authenticated and was newer than every one before it.
    newest_in_last: bool,
    /// `record_size_limit` (RFC 8449 section 4) for protected records, once negotiated: this endpoint's own.
    record_limit: Option<usize>,
    /// `rrc` was negotiated: the content type `return_routability_check` is known in protected records.
    rrc: bool,
}

impl core::fmt::Debug for DtlsReceiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsReceiver")
            .field("current_epoch", &self.current_epoch())
            .finish_non_exhaustive()
    }
}

impl Default for DtlsReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl DtlsReceiver {
    /// A receiver in epoch 0 with 64-record replay windows.
    #[must_use]
    pub fn new() -> Self {
        Self {
            record_limit: None,
            epochs: vec![RxEpoch {
                epoch: 0,
                cipher: None,
                window: ReplayWindow::new(),
                recent: Vec::new(),
            }],
            window_size: 64,
            policy: RecordVersionPolicy::Strict,
            negotiated: false,
            cid: None,
            newest: None,
            newest_in_last: false,
            rrc: false,
        }
    }

    /// Enforces the `record_size_limit` this endpoint advertised, once it is negotiated (RFC 8449 section 4
    /// paragraph 8): a protected record with a longer plaintext is discarded ([`DiscardReason::Overflow`]).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a limit below 64.
    pub fn set_record_size_limit(&mut self, limit: u16) -> Result<()> {
        if limit < RECORD_SIZE_LIMIT_MIN {
            return Err(Error::Invalid("record size limit"));
        }
        self.record_limit = Some(usize::from(limit).min(MAX_PLAINTEXT_LEN));
        Ok(())
    }

    /// Expects the CID `cid` in every record of a protected epoch (RFC 9146 section 3 paragraphs 10 and 11): such a
    /// record must be of type `tls12_cid` with exactly this value, and one of any other type is invalid. An empty `cid`
    /// (the default) expects none, and a `tls12_cid` record is then invalid. Epoch 0 is not affected: plaintext records
    /// never carry one. All CIDs this receiver issues have this one length, so a datagram can be framed (section 4).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a CID over 255 octets.
    pub fn set_connection_id(&mut self, cid: &[u8]) -> Result<()> {
        if cid.len() > usize::from(u8::MAX) {
            return Err(Error::Invalid("connection id over 255 octets"));
        }
        self.cid = if cid.is_empty() {
            None
        } else {
            Some(cid.to_vec())
        };
        Ok(())
    }

    /// The CID expected in protected records, if any.
    #[must_use]
    pub fn connection_id(&self) -> Option<&[u8]> {
        self.cid.as_deref()
    }

    /// Whether the last [`DtlsReceiver::open_datagram`] accepted a protected record that was newer, by epoch and then
    /// sequence number, than every protected record accepted before (RFC 9146 section 6, the second condition of a
    /// peer address update: a replayed or reordered record must not move the address).
    #[must_use]
    pub const fn received_newest_record(&self) -> bool {
        self.newest_in_last
    }

    /// Chooses how the record version field is checked (default [`RecordVersionPolicy::Strict`]; additive: an
    /// engine that never calls this gets the default). A record with a refused version is discarded with
    /// [`DiscardReason::BadVersion`], silently, as RFC 6347 section 4.1.2.7 has it for any invalid record.
    pub fn set_version_policy(&mut self, policy: RecordVersionPolicy) {
        self.policy = policy;
    }

    /// The version policy in force.
    #[must_use]
    pub const fn version_policy(&self) -> RecordVersionPolicy {
        self.policy
    }

    /// The engine calls this once the peer's hello (`ServerHello` for a client, `ClientHello` for a server) was
    /// processed: epoch 0 records then need `{254,253}` too under [`RecordVersionPolicy::Strict`]. An engine that
    /// never calls it keeps accepting `{254,255}` in epoch 0, which is the safe choice for retransmitted first
    /// flights.
    pub fn set_version_negotiated(&mut self) {
        self.negotiated = true;
    }

    /// A receiver whose replay windows hold `size` records.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `size` is between 64 and 65536.
    pub fn with_window_size(size: usize) -> Result<Self> {
        let window = ReplayWindow::with_size(size)?;
        Ok(Self {
            epochs: vec![RxEpoch {
                epoch: 0,
                cipher: None,
                window,
                recent: Vec::new(),
            }],
            window_size: size,
            policy: RecordVersionPolicy::Strict,
            negotiated: false,
            cid: None,
            newest: None,
            newest_in_last: false,
            record_limit: None,
            rrc: false,
        })
    }

    /// Accepts `return_routability_check` records from now on: both sides exchanged `rrc` (RFC 9853 section 3). Until
    /// then their content type is as unknown as any other.
    pub(crate) fn accept_return_routability(&mut self) {
        self.rrc = true;
    }

    /// The newest epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u16 {
        self.epochs.last().map_or(0, |e| e.epoch)
    }

    /// Installs the keys of the next epoch (an empty replay window) and returns its number.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the epoch would wrap; `Error::Invalid` when the keys cannot build a cipher.
    pub fn advance_epoch(&mut self, keys: &Tls12WriteKeys) -> Result<u16> {
        let epoch = self
            .current_epoch()
            .checked_add(1)
            .ok_or(Error::TooLong("epoch would wrap"))?;
        let cipher = Tls12Cipher::new(keys)?;
        self.epochs.push(RxEpoch {
            epoch,
            cipher: Some(cipher),
            window: ReplayWindow::with_size(self.window_size)?,
            recent: Vec::new(),
        });
        Ok(epoch)
    }

    /// Forgets (and wipes the keys of) every epoch below `epoch`, keeping the newest one in any case.
    pub fn retire_epochs_before(&mut self, epoch: u16) {
        let newest = self.current_epoch();
        self.epochs
            .retain(|e| e.epoch >= epoch || e.epoch == newest);
    }

    /// The replay window of `epoch`, for inspection.
    #[must_use]
    pub fn window(&self, epoch: u16) -> Option<&ReplayWindow> {
        self.epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .map(|e| &e.window)
    }

    /// Splits `datagram` into records and deprotects each one. Invalid records are discarded without any other
    /// effect (RFC 6347 section 4.1.2.7); the replay window of an epoch advances only after a record of it
    /// authenticated (section 4.1.2.6). Never fails and never yields an alert.
    pub fn open_datagram(&mut self, datagram: &[u8]) -> DatagramOutput {
        let mut out = DatagramOutput::default();
        self.newest_in_last = false;
        if self.cid.is_some() || self.rrc {
            let cid = self.cid.clone().unwrap_or_default();
            self.open_datagram_framed(datagram, &cid, &mut out);
            return out;
        }
        for item in split_datagram(datagram) {
            match item {
                Err(_) => out.discarded.push(DiscardReason::Malformed),
                Ok((h, fragment)) => match self.open_record(&h, fragment, false) {
                    Ok(r) => out.accept(r),
                    Err(why) => out.discarded.push(why),
                },
            }
        }
        out
    }

    /// [`DtlsReceiver::open_datagram`] when a CID is expected or `rrc` was negotiated: the records are framed by their
    /// type. A `tls12_cid` record has the CID between the sequence number and the length (RFC 9146 section 4, Figure 3);
    /// a `return_routability_check` record without a CID (the direction of an empty one) has the 13-octet header. An
    /// empty `cid` means none is expected.
    fn open_datagram_framed(&mut self, datagram: &[u8], cid: &[u8], out: &mut DatagramOutput) {
        let mut rest = datagram;
        while !rest.is_empty() {
            let is_cid = rest[0] == TLS12_CID && !cid.is_empty();
            let is_rrc = self.rrc && rest[0] == RETURN_ROUTABILITY_CHECK;
            let head = DTLS_HEADER_LEN + if is_cid { cid.len() } else { 0 };
            let Some(h) = rest.get(..head) else {
                out.discarded.push(DiscardReason::Malformed);
                return;
            };
            // The first 11 octets and the last 2 are the RFC 6347 fields in both formats.
            let mut fixed = [0u8; DTLS_HEADER_LEN];
            fixed[..11].copy_from_slice(&h[..11]);
            fixed[11..].copy_from_slice(&h[head - 2..]);
            if is_cid || is_rrc {
                fixed[0] = ContentType::ApplicationData.to_u8();
            }
            let Ok(header) = parse_dtls_header(&fixed) else {
                out.discarded.push(DiscardReason::Malformed);
                return;
            };
            let end = head + usize::from(header.length);
            let Some(fragment) = rest.get(head..end) else {
                out.discarded.push(DiscardReason::Malformed);
                return;
            };
            let outcome = if is_cid {
                if &h[11..11 + cid.len()] == cid {
                    self.open_record_cid(&header, cid, fragment)
                } else {
                    // Another association's record: so is the rest of the datagram.
                    out.discarded.push(DiscardReason::WrongConnectionId);
                    return;
                }
            } else if !cid.is_empty()
                && header.epoch != 0
                && self
                    .epochs
                    .iter()
                    .any(|e| e.epoch == header.epoch && e.cipher.is_some())
            {
                // RFC 9146 section 3 paragraph 11: a protected record without the CID where one is expected.
                Err(DiscardReason::ConnectionIdMismatch)
            } else {
                self.open_record(&header, fragment, is_rrc)
            };
            match outcome {
                Ok(r) => out.accept(r),
                Err(why) => out.discarded.push(why),
            }
            rest = &rest[end..];
        }
    }

    /// A `tls12_cid` record (RFC 9146 sections 4 and 5): checked and decrypted with the CID in the additional data or
    /// MAC input, the `DTLSInnerPlaintext` split into content and real type, the padding removed.
    fn open_record_cid(
        &mut self,
        h: &DtlsHeader,
        cid: &[u8],
        fragment: &[u8],
    ) -> core::result::Result<(DtlsReceived, bool), DiscardReason> {
        let newest_epoch = self.current_epoch();
        if !dtls_version_accepted(self.policy, h.epoch, self.negotiated, h.version) {
            return Err(DiscardReason::BadVersion);
        }
        let Some(e) = self.epochs.iter_mut().find(|e| e.epoch == h.epoch) else {
            return Err(if h.epoch > newest_epoch {
                DiscardReason::FutureEpoch
            } else {
                DiscardReason::StaleEpoch
            });
        };
        // Plaintext never uses the new format (section 3 paragraph 10).
        let Some(c) = &e.cipher else {
            return Err(DiscardReason::ConnectionIdMismatch);
        };
        if fragment.len() > TLS12_MAX_CIPHERTEXT_LEN {
            return Err(DiscardReason::Overflow);
        }
        match e.window.check(h.sequence) {
            ReplayCheck::Fresh => {}
            ReplayCheck::Duplicate => return Err(DiscardReason::Replay),
            ReplayCheck::TooOld => return Err(DiscardReason::TooOld),
        }
        let seq64 = (u64::from(h.epoch) << 48) | h.sequence;
        let mut inner = c
            .open_aad(
                &Aad::Cid {
                    seq: seq64,
                    version: h.version,
                    cid,
                },
                fragment,
            )
            .map_err(|_| DiscardReason::AuthenticationFailed)?;
        // RFC 8449 section 4 paragraph 8: a DTLS receiver may discard an over-limit record. The whole
        // DTLSInnerPlaintext is what was encrypted, so it counts.
        if self.record_limit.is_some_and(|n| inner.len() > n) {
            return Err(DiscardReason::Overflow);
        }
        // The padding is zeros after the real type, so the real type is the last octet that is not zero (RFC 9146
        // section 4, which points at RFC 8446 section 5.4). Nothing but zeros has no type: invalid.
        let Some(at) = inner.iter().rposition(|b| *b != 0) else {
            return Err(DiscardReason::Malformed);
        };
        let rrc = self.rrc && inner[at] == RETURN_ROUTABILITY_CHECK;
        let content_type = if rrc {
            ContentType::ApplicationData // not used: the message does not go out as a record
        } else {
            ContentType::from_u8(inner[at]).ok_or(DiscardReason::Malformed)?
        };
        inner.truncate(at);
        if inner.is_empty() && content_type != ContentType::ApplicationData {
            return Err(DiscardReason::Malformed);
        }
        e.window.mark(h.sequence);
        let key = (h.epoch, h.sequence);
        if self.newest.is_none_or(|n| key > n) {
            self.newest = Some(key);
            self.newest_in_last = true;
        }
        Ok((
            DtlsReceived {
                repeat: false,
                epoch: h.epoch,
                sequence: h.sequence,
                content_type,
                version: h.version,
                data: inner,
            },
            rrc,
        ))
    }

    fn open_record(
        &mut self,
        h: &DtlsHeader,
        fragment: &[u8],
        rrc: bool,
    ) -> core::result::Result<(DtlsReceived, bool), DiscardReason> {
        let newest = self.current_epoch();
        if !dtls_version_accepted(self.policy, h.epoch, self.negotiated, h.version) {
            return Err(DiscardReason::BadVersion);
        }
        let Some(e) = self.epochs.iter_mut().find(|e| e.epoch == h.epoch) else {
            return Err(if h.epoch > newest {
                DiscardReason::FutureEpoch
            } else {
                DiscardReason::StaleEpoch
            });
        };
        let limit = if e.cipher.is_some() {
            TLS12_MAX_CIPHERTEXT_LEN
        } else {
            MAX_PLAINTEXT_LEN
        };
        if fragment.len() > limit {
            return Err(DiscardReason::Overflow);
        }
        // A `return_routability_check` message is protected (RFC 9853 section 4 paragraph 4): `h.content_type` is then
        // `ApplicationData` as a stand-in, which epoch 0 refuses as well.
        if e.cipher.is_none() && h.content_type == ContentType::ApplicationData {
            return Err(DiscardReason::Malformed);
        }
        // Epoch 0 carries no authentication, so no sequence number there has been validated and none may move the
        // window (RFC 6347 section 4.1.2.6: the right edge is the highest *validated* number, updated only after
        // authentication). Its window therefore never leaves the empty state and checks as `Fresh`; duplicates of a
        // plaintext handshake record are absorbed by the reassembler (`message_seq`, fragment ranges).
        match e.window.check(h.sequence) {
            ReplayCheck::Fresh => {}
            ReplayCheck::Duplicate => return Err(DiscardReason::Replay),
            ReplayCheck::TooOld => return Err(DiscardReason::TooOld),
        }
        // RFC 5246 section 6.2.1 (inherited by DTLS 1.2): no zero-length Handshake, Alert or ChangeCipherSpec fragment.
        let data = match &e.cipher {
            None => fragment.to_vec(),
            Some(c) => {
                let seq64 = (u64::from(h.epoch) << 48) | h.sequence;
                if rrc {
                    let aad = Aad::Rrc {
                        seq: seq64,
                        version: h.version,
                    };
                    c.open_aad(&aad, fragment)
                } else {
                    c.open(seq64, h.content_type, h.version, fragment)
                }
                .map_err(|_| DiscardReason::AuthenticationFailed)?
            }
        };
        if e.cipher.is_some() && self.record_limit.is_some_and(|n| data.len() > n) {
            return Err(DiscardReason::Overflow);
        }
        if data.is_empty() && h.content_type != ContentType::ApplicationData {
            return Err(DiscardReason::Malformed);
        }
        let mut repeat = false;
        if e.cipher.is_some() {
            e.window.mark(h.sequence);
            let key = (h.epoch, h.sequence);
            if self.newest.is_none_or(|n| key > n) {
                self.newest = Some(key);
                self.newest_in_last = true;
            }
        } else {
            repeat = e.recent.contains(&h.sequence);
            if !repeat {
                if e.recent.len() == EPOCH0_RECENT {
                    e.recent.remove(0);
                }
                e.recent.push(h.sequence);
            }
        }
        Ok((
            DtlsReceived {
                repeat,
                epoch: h.epoch,
                sequence: h.sequence,
                content_type: h.content_type,
                version: h.version,
                data,
            },
            rrc,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::Aead;
    use crate::gcm::Aes128Gcm;
    use crate::record_tls12::Tls12Protection;

    #[test]
    fn return_routability_is_type_27_in_the_header_the_inner_plaintext_and_the_additional_data() {
        let (key, salt) = ([7u8; 16], [9u8; 4]);
        let keys = Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &key, &salt).unwrap();
        let message = [0u8, 1, 2, 3, 4, 5, 6, 7, 8];
        for cid in [&[][..], &[0x51, 0x52][..]] {
            let mut tx = DtlsSender::new();
            tx.set_connection_id(cid).unwrap();
            tx.advance_epoch(&keys).unwrap();
            let mut d = Vec::new();
            assert!(tx.write_return_routability(0, &message, &mut d).is_err());
            tx.write_return_routability(1, &message, &mut d).unwrap();
            assert_eq!(d[0], if cid.is_empty() { 27 } else { 25 });

            // The additional data of RFC 6347 section 4.1.2.1 or RFC 9146 section 5.3, written out here.
            let mut plain = message.to_vec();
            let seq = [0, 1, 0, 0, 0, 0, 0, 0];
            let mut aad = Vec::new();
            if cid.is_empty() {
                aad.extend_from_slice(&seq);
                aad.extend_from_slice(&[27, 254, 253]);
            } else {
                plain.push(27);
                aad.extend_from_slice(&[0xff; 8]);
                aad.extend_from_slice(&[25, 2, 25, 254, 253]);
                aad.extend_from_slice(&seq);
                aad.extend_from_slice(cid);
            }
            aad.extend_from_slice(&u16::try_from(plain.len()).unwrap().to_be_bytes());
            let head = DTLS_HEADER_LEN + cid.len();
            let mut nonce = salt.to_vec();
            nonce.extend_from_slice(&d[head..head + 8]);
            let mut body = d[head + 8..].to_vec();
            let n = Aes128Gcm::new(&key)
                .unwrap()
                .open(&nonce, &aad, &mut body)
                .expect("the additional data names type 27");
            assert_eq!(&body[..n], plain);

            // A receiver that was not told of `rrc` drops it; one that was keeps it apart from the records.
            let mut rx = DtlsReceiver::new();
            rx.set_connection_id(cid).unwrap();
            rx.advance_epoch(&keys).unwrap();
            let out = rx.open_datagram(&d);
            assert!(out.records.is_empty() && out.return_routability.is_empty());
            rx.accept_return_routability();
            let out = rx.open_datagram(&d);
            assert!(out.records.is_empty() && out.discarded.is_empty());
            assert_eq!(out.return_routability, [RrcMessage(message.to_vec())]);
            assert!(rx.received_newest_record());
        }
        // In plaintext it is not a record at all.
        let mut rx = DtlsReceiver::new();
        rx.accept_return_routability();
        let plain = [27, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0];
        let out = rx.open_datagram(&plain);
        assert!(out.records.is_empty() && out.return_routability.is_empty());
    }

    #[test]
    fn the_48_bit_sequence_number_is_used_up_and_not_wrapped() {
        let mut tx = DtlsSender::new();
        tx.epochs[0].seq = MAX_SEQUENCE;
        let mut out = Vec::new();
        tx.write(0, ContentType::Handshake, b"last", &mut out)
            .unwrap();
        assert_eq!(
            &out[5..11],
            &[0xff; 6],
            "2^48 - 1 is the last sequence number"
        );
        let n = out.len();
        assert!(matches!(
            tx.write(0, ContentType::Handshake, b"wrap", &mut out),
            Err(Error::TooLong(_))
        ));
        assert_eq!(out.len(), n);
        // The receiver takes the largest value too.
        let mut rx = DtlsReceiver::new();
        let r = rx.open_datagram(&out);
        assert_eq!(r.records[0].sequence, MAX_SEQUENCE);
    }
}
