//! The ignored stubs of the DTLS 1.3 (RFC 9147) build plan: one per `ROADMAP.md` row of the M-DTLS section, each the first
//! test of its row and each named by the rows of `docs/compliance/rfc9147.tsv`. The record layer rows (framing, demultiplexing,
//! epochs and record numbers, record number encryption, protection, replay windows, AEAD limits) are filled in below, over
//! `tlskit::dtls13`; the handshake, ACK, KeyUpdate, Connection ID and return routability rows are not built and keep their
//! stubs. Fill a stub in when its row starts; never delete it.
//!
//! Evidence for the record layer. RFC 9147 has no record vector, so the known answers below (`ORACLES`) were produced once,
//! outside the repository, by an independent computation: HKDF-Expand-Label with the `dtls13` prefix over Python `hashlib`
//! and `hmac`, AES-ECB, AES-CTR and the ChaCha20 keystream from `openssl enc`, GHASH and Poly1305 written in the script, and the
//! record assembled by hand (`docs/notes/oracles.md`). Round trips, corruption sweeps and the RFC text (read through
//! `primarysource`, `docs/notes/dtls13-record.md`) cover the rest.

#![allow(
    clippy::too_many_lines,
    reason = "each test is one matrix row and sweeps several cases"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short names for the sender, receiver, records and octets of each case"
)]
#![allow(
    clippy::doc_markdown,
    reason = "docs name protocol messages such as ClientHello"
)]

mod common;
mod dtls13_support;

use common::{hex, unhex};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tlskit::error::Error;
use tlskit::hkdf::{DTLS13_PREFIX, expand_label_with_prefix};
use tlskit::record::Tls13Suite;
use tlskit::sha2::{Sha256, Sha384};

use tlskit::dtls13::{
    ContentType13, Datagram, Datagram13Output, Discard13, Dtls13Receiver, Dtls13Sender, FirstOctet,
    ForgeryStatus, LEGACY_CLIENT_HELLO_VERSION, LEGACY_RECORD_VERSION, MAX_PLAINTEXT_SEQUENCE,
    MAX_SENDER_EPOCH, MIN_CIPHERTEXT_LEN, Record13, SealOptions, classify_first_octet,
    parse_record, reconstruct_epoch, reconstruct_sequence, required_padding, split_datagram,
};

/// One known answer of the independent computation: the inputs, the derived keys, the header and the record.
struct Oracle {
    name: &'static str,
    suite: &'static str,
    epoch: u64,
    seq: u64,
    seq16: bool,
    length: bool,
    cid: &'static str,
    ctype: u8,
    content: &'static str,
    padding: usize,
    secret: &'static str,
    key: &'static str,
    iv: &'static str,
    sn_key: &'static str,
    mask: &'static str,
    aad: &'static str,
    nonce: &'static str,
    record: &'static str,
}

const ORACLES: &[Oracle] = &[
    Oracle {
        name: "A aes128",
        suite: "aes128",
        epoch: 3,
        seq: 258,
        seq16: true,
        length: true,
        cid: "",
        ctype: 22,
        content: "68656c6c6f2064746c733133",
        padding: 3,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "34f96268a87550ebc344bfdcb740a839",
        aad: "2f01020020",
        nonce: "82566d7ceb788c5f7e2425d1",
        record: "2f35fb0020cd31c2b563816a3cb8ae1ce206e511dd517248a3c6e8e8b65ed8f200b790220d",
    },
    Oracle {
        name: "B aes256 8-bit no length",
        suite: "aes256",
        epoch: 7,
        seq: 5,
        seq16: false,
        length: false,
        cid: "",
        ctype: 23,
        content: "617070",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c",
        key: "f0bc60f8d4ff0ef92bdfee671b919327f8b0a59bd19128805407cf98f730d5dd",
        iv: "c52524cb935e7c07303f6a26",
        sn_key: "ed265f62093f3af0b6f35b708ebaeaacf3b150233c779d71f922534ae5b725c8",
        mask: "8e515e7da8843ac4877c693a150d3252",
        aad: "2305",
        nonce: "c52524cb935e7c07303f6a23",
        record: "238b31b17dfe497d430424b5fad8c2c0f65d7876d96e",
    },
    Oracle {
        name: "C chacha cid",
        suite: "chacha",
        epoch: 4,
        seq: 4660,
        seq16: true,
        length: true,
        cid: "aabb",
        ctype: 21,
        content: "0228",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "e93a7428c2d394f45dd4710f354f6511f424873ba8cbe8746dfc5b62b9caed75",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "a480e5d7d9922203f81068f275b165a5f3250afb0d4b51c88a8d435560609fb9",
        mask: "ff522de47fee6d190a256ac0aaa6096a",
        aad: "3caabb12340013",
        nonce: "82566d7ceb788c5f7e2436e7",
        record: "3caabbed660013514032f67009ed619a362e854ea510c877afbf",
    },
    Oracle {
        name: "D aes128 all-zero inner plaintext",
        suite: "aes128",
        epoch: 3,
        seq: 0,
        seq16: true,
        length: true,
        cid: "",
        ctype: 0,
        content: "",
        padding: 5,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "52a22b43c541d68144575844cb7c786d",
        aad: "2f00000016",
        nonce: "82566d7ceb788c5f7e2424d3",
        record: "2f52a20016d683fd2ce1cd831f2e4c0993c3a9c72854d5a7752551",
    },
    Oracle {
        name: "E aes128 inner type 99",
        suite: "aes128",
        epoch: 3,
        seq: 0,
        seq16: true,
        length: true,
        cid: "",
        ctype: 99,
        content: "78",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "871251f6b796b70462f7672c67de933d",
        aad: "2f00000012",
        nonce: "82566d7ceb788c5f7e2424d3",
        record: "2f87120012aee0a49ce252d83b6dde102adc1d61597b8b",
    },
    Oracle {
        name: "F aes128 empty handshake content",
        suite: "aes128",
        epoch: 3,
        seq: 0,
        seq16: true,
        length: true,
        cid: "",
        ctype: 22,
        content: "",
        padding: 0,
        secret: "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc",
        key: "1bcdba24de3f2ba4260bf87668c38a02",
        iv: "82566d7ceb788c5f7e2424d3",
        sn_key: "b92b89877912d8526ba670f9f1d5a378",
        mask: "45ec8fd19418c081c94217fe0441a4f7",
        aad: "2f00000011",
        nonce: "82566d7ceb788c5f7e2424d3",
        record: "2f45ec0011c0148c8a30d728bc48bc2bcd5c287ec1ab",
    },
];

fn suite_of(o: &Oracle) -> Tls13Suite {
    match o.suite {
        "aes128" => Tls13Suite::Aes128GcmSha256,
        "aes256" => Tls13Suite::Aes256GcmSha384,
        "chacha" => Tls13Suite::ChaCha20Poly1305Sha256,
        other => panic!("{other}"),
    }
}

fn oracle(letter: char) -> &'static Oracle {
    ORACLES
        .iter()
        .find(|o| o.name.starts_with(letter))
        .expect("oracle")
}

/// The oracles whose inner plaintext is valid (A to C).
fn valid_oracles() -> impl Iterator<Item = &'static Oracle> {
    ORACLES
        .iter()
        .filter(|o| matches!(o.name.chars().next(), Some('A'..='C')))
}

fn content_type(o: &Oracle) -> ContentType13 {
    ContentType13::from_u8(o.ctype).expect("content type")
}

/// A sender holding exactly the epoch of `o`, its sequence number moved to the oracle's.
fn sender_for(o: &Oracle) -> Dtls13Sender {
    let mut s = Dtls13Sender::new();
    s.set_connection_id(&unhex(o.cid)).unwrap();
    s.install_epoch(o.epoch, suite_of(o), &unhex(o.secret))
        .unwrap();
    s.fast_forward_sequence(o.epoch, o.seq).unwrap();
    s
}

fn receiver_for(o: &Oracle) -> Dtls13Receiver {
    let mut r = Dtls13Receiver::new();
    r.set_connection_id(&unhex(o.cid)).unwrap();
    r.install_epoch(o.epoch, suite_of(o), &unhex(o.secret))
        .unwrap();
    r
}

fn seal_oracle(o: &Oracle) -> Vec<u8> {
    let mut s = sender_for(o);
    let mut d = Datagram::new();
    let options = SealOptions {
        sequence_16: o.seq16,
        omit_length: !o.length,
        padding: o.padding,
    };
    s.write(o.epoch, content_type(o), &unhex(o.content), options, &mut d)
        .unwrap();
    d.into_vec()
}

fn secret_for(suite: Tls13Suite) -> Vec<u8> {
    (0..suite.hash_len())
        .map(|i| u8::try_from(i * 5 + 1).unwrap())
        .collect()
}

/// An AES-128-GCM pair in `epoch` with a fixed secret.
fn pair(epoch: u64) -> (Dtls13Sender, Dtls13Receiver) {
    pair_suite(epoch, Tls13Suite::Aes128GcmSha256)
}

fn pair_suite(epoch: u64, suite: Tls13Suite) -> (Dtls13Sender, Dtls13Receiver) {
    let secret = secret_for(suite);
    let mut s = Dtls13Sender::new();
    s.install_epoch(epoch, suite, &secret).unwrap();
    let mut r = Dtls13Receiver::new();
    r.install_epoch(epoch, suite, &secret).unwrap();
    (s, r)
}

fn one(s: &mut Dtls13Sender, epoch: u64, ct: ContentType13, data: &[u8]) -> Vec<u8> {
    let mut d = Datagram::new();
    s.write(epoch, ct, data, SealOptions::default(), &mut d)
        .unwrap();
    d.into_vec()
}

fn accepted(out: &Datagram13Output) -> usize {
    out.records.len()
}

/// A copy with the last octet (the end of the tag) changed.
fn damaged(record: &[u8]) -> Vec<u8> {
    let mut b = record.to_vec();
    *b.last_mut().unwrap() ^= 1;
    b
}

#[test]
fn unified_header_and_plaintext_record_codec() {
    // Plaintext: type, {254,253}, epoch 0, 48-bit sequence number, length, fragment (RFC 9147 section 4, Figure 2).
    let mut s = Dtls13Sender::new();
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"hello", false, &mut d)
        .unwrap();
    s.write_plaintext(ContentType13::Alert, b"\x02\x28", false, &mut d)
        .unwrap();
    assert_eq!(
        hex(d.as_bytes()),
        concat!(
            "16fefd0000",
            "000000000000",
            "0005",
            "68656c6c6f",
            "15fefd0000",
            "000000000001",
            "0002",
            "0228"
        )
    );
    // The two records come back out of the datagram, in order, with nothing left over.
    let recs: Vec<_> = split_datagram(d.as_bytes(), 0)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(recs.len(), 2);
    let Record13::Plaintext(p0) = recs[0] else {
        panic!()
    };
    assert_eq!(
        (p0.content_type, p0.epoch, p0.sequence, p0.fragment),
        (ContentType13::Handshake, 0, 0, &b"hello"[..])
    );
    // 4-6a: an initial ClientHello may carry {254,255}, every other record {254,253}.
    let mut d2 = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"ch", true, &mut d2)
        .unwrap();
    assert_eq!(&d2.as_bytes()[1..3], &[0xFE, 0xFF]);
    assert_eq!(&d.as_bytes()[1..3], &[0xFE, 0xFD]);
    assert_eq!(
        (LEGACY_RECORD_VERSION, LEGACY_CLIENT_HELLO_VERSION),
        (0xFEFD, 0xFEFF)
    );
    // 4-6b: the receiver ignores the version for all purposes (not even the major octet is looked at).
    for version in [
        [0xFE, 0xFD],
        [0xFE, 0xFF],
        [0x00, 0x00],
        [0x03, 0x03],
        [0xFF, 0xFF],
    ] {
        let mut wire = d.as_bytes()[..18].to_vec();
        wire[1..3].copy_from_slice(&version);
        let out = Dtls13Receiver::new().open_datagram(&wire);
        assert_eq!(accepted(&out), 1, "{version:?}");
        assert_eq!(out.records[0].data, b"hello");
        assert!(!out.records[0].protected);
    }
    // A plaintext record names epoch 0 only, and carries at most 2^14 octets.
    let mut bad = d.as_bytes()[..18].to_vec();
    bad[4] = 1;
    assert!(parse_record(&bad, 0).is_err());
    let mut big = vec![22, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x01];
    big.extend(std::iter::repeat_n(0u8, 0x4001));
    assert!(parse_record(&big, 0).is_err());
    big[11..13].copy_from_slice(&0x4000u16.to_be_bytes());
    assert!(parse_record(&big[..13 + 0x4000], 0).is_ok());
    // The sender refuses content over 2^14, empty alert and handshake fragments, and plaintext application data.
    assert!(matches!(
        s.write_plaintext(
            ContentType13::Handshake,
            &big[13..],
            false,
            &mut Datagram::new()
        ),
        Err(Error::TooLong(_))
    ));
    assert!(
        s.write_plaintext(ContentType13::Handshake, &[], false, &mut Datagram::new())
            .is_err()
    );
    assert!(
        s.write_plaintext(
            ContentType13::ApplicationData,
            b"x",
            false,
            &mut Datagram::new()
        )
        .is_err()
    );

    // The unified header (Figure 3): fixed bits 001, C, S, L and the two low epoch bits, in the first octet.
    for (cid, seq16, length, epoch) in [
        (&b""[..], true, true, 3u64),
        (b"", false, true, 4),
        (b"", true, false, 5),
        (b"\x01\x02\x03", false, false, 6),
        (b"\xaa", true, true, 7),
    ] {
        let mut s = Dtls13Sender::new();
        s.set_connection_id(cid).unwrap();
        s.install_epoch(epoch, Tls13Suite::Aes128GcmSha256, &[1; 32])
            .unwrap();
        let mut d = Datagram::new();
        let opts = SealOptions {
            sequence_16: seq16,
            omit_length: !length,
            padding: 0,
        };
        s.write(epoch, ContentType13::Handshake, b"abc", opts, &mut d)
            .unwrap();
        let b = d.as_bytes();
        let expected = 0x20
            | if cid.is_empty() { 0 } else { 0x10 }
            | if seq16 { 0x08 } else { 0 }
            | if length { 0x04 } else { 0 }
            | u8::try_from(epoch & 3).unwrap();
        assert_eq!(b[0], expected, "first octet {epoch}");
        let hdr = 1 + cid.len() + if seq16 { 2 } else { 1 } + if length { 2 } else { 0 };
        assert_eq!(b.len(), hdr + 3 + 1 + 16, "{epoch}");
        let (rec, used) = parse_record(b, cid.len()).unwrap();
        assert_eq!(used, b.len());
        let Record13::Ciphertext(c) = rec else {
            panic!()
        };
        assert_eq!(c.epoch_bits, u8::try_from(epoch & 3).unwrap());
        assert_eq!(c.connection_id.unwrap_or(&[]), cid);
        assert_eq!(c.sequence_16, seq16);
        assert_eq!(c.length_field.is_some(), length);
        assert_eq!(c.encrypted_sequence.len(), if seq16 { 2 } else { 1 });
        assert_eq!(c.body.len(), 3 + 1 + 16);
        if let Some(l) = c.length_field {
            assert_eq!(usize::from(l), c.body.len());
        }
        // A header whose C bit disagrees with the negotiated connection ID does not parse.
        if cid.is_empty() {
            assert!(parse_record(b, 1).is_err());
        } else {
            assert!(parse_record(b, 0).is_err());
        }
    }

    // 4-8a: 8-bit and 16-bit sequence numbers mix on one connection.
    let (mut s, mut r) = pair(3);
    let mut d = Datagram::new();
    for (i, seq16) in [true, false, false, true, false].into_iter().enumerate() {
        let opts = SealOptions {
            sequence_16: seq16,
            ..SealOptions::default()
        };
        let data = [u8::try_from(i).unwrap()];
        s.write(3, ContentType13::ApplicationData, &data, opts, &mut d)
            .unwrap();
    }
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(out.discarded, []);
    let got: Vec<(u64, Vec<u8>)> = out
        .records
        .iter()
        .map(|x| (x.sequence, x.data.clone()))
        .collect();
    let want: Vec<(u64, Vec<u8>)> = (0u8..5).map(|i| (u64::from(i), vec![i])).collect();
    assert_eq!(got, want);

    // 4-12a, 4-12b: a record without a length takes the rest of the datagram; only the last record may omit it.
    let (mut s, mut r) = pair(3);
    let mut d = Datagram::new();
    for t in [&b"one"[..], b"two"] {
        s.write(
            3,
            ContentType13::Handshake,
            t,
            SealOptions::default(),
            &mut d,
        )
        .unwrap();
    }
    let last = SealOptions {
        omit_length: true,
        ..SealOptions::default()
    };
    s.write(3, ContentType13::Handshake, b"three", last, &mut d)
        .unwrap();
    let n = d.len();
    let seq_before = s.next_sequence(3);
    assert!(
        s.write(
            3,
            ContentType13::Handshake,
            b"four",
            SealOptions::default(),
            &mut d
        )
        .is_err(),
        "nothing may follow a record without a length"
    );
    assert!(
        s.write(3, ContentType13::Handshake, b"four", last, &mut d)
            .is_err()
    );
    assert!(
        s.write_plaintext(ContentType13::Handshake, b"x", false, &mut d)
            .is_err()
    );
    assert_eq!(
        (d.len(), s.next_sequence(3)),
        (n, seq_before),
        "a refusal appends nothing and uses no number"
    );
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(out.discarded, []);
    let texts: Vec<&[u8]> = out.records.iter().map(|x| x.data.as_slice()).collect();
    assert_eq!(texts, [&b"one"[..], b"two", b"three"]);
    let recs: Vec<_> = split_datagram(d.as_bytes(), 0)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(recs.len(), 3);
    let Record13::Ciphertext(c2) = recs[2] else {
        panic!()
    };
    assert_eq!((c2.length_field, c2.body.len()), (None, 5 + 1 + 16));

    // The connection ID hook (RFC 9147 section 4 paragraph 13; its negotiation is the Connection ID row): a record whose
    // connection ID is not the association's discards the rest of the datagram, even when it would authenticate.
    let secret = secret_for(Tls13Suite::Aes128GcmSha256);
    let aes = Tls13Suite::Aes128GcmSha256;
    let mut ours = Dtls13Sender::new();
    ours.set_connection_id(&[1, 2]).unwrap();
    ours.install_epoch(3, aes, &secret).unwrap();
    let mut other = Dtls13Sender::new();
    other.set_connection_id(&[9, 9]).unwrap();
    other.install_epoch(3, aes, &secret).unwrap();
    let mut d = Datagram::new();
    let opts = SealOptions::default();
    ours.write(3, ContentType13::Handshake, b"x", opts, &mut d)
        .unwrap();
    other
        .write(3, ContentType13::Handshake, b"x", opts, &mut d)
        .unwrap();
    ours.write(3, ContentType13::Handshake, b"x", opts, &mut d)
        .unwrap();
    let mut r = Dtls13Receiver::new();
    r.set_connection_id(&[1, 2]).unwrap();
    r.install_epoch(3, aes, &secret).unwrap();
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(accepted(&out), 1);
    assert_eq!(out.discarded, [Discard13::ConnectionId]);

    // 4.3-2a, 4.3-2b: the first octet of the datagram begins a record and no record spans datagrams. Every truncation
    // of a three-record datagram yields the whole records before the cut, then one error, never a panic and never a
    // record that reaches beyond the datagram.
    let (mut s, _) = pair(3);
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"abcdef", false, &mut d)
        .unwrap();
    s.write(
        3,
        ContentType13::Handshake,
        b"ghij",
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    s.write(
        3,
        ContentType13::Ack,
        b"klm",
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    let whole = d.as_bytes();
    let mut ends = Vec::new();
    let mut at = 0;
    while at < whole.len() {
        at += parse_record(&whole[at..], 0).unwrap().1;
        ends.push(at);
    }
    assert_eq!((ends.len(), at), (3, whole.len()));
    for cut in 0..whole.len() {
        let items: Vec<_> = split_datagram(&whole[..cut], 0).collect();
        let ok = items.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, ends.iter().filter(|&&e| e <= cut).count(), "cut {cut}");
        let errors = items.len() - ok;
        assert_eq!(
            errors,
            usize::from(cut != 0 && !ends.contains(&cut)),
            "cut {cut}"
        );
        if let Some(Err(_)) = items.last() {
            assert_eq!(
                items.iter().rposition(Result::is_ok),
                items.len().checked_sub(2)
            );
        }
    }
    // Plaintext records keep their own epoch 0 counter next to the protected epochs.
    let (mut s, _) = pair(3);
    let mut d = Datagram::new();
    for t in [b"a", b"b"] {
        s.write_plaintext(ContentType13::Handshake, t, false, &mut d)
            .unwrap();
    }
    assert_eq!((s.next_sequence(0), s.next_sequence(3)), (Some(2), Some(0)));
}

#[test]
fn datagram_demultiplexing_by_first_octet() {
    // RFC 9147 section 4.1 and Figure 5, written out value by value (not from the table the code uses).
    for b in 0..=255u8 {
        let got = classify_first_octet(b);
        let want = match b {
            21 => FirstOctet::Plaintext(ContentType13::Alert),
            22 => FirstOctet::Plaintext(ContentType13::Handshake),
            26 => FirstOctet::Plaintext(ContentType13::Ack),
            20 | 23 | 24 | 25 => FirstOctet::Legacy(b),
            32..=63 => FirstOctet::Ciphertext,
            _ => FirstOctet::Reject,
        };
        assert_eq!(got, want, "first octet {b}");
        // The top three bits 001 are the whole test of a ciphertext.
        assert_eq!(matches!(got, FirstOctet::Ciphertext), (b >> 5) == 1);
    }
    // What the receiver does with each first octet in front of a plausible body: 21, 22, 26 and 001xxxxx are
    // processed as records; every other value is a record that failed deprotection (discarded, nothing accepted), and
    // the rest of the datagram is dropped with it.
    let o = oracle('A');
    let genuine = seal_oracle(o);
    let (mut s, _) = pair(3);
    let mut plain = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"hello", false, &mut plain)
        .unwrap();
    for b in 0..=255u8 {
        let mut wire = plain.as_bytes().to_vec();
        wire[0] = b;
        wire.extend_from_slice(&genuine);
        let mut r = receiver_for(o);
        let out = catch_unwind(AssertUnwindSafe(|| r.open_datagram(&wire))).expect("no panic");
        match classify_first_octet(b) {
            FirstOctet::Plaintext(ct) => {
                assert_eq!(out.records[0].content_type, ct, "{b}");
                assert_eq!(out.records.len(), 2, "{b}: the record behind it opens");
            }
            FirstOctet::Ciphertext => {
                // A plaintext body read as a unified header: whatever it is, it is not accepted as the plaintext.
                assert!(out.records.iter().all(|x| x.protected), "{b}");
            }
            FirstOctet::Legacy(_) | FirstOctet::Reject => {
                assert_eq!(out.records.len(), 0, "{b}");
                assert_eq!(out.discarded, [Discard13::UnknownRecordType], "{b}");
            }
        }
    }
    // A reject in the middle of a datagram drops the rest.
    let mut wire = plain.as_bytes().to_vec();
    wire.push(0x00);
    wire.extend_from_slice(&genuine);
    let out = receiver_for(o).open_datagram(&wire);
    assert_eq!(accepted(&out), 1);
    assert_eq!(out.discarded, [Discard13::UnknownRecordType]);
    // DTLS 1.2 records (20, 23, 24 and 25 with a CID) are told apart from DTLS 1.3 ciphertexts on the same port.
    assert_eq!(classify_first_octet(25), FirstOctet::Legacy(25));
    assert_eq!(classify_first_octet(0x2f), FirstOctet::Ciphertext);
}

#[test]
fn epoch_counter_and_record_number_reconstruction() {
    // 4.2.1 / 6.1: the epoch the low two bits name, given the newest epoch with keys.
    let table: &[(u8, u64, Option<u64>)] = &[
        (3, 3, Some(3)),
        (2, 3, Some(2)),
        (3, 2, None),
        (0, 4, Some(4)),
        (0, 5, Some(4)),
        (3, 4, Some(3)),
        (3, 6, Some(3)),
        (3, 7, Some(7)),
        (1, 1, Some(1)),
        (0, 0, Some(0)),
        (3, 0, None),
        (2, u64::MAX, Some(u64::MAX - 1)),
        (3, u64::MAX, Some(u64::MAX)),
        (0, u64::MAX, Some(u64::MAX - 3)),
        (7, 3, Some(3)),
    ];
    for &(bits, newest, want) in table {
        assert_eq!(
            reconstruct_epoch(bits, newest),
            want,
            "bits {bits} newest {newest}"
        );
    }
    // Brute force: the answer is the newest epoch not above `newest` with those low bits.
    for newest in 0u64..40 {
        for bits in 0u8..4 {
            let want = (0..=newest).rev().find(|e| e & 3 == u64::from(bits));
            assert_eq!(reconstruct_epoch(bits, newest), want);
        }
    }

    // 4.2.2: the sequence number closest to one above the highest deprotected one.
    for (sequence_16, window) in [(false, 256u64), (true, 65_536)] {
        let half = window / 2;
        let highs = [
            None,
            Some(0),
            Some(1),
            Some(100),
            Some(255),
            Some(256),
            Some(65_535),
            Some(65_536),
            Some(200),
            Some(300),
            Some(40_000),
            Some(100_000),
            Some(1 << 40),
            Some((1 << 48) + 77),
        ];
        for highest in highs {
            let expected: u64 = highest.map_or(0, |h: u64| h + 1);
            let h = i64::try_from(half).unwrap();
            for delta in -h + 1..h {
                let Some(t) = expected.checked_add_signed(delta) else {
                    continue;
                };
                let wire = u16::try_from(t & (window - 1)).unwrap();
                assert_eq!(
                    reconstruct_sequence(wire, sequence_16, highest),
                    Some(t),
                    "highest {highest:?} true {t} 16-bit {sequence_16}"
                );
            }
            // Exactly half a window away: the RFC does not say; the higher one wins on both sides.
            let up = expected + half;
            let wire = u16::try_from(up & (window - 1)).unwrap();
            assert_eq!(reconstruct_sequence(wire, sequence_16, highest), Some(up));
            if let Some(down) = expected.checked_sub(half) {
                let wire = u16::try_from(down & (window - 1)).unwrap();
                assert_eq!(
                    reconstruct_sequence(wire, sequence_16, highest),
                    Some(down + window)
                );
            }
        }
    }
    // Spot values that can be checked by hand.
    assert_eq!(reconstruct_sequence(0x05, false, Some(0xFE)), Some(0x105));
    assert_eq!(reconstruct_sequence(0xFE, false, Some(0x103)), Some(0xFE));
    assert_eq!(reconstruct_sequence(0xFFFA, true, None), Some(0xFFFA));
    assert_eq!(
        reconstruct_sequence(0x0003, true, Some(0xFFFE)),
        Some(0x1_0003)
    );
    assert_eq!(
        reconstruct_sequence(0xFFFF, true, Some(0x1_0001)),
        Some(0xFFFF)
    );
    assert_eq!(reconstruct_sequence(0, false, Some(u64::MAX)), None);

    // End to end with a sender and a receiver: 8-bit numbers across the wrap at 256, with light reordering, and
    // 16-bit numbers across 65536.
    for (seq16, start, count) in [(false, 0u64, 700u64), (true, 65_000, 1_500)] {
        let (mut s, mut r) = pair(3);
        s.fast_forward_sequence(3, start).unwrap();
        let opts = SealOptions {
            sequence_16: seq16,
            ..SealOptions::default()
        };
        let mut wire = Vec::new();
        for i in 0..count {
            let mut d = Datagram::new();
            s.write(
                3,
                ContentType13::ApplicationData,
                &i.to_be_bytes(),
                opts,
                &mut d,
            )
            .unwrap();
            wire.push(d.into_vec());
        }
        // Swap neighbours now and then: the receiver is only a few numbers off the highest one.
        for i in (0..wire.len() - 1).step_by(7) {
            wire.swap(i, i + 1);
        }
        let mut seen = std::collections::BTreeSet::new();
        for w in &wire {
            let out = r.open_datagram(w);
            assert_eq!(out.discarded, [], "{start}");
            let rec = &out.records[0];
            let i = u64::from_be_bytes(rec.data.clone().try_into().unwrap());
            assert_eq!(rec.sequence, start + i, "the full number is rebuilt");
            seen.insert(rec.sequence);
        }
        assert_eq!(seen.len(), usize::try_from(count).unwrap());
        assert_eq!(r.window(3).unwrap().highest(), Some(start + count - 1));
    }

    // 4-2: a plaintext record is never sent with a sequence number above 2^48-1.
    assert_eq!(MAX_PLAINTEXT_SEQUENCE, 0xFFFF_FFFF_FFFF);
    let mut s = Dtls13Sender::new();
    s.fast_forward_sequence(0, MAX_PLAINTEXT_SEQUENCE).unwrap();
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"last", false, &mut d)
        .unwrap();
    assert_eq!(&d.as_bytes()[5..11], &[0xFF; 6]);
    let n = d.len();
    assert!(matches!(
        s.write_plaintext(ContentType13::Handshake, b"wrap", false, &mut d),
        Err(Error::TooLong(_))
    ));
    assert_eq!(d.len(), n);
    let out = Dtls13Receiver::new().open_datagram(d.as_bytes());
    assert_eq!(out.records[0].sequence, MAX_PLAINTEXT_SEQUENCE);

    // 4.2.1-4: the sequence number of a protected epoch never wraps; at its last value the sender stops.
    let (mut s, _) = pair_suite(3, Tls13Suite::ChaCha20Poly1305Sha256);
    s.fast_forward_sequence(3, u64::MAX - 1).unwrap();
    let mut d = Datagram::new();
    let opts = SealOptions::default();
    s.write(3, ContentType13::ApplicationData, b"x", opts, &mut d)
        .unwrap();
    let n = d.len();
    assert!(matches!(
        s.write(3, ContentType13::ApplicationData, b"y", opts, &mut d),
        Err(Error::TooLong(_))
    ));
    assert_eq!((d.len(), s.next_sequence(3)), (n, Some(u64::MAX)));

    // 4.2.1-5, 6.1-5: the epoch never wraps; a sender never goes past 2^48-1, a receiver never enforces that but
    // cannot wrap either.
    assert_eq!(MAX_SENDER_EPOCH, (1 << 48) - 1);
    let aes = Tls13Suite::Aes128GcmSha256;
    let secret = [9u8; 32];
    let mut s = Dtls13Sender::new();
    assert_eq!(s.next_epoch().unwrap(), 1);
    s.install_epoch(MAX_SENDER_EPOCH, aes, &secret).unwrap();
    assert!(matches!(s.next_epoch(), Err(Error::TooLong(_))));
    assert!(s.install_epoch(MAX_SENDER_EPOCH + 1, aes, &secret).is_err());
    assert!(s.install_epoch(MAX_SENDER_EPOCH, aes, &secret).is_err());
    let mut r = Dtls13Receiver::new();
    r.install_epoch(MAX_SENDER_EPOCH + 1, aes, &secret).unwrap();
    r.install_epoch(u64::MAX, aes, &secret).unwrap();
    assert!(matches!(r.next_epoch(), Err(Error::TooLong(_))));
    assert!(r.install_epoch(u64::MAX, aes, &secret).is_err());
    assert!(r.install_epoch(0, aes, &secret).is_err());
    // An epoch beyond 2^16 still names its key by its low two bits and a record sent in it opens.
    let mut s = Dtls13Sender::new();
    let mut r = Dtls13Receiver::new();
    for e in [3u64, 4, 70_001] {
        let sec = [u8::try_from(e % 251).unwrap(); 32];
        s.install_epoch(e, aes, &sec).unwrap();
        r.install_epoch(e, aes, &sec).unwrap();
        let w = one(&mut s, e, ContentType13::ApplicationData, b"epoch");
        let out = r.open_datagram(&w);
        assert_eq!(
            (out.records[0].epoch, out.records[0].data.as_slice()),
            (e, &b"epoch"[..])
        );
    }

    // 4.2.1-1a/1b, 4.2.2-3, 6.1-4: epochs below the newest. Records of a past epoch open while its keys are kept
    // (reordering across a key change), are discarded as failed deprotection once the keys are retired, and a record
    // of an epoch with no cipher state (not installed, never installed) is a failed deprotection.
    let secret3 = [3u8; 32];
    let secret4 = [4u8; 32];
    let mut s3 = Dtls13Sender::new();
    s3.install_epoch(3, aes, &secret3).unwrap();
    let mut s4 = Dtls13Sender::new();
    s4.install_epoch(4, aes, &secret4).unwrap();
    let old = one(&mut s3, 3, ContentType13::ApplicationData, b"old");
    let new = one(&mut s4, 4, ContentType13::ApplicationData, b"new");
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, aes, &secret3).unwrap();
    assert_eq!(
        r.open_datagram(&new).discarded,
        [Discard13::NoCipherState],
        "epoch 4 is not installed yet"
    );
    r.install_epoch(4, aes, &secret4).unwrap();
    assert_eq!(r.current_epoch(), 4);
    assert_eq!(accepted(&r.open_datagram(&new)), 1);
    let out = r.open_datagram(&old);
    assert_eq!(
        out.records[0].epoch, 3,
        "the older epoch is still taken while its keys are kept"
    );
    let old2 = one(&mut s3, 3, ContentType13::ApplicationData, b"old2");
    r.retire_epochs_before(4);
    assert_eq!(r.open_datagram(&old2).discarded, [Discard13::NoCipherState]);
    r.retire_epochs_before(99);
    assert_eq!(r.current_epoch(), 4, "the newest epoch is never retired");
    // The record names epoch 4 by its bits (0); the other three values name epochs 1, 2 and 3, which have no keys
    // (3 was retired), so each is a failed deprotection.
    assert_eq!(new[0] & 3, 0);
    for bits in 1..4u8 {
        let mut other = new.clone();
        other[0] = (other[0] & !3) | bits;
        assert_eq!(
            r.open_datagram(&other).discarded,
            [Discard13::NoCipherState],
            "{bits}"
        );
    }
    // Keys are separate per epoch: a record of epoch 3 does not open under epoch 7's keys when the low bits collide.
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, aes, &secret3).unwrap();
    let w3 = one(&mut s, 3, ContentType13::ApplicationData, b"x");
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, aes, &secret3).unwrap();
    r.install_epoch(7, aes, &secret4).unwrap();
    assert_eq!(
        r.open_datagram(&w3).discarded,
        [Discard13::AuthenticationFailed],
        "the most recent epoch with the same bits is tried"
    );

    // 4.2.1-2a: records of an epoch not yet installed are discarded (the engine may buffer and retry).
    let (mut s, _) = pair(3);
    let early = one(&mut s, 3, ContentType13::ApplicationData, b"early");
    let mut r = Dtls13Receiver::new();
    assert_eq!(
        r.open_datagram(&early).discarded,
        [Discard13::NoCipherState]
    );
    r.install_epoch(2, aes, &[1; 32]).unwrap();
    assert_eq!(
        r.open_datagram(&early).discarded,
        [Discard13::NoCipherState],
        "bits 3 name no epoch up to 2"
    );

    // Epochs may skip (epoch 1 without early data) and must increase; each restarts its sequence number at zero
    // (RFC 9147 section 4.2 paragraph 1).
    let mut s = Dtls13Sender::new();
    s.install_epoch(2, aes, &[1; 32]).unwrap();
    s.install_epoch(3, aes, &[2; 32]).unwrap();
    assert!(s.install_epoch(3, aes, &[2; 32]).is_err());
    assert!(s.install_epoch(2, aes, &[2; 32]).is_err());
    assert!(
        s.install_epoch(9, aes, &[2; 31]).is_err(),
        "a secret of the wrong length"
    );
    one(&mut s, 2, ContentType13::Handshake, b"a");
    one(&mut s, 2, ContentType13::Handshake, b"b");
    assert_eq!((s.next_sequence(2), s.next_sequence(3)), (Some(2), Some(0)));
    one(&mut s, 3, ContentType13::Handshake, b"c");
    assert_eq!((s.next_sequence(2), s.next_sequence(3)), (Some(2), Some(1)));
}

#[test]
fn record_number_encryption_with_aes_and_chacha20() {
    // The independent computation: keys and masks derived outside the crate, the record assembled by hand.
    for o in ORACLES {
        // The crate's HKDF with the dtls13 prefix gives the key, the IV and the sn_key the script derived.
        let secret = unhex(o.secret);
        let mut key = vec![0u8; unhex(o.key).len()];
        let mut iv = [0u8; 12];
        let mut sn = vec![0u8; key.len()];
        let derive = |label: &[u8], out: &mut [u8]| {
            if o.suite == "aes256" {
                expand_label_with_prefix::<Sha384>(&secret, DTLS13_PREFIX, label, &[], out)
            } else {
                expand_label_with_prefix::<Sha256>(&secret, DTLS13_PREFIX, label, &[], out)
            }
            .unwrap();
        };
        derive(b"key", &mut key);
        derive(b"iv", &mut iv);
        derive(b"sn", &mut sn);
        assert_eq!(hex(&key), o.key, "{}", o.name);
        assert_eq!(hex(&iv), o.iv, "{}", o.name);
        assert_eq!(hex(&sn), o.sn_key, "{}", o.name);
        // The oracle is self-consistent: nonce = iv xor padded sequence number, the sequence number octets on the wire
        // are the plain ones xor the leading mask octets, the additional data is the header before encryption.
        let mut nonce = unhex(o.iv);
        for (b, s) in nonce[4..].iter_mut().zip(o.seq.to_be_bytes()) {
            *b ^= s;
        }
        assert_eq!(hex(&nonce), o.nonce, "{}", o.name);
        let record = unhex(o.record);
        let aad = unhex(o.aad);
        let at = 1 + unhex(o.cid).len();
        let mask = unhex(o.mask);
        for i in 0..if o.seq16 { 2 } else { 1 } {
            assert_eq!(
                record[at + i] ^ mask[i],
                aad[at + i],
                "{} sequence octet {i}",
                o.name
            );
        }
    }
    // The crate produces the record octet for octet (encrypted sequence number included) ...
    for o in valid_oracles() {
        assert_eq!(hex(&seal_oracle(o)), o.record, "{}", o.name);
    }
    // ... and reads it back.
    for o in valid_oracles() {
        let out = receiver_for(o).open_datagram(&unhex(o.record));
        assert_eq!(out.discarded, [], "{}", o.name);
        let r = &out.records[0];
        assert_eq!(
            (
                r.epoch,
                r.sequence,
                r.content_type,
                hex(&r.data),
                r.protected
            ),
            (o.epoch, o.seq, content_type(o), o.content.to_string(), true),
            "{}",
            o.name
        );
    }

    // 4.2.3-10a: fewer than 16 octets of ciphertext cannot be sampled and fail deprotection; 16 reach authentication.
    let o = oracle('A');
    for len in [0usize, 1, 8, 15] {
        let mut wire = vec![0x2f, 0x35, 0xfb, 0x00, u8::try_from(len).unwrap()];
        wire.extend(std::iter::repeat_n(0xAB, len));
        let out = receiver_for(o).open_datagram(&wire);
        assert_eq!(out.discarded, [Discard13::TooShort], "{len}");
        assert_eq!(out.records.len(), 0);
    }
    let mut wire = vec![0x2f, 0x35, 0xfb, 0x00, 16];
    wire.extend(std::iter::repeat_n(0xAB, 16));
    assert_eq!(
        receiver_for(o).open_datagram(&wire).discarded,
        [Discard13::AuthenticationFailed]
    );
    // The same for a record without a length field (the body is the rest of the datagram).
    let wire = [0x2b, 0x35, 0xfb, 1, 2, 3];
    assert_eq!(
        receiver_for(o).open_datagram(&wire).discarded,
        [Discard13::TooShort]
    );
    // The sender never makes one: the shortest record it writes holds 16 octets of ciphertext, and the padding rule
    // adds nothing for a 16-octet tag and makes up the difference for a short one (TLS_AES_128_CCM_8_SHA256 is not built).
    let (mut s, _) = pair(3);
    let w = one(&mut s, 3, ContentType13::ApplicationData, b"");
    assert_eq!(w.len(), 1 + 2 + 2 + 1 + 16);
    assert!(w.len() - 5 >= MIN_CIPHERTEXT_LEN);
    assert_eq!(MIN_CIPHERTEXT_LEN, 16);
    // 4.2.3-10b.
    assert_eq!(required_padding(1, 16), 0);
    assert_eq!(required_padding(0, 16), 0);
    assert_eq!(required_padding(1, 8), 7);
    assert_eq!(required_padding(8, 8), 0);
    assert_eq!(required_padding(9, 8), 0);
    assert_eq!(required_padding(0, 0), 16);
    assert_eq!(required_padding(15, 0), 1);
    assert_eq!(required_padding(16, 0), 0);

    // The mask hides the sequence number: the numbers 0 and 1 are not on the wire, and a change inside the sampled
    // first 16 octets of the ciphertext changes the mask, so the number decrypts to another value and the record fails.
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, Tls13Suite::Aes128GcmSha256, &[7; 32])
        .unwrap();
    let a = one(&mut s, 3, ContentType13::ApplicationData, b"a");
    let b = one(&mut s, 3, ContentType13::ApplicationData, b"b");
    assert_ne!(&a[1..3], &[0, 0]);
    assert_ne!(&b[1..3], &[0, 1]);
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, Tls13Suite::Aes128GcmSha256, &[7; 32])
        .unwrap();
    let mut c = a.clone();
    c[5] ^= 1;
    assert_eq!(
        r.open_datagram(&c).discarded,
        [Discard13::AuthenticationFailed]
    );
    assert_eq!(accepted(&r.open_datagram(&a)), 1);
}

#[test]
fn ciphertext_protection_with_the_header_as_additional_data() {
    // Round trips through the three suites with padding, 8- and 16-bit numbers, with and without the length and the CID.
    for suite in [
        Tls13Suite::Aes128GcmSha256,
        Tls13Suite::Aes256GcmSha384,
        Tls13Suite::ChaCha20Poly1305Sha256,
    ] {
        for (cid, seq16, omit, padding) in [
            (&b""[..], true, false, 0usize),
            (b"", false, true, 5),
            (b"\x01\x02\x03\x04", true, false, 100),
            (b"\xff", false, false, 0),
        ] {
            let secret = secret_for(suite);
            let mut s = Dtls13Sender::new();
            s.set_connection_id(cid).unwrap();
            s.install_epoch(5, suite, &secret).unwrap();
            let mut r = Dtls13Receiver::new();
            r.set_connection_id(cid).unwrap();
            r.install_epoch(5, suite, &secret).unwrap();
            let items: [(ContentType13, &[u8]); 5] = [
                (ContentType13::Handshake, b"finished"),
                (ContentType13::ApplicationData, b""),
                (ContentType13::Ack, b"\x00\x00"),
                (ContentType13::Alert, b"\x02\x0a"),
                (ContentType13::ApplicationData, &[0u8; 300]),
            ];
            for (i, (ct, data)) in items.into_iter().enumerate() {
                let mut d = Datagram::new();
                let opts = SealOptions {
                    sequence_16: seq16,
                    omit_length: omit,
                    padding,
                };
                s.write(5, ct, data, opts, &mut d).unwrap();
                let out = r.open_datagram(d.as_bytes());
                assert_eq!(out.discarded, [], "{suite:?} {i}");
                let rec = &out.records[0];
                assert_eq!(
                    (
                        rec.epoch,
                        rec.sequence,
                        rec.content_type,
                        rec.data.as_slice()
                    ),
                    (5, u64::try_from(i).unwrap(), ct, data)
                );
                let header = 1 + cid.len() + if seq16 { 2 } else { 1 } + if omit { 0 } else { 2 };
                assert_eq!(d.len(), header + data.len() + 1 + padding + 16);
            }
        }
    }

    // The header is the additional data: every bit of every octet of a known-answer record is covered (the encrypted
    // sequence number octets through the mask: a change decrypts to another number, so another nonce and other
    // additional data). No single-bit change of a whole record opens.
    for o in valid_oracles() {
        let wire = unhex(o.record);
        for bit in 0..wire.len() * 8 {
            let mut w = wire.clone();
            w[bit / 8] ^= 1 << (bit % 8);
            let out = receiver_for(o).open_datagram(&w);
            assert!(out.records.is_empty(), "{} bit {bit}", o.name);
        }
    }

    // The nonce has no epoch in it (RFC 9147 section 4 paragraph 16, erratum 8141): two epochs with the same secret and
    // the same low epoch bits give the same record octets for the same sequence number. Other secrets do not.
    let aes = Tls13Suite::Aes128GcmSha256;
    let secret = [0x11u8; 32];
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, aes, &secret).unwrap();
    s.install_epoch(7, aes, &secret).unwrap();
    let a = one(&mut s, 3, ContentType13::Handshake, b"same");
    let b = one(&mut s, 7, ContentType13::Handshake, b"same");
    assert_eq!(a, b);
    let mut s2 = Dtls13Sender::new();
    s2.install_epoch(3, aes, &[0x12; 32]).unwrap();
    assert_ne!(a, one(&mut s2, 3, ContentType13::Handshake, b"same"));
    // Successive records under one key differ (the sequence number is in the nonce).
    let c = one(&mut s, 3, ContentType13::Handshake, b"same");
    assert_ne!(a[5..], c[5..]);

    // The inner plaintext: the type comes after the content, zero padding after it (RFC 9846 section 5.4). A record
    // whose inner plaintext is all zero, has a type that is not a DTLS 1.3 one, or is an empty handshake or alert,
    // authenticates and is discarded all the same (known answers D, E, F from the independent computation).
    for letter in ['D', 'E', 'F'] {
        let o = oracle(letter);
        let mut r = receiver_for(o);
        let out = r.open_datagram(&unhex(o.record));
        assert!(out.records.is_empty(), "{}", o.name);
        assert_eq!(out.discarded, [Discard13::BadInnerPlaintext], "{}", o.name);
        // The record authenticated, so it counts: the window moved and a copy is a replay, not a forgery.
        assert_eq!(r.window(3).unwrap().highest(), Some(0));
        assert_eq!(r.forgery_count(3), Some(0));
    }
    // The padded known answer A reads back without its zeros.
    let o = oracle('A');
    assert_eq!(o.padding, 3);
    assert_eq!(
        receiver_for(o).open_datagram(&unhex(o.record)).records[0].data,
        b"hello dtls13"
    );

    // Limits: 2^14 octets of content, an inner plaintext of at most 2^14 + 1, a ciphertext of at most 2^14 + 256.
    let (mut s, mut r) = pair(3);
    let max = vec![0x5Au8; 1 << 14];
    let mut d = Datagram::new();
    let opts = SealOptions::default();
    s.write(3, ContentType13::ApplicationData, &max, opts, &mut d)
        .unwrap();
    let out = r.open_datagram(d.as_bytes());
    assert_eq!(out.records[0].data.len(), 1 << 14);
    let mut d = Datagram::new();
    let over = vec![0u8; (1 << 14) + 1];
    assert!(matches!(
        s.write(3, ContentType13::ApplicationData, &over, opts, &mut d),
        Err(Error::TooLong(_))
    ));
    let padded = SealOptions { padding: 1, ..opts };
    assert!(matches!(
        s.write(3, ContentType13::ApplicationData, &max, padded, &mut d),
        Err(Error::TooLong(_))
    ));
    let padded = SealOptions {
        padding: (1 << 14) - 100,
        ..opts
    };
    s.write(
        3,
        ContentType13::ApplicationData,
        &max[..100],
        padded,
        &mut d,
    )
    .unwrap();
    assert_eq!(accepted(&r.open_datagram(d.as_bytes())), 1);
    assert_eq!(s.next_sequence(3), Some(2), "a refusal uses no number");
    // A ciphertext over 2^14 + 256 is refused before any decryption.
    let mut wire = vec![0x2f, 0x00, 0x00];
    wire.extend_from_slice(&u16::try_from((1 << 14) + 257).unwrap().to_be_bytes());
    wire.extend(std::iter::repeat_n(0u8, (1 << 14) + 257));
    assert_eq!(r.open_datagram(&wire).discarded, [Discard13::Overflow]);
    assert_eq!(r.forgery_count(3), Some(0));
    // Empty handshake and alert content is never sent; empty application data is.
    for ct in [ContentType13::Handshake, ContentType13::Alert] {
        assert!(matches!(
            s.write(3, ct, b"", opts, &mut Datagram::new()),
            Err(Error::Invalid(_))
        ));
    }
    // An epoch without keys (0, or never installed) cannot seal.
    for e in [0, 9] {
        assert!(
            s.write(
                e,
                ContentType13::Handshake,
                b"x",
                opts,
                &mut Datagram::new()
            )
            .is_err()
        );
    }

    // Secrets stay out of Debug output (the key types and the received content redact themselves).
    let o = oracle('A');
    let out = receiver_for(o).open_datagram(&unhex(o.record));
    let shown = format!("{:?} {s:?} {r:?}", out.records[0]);
    assert!(
        shown.contains("data_len") && !shown.contains("104") && !shown.contains("hello"),
        "{shown}"
    );
}

#[test]
fn per_epoch_replay_windows_and_invalid_record_handling() {
    let (mut s, mut r) = pair(3);
    let recs: Vec<Vec<u8>> = (0u8..8)
        .map(|i| one(&mut s, 3, ContentType13::ApplicationData, &[i]))
        .collect();
    // 4.5.1-1/2a: a duplicate of any record number received in the epoch is refused; counters start at zero.
    assert_eq!(r.window(3).unwrap().highest(), None);
    for i in [0usize, 3, 1, 2] {
        assert_eq!(accepted(&r.open_datagram(&recs[i])), 1, "{i}");
    }
    for i in [0usize, 3, 1, 2] {
        assert_eq!(
            r.open_datagram(&recs[i]).discarded,
            [Discard13::Replay],
            "{i}"
        );
    }
    assert_eq!(r.window(3).unwrap().highest(), Some(3));
    assert_eq!(accepted(&r.open_datagram(&recs[7])), 1);
    assert_eq!(
        accepted(&r.open_datagram(&recs[5])),
        1,
        "inside the window and new"
    );
    assert_eq!(r.open_datagram(&recs[5]).discarded, [Discard13::Replay]);

    // 4.5.1-2b, 4.5.1-5: the duplicate check follows deprotection and the window moves only for an authenticated
    // record. A damaged copy of a record already received is a failed authentication, not a replay (so the discard
    // reveals nothing about which numbers were seen), and it leaves the window where it was.
    assert_eq!(
        r.open_datagram(&damaged(&recs[3])).discarded,
        [Discard13::AuthenticationFailed]
    );
    assert_eq!(r.forgery_count(3), Some(1));
    // A forged record far to the right does not move the window either.
    let secret = secret_for(Tls13Suite::Aes128GcmSha256);
    let mut far_tx = Dtls13Sender::new();
    far_tx
        .install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    far_tx.fast_forward_sequence(3, 5_000).unwrap();
    let far = one(&mut far_tx, 3, ContentType13::ApplicationData, b"far");
    assert_eq!(
        r.open_datagram(&damaged(&far)).discarded,
        [Discard13::AuthenticationFailed]
    );
    assert_eq!(r.window(3).unwrap().highest(), Some(7));
    // An authentic record at 80 moves it; then 16 is left of the window of 64 and 17 is its first place.
    let mut tx = Dtls13Sender::new();
    tx.install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    tx.fast_forward_sequence(3, 16).unwrap();
    let too_old = one(&mut tx, 3, ContentType13::ApplicationData, b"16");
    let edge = one(&mut tx, 3, ContentType13::ApplicationData, b"17");
    tx.fast_forward_sequence(3, 80).unwrap();
    let moved = one(&mut tx, 3, ContentType13::ApplicationData, b"80");
    assert_eq!(accepted(&r.open_datagram(&moved)), 1);
    assert_eq!(r.window(3).unwrap().highest(), Some(80));
    assert_eq!(r.open_datagram(&too_old).discarded, [Discard13::TooOld]);
    assert_eq!(accepted(&r.open_datagram(&edge)), 1);
    // 4.5.1-3: a larger window takes more reordering; the size is checked (a local matter, 64 to 65536 here).
    assert!(Dtls13Receiver::with_window_size(63).is_err());
    assert!(Dtls13Receiver::with_window_size(65_537).is_err());
    let mut big = Dtls13Receiver::with_window_size(1_024).unwrap();
    big.install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    assert_eq!(big.window(3).unwrap().size(), 1_024);
    let mut tx = Dtls13Sender::new();
    tx.install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    let w: Vec<Vec<u8>> = (0..600)
        .map(|_| one(&mut tx, 3, ContentType13::ApplicationData, b"w"))
        .collect();
    assert_eq!(accepted(&big.open_datagram(&w[599])), 1);
    assert_eq!(
        accepted(&big.open_datagram(&w[100])),
        1,
        "500 behind is inside a window of 1024"
    );
    let mut small = Dtls13Receiver::new();
    small
        .install_epoch(3, Tls13Suite::Aes128GcmSha256, &secret)
        .unwrap();
    assert_eq!(accepted(&small.open_datagram(&w[599])), 1);
    assert_eq!(small.open_datagram(&w[100]).discarded, [Discard13::TooOld]);
    assert_eq!(small.window(3).unwrap().size(), 64, "the default");

    // One window per epoch: the same sequence number in two epochs is two different records.
    let mut tx = Dtls13Sender::new();
    let mut rx = Dtls13Receiver::new();
    for (e, sec) in [(3u64, [3u8; 32]), (4, [4; 32])] {
        tx.install_epoch(e, Tls13Suite::Aes128GcmSha256, &sec)
            .unwrap();
        rx.install_epoch(e, Tls13Suite::Aes128GcmSha256, &sec)
            .unwrap();
    }
    let a = one(&mut tx, 3, ContentType13::ApplicationData, b"e3");
    let b = one(&mut tx, 4, ContentType13::ApplicationData, b"e4");
    assert_eq!(accepted(&rx.open_datagram(&b)), 1);
    assert_eq!(
        accepted(&rx.open_datagram(&a)),
        1,
        "sequence number 0 of epoch 3 is not a duplicate of epoch 4's"
    );
    assert_eq!(rx.open_datagram(&a).discarded, [Discard13::Replay]);
    assert_eq!(rx.open_datagram(&b).discarded, [Discard13::Replay]);
    assert_eq!(
        (
            rx.window(3).unwrap().highest(),
            rx.window(4).unwrap().highest()
        ),
        (Some(0), Some(0))
    );
    // Plaintext (epoch 0) has no window in effect: nothing there is authenticated, so a record with a huge sequence
    // number must not make the genuine ones too old.
    let mut p = Dtls13Sender::new();
    p.fast_forward_sequence(0, 1 << 40).unwrap();
    let mut junk = Datagram::new();
    p.write_plaintext(ContentType13::Handshake, b"junk", false, &mut junk)
        .unwrap();
    let mut real = Datagram::new();
    Dtls13Sender::new()
        .write_plaintext(ContentType13::Handshake, b"real", false, &mut real)
        .unwrap();
    let mut rx = Dtls13Receiver::new();
    assert_eq!(accepted(&rx.open_datagram(junk.as_bytes())), 1);
    assert_eq!(accepted(&rx.open_datagram(real.as_bytes())), 1);

    // 4.5.2-1a, 4.5.2-1c, 4.5.2-1d, 11-9: invalid records of every kind are discarded silently: nothing comes back (the
    // result type has no alert), the association keeps working, and a stream of garbage does not end it.
    let (mut s, mut r) = pair(3);
    let good = one(&mut s, 3, ContentType13::ApplicationData, b"still here");
    let mut flipped = good.clone();
    flipped[7] ^= 0x40;
    let mut lens = good.clone();
    lens[3] ^= 0xFF;
    let junk: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x2f],
        vec![0x00; 40],
        vec![0xff; 40],
        good[..good.len() - 1].to_vec(),
        flipped,
        lens,
    ];
    for _ in 0..50 {
        for j in &junk {
            let out = r.open_datagram(j);
            assert_eq!(out.records.len(), 0);
            assert!(!out.close_required);
        }
    }
    assert!(!r.closed());
    assert_eq!(
        accepted(&r.open_datagram(&good)),
        1,
        "the association survives"
    );
    // Invalid records are rejected below the handshake state machine: the only state they touch is the count of
    // failed authentications (the bit flip is the one record of the seven that reaches the AEAD).
    assert_eq!(r.window(3).unwrap().highest(), Some(0));
    assert_eq!(r.forgery_count(3), Some(50));
}

#[test]
fn aead_usage_limits_and_forgery_counters() {
    // 4.5.3-1a/1b, with the figures of RFC 9846 section 5.5: 2^24.5 = 23,726,566 records for the two AES-GCM suites,
    // none reachable for ChaCha20-Poly1305 (the sequence number wraps first). The key update is due 1024 records early.
    let opts = SealOptions::default();
    for (suite, limited) in [
        (Tls13Suite::Aes128GcmSha256, true),
        (Tls13Suite::Aes256GcmSha384, true),
        (Tls13Suite::ChaCha20Poly1305Sha256, false),
    ] {
        let (mut s, mut r) = pair_suite(3, suite);
        assert!(!s.needs_key_update(3));
        s.fast_forward_sequence(3, 23_726_566 - 1_024 - 1).unwrap();
        assert!(!s.needs_key_update(3), "{suite:?}");
        s.fast_forward_sequence(3, 23_726_566 - 1_024).unwrap();
        assert_eq!(s.needs_key_update(3), limited, "{suite:?}");
        // Between the signal and the limit records still go out (the KeyUpdate itself is one), and the receiver opens it.
        r.mark_received(3, 23_726_566 - 1_025).unwrap();
        let w = one(&mut s, 3, ContentType13::Handshake, b"KeyUpdate");
        assert_eq!(s.next_sequence(3), Some(23_726_566 - 1_023));
        let out = r.open_datagram(&w);
        assert_eq!(out.records[0].sequence, 23_726_566 - 1_024);
        // Up to the limit, then nothing more is protected and nothing is appended.
        s.fast_forward_sequence(3, 23_726_566 - 1).unwrap();
        let mut d = Datagram::new();
        s.write(3, ContentType13::ApplicationData, b"x", opts, &mut d)
            .unwrap();
        let n = d.len();
        let again = s.write(3, ContentType13::ApplicationData, b"y", opts, &mut d);
        if limited {
            assert!(matches!(again, Err(Error::TooLong(_))), "{suite:?}");
            assert_eq!((d.len(), s.next_sequence(3)), (n, Some(23_726_566)));
        } else {
            again.unwrap();
        }
        // The receiver does not enforce the sender's limit: it opens the record at the limit.
        let out = r.open_datagram(d.as_bytes());
        assert_eq!(out.records[0].sequence, 23_726_565, "{suite:?}");
    }
    // The key update is only a signal for an epoch with keys.
    let s = Dtls13Sender::new();
    assert!(!s.needs_key_update(0) && !s.needs_key_update(5));
    // A new epoch starts the count over, and a sequence number never moves back.
    let mut s = Dtls13Sender::new();
    s.install_epoch(3, Tls13Suite::Aes128GcmSha256, &[1; 32])
        .unwrap();
    s.fast_forward_sequence(3, 23_726_566).unwrap();
    assert!(s.needs_key_update(3));
    s.install_epoch(4, Tls13Suite::Aes128GcmSha256, &[2; 32])
        .unwrap();
    assert!(!s.needs_key_update(4));
    s.fast_forward_sequence(4, 5).unwrap();
    assert!(
        s.fast_forward_sequence(4, 4).is_err(),
        "never back: that would reuse a nonce"
    );

    // 4.5.3-4a/4b/4c: the records that fail authentication are counted under each key; past the limit the receiver says
    // close and stops; half way it advises a key update. The limit is 2^36 and can only be lowered.
    let aes = Tls13Suite::Aes128GcmSha256;
    let mut r = Dtls13Receiver::new();
    r.install_epoch(3, aes, &[3; 32]).unwrap();
    r.install_epoch(4, aes, &[4; 32]).unwrap();
    assert!(r.set_forgery_limit(1 << 36).is_ok());
    assert!(r.set_forgery_limit((1 << 36) + 1).is_err());
    assert!(r.set_forgery_limit(0).is_err());
    r.set_forgery_limit(6).unwrap();
    let mut tx = Dtls13Sender::new();
    tx.install_epoch(3, aes, &[3; 32]).unwrap();
    tx.install_epoch(4, aes, &[4; 32]).unwrap();
    let good3 = one(&mut tx, 3, ContentType13::ApplicationData, b"g3");
    let good4 = one(&mut tx, 4, ContentType13::ApplicationData, b"g4");
    assert_eq!(r.forgery_status(3), Some(ForgeryStatus::Ok));
    assert_eq!(r.forgery_status(9), None);
    for n in 1..=2u64 {
        assert_eq!(
            r.open_datagram(&damaged(&good3)).discarded,
            [Discard13::AuthenticationFailed]
        );
        assert_eq!(r.forgery_count(3), Some(n));
    }
    assert_eq!(r.forgery_status(3), Some(ForgeryStatus::Ok));
    r.open_datagram(&damaged(&good3));
    assert_eq!(r.forgery_count(3), Some(3));
    assert_eq!(
        r.forgery_status(3),
        Some(ForgeryStatus::KeyUpdateAdvised),
        "half the limit"
    );
    // Counted per key: epoch 4 is untouched, and malformed, short and replayed records are not authentication failures.
    assert_eq!(
        (r.forgery_count(4), r.forgery_status(4)),
        (Some(0), Some(ForgeryStatus::Ok))
    );
    r.open_datagram(&[0x2f, 0, 0, 0, 3, 1, 2, 3]);
    assert_eq!(accepted(&r.open_datagram(&good3)), 1);
    r.open_datagram(&good3);
    assert_eq!(r.forgery_count(3), Some(3));
    // Successes do not reset the count.
    for _ in 0..3 {
        r.open_datagram(&damaged(&good3));
    }
    assert_eq!(r.forgery_count(3), Some(6));
    assert_eq!(
        r.forgery_status(3),
        Some(ForgeryStatus::KeyUpdateAdvised),
        "at the limit is not past it"
    );
    let out = r.open_datagram(&good4);
    assert_eq!(accepted(&out), 1);
    assert!(!out.close_required && !r.closed());
    let out = r.open_datagram(&damaged(&good3));
    assert!(out.close_required && r.closed(), "one past the limit");
    assert_eq!(r.forgery_status(3), Some(ForgeryStatus::Exceeded));
    // Then the receiver stops opening anything, and keeps saying close.
    let late = one(&mut tx, 4, ContentType13::ApplicationData, b"late");
    let out = r.open_datagram(&late);
    assert!(out.records.is_empty() && out.close_required);
    assert_eq!(out.discarded, [Discard13::ForgeryLimit]);
    assert_eq!(
        r.forgery_count(4),
        Some(0),
        "the other key's count is its own"
    );
    // A fresh receiver has the RFC limit of 2^36: a thousand failures do not come near it.
    let mut fresh = Dtls13Receiver::new();
    fresh
        .install_epoch(3, Tls13Suite::ChaCha20Poly1305Sha256, &[3; 32])
        .unwrap();
    for _ in 0..1_000 {
        fresh.open_datagram(&damaged(&one(
            &mut tx,
            3,
            ContentType13::ApplicationData,
            b"?",
        )));
    }
    assert!(!fresh.closed());
    assert_eq!(fresh.forgery_status(3), Some(ForgeryStatus::Ok));
}

/// Hostile datagrams: every truncation and every single-bit flip of a valid datagram, and pseudo-random octets,
/// under `catch_unwind`. Nothing panics and no modified record is accepted.
#[test]
fn hostile_datagrams_never_panic_and_never_accept_a_modified_record() {
    let (mut s, _) = pair(3);
    let mut d = Datagram::new();
    s.write_plaintext(ContentType13::Handshake, b"plain", false, &mut d)
        .unwrap();
    s.write(
        3,
        ContentType13::Handshake,
        b"first",
        SealOptions::default(),
        &mut d,
    )
    .unwrap();
    let last = SealOptions {
        sequence_16: false,
        omit_length: true,
        padding: 2,
    };
    s.write(3, ContentType13::ApplicationData, b"second", last, &mut d)
        .unwrap();
    let datagram = d.into_vec();
    let fresh = || pair(3).1;
    let baseline = fresh().open_datagram(&datagram);
    assert_eq!(baseline.records.len(), 3);
    // Every truncation: only genuine records come out, and never the one that was cut.
    for cut in 0..datagram.len() {
        let out = catch_unwind(AssertUnwindSafe(|| fresh().open_datagram(&datagram[..cut])))
            .expect("no panic");
        assert!(out.records.len() < 3, "cut {cut}");
        for (got, want) in out.records.iter().zip(&baseline.records) {
            assert_eq!(got, want, "cut {cut}: only genuine records");
        }
    }
    // Every bit flip: no protected record comes out that is not a genuine one.
    for bit in 0..datagram.len() * 8 {
        let mut w = datagram.clone();
        w[bit / 8] ^= 1 << (bit % 8);
        let out = catch_unwind(AssertUnwindSafe(|| fresh().open_datagram(&w))).expect("no panic");
        for got in out.records.iter().filter(|r| r.protected) {
            assert!(
                baseline.records.contains(got),
                "bit {bit}: a modified protected record was accepted: {got:?}"
            );
        }
    }
    // Pseudo-random datagrams with a valid-looking start, against receivers with and without a connection ID.
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..3_000usize {
        let len = usize::try_from(next() % 60).unwrap();
        let mut w: Vec<u8> = (0..len).map(|_| next().to_le_bytes()[0]).collect();
        if i % 2 == 0 && !w.is_empty() {
            w[0] = 0x20 | (w[0] & 0x1f);
        }
        let mut r = fresh();
        if i % 5 == 0 {
            r.set_connection_id(&[1, 2]).unwrap();
        }
        let out = catch_unwind(AssertUnwindSafe(|| r.open_datagram(&w))).expect("no panic");
        assert!(
            out.records.iter().all(|x| !x.protected),
            "random octets authenticated: {i}"
        );
        catch_unwind(AssertUnwindSafe(|| split_datagram(&w, i % 4).count())).expect("no panic");
    }
}

#[test]
#[ignore = "not implemented: DTLS 1.3 handshake message framing (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn handshake_header_fragmentation_and_the_transcript_without_dtls_fields() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 flights, ACK and retransmission (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn ack_message_flights_and_the_retransmission_state_machine() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 ClientHello fields and the cookie exchange through HelloRetryRequest (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn cookie_exchange_through_hello_retry_request_and_the_client_hello_fields() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 client and server handshake engines over datagrams (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn client_and_server_handshake_engines_over_datagrams() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 KeyUpdate with acknowledgement (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn key_update_with_acknowledgement_and_epoch_switch() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 post-handshake messages (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn post_handshake_messages_and_their_per_category_state_machines() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 alerts, closure and new associations (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn alerts_closure_and_new_associations() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 path MTU and record size (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn path_mtu_record_size_and_the_retransmission_back_off() {}

#[test]
#[ignore = "not implemented: DTLS 1.3 Connection IDs (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn connection_ids_negotiation_new_connection_id_and_request_connection_id() {}

#[test]
#[ignore = "not implemented: RFC 9853 return routability check for DTLS 1.2 and 1.3 (RFC 9147, docs/compliance/rfc9147.tsv)"]
fn return_routability_check_of_rfc_9853() {}

#[test]
fn smoke_handshake() {
    use dtls13_support::*;
    let c = new_client(client_cfg(1200), 1);
    let s = new_server(server_cfg(1200), 2);
    let mut sim = Sim::new(
        c,
        s,
        Net {
            latency_ms: 10,
            ..Net::default()
        },
        7,
    );
    sim.run(30_000);
    eprintln!(
        "{:?} {:?} {:?} {:?}",
        sim.cerr, sim.serr, sim.cevents, sim.sevents
    );
    assert!(sim.handshake_done());
    eprintln!("datagrams {}", sim.log.len());
}

#[test]
fn smoke_every_drop() {
    use dtls13_support::*;
    for pmtu in [1200usize, 300, 128] {
        let n = {
            let mut sim = Sim::new(
                new_client(client_cfg(pmtu), 1),
                new_server(server_cfg(pmtu), 2),
                Net {
                    latency_ms: 10,
                    ..Net::default()
                },
                7,
            );
            sim.run(60_000);
            assert!(sim.handshake_done(), "pmtu {pmtu}");
            sim.log.len()
        };
        for drop in 0..n {
            let mut sim = Sim::new(
                new_client(client_cfg(pmtu), 1),
                new_server(server_cfg(pmtu), 2),
                Net {
                    latency_ms: 10,
                    drop: vec![drop],
                    ..Net::default()
                },
                7,
            );
            sim.run(120_000);
            assert!(
                sim.handshake_done(),
                "pmtu {pmtu} drop {drop} of {n}: {:?} {:?} {:?} {:?}",
                sim.cerr,
                sim.serr,
                sim.cevents,
                sim.sevents
            );
        }
        eprintln!("pmtu {pmtu}: {n} datagrams ok");
    }
}

#[test]
fn smoke_random_loss() {
    use dtls13_support::*;
    for seed in 0..12u64 {
        for pmtu in [1200usize, 200] {
            let net = Net {
                latency_ms: 20,
                jitter_ms: 40,
                loss_permille: 250,
                dup_permille: 100,
                ..Net::default()
            };
            let mut sim = Sim::new(
                new_client(client_cfg(pmtu), seed),
                new_server(server_cfg(pmtu), seed + 100),
                net,
                seed + 1000,
            );
            sim.run(600_000);
            assert!(
                sim.handshake_done(),
                "seed {seed} pmtu {pmtu}: {:?} {:?} {:?} {:?}",
                sim.cerr,
                sim.serr,
                sim.cevents,
                sim.sevents
            );
        }
    }
}

#[test]
fn smoke_debug() {
    use dtls13_support::*;
    let pmtu = 128;
    let mut sim = Sim::new(
        new_client(client_cfg(pmtu), 1),
        new_server(server_cfg(pmtu), 2),
        Net {
            latency_ms: 10,
            drop: vec![7],
            ..Net::default()
        },
        7,
    );
    sim.run(120_000);
    for (i, l) in sim.log.iter().enumerate() {
        eprintln!(
            "{i} t={} {:?} len={} lost={} first={:02x} ",
            l.3,
            l.0,
            l.1.len(),
            l.2,
            l.1[0]
        );
    }
    eprintln!(
        "{:?} {:?} {:?} {:?} {:?} {:?}",
        sim.cerr, sim.serr, sim.cevents, sim.sevents, sim.client, sim.server
    );
}
