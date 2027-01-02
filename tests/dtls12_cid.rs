//! Connection IDs for DTLS 1.2 (RFC 9146, which updates RFC 6347): the `connection_id` extension in both engines, the
//! `tls12_cid` record with the CID in the header and in the MAC input or additional data, the receiver's rules for a
//! record with the wrong CID or none, the lookup of an association by CID and the peer address update rule of section 6.
//!
//! There is no third-party DTLS 1.2 peer with RFC 9146 in the development set (`docs/notes/dtls12-cid.md`): the evidence
//! is the crate's own client and server, and record-level checks that recompute the additional data and the MAC input
//! from the RFC's field list with the primitives of `cryptokit` and not with the record layer, so that the layout is not
//! only the record layer agreeing with itself. Each section says which paragraphs of RFC 9146 it follows.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod dtls_support;
mod tls12_support;

use dtls_support::{client_with, dtls_config};
use tls12_support::{P256, TestAuth, TestSigner, random};
use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::dtls::PathOutcome;
use tlskit::dtls::{Client, Event};
use tlskit::dtls_assoc::{AssociationTable, Delivery};
use tlskit::dtls_server::{Config as ServerCfg, Server};
use tlskit::error::{Alert, Error};
use tlskit::gcm::Aes128Gcm;
use tlskit::hmac::Hmac;
use tlskit::record::{
    ContentType, DiscardReason, DtlsReceiver, DtlsSender, MacAlg, Tls12Protection, Tls12WriteKeys,
};
use tlskit::sha2::Sha256;
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, ServerConfig};

const ADDRESS: &[u8] = b"198.51.100.7:50123";
const SUITE: u16 = 0xc02b;
const TLS12_CID: u8 = 25;

fn client_cfg(cid: Option<&[u8]>) -> tlskit::dtls::Config {
    let mut c = dtls_config(SUITE, P256, 1200);
    c.connection_id = cid.map(<[u8]>::to_vec);
    c
}

fn server_cfg(address: &[u8], cid: Option<&[u8]>) -> ServerCfg {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(
        dtls_support::big_chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    tls.cipher_suites = vec![CipherSuite(SUITE)];
    tls.groups = vec![NamedGroup(P256)];
    let mut cfg = ServerCfg::new(tls, address.to_vec(), [0x5a; 32]);
    cfg.pmtu = 1200;
    cfg.connection_id = cid.map(<[u8]>::to_vec);
    cfg
}

fn server(cid: Option<&[u8]>) -> Server {
    Server::new(server_cfg(ADDRESS, cid), random(0x5e57)).unwrap()
}

fn take_client(c: &mut Client<TestAuth>) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| c.poll_transmit()).collect()
}

fn take_server(s: &mut Server) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| s.poll_transmit()).collect()
}

/// What crossed the wire in each direction.
#[derive(Default)]
struct Wire {
    to_server: Vec<Vec<u8>>,
    to_client: Vec<Vec<u8>>,
}

/// Moves datagrams both ways until nothing is left, keeping a copy.
fn pump(c: &mut Client<TestAuth>, s: &mut Server, wire: &mut Wire) {
    for _ in 0..64 {
        let mut moved = false;
        for d in take_client(c) {
            wire.to_server.push(d.clone());
            s.handle_datagram(0, &d).unwrap();
            moved = true;
        }
        for d in take_server(s) {
            wire.to_client.push(d.clone());
            c.handle_datagram(0, &d).unwrap();
            moved = true;
        }
        if !moved {
            return;
        }
    }
    panic!("the exchange does not settle");
}

fn pair(client_cid: Option<&[u8]>, server_cid: Option<&[u8]>) -> (Client<TestAuth>, Server, Wire) {
    let mut c = client_with(client_cfg(client_cid), 7);
    let mut s = server(server_cid);
    let mut wire = Wire::default();
    pump(&mut c, &mut s, &mut wire);
    assert!(c.is_established() && s.is_established());
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    (c, s, wire)
}

/// One record as it is on the wire.
#[derive(Debug, PartialEq)]
struct Rec {
    outer_type: u8,
    epoch: u16,
    seq: u64,
    cid: Vec<u8>,
}

/// Walks a datagram of records: a record of the outer type 25 has a CID of `cid_len` octets between the sequence
/// number and the length (RFC 9146 section 4, Figure 3), any other has the 13-octet header of RFC 6347.
fn walk(d: &[u8], cid_len: usize) -> Vec<Rec> {
    let mut v = Vec::new();
    let mut rest = d;
    while !rest.is_empty() {
        let ty = rest[0];
        let n = if ty == TLS12_CID { cid_len } else { 0 };
        let head = 13 + n;
        let len = u16::from_be_bytes([rest[head - 2], rest[head - 1]]) as usize;
        let mut seq = [0u8; 8];
        seq[2..].copy_from_slice(&rest[5..11]);
        v.push(Rec {
            outer_type: ty,
            epoch: u16::from_be_bytes([rest[3], rest[4]]),
            seq: u64::from_be_bytes(seq),
            cid: rest[11..11 + n].to_vec(),
        });
        rest = &rest[head + len..];
    }
    v
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The `connection_id` extension as it is encoded: type 54, then `opaque cid<0..2^8-1>` in the extension data.
fn cid_extension(cid: &[u8]) -> Vec<u8> {
    let mut e = vec![0x00, 54, 0x00, (cid.len() + 1) as u8, cid.len() as u8];
    e.extend_from_slice(cid);
    e
}

// ---- RFC 9146 section 3: negotiation -------------------------------------------------------------------------------

#[test]
fn both_roles_negotiate_and_every_protected_record_carries_the_receivers_cid() {
    // Section 3 paragraphs 4 to 6 and 10: each side sends the CID it wants to receive; once encryption is enabled both
    // sides send tls12_cid records with the other's CID; plaintext records never carry one (the example of section 7).
    let (ccid, scid) = ([0xc1, 0xc2], [0x51, 0x52, 0x53]);
    let (mut c, mut s, wire) = pair(Some(&ccid), Some(&scid));
    assert_eq!(c.connection_ids(), Some((&ccid[..], &scid[..])));
    assert_eq!(s.connection_ids(), Some((&scid[..], &ccid[..])));

    // Both ClientHellos (with and without the cookie) offer the client's CID, the ServerHello answers with the
    // server's own.
    let hellos = wire
        .to_server
        .iter()
        .filter(|d| contains(d, &cid_extension(&ccid)))
        .count();
    assert_eq!(
        hellos, 2,
        "the ClientHello and its repetition with the cookie"
    );
    let answers = wire
        .to_client
        .iter()
        .filter(|d| contains(d, &cid_extension(&scid)))
        .count();
    assert_eq!(answers, 1, "the ServerHello answers once");

    let mut protected = 0;
    for d in &wire.to_server {
        for r in walk(d, scid.len()) {
            if r.epoch == 0 {
                assert_ne!(
                    r.outer_type, TLS12_CID,
                    "plaintext never uses the new format"
                );
                assert!(r.cid.is_empty());
            } else {
                assert_eq!(r.outer_type, TLS12_CID, "the Finished of the client");
                assert_eq!(r.cid, scid, "the client sends with the server's CID");
                protected += 1;
            }
        }
    }
    for d in &wire.to_client {
        for r in walk(d, ccid.len()) {
            if r.epoch == 0 {
                assert_ne!(r.outer_type, TLS12_CID);
            } else {
                assert_eq!(r.outer_type, TLS12_CID, "the Finished of the server");
                assert_eq!(r.cid, ccid, "the server sends with the client's CID");
                protected += 1;
            }
        }
    }
    assert_eq!(protected, 2, "one Finished each way");

    // Application data and the alerts that close both ways, in the new format.
    c.send_application_data(b"to the server").unwrap();
    let up = take_client(&mut c);
    assert_eq!(up.len(), 1);
    assert_eq!(
        walk(&up[0], scid.len()),
        [Rec {
            outer_type: TLS12_CID,
            epoch: 1,
            seq: 1,
            cid: scid.to_vec()
        }],
        "the Finished was sequence number 0 of epoch 1"
    );
    assert_eq!(&up[0][11..14], &scid[..]);
    assert!(!contains(&up[0], b"to the server"), "the data is encrypted");
    s.handle_datagram(1, &up[0]).unwrap();
    assert_eq!(
        s.poll_event(),
        Some(Event::ApplicationData(b"to the server".to_vec()))
    );
    s.send_application_data(b"to the client").unwrap();
    let down = take_server(&mut s);
    assert_eq!(walk(&down[0], ccid.len())[0].cid, ccid);
    c.handle_datagram(1, &down[0]).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"to the client".to_vec()))
    );

    c.close().unwrap();
    let alert = take_client(&mut c);
    assert_eq!(
        walk(&alert[0], scid.len())[0].outer_type,
        TLS12_CID,
        "an alert is protected, so it has the CID too"
    );
    s.handle_datagram(2, &alert[0]).unwrap();
    assert_eq!(s.poll_event(), Some(Event::Closed));
}

#[test]
fn a_cid_of_each_length_up_to_255_octets_is_carried() {
    // Section 3 paragraph 7 and section 4: the length is not in the record, each receiver knows its own.
    for (cc, sc) in [(1usize, 255usize), (255, 1), (16, 8)] {
        let ccid: Vec<u8> = (0..cc).map(|i| i as u8 ^ 0xa5).collect();
        let scid: Vec<u8> = (0..sc).map(|i| i as u8 ^ 0x3c).collect();
        let (mut c, mut s, _) = pair(Some(&ccid), Some(&scid));
        c.send_application_data(b"x").unwrap();
        let up = take_client(&mut c);
        assert_eq!(walk(&up[0], sc)[0].cid, scid);
        s.handle_datagram(1, &up[0]).unwrap();
        assert_eq!(
            s.poll_event(),
            Some(Event::ApplicationData(b"x".to_vec())),
            "{cc}/{sc}"
        );
    }
    // `opaque cid<0..2^8-1>`: 256 octets do not fit.
    assert!(
        Client::new(
            client_cfg(Some(&[7; 256])),
            random(1),
            TestAuth::default(),
            0
        )
        .is_err()
    );
    assert!(Server::new(server_cfg(ADDRESS, Some(&[7; 256])), random(1)).is_err());
}

#[test]
fn a_peer_without_the_extension_leaves_an_ordinary_dtls12_association() {
    // Section 3 paragraph 9: no negotiation, no new record format. Three ways of not agreeing.
    for (name, cc, sc) in [
        ("the server does not offer", Some(&[1u8, 2][..]), None),
        ("the client does not offer", None, Some(&[5u8, 5, 5][..])),
        ("neither", None, None),
    ] {
        let (mut c, mut s, wire) = pair(cc, sc);
        assert_eq!(c.connection_ids(), None, "{name}");
        assert_eq!(s.connection_ids(), None, "{name}");
        for d in wire.to_server.iter().chain(&wire.to_client) {
            // The plain RFC 6347 framing parses every record: none has the type 25.
            assert!(
                tlskit::record::split_datagram(d).all(|r| r.is_ok()),
                "{name}: a record with the CID type"
            );
        }
        if cc.is_none() {
            assert!(
                !wire
                    .to_client
                    .iter()
                    .any(|d| contains(d, &[0x00, 54, 0x00])),
                "{name}: an answer to an extension nobody offered"
            );
        }
        c.send_application_data(b"plain").unwrap();
        let up = take_client(&mut c);
        assert_eq!(up[0][0], 23, "{name}: application_data");
        s.handle_datagram(1, &up[0]).unwrap();
        assert_eq!(
            s.poll_event(),
            Some(Event::ApplicationData(b"plain".to_vec())),
            "{name}"
        );
    }
}

#[test]
fn an_empty_cid_in_one_direction_keeps_that_direction_on_the_rfc6347_record() {
    // Section 3 paragraphs 4 and 6: zero length means "prepared to send with a CID, wants none sent". The direction of
    // an empty CID uses the old record (paragraph 9); the other still uses tls12_cid (paragraph 10).
    let cid = [0x77, 0x88, 0x99];
    // The client wants none, the server wants one.
    let (mut c, mut s, _) = pair(Some(&[]), Some(&cid));
    assert_eq!(c.connection_ids(), Some((&[][..], &cid[..])));
    c.send_application_data(b"up").unwrap();
    let up = take_client(&mut c);
    assert_eq!(
        walk(&up[0], 3)[0].outer_type,
        TLS12_CID,
        "the client sends with the server's CID"
    );
    s.send_application_data(b"down").unwrap();
    let down = take_server(&mut s);
    assert_eq!(down[0][0], 23, "the server has no CID to send with");
    s.handle_datagram(1, &up[0]).unwrap();
    c.handle_datagram(1, &down[0]).unwrap();
    assert_eq!(s.poll_event(), Some(Event::ApplicationData(b"up".to_vec())));
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"down".to_vec()))
    );

    // The server wants none, the client wants one.
    let (mut c, mut s, _) = pair(Some(&cid), Some(&[]));
    assert_eq!(s.connection_ids(), Some((&[][..], &cid[..])));
    c.send_application_data(b"up").unwrap();
    s.send_application_data(b"down").unwrap();
    let (up, down) = (take_client(&mut c), take_server(&mut s));
    assert_eq!(up[0][0], 23);
    assert_eq!(walk(&down[0], 3)[0].cid, cid);
    s.handle_datagram(1, &up[0]).unwrap();
    c.handle_datagram(1, &down[0]).unwrap();
    assert_eq!(s.poll_event(), Some(Event::ApplicationData(b"up".to_vec())));
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"down".to_vec()))
    );

    // Both empty: the extension is exchanged and nothing changes on the record layer.
    let (mut c, mut s, wire) = pair(Some(&[]), Some(&[]));
    assert_eq!(c.connection_ids(), Some((&[][..], &[][..])));
    assert!(
        wire.to_server
            .iter()
            .chain(&wire.to_client)
            .all(|d| tlskit::record::split_datagram(d).all(|r| r.is_ok()))
    );
    c.send_application_data(b"x").unwrap();
    let up = take_client(&mut c);
    s.handle_datagram(1, &up[0]).unwrap();
    assert_eq!(s.poll_event(), Some(Event::ApplicationData(b"x".to_vec())));
}

#[test]
fn nothing_changes_on_the_wire_unless_the_configuration_asks() {
    // The default is off: the hello of a client without `connection_id` is the hello a client with it sends, less the
    // extension (4 octets of header, the length octet and the CID), and the engines say there is none.
    let ccid = [1, 2, 3, 4];
    let mut off = client_with(client_cfg(None), 7);
    let mut on = client_with(client_cfg(Some(&ccid)), 7);
    let (h_off, h_on) = (take_client(&mut off), take_client(&mut on));
    assert_eq!(h_on[0].len(), h_off[0].len() + 4 + 1 + ccid.len());
    assert!(!contains(&h_off[0], &[0x00, 54, 0x00]));
    assert!(contains(&h_on[0], &cid_extension(&ccid)));
    assert_eq!(off.connection_ids(), None);
    assert!(
        ServerCfg::new(ServerConfig::new(vec![]), vec![], [0; 32])
            .connection_id
            .is_none()
    );
    assert!(tlskit::dtls::Config::default().connection_id.is_none());
}

/// Rewrites the datagram's ServerHello so that its extensions end with `ext` (a whole extension), fixing every length
/// that covers it: the extensions, the handshake message, its fragment and the record.
fn add_server_hello_extension(d: &[u8], ext: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = d;
    let mut done = false;
    while !rest.is_empty() {
        let len = u16::from_be_bytes([rest[11], rest[12]]) as usize;
        let rec = &rest[..13 + len];
        if rec[0] == 22 && rec[13] == 2 && !done {
            done = true;
            let frag = &rec[13..];
            let mut body = frag[12..].to_vec();
            let sid = body[34] as usize;
            let at = 35 + sid + 2 + 1;
            let ext_len = u16::from_be_bytes([body[at], body[at + 1]]) as usize + ext.len();
            body[at..at + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());
            body.extend_from_slice(ext);
            let mut frag2 = frag[..12].to_vec();
            frag2[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            frag2[9..12].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
            frag2.extend_from_slice(&body);
            out.extend_from_slice(&rec[..11]);
            out.extend_from_slice(&(frag2.len() as u16).to_be_bytes());
            out.extend_from_slice(&frag2);
        } else {
            out.extend_from_slice(rec);
        }
        rest = &rest[13 + len..];
    }
    assert!(done, "no ServerHello in the datagram");
    out
}

/// A client and a server up to the server's first flight, which is returned unread: the cookie round is run by hand
/// (the first hello gets a HelloVerifyRequest, the second the flight).
fn to_server_flight(client_cid: Option<&[u8]>) -> (Client<TestAuth>, Vec<Vec<u8>>) {
    let mut c = client_with(client_cfg(client_cid), 7);
    let mut s = server(None);
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    for d in take_server(&mut s) {
        c.handle_datagram(0, &d).unwrap();
    }
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    (c, take_server(&mut s))
}

#[test]
fn an_answer_nobody_asked_for_and_a_malformed_one_end_the_handshake() {
    // Section 3: the server answers `connection_id` only when the client sent it. An answer to a client that did not
    // offer is an unsupported_extension (RFC 5246 section 7.4.1.4); the extension data must be a ConnectionId.
    let (mut c, flight) = to_server_flight(None);
    let patched = add_server_hello_extension(&flight[0], &cid_extension(&[9, 9]));
    assert!(matches!(
        c.handle_datagram(1, &patched),
        Err(Error::Invalid(_) | Error::Alert(Alert::UnsupportedExtension))
    ));
    assert!(c.is_closed(), "fatal");
    assert_eq!(
        &take_client(&mut c).concat()[13..],
        &[2, 110],
        "a fatal unsupported_extension"
    );
    // A client that offered it but gets data that is not `opaque cid<0..2^8-1>`: the length octet claims 5, one follows.
    let (mut c, flight) = to_server_flight(Some(&[1, 2]));
    let patched = add_server_hello_extension(&flight[0], &[0x00, 54, 0x00, 0x02, 0x05, 0x01]);
    assert!(c.handle_datagram(1, &patched).is_err());
    assert!(c.is_closed(), "fatal");
    let alert = take_client(&mut c);
    assert_eq!(&alert.concat()[13..], &[2, 50], "a fatal decode_error");
    assert_eq!(c.connection_ids(), None);
}

// ---- RFC 9146 sections 3 paragraph 11 and 6 paragraph 6: what a receiver drops -----------------------------------------

#[test]
fn a_record_with_the_wrong_cid_or_none_is_dropped_silently_and_a_replay_with_it() {
    let (ccid, scid) = ([0xc1, 0xc2], [0x51, 0x52, 0x53]);
    let (mut c, mut s, _) = pair(Some(&ccid), Some(&scid));
    c.send_application_data(b"first").unwrap();
    c.send_application_data(b"second").unwrap();
    let up = take_client(&mut c);
    assert_eq!(up.len(), 2);

    // A bit flipped in the CID: not this association's record (the CID is also in the additional data).
    for i in 11..14 {
        let mut bad = up[0].clone();
        bad[i] ^= 0x01;
        s.handle_datagram(1, &bad).unwrap();
        assert!(s.poll_event().is_none(), "CID octet {i}");
        assert!(
            s.poll_transmit().is_none(),
            "no alert for an invalid record"
        );
        assert!(s.is_established());
    }
    // The CID cut short, or a datagram that ends inside the header.
    for n in [1, 5, 12, 13, 14] {
        s.handle_datagram(1, &up[0][..n]).unwrap();
        assert!(s.poll_event().is_none() && s.is_established(), "{n} octets");
    }
    // The type octet back to application_data: the record is now framed as an RFC 6347 record, which a receiver that
    // expects a CID refuses (section 3 paragraph 11).
    let mut plain_type = up[0].clone();
    plain_type[0] = 23;
    s.handle_datagram(1, &plain_type).unwrap();
    assert!(s.poll_event().is_none() && s.is_established());

    // The record itself: accepted once, a replay of it is dropped, the next one still works.
    s.handle_datagram(2, &up[0]).unwrap();
    assert_eq!(
        s.poll_event(),
        Some(Event::ApplicationData(b"first".to_vec()))
    );
    s.handle_datagram(3, &up[0]).unwrap();
    assert!(
        s.poll_event().is_none(),
        "a replayed CID record is delivered once"
    );
    s.handle_datagram(4, &up[1]).unwrap();
    assert_eq!(
        s.poll_event(),
        Some(Event::ApplicationData(b"second".to_vec()))
    );

    // The same holds for the client.
    s.send_application_data(b"down").unwrap();
    let down = take_server(&mut s);
    let mut bad = down[0].clone();
    bad[11] ^= 0x80;
    c.handle_datagram(5, &bad).unwrap();
    assert!(c.poll_event().is_none() && c.is_established());
    c.handle_datagram(6, &down[0]).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"down".to_vec()))
    );
    c.handle_datagram(7, &down[0]).unwrap();
    assert!(c.poll_event().is_none());
}

// ---- RFC 9146 sections 4 and 5: the record, at the record layer ---------------------------------------------------------

fn gcm_keys() -> (Tls12WriteKeys, [u8; 16], [u8; 4]) {
    let (key, salt) = ([0x42u8; 16], [0x01, 0x02, 0x03, 0x04]);
    (
        Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &key, &salt).unwrap(),
        key,
        salt,
    )
}

/// The additional data of RFC 9146 section 5.3, written out from the field list: `seq_num_placeholder` (8 octets of
/// 0xff), `tls12_cid`, `cid_length`, `tls12_cid`, the version, the epoch, the sequence number, the CID and
/// `length_of_DTLSInnerPlaintext`.
fn cid_additional_data(epoch: u16, seq: u64, cid: &[u8], inner_len: usize) -> Vec<u8> {
    let mut a = vec![0xff; 8];
    a.push(25);
    a.push(cid.len() as u8);
    a.push(25);
    a.extend_from_slice(&[0xfe, 0xfd]);
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(&seq.to_be_bytes()[2..]);
    a.extend_from_slice(cid);
    a.extend_from_slice(&(inner_len as u16).to_be_bytes());
    a
}

/// The additional data of RFC 5246 section 6.2.3.3 as RFC 6347 section 4.1.2.1 has it.
fn classic_additional_data(epoch: u16, seq: u64, ty: u8, len: usize) -> Vec<u8> {
    let mut a = epoch.to_be_bytes().to_vec();
    a.extend_from_slice(&seq.to_be_bytes()[2..]);
    a.push(ty);
    a.extend_from_slice(&[0xfe, 0xfd]);
    a.extend_from_slice(&(len as u16).to_be_bytes());
    a
}

fn tx_with_epoch1(cid: &[u8]) -> (DtlsSender, [u8; 16], [u8; 4]) {
    let (keys, key, salt) = gcm_keys();
    let mut tx = DtlsSender::new();
    tx.advance_epoch(&keys).unwrap();
    tx.set_connection_id(cid).unwrap();
    (tx, key, salt)
}

fn rx_with_epoch1(cid: &[u8]) -> DtlsReceiver {
    let (keys, _, _) = gcm_keys();
    let mut rx = DtlsReceiver::new();
    rx.advance_epoch(&keys).unwrap();
    rx.set_connection_id(cid).unwrap();
    rx
}

#[test]
fn the_cid_is_in_the_record_header_and_in_the_additional_data() {
    // Section 4: outer_type tls12_cid, version, epoch, sequence_number, cid, length, enc_content, with enc_content the
    // encryption of DTLSInnerPlaintext = content, real_type, zeros. Section 5.3: the additional data for AEAD ciphers.
    let cid = [0xde, 0xad, 0xbe, 0xef, 0x01];
    let (mut tx, key, salt) = tx_with_epoch1(&cid);
    tx.set_cid_padding(3);
    let mut rec = Vec::new();
    tx.write(1, ContentType::Handshake, b"finished?", &mut rec)
        .unwrap();

    assert_eq!(rec[0], 25, "outer_type");
    assert_eq!(&rec[1..3], &[0xfe, 0xfd]);
    assert_eq!(&rec[3..5], &[0, 1], "epoch");
    assert_eq!(&rec[5..11], &[0; 6], "sequence_number");
    assert_eq!(&rec[11..16], &cid, "cid");
    let len = u16::from_be_bytes([rec[16], rec[17]]) as usize;
    assert_eq!(rec.len(), 18 + len, "length covers enc_content only");
    let inner_len = b"finished?".len() + 1 + 3;
    assert_eq!(
        len,
        8 + inner_len + 16,
        "explicit nonce, inner plaintext with padding, tag"
    );

    // Decrypt it with the additional data written from the RFC's field list, not by the record layer.
    let frag = &rec[18..];
    let mut nonce = salt.to_vec();
    nonce.extend_from_slice(&frag[..8]);
    let mut buf = frag[8..].to_vec();
    let aead = Aes128Gcm::new(&key).unwrap();
    let n = aead
        .open(
            &nonce,
            &cid_additional_data(1, 0, &cid, inner_len),
            &mut buf,
        )
        .expect("the additional data of section 5.3");
    assert_eq!(
        &buf[..n],
        &[&b"finished?"[..], &[22], &[0, 0, 0]].concat(),
        "DTLSInnerPlaintext"
    );

    // Nothing else opens it: not the RFC 6347 additional data (a record with a CID MUST use the new one and a record
    // without MUST NOT, section 5 paragraph 2), not another CID, not another sequence number, not the placeholder
    // replaced by the sequence number.
    for (name, aad) in [
        (
            "RFC 6347 additional data",
            classic_additional_data(1, 0, 22, inner_len),
        ),
        (
            "RFC 6347 with the outer type",
            classic_additional_data(1, 0, 25, inner_len),
        ),
        (
            "another CID",
            cid_additional_data(1, 0, &[0xde, 0xad, 0xbe, 0xef, 0x02], inner_len),
        ),
        (
            "another sequence number",
            cid_additional_data(1, 1, &cid, inner_len),
        ),
        ("another epoch", cid_additional_data(2, 0, &cid, inner_len)),
        (
            "another length",
            cid_additional_data(1, 0, &cid, inner_len + 1),
        ),
        ("no CID in it", {
            let mut a = cid_additional_data(1, 0, &[], inner_len);
            a[9] = 0;
            a
        }),
        ("placeholder replaced", {
            let mut a = cid_additional_data(1, 0, &cid, inner_len);
            a[..8].copy_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0]);
            a
        }),
    ] {
        let mut buf = frag[8..].to_vec();
        assert!(aead.open(&nonce, &aad, &mut buf).is_err(), "{name}");
    }

    // And the receiver takes it, restoring the real type and dropping the padding.
    let mut rx = rx_with_epoch1(&cid);
    let out = rx.open_datagram(&rec);
    assert!(out.discarded.is_empty(), "{:?}", out.discarded);
    assert_eq!(out.records.len(), 1);
    assert_eq!(out.records[0].content_type, ContentType::Handshake);
    assert_eq!(out.records[0].data, b"finished?");
    assert_eq!((out.records[0].epoch, out.records[0].sequence), (1, 0));
    assert!(rx.received_newest_record());
}

#[test]
fn a_record_without_a_cid_keeps_the_rfc6347_additional_data() {
    // Section 5 paragraph 2: the modified algorithm MUST NOT be applied to a record that does not carry a CID.
    let (keys, key, salt) = gcm_keys();
    let mut tx = DtlsSender::new();
    tx.advance_epoch(&keys).unwrap();
    let mut rec = Vec::new();
    tx.write(1, ContentType::ApplicationData, b"plain", &mut rec)
        .unwrap();
    assert_eq!(rec[0], 23);
    let frag = &rec[13..];
    let mut nonce = salt.to_vec();
    nonce.extend_from_slice(&frag[..8]);
    let mut buf = frag[8..].to_vec();
    Aes128Gcm::new(&key)
        .unwrap()
        .open(&nonce, &classic_additional_data(1, 0, 23, 5), &mut buf)
        .expect("RFC 6347 section 4.1.2.1");
    // The same sender with the CID switched off again goes back to it.
    let mut tx = DtlsSender::new();
    tx.advance_epoch(&keys).unwrap();
    tx.set_connection_id(&[1]).unwrap();
    tx.set_connection_id(&[]).unwrap();
    let mut again = Vec::new();
    tx.write(1, ContentType::ApplicationData, b"plain", &mut again)
        .unwrap();
    assert_eq!(again, rec);
    // Epoch 0 never has a CID, whatever the sender holds.
    let mut tx = DtlsSender::new();
    tx.set_connection_id(&[9, 9]).unwrap();
    let mut hello = Vec::new();
    tx.write(0, ContentType::Handshake, b"hello", &mut hello)
        .unwrap();
    assert_eq!(hello[0], 22);
    assert_eq!(hello.len(), 13 + 5);
}

#[test]
fn the_cbc_mac_of_section_5_1_covers_the_cid_and_the_inner_plaintext() {
    // Section 5.1 (block ciphers without encrypt-then-MAC): MAC(MAC_write_key, seq_num_placeholder + tls12_cid +
    // cid_length + tls12_cid + version + epoch + sequence_number + cid + length_of_DTLSInnerPlaintext +
    // DTLSInnerPlaintext.content + real_type + zeros). The engines of this crate are AEAD only, so this is the record
    // layer's, tested with keys built by hand.
    let (mac_key, enc_key) = ([0x11u8; 32], [0x22u8; 16]);
    let keys = Tls12WriteKeys::new(
        Tls12Protection::AesCbcHmac {
            aes_key_len: 16,
            mac: MacAlg::Sha256,
        },
        &mac_key,
        &enc_key,
        &[],
    )
    .unwrap();
    let cid = [0xaa, 0xbb, 0xcc];
    let mut tx = DtlsSender::new();
    tx.set_entropy(Box::new(|b: &mut [u8]| {
        b.fill(0x5c);
        Ok(())
    }));
    tx.advance_epoch(&keys).unwrap();
    tx.set_connection_id(&cid).unwrap();
    tx.set_cid_padding(2);
    let mut rec = Vec::new();
    tx.write(1, ContentType::ApplicationData, b"cbc data", &mut rec)
        .unwrap();
    assert_eq!(rec[0], 25);
    assert_eq!(&rec[11..14], &cid);

    // Decrypt by hand: IV, CBC, TLS padding, then the MAC at the end.
    let frag = &rec[16..];
    let iv: [u8; 16] = frag[..16].try_into().unwrap();
    let mut plain = frag[16..].to_vec();
    tlskit::cbc::decrypt_in_place(&Aes::new(&enc_key).unwrap(), &iv, &mut plain).unwrap();
    let pad = *plain.last().unwrap() as usize;
    plain.truncate(plain.len() - pad - 1);
    let (inner, tag) = plain.split_at(plain.len() - 32);
    assert_eq!(
        inner,
        &[&b"cbc data"[..], &[23], &[0, 0]].concat(),
        "DTLSInnerPlaintext"
    );
    let mac_of = |header: &[u8]| {
        let mut h = Hmac::<Sha256>::new(&mac_key);
        h.update(header);
        h.update(inner);
        h.finalize().as_bytes().to_vec()
    };
    assert_eq!(
        tag,
        mac_of(&cid_additional_data(1, 0, &cid, inner.len())),
        "section 5.1"
    );
    assert_ne!(
        tag,
        mac_of(&cid_additional_data(1, 0, &[0xaa, 0xbb, 0xcd], inner.len())),
        "the CID is in the MAC"
    );
    assert_ne!(
        tag,
        mac_of(&classic_additional_data(1, 0, 23, inner.len())),
        "not the RFC 6347 MAC"
    );

    // The receiver of the same keys takes it, and not with another CID or a flipped CID octet.
    let mut rx = DtlsReceiver::new();
    rx.advance_epoch(&keys).unwrap();
    rx.set_connection_id(&cid).unwrap();
    let out = rx.open_datagram(&rec);
    assert!(out.discarded.is_empty(), "{:?}", out.discarded);
    assert_eq!(out.records[0].data, b"cbc data");
    let mut other = DtlsReceiver::new();
    other.advance_epoch(&keys).unwrap();
    other.set_connection_id(&[0xaa, 0xbb, 0xcd]).unwrap();
    assert_eq!(
        other.open_datagram(&rec).discarded,
        [DiscardReason::WrongConnectionId]
    );
}

#[test]
fn the_receiver_enforces_the_record_format_in_each_epoch() {
    let cid = [1, 2, 3];
    let (keys, _, _) = gcm_keys();
    let mut plain_tx = DtlsSender::new();
    plain_tx.advance_epoch(&keys).unwrap();
    let mut cid_tx = DtlsSender::new();
    cid_tx.advance_epoch(&keys).unwrap();
    cid_tx.set_connection_id(&cid).unwrap();
    let (mut plain, mut with_cid, mut epoch0) = (Vec::new(), Vec::new(), Vec::new());
    plain_tx
        .write(1, ContentType::ApplicationData, b"p", &mut plain)
        .unwrap();
    cid_tx
        .write(1, ContentType::ApplicationData, b"c", &mut with_cid)
        .unwrap();
    DtlsSender::new()
        .write(0, ContentType::Handshake, b"h", &mut epoch0)
        .unwrap();

    // Expecting a CID: the protected record without one is invalid (section 3 paragraph 11), the one with it is fine,
    // plaintext is fine.
    let mut rx = rx_with_epoch1(&cid);
    assert_eq!(
        rx.open_datagram(&plain).discarded,
        [DiscardReason::ConnectionIdMismatch]
    );
    assert_eq!(rx.open_datagram(&with_cid).records.len(), 1);
    assert_eq!(rx.open_datagram(&epoch0).records.len(), 1);
    // A datagram with a plaintext record, a CID record and a record with another CID: the last one ends it.
    let mut other = Vec::new();
    let mut other_tx = DtlsSender::new();
    other_tx.advance_epoch(&keys).unwrap();
    other_tx.set_connection_id(&[1, 2, 4]).unwrap();
    other_tx
        .write(1, ContentType::ApplicationData, b"o", &mut other)
        .unwrap();
    let mut third = Vec::new();
    cid_tx
        .write(1, ContentType::ApplicationData, b"t", &mut third)
        .unwrap();
    let datagram = [epoch0.clone(), third, other, with_cid.clone()].concat();
    let out = rx_with_epoch1(&cid).open_datagram(&datagram);
    assert_eq!(
        out.records.len(),
        2,
        "the plaintext record and the first CID record"
    );
    assert_eq!(
        out.discarded,
        [DiscardReason::WrongConnectionId],
        "and the rest is dropped with it"
    );

    // Not expecting one: a tls12_cid record cannot be framed or authenticated (nothing says how long its CID is).
    let mut none = DtlsReceiver::new();
    none.advance_epoch(&keys).unwrap();
    assert_eq!(
        none.open_datagram(&with_cid).discarded,
        [DiscardReason::Malformed]
    );
    assert_eq!(none.open_datagram(&plain).records.len(), 1);

    // A tls12_cid record in epoch 0 is no record: plaintext never uses the new format (paragraph 10).
    let mut forged = epoch0.clone();
    forged[0] = 25;
    let mut forged_cid = forged[..11].to_vec();
    forged_cid.extend_from_slice(&cid);
    forged_cid.extend_from_slice(&forged[11..]);
    assert_eq!(
        rx_with_epoch1(&cid).open_datagram(&forged_cid).discarded,
        [DiscardReason::ConnectionIdMismatch]
    );

    // A CID record of an epoch not started yet is a future record, as for any other.
    let mut early = Vec::new();
    let mut tx2 = DtlsSender::new();
    tx2.advance_epoch(&keys).unwrap();
    tx2.advance_epoch(&keys).unwrap();
    tx2.set_connection_id(&cid).unwrap();
    tx2.write(2, ContentType::ApplicationData, b"f", &mut early)
        .unwrap();
    assert_eq!(
        rx_with_epoch1(&cid).open_datagram(&early).discarded,
        [DiscardReason::FutureEpoch]
    );
}

#[test]
fn record_sizes_account_for_the_cid_the_type_and_the_padding() {
    // `record_len` and `max_plaintext_len` are what the engines pack datagrams with: they must match what `write` makes,
    // with the 2^14 limit on the inner plaintext (section 5, length_of_DTLSInnerPlaintext).
    let cid = [7u8; 10];
    let (mut tx, _, _) = tx_with_epoch1(&cid);
    tx.set_pmtu(Some(400));
    for padding in [0usize, 1, 16] {
        tx.set_cid_padding(padding);
        let max = tx.max_plaintext_len(1).unwrap();
        for n in [1usize, 17, max] {
            let mut out = Vec::new();
            let data = vec![0x61; n];
            tx.write(1, ContentType::ApplicationData, &data, &mut out)
                .unwrap();
            assert_eq!(
                out.len(),
                tx.record_len(1, n).unwrap(),
                "padding {padding}, {n} octets"
            );
            assert!(out.len() <= 400);
        }
        assert_eq!(
            tx.record_len(1, max).unwrap(),
            400,
            "the largest content fills the datagram exactly"
        );
        assert!(
            tx.write(
                1,
                ContentType::ApplicationData,
                &vec![0; max + 1],
                &mut Vec::new()
            )
            .is_err()
        );
    }
    // 2^14 inner octets at most, whatever the path allows.
    let (mut tx, _, _) = tx_with_epoch1(&cid);
    tx.set_cid_padding(4);
    assert_eq!(tx.max_plaintext_len(1).unwrap(), (1 << 14) - 1 - 4);
    let mut out = Vec::new();
    assert!(
        tx.write(
            1,
            ContentType::ApplicationData,
            &vec![0; (1 << 14) - 4],
            &mut out
        )
        .is_err()
    );
    assert!(out.is_empty());
    tx.write(
        1,
        ContentType::ApplicationData,
        &vec![0; (1 << 14) - 5],
        &mut out,
    )
    .unwrap();
    let mut rx = rx_with_epoch1(&cid);
    let r = rx.open_datagram(&out);
    assert_eq!(r.records[0].data.len(), (1 << 14) - 5);

    // The CID is at most 255 octets on both halves.
    assert!(tx.set_connection_id(&[0; 256]).is_err());
    assert!(rx.set_connection_id(&[0; 256]).is_err());
    assert!(tx.set_connection_id(&[0; 255]).is_ok());
}

#[test]
fn an_inner_plaintext_that_is_all_padding_or_has_no_type_is_dropped() {
    // DTLSInnerPlaintext needs a real_type before the zeros. Seal an inner plaintext by hand that has none.
    let cid = [4u8, 5];
    let (keys, key, salt) = gcm_keys();
    let aead = Aes128Gcm::new(&key).unwrap();
    for (name, inner) in [
        ("all zeros", vec![0u8; 5]),
        ("a type this crate does not define", vec![1, 2, 99, 0]),
        ("real_type tls12_cid", vec![1, 2, 25]),
        ("a zero-length handshake fragment", vec![22, 0, 0]),
    ] {
        let seq = 9u64;
        let explicit = ((1u64 << 48) | seq).to_be_bytes();
        let mut nonce = salt.to_vec();
        nonce.extend_from_slice(&explicit);
        let mut buf = inner.clone();
        buf.resize(inner.len() + 16, 0);
        aead.seal(
            &nonce,
            &cid_additional_data(1, seq, &cid, inner.len()),
            &mut buf,
        )
        .unwrap();
        let mut rec = vec![25, 0xfe, 0xfd, 0, 1];
        rec.extend_from_slice(&seq.to_be_bytes()[2..]);
        rec.extend_from_slice(&cid);
        rec.extend_from_slice(&((8 + buf.len()) as u16).to_be_bytes());
        rec.extend_from_slice(&explicit);
        rec.extend_from_slice(&buf);
        let mut rx = DtlsReceiver::new();
        rx.advance_epoch(&keys).unwrap();
        rx.set_connection_id(&cid).unwrap();
        let out = rx.open_datagram(&rec);
        assert!(out.records.is_empty(), "{name}");
        assert_eq!(out.discarded, [DiscardReason::Malformed], "{name}");
        assert!(
            !rx.received_newest_record(),
            "{name}: a dropped record moves nothing"
        );
    }
}

// ---- RFC 9146 section 6: peer address update, with the association table ------------------------------------------------

type Table = AssociationTable<&'static str>;

const CCID: [u8; 3] = [0xc1, 0xc2, 0xc3];
const SCID: [u8; 3] = [0x51, 0x52, 0x53];

fn give(t: &mut Table, key: &'static str, now: u64, d: &[u8]) -> Delivery {
    t.handle_datagram(&key, now, d, || {
        Ok(Server::new(
            server_cfg(key.as_bytes(), Some(&SCID)),
            random(0x5e57 + now),
        )
        .unwrap())
    })
    .unwrap()
}

fn sent(t: &mut Table) -> Vec<(&'static str, Vec<u8>)> {
    std::iter::from_fn(|| t.poll_transmit()).collect()
}

fn events(t: &mut Table) -> Vec<(&'static str, Event)> {
    std::iter::from_fn(|| t.poll_event()).collect()
}

/// A client at `key` connected to a fresh table whose engines issue 3-octet CIDs.
fn connected() -> (Table, Client<TestAuth>) {
    let mut t = Table::new(8).with_connection_id_len(SCID.len());
    let mut c = client_with(client_cfg(Some(&CCID)), 7);
    for _ in 0..64 {
        let up = take_client(&mut c);
        for d in &up {
            give(&mut t, "A", 0, d);
        }
        let down = sent(&mut t);
        for (k, d) in &down {
            assert_eq!(*k, "A");
            c.handle_datagram(0, d).unwrap();
        }
        if up.is_empty() && down.is_empty() {
            break;
        }
    }
    assert!(c.is_established() && t.active(&"A").unwrap().is_established());
    assert_eq!(events(&mut t), [("A", Event::HandshakeComplete)]);
    while c.poll_event().is_some() {}
    (t, c)
}

fn data(c: &mut Client<TestAuth>, text: &[u8]) -> Vec<u8> {
    c.send_application_data(text).unwrap();
    take_client(c).remove(0)
}

#[test]
fn an_address_change_is_refused_without_proof_and_accepted_with_it() {
    let (mut t, mut c) = connected();
    assert_eq!(t.candidates().count(), 0);

    // A record with the CID from another address: its data is delivered (section 6 paragraph 4), the association
    // keeps sending to the old address.
    let d1 = data(&mut c, b"one");
    assert_eq!(give(&mut t, "B", 1, &d1), Delivery::Existing);
    assert_eq!(
        events(&mut t),
        [("A", Event::ApplicationData(b"one".to_vec()))]
    );
    assert_eq!(t.candidates().collect::<Vec<_>>(), [(&"A", &"B")]);
    t.active_mut(&"A")
        .unwrap()
        .send_application_data(b"reply")
        .unwrap();
    let out = sent(&mut t);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, "A", "no proof yet: the old address");
    c.handle_datagram(1, &out[0].1).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"reply".to_vec()))
    );

    // More from B changes nothing as long as nobody vouches for B. An address that was never a candidate cannot be
    // confirmed, and neither can one that sent nothing newer.
    let d2 = data(&mut c, b"two");
    give(&mut t, "B", 2, &d2);
    events(&mut t);
    assert!(!t.confirm_address(&"Z"));
    assert!(!t.confirm_address(&"A"), "A holds the association already");
    t.active_mut(&"A")
        .unwrap()
        .send_application_data(b"again")
        .unwrap();
    assert_eq!(sent(&mut t)[0].0, "A");

    // The application showed that B can receive: now the association is B's.
    assert!(t.confirm_address(&"B"));
    assert!(t.active(&"A").is_none());
    assert!(t.active(&"B").unwrap().is_established());
    assert_eq!(t.candidates().count(), 0);
    t.active_mut(&"B")
        .unwrap()
        .send_application_data(b"to B")
        .unwrap();
    let out = sent(&mut t);
    assert_eq!(out[0].0, "B");
    c.handle_datagram(3, &out[0].1).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"to B".to_vec()))
    );
    // The CID finds it at its new address, and the old address finds nothing (no CID, no 5-tuple).
    let d3 = data(&mut c, b"three");
    assert_eq!(give(&mut t, "B", 4, &d3), Delivery::Existing);
    assert_eq!(
        events(&mut t),
        [("B", Event::ApplicationData(b"three".to_vec()))]
    );
    assert_eq!(
        t.candidates().count(),
        0,
        "from the address it is at: nothing to prove"
    );
    let mut plain = DtlsSender::new();
    let mut junk = Vec::new();
    plain
        .write(0, ContentType::Alert, &[2, 40], &mut junk)
        .unwrap();
    assert_eq!(give(&mut t, "A", 5, &junk), Delivery::Ignored);
}

#[test]
fn a_replayed_or_reordered_record_does_not_move_the_address() {
    // Section 6 paragraph 2, second condition: the record must be newer, by epoch and sequence number, than any received.
    let (mut t, mut c) = connected();
    let d1 = data(&mut c, b"1");
    let d2 = data(&mut c, b"2");
    let d3 = data(&mut c, b"3");
    give(&mut t, "A", 1, &d2);
    assert_eq!(events(&mut t).len(), 1);
    // A copy of what was already delivered, from a spoofed source: the replay window drops it, nothing is candidate.
    give(&mut t, "X", 2, &d2);
    assert!(events(&mut t).is_empty(), "a replay is not delivered twice");
    assert_eq!(t.candidates().count(), 0);
    // An older record the window has not seen: authentic, delivered, but not newer.
    give(&mut t, "Y", 3, &d1);
    assert_eq!(
        events(&mut t),
        [("A", Event::ApplicationData(b"1".to_vec()))]
    );
    assert_eq!(t.candidates().count(), 0, "reordered, not newer");
    // The newest one from a new address is a candidate; a still newer one from the old address cancels it.
    give(&mut t, "Z", 4, &d3);
    assert_eq!(t.candidates().collect::<Vec<_>>(), [(&"A", &"Z")]);
    events(&mut t);
    let d4 = data(&mut c, b"4");
    give(&mut t, "A", 5, &d4);
    assert_eq!(t.candidates().count(), 0, "the peer is still at A");
    assert!(!t.confirm_address(&"Z"));
    // And another candidate replaces an earlier one.
    let d5 = data(&mut c, b"5");
    give(&mut t, "P", 6, &d5);
    let d6 = data(&mut c, b"6");
    give(&mut t, "Q", 7, &d6);
    assert_eq!(t.candidates().collect::<Vec<_>>(), [(&"A", &"Q")]);
    assert!(!t.confirm_address(&"P"));
    assert!(t.confirm_address(&"Q"));
}

#[test]
fn a_cid_nobody_issued_finds_no_association() {
    let (mut t, mut c) = connected();
    let mut d = data(&mut c, b"x");
    d[11] ^= 0xff;
    assert_eq!(give(&mut t, "A", 1, &d), Delivery::Ignored);
    assert_eq!(give(&mut t, "B", 1, &d), Delivery::Ignored);
    assert!(events(&mut t).is_empty());
    assert_eq!(t.candidates().count(), 0);
    // Cut short: the CID does not fit.
    let d = data(&mut c, b"y");
    assert_eq!(give(&mut t, "B", 2, &d[..12]), Delivery::Ignored);
    // A table that reads no CID (the default) routes by address alone: from another address the record finds nothing.
    let mut plain: Table = Table::new(4);
    assert_eq!(give(&mut plain, "B", 3, &d), Delivery::Ignored);
}

// ---- the matrix row ------------------------------------------------------------------------------------------------------

// ---- RFC 9853: the return routability check ------------------------------------------------------------------------------

const RRC: u8 = 27;

fn rrc_client_cfg(cid: Option<&[u8]>) -> tlskit::dtls::Config {
    let mut c = client_cfg(cid);
    c.rrc = true;
    c
}

fn rrc_server(address: &[u8], cid: Option<&[u8]>, seed: u64) -> Server {
    let mut cfg = server_cfg(address, cid);
    cfg.rrc = true;
    Server::new(cfg, random(seed)).unwrap()
}

fn rrc_pair(client_cid: Option<&[u8]>, server_cid: Option<&[u8]>) -> (Client<TestAuth>, Server) {
    let mut c = client_with(rrc_client_cfg(client_cid), 7);
    let mut s = rrc_server(ADDRESS, server_cid, 0x5e57);
    pump(&mut c, &mut s, &mut Wire::default());
    while c.poll_event().is_some() {}
    while s.poll_event().is_some() {}
    (c, s)
}

fn give_rrc(t: &mut Table, key: &'static str, now: u64, d: &[u8]) -> Delivery {
    t.handle_datagram(&key, now, d, || {
        Ok(rrc_server(key.as_bytes(), Some(&SCID), 0x5e57 + now))
    })
    .unwrap()
}

/// A client at "A" connected to a table whose engines issue CIDs and answer `rrc`. The client wants no CID, or `CCID`.
fn rrc_connected(client_cid: &[u8]) -> (Table, Client<TestAuth>) {
    let mut t = Table::new(8).with_connection_id_len(SCID.len());
    let mut c = client_with(rrc_client_cfg(Some(client_cid)), 7);
    for _ in 0..64 {
        let up = take_client(&mut c);
        for d in &up {
            give_rrc(&mut t, "A", 0, d);
        }
        let down = sent(&mut t);
        for (_, d) in &down {
            c.handle_datagram(0, d).unwrap();
        }
        if up.is_empty() && down.is_empty() {
            break;
        }
    }
    assert!(c.rrc_negotiated() && t.active(&"A").unwrap().rrc_negotiated());
    events(&mut t);
    while c.poll_event().is_some() {}
    (t, c)
}

/// The client's answer to the one challenge in `out`, which must go to `to` and nowhere else.
fn answer(c: &mut Client<TestAuth>, out: &[(&str, Vec<u8>)], to: &str) -> Vec<u8> {
    assert_eq!(out.len(), 1, "one path_challenge");
    assert_eq!(out[0].0, to);
    c.handle_datagram(1, &out[0].1).unwrap();
    assert_eq!(c.poll_event(), None, "a challenge is no event");
    let reply = c.poll_path_response().expect("a path_response");
    assert!(c.poll_path_response().is_none(), "exactly one");
    assert!(c.poll_transmit().is_none(), "only on the challenge's path");
    reply
}

#[test]
fn rrc_for_dtls12_proves_a_new_address_without_the_application() {
    // The client wants a CID (the server's records are tls12_cid) and wants none (they keep the 13-octet header, and
    // the content type return_routability_check is in the clear, RFC 9853 section 7.2).
    for (client_cid, challenge_type) in [(&CCID[..], TLS12_CID), (&[][..], RRC)] {
        let (mut t, mut c) = rrc_connected(client_cid);
        let d = data(&mut c, b"one");
        assert_eq!(give_rrc(&mut t, "B", 1, &d), Delivery::Existing);
        assert_eq!(
            events(&mut t),
            [("A", Event::ApplicationData(b"one".to_vec()))]
        );
        assert_eq!(t.candidates().collect::<Vec<_>>(), [(&"A", &"B")]);
        t.active_mut(&"A")
            .unwrap()
            .send_application_data(b"held back")
            .unwrap();
        let mut out = sent(&mut t);
        // Application data stays on the old path; the challenge goes to the new one, within the limit.
        assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), ["B", "A"]);
        assert!(out[0].1.len() <= 3 * d.len(), "anti-amplification");
        assert_eq!(out[0].1[0], challenge_type);
        assert_eq!(&out[0].1[3..5], &[0, 1], "protected: epoch 1");
        out.truncate(1);
        let reply = answer(&mut c, &out, "B");
        assert_eq!(reply[0], TLS12_CID, "the server wants a CID");
        assert_eq!(give_rrc(&mut t, "B", 2, &reply), Delivery::Existing);
        assert!(t.active(&"A").is_none(), "proven: the association is B's");
        assert!(t.active(&"B").unwrap().is_established());
        assert_eq!(t.candidates().count(), 0);
        assert_eq!(
            events(&mut t),
            [("B", Event::PathValidation(PathOutcome::Validated))]
        );
        t.active_mut(&"B")
            .unwrap()
            .send_application_data(b"to B")
            .unwrap();
        let out = sent(&mut t);
        assert_eq!(out[0].0, "B");
        c.handle_datagram(3, &out[0].1).unwrap();
        assert_eq!(
            c.poll_event(),
            Some(Event::ApplicationData(b"to B".to_vec()))
        );
        // The CID still finds it.
        let d = data(&mut c, b"two");
        assert_eq!(give_rrc(&mut t, "B", 4, &d), Delivery::Existing);
        assert_eq!(events(&mut t).len(), 1);
    }
}

#[test]
fn rrc_for_dtls12_does_not_move_for_an_answer_from_elsewhere_a_silent_address_or_an_occupied_one() {
    // The answer arrives from another address than the one asked (RFC 9853 section 5 paragraph 5).
    let (mut t, mut c) = rrc_connected(&CCID);
    let d = data(&mut c, b"one");
    give_rrc(&mut t, "B", 1, &d);
    let reply = answer(&mut c, &sent(&mut t), "B");
    give_rrc(&mut t, "C", 2, &reply);
    assert!(t.active(&"A").is_some() && t.active(&"C").is_none());

    // Nobody answers: after the timer the address is not bound, and a late answer is nothing.
    let (mut t, mut c) = rrc_connected(&CCID);
    let d = data(&mut c, b"one");
    give_rrc(&mut t, "B", 1, &d);
    let reply = answer(&mut c, &sent(&mut t), "B");
    events(&mut t);
    assert_eq!(t.next_deadline(), Some(1001), "RFC 9853 section 5.5: 1 s");
    t.handle_timeout(1001);
    assert_eq!(
        events(&mut t),
        [("A", Event::PathValidation(PathOutcome::TimedOut))]
    );
    assert_eq!(t.candidates().count(), 0);
    give_rrc(&mut t, "B", 1002, &reply);
    assert!(t.active(&"A").is_some() && t.active(&"B").is_none());
    assert!(events(&mut t).is_empty());

    // Another association is held at the proven address: it is not taken over.
    let (mut t, mut c) = rrc_connected(&CCID);
    let mut other = client_with(client_cfg(None), 99);
    for _ in 0..64 {
        for d in take_client(&mut other) {
            give_rrc(&mut t, "B", 5, &d);
        }
        for (k, d) in sent(&mut t) {
            assert_eq!(k, "B");
            other.handle_datagram(5, &d).unwrap();
        }
    }
    assert!(other.is_established());
    events(&mut t);
    let d = data(&mut c, b"one");
    // A CID record is looked up by its CID wherever it comes from.
    give_rrc(&mut t, "B", 6, &d);
    let reply = answer(&mut c, &sent(&mut t), "B");
    give_rrc(&mut t, "B", 7, &reply);
    assert_eq!(t.len(), 2);
    assert!(t.active(&"A").is_some());
    t.active_mut(&"A")
        .unwrap()
        .send_application_data(b"still A")
        .unwrap();
    assert_eq!(sent(&mut t)[0].0, "A");
}

#[test]
fn rrc_for_dtls12_checks_run_between_the_engines_in_every_cid_direction() {
    let cid = [9u8, 8, 7];
    // Without a CID in either direction rrc is still negotiated: both hellos carried `connection_id`.
    for (cc, sc) in [(&cid[..], &cid[..]), (&[], &cid), (&cid, &[]), (&[], &[])] {
        let (mut c, mut s) = rrc_pair(Some(cc), Some(sc));
        assert!(c.rrc_negotiated() && s.rrc_negotiated());

        // Basic, from each side: the challenge is for the new address.
        c.begin_path_validation(10, false).unwrap();
        assert!(c.begin_path_validation(10, false).is_err(), "no nesting");
        assert!(c.poll_transmit().is_none());
        let probe = c.poll_path_probe().unwrap();
        assert_eq!(probe[0], if sc.is_empty() { RRC } else { TLS12_CID });
        s.handle_datagram(11, &probe).unwrap();
        let reply = s.poll_path_response().unwrap();
        assert!(s.poll_transmit().is_none());
        // A replayed challenge is not answered again.
        s.handle_datagram(12, &probe).unwrap();
        assert!(s.poll_path_response().is_none());
        c.handle_datagram(13, &reply).unwrap();
        assert_eq!(
            c.poll_event(),
            Some(Event::PathValidation(PathOutcome::Validated)),
            "{cc:?} {sc:?}"
        );

        // Enhanced: on the current path; path_response when it is still preferred, else path_drop.
        for (preferred, outcome) in [
            (true, PathOutcome::KeepOldPath),
            (false, PathOutcome::OldPathDropped),
        ] {
            c.set_current_path_preferred(preferred);
            s.begin_path_validation(20, true).unwrap();
            assert!(s.poll_path_probe().is_none());
            c.handle_datagram(21, &take_server(&mut s)[0]).unwrap();
            s.handle_datagram(22, &c.poll_path_response().unwrap())
                .unwrap();
            assert_eq!(s.poll_event(), Some(Event::PathValidation(outcome)));
        }

        // The timer.
        s.begin_path_validation(1000, false).unwrap();
        assert_eq!(s.next_deadline().map(|d| d <= 2000), Some(true));
        s.handle_timeout(2000).unwrap();
        assert_eq!(
            s.poll_event(),
            Some(Event::PathValidation(PathOutcome::TimedOut))
        );
    }
}

#[test]
fn rrc_for_dtls12_is_negotiated_only_beside_connection_id_and_only_when_both_ask() {
    let cid = [1u8, 2];
    // A client MUST offer connection_id with rrc.
    assert!(Client::new(rrc_client_cfg(None), random(1), TestAuth::default(), 0).is_err());
    assert!(!tlskit::dtls::Config::default().rrc);
    for (name, client_rrc, server_rrc, server_cid) in [
        ("the server does not", true, false, Some(&cid[..])),
        ("the client does not", false, true, Some(&cid[..])),
        ("the server answers no connection_id", true, true, None),
    ] {
        let mut ccfg = client_cfg(Some(&cid));
        ccfg.rrc = client_rrc;
        let mut scfg = server_cfg(ADDRESS, server_cid);
        scfg.rrc = server_rrc;
        let mut c = client_with(ccfg, 7);
        let mut s = Server::new(scfg, random(0x5e57)).unwrap();
        pump(&mut c, &mut s, &mut Wire::default());
        assert!(c.is_established() && s.is_established(), "{name}");
        assert!(!c.rrc_negotiated() && !s.rrc_negotiated(), "{name}");
        assert!(c.begin_path_validation(1, false).is_err(), "{name}");
        assert!(s.begin_path_validation(1, false).is_err(), "{name}");
    }

    // An answer nobody asked for, and one with data.
    for (offer, ext, alert) in [
        (false, &[0x00, 61, 0x00, 0x00][..], &[2, 110]),
        (true, &[0x00, 61, 0x00, 0x01, 0x00][..], &[2, 50]),
    ] {
        let mut cfg = client_cfg(Some(&cid));
        cfg.rrc = offer;
        let mut c = client_with(cfg, 7);
        let mut s = server(Some(&cid));
        for _ in 0..2 {
            for d in take_client(&mut c) {
                s.handle_datagram(0, &d).unwrap();
            }
            let flight = take_server(&mut s);
            if flight[0][13] == 2 {
                assert!(
                    c.handle_datagram(1, &add_server_hello_extension(&flight[0], ext))
                        .is_err()
                );
            } else {
                for d in flight {
                    c.handle_datagram(0, &d).unwrap();
                }
            }
        }
        assert!(c.is_closed());
        assert_eq!(&take_client(&mut c).concat()[13..], alert);
    }
}

#[test]
#[ignore = "not implemented: RFC 9146 section 5.2, the CID MAC for block ciphers with encrypt-then-MAC (RFC 7366): the record layer has no encrypt-then-MAC at all"]
fn the_cid_mac_of_section_5_2_for_encrypt_then_mac_cbc() {}

#[test]
fn rrc_for_dtls12_is_answered_by_the_dual_stack_server() {
    use tlskit::dtls_dual::Server as Dual;
    let mut cfg = server_cfg(ADDRESS, Some(&SCID));
    cfg.rrc = true;
    let s12 = Server::new(cfg, random(0x5e57)).unwrap();
    let mut s = Dual::<NoDtls13>::new(None, Some(s12)).unwrap();
    let mut c = client_with(rrc_client_cfg(Some(&CCID)), 7);
    for _ in 0..64 {
        for d in take_client(&mut c) {
            s.handle_datagram(0, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    assert!(c.is_established() && c.connection_ids().is_some());
    assert!(c.rrc_negotiated() && s.rrc_negotiated());
    s.begin_path_validation(1, false).unwrap();
    let probe = s.poll_path_probe().expect("a path_challenge");
    c.handle_datagram(1, &probe).unwrap();
    let answer = c.poll_path_response().expect("a path_response");
    s.handle_datagram(2, &answer).unwrap();
    assert!(std::iter::from_fn(|| s.poll_event()).any(|e| e
        == tlskit::dtls_dual::Event::Dtls13(tlskit::dtls13_client::Event::PathValidation(
            PathOutcome::Validated
        ))));
}

/// The signer type of a dual-stack server without a DTLS 1.3 engine.
struct NoDtls13;

impl tlskit::dtls13_server::Signer for NoDtls13 {
    fn scheme(&self) -> tlskit::auth::SignatureScheme {
        unreachable!("no DTLS 1.3 engine")
    }

    fn sign(&mut self, _: &[u8]) -> tlskit::error::Result<Vec<u8>> {
        unreachable!("no DTLS 1.3 engine")
    }
}

/// A handshake beside an association belongs to the address it came from: it does not follow the association to the
/// address that one proves (RFC 6347 section 4.2.8, RFC 9853 section 5).
#[test]
fn rrc_for_dtls12_a_move_leaves_a_newcomers_handshake_at_its_address() {
    let (mut t, mut c) = rrc_connected(&CCID);
    let other_cid = [0x77u8; SCID.len()];
    let mut newcomer = client_with(client_cfg(None), 99);
    let give_new = |t: &mut Table, d: &[u8]| {
        t.handle_datagram(&"A", 5, d, || {
            Ok(Server::new(server_cfg(b"A", Some(&other_cid)), random(0x77)).unwrap())
        })
        .unwrap()
    };
    // Up to the server's flight for the newcomer, which is held back.
    let mut held = Vec::new();
    while !t.has_pending(&"A") {
        for d in take_client(&mut newcomer) {
            give_new(&mut t, &d);
        }
        held = sent(&mut t);
        if !t.has_pending(&"A") {
            for (_, d) in &held {
                newcomer.handle_datagram(5, d).unwrap();
            }
        }
    }

    // The association moves to "B".
    let d = data(&mut c, b"one");
    give_rrc(&mut t, "B", 6, &d);
    let reply = answer(&mut c, &sent(&mut t), "B");
    give_rrc(&mut t, "B", 7, &reply);
    assert!(t.active(&"B").is_some());

    // The newcomer completes where it is.
    for _ in 0..64 {
        for (k, d) in held.drain(..) {
            assert_eq!(k, "A");
            newcomer.handle_datagram(8, &d).unwrap();
        }
        for d in take_client(&mut newcomer) {
            give_new(&mut t, &d);
        }
        held = sent(&mut t);
        if held.is_empty() {
            break;
        }
    }
    assert!(newcomer.is_established());
    assert_eq!(t.len(), 2);
    assert!(t.active(&"A").is_some_and(Server::is_established));
    assert!(t.active(&"B").is_some_and(Server::is_established));
}
