//! Stubs and tests for the `M9 Consumer needs (rdpkit)` rows of `ROADMAP.md`. Fill each in when its row is built;
//! never delete one. The front-end rows (one client for both versions, the offer policy, the extended main secret
//! policy, server name and ALPN, the random seam, input slicing) run against the scripted servers through
//! `tests/facade_support`.
#![allow(clippy::pedantic, clippy::type_complexity, clippy::too_many_lines)]

mod common;
mod facade_support;
mod tls12_support;

use facade_support::*;
use tlskit::tls::{Config, ConfigBuilder, Event, ExtendedMainSecret, ProtocolVersion};
use tlskit::{Alert, Error};

fn ext_of(h: &common::tls13_peer::ParsedClientHello, t: u16) -> Option<Vec<u8>> {
    h.ext(t).map(<[u8]>::to_vec)
}

fn alerts(out: &[u8]) -> Vec<(u8, u8)> {
    plain_records(out)
        .into_iter()
        .filter(|(t, _)| *t == 21)
        .map(|(_, d)| (d[0], d[1]))
        .collect()
}

fn alpn_list(names: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = names
        .iter()
        .flat_map(|n| [&[n.len() as u8][..], n].concat())
        .collect();
    [&(body.len() as u16).to_be_bytes()[..], &body].concat()
}

#[test]
#[ignore = "not implemented: peer certificate chain after handshake"]
fn peer_certificate_chain_after_handshake() {}

#[test]
#[ignore = "not implemented: authentication can be deferred"]
fn authentication_can_be_deferred() {}

#[test]
#[ignore = "not implemented: one write is one record"]
fn one_write_is_one_record() {}

#[test]
#[ignore = "not implemented: client final flight is one buffer"]
fn client_final_flight_is_one_buffer() {}

#[test]
fn client_negotiates_tls12_or_tls13() {
    // One front end, one ClientHello, two servers: the ServerHello decides, whatever the slicing.
    for chunk in [usize::MAX, 1] {
        let cfg = named("rdp.test").build().unwrap();
        let mut c = client(cfg.clone(), 11);
        let hello = c.take_output();
        let h = hello_of(&hello);
        assert!(h.suites.contains(&0x1301) && h.suites.contains(&0xc02b));
        let mut c13 = client(cfg.clone(), 11);
        let mut p13 = complete13(&mut c13, 0x1301, 0x001d, chunk);
        assert_eq!(c13.version(), Some(ProtocolVersion::Tls13));
        exchange13(&mut c13, &mut p13);
        let mut c12 = client(cfg.clone(), 11);
        let mut p12 = complete12(&mut c12, server12(), chunk);
        assert_eq!(c12.version(), Some(ProtocolVersion::Tls12));
        exchange12(&mut c12, &mut p12);
        // Same ClientHello octets for both: the choice is the server's.
        assert_eq!(c13.authenticator().unwrap().calls, 1);
        assert_eq!(c12.authenticator().unwrap().calls, 1);
    }
    // A HelloRetryRequest keeps the connection on the TLS 1.3 engine.
    let mut c = client(named("rdp.test").build().unwrap(), 12);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x0017);
    let hrr = p.s.hello_retry_request(&p.ch.clone(), Some(0x0017), None);
    let wire = p.records_of(&hrr);
    feed(&mut c, &wire, usize::MAX).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    // A TLS 1.2 server that sets the downgrade sentinel is refused by a client that offered 1.3.
    let mut s = server12();
    s.random[24..].copy_from_slice(&tlskit::tls12::DOWNGRADE_TLS12);
    let mut c = client(named("rdp.test").build().unwrap(), 13);
    let flight = Peer12::new(s).hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::IllegalParameter.to_u8())]
    );
}

#[test]
fn offer_policy_is_caller_supplied() {
    // The default offer, then the same builder widened and narrowed by the caller: the wire follows the value.
    let default = hello_of(&client(Config::builder().build().unwrap(), 1).take_output());
    assert!(!default.suites.contains(&0x009c) && !default.suites.contains(&0x009d));
    assert_eq!(default.groups(), [0x001d, 0x0017, 0x0018]);
    assert!(default.suites.starts_with(&[0x1301]));

    // Widened for a legacy peer: RSA key transport, behind its explicit flag, and more schemes.
    let wide = ConfigBuilder {
        allow_rsa_key_transport: true,
        cipher_suites: vec![0x1301, 0xc02b, 0xc02f, 0x009c],
        signature_schemes: vec![
            tlskit::auth::SignatureScheme(0x0403),
            tlskit::auth::SignatureScheme(0x0201),
        ],
        ..Config::builder()
    };
    let h = hello_of(&client(wide.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0x1301, 0xc02b, 0xc02f, 0x009c]);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 4, 0x04, 0x03, 0x02, 0x01]));

    // Narrowed: one group, one scheme, TLS 1.3 only.
    let narrow = ConfigBuilder {
        floor: ProtocolVersion::Tls13,
        cipher_suites: vec![0x1303],
        groups: vec![0x0017],
        signature_schemes: vec![tlskit::auth::SignatureScheme(0x0804)],
        ..Config::builder()
    };
    let h = hello_of(&client(narrow.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0x1303]);
    assert_eq!(h.groups(), [0x0017]);
    assert_eq!(h.shares()[0].0, 0x0017);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 2, 0x08, 0x04]));
    assert_eq!(ext_of(&h, 43), Some(vec![2, 3, 4]));

    // A TLS 1.2 ceiling: the TLS 1.2 hello carries the caller's suites, groups and schemes and nothing of 1.3.
    let tls12 = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xcca9, 0xc02b],
        groups: vec![0x0018, 0x001d],
        signature_schemes: vec![tlskit::auth::SignatureScheme(0x0503)],
        ..Config::builder()
    };
    let h = hello_of(&client(tls12.build().unwrap(), 1).take_output());
    assert_eq!(h.suites, [0xcca9, 0xc02b]);
    assert_eq!(h.groups(), [0x0018, 0x001d]);
    assert_eq!(ext_of(&h, 13), Some(vec![0, 2, 0x05, 0x03]));
    assert!(h.ext(43).is_none() && h.ext(51).is_none());

    // The offer is enforced as well as sent: a server that picks a suite or group outside it is refused.
    let cfg = ConfigBuilder {
        cipher_suites: vec![0x1301, 0xc02b],
        groups: vec![0x001d],
        ..Config::builder()
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 1);
    let mut s = server12();
    s.suite = 0xc02f;
    let flight = Peer12::new(s).hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
    assert_eq!(
        alerts(&c.take_output()),
        [(2, Alert::IllegalParameter.to_u8())]
    );
    let mut c = client(cfg, 1);
    let flight = Peer12::new(tls12_support::Server::new(0xc02b, tls12_support::P256))
        .hello_flight(&c.take_output());
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
}

#[test]
fn extended_main_secret_policy_and_report() {
    use ExtendedMainSecret::{Off, OfferedAndTolerated, Required};
    let with = |ems, ceiling| {
        ConfigBuilder {
            extended_main_secret: ems,
            ceiling,
            cipher_suites: if ceiling == ProtocolVersion::Tls12 {
                vec![0xc02b]
            } else {
                Config::builder().cipher_suites
            },
            ..named("rdp.test")
        }
        .build()
        .unwrap()
    };
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        for (policy, server_agrees, expect) in [
            (Required, true, Some(Some(true))),
            (Required, false, None),
            (OfferedAndTolerated, true, Some(Some(true))),
            (OfferedAndTolerated, false, Some(Some(false))),
            (Off, false, Some(Some(false))),
        ] {
            let mut c = client(with(policy, ceiling), 21);
            let mut s = server12();
            s.ems = server_agrees;
            let hello = c.take_output();
            // What was offered.
            assert_eq!(
                hello_of(&hello).ext(0x0017).is_some(),
                policy != Off,
                "{policy:?}"
            );
            let mut p = Peer12::new(s);
            let flight = p.hello_flight(&hello);
            let r = feed(&mut c, &flight, 1);
            match expect {
                None => {
                    assert!(r.is_err(), "{policy:?} {server_agrees}");
                    assert_eq!(
                        alerts(&c.take_output()),
                        [(2, Alert::HandshakeFailure.to_u8())]
                    );
                    assert!(c.extended_main_secret().is_none());
                }
                Some(report) => {
                    r.unwrap();
                    // The derivation follows: the scripted server uses the session hash only when it agreed, and
                    // checks the client's Finished with it.
                    let (wire, _) = p.second_flight(c.take_output());
                    feed(&mut c, &wire, 1).unwrap();
                    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
                    assert_eq!(
                        c.extended_main_secret(),
                        report,
                        "{policy:?} {server_agrees}"
                    );
                    assert!(!p.server.session_hash.is_empty());
                    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
                }
            }
        }
        // Off: a server that answers an extension that was never offered is refused.
        let mut c = client(with(Off, ceiling), 22);
        let flight = Peer12::new(server12()).hello_flight(&c.take_output());
        assert!(feed(&mut c, &flight, usize::MAX).is_err());
        assert_eq!(
            alerts(&c.take_output()),
            [(2, Alert::UnsupportedExtension.to_u8())]
        );
    }
    // TLS 1.3 always reports it in effect, whatever the TLS 1.2 policy.
    let mut c = client(with(Off, ProtocolVersion::Tls13), 23);
    complete13(&mut c, 0x1301, 0x001d, usize::MAX);
    assert_eq!(c.extended_main_secret(), Some(true));
}

#[test]
#[ignore = "not implemented: resumption disabled per connection"]
fn resumption_disabled_per_connection() {}

#[test]
fn sni_absent_for_ip_literal_and_alpn_optional() {
    let sni = |h: &common::tls13_peer::ParsedClientHello| ext_of(h, 0);
    // ServerNameList: list length, name_type 0 (host_name), name length, name (RFC 6066 section 3).
    let name_ext = |n: &str| {
        let mut l = ((n.len() + 3) as u16).to_be_bytes().to_vec();
        l.push(0);
        l.extend_from_slice(&(n.len() as u16).to_be_bytes());
        l.extend_from_slice(n.as_bytes());
        l
    };
    for ceiling in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let build = |name: Option<&str>, alpn: Vec<Vec<u8>>| {
            ConfigBuilder {
                ceiling,
                cipher_suites: if ceiling == ProtocolVersion::Tls12 {
                    vec![0xc02b]
                } else {
                    Config::builder().cipher_suites
                },
                server_name: name.map(str::to_owned),
                alpn,
                ..Config::builder()
            }
            .build()
            .unwrap()
        };
        // A DNS name is sent, a literal address or no name is not.
        let h = hello_of(&client(build(Some("rdp.example"), vec![]), 1).take_output());
        assert_eq!(sni(&h), Some(name_ext("rdp.example")));
        for lit in ["192.0.2.7", "2001:db8::1", "[::1]", "fe80::1%eth0"] {
            let h = hello_of(&client(build(Some(lit), vec![]), 1).take_output());
            assert_eq!(sni(&h), None, "{lit}");
            // The name still reaches the Authenticator, which is where an address is matched.
            let mut c = client(build(Some(lit), vec![]), 1);
            if ceiling == ProtocolVersion::Tls13 {
                complete13(&mut c, 0x1301, 0x001d, usize::MAX);
            } else {
                complete12(&mut c, server12(), usize::MAX);
            }
            assert_eq!(c.authenticator().unwrap().names, [Some(lit.to_owned())]);
        }
        // Names that look like addresses but are not literals stay names.
        for host in ["1.2.3", "192.0.2.256", "a.b.c.d", "10.0.0.1.example"] {
            let h = hello_of(&client(build(Some(host), vec![]), 1).take_output());
            assert_eq!(sni(&h), Some(name_ext(host)), "{host}");
        }
        let h = hello_of(&client(build(None, vec![]), 1).take_output());
        assert_eq!(sni(&h), None);
        // ALPN only when protocols are listed.
        assert_eq!(ext_of(&h, 16), None);
        let h = hello_of(
            &client(build(None, vec![b"h2".to_vec(), b"http/1.1".to_vec()]), 1).take_output(),
        );
        assert_eq!(ext_of(&h, 16), Some(alpn_list(&[b"h2", b"http/1.1"])));
    }
    // The server's choice is reported, over either version.
    let cfg = ConfigBuilder {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    let mut c = client(cfg.clone(), 2);
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
    let flight = p.flight(&[(16, alpn_list(&[b"h2"]))]);
    feed(&mut c, &flight, usize::MAX).unwrap();
    assert_eq!(c.alpn_protocol(), Some(b"h2".to_vec()));
    let mut c = client(cfg.clone(), 2);
    complete12_edit(&mut c, server12(), usize::MAX, |sh| {
        sh.exts
            .as_mut()
            .unwrap()
            .push((16, alpn_list(&[b"http/1.1"])));
    });
    assert_eq!(c.alpn_protocol(), Some(b"http/1.1".to_vec()));
    // No answer, no protocol; and an answer to an ALPN that was not offered is refused by the TLS 1.2 engine.
    let mut c = client(cfg, 2);
    complete12(&mut c, server12(), usize::MAX);
    assert_eq!(c.alpn_protocol(), None);
    let mut c = client(named("rdp.test").build().unwrap(), 2);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight_edit(&c.take_output(), |sh| {
        sh.exts.as_mut().unwrap().push((16, alpn_list(&[b"h2"])));
    });
    assert!(feed(&mut c, &flight, usize::MAX).is_err());
}

#[test]
#[ignore = "not implemented: caller can send fatal alert"]
fn caller_can_send_fatal_alert() {}

#[test]
#[ignore = "not implemented: eof without close notify is reported"]
fn eof_without_close_notify_is_reported() {}

#[test]
#[ignore = "not implemented: hello request is refused not ignored"]
fn hello_request_is_refused_not_ignored() {}

#[test]
fn random_source_failure_is_an_error() {
    let is_failure = |e: &Error| *e == Error::Invalid("random source failed");
    let cfg = named("rdp.test").build().unwrap();
    // Combined client: draws are the random, then one secret per configured group (3), then, on a TLS 1.2 server,
    // the ECDH secret. Every failure point ends the handshake; none yields a zero or repeated value on the wire.
    for n in 0..4 {
        match tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, n), FAuth::default()) {
            Err(e) => assert!(is_failure(&e), "{e:?}"),
            Ok(_) => panic!("draw {n} failed but the client was built"),
        }
    }
    let mut c =
        tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, 4), FAuth::default()).unwrap();
    let hello = c.take_output();
    let flight = Peer12::new(server12()).hello_flight(&hello);
    let e = feed(&mut c, &flight, usize::MAX).unwrap_err();
    assert!(is_failure(&e), "{e:?}");
    // Nothing of the failed flight was sent: only the fatal internal_error alert, unprotected.
    let out = c.take_output();
    assert_eq!(out, [21, 3, 3, 0, 2, 2, Alert::InternalError.to_u8()]);
    assert!(c.is_closed() && !c.is_established());
    assert!(c.handle_input(&[0]).is_err());
    assert!(c.send_application_data(b"x").is_err());
    assert!(c.take_output().is_empty());
    // The same source failing later than every need changes nothing; a TLS 1.3 server needs no later draw.
    let mut c =
        tlskit::tls::Client::new(cfg.clone(), rng_failing_at(5, 4), FAuth::default()).unwrap();
    let mut p = Peer13::new(&c.take_output(), 0x1301, 0x001d);
    let flight = p.flight(&[]);
    feed(&mut c, &flight, usize::MAX).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let mut c = tlskit::tls::Client::new(cfg, rng_failing_at(5, 5), FAuth::default()).unwrap();
    complete12(&mut c, server12(), usize::MAX);
    // A TLS 1.2 client: the random, then the ECDH secret.
    let cfg12 = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: vec![0xc02b],
        ..named("rdp.test")
    }
    .build()
    .unwrap();
    assert!(matches!(
        tlskit::tls::Client::new(cfg12.clone(), rng_failing_at(5, 0), FAuth::default()),
        Err(ref e) if is_failure(e)
    ));
    let mut c =
        tlskit::tls::Client::new(cfg12.clone(), rng_failing_at(5, 1), FAuth::default()).unwrap();
    let flight = Peer12::new(server12()).hello_flight(&c.take_output());
    assert!(is_failure(&feed(&mut c, &flight, 1).unwrap_err()));
    assert_eq!(
        c.take_output(),
        [21, 3, 3, 0, 2, 2, Alert::InternalError.to_u8()]
    );
}

#[test]
fn input_split_at_every_octet() {
    // Whatever the slicing, the client does the same: identical output octets, events and result.
    let cfg = named("rdp.test").build().unwrap();
    let run13 = |chunk: usize| {
        let mut c = client(cfg.clone(), 31);
        let mut p = Peer13::new(&c.take_output(), 0x1303, 0x001d);
        let mut flight = p.flight(&[]);
        let mut wire = Vec::new();
        p.tx.write(
            tlskit::record::ContentType::ApplicationData,
            b"hello",
            &mut wire,
        )
        .unwrap();
        flight.extend_from_slice(&wire);
        feed(&mut c, &flight, chunk).unwrap();
        let mut ev = vec![];
        while let Some(e) = c.poll_event() {
            ev.push(e);
        }
        (c.take_output(), ev)
    };
    let run12 = |chunk: usize| {
        let mut c = client(cfg.clone(), 31);
        let mut p = Peer12::new(server12());
        let flight = p.hello_flight(&c.take_output());
        feed(&mut c, &flight, chunk).unwrap();
        let out = c.take_output();
        let (mut wire, _) = p.second_flight(out.clone());
        p.tx.write(
            tlskit::record::ContentType::ApplicationData,
            b"hello",
            &mut wire,
        )
        .unwrap();
        feed(&mut c, &wire, chunk).unwrap();
        let mut ev = vec![];
        while let Some(e) = c.poll_event() {
            ev.push(e);
        }
        (out, ev)
    };
    let whole13 = run13(usize::MAX);
    assert_eq!(
        whole13.1,
        [
            Event::HandshakeComplete,
            Event::ApplicationData(b"hello".to_vec())
        ]
    );
    let whole12 = run12(usize::MAX);
    assert_eq!(
        whole12.1,
        [
            Event::HandshakeComplete,
            Event::ApplicationData(b"hello".to_vec())
        ]
    );
    for chunk in (1..=9).chain([64, 1000]) {
        assert_eq!(run13(chunk), whole13, "TLS 1.3, chunk {chunk}");
        assert_eq!(run12(chunk), whole12, "TLS 1.2, chunk {chunk}");
    }
    // The first octets of the ServerHello alone decide nothing: no error, no output, no version yet.
    let mut c = client(cfg, 31);
    let mut p = Peer12::new(server12());
    let flight = p.hello_flight(&c.take_output());
    c.take_output();
    feed(&mut c, &flight[..9], 1).unwrap();
    assert!(c.version().is_none() && c.take_output().is_empty());
}

#[test]
#[ignore = "not implemented: dtls handshake fits 1132 octet datagrams"]
fn dtls_handshake_fits_1132_octet_datagrams() {}

#[test]
#[ignore = "not implemented: dtls retransmit timeouts are settings"]
fn dtls_retransmit_timeouts_are_settings() {}

#[test]
#[ignore = "not implemented: dtls output is one datagram per item"]
fn dtls_output_is_one_datagram_per_item() {}
