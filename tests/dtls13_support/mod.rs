//! Test support for the DTLS 1.3 handshake rows: a deterministic simulated network (loss, duplication, reordering by
//! jitter, drop of chosen datagrams) between the crate's own client and server, the shared constructors, and the
//! record-level helpers the scripted peers use. Nothing here is used by the library.
#![allow(dead_code)]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::field_reassign_with_default
)]

use std::collections::VecDeque;

use crate::common::Rng;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::dtls13_client::{Client, Config as ClientCfg};
use tlskit::dtls13_server::{Config as ServerCfg, Server};
use tlskit::error::Alert;
use tlskit::error::Error;
use tlskit::hash::Hash;
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{Random, RandomError};
use tlskit::{dtls13_client::Event, p256};
use tlskit::{ecdsa, sha2::Sha256};

pub const ADDRESS: &[u8] = b"198.51.100.7:50123";
pub const SECRET: [u8; 32] = [0x5a; 32];
pub const ECDSA256_SECRET: [u8; 32] = [0x42; 32];

/// What the authenticator was asked.
#[derive(Clone, Debug)]
pub struct Call {
    pub name: Option<String>,
    pub chain: Vec<Vec<u8>>,
    pub scheme: u16,
    pub content: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Verifies the CertificateVerify signature with the known test key, the way a real `Authenticator` would after
/// parsing the leaf: the "certificate" is opaque here.
#[derive(Default)]
pub struct Auth {
    pub reject: Option<Alert>,
    pub calls: Vec<Call>,
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls.push(Call {
            name: a.server_name.map(str::to_owned),
            chain: a.certificates.iter().map(|c| c.to_vec()).collect(),
            scheme: a.scheme.0,
            content: a.signed_content.to_vec(),
            signature: a.signature.to_vec(),
        });
        if let Some(alert) = self.reject {
            return Verdict::Reject(alert);
        }
        let pk = p256::SecretKey::from_bytes(&ECDSA256_SECRET)
            .unwrap()
            .public_key();
        let digest = Sha256::digest(a.signed_content);
        if a.scheme.0 == 0x0403
            && ecdsa::p256::verify_der(&pk, digest.as_bytes(), a.signature).is_ok()
        {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

/// A deterministic `tlskit::tls::Random`.
pub struct TestRandom(pub Rng);

impl Random for TestRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
        Ok(())
    }
}

pub fn random(seed: u64) -> Box<dyn Random + Send> {
    Box::new(TestRandom(Rng(seed)))
}

/// A certificate chain big enough that the Certificate message needs several fragments at small datagram sizes. The
/// engines treat it as opaque, as does `Auth`, which checks only the signature with the known key.
pub fn big_chain() -> Vec<Vec<u8>> {
    (0..3u8)
        .map(|i| {
            let mut c = vec![0x30, 0x82, 0x02, i];
            c.extend((0..600).map(|k| (k as u8).wrapping_mul(7).wrapping_add(i)));
            c
        })
        .collect()
}

pub fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap())
}

pub fn client_cfg(pmtu: usize) -> ClientCfg {
    let mut c = ClientCfg::default();
    c.server_name = Some("example.test".to_owned());
    c.pmtu = pmtu;
    c
}

pub fn server_cfg(pmtu: usize) -> ServerCfg {
    let mut c = ServerCfg::new(big_chain(), ADDRESS.to_vec(), SECRET);
    c.pmtu = pmtu;
    c
}

pub fn new_client(cfg: ClientCfg, seed: u64) -> Client<Auth> {
    Client::new(cfg, random(seed), Auth::default(), 0).unwrap()
}

pub fn new_server(cfg: ServerCfg, seed: u64) -> Server<EcdsaSigner> {
    Server::new(cfg, random(seed), signer()).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, Debug, Default)]
pub struct Net {
    pub latency_ms: u64,
    /// Extra delay drawn from `0..jitter_ms` per datagram (reorders when larger than the spacing of sends).
    pub jitter_ms: u64,
    /// Chance of loss per datagram in 1/1000.
    pub loss_permille: u64,
    /// Chance of a duplicate in 1/1000.
    pub dup_permille: u64,
    /// Datagrams (by global transmit index) that are dropped.
    pub drop: Vec<usize>,
    /// Datagrams (by global transmit index) delivered twice.
    pub duplicate: Vec<usize>,
}

pub struct Sim {
    pub client: Client<Auth>,
    pub server: Server<EcdsaSigner>,
    pub net: Net,
    pub now: u64,
    pub rng: Rng,
    queue: Vec<(u64, u64, Dir, Vec<u8>)>,
    counter: u64,
    pub transmitted: usize,
    /// Every datagram sent: direction, bytes, whether the network dropped it, send time.
    pub log: Vec<(Dir, Vec<u8>, bool, u64)>,
    pub cevents: Vec<Event>,
    pub sevents: Vec<Event>,
    pub cerr: Option<Error>,
    pub serr: Option<Error>,
}

impl Sim {
    pub fn new(client: Client<Auth>, server: Server<EcdsaSigner>, net: Net, seed: u64) -> Self {
        Self {
            client,
            server,
            net,
            now: 0,
            rng: Rng(seed),
            queue: Vec::new(),
            counter: 0,
            transmitted: 0,
            log: Vec::new(),
            cevents: Vec::new(),
            sevents: Vec::new(),
            cerr: None,
            serr: None,
        }
    }

    fn send(&mut self, dir: Dir, d: Vec<u8>) {
        let idx = self.transmitted;
        self.transmitted += 1;
        let lost = self.net.drop.contains(&idx)
            || (self.net.loss_permille > 0 && self.rng.next_u64() % 1000 < self.net.loss_permille);
        self.log.push((dir, d.clone(), lost, self.now));
        if lost {
            return;
        }
        let dup = self.net.duplicate.contains(&idx)
            || (self.net.dup_permille > 0 && self.rng.next_u64() % 1000 < self.net.dup_permille);
        for _ in 0..if dup { 2 } else { 1 } {
            let jitter = if self.net.jitter_ms > 0 {
                self.rng.next_u64() % self.net.jitter_ms
            } else {
                0
            };
            self.counter += 1;
            self.queue.push((
                self.now + self.net.latency_ms + jitter,
                self.counter,
                dir,
                d.clone(),
            ));
        }
    }

    pub fn flush(&mut self) {
        while let Some(d) = self.client.poll_transmit() {
            self.send(Dir::ClientToServer, d);
        }
        while let Some(d) = self.server.poll_transmit() {
            self.send(Dir::ServerToClient, d);
        }
        while let Some(e) = self.client.poll_event() {
            self.cevents.push(e);
        }
        while let Some(e) = self.server.poll_event() {
            self.sevents.push(e);
        }
    }

    /// Runs the clock forward until `now >= until` or nothing is left to happen.
    pub fn run(&mut self, until: u64) {
        self.flush();
        loop {
            let next_delivery = self.queue.iter().map(|q| (q.0, q.1)).min();
            let next_timer = [self.client.next_deadline(), self.server.next_deadline()]
                .into_iter()
                .flatten()
                .min();
            let t = match (next_delivery.map(|d| d.0), next_timer) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => return,
            };
            if t > until {
                self.now = until;
                return;
            }
            self.now = self.now.max(t);
            if let Some(&(at, ord)) = next_delivery.as_ref() {
                if at <= self.now {
                    let i = self
                        .queue
                        .iter()
                        .position(|q| q.0 == at && q.1 == ord)
                        .unwrap();
                    let (_, _, dir, d) = self.queue.remove(i);
                    match dir {
                        Dir::ClientToServer => {
                            if let Err(e) = self.server.handle_datagram(self.now, &d) {
                                self.serr = Some(e);
                            }
                        }
                        Dir::ServerToClient => {
                            if let Err(e) = self.client.handle_datagram(self.now, &d) {
                                self.cerr = Some(e);
                            }
                        }
                    }
                    self.flush();
                    continue;
                }
            }
            if self.client.next_deadline().is_some_and(|d| d <= self.now) {
                if let Err(e) = self.client.handle_timeout(self.now) {
                    self.cerr = Some(e);
                }
            }
            if self.server.next_deadline().is_some_and(|d| d <= self.now) {
                if let Err(e) = self.server.handle_timeout(self.now) {
                    self.serr = Some(e);
                }
            }
            self.flush();
            if self.cerr.is_some() || self.serr.is_some() {
                return;
            }
        }
    }

    pub fn handshake_done(&self) -> bool {
        self.client.is_established() && self.server.is_established()
    }

    pub fn datagrams(&self, dir: Dir) -> Vec<&Vec<u8>> {
        self.log
            .iter()
            .filter(|l| l.0 == dir)
            .map(|l| &l.1)
            .collect()
    }
}

pub fn events_have(events: &[Event], pred: impl Fn(&Event) -> bool) -> bool {
    events.iter().any(pred)
}

pub fn app_data(events: &[Event]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d.clone()),
            _ => None,
        })
        .collect()
}

pub type Queue = VecDeque<Vec<u8>>;
