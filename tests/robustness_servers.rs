//! Panic freedom and fail-closed behaviour of the two server engines (ROADMAP row
//! `robustness_servers::servers_survive_corruption`), the server-side counterpart of `tests/robustness.rs`.
//!
//! Same method, no dependency: a deterministic xorshift PRNG, `catch_unwind` and a time limit around every call, a
//! valid client flight produced by the crate's own clients against the servers over loopback, then
//! (a) byte mutations of every client message and of the whole client octet stream (truncate at every length, flip
//! every bit, set octets, insert, delete, force 16 and 24 bit length windows to 0x0000/0xffff/0xffffff, swap words,
//! duplicate a range, append, several at once), (b) structural mutations of the message list (delete, duplicate,
//! reorder, insert, stop early, append), (c) hostile lengths (a 0xffffff handshake header, 0xffff record lengths, a
//! never-ending handshake message) and random byte strings of random length into every entry point, (d) random
//! operation sequences on an established connection and hostile configurations.
//!
//! Invariants (the engines of `tls12_server` and `tls13_server`): no panic; bounded input retained and bounded time;
//! after an error every call errors, nothing more is queued for the peer, at most one fatal alert record is ever
//! sent, no `Established`/`HandshakeComplete` is reported after the failure, TLS 1.3 secrets are gone; a corrupted
//! flight never reaches `Established`: the octets accepted up to it equal the genuine flight (stream form modulo the
//! record version octets and the optional compatibility ChangeCipherSpec).
//!
//! Sizing as in `tests/robustness.rs`: a debug `cargo test` runs a spread sample (about a minute for the longest
//! test), a release build or `TLSKIT_ROBUSTNESS=full` runs every position and 100 000 random inputs per entry point.
//! No test is `#[ignore]`d for speed (`tests/roadmap_rows.rs` allows an ignored test only as the stub of an open row).
//! The decision "the engine, not the stream, owns the alert count" is explained in `docs/notes/robustness.md`.
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::format_collect,
    clippy::while_let_loop,
    clippy::manual_flatten,
    clippy::redundant_slicing,
    clippy::useless_vec,
    unknown_lints,
    clippy::cloned_ref_to_slice_refs
)]

mod cache_support;
mod common;
mod tls12_support;
#[path = "common/tlsmut.rs"]
mod tlsmut;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::hex;
use tlskit::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientCredential, ClientSigner, ServerAuth,
    SignatureScheme, Verdict,
};
use tlskit::record::{
    ContentType, DEFAULT_HANDSHAKE_LIMIT, Tls12Receiver, Tls12Sender, Tls12Suite, Tls12WriteKeys,
    Tls13Receiver, Tls13Sender, Tls13Suite,
};
use tlskit::resume::{ExternalPsk, KdfHash, MemoryPskStore, MemorySessionStore, Policy12};
use tlskit::rsa::RsaPublicKey;
use tlskit::tls12::Resume12;
use tlskit::tls12::{self, Output};
use tlskit::tls12_msg::{CipherSuite as Cs12, NamedGroup as Ng12};
use tlskit::tls12_server as s12;
use tlskit::tls12_server_resume::{CacheState12, Resumption12, SessionCache12, SharedCache12};
use tlskit::tls13::{self, Action, Level};
use tlskit::tls13::{ClientExtension, PskConfig, ResumeConfig};
use tlskit::tls13_server_resume::{
    EarlyDataPolicy, ExternalPskConfig, ReplayDefence, ReplayState, Resumption13, TicketKey,
};
use tlskit::{Alert, Error};

// ---------------------------------------------------------------------------------------------------------------
// The harness (the same as `tests/robustness.rs`, which is a separate test binary).

/// xorshift64*: deterministic, no dependency.
struct Xs(u64);

impl Xs {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

fn name_seed(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// How much of the sweep to run.
#[derive(Clone, Copy)]
struct Budget {
    /// Most mutated inputs per mutation kind and seed (`usize::MAX`: every position).
    per_kind: usize,
    /// Random inputs per entry point.
    random: usize,
}

const FULL: Budget = Budget {
    per_kind: usize::MAX,
    random: 100_000,
};

/// Debug builds run a spread sample; release builds, and any build with `TLSKIT_ROBUSTNESS=full`, run everything.
fn budget() -> Budget {
    let full = std::env::var("TLSKIT_ROBUSTNESS").is_ok_and(|v| v == "full");
    if full || !cfg!(debug_assertions) {
        FULL
    } else {
        Budget {
            per_kind: 24,
            random: 2000,
        }
    }
}

impl Budget {
    fn div(self, n: usize) -> Self {
        Self {
            per_kind: if self.per_kind == usize::MAX {
                usize::MAX
            } else {
                (self.per_kind / n).max(3)
            },
            random: (self.random / n).max(40),
        }
    }
}

fn time_limit() -> Duration {
    Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 5 })
}

fn show(b: &[u8]) -> String {
    let h = hex(b);
    if h.len() > 800 {
        format!("{} octets: {}...", b.len(), &h[..800])
    } else {
        format!("{} octets: {h}", b.len())
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic".into()
    }
}

/// Runs `f`; a panic or a run over the time limit is a failure that names the entry point, the mutation and the input.
fn guard<R>(what: &str, kind: &str, input: &[u8], f: impl FnOnce() -> R) -> R {
    guard_within(time_limit(), what, kind, input, f)
}

fn guard_within<R>(
    limit: Duration,
    what: &str,
    kind: &str,
    input: &[u8],
    f: impl FnOnce() -> R,
) -> R {
    let t = Instant::now();
    let r = catch_unwind(AssertUnwindSafe(f));
    let el = t.elapsed();
    match r {
        Ok(v) => {
            assert!(
                el < limit,
                "{what} [{kind}]: {el:?} (over the time limit) on {}",
                show(input)
            );
            v
        }
        Err(p) => panic!(
            "{what} [{kind}]: PANIC `{}` on {}",
            panic_text(&p),
            show(input)
        ),
    }
}

/// Indices spread over `0..n`, at most `per_kind` of them.
fn picks(n: usize, per_kind: usize, rng: &mut Xs) -> Vec<usize> {
    if n == 0 {
        return Vec::new();
    }
    let step = n.div_ceil(per_kind.max(1)).max(1);
    let start = if step > 1 { rng.below(step) } else { 0 };
    (start..n).step_by(step).collect()
}

fn cap(b: Budget, n: usize) -> usize {
    b.per_kind.min(n.max(1) * 2).min(20_000)
}

/// Every systematic mutation of `input` (all positions in the full budget, an even spread otherwise).
fn mutate(input: &[u8], b: Budget, rng: &mut Xs, f: &mut dyn FnMut(&[u8], &str)) {
    let n = input.len();
    for len in picks(n + 1, b.per_kind, rng) {
        f(&input[..len], "truncate");
    }
    for bit in picks(n * 8, b.per_kind, rng) {
        let mut m = input.to_vec();
        m[bit / 8] ^= 1 << (bit % 8);
        f(&m, "bit flip");
    }
    for i in picks(n, b.per_kind, rng) {
        for v in [0x00u8, 0xff] {
            let mut m = input.to_vec();
            m[i] = v;
            f(&m, "set octet");
        }
    }
    for i in picks(n + 1, b.per_kind, rng) {
        for v in [0x00u8, 0xff] {
            let mut m = input.to_vec();
            m.insert(i, v);
            f(&m, "insert octet");
        }
    }
    for i in picks(n, b.per_kind, rng) {
        let mut m = input.to_vec();
        m.remove(i);
        f(&m, "delete octet");
    }
    // Hostile length fields wherever a 16 or 24 bit field could sit.
    for i in picks(n, b.per_kind, rng) {
        if i + 2 <= n {
            for v in [[0xffu8, 0xff], [0, 0], [0x80, 0]] {
                let mut m = input.to_vec();
                m[i..i + 2].copy_from_slice(&v);
                f(&m, "u16 field");
            }
        }
        if i + 3 <= n {
            for v in [[0xffu8, 0xff, 0xff], [0, 0, 0]] {
                let mut m = input.to_vec();
                m[i..i + 3].copy_from_slice(&v);
                f(&m, "u24 field");
            }
        }
    }
    // Swap two 16 bit words (swapped length fields) and duplicate a range (a repeated message or field).
    if n >= 4 {
        for _ in 0..cap(b, n) / 2 {
            let i = rng.below(n - 1);
            let j = rng.below(n - 1);
            let mut m = input.to_vec();
            m.swap(i, j);
            m.swap(i + 1, j + 1);
            f(&m, "swap words");
        }
    }
    if n >= 2 {
        for _ in 0..cap(b, n) / 2 {
            let a = rng.below(n);
            let c = a + 1 + rng.below(n - a);
            let mut m = input[..c].to_vec();
            m.extend_from_slice(&input[a..c]);
            m.extend_from_slice(&input[c..]);
            f(&m, "duplicate range");
        }
    }
    for k in [1usize, 2, 3, 4, 5, 8, 16, 257] {
        for v in [0x00u8, 0xff] {
            let mut m = input.to_vec();
            m.extend(std::iter::repeat_n(v, k));
            f(&m, "append");
        }
    }
    // Several corruptions at once.
    for _ in 0..cap(b, n) / 2 {
        let mut m = input.to_vec();
        for _ in 0..1 + rng.below(6) {
            if m.is_empty() {
                break;
            }
            let i = rng.below(m.len());
            match rng.below(4) {
                0 => m[i] = rng.next() as u8,
                1 => m[i] ^= 1 << rng.below(8),
                2 => {
                    m.remove(i);
                }
                _ => m.insert(i, rng.next() as u8),
            }
        }
        f(&m, "havoc");
    }
}

/// Mutations per message and per stream that keep the framing (`tests/common/tlsmut.rs`): an extension or an inner
/// vector changed and every enclosing length written again, so the parsers under the outer ones are reached. Cheap
/// beside the positions above and reaching what a thin sample of them does not.
fn structured(b: Budget) -> usize {
    if b.per_kind == usize::MAX { 3000 } else { 160 }
}

fn mutate_structured(input: &[u8], b: Budget, rng: &mut Xs, f: &mut dyn FnMut(&[u8], &str)) {
    for _ in 0..structured(b) {
        if let Some((m, kind)) = tlsmut::mutate(&mut |n| rng.below(n), input) {
            f(&m, &kind);
        }
    }
}

/// The decoder sweep: the seeds as they are, every mutation of each, and random strings of random length.
fn sweep(name: &str, seeds: &[Vec<u8>], b: Budget, run: &dyn Fn(&[u8])) {
    let mut rng = Xs::new(name_seed(name));
    for s in seeds {
        guard(name, "valid seed", s, || run(s));
        mutate(s, b, &mut rng, &mut |m, kind| {
            guard(name, kind, m, || run(m))
        });
    }
    for _ in 0..b.random {
        let len = rng.below(4097);
        let m = rng.bytes(len);
        guard(name, "random", &m, || run(&m));
    }
    // Random strings that start like a seed reach deeper than uniform noise.
    for _ in 0..b.random / 2 {
        if seeds.is_empty() {
            break;
        }
        let s = &seeds[rng.below(seeds.len())];
        let keep = rng.below(s.len() + 1);
        let mut m = s[..keep].to_vec();
        let tail = rng.below(64);
        m.extend(rng.bytes(tail));
        guard(name, "seed prefix + random", &m, || run(&m));
    }
}

fn structural<T: Clone>(valid: &[T], pool: &[T], f: &mut dyn FnMut(&[T], &str)) {
    let n = valid.len();
    for i in 0..n {
        let mut v = valid.to_vec();
        v.remove(i);
        f(&v, "delete message");
        let mut v = valid.to_vec();
        v.insert(i, valid[i].clone());
        f(&v, "duplicate message");
        for j in i + 1..n {
            let mut v = valid.to_vec();
            v.swap(i, j);
            f(&v, "reorder messages");
        }
        for p in pool {
            let mut v = valid.to_vec();
            v.insert(i, p.clone());
            f(&v, "insert message");
        }
        let mut v = valid.to_vec();
        v.truncate(i);
        f(&v, "stop early");
    }
    for p in pool {
        let mut v = valid.to_vec();
        v.push(p.clone());
        f(&v, "append message");
    }
}

fn rng_cut(len: usize, kind: &str) -> usize {
    // deterministic split point derived from the input, so a failure reproduces
    (len * 7 + kind.len() * 13) % (len.max(1))
}

/// The record version of a plaintext record is not covered by anything (RFC 9846 appendix E: `legacy_record_version`
/// MUST be ignored), and a TLS 1.3 server may or may not see the optional compatibility ChangeCipherSpec records;
/// two streams that differ only there are the same stream.
fn norm_stream(stream: &[u8], strip_ccs: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= stream.len() {
        let len = 5 + usize::from(u16::from_be_bytes([stream[at + 3], stream[at + 4]]));
        let end = (at + len).min(stream.len());
        if !(strip_ccs && stream[at] == 20) {
            let mut rec = stream[at..end].to_vec();
            rec[1] = 3;
            rec[2] = 3;
            out.extend_from_slice(&rec);
        }
        at = end;
    }
    out.extend_from_slice(&stream[at..]);
    out
}

fn stream_starts_with(stream: &[u8], prefix: &[u8], strip_ccs: bool) -> bool {
    norm_stream(stream, strip_ccs).starts_with(&norm_stream(prefix, strip_ccs))
}

/// Client events: a handshake message, a ChangeCipherSpec record body, an alert record body or a 0-RTT application
/// data record body.
#[derive(Clone, Debug)]
enum Ev {
    Hs(Vec<u8>),
    Ccs(Vec<u8>),
    Alert(Vec<u8>),
    Early(Vec<u8>),
}

impl Ev {
    fn bytes(&self) -> &[u8] {
        match self {
            Ev::Hs(b) | Ev::Ccs(b) | Ev::Alert(b) | Ev::Early(b) => b,
        }
    }
    fn with(&self, m: &[u8]) -> Ev {
        match self {
            Ev::Hs(_) => Ev::Hs(m.to_vec()),
            Ev::Ccs(_) => Ev::Ccs(m.to_vec()),
            Ev::Alert(_) => Ev::Alert(m.to_vec()),
            Ev::Early(_) => Ev::Early(m.to_vec()),
        }
    }
}

fn flat(evs: &[Ev]) -> Vec<u8> {
    evs.iter().flat_map(|e| e.bytes().to_vec()).collect()
}

/// The handshake messages up to and including event `upto` that the transcript hashes.
fn hs_upto(evs: &[Ev], upto: usize) -> Vec<&[u8]> {
    evs[..=upto.min(evs.len().saturating_sub(1))]
        .iter()
        .filter_map(|e| match e {
            Ev::Hs(m) => Some(m.as_slice()),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// The one interface both servers are driven through, so the fail-closed checks are written once and can themselves
// be checked against a deliberately broken implementation (`harness_catches_planted_defects`).

trait Conn {
    fn feed(&mut self, d: &[u8]) -> Result<(), Error>;
    fn out(&mut self) -> Vec<u8>;
    /// Drains the events; true when a handshake-complete event was among them.
    fn complete_event(&mut self) -> bool;
    /// True after a fatal error.
    fn dead(&self) -> bool;
    /// True while the handshake is complete and the connection open.
    fn up(&self) -> bool;
    fn send(&mut self, d: &[u8]) -> Result<(), Error>;
    /// Closes (the result is irrelevant) and returns what was queued.
    fn close_out(&mut self) -> Vec<u8>;
}

impl Conn for s12::Server {
    fn feed(&mut self, d: &[u8]) -> Result<(), Error> {
        self.handle_input(d)
    }
    fn out(&mut self) -> Vec<u8> {
        self.take_output()
    }
    fn complete_event(&mut self) -> bool {
        let mut done = false;
        while let Some(e) = self.poll_event() {
            done |= matches!(e, tls12::Event::HandshakeComplete);
        }
        done
    }
    fn dead(&self) -> bool {
        self.is_closed()
    }
    fn up(&self) -> bool {
        self.is_established()
    }
    fn send(&mut self, d: &[u8]) -> Result<(), Error> {
        self.send_application_data(d)
    }
    fn close_out(&mut self) -> Vec<u8> {
        let _ = self.close();
        self.take_output()
    }
}

impl<S: tls13::Signer> Conn for tls13::Server<S> {
    fn feed(&mut self, d: &[u8]) -> Result<(), Error> {
        self.handle_input(d)
    }
    fn out(&mut self) -> Vec<u8> {
        self.take_output()
    }
    fn complete_event(&mut self) -> bool {
        let mut done = false;
        while let Some(e) = self.poll_event() {
            done |= matches!(e, tls13::Event::HandshakeComplete);
        }
        done
    }
    fn dead(&self) -> bool {
        self.is_dead()
    }
    fn up(&self) -> bool {
        self.is_connected()
    }
    fn send(&mut self, d: &[u8]) -> Result<(), Error> {
        self.send_application_data(d)
    }
    fn close_out(&mut self) -> Vec<u8> {
        self.close();
        self.take_output()
    }
}

/// Feeds `stream` to a fresh connection in pieces cut at `splits`; returns `(failed, handshake complete)` and panics
/// (reported by `guard`) on a fail-closed violation. `alerts` counts the fatal alert records in what the server sent.
fn drive<C: Conn>(
    mk: &dyn Fn() -> C,
    alerts: &mut dyn FnMut(&[u8]) -> usize,
    stream: &[u8],
    valid_prefix: Option<(&[u8], bool)>,
    splits: &[usize],
) -> (bool, bool) {
    let mut c = mk();
    let mut failed = false;
    let mut est = false;
    let mut fatal = 0;
    let mut cuts = vec![0usize];
    cuts.extend(splits.iter().map(|s| (*s).min(stream.len())));
    cuts.push(stream.len());
    cuts.sort_unstable();
    for w in cuts.windows(2) {
        let was_failed = failed;
        let r = c.feed(&stream[w[0]..w[1]]);
        let out = c.out();
        if was_failed {
            assert!(out.is_empty(), "output queued after a failure");
        }
        fatal += alerts(&out);
        if c.complete_event() {
            assert!(!was_failed, "handshake complete reported after a failure");
            est = true;
        }
        match r {
            Ok(()) => assert!(!failed, "input accepted after a failure"),
            Err(_) => {
                failed = true;
                assert!(c.dead(), "a failed connection is not dead");
                assert!(!c.up(), "a failed connection is still up");
            }
        }
        if failed {
            assert!(c.send(b"x").is_err(), "a failed connection sends data");
        }
    }
    assert!(fatal <= 1, "{fatal} fatal alert records sent");
    if failed {
        for probe in [stream, &[0u8; 1], &[]] {
            assert!(c.feed(probe).is_err(), "failed server accepted input");
            assert!(c.out().is_empty(), "failed server produced output");
            assert!(!c.complete_event(), "event after a failure");
        }
        let o = c.close_out();
        assert!(o.is_empty(), "failed server sent on close");
        assert!(!c.up());
    }
    if let (true, Some((prefix, strip_ccs))) = (est, valid_prefix) {
        assert!(
            stream_starts_with(stream, prefix, strip_ccs),
            "a corrupted stream completed the handshake"
        );
    }
    (failed, est)
}

// ---------------------------------------------------------------------------------------------------------------
// TLS 1.2 server.

/// A signer that signs nothing: the clients of the sweep accept any signature (the Finished messages cover the
/// transcript, which holds the signature), so the sweep costs no ECDSA or RSA signing.
struct Cheap12(s12::SignerKind, Vec<SignatureScheme>);

impl s12::Signer for Cheap12 {
    fn kind(&self) -> s12::SignerKind {
        self.0
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.1
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

fn cfg12() -> s12::ServerConfig {
    let ec = s12::Credential::ecdhe(
        tls12_support::chain(),
        Box::new(Cheap12(
            s12::SignerKind::Ecdsa,
            vec![SignatureScheme(0x0403), SignatureScheme(0x0503)],
        )),
    );
    let rsa = s12::Credential::ecdhe(
        vec![b"\x30\x05rsa!!".to_vec()],
        Box::new(Cheap12(
            s12::SignerKind::Rsa,
            vec![SignatureScheme(0x0401), SignatureScheme(0x0501)],
        )),
    )
    .with_rsa_decryption_key(tls12_support::rsa_private());
    s12::ServerConfig::new(vec![ec, rsa]).with_rsa_key_transport()
}

/// Accepts any signature and any certificate for RSA key transport.
struct AcceptAll12;

impl Authenticator for AcceptAll12 {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
    fn authenticate_rsa_key_transport(
        &mut self,
        _: Option<&str>,
        _: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        Ok(tls12_support::rsa_public())
    }
}

const SERVER_SEED12: u64 = 9;

/// What the client and the server add to the plain certificate handshake of a TLS 1.2 script.
#[derive(Clone, Default)]
enum Flavor12 {
    #[default]
    Full,
    /// The server requires a client certificate and the client sends one.
    ClientAuth,
    /// The server asks and the client has none: an empty Certificate.
    ClientAuthDeclined,
    /// An abbreviated handshake by session ticket.
    Ticket,
    /// An abbreviated handshake by session id, out of this cache.
    SessionId(Arc<Mutex<CacheState12>>),
}

/// A cache that answers the first use (the lookup of a connection) and drops what comes after it, so that a failed
/// connection of the sweep does not forget the session for the next one (the server removes a session on a fatal alert).
struct ReadOnce {
    state: Arc<Mutex<CacheState12>>,
    used: AtomicBool,
}

impl SharedCache12 for ReadOnce {
    fn with(&self, f: &mut dyn FnMut(&mut CacheState12)) {
        if !self.used.swap(true, Ordering::Relaxed) {
            f(&mut self.state.lock().unwrap());
        }
    }
}

fn resumption12(f: &Flavor12) -> Option<Resumption12> {
    let mut r = Resumption12 {
        now_ms: T1,
        ..Resumption12::default()
    };
    match f {
        Flavor12::Ticket => r.ticket_keys = Some(TicketKey::new([0x7e; 32]).into()),
        Flavor12::SessionId(state) => {
            r.cache = Some(SessionCache12::new(ReadOnce {
                state: state.clone(),
                used: AtomicBool::new(false),
            }));
        }
        _ => return None,
    }
    Some(r)
}

fn cfg12f(f: &Flavor12) -> s12::ServerConfig {
    let mut c = cfg12();
    c.client_auth = match f {
        Flavor12::ClientAuth => Some(ClientAuthConfig::required()),
        Flavor12::ClientAuthDeclined => Some(ClientAuthConfig::optional()),
        _ => None,
    };
    c
}

fn server12_of(f: &Flavor12) -> s12::ServerHandshake {
    let mut s = s12::ServerHandshake::new(cfg12f(f), tls12_support::random(SERVER_SEED12))
        .unwrap()
        .with_client_authenticator(Box::new(AcceptClient));
    if let Some(r) = resumption12(f) {
        s = s.with_resumption(r);
    }
    s
}

fn stream_server12_of(f: &Flavor12) -> s12::Server {
    let mut s = s12::Server::new(cfg12f(f), tls12_support::random(SERVER_SEED12))
        .unwrap()
        .with_client_authenticator(Box::new(AcceptClient));
    if let Some(r) = resumption12(f) {
        s = s.with_resumption(r);
    }
    s
}

fn server12() -> s12::ServerHandshake {
    server12_of(&Flavor12::Full)
}

fn stream_server12() -> s12::Server {
    stream_server12_of(&Flavor12::Full)
}

struct Script12 {
    name: String,
    suite: u16,
    flavor: Flavor12,
    /// ClientHello, [Certificate], [ClientKeyExchange], [CertificateVerify], ChangeCipherSpec, Finished,
    /// close_notify.
    evs: Vec<Ev>,
    fin: usize,
    client_write: (Vec<u8>, Vec<u8>),
    server_write: (Vec<u8>, Vec<u8>),
}

/// One handshake of the crate's client against `server12_of(flavor)`; returns the client's messages, the two write
/// keys and the client engine.
fn handshake12(
    suite: u16,
    group: u16,
    flavor: &Flavor12,
    mut server: s12::ServerHandshake,
    resume: Option<Resume12>,
) -> (
    Vec<Vec<u8>>,
    Script12Keys,
    Script12Keys,
    tls12::Handshake,
    s12::ServerHandshake,
) {
    let cfg = tls12::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![Cs12(suite)],
        groups: vec![Ng12(group)],
        allow_rsa_key_transport: matches!(suite, 0x009c | 0x009d),
        ..tls12::Config::default()
    };
    let rng = tls12_support::random(1);
    let (mut c, ch) = match resume {
        Some(r) => tls12::Handshake::new_resuming(cfg, rng, r).unwrap(),
        None => tls12::Handshake::new(cfg, rng).unwrap(),
    };
    if matches!(flavor, Flavor12::ClientAuth) {
        c.set_client_credentials(vec![client_credential()]);
    }
    let mut auth = AcceptAll12;
    let mut client_msgs = vec![ch.clone()];
    let (mut cw, mut sw) = (None, None);
    let mut established = false;
    let mut to_client = server.handle_handshake(&ch).unwrap();
    for _ in 0..4 {
        let mut to_server = Vec::new();
        for o in std::mem::take(&mut to_client) {
            match o {
                Output::Handshake(m) => {
                    to_server.extend(c.handle_handshake(&m, &mut auth).unwrap())
                }
                Output::ChangeCipherSpec => {
                    to_server.extend(c.handle_change_cipher_spec(&[1]).unwrap());
                }
                Output::WriteKeys(k) => sw = Some(k),
                Output::Established => established = true,
                _ => {}
            }
        }
        for o in to_server {
            match o {
                Output::Handshake(m) => {
                    client_msgs.push(m.clone());
                    to_client.extend(server.handle_handshake(&m).unwrap());
                }
                Output::ChangeCipherSpec => {
                    to_client.extend(server.handle_change_cipher_spec(&[1]).unwrap());
                }
                Output::WriteKeys(k) => cw = Some(k),
                _ => {}
            }
        }
        if to_client.is_empty() {
            break;
        }
    }
    // The last server flight of an abbreviated handshake precedes the client's; `established` is the server's.
    assert!(established, "{suite:#06x}: the server did not establish");
    let (cw, sw) = (cw.unwrap(), sw.unwrap());
    (
        client_msgs,
        (cw.key().to_vec(), cw.fixed_iv().to_vec()),
        (sw.key().to_vec(), sw.fixed_iv().to_vec()),
        c,
        server,
    )
}

type Script12Keys = (Vec<u8>, Vec<u8>);

fn script12(suite: u16, group: u16) -> Script12 {
    script12_of(suite, group, Flavor12::Full)
}

fn script12_of(suite: u16, group: u16, flavor: Flavor12) -> Script12 {
    let session_of = |first: s12::ServerHandshake, tickets: bool| {
        let resume = Resume12::new(Policy12::default(), T0).with_tickets(tickets);
        let (_, _, _, c, _) = handshake12(suite, group, &Flavor12::Full, first, Some(resume));
        let session = c.session().expect("a session to resume");
        Resume12::new(Policy12::default(), T1)
            .with_tickets(tickets)
            .with_session(session)
    };
    let resume = match &flavor {
        Flavor12::Ticket => Some(session_of(server12_of(&flavor), true)),
        Flavor12::SessionId(state) => {
            // The first connection writes into the cache that the sweep's servers then read.
            let mut r = resumption12(&flavor).unwrap();
            r.cache = Some(SessionCache12::new(ReadWrite(state.clone())));
            let first = server12_of(&Flavor12::Full).with_resumption(r);
            Some(session_of(first, false))
        }
        _ => None,
    };
    let resumed = resume.is_some();
    let (msgs, client_write, server_write, c, s) =
        handshake12(suite, group, &flavor, server12_of(&flavor), resume);
    assert_eq!(s.resumed(), resumed, "{suite:#06x}: resumption");
    assert_eq!(c.resumed(), resumed);
    let want = match flavor {
        Flavor12::ClientAuth => 5,
        Flavor12::ClientAuthDeclined => 4,
        Flavor12::Ticket | Flavor12::SessionId(_) => 2,
        Flavor12::Full => 3,
    };
    assert_eq!(msgs.len(), want, "the client's messages");
    let (last, head) = msgs.split_last().unwrap();
    let mut evs: Vec<Ev> = head.iter().map(|m| Ev::Hs(m.clone())).collect();
    evs.push(Ev::Ccs(vec![1]));
    evs.push(Ev::Hs(last.clone()));
    let fin = evs.len() - 1;
    evs.push(Ev::Alert(vec![1, 0]));
    Script12 {
        name: format!("suite {suite:#06x} group {group:#06x} {}", flavor.name()),
        suite,
        flavor,
        evs,
        fin,
        client_write,
        server_write,
    }
}

impl Flavor12 {
    fn name(&self) -> &'static str {
        match self {
            Flavor12::Full => "full",
            Flavor12::ClientAuth => "client auth",
            Flavor12::ClientAuthDeclined => "client auth declined",
            Flavor12::Ticket => "ticket resumption",
            Flavor12::SessionId(_) => "session id resumption",
        }
    }
}

/// The cache of the first connection: every use reaches the state.
struct ReadWrite(Arc<Mutex<CacheState12>>);

impl SharedCache12 for ReadWrite {
    fn with(&self, f: &mut dyn FnMut(&mut CacheState12)) {
        f(&mut self.0.lock().unwrap());
    }
}

fn pool12(sc: &Script12) -> Vec<Ev> {
    let mut pool: Vec<Ev> = sc.evs.clone();
    pool.push(Ev::Hs(vec![0, 0, 0, 0]));
    pool.push(Ev::Hs(vec![1, 0xff, 0xff, 0xff]));
    pool.push(Ev::Hs(vec![16, 0, 0, 0]));
    pool.push(Ev::Hs(vec![20, 0, 0, 0]));
    pool.push(Ev::Hs(vec![
        20, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ]));
    pool.push(Ev::Alert(vec![1, 90]));
    pool.push(Ev::Alert(vec![2, 40]));
    pool.push(Ev::Alert(vec![1, 100]));
    pool.push(Ev::Alert(vec![3]));
    pool.push(Ev::Ccs(vec![1]));
    pool.push(Ev::Ccs(vec![]));
    pool.push(Ev::Ccs(vec![2]));
    if !matches!(sc.flavor, Flavor12::Full) {
        pool.push(Ev::Hs(vec![11, 0, 0, 3, 0, 0, 0]));
        pool.push(Ev::Hs(vec![15, 0, 0, 4, 4, 3, 0, 0]));
    }
    pool
}

/// Drives the message level engine; returns `(failed, established)`.
fn run12(sc: &Script12, evs: &[Ev]) -> (bool, bool) {
    let mut hs = server12_of(&sc.flavor);
    let mut failed = false;
    let mut alerts = 0usize;
    let mut est_at = None;
    let mut closed_at = None;
    for (i, ev) in evs.iter().enumerate() {
        let r = match ev {
            Ev::Hs(m) => hs.handle_handshake(m),
            Ev::Ccs(b) => hs.handle_change_cipher_spec(b),
            Ev::Alert(b) => hs.handle_alert(b),
            Ev::Early(_) => unreachable!("TLS 1.2 has no early data"),
        };
        match r {
            Ok(outs) => {
                assert!(!failed, "input accepted after a failure (event {i})");
                for o in &outs {
                    match o {
                        Output::Established => {
                            assert!(est_at.is_none(), "Established reported twice");
                            est_at = Some(i);
                        }
                        Output::Closed => closed_at = Some(i),
                        _ => {}
                    }
                }
            }
            Err(_) => failed = true,
        }
        if hs.take_alert().is_some() {
            alerts += 1;
        }
        // An accepted CertificateVerify comes with a chain. (The converse does not hold: this engine reports the chain
        // from the Certificate message on, before anything proves the key; only `client_authenticated` says it was.)
        assert!(
            !hs.client_authenticated() || !hs.client_certificates().is_empty(),
            "authenticated without a certificate (event {i})"
        );
        if failed {
            assert!(hs.is_closed(), "failed engine is not closed");
            assert!(
                !hs.accepts_application_data(),
                "failed engine accepts application data"
            );
        }
    }
    assert!(alerts <= 1, "{alerts} alerts queued");
    if failed || closed_at.is_some() {
        for ev in &sc.evs {
            let r = match ev {
                Ev::Hs(m) => hs.handle_handshake(m),
                Ev::Ccs(b) => hs.handle_change_cipher_spec(b),
                Ev::Alert(b) => hs.handle_alert(b),
                Ev::Early(_) => unreachable!("TLS 1.2 has no early data"),
            };
            assert!(r.is_err(), "a finished engine accepted a valid {ev:?}");
        }
        assert!(hs.close().is_err());
        assert!(hs.take_alert().is_none(), "second alert after the end");
        assert!(!hs.accepts_application_data());
    }
    if let Some(i) = est_at {
        // The Finished covers the whole transcript: whatever was accepted up to Established is the genuine flight.
        assert_eq!(
            hs_upto(evs, i),
            hs_upto(&sc.evs, sc.fin),
            "a corrupted flight reached Established"
        );
    }
    (failed, est_at.is_some())
}

fn engine12_messages(sc: &Script12, b: Budget) {
    let what = format!("tls12_server::ServerHandshake ({})", sc.name);
    let (failed, est) = guard(&what, "valid flight", &[], || run12(sc, &sc.evs));
    assert!(
        !failed && est,
        "the valid flight must complete: failed {failed} established {est}"
    );
    let mut rng = Xs::new(name_seed(&what));
    let bm = b.div(sc.evs.len());
    for (i, ev) in sc.evs.iter().enumerate() {
        mutate(ev.bytes(), bm, &mut rng, &mut |m, kind| {
            let mut e = sc.evs.clone();
            e[i] = ev.with(m);
            guard(&what, &format!("event {i}: {kind}"), m, || run12(sc, &e));
        });
        if matches!(ev, Ev::Hs(_)) {
            mutate_structured(ev.bytes(), b, &mut rng, &mut |m, kind| {
                let mut e = sc.evs.clone();
                e[i] = ev.with(m);
                guard(&what, &format!("event {i}: {kind}"), m, || run12(sc, &e));
            });
        }
    }
    let pool = pool12(sc);
    structural(&sc.evs, &pool, &mut |e, kind| {
        guard(&what, kind, &flat(e), || run12(sc, e));
    });
    for _ in 0..b.random / 4 {
        let n = 1 + rng.below(12);
        let e: Vec<Ev> = (0..n)
            .map(|_| match rng.below(4) {
                0 => {
                    let len = rng.below(64);
                    Ev::Hs(rng.bytes(len))
                }
                _ => pool[rng.below(pool.len())].clone(),
            })
            .collect();
        guard(&what, "random sequence", &flat(&e), || run12(sc, &e));
    }
}

fn records12(sc: &Script12, evs: &[Ev]) -> Vec<u8> {
    let mut tx = Tls12Sender::new();
    let prot = prot12(sc.suite);
    let keys = Tls12WriteKeys::new(prot, &[], &sc.client_write.0, &sc.client_write.1).unwrap();
    let mut out = Vec::new();
    for ev in evs {
        let _ = match ev {
            Ev::Hs(m) => tx.write(ContentType::Handshake, m, &mut out),
            Ev::Ccs(m) => {
                let r = tx.write(ContentType::ChangeCipherSpec, m, &mut out);
                let _ = tx.install(&keys);
                r
            }
            Ev::Alert(m) => tx.write(ContentType::Alert, m, &mut out),
            Ev::Early(_) => unreachable!("TLS 1.2 has no early data"),
        };
    }
    out
}

/// Counts the fatal alert records the TLS 1.2 server sent: plaintext until its ChangeCipherSpec, protected after.
struct Out12 {
    rx: Tls12Receiver,
    keys: Tls12WriteKeys,
    after_ccs: bool,
}

impl Out12 {
    fn new(sc: &Script12) -> Self {
        let prot = prot12(sc.suite);
        let keys = Tls12WriteKeys::new(prot, &[], &sc.server_write.0, &sc.server_write.1).unwrap();
        Self {
            rx: Tls12Receiver::new(),
            keys,
            after_ccs: false,
        }
    }

    fn fatal_alerts(&mut self, out: &[u8]) -> usize {
        let mut n = 0;
        let mut at = 0;
        while at + 5 <= out.len() {
            let len = 5 + usize::from(u16::from_be_bytes([out[at + 3], out[at + 4]]));
            let rec = &out[at..(at + len).min(out.len())];
            at += len;
            // After a corrupted flight the keys of the scripted client are not the server's: such a record cannot
            // be read here (the engine level checks count its alerts).
            let Ok((r, _)) = self.rx.read(rec) else {
                return n;
            };
            if r.content_type == ContentType::Alert && r.data.first() == Some(&2) {
                n += 1;
            }
            if r.content_type == ContentType::ChangeCipherSpec && !self.after_ccs {
                self.after_ccs = true;
                self.rx.install(&self.keys).unwrap();
            }
        }
        n
    }
}

fn run_stream12(
    sc: &Script12,
    stream: &[u8],
    prefix: Option<&[u8]>,
    splits: &[usize],
) -> (bool, bool) {
    let mut dec = Out12::new(sc);
    drive(
        &|| stream_server12_of(&sc.flavor),
        &mut |o| dec.fatal_alerts(o),
        stream,
        prefix.map(|p| (p, false)),
        splits,
    )
}

fn engine12_stream(sc: &Script12, b: Budget) {
    let what = format!("tls12_server::Server ({})", sc.name);
    let valid = records12(sc, &sc.evs);
    let fin_end = records12(sc, &sc.evs[..=sc.fin]).len();
    let prefix = Some(&valid[..fin_end]);
    let (failed, est) = guard(&what, "valid stream", &[], || {
        run_stream12(sc, &valid, prefix, &[])
    });
    assert!(
        !failed && est,
        "the valid stream must complete: failed {failed} established {est}"
    );
    for step in [1usize, 7, 64] {
        let cuts: Vec<usize> = (step..valid.len()).step_by(step).collect();
        let (failed, est) = guard(&what, "chunked", &[], || {
            run_stream12(sc, &valid, prefix, &cuts)
        });
        assert!(!failed && est, "chunked delivery ({step}) failed");
    }
    let mut rng = Xs::new(name_seed(&what));
    mutate(&valid, b.div(2), &mut rng, &mut |m, kind| {
        let cuts = [rng_cut(m.len(), kind)];
        guard(&what, kind, m, || run_stream12(sc, m, prefix, &cuts));
    });
    // Re-framed records (split, merged, shortened) may legitimately differ from the genuine octets: no prefix check.
    mutate_structured(&valid, b, &mut rng, &mut |m, kind| {
        guard(&what, kind, m, || run_stream12(sc, m, None, &[]));
    });
    // The same messages re-framed: structurally corrupt content inside valid records.
    let bm = b.div(sc.evs.len() * 2);
    for (i, ev) in sc.evs.iter().enumerate() {
        mutate(ev.bytes(), bm, &mut rng, &mut |m, kind| {
            let mut e = sc.evs.clone();
            e[i] = ev.with(m);
            let s = records12(sc, &e);
            guard(&what, &format!("event {i}: {kind}"), m, || {
                run_stream12(sc, &s, None, &[])
            });
        });
    }
    let pool = pool12(sc);
    structural(&sc.evs, &pool, &mut |e, kind| {
        let s = records12(sc, e);
        guard(&what, kind, &s, || run_stream12(sc, &s, None, &[]));
    });
    for _ in 0..b.random / 8 {
        let len = rng.below(2000);
        let m = rng.bytes(len);
        guard(&what, "random bytes", &m, || {
            run_stream12(sc, &m, prefix, &[])
        });
        let keep = rng.below(valid.len() + 1);
        let mut m = valid[..keep].to_vec();
        let tail = rng.below(40);
        m.extend(rng.bytes(tail));
        guard(&what, "stream prefix + random", &m, || {
            run_stream12(sc, &m, prefix, &[])
        });
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TLS 1.3 server.

struct Cheap13;

impl tls13::Signer for Cheap13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

struct AcceptAll13;

impl Authenticator for AcceptAll13 {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        if a.scheme.0 == 0x0403 {
            Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
        } else {
            Verdict::Reject(Alert::IllegalParameter)
        }
    }
}

fn server_inputs13() -> tls13::ServerInputs {
    tls13::ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

const T0: u64 = 1_000_000;
const T1: u64 = T0 + 5_000;
/// The `certificate_request_context` of the post-handshake request (the server's caller draws it).
const PHA_CONTEXT: &[u8] = b"pha-context-0001";
const EARLY_DATA: &[u8] = b"GET /idempotent";
const EXTERNAL_ID: &[u8] = b"sweep-external-identity";
const EXTERNAL_SECRET: [u8; 32] = [0x42; 32];
const X25519_MLKEM768: u16 = 0x11ec;

/// The client's signature in the client-certificate shapes: fixed octets, which [`AcceptClient`] alone accepts (the
/// Finished covers the CertificateVerify, so the sweep costs no signing).
const CLIENT_SIGNATURE: &[u8] = &[0x30, 6, 2, 1, 2, 2, 1, 2];

struct CheapClient([SignatureScheme; 1]);

impl ClientSigner for CheapClient {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.0
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(CLIENT_SIGNATURE.to_vec())
    }
}

fn client_credential() -> ClientCredential {
    ClientCredential::new(
        vec![vec![0x30, 3, 2, 1, 7], vec![0x30, 3, 2, 1, 9]],
        Box::new(CheapClient([SignatureScheme::ECDSA_SECP256R1_SHA256])),
    )
}

/// Accepts the genuine client signature only.
struct AcceptClient;

impl Authenticator for AcceptClient {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::InternalError)
    }
    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        if a.signature == CLIENT_SIGNATURE {
            Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

fn client_inputs13(sid: &[u8]) -> tls13::ClientInputs {
    tls13::ClientInputs {
        random: [0x31; 32],
        legacy_session_id: sid.to_vec(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    }
}

/// What the script adds to the certificate handshake.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
enum Flavor {
    #[default]
    Plain,
    /// The server requires a client certificate and the client sends one.
    ClientAuth,
    /// The server asks and the client has none: an empty Certificate.
    ClientAuthDeclined,
    /// The server asks after the handshake (RFC 9846 section 4.7.2).
    PostHandshakeAuth,
    /// A ticket is resumed, `psk_dhe_ke`.
    Resumed,
    /// An external PSK, `psk_dhe_ke`.
    ExternalPsk,
    /// A ticket is resumed and the server accepts the 0-RTT data.
    EarlyAccepted,
    /// A ticket is resumed, the client sends 0-RTT data and the server, with no policy, skips it.
    EarlyRejected,
}

/// What the script is: the suite, the client's share group, the server's group, a cookie, compatibility mode.
#[derive(Clone, Default)]
struct Shape13 {
    flavor: Flavor,
    suite: u16,
    client_group: u16,
    server_group: u16,
    cookie: bool,
    compat: bool,
}

fn cfg13s(sh: &Shape13) -> tls13::ServerConfig {
    tls13::ServerConfig {
        cipher_suites: vec![tls13::CipherSuite(sh.suite)],
        groups: vec![tls13::NamedGroup(sh.server_group)],
        certificate_chain: common::tls13_peer::fake_chain(),
        retry_cookie: sh.cookie.then(|| b"stateless-cookie".to_vec()),
        max_skipped_early_data: 300,
        client_auth: match sh.flavor {
            Flavor::ClientAuth => Some(ClientAuthConfig::required()),
            Flavor::ClientAuthDeclined => Some(ClientAuthConfig::optional()),
            Flavor::PostHandshakeAuth => {
                let mut c = ClientAuthConfig::required();
                c.post_handshake_only = true;
                Some(c)
            }
            _ => None,
        },
        ..tls13::ServerConfig::default()
    }
}

/// The octets of the server's ML-KEM key pair, or of the client's (`seed` tells them apart): the X25519 key and the
/// 64 octets of the ML-KEM seed. Nothing for another group.
fn kem_extra(group: u16, seed: u8) -> tls13::ExtraSecrets {
    let mut e = tls13::ExtraSecrets::default();
    if group == X25519_MLKEM768 {
        e.kem_secrets
            .push((group, (0..96u8).map(|i| seed.wrapping_add(i)).collect()));
    }
    e
}

/// The caller's side of resumption at `now`: a fixed ticket key and a fixed generator.
fn resumption13(now: u64) -> Resumption13 {
    let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), Box::new(Counter(0x77)));
    r.now_ms = now;
    r.tickets = 1;
    r
}

struct Counter(u64);

impl tlskit::tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), tlskit::tls::RandomError> {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

/// A fresh replay record per server: the same ClientHello is accepted by every connection of the sweep.
fn early_policy() -> EarlyDataPolicy {
    let replay = ReplayState::new(20_000, 64, 0);
    let mut p = EarlyDataPolicy::new(4096, ReplayDefence::ClientHelloRecording(Box::new(replay)));
    p.freshness_window_ms = 5_000;
    p
}

fn external_psk() -> ExternalPsk {
    ExternalPsk::new(EXTERNAL_ID, &EXTERNAL_SECRET, KdfHash::Sha256).unwrap()
}

/// The builders `ServerHandshake` and `Server` share, applied as the shape says.
macro_rules! equip {
    ($server:expr, $sh:expr) => {{
        let mut s = $server.with_client_authenticator(Box::new(AcceptClient));
        match $sh.flavor {
            Flavor::Resumed | Flavor::EarlyRejected => {
                s = s.with_resumption(resumption13(T1)).unwrap();
            }
            Flavor::EarlyAccepted => {
                s = s.with_resumption(resumption13(T1)).unwrap();
                s = s.with_early_data(early_policy()).unwrap();
            }
            Flavor::ExternalPsk => {
                let mut store = MemoryPskStore::new();
                store.insert(external_psk());
                s = s.with_external_psks(ExternalPskConfig::new(Box::new(store)));
            }
            _ => {}
        }
        s.set_time(T1);
        s
    }};
}

fn server13(sh: &Shape13) -> tls13::ServerHandshake<Cheap13> {
    let s = tls13::ServerHandshake::new_with_groups(
        cfg13s(sh),
        server_inputs13(),
        kem_extra(sh.server_group, 0x60),
        Cheap13,
    )
    .unwrap();
    equip!(s, sh)
}

fn stream_server13(sh: &Shape13) -> tls13::Server<Cheap13> {
    let s = tls13::Server::new_with_groups(
        cfg13s(sh),
        server_inputs13(),
        kem_extra(sh.server_group, 0x60),
        Cheap13,
    )
    .unwrap();
    equip!(s, sh)
}

/// A full handshake at `T0` that leaves a ticket, one that allows 0-RTT when `early`.
fn ticket_store(sh: &Shape13, early: bool) -> MemorySessionStore {
    let mut cfg = tls13::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![tls13::CipherSuite(sh.suite)],
        ..tls13::Config::default()
    };
    cfg.extensions
        .push(ClientExtension::PskKeyExchangeModes(vec![1]));
    let resume = ResumeConfig {
        ticket: None,
        now_ms: T0,
        store_tickets: true,
    };
    let mut c =
        tls13::Client::new_with_resumption(cfg, client_inputs13(&[]), AcceptAll13, resume).unwrap();
    let plain = Shape13 {
        flavor: Flavor::Plain,
        ..sh.clone()
    };
    let mut s = tls13::Server::new(cfg13s(&plain), server_inputs13(), Cheap13)
        .unwrap()
        .with_resumption(resumption13(T0))
        .unwrap();
    if early {
        s = s.with_early_data(early_policy()).unwrap();
    }
    s.set_time(T0);
    for _ in 0..8 {
        let (to_server, to_client) = (c.take_output(), s.take_output());
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        s.handle_input(&to_server).unwrap();
        c.handle_input_at(&to_client, T0).unwrap();
    }
    let mut store = MemorySessionStore::new(4, Policy12::default());
    assert_eq!(c.store_tickets(&mut store, T0), 1, "no ticket");
    store
}

struct Script13 {
    name: String,
    shape: Shape13,
    /// ClientHello, [ClientHello 2], [ChangeCipherSpec], [early data], [EndOfEarlyData], [Certificate],
    /// [CertificateVerify], Finished, [Certificate, CertificateVerify, Finished], KeyUpdate, close_notify.
    evs: Vec<Ev>,
    fin: usize,
    /// The Finished that closes the client's authentication (the post-handshake one, when there is one).
    auth_fin: usize,
    c_early: Vec<u8>,
    c_hs: Vec<u8>,
    c_ap: Vec<u8>,
    s_hs: Vec<u8>,
    s_ap: Vec<u8>,
}

fn script13(sh: Shape13) -> Script13 {
    let mut cfg = tls13::Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![tls13::CipherSuite(sh.suite)],
        key_share_groups: vec![tls13::NamedGroup(sh.client_group)],
        compatibility_mode: sh.compat,
        ..tls13::Config::default()
    };
    if sh.client_group == X25519_MLKEM768 {
        cfg.supported_groups.insert(0, X25519_MLKEM768);
    }
    let sid = if sh.compat {
        vec![0x9c; 32]
    } else {
        Vec::new()
    };
    let early = matches!(sh.flavor, Flavor::EarlyAccepted | Flavor::EarlyRejected);
    let ticketed = early || sh.flavor == Flavor::Resumed;
    if ticketed || sh.flavor == Flavor::ExternalPsk {
        cfg.extensions
            .push(ClientExtension::PskKeyExchangeModes(vec![1]));
    }
    if sh.flavor == Flavor::PostHandshakeAuth {
        cfg.extensions.push(ClientExtension::PostHandshakeAuth);
    }
    let inputs = client_inputs13(&sid);
    let mut c = if ticketed {
        // The ticket of a full handshake against this shape's server (0-RTT allowed when the shape offers it).
        let mut store = ticket_store(&sh, early);
        let psk = PskConfig {
            early_data: early,
            ..PskConfig::default()
        };
        let resume = ResumeConfig::from_store(&mut store, "example.test", T1);
        tls13::Handshake::new_with_psks(cfg, inputs, AcceptAll13, resume, psk).unwrap()
    } else if sh.flavor == Flavor::ExternalPsk {
        let psk = PskConfig {
            external: vec![external_psk()],
            ..PskConfig::default()
        };
        tls13::Handshake::new_with_psks(cfg, inputs, AcceptAll13, ResumeConfig::off(), psk).unwrap()
    } else {
        let extra = kem_extra(sh.client_group, 0x20);
        tls13::Handshake::new_with_groups(cfg, inputs, extra, AcceptAll13).unwrap()
    };
    if matches!(sh.flavor, Flavor::ClientAuth | Flavor::PostHandshakeAuth) {
        c.set_client_credentials(vec![client_credential()]);
    }
    let mut s = server13(&sh);
    let mut cmsgs: Vec<Vec<u8>> = Vec::new();
    let (mut c_hs, mut c_ap, mut s_hs, mut s_ap, mut c_early) = (None, None, None, None, None);
    let mut done = false;
    let mut asked = false;
    for _ in 0..16 {
        let mut moved = false;
        while let Some(a) = c.poll() {
            match a {
                Action::SendHandshake { message, .. } => {
                    cmsgs.push(message.clone());
                    s.handle_message(&message).unwrap();
                    moved = true;
                }
                Action::SetWriteKeys { level, keys } => match level {
                    Level::Early => c_early = Some(keys.secret.as_bytes().to_vec()),
                    Level::Handshake => c_hs = Some(keys.secret.as_bytes().to_vec()),
                    Level::Application => c_ap = Some(keys.secret.as_bytes().to_vec()),
                    Level::Initial => {}
                },
                _ => {}
            }
        }
        while let Some(a) = s.poll() {
            match a {
                Action::SendHandshake { message, .. } => {
                    c.handle_message(&message).unwrap();
                    moved = true;
                }
                Action::SetWriteKeys { level, keys } => match level {
                    Level::Handshake => s_hs = Some(keys.secret.as_bytes().to_vec()),
                    Level::Application => s_ap = Some(keys.secret.as_bytes().to_vec()),
                    _ => {}
                },
                Action::Complete => done = true,
                _ => {}
            }
        }
        if !moved {
            if done && !asked && sh.flavor == Flavor::PostHandshakeAuth {
                s.request_client_authentication(PHA_CONTEXT).unwrap();
                asked = true;
                continue;
            }
            break;
        }
    }
    assert!(
        done,
        "the scripted handshake did not complete: {:?}",
        sh.flavor
    );
    // The shape really did what its name says.
    assert_eq!(
        s.is_resumed(),
        ticketed || sh.flavor == Flavor::ExternalPsk,
        "{:?}",
        sh.flavor
    );
    assert_eq!(
        s.client_authenticated(),
        matches!(sh.flavor, Flavor::ClientAuth | Flavor::PostHandshakeAuth),
        "{:?}",
        sh.flavor
    );
    // "Offered" is offered and not accepted: an accepted attempt shows in the EndOfEarlyData below.
    assert_eq!(
        s.early_data_offered(),
        sh.flavor == Flavor::EarlyRejected,
        "{:?}",
        sh.flavor
    );
    assert_eq!(
        s.named_group(),
        Some(tls13::NamedGroup(sh.server_group)),
        "{:?}",
        sh.flavor
    );
    let types: Vec<u8> = cmsgs.iter().map(|m| m[0]).collect();
    let mut want = vec![1u8];
    if sh.client_group != sh.server_group || sh.cookie {
        want.push(1);
    }
    match sh.flavor {
        Flavor::EarlyAccepted => want.extend([5, 20]),
        Flavor::ClientAuth => want.extend([11, 15, 20]),
        Flavor::ClientAuthDeclined => want.extend([11, 20]),
        Flavor::PostHandshakeAuth => want.extend([20, 11, 15, 20]),
        _ => want.push(20),
    }
    assert_eq!(types, want, "the client's messages ({:?})", sh.flavor);
    let mut evs = Vec::new();
    for (i, m) in cmsgs.iter().enumerate() {
        evs.push(Ev::Hs(m.clone()));
        if sh.compat && i == 0 {
            evs.push(Ev::Ccs(vec![1]));
        }
        if early && i == 0 {
            evs.push(Ev::Early(EARLY_DATA.to_vec()));
        }
    }
    let is_finished = |e: &Ev| matches!(e, Ev::Hs(m) if m.first() == Some(&20));
    let fin = evs.iter().position(is_finished).unwrap();
    let auth_fin = evs.iter().rposition(is_finished).unwrap();
    // A KeyUpdate that asks for nothing back, then close_notify.
    evs.push(Ev::Hs(vec![24, 0, 0, 1, 0]));
    evs.push(Ev::Alert(vec![1, 0]));
    Script13 {
        name: format!(
            "suite {:#06x} client group {:#06x} server group {:#06x} cookie {} compat {} {:?}",
            sh.suite, sh.client_group, sh.server_group, sh.cookie, sh.compat, sh.flavor
        ),
        shape: sh,
        evs,
        fin,
        auth_fin,
        c_early: c_early.unwrap_or_default(),
        c_hs: c_hs.unwrap(),
        c_ap: c_ap.unwrap(),
        s_hs: s_hs.unwrap(),
        s_ap: s_ap.unwrap(),
    }
}

fn any_secret(s: &tls13::ServerSecrets) -> bool {
    s.early_secret().is_some()
        || s.handshake_secret().is_some()
        || s.master_secret().is_some()
        || s.client_handshake_traffic_secret().is_some()
        || s.server_handshake_traffic_secret().is_some()
        || s.client_application_traffic_secret().is_some()
        || s.server_application_traffic_secret().is_some()
        || s.exporter_secret().is_some()
        || s.resumption_secret().is_some()
}

fn pool13(sc: &Script13) -> Vec<Ev> {
    let mut pool: Vec<Ev> = sc.evs.clone();
    pool.push(Ev::Hs(vec![24, 0, 0, 1, 1]));
    pool.push(Ev::Hs(vec![24, 0, 0, 1, 2]));
    pool.push(Ev::Hs(vec![4, 0, 0, 0]));
    pool.push(Ev::Hs(vec![0, 0, 0, 0]));
    pool.push(Ev::Hs(vec![1, 0xff, 0xff, 0xff]));
    pool.push(Ev::Hs(vec![1, 0, 0, 0]));
    pool.push(Ev::Hs(vec![20, 0, 0, 0]));
    pool.push(Ev::Hs(vec![5, 0, 0, 0]));
    pool.push(Ev::Hs(vec![254, 0, 0, 0]));
    pool.push(Ev::Alert(vec![1, 90]));
    pool.push(Ev::Alert(vec![2, 40]));
    pool.push(Ev::Alert(vec![1, 100]));
    pool.push(Ev::Alert(vec![3]));
    pool.push(Ev::Ccs(vec![1]));
    pool.push(Ev::Ccs(vec![]));
    if sc.shape.flavor != Flavor::Plain {
        // An empty Certificate (with the handshake's and the post-handshake context), a CertificateVerify, early data.
        pool.push(Ev::Hs(vec![11, 0, 0, 4, 0, 0, 0, 0]));
        let mut cert = vec![11, 0, 0, 20, 16];
        cert.extend_from_slice(PHA_CONTEXT);
        cert.extend_from_slice(&[0, 0, 0]);
        pool.push(Ev::Hs(cert));
        let mut verify = vec![15, 0, 0, 12, 4, 3, 0, 8];
        verify.extend_from_slice(CLIENT_SIGNATURE);
        pool.push(Ev::Hs(verify));
        pool.push(Ev::Early(EARLY_DATA.to_vec()));
    }
    pool
}

/// The messages without the KeyUpdates: one between the Finished and a post-handshake answer changes the record keys,
/// not what the answer proves.
fn without_key_updates(m: Vec<&[u8]>) -> Vec<&[u8]> {
    m.into_iter().filter(|m| m.first() != Some(&24)).collect()
}

/// Drives the message level engine; returns `(failed, complete)`.
fn run13(sc: &Script13, evs: &[Ev]) -> (bool, bool) {
    let mut h = server13(&sc.shape);
    let mut failed = false;
    let mut alerts = 0usize;
    let mut complete_at = None;
    let mut authed_at = None;
    let mut asked = false;
    for (i, ev) in evs.iter().enumerate() {
        let was_failed = failed;
        let r = match ev {
            Ev::Hs(m) => h.handle_message(m),
            Ev::Alert(b) => h.receive_alert(Alert::from_u8(b.last().copied().unwrap_or(0))),
            // The message level engine sees neither.
            Ev::Ccs(_) | Ev::Early(_) => Ok(()),
        };
        let mut alert_seen = false;
        while let Some(a) = h.poll() {
            match a {
                Action::Alert(a) => {
                    // A close_notify answering the peer's closure is not a failure.
                    if !a.is_closure() {
                        alerts += 1;
                        alert_seen = true;
                    }
                }
                Action::Complete => {
                    assert!(
                        !was_failed && r.is_ok(),
                        "Complete reported by a failing engine (event {i})"
                    );
                    assert!(complete_at.is_none(), "Complete reported twice");
                    complete_at = Some(i);
                }
                other => assert!(!was_failed && !alert_seen, "{other:?} after a failure"),
            }
        }
        if sc.shape.flavor == Flavor::PostHandshakeAuth
            && !asked
            && complete_at.is_some()
            && h.is_connected()
        {
            asked = true;
            if h.request_client_authentication(PHA_CONTEXT).is_ok() {
                while h.poll().is_some() {}
            }
        }
        match r {
            // `user_canceled` is ignored by design (RFC 9846 6.1, keep reading) even after a failure, and the message
            // level engine sees no ChangeCipherSpec: neither changes anything, neither is "input" to a failed engine.
            Ok(()) => assert!(
                !was_failed || inert(ev),
                "input accepted after a failure (event {i})"
            ),
            Err(e) => {
                failed = true;
                assert!(
                    matches!(e, Error::Alert(_)),
                    "the engine failed with {e:?}, not an alert"
                );
            }
        }
        if failed {
            assert!(h.is_failed() && !h.is_connected());
            assert!(
                !any_secret(h.secrets()),
                "a failed engine still holds secrets"
            );
            assert!(
                !h.client_authenticated() && h.client_certificates().is_empty(),
                "a failed engine reports a client identity"
            );
        }
        // A chain is reported exactly when its owner has proved the key and closed the answer with a Finished.
        assert_eq!(
            h.client_authenticated(),
            !h.client_certificates().is_empty(),
            "certificates and authentication disagree (event {i})"
        );
        if h.client_authenticated() && authed_at.is_none() {
            authed_at = Some(i);
        }
    }
    assert!(alerts <= 1, "{alerts} fatal alerts queued");
    if failed {
        for ev in &sc.evs {
            if let Ev::Hs(m) = ev {
                assert!(
                    h.handle_message(m).is_err(),
                    "failed engine accepted a valid message"
                );
            }
        }
        assert!(h.key_update(false).is_err() && h.key_update(true).is_err());
        h.abort(Alert::InternalError);
        h.close();
        let _ = h.receive_alert(Alert::CloseNotify);
        assert!(h.poll().is_none(), "output after a failure");
        assert!(!h.is_connected() && !any_secret(h.secrets()));
    }
    if let Some(i) = complete_at {
        assert_eq!(
            hs_upto(evs, i),
            hs_upto(&sc.evs, sc.fin),
            "a corrupted flight completed the handshake"
        );
    }
    if let Some(i) = authed_at {
        assert_eq!(
            without_key_updates(hs_upto(evs, i)),
            without_key_updates(hs_upto(&sc.evs, sc.auth_fin)),
            "a corrupted flight authenticated the client"
        );
    }
    (failed, complete_at.is_some())
}

fn engine13_messages(sc: &Script13, b: Budget) {
    let what = format!("tls13_server::ServerHandshake ({})", sc.name);
    let (failed, done) = guard(&what, "valid flight", &[], || run13(sc, &sc.evs));
    assert!(!failed && done, "the valid flight must complete");
    let mut rng = Xs::new(name_seed(&what));
    let bm = b.div(sc.evs.len());
    for (i, ev) in sc.evs.iter().enumerate() {
        mutate(ev.bytes(), bm, &mut rng, &mut |m, kind| {
            let mut e = sc.evs.clone();
            e[i] = ev.with(m);
            guard(&what, &format!("event {i}: {kind}"), m, || run13(sc, &e));
        });
        if matches!(ev, Ev::Hs(_)) {
            mutate_structured(ev.bytes(), b, &mut rng, &mut |m, kind| {
                let mut e = sc.evs.clone();
                e[i] = ev.with(m);
                guard(&what, &format!("event {i}: {kind}"), m, || run13(sc, &e));
            });
        }
    }
    let pool = pool13(sc);
    structural(&sc.evs, &pool, &mut |e, kind| {
        guard(&what, kind, &flat(e), || run13(sc, e));
    });
    for _ in 0..b.random / 4 {
        let n = 1 + rng.below(10);
        let e: Vec<Ev> = (0..n)
            .map(|_| match rng.below(4) {
                0 => {
                    let len = rng.below(64);
                    Ev::Hs(rng.bytes(len))
                }
                _ => pool[rng.below(pool.len())].clone(),
            })
            .collect();
        guard(&what, "random sequence", &flat(&e), || run13(sc, &e));
    }
}

/// Re-frames the client's events as the client would send them: ClientHello(s) in the clear, the Finished and what
/// follows protected (the Finished under the client handshake key, the rest under the application key).
fn records13(sc: &Script13, evs: &[Ev]) -> Vec<u8> {
    let suite = Tls13Suite::from_code(sc.shape.suite).unwrap();
    let mut tx = Tls13Sender::new();
    tx.set_plaintext_version(0x0303);
    let mut out = Vec::new();
    let mut state = 0;
    // Early data keys are installed, if at all, between the ClientHello and the handshake keys.
    let mut early = false;
    let client_certificate = matches!(
        sc.shape.flavor,
        Flavor::ClientAuth | Flavor::ClientAuthDeclined
    );
    for ev in evs {
        match ev {
            Ev::Hs(m) => {
                if m.first() == Some(&5) && state == 0 && !early && !sc.c_early.is_empty() {
                    let _ = tx.install(suite, &sc.c_early);
                    early = true;
                }
                if (m.first() == Some(&20)
                    || (client_certificate && matches!(m.first(), Some(&(11 | 15)))))
                    && state == 0
                {
                    let _ = tx.install(suite, &sc.c_hs);
                    state = 1;
                }
                let _ = tx.write(ContentType::Handshake, m, &mut out);
                if m.first() == Some(&20) && state == 1 {
                    let _ = tx.install(suite, &sc.c_ap);
                    state = 2;
                } else if m.first() == Some(&24) && state == 2 {
                    // The sender changes its key after a KeyUpdate (RFC 9846 4.7.3).
                    let _ = tx.key_update();
                }
            }
            Ev::Ccs(_) => tx.write_compat_change_cipher_spec(&mut out),
            Ev::Early(m) => {
                if state == 0 && !early && !sc.c_early.is_empty() {
                    let _ = tx.install(suite, &sc.c_early);
                    early = true;
                }
                let _ = tx.write(ContentType::ApplicationData, m, &mut out);
            }
            Ev::Alert(m) => {
                let _ = tx.write(ContentType::Alert, m, &mut out);
            }
        }
    }
    out
}

/// Counts the fatal alert records the TLS 1.3 server sent (plaintext, or protected under the scripted server keys).
struct Out13 {
    hs: Tls13Receiver,
    ap: Tls13Receiver,
    hs_dead: bool,
}

impl Out13 {
    fn new(sc: &Script13) -> Self {
        let suite = Tls13Suite::from_code(sc.shape.suite).unwrap();
        let mut hs = Tls13Receiver::new();
        hs.install(suite, &sc.s_hs).unwrap();
        let mut ap = Tls13Receiver::new();
        ap.install(suite, &sc.s_ap).unwrap();
        Self {
            hs,
            ap,
            hs_dead: false,
        }
    }

    fn alerts(&mut self, out: &[u8]) -> usize {
        let mut n = 0;
        let mut at = 0;
        while at + 5 <= out.len() {
            let len = 5 + usize::from(u16::from_be_bytes([out[at + 3], out[at + 4]]));
            let rec = &out[at..(at + len).min(out.len())];
            at += len;
            match rec[0] {
                21 => n += usize::from(rec.get(5) == Some(&2)),
                22 | 20 => {}
                _ => {
                    let first = if self.hs_dead {
                        Err(Error::Invalid("dead"))
                    } else {
                        self.hs.read(rec)
                    };
                    let got = match first {
                        Ok(x) => x,
                        Err(_) => {
                            self.hs_dead = true;
                            let Ok(x) = self.ap.read(rec) else { return n };
                            x
                        }
                    };
                    if let (Some(r), _) = got {
                        if r.content_type == ContentType::Alert && r.data.first() == Some(&2) {
                            n += 1;
                        }
                    }
                }
            }
        }
        n
    }
}

/// The stream server of a post-handshake shape: it asks for the client's certificate as soon as the handshake is
/// complete. What is fed to it goes one octet at a time until then, so that the request is made before the engine
/// reads the answer that follows the Finished in the same piece.
struct Asking {
    inner: tls13::Server<Cheap13>,
    asked: bool,
}

impl Conn for Asking {
    fn feed(&mut self, mut d: &[u8]) -> Result<(), Error> {
        while !self.asked && !d.is_empty() {
            self.inner.handle_input(&d[..1])?;
            d = &d[1..];
            if self.inner.is_connected() {
                self.asked = true;
                // Refused when the connection closed for writing meanwhile: nothing to ask then.
                let _ = self.inner.request_client_authentication(PHA_CONTEXT);
            }
        }
        self.inner.handle_input(d)
    }
    fn out(&mut self) -> Vec<u8> {
        self.inner.out()
    }
    fn complete_event(&mut self) -> bool {
        self.inner.complete_event()
    }
    fn dead(&self) -> bool {
        self.inner.dead()
    }
    fn up(&self) -> bool {
        self.inner.up()
    }
    fn send(&mut self, d: &[u8]) -> Result<(), Error> {
        self.inner.send(d)
    }
    fn close_out(&mut self) -> Vec<u8> {
        self.inner.close_out()
    }
}

fn run_stream13(
    sc: &Script13,
    stream: &[u8],
    prefix: Option<&[u8]>,
    splits: &[usize],
) -> (bool, bool) {
    let mut dec = Out13::new(sc);
    let mut alerts = |o: &[u8]| dec.alerts(o);
    // Skipped early data may be anything at all, so a rejected 0-RTT stream has no genuine prefix to hold it to; what
    // a completed handshake must have carried is the genuine Finished record.
    let skipping = sc.shape.flavor == Flavor::EarlyRejected;
    let prefix_check = prefix.filter(|_| !skipping).map(|p| (p, true));
    let r = if sc.shape.flavor == Flavor::PostHandshakeAuth {
        let mk = || Asking {
            inner: stream_server13(&sc.shape),
            asked: false,
        };
        drive(&mk, &mut alerts, stream, prefix_check, splits)
    } else {
        let mk = || stream_server13(&sc.shape);
        drive(&mk, &mut alerts, stream, prefix_check, splits)
    };
    if skipping && r.1 && prefix.is_some() {
        let start = records13(sc, &sc.evs[..sc.fin]).len();
        let end = records13(sc, &sc.evs[..=sc.fin]).len();
        let finished = &records13(sc, &sc.evs)[start..end];
        assert!(
            stream.windows(finished.len()).any(|w| w == finished),
            "a stream without the genuine Finished completed the handshake"
        );
    }
    r
}

fn engine13_stream(sc: &Script13, b: Budget) {
    let what = format!("tls13_server::Server ({})", sc.name);
    let valid = records13(sc, &sc.evs);
    let fin_end = records13(sc, &sc.evs[..=sc.fin]).len();
    let prefix = Some(&valid[..fin_end]);
    let (failed, done) = guard(&what, "valid stream", &[], || {
        run_stream13(sc, &valid, prefix, &[])
    });
    assert!(
        !failed && done,
        "the valid stream must complete: failed {failed} complete {done}"
    );
    for step in [1usize, 7, 64] {
        let cuts: Vec<usize> = (step..valid.len()).step_by(step).collect();
        let (failed, done) = guard(&what, "chunked", &[], || {
            run_stream13(sc, &valid, prefix, &cuts)
        });
        assert!(!failed && done, "chunked delivery ({step}) failed");
    }
    let mut rng = Xs::new(name_seed(&what));
    mutate(&valid, b.div(2), &mut rng, &mut |m, kind| {
        let cuts = [rng_cut(m.len(), kind)];
        guard(&what, kind, m, || run_stream13(sc, m, prefix, &cuts));
    });
    // Re-framed records (split, merged, shortened) may legitimately differ from the genuine octets: no prefix check.
    mutate_structured(&valid, b, &mut rng, &mut |m, kind| {
        guard(&what, kind, m, || run_stream13(sc, m, None, &[]));
    });
    let bm = b.div(sc.evs.len() * 2);
    for (i, ev) in sc.evs.iter().enumerate() {
        mutate(ev.bytes(), bm, &mut rng, &mut |m, kind| {
            let mut e = sc.evs.clone();
            e[i] = ev.with(m);
            let s = records13(sc, &e);
            guard(&what, &format!("event {i}: {kind}"), m, || {
                run_stream13(sc, &s, None, &[])
            });
        });
    }
    let pool = pool13(sc);
    structural(&sc.evs, &pool, &mut |e, kind| {
        let s = records13(sc, e);
        guard(&what, kind, &s, || run_stream13(sc, &s, None, &[]));
    });
    for _ in 0..b.random / 8 {
        let len = rng.below(2000);
        let m = rng.bytes(len);
        guard(&what, "random bytes", &m, || {
            run_stream13(sc, &m, prefix, &[])
        });
        let keep = rng.below(valid.len() + 1);
        let mut m = valid[..keep].to_vec();
        let tail = rng.below(40);
        m.extend(rng.bytes(tail));
        guard(&what, "stream prefix + random", &m, || {
            run_stream13(sc, &m, prefix, &[])
        });
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The tests.

fn shapes13() -> Vec<Shape13> {
    vec![
        // The plain handshake.
        Shape13 {
            suite: 0x1301,
            client_group: 0x001d,
            server_group: 0x001d,
            cookie: false,
            compat: false,
            flavor: Flavor::Plain,
        },
        // A HelloRetryRequest for another group, compatibility mode (a ChangeCipherSpec from the client).
        Shape13 {
            suite: 0x1302,
            client_group: 0x001d,
            server_group: 0x0017,
            cookie: false,
            compat: true,
            flavor: Flavor::Plain,
        },
        // A cookie round trip with the same group.
        Shape13 {
            suite: 0x1303,
            client_group: 0x001d,
            server_group: 0x001d,
            cookie: true,
            compat: false,
            flavor: Flavor::Plain,
        },
    ]
}

#[test]
fn servers_survive_corruption() {
    let b = budget();
    // Run the two engines on their own threads: each is a long sequence of independent short runs.
    let t12 = std::thread::spawn(move || tls12_server_sweeps(b));
    let t13 = std::thread::spawn(move || tls13_server_sweeps(b));
    let r12 = t12.join();
    let r13 = t13.join();
    if let Err(p) = r12 {
        panic!("tls12_server: {}", panic_text(&p));
    }
    if let Err(p) = r13 {
        panic!("tls13_server: {}", panic_text(&p));
    }
}

fn tls12_server_sweeps(b: Budget) {
    // ECDHE_ECDSA with X25519, ECDHE_RSA with P-256 and SHA-384, ChaCha20, and the RSA key transport suite.
    let scripts = [
        script12(0xc02b, 0x001d),
        script12(0xc030, 0x0017),
        script12(0xcca8, 0x0018),
        script12(0x009c, 0x001d),
    ];
    let n = scripts.len();
    for sc in &scripts {
        engine12_messages(sc, b.div(n));
        engine12_stream(sc, b.div(n));
    }
}

fn tls13_server_sweeps(b: Budget) {
    let shapes = shapes13();
    let n = shapes.len();
    for sh in shapes {
        let sc = script13(sh);
        engine13_messages(&sc, b.div(n));
        engine13_stream(&sc, b.div(n));
    }
}

/// The same sweeps over the handshakes that carry optional messages: client certificates (in the handshake, declined,
/// after it), a resumed ticket, an external PSK, 0-RTT accepted and rejected, an ML-KEM hybrid group, and for TLS 1.2
/// client certificates and both abbreviated handshakes. The debug run is a thin sample (each shape has to complete as
/// written and then meets every mutation kind); release and `TLSKIT_ROBUSTNESS=full` run it all.
#[test]
fn servers_survive_corruption_of_optional_handshake_messages() {
    let b = budget();
    let b = if b.per_kind == usize::MAX {
        b
    } else {
        Budget {
            per_kind: 24,
            random: 320,
        }
    };
    let n = 9 + 4;
    let shape = |flavor, group| Shape13 {
        suite: 0x1301,
        client_group: group,
        server_group: group,
        flavor,
        ..Shape13::default()
    };
    let x25519 = 0x001d;
    let groups = [
        vec![
            shape(Flavor::ClientAuth, x25519),
            shape(Flavor::ClientAuthDeclined, x25519),
            shape(Flavor::PostHandshakeAuth, x25519),
        ],
        vec![
            shape(Flavor::Resumed, x25519),
            shape(Flavor::ExternalPsk, x25519),
        ],
        vec![
            shape(Flavor::EarlyAccepted, x25519),
            shape(Flavor::EarlyRejected, x25519),
        ],
        vec![shape(Flavor::Plain, X25519_MLKEM768)],
    ];
    let mut threads: Vec<_> = groups
        .into_iter()
        .map(|shapes| {
            std::thread::spawn(move || {
                for sh in shapes {
                    let sc = script13(sh);
                    engine13_messages(&sc, b.div(n));
                    engine13_stream(&sc, b.div(n));
                }
            })
        })
        .collect();
    threads.push(std::thread::spawn(move || {
        let cache = Arc::new(Mutex::new(CacheState12::new(4)));
        for flavor in [
            Flavor12::ClientAuth,
            Flavor12::ClientAuthDeclined,
            Flavor12::Ticket,
            Flavor12::SessionId(cache),
        ] {
            let sc = script12_of(0xc02b, 0x001d, flavor);
            engine12_messages(&sc, b.div(n));
            engine12_stream(&sc, b.div(n));
        }
    }));
    let failures: Vec<String> = threads
        .into_iter()
        .filter_map(|t| t.join().err().map(|p| panic_text(&p)))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Hostile lengths: a handshake header announcing 0xffffff octets, a record header announcing 0xffff, a handshake
/// message that never ends. Memory stays bounded (the octets consumed before the refusal are bounded by the
/// documented limit plus one record) and the refusal is one fatal alert.
#[test]
fn servers_refuse_hostile_lengths_without_buffering_them() {
    let limit = DEFAULT_HANDSHAKE_LIMIT;
    fn record(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![typ, 3, 3];
        r.extend_from_slice(&(body.len() as u16).to_be_bytes());
        r.extend_from_slice(body);
        r
    }
    // Handshake messages with these headers; the body is never supplied, then 16 KiB records follow.
    for header in [
        [1u8, 0xff, 0xff, 0xff],
        [1, 0x7f, 0xff, 0xff],
        [1, 0x04, 0x00, 0x00],
        [20, 0xff, 0xff, 0xff],
    ] {
        for which in 0..2 {
            let mut fed = 0usize;
            let mut c12 = stream_server12();
            let mut c13 = stream_server13(&shapes13()[0]);
            let r = guard(
                "hostile handshake length",
                &format!("{header:?}"),
                &[],
                || -> Result<(), Error> {
                    let mut first = true;
                    loop {
                        let body = if first {
                            let mut b = header.to_vec();
                            b.extend(std::iter::repeat_n(0x41u8, 16_380));
                            b
                        } else {
                            vec![0x41u8; 16_384]
                        };
                        first = false;
                        let rec = record(22, &body);
                        fed += body.len();
                        let r = if which == 0 {
                            c12.feed(&rec)
                        } else {
                            c13.feed(&rec)
                        };
                        r?;
                        if fed > 4 * limit {
                            return Ok(());
                        }
                    }
                },
            );
            // 0x040000 is exactly the limit: it may wait for the rest (bounded) but must not buffer more.
            if header[1] == 0x04 && header[2] == 0x00 {
                continue;
            }
            assert!(
                r.is_err(),
                "server {which} buffered {fed} octets of a {header:?} message without refusing"
            );
            assert!(
                fed <= limit + 2 * 16_384,
                "server {which} consumed {fed} octets (limit {limit}) before refusing {header:?}"
            );
            let out = if which == 0 { c12.out() } else { c13.out() };
            assert!(
                !out.is_empty() && out[0] == 21,
                "no alert record sent for {header:?}"
            );
        }
    }
    // A record header with a length over the limit (2^14 in the clear), and an undefined content type: refused at the
    // header without waiting for a body, for every type; one fatal alert record, nothing accepted afterwards.
    for typ in [20u8, 21, 22, 23, 24, 0, 255] {
        for len in [0xffffu16, 0x8000, 0x4401, 0x4101, 0x4001] {
            for which in 0..2 {
                let hdr = [typ, 3, 3, (len >> 8) as u8, len as u8];
                let mut c12 = stream_server12();
                let mut c13 = stream_server13(&shapes13()[0]);
                let r = guard("hostile record length", &format!("{hdr:?}"), &[], || {
                    if which == 0 {
                        c12.feed(&hdr)
                    } else {
                        c13.feed(&hdr)
                    }
                });
                assert!(
                    r.is_err(),
                    "server {which} waits for a record of length {len:#x} type {typ}"
                );
                let out = if which == 0 { c12.out() } else { c13.out() };
                assert_eq!(out.len(), 7, "one alert record: {out:?}");
                assert_eq!(out[0], 21);
                let again = if which == 0 {
                    c12.feed(&[0u8; 8])
                } else {
                    c13.feed(&[0u8; 8])
                };
                assert!(again.is_err());
            }
        }
    }
    // Zero length handshake and application records in the clear: tolerated or refused, never a panic or a hang.
    for typ in [22u8, 23, 21, 20] {
        for which in 0..2 {
            let mut c12 = stream_server12();
            let mut c13 = stream_server13(&shapes13()[0]);
            let rec = record(typ, &[]);
            guard("empty record", &format!("type {typ}"), &rec, || {
                for _ in 0..200 {
                    let r = if which == 0 {
                        c12.feed(&rec)
                    } else {
                        c13.feed(&rec)
                    };
                    if r.is_err() {
                        break;
                    }
                }
            });
        }
    }
}

/// Random byte strings of random length into every entry point of both servers, fresh and after a valid ClientHello.
#[test]
fn server_entry_points_survive_random_input() {
    let b = budget();
    let sc12 = script12(0xc02b, 0x001d);
    let sc13 = script13(shapes13().remove(0));
    let ch12 = sc12.evs[0].bytes().to_vec();
    let ch13 = sc13.evs[0].bytes().to_vec();
    let rec_ch12 = records12(&sc12, &sc12.evs[..1]);
    let rec_ch13 = records13(&sc13, &sc13.evs[..1]);
    let stream12 = records12(&sc12, &sc12.evs);
    let stream13 = records13(&sc13, &sc13.evs);

    // The message level engines, after the genuine first message or not.
    sweep(
        "ServerHandshake12::handle_handshake",
        &[ch12.clone(), sc12.evs[1].bytes().to_vec()],
        b,
        &|x| {
            let mut h = server12();
            let _ = h.handle_handshake(x);
            let mut h = server12();
            h.handle_handshake(&ch12).unwrap();
            let _ = h.handle_handshake(x);
            let _ = h.take_alert();
        },
    );
    sweep(
        "ServerHandshake12::handle_change_cipher_spec/alert",
        &[vec![1], vec![1, 0], vec![2, 40]],
        b,
        &|x| {
            let mut h = server12();
            let _ = h.handle_change_cipher_spec(x);
            let _ = h.handle_alert(x);
            let mut h = server12();
            h.handle_handshake(&ch12).unwrap();
            let _ = h.handle_alert(x);
            let _ = h.handle_change_cipher_spec(x);
            let _ = h.close();
        },
    );
    sweep(
        "tls12_server::Server::handle_input",
        &[rec_ch12.clone(), stream12.clone()],
        b,
        &|x| {
            let mut s = stream_server12();
            let _ = s.handle_input(x);
            let _ = s.take_output();
            while s.poll_event().is_some() {}
            let _ = s.send_application_data(x);
            let _ = s.close();
            let mut s = stream_server12();
            s.handle_input(&rec_ch12).unwrap();
            let _ = s.handle_input(x);
        },
    );
    sweep(
        "ServerHandshake13::handle_message/receive_alert",
        &[ch13.clone(), sc13.evs[1].bytes().to_vec()],
        b,
        &|x| {
            let mut h = server13(&sc13.shape);
            let _ = h.handle_message(x);
            while h.poll().is_some() {}
            let mut h = server13(&sc13.shape);
            h.handle_message(&ch13).unwrap();
            let _ = h.handle_message(x);
            for &d in x.iter().take(8) {
                let _ = h.receive_alert(Alert::from_u8(d));
            }
            let _ = h.key_update(x.first().is_some_and(|v| v & 1 == 1));
            h.abort(Alert::from_u8(x.first().copied().unwrap_or(0)));
            h.close();
            while h.poll().is_some() {}
        },
    );
    sweep(
        "tls13_server::Server::handle_input",
        &[rec_ch13.clone(), stream13.clone()],
        b,
        &|x| {
            let mut s = stream_server13(&sc13.shape);
            let _ = s.handle_input(x);
            let _ = s.take_output();
            while s.poll_event().is_some() {}
            let _ = s.send_application_data(x);
            let _ = s.key_update(true);
            s.close();
            let mut s = stream_server13(&sc13.shape);
            s.handle_input(&rec_ch13).unwrap();
            let _ = s.handle_input(x);
        },
    );
}

/// After a successful handshake: random sequences of operations (garbage and valid-looking records, application data,
/// key updates, closure) never panic, and once an operation fails every later input fails.
#[test]
fn established_servers_survive_random_operation_sequences() {
    let b = budget();
    let sc12 = script12(0xc02b, 0x001d);
    let sc13 = script13(shapes13().remove(0));
    let valid12 = records12(&sc12, &sc12.evs[..=sc12.fin]);
    let valid13 = records13(&sc13, &sc13.evs[..=sc13.fin]);
    let mut rng = Xs::new(0x5e2f);
    for round in 0..(b.random / 3).max(20) {
        // TLS 1.2
        let mut s = stream_server12();
        s.handle_input(&valid12).unwrap();
        assert!(s.is_established());
        let mut dead = false;
        let mut log = Vec::new();
        for step in 0..12 {
            let op = rng.below(5);
            let len = rng.below(300);
            let junk = rng.bytes(len);
            let r = guard(
                "tls12 established",
                &format!("round {round} step {step} op {op}"),
                &junk,
                || match op {
                    0 => s.handle_input(&junk),
                    1 => s.handle_input(&[23, 3, 3, (len >> 8) as u8, len as u8]),
                    2 => s.send_application_data(&junk),
                    3 => s.close(),
                    _ => s.handle_input(&[]),
                },
            );
            log.push((op, r.is_ok()));
            let _ = s.take_output();
            while s.poll_event().is_some() {}
            if dead {
                assert!(
                    op != 0 && op != 1 || r.is_err() || !s.is_closed(),
                    "input accepted after a failure: {log:?}"
                );
            }
            if r.is_err() && (op == 0 || op == 1) {
                dead = true;
            }
        }
        // TLS 1.3
        let mut s = stream_server13(&sc13.shape);
        s.handle_input(&valid13).unwrap();
        assert!(s.is_connected());
        let mut dead = false;
        for step in 0..12 {
            let op = rng.below(6);
            let len = rng.below(300);
            let junk = rng.bytes(len);
            let r = guard(
                "tls13 established",
                &format!("round {round} step {step} op {op}"),
                &junk,
                || match op {
                    0 => s.handle_input(&junk),
                    1 => s.handle_input(&[23, 3, 3, (len >> 8) as u8, len as u8]),
                    2 => s.send_application_data(&junk),
                    3 => {
                        s.close();
                        Ok(())
                    }
                    4 => s.key_update(len & 1 == 1),
                    _ => s.handle_input(&[]),
                },
            );
            let _ = s.take_output();
            while s.poll_event().is_some() {}
            if dead {
                assert!(
                    !(op == 0 || op == 1 || op == 5) || r.is_err(),
                    "input accepted after a failure"
                );
            }
            if r.is_err() && (op == 0 || op == 1) {
                dead = true;
                assert!(s.is_dead() && !s.is_connected());
            }
        }
    }
}

/// Hostile configurations never panic: random suite, group and extension lists, an oversize chain, a huge cookie.
#[test]
fn server_configurations_survive_hostile_values() {
    let b = budget();
    let mut rng = Xs::new(0xc0f1);
    for i in 0..(b.random / 2).max(50) {
        let n = rng.below(12);
        let suites: Vec<tls13::CipherSuite> = (0..n)
            .map(|_| {
                tls13::CipherSuite(if rng.below(2) == 0 {
                    0x1301 + rng.below(4) as u16
                } else {
                    rng.next() as u16
                })
            })
            .collect();
        let groups: Vec<tls13::NamedGroup> = (0..rng.below(6))
            .map(|_| {
                tls13::NamedGroup(if rng.below(2) == 0 {
                    [0x1d, 0x17, 0x18][rng.below(3)]
                } else {
                    rng.next() as u16
                })
            })
            .collect();
        let exts: Vec<tls13::ServerExtension> = (0..rng.below(5))
            .map(|_| match rng.below(3) {
                0 => tls13::ServerExtension::ServerName,
                1 => tls13::ServerExtension::Alpn,
                _ => {
                    let l = rng.below(70_000);
                    tls13::ServerExtension::Raw {
                        typ: rng.next() as u16,
                        data: rng.bytes(l.min(70_000)),
                    }
                }
            })
            .collect();
        let chain: Vec<Vec<u8>> = (0..rng.below(4))
            .map(|_| {
                let l = rng.below(70_000);
                rng.bytes(l)
            })
            .collect();
        let cookie = (rng.below(3) == 0).then(|| {
            let l = rng.below(70_000);
            rng.bytes(l)
        });
        let cfg = tls13::ServerConfig {
            cipher_suites: suites,
            groups,
            certificate_chain: chain,
            extensions: exts,
            retry_cookie: cookie,
            alpn: (0..rng.below(4))
                .map(|_| {
                    let l = rng.below(300);
                    rng.bytes(l)
                })
                .collect(),
            server_names: (0..rng.below(3))
                .map(|_| "é".repeat(rng.below(40)))
                .collect(),
            max_skipped_early_data: [0usize, 1, usize::MAX][rng.below(3)],
            ..tls13::ServerConfig::default()
        };
        guard(
            "tls13_server::ServerConfig",
            &format!("config {i}"),
            &[],
            || {
                let ch = script13(shapes13().remove(0)).evs[0].bytes().to_vec();
                if let Ok(mut h) = tls13::ServerHandshake::new(cfg, server_inputs13(), Cheap13) {
                    let _ = h.handle_message(&ch);
                    while h.poll().is_some() {}
                }
            },
        );
        let n = rng.below(10);
        let suites: Vec<Cs12> = (0..n).map(|_| Cs12(rng.next() as u16)).collect();
        let groups: Vec<Ng12> = (0..rng.below(6)).map(|_| Ng12(rng.next() as u16)).collect();
        let mut cfg = cfg12();
        if rng.below(2) == 0 {
            cfg.cipher_suites = suites;
        }
        if rng.below(2) == 0 {
            cfg.groups = groups;
        }
        cfg.allow_rsa_key_transport = rng.below(2) == 0;
        cfg.require_extended_master_secret = rng.below(2) == 0;
        cfg.tls13_capable = rng.below(2) == 0;
        if rng.below(4) == 0 {
            cfg.credentials.clear();
        }
        guard(
            "tls12_server::ServerConfig",
            &format!("config {i}"),
            &[],
            || {
                let ch = script12(0xc02b, 0x001d).evs[0].bytes().to_vec();
                if let Ok(mut h) = s12::ServerHandshake::new(cfg, tls12_support::random(1)) {
                    let _ = h.handle_handshake(&ch);
                    let _ = h.take_alert();
                }
            },
        );
    }
}

/// The harness itself: planted defects in a wrapper of the real server must be reported by the same driver that
/// checks the real one (a sweep that cannot fail is not a sweep).
#[test]
fn harness_catches_planted_defects() {
    // 1. A decoder that panics on one input reachable by flipping a single bit of the seed.
    let seed = common::pattern(64);
    let mut trap = seed.clone();
    trap[37] ^= 0x10;
    let trap2 = trap.clone();
    let r = catch_unwind(AssertUnwindSafe(|| {
        sweep(
            "planted",
            &[seed.clone()],
            Budget {
                per_kind: usize::MAX,
                random: 100,
            },
            &|b: &[u8]| {
                if b == trap2.as_slice() {
                    panic!("planted");
                }
            },
        );
    }));
    let msg = panic_text(&r.expect_err("the sweep missed a planted panic"));
    assert!(
        msg.contains("PANIC") && msg.contains("planted") && msg.contains("bit flip"),
        "{msg}"
    );
    // 2. A run over the time limit.
    let r = catch_unwind(AssertUnwindSafe(|| {
        guard_within(
            Duration::from_millis(50),
            "slow",
            "valid seed",
            &[1],
            || {
                std::thread::sleep(Duration::from_millis(200));
            },
        );
    }));
    assert!(r.is_err(), "the time limit is not enforced");

    // 3. Servers that are not fail-closed. Each wrapper breaks one invariant of `drive`.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Plant {
        None,
        AcceptsAfterFailure,
        SecondAlert,
        OutputAfterFailure,
        UpAfterFailure,
        CompleteAfterFailure,
    }
    struct Bad {
        inner: s12::Server,
        plant: Plant,
        failed: bool,
        spare: bool,
    }
    impl Conn for Bad {
        fn feed(&mut self, d: &[u8]) -> Result<(), Error> {
            if self.failed {
                match self.plant {
                    Plant::AcceptsAfterFailure => return Ok(()),
                    Plant::OutputAfterFailure => {
                        let _ = self.inner.feed(d);
                        self.spare = true;
                        return Err(Error::Invalid("closed"));
                    }
                    _ => {}
                }
            }
            let r = self.inner.feed(d);
            if r.is_err() {
                self.failed = true;
            }
            r
        }
        fn out(&mut self) -> Vec<u8> {
            let mut o = self.inner.out();
            if self.plant == Plant::SecondAlert && self.failed && !o.is_empty() {
                // Two fatal alert records for one failure.
                let again = o.clone();
                o.extend_from_slice(&again);
            }
            if self.spare {
                o.push(0);
            }
            o
        }
        fn complete_event(&mut self) -> bool {
            self.inner.complete_event()
                || (self.plant == Plant::CompleteAfterFailure && self.failed)
        }
        fn dead(&self) -> bool {
            self.inner.dead()
        }
        fn up(&self) -> bool {
            self.inner.up() || (self.plant == Plant::UpAfterFailure && self.failed)
        }
        fn send(&mut self, d: &[u8]) -> Result<(), Error> {
            self.inner.send(d)
        }
        fn close_out(&mut self) -> Vec<u8> {
            self.inner.close_out()
        }
    }
    let sc = script12(0xc02b, 0x001d);
    let valid = records12(&sc, &sc.evs);
    // A corrupted stream: the Finished record is damaged.
    let mut broken = records12(&sc, &sc.evs[..=sc.fin]);
    let last = broken.len() - 1;
    broken[last] ^= 1;
    let run = |plant: Plant, s: &[u8]| {
        catch_unwind(AssertUnwindSafe(|| {
            let mut dec = Out12::new(&sc);
            drive(
                &|| Bad {
                    inner: stream_server12(),
                    plant,
                    failed: false,
                    spare: false,
                },
                &mut |o| dec.fatal_alerts(o),
                s,
                None,
                &[],
            )
        }))
    };
    assert!(
        run(Plant::None, &broken).is_ok(),
        "the honest wrapper is refused"
    );
    assert!(run(Plant::None, &valid).is_ok());
    for plant in [
        Plant::AcceptsAfterFailure,
        Plant::SecondAlert,
        Plant::OutputAfterFailure,
        Plant::UpAfterFailure,
        Plant::CompleteAfterFailure,
    ] {
        assert!(
            run(plant, &broken).is_err(),
            "the driver missed the planted defect {plant:?}"
        );
    }
    // 4. A flight that reaches Established although it differs from the genuine one is refused by the prefix check.
    let r = catch_unwind(AssertUnwindSafe(|| {
        let mut dec = Out12::new(&sc);
        drive(
            &stream_server12,
            &mut |o| dec.fatal_alerts(o),
            &valid,
            Some((
                &{
                    let mut p = valid[..valid.len() / 2].to_vec();
                    p[20] ^= 1;
                    p
                },
                false,
            )),
            &[],
        )
    }));
    assert!(r.is_err(), "the prefix check accepted a different flight");
    // 5. The message level drivers: a forged reference script.
    let other = script12(0xc02b, 0x001d);
    let mut forged = other.evs.clone();
    forged[0] = Ev::Hs({
        let mut m = forged[0].bytes().to_vec();
        m.push(0);
        m
    });
    let r = catch_unwind(AssertUnwindSafe(|| run12(&other, &sc.evs[..0])));
    assert!(r.is_ok());
    let sc13 = script13(shapes13().remove(0));
    let mut swapped = sc13.evs.clone();
    swapped.swap(0, 1);
    let (failed, done) = run13(&sc13, &swapped);
    assert!(failed && !done);
    let mut other13 = script13(shapes13().remove(0));
    if let Ev::Hs(m) = &mut other13.evs[0] {
        m.push(0);
    }
    let r = catch_unwind(AssertUnwindSafe(|| run13(&other13, &sc13.evs)));
    assert!(
        r.is_err(),
        "the driver accepted a flight different from its reference"
    );
}

/// The record protection of a suite code; the RSA key transport suites are not in `Tls12Suite` (the client record
/// layer tables list the ECDHE suites) but protect records with the same AEAD.
fn prot12(code: u16) -> tlskit::record::Tls12Protection {
    use tlskit::record::Tls12Protection;
    match code {
        0x009c => Tls12Protection::AesGcm128,
        0x009d => Tls12Protection::AesGcm256,
        c => Tls12Suite::from_code(c).unwrap().protection(),
    }
}

fn inert(ev: &Ev) -> bool {
    match ev {
        Ev::Ccs(_) | Ev::Early(_) => true,
        Ev::Alert(b) => b.last() == Some(&90),
        Ev::Hs(_) => false,
    }
}
