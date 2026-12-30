//! Deterministic fuzz-style sweeps over every parser that takes peer-controlled octets (ROADMAP row
//! `fuzz_sweep::parsers_survive_random_and_mutated_input` and its companions, M8b).
//!
//! No fuzzing crate and no clock: a xorshift64* generator with a fixed seed per target drives, for each target,
//! (a) a valid seed message, (b) every single-octet truncation of it, (c) thousands of random single and multi
//! octet mutations (bit flip, replace, insert, delete, length-field overwrite with 0, 1, 0xff, 0xffff and 0xffffff),
//! and (d) pure random buffers of random length 0..=300, plus random garbage behind a prefix of a valid seed so that
//! the parser gets past its first length check. Every call runs under `catch_unwind`; a panic, a failed assertion or
//! a call that takes longer than the time limit fails the test with the target, the PRNG seed, the case index, the
//! mutation kind and the input in hex, which is everything needed to replay the case.
//!
//! A hang cannot be interrupted from inside a test, so "never loops forever" is checked as "every call returns, and
//! within the time limit"; a real hang would stop the test run and the harness's own timeout would show the last
//! target in the output (every target prints its name and its seed before it starts; `--nocapture` shows them).
//!
//! Where a seed round-trips cheaply and obviously (DER signature, handshake framing, DTLS fragment header) a mutated
//! input that still parses must re-encode to the same octets. Case counts are sized so that the whole file takes
//! well under 40 s in a debug build; `TLSKIT_FUZZ_CASES=<n>` overrides the per-seed count (a release run uses 8 times
//! the default).
//!
//! `TLSKIT_FUZZ_SEED=<u64>` (decimal, or hexadecimal after `0x`) is mixed into every target's seed, so a scheduled run
//! can explore inputs the default run never makes (`.github/workflows/nightly.yml`). Unset, every run is the same run.
//! A failure prints the variable as it was, with the case count, which is the command line that replays it, and every
//! target prints the same `replay:` line with its seed before it starts (`--nocapture` shows it in a run that passes).
//!
//! Only the public API is used. This file complements `tests/robustness.rs` (systematic every-position mutations
//! and engine state sweeps) with a different, randomised generator and the length-field overwrites.
#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::items_after_statements,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::cast_lossless,
    clippy::cloned_ref_to_slice_refs,
    clippy::len_zero,
    unknown_lints
)]

mod common;
mod legacy_support;
mod tls12_support;
#[path = "common/tlsmut.rs"]
mod tlsmut;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use common::hex;
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::dtls_cookie::{
    ClientHelloFields, CookieExchange, CookieGenerator, HelloVerifyRequest,
    Verdict as CookieVerdict,
};
use tlskit::dtls_frag::{self, Fragment, Limits, Reassembler};
use tlskit::ecdsa;
use tlskit::record::{
    ContentType, DtlsReceiver, DtlsSender, HandshakeBuffer, MAX_PLAINTEXT_LEN,
    TLS12_MAX_CIPHERTEXT_LEN, TLS13_MAX_CIPHERTEXT_LEN, Tls12Receiver, Tls12Sender, Tls12Suite,
    Tls12WriteKeys, Tls13Receiver, Tls13Sender, Tls13Suite, parse_dtls_header, parse_tls_header,
};
use tlskit::resume::{
    NewSessionTicket, OfferedPsks, Policy12, PskIdentity, Ticket12, decode_offered_psks,
};
use tlskit::rsa::HashAlg;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls12::{self, Output};
use tlskit::tls12_msg;
use tlskit::tls12_server as s12;
use tlskit::tls13::{self, Action};
use tlskit::wire::{Reader, Writer};
use tlskit::{Alert, Error, p256, p384};

// ---------------------------------------------------------------------------------------------------------------
// The harness.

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
    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// FNV-1a, continued from `h`.
fn fnv1a(h: u64, octets: impl IntoIterator<Item = u8>) -> u64 {
    octets
        .into_iter()
        .fold(h, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
}

/// The seed of one target: FNV-1a of its name and, when a run seed is given, of the run seed's eight octets after it.
/// Without a run seed this is the fixed seed the sweep has always used, so the default run does not change.
fn target_seed(name: &str, run: Option<u64>) -> u64 {
    let h = fnv1a(0xcbf2_9ce4_8422_2325, name.bytes());
    match run {
        None => h,
        Some(r) => fnv1a(h, r.to_be_bytes()),
    }
}

/// The value of `TLSKIT_FUZZ_SEED`: absent is no run seed; anything that is not a `u64` (decimal, or hexadecimal
/// after `0x`) stops the run, because a sweep that quietly fell back to the fixed seed would look like the rotating
/// run it was asked to be.
fn parse_run_seed(text: Option<&str>) -> Option<u64> {
    let text = text?.trim();
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => text.parse(),
    };
    let Ok(value) = parsed else {
        panic!("TLSKIT_FUZZ_SEED={text:?} is not a u64 (decimal, or hexadecimal after 0x)")
    };
    Some(value)
}

/// The run seed of this process (`TLSKIT_FUZZ_SEED`), if any.
fn run_seed() -> Option<u64> {
    parse_run_seed(std::env::var("TLSKIT_FUZZ_SEED").ok().as_deref())
}

/// How to make the same run again: the two variables as this run had them.
fn replay_line(run: Option<u64>) -> String {
    let seed = run.map_or_else(
        || "TLSKIT_FUZZ_SEED unset (the fixed default run)".to_owned(),
        |r| format!("TLSKIT_FUZZ_SEED={r}"),
    );
    let profile = if cfg!(debug_assertions) {
        ""
    } else {
        " --release"
    };
    format!(
        "replay: {seed}, TLSKIT_FUZZ_CASES={}, cargo test{profile} --test fuzz_sweep",
        cases()
    )
}

/// Mutated cases per seed message.
fn cases() -> usize {
    if let Some(n) = std::env::var("TLSKIT_FUZZ_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return n;
    }
    if cfg!(debug_assertions) { 1000 } else { 12_000 }
}

/// The longest one call may take (it is checked when the call returns).
const CALL_LIMIT: Duration = Duration::from_secs(5);

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>().cloned().unwrap_or_else(|| {
        p.downcast_ref::<&str>()
            .map_or_else(|| "non-string panic".into(), |s| (*s).to_owned())
    })
}

struct Ctx<'a> {
    target: &'a str,
    seed: u64,
    /// The run seed (`TLSKIT_FUZZ_SEED`) the target seed was mixed from, named in every failure.
    run: Option<u64>,
}

impl Ctx<'_> {
    fn call(&self, index: usize, kind: &str, input: &[u8], run: &dyn Fn(&[u8])) {
        let started = Instant::now();
        let r = catch_unwind(AssertUnwindSafe(|| run(input)));
        if let Err(p) = r {
            panic!(
                "FUZZ FAILURE {}: panic or failed assertion: {}\n  seed {:#x}, case {index}, kind {kind}\n  {}\n  input ({} octets) {}",
                self.target,
                panic_text(&*p),
                self.seed,
                replay_line(self.run),
                input.len(),
                hex(input)
            );
        }
        let took = started.elapsed();
        assert!(
            took < CALL_LIMIT,
            "FUZZ FAILURE {}: call took {took:?} (limit {CALL_LIMIT:?})\n  seed {:#x}, case {index}, kind {kind}\n  {}\n  input ({} octets) {}",
            self.target,
            self.seed,
            replay_line(self.run),
            input.len(),
            hex(input)
        );
    }
}

/// One mutation; returns its name.
fn mutate_once(rng: &mut Xs, buf: &mut Vec<u8>) -> &'static str {
    match rng.below(7) {
        0 if !buf.is_empty() => {
            let p = rng.below(buf.len());
            buf[p] ^= 1 << rng.below(8);
            "bit flip"
        }
        1 if !buf.is_empty() => {
            let p = rng.below(buf.len());
            buf[p] = rng.byte();
            "replace"
        }
        2 => {
            let p = rng.below(buf.len() + 1);
            buf.insert(p, rng.byte());
            "insert"
        }
        3 if !buf.is_empty() => {
            let p = rng.below(buf.len());
            buf.remove(p);
            "delete"
        }
        4 if !buf.is_empty() => {
            // Length-field overwrite: 1 to 3 octets at a random place become 0, 1, 0xff, 0xffff or 0xffffff.
            let width = 1 + rng.below(3);
            let value: u32 = [0, 1, 0xff, 0xffff, 0xff_ffff][rng.below(5)];
            let p = rng.below(buf.len());
            for i in 0..width {
                if let Some(x) = buf.get_mut(p + i) {
                    *x = (value >> (8 * (width - 1 - i))) as u8;
                }
            }
            "length overwrite"
        }
        5 if !buf.is_empty() => {
            // Duplicate a short range in place.
            let p = rng.below(buf.len());
            let n = 1 + rng.below(8.min(buf.len() - p));
            let chunk: Vec<u8> = buf[p..p + n].to_vec();
            for (i, b) in chunk.into_iter().enumerate() {
                buf.insert(p + n + i, b);
            }
            "duplicate"
        }
        _ => {
            let p = rng.below(buf.len() + 1);
            let n = 1 + rng.below(6);
            for _ in 0..n {
                buf.insert(p, rng.byte());
            }
            "insert run"
        }
    }
}

/// The whole campaign for one target: for each seed message, the seed, every truncation (strided past 400 octets),
/// `cases` mutations of 1 to 4 steps and `cases` random buffers; plus `cases` buffers of garbage behind a prefix of a
/// seed.
fn campaign(target: &str, seeds: &[Vec<u8>], cases: usize, run: &dyn Fn(&[u8])) {
    campaign_with(run_seed(), target, seeds, cases, run);
}

/// The stored inputs of `tests/data/corpus`: the directory and the campaign that replays its `*.hex` files before
/// anything else. An input that once failed, or had the shape of one that did, goes into such a file.
const CORPUS: [(&str, &str); 4] = [
    ("facade_client", "tls facade client, server flight (1.3)"),
    ("facade_server", "tls facade server, client hello (both)"),
    ("dtls_frag", "dtls_frag"),
    ("handshake_buffer", "HandshakeBuffer/MessageBuffer"),
];

fn corpus_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/corpus")
}

/// The octets of a corpus file: hexadecimal, white space ignored, `#` starts a comment.
fn parse_hex_file(text: &str) -> Vec<u8> {
    let digits: String = text
        .lines()
        .flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace())
        .collect();
    common::unhex(&digits)
}

/// The stored inputs of one campaign, by file name.
fn corpus(target: &str) -> Vec<(String, Vec<u8>)> {
    let Some((dir, _)) = CORPUS.iter().find(|(_, t)| *t == target) else {
        return Vec::new();
    };
    let mut files: Vec<_> = std::fs::read_dir(corpus_dir().join(dir))
        .expect("the corpus directory")
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "hex"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let name = p
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            let octets = parse_hex_file(&std::fs::read_to_string(&p).expect("a corpus file"));
            (name, octets)
        })
        .collect()
}

/// [`campaign`] under a given run seed. It prints the target, its seed and the replay line before the first call, so
/// the output of a run (`--nocapture` when it passes) says which seed was in effect.
fn campaign_with(
    run_seed: Option<u64>,
    target: &str,
    seeds: &[Vec<u8>],
    cases: usize,
    run: &dyn Fn(&[u8]),
) {
    let seed = target_seed(target, run_seed);
    println!("fuzz {target}: seed {seed:#x}; {}", replay_line(run_seed));
    let ctx = Ctx {
        target,
        seed,
        run: run_seed,
    };
    let mut rng = Xs::new(seed);
    let mut index = 0usize;
    assert!(!seeds.is_empty(), "{target}: no seed message");
    for (file, octets) in corpus(target) {
        ctx.call(index, &format!("corpus {file}"), &octets, run);
        index += 1;
    }
    // The structure-aware mutations draw from their own generator, so the octet-level ones are what they always were.
    let mut shapes = Xs::new(seed ^ 0x5354_5255_4354_5552);
    for s in seeds {
        // (a) the valid message.
        ctx.call(index, "valid seed", s, run);
        index += 1;
        // (b) every truncation.
        let step = (s.len() / 400).max(1);
        let mut n = 0;
        while n < s.len() {
            ctx.call(index, &format!("truncate to {n}"), &s[..n], run);
            index += 1;
            n += step;
        }
        // (c) mutations.
        for _ in 0..cases {
            let mut m = s.clone();
            let mut kinds = Vec::new();
            for _ in 0..=rng.below(4) {
                kinds.push(mutate_once(&mut rng, &mut m));
            }
            ctx.call(index, &kinds.join("+"), &m, run);
            index += 1;
        }
        // Mutations that keep the framing, where the seed is a handshake message or a stream of records.
        for _ in 0..cases / 2 {
            if let Some((m, kind)) = tlsmut::mutate(&mut |n| shapes.below(n), s) {
                ctx.call(index, &kind, &m, run);
                index += 1;
            }
        }
        // Garbage behind a prefix of the seed.
        for _ in 0..cases / 2 {
            let keep = rng.below(s.len() + 1);
            let mut m = s[..keep].to_vec();
            let extra = rng.below(300);
            m.extend(rng.bytes(extra));
            ctx.call(index, &format!("seed prefix {keep} then garbage"), &m, run);
            index += 1;
        }
    }
    // (d) pure random buffers.
    for _ in 0..cases {
        let n = rng.below(301);
        let m = rng.bytes(n);
        ctx.call(index, "random buffer", &m, run);
        index += 1;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Seed material.

fn tls12_server_flight() -> Vec<Vec<u8>> {
    use tls12_support::{Server, X25519, start};
    let mut server = Server::new(0xc02f, X25519);
    server.request_cert = true;
    let (_hs, ch) = start(tls12::Config::default(), 1);
    server.hello_flight(&ch)
}

fn key_material(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(salt))
        .collect()
}

fn tls12_keys(s: Tls12Suite, salt: u8) -> Tls12WriteKeys {
    let (m, e, i) = s.protection().key_lengths();
    Tls12WriteKeys::new(
        s.protection(),
        &key_material(m, salt),
        &key_material(e, salt ^ 1),
        &key_material(i, salt ^ 2),
    )
    .unwrap()
}

fn tls12_seed_records(s: Tls12Suite, protected: bool) -> Vec<Vec<u8>> {
    let mut tx = Tls12Sender::new();
    tx.set_entropy(Box::new(|b: &mut [u8]| {
        for (i, x) in b.iter_mut().enumerate() {
            *x = 0x5a ^ i as u8;
        }
        Ok(())
    }));
    if protected {
        tx.install(&tls12_keys(s, 3)).unwrap();
    }
    let mut out = Vec::new();
    for (ct, data) in [
        (ContentType::Handshake, common::pattern(40)),
        (ContentType::ApplicationData, common::pattern(300)),
        (ContentType::Alert, vec![2, 40]),
        (ContentType::ChangeCipherSpec, vec![1]),
    ] {
        let mut v = Vec::new();
        tx.write(ct, &data, &mut v).unwrap();
        out.push(v);
    }
    out
}

fn tls13_seed_records(suite: Tls13Suite, protected: bool) -> Vec<Vec<u8>> {
    let mut tx = Tls13Sender::new();
    if protected {
        tx.install(suite, &key_material(suite.hash_len(), 9))
            .unwrap();
    }
    let mut out = Vec::new();
    for (ct, data) in [
        (ContentType::Handshake, common::pattern(40)),
        (ContentType::ApplicationData, common::pattern(300)),
        (ContentType::Alert, vec![1, 0]),
    ] {
        let mut v = Vec::new();
        if tx.write(ct, &data, &mut v).is_ok() {
            out.push(v);
        }
    }
    let mut v = Vec::new();
    tx.write_compat_change_cipher_spec(&mut v);
    out.push(v);
    out
}

fn dtls_suite() -> Tls12Suite {
    Tls12Suite::EcdheRsaAes128GcmSha256
}

fn dtls_seed_datagrams() -> Vec<Vec<u8>> {
    let mut tx = DtlsSender::new();
    let mut d0 = Vec::new();
    tx.write(0, ContentType::Handshake, &common::pattern(40), &mut d0)
        .unwrap();
    tx.write(0, ContentType::ChangeCipherSpec, &[1], &mut d0)
        .unwrap();
    let e = tx.advance_epoch(&tls12_keys(dtls_suite(), 4)).unwrap();
    let mut d1 = Vec::new();
    tx.write(e, ContentType::Handshake, &common::pattern(16), &mut d1)
        .unwrap();
    tx.write(
        e,
        ContentType::ApplicationData,
        &common::pattern(100),
        &mut d1,
    )
    .unwrap();
    vec![d0, d1]
}

// ---------------------------------------------------------------------------------------------------------------
// wire.

fn wire_walk(b: &[u8]) {
    fn walk(r: &mut Reader<'_>, depth: usize) {
        while !r.is_empty() && depth < 6 {
            let before = r.remaining();
            match r.u8().unwrap_or(0) % 9 {
                0 => {
                    let _ = r.u8();
                }
                1 => {
                    let _ = r.u16();
                }
                2 => {
                    let _ = r.u24();
                }
                3 => {
                    let _ = r.u32();
                }
                4 => match r.vec8() {
                    Ok(mut s) => {
                        assert!(s.remaining() < before);
                        walk(&mut s, depth + 1);
                    }
                    Err(_) => break,
                },
                5 => match r.vec16() {
                    Ok(mut s) => {
                        assert!(s.remaining() < before);
                        walk(&mut s, depth + 1);
                    }
                    Err(_) => break,
                },
                6 => match r.vec24() {
                    Ok(mut s) => {
                        assert!(s.remaining() < before);
                        walk(&mut s, depth + 1);
                    }
                    Err(_) => break,
                },
                7 => {
                    let n = usize::from(r.u8().unwrap_or(0)) * 300;
                    let remaining = r.remaining();
                    match r.take(n) {
                        Ok(t) => assert_eq!(t.len(), n),
                        Err(_) => assert_eq!(r.remaining(), remaining, "a failed take consumed"),
                    }
                    assert!(r.take(usize::MAX).is_err());
                }
                _ => {
                    let _ = r.peek_rest();
                    let _ = r.finish();
                }
            }
            assert!(r.remaining() <= before);
        }
        let rest = r.rest();
        assert!(r.is_empty() && rest.len() <= 1 << 24);
    }
    let mut r = Reader::new(b);
    walk(&mut r, 0);
    // A Reader over a Reader's slice is consistent: u16 length then that many octets.
    let mut r = Reader::new(b);
    if let Ok(l) = r.u16() {
        let l = usize::from(l);
        let mut r2 = Reader::new(b);
        match r2.vec16() {
            Ok(inner) => {
                assert!(l <= b.len() - 2);
                assert_eq!(inner.remaining(), l);
            }
            Err(_) => assert!(l > b.len() - 2),
        }
    }
    // The writer side: a hostile length is an error, never a wrap.
    let mut w = Writer::new();
    w.bytes(b);
    let _ = w.vec8(|w| {
        w.bytes(b);
        Ok(())
    });
    let _ = w.vec16(|w| {
        w.bytes(b);
        Ok(())
    });
    let _ = w.u24((b.len() as u32).wrapping_mul(0x1_0101));
}

#[test]
fn fuzz_wire_reader_writer() {
    let seeds = vec![
        vec![4, 3, 1, 2, 3, 5, 0, 2, 9, 9, 6, 0, 0, 1, 0xff],
        common::pattern(60),
        tls12_server_flight()[0].clone(),
    ];
    campaign("wire::Reader/Writer", &seeds, cases(), &wire_walk);
}

// ---------------------------------------------------------------------------------------------------------------
// ecdsa.

macro_rules! ecdsa_target {
    ($verify_fn:ident, $parse_fn:ident, $curve:ident, $secret:expr, $bits:literal, $hash:path) => {
        fn $parse_fn(b: &[u8]) {
            if let Ok(raw) = ecdsa::$curve::parse_der(b) {
                // Strict DER has one encoding: what parses re-encodes to the same octets.
                assert_eq!(
                    ecdsa::$curve::encode_der(&raw).as_deref(),
                    Ok(b),
                    "parse_der accepted a non-canonical encoding"
                );
            }
            let _ = ecdsa::$curve::encode_der(b);
        }

        fn $verify_fn() {
            let sk = $curve::SecretKey::from_bytes(&$secret).unwrap();
            let pk = sk.public_key();
            let digest = $hash(b"fuzz sweep");
            let raw =
                ecdsa::$curve::sign_deterministic(&sk, &digest, &tls12_support::SignerHmac($bits))
                    .unwrap();
            let der = ecdsa::$curve::encode_der(&raw).unwrap();
            ecdsa::$curve::verify_der(&pk, &digest, &der).unwrap();
            let seeds = vec![der.clone()];
            // Parsing is cheap: many cases. Verification costs a scalar multiplication: fewer.
            campaign(
                concat!("ecdsa::", stringify!($curve), "::parse_der"),
                &seeds,
                cases(),
                &$parse_fn,
            );
            campaign(
                concat!("ecdsa::", stringify!($curve), "::verify_der"),
                &seeds,
                (cases() / 12).max(40),
                &|m| {
                    let r = ecdsa::$curve::verify_der(&pk, &digest, m);
                    // Strict DER: the only encoding that verifies is the genuine one.
                    assert_eq!(r.is_ok(), m == der.as_slice(), "verify_der verdict {r:?}");
                    let raw_len = ecdsa::$curve::SIGNATURE_LEN;
                    let _ = ecdsa::$curve::verify(&pk, &digest, m);
                    let _ = ecdsa::$curve::verify(&pk, m, &raw[..raw_len]);
                },
            );
        }
    };
}

ecdsa_target!(
    p256_sweep,
    p256_parse,
    p256,
    tls12_support::ECDSA256_SECRET,
    256,
    common::sha256
);
ecdsa_target!(
    p384_sweep,
    p384_parse,
    p384,
    tls12_support::ECDSA384_SECRET,
    384,
    common::sha384
);

#[test]
fn fuzz_ecdsa_p256_der() {
    p256_sweep();
}

#[test]
fn fuzz_ecdsa_p384_der() {
    p384_sweep();
}

// ---------------------------------------------------------------------------------------------------------------
// TLS 1.2 message decoders and the handshake and record reassembly buffers.

fn tls12_msg_decoders(b: &[u8]) {
    if let Ok(sh) = tls12_msg::decode_server_hello(b) {
        assert!(sh.session_id.len() <= 32);
        let ext: usize = sh.extensions.iter().map(|(_, d)| d.len()).sum();
        assert!(ext <= b.len());
    }
    if let Ok(chain) = tls12_msg::decode_certificate(b) {
        let total: usize = chain.iter().map(|c| c.len()).sum();
        assert!(total <= b.len(), "certificates longer than the body");
    }
    if let Ok(ske) = tls12_msg::decode_ecdhe_server_key_exchange(b) {
        assert!(ske.params.len() + ske.signature.len() <= b.len());
        assert!(ske.point.len() <= ske.params.len());
    }
    let _ = tls12_msg::check_certificate_request(b);
    if let Ok((t, body)) = tls12_msg::split_handshake(b) {
        assert_eq!(body.len() + 4, b.len());
        let again = tls12_msg::encode_handshake(t, body).unwrap();
        assert_eq!(again, b, "split then encode is not the identity");
    }
}

#[test]
fn fuzz_tls12_message_decoders() {
    let flight = tls12_server_flight();
    // Bodies (the decoders take them) and one framed message for split_handshake.
    let mut seeds: Vec<Vec<u8>> = flight.iter().map(|m| m[4..].to_vec()).collect();
    seeds.push(flight[0].clone());
    campaign(
        "tls12_msg decoders",
        &seeds,
        cases() / 2,
        &tls12_msg_decoders,
    );
}

fn handshake_buffer_run(b: &[u8]) {
    let mut rng = Xs::new(b.len() as u64 + 11);
    for limit in [None, Some(64usize), Some(300)] {
        let mut buf = limit.map_or_else(HandshakeBuffer::new, HandshakeBuffer::with_limit);
        let mut at = 0;
        while at < b.len() {
            let end = (at + 1 + rng.below(97)).min(b.len());
            let r = buf.push(&b[at..end]);
            if let Some(l) = limit {
                assert!(buf.buffered() <= l, "buffered {} over {l}", buf.buffered());
            }
            at = end;
            if r.is_err() {
                break;
            }
            for _ in 0..b.len() + 2 {
                match buf.next_message() {
                    Ok(Some(m)) => {
                        assert!(m.encoded.len() >= 4);
                        assert_eq!(m.encoded[0], m.msg_type);
                        assert_eq!(m.body().len() + 4, m.encoded.len());
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            assert_eq!(buf.is_aligned(), buf.buffered() == 0);
        }
    }
    // The TLS 1.3 reassembler: the same octets in one push, then drained.
    let mut mb = tls13::MessageBuffer::new();
    mb.push(b);
    let mut taken = 0usize;
    for _ in 0..=b.len() / 4 + 1 {
        match mb.next_message() {
            Ok(Some(m)) => {
                assert!(m.len() >= 4);
                taken += m.len();
            }
            Ok(None) | Err(_) => break,
        }
    }
    assert!(taken <= b.len());
}

#[test]
fn fuzz_handshake_reassembly_buffers() {
    let flight = tls12_server_flight();
    let seeds = vec![flight.concat(), flight[0].clone(), vec![1, 0, 0, 0]];
    campaign(
        "HandshakeBuffer/MessageBuffer",
        &seeds,
        cases(),
        &handshake_buffer_run,
    );
}

// ---------------------------------------------------------------------------------------------------------------
// The record layer.

fn tls12_rx_run(s: Tls12Suite, protected: bool, b: &[u8]) {
    let mut rx = Tls12Receiver::new();
    if protected {
        rx.install(&tls12_keys(s, 3)).unwrap();
    }
    let mut at = 0;
    for _ in 0..=b.len() {
        match rx.read(&b[at..]) {
            Ok((rec, used)) => {
                assert!(used >= 5 && used <= b.len() - at);
                assert!(rec.data.len() <= MAX_PLAINTEXT_LEN);
                at += used;
            }
            Err(Error::Truncated) => {
                if let Ok(h) = parse_tls_header(&b[at..]) {
                    assert!(usize::from(h.length) <= TLS12_MAX_CIPHERTEXT_LEN);
                    assert!(b.len() - at < 5 + usize::from(h.length));
                } else {
                    assert!(b.len() - at < 5);
                }
                return;
            }
            Err(e) => {
                // Fail closed: a failed receiver refuses everything afterwards.
                assert!(
                    matches!(rx.read(b), Err(x) if x == e),
                    "receiver recovered after {e:?}"
                );
                return;
            }
        }
        if at >= b.len() {
            return;
        }
    }
}

fn tls13_rx_run(suite: Tls13Suite, protected: bool, b: &[u8]) {
    let mut rx = Tls13Receiver::new();
    rx.set_compat_ccs_allowed(!protected);
    if protected {
        rx.install(suite, &key_material(suite.hash_len(), 9))
            .unwrap();
    }
    let mut at = 0;
    for _ in 0..=b.len() {
        match rx.read(&b[at..]) {
            Ok((rec, used)) => {
                assert!(used >= 5 && used <= b.len() - at);
                if let Some(r) = rec {
                    assert!(r.data.len() <= MAX_PLAINTEXT_LEN);
                }
                at += used;
            }
            Err(Error::Truncated) => {
                if let Ok(h) = parse_tls_header(&b[at..]) {
                    assert!(usize::from(h.length) <= TLS13_MAX_CIPHERTEXT_LEN);
                    assert!(b.len() - at < 5 + usize::from(h.length));
                } else {
                    assert!(b.len() - at < 5);
                }
                return;
            }
            Err(e) => {
                assert!(
                    matches!(rx.read(b), Err(x) if x == e),
                    "receiver recovered after {e:?}"
                );
                return;
            }
        }
        if at >= b.len() {
            return;
        }
    }
}

#[test]
fn fuzz_record_tls12_receiver() {
    // Every suite, protected; the per-suite count is smaller, the plaintext receiver gets the full count.
    let n = Tls12Suite::ALL.len();
    for &s in Tls12Suite::ALL {
        let mut seeds = tls12_seed_records(s, true);
        seeds.push(seeds.concat());
        campaign(
            &format!("Tls12Receiver::read ({s:?})"),
            &seeds,
            (cases() / n).max(30),
            &|x| tls12_rx_run(s, true, x),
        );
    }
    let mut seeds = tls12_seed_records(dtls_suite(), false);
    seeds.push(seeds.concat());
    campaign("Tls12Receiver::read (plaintext)", &seeds, cases(), &|x| {
        tls12_rx_run(dtls_suite(), false, x);
    });
}

#[test]
fn fuzz_record_tls13_receiver() {
    for suite in [
        Tls13Suite::Aes128GcmSha256,
        Tls13Suite::Aes256GcmSha384,
        Tls13Suite::ChaCha20Poly1305Sha256,
    ] {
        let mut seeds = tls13_seed_records(suite, true);
        seeds.push(seeds.concat());
        campaign(
            &format!("Tls13Receiver::read ({suite:?})"),
            &seeds,
            cases() / 2,
            &|x| tls13_rx_run(suite, true, x),
        );
        let mut seeds = tls13_seed_records(suite, false);
        seeds.push(seeds.concat());
        campaign(
            &format!("Tls13Receiver::read ({suite:?}, plaintext)"),
            &seeds,
            cases() / 2,
            &|x| tls13_rx_run(suite, false, x),
        );
    }
}

fn dtls_rx_run(b: &[u8]) {
    let _ = parse_dtls_header(b);
    let _ = parse_tls_header(b);
    let mut rx = DtlsReceiver::new();
    let e = rx.advance_epoch(&tls12_keys(dtls_suite(), 4)).unwrap();
    let out = rx.open_datagram(b);
    for r in &out.records {
        assert!(r.data.len() <= MAX_PLAINTEXT_LEN);
    }
    assert!(out.records.len() + out.discarded.len() <= b.len() / 13 + 1);
    // A second delivery of the same datagram: whatever was accepted is now a replay.
    let again = rx.open_datagram(b);
    // (Epoch 0 has no window: its records come again, flagged `repeat`.)
    assert!(
        again.records.iter().all(|r| r.epoch == 0 && r.repeat),
        "a replayed datagram was accepted twice"
    );
    let _ = e;
    let mut plain = DtlsReceiver::new();
    let _ = plain.open_datagram(b);
}

#[test]
fn fuzz_record_dtls_receiver() {
    let mut seeds = dtls_seed_datagrams();
    seeds.push(seeds.concat());
    campaign("DtlsReceiver::open_datagram", &seeds, cases(), &dtls_rx_run);
}

// ---------------------------------------------------------------------------------------------------------------
// dtls_frag.

fn frag_run(b: &[u8]) {
    let _ = Fragment::parse(b);
    if let Ok((f, rest)) = Fragment::parse_next(b) {
        assert!(rest.len() < b.len());
        assert!(u64::from(f.fragment_offset) + f.body.len() as u64 <= u64::from(f.length));
        // Re-encoding a parsed fragment gives the octets it came from.
        assert_eq!(f.encode().unwrap(), &b[..b.len() - rest.len()]);
    }
    let all = Fragment::parse_all(b);
    for lim in [
        Limits::default(),
        Limits {
            max_message_len: 64,
            max_buffered_bytes: 128,
            max_future_messages: 2,
        },
    ] {
        let mut r = Reassembler::new(lim).unwrap();
        if let Ok(frags) = &all {
            for f in frags {
                let _ = r.accept(f);
                assert!(r.buffered_bytes() <= lim.max_buffered_bytes);
                assert!(r.buffered_messages() <= lim.max_future_messages + 1);
                while let Some(m) = r.pop() {
                    assert!(m.body.len() <= lim.max_message_len);
                }
            }
        }
    }
    // Fragmenting the octets as a body at hostile sizes and reassembling gives the body back.
    if b.len() > 2 {
        for mtu in [0usize, 1, 13, 14, 40, 100] {
            if let Ok(frags) = dtls_frag::fragment_message(b[0], 0, &b[1..], mtu) {
                let mut r = Reassembler::new(Limits::default()).unwrap();
                for f in &frags {
                    let parsed = Fragment::parse(f).unwrap();
                    r.accept(&parsed).unwrap();
                }
                let m = r.pop().expect("a fragmented message reassembles");
                assert_eq!(m.body, &b[1..]);
            }
        }
    }
    let _ = dtls_frag::transcript_form(b.first().copied().unwrap_or(0), 7, b);
    let _ = dtls_frag::max_fragment_for_mtu(b.len(), usize::from(b.first().copied().unwrap_or(0)));
}

#[test]
fn fuzz_dtls_frag() {
    let body = common::pattern(200);
    let frags = dtls_frag::fragment_message(11, 0, &body, 80).unwrap();
    let mut seeds = frags.clone();
    seeds.push(frags.concat());
    seeds.push(dtls_frag::fragment_message(2, 1, &common::pattern(30), 100).unwrap()[0].clone());
    campaign("dtls_frag", &seeds, cases(), &frag_run);
}

// ---------------------------------------------------------------------------------------------------------------
// dtls_cookie.

fn cookie_run(b: &[u8]) {
    if let Ok(h) = HelloVerifyRequest::parse(b) {
        assert!(h.cookie.len() <= 255);
        assert!(h.encode().is_ok());
    }
    let mut x = CookieExchange::new(3);
    let _ = x.on_hello_verify_request(b);
    assert!(x.received() <= 3 && x.cookie().len() <= 255);
    if let Ok(f) = ClientHelloFields::parse(b) {
        assert_eq!(f.random.len(), 32);
        assert!(f.session_id.len() <= 32);
        assert!(f.cipher_suites.len() % 2 == 0 && !f.cipher_suites.is_empty());
        assert!(f.compression_methods.len() > 0);
    }
    let mut cg = CookieGenerator::<tlskit::sha2::Sha256>::new([9; 32]);
    for addr in [&b[..b.len().min(8)], &[][..]] {
        if let Ok(CookieVerdict::HelloVerifyRequest(body)) = cg.respond(addr, b, 0xfefd, 1) {
            assert!(body.len() <= 2 + 1 + 255);
            // A cookie we issued verifies for the same address and a neighbouring bucket only.
            let h = ClientHelloFields::parse(b).unwrap();
            let c = cg.generate(addr, &h, 1).unwrap();
            let with = ClientHelloFields { cookie: &c, ..h };
            assert!(cg.verify(addr, &with, 1));
            assert!(cg.verify(addr, &with, 2));
            assert!(!cg.verify(addr, &with, 3));
        }
        cg.rotate([8; 32]);
    }
}

#[test]
fn fuzz_dtls_cookie() {
    // HelloVerifyRequest: version, cookie<0..255>.
    let hvr = vec![0xfe, 0xfd, 4, 1, 2, 3, 4];
    // ClientHello body: version, random, session_id, cookie, cipher_suites, compression, extensions.
    let mut ch = vec![0xfe, 0xfd];
    ch.extend_from_slice(&[0x11; 32]);
    ch.extend_from_slice(&[2, 0xaa, 0xbb]);
    ch.extend_from_slice(&[3, 7, 8, 9]);
    ch.extend_from_slice(&[0, 4, 0xc0, 0x2f, 0x00, 0x9c]);
    ch.extend_from_slice(&[1, 0]);
    ch.extend_from_slice(&[0, 4, 0, 0x17, 0, 0]);
    campaign("dtls_cookie", &[hvr, ch], cases(), &cookie_run);
}

// ---------------------------------------------------------------------------------------------------------------
// RSA and sigverify.

#[test]
fn fuzz_rsa_verify() {
    let sk = tls12_support::rsa_private();
    let pk = tls12_support::rsa_public();
    let digest = common::sha256(b"fuzz sweep");
    let sig = sk.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    pk.verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig).unwrap();
    let pss = sk
        .sign_pss(
            &common::TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &digest,
            &[0x5c; 32],
        )
        .unwrap();
    pk.verify_pss(
        &common::TestHasher,
        HashAlg::Sha256,
        HashAlg::Sha256,
        32,
        &digest,
        &pss,
    )
    .unwrap();
    campaign("rsa::verify_pkcs1_v15", &[sig.clone()], cases(), &|m| {
        for alg in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha1] {
            let d = common::digest(alg, b"fuzz sweep");
            let r = pk.verify_pkcs1_v15(alg, &d, m);
            if r.is_ok() {
                assert!(
                    alg == HashAlg::Sha256 && m == sig.as_slice(),
                    "forged signature accepted"
                );
            }
        }
        // Wrong digest lengths are errors.
        let _ = pk.verify_pkcs1_v15(HashAlg::Sha256, &digest[..m.len().min(31)], m);
        let _ = pk.verify_pkcs1_v15(HashAlg::Sha256, m, m);
    });
    campaign("rsa::verify_pss", &[pss.clone()], cases(), &|m| {
        let r = pk.verify_pss(
            &common::TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            32,
            &digest,
            m,
        );
        if r.is_ok() {
            assert_eq!(m, pss.as_slice(), "forged PSS signature accepted");
        }
        // Hostile salt lengths and mismatched hashes are errors, not panics.
        for salt in [0usize, 1, 32, 100, 126, 127, 128, 1000, usize::MAX] {
            let _ = pk.verify_pss(
                &common::TestHasher,
                HashAlg::Sha256,
                HashAlg::Sha384,
                salt,
                &digest,
                m,
            );
        }
    });
}

#[test]
fn fuzz_rsa_decrypt() {
    let sk = tls12_support::rsa_private();
    let pk = tls12_support::rsa_public();
    let k = pk.modulus_bits().div_ceil(8);
    let msg = [0x03u8, 0x03, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let ps: Vec<u8> = (0..k - 3 - msg.len())
        .map(|i| 1 + (i % 250) as u8)
        .collect();
    let ct = pk.encrypt_pkcs1_v15(&msg, &ps).unwrap();
    assert_eq!(sk.decrypt_pkcs1_v15(&ct).unwrap(), msg);
    // A private operation per full-length input: the count is lower than for the parsers.
    campaign(
        "rsa::decrypt_pkcs1_v15",
        &[ct],
        (cases() / 20).max(40),
        &|m| {
            let _ = sk.decrypt_pkcs1_v15(m);
            for fallback_len in [0usize, 1, 48, k - 11, k - 10, k, 1000] {
                let fallback = vec![0xa5; fallback_len];
                let out = sk.decrypt_pkcs1_v15_fixed(m, &fallback);
                // The fixed form never reveals a length other than the fallback's.
                assert!(out.len() == fallback_len || out.len() == msg.len() || m.len() == k);
            }
        },
    );
}

#[test]
fn fuzz_sigverify_and_hostile_keys() {
    let content = b"fuzz sweep content".to_vec();
    let rsa = tls12_support::rsa_key();
    let sk = tls12_support::rsa_private();
    let rsa_sig = sk
        .sign_pkcs1_v15(HashAlg::Sha256, &common::sha256(&content))
        .unwrap();
    let ec256 = p256::SecretKey::from_bytes(&tls12_support::ECDSA256_SECRET).unwrap();
    let pt256 = ec256.public_key().to_sec1_uncompressed();
    let ec_sig = ecdsa::p256::encode_der(
        &ecdsa::p256::sign_deterministic(
            &ec256,
            &common::sha256(&content),
            &tls12_support::SignerHmac(256),
        )
        .unwrap(),
    )
    .unwrap();
    let pt384 = p384::SecretKey::from_bytes(&tls12_support::ECDSA384_SECRET)
        .unwrap()
        .public_key()
        .to_sec1_uncompressed();
    // Input layout: scheme (2), key selector (1), then the signature; selector 3 and 4 carve a hostile key from
    // the signature field itself.
    let mk = |scheme: u16, sel: u8, sig: &[u8]| {
        let mut v = scheme.to_be_bytes().to_vec();
        v.push(sel);
        v.extend_from_slice(sig);
        v
    };
    let seeds = vec![
        mk(0x0401, 0, &rsa_sig),
        mk(0x0403, 1, &ec_sig),
        mk(0x0804, 0, &rsa_sig),
    ];
    let schemes = [
        0x0201u16, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, 0x0804, 0x0805, 0x0806,
        0x0807, 0x0808, 0x0809, 0x0000, 0xffff,
    ];
    campaign("sigverify::verify", &seeds, (cases() / 4).max(60), &|b| {
        if b.len() < 3 {
            return;
        }
        // The scheme is mostly one of the interesting codes so that the mutations reach the key checks.
        let scheme = if b[0] & 0x80 == 0 {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            schemes[usize::from(b[1]) % schemes.len()]
        };
        let scheme = SignatureScheme(scheme);
        let sig = &b[3..];
        let key = match b[2] % 5 {
            0 => PublicKeyMaterial::Rsa {
                modulus: &rsa.n,
                exponent: &rsa.e,
            },
            1 => PublicKeyMaterial::Ec(&pt256),
            2 => PublicKeyMaterial::Ec(&pt384),
            3 => {
                let h = sig.len() / 2;
                PublicKeyMaterial::Rsa {
                    modulus: &sig[..h],
                    exponent: &sig[h..],
                }
            }
            _ => PublicKeyMaterial::Ec(sig),
        };
        for version in [ProtocolVersion::Tls12, ProtocolVersion::Tls13] {
            let r = sigverify::verify(scheme, &key, &content, sig, version);
            if r.is_ok() {
                // Only a genuine signature under a genuine key verifies.
                assert!(
                    sig == rsa_sig.as_slice() || sig == ec_sig.as_slice(),
                    "a signature verified that nobody made"
                );
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------
// resumption decoders.

fn resume_run(b: &[u8]) {
    if let Ok(n) = NewSessionTicket::decode(b) {
        assert!(!n.ticket.is_empty() && n.ticket.len() + n.nonce.len() <= b.len());
    }
    if let Ok(Some(t)) = Ticket12::decode(b, 5) {
        let _ = t.is_expired(u64::MAX, &Policy12::default());
    }
    if let Ok(d) = decode_offered_psks(b) {
        let _ = d;
    }
}

#[test]
fn fuzz_resumption_decoders() {
    let mut nst = Vec::new();
    nst.extend_from_slice(&3600u32.to_be_bytes());
    nst.extend_from_slice(&0xdead_beefu32.to_be_bytes());
    nst.extend_from_slice(&[2, 0xaa, 0xbb]);
    nst.extend_from_slice(&[0, 5, 1, 2, 3, 4, 5]);
    nst.extend_from_slice(&[0, 6, 0, 0x2a, 0, 2, 0, 1]);
    let mut t12 = 7200u32.to_be_bytes().to_vec();
    t12.extend_from_slice(&[0, 4, 9, 8, 7, 6]);
    let ids = [
        PskIdentity {
            identity: b"ticket-a",
            obfuscated_age: 5,
        },
        PskIdentity {
            identity: b"b",
            obfuscated_age: 6,
        },
    ];
    let mut psks = OfferedPsks::encode(&ids, &[32, 48]).unwrap();
    psks.set_binders(&[&[1u8; 32], &[2u8; 48]]).unwrap();
    campaign(
        "resume decoders",
        &[nst, t12, psks.as_bytes().to_vec()],
        cases(),
        &resume_run,
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Handshake engines: one hostile message at a time behind a valid prefix.

/// A signer that signs nothing: the sweep does not verify it.
struct Cheap12;

impl s12::Signer for Cheap12 {
    fn kind(&self) -> s12::SignerKind {
        s12::SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        const S: [SignatureScheme; 2] = [SignatureScheme(0x0403), SignatureScheme(0x0503)];
        &S
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 6, 2, 1, 1, 2, 1, 1])
    }
}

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

fn cfg12() -> s12::ServerConfig {
    s12::ServerConfig::new(vec![s12::Credential::ecdhe(
        tls12_support::chain(),
        Box::new(Cheap12),
    )])
}

fn tls12_client_hello() -> Vec<u8> {
    let cfg = tls12::Config {
        server_name: Some("example.test".into()),
        ..tls12::Config::default()
    };
    let (_hs, ch) = tls12_support::start(cfg, 1);
    ch
}

#[test]
fn fuzz_tls12_server_client_hello() {
    let ch = tls12_client_hello();
    campaign(
        "tls12_server ClientHello",
        &[ch.clone()],
        cases() / 4,
        &|m| {
            let Ok(mut srv) = s12::ServerHandshake::new(cfg12(), tls12_support::random(9)) else {
                panic!("server configuration refused");
            };
            let r = srv.handle_handshake(m);
            if r.is_err() {
                // Fail closed: nothing more is accepted, and no key is produced afterwards.
                assert!(srv.handle_handshake(m).is_err() || srv.handle_handshake(&ch).is_err());
                assert!(!srv.accepts_application_data());
            }
            // Other message kinds and the CCS and alert bodies, against a server that has not started.
            let mut fresh = s12::ServerHandshake::new(cfg12(), tls12_support::random(9)).unwrap();
            let _ = fresh.handle_change_cipher_spec(m);
            let _ = fresh.handle_alert(m);
            assert!(!fresh.accepts_application_data());
        },
    );
}

#[test]
fn fuzz_tls12_client_server_flight() {
    use tls12_support::{Server, TestAuth, X25519, deliver, start};
    let mut server = Server::new(0xc02f, X25519);
    server.request_cert = true;
    let cfg = || tls12::Config::default();
    let (_hs, ch) = start(cfg(), 1);
    let flight = server.hello_flight(&ch);
    for (i, valid) in flight.iter().enumerate() {
        let valid = valid.clone();
        let prefix: Vec<Vec<u8>> = flight[..i].to_vec();
        campaign(
            &format!("tls12 client, server flight message {i}"),
            &[valid.clone()],
            (cases() / 12).max(40),
            &|m| {
                let (mut hs, _) = start(cfg(), 1);
                let mut auth = TestAuth::default();
                deliver(&mut hs, &prefix, &mut auth).unwrap();
                let r = hs.handle_handshake(m, &mut auth);
                if m != valid.as_slice() && r.is_err() {
                    assert!(!hs.accepts_application_data());
                }
                // Out-of-place CCS and alert bodies.
                let _ = hs.handle_change_cipher_spec(m);
                let _ = hs.handle_alert(m);
                if let Ok(outs) = r {
                    for o in outs {
                        // Any key output has a sane size.
                        if let Output::WriteKeys(k) = o {
                            assert!(k.key().len() <= 64);
                        }
                    }
                }
            },
        );
    }
}

fn client_inputs13() -> tls13::ClientInputs {
    tls13::ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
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

fn cfg13_client() -> tls13::Config {
    tls13::Config {
        server_name: Some("example.test".into()),
        ..tls13::Config::default()
    }
}

fn cfg13_server() -> tls13::ServerConfig {
    tls13::ServerConfig {
        certificate_chain: common::tls13_peer::fake_chain(),
        ..tls13::ServerConfig::default()
    }
}

/// The client's first message and the server's flight messages, from a real exchange of the crate's two roles.
fn tls13_script() -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut c = tls13::Handshake::new(cfg13_client(), client_inputs13(), AcceptAll13).unwrap();
    let mut s = tls13::ServerHandshake::new(cfg13_server(), server_inputs13(), Cheap13).unwrap();
    let mut ch = None;
    let mut flight = Vec::new();
    for _ in 0..4 {
        while let Some(a) = c.poll() {
            if let Action::SendHandshake { message, .. } = a {
                ch.get_or_insert_with(|| message.clone());
                s.handle_message(&message).unwrap();
            }
        }
        while let Some(a) = s.poll() {
            if let Action::SendHandshake { message, .. } = a {
                flight.push(message.clone());
                c.handle_message(&message).unwrap();
            }
        }
    }
    assert!(
        c.is_connected(),
        "the scripted TLS 1.3 exchange did not complete"
    );
    assert!(
        flight.len() >= 4,
        "ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished"
    );
    (ch.unwrap(), flight)
}

#[test]
fn fuzz_tls13_server_client_hello() {
    let (ch, _) = tls13_script();
    campaign(
        "tls13 server ClientHello",
        &[ch.clone()],
        cases() / 4,
        &|m| {
            let mut s =
                tls13::ServerHandshake::new(cfg13_server(), server_inputs13(), Cheap13).unwrap();
            let r = s.handle_message(m);
            if m != ch.as_slice() {
                // Whatever came out, a failure is final and a success is not a finished handshake.
                assert!(!s.is_connected());
            }
            if r.is_err() {
                assert!(s.is_failed(), "an error left the server handshake alive");
            }
            while s.poll().is_some() {}
        },
    );
}

#[test]
fn fuzz_tls13_client_server_flight() {
    let (_, flight) = tls13_script();
    for (i, valid) in flight.iter().enumerate() {
        let valid = valid.clone();
        let prefix: Vec<Vec<u8>> = flight[..i].to_vec();
        let last = i + 1 == flight.len();
        campaign(
            &format!("tls13 client, server flight message {i}"),
            &[valid.clone()],
            (cases() / 12).max(40),
            &|m| {
                let mut c =
                    tls13::Handshake::new(cfg13_client(), client_inputs13(), AcceptAll13).unwrap();
                while c.poll().is_some() {}
                for p in &prefix {
                    c.handle_message(p).unwrap();
                    while c.poll().is_some() {}
                }
                let r = c.handle_message(m);
                if r.is_err() {
                    assert!(c.is_failed(), "an error left the client handshake alive");
                }
                if last && m != valid.as_slice() {
                    assert!(
                        !c.is_connected(),
                        "a corrupted Finished completed the handshake"
                    );
                }
                for _ in 0..64 {
                    if c.poll().is_none() {
                        break;
                    }
                }
            },
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The legacy engines (`tls10`, `tls10_server`: RFC 8996 says MUST NOT, opt-in only, decision D12) and the version
// dispatch of the `tls` facade, at the record level.

use legacy_support::{Auth as LegacyAuth, client_config, connect, pump, server_config};
use tlskit::tls;
use tlskit::tls10::{self, LegacyVersion};
use tlskit::tls10_server;

const LEGACY_VERSIONS: [LegacyVersion; 2] = [LegacyVersion::Tls10, LegacyVersion::Tls11];

/// A record stream as what a peer makes of it. Before the sender's first protected record or ChangeCipherSpec nothing
/// covers the record framing: the record version is ignored and a handshake message may be split or joined across
/// records, so those records are reduced to the handshake octets they carry. Everything from there on is as sent.
fn unframed(stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= stream.len() && stream[at] == 22 {
        let len = usize::from(u16::from_be_bytes([stream[at + 3], stream[at + 4]]));
        let Some(body) = stream.get(at + 5..at + 5 + len) else {
            break;
        };
        out.extend_from_slice(body);
        at += 5 + len;
    }
    out.extend_from_slice(&stream[at..]);
    out
}

fn genuine_prefix(input: &[u8], genuine: &[u8]) -> bool {
    unframed(input).starts_with(&unframed(genuine))
}

fn legacy_client(v: LegacyVersion) -> tls10::Client<LegacyAuth> {
    tls10::Client::new(
        client_config(v, v),
        legacy_support::random(3),
        LegacyAuth::default(),
    )
    .unwrap()
}

fn legacy_server(v: LegacyVersion, rsa: bool) -> tls10_server::Server {
    tls10_server::Server::new(server_config(rsa, v, v), legacy_support::random(3 ^ 0x5555)).unwrap()
}

/// The four flights of one legacy handshake: the hello, the server's flight, the client's second, the server's last.
fn legacy_flights(v: LegacyVersion, rsa: bool) -> [Vec<u8>; 4] {
    let (mut c, mut s) = (legacy_client(v), legacy_server(v, rsa));
    let hello = c.take_output();
    s.handle_input(&hello).unwrap();
    let server_flight = s.take_output();
    c.handle_input(&server_flight).unwrap();
    let second = c.take_output();
    s.handle_input(&second).unwrap();
    let last = s.take_output();
    c.handle_input(&last).unwrap();
    assert!(c.is_established() && s.is_established(), "{v:?} rsa {rsa}");
    [hello, server_flight, second, last]
}

#[test]
fn fuzz_tls10_server_client_hello() {
    let seeds: Vec<Vec<u8>> = LEGACY_VERSIONS
        .iter()
        .flat_map(|&v| {
            [
                legacy_flights(v, false)[0].clone(),
                legacy_flights(v, true)[0].clone(),
            ]
        })
        .collect();
    campaign("tls10 server ClientHello", &seeds, cases() / 16, &|m| {
        for rsa in [false, true] {
            let mut cfg = server_config(rsa, LegacyVersion::Tls10, LegacyVersion::Tls11);
            cfg.allow_rsa_key_transport = rsa;
            let mut s = tls10_server::Server::new(cfg, legacy_support::random(7)).unwrap();
            let r = s.handle_input(m);
            assert!(
                !s.is_established(),
                "a hello alone established a connection"
            );
            if r.is_err() {
                assert!(
                    s.handle_input(&seeds[0]).is_err(),
                    "a failed server read on"
                );
                assert!(!s.is_established());
            }
        }
    });
}

#[test]
fn fuzz_tls10_client_server_flight() {
    for v in LEGACY_VERSIONS {
        for rsa in [false, true] {
            let [_, server_flight, _, last] = legacy_flights(v, rsa);
            let name = if rsa { "rsa" } else { "ecdsa" };
            campaign(
                &format!("tls10 client, server flight ({v:?}, {name})"),
                &[server_flight.clone()],
                cases() / 40,
                &|m| {
                    let mut c = legacy_client(v);
                    let _ = c.take_output();
                    let r = c.handle_input(m);
                    assert!(
                        !c.is_established(),
                        "the first flight established a connection"
                    );
                    if r.is_err() {
                        assert!(
                            c.handle_input(&server_flight).is_err(),
                            "a failed client read on"
                        );
                    }
                },
            );
            campaign(
                &format!("tls10 client, server Finished ({v:?}, {name})"),
                &[last.clone()],
                cases() / 40,
                &|m| {
                    let mut c = legacy_client(v);
                    let _ = c.take_output();
                    c.handle_input(&server_flight).unwrap();
                    let _ = c.take_output();
                    let r = c.handle_input(m);
                    if c.is_established() {
                        assert!(
                            genuine_prefix(m, &last),
                            "a corrupted Finished was accepted"
                        );
                    }
                    if r.is_err() {
                        assert!(!c.is_established());
                        assert!(c.handle_input(&last).is_err(), "a failed client read on");
                    }
                },
            );
        }
    }
}

#[test]
fn fuzz_tls10_server_client_second_flight() {
    for v in LEGACY_VERSIONS {
        for rsa in [false, true] {
            let [hello, _, second, _] = legacy_flights(v, rsa);
            let name = if rsa { "rsa" } else { "ecdsa" };
            campaign(
                &format!("tls10 server, client flight ({v:?}, {name})"),
                &[second.clone()],
                cases() / 40,
                &|m| {
                    let mut s = legacy_server(v, rsa);
                    s.handle_input(&hello).unwrap();
                    let _ = s.take_output();
                    let r = s.handle_input(m);
                    if s.is_established() {
                        assert!(genuine_prefix(m, &second), "a corrupted flight established");
                    }
                    if r.is_err() {
                        assert!(!s.is_established());
                        assert!(s.handle_input(&second).is_err(), "a failed server read on");
                    }
                },
            );
        }
    }
}

/// The CBC record receiver behind the handshake (`record_tls10` is private): a fresh established pair per case, the
/// client's genuine records mutated. Nothing but a prefix of what was sent is delivered, and an error is final.
#[test]
fn fuzz_record_tls10_receiver() {
    const SENT: &[u8] = b"legacy application data, long enough to span more than one cipher block";
    for v in LEGACY_VERSIONS {
        let established = || {
            connect(client_config(v, v), server_config(false, v, v), 5)
                .unwrap_or_else(|(_, _, e)| panic!("{v:?}: {e:?}"))
        };
        let (mut c, _) = established();
        c.send_application_data(SENT).unwrap();
        let records = c.take_output();
        campaign(
            &format!("record_tls10 receiver ({v:?})"),
            &[records.clone()],
            cases() / 50,
            &|m| {
                let (mut c, mut s) = established();
                pump(&mut c, &mut s).unwrap();
                while s.poll_event().is_some() {}
                let r = s.handle_input(m);
                let got = legacy_support::data_of(std::iter::from_fn(|| s.poll_event()));
                assert!(
                    SENT.starts_with(&got),
                    "octets the client never sent were delivered"
                );
                if r.is_err() {
                    assert!(s.handle_input(&records).is_err(), "a failed server read on");
                    assert!(s.poll_event().is_none());
                }
            },
        );
    }
}

struct FacadeRandom(common::Rng);

impl tls::Random for FacadeRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tls::RandomError> {
        out.copy_from_slice(&self.0.bytes(out.len()));
        Ok(())
    }
}

fn facade_random(seed: u64) -> Box<dyn tls::Random + Send> {
    Box::new(FacadeRandom(common::Rng(seed)))
}

struct FacadeAuth;

impl Authenticator for FacadeAuth {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept(tlskit::auth::Proof::dangerously_assume_signature_verified())
    }
}

/// The version ranges a facade client is configured for.
const CLIENTS: [&str; 4] = ["1.3", "1.2", "both", "legacy"];

fn facade_client(range: &str) -> tls::Client<FacadeAuth> {
    use tls::ProtocolVersion::{Tls10, Tls12, Tls13};
    let mut b = tls::Config::builder();
    b.server_name = Some("example.test".into());
    match range {
        "1.3" => {
            b.floor = Tls13;
            b.cipher_suites.retain(|s| (0x1301..=0x1303).contains(s));
        }
        "1.2" => {
            b.ceiling = Tls12;
            b.cipher_suites.retain(|s| !(0x1301..=0x1303).contains(s));
        }
        "both" => {}
        _ => b = b.with_legacy_tls(Tls10),
    }
    assert!(Tls13 > Tls12);
    tls::Client::new(b.build().unwrap(), facade_random(11), FacadeAuth).unwrap()
}

/// What a facade server is configured for.
const SERVERS: [&str; 3] = ["1.3", "1.2", "both"];

fn facade_server(range: &str) -> tls::Server<Cheap13> {
    let tls13 = (range != "1.2").then(|| tls::ServerTls13::new(cfg13_server(), Cheap13));
    let tls12 = (range != "1.3").then(cfg12);
    tls::Server::new(tls13, tls12, facade_random(21)).unwrap()
}

/// The genuine first server flight for a client of `range`: from a facade server of the same versions, or from the
/// legacy server for the legacy client.
fn facade_server_flight(range: &str) -> Vec<u8> {
    let hello = facade_client(range).take_output();
    if range == "legacy" {
        let mut s = legacy_server(LegacyVersion::Tls11, false);
        s.handle_input(&hello).unwrap();
        return s.take_output();
    }
    let mut s = facade_server(range);
    s.handle_input(&hello).unwrap();
    s.take_output()
}

/// Every configuration reads every flight, so each version's messages also meet the other versions' clients.
#[test]
fn fuzz_tls_facade_client() {
    let flights: Vec<Vec<u8>> = CLIENTS.iter().map(|r| facade_server_flight(r)).collect();
    for (range, flight) in CLIENTS.iter().zip(&flights) {
        // Only a TLS 1.3 flight holds the server's Finished.
        campaign(
            &format!("tls facade client, server flight ({range})"),
            &[flight.clone()],
            cases() / 40,
            &|m| {
                for reader in CLIENTS {
                    let mut c = facade_client(reader);
                    let _ = c.take_output();
                    let r = c.handle_input(m);
                    if c.is_established() {
                        let own = facade_server_flight_of(&flights, reader);
                        assert!(
                            genuine_prefix(m, own),
                            "{reader}: a corrupted flight connected"
                        );
                    }
                    if r.is_err() {
                        assert!(!c.is_established(), "{reader}: connected after an error");
                        assert!(
                            c.handle_input(&[]).is_err(),
                            "{reader}: a failed client read on"
                        );
                    }
                }
            },
        );
    }
}

fn facade_server_flight_of<'a>(flights: &'a [Vec<u8>], range: &str) -> &'a [u8] {
    &flights[CLIENTS.iter().position(|r| *r == range).expect("a range")]
}

#[test]
fn fuzz_tls_facade_server() {
    let hellos: Vec<Vec<u8>> = CLIENTS
        .iter()
        .map(|r| facade_client(r).take_output())
        .collect();
    for (range, hello) in CLIENTS.iter().zip(&hellos) {
        campaign(
            &format!("tls facade server, client hello ({range})"),
            &[hello.clone()],
            cases() / 40,
            &|m| {
                for server in SERVERS {
                    let mut s = facade_server(server);
                    let r = s.handle_input(m);
                    assert!(!s.is_established(), "{server}: a hello alone connected");
                    let _ = s.take_output();
                    if r.is_err() {
                        assert!(
                            s.handle_input(&[]).is_err(),
                            "{server}: a failed server read on"
                        );
                        assert_eq!(s.take_output(), [] as [u8; 0]);
                    }
                }
            },
        );
    }
}

/// The corpus is read: every directory belongs to a campaign of this file, every file parses, and a file does reach
/// its target.
#[test]
fn every_corpus_directory_is_replayed() {
    let mut on_disk: Vec<String> = std::fs::read_dir(corpus_dir())
        .expect("tests/data/corpus")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    on_disk.sort();
    let mut listed: Vec<&str> = CORPUS.iter().map(|c| c.0).collect();
    listed.sort_unstable();
    assert_eq!(
        on_disk, listed,
        "a corpus directory no campaign replays, or one that is missing"
    );
    let source = include_str!("fuzz_sweep.rs");
    for (dir, target) in CORPUS {
        // The facade campaigns are named with their range.
        let stem = target.split(" (").next().expect("a name");
        assert!(
            source.matches(stem).count() > 1,
            "{dir}: no campaign is named {target:?}"
        );
        let files = corpus(target);
        assert!(!files.is_empty(), "{dir}: empty");
        for (name, octets) in &files {
            assert!(!octets.is_empty() && octets.len() < 4096, "{dir}/{name}");
        }
        let seen = std::cell::RefCell::new(Vec::new());
        campaign_with(None, target, &[vec![0]], 0, &|b| {
            seen.borrow_mut().push(b.to_vec());
        });
        let seen = seen.into_inner();
        assert!(
            files.iter().all(|f| seen.contains(&f.1)),
            "{dir}: not replayed"
        );
    }
}

/// The structure-aware mutator keeps the framing it says it keeps, and changes the message.
#[test]
fn structured_mutations_stay_well_framed() {
    let hello = tls12_client_hello();
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&hello);
    let mut rng = Xs::new(0x517);
    let (mut changed, mut reframed) = (0, 0);
    for _ in 0..2000 {
        let (m, kind) = tlsmut::mutate(&mut |n| rng.below(n), &hello).expect("a message");
        assert!(tlsmut::is_message(&m), "{kind}: {}", hex(&m));
        assert_eq!(m[0], 1);
        changed += usize::from(m != hello);
        if let Some((r, kind)) = tlsmut::mutate(&mut |n| rng.below(n), &record) {
            assert!(
                r.is_empty() || tlsmut::records(&r).is_some(),
                "{kind}: {}",
                hex(&r)
            );
            reframed += 1;
        }
    }
    assert!(changed > 1800 && reframed > 1500, "{changed} {reframed}");
    assert!(tlsmut::mutate(&mut |n| rng.below(n), b"\x30\x06\x02\x01\x01\x02\x01\x01").is_none());
}

// ---------------------------------------------------------------------------------------------------------------
// The run seed (`TLSKIT_FUZZ_SEED`). The variable is never set in this process (that would need `unsafe`, and would
// race the other tests of this binary): the functions that read it take its text as an argument, and the path from the
// environment into `campaign` is checked in a child process, this test binary run again with the variable set.

/// Every input one campaign feeds its target, in order, under the given run seed.
fn campaign_inputs(run: Option<u64>) -> Vec<Vec<u8>> {
    let seen = std::cell::RefCell::new(Vec::new());
    campaign_with(run, "self-test", &[common::pattern(48)], 40, &|b| {
        seen.borrow_mut().push(b.to_vec());
    });
    seen.into_inner()
}

/// This test binary run again for one cheap target (`fuzz_dtls_cookie`, whose campaign is named `dtls_cookie`) with
/// `TLSKIT_FUZZ_SEED` as given (`None` removes it): whether it passed, and everything it printed.
fn sweep_in_child(seed: Option<&str>) -> (bool, String) {
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("the test binary"));
    cmd.args(["--exact", "fuzz_dtls_cookie", "--nocapture"])
        .env("TLSKIT_FUZZ_CASES", "2");
    match seed {
        Some(s) => cmd.env("TLSKIT_FUZZ_SEED", s),
        None => cmd.env_remove("TLSKIT_FUZZ_SEED"),
    };
    let out = cmd.output().expect("run the test binary again");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// ROADMAP M8b: without a run seed every target keeps the seed it always had; a run seed changes every target's
/// generator, two run seeds differ, a malformed one stops the run, and a failure names the run seed that replays it.
#[test]
fn a_run_seed_moves_every_target_and_a_failure_names_it() {
    // The default run is the run of every earlier commit: the fold over the name alone. Pinned: the fold's start value
    // for the empty name, and for "a" the value that fold gives (measured here, not taken from a document).
    assert_eq!(target_seed("", None), 0xcbf2_9ce4_8422_2325);
    assert_eq!(target_seed("a", None), 0xaf63_dc4c_8601_ec8c);

    // The variable's text.
    assert_eq!(parse_run_seed(None), None);
    assert_eq!(parse_run_seed(Some("0")), Some(0));
    assert_eq!(parse_run_seed(Some(" 1798243200\n")), Some(1_798_243_200));
    assert_eq!(parse_run_seed(Some("0xffffffffffffffff")), Some(u64::MAX));
    for bad in ["", "full", "-1", "0x", "18446744073709551616", "1 2"] {
        let r = catch_unwind(|| parse_run_seed(Some(bad)));
        let text = panic_text(&*r.expect_err("a malformed seed must stop the run"));
        assert!(text.contains("TLSKIT_FUZZ_SEED"), "{bad:?}: {text}");
    }

    // Every target moves, including under run seed 0, and what it is fed moves with it.
    let targets = ["wire::Reader/Writer", "dtls_frag", "sigverify::verify"];
    for t in targets {
        let fixed = target_seed(t, None);
        let mut seen = vec![fixed];
        for run in [0u64, 1, 2, 1 << 63, u64::MAX] {
            let s = target_seed(t, Some(run));
            assert!(!seen.contains(&s), "{t}: run seed {run} repeats a seed");
            seen.push(s);
            assert_eq!(
                s,
                target_seed(t, Some(run)),
                "{t}: not a function of its inputs"
            );
            let (mut a, mut b) = (common::pattern(64), common::pattern(64));
            let (mut ra, mut rb) = (Xs::new(fixed), Xs::new(s));
            for _ in 0..8 {
                mutate_once(&mut ra, &mut a);
                mutate_once(&mut rb, &mut b);
            }
            assert_ne!(a, b, "{t}: run seed {run} made the default run's input");
        }
    }

    // A campaign is fed by the run seed it is given: no run seed is the same run twice, and each run seed is another
    // stream of inputs (the valid seed and its truncations, which come first, are the same in all of them).
    let fixed = campaign_inputs(None);
    assert_eq!(fixed, campaign_inputs(None), "the default run moved");
    let (one, two) = (campaign_inputs(Some(1)), campaign_inputs(Some(2)));
    assert_eq!(one, campaign_inputs(Some(1)), "a run seed must replay");
    assert_eq!(fixed.len(), one.len());
    assert_eq!(fixed[..49], one[..49]);
    assert_ne!(fixed, one, "run seed 1 made the default run");
    assert_ne!(fixed, two, "run seed 2 made the default run");
    assert_ne!(one, two, "two run seeds made one run");

    // The variable of the environment is the run seed of every `campaign`: a real target, run in a child process with
    // the variable set, prints the seed mixed from it; with the variable removed, the fixed seed; and a malformed
    // value fails the target instead of running the default inputs.
    let (ok, text) = sweep_in_child(Some("1798243200"));
    let want = format!(
        "fuzz dtls_cookie: seed {:#x}; replay: TLSKIT_FUZZ_SEED=1798243200, TLSKIT_FUZZ_CASES=2,",
        target_seed("dtls_cookie", Some(1_798_243_200))
    );
    assert!(ok && text.contains(&want), "missing {want:?} in: {text}");
    let (ok, text) = sweep_in_child(None);
    let want = format!(
        "fuzz dtls_cookie: seed {:#x}; replay: TLSKIT_FUZZ_SEED unset",
        target_seed("dtls_cookie", None)
    );
    assert!(ok && text.contains(&want), "missing {want:?} in: {text}");
    let (ok, text) = sweep_in_child(Some("tonight"));
    assert!(!ok, "a malformed seed ran: {text}");
    assert!(text.contains("is not a u64"), "{text}");
    assert!(!text.contains("fuzz dtls_cookie: seed"), "{text}");

    // A failure says how to make the run again.
    for (run, want) in [
        (Some(1_798_243_200u64), "TLSKIT_FUZZ_SEED=1798243200,"),
        (None, "TLSKIT_FUZZ_SEED unset"),
    ] {
        let ctx = Ctx {
            target: "self-test",
            seed: target_seed("self-test", run),
            run,
        };
        let r = catch_unwind(AssertUnwindSafe(|| {
            ctx.call(3, "bit flip", &[1, 2, 3], &|_| panic!("planted"));
        }));
        let text = panic_text(&*r.expect_err("the planted panic must fail the case"));
        for part in [
            "FUZZ FAILURE self-test",
            "planted",
            want,
            "TLSKIT_FUZZ_CASES=",
            "case 3",
            "010203",
        ] {
            assert!(text.contains(part), "missing {part:?} in: {text}");
        }
    }
}
