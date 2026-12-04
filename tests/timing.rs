//! Statistical timing smoke tests. They show that the measuring harness can see a timing difference and that
//! a few constant-time claims of the crate are not grossly violated on this machine and compiler. They do NOT
//! prove constant time: a ratio near 1.0 on a noisy machine is weak evidence, and a few microseconds of leak
//! per call would not show up here. No ROADMAP row names these tests (see `docs/notes/secret-flow.md`).
//!
//! Run on a quiet machine, in release mode, one thread: `cargo test --release --test timing -- --ignored --nocapture --test-threads=1`.
//!
//! Method: the two classes of input are measured in interleaved batches (A, B, B, A, ...) so that drift in
//! clock speed hits both alike; the statistic is the ratio of the class medians. The only assertions are
//! very loose bounds, plus a positive control: a deliberately early-exit comparison must be visibly slower
//! when the mismatch is late, otherwise the harness is blind and every other ratio means nothing.

use std::hint::black_box;
use std::time::Instant;

use tlskit::aead::Aead;
use tlskit::gcm::Aes128Gcm;
use tlskit::{ct, x25519};

/// Nanoseconds per call of `f`, over `batch` calls.
fn per_call_ns(batch: u32, f: &mut dyn FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..batch {
        f();
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(batch)
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    v[v.len() / 2]
}

/// Median(A) / median(B) over `rounds` interleaved batches. Prints both medians and the ratio.
fn ratio(name: &str, rounds: u32, batch: u32, a: &mut dyn FnMut(), b: &mut dyn FnMut()) -> f64 {
    for _ in 0..3 {
        per_call_ns(batch, a);
        per_call_ns(batch, b);
    }
    let (mut sa, mut sb) = (Vec::new(), Vec::new());
    for r in 0..rounds {
        if r % 2 == 0 {
            sa.push(per_call_ns(batch, a));
            sb.push(per_call_ns(batch, b));
        } else {
            sb.push(per_call_ns(batch, b));
            sa.push(per_call_ns(batch, a));
        }
    }
    let (ma, mb) = (median(&mut sa), median(&mut sb));
    let q = ma / mb;
    println!("{name}: A {ma:.1} ns, B {mb:.1} ns, A/B {q:.3}");
    q
}

/// An early-exit comparison, the thing `ct::eq` must not be.
fn naive_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if black_box(a[i]) != b[i] {
            return false;
        }
    }
    true
}

const LOOSE: std::ops::RangeInclusive<f64> = 0.5..=2.0;

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_ct_eq_and_control() {
    let n = 4096;
    let base = vec![0x5au8; n];
    let mut early = base.clone();
    early[0] ^= 1;
    let mut late = base.clone();
    late[n - 1] ^= 1;

    // Positive control: the naive comparison must be much faster on an early mismatch.
    let control = ratio(
        "naive_eq early/late mismatch (control, expect << 1)",
        41,
        2000,
        &mut || {
            black_box(naive_eq(black_box(&base), black_box(&early)));
        },
        &mut || {
            black_box(naive_eq(black_box(&base), black_box(&late)));
        },
    );
    assert!(
        control < 0.5,
        "harness cannot see an early exit (ratio {control:.3}); the other ratios mean nothing"
    );

    let q = ratio(
        "ct::eq early/late mismatch",
        41,
        2000,
        &mut || {
            black_box(ct::eq(black_box(&base), black_box(&early)));
        },
        &mut || {
            black_box(ct::eq(black_box(&base), black_box(&late)));
        },
    );
    assert!(LOOSE.contains(&q), "ct::eq early vs late ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_x25519_scalar_weight() {
    // Clamping fixes bits 0..2, 254 and 255, so the free bits are 3..253. All-zero and all-one free bits are
    // the extremes of Hamming weight; a ladder that branched or added per set bit would differ the most.
    let low = [0u8; 32];
    let high = [0xffu8; 32];
    let u = x25519::BASEPOINT;
    let q = ratio(
        "x25519 low/high Hamming weight scalar",
        21,
        4,
        &mut || {
            black_box(x25519::x25519(black_box(&low), black_box(&u)));
        },
        &mut || {
            black_box(x25519::x25519(black_box(&high), black_box(&u)));
        },
    );
    assert!(LOOSE.contains(&q), "x25519 weight ratio {q:.3}");
}

#[test]
#[ignore = "timing smoke test, run on a quiet machine: cargo test --release -- --ignored"]
fn timing_gcm_tag_mismatch_position() {
    let gcm = Aes128Gcm::new(&[7u8; 16]).expect("key length");
    let nonce = [1u8; 12];
    let aad = [2u8; 13];
    let mut sealed = [9u8; 16];
    let mut tag = [0u8; 16];
    gcm.seal_detached(&nonce, &aad, &mut sealed, &mut tag)
        .expect("seal");
    let mut early = tag;
    early[0] ^= 1;
    let mut late = tag;
    late[15] ^= 1;
    let open = |t: &[u8; 16]| {
        let mut buf = sealed;
        let r = gcm.open_detached(&nonce, &aad, &mut buf, t);
        assert!(r.is_err(), "a flipped tag must be refused");
    };
    let q = ratio(
        "AES-128-GCM open, tag mismatch in first/last octet",
        21,
        20,
        &mut || open(black_box(&early)),
        &mut || open(black_box(&late)),
    );
    assert!(LOOSE.contains(&q), "GCM tag position ratio {q:.3}");
}
