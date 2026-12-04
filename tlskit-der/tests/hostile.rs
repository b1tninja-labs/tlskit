//! Hostile input: truncation at every length, bit flips, depth bombs, huge lengths, damaged PEM. Every entry
//! point must return (an error or a value) without a panic, and without work or memory beyond a bound.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};
use support::*;
use tlskit_der::{key, pem, spki, summary};

/// Run `f`; a panic fails the test with `what`. Returns whether it finished within 2 s.
fn quiet(what: &str, f: impl FnOnce()) {
    let t = Instant::now();
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        panic!("panic on {what}");
    }
    assert!(t.elapsed() < Duration::from_secs(2), "slow on {what}");
}

/// Every reader that takes a certificate or an SPKI.
fn certificate_readers(der: &[u8]) {
    let _ = summary::summarize(der);
    let _ = spki::spki_of_certificate(der);
    let _ = spki::spki_fingerprint_of_certificate(der);
    let _ = spki::parse(der);
    let _ = spki::public_key(der);
    let _ = spki::subject_public_key(der);
    let _ = spki::rsa_public_key(der);
    if let Ok(s) = spki::spki_of_certificate(der) {
        let _ = spki::public_key(s);
    }
}

/// Every reader that takes a private key encoding (EC and cheap RSA failures only: see `rsa_bit_flips`).
fn key_readers(der: &[u8]) {
    let _ = key::from_pkcs8_der(der);
    let _ = key::from_ec_sec1_der(der, None);
    let _ = key::from_ec_sec1_der(der, Some(tlskit_der::spki::Curve::P256));
}

#[test]
fn every_truncation_of_every_fixture_is_an_error_not_a_panic() {
    for pem_text in [RSA_CRT, P256_CRT, P384_CRT, RFC7468_FIG16, RFC7468_FIG15] {
        let der = der_of(pem_text);
        for n in 0..der.len() {
            quiet(&format!("cert truncated to {n}"), || {
                certificate_readers(&der[..n])
            });
        }
        // Only the whole encoding can be a certificate: a strict prefix never is.
        for n in 0..der.len() {
            assert!(
                summary::summarize(&der[..n]).is_err(),
                "prefix {n} of {} accepted",
                der.len()
            );
        }
    }
    for pem_text in [
        RSA_PK8, RSA_PK1, P256_PK8, P256_SEC1, P384_PK8, P384_SEC1, P256_ENC,
    ] {
        let der = der_of(pem_text);
        for n in 0..der.len() {
            quiet(&format!("key truncated to {n}"), || {
                key_readers(&der[..n]);
                let _ = key::from_rsa_pkcs1_der(&der[..n]);
            });
            assert!(key::from_pkcs8_der(&der[..n]).is_err());
        }
    }
}

#[test]
fn every_single_bit_flip_in_the_certificates_and_ec_keys_is_survived() {
    let mut accepted_changed = 0usize;
    for pem_text in [P256_CRT, P384_CRT, RFC7468_FIG16] {
        let der = der_of(pem_text);
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                quiet(&format!("cert byte {i} bit {bit}"), || {
                    certificate_readers(&m)
                });
                if summary::summarize(&m).is_ok() {
                    accepted_changed += 1;
                }
            }
        }
    }
    // Most flips in the signature or key bytes still parse (nothing is verified): that is the point of a
    // display reader. The count only shows that the sweep ran over accepted inputs too.
    assert!(accepted_changed > 1000, "{accepted_changed}");
    for pem_text in [P256_PK8, P256_SEC1, P384_PK8, P384_SEC1] {
        let der = der_of(pem_text);
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                quiet(&format!("key byte {i} bit {bit}"), || key_readers(&m));
            }
        }
    }
}

#[test]
fn rsa_bit_flips_sampled() {
    // A flipped RSA key that still parses costs a modular exponentiation in `check_pair`, so sample.
    for pem_text in [RSA_PK8, RSA_PK1] {
        let der = der_of(pem_text);
        for i in (0..der.len()).step_by(13) {
            let mut m = der.clone();
            m[i] ^= 1 << (i % 8);
            let t = Instant::now();
            let r = catch_unwind(AssertUnwindSafe(|| {
                let _ = key::from_pkcs8_der(&m);
                let _ = key::from_rsa_pkcs1_der(&m);
            }));
            assert!(r.is_ok(), "panic at byte {i}");
            assert!(t.elapsed() < Duration::from_secs(10));
        }
    }
    let der = der_of(RSA_CRT);
    for i in (0..der.len()).step_by(3) {
        let mut m = der.clone();
        m[i] ^= 0x40;
        quiet(&format!("rsa cert byte {i}"), || certificate_readers(&m));
    }
}

/// `n` nested SEQUENCEs around an empty one, with long-form lengths computed from the inside out.
fn nested(n: usize) -> Vec<u8> {
    let mut cur = vec![0x30, 0x00];
    for _ in 0..n {
        let mut next = vec![0x30];
        let len = cur.len();
        if len < 128 {
            next.push(len as u8);
        } else {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|&&b| b == 0).count();
            next.push(0x80 | (be.len() - skip) as u8);
            next.extend(&be[skip..]);
        }
        next.extend(cur);
        cur = next;
    }
    cur
}

#[test]
fn depth_bombs_are_refused_quickly_and_in_bounded_memory() {
    for n in [1, 8, 31, 32, 33, 100, 1000, 5000] {
        let der = nested(n);
        quiet(&format!("nesting {n}"), || {
            certificate_readers(&der);
            key_readers(&der);
            let _ = key::from_rsa_pkcs1_der(&der);
        });
    }
    // Wrapped in the places a reader descends: an SPKI whose BIT STRING is replaced by a deep tree, and a
    // certificate-shaped outer SEQUENCE around one.
    let bomb = nested(5000);
    let mut spki_like = vec![0x30, 0x82];
    let inner_len = 2 + bomb.len();
    spki_like.extend((inner_len as u16).to_be_bytes());
    spki_like.extend([0x30, 0x00]);
    spki_like.extend(&bomb);
    quiet("deep field", || {
        let _ = spki::parse(&spki_like);
        let _ = summary::summarize(&spki_like);
    });
    // Indefinite-length nesting (berkit's DER mode refuses the form outright).
    let indefinite: Vec<u8> = std::iter::repeat_n([0x30, 0x80], 5000).flatten().collect();
    quiet("indefinite nesting", || {
        certificate_readers(&indefinite);
        key_readers(&indefinite);
    });
}

#[test]
fn huge_and_malformed_lengths_are_refused() {
    let cases: Vec<Vec<u8>> = vec![
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![
            0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        ],
        vec![0x30, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x30, 0xff],
        vec![0x30, 0x80],
        vec![0x30, 0x81, 0x05, 0x00],
        vec![0x30, 0x82, 0x00, 0x05, 0x00],
        vec![0x30, 0x7f],
        vec![
            0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        ],
        vec![0x30],
        vec![],
    ];
    for c in &cases {
        quiet(&format!("{c:02x?}"), || {
            certificate_readers(c);
            key_readers(c);
            let _ = key::from_rsa_pkcs1_der(c);
        });
        assert!(summary::summarize(c).is_err());
        assert!(key::from_pkcs8_der(c).is_err());
    }
    // A length that is valid only if the buffer were larger: SEQUENCE of 2^24 octets in 6 bytes.
    let mut big = vec![0x30, 0x83, 0x01, 0x00, 0x00];
    big.extend([0u8; 16]);
    quiet("big length", || certificate_readers(&big));
}

#[test]
fn damaged_pem_text_never_panics() {
    for text in [
        RSA_CRT,
        P256_PK8,
        RFC7468_FIG12,
        RFC7468_FIG13,
        RFC7468_FIG16,
        P256_ENC,
    ] {
        let bytes = text.as_bytes();
        for n in 0..bytes.len() {
            let t = String::from_utf8_lossy(&bytes[..n]).into_owned();
            quiet(&format!("pem truncated {n}"), || {
                let _ = pem::decode_all(&t);
                let _ = key::from_pem(&t);
            });
        }
        for i in (0..bytes.len()).step_by(3) {
            for flip in [0x01u8, 0x20, 0x80] {
                let mut m = bytes.to_vec();
                m[i] ^= flip;
                let t = String::from_utf8_lossy(&m).into_owned();
                quiet(&format!("pem byte {i} ^ {flip:#x}"), || {
                    let _ = pem::decode_all(&t);
                    let _ = key::from_pem(&t);
                });
            }
        }
    }
    // Pathological shapes.
    let shapes = [
        "\n".repeat(1 << 20),
        "\r".repeat(1 << 20),
        "-----BEGIN X-----\n".repeat(10_000),
        format!("-----BEGIN X-----\n{}", "A".repeat(1 << 20)),
        format!(
            "-----BEGIN X-----\n{}\n-----END X-----",
            "A\n".repeat(100_000)
        ),
        format!(
            "-----BEGIN {}-----\nQUJD\n-----END {}-----\n",
            "A".repeat(100_000),
            "A".repeat(100_000)
        ),
        "-----BEGIN ".repeat(1000),
        "\u{0}".repeat(1000),
    ];
    for s in &shapes {
        quiet("pem shape", || {
            let _ = pem::decode_all(s);
            let _ = key::from_pem(s);
        });
    }
}

#[test]
fn a_clean_certificate_survives_the_same_paths() {
    // Guards against the sweeps passing only because every input failed early.
    let der = der_of(P256_CRT);
    assert!(summary::summarize(&der).is_ok());
    assert!(spki::public_key(spki::spki_of_certificate(&der).unwrap()).is_ok());
    assert!(key::from_pkcs8_der(&der_of(P256_PK8)).is_ok());
    assert!(key::from_ec_sec1_der(&der_of(P256_SEC1), None).is_ok());
}

#[test]
fn the_nesting_bound_is_thirty_two_levels() {
    use berkit::ErrorClass;
    use tlskit_der::Error;
    // `nested(n)` has n + 1 levels. 32 levels pass the reader and fail on shape; 33 hit the bound.
    assert!(matches!(spki::parse(&nested(31)), Err(Error::Invalid(_))));
    match spki::parse(&nested(32)) {
        Err(Error::Der(e)) => assert_eq!(e.class, ErrorClass::LimitExceeded),
        other => panic!("{other:?}"),
    }
}

/// DER elements of every kind the readers look at, for building well-framed but wrongly shaped inputs.
fn pool() -> Vec<Vec<u8>> {
    vec![
        vec![0x02, 0x01, 0x00],
        vec![0x02, 0x01, 0x01],
        vec![0x02, 0x01, 0xff],
        vec![0x04, 0x01, 0x00],
        vec![0x04, 0x00],
        vec![0x06, 0x03, 0x2a, 0x03, 0x04],
        vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        vec![0x05, 0x00],
        vec![0x30, 0x00],
        vec![0x03, 0x01, 0x00],
        vec![0x03, 0x02, 0x00, 0x04],
        vec![0xa0, 0x00],
        vec![0xa1, 0x00],
        vec![0x81, 0x01, 0x00],
        vec![0x82, 0x01, 0x41],
        vec![0x01, 0x01, 0xff],
    ]
}

fn seq_of(items: &[&Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flat_map(|i| i.iter().copied()).collect();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

#[test]
fn well_framed_inputs_of_every_shape_are_refused_without_a_panic() {
    // Every SEQUENCE of 0 to 3 pool elements, and every SEQUENCE of those wrapped once more: the child-count
    // and child-type paths of every reader. A panic would be an unchecked index or an `unwrap`.
    let pool = pool();
    let mut singles: Vec<Vec<u8>> = vec![seq_of(&[])];
    for a in &pool {
        singles.push(seq_of(&[a]));
        for b in &pool {
            singles.push(seq_of(&[a, b]));
            for c in &pool {
                singles.push(seq_of(&[a, b, c]));
            }
        }
    }
    let mut all = singles.clone();
    for s in singles.iter().step_by(7) {
        all.push(seq_of(&[s]));
        all.push(seq_of(&[&pool[0], s]));
        all.push(seq_of(&[&pool[8], s, &pool[3]]));
    }
    assert!(all.len() > 4000);
    for d in &all {
        quiet("shaped input", || {
            certificate_readers(d);
            key_readers(d);
        });
    }
}

#[test]
fn spki_and_rsa_public_key_encodings_survive_truncation_and_flips() {
    for pem_text in [RSA_CRT, P256_CRT, P384_CRT, RFC7468_FIG15] {
        let der = der_of(pem_text);
        let spki_der = if pem_text == RFC7468_FIG15 {
            der
        } else {
            spki::spki_of_certificate(&der).unwrap().to_vec()
        };
        for n in 0..spki_der.len() {
            quiet("spki prefix", || certificate_readers(&spki_der[..n]));
            assert!(spki::public_key(&spki_der[..n]).is_err());
        }
        for i in 0..spki_der.len() {
            for bit in 0..8 {
                let mut m = spki_der.clone();
                m[i] ^= 1 << bit;
                quiet("spki flip", || certificate_readers(&m));
            }
        }
    }
}
