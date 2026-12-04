//! AES-GCM seal and open.

use tlskit::Error;
use tlskit::aead::Aead;
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------- GCM

type GcmCase = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

/// (name, key, iv, aad, plaintext, ciphertext, tag). The McGrew-Viega GCM specification test cases 1-4 (128-bit
/// key) and 13-16 (256-bit key), which have 96-bit IVs. The GCM specification is not in the pinned corpus
/// (SP 800-38D holds no vectors), so the inputs are transcribed from memory and the outputs were produced and
/// cross-checked with an independent implementation (OpenSSL via Python); see docs/notes/aead.md, unverified source.
const GCM_CASES: &[GcmCase] = &[
    (
        "tc1",
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "",
        "58e2fccefa7e3061367f1d57a4e7455a",
    ),
    (
        "tc2",
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "0388dace60b6a392f328c2b971b2fe78",
        "ab6e47d42cec13bdf53a67b21257bddf",
    ),
    (
        "tc3",
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4",
    ),
    (
        "tc4",
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47",
    ),
    (
        "tc13",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "",
        "530f8afbc74536b9a963b4f1c4cb738b",
    ),
    (
        "tc14",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919",
    ),
    (
        "tc15",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        "b094dac5d93471bdec1a502270e3cc6c",
    ),
    (
        "tc16",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    ),
];

fn gcm_for(key: &[u8]) -> Box<dyn Aead> {
    if key.len() == 16 {
        Box::new(Aes128Gcm::new(key).unwrap())
    } else {
        Box::new(Aes256Gcm::new(key).unwrap())
    }
}

#[test]
fn gcm_spec_cases_seal_and_open() {
    for (name, key, iv, aad, pt, ct, tag) in GCM_CASES {
        let g = gcm_for(&h(key));
        let (iv, aad) = (h(iv), h(aad));
        let mut buf = h(pt);
        let mut t = [0u8; 16];
        g.seal_detached(&iv, &aad, &mut buf, &mut t).unwrap();
        assert_eq!(buf, h(ct), "{name} ciphertext");
        assert_eq!(t.to_vec(), h(tag), "{name} tag");
        g.open_detached(&iv, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, h(pt), "{name} plaintext");
        let mut joined = h(pt);
        joined.extend([0u8; 16]);
        g.seal(&iv, &aad, &mut joined).unwrap();
        assert_eq!(joined, h(&format!("{ct}{tag}")), "{name} joined");
        let n = g.open(&iv, &aad, &mut joined).unwrap();
        assert_eq!(&joined[..n], &h(pt)[..], "{name} joined open");
    }
}

#[test]
fn gcm_rejects_non_96_bit_ivs_and_bad_lengths() {
    let g = Aes128Gcm::new(&[0u8; 16]).unwrap();
    let mut t = [0u8; 16];
    // GCM test cases 5 and 6 use 64-bit and 480-bit IVs: out of this profile.
    for n in [0usize, 8, 11, 13, 60] {
        let iv = vec![0u8; n];
        assert!(
            g.seal_detached(&iv, &[], &mut [], &mut t).is_err(),
            "iv {n}"
        );
        assert!(g.open_detached(&iv, &[], &mut [], &t).is_err(), "iv {n}");
    }
    let iv = [0u8; 12];
    for n in [0usize, 4, 12, 15, 17] {
        let mut tag = vec![0u8; n];
        assert!(
            g.seal_detached(&iv, &[], &mut [], &mut tag).is_err(),
            "tag {n}"
        );
        assert!(g.open_detached(&iv, &[], &mut [], &tag).is_err(), "tag {n}");
    }
    assert_eq!(g.seal(&iv, &[], &mut [0u8; 15]), Err(Error::Truncated));
    assert_eq!(g.open(&iv, &[], &mut [0u8; 15]), Err(Error::Truncated));
    for n in [0usize, 15, 17, 24, 32] {
        assert!(Aes128Gcm::new(&vec![0u8; n]).is_err());
    }
    for n in [0usize, 16, 24, 31, 33] {
        assert!(Aes256Gcm::new(&vec![0u8; n]).is_err());
    }
}

#[test]
#[ignore = "not implemented: published GCM vectors (NIST CAVP or the GCM specification text) are not in a citable source yet"]
fn gcm_published_vectors() {}
