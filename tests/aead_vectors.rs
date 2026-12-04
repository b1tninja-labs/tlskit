//! Published test vectors for AES, CBC, GCM, `ChaCha20` and `Poly1305`.
//! Sources are listed per test and in `docs/notes/aead.md`.

use tlskit::Error;
use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::cbc;
use tlskit::chacha::{
    self, ChaCha20Poly1305, Poly1305, chacha20_block, chacha20_xor, poly1305, poly1305_key_gen,
};
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    h(s).try_into().unwrap()
}

// ---------------------------------------------------------------- AES

const SP38A_PT: [&str; 4] = [
    "6bc1bee22e409f96e93d7e117393172a",
    "ae2d8a571e03ac9c9eb76fac45af8e51",
    "30c81c46a35ce411e5fbc1191a0a52ef",
    "f69f2445df4f9b17ad2b417be66c3710",
];
const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const K192: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
const K256: &str = "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4";

/// SP 800-38A F.1.1 to F.1.6: ECB encrypt and decrypt, 128, 192 and 256-bit keys.
#[test]
fn aes_sp800_38a_f1_ecb() {
    let cases: [(&str, [&str; 4]); 3] = [
        (
            K128,
            [
                "3ad77bb40d7a3660a89ecaf32466ef97",
                "f5d3d58503b9699de785895a96fdbaaf",
                "43b1cd7f598ece23881b00e3ed030688",
                "7b0c785e27e8ad3f8223207104725dd4",
            ],
        ),
        (
            K192,
            [
                "bd334f1d6e45f25ff712a214571fa5cc",
                "974104846d0ad3ad7734ecb3ecee4eef",
                "ef7afd2270e2e60adce0ba2face6444e",
                "9a4b41ba738d6c72fb16691603c18e0e",
            ],
        ),
        (
            K256,
            [
                "f3eed1bdb5d2a03c064b5a7e3db181f8",
                "591ccb10d410ed26dc5ba74a31362870",
                "b6ed21b99ca6f4f9f153e7b1beafed1d",
                "23304b7a39f9f3ff067d8d8f9e24ecc7",
            ],
        ),
    ];
    for (key, cts) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        for (pt, ct) in SP38A_PT.iter().zip(cts) {
            let mut b: [u8; 16] = arr(pt);
            aes.encrypt_block(&mut b);
            assert_eq!(b.to_vec(), h(ct), "encrypt, key {key}");
            aes.decrypt_block(&mut b);
            assert_eq!(b.to_vec(), h(pt), "decrypt, key {key}");
        }
    }
}

/// FIPS 197 appendix B: the AES-128 cipher example.
#[test]
fn aes_fips197_appendix_b() {
    let aes = Aes::new(&h(K128)).unwrap();
    let mut b: [u8; 16] = arr("3243f6a8885a308d313198a2e0370734");
    aes.encrypt_block(&mut b);
    assert_eq!(b.to_vec(), h("3925841d02dc09fbdc118597196a0b32"));
    aes.decrypt_block(&mut b);
    assert_eq!(b.to_vec(), h("3243f6a8885a308d313198a2e0370734"));
}

/// The appendix C vectors of the 2001 edition of FIPS 197 (key 00..0f, 00..17, 00..1f; plaintext 0011..ff). The
/// current edition replaces them with a pointer to a website, so these are NOT read from the pinned text: they are
/// cross-checked only against an independent implementation (see docs/notes/aead.md, unverified source).
#[test]
fn aes_fips197_appendix_c_2001_edition_unverified_source() {
    let pt = "00112233445566778899aabbccddeeff";
    let cases = [
        (16u8, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ];
    for (n, ct) in cases {
        let key: Vec<u8> = (0..n).collect();
        let aes = Aes::new(&key).unwrap();
        assert_eq!(aes.key_len(), usize::from(n));
        let mut b: [u8; 16] = arr(pt);
        aes.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(ct));
        aes.decrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(pt));
    }
}

#[test]
fn aes_debug_does_not_show_key() {
    let aes = Aes::new(&h(K128)).unwrap();
    let s = format!("{aes:?}");
    assert!(s.contains("redacted"));
    assert!(!s.contains("2b7e"));
}

// ---------------------------------------------------------------- CBC

/// SP 800-38A F.2.1 to F.2.6: CBC encrypt and decrypt, 128, 192 and 256-bit keys.
#[test]
fn cbc_sp800_38a_f2() {
    let iv: [u8; 16] = arr("000102030405060708090a0b0c0d0e0f");
    let cases: [(&str, [&str; 4]); 3] = [
        (
            K128,
            [
                "7649abac8119b246cee98e9b12e9197d",
                "5086cb9b507219ee95db113a917678b2",
                "73bed6b8e3c1743b7116e69e22229516",
                "3ff1caa1681fac09120eca307586e1a7",
            ],
        ),
        (
            K192,
            [
                "4f021db243bc633d7178183a9fa071e8",
                "b4d9ada9ad7dedf4e5e738763f69145a",
                "571b242012fb7ae07fa9baac3df102e0",
                "08b0e27988598881d920a9e64f5615cd",
            ],
        ),
        (
            K256,
            [
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
                "9cfc4e967edb808d679f777bc6702c7d",
                "39f23369a9d9bacfa530e26304231461",
                "b2eb05e2c39be9fcda6c19078c6a9d1b",
            ],
        ),
    ];
    for (key, cts) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        let pt = h(&SP38A_PT.concat());
        let ct = h(&cts.concat());
        let mut buf = pt.clone();
        cbc::encrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, ct, "encrypt, key {key}");
        cbc::decrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, pt, "decrypt, key {key}");
    }
}

#[test]
fn cbc_rejects_partial_blocks_and_accepts_empty() {
    let aes = Aes::new(&h(K128)).unwrap();
    let iv = [0u8; 16];
    for n in [1usize, 15, 17, 31] {
        let mut buf = vec![0u8; n];
        assert!(
            cbc::encrypt_in_place(&aes, &iv, &mut buf).is_err(),
            "enc {n}"
        );
        assert!(
            cbc::decrypt_in_place(&aes, &iv, &mut buf).is_err(),
            "dec {n}"
        );
        assert_eq!(buf, vec![0u8; n], "buffer untouched on error");
    }
    cbc::encrypt_in_place(&aes, &iv, &mut []).unwrap();
}

/// RFC 5246 6.2.3.2: padding bytes all equal the padding length; the receiver checks them.
#[test]
fn tls12_padding_round_trip_every_length() {
    for mac_len in [0usize, 20, 32, 48] {
        for content in [0usize, 1, 5, 16, 17, 100] {
            let before = content + mac_len;
            let min = cbc::tls12_min_padding_len(before, 16);
            for extra in 0..=3usize {
                let pad = min + 16 * extra;
                let mut rec = vec![0xabu8; before];
                rec.extend(std::iter::repeat_n(0u8, pad + 1));
                cbc::write_tls12_padding(&mut rec[before..]).unwrap();
                assert_eq!(rec.len() % 16, 0);
                let r = cbc::check_tls12_padding(&rec, mac_len);
                assert!(r.valid, "mac {mac_len} content {content} pad {pad}");
                assert_eq!(r.padding_len, pad);
                assert_eq!(r.content_len(rec.len(), mac_len), Some(content));
            }
        }
    }
}

#[test]
fn tls12_padding_example_from_rfc_5246() {
    // Block 8, 61 content + 20 MAC bytes: minimum padding_length 6, last octets "xx 06 .. 06".
    assert_eq!(cbc::tls12_min_padding_len(81, 8), 6);
    let mut rec = vec![0u8; 81];
    rec.extend([6u8; 7]);
    let r = cbc::check_tls12_padding(&rec, 20);
    assert!(r.valid);
    assert_eq!(r.padding_len, 6);
}

#[test]
fn tls12_padding_rejects_every_single_corruption() {
    let mac_len = 20;
    let mut rec = vec![0x55u8; 40 + mac_len];
    rec.extend([9u8; 10]); // padding_length 9: nine bytes of 9 plus the length byte
    assert!(cbc::check_tls12_padding(&rec, mac_len).valid);
    for i in 0..9 {
        let mut bad = rec.clone();
        bad[40 + mac_len + i] ^= 1;
        let r = cbc::check_tls12_padding(&bad, mac_len);
        assert!(!r.valid, "corrupt padding byte {i}");
        assert_eq!(
            r.padding_len, 0,
            "invalid padding is treated as zero length"
        );
    }
    let mut bad = rec.clone();
    *bad.last_mut().unwrap() = 255;
    assert!(!cbc::check_tls12_padding(&bad, mac_len).valid);
    assert!(!cbc::check_tls12_padding(&[0u8; 20], 20).valid);
    assert!(!cbc::check_tls12_padding(&[], 0).valid);
    // Padding length reaching into the MAC is out of range.
    let mut bad = vec![7u8; 30];
    *bad.last_mut().unwrap() = 11; // 11 > 30 - 1 - 20
    assert!(!cbc::check_tls12_padding(&bad, 20).valid);
}

#[test]
fn tls12_padding_full_range_255() {
    let mac_len = 20;
    let mut rec = vec![1u8; 10 + mac_len];
    rec.extend(std::iter::repeat_n(0u8, 256));
    cbc::write_tls12_padding(&mut rec[10 + mac_len..]).unwrap();
    let r = cbc::check_tls12_padding(&rec, mac_len);
    assert!(r.valid && r.padding_len == 255);
    assert!(cbc::write_tls12_padding(&mut []).is_err());
    assert!(cbc::write_tls12_padding(&mut [0u8; 257]).is_err());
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

// ---------------------------------------------------------------- ChaCha20 / Poly1305 (RFC 8439)

/// RFC 8439 2.1.1 and 2.2.1.
#[test]
fn chacha_quarter_round_vectors() {
    assert_eq!(
        chacha::quarter_round_words(0x1111_1111, 0x0102_0304, 0x9b8d_6f43, 0x0123_4567),
        (0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb)
    );
    // 2.2.1: QUARTERROUND(2, 7, 8, 13) on the sample state touches words 2, 7, 8 and 13.
    assert_eq!(
        chacha::quarter_round_words(0x5164_61b1, 0x2a5f_714c, 0x5337_2767, 0x3d63_1689),
        (0xbdb8_86dc, 0xcfac_afd2, 0xe46b_ea80, 0xccc0_7c79)
    );
}

fn seq_key() -> [u8; 32] {
    std::array::from_fn(|i| u8::try_from(i).unwrap())
}

/// RFC 8439 2.3.2.
#[test]
fn chacha20_block_2_3_2() {
    let nonce: [u8; 12] = arr("000000090000004a00000000");
    let out = chacha20_block(&seq_key(), 1, &nonce);
    assert_eq!(
        out.to_vec(),
        h(
            "10f1e7e4d13b5915500fdd1fa32071c4 c7d1f4c733c068030422aa9ac3d46c4e d2826446079faa0914c2d705d98b02a2 b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
}

/// RFC 8439 A.1, test vectors 1 to 5 (first 64 bytes of keystream).
#[test]
fn chacha20_block_a1() {
    let zero_key = [0u8; 32];
    let mut key3 = [0u8; 32];
    key3[31] = 1;
    let mut key4 = [0u8; 32];
    key4[1] = 0xff;
    let z12 = [0u8; 12];
    let mut n5 = [0u8; 12];
    n5[11] = 2;
    let cases: [(&[u8; 32], u32, &[u8; 12], &str); 5] = [
        (
            &zero_key,
            0,
            &z12,
            "76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7 da41597c5157488d7724e03fb8d84a37 6a43b8f41518a11cc387b669b2ee6586",
        ),
        (
            &zero_key,
            1,
            &z12,
            "9f07e7be5551387a98ba977c732d080d cb0f29a048e3656912c6533e32ee7aed 29b721769ce64e43d57133b074d839d5 31ed1f28510afb45ace10a1f4b794d6f",
        ),
        (
            &key3,
            1,
            &z12,
            "3aeb5224ecf849929b9d828db1ced4dd 832025e8018b8160b82284f3c949aa5a 8eca00bbb4a73bdad192b5c42f73f2fd 4e273644c8b36125a64addeb006c13a0",
        ),
        (
            &key4,
            2,
            &z12,
            "72d54dfbf12ec44b362692df94137f32 8fea8da73990265ec1bbbea1ae9af0ca 13b25aa26cb4a648cb9b9d1be65b2c09 24a66c54d545ec1b7374f4872e99f096",
        ),
        (
            &zero_key,
            0,
            &n5,
            "c2c64d378cd536374ae204b9ef933fcd 1a8b2288b3dfa49672ab765b54ee27c7 8a970e0e955c14f3a88e741b97c286f7 5f8fc299e8148362fa198a39531bed6d",
        ),
    ];
    for (i, (key, ctr, nonce, ks)) in cases.iter().enumerate() {
        assert_eq!(
            chacha20_block(key, *ctr, nonce).to_vec(),
            h(ks),
            "A.1 vector {}",
            i + 1
        );
    }
}

const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

/// RFC 8439 2.4.2: `ChaCha20` encryption spanning two blocks, initial counter 1.
#[test]
fn chacha20_encrypt_2_4_2() {
    let nonce: [u8; 12] = arr("000000000000004a00000000");
    let mut buf = SUNSCREEN.to_vec();
    assert_eq!(buf.len(), 114);
    chacha20_xor(&seq_key(), 1, &nonce, &mut buf).unwrap();
    assert_eq!(
        buf,
        h(
            "6e2e359a2568f98041ba0728dd0d6981 e97e7aec1d4360c20a27afccfd9fae0b f91b65c5524733ab8f593dabcd62b357 1639d624e65152ab8f530c359f0861d8 07ca0dbf500d6a6156a38e088a22b65e 52bc514d16ccf806818ce91ab7793736 5af90bbf74a35be6b40b8eedf2785e42 874d"
        )
    );
    chacha20_xor(&seq_key(), 1, &nonce, &mut buf).unwrap();
    assert_eq!(buf, SUNSCREEN);
}

#[test]
fn chacha20_counter_wrap_is_refused() {
    let key = [1u8; 32];
    let nonce = [2u8; 12];
    let mut ok = vec![0u8; 64];
    chacha20_xor(&key, u32::MAX, &nonce, &mut ok).unwrap(); // one block, counter 2^32-1
    let mut bad = vec![0u8; 65];
    assert!(matches!(
        chacha20_xor(&key, u32::MAX, &nonce, &mut bad),
        Err(Error::TooLong(_))
    ));
    assert_eq!(bad, vec![0u8; 65], "untouched on error");
    chacha20_xor(&key, 0, &nonce, &mut []).unwrap();
}

/// RFC 8439 2.5.2.
#[test]
fn poly1305_2_5_2() {
    let key: [u8; 32] = arr("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b");
    let tag = poly1305(&key, b"Cryptographic Forum Research Group");
    assert_eq!(tag.to_vec(), h("a8061dc1305136c6c22b8baf0c0127a9"));
}

const IETF_TEXT: &[u8] = b"Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to";

/// RFC 8439 A.3 test vectors 1 to 4 (messages as text) and 5 to 11 (edge cases of the reduction).
#[test]
fn poly1305_a3() {
    assert_eq!(IETF_TEXT.len(), 375);
    assert_eq!(poly1305(&[0u8; 32], &[0u8; 64]), [0u8; 16], "#1");
    let k2: [u8; 32] = arr("0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e");
    assert_eq!(
        poly1305(&k2, IETF_TEXT).to_vec(),
        h("36e5f6b5c5e06070f0efca96227a863e"),
        "#2"
    );
    let k3: [u8; 32] = arr("36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000");
    assert_eq!(
        poly1305(&k3, IETF_TEXT).to_vec(),
        h("f3477e7cd95417af89a6b8794c310cf0"),
        "#3"
    );
    let k4: [u8; 32] = arr("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0");
    let m4 = b"'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\nAll mimsy were the borogoves,\nAnd the mome raths outgrabe.";
    assert_eq!(
        poly1305(&k4, m4).to_vec(),
        h("4541669a7eaaee61e708dc7cbcc5eb62"),
        "#4"
    );

    let z = "00000000000000000000000000000000";
    let f = "ffffffffffffffffffffffffffffffff";
    let r2 = "02000000000000000000000000000000";
    let r1 = "01000000000000000000000000000000";
    let r14 = "01000000000000000400000000000000";
    // (name, r, s, data, tag)
    let cases: [(&str, &str, &str, String, &str); 7] = [
        ("#5", r2, z, f.into(), "03000000000000000000000000000000"),
        ("#6", r2, f, r2.into(), "03000000000000000000000000000000"),
        (
            "#7",
            r1,
            z,
            format!("{f}f0ffffffffffffffffffffffffffffff11000000000000000000000000000000"),
            "05000000000000000000000000000000",
        ),
        (
            "#8",
            r1,
            z,
            format!("{f}fbfefefefefefefefefefefefefefefe01010101010101010101010101010101"),
            z,
        ),
        (
            "#9",
            r2,
            z,
            "fdffffffffffffffffffffffffffffff".into(),
            "faffffffffffffffffffffffffffffff",
        ),
        (
            "#10",
            r14,
            z,
            format!(
                "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000{z}01000000000000000000000000000000"
            ),
            "14000000000000005500000000000000",
        ),
        (
            "#11",
            r14,
            z,
            format!("e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000{z}"),
            "13000000000000000000000000000000",
        ),
    ];
    for (name, r, s, data, tag) in cases {
        let k: [u8; 32] = arr(&format!("{r}{s}"));
        assert_eq!(poly1305(&k, &h(&data)).to_vec(), h(tag), "{name}");
    }
}

/// Splitting the input across `update` calls at every offset gives the same tag.
#[test]
fn poly1305_incremental_matches_one_shot() {
    let key: [u8; 32] = arr("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b");
    let want = poly1305(&key, IETF_TEXT);
    for cut in 0..IETF_TEXT.len() {
        let mut p = Poly1305::new(&key);
        p.update(&IETF_TEXT[..cut]);
        p.update(&IETF_TEXT[cut..]);
        assert_eq!(p.finalize(), want, "cut {cut}");
    }
}

/// RFC 8439 2.6.2 and A.4 (Poly1305 key generation).
#[test]
fn poly1305_key_generation() {
    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
    let nonce: [u8; 12] = arr("000000000001020304050607");
    assert_eq!(
        poly1305_key_gen(&key, &nonce).to_vec(),
        h("8ad5a08b905f81cc815040274ab29471 a833b637e3fd0da508dbb8e2fdd1a646")
    );
    // A.4 vectors 1 to 3.
    assert_eq!(
        poly1305_key_gen(&[0u8; 32], &[0u8; 12]).to_vec(),
        h("76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7")
    );
    let k2: [u8; 32] = arr("0000000000000000000000000000000000000000000000000000000000000001");
    assert_eq!(
        poly1305_key_gen(&k2, &arr("000000000000000000000002")).to_vec(),
        h("ecfa254f845f647473d3cb140da9e876 06cb33066c447b87bc2666dde3fbb739")
    );
    let k3: [u8; 32] = arr("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0");
    assert_eq!(
        poly1305_key_gen(&k3, &arr("000000000000000000000002")).to_vec(),
        h("965e3bc6f9ec7ed9560808f4d229f94b 137ff275ca9b3fcbdd59deaad23310ae")
    );
}

/// RFC 8439 2.8.2.
#[test]
fn chacha20_poly1305_2_8_2() {
    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
    let nonce = h("070000004041424344454647");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let cipher = ChaCha20Poly1305::new(&key).unwrap();
    let mut buf = SUNSCREEN.to_vec();
    let mut tag = [0u8; 16];
    cipher
        .seal_detached(&nonce, &aad, &mut buf, &mut tag)
        .unwrap();
    assert_eq!(
        buf,
        h(
            "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6 3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36 92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc 3ff4def08e4b7a9de576d26586cec64b 6116"
        )
    );
    assert_eq!(tag.to_vec(), h("1ae10b594f09e26a7e902ecbd0600691"));
    cipher.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, SUNSCREEN);
}

/// RFC 8439 A.5: decrypt a received message and check the received tag.
#[test]
fn chacha20_poly1305_a5_decrypt() {
    let key = h("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0");
    let ct = "64a0861575861af460f062c79be643bd 5e805cfd345cf389f108670ac76c8cb2 4c6cfc18755d43eea09ee94e382d26b0 bdb7b73c321b0100d4f03b7f355894cf 332f830e710b97ce98c8a84abd0b9481 14ad176e008d33bd60f982b1ff37c855 9797a06ef4f0ef61c186324e2b350638 3606907b6a7c02b0f9f6157b53c867e4 b9166c767b804d46a59b5216cde7a4e9 9040c5a40433225ee282a1b0a06c523e af4534d7f83fa1155b0047718cbc546a 0d072b04b3564eea1b422273f548271a 0bb2316053fa76991955ebd63159434e cebb4e466dae5a1073a6727627097a10 49e617d91d361094fa68f0ff77987130 305beaba2eda04df997b714d6c6f2c29 a6ad5cb4022b02709b";
    let nonce = h("000000000102030405060708");
    let aad = h("f33388860000000000004e91");
    let tag = h("eead9d67890cbb22392336fea1851f38");
    let want = "Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as /\u{201c}work in progress./\u{201d}";
    let cipher = ChaCha20Poly1305::new(&key).unwrap();
    let mut buf = h(ct);
    assert_eq!(buf.len(), 265);
    cipher.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, want.as_bytes());
}

#[test]
fn chacha20_poly1305_length_and_key_checks() {
    assert!(ChaCha20Poly1305::new(&[0u8; 31]).is_err());
    assert!(ChaCha20Poly1305::new(&[0u8; 33]).is_err());
    let a = ChaCha20Poly1305::new(&[0u8; 32]).unwrap();
    let mut t = [0u8; 16];
    for n in [0usize, 8, 11, 13, 24] {
        assert!(
            a.seal_detached(&vec![0u8; n], &[], &mut [], &mut t)
                .is_err(),
            "nonce {n}"
        );
    }
    for n in [0usize, 15, 17] {
        let mut tag = vec![0u8; n];
        assert!(
            a.seal_detached(&[0u8; 12], &[], &mut [], &mut tag).is_err(),
            "tag {n}"
        );
    }
    assert_eq!(
        a.seal(&[0u8; 12], &[], &mut [0u8; 3]),
        Err(Error::Truncated)
    );
    assert_eq!(
        a.open(&[0u8; 12], &[], &mut [0u8; 15]),
        Err(Error::Truncated)
    );
}
