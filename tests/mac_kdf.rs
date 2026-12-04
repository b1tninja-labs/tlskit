//! HMAC, HKDF, the TLS 1.3 label helpers and the TLS 1.2 PRF against published vectors.
//!
//! Sources: RFC 4231 section 4, RFC 6234 section 8.5 (HMAC-SHA-1 cases 1 and 2), RFC 5869
//! appendix A, RFC 8448 section 3. The TLS 1.2 PRF has no vector in RFC 5246, so its table comes
//! from an independent implementation (Python 3 `hmac`), see `docs/notes/hash.md`.

mod common;
use common::{hex, unhex};
use tlskit::error::Error;
use tlskit::hash::Hash;
use tlskit::hkdf::{
    DTLS13_PREFIX, derive_secret, derive_secret_from_messages, expand, expand_label,
    expand_label_with_prefix, extract,
};
use tlskit::hmac::Hmac;
use tlskit::prf::{prf, prf_parts};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha224, Sha256, Sha384, Sha512};

fn mac<H: Hash>(key: &[u8], data: &[u8]) -> String {
    hex(Hmac::<H>::mac(key, data).as_bytes())
}

struct Case {
    key: Vec<u8>,
    data: Vec<u8>,
    // SHA-224, SHA-256, SHA-384, SHA-512
    tags: [&'static str; 4],
}

fn rfc4231_cases() -> Vec<Case> {
    vec![
        Case {
            key: vec![0x0b; 20],
            data: b"Hi There".to_vec(),
            tags: [
                "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ],
        },
        Case {
            key: b"Jefe".to_vec(),
            data: b"what do ya want for nothing?".to_vec(),
            tags: [
                "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ],
        },
        Case {
            key: vec![0xaa; 20],
            data: vec![0xdd; 50],
            tags: [
                "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea",
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ],
        },
        Case {
            key: (1..=25).collect(),
            data: vec![0xcd; 50],
            tags: [
                "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a",
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
            ],
        },
        // Case 5 is a truncation test: tags are the leading 16 octets and are checked as prefixes.
        Case {
            key: vec![0x0c; 20],
            data: b"Test With Truncation".to_vec(),
            tags: [
                "0e2aea68a90c8d37c988bcdb9fca6fa8",
                "a3b6167473100ee06e0c796c2955552b",
                "3abf34c3503b2a23a46efc619baef897",
                "415fad6271580a531d4179bc891d87a6",
            ],
        },
        Case {
            key: vec![0xaa; 131],
            data: b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            tags: [
                "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ],
        },
        Case {
            key: vec![0xaa; 131],
            data: b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
            tags: [
                "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ],
        },
    ]
}

#[test]
fn rfc4231_hmac_sha2() {
    for (n, c) in rfc4231_cases().iter().enumerate() {
        let got = [
            mac::<Sha224>(&c.key, &c.data),
            mac::<Sha256>(&c.key, &c.data),
            mac::<Sha384>(&c.key, &c.data),
            mac::<Sha512>(&c.key, &c.data),
        ];
        for (g, want) in got.iter().zip(c.tags) {
            if n == 4 {
                assert!(g.starts_with(want), "case 5 prefix {want}");
            } else {
                assert_eq!(g, want, "case {}", n + 1);
            }
        }
    }
}

/// RFC 6234 section 8.5, HMAC tests 1 and 2 (HMAC-SHA-1).
#[test]
fn rfc6234_hmac_sha1() {
    assert_eq!(
        mac::<Sha1>(&[0x0b; 20], b"Hi There"),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        mac::<Sha1>(b"Jefe", b"what do ya want for nothing?"),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
}

#[test]
fn hmac_streaming_and_verify() {
    let key = [0x0b; 20];
    let mut h = Hmac::<Sha256>::new(&key);
    h.update(b"Hi ");
    h.update(b"There");
    let tag = h.clone().finalize();
    assert_eq!(tag, Hmac::<Sha256>::mac(&key, b"Hi There"));
    assert!(h.clone().verify(tag.as_bytes()));
    let mut bad = tag.as_bytes().to_vec();
    for i in 0..bad.len() {
        bad[i] ^= 1;
        assert!(!h.clone().verify(&bad), "flip at {i} accepted");
        bad[i] ^= 1;
    }
    assert!(!h.clone().verify(&bad[..31]));
    assert!(!h.verify(&[]));
}

/// An HMAC key of exactly the block size is used as is; one octet more is hashed first.
#[test]
fn hmac_key_length_boundaries_differ() {
    let a = Hmac::<Sha256>::mac(&[7; 64], b"m");
    let b = Hmac::<Sha256>::mac(&[7; 65], b"m");
    let hashed = Hmac::<Sha256>::mac(Sha256::digest(&[7; 65]).as_bytes(), b"m");
    assert_ne!(a, b);
    assert_eq!(b, hashed);
}

struct Hkdf {
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    prk: &'static str,
    okm: &'static str,
}

fn seq(from: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| from.wrapping_add(u8::try_from(i).unwrap()))
        .collect()
}

fn rfc5869_cases() -> (Vec<Hkdf>, Vec<Hkdf>) {
    let sha256 = vec![
        Hkdf {
            ikm: vec![0x0b; 22],
            salt: seq(0, 13),
            info: seq(0xf0, 10),
            prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        },
        Hkdf {
            ikm: seq(0, 80),
            salt: seq(0x60, 80),
            info: seq(0xb0, 80),
            prk: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        },
        Hkdf {
            ikm: vec![0x0b; 22],
            salt: vec![],
            info: vec![],
            prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        },
    ];
    let sha1 = vec![
        Hkdf {
            ikm: vec![0x0b; 11],
            salt: seq(0, 13),
            info: seq(0xf0, 10),
            prk: "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
            okm: "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896",
        },
        Hkdf {
            ikm: seq(0, 80),
            salt: seq(0x60, 80),
            info: seq(0xb0, 80),
            prk: "8adae09a2a307059478d309b26c4115a224cfaf6",
            okm: "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4",
        },
        Hkdf {
            ikm: vec![0x0b; 22],
            salt: vec![],
            info: vec![],
            prk: "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
            okm: "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918",
        },
        // A.7: salt not provided, which means HashLen zero octets; an empty slice must do the same.
        Hkdf {
            ikm: vec![0x0c; 22],
            salt: vec![],
            info: vec![],
            prk: "2adccada18779e7c2077ad2eb19d3f3e731385dd",
            okm: "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48",
        },
    ];
    (sha256, sha1)
}

fn check_hkdf<H: Hash>(cases: &[Hkdf]) {
    for (n, c) in cases.iter().enumerate() {
        let prk = extract::<H>(&c.salt, &c.ikm);
        assert_eq!(hex(prk.as_bytes()), c.prk, "case {n} PRK");
        let want = unhex(c.okm);
        let mut okm = vec![0u8; want.len()];
        expand::<H>(prk.as_bytes(), &c.info, &mut okm).unwrap();
        assert_eq!(okm, want, "case {n} OKM");
    }
}

#[test]
fn rfc5869_appendix_a() {
    let (sha256, sha1) = rfc5869_cases();
    check_hkdf::<Sha256>(&sha256);
    check_hkdf::<Sha1>(&sha1);
    // A.7 with the salt spelled out as HashLen zero octets.
    let explicit = extract::<Sha1>(&[0; 20], &[0x0c; 22]);
    assert_eq!(
        hex(explicit.as_bytes()),
        "2adccada18779e7c2077ad2eb19d3f3e731385dd"
    );
}

#[test]
fn expand_limits() {
    let prk = [1u8; 32];
    let mut max = vec![0u8; 255 * 32];
    assert!(expand::<Sha256>(&prk, b"", &mut max).is_ok());
    let mut over = vec![0u8; 255 * 32 + 1];
    assert!(matches!(
        expand::<Sha256>(&prk, b"", &mut over),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        expand::<Sha256>(&prk[..31], b"", &mut [0; 8]),
        Err(Error::Invalid(_))
    ));
    // Zero-length output is allowed and writes nothing.
    assert!(expand::<Sha256>(&prk, b"", &mut []).is_ok());
}

const EMPTY_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const TRANSCRIPT: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";

/// RFC 8448 section 3: the server side of the simple 1-RTT key schedule, step by step.
#[test]
fn rfc8448_key_schedule() {
    let zeros = [0u8; 32];
    let early = extract::<Sha256>(&zeros, &zeros);
    assert_eq!(
        hex(early.as_bytes()),
        "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    );
    // The trace's `info` for "tls13 derived" with the empty-string hash, byte for byte.
    let info = unhex(&format!(
        "00 20 0d 74 6c 73 31 33 20 64 65 72 69 76 65 64 20 {EMPTY_HASH}"
    ));
    assert_eq!(info.len(), 49);
    let mut by_info = [0u8; 32];
    expand::<Sha256>(early.as_bytes(), &info, &mut by_info).unwrap();
    let derived = derive_secret_from_messages::<Sha256>(early.as_bytes(), b"derived", b"").unwrap();
    let derived_by_hash =
        derive_secret::<Sha256>(early.as_bytes(), b"derived", &unhex(EMPTY_HASH)).unwrap();
    let want = "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba";
    assert_eq!(hex(&by_info), want);
    assert_eq!(hex(derived.as_bytes()), want);
    assert_eq!(derived, derived_by_hash);

    let ecdhe = unhex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    let hs = extract::<Sha256>(derived.as_bytes(), &ecdhe);
    assert_eq!(
        hex(hs.as_bytes()),
        "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
    );

    let th = unhex(TRANSCRIPT);
    let c_hs = derive_secret::<Sha256>(hs.as_bytes(), b"c hs traffic", &th).unwrap();
    assert_eq!(
        hex(c_hs.as_bytes()),
        "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"
    );
    let s_hs = derive_secret::<Sha256>(hs.as_bytes(), b"s hs traffic", &th).unwrap();
    assert_eq!(
        hex(s_hs.as_bytes()),
        "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
    );

    let derived2 = derive_secret_from_messages::<Sha256>(hs.as_bytes(), b"derived", b"").unwrap();
    assert_eq!(
        hex(derived2.as_bytes()),
        "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4"
    );
    let master = extract::<Sha256>(derived2.as_bytes(), &zeros);
    assert_eq!(
        hex(master.as_bytes()),
        "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"
    );

    // Traffic keys: info "00 10 09 'tls13 key' 00" and "00 0c 08 'tls13 iv' 00".
    let mut key = [0u8; 16];
    expand_label::<Sha256>(s_hs.as_bytes(), b"key", b"", &mut key).unwrap();
    assert_eq!(hex(&key), "3fce516009c21727d0f2e4e86ee403bc");
    let mut iv = [0u8; 12];
    expand_label::<Sha256>(s_hs.as_bytes(), b"iv", b"", &mut iv).unwrap();
    assert_eq!(hex(&iv), "5d313eb2671276ee13000b30");
}

#[test]
fn expand_label_encoding_and_limits() {
    let secret = [9u8; 32];
    // The DTLS 1.3 prefix has no trailing space (RFC 9147 section 5.9): compare with a hand-built
    // HkdfLabel. No published vector exists, so this pins the encoding only.
    let mut got = [0u8; 20];
    expand_label_with_prefix::<Sha256>(&secret, DTLS13_PREFIX, b"key", b"ctx", &mut got).unwrap();
    let mut info = vec![0x00, 20, 9];
    info.extend_from_slice(b"dtls13key");
    info.push(3);
    info.extend_from_slice(b"ctx");
    let mut want = [0u8; 20];
    expand::<Sha256>(&secret, &info, &mut want).unwrap();
    assert_eq!(got, want);

    let mut out = [0u8; 16];
    // Prefix + label = 6 + 249 = 255 is the longest allowed; 256 is not.
    assert!(expand_label::<Sha256>(&secret, &[b'l'; 249], b"", &mut out).is_ok());
    assert!(matches!(
        expand_label::<Sha256>(&secret, &[b'l'; 250], b"", &mut out),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"", b"", &mut out),
        Err(Error::Invalid(_))
    ));
    assert!(expand_label::<Sha256>(&secret, b"k", &[0; 255], &mut out).is_ok());
    assert!(matches!(
        expand_label::<Sha256>(&secret, b"k", &[0; 256], &mut out),
        Err(Error::TooLong(_))
    ));
    // Length is a uint16 in the label and 255 blocks at most in HKDF: the HKDF limit bites first.
    let mut big = vec![0u8; 255 * 32 + 1];
    assert!(expand_label::<Sha256>(&secret, b"k", b"", &mut big).is_err());
}

#[test]
fn derive_secret_sha384_has_hash_length() {
    let d = derive_secret_from_messages::<Sha384>(&[1u8; 48], b"derived", b"").unwrap();
    assert_eq!(d.len(), 48);
}

/// Oracle table for the TLS 1.2 PRF: (hash, label, length, expected). Secret is the octets 0..48,
/// seed is (5i + 1) mod 256 for i in 0..64. Generated by an independent `P_hash` in Python.
const PRF: [(&str, &str, usize, &str); 10] = [
    (
        "SHA256",
        "master secret",
        48,
        "84c208ca90160fae3f0f79ce080756e40ed817b728b36184e8a630ee3f6a491810772bab8a8df17e0acfdd822538314b",
    ),
    (
        "SHA256",
        "key expansion",
        104,
        "d2965991b7bdc7537ce97691f27ab50ae412b7ab922972bf951dc30c657de63843560de883be546977ebf92cad8725d554ee825ed6f5f000d22d0e77a63072565b6116f683cd15d1b875b4e8843fbbfb628a2245fc282ae98990f6515cd8bdde9e618527778abde8",
    ),
    ("SHA256", "finished", 12, "a7355a1a8c049dcf306ce0a4"),
    ("SHA256", "x", 1, "5e"),
    (
        "SHA256",
        "",
        100,
        "8488ee6612775eb62eeeb676503dacaaec4fed5f9083568cc531ab9e6f55f2aea7bcaf26ffe5d5b2a25116490d592b0f24143a98ed5db0068fdfe606411cd2ffe2772f305e7e2fb706bbbfcfe16044d7788a3ae6019c090f6f65d86fca8629b5b05103c0",
    ),
    (
        "SHA384",
        "master secret",
        48,
        "6f96ab939b2258975c915a1388703015b4f5c757bc30cdef95804376c6781455d53f7f5b0c48e573a55016056da40dde",
    ),
    (
        "SHA384",
        "key expansion",
        104,
        "47c12e3cf2c729ff1571785800524a9be8acc1fcab66d0d3186a67eeaa947403aeef107bb9798dbe5d43b39770f1b01640e3bc2b07cf97a27e984ca22a82ebbdcd872e3cb9f800f103a4046fe6fa3aca63656af5a7acd8feb52218d9aa269cb27f124f1bf15f6418",
    ),
    ("SHA384", "finished", 12, "11ee27cec4234f96fec39d32"),
    ("SHA384", "x", 1, "d6"),
    (
        "SHA384",
        "",
        100,
        "c3d71c29e507b634ee3f22a5a1bcf734d3a675dbe0c4254000bceb2bce9cbaaf4cd3cb001b75262c51e3e2ede5f685b3a56735a70a7419a4acaaaddaad73068c939da32fee3e633d12b2defb0581d1734cc5581eca5294072107abfcde1509c8e3a4d49a",
    ),
];

fn prf_inputs() -> (Vec<u8>, Vec<u8>) {
    let secret = (0..48u8).collect();
    let seed = (0..64u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(1))
        .collect();
    (secret, seed)
}

#[test]
fn prf_matches_the_independent_oracle() {
    let (secret, seed) = prf_inputs();
    for (h, label, n, want) in PRF {
        let mut out = vec![0u8; n];
        match h {
            "SHA256" => prf::<Sha256>(&secret, label.as_bytes(), &seed, &mut out),
            _ => prf::<Sha384>(&secret, label.as_bytes(), &seed, &mut out),
        }
        assert_eq!(hex(&out), want, "{h} {label} {n}");
    }
}

/// `P_hash` is a stream: a shorter request is a prefix of a longer one, and seed parts concatenate.
#[test]
fn prf_prefix_and_seed_parts() {
    let (secret, seed) = prf_inputs();
    let mut long = [0u8; 100];
    prf::<Sha256>(&secret, b"key expansion", &seed, &mut long);
    for n in [0, 1, 31, 32, 33, 64, 65] {
        let mut short = vec![0u8; n];
        prf::<Sha256>(&secret, b"key expansion", &seed, &mut short);
        assert_eq!(short, long[..n], "length {n}");
    }
    let mut split = [0u8; 100];
    prf_parts::<Sha256>(
        &secret,
        b"key expansion",
        &[&seed[..40], &[], &seed[40..]],
        &mut split,
    );
    assert_eq!(split, long);
}
