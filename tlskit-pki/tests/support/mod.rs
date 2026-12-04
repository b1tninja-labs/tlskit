//! Fixtures and expected values shared by the test files.
//!
//! `data/*.pem` were produced once with Git's `openssl.exe` 3.5.6 (an oracle, listed in `docs/notes/oracles.md`):
//! throwaway keys and self-signed certificates. The expected fingerprints, serials, dates, names, modulus and
//! EC points below are what `openssl x509 -fingerprint -sha256 -serial -startdate -enddate -subject -nameopt
//! RFC2253`, `openssl pkey -pubin | dgst -sha256 -binary | base64`, `openssl rsa -modulus` and `openssl ec
//! -text` printed for those files, pasted in as data. No test runs OpenSSL.
#![allow(dead_code, clippy::pedantic)]

pub const RSA_PK8: &str = include_str!("../data/rsa.pk8.pem");
pub const RSA_PK1: &str = include_str!("../data/rsa.pk1.pem");
pub const RSA_CRT: &str = include_str!("../data/rsa.crt.pem");
pub const P256_PK8: &str = include_str!("../data/p256.pk8.pem");
pub const P256_SEC1: &str = include_str!("../data/p256.sec1.pem");
pub const P256_ENC: &str = include_str!("../data/p256.enc.pem");
pub const LEAF_CRT: &str = include_str!("../data/leaf.crt.pem");
pub const P256_CRT: &str = include_str!("../data/p256.crt.pem");
pub const P384_PK8: &str = include_str!("../data/p384.pk8.pem");
pub const P384_SEC1: &str = include_str!("../data/p384.sec1.pem");
pub const P384_CRT: &str = include_str!("../data/p384.crt.pem");

pub const RSA_N: &str = "CEE479ABC53A5E08DC60FA53D276D273ABAE9F09052B2BF344F287E16BC71CDE60698479A9B22661CF136509B3C5DC6B76AD2BEA0DA6321465E63CD3F46169F8033E21A5D3E248C1DF2352373F1B012C0E4D4FA0578262240F67605C742585F202F927445A547DCECF5E083E133A90EEB7CF9C7B064CE1EDADCF3DE62D74547937FE6510E4BD787A3784DE9B3815B9A957836FF277438EC9610151DE4EF285B84A1D8FADD4E5EDBC49DEC310A0F20B4B9676EA50DEE210399E52AC10D2F82158C642A2721707C15A9CBD115821A7ED3F1BA6E889E5166661569FD52A196303C89DA2315EE632D7216BF297E78CFEDBB571EDD14FB54CE536C7E15C059D17559D";
pub const P256_PRIV: &str = "c90c7f56dc5e9c8dfdbee5874a4dceec70f6f785c6831377f4ea18a4c8a2124b";
pub const P256_PUB: &str = "048c00ff4300365118fb9b06d6db180f125a672b5bcb2a64da2eb94ef2a9cafa0b01413874838b32998c434e81486bd76f5696e03cbd912d72c0469f48ead8556c";
pub const P384_PRIV: &str = "295d81b13e57ea82ed239820f0c96fb620f68c731124bd316d771f9bd6e6214c2d8f5d1137e9466f3c6c83ff7e93510a";
pub const P384_PUB: &str = "047f273e824462d6af61b6149ada8448792af8b0c54a49738176d7ff0270735f6366a1021a94a756d98443d84364468142c32b839b8bbbc00aa8499e613f585700c64bae09ae84aa9253d22529e2c543a5801a8095b86165d80ee15edbd9503321";

/// `openssl x509 -fingerprint -sha256`.
pub const RSA_FP: &str = "7A:66:18:45:4C:28:8A:82:54:FD:E0:75:F9:0D:73:74:D6:BE:57:A3:80:D8:B0:03:47:6E:C6:0F:D8:C4:BF:70";
pub const P256_FP: &str = "C3:73:55:7F:1D:AA:42:C8:78:E4:97:C9:37:4C:31:54:D9:35:09:65:0F:6A:C9:07:75:14:4B:CF:B8:0B:AC:7C";
pub const P384_FP: &str = "09:66:88:B3:78:40:E5:4F:1B:B3:28:EC:D8:59:0D:DF:2D:17:C3:F0:C7:A5:F4:D9:F4:BD:86:4F:CC:66:D4:0D";
/// base64 of SHA-256 over the SPKI DER (`openssl pkey -pubin -outform DER | dgst -sha256 -binary | base64`).
pub const RSA_PIN: &str = "KkXhq+K/WhY+qTDe2wxUhvsXW+MHjTUnVIfXfnl4Po0=";
pub const P256_PIN: &str = "kL+DeBe/V2XCo7BEfjAcdr4GXpcSNKbm6O/XiAe2Ctw=";
pub const P384_PIN: &str = "Dl7ZzOPHfh91cFmFi6z7PstmrzwNTeofqy/YUm6spkM=";

pub fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn der_of(pem: &str) -> Vec<u8> {
    tlskit_pki::pem::parse_one(pem).unwrap().data.clone()
}

/// RFC 7468 Figure 12 (§10¶2), PKCS #8 `PrivateKeyInfo` for a secp256k1 key.
pub const RFC7468_FIG12: &str = "-----BEGIN PRIVATE KEY-----
MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgVcB/UNPxalR9zDYAjQIf
jojUDiQuGnSJrFEEzZPT/92hRANCAASc7UJtgnF/abqWM60T3XNJEzBv5ez9TdwK
H0M6xpM2q+53wmsN/eYLdgtjgBd3DBmHtPilCkiFICXyaA8z9LkJ
-----END PRIVATE KEY-----
";

/// RFC 7468 Figure 13 (§11¶2), an `EncryptedPrivateKeyInfo`.
pub const RFC7468_FIG13: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIHNMEAGCSqGSIb3DQEFDTAzMBsGCSqGSIb3DQEFDDAOBAghhICA6T/51QICCAAw
FAYIKoZIhvcNAwcECBCxDgvI59i9BIGIY3CAqlMNBgaSI5QiiWVNJ3IpfLnEiEsW
Z0JIoHyRmKK/+cr9QPLnzxImm0TR9s4JrG3CilzTWvb0jIvbG3hu0zyFPraoMkap
8eRzWsIvC5SVel+CSjoS2mVS87cyjlD+txrmrXOVYDE+eTgMLbrLmsWh3QkCTRtF
QC7k0NNzUHTV9yGDwfqMbw==
-----END ENCRYPTED PRIVATE KEY-----
";

/// RFC 7468 Figure 15 (§13¶2), a `SubjectPublicKeyInfo` for a P-384 key.
pub const RFC7468_FIG15: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEn1LlwLN/KBYQRVH6HfIMTzfEqJOVztLe
kLchp2hi78cCaMY81FBlYs8J9l7krc+M4aBeCGYFjba+hiXttJWPL7ydlE+5UG4U
Nkn3Eos8EiZByi9DVsyfy9eejh+8AXgp
-----END PUBLIC KEY-----
";

/// RFC 7468 Appendix A Figure 16 (¶2), a non-standard `X509 CERTIFICATE` label.
pub const RFC7468_FIG16: &str = "-----BEGIN X509 CERTIFICATE-----
MIIBHDCBxaADAgECAgIcxzAJBgcqhkjOPQQBMBAxDjAMBgNVBAMUBVBLSVghMB4X
DTE0MDkxNDA2MTU1MFoXDTI0MDkxNDA2MTU1MFowEDEOMAwGA1UEAxQFUEtJWCEw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATwoQSr863QrR0PoRIYQ96H7WykDePH
Wa0eVAE24bth43wCNc+U5aZ761dhGhSSJkVWRgVH5+prLIr+nzfIq+X4oxAwDjAM
BgNVHRMBAf8EAjAAMAkGByqGSM49BAEDRwAwRAIfMdKS5F63lMnWVhi7uaKJzKCs
NnY/OKgBex6MIEAv2AIhAI2GdvfL+mGvhyPZE+JxRxWChmggb5/9eHdUcmW/jkOH
-----END X509 CERTIFICATE-----
";

/// `openssl x509 -fingerprint -sha256 -serial` for the leaf certificate, signed by the RSA certificate.
pub const LEAF_FP: &str = "D1:B3:A2:B5:FE:02:D3:8B:13:5B:25:4E:94:D7:97:74:F9:F5:1B:CC:5D:13:7B:4C:7B:B1:EA:61:D2:EA:F8:58";
pub const LEAF_SERIAL: &str = "5214A1DAC9858D455261F4862479FB891B14BEC4";

/// One DER element: `tag`, a definite length, `content`.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

/// A minimal strict-DER v1 certificate around `spki` (a whole `SubjectPublicKeyInfo` encoding): serial 1, issuer and
/// subject `CN=x`, a one-year validity, `sha256WithRSAEncryption` twice and a one-octet signature. It is a
/// carrier for the key and checks nothing; x509kit reads it, the adapter takes the key out.
pub fn cert_around(spki: &[u8]) -> Vec<u8> {
    let alg = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let name = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"x")].concat(),
            ),
        ),
    );
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"260101000000Z")].concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            alg.clone(),
            name.clone(),
            validity,
            name,
            spki.to_vec(),
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, alg, tlv(0x03, &[0x00, 0x00])].concat())
}
