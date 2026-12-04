//! Project Wycheproof (C2SP, Apache-2.0) test vectors, run through the public API.
//!
//! The vectors are third-party DATA transcribed once by a script kept outside the repository into
//! `tests/data/wycheproof/*.txt` (format, provenance and the decision for every `acceptable` case are in
//! `docs/notes/wycheproof.md`). This file reads them with `std` only. Every failure message names the source file and
//! the original `tcId`, so it can be looked up in the upstream JSON. A panic inside the code under test is caught and
//! reported as a failure of that case.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::similar_names
)]

mod common;

use common::{TestHasher, sha1, sha256, sha384, sha512};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tlskit::aead::Aead;
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::ecdsa::{p256 as e256, p384 as e384};
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
use tlskit::hash::Hash;
use tlskit::hmac::Hmac;
use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use tlskit::sha1::Sha1;
use tlskit::sha2::{Sha256, Sha384, Sha512};
use tlskit::{p256, p384, x25519};

macro_rules! data {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("data/wycheproof/", $name, ".txt")),
        )
    };
}

// ---------------------------------------------------------------------------------------------- reader

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Res {
    Valid,
    Invalid,
    Acceptable,
}

struct Case {
    id: u64,
    res: Res,
    flags: String,
    comment: String,
    fields: Vec<(String, String)>,
}

impl Case {
    fn s(&self, k: &str) -> &str {
        self.fields
            .iter()
            .find(|(n, _)| n == k)
            .unwrap_or_else(|| panic!("tcId {} has no field {k}", self.id))
            .1
            .as_str()
    }
    fn h(&self, k: &str) -> Vec<u8> {
        unhex(self.s(k))
    }
    fn n(&self, k: &str) -> usize {
        self.s(k).parse().unwrap()
    }
    fn has(&self, flag: &str) -> bool {
        self.flags.split(',').any(|f| f == flag)
    }
}

struct Group {
    params: Vec<(String, String)>,
    tests: Vec<Case>,
}

impl Group {
    fn s(&self, k: &str) -> &str {
        self.params
            .iter()
            .find(|(n, _)| n == k)
            .unwrap_or_else(|| panic!("group has no field {k}"))
            .1
            .as_str()
    }
    fn h(&self, k: &str) -> Vec<u8> {
        unhex(self.s(k))
    }
    fn n(&self, k: &str) -> usize {
        self.s(k).parse().unwrap()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn pairs(parts: std::str::Split<'_, char>) -> Vec<(String, String)> {
    parts
        .map(|p| {
            let (k, v) = p.split_once('=').expect("key=value");
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn parse(text: &str) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        match parts.next().unwrap() {
            l if l.starts_with('#') => {}
            "G" => groups.push(Group {
                params: pairs(parts),
                tests: Vec::new(),
            }),
            "T" => {
                let mut f = pairs(parts);
                let mut take = |k: &str| {
                    let i = f.iter().position(|(n, _)| n == k).unwrap();
                    f.remove(i).1
                };
                let id = take("tcId").parse().unwrap();
                let res = match take("result").as_str() {
                    "valid" => Res::Valid,
                    "invalid" => Res::Invalid,
                    "acceptable" => Res::Acceptable,
                    r => panic!("result {r}"),
                };
                let flags = take("flags");
                let comment = take("comment");
                groups.last_mut().unwrap().tests.push(Case {
                    id,
                    res,
                    flags,
                    comment,
                    fields: f,
                });
            }
            other => panic!("line kind {other}"),
        }
    }
    groups
}

/// Runs `f` on every case. `Err(msg)` and panics are collected with the file and `tcId`; the run also fails if the
/// number of cases is not `expect` (a file read as empty must not pass).
fn each(
    (name, text): (&str, &str),
    expect: usize,
    mut f: impl FnMut(&Group, &Case) -> Result<(), String>,
) {
    let groups = parse(text);
    let mut n = 0;
    let mut bad: Vec<String> = Vec::new();
    for g in &groups {
        for c in &g.tests {
            n += 1;
            let r = catch_unwind(AssertUnwindSafe(|| f(g, c)))
                .unwrap_or_else(|_| Err("PANIC in the code under test".to_string()));
            if let Err(m) = r {
                bad.push(format!(
                    "{name} tcId {} [{}] ({}): {m}",
                    c.id, c.flags, c.comment
                ));
            }
        }
    }
    assert_eq!(n, expect, "{name}: number of cases run");
    assert!(
        bad.is_empty(),
        "{} of {n} cases failed in {name}:\n{}",
        bad.len(),
        bad.iter().take(12).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// `valid` must be accepted, `invalid` refused; for `acceptable` the documented decision is `policy`.
fn judge(c: &Case, accepted: bool, policy: Option<bool>) -> Result<(), String> {
    let want = match c.res {
        Res::Valid => true,
        Res::Invalid => false,
        Res::Acceptable => {
            policy.unwrap_or_else(|| panic!("no policy for acceptable tcId {}", c.id))
        }
    };
    if accepted == want {
        Ok(())
    } else {
        Err(format!(
            "{:?}: tlskit {} (expected {})",
            c.res,
            if accepted { "accepted" } else { "refused" },
            if want { "accept" } else { "refuse" }
        ))
    }
}

fn expect_eq(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "{what} differs: got {}, want {}",
            common::hex(got),
            common::hex(want)
        ))
    }
}

// ----------------------------------------------------------------------------------------------- AEADs

const GCM: (&str, &str) = data!("aes_gcm_test");
const CHACHA: (&str, &str) = data!("chacha20_poly1305_test");

/// Drives any `Aead` over an AeadTest file. Parameters the API does not take (a nonce other than 12 octets, a tag
/// other than 16) must be refused with an `Error`, never a panic and never a wrong answer.
fn aead_run(src: (&str, &str), expect: usize, make: impl Fn(&[u8]) -> Option<Box<dyn Aead>>) {
    each(src, expect, |g, c| {
        let key = c.h("key");
        let (iv, aad, msg, ct, tag) = (c.h("iv"), c.h("aad"), c.h("msg"), c.h("ct"), c.h("tag"));
        let Some(a) = make(&key) else {
            // A key size the type does not offer (AES-192): the test is that no case is accepted silently.
            return if g.n("keySize") == 128 || g.n("keySize") == 256 {
                Err("key of a supported size refused".to_string())
            } else {
                Ok(())
            };
        };
        if g.n("ivSize") != 96 || g.n("tagSize") != 128 {
            let mut d = ct.clone();
            let mut t = [0u8; 16];
            if a.seal_detached(&iv, &aad, &mut d, &mut t).is_ok() {
                return Err("seal accepted a nonce that is not 12 octets".to_string());
            }
            let mut d = ct.clone();
            if a.open_detached(&iv, &aad, &mut d, &tag).is_ok() {
                return Err("open accepted a nonce that is not 12 octets".to_string());
            }
            return Ok(());
        }
        // open
        let mut buf = ct.clone();
        let opened = a.open_detached(&iv, &aad, &mut buf, &tag);
        judge(c, opened.is_ok(), None)?;
        if opened.is_ok() {
            expect_eq("plaintext", &buf, &msg)?;
        } else if buf != ct {
            return Err("open_detached modified the buffer on failure".to_string());
        }
        if c.res == Res::Valid {
            let mut buf = msg.clone();
            let mut t = [0u8; 16];
            a.seal_detached(&iv, &aad, &mut buf, &mut t)
                .map_err(|e| format!("seal failed: {e:?}"))?;
            expect_eq("ciphertext", &buf, &ct)?;
            expect_eq("tag", &t, &tag)?;
        }
        Ok(())
    });
}

#[test]
fn aes_gcm() {
    aead_run(GCM, 316, |k| match k.len() {
        16 => Aes128Gcm::new(k).ok().map(|a| Box::new(a) as Box<dyn Aead>),
        32 => Aes256Gcm::new(k).ok().map(|a| Box::new(a) as Box<dyn Aead>),
        _ => None,
    });
}

#[test]
fn chacha20_poly1305() {
    aead_run(CHACHA, 325, |k| {
        ChaCha20Poly1305::new(k)
            .ok()
            .map(|a| Box::new(a) as Box<dyn Aead>)
    });
}

// ----------------------------------------------------------------------------------------- AES-CBC (raw)

#[test]
fn aes_cbc_raw_blocks() {
    use tlskit::aes::Aes;
    use tlskit::cbc;
    each(data!("aes_cbc_pkcs5_test"), 216, |_, c| {
        let (key, iv, msg, ct) = (c.h("key"), c.h("iv"), c.h("msg"), c.h("ct"));
        let aes = Aes::new(&key).map_err(|e| format!("key: {e:?}"))?;
        let iv: [u8; 16] = iv
            .as_slice()
            .try_into()
            .map_err(|_| "iv length".to_string())?;
        // The cbc helper is raw CBC; PKCS#5 padding belongs to the caller (the crate's record layer uses the TLS
        // padding rules instead), so only the block-chaining part is judged here.
        let mut d = ct.clone();
        let r = cbc::decrypt_in_place(&aes, &iv, &mut d);
        // Every ciphertext in the file is a whole number of blocks (the invalid cases are bad PKCS#5 padding, not bad
        // lengths), so the helper's length check is not exercised here; `tests/aes.rs` and `tests/audit_aead.rs` hold it.
        r.map_err(|e| format!("decrypt: {e:?}"))?;
        if c.res == Res::Valid {
            let pad = usize::from(*d.last().ok_or("empty")?);
            if pad == 0 || pad > 16 || d.len() < pad {
                return Err("valid case with unusable PKCS#5 padding".to_string());
            }
            expect_eq("plaintext", &d[..d.len() - pad], &msg)?;
            let mut p = msg.clone();
            let n = 16 - msg.len() % 16;
            p.extend(std::iter::repeat_n(u8::try_from(n).unwrap(), n));
            cbc::encrypt_in_place(&aes, &iv, &mut p).map_err(|e| format!("encrypt: {e:?}"))?;
            expect_eq("ciphertext", &p, &ct)?;
        }
        Ok(())
    });
}

// ------------------------------------------------------------------------------------------------- HMAC

fn hmac_run<H: Hash>(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let (key, msg, tag) = (c.h("key"), c.h("msg"), c.h("tag"));
        let full = Hmac::<H>::mac(&key, &msg);
        let full = full.as_bytes();
        let tag_len = g.n("tagSize") / 8;
        // A truncated tag (RFC 2104 section 5) is a prefix of the full MAC; this crate compares the whole value.
        let prefix_ok = tag.len() <= full.len() && tag[..] == full[..tag.len()];
        judge(c, prefix_ok && tag.len() == tag_len, None)?;
        let mut h = Hmac::<H>::new(&key);
        h.update(&msg);
        let verified = h.verify(&tag);
        let want = prefix_ok && tag.len() == full.len();
        if verified != want {
            return Err(format!("verify() returned {verified}, expected {want}"));
        }
        Ok(())
    });
}

#[test]
fn hmac_sha1() {
    hmac_run::<Sha1>(data!("hmac_sha1_test"), 170);
}
#[test]
fn hmac_sha256() {
    hmac_run::<Sha256>(data!("hmac_sha256_test"), 174);
}
#[test]
fn hmac_sha384() {
    hmac_run::<Sha384>(data!("hmac_sha384_test"), 174);
}
#[test]
fn hmac_sha512() {
    hmac_run::<Sha512>(data!("hmac_sha512_test"), 174);
}

// ------------------------------------------------------------------------------------------------- HKDF

fn hkdf_run<H: Hash>(src: (&str, &str), expect: usize) {
    each(src, expect, |_, c| {
        let (ikm, salt, info, okm) = (c.h("ikm"), c.h("salt"), c.h("info"), c.h("okm"));
        let size = c.n("size");
        let prk = tlskit::hkdf::extract::<H>(&salt, &ikm);
        let mut out = vec![0u8; size];
        let r = tlskit::hkdf::expand::<H>(prk.as_bytes(), &info, &mut out);
        judge(c, r.is_ok(), None)?;
        if r.is_ok() {
            expect_eq("okm", &out, &okm)?;
        }
        Ok(())
    });
}

#[test]
fn hkdf_sha256() {
    hkdf_run::<Sha256>(data!("hkdf_sha256_test"), 86);
}
#[test]
fn hkdf_sha384() {
    hkdf_run::<Sha384>(data!("hkdf_sha384_test"), 83);
}
#[test]
fn hkdf_sha1() {
    hkdf_run::<Sha1>(data!("hkdf_sha1_test"), 87);
}
#[test]
fn hkdf_sha512() {
    hkdf_run::<Sha512>(data!("hkdf_sha512_test"), 83);
}

// ----------------------------------------------------------------------------------------------- X25519

/// Decision for every case, `acceptable` ones included: `x25519()` is the RFC 7748 function and returns the value the
/// reference computed for every input (twist points, small-order points, non-canonical encodings, which it reduces);
/// `diffie_hellman` refuses exactly the all-zero result.
#[test]
fn x25519_all_cases() {
    each(data!("x25519_test"), 518, |_, c| {
        let public: [u8; 32] = c.h("public").try_into().map_err(|_| "public length")?;
        let private: [u8; 32] = c.h("private").try_into().map_err(|_| "private length")?;
        let shared = c.h("shared");
        expect_eq("x25519()", &x25519::x25519(&private, &public), &shared)?;
        let zero = shared.iter().all(|&b| b == 0);
        if zero != c.has("ZeroSharedSecret") {
            return Err("flag ZeroSharedSecret disagrees with the shared value".to_string());
        }
        let sk = x25519::SecretKey::from_random_octets(private);
        match x25519::diffie_hellman(&sk, &public) {
            Ok(s) if !zero => expect_eq("diffie_hellman()", s.as_bytes(), &shared),
            Err(_) if zero => Ok(()),
            Ok(_) => Err("diffie_hellman accepted a zero shared secret".to_string()),
            Err(_) => Err("diffie_hellman refused a non-zero shared secret".to_string()),
        }
    });
}

// ----------------------------------------------------------------------------------------- ECDH (ecpoint)

fn left_pad(v: &[u8], n: usize) -> Vec<u8> {
    let mut o = vec![0u8; n.saturating_sub(v.len())];
    o.extend_from_slice(v);
    o
}

macro_rules! ecdh_case {
    ($curve:ident, $len:expr, $c:expr) => {{
        let c: &Case = $c;
        let public = c.h("public");
        // The converter stripped leading zero octets of the private scalar; restore the fixed width.
        let private = left_pad(&c.h("private"), $len);
        let shared = c.h("shared");
        let sk = $curve::SecretKey::from_bytes(&private);
        let parsed = $curve::PublicKey::from_sec1_uncompressed(&public);
        let out = match (&sk, &parsed) {
            (Ok(s), Ok(p)) => $curve::ecdh(s, p).ok(),
            _ => None,
        };
        // Policy for `acceptable` (a compressed point): refused, only the uncompressed form is parsed.
        judge(c, out.is_some(), Some(false))?;
        if let Some(o) = out {
            expect_eq("shared secret", o.as_bytes(), &shared)?;
        }
        if c.res == Res::Valid && sk.is_err() {
            return Err("valid private scalar refused".to_string());
        }
        Ok(())
    }};
}

#[test]
fn ecdh_p256_ecpoint() {
    each(data!("ecdh_secp256r1_ecpoint_test"), 171, |_, c| {
        ecdh_case!(p256, 32, c)
    });
}

#[test]
fn ecdh_p384_ecpoint() {
    each(data!("ecdh_secp384r1_ecpoint_test"), 210, |_, c| {
        ecdh_case!(p384, 48, c)
    });
}

// ------------------------------------------------------------------------------------------------ ECDSA

fn ecdsa_run(src: (&str, &str), expect: usize, p1363: bool) {
    each(src, expect, |g, c| {
        let key = g.h("key");
        let digest = match g.s("sha") {
            "sha256" => sha256(&c.h("msg")),
            "sha384" => sha384(&c.h("msg")),
            "sha512" => sha512(&c.h("msg")),
            s => return Err(format!("hash {s}")),
        };
        let sig = c.h("sig");
        // No `acceptable` ECDSA case exists in this snapshot (checked by the policy: none is allowed to appear).
        let ok = match g.s("curve") {
            "secp256r1" => {
                let k = p256::PublicKey::from_sec1_uncompressed(&key)
                    .map_err(|e| format!("group key refused: {e:?}"))?;
                if p1363 {
                    e256::verify(&k, &digest, &sig).is_ok()
                } else {
                    e256::verify_der(&k, &digest, &sig).is_ok()
                }
            }
            "secp384r1" => {
                let k = p384::PublicKey::from_sec1_uncompressed(&key)
                    .map_err(|e| format!("group key refused: {e:?}"))?;
                if p1363 {
                    e384::verify(&k, &digest, &sig).is_ok()
                } else {
                    e384::verify_der(&k, &digest, &sig).is_ok()
                }
            }
            s => return Err(format!("curve {s}")),
        };
        judge(c, ok, None)
    });
}

#[test]
fn ecdsa_p256_sha256_der() {
    ecdsa_run(data!("ecdsa_secp256r1_sha256_test"), 367, false);
}
#[test]
fn ecdsa_p256_sha256_p1363() {
    ecdsa_run(data!("ecdsa_secp256r1_sha256_p1363_test"), 141, true);
}
#[test]
fn ecdsa_p256_sha512_der() {
    ecdsa_run(data!("ecdsa_secp256r1_sha512_test"), 368, false);
}
#[test]
fn ecdsa_p384_sha384_der() {
    ecdsa_run(data!("ecdsa_secp384r1_sha384_test"), 363, false);
}
#[test]
fn ecdsa_p384_sha384_p1363() {
    ecdsa_run(data!("ecdsa_secp384r1_sha384_p1363_test"), 137, true);
}
#[test]
fn ecdsa_p384_sha256_der() {
    ecdsa_run(data!("ecdsa_secp384r1_sha256_test"), 363, false);
}
#[test]
fn ecdsa_p384_sha512_der() {
    ecdsa_run(data!("ecdsa_secp384r1_sha512_test"), 364, false);
}

// --------------------------------------------------------------------------------------------- RSA verify

fn alg_of(s: &str) -> HashAlg {
    match s {
        "sha1" => HashAlg::Sha1,
        "sha256" => HashAlg::Sha256,
        "sha384" => HashAlg::Sha384,
        "sha512" => HashAlg::Sha512,
        s => panic!("hash {s}"),
    }
}

fn digest_of(alg: HashAlg, msg: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => sha1(msg),
        HashAlg::Sha256 => sha256(msg),
        HashAlg::Sha384 => sha384(msg),
        HashAlg::Sha512 => sha512(msg),
    }
}

fn rsa_pkcs1_run(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key =
            RsaPublicKey::from_be_bytes(&g.h("n"), &g.h("e")).map_err(|e| format!("key: {e:?}"))?;
        let alg = alg_of(g.s("sha"));
        let d = digest_of(alg, &c.h("msg"));
        let ok = key.verify_pkcs1_v15(alg, &d, &c.h("sig")).is_ok();
        // Policy for `acceptable` (MissingNull, DigestInfo without the NULL): refused. The expected encoding is
        // rebuilt and compared in full, so a BER-style DigestInfo is not accepted.
        judge(c, ok, Some(false))
    });
}

#[test]
fn rsa_pkcs1_v15_2048_sha256() {
    rsa_pkcs1_run(data!("rsa_signature_2048_sha256_test"), 259);
}
#[test]
fn rsa_pkcs1_v15_3072_sha256() {
    rsa_pkcs1_run(data!("rsa_signature_3072_sha256_test"), 259);
}
#[test]
fn rsa_pkcs1_v15_2048_sha384() {
    rsa_pkcs1_run(data!("rsa_signature_2048_sha384_test"), 258);
}
#[test]
fn rsa_pkcs1_v15_2048_sha512() {
    rsa_pkcs1_run(data!("rsa_signature_2048_sha512_test"), 259);
}
#[test]
fn rsa_pkcs1_v15_4096_sha256() {
    rsa_pkcs1_run(data!("rsa_signature_4096_sha256_test"), 258);
}

fn rsa_pss_run(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key =
            RsaPublicKey::from_be_bytes(&g.h("n"), &g.h("e")).map_err(|e| format!("key: {e:?}"))?;
        let alg = alg_of(g.s("sha"));
        let mgf = alg_of(g.s("mgfSha"));
        let d = digest_of(alg, &c.h("msg"));
        let ok = key
            .verify_pss(&TestHasher, alg, mgf, g.n("sLen"), &d, &c.h("sig"))
            .is_ok();
        judge(c, ok, None)
    });
}

#[test]
fn rsa_pss_2048_sha1_mgf1_20() {
    rsa_pss_run(data!("rsa_pss_2048_sha1_mgf1_20_test"), 88);
}
#[test]
fn rsa_pss_2048_sha256_mgf1_0() {
    rsa_pss_run(data!("rsa_pss_2048_sha256_mgf1_0_test"), 103);
}
#[test]
fn rsa_pss_2048_sha256_mgf1_32() {
    rsa_pss_run(data!("rsa_pss_2048_sha256_mgf1_32_test"), 108);
}
#[test]
fn rsa_pss_2048_sha256_mgf1sha1_20() {
    rsa_pss_run(data!("rsa_pss_2048_sha256_mgf1sha1_20_test"), 108);
}
#[test]
fn rsa_pss_2048_sha384_mgf1_48() {
    rsa_pss_run(data!("rsa_pss_2048_sha384_mgf1_48_test"), 141);
}
#[test]
fn rsa_pss_3072_sha256_mgf1_32() {
    rsa_pss_run(data!("rsa_pss_3072_sha256_mgf1_32_test"), 108);
}
#[test]
fn rsa_pss_4096_sha256_mgf1_32() {
    rsa_pss_run(data!("rsa_pss_4096_sha256_mgf1_32_test"), 108);
}
#[test]
fn rsa_pss_4096_sha512_mgf1_64() {
    rsa_pss_run(data!("rsa_pss_4096_sha512_mgf1_64_test"), 179);
}
#[test]
fn rsa_pss_misc() {
    rsa_pss_run(data!("rsa_pss_misc_test"), 96);
}

// ------------------------------------------------------------------------------------- RSAES-PKCS1-v1_5

#[test]
fn rsa_pkcs1_v15_decrypt_2048() {
    rsa_decrypt_run(data!("rsa_pkcs1_2048_test"), 67);
}

#[test]
fn rsa_pkcs1_v15_decrypt_3072() {
    rsa_decrypt_run(data!("rsa_pkcs1_3072_test"), 67);
}

fn rsa_decrypt_run(src: (&str, &str), expect: usize) {
    each(src, expect, |g, c| {
        let key = RsaPrivateKey::from_be_bytes(&g.h("n"), &g.h("e"), &g.h("d"))
            .map_err(|e| format!("key: {e:?}"))?;
        let (msg, ct) = (c.h("msg"), c.h("ct"));
        let r = key.decrypt_pkcs1_v15(&ct);
        judge(c, r.is_ok(), None)?;
        if let Ok(m) = &r {
            expect_eq("message", m, &msg)?;
        }
        // The fixed-length form (the one the TLS 1.2 engine must use) returns the message for a valid block of the
        // expected length, and the fallback for everything else.
        let fallback = vec![0xa5u8; msg.len().max(1)];
        let f = key.decrypt_pkcs1_v15_fixed(&ct, &fallback);
        if c.res == Res::Valid && !msg.is_empty() {
            expect_eq("fixed(valid)", &f, &msg)?;
        }
        if c.res == Res::Invalid {
            let fb = vec![0x5au8; 16];
            let f = key.decrypt_pkcs1_v15_fixed(&ct, &fb);
            expect_eq("fixed(invalid) is the fallback", &f, &fb)?;
        }
        Ok(())
    });
}
