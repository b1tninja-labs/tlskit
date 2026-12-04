//! Test-only helpers: hex, SHA-256/384 and HMAC (for the RFC 6979 vectors), and a deliberately slow
//! from-the-definition big-integer and affine-curve reference. Nothing here is used by the library.
#![allow(
    dead_code,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation
)]
// Same justification as the test crates that include this module.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    unknown_lints,
    clippy::manual_is_multiple_of,
    clippy::precedence
)]

use std::cmp::Ordering;

pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex length");
    digits
        .chunks(2)
        .map(|p| {
            let h = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
            h(p[0]) << 4 | h(p[1])
        })
        .collect()
}

pub fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 octets")
}

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

// ---------------------------------------------------------------- SHA-2 and HMAC

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> Vec<u8> {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    h.iter().flat_map(|x| x.to_be_bytes()).collect()
}

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-384 (SHA-512 compression, different IV, truncated to 48 octets).
pub fn sha384(data: &[u8]) -> Vec<u8> {
    let mut h: [u64; 8] = [
        0xcbbb9d5dc1059ed8,
        0x629a292a367cd507,
        0x9159015a3070dd17,
        0x152fecd8f70e5939,
        0x67332667ffc00b31,
        0x8eb44a8768581511,
        0xdb0c2e0d64f98fa7,
        0x47b5481dbefa4fa4,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 128 != 112 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u128) * 8).to_be_bytes());
    for block in msg.chunks(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..80 {
            let s1 = v[4].rotate_right(14) ^ v[4].rotate_right(18) ^ v[4].rotate_right(41);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(28) ^ v[0].rotate_right(34) ^ v[0].rotate_right(39);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    h.iter().flat_map(|x| x.to_be_bytes()).take(48).collect()
}

pub struct HmacSha {
    pub bits: u32,
}

impl HmacSha {
    fn hash(&self, d: &[u8]) -> Vec<u8> {
        if self.bits == 256 {
            sha256(d)
        } else {
            sha384(d)
        }
    }
}

impl tlskit::ecdsa::Hmac for HmacSha {
    fn output_len(&self) -> usize {
        (self.bits / 8) as usize
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let block = if self.bits == 256 { 64 } else { 128 };
        let mut k = if key.len() > block {
            self.hash(key)
        } else {
            key.to_vec()
        };
        k.resize(block, 0);
        let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        for p in parts {
            inner.extend_from_slice(p);
        }
        let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        outer.extend_from_slice(&self.hash(&inner));
        self.hash(&outer)
    }
}

// ---------------------------------------------------------------- slow big-integer reference

/// 448-bit little-endian integer, 14 x u32 limbs: enough for P-384 with room for one doubling.
pub type B = [u32; 14];

pub fn b_from_be(bytes: &[u8]) -> B {
    let mut out = [0u32; 14];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 4] |= u32::from(*b) << (8 * (i % 4));
    }
    out
}

pub fn b_to_be(x: &B, len: usize) -> Vec<u8> {
    (0..len)
        .rev()
        .map(|i| (x[i / 4] >> (8 * (i % 4))) as u8)
        .collect()
}

pub fn b_hex(s: &str) -> B {
    b_from_be(&hex(s))
}

pub fn cmp(a: &B, b: &B) -> Ordering {
    for i in (0..14).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

pub fn is_zero(a: &B) -> bool {
    a.iter().all(|x| *x == 0)
}

pub fn add(a: &B, b: &B) -> B {
    let mut out = [0u32; 14];
    let mut c = 0u64;
    for i in 0..14 {
        let t = u64::from(a[i]) + u64::from(b[i]) + c;
        out[i] = t as u32;
        c = t >> 32;
    }
    assert_eq!(c, 0, "reference overflow");
    out
}

pub fn sub(a: &B, b: &B) -> B {
    let mut out = [0u32; 14];
    let mut br = 0i64;
    for i in 0..14 {
        let mut t = i64::from(a[i]) - i64::from(b[i]) - br;
        br = 0;
        if t < 0 {
            t += 1 << 32;
            br = 1;
        }
        out[i] = t as u32;
    }
    assert_eq!(br, 0, "reference underflow");
    out
}

pub fn shr1(a: &B) -> B {
    let mut out = [0u32; 14];
    for i in 0..14 {
        out[i] = a[i] >> 1 | if i + 1 < 14 { a[i + 1] << 31 } else { 0 };
    }
    out
}

pub fn bit(a: &B, i: usize) -> bool {
    (a[i / 32] >> (i % 32)) & 1 == 1
}

pub fn addmod(a: &B, b: &B, m: &B) -> B {
    let s = add(a, b);
    if cmp(&s, m) != Ordering::Less {
        sub(&s, m)
    } else {
        s
    }
}

pub fn submod(a: &B, b: &B, m: &B) -> B {
    if cmp(a, b) == Ordering::Less {
        sub(&add(a, m), b)
    } else {
        sub(a, b)
    }
}

/// Schoolbook shift-and-add multiplication modulo `m`: a deliberately different algorithm from the library's.
pub fn mulmod(a: &B, b: &B, m: &B) -> B {
    let mut r = [0u32; 14];
    for i in (0..448).rev() {
        r = addmod(&r, &r, m);
        if bit(b, i) {
            r = addmod(&r, a, m);
        }
    }
    r
}

pub fn invmod(a: &B, m: &B) -> B {
    let one = {
        let mut o = [0u32; 14];
        o[0] = 1;
        o
    };
    let halve = |x: &B| {
        if x[0] & 1 == 0 {
            shr1(x)
        } else {
            shr1(&add(x, m))
        }
    };
    let (mut u, mut v) = (*a, *m);
    let (mut x1, mut x2) = (one, [0u32; 14]);
    while u != one && v != one {
        while u[0] & 1 == 0 {
            u = shr1(&u);
            x1 = halve(&x1);
        }
        while v[0] & 1 == 0 {
            v = shr1(&v);
            x2 = halve(&x2);
        }
        if cmp(&u, &v) != Ordering::Less {
            u = sub(&u, &v);
            x1 = submod(&x1, &x2, m);
        } else {
            v = sub(&v, &u);
            x2 = submod(&x2, &x1, m);
        }
    }
    if u == one { x1 } else { x2 }
}

pub struct Ec {
    pub p: B,
    pub n: B,
    pub b: B,
    pub g: (B, B),
    pub len: usize,
}

pub type Pt = Option<(B, B)>;

pub fn p256() -> Ec {
    Ec {
        p: b_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        n: b_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
        b: b_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        g: (
            b_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            b_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        ),
        len: 32,
    }
}

pub fn p384() -> Ec {
    Ec {
        p: b_hex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        ),
        n: b_hex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        ),
        b: b_hex(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        ),
        g: (
            b_hex(
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            ),
            b_hex(
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            ),
        ),
        len: 48,
    }
}

impl Ec {
    /// Textbook affine chord-and-tangent addition with `a = -3`.
    pub fn add_pt(&self, p: &Pt, q: &Pt) -> Pt {
        let (Some((x1, y1)), Some((x2, y2))) = (p, q) else {
            return p.or(*q);
        };
        let m = &self.p;
        let lambda = if x1 == x2 {
            if addmod(y1, y2, m).iter().all(|l| *l == 0) {
                return None;
            }
            let three = {
                let mut t = [0u32; 14];
                t[0] = 3;
                t
            };
            let two = {
                let mut t = [0u32; 14];
                t[0] = 2;
                t
            };
            let x1sq = mulmod(x1, x1, m);
            let num = submod(
                &mulmod(&three, &x1sq, m),
                &mulmod(&three, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], m),
                m,
            );
            mulmod(&num, &invmod(&mulmod(&two, y1, m), m), m)
        } else {
            mulmod(&submod(y2, y1, m), &invmod(&submod(x2, x1, m), m), m)
        };
        let x3 = submod(&submod(&mulmod(&lambda, &lambda, m), x1, m), x2, m);
        let y3 = submod(&mulmod(&lambda, &submod(x1, &x3, m), m), y1, m);
        Some((x3, y3))
    }

    pub fn mul_pt(&self, k: &B, p: &Pt) -> Pt {
        let mut acc: Pt = None;
        for i in (0..448).rev() {
            acc = self.add_pt(&acc, &acc);
            if bit(k, i) {
                acc = self.add_pt(&acc, p);
            }
        }
        acc
    }

    pub fn g(&self) -> Pt {
        Some(self.g)
    }

    pub fn on_curve(&self, x: &B, y: &B) -> bool {
        let m = &self.p;
        let lhs = mulmod(y, y, m);
        let x3 = mulmod(&mulmod(x, x, m), x, m);
        let mut three = [0u32; 14];
        three[0] = 3;
        let rhs = addmod(&submod(&x3, &mulmod(&three, x, m), m), &self.b, m);
        lhs == rhs
    }

    pub fn encode(&self, p: &Pt) -> Vec<u8> {
        let (x, y) = p.expect("not the identity");
        let mut v = vec![4];
        v.extend(b_to_be(&x, self.len));
        v.extend(b_to_be(&y, self.len));
        v
    }

    /// ECDSA verification straight from FIPS 186-5 6.4.2, over the slow arithmetic.
    pub fn verify(&self, q: &Pt, digest: &[u8], r: &B, s: &B) -> bool {
        let n = &self.n;
        if is_zero(r) || is_zero(s) || cmp(r, n) != Ordering::Less || cmp(s, n) != Ordering::Less {
            return false;
        }
        let d = if digest.len() > self.len {
            &digest[..self.len]
        } else {
            digest
        };
        let mut e = b_from_be(d);
        if cmp(&e, n) != Ordering::Less {
            e = sub(&e, n);
        }
        let w = invmod(s, n);
        let u1 = mulmod(&e, &w, n);
        let u2 = mulmod(r, &w, n);
        let pt = self.add_pt(&self.mul_pt(&u1, &self.g()), &self.mul_pt(&u2, q));
        match pt {
            None => false,
            Some((x, _)) => {
                let xr = if cmp(&x, n) != Ordering::Less {
                    sub(&x, n)
                } else {
                    x
                };
                xr == *r
            }
        }
    }
}

/// Reference X25519: the RFC 7748 ladder (the one published procedure) over the slow arithmetic mod 2^255 - 19.
pub fn x25519_ref(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let p = {
        let mut be = vec![0x7f];
        be.extend(std::iter::repeat_n(0xff, 30));
        be.push(0xed);
        b_from_be(&be)
    };
    let mut kc = *k;
    kc[0] &= 248;
    kc[31] &= 127;
    kc[31] |= 64;
    let mut ub = *u;
    ub[31] &= 127;
    let mut ube = ub;
    ube.reverse();
    let mut x1 = b_from_be(&ube);
    while cmp(&x1, &p) != Ordering::Less {
        x1 = sub(&x1, &p);
    }
    let small = |v: u32| {
        let mut t = [0u32; 14];
        t[0] = v;
        t
    };
    let (mut x2, mut z2, mut x3, mut z3) = (small(1), small(0), x1, small(1));
    let a24 = small(121_665);
    let mut swap = false;
    for t in (0..255).rev() {
        let kt = (kc[t / 8] >> (t % 8)) & 1 == 1;
        if swap != kt {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;
        let a = addmod(&x2, &z2, &p);
        let aa = mulmod(&a, &a, &p);
        let b = submod(&x2, &z2, &p);
        let bb = mulmod(&b, &b, &p);
        let e = submod(&aa, &bb, &p);
        let c = addmod(&x3, &z3, &p);
        let d = submod(&x3, &z3, &p);
        let da = mulmod(&d, &a, &p);
        let cb = mulmod(&c, &b, &p);
        let s = addmod(&da, &cb, &p);
        x3 = mulmod(&s, &s, &p);
        let df = submod(&da, &cb, &p);
        z3 = mulmod(&x1, &mulmod(&df, &df, &p), &p);
        x2 = mulmod(&aa, &bb, &p);
        z2 = mulmod(&e, &addmod(&aa, &mulmod(&a24, &e, &p), &p), &p);
    }
    if swap {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }
    let out = if is_zero(&z2) {
        [0u32; 14]
    } else {
        mulmod(&x2, &invmod(&z2, &p), &p)
    };
    let mut be = b_to_be(&out, 32);
    be.reverse();
    be.try_into().unwrap()
}

/// `a ^ e mod m` by square-and-multiply over the slow arithmetic; `e` is public here.
pub fn powmod(a: &B, e: &B, m: &B) -> B {
    let mut one = [0u32; 14];
    one[0] = 1;
    let mut r = one;
    for i in (0..448).rev() {
        r = mulmod(&r, &r, m);
        if bit(e, i) {
            r = mulmod(&r, a, m);
        }
    }
    r
}

impl Ec {
    /// The smallest `x >= 1` with a point on the curve, and one of its `y`. Both primes are 3 mod 4, so a square
    /// root is `rhs^((p+1)/4)`.
    pub fn small_x_point(&self) -> (B, B) {
        let m = &self.p;
        let mut one = [0u32; 14];
        one[0] = 1;
        let e = shr1(&shr1(&add(m, &one)));
        for xv in 1..500u32 {
            let mut x = [0u32; 14];
            x[0] = xv;
            let mut three = [0u32; 14];
            three[0] = 3;
            let rhs = addmod(
                &submod(
                    &mulmod(&mulmod(&x, &x, m), &x, m),
                    &mulmod(&three, &x, m),
                    m,
                ),
                &self.b,
                m,
            );
            let y = powmod(&rhs, &e, m);
            if mulmod(&y, &y, m) == rhs {
                return (x, y);
            }
        }
        panic!("no small x found");
    }
}
