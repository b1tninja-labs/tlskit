//! Unsigned big integers for RSA and, later, elliptic-curve support.
//!
//! [`Uint`] is a little-endian vector of 64-bit limbs with no most-significant zero limb. Every
//! operation that can grow a number returns [`Result`] instead of panicking, and refuses results
//! beyond [`WORK_BITS`]. Numbers read from the wire are refused beyond [`MAX_BITS`].
//!
//! # Timing
//!
//! Stated plainly, because "constant time" is easy to overclaim:
//!
//! * [`Uint::mod_exp_secret`] is built to avoid secret-dependent branches and secret-dependent
//!   memory addresses: fixed 4-bit windows over a trip count fixed by the *modulus* width, a table
//!   select that reads and masks all 16 entries (so no address depends on a secret digit, though the
//!   whole table is touched on every window), and a branch-free final subtraction in every Montgomery
//!   product. It has not
//!   been audited or measured on any hardware, the compiler is free to undo it, and the
//!   `u128` multiply used for limb products is not guaranteed constant time on every target.
//!   There is no base blinding (this crate has no randomness source).
//! * Everything else (`add`, `sub`, `mul`, `divrem`, `mod_inverse`, [`Uint::mod_exp`], comparison,
//!   `Ord`, `PartialEq`) is variable time and must only be given public values. `mod_inverse` and
//!   `divrem` in particular branch on their operands.
//! * The *length* of a number is never hidden: limb vectors are trimmed, and
//!   [`Uint::to_be_bytes`] reveals the bit length of the value.
//!
//! [`Uint`] zeroes its limbs on drop on a best-effort basis (`Vec` growth and moves may leave
//! copies behind); its `Debug` shows only the bit length.

use crate::error::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

/// The largest number accepted from outside, in bits.
pub const MAX_BITS: usize = 16384;

/// The largest result any arithmetic operation will produce, in bits.
pub const WORK_BITS: usize = 2 * MAX_BITS;

const LIMB_BITS: usize = 64;

/// The low 64 bits of a double limb.
#[allow(clippy::cast_possible_truncation)] // truncation is the point
const fn lo(x: u128) -> u64 {
    x as u64
}

/// The high 64 bits of a double limb.
const fn hi(x: u128) -> u64 {
    lo(x >> 64)
}

/// An unsigned big integer.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Uint {
    limbs: Vec<u64>,
}

impl fmt::Debug for Uint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uint(<{} bits>)", self.bits())
    }
}

impl Drop for Uint {
    fn drop(&mut self) {
        self.limbs.fill(0);
        core::hint::black_box(&self.limbs);
    }
}

impl PartialOrd for Uint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Uint {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.limbs, &other.limbs)
    }
}

/// Compare two trimmed limb slices.
fn cmp_limbs(a: &[u64], b: &[u64]) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn trim(v: &mut Vec<u64>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

impl Uint {
    /// Zero.
    #[must_use]
    pub const fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    /// One.
    #[must_use]
    pub fn one() -> Self {
        Self::from_u64(1)
    }

    /// A small value.
    #[must_use]
    pub fn from_u64(v: u64) -> Self {
        let mut limbs = Vec::new();
        if v != 0 {
            limbs.push(v);
        }
        Self { limbs }
    }

    /// Build from limbs (little endian), trimming and applying the working-size limit.
    fn from_limbs(mut limbs: Vec<u64>) -> Result<Self> {
        trim(&mut limbs);
        let n = Self { limbs };
        if n.bits() > WORK_BITS {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        Ok(n)
    }

    /// Read a big-endian unsigned integer. Leading zero octets are ignored (so a DER INTEGER with
    /// its sign octet can be passed as is). More than [`MAX_BITS`] significant bits is
    /// [`Error::TooLong`].
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the value has more than [`MAX_BITS`] bits.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self> {
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        let bytes = &bytes[skip..];
        if bytes.len() > MAX_BITS / 8 {
            return Err(Error::TooLong("integer exceeds the maximum accepted size"));
        }
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        for chunk in bytes.rchunks(8) {
            let mut v = 0u64;
            for &b in chunk {
                v = (v << 8) | u64::from(b);
            }
            limbs.push(v);
        }
        trim(&mut limbs);
        Ok(Self { limbs })
    }

    /// The minimal big-endian encoding; zero is the empty string.
    #[must_use]
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let len = self.bits().div_ceil(8);
        self.encode(len)
    }

    /// Big-endian, left-padded with zeros to exactly `len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the value does not fit.
    pub fn to_be_bytes_padded(&self, len: usize) -> Result<Vec<u8>> {
        if self.bits().div_ceil(8) > len {
            return Err(Error::Invalid("integer does not fit the requested length"));
        }
        Ok(self.encode(len))
    }

    fn encode(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            let limb = self.limbs.get(i / 8).copied().unwrap_or(0);
            *byte = limb.to_le_bytes()[i % 8];
        }
        out
    }

    /// The number of significant bits (zero has none).
    #[must_use]
    pub fn bits(&self) -> usize {
        self.limbs.last().map_or(0, |&top| {
            self.limbs.len() * LIMB_BITS - top.leading_zeros() as usize
        })
    }

    /// Is this zero?
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Is this one?
    #[must_use]
    pub fn is_one(&self) -> bool {
        self.limbs == [1]
    }

    /// Is the low bit set?
    #[must_use]
    pub fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|l| l & 1 == 1)
    }

    /// Bit `i`, counting from the least significant; bits past the top are zero.
    #[must_use]
    pub fn bit(&self, i: usize) -> bool {
        self.limbs
            .get(i / LIMB_BITS)
            .is_some_and(|l| (l >> (i % LIMB_BITS)) & 1 == 1)
    }

    /// `self + other`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`WORK_BITS`].
    pub fn add(&self, other: &Self) -> Result<Self> {
        let (a, b) = if self.limbs.len() >= other.limbs.len() {
            (&self.limbs, &other.limbs)
        } else {
            (&other.limbs, &self.limbs)
        };
        let mut out = Vec::with_capacity(a.len() + 1);
        let mut carry = false;
        for (i, &x) in a.iter().enumerate() {
            let y = b.get(i).copied().unwrap_or(0);
            let (s1, c1) = x.overflowing_add(y);
            let (s2, c2) = s1.overflowing_add(u64::from(carry));
            out.push(s2);
            carry = c1 | c2;
        }
        if carry {
            out.push(1);
        }
        Self::from_limbs(out)
    }

    /// `self - other`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `other > self`.
    pub fn sub(&self, other: &Self) -> Result<Self> {
        if self < other {
            return Err(Error::Invalid("subtraction would be negative"));
        }
        let mut out = self.limbs.clone();
        sub_in_place(&mut out, &other.limbs);
        Self::from_limbs(out)
    }

    /// `self * other`, schoolbook.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the product could exceed [`WORK_BITS`].
    pub fn mul(&self, other: &Self) -> Result<Self> {
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero());
        }
        let (al, bl) = (self.limbs.len(), other.limbs.len());
        // The product has at least `a + b - 1` bits; refuse before allocating if that is too many.
        if self.bits() + other.bits() > WORK_BITS + 1 {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        let mut out = vec![0u64; al + bl];
        for (i, &x) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &y) in other.limbs.iter().enumerate() {
                let t = u128::from(out[i + j]) + u128::from(x) * u128::from(y) + u128::from(carry);
                out[i + j] = lo(t);
                carry = hi(t);
            }
            out[i + bl] = carry;
        }
        Self::from_limbs(out)
    }

    /// `self << n`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`WORK_BITS`].
    pub fn shl(&self, n: usize) -> Result<Self> {
        if self.is_zero() {
            return Ok(Self::zero());
        }
        if self.bits().saturating_add(n) > WORK_BITS {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        let (limb_shift, bit_shift) = (n / LIMB_BITS, n % LIMB_BITS);
        let mut out = vec![0u64; limb_shift];
        let mut carry = 0u64;
        for &x in &self.limbs {
            if bit_shift == 0 {
                out.push(x);
            } else {
                out.push((x << bit_shift) | carry);
                carry = x >> (LIMB_BITS - bit_shift);
            }
        }
        if carry != 0 {
            out.push(carry);
        }
        Self::from_limbs(out)
    }

    /// `self >> n`.
    #[must_use]
    pub fn shr(&self, n: usize) -> Self {
        let (limb_shift, bit_shift) = (n / LIMB_BITS, n % LIMB_BITS);
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let src = &self.limbs[limb_shift..];
        let mut out = Vec::with_capacity(src.len());
        for (i, &x) in src.iter().enumerate() {
            if bit_shift == 0 {
                out.push(x);
            } else {
                let next = src.get(i + 1).copied().unwrap_or(0);
                out.push((x >> bit_shift) | (next << (LIMB_BITS - bit_shift)));
            }
        }
        trim(&mut out);
        Self { limbs: out }
    }

    /// Quotient and remainder by binary long division. Variable time, `O(bits * limbs)`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] on division by zero.
    pub fn divrem(&self, d: &Self) -> Result<(Self, Self)> {
        if d.is_zero() {
            return Err(Error::Invalid("division by zero"));
        }
        if self < d {
            return Ok((Self::zero(), self.clone()));
        }
        let dl = d.limbs.len();
        let mut r = vec![0u64; dl + 1];
        let mut q = vec![0u64; self.limbs.len()];
        for i in (0..self.bits()).rev() {
            let mut carry = u64::from(self.bit(i));
            for x in &mut r {
                let next = *x >> 63;
                *x = (*x << 1) | carry;
                carry = next;
            }
            if ge_wide(&r, &d.limbs) {
                sub_in_place(&mut r, &d.limbs);
                q[i / LIMB_BITS] |= 1 << (i % LIMB_BITS);
            }
        }
        Ok((Self::from_limbs(q)?, Self::from_limbs(r)?))
    }

    /// `self mod m`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `m` is zero.
    pub fn rem(&self, m: &Self) -> Result<Self> {
        self.divrem(m).map(|(_, r)| r)
    }

    /// `self * other mod m`. Variable time.
    ///
    /// # Errors
    ///
    /// As [`Uint::mul`] and [`Uint::rem`].
    pub fn mod_mul(&self, other: &Self, m: &Self) -> Result<Self> {
        self.mul(other)?.rem(m)
    }

    /// The inverse of `self` modulo `m` (`m > 1`), by the extended Euclidean algorithm. Variable
    /// time: use it only on public values or where timing is not a concern (key generation in
    /// tests, curve parameters).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `m <= 1` or `self` is not invertible modulo `m`.
    pub fn mod_inverse(&self, m: &Self) -> Result<Self> {
        if m.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        let mut r0 = m.clone();
        let mut r1 = self.rem(m)?;
        let mut t0 = Self::zero();
        let mut t1 = Self::one();
        while !r1.is_zero() {
            let (q, r) = r0.divrem(&r1)?;
            let qt = q.mod_mul(&t1, m)?;
            // t0 - q*t1 (mod m)
            let t2 = if t0 >= qt {
                t0.sub(&qt)?
            } else {
                t0.add(m)?.sub(&qt)?
            };
            r0 = r1;
            r1 = r;
            t0 = t1;
            t1 = t2;
        }
        if r0.is_one() {
            Ok(t0)
        } else {
            Err(Error::Invalid("value is not invertible"))
        }
    }

    /// `self ^ exp mod m` for an odd modulus `m > 1`. **Variable time** in `exp` (and everything else):
    /// this is the path for a **public** exponent such as 65537, where it costs about `bits(exp)` Montgomery
    /// squarings and one multiplication per set bit plus a few setup products, with no allocation per
    /// product. Exponents wider than 32 bits use 4-bit windows and skip zero digits.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even modulus; [`Error::Invalid`] for `m <= 1`.
    pub fn mod_exp(&self, exp: &Self, m: &Self) -> Result<Self> {
        let mont = Mont::new(m)?;
        let k = mont.k;
        let mut scratch = vec![0u64; 3 * k + 2];
        let base = mont.to_mont(&self.rem(m)?, &mut scratch);
        let mut acc = mont.one.clone();
        let mut tmp = vec![0u64; k];
        if exp.bits() <= 32 {
            for i in (0..exp.bits()).rev() {
                mont.sqr(&acc, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
                if exp.bit(i) {
                    mont.mul(&acc, &base, &mut tmp, &mut scratch);
                    core::mem::swap(&mut acc, &mut tmp);
                }
            }
        } else {
            let table = mont.window_table(&base, &mut scratch);
            for w in (0..exp.bits().div_ceil(WINDOW)).rev() {
                for _ in 0..WINDOW {
                    mont.sqr(&acc, &mut tmp, &mut scratch);
                    core::mem::swap(&mut acc, &mut tmp);
                }
                let digit = (0..WINDOW).fold(0usize, |d, b| {
                    d | (usize::from(exp.bit(w * WINDOW + b)) << b)
                });
                if digit != 0 {
                    mont.mul(
                        &acc,
                        &table[digit * k..(digit + 1) * k],
                        &mut tmp,
                        &mut scratch,
                    );
                    core::mem::swap(&mut acc, &mut tmp);
                }
            }
        }
        mont.finish(&acc, &mut scratch)
    }

    /// `self ^ exp mod m` for an odd modulus `m > 1` with a **secret** exponent: fixed 4-bit windows with a
    /// trip count fixed by the width of `m`. Each window is four Montgomery squarings, one constant-time
    /// table select that reads and masks all 16 entries (no secret-indexed address, no secret branch) and one
    /// Montgomery multiplication; a zero digit multiplies by one, so every window does the same work. See
    /// the module documentation for what this does and does not promise.
    ///
    /// `self` must already be reduced (`self < m`) and `exp` must have at most as many bits as
    /// `m`; neither is reduced here, because reducing a secret would branch on it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even modulus; [`Error::Invalid`] for `m <= 1`, an unreduced
    /// base or an over-long exponent.
    pub fn mod_exp_secret(&self, exp: &Self, m: &Self) -> Result<Self> {
        let mont = Mont::new(m)?;
        if self >= m {
            return Err(Error::Invalid("base is not reduced"));
        }
        let nbits = m.bits();
        if exp.bits() > nbits {
            return Err(Error::Invalid("exponent longer than the modulus"));
        }
        let k = mont.k;
        let mut e = exp.limbs.clone();
        e.resize(k, 0);
        let mut scratch = vec![0u64; 3 * k + 2];
        let base = mont.to_mont(self, &mut scratch);
        let mut table = mont.window_table(&base, &mut scratch);
        let digit = |w: usize| (e[(w * WINDOW) / LIMB_BITS] >> ((w * WINDOW) % LIMB_BITS)) & 0xf;
        let top = nbits.div_ceil(WINDOW) - 1;
        let mut sel = vec![0u64; k];
        let mut acc = vec![0u64; k];
        let mut tmp = vec![0u64; k];
        ct_select(&table, digit(top), &mut acc);
        for w in (0..top).rev() {
            for _ in 0..WINDOW {
                mont.sqr(&acc, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
            ct_select(&table, digit(w), &mut sel);
            mont.mul(&acc, &sel, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
        }
        let out = mont.finish(&acc, &mut scratch);
        for v in [
            &mut e,
            &mut table,
            &mut sel,
            &mut acc,
            &mut tmp,
            &mut scratch,
        ] {
            v.fill(0);
        }
        core::hint::black_box((&e, &table, &sel, &acc, &tmp, &scratch));
        out
    }
}

/// Window width in bits of the exponentiation routines.
const WINDOW: usize = 4;

/// Writes entry `digit` of the flat 16-entry `table` into `out`, reading every entry and combining them with
/// masks: the addresses touched do not depend on `digit`, and nothing branches on it.
fn ct_select(table: &[u64], digit: u64, out: &mut [u64]) {
    let k = out.len();
    out.fill(0);
    for (i, entry) in (0u64..16).zip(table.chunks_exact(k)) {
        // 1 when `digit == i`; both are below 16, so `(digit ^ i) - 1` only wraps when they are equal.
        let mask = ((digit ^ i).wrapping_sub(1) >> 63).wrapping_neg();
        let mask = core::hint::black_box(mask);
        for (o, &t) in out.iter_mut().zip(entry) {
            *o |= t & mask;
        }
    }
}

/// Is the (dl+1)-limb `r` at least the dl-limb `d`?
fn ge_wide(r: &[u64], d: &[u64]) -> bool {
    let dl = d.len();
    if r[dl] != 0 {
        return true;
    }
    for i in (0..dl).rev() {
        if r[i] != d[i] {
            return r[i] > d[i];
        }
    }
    true
}

/// `a -= b` in place, where `a >= b` numerically and `a.len() >= b.len()`.
fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = false;
    for (i, x) in a.iter_mut().enumerate() {
        let y = b.get(i).copied().unwrap_or(0);
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        *x = d2;
        borrow = b1 | b2;
    }
}

/// Montgomery arithmetic modulo an odd `n`, with `R = 2^(64 k)`.
struct Mont {
    n: Vec<u64>,
    k: usize,
    /// `-n^{-1} mod 2^64`.
    n0inv: u64,
    /// `R^2 mod n`.
    rr: Vec<u64>,
    /// `R mod n`, that is, one in the Montgomery domain.
    one: Vec<u64>,
}

impl Mont {
    fn new(m: &Uint) -> Result<Self> {
        if m.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        if !m.is_odd() {
            return Err(Error::Unsupported("even modulus"));
        }
        let n = m.limbs.clone();
        let k = n.len();
        let mut inv = n[0];
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
        }
        let n0inv = inv.wrapping_neg();
        // `R mod n` and `2^64 R mod n` by doubling from `2^(bits - 1)`, which is below `n`: at most
        // `64 k + 64` doublings of a `k`-limb number, instead of the `2 * 64 k` of starting from one.
        let nbits = m.bits();
        let mut x = vec![0u64; k + 1];
        x[(nbits - 1) / LIMB_BITS] = 1 << ((nbits - 1) % LIMB_BITS);
        let double_mod = |x: &mut Vec<u64>| {
            let mut carry = 0u64;
            for l in x.iter_mut() {
                let next = *l >> 63;
                *l = (*l << 1) | carry;
                carry = next;
            }
            if ge_wide(x, &n) {
                sub_in_place(x, &n);
            }
        };
        for _ in 0..k * LIMB_BITS - (nbits - 1) {
            double_mod(&mut x);
        }
        let one = x[..k].to_vec();
        for _ in 0..LIMB_BITS {
            double_mod(&mut x);
        }
        let two64 = x[..k].to_vec();
        let mut mont = Self {
            n,
            k,
            n0inv,
            rr: Vec::new(),
            one,
        };
        // `R^2 mod n` is the Montgomery form of `(2^64)^k = R`: raise the Montgomery form of `2^64` to the
        // power `k` by square-and-multiply, `O(log k)` products. The modulus is public.
        let mut scratch = vec![0u64; 3 * k + 2];
        let mut acc = two64.clone();
        let mut tmp = vec![0u64; k];
        for i in (0..usize::BITS - k.leading_zeros() - 1).rev() {
            mont.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if (k >> i) & 1 == 1 {
                mont.mul(&acc, &two64, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        mont.rr = acc;
        Ok(mont)
    }

    #[allow(clippy::many_single_char_names)] // the CIOS algorithm's own notation
    /// Montgomery product `a * b / R mod n` (CIOS), with a branch-free final subtraction. `a`, `b` and `out`
    /// are `k` limbs and `out` must not alias them; `scratch` is at least `3 k + 2` limbs and is clobbered, so
    /// no product allocates.
    fn mul(&self, a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        let k = self.k;
        let (t, diff) = scratch[..2 * k + 2].split_at_mut(k + 2);
        t.fill(0);
        for &ai in a {
            let mut carry = 0u64;
            for (tj, &bj) in t.iter_mut().zip(b) {
                let v = u128::from(*tj) + u128::from(ai) * u128::from(bj) + u128::from(carry);
                *tj = lo(v);
                carry = hi(v);
            }
            let v = u128::from(t[k]) + u128::from(carry);
            t[k] = lo(v);
            t[k + 1] = hi(v);
            let m = t[0].wrapping_mul(self.n0inv);
            let v = u128::from(t[0]) + u128::from(m) * u128::from(self.n[0]);
            let mut carry = hi(v);
            for j in 1..k {
                let v =
                    u128::from(t[j]) + u128::from(m) * u128::from(self.n[j]) + u128::from(carry);
                t[j - 1] = lo(v);
                carry = hi(v);
            }
            let v = u128::from(t[k]) + u128::from(carry);
            t[k - 1] = lo(v);
            t[k] = t[k + 1] + hi(v);
        }
        // t < 2n: subtract n once, keeping the subtraction iff t >= n, with masks.
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[j] & !mask);
        }
    }

    /// Montgomery square `a * a / R mod n`: the off-diagonal products are computed once and doubled, then
    /// one word-by-word reduction. Same contract as [`Mont::mul`]; `scratch` is at least `3 k + 2` limbs.
    #[allow(clippy::many_single_char_names)] // the algorithm's own notation
    fn sqr(&self, a: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        let k = self.k;
        let (t, diff) = scratch[..=3 * k].split_at_mut(2 * k + 1);
        t.fill(0);
        for i in 0..k {
            let mut carry = 0u64;
            for j in i + 1..k {
                let v =
                    u128::from(t[i + j]) + u128::from(a[i]) * u128::from(a[j]) + u128::from(carry);
                t[i + j] = lo(v);
                carry = hi(v);
            }
            t[i + k] = carry;
        }
        let mut top = 0u64;
        for x in &mut t[..2 * k] {
            let next = *x >> 63;
            *x = (*x << 1) | top;
            top = next;
        }
        let mut carry = 0u64;
        for i in 0..k {
            let sq = u128::from(a[i]) * u128::from(a[i]);
            let v = u128::from(t[2 * i]) + u128::from(lo(sq)) + u128::from(carry);
            t[2 * i] = lo(v);
            let v = u128::from(t[2 * i + 1]) + u128::from(hi(sq)) + u128::from(hi(v));
            t[2 * i + 1] = lo(v);
            carry = hi(v);
        }
        // Reduction: add `m_i * n << (64 i)` for each limb; the carry out of the top limb lands in t[2k].
        for i in 0..k {
            let m = t[i].wrapping_mul(self.n0inv);
            let mut carry = 0u64;
            for (tj, &nj) in t[i..i + k].iter_mut().zip(&self.n) {
                let v = u128::from(*tj) + u128::from(m) * u128::from(nj) + u128::from(carry);
                *tj = lo(v);
                carry = hi(v);
            }
            for x in &mut t[i + k..=2 * k] {
                let v = u128::from(*x) + u128::from(carry);
                *x = lo(v);
                carry = hi(v);
            }
        }
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[k + j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[2 * k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[k + j] & !mask);
        }
    }

    /// `[1, x, x^2, ..., x^15]` in the Montgomery domain, as one flat `16 k`-limb vector.
    fn window_table(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let k = self.k;
        let mut table = vec![0u64; 16 * k];
        table[..k].copy_from_slice(&self.one);
        table[k..2 * k].copy_from_slice(x);
        let mut tmp = vec![0u64; k];
        for i in 2..16 {
            self.mul(&table[(i - 1) * k..i * k], x, &mut tmp, scratch);
            table[i * k..(i + 1) * k].copy_from_slice(&tmp);
        }
        table
    }

    /// Into the Montgomery domain; `x` must be reduced.
    fn to_mont(&self, x: &Uint, scratch: &mut [u64]) -> Vec<u64> {
        let mut padded = x.limbs.clone();
        padded.resize(self.k, 0);
        let mut out = vec![0u64; self.k];
        self.mul(&padded, &self.rr, &mut out, scratch);
        padded.fill(0);
        out
    }

    /// Out of the Montgomery domain.
    fn finish(&self, x: &[u64], scratch: &mut [u64]) -> Result<Uint> {
        let mut one = vec![0u64; self.k];
        one[0] = 1;
        let mut out = vec![0u64; self.k];
        self.mul(x, &one, &mut out, scratch);
        Uint::from_limbs(out)
    }
}
