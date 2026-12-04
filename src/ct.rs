//! Constant-time helpers and best-effort zeroisation.
//!
//! # What Rust guarantees
//!
//! Nothing. The language has no constant-time semantics: the optimiser may turn a branch-free
//! expression into a branch, split a loop into an early exit, or elide a store it can prove is dead.
//! These helpers are written so that the straightforward lowering has no secret-dependent branch or
//! index, and they pass their results through [`core::hint::black_box`], which is documented as a
//! best-effort barrier and not a guarantee. They have not been checked against any particular
//! compiler output. Lengths are treated as public: a length mismatch returns early.
//!
//! Zeroisation is likewise best effort. `unsafe` (and with it volatile writes) is forbidden in this
//! crate, so a compiler that can prove a buffer is never read again could remove the overwrite; the
//! [`core::hint::black_box`] on the cleared slice and a compiler fence make that unlikely but do not
//! forbid it. Copies the compiler made in registers or on the stack earlier are not reached at all.

use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// Compare two byte strings for equality without a data-dependent branch or early exit.
///
/// The running time depends on the lengths and not on where the contents differ. Strings of unequal
/// length compare unequal immediately.
#[must_use]
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    is_zero_u8(black_box(acc))
}

/// Return true when `x` is zero, computed without a branch.
#[must_use]
pub fn is_zero_u8(x: u8) -> bool {
    // (x - 1) borrows into bit 8 only when x is zero.
    let wide = u16::from(x);
    black_box(((wide.wrapping_sub(1) >> 8) & 1) == 1)
}

/// An all-ones mask when `cond` is true and zero otherwise.
#[must_use]
pub fn mask_u64(cond: bool) -> u64 {
    black_box(0u64.wrapping_sub(u64::from(cond)))
}

/// Return `a` when `cond` is true and `b` otherwise, without branching on `cond`.
#[must_use]
pub fn select_u64(cond: bool, a: u64, b: u64) -> u64 {
    let m = mask_u64(cond);
    (a & m) | (b & !m)
}

/// Return `a` when `cond` is true and `b` otherwise, without branching on `cond`.
#[must_use]
pub fn select_u32(cond: bool, a: u32, b: u32) -> u32 {
    let m = u32::try_from(mask_u64(cond) & u64::from(u32::MAX)).unwrap_or(0);
    (a & m) | (b & !m)
}

/// Write `a` into `out` when `cond` is true and `b` otherwise, without branching on `cond`.
///
/// # Panics
///
/// Panics if the three slices are not all the same length (lengths are public).
pub fn select_bytes(cond: bool, a: &[u8], b: &[u8], out: &mut [u8]) {
    assert!(
        a.len() == b.len() && a.len() == out.len(),
        "select_bytes: length mismatch"
    );
    let m = u8::try_from(mask_u64(cond) & 0xff).unwrap_or(0);
    for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
        *o = (x & m) | (y & !m);
    }
}

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize(buf: &mut [u8]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize_u32(buf: &mut [u32]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite `buf` with zeros, best effort (see the module documentation).
pub fn zeroize_u64(buf: &mut [u64]) {
    buf.fill(0);
    black_box(&mut *buf);
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_detects_difference_at_every_position() {
        let a = [7u8; 33];
        assert!(eq(&a, &a));
        for i in 0..a.len() {
            let mut b = a;
            b[i] ^= 0x80;
            assert!(!eq(&a, &b), "difference at {i} missed");
        }
        assert!(!eq(&a, &a[..32]));
        assert!(eq(&[], &[]));
    }

    #[test]
    fn is_zero_covers_all_bytes() {
        for x in 0..=255u8 {
            assert_eq!(is_zero_u8(x), x == 0);
        }
    }

    #[test]
    fn select_picks_the_right_arm() {
        assert_eq!(select_u64(true, 1, 2), 1);
        assert_eq!(select_u64(false, 1, 2), 2);
        assert_eq!(select_u32(true, 0xdead_beef, 5), 0xdead_beef);
        assert_eq!(select_u32(false, 0xdead_beef, 5), 5);
        let mut out = [0u8; 3];
        select_bytes(true, &[1, 2, 3], &[4, 5, 6], &mut out);
        assert_eq!(out, [1, 2, 3]);
        select_bytes(false, &[1, 2, 3], &[4, 5, 6], &mut out);
        assert_eq!(out, [4, 5, 6]);
    }

    #[test]
    fn zeroize_clears() {
        let mut a = [9u8; 5];
        zeroize(&mut a);
        assert_eq!(a, [0; 5]);
        let mut b = [9u32; 5];
        zeroize_u32(&mut b);
        assert_eq!(b, [0; 5]);
        let mut c = [9u64; 5];
        zeroize_u64(&mut c);
        assert_eq!(c, [0; 5]);
    }
}
