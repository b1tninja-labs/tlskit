//! Small constant-time helpers shared by the symmetric primitives.

use core::hint::black_box;

/// Compares two byte strings without an early exit on the first difference.
///
/// The lengths are treated as public: strings of different length compare unequal at once.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // `black_box` discourages the optimiser from turning the accumulation back into an early exit.
    black_box(diff) == 0
}

/// Overwrites `buf` with zeros.
///
/// Best effort: without `unsafe` there is no volatile write, so the compiler is only discouraged
/// (through `black_box`) from removing the stores. Do not rely on it against a memory-forensics adversary.
pub fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    black_box(&*buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_detects_every_single_byte_difference() {
        let a = [7u8; 33];
        assert!(ct_eq(&a, &a));
        for i in 0..a.len() {
            let mut b = a;
            b[i] ^= 1;
            assert!(!ct_eq(&a, &b), "difference at {i} not detected");
        }
        assert!(!ct_eq(&a, &a[..32]));
    }

    #[test]
    fn wipe_zeroes() {
        let mut a = [9u8; 20];
        wipe(&mut a);
        assert_eq!(a, [0u8; 20]);
    }
}
