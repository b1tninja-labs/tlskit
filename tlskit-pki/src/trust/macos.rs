//! The macOS Security framework, read only. One of the modules of the workspace that may contain `unsafe`
//! (`AGENTS.md`, invariant 6; `ROADMAP.md` D37).
//!
//! **Never compiled for or run on macOS by its authors**: there is no macOS machine in the development set. The
//! `Security` declarations follow Apple's headers as `primarysource` holds them; the Core Foundation declarations and
//! the value of `errSecItemNotFound` are **unverified** (`docs/sources.md`, "System trust anchors"). Nothing that
//! changes a keychain or a trust setting is declared (tests/smoke.rs checks it).
#![allow(unsafe_code)]

use core::ffi::c_void;
use std::collections::BTreeSet;
use std::ptr;

use crate::trust::select::{self, Candidate, Condition, Usage};
use crate::trust::{Error, Purpose, SystemAnchors};

/// A `CFTypeRef`.
type Ref = *const c_void;

// SAFETY: the signatures are those of Apple's `Security` headers (`docs/sources.md`).
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecTrustCopyAnchorCertificates(anchors: *mut Ref) -> i32;
    fn SecCertificateCopyData(certificate: Ref) -> Ref;
    fn SecTrustSettingsCopyTrustSettings(certificate: Ref, domain: u32, settings: *mut Ref) -> i32;
}

// SAFETY: the Core Foundation signatures are unverified (`docs/sources.md`).
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFRelease(object: Ref);
}

/// `kSecTrustSettingsDomainUser` and `kSecTrustSettingsDomainAdmin`.
const OVERRIDING_DOMAINS: [u32; 2] = [0, 1];

/// An object this module owns, released when dropped.
struct Owned(Ref);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a non-null reference returned by a `Copy` function is owned by the caller and released once.
            unsafe { CFRelease(self.0) };
        }
    }
}

fn failed(what: &'static str, code: i32) -> Error {
    Error::Platform {
        what,
        code: i64::from(code),
    }
}

fn der_of(certificate: Ref) -> Result<Vec<u8>, Error> {
    // SAFETY: `certificate` is an element of the anchor array, which the caller keeps alive.
    let data = Owned(unsafe { SecCertificateCopyData(certificate) });
    if data.0.is_null() {
        return Err(failed("SecCertificateCopyData", 0));
    }
    // SAFETY: `data` is a live `CFData`.
    let (bytes, len) = unsafe { (CFDataGetBytePtr(data.0), CFDataGetLength(data.0)) };
    match usize::try_from(len) {
        // SAFETY: a `CFData` of `len` octets has them at its byte pointer while it lives; they are copied here.
        Ok(len) if len > 0 && !bytes.is_null() => {
            Ok(unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec())
        }
        _ => Err(failed("CFDataGetBytePtr", 0)),
    }
}

fn restricted(certificate: Ref) -> Result<bool, Error> {
    let mut any = false;
    for domain in OVERRIDING_DOMAINS {
        let mut settings: Ref = ptr::null();
        // SAFETY: `certificate` is a live element of the anchor array; `settings` receives an array on success.
        let status =
            unsafe { SecTrustSettingsCopyTrustSettings(certificate, domain, &raw mut settings) };
        let settings = Owned(settings);
        let entries = if status == select::MACOS_SUCCESS {
            if settings.0.is_null() {
                return Err(failed("SecTrustSettingsCopyTrustSettings", status));
            }
            // SAFETY: `settings` is a live `CFArray`.
            let n = unsafe { CFArrayGetCount(settings.0) };
            usize::try_from(n).map_err(|_| failed("CFArrayGetCount", 0))?
        } else {
            0
        };
        any |= select::macos_restricted(status, entries)?;
    }
    Ok(any)
}

pub(crate) fn load(purpose: Purpose) -> Result<SystemAnchors, Error> {
    // The anchor list does not say what each root is for, and Apple's is the list its TLS policy uses.
    if purpose != Purpose::ServerAuth {
        return Err(Error::Unavailable);
    }
    let mut array: Ref = ptr::null();
    // SAFETY: `array` receives the array of anchors.
    let status = unsafe { SecTrustCopyAnchorCertificates(&raw mut array) };
    let array = Owned(array);
    if status != select::MACOS_SUCCESS || array.0.is_null() {
        return Err(failed("SecTrustCopyAnchorCertificates", status));
    }
    // SAFETY: `array` is a live `CFArray`.
    let count = unsafe { CFArrayGetCount(array.0) };
    let mut candidates = Vec::new();
    for i in 0..count {
        // SAFETY: `i` is below the count of the live array; the element lives as long as the array.
        let certificate = unsafe { CFArrayGetValueAtIndex(array.0, i) };
        if certificate.is_null() {
            return Err(failed("CFArrayGetValueAtIndex", 0));
        }
        candidates.push(Candidate {
            der: der_of(certificate)?,
            usage: Usage::All,
            conditions: if restricted(certificate)? {
                vec![Condition {
                    property: 0,
                    value: Vec::new(),
                }]
            } else {
                Vec::new()
            },
            refused: false,
        });
    }
    let (anchors, excluded) = select::select(candidates, &BTreeSet::new(), purpose)?;
    Ok(SystemAnchors {
        anchors,
        source: "the macOS system anchor certificates".to_owned(),
        excluded,
    })
}
