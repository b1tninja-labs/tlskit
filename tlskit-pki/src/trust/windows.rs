//! The Windows certificate stores, read only. One of the modules of the workspace that may contain `unsafe`
//! (`AGENTS.md`, invariant 6; `ROADMAP.md` D37).
//!
//! The functions and structures are declared by hand from Microsoft's documentation (`docs/sources.md`, "System trust
//! anchors": what was read on Microsoft Learn and what only in the Windows SDK's `wincrypt.h`). No function that adds,
//! deletes or changes anything in a store is declared, and every system store is opened with
//! `CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG` (tests/smoke.rs checks both).
#![allow(unsafe_code)]

use core::ffi::{CStr, c_char, c_void};
use std::collections::BTreeSet;
use std::ptr;

use crate::trust::select::{self, Candidate, Condition, Usage};
use crate::trust::{Error, Purpose, SystemAnchors};

/// `CERT_CONTEXT`.
#[repr(C)]
struct CertContext {
    encoding_type: u32,
    encoded: *const u8,
    encoded_len: u32,
    info: *const c_void,
    store: *mut c_void,
}

/// `CTL_USAGE` (`CERT_ENHKEY_USAGE`).
#[repr(C)]
struct CtlUsage {
    count: u32,
    identifiers: *const *const c_char,
}

/// `CERT_USAGE_MATCH`.
#[repr(C)]
struct UsageMatch {
    kind: u32,
    usage: CtlUsage,
}

/// `CERT_CHAIN_PARA` without `CERT_CHAIN_PARA_HAS_EXTRA_FIELDS`.
#[repr(C)]
struct ChainPara {
    size: u32,
    requested_usage: UsageMatch,
}

/// The head of `CERT_CHAIN_CONTEXT`, through `TrustStatus`; nothing after it is read.
#[repr(C)]
struct ChainHead {
    size: u32,
    error_status: u32,
    info_status: u32,
}

// SAFETY: the signatures are those of `wincrypt.h` (`docs/sources.md`); every call below states what it relies on.
#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertOpenStore(
        provider: *const c_char,
        encoding_type: u32,
        crypt_prov: usize,
        flags: u32,
        para: *const c_void,
    ) -> *mut c_void;
    fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
    fn CertEnumCertificatesInStore(
        store: *mut c_void,
        previous: *const CertContext,
    ) -> *const CertContext;
    fn CertFreeCertificateContext(context: *const CertContext) -> i32;
    fn CertGetEnhancedKeyUsage(
        context: *const CertContext,
        flags: u32,
        usage: *mut CtlUsage,
        size: *mut u32,
    ) -> i32;
    fn CertGetCertificateContextProperty(
        context: *const CertContext,
        property: u32,
        data: *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn CertGetCertificateChain(
        engine: usize,
        context: *const CertContext,
        time: *const c_void,
        additional_store: *mut c_void,
        para: *const ChainPara,
        flags: u32,
        reserved: *mut c_void,
        chain: *mut *const ChainHead,
    ) -> i32;
    fn CertFreeCertificateChain(chain: *const ChainHead);
}

/// `CERT_STORE_PROV_SYSTEM_W`.
const PROVIDER_SYSTEM_W: usize = 10;
const STORE_READONLY: u32 = 0x0000_8000;
const STORE_OPEN_EXISTING: u32 = 0x0000_4000;
/// `CERT_STORE_ENUM_ARCHIVED_FLAG`: an archived certificate is skipped by an enumeration without it.
const STORE_ENUM_ARCHIVED: u32 = 0x0000_0200;

/// `CRYPT_E_NOT_FOUND`, as `GetLastError` returns it.
const NOT_FOUND: i32 = i32::from_ne_bytes(0x8009_2004_u32.to_ne_bytes());
/// `ERROR_NO_MORE_FILES`: the end of an external store.
const NO_MORE_FILES: i32 = 18;

/// The properties read for [`select::restricts`].
const RESTRICTING_PROPERTIES: [u32; 6] = [
    select::PROP_NAME_CONSTRAINTS,
    select::PROP_DISABLED,
    select::PROP_DISALLOWED_USES,
    select::PROP_NOT_BEFORE,
    select::PROP_NOT_BEFORE_USES,
    select::PROP_DISABLED_CA,
];

/// `CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE | CERT_CHAIN_DISABLE_AIA`: no
/// network retrieval, and no root is fetched into a store.
const CHAIN_FLAGS: u32 = 0x0000_0004 | 0x0000_0100 | 0x0000_2000;
/// Errors of a root's chain that say nothing against it as an anchor: not time valid (an anchor's validity is not
/// examined, RFC 5280 section 6.1.1 (d)), revocation status unknown and revocation offline (none is asked for).
const CHAIN_TOLERATED: u32 = 0x0000_0001 | 0x0000_0040 | 0x0100_0000;

/// A system store location.
#[derive(Clone, Copy)]
pub(crate) enum Location {
    CurrentUser,
    LocalMachine,
}

impl Location {
    /// `CERT_SYSTEM_STORE_CURRENT_USER` and `CERT_SYSTEM_STORE_LOCAL_MACHINE`.
    const fn flag(self) -> u32 {
        match self {
            Self::CurrentUser => 1 << 16,
            Self::LocalMachine => 2 << 16,
        }
    }

    /// `HCCE_CURRENT_USER` and `HCCE_LOCAL_MACHINE`.
    const fn chain_engine(self) -> usize {
        match self {
            Self::CurrentUser => 0,
            Self::LocalMachine => 1,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::CurrentUser => "current user",
            Self::LocalMachine => "local machine",
        }
    }
}

fn last_code() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn failed(what: &'static str, code: i32) -> Error {
    Error::Platform {
        what,
        code: i64::from(code),
    }
}

/// An open store, closed when dropped.
struct Store(*mut c_void);

impl Store {
    fn open(name: &str, location: Location) -> Result<Self, Error> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let flags = location.flag() | STORE_READONLY | STORE_OPEN_EXISTING | STORE_ENUM_ARCHIVED;
        // SAFETY: the provider is the documented small integer and not a pointer that is read; `wide` is a
        // NUL-terminated UTF-16 string that lives across the call, which is what this provider takes as `pvPara`; the
        // encoding type and provider handle are unused by it and zero.
        let handle = unsafe {
            CertOpenStore(
                ptr::without_provenance(PROVIDER_SYSTEM_W),
                0,
                0,
                flags,
                wide.as_ptr().cast(),
            )
        };
        if handle.is_null() {
            return Err(failed("CertOpenStore", last_code()));
        }
        Ok(Self(handle))
    }

    /// Calls `each` for every certificate of the store, and fails unless the enumeration reached its end.
    fn certificates(&self, mut each: impl FnMut(*const CertContext, &[u8])) -> Result<(), Error> {
        let mut context: *const CertContext = ptr::null();
        loop {
            // SAFETY: the store is open; `context` is null or what the previous call returned, which this call frees,
            // and it is not used again.
            context = unsafe { CertEnumCertificatesInStore(self.0, context) };
            if context.is_null() {
                let code = last_code();
                return if code == NOT_FOUND || code == NO_MORE_FILES {
                    Ok(())
                } else {
                    Err(failed("CertEnumCertificatesInStore", code))
                };
            }
            // SAFETY: a non-null result points to a `CERT_CONTEXT` that stays valid until the next call above.
            let (encoded, len) = unsafe { ((*context).encoded, (*context).encoded_len) };
            if encoded.is_null() || len == 0 {
                // SAFETY: `context` came from the enumeration and is freed once, here, and not used again.
                unsafe { CertFreeCertificateContext(context) };
                return Err(failed("CertEnumCertificatesInStore", 0));
            }
            // SAFETY: the context says `encoded` is `len` octets; they live as long as the context, and the slice does
            // not outlive this iteration.
            let der = unsafe { std::slice::from_raw_parts(encoded, len as usize) };
            each(context, der);
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed only here. Flags 0: contexts are all freed by then.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// The uses of the certificate: its EKU extension and its EKU property together.
fn usage(context: *const CertContext) -> Usage {
    let mut size = 0u32;
    // SAFETY: `context` is a live certificate context from the enumeration; a null buffer asks for the size, written
    // to `size`.
    if unsafe { CertGetEnhancedKeyUsage(context, 0, ptr::null_mut(), &raw mut size) } == 0 {
        return if last_code() == NOT_FOUND {
            Usage::All
        } else {
            Usage::Unknown
        };
    }
    // Pointer-aligned storage for the structure and the strings that follow it.
    let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>()).max(2)];
    let data = buffer.as_mut_ptr().cast::<CtlUsage>();
    // SAFETY: `data` points to at least `size` writable octets, aligned for `CTL_USAGE`; `size` says so.
    if unsafe { CertGetEnhancedKeyUsage(context, 0, data, &raw mut size) } == 0 {
        return Usage::Unknown;
    }
    let after = last_code();
    // SAFETY: the call succeeded, so the buffer holds a `CTL_USAGE`.
    let (count, identifiers) = unsafe { ((*data).count, (*data).identifiers) };
    if count == 0 {
        // Documented: `CRYPT_E_NOT_FOUND` means good for all uses, zero means good for none.
        return match after {
            NOT_FOUND => Usage::All,
            0 => Usage::Only(Vec::new()),
            _ => Usage::Unknown,
        };
    }
    if identifiers.is_null() {
        return Usage::Unknown;
    }
    let mut uses = Vec::new();
    for i in 0..count as usize {
        // SAFETY: the structure says `identifiers` is an array of `count` pointers, inside `buffer`.
        let one = unsafe { *identifiers.add(i) };
        if one.is_null() {
            return Usage::Unknown;
        }
        // SAFETY: each is a NUL-terminated object identifier string inside `buffer`, which is alive.
        uses.push(
            unsafe { CStr::from_ptr(one) }
                .to_string_lossy()
                .into_owned(),
        );
    }
    Usage::Only(uses)
}

/// The restricting properties the certificate has. One that cannot be read is kept with no value, which restricts.
fn conditions(context: *const CertContext) -> Vec<Condition> {
    let mut found = Vec::new();
    for property in RESTRICTING_PROPERTIES {
        let mut size = 0u32;
        // SAFETY: `context` is a live certificate context; a null buffer asks only for the size.
        let present = unsafe {
            CertGetCertificateContextProperty(context, property, ptr::null_mut(), &raw mut size)
        };
        if present == 0 {
            if last_code() != NOT_FOUND {
                found.push(Condition {
                    property: 0,
                    value: Vec::new(),
                });
            }
            continue;
        }
        let mut value = vec![0u8; size as usize];
        // SAFETY: `value` has the `size` octets the function may write; `size` says so.
        let read = unsafe {
            CertGetCertificateContextProperty(
                context,
                property,
                value.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        value.truncate(if read == 0 { 0 } else { size as usize });
        found.push(Condition { property, value });
    }
    found
}

/// Whether the platform's chain check refuses the certificate for `purpose`, which is how the distrust list that is
/// not a store (the disallowed certificate trust list) reaches this loader.
fn refused(context: *const CertContext, location: Location, purpose: Purpose) -> bool {
    let oid: &CStr = match purpose {
        Purpose::ServerAuth => c"1.3.6.1.5.5.7.3.1",
        Purpose::ClientAuth => c"1.3.6.1.5.5.7.3.2",
    };
    let identifiers = [oid.as_ptr()];
    let Ok(size) = u32::try_from(size_of::<ChainPara>()) else {
        return true;
    };
    let para = ChainPara {
        size,
        requested_usage: UsageMatch {
            // `USAGE_MATCH_TYPE_AND`.
            kind: 0,
            usage: CtlUsage {
                count: 1,
                identifiers: identifiers.as_ptr(),
            },
        },
    };
    let mut chain: *const ChainHead = ptr::null();
    // SAFETY: `context` is a live certificate context; `para` and the array and string it points to live across the
    // call and `size` is its size; a null time means now, a null store adds none, the reserved pointer is null; `chain`
    // receives the result.
    let ok = unsafe {
        CertGetCertificateChain(
            location.chain_engine(),
            context,
            ptr::null(),
            ptr::null_mut(),
            &raw const para,
            CHAIN_FLAGS,
            ptr::null_mut(),
            &raw mut chain,
        )
    };
    if ok == 0 || chain.is_null() {
        return true;
    }
    // SAFETY: on success `chain` points to a `CERT_CHAIN_CONTEXT`, whose head is `ChainHead`.
    let status = unsafe { (*chain).error_status };
    // SAFETY: `chain` came from the call above, is freed once and not used again.
    unsafe { CertFreeCertificateChain(chain) };
    status & !CHAIN_TOLERATED != 0
}

pub(crate) fn load(location: Location, purpose: Purpose) -> Result<SystemAnchors, Error> {
    // Untrusted certificates first, from both locations: a certificate distrusted in either is never an anchor. A
    // store that cannot be opened is an error, not an empty list.
    let mut distrusted = BTreeSet::new();
    for l in [Location::LocalMachine, Location::CurrentUser] {
        Store::open("Disallowed", l)?.certificates(|_, der| {
            distrusted.insert(der.to_vec());
        })?;
    }
    let mut candidates = Vec::new();
    Store::open("Root", location)?.certificates(|context, der| {
        candidates.push(Candidate {
            der: der.to_vec(),
            usage: usage(context),
            conditions: conditions(context),
            refused: refused(context, location, purpose),
        });
    })?;
    let (anchors, excluded) = select::select(candidates, &distrusted, purpose)?;
    Ok(SystemAnchors {
        anchors,
        source: format!("the Windows `Root` store of the {}", location.name()),
        excluded,
    })
}
