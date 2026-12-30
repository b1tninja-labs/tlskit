//! The Schannel calls. One of the modules of the workspace that may contain `unsafe` (`AGENTS.md`, invariant 6;
//! `ROADMAP.md` D37).
//!
//! The functions and structures are declared by hand from Microsoft's documentation (`docs/sources.md`, "The Schannel
//! client": what was read on Microsoft Learn and what only in the Windows SDK's headers). Nothing here opens or writes
//! a certificate store, a key container or a setting.
#![allow(unsafe_code)]

use core::ffi::c_void;
use std::ptr;

use crate::Error;

/// `SecHandle` (`CredHandle`, `CtxtHandle`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Handle {
    lower: usize,
    upper: usize,
}

#[repr(C)]
struct SecBuffer {
    size: u32,
    kind: u32,
    data: *mut c_void,
}

#[repr(C)]
struct SecBufferDesc {
    version: u32,
    count: u32,
    buffers: *mut SecBuffer,
}

/// `TLS_PARAMETERS`.
#[repr(C)]
struct TlsParameters {
    alpn_count: u32,
    alpn: *mut c_void,
    disabled_protocols: u32,
    disabled_crypto_count: u32,
    disabled_crypto: *mut c_void,
    flags: u32,
}

/// `SCH_CREDENTIALS`.
#[repr(C)]
struct SchCredentials {
    version: u32,
    credential_format: u32,
    credential_count: u32,
    certificates: *const *const c_void,
    root_store: *mut c_void,
    mapper_count: u32,
    mappers: *mut *mut c_void,
    session_lifespan: u32,
    flags: u32,
    parameter_count: u32,
    parameters: *mut TlsParameters,
}

/// `CERT_CONTEXT`.
#[repr(C)]
struct CertContext {
    encoding_type: u32,
    encoded: *const u8,
    encoded_len: u32,
    info: *const c_void,
    store: *mut c_void,
}

/// `SecPkgContext_StreamSizes`.
#[repr(C)]
#[derive(Default)]
struct StreamSizes {
    header: u32,
    trailer: u32,
    maximum_message: u32,
    buffers: u32,
    block: u32,
}

/// `SecPkgContext_ConnectionInfo`.
#[repr(C)]
#[derive(Default)]
struct ConnectionInfo {
    protocol: u32,
    cipher: u32,
    cipher_strength: u32,
    hash: u32,
    hash_strength: u32,
    exchange: u32,
    exchange_strength: u32,
}

// SAFETY: the signatures are those of `sspi.h` (`docs/sources.md`); every call below states what it relies on.
#[link(name = "secur32")]
unsafe extern "system" {
    fn AcquireCredentialsHandleW(
        principal: *const u16,
        package: *const u16,
        credential_use: u32,
        logon_id: *const c_void,
        auth_data: *const SchCredentials,
        get_key_fn: *const c_void,
        get_key_argument: *const c_void,
        credential: *mut Handle,
        expiry: *mut i64,
    ) -> i32;
    fn FreeCredentialsHandle(credential: *const Handle) -> i32;
    fn InitializeSecurityContextW(
        credential: *const Handle,
        context: *const Handle,
        target_name: *const u16,
        request: u32,
        reserved1: u32,
        data_representation: u32,
        input: *const SecBufferDesc,
        reserved2: u32,
        new_context: *mut Handle,
        output: *mut SecBufferDesc,
        attributes: *mut u32,
        expiry: *mut i64,
    ) -> i32;
    fn DeleteSecurityContext(context: *const Handle) -> i32;
    fn FreeContextBuffer(buffer: *mut c_void) -> i32;
    fn QueryContextAttributesW(context: *const Handle, attribute: u32, buffer: *mut c_void) -> i32;
    fn EncryptMessage(
        context: *const Handle,
        quality: u32,
        message: *mut SecBufferDesc,
        sequence: u32,
    ) -> i32;
    fn DecryptMessage(
        context: *const Handle,
        message: *mut SecBufferDesc,
        sequence: u32,
        quality: *mut u32,
    ) -> i32;
    fn ApplyControlToken(context: *const Handle, input: *mut SecBufferDesc) -> i32;
}

// SAFETY: the signatures are those of `wincrypt.h` (`docs/sources.md`); every call below states what it relies on.
#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertEnumCertificatesInStore(
        store: *mut c_void,
        previous: *const CertContext,
    ) -> *const CertContext;
    fn CertFreeCertificateContext(context: *const CertContext) -> i32;
}

const OK: i32 = 0;
const CONTINUE_NEEDED: i32 = 0x0009_0312;
const CONTEXT_EXPIRED: i32 = 0x0009_0317;
const RENEGOTIATE: i32 = 0x0009_0321;
const INCOMPLETE_MESSAGE: i32 = i32::from_ne_bytes(0x8009_0318_u32.to_ne_bytes());

const CRED_OUTBOUND: u32 = 2;
const CREDENTIALS_VERSION: u32 = 5;

const BUFFER_VERSION: u32 = 0;
const EMPTY: u32 = 0;
const DATA: u32 = 1;
const TOKEN: u32 = 2;
const EXTRA: u32 = 5;
const STREAM_TRAILER: u32 = 6;
const STREAM_HEADER: u32 = 7;
const ALERT: u32 = 17;

const ATTR_STREAM_SIZES: u32 = 4;
const ATTR_REMOTE_CERT_CONTEXT: u32 = 0x53;
const ATTR_CONNECTION_INFO: u32 = 0x5a;

/// `ISC_RET_EXTENDED_ERROR`: the output token of a failed call is an alert for the peer.
const RET_EXTENDED_ERROR: u32 = 0x4000;

fn failed(what: &'static str, status: i32) -> Error {
    Error::Platform { what, status }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn buffer(kind: u32, data: &mut [u8]) -> SecBuffer {
    SecBuffer {
        // Every caller bounds what it passes far below `u32::MAX`; a longer one would be seen as shorter.
        size: u32::try_from(data.len()).unwrap_or(u32::MAX),
        kind,
        data: data.as_mut_ptr().cast(),
    }
}

const fn empty(kind: u32) -> SecBuffer {
    SecBuffer {
        size: 0,
        kind,
        data: ptr::null_mut(),
    }
}

fn describe(buffers: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc {
        version: BUFFER_VERSION,
        count: u32::try_from(buffers.len()).unwrap_or(0),
        buffers: buffers.as_mut_ptr(),
    }
}

/// Removes from the front of `input` all but the last `keep` octets.
fn keep_tail(input: &mut Vec<u8>, keep: usize) {
    let used = input.len().saturating_sub(keep);
    input.drain(..used);
}

/// The size of the `SECBUFFER_EXTRA` among `buffers`: the octets at the end of the input that were not used.
fn extra(buffers: &[SecBuffer]) -> usize {
    buffers
        .iter()
        .find(|b| b.kind == EXTRA)
        .map_or(0, |b| b.size as usize)
}

/// A client credential, freed when dropped.
pub(crate) struct Credentials(Handle);

impl Credentials {
    /// An outbound Schannel credential without a certificate.
    pub(crate) fn client(flags: u32, disabled_protocols: u32) -> Result<Self, Error> {
        let package = wide("Microsoft Unified Security Protocol Provider");
        let mut parameters = TlsParameters {
            alpn_count: 0,
            alpn: ptr::null_mut(),
            disabled_protocols,
            disabled_crypto_count: 0,
            disabled_crypto: ptr::null_mut(),
            flags: 0,
        };
        let data = SchCredentials {
            version: CREDENTIALS_VERSION,
            credential_format: 0,
            credential_count: 0,
            certificates: ptr::null(),
            root_store: ptr::null_mut(),
            mapper_count: 0,
            mappers: ptr::null_mut(),
            session_lifespan: 0,
            flags,
            parameter_count: 1,
            parameters: &raw mut parameters,
        };
        let mut handle = Handle { lower: 0, upper: 0 };
        // SAFETY: `package` is NUL-terminated UTF-16; `data` and the one `parameters` it points to live across the
        // call and have the documented layouts; the unused pointers are null as documented; `handle` receives the
        // result.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                CRED_OUTBOUND,
                ptr::null(),
                &raw const data,
                ptr::null(),
                ptr::null(),
                &raw mut handle,
                ptr::null_mut(),
            )
        };
        if status != OK {
            return Err(failed("AcquireCredentialsHandle", status));
        }
        Ok(Self(handle))
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful call and is freed only here.
        unsafe { FreeCredentialsHandle(&raw const self.0) };
    }
}

/// What one handshake call came to.
pub(crate) enum Step {
    /// The input holds no whole message; it is kept.
    Incomplete,
    /// More is needed from the peer; the token is to be sent.
    Continue(Vec<u8>),
    /// The handshake function is satisfied; the token, if any, is to be sent.
    Done(Vec<u8>),
    Failed {
        error: Error,
        alert: Vec<u8>,
    },
}

/// What one record came to.
pub(crate) enum Record {
    Incomplete,
    Data(Vec<u8>),
    Closed,
    /// A message for the handshake function, left in the input.
    PostHandshake,
}

/// A security context and the credential it was made with.
pub(crate) struct Context {
    // Dropped after `Drop for Context` has deleted the context.
    credentials: Credentials,
    handle: Option<Handle>,
    target: Vec<u16>,
    request: u32,
    attributes: u32,
}

impl Drop for Context {
    fn drop(&mut self) {
        if let Some(handle) = self.handle {
            // SAFETY: the handle came from a successful handshake call and is deleted only here.
            unsafe { DeleteSecurityContext(&raw const handle) };
        }
    }
}

impl Context {
    pub(crate) fn new(credentials: Credentials, target_name: &str, request: u32) -> Self {
        Self {
            credentials,
            handle: None,
            target: wide(target_name),
            request,
            attributes: 0,
        }
    }

    /// The `ISC_RET_` attributes of the last successful handshake call.
    pub(crate) fn attributes(&self) -> u32 {
        self.attributes
    }

    /// Calls `InitializeSecurityContext` with `input` (nothing on the very first call), removing what it used.
    pub(crate) fn step(&mut self, input: &mut Vec<u8>) -> Step {
        let mut inputs = [buffer(TOKEN, input), empty(EMPTY)];
        let inputs_desc = describe(&mut inputs);
        let mut outputs = [empty(TOKEN), empty(ALERT), empty(EMPTY)];
        let mut outputs_desc = describe(&mut outputs);
        let first = self.handle.is_none();
        let old = self.handle.unwrap_or(Handle { lower: 0, upper: 0 });
        let mut new = old;
        let mut attributes = 0u32;
        // SAFETY: the credential is live; the context handle is null on the first call and afterwards the one that
        // call made; `target` is NUL-terminated; the input descriptor is null on the first call and otherwise points
        // to two buffers, the first of `input.len()` octets of `input`, which is not touched during the call; the
        // output descriptor points to three empty buffers that the package allocates (`ISC_REQ_ALLOCATE_MEMORY`
        // is in `request`); `new` and `attributes` receive results. `&mut self` keeps other calls off this context.
        let status = unsafe {
            InitializeSecurityContextW(
                &raw const self.credentials.0,
                if first { ptr::null() } else { &raw const old },
                self.target.as_ptr(),
                self.request,
                0,
                0,
                if first {
                    ptr::null()
                } else {
                    &raw const inputs_desc
                },
                0,
                &raw mut new,
                &raw mut outputs_desc,
                &raw mut attributes,
                ptr::null_mut(),
            )
        };
        let mut token = Vec::new();
        for out in &outputs {
            if out.data.is_null() {
                continue;
            }
            if out.kind == TOKEN && out.size > 0 {
                // SAFETY: the package says the buffer it allocated holds `size` octets.
                let octets =
                    unsafe { std::slice::from_raw_parts(out.data.cast::<u8>(), out.size as usize) };
                token.extend_from_slice(octets);
            }
            // SAFETY: the buffer was allocated by the package for this call and is freed once.
            unsafe { FreeContextBuffer(out.data) };
        }
        if status == INCOMPLETE_MESSAGE {
            return Step::Incomplete;
        }
        if status == OK || status == CONTINUE_NEEDED {
            // Any other first call leaves no context to delete.
            self.handle = Some(new);
            self.attributes = attributes;
        }
        if status == OK || status == CONTINUE_NEEDED {
            keep_tail(input, if first { 0 } else { extra(&inputs) });
            return if status == OK {
                Step::Done(token)
            } else {
                Step::Continue(token)
            };
        }
        if status != CONTEXT_EXPIRED && attributes & RET_EXTENDED_ERROR == 0 {
            token.clear();
        }
        Step::Failed {
            error: failed("InitializeSecurityContext", status),
            alert: token,
        }
    }

    fn query(&self, attribute: u32, into: *mut c_void) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::NotEstablished);
        };
        // SAFETY: the context is live, and every caller passes the structure documented for its `attribute`.
        let status = unsafe { QueryContextAttributesW(&raw const handle, attribute, into) };
        if status == OK {
            Ok(())
        } else {
            Err(failed("QueryContextAttributes", status))
        }
    }

    /// The negotiated `SP_PROT_` value.
    pub(crate) fn protocol(&self) -> Result<u32, Error> {
        let mut info = ConnectionInfo::default();
        self.query(ATTR_CONNECTION_INFO, (&raw mut info).cast())?;
        Ok(info.protocol)
    }

    /// The server's certificate and the others of the store Schannel made of its message, as DER.
    pub(crate) fn peer_certificates(&self) -> Result<(Vec<u8>, Vec<Vec<u8>>), Error> {
        let mut leaf: *const CertContext = ptr::null();
        self.query(ATTR_REMOTE_CERT_CONTEXT, (&raw mut leaf).cast())?;
        if leaf.is_null() {
            return Err(failed("QueryContextAttributes", OK));
        }
        // SAFETY: a successful query gives a certificate context, live until freed below.
        let (der, store) = unsafe { (encoded(leaf), (*leaf).store) };
        let mut others = Vec::new();
        if !store.is_null() {
            let mut context: *const CertContext = ptr::null();
            loop {
                // SAFETY: the store is the leaf's and lives as long as the leaf; `context` is null or the previous
                // result, which this call frees.
                context = unsafe { CertEnumCertificatesInStore(store, context) };
                if context.is_null() {
                    break;
                }
                // SAFETY: a non-null result is a live certificate context until the next call.
                let other = unsafe { encoded(context) };
                if other != der {
                    others.push(other);
                }
            }
        }
        // SAFETY: the context the query returned is freed once, after the last use of its store.
        unsafe { CertFreeCertificateContext(leaf) };
        if der.is_empty() {
            return Err(failed("QueryContextAttributes", OK));
        }
        Ok((der, others))
    }

    /// Decrypts the first record of `input`, removing what it used.
    pub(crate) fn decrypt(&mut self, input: &mut Vec<u8>) -> Result<Record, Error> {
        let Some(handle) = self.handle else {
            return Err(Error::NotEstablished);
        };
        // Decrypted in place in a copy, so that an incomplete record stays as it came.
        let mut work = input.clone();
        let mut buffers = [
            buffer(DATA, &mut work),
            empty(EMPTY),
            empty(EMPTY),
            empty(EMPTY),
        ];
        let mut desc = describe(&mut buffers);
        // SAFETY: the context is live and `&mut self` keeps other calls off it; the four buffers are one of data,
        // which covers `work`, and three empty ones; no quality of protection is asked for.
        let status =
            unsafe { DecryptMessage(&raw const handle, &raw mut desc, 0, ptr::null_mut()) };
        let record = match status {
            INCOMPLETE_MESSAGE => Ok(Record::Incomplete),
            CONTEXT_EXPIRED => Ok(Record::Closed),
            OK => {
                let data = buffers.iter().find(|b| b.kind == DATA);
                let plain = match data {
                    Some(b) if b.size > 0 => {
                        // Where the plaintext lies in `work`, checked: the pointer is used only as an offset.
                        let start = (b.data as usize).wrapping_sub(work.as_ptr() as usize);
                        work.get(start..start.saturating_add(b.size as usize))
                            .map(<[u8]>::to_vec)
                            .ok_or(failed("DecryptMessage", status))?
                    }
                    _ => Vec::new(),
                };
                keep_tail(input, extra(&buffers));
                Ok(Record::Data(plain))
            }
            RENEGOTIATE => {
                // The handshake function takes the buffer as `DecryptMessage` left it, not as it arrived: the unused
                // tail when one is named, else all of it.
                let rest = extra(&buffers);
                input.clone_from(&work);
                if rest > 0 {
                    keep_tail(input, rest);
                }
                Ok(Record::PostHandshake)
            }
            _ => Err(failed("DecryptMessage", status)),
        };
        work.fill(0);
        std::hint::black_box(work.as_slice());
        record
    }

    /// Protects `data` in as many records as it takes.
    pub(crate) fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let Some(handle) = self.handle else {
            return Err(Error::NotEstablished);
        };
        let mut sizes = StreamSizes::default();
        self.query(ATTR_STREAM_SIZES, (&raw mut sizes).cast())?;
        let (header, trailer) = (sizes.header as usize, sizes.trailer as usize);
        if sizes.maximum_message == 0 {
            return Err(failed("QueryContextAttributes", OK));
        }
        let mut out = Vec::new();
        for chunk in data.chunks(sizes.maximum_message as usize) {
            let mut work = vec![0u8; header + chunk.len() + trailer];
            work[header..header + chunk.len()].copy_from_slice(chunk);
            let (head, rest) = work.split_at_mut(header);
            let (body, tail) = rest.split_at_mut(chunk.len());
            let mut buffers = [
                buffer(STREAM_HEADER, head),
                buffer(DATA, body),
                buffer(STREAM_TRAILER, tail),
                empty(EMPTY),
            ];
            let mut desc = describe(&mut buffers);
            // SAFETY: the context is live and `&mut self` keeps other calls off it; header, data and trailer are
            // disjoint parts of `work`, of the lengths the package asked for, in the documented order.
            let status = unsafe { EncryptMessage(&raw const handle, 0, &raw mut desc, 0) };
            if status != OK {
                work.fill(0);
                std::hint::black_box(work.as_slice());
                return Err(failed("EncryptMessage", status));
            }
            // The header and data keep their places; the trailer may have shrunk.
            let total: usize = buffers[..3].iter().map(|b| b.size as usize).sum();
            let record = work.get(..total).ok_or(failed("EncryptMessage", status))?;
            out.extend_from_slice(record);
        }
        Ok(out)
    }

    /// Applies a control token and returns what the handshake function then has to send.
    fn control(&mut self, token: &mut [u8]) -> Result<Vec<u8>, Error> {
        let Some(handle) = self.handle else {
            return Err(Error::NotEstablished);
        };
        let mut buffers = [buffer(TOKEN, token)];
        let mut desc = describe(&mut buffers);
        // SAFETY: the context is live and `&mut self` keeps other calls off it; the one buffer covers `token`.
        let status = unsafe { ApplyControlToken(&raw const handle, &raw mut desc) };
        if status != OK {
            return Err(failed("ApplyControlToken", status));
        }
        let mut nothing = Vec::new();
        match self.step(&mut nothing) {
            Step::Done(out) | Step::Continue(out) => Ok(out),
            // `SEC_I_CONTEXT_EXPIRED` is the documented end of a shutdown, and arrives with the token.
            Step::Failed {
                error: Error::Platform { status, .. },
                alert,
            } if status == CONTEXT_EXPIRED => Ok(alert),
            Step::Failed { error, .. } => Err(error),
            Step::Incomplete => Err(failed("InitializeSecurityContext", INCOMPLETE_MESSAGE)),
        }
    }

    /// The `close_notify` of this side.
    pub(crate) fn shutdown(&mut self) -> Result<Vec<u8>, Error> {
        // `SCHANNEL_SHUTDOWN`, a `DWORD`.
        self.control(&mut 1u32.to_ne_bytes())
    }

    /// A fatal alert to send, or nothing if Schannel gives none.
    pub(crate) fn alert(&mut self, number: u32) -> Vec<u8> {
        // `SCHANNEL_ALERT_TOKEN`: three `DWORD`s, `SCHANNEL_ALERT`, `TLS1_ALERT_FATAL` and the alert.
        let mut octets = [2, 2, number].map(u32::to_ne_bytes).concat();
        self.control(&mut octets).unwrap_or_default()
    }
}

/// The DER of a certificate context.
///
/// # Safety
///
/// `context` must point to a live `CERT_CONTEXT`.
unsafe fn encoded(context: *const CertContext) -> Vec<u8> {
    // SAFETY: the caller says the context is live, so it says where `encoded_len` octets of DER are.
    let (data, len) = unsafe { ((*context).encoded, (*context).encoded_len) };
    if data.is_null() {
        return Vec::new();
    }
    // SAFETY: as above; the octets are copied before the context can go away.
    unsafe { std::slice::from_raw_parts(data, len as usize) }.to_vec()
}
