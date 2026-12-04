//! A native, sans-I/O TLS and DTLS library: record layer and handshake engines with no I/O in the core, no third-party dependency.

#![no_std]

extern crate alloc;

pub mod ct;
pub mod error;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod prf;
pub mod sha1;
pub mod sha2;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "tlskit");
    }
}
