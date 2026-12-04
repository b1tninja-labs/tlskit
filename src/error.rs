//! The crate error type.
//!
//! Errors carry a static description only. No key, nonce, plaintext or other secret is ever placed in an error.

use core::fmt;

/// Why an operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before a complete item was read.
    Truncated,
    /// The input is malformed, or authentication failed.
    Invalid(&'static str),
    /// The request is well formed but not supported.
    Unsupported(&'static str),
    /// A length exceeds what the algorithm or the encoding allows.
    TooLong(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::Invalid(what) => write!(f, "invalid: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
        }
    }
}

impl core::error::Error for Error {}
