//! The crate error type.

use core::fmt;

/// An error from a tlskit operation.
///
/// Messages are fixed strings: no variant carries key material, plaintext or any other secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ended before a complete item was read.
    Truncated,
    /// The input or an argument is not valid.
    Invalid(&'static str),
    /// The input is valid but names something this crate does not implement.
    Unsupported(&'static str),
    /// A length exceeds what the format or algorithm can carry.
    TooLong(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
        }
    }
}

impl core::error::Error for Error {}
