//! The crate-wide error type.
//!
//! Errors carry a fixed description chosen by the code that raised them. They never carry input bytes, so a
//! secret that reached a failing path cannot reach a log through an error.

use core::fmt;

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ended before a complete value was read.
    Truncated,
    /// The input is well formed enough to read but is not acceptable.
    Invalid(&'static str),
    /// The input asks for something this crate does not implement.
    Unsupported(&'static str),
    /// A length or count exceeds what the encoding or the implementation allows.
    TooLong(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::Invalid(why) => write!(f, "invalid input: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
        }
    }
}

impl core::error::Error for Error {}
