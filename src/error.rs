//! The crate-wide error type.
//!
//! Errors carry static descriptions only. Nothing that came from a secret (key material, plaintext,
//! a padding byte that failed to match) is ever placed in an error value.

use core::fmt;

/// Why an operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ended before the structure did.
    Truncated,
    /// The input is well-formed enough to read but violates a rule; the text names the rule.
    Invalid(&'static str),
    /// The input is valid but names something this crate does not implement.
    Unsupported(&'static str),
    /// A length or size limit was exceeded; the text names the limit.
    TooLong(&'static str),
}

/// The crate-wide result type.
pub type Result<T> = core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
        }
    }
}

impl core::error::Error for Error {}
