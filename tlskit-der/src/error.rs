//! Typed errors. None carries input octets, so no secret reaches an error value or its `Display`.

use core::fmt;

/// Why PEM text was refused. RFC 7468 §2, §3 (Figure 1 and Figure 3), `docs/notes/tlskit-der.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PemError {
    /// The input is larger than [`crate::pem::MAX_INPUT`].
    TooLarge,
    /// No `-----BEGIN ` line.
    NoBlock,
    /// A line starting `-----BEGIN ` that is not a well-formed boundary (RFC 7468 §2¶3, §3 `preeb`).
    BadBegin,
    /// A label outside the `label` production of RFC 7468 §3¶9.
    BadLabel,
    /// The block has no matching `-----END ` line.
    MissingEnd,
    /// The `-----END ` label differs from the `-----BEGIN ` label (RFC 7468 §2¶2 lets a parser ignore
    /// the difference; this one refuses it).
    LabelMismatch,
    /// A header line (a colon in the body): the legacy PEM of RFC 1421, which RFC 7468 §2¶5 excludes.
    /// An encrypted traditional key (`Proc-Type:`, `DEK-Info:`) ends up here.
    EncapsulatedHeader,
    /// An empty line inside the base64 text, or a line with whitespace inside it.
    BadLine,
    /// A character outside the base64 alphabet, or `=` anywhere but the end.
    BadBase64,
    /// The base64 length is not a multiple of four, or the padding is wrong.
    BadPadding,
    /// The unused bits of the last base64 character are not zero (RFC 4648 §3.5, a canonical encoding).
    NonCanonical,
    /// Text other than blank lines between two blocks or after the last (RFC 7468 §2¶1 allows text
    /// before the first block only).
    Garbage,
    /// The base64 text of a block is empty.
    EmptyBody,
}

/// Why a read, a key load or a summary failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// PEM text was refused.
    Pem(PemError),
    /// berkit refused the DER encoding.
    Der(berkit::Error),
    /// x509read refused the certificate.
    Certificate(x509read::Error),
    /// The encoding is DER but not the structure that was asked for.
    Invalid(&'static str),
    /// Well formed but outside what this crate handles (a curve, a key type, multi-prime RSA ...).
    Unsupported(&'static str),
    /// The key is encrypted (`ENCRYPTED PRIVATE KEY`, an `EncryptedPrivateKeyInfo`, or a legacy
    /// `Proc-Type: 4,ENCRYPTED` PEM). Decrypt it first; this crate has no password input.
    EncryptedKey,
    /// tlskit refused the key material (a scalar out of range, a modulus it does not accept ...).
    KeyRejected,
}

impl fmt::Display for PemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "PEM input too large",
            Self::NoBlock => "no PEM block found",
            Self::BadBegin => "malformed PEM BEGIN line",
            Self::BadLabel => "malformed PEM label",
            Self::MissingEnd => "PEM block has no END line",
            Self::LabelMismatch => "PEM BEGIN and END labels differ",
            Self::EncapsulatedHeader => {
                "PEM header lines (legacy encapsulated headers) are not supported"
            }
            Self::BadLine => "malformed base64 line in PEM block",
            Self::BadBase64 => "invalid base64 character in PEM block",
            Self::BadPadding => "invalid base64 length or padding",
            Self::NonCanonical => "non-canonical base64 (nonzero trailing bits)",
            Self::Garbage => "unexpected text between or after PEM blocks",
            Self::EmptyBody => "empty PEM block",
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(e) => write!(f, "PEM: {e}"),
            Self::Der(e) => write!(f, "DER: {e}"),
            Self::Certificate(e) => write!(f, "certificate: {e}"),
            Self::Invalid(s) => write!(f, "invalid structure: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
            Self::EncryptedKey => f.write_str("the private key is encrypted; decrypt it first"),
            Self::KeyRejected => f.write_str("the key material was refused"),
        }
    }
}

impl std::error::Error for PemError {}
impl std::error::Error for Error {}

impl From<PemError> for Error {
    fn from(e: PemError) -> Self {
        Self::Pem(e)
    }
}
impl From<berkit::Error> for Error {
    fn from(e: berkit::Error) -> Self {
        Self::Der(e)
    }
}
impl From<x509read::Error> for Error {
    fn from(e: x509read::Error) -> Self {
        Self::Certificate(e)
    }
}

/// The crate's result type.
pub type Result<T> = core::result::Result<T, Error>;
