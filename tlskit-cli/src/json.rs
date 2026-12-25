//! A minimal JSON encoder (RFC 8259 text, strictly escaped). The tools write JSON only; nothing here parses it.

use std::fmt::Write as _;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An unsigned integer.
    UInt(u64),
    /// A signed integer (days left can be negative).
    Int(i64),
    /// A string (always valid UTF-8 in Rust; escaped on output).
    Str(String),
    /// An array.
    Arr(Vec<Json>),
    /// An object; the order of the members is kept.
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// A string value.
    #[must_use]
    pub fn str(s: impl Into<String>) -> Self {
        Self::Str(s.into())
    }

    /// `null` for `None`.
    #[must_use]
    pub fn opt_str(s: Option<impl Into<String>>) -> Self {
        s.map_or(Self::Null, |s| Self::Str(s.into()))
    }

    /// An object from members.
    #[must_use]
    pub fn obj(members: Vec<(&str, Json)>) -> Self {
        Self::Obj(
            members
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        )
    }

    /// The compact text (no whitespace, one line).
    #[must_use]
    pub fn encode(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::UInt(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => escape_into(s, out),
            Self::Arr(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Self::Obj(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    escape_into(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// The line and paragraph separators and the bidirectional formatting characters (U+061C, U+200E, U+200F, U+202A to
/// U+202E, U+2066 to U+2069): all of them are in the Basic Multilingual Plane, so `\uXXXX` writes each losslessly.
const fn is_format_control(c: char) -> bool {
    matches!(
        c as u32,
        0x2028 | 0x2029 | 0x061c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069
    )
}

/// Writes `s` as a JSON string literal: `"` and `\` escaped, every control character (below U+0020, U+007F and U+0080
/// to U+009F) as `\u00XX` (with the short forms `\n`, `\r`, `\t`, `\b`, `\f`), and the separators and bidirectional
/// formatting characters of [`is_format_control`] escaped too: the line stays one line for every reader, and a name
/// from a certificate cannot reorder what a terminal shows of it. The escapes are lossless: a parser gives the text back.
fn escape_into(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c.is_control() || is_format_control(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
