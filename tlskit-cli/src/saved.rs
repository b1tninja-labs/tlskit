//! What `tlskit diff --against FILE` reads: a saved observation, or a saved chain.
//!
//! The saved format is what the tool itself writes, so nothing has to be converted by hand:
//!
//! * the file `tlskit cert HOST:PORT --save FILE` writes (the `observation` object alone), or the stdout of
//!   `tlskit cert HOST:PORT --json` (its lines `connected`, `observation` and `result`; the `observation` object is the
//!   one that is read, on one line or reformatted over several);
//! * the object of `tlskit cert FILE --json` (`"event":"cert"` with `certificates`): a chain without a connection;
//! * the PEM text of `--save-chain`, or one DER certificate: a chain without a connection.
//!
//! Either way the result is a list of [`Facts`]: named values, the same names and the same texts that a live
//! observation gives ([`facts_of_observation`] is applied to the JSON of a live [`crate::observe::Observation`] too),
//! so a saved value and a live one are equal exactly when the tool would have printed the same thing.
//!
//! The file is not trusted to be well formed. It is bounded in size ([`MAX_SAVED`]), in nesting ([`MAX_DEPTH`]), in
//! the number of values ([`MAX_NODES`]) and in the length of the chain ([`MAX_CHAIN`]); the JSON reader takes the
//! grammar of RFC 8259 and nothing more, refuses an object that names a member twice (RFC 8259 section 4: what a
//! reader makes of one is unpredictable, and a file that shows one value to a person and another to this tool is not a
//! baseline), refuses a `\u` escape that is half of a surrogate pair, and refuses a number that is not a whole number
//! (the saved format has none). Error messages give a position, never the content.

use std::collections::BTreeSet;

use crate::certs;
use crate::common::chain_json;
use crate::json::Json;

/// The most octets of a saved file.
pub const MAX_SAVED: usize = 4 << 20;
/// The deepest nesting of arrays and objects the reader follows.
pub const MAX_DEPTH: usize = 32;
/// The most JSON values (of any kind) in one file.
pub const MAX_NODES: usize = 100_000;
/// The most certificates of a saved chain.
pub const MAX_CHAIN: usize = 64;

/// The connection fields, in the order they are compared and shown: the name here, and the member of the
/// `observation` object it is read from.
pub const CONNECTION_FIELDS: &[(&str, &str)] = &[
    ("version", "version"),
    ("suite", "suite"),
    ("group", "group"),
    ("sigalg", "signature_scheme"),
    ("alpn", "alpn"),
];

/// The field that says whether an OCSP response was stapled.
pub const OCSP_FIELD: &str = "ocsp";
/// The field that holds the number of certificates.
pub const CHAIN_LENGTH_FIELD: &str = "chain-length";

/// The fields of one certificate, in order: the name after `cert[N].`, and the member of a chain entry.
pub const CERT_FIELDS: &[(&str, &str)] = &[
    ("fingerprint", "sha256"),
    ("spki-fingerprint", "spki_sha256"),
    ("subject", "subject"),
    ("issuer", "issuer"),
    ("serial", "serial"),
    ("not-before", "not_before"),
    ("not-after", "not_after"),
    ("key", "public_key"),
];

/// The field of one certificate that holds its names, joined with `, `.
pub const SANS_FIELD: &str = "sans";

/// The name of a certificate field: `cert[1].not-after`.
#[must_use]
pub fn cert_field(index: usize, name: &str) -> String {
    format!("cert[{index}].{name}")
}

/// One value of a comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    /// A text.
    Text(String),
    /// Known to have no value: no ALPN protocol, no stapled response, a certificate that could not be read.
    Null,
    /// A field of a certificate the chain does not have (the chain is shorter).
    Absent,
}

/// The named values of one observation or of one saved file. A name that is missing is not known, which is not the
/// same as [`Val::Null`]: a saved chain knows nothing about the connection, and is not compared on it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The values, in the order they were read.
    pub fields: Vec<(String, Val)>,
    /// The number of certificates.
    pub chain_len: usize,
}

impl Facts {
    /// The value of `name`: `None` when this side does not know it. A field of a certificate beyond the end of the
    /// chain is [`Val::Absent`].
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Val> {
        if let Some((_, v)) = self.fields.iter().find(|(n, _)| n == name) {
            return Some(v.clone());
        }
        let index: usize = name
            .strip_prefix("cert[")?
            .split_once(']')?
            .0
            .parse()
            .ok()?;
        (index >= self.chain_len).then_some(Val::Absent)
    }
}

// ---- the JSON reader ----

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
    nodes: usize,
}

type Read<T> = Result<T, String>;

impl Reader<'_> {
    fn err<T>(&self, what: &str) -> Read<T> {
        Err(format!("{what} at octet {}", self.i))
    }

    /// RFC 8259 section 2: space, tab, line feed, carriage return.
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn literal(&mut self, word: &str, v: Json) -> Read<Json> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            self.err("not a JSON value")
        }
    }

    fn value(&mut self, depth: usize) -> Read<Json> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(format!("more than {MAX_NODES} JSON values"));
        }
        self.ws();
        match self.b.get(self.i) {
            None => self.err("the JSON text ends early"),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'"') => self.string().map(Json::Str),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => {
                if depth >= MAX_DEPTH {
                    return Err(format!("nested more than {MAX_DEPTH} deep"));
                }
                self.i += 1;
                let mut v = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Json::Arr(v));
                }
                loop {
                    v.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(v));
                        }
                        _ => return self.err("expected `,` or `]`"),
                    }
                }
            }
            Some(b'{') => {
                if depth >= MAX_DEPTH {
                    return Err(format!("nested more than {MAX_DEPTH} deep"));
                }
                self.i += 1;
                let mut v: Vec<(String, Json)> = Vec::new();
                // The names seen, beside the members in their order: looking a name up among the members would cost a
                // file with one very wide object the square of its width.
                let mut seen: BTreeSet<String> = BTreeSet::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(v));
                }
                loop {
                    self.ws();
                    if self.b.get(self.i) != Some(&b'"') {
                        return self.err("expected a member name");
                    }
                    let name = self.string()?;
                    if !seen.insert(name.clone()) {
                        return self.err("an object names a member twice");
                    }
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') {
                        return self.err("expected `:`");
                    }
                    self.i += 1;
                    let value = self.value(depth + 1)?;
                    v.push((name, value));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(v));
                        }
                        _ => return self.err("expected `,` or `}`"),
                    }
                }
            }
            Some(_) => self.err("not a JSON value"),
        }
    }

    /// RFC 8259 section 6: `[ minus ] int [ frac ] [ exp ]`, of which this reader takes the whole numbers that fit
    /// 64 bits (section 9 lets a parser limit the range of numbers).
    fn number(&mut self) -> Read<Json> {
        let start = self.i;
        let negative = self.b.get(self.i) == Some(&b'-');
        if negative {
            self.i += 1;
        }
        let digits = self.i;
        while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let int = &self.b[digits..self.i];
        if int.is_empty() || (int.len() > 1 && int[0] == b'0') {
            self.i = start;
            return self.err("not a JSON number");
        }
        if matches!(self.b.get(self.i), Some(b'.' | b'e' | b'E')) {
            return self.err("a number that is not a whole number");
        }
        // Only ASCII digits, so the slice is text.
        let text = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("");
        let parsed = if negative {
            text.parse::<i64>().map(Json::Int).ok()
        } else {
            text.parse::<u64>().map(Json::UInt).ok()
        };
        if let Some(v) = parsed {
            return Ok(v);
        }
        self.i = start;
        self.err("a number that does not fit 64 bits")
    }

    fn hex4(&mut self) -> Read<u32> {
        let Some(h) = self.b.get(self.i..self.i + 4) else {
            return self.err("a `\\u` escape that ends early");
        };
        let mut n = 0u32;
        for &c in h {
            let Some(d) = char::from(c).to_digit(16) else {
                return self.err("a `\\u` escape that is not four hex digits");
            };
            n = n * 16 + d;
        }
        self.i += 4;
        Ok(n)
    }

    /// RFC 8259 section 7. The cursor is on the opening quotation mark.
    fn string(&mut self) -> Read<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let run = self.i;
            while !matches!(self.b.get(self.i), None | Some(b'"' | b'\\' | 0..=0x1f)) {
                self.i += 1;
            }
            // The input is a `str`, and the run ends before an ASCII octet, so it is whole characters.
            out.push_str(std::str::from_utf8(&self.b[run..self.i]).unwrap_or(""));
            match self.b.get(self.i) {
                None => return self.err("a string that does not end"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let Some(&e) = self.b.get(self.i) else {
                        return self.err("a string that does not end");
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.escaped_char()?),
                        _ => {
                            self.i -= 1;
                            return self.err("an escape that JSON does not have");
                        }
                    }
                }
                Some(_) => return self.err("a control character inside a string"),
            }
        }
    }

    /// The character of a `\uXXXX` escape whose `\u` was just read: one escape for the Basic Multilingual Plane, two
    /// (a surrogate pair) beyond it (RFC 8259 section 7). Half a pair is refused (section 8.2: unpredictable).
    fn escaped_char(&mut self) -> Read<char> {
        let first = self.hex4()?;
        let code = match first {
            0xd800..=0xdbff => {
                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                    return self.err("half of a surrogate pair");
                }
                self.i += 2;
                let second = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return self.err("half of a surrogate pair");
                }
                0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            }
            0xdc00..=0xdfff => return self.err("half of a surrogate pair"),
            n => n,
        };
        match char::from_u32(code) {
            Some(c) => Ok(c),
            None => self.err("an escape that is not a character"),
        }
    }
}

/// Reads the JSON texts of `text`, one after another with only whitespace between them: the lines the tool writes, or
/// the same objects reformatted. A byte order mark at the start is skipped (RFC 8259 section 8.1 allows a parser to).
///
/// # Errors
///
/// Anything that is not JSON, or is beyond the bounds of this module; the message has the position.
pub fn parse_values(text: &str) -> Result<Vec<Json>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut r = Reader {
        b: text.as_bytes(),
        i: 0,
        nodes: 0,
    };
    let mut v = Vec::new();
    loop {
        r.ws();
        if r.i == r.b.len() {
            return Ok(v);
        }
        v.push(r.value(0)?);
        // Two texts are separated: `1 2` is two, `12` is one, and `{}{}` is nothing the tool writes.
        if !matches!(r.b.get(r.i), None | Some(b' ' | b'\t' | b'\n' | b'\r')) {
            return r.err("something follows a JSON text without whitespace");
        }
    }
}

// ---- from JSON to facts ----

fn member<'a>(o: &'a Json, name: &str) -> Option<&'a Json> {
    match o {
        Json::Obj(m) => m.iter().find(|(n, _)| n == name).map(|(_, v)| v),
        _ => None,
    }
}

/// A member that is a string or `null`; `None` when the object does not have it.
fn text_member(o: &Json, name: &str, what: &str) -> Result<Option<Val>, String> {
    match member(o, name) {
        None => Ok(None),
        Some(Json::Null) => Ok(Some(Val::Null)),
        Some(Json::Str(s)) => Ok(Some(Val::Text(s.clone()))),
        Some(_) => Err(format!("`{name}` of {what} is not a string")),
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The facts of a chain as [`chain_json`] writes it: an array with one object per certificate.
///
/// # Errors
///
/// Not an array of objects, more than [`MAX_CHAIN`] entries, an entry without a `sha256` of 64 hex digits (the
/// fingerprint is what identifies a certificate: a saved chain without it could not notice a replacement), or a
/// member of the wrong type.
pub fn facts_of_chain(chain: &Json) -> Result<Facts, String> {
    let Json::Arr(entries) = chain else {
        return Err("the chain is not an array".to_owned());
    };
    if entries.len() > MAX_CHAIN {
        return Err(format!("a chain of more than {MAX_CHAIN} certificates"));
    }
    let mut facts = Facts {
        fields: vec![(
            CHAIN_LENGTH_FIELD.to_owned(),
            Val::Text(entries.len().to_string()),
        )],
        chain_len: entries.len(),
    };
    for (i, e) in entries.iter().enumerate() {
        let what = format!("certificate [{i}]");
        if !matches!(e, Json::Obj(_)) {
            return Err(format!("{what} is not an object"));
        }
        match member(e, "sha256") {
            Some(Json::Str(s)) if is_sha256_hex(s) => {}
            _ => return Err(format!("{what} has no `sha256` of 64 hex digits")),
        }
        for (name, key) in CERT_FIELDS {
            if let Some(v) = text_member(e, key, &what)? {
                let v = match v {
                    // Hex is compared without regard to case.
                    Val::Text(s) if key.ends_with("sha256") => Val::Text(s.to_ascii_lowercase()),
                    v => v,
                };
                facts.fields.push((cert_field(i, name), v));
            }
        }
        match member(e, "sans") {
            None => {}
            Some(Json::Arr(names)) => {
                let mut texts = Vec::with_capacity(names.len());
                for n in names {
                    let Json::Str(s) = n else {
                        return Err(format!(
                            "`sans` of {what} holds something that is no string"
                        ));
                    };
                    texts.push(s.as_str());
                }
                let v = if texts.is_empty() {
                    Val::Null
                } else {
                    Val::Text(texts.join(", "))
                };
                facts.fields.push((cert_field(i, SANS_FIELD), v));
            }
            Some(_) => return Err(format!("`sans` of {what} is not an array")),
        }
    }
    Ok(facts)
}

/// The facts of an `observation` object ([`crate::observe::Observation::json`]): the connection fields it has, then
/// the chain.
///
/// # Errors
///
/// Not an object, no `chain`, or a member of the wrong type.
pub fn facts_of_observation(o: &Json) -> Result<Facts, String> {
    if !matches!(o, Json::Obj(_)) {
        return Err("the observation is not an object".to_owned());
    }
    let what = "the observation";
    let mut fields = Vec::new();
    for (name, key) in CONNECTION_FIELDS {
        if let Some(v) = text_member(o, key, what)? {
            fields.push(((*name).to_owned(), v));
        }
    }
    match member(o, "ocsp") {
        None => {}
        Some(Json::Arr(a)) => fields.push((
            OCSP_FIELD.to_owned(),
            if a.is_empty() {
                Val::Null
            } else {
                Val::Text("stapled".to_owned())
            },
        )),
        Some(_) => return Err(format!("`ocsp` of {what} is not an array")),
    }
    let chain = member(o, "chain").ok_or_else(|| format!("{what} has no `chain`"))?;
    let mut facts = facts_of_chain(chain)?;
    fields.append(&mut facts.fields);
    facts.fields = fields;
    Ok(facts)
}

// ---- the saved file ----

/// What kind of file was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedKind {
    /// An `observation` object, from `tlskit cert HOST:PORT --json`.
    Observation,
    /// A `cert` object, from `tlskit cert FILE --json`.
    Certificates,
    /// `CERTIFICATE` PEM blocks, from `--save-chain`.
    Pem,
    /// One DER certificate.
    Der,
}

impl SavedKind {
    /// The word of the JSON field `format`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Observation => "observation",
            Self::Certificates => "certificates",
            Self::Pem => "pem",
            Self::Der => "der",
        }
    }

    /// The words of the report.
    #[must_use]
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::Observation => "a saved observation: connection and chain",
            Self::Certificates => "saved certificates: the chain only",
            Self::Pem => "a PEM chain: the chain only",
            Self::Der => "a DER certificate: the chain only",
        }
    }
}

/// A saved file, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    /// What it was.
    pub kind: SavedKind,
    /// What it holds.
    pub facts: Facts,
}

fn event_of(o: &Json) -> Option<&str> {
    match member(o, "event") {
        Some(Json::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn load_json(text: &str) -> Result<Saved, String> {
    let values = parse_values(text).map_err(|e| format!("not the JSON this tool writes: {e}"))?;
    let mut found: Vec<&Json> = values
        .iter()
        .filter(|v| matches!(event_of(v), Some("observation" | "cert")))
        .collect();
    let one = match (found.pop(), found.is_empty()) {
        (Some(v), true) => v,
        (Some(_), false) => {
            return Err(
                "more than one observation: a saved file holds one, as `tlskit cert HOST:PORT --json` writes it"
                    .to_owned(),
            );
        }
        (None, _) => {
            return Err(
                "no `observation` object: save one with `tlskit cert HOST:PORT --save FILE` (a run that failed writes none)"
                    .to_owned(),
            );
        }
    };
    if event_of(one) == Some("observation") {
        return Ok(Saved {
            kind: SavedKind::Observation,
            facts: facts_of_observation(one)?,
        });
    }
    let certs = member(one, "certificates")
        .ok_or_else(|| "the `cert` object has no `certificates`".to_owned())?;
    Ok(Saved {
        kind: SavedKind::Certificates,
        facts: facts_of_chain(certs)?,
    })
}

/// Reads a saved file: JSON when its first character is `{`, otherwise PEM text or one DER certificate.
///
/// # Errors
///
/// More than [`MAX_SAVED`] octets, JSON that is not a saved observation, or certificates that cannot be read (every
/// certificate of a saved chain has to parse: a baseline that cannot be read cannot be compared with).
pub fn load(raw: &[u8]) -> Result<Saved, String> {
    if raw.len() > MAX_SAVED {
        return Err(format!("larger than {MAX_SAVED} octets"));
    }
    // The byte order mark of UTF-16 (the encoding form RFC 8259 section 8.1 does not allow between systems): what a
    // redirect in Windows PowerShell writes. It is named, because the generic message below would not help.
    if raw.starts_with(&[0xff, 0xfe]) || raw.starts_with(&[0xfe, 0xff]) {
        return Err(
            "the file is UTF-16 text (it starts with a UTF-16 byte order mark), as a shell redirect on Windows writes it; this tool reads UTF-8. Save the observation with `tlskit cert HOST:PORT --save FILE`, or the chain with `--save-chain FILE`"
                .to_owned(),
        );
    }
    let lead = raw
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(raw)
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    if lead == Some(&b'{') {
        let text = std::str::from_utf8(raw).map_err(|_| "JSON that is not UTF-8".to_owned())?;
        return load_json(text);
    }
    let is_pem = raw.windows(11).take(4096).any(|w| w == b"-----BEGIN ");
    let bad = |e: String| {
        format!(
            "neither a saved observation (`tlskit cert HOST:PORT --save FILE`), nor a PEM chain (`--save-chain`), nor a DER certificate: {e}"
        )
    };
    let chain = certs::certificates_from_bytes(raw).map_err(bad)?;
    if chain.len() > MAX_CHAIN {
        return Err(format!("a chain of more than {MAX_CHAIN} certificates"));
    }
    for (i, der) in chain.iter().enumerate() {
        tlskit_pki::summary::summarize(der)
            .map_err(|e| bad(format!("certificate [{i}] could not be read: {e}")))?;
    }
    Ok(Saved {
        kind: if is_pem {
            SavedKind::Pem
        } else {
            SavedKind::Der
        },
        facts: facts_of_chain(&chain_json(&chain))?,
    })
}
