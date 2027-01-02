//! The public types stay open to growth (ROADMAP D33): every public struct a caller could write as a literal and every
//! public enum is `#[non_exhaustive]`, unless it is listed here with the reason it is closed. `tlskit-cli` is left out:
//! its library is not a supported API (D40).
//!
//! The sources are read as text with `std` only, so the test relies on `rustfmt`'s layout: a declaration starts a line
//! with `pub struct` or `pub enum`, and ends with `;` or with a `}` at the same indentation.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Public structs a caller may write as a literal, and why they may stay so.
const CLOSED_STRUCTS: &[(&str, &str)] = &[
    // One code point of a registry: the field is the whole type.
    ("auth::CertificateType", "code point"),
    ("auth::SignatureScheme", "code point"),
    ("tls12_msg::CipherSuite", "code point"),
    ("tls12_msg::NamedGroup", "code point"),
    ("tls13::CipherSuite", "code point"),
    ("tls13::NamedGroup", "code point"),
    // The members are the fields of a protocol structure or of a computation, fixed by its specification.
    ("cbc::Tls12Padding", "wire"),
    ("dtls13::CiphertextRecord", "wire"),
    ("dtls13::PlaintextRecord", "wire"),
    ("dtls13_handshake::SessionTicket", "wire"),
    ("dtls_cookie::ClientHelloFields", "wire"),
    ("dtls_cookie::HelloVerifyRequest", "wire"),
    ("dtls_frag::Fragment", "wire"),
    ("dtls_frag::Message", "wire"),
    ("record::HandshakeMessage", "wire"),
    ("record::RecordHeader", "wire"),
    ("record_dtls::DtlsHeader", "wire"),
    ("record_tls12::Tls12KeyBlock", "wire"),
    ("resume::DecodedOfferedPsks", "wire"),
    ("resume::NewSessionTicket", "wire"),
    ("resume::PskIdentity", "wire"),
    ("tls12_msg::CertificateRequest", "wire"),
    ("tls12_msg::EcdheServerKeyExchange", "wire"),
    ("tls12_msg::ServerHello", "wire"),
    // Named by value, with nothing to add.
    ("tls13_server::NameSelector", "unit"),
    ("tlskit-io::engine::EarlyData", "newtype of the octets"),
    ("tlskit-io::random::OsRandom", "unit"),
    ("tlskit-pki::ct::Sct", "wire"),
    ("tlskit-pki::verifier::TlskitDigests", "unit"),
];

/// Public enums a caller may match without a wildcard, and why.
const CLOSED_ENUMS: &[(&str, &str)] = &[
    // Security decisions and instructions: a caller that meets a new case must not fall through a `_` arm.
    ("auth::Verdict", "decision"),
    ("dtls_cookie::Verdict", "decision"),
    ("dtls_timer::Action", "instruction"),
    ("tls12::Output", "instruction"),
    ("tls13::Action", "instruction"),
    ("dtls13::ForgeryStatus", "decision"),
    ("dtls13_assoc::Delivery", "decision"),
    ("dtls_assoc::Delivery", "decision"),
    ("dtls_frag::Accepted", "decision"),
    ("record_dtls::ReplayCheck", "decision"),
    (
        "dtls13_client::EarlyState",
        "decides whether data is sent again",
    ),
    (
        "tls13::EarlyDataStatus",
        "decides whether data is sent again",
    ),
    (
        "tlskit-io::engine::DatagramEvent",
        "0-RTT data is kept apart",
    ),
    // Closed by the protocol or by the meaning of the type.
    ("auth::ProtocolVersion", "versions"),
    ("dtls13::FirstOctet", "wire"),
    ("dtls13::Record13", "wire"),
    ("dtls_dual::Version", "versions"),
    ("dtls_timer::Role", "two roles"),
    ("dtls_timer::State", "RFC state machine"),
    ("exporter::CertSignatureHash", "RFC 9266 cases"),
    ("record::ContentType", "wire"),
    ("record::Endpoint", "two ends"),
    ("record::RecordVersionPolicy", "strict or lenient"),
    ("resume::KdfHash", "TLS 1.3 suite hashes"),
    ("resume::PskKeyExchangeMode", "two modes"),
    ("spki::Curve", "curves of the signature schemes"),
    ("spki::PssHash", "hashes of the signature schemes"),
    ("tls::ExtendedMainSecret", "policy strictness"),
    ("tls::LegacyTls", "refused or allowed"),
    ("tls10::LegacyVersion", "two versions"),
    ("tls10_server::ServerKey", "keys of the legacy suites"),
    ("tls12_msg::MaxFragmentLength", "RFC 6066 values"),
    ("tls12_server::SignerKind", "keys of the TLS 1.2 suites"),
    ("tls13::Level", "key schedule levels"),
    ("tlskit-pki::ct::Status", "decision"),
    ("tlskit-pki::ct::Entry", "wire"),
    ("tlskit-pki::ocsp::Responder", "wire"),
    ("tlskit-pki::ocsp::Status", "wire"),
    ("tlskit-pki::trust::files::Kind", "file or directory"),
];

struct Decl {
    /// `module::Name`, with the member crate's name in front outside the core.
    name: String,
    is_enum: bool,
    non_exhaustive: bool,
    /// The text from the declaration line to the line that ends it.
    body: String,
    /// The whole file.
    file: String,
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn declarations() -> Vec<Decl> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for member in ["", "tlskit-io", "tlskit-pki", "tlskit-schannel"] {
        let src = root.join(member).join("src");
        let mut files = Vec::new();
        sources(&src, &mut files);
        for path in files {
            let text = std::fs::read_to_string(&path)
                .unwrap()
                .replace("\r\n", "\n");
            let module = path
                .strip_prefix(&src)
                .unwrap()
                .with_extension("")
                .to_string_lossy()
                .replace(['/', '\\'], "::");
            let prefix = if member.is_empty() {
                module
            } else {
                format!("{member}::{module}")
            };
            found.extend(in_file(&prefix, &text));
        }
    }
    found
}

fn in_file(prefix: &str, text: &str) -> Vec<Decl> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let code = line.trim_start();
        let (is_enum, rest) = if let Some(r) = code.strip_prefix("pub enum ") {
            (true, r)
        } else if let Some(r) = code.strip_prefix("pub struct ") {
            (false, r)
        } else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let indent = line.len() - code.len();
        let non_exhaustive = lines[..i]
            .iter()
            .rev()
            .map(|l| l.trim_start())
            .take_while(|l| !(l.is_empty() || l.ends_with('}') || l.ends_with(';')))
            .any(|l| l == "#[non_exhaustive]");
        let end = if line.trim_end().ends_with(';') {
            i
        } else {
            let close = format!("{}}}", " ".repeat(indent));
            (i + 1..lines.len())
                .find(|&j| lines[j] == close || lines[j].trim_end().ends_with("{}"))
                .unwrap_or(i)
        };
        found.push(Decl {
            name: format!("{prefix}::{name}"),
            is_enum,
            non_exhaustive,
            body: lines[i..=end].join("\n"),
            file: text.to_owned(),
        });
    }
    found
}

/// The names of the `pub` fields of a struct with named fields.
fn public_fields(body: &str) -> Vec<&str> {
    body.lines()
        .filter_map(|l| l.trim_start().strip_prefix("pub "))
        .filter_map(|l| l.split_once(": "))
        .map(|(name, _)| name)
        .filter(|n| n.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .collect()
}

/// Whether code outside the crate can write the struct as a literal or name it as a value: no field is private.
fn literal_constructible(body: &str) -> bool {
    let head = body.lines().next().unwrap_or_default();
    if head.ends_with(';') {
        return match head.split_once('(') {
            // A tuple struct: every part is `pub`.
            Some((_, parts)) => parts
                .trim_end_matches(");")
                .split(", ")
                .all(|p| p.starts_with("pub ")),
            None => true,
        };
    }
    body.lines()
        .skip(1)
        .map(str::trim_start)
        .filter(|l| l.contains(": ") && !l.starts_with("//") && !l.starts_with('#'))
        .all(|l| l.starts_with("pub "))
}

fn check(is_enum: bool, closed: &[(&str, &str)]) {
    let decls = declarations();
    let open: BTreeSet<&str> = decls
        .iter()
        .filter(|d| d.is_enum == is_enum && !d.non_exhaustive)
        .filter(|d| is_enum || literal_constructible(&d.body))
        .map(|d| d.name.as_str())
        .collect();
    let listed: BTreeSet<&str> = closed.iter().map(|(n, _)| *n).collect();
    let unmarked: Vec<_> = open.difference(&listed).collect();
    assert!(
        unmarked.is_empty(),
        "mark these #[non_exhaustive] (with a constructor and setters where a caller builds one), or list them in \
         tests/api_freeze.rs with the reason they are closed: {unmarked:?}"
    );
    let stale: Vec<_> = listed.difference(&open).collect();
    assert!(
        stale.is_empty(),
        "listed as closed, but gone or marked: {stale:?}"
    );
}

#[test]
fn a_public_struct_is_non_exhaustive_or_listed() {
    check(false, CLOSED_STRUCTS);
}

#[test]
fn a_public_enum_is_non_exhaustive_or_listed() {
    check(true, CLOSED_ENUMS);
}

/// A type with `setters!` has a setter, or a `with_` method of its own, for every public field.
#[test]
fn a_configuration_type_has_a_setter_for_every_field() {
    let mut types = 0;
    let mut missing = Vec::new();
    for d in declarations().iter().filter(|d| !d.is_enum) {
        let short = d.name.rsplit("::").next().unwrap_or_default();
        // The inherent impl blocks of this type.
        let impls: String = d
            .file
            .split("\nimpl")
            .skip(1)
            .filter(|b| {
                let head = b.lines().next().unwrap_or_default();
                !head.contains(" for ") && head.split([' ', '<', '>']).any(|word| word == short)
            })
            .map(|b| b.split("\n}").next().unwrap_or_default())
            .collect();
        if !impls.contains("setters!") {
            continue;
        }
        types += 1;
        for field in public_fields(&d.body) {
            let by_macro = impls.contains(&format!("=> {field}: "));
            let by_hand = impls.contains(&format!("fn with_{field}("));
            if !by_macro && !by_hand {
                missing.push(format!("{}.{field}", d.name));
            }
        }
    }
    assert!(types >= 35, "only {types} configuration types were found");
    assert!(missing.is_empty(), "no setter: {missing:?}");
}

/// The reader of the sources finds what it should in a sample, so that a silent miss cannot pass the checks above.
#[test]
fn the_source_reader_sees_marks_and_private_fields() {
    let sample = "/// d\n#[derive(Debug)]\n#[non_exhaustive]\npub struct A {\n    pub a: u8,\n}\n\n\
                  pub struct B {\n    pub b: u8,\n}\n\npub struct C {\n    pub b: u8,\n    c: u8,\n}\n\n\
                  pub struct D(pub u16);\npub struct E([u8; 32]);\npub enum F {\n    G,\n}\n";
    let got: Vec<(String, bool, bool)> = in_file("m", sample)
        .iter()
        .map(|d| {
            (
                d.name.clone(),
                d.non_exhaustive,
                !d.is_enum && literal_constructible(&d.body),
            )
        })
        .collect();
    let want = [
        ("m::A", true, true),
        ("m::B", false, true),
        ("m::C", false, false),
        ("m::D", false, true),
        ("m::E", false, false),
        ("m::F", false, false),
    ];
    let want: Vec<(String, bool, bool)> = want
        .iter()
        .map(|(n, m, l)| ((*n).to_owned(), *m, *l))
        .collect();
    assert_eq!(got, want);
}
