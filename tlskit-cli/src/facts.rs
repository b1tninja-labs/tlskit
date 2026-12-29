//! `tlskit suites`, `groups`, `sigalgs` and `versions`: what this build can negotiate, without a network.
//!
//! Nothing here is a list kept by hand of what is supported. Whether a cipher suite or a group works with a protocol
//! version is asked of the library: an offer of that one value is built ([`tlskit::tls::Config`]) and a client engine
//! is started on it ([`tlskit::tls::Client::new`]); the value is listed for the version when both agree. Whether a
//! signature scheme can be verified is asked of [`tlskit::sigverify`], under the policy this tool verifies with
//! ([`crate::certs::leaf_policy`]). What is in the default offer is read from [`tlskit::tls::Config::builder`]. The
//! names are the tool's name tables ([`crate::names`]), which also give the candidates for suites; the candidates for
//! groups and signature schemes are the code points the library names. `tlskit-cli/tests/facts.rs` tries all 65536
//! values of each kind and fails when the engines accept one that is not listed.

use std::io::Write;

use tlskit::Alert;
use tlskit::auth::SignatureScheme;
use tlskit::rsa::RsaVerifyPolicy;
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{self, ProtocolVersion};
use tlskit_io::random;

use crate::args::{Args, Flag, Spec};
use crate::certs::leaf_policy;
use crate::json::Json;
use crate::names;
use crate::out::exit;
use crate::trust::InsecureAcceptAny;

/// The protocol versions of the TLS engines, newest first.
pub const VERSIONS: [ProtocolVersion; 4] = [
    ProtocolVersion::Tls13,
    ProtocolVersion::Tls12,
    ProtocolVersion::Tls11,
    ProtocolVersion::Tls10,
];

/// One line of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The code point (for a version, the value of the wire's version field).
    pub code: u16,
    /// The name.
    pub name: String,
    /// The protocol versions it works with, newest first (for a version: the commands that speak it).
    pub versions: Vec<&'static str>,
    /// Whether the default offer of this tool includes it.
    pub default: bool,
    /// `default`, `opt-in`, `legacy`, `post-quantum` or `library`.
    pub class: &'static str,
    /// Why it is not in the default offer and how to ask for it; empty for a default.
    pub note: String,
    /// Whether the code point is one of the IANA registry: false for the tool's own label of a legacy signature,
    /// `None` for a protocol version (a value of the wire's version field, which has no registry of its own).
    pub iana: Option<bool>,
}

impl Item {
    fn json(&self, event: &str, list: &str) -> Json {
        let mut v = vec![
            ("event", Json::str(event)),
            ("code", Json::UInt(u64::from(self.code))),
            ("code_hex", Json::str(format!("0x{:04x}", self.code))),
            ("name", Json::str(self.name.clone())),
            (
                list,
                Json::Arr(self.versions.iter().map(|v| Json::str(*v)).collect()),
            ),
            ("default", Json::Bool(self.default)),
            ("class", Json::str(self.class)),
            (
                "note",
                if self.note.is_empty() {
                    Json::Null
                } else {
                    Json::str(self.note.clone())
                },
            ),
        ];
        if let Some(iana) = self.iana {
            v.push(("iana", Json::Bool(iana)));
        }
        Json::obj(v)
    }
}

/// Whether the library builds an offer of exactly these suites (and groups, when given) for exactly version `v`, and
/// starts a client on it. `rsa_key_transport` sets the library's RSA key transport opt-in, which no flag of this tool
/// sets.
#[must_use]
pub fn engine_accepts(
    v: ProtocolVersion,
    suites: &[u16],
    groups: Option<&[u16]>,
    rsa_key_transport: bool,
) -> bool {
    let mut b = tls::Config::builder();
    if v < ProtocolVersion::Tls12 {
        b = b.with_legacy_tls(v);
    }
    b.floor = v;
    b.ceiling = v;
    b.cipher_suites = suites.to_vec();
    b.allow_rsa_key_transport = rsa_key_transport;
    if let Some(g) = groups {
        b.groups = g.to_vec();
    }
    let Ok(config) = b.build() else {
        return false;
    };
    tls::Client::new(config, random::boxed(), InsecureAcceptAny::new().0).is_ok()
}

/// The suites the default offer holds, with those `--legacy-tls` adds after them.
fn offer_with_legacy() -> Vec<u16> {
    tls::Config::builder()
        .with_legacy_tls(ProtocolVersion::Tls10)
        .cipher_suites
}

/// The suites of the default and legacy offers that work with `v`: the company a group is tried in.
fn suites_for(v: ProtocolVersion) -> Vec<u16> {
    offer_with_legacy()
        .into_iter()
        .filter(|s| engine_accepts(v, &[*s], None, false))
        .collect()
}

/// For each version of [`VERSIONS`], the suites a group is tried with.
#[must_use]
pub fn company() -> Vec<(ProtocolVersion, Vec<u16>)> {
    VERSIONS.into_iter().map(|v| (v, suites_for(v))).collect()
}

fn version_names(versions: impl Iterator<Item = ProtocolVersion>) -> Vec<&'static str> {
    versions.map(names::version_name).collect()
}

/// What can be said of one cipher suite code point, or `None` when the engines take it with no version.
#[must_use]
pub fn suite_item(code: u16) -> Option<Item> {
    let plain: Vec<ProtocolVersion> = VERSIONS
        .into_iter()
        .filter(|v| engine_accepts(*v, &[code], None, false))
        .collect();
    // The flag only widens: a version that takes the suite without it is not asked again.
    let flagged: Vec<ProtocolVersion> = VERSIONS
        .into_iter()
        .filter(|v| plain.contains(v) || engine_accepts(*v, &[code], None, true))
        .collect();
    if flagged.is_empty() {
        return None;
    }
    let default_offer = tls::Config::builder().cipher_suites;
    let default = default_offer.contains(&code);
    let (class, note) = if default {
        ("default", String::new())
    } else if plain.is_empty() {
        (
            "library",
            "RSA key transport: a library opt-in (allow_rsa_key_transport) that no flag of this tool sets".to_owned(),
        )
    } else if offer_with_legacy().contains(&code) {
        (
            "legacy",
            "CBC with HMAC-SHA1: --legacy-tls adds it to the offer (for peers that only speak TLS 1.0 or 1.1, which RFC 8996 says MUST NOT be used); --suites names it alone".to_owned(),
        )
    } else {
        ("opt-in", "not offered unless --suites names it".to_owned())
    };
    Some(Item {
        code,
        name: names::suite_name(code),
        versions: version_names(flagged.into_iter()),
        default,
        class,
        note,
        iana: Some(true),
    })
}

/// The cipher suites this build negotiates: the default offer first, in its order, then the others by code point.
#[must_use]
pub fn suites() -> Vec<Item> {
    let default_offer = tls::Config::builder().cipher_suites;
    let mut codes = default_offer.clone();
    let mut rest: Vec<u16> = names::SUITES
        .iter()
        .map(|(c, _)| *c)
        .filter(|c| !default_offer.contains(c))
        .collect();
    rest.sort_unstable();
    codes.extend(rest);
    codes.into_iter().filter_map(suite_item).collect()
}

/// What can be said of one group code point, or `None` when the engines take it with no version. `company` is
/// [`company`], computed once for a whole list.
#[must_use]
pub fn group_item(code: u16, company: &[(ProtocolVersion, Vec<u16>)]) -> Option<Item> {
    let versions: Vec<ProtocolVersion> = company
        .iter()
        .filter(|(v, suites)| {
            !suites.is_empty() && engine_accepts(*v, suites, Some(&[code]), false)
        })
        .map(|(v, _)| *v)
        .collect();
    if versions.is_empty() {
        return None;
    }
    let name = names::group_name(code);
    let default = tls::Config::builder().groups.contains(&code);
    let only13 = versions == [ProtocolVersion::Tls13];
    let (class, note) = if default {
        ("default", String::new())
    } else if tlskit::ffdhe::Group::from_code_point(code).is_some() {
        (
            "opt-in",
            "finite-field Diffie-Hellman (RFC 7919), TLS 1.3 only here; not offered unless --groups names it".to_owned(),
        )
    } else if only13 && name.starts_with("MLKEM") {
        (
            "post-quantum",
            "ML-KEM alone (draft-ietf-tls-mlkem, a work in progress); not offered unless --groups names it".to_owned(),
        )
    } else if only13 {
        (
            "post-quantum",
            "hybrid of an elliptic curve and ML-KEM (RFC 10024); not offered unless --groups names it".to_owned(),
        )
    } else {
        ("opt-in", "not offered unless --groups names it".to_owned())
    };
    Some(Item {
        code,
        name,
        versions: version_names(versions.into_iter()),
        default,
        class,
        note,
        iana: Some(true),
    })
}

/// The key exchange groups this build negotiates: the default offer first, in its order, then the others by code
/// point. The candidates are the code points the library has a name for.
#[must_use]
pub fn groups() -> Vec<Item> {
    let default_offer = tls::Config::builder().groups;
    let mut codes = default_offer.clone();
    codes.extend(
        (0..=u16::MAX).filter(|c| tls::group_name(*c).is_some() && !default_offer.contains(c)),
    );
    let company = company();
    codes
        .into_iter()
        .filter_map(|c| group_item(c, &company))
        .collect()
}

/// The kind of key a signature scheme is verified with in a handshake of version `v`, or `None` when
/// [`tlskit::sigverify`] refuses the scheme there under this tool's policy. The scheme is tried with an empty key of
/// each kind: an answer about the key (`bad_certificate`) means the scheme itself was admitted, anything else that it
/// was not.
#[must_use]
pub fn scheme_key(code: u16, v: ProtocolVersion) -> Option<&'static str> {
    let scheme = SignatureScheme(code);
    let policy = leaf_policy(scheme, v, RsaVerifyPolicy::Strict);
    [
        (
            "RSA",
            PublicKeyMaterial::Rsa {
                modulus: &[],
                exponent: &[],
            },
        ),
        ("EC", PublicKeyMaterial::Ec(&[])),
        ("ML-DSA", PublicKeyMaterial::MlDsa(&[])),
        ("Ed25519", PublicKeyMaterial::Ed25519(&[])),
        ("Ed448", PublicKeyMaterial::Ed448(&[])),
    ]
    .into_iter()
    .find(|(_, key)| {
        matches!(
            sigverify::verify_with_policy(scheme, key, &[], &[], v, policy),
            Err(tlskit::Error::Alert(Alert::BadCertificate))
        )
    })
    .map(|(kind, _)| kind)
}

/// What can be said of one signature scheme code point, or `None` when no version verifies it.
#[must_use]
pub fn sigalg_item(code: u16) -> Option<Item> {
    let versions: Vec<ProtocolVersion> = VERSIONS
        .into_iter()
        .filter(|v| scheme_key(code, *v).is_some())
        .collect();
    let newest = *versions.first()?;
    let default = tls::Config::builder()
        .signature_schemes
        .contains(&SignatureScheme(code));
    let iana = tls::signature_scheme_name(code).is_some();
    let (class, note) = if default {
        ("default", String::new())
    } else if scheme_key(code, newest) == Some("ML-DSA") {
        (
            "post-quantum",
            "ML-DSA (FIPS 204, draft-ietf-tls-mldsa, a work in progress); not offered unless --sigalgs names it".to_owned(),
        )
    } else if newest < ProtocolVersion::Tls12 && iana {
        (
            "legacy",
            "SHA-1: verified only in a TLS 1.0 or 1.1 handshake, which needs --legacy-tls (those versions have no signature_algorithms to offer it in)".to_owned(),
        )
    } else if newest < ProtocolVersion::Tls12 {
        (
            "legacy",
            "not an IANA code point: this tool's label for the MD5 and SHA-1 RSA signature of a TLS 1.0 or 1.1 handshake, which needs --legacy-tls".to_owned(),
        )
    } else {
        ("opt-in", "not offered unless --sigalgs names it".to_owned())
    };
    Some(Item {
        code,
        name: names::scheme_name(code),
        versions: version_names(versions.into_iter()),
        default,
        class,
        note,
        iana: Some(iana),
    })
}

/// The signature schemes whose handshake signature this build verifies: the default offer first, in its order, then
/// the others by code point. The candidates are the code points the library names, and its own label for the
/// signature of TLS 1.0 and 1.1.
#[must_use]
pub fn sigalgs() -> Vec<Item> {
    let default_offer: Vec<u16> = tls::Config::builder()
        .signature_schemes
        .iter()
        .map(|s| s.0)
        .collect();
    let mut codes = default_offer.clone();
    codes.extend((0..=u16::MAX).filter(|c| {
        (tls::signature_scheme_name(*c).is_some() || *c == sigverify::LEGACY_RSA_MD5_SHA1.0)
            && !default_offer.contains(c)
    }));
    codes.into_iter().filter_map(sigalg_item).collect()
}

/// The value of the version field that [`names::version_field`] gives `name` to.
fn wire_version(name: &str) -> u16 {
    (0..=u16::MAX)
        .find(|c| names::version_field(*c) == name)
        .unwrap_or(0)
}

/// The protocol versions: those of the TLS engines, each asked of the library, then DTLS.
#[must_use]
pub fn versions() -> Vec<Item> {
    let template = tls::Config::builder();
    let mut v: Vec<Item> = company()
        .into_iter()
        .filter(|(ver, suites)| !suites.is_empty() && engine_accepts(*ver, suites, None, false))
        .map(|(ver, _)| {
            let name = names::version_name(ver);
            let default = template.floor <= ver && ver <= template.ceiling;
            let (class, note) = if default {
                ("default", String::new())
            } else {
                (
                    "legacy",
                    "RFC 8996: MUST NOT be used; refused unless --legacy-tls names it (connect, cert, expiry) or is given (probe)".to_owned(),
                )
            };
            Item {
                code: wire_version(name),
                name: name.to_owned(),
                versions: vec!["connect", "cert", "expiry", "probe"],
                default,
                class,
                note,
                iana: None,
            }
        })
        .collect();
    v.push(Item {
        code: wire_version("DTLS 1.2"),
        name: "DTLS 1.2".to_owned(),
        versions: vec!["dtls connect", "dtls listen"],
        default: true,
        class: "default",
        note: String::new(),
        iana: None,
    });
    v.push(Item {
        code: wire_version("DTLS 1.3"),
        name: "DTLS 1.3".to_owned(),
        versions: Vec::new(),
        default: false,
        class: "library",
        note: "in the library (tlskit::dtls13_client, tlskit::dtls13_server); no command of this tool speaks it"
            .to_owned(),
        iana: None,
    });
    v
}

fn one_spec(name: &'static str, summary: &'static str) -> Spec {
    Spec {
        name,
        summary,
        positionals: &[],
        flags: vec![Flag {
            name: "json",
            value: None,
            help: "one JSON object per line and a final result object, instead of the table",
        }],
    }
}

/// The `--help` of `suites`.
#[must_use]
pub fn suites_spec() -> Spec {
    one_spec(
        "suites",
        "List the cipher suites this build negotiates: IANA code point, name, protocol versions, whether the default offer includes it, and if not why and how to ask for it. No network.",
    )
}

/// The `--help` of `groups`.
#[must_use]
pub fn groups_spec() -> Spec {
    one_spec(
        "groups",
        "List the key exchange groups this build negotiates: IANA code point, name, protocol versions, whether the default offer includes it, and if not why and how to ask for it. No network.",
    )
}

/// The `--help` of `sigalgs`.
#[must_use]
pub fn sigalgs_spec() -> Spec {
    one_spec(
        "sigalgs",
        "List the signature schemes whose handshake signature this build verifies: IANA code point, name, protocol versions, whether the default offer includes it, and if not why and how to ask for it. No network.",
    )
}

/// The `--help` of `versions`.
#[must_use]
pub fn versions_spec() -> Spec {
    one_spec(
        "versions",
        "List the protocol versions this build speaks: the value of the version field, the name, the commands that speak it, whether it is on by default, and if not why and how to ask for it. No network.",
    )
}

fn print(args: &Args, event: &str, third: &str, items: &[Item]) -> i32 {
    let mut o = std::io::stdout().lock();
    if args.flag("json") {
        for i in items {
            let _ = writeln!(o, "{}", i.json(event, &third.to_ascii_lowercase()).encode());
        }
        let _ = writeln!(
            o,
            "{}",
            Json::obj(vec![
                ("event", Json::str("result")),
                ("outcome", Json::str("ok")),
                ("exit_code", Json::UInt(0)),
                ("error", Json::Null),
                ("alert", Json::Null),
                ("count", Json::UInt(items.len() as u64)),
            ])
            .encode()
        );
    } else {
        let name_w = items.iter().map(|i| i.name.len()).max().unwrap_or(4).max(4);
        let third_w = items
            .iter()
            .map(|i| i.versions.join(", ").len())
            .max()
            .unwrap_or(0)
            .max(third.len());
        let _ = writeln!(
            o,
            "{:<6}  {:<name_w$}  {:<third_w$}  {:<7}  NOTE",
            "CODE", "NAME", third, "DEFAULT"
        );
        for i in items {
            let line = format!(
                "0x{:04x}  {:<name_w$}  {:<third_w$}  {:<7}  {}",
                i.code,
                i.name,
                i.versions.join(", "),
                if i.default { "yes" } else { "no" },
                if i.note.is_empty() {
                    String::new()
                } else {
                    format!("{}: {}", i.class, i.note)
                }
            );
            let _ = writeln!(o, "{}", line.trim_end());
        }
    }
    let _ = o.flush();
    exit::OK
}

/// Runs `suites`.
#[must_use]
pub fn run_suites(args: &Args) -> i32 {
    print(args, "suite", "VERSIONS", &suites())
}

/// Runs `groups`.
#[must_use]
pub fn run_groups(args: &Args) -> i32 {
    print(args, "group", "VERSIONS", &groups())
}

/// Runs `sigalgs`.
#[must_use]
pub fn run_sigalgs(args: &Args) -> i32 {
    print(args, "sigalg", "VERSIONS", &sigalgs())
}

/// Runs `versions`.
#[must_use]
pub fn run_versions(args: &Args) -> i32 {
    print(args, "version", "COMMANDS", &versions())
}
