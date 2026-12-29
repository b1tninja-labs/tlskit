//! `tlskit suites`, `groups`, `sigalgs` and `versions`: the lists are what the engines accept, no more and no less.
//! Every 16-bit value is offered to the library; the lists must name exactly the ones it takes.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod support;

use std::collections::BTreeSet;

use support::{J, json_lines, run};
use tlskit::tls::{self, ProtocolVersion};
use tlskit_cli::facts::{self, Item};
use tlskit_cli::hello::parse_client_hello;

/// The values of `0..=0xffff` for which `accepted` holds, found on eight threads.
fn scan(accepted: impl Fn(u16) -> bool + Sync) -> BTreeSet<u16> {
    let accepted = &accepted;
    std::thread::scope(|s| {
        let parts: Vec<_> = (0..8u32)
            .map(|part| {
                s.spawn(move || {
                    (part * 0x2000..(part + 1) * 0x2000)
                        .map(|c| c as u16)
                        .filter(|c| accepted(*c))
                        .collect::<Vec<u16>>()
                })
            })
            .collect();
        parts
            .into_iter()
            .flat_map(|p| p.join().expect("scan thread"))
            .collect()
    })
}

fn codes(items: &[Item]) -> BTreeSet<u16> {
    items.iter().map(|i| i.code).collect()
}

fn defaults(items: &[Item]) -> Vec<u16> {
    items.iter().filter(|i| i.default).map(|i| i.code).collect()
}

fn hex(codes: &BTreeSet<u16>) -> Vec<String> {
    codes.iter().map(|c| format!("0x{c:04x}")).collect()
}

/// The `ClientHello` a default client of the library sends, as (suites, groups, signature schemes).
fn default_hello() -> (Vec<u16>, Vec<u16>, Vec<u16>) {
    let config = tls::Config::builder().build().unwrap();
    let mut client = tls::Client::new(
        config,
        tlskit_io::random::boxed(),
        tlskit_cli::trust::InsecureAcceptAny::new().0,
    )
    .unwrap();
    let flight = client.take_output();
    // One handshake record: 5 octets of record header, 4 of handshake header, then the body.
    let hello = parse_client_hello(&flight[9..], false).expect("a ClientHello");
    let list16 = |typ: u16| -> Vec<u16> {
        let (_, body) = hello
            .extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .unwrap_or_else(|| panic!("extension {typ}"));
        body[2..]
            .chunks(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect()
    };
    // supported_groups is extension 10 and signature_algorithms 13 (the names `inspect` prints for them).
    assert_eq!(tlskit_cli::names::extension(10), "supported_groups(10)");
    assert_eq!(tlskit_cli::names::extension(13), "signature_algorithms(13)");
    (hello.suites.clone(), list16(10), list16(13))
}

#[test]
fn the_suite_list_is_exactly_what_the_engines_accept() {
    let listed = facts::suites();
    // With or without the library's RSA key transport opt-in, in any of the four versions.
    let accepted = scan(|c| {
        facts::VERSIONS
            .into_iter()
            .any(|v| facts::engine_accepts(v, &[c], None, true))
    });
    assert_eq!(hex(&codes(&listed)), hex(&accepted));
    assert_eq!(listed.len(), accepted.len(), "no suite is listed twice");
    for i in &listed {
        assert!(
            i.name.starts_with("TLS_"),
            "{:#06x} has no name: {}",
            i.code,
            i.name
        );
        assert!(!i.versions.is_empty(), "{}", i.name);
        assert_eq!(i.default, i.class == "default", "{}", i.name);
        assert_eq!(
            i.default,
            i.note.is_empty(),
            "{}: a non-default says why",
            i.name
        );
        // The versions are the engine's answer, one by one.
        for v in facts::VERSIONS {
            assert_eq!(
                i.versions.contains(&tlskit_cli::names::version_name(v)),
                facts::engine_accepts(v, &[i.code], None, true),
                "{} with {v:?}",
                i.name
            );
        }
    }
    // The default column is the hello a default client sends, in its order.
    let (hello_suites, ..) = default_hello();
    assert_eq!(defaults(&listed), hello_suites);
    assert_eq!(defaults(&listed), tls::Config::builder().cipher_suites);
    // What the classes claim is true of the engines.
    for i in &listed {
        let plain = facts::VERSIONS
            .into_iter()
            .any(|v| facts::engine_accepts(v, &[i.code], None, false));
        assert_eq!(
            i.class == "library",
            !plain,
            "{}: only the library opt-in admits it",
            i.name
        );
        let with_legacy = tls::Config::builder()
            .with_legacy_tls(ProtocolVersion::Tls10)
            .cipher_suites;
        assert_eq!(
            i.class == "legacy",
            !i.default && plain && with_legacy.contains(&i.code),
            "{}: --legacy-tls adds it",
            i.name
        );
    }
}

#[test]
fn the_group_list_is_exactly_what_the_engines_accept() {
    let listed = facts::groups();
    let company = facts::company();
    let accepted = scan(|c| facts::group_item(c, &company).is_some());
    assert_eq!(hex(&codes(&listed)), hex(&accepted));
    assert_eq!(listed.len(), accepted.len());
    for i in &listed {
        assert!(!i.name.starts_with("0x"), "{:#06x} has no name", i.code);
        assert_eq!(
            Some(i.name.as_str()),
            tls::group_name(i.code),
            "the library's name"
        );
        assert_eq!(i.default, i.note.is_empty(), "{}", i.name);
    }
    let (_, hello_groups, _) = default_hello();
    assert_eq!(defaults(&listed), hello_groups);
    // The groups the legacy engine cannot use are not claimed for it, and a TLS 1.3-only group is not claimed for 1.2.
    let of = |name: &str| {
        listed
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    assert_eq!(
        of("x25519").versions,
        ["TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"]
    );
    assert_eq!(of("secp521r1").versions, ["TLS 1.3", "TLS 1.2"]);
    assert_eq!(of("ffdhe2048").versions, ["TLS 1.3"]);
    assert_eq!(of("X25519MLKEM768").class, "post-quantum");
    assert_eq!(of("MLKEM768").class, "post-quantum");
    assert_eq!(of("ffdhe2048").class, "opt-in");
    assert_eq!(of("x448").class, "opt-in");
    assert_eq!(of("x448").versions, ["TLS 1.3", "TLS 1.2"]);
}

#[test]
fn the_sigalg_list_is_exactly_what_the_verifier_admits() {
    let listed = facts::sigalgs();
    let accepted = scan(|c| {
        facts::VERSIONS
            .into_iter()
            .any(|v| facts::scheme_key(c, v).is_some())
    });
    assert_eq!(hex(&codes(&listed)), hex(&accepted));
    assert_eq!(listed.len(), accepted.len());
    for i in &listed {
        assert!(!i.name.starts_with("0x"), "{:#06x} has no name", i.code);
        assert_eq!(i.default, i.note.is_empty(), "{}", i.name);
        assert_eq!(
            i.iana,
            Some(tls::signature_scheme_name(i.code).is_some()),
            "{}",
            i.name
        );
    }
    let (.., hello_schemes) = default_hello();
    assert_eq!(defaults(&listed), hello_schemes);
    let of = |name: &str| {
        listed
            .iter()
            .find(|i| i.name == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    // PKCS#1 v1.5 is no TLS 1.3 handshake signature; ML-DSA is TLS 1.3 only; SHA-1 is never admitted in TLS 1.2.
    assert_eq!(of("rsa_pkcs1_sha256").versions, ["TLS 1.2"]);
    assert_eq!(of("rsa_pss_rsae_sha256").versions, ["TLS 1.3", "TLS 1.2"]);
    assert_eq!(of("mldsa87").versions, ["TLS 1.3"]);
    assert_eq!(of("mldsa87").class, "post-quantum");
    assert_eq!(of("ecdsa_sha1").versions, ["TLS 1.1", "TLS 1.0"]);
    assert_eq!(of("ecdsa_sha1").class, "legacy");
    assert_eq!(of("rsa_md5_sha1").iana, Some(false));
    assert!(listed.iter().all(|i| i.name != "rsa_pkcs1_sha1"));
    // EdDSA verifies in both versions and is in no default list.
    assert_eq!(of("ed25519").versions, ["TLS 1.3", "TLS 1.2"]);
    assert_eq!(of("ed448").versions, ["TLS 1.3", "TLS 1.2"]);
    assert!(!of("ed25519").default && !of("ed448").default);
    // The probe is not fooled by a scheme of another key type: each scheme has one kind of key.
    assert_eq!(
        facts::scheme_key(0x0403, ProtocolVersion::Tls13),
        Some("EC")
    );
    assert_eq!(
        facts::scheme_key(0x0804, ProtocolVersion::Tls13),
        Some("RSA")
    );
    assert_eq!(
        facts::scheme_key(0x0906, ProtocolVersion::Tls13),
        Some("ML-DSA")
    );
    assert_eq!(facts::scheme_key(0x0906, ProtocolVersion::Tls12), None);
    assert_eq!(facts::scheme_key(0x0401, ProtocolVersion::Tls13), None);
}

#[test]
fn the_version_list_is_what_the_library_builds() {
    let listed = facts::versions();
    let names: Vec<&str> = listed.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "DTLS 1.2", "DTLS 1.3"
        ]
    );
    let b = tls::Config::builder();
    for (i, v) in listed.iter().zip(facts::VERSIONS) {
        assert_eq!(i.default, b.floor <= v && v <= b.ceiling, "{}", i.name);
        assert_eq!(
            i.class == "legacy",
            v < ProtocolVersion::Tls12,
            "{}",
            i.name
        );
        // The code is the wire value `inspect` gives the same name to.
        assert_eq!(tlskit_cli::names::version_field(i.code), i.name);
        assert_eq!(i.iana, None);
    }
    // A default client offers exactly the default versions: its hello lists them in supported_versions (43).
    assert_eq!(tlskit_cli::names::extension(43), "supported_versions(43)");
    let config = tls::Config::builder().build().unwrap();
    let mut client = tls::Client::new(
        config,
        tlskit_io::random::boxed(),
        tlskit_cli::trust::InsecureAcceptAny::new().0,
    )
    .unwrap();
    let flight = client.take_output();
    let hello = parse_client_hello(&flight[9..], false).unwrap();
    let offered = tlskit_cli::hello::supported_versions(&hello);
    let default_codes: Vec<u16> = listed[..4]
        .iter()
        .filter(|i| i.default)
        .map(|i| i.code)
        .collect();
    assert_eq!(offered, default_codes);
    assert_eq!(tlskit_cli::names::version_field(listed[4].code), "DTLS 1.2");
    assert_eq!(listed[5].class, "opt-in");
    assert_eq!(listed[5].versions, ["dtls connect"]);
}

#[test]
fn the_commands_print_a_table_or_json_lines_and_take_nothing_else() {
    for (cmd, event, items) in [
        ("suites", "suite", facts::suites()),
        ("groups", "group", facts::groups()),
        ("sigalgs", "sigalg", facts::sigalgs()),
        ("versions", "version", facts::versions()),
    ] {
        let r = run(&[cmd], None);
        assert_eq!(r.code, 0, "{cmd}: {}", r.stderr);
        assert!(r.stderr.is_empty(), "{cmd}: {}", r.stderr);
        let lines: Vec<&str> = r.stdout.lines().collect();
        assert_eq!(lines.len(), items.len() + 1, "{cmd}");
        assert!(lines[0].starts_with("CODE    NAME"), "{cmd}: {}", lines[0]);
        assert!(
            lines[0].contains("DEFAULT") && lines[0].ends_with("NOTE"),
            "{cmd}"
        );
        for (line, i) in lines[1..].iter().zip(&items) {
            assert!(
                line.starts_with(&format!("0x{:04x}  {}", i.code, i.name)),
                "{cmd}: {line}"
            );
            assert!(
                line.contains(if i.default { "  yes" } else { "  no " }),
                "{cmd}: {line}"
            );
            assert_eq!(line.contains(i.class), !i.default, "{cmd}: {line}");
            assert!(*line == line.trim_end(), "no trailing blanks: {line:?}");
        }
        let r = run(&[cmd, "--json"], None);
        assert_eq!(r.code, 0, "{cmd}");
        let j = json_lines(&r.stdout);
        assert_eq!(j.len(), items.len() + 1, "{cmd}");
        for (line, i) in j.iter().zip(&items) {
            assert_eq!(line.get("event").and_then(J::str), Some(event));
            assert_eq!(line.get("code").and_then(J::num), Some(f64::from(i.code)));
            assert_eq!(
                line.get("code_hex").and_then(J::str),
                Some(format!("0x{:04x}", i.code).as_str())
            );
            assert_eq!(line.get("name").and_then(J::str), Some(i.name.as_str()));
            assert_eq!(line.get("default"), Some(&J::Bool(i.default)));
            assert_eq!(line.get("class").and_then(J::str), Some(i.class));
            let list = if cmd == "versions" {
                "commands"
            } else {
                "versions"
            };
            let J::Arr(v) = line.get(list).unwrap_or_else(|| panic!("{cmd}: {list}")) else {
                panic!("{list} is not an array")
            };
            assert_eq!(v.len(), i.versions.len());
            assert_eq!(line.get("note") == Some(&J::Null), i.default);
            assert_eq!(line.get("iana").is_some(), cmd != "versions");
        }
        let result = j.last().unwrap();
        assert_eq!(result.get("event").and_then(J::str), Some("result"));
        assert_eq!(result.get("outcome").and_then(J::str), Some("ok"));
        assert_eq!(
            result.get("count").and_then(J::num),
            Some(items.len() as f64)
        );
        // Strict as every command: no positional, no unknown flag.
        assert_eq!(run(&[cmd, "extra"], None).code, 2, "{cmd}");
        assert_eq!(run(&[cmd, "--all"], None).code, 2, "{cmd}");
    }
}

#[test]
fn a_flag_accepts_exactly_the_names_the_lists_print() {
    // What `tlskit groups` and `tlskit sigalgs` print can be given back to --groups and --sigalgs.
    for i in facts::groups() {
        assert_eq!(
            tlskit_cli::names::group_from_name(&i.name),
            Some(i.code),
            "{}",
            i.name
        );
    }
    for i in facts::sigalgs().iter().filter(|i| i.class != "legacy") {
        assert_eq!(
            tlskit_cli::names::scheme_from_name(&i.name),
            Some(i.code),
            "{}",
            i.name
        );
    }
    for i in facts::suites() {
        assert_eq!(
            tlskit_cli::names::suite_from_text(&i.name),
            Some(i.code),
            "{}",
            i.name
        );
    }
}

#[test]
fn help_names_the_new_commands_their_exit_codes_and_examples() {
    let top = run(&["--help"], None);
    for want in [
        "  cert FILE|HOST:PORT ",
        "  expiry HOST:PORT... ",
        "  suites, groups, sigalgs, versions",
        "`expiry` adds: 6 a certificate has expired or is expiring, 7 a target could not be checked.",
        "`--show FIELD[,FIELD]`",
        "`--address`",
    ] {
        assert!(top.stdout.contains(want), "{want}:\n{}", top.stdout);
    }
    for cmd in ["cert", "expiry", "suites", "groups", "sigalgs", "versions"] {
        let a = run(&["help", cmd], None);
        let b = run(&[cmd, "--help"], None);
        assert_eq!((a.code, b.code), (0, 0), "{cmd}");
        assert_eq!(a.stdout, b.stdout, "{cmd}");
        assert!(a.stdout.contains("\nExit codes: 0 "), "{cmd}");
        assert!(
            a.stdout.contains(&format!("\nExamples:\n  tlskit {cmd}")),
            "{cmd}"
        );
        assert!(a.stderr.is_empty(), "{cmd}: {}", a.stderr);
    }
    let expiry = run(&["help", "expiry"], None).stdout;
    assert!(
        expiry.contains("tlskit expiry <TARGET...> [flags]"),
        "{expiry}"
    );
    assert!(
        expiry.contains(", 6 some certificate has expired") && expiry.contains(", 7 none of that")
    );
    assert!(expiry.contains("--within DURATION") && expiry.contains("--targets-file PATH"));
    let cert = run(&["help", "cert"], None).stdout;
    assert!(
        cert.contains("tlskit cert <FILE|HOST:PORT|-> [flags]"),
        "{cert}"
    );
    assert!(cert.contains("NOTHING IS TRUSTED OR VALIDATED"), "{cert}");
    for flag in [
        "--show FIELD[,FIELD]",
        "--cert-index N",
        "--save-chain PATH",
        "--address IP[:PORT]",
        "--ipv4",
        "--ipv6",
        "--file",
    ] {
        assert!(cert.contains(flag), "{flag}");
    }
    // Every field --show takes is in the help of the flag.
    for (name, ..) in tlskit_cli::show::FIELDS {
        assert!(cert.contains(name), "{name}");
    }
    // The flags that reach a server are on every command that connects.
    for cmd in [
        vec!["connect"],
        vec!["probe"],
        vec!["dtls", "connect"],
        vec!["expiry"],
    ] {
        let mut a = vec!["help"];
        a.extend(&cmd);
        let h = run(&a, None).stdout;
        for flag in ["--address IP[:PORT]", "--ipv4", "--ipv6"] {
            assert!(h.contains(flag), "{cmd:?}: {flag}");
        }
    }
    // The parser's open-ended positional: none, one and many are taken; a fixed command stays strict.
    use tlskit_cli::args::{Parsed, parse};
    let spec = tlskit_cli::expiry::spec();
    for n in [0usize, 1, 5] {
        let argv: Vec<String> = (0..n).map(|i| format!("h{i}:443")).collect();
        let Ok(Parsed::Args(a)) = parse(&spec, &argv) else {
            panic!("{n} targets")
        };
        assert_eq!(a.positionals, argv);
    }
    let two = ["a:1".to_owned(), "b:2".to_owned()];
    assert!(parse(&tlskit_cli::cert::spec(), &two).is_err());
    assert!(parse(&tlskit_cli::probe::spec(), &two).is_err());
    assert!(parse(&tlskit_cli::cert::spec(), &[]).is_err());
}
