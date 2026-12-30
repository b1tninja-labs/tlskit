//! `tlskit diff`: comparing what servers present, every address of one name, and a saved observation or chain; the
//! reader of the saved format; the exit codes. The peers are `tlskit listen` and sockets scripted in the test; no
//! third-party peer is involved.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod support;

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use support::{J, Listener, data, json_lines, parse_json, run};
use tlskit_cli::diff::{MAX_ADDRESSES, all_addresses, compare, field_names};
use tlskit_cli::json::Json;
use tlskit_cli::reach::{Family, Target};
use tlskit_cli::saved::{
    self, Facts, MAX_CHAIN, MAX_DEPTH, MAX_NODES, MAX_SAVED, SavedKind, Val, parse_values,
};

const P256_SHA256: &str = "c373557f1daa42c878e497c9374c3154d93509650f6ac90775144bcfb80bac7c";

fn field<'a>(j: &'a J, k: &str) -> Option<&'a str> {
    j.get(k).and_then(J::str)
}

fn num(j: &J, k: &str) -> Option<f64> {
    j.get(k).and_then(J::num)
}

fn strings(j: &J, k: &str) -> Vec<String> {
    match j.get(k) {
        Some(J::Arr(a)) => a.iter().filter_map(J::str).map(str::to_owned).collect(),
        other => panic!("{k} is not an array: {other:?}"),
    }
}

fn events<'a>(lines: &'a [J], name: &str) -> Vec<&'a J> {
    lines
        .iter()
        .filter(|l| field(l, "event") == Some(name))
        .collect()
}

/// A port on which nothing listens.
fn dead_target() -> String {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("127.0.0.1:{port}")
}

fn temp_path(name: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "tlskit-diff-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    p.to_string_lossy().into_owned()
}

/// Saves what `tlskit cert TARGET --json` writes, as a scheduled job would.
fn save_observation(target: &str, extra: &[&str]) -> String {
    let mut args = vec!["cert", target, "--json"];
    args.extend(extra);
    let r = run(&args, None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let path = temp_path("saved.json");
    std::fs::write(&path, &r.stdout).unwrap();
    path
}

/// The rows of the field table of a report: (field, value, targets), the field repeated for its later values.
fn field_rows(stdout: &str) -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    let mut lines = stdout.lines().skip_while(|l| !l.starts_with("FIELD"));
    let Some(head) = lines.next() else {
        return rows;
    };
    let (value_at, targets_at) = (head.find("VALUE").unwrap(), head.find("TARGETS").unwrap());
    let mut last = String::new();
    for l in lines.take_while(|l| !l.is_empty()) {
        let name = l[..value_at].trim();
        if !name.is_empty() {
            name.clone_into(&mut last);
        }
        rows.push((
            last.clone(),
            l[value_at..targets_at].trim().to_owned(),
            l[targets_at..].trim().to_owned(),
        ));
    }
    rows
}

// ---- the reader of the saved format ----

#[test]
fn the_json_reader_takes_the_grammar_and_nothing_more() {
    let one = |t: &str| parse_values(t).map(|mut v| v.remove(0));
    assert_eq!(one("null"), Ok(Json::Null));
    assert_eq!(one(" true "), Ok(Json::Bool(true)));
    assert_eq!(one("false"), Ok(Json::Bool(false)));
    assert_eq!(one("0"), Ok(Json::UInt(0)));
    assert_eq!(one("18446744073709551615"), Ok(Json::UInt(u64::MAX)));
    assert_eq!(one("-9223372036854775808"), Ok(Json::Int(i64::MIN)));
    assert_eq!(one("-0"), Ok(Json::Int(0)));
    assert_eq!(one("[]"), Ok(Json::Arr(vec![])));
    assert_eq!(one("{}"), Ok(Json::Obj(vec![])));
    assert_eq!(
        one("\t{ \"a\" : [ 1 , \"b\" , null ] ,\r\n \"c\":{} }\n"),
        Ok(Json::Obj(vec![
            (
                "a".to_owned(),
                Json::Arr(vec![Json::UInt(1), Json::str("b"), Json::Null])
            ),
            ("c".to_owned(), Json::Obj(vec![])),
        ]))
    );
    // Strings: the two-character escapes, \u for the Basic Multilingual Plane, a surrogate pair beyond it, and
    // characters as they are.
    assert_eq!(
        one(r#""\"\\\/\b\f\n\r\t""#),
        Ok(Json::str("\"\\/\u{8}\u{c}\n\r\t"))
    );
    assert_eq!(one(r#""\u005C\u00e9\u00E9""#), Ok(Json::str("\\éé")));
    assert_eq!(one(r#""\uD834\uDD1E""#), Ok(Json::str("\u{1d11e}")));
    assert_eq!(
        one("\"é\u{1d11e}\u{7f}\""),
        Ok(Json::str("é\u{1d11e}\u{7f}"))
    );
    // Several texts, as the tool writes them (one per line) or reformatted; a byte order mark in front is skipped.
    assert_eq!(
        parse_values("\u{feff}{}\n[1]\r\n\n \"x\" 7"),
        Ok(vec![
            Json::Obj(vec![]),
            Json::Arr(vec![Json::UInt(1)]),
            Json::str("x"),
            Json::UInt(7)
        ])
    );
    assert_eq!(parse_values(""), Ok(vec![]));
    assert_eq!(parse_values(" \n"), Ok(vec![]));

    for bad in [
        "nul",
        "True",
        "NaN",
        "Infinity",
        "-",
        "+1",
        "01",
        "-01",
        "1.5",
        "1e3",
        "1E3",
        "0.0",
        ".5",
        "18446744073709551616",
        "-9223372036854775809",
        "[",
        "[1,]",
        "[1 2]",
        "[,]",
        "{",
        "{\"a\"}",
        "{\"a\":}",
        "{\"a\":1,}",
        "{a:1}",
        "{'a':1}",
        "{\"a\":1 \"b\":2}",
        "\"",
        "\"abc",
        "\"\\",
        "\"\\x41\"",
        "\"\\u12\"",
        "\"\\u12G4\"",
        "\"a\tb\"",
        "\"a\nb\"",
        "\"\u{0}\"",
        // Half of a surrogate pair, in each position.
        r#""\uD834""#,
        r#""\uDD1E""#,
        r#""\uD834x""#,
        r#""\uD834\u0041""#,
        r#""\uD834\uD834""#,
        // An object that names a member twice, also through an escape.
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        // Texts that run into each other.
        "{}{}",
        "1\"a\"",
        "nulltrue",
        "// a comment",
        "[1] x",
    ] {
        assert!(parse_values(bad).is_err(), "{bad:?} was accepted");
    }
    // A message has a position and never the content.
    let e = parse_values("{\"secret-looking-name\": tru}").unwrap_err();
    assert!(e.contains("at octet"), "{e}");
    assert!(!e.contains("secret"), "{e}");
}

#[test]
fn the_json_reader_is_bounded_in_depth_and_in_the_number_of_values() {
    let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert!(parse_values(&nested(MAX_DEPTH)).is_ok());
    let e = parse_values(&nested(MAX_DEPTH + 1)).unwrap_err();
    assert!(e.contains("nested more than"), "{e}");
    let objects = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    assert!(parse_values(&objects(MAX_DEPTH)).is_ok());
    assert!(parse_values(&objects(MAX_DEPTH + 1)).is_err());
    // A megabyte of brackets does not recurse a megabyte deep.
    assert!(parse_values(&"[".repeat(1 << 20)).is_err());

    // The array itself is a value too.
    let flat = |n: usize| format!("[{}]", vec!["1"; n].join(","));
    assert!(parse_values(&flat(MAX_NODES - 1)).is_ok());
    let e = parse_values(&flat(MAX_NODES)).unwrap_err();
    assert!(e.contains("JSON values"), "{e}");

    let big = vec![b' '; MAX_SAVED + 1];
    let e = saved::load(&big).unwrap_err();
    assert!(e.contains("larger than"), "{e}");
}

#[test]
fn what_the_encoder_writes_the_reader_reads_back() {
    // Every character class the encoder treats specially, and the ones around them.
    let mut text = String::new();
    for c in (0u32..0x250)
        .chain(0x0600..0x0620)
        .chain(0x2000..0x2070)
        .chain(0xd7f0..0xd800)
        .chain(0xe000..0xe010)
        .chain(0xfff0..0x1_0010)
        .chain(0x1_d110..0x1_d120)
        .chain(0x10_fff0..0x11_0000)
        .filter_map(char::from_u32)
    {
        text.push(c);
    }
    let value = Json::obj(vec![
        ("event", Json::str("x")),
        ("text", Json::str(text.clone())),
        ("\u{202e}name\n", Json::Int(-5)),
        (
            "list",
            Json::Arr(vec![
                Json::Null,
                Json::Bool(true),
                Json::Bool(false),
                Json::UInt(u64::MAX),
                Json::Int(i64::MIN),
                Json::Obj(vec![]),
                Json::Arr(vec![]),
            ]),
        ),
    ]);
    let encoded = value.encode();
    assert_eq!(parse_values(&encoded), Ok(vec![value.clone()]));
    // And the reader agrees with the parser the other tests use.
    let other = parse_json(&encoded).unwrap();
    assert_eq!(other.get("text").and_then(J::str), Some(text.as_str()));
}

fn entry(sha: &str, subject: &str) -> String {
    format!(
        r#"{{"index":0,"sha256":"{sha}","spki_sha256":null,"subject":"{subject}","not_after":"2030-01-01T00:00:00Z","sans":["a.example","192.0.2.1"]}}"#
    )
}

#[test]
fn a_saved_file_is_an_observation_a_chain_object_or_certificates() {
    let sha = "AB".repeat(32);
    let observation = format!(
        r#"{{"event":"observation","trust":"none","version":"TLS 1.3","suite":"TLS_AES_128_GCM_SHA256","group":"x25519","signature_scheme":"ecdsa_secp256r1_sha256","alpn":null,"sni":"ignored","ocsp":[{{"entry":0,"bytes":5}}],"connect_ms":3,"chain":[{}]}}"#,
        entry(&sha, "CN=a")
    );
    // The lines of `cert HOST:PORT --json`: only the observation is read.
    let lines = format!(
        "{{\"event\":\"connected\",\"peer\":\"192.0.2.1:443\"}}\n{observation}\n{{\"event\":\"result\",\"outcome\":\"ok\"}}\n"
    );
    let s = saved::load(lines.as_bytes()).unwrap();
    assert_eq!(s.kind, SavedKind::Observation);
    let f = &s.facts;
    assert_eq!(f.chain_len, 1);
    assert_eq!(f.get("version"), Some(Val::Text("TLS 1.3".into())));
    assert_eq!(
        f.get("sigalg"),
        Some(Val::Text("ecdsa_secp256r1_sha256".into()))
    );
    assert_eq!(f.get("alpn"), Some(Val::Null), "null is a value: no ALPN");
    assert_eq!(f.get("ocsp"), Some(Val::Text("stapled".into())));
    assert_eq!(f.get("chain-length"), Some(Val::Text("1".into())));
    // Hex is compared without regard to case.
    assert_eq!(
        f.get("cert[0].fingerprint"),
        Some(Val::Text("ab".repeat(32)))
    );
    assert_eq!(f.get("cert[0].spki-fingerprint"), Some(Val::Null));
    assert_eq!(f.get("cert[0].subject"), Some(Val::Text("CN=a".into())));
    assert_eq!(
        f.get("cert[0].sans"),
        Some(Val::Text("a.example, 192.0.2.1".into()))
    );
    // What the file does not say is not known (and so not compared); a certificate past the end is absent.
    assert_eq!(f.get("cert[0].issuer"), None);
    assert_eq!(f.get("cert[1].subject"), Some(Val::Absent));
    assert_eq!(
        f.get("sni"),
        None,
        "the name sent is not a fact about the server"
    );
    assert_eq!(f.get("connect_ms"), None);
    // The observation alone, and reformatted over several lines.
    assert_eq!(saved::load(observation.as_bytes()).unwrap().facts, s.facts);
    let pretty = observation.replace(',', ",\n  ").replace('{', "{\n  ");
    assert_eq!(saved::load(pretty.as_bytes()).unwrap().facts, s.facts);

    // The object of `cert FILE --json`: the chain only.
    let certs = format!(
        r#"{{"event":"cert","certificates":[{},{}]}}"#,
        entry(&sha, "CN=a"),
        entry(&"cd".repeat(32), "CN=b")
    );
    let c = saved::load(certs.as_bytes()).unwrap();
    assert_eq!(c.kind, SavedKind::Certificates);
    assert_eq!(c.facts.chain_len, 2);
    assert_eq!(c.facts.get("version"), None);
    assert_eq!(
        c.facts.get("cert[1].subject"),
        Some(Val::Text("CN=b".into()))
    );

    // PEM and DER: the same facts as the tool prints of the file.
    let pem = std::fs::read(data("p256.crt.pem")).unwrap();
    let p = saved::load(&pem).unwrap();
    assert_eq!(p.kind, SavedKind::Pem);
    assert_eq!(
        p.facts.get("cert[0].fingerprint"),
        Some(Val::Text(P256_SHA256.into()))
    );
    assert_eq!(
        p.facts.get("cert[0].not-after"),
        Some(Val::Text("2036-12-01T20:28:36Z".into()))
    );
    assert_eq!(p.facts.get("suite"), None);
    let der = tlskit_cli::certs::certificates_from_bytes(&pem)
        .unwrap()
        .remove(0);
    let d = saved::load(&der).unwrap();
    assert_eq!(d.kind, SavedKind::Der);
    assert_eq!(d.facts, p.facts);
}

#[test]
fn a_saved_file_that_is_something_else_is_refused() {
    let sha = "ab".repeat(32);
    let good = entry(&sha, "CN=a");
    let obs = |chain: &str| format!(r#"{{"event":"observation","chain":{chain}}}"#);
    let too_long = format!("[{}]", vec![good.as_str(); MAX_CHAIN + 1].join(","));
    let longest = format!("[{}]", vec![good.as_str(); MAX_CHAIN].join(","));
    assert_eq!(
        saved::load(obs(&longest).as_bytes())
            .unwrap()
            .facts
            .chain_len,
        MAX_CHAIN
    );
    let cases: Vec<(String, &str)> = vec![
        (String::new(), "neither a saved observation"),
        ("hello".to_owned(), "neither a saved observation"),
        ("[1,2]".to_owned(), "neither a saved observation"),
        (
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned(),
            "neither a saved observation",
        ),
        ("{".to_owned(), "not the JSON this tool writes"),
        // A run that failed saved no observation.
        (
            r#"{"event":"result","outcome":"io_error","exit_code":4}"#.to_owned(),
            "no `observation` object",
        ),
        (
            r#"{"event":"chain","chain":[]}"#.to_owned(),
            "no `observation` object",
        ),
        (
            format!("{}\n{}", obs("[]"), obs("[]")),
            "more than one observation",
        ),
        (r#"{"event":"observation"}"#.to_owned(), "has no `chain`"),
        (obs("{}"), "not an array"),
        (obs("[1]"), "is not an object"),
        (obs(&too_long), "more than 64 certificates"),
        // The fingerprint is what identifies a certificate.
        (obs(r#"[{"subject":"CN=a"}]"#), "no `sha256`"),
        (obs(r#"[{"sha256":"abcd"}]"#), "no `sha256`"),
        (
            obs(&format!(r#"[{{"sha256":"{}"}}]"#, "zz".repeat(32))),
            "no `sha256`",
        ),
        (obs(r#"[{"sha256":null}]"#), "no `sha256`"),
        (
            obs(&format!(r#"[{{"sha256":"{sha}","subject":5}}]"#)),
            "`subject` of certificate [0] is not a string",
        ),
        (
            obs(&format!(r#"[{{"sha256":"{sha}","sans":"a"}}]"#)),
            "`sans` of certificate [0] is not an array",
        ),
        (
            obs(&format!(r#"[{{"sha256":"{sha}","sans":[1]}}]"#)),
            "no string",
        ),
        (
            r#"{"event":"observation","version":13,"chain":[]}"#.to_owned(),
            "`version` of the observation is not a string",
        ),
        (
            r#"{"event":"observation","ocsp":true,"chain":[]}"#.to_owned(),
            "`ocsp` of the observation is not an array",
        ),
        (r#"{"event":"cert"}"#.to_owned(), "no `certificates`"),
        // Two values for one name: which one would count?
        (
            format!(r#"{{"event":"observation","chain":[{good}],"chain":[]}}"#),
            "names a member twice",
        ),
    ];
    for (text, why) in cases {
        match saved::load(text.as_bytes()) {
            Ok(s) => panic!("accepted {text:?} as {:?}", s.kind),
            Err(e) => assert!(e.contains(why), "{text:?}: {e}"),
        }
    }
    // A PEM file with a block that is no certificate inside its CERTIFICATE label.
    let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let e = saved::load(broken.as_bytes()).unwrap_err();
    assert!(e.contains("certificate [0] could not be read"), "{e}");
}

// ---- the comparison ----

fn facts(fields: &[(&str, Val)], chain_len: usize) -> Facts {
    Facts {
        fields: fields
            .iter()
            .map(|(n, v)| ((*n).to_owned(), v.clone()))
            .collect(),
        chain_len,
    }
}

fn text(s: &str) -> Val {
    Val::Text(s.to_owned())
}

#[test]
fn a_field_is_compared_among_the_sides_that_know_it() {
    let a = facts(
        &[
            ("version", text("TLS 1.3")),
            ("alpn", Val::Null),
            ("chain-length", text("2")),
            ("cert[0].fingerprint", text("aa")),
            ("cert[1].fingerprint", text("bb")),
            ("cert[1].subject", text("CN=ca")),
        ],
        2,
    );
    let b = facts(
        &[
            ("version", text("TLS 1.2")),
            ("alpn", text("h2")),
            ("chain-length", text("1")),
            ("cert[0].fingerprint", text("aa")),
        ],
        1,
    );
    // A saved chain: nothing about the connection.
    let c = facts(
        &[
            ("chain-length", text("2")),
            ("cert[0].fingerprint", text("aa")),
            ("cert[1].fingerprint", text("bb")),
        ],
        2,
    );
    let rows = compare(&[&a, &b, &c], false);
    let row = |n: &str| {
        rows.iter()
            .find(|r| r.name == n)
            .unwrap_or_else(|| panic!("no row {n}"))
    };
    // Values in order of first appearance, each with the sides that have it.
    assert_eq!(
        row("version").groups,
        vec![(text("TLS 1.3"), vec![0]), (text("TLS 1.2"), vec![1])]
    );
    assert!(row("version").differs());
    // No value and a value differ.
    assert_eq!(
        row("alpn").groups,
        vec![(Val::Null, vec![0]), (text("h2"), vec![1])]
    );
    assert_eq!(
        row("chain-length").groups,
        vec![(text("2"), vec![0, 2]), (text("1"), vec![1])]
    );
    assert_eq!(
        row("cert[0].fingerprint").groups,
        vec![(text("aa"), vec![0, 1, 2])]
    );
    assert!(!row("cert[0].fingerprint").differs());
    // The shorter chain has no second certificate: that is a difference.
    assert_eq!(
        row("cert[1].fingerprint").groups,
        vec![(text("bb"), vec![0, 2]), (Val::Absent, vec![1])]
    );
    // One side knows the subject, one has no such certificate, one does not say: two sides are compared.
    assert_eq!(
        row("cert[1].subject").groups,
        vec![(text("CN=ca"), vec![0]), (Val::Absent, vec![1])]
    );
    // A field only one side knows is not compared at all.
    assert!(rows.iter().all(|r| r.name != "suite"));
    assert!(rows.iter().all(|r| r.name != "cert[0].subject"));
    // The rows keep the order of the table.
    let order: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        order,
        [
            "version",
            "alpn",
            "chain-length",
            "cert[0].fingerprint",
            "cert[1].fingerprint",
            "cert[1].subject"
        ]
    );
    // --chain-only leaves the connection out.
    let chain_rows = compare(&[&a, &b, &c], true);
    assert!(
        chain_rows
            .iter()
            .all(|r| r.name != "version" && r.name != "alpn")
    );
    assert_eq!(chain_rows.len(), 4);
    // Fewer than two sides: nothing to compare.
    assert_eq!(compare(&[&a], false), []);
    assert_eq!(compare(&[], false), []);

    assert_eq!(
        field_names(1, false),
        [
            "version",
            "suite",
            "group",
            "sigalg",
            "alpn",
            "ocsp",
            "chain-length",
            "cert[0].fingerprint",
            "cert[0].spki-fingerprint",
            "cert[0].subject",
            "cert[0].issuer",
            "cert[0].serial",
            "cert[0].not-before",
            "cert[0].not-after",
            "cert[0].key",
            "cert[0].sans"
        ]
    );
    assert_eq!(field_names(0, true), ["chain-length"]);
}

// ---- the command ----

#[test]
fn servers_that_present_the_same_exit_0_and_servers_that_differ_exit_8() {
    let a = Listener::p256(&[]);
    let b = Listener::p256(&[]);
    let c = Listener::with("p384", &[]);
    let (ta, tb, tc) = (a.target(), b.target(), c.target());

    // The same certificate and the same parameters: no field differs, and no field table is shown.
    let r = run(&["diff", &ta, &tb], None);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert!(lines[0].starts_with("TARGET"), "{}", r.stdout);
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        [ta.as_str(), "observed", ta.as_str()]
    );
    assert_eq!(
        lines[2].split_whitespace().collect::<Vec<_>>(),
        [tb.as_str(), "observed", tb.as_str()]
    );
    assert!(field_rows(&r.stdout).is_empty(), "{}", r.stdout);
    assert!(
        r.stdout
            .contains("no difference: 16 field(s) compared across 2 side(s)"),
        "{}",
        r.stdout
    );
    // The statement that nothing was trusted is the only line on stderr.
    assert_eq!(r.stderr.lines().count(), 1, "{}", r.stderr);
    assert!(r.stderr.starts_with("NOT TRUSTED:"), "{}", r.stderr);

    // --all shows every compared field, each with one value that all present.
    let r = run(&["diff", &ta, &tb, "--all"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let rows = field_rows(&r.stdout);
    assert_eq!(rows.len(), 16, "{}", r.stdout);
    assert!(rows.iter().all(|(_, _, who)| who == "all"), "{}", r.stdout);
    assert!(
        rows.contains(&(
            "cert[0].fingerprint".to_owned(),
            P256_SHA256.to_owned(),
            "all".to_owned()
        )),
        "{}",
        r.stdout
    );
    assert!(rows.contains(&("version".to_owned(), "TLS 1.3".to_owned(), "all".to_owned())));
    assert!(rows.contains(&("alpn".to_owned(), "-".to_owned(), "all".to_owned())));

    // A third server with another certificate: exit 8, and only the fields that differ, each value with who has it.
    let r = run(&["diff", &ta, &tb, &tc], None);
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    let rows = field_rows(&r.stdout);
    let both = format!("{ta}, {tb}");
    assert!(
        rows.contains(&(
            "cert[0].fingerprint".to_owned(),
            P256_SHA256.to_owned(),
            both.clone()
        )),
        "{}",
        r.stdout
    );
    assert!(
        rows.contains(&(
            "cert[0].key".to_owned(),
            "EC P-256".to_owned(),
            both.clone()
        )),
        "{}",
        r.stdout
    );
    assert!(
        rows.contains(&("cert[0].key".to_owned(), "EC P-384".to_owned(), tc.clone())),
        "{}",
        r.stdout
    );
    assert!(
        rows.contains(&(
            "sigalg".to_owned(),
            "ecdsa_secp384r1_sha384".to_owned(),
            tc.clone()
        )),
        "{}",
        r.stdout
    );
    // What all three agree on is not in the table.
    for same in ["version", "suite", "group", "chain-length", "alpn", "ocsp"] {
        assert!(
            rows.iter().all(|(n, _, _)| n != same),
            "{same}: {}",
            r.stdout
        );
    }
    assert!(
        r.stdout.contains("of 16 compared field(s) differ"),
        "{}",
        r.stdout
    );
    assert!(
        r.stderr.contains("tlskit: the sides differ in")
            && r.stderr.contains("cert[0].fingerprint"),
        "{}",
        r.stderr
    );
    // With --all the equal fields are there too.
    let r = run(&["diff", &ta, &tb, &tc, "--all"], None);
    assert_eq!(r.code, 8);
    let rows = field_rows(&r.stdout);
    assert!(rows.contains(&("version".to_owned(), "TLS 1.3".to_owned(), "all".to_owned())));
    assert!(
        rows.iter()
            .any(|(n, _, who)| n == "cert[0].key" && *who == tc)
    );

    // --quiet: the exit code is the answer.
    let r = run(&["diff", &ta, &tc, "--quiet"], None);
    assert_eq!(r.code, 8);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    let r = run(&["diff", &ta, &tb, "--quiet"], None);
    assert_eq!(r.code, 0);
    assert!(
        r.stdout.is_empty() && r.stderr.is_empty(),
        "{}{}",
        r.stdout,
        r.stderr
    );

    // The same target twice is two observations, told apart by a number.
    let r = run(&["diff", &ta, &ta, "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let seen = events(&lines, "observation");
    assert_eq!(field(seen[0], "target"), Some(ta.as_str()));
    assert_eq!(field(seen[1], "target"), Some(format!("{ta} (2)").as_str()));
}

#[test]
fn the_connection_is_compared_too_unless_chain_only() {
    // The same certificate, one server held to TLS 1.2.
    let a = Listener::p256(&[]);
    let b = Listener::p256(&["--max-version", "1.2"]);
    let (ta, tb) = (a.target(), b.target());
    let r = run(&["diff", &ta, &tb], None);
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    let rows = field_rows(&r.stdout);
    let names: Vec<&str> = rows.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["version", "version", "suite", "suite"],
        "{}",
        r.stdout
    );
    assert_eq!(
        rows[0],
        ("version".to_owned(), "TLS 1.3".to_owned(), ta.clone())
    );
    assert_eq!(
        rows[1],
        ("version".to_owned(), "TLS 1.2".to_owned(), tb.clone())
    );

    let r = run(&["diff", &ta, &tb, "--chain-only"], None);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("no difference: 10 field(s) compared across 2 side(s)"),
        "{}",
        r.stdout
    );
    // The hello flags shape every handshake alike: held to TLS 1.2, the two agree again.
    let r = run(&["diff", &ta, &tb, "--max-version", "1.2"], None);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
}

#[test]
fn json_lines_say_what_was_seen_which_fields_differ_and_the_result() {
    let a = Listener::p256(&[]);
    let c = Listener::with("p384", &[]);
    let (ta, tc) = (a.target(), c.target());
    let r = run(&["diff", &ta, &tc, "--json"], None);
    assert_eq!(r.code, 8, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let seen = events(&lines, "observation");
    assert_eq!(seen.len(), 2);
    assert_eq!(field(seen[0], "target"), Some(ta.as_str()));
    assert_eq!(field(seen[0], "trust"), Some("none"));
    assert_eq!(field(seen[0], "peer"), Some(ta.as_str()));
    assert_eq!(field(seen[0], "address_source"), Some("literal"));
    assert_eq!(field(seen[0], "version"), Some("TLS 1.3"));
    assert_eq!(field(seen[1], "target"), Some(tc.as_str()));
    // Only the differing fields without --all.
    let fields = events(&lines, "field");
    assert!(
        fields
            .iter()
            .all(|f| f.get("differs") == Some(&J::Bool(true)))
    );
    let key = fields
        .iter()
        .find(|f| field(f, "field") == Some("cert[0].key"))
        .expect("cert[0].key");
    let Some(J::Arr(values)) = key.get("values") else {
        panic!("values")
    };
    assert_eq!(values.len(), 2);
    assert_eq!(field(&values[0], "value"), Some("EC P-256"));
    assert_eq!(values[0].get("absent"), Some(&J::Bool(false)));
    assert_eq!(strings(&values[0], "targets"), [ta.as_str()]);
    assert_eq!(field(&values[1], "value"), Some("EC P-384"));
    assert_eq!(strings(&values[1], "targets"), [tc.as_str()]);
    // The p256 fixture has a name, the p384 one has none: null is a value.
    let sans = fields
        .iter()
        .find(|f| field(f, "field") == Some("cert[0].sans"))
        .expect("cert[0].sans");
    let Some(J::Arr(values)) = sans.get("values") else {
        panic!("values")
    };
    assert_eq!(values[1].get("value"), Some(&J::Null));

    let result = lines.last().unwrap();
    assert_eq!(field(result, "event"), Some("result"));
    assert_eq!(field(result, "outcome"), Some("different"));
    assert_eq!(num(result, "exit_code"), Some(8.0));
    assert_eq!(field(result, "trust"), Some("none"));
    assert_eq!(num(result, "targets"), Some(2.0));
    assert_eq!(num(result, "observed"), Some(2.0));
    assert_eq!(num(result, "unchecked"), Some(0.0));
    assert_eq!(result.get("baseline"), Some(&J::Bool(false)));
    assert_eq!(num(result, "fields"), Some(16.0));
    let differing = strings(result, "differing");
    assert_eq!(differing.len(), fields.len());
    assert!(differing.contains(&"cert[0].fingerprint".to_owned()));
    assert!(!differing.contains(&"version".to_owned()));
    // Nothing but JSON on stdout, and only the error-free stderr of a --json run.
    assert!(r.stderr.is_empty(), "{}", r.stderr);

    // --all: every field, and the equal ones say so.
    let r = run(&["diff", &ta, &tc, "--json", "--all"], None);
    assert_eq!(r.code, 8);
    let lines = json_lines(&r.stdout);
    let fields = events(&lines, "field");
    assert_eq!(fields.len(), 16);
    let version = fields
        .iter()
        .find(|f| field(f, "field") == Some("version"))
        .unwrap();
    assert_eq!(version.get("differs"), Some(&J::Bool(false)));
}

#[test]
fn a_target_that_cannot_be_observed_is_exit_7_and_a_difference_wins() {
    let a = Listener::p256(&[]);
    let b = Listener::p256(&[]);
    let c = Listener::with("p384", &[]);
    let (ta, tb, tc) = (a.target(), b.target(), c.target());
    let dead = dead_target();

    // The two that answer agree; the third does not answer: 7, not 0 and not 8.
    let r = run(&["diff", &ta, &dead, &tb, "--timeout", "5"], None);
    assert_eq!(r.code, 7, "{}{}", r.stdout, r.stderr);
    let row = r
        .stdout
        .lines()
        .find(|l| l.starts_with(&dead))
        .expect("the row of the dead target");
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cells[1], "unchecked");
    assert!(row.contains("cannot connect to"), "{row}");
    assert!(
        r.stdout
            .contains("no difference: 16 field(s) compared across 2 side(s)")
    );
    assert!(
        r.stderr.contains("1 of 3 target(s) could not be observed"),
        "{}",
        r.stderr
    );

    // A difference among the ones that answer wins over the one that does not.
    let r = run(&["diff", &ta, &dead, &tc, "--timeout", "5", "--json"], None);
    assert_eq!(r.code, 8, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let un = events(&lines, "unchecked");
    assert_eq!(un.len(), 1);
    assert_eq!(field(un[0], "target"), Some(dead.as_str()));
    assert_eq!(field(un[0], "error_kind"), Some("io_error"));
    assert_eq!(un[0].get("peer"), Some(&J::Null));
    let result = lines.last().unwrap();
    assert_eq!(field(result, "outcome"), Some("different"));
    assert_eq!(num(result, "unchecked"), Some(1.0));
    assert_eq!(num(result, "observed"), Some(2.0));
    assert!(
        field(result, "error")
            .unwrap()
            .contains("1 of 3 target(s) could not be observed")
    );

    // Only one side left: nothing was compared, and that is not "no difference".
    let r = run(&["diff", &ta, &dead, "--timeout", "5", "--json"], None);
    assert_eq!(r.code, 7, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let result = lines.last().unwrap();
    assert_eq!(field(result, "outcome"), Some("unchecked"));
    assert_eq!(num(result, "fields"), Some(0.0));

    // A peer that accepts and then says nothing is given up on at --timeout, and the others are still compared.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let ts = silent.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in silent.incoming().flatten() {
            held.push(s);
        }
    });
    let r = run(&["diff", &ta, &ts, &tb, "--timeout", "2", "--json"], None);
    assert_eq!(r.code, 7, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let un = events(&lines, "unchecked");
    assert_eq!(field(un[0], "target"), Some(ts.as_str()));
    assert_eq!(field(un[0], "error_kind"), Some("timeout"));
    assert_eq!(field(un[0], "peer"), Some(ts.as_str()));
    assert_eq!(events(&lines, "observation").len(), 2);
}

#[test]
fn against_compares_with_a_saved_observation_or_a_saved_chain() {
    let a = Listener::p256(&[]);
    let same = Listener::p256(&[]);
    let old = Listener::p256(&["--max-version", "1.2"]);
    let other = Listener::with("p384", &[]);
    let (ta, tsame, told, tother) = (a.target(), same.target(), old.target(), other.target());

    // The saved format is what `cert HOST:PORT --json` writes.
    let saved_json = save_observation(&ta, &[]);
    let r = run(&["diff", "--against", &saved_json, &ta], None);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let first = r.stdout.lines().nth(1).unwrap();
    assert!(first.starts_with("baseline"), "{}", r.stdout);
    assert!(
        first.contains("saved") && first.contains("a saved observation"),
        "{first}"
    );
    assert!(first.contains("1 certificate(s)"), "{first}");
    assert!(
        r.stdout
            .contains("no difference: 16 field(s) compared across 2 side(s)")
    );

    // Another server with the same certificate and parameters matches it; the address is not compared.
    let r = run(&["diff", "--against", &saved_json, &tsame, "--quiet"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);

    // A replaced certificate: exit 8, the saved value first.
    let r = run(&["diff", "--against", &saved_json, &tother], None);
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    let rows = field_rows(&r.stdout);
    let at = rows
        .iter()
        .position(|(n, _, _)| n == "cert[0].fingerprint")
        .expect("the fingerprint differs");
    assert_eq!(rows[at].1, P256_SHA256);
    assert_eq!(rows[at].2, "baseline");
    assert_eq!(rows[at + 1].2, tother);

    // The saved observation also knows the connection: a server that now negotiates TLS 1.2 differs...
    let r = run(&["diff", "--against", &saved_json, &told, "--json"], None);
    assert_eq!(r.code, 8, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let base = events(&lines, "baseline");
    assert_eq!(base.len(), 1);
    assert_eq!(field(base[0], "format"), Some("observation"));
    assert_eq!(field(base[0], "source"), Some(saved_json.as_str()));
    assert_eq!(num(base[0], "certificates"), Some(1.0));
    let result = lines.last().unwrap();
    assert_eq!(result.get("baseline"), Some(&J::Bool(true)));
    assert_eq!(num(result, "targets"), Some(1.0));
    assert_eq!(strings(result, "differing"), ["version", "suite"]);
    // ...unless only the chain is asked about.
    let r = run(
        &[
            "diff",
            "--against",
            &saved_json,
            &told,
            "--chain-only",
            "--quiet",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);

    // A saved chain (`--save-chain`) knows the certificates only.
    let pem = temp_path("chain.pem");
    let r = run(&["cert", &ta, "--save-chain", &pem], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(&["diff", "--against", &pem, &told], None);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("a PEM chain: the chain only"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout
            .contains("no difference: 10 field(s) compared across 2 side(s)")
    );
    let r = run(&["diff", "--against", &pem, &tother, "--quiet"], None);
    assert_eq!(r.code, 8);
    // The fixture file itself is such a chain, and so is standard input.
    let r = run(
        &["diff", "--against", &data("p256.crt.pem"), &ta, "--quiet"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(
        &["diff", "--against", "-", &ta, "--quiet"],
        Some(&std::fs::read(&saved_json).unwrap()),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(
        &["diff", "--against", "-", &tother, "--quiet"],
        Some(&std::fs::read(&saved_json).unwrap()),
    );
    assert_eq!(r.code, 8, "{}", r.stderr);

    // Several targets against one baseline: each is a side, and the one that strays is named.
    let r = run(
        &["diff", "--against", &saved_json, &ta, &tother, &tsame],
        None,
    );
    assert_eq!(r.code, 8, "{}", r.stdout);
    let rows = field_rows(&r.stdout);
    assert!(
        rows.contains(&(
            "cert[0].fingerprint".to_owned(),
            P256_SHA256.to_owned(),
            format!("baseline, {ta}, {tsame}")
        )),
        "{}",
        r.stdout
    );
    // The target could not be observed: 7, whatever the baseline says.
    let dead = dead_target();
    let r = run(
        &["diff", "--against", &saved_json, &dead, "--timeout", "5"],
        None,
    );
    assert_eq!(r.code, 7, "{}{}", r.stdout, r.stderr);

    let _ = std::fs::remove_file(&saved_json);
    let _ = std::fs::remove_file(&pem);
}

#[test]
fn a_baseline_that_cannot_be_read_ends_the_run_before_any_connection() {
    // A peer that counts connections: a refused baseline must not reach it.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for _ in l.incoming() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });

    let missing = temp_path("missing.json");
    let r = run(&["diff", "--against", &missing, &target, "--json"], None);
    assert_eq!(r.code, 4, "{}", r.stdout);
    let result = json_lines(&r.stdout).pop().unwrap();
    assert_eq!(field(&result, "outcome"), Some("io_error"));
    assert_eq!(field(&result, "trust"), Some("none"));

    let garbage = temp_path("garbage.txt");
    std::fs::write(&garbage, "not a saved anything\n").unwrap();
    let r = run(&["diff", "--against", &garbage, &target], None);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr.contains("neither a saved observation"),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty(), "{}", r.stdout);

    // The output of a `cert` run that failed holds no observation.
    let dead = dead_target();
    let failed = run(&["cert", &dead, "--json", "--timeout", "5"], None);
    assert_eq!(failed.code, 4);
    let path = temp_path("failed.json");
    std::fs::write(&path, &failed.stdout).unwrap();
    let r = run(&["diff", "--against", &path, &target, "--json"], None);
    assert_eq!(r.code, 1, "{}", r.stdout);
    let result = json_lines(&r.stdout).pop().unwrap();
    assert_eq!(field(&result, "outcome"), Some("baseline_unreadable"));
    assert!(
        field(&result, "error")
            .unwrap()
            .contains("no `observation` object")
    );

    // A usage error is found before the baseline is even opened.
    let r = run(&["diff", "--against", &missing, "no-port"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);

    assert_eq!(hits.load(Ordering::SeqCst), 0, "no connection was made");
    let _ = std::fs::remove_file(&garbage);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn text_from_a_saved_file_cannot_drive_the_terminal() {
    let a = Listener::p256(&[]);
    let ta = a.target();
    // A baseline whose subject carries an escape sequence, a line break and a direction override.
    let hostile = format!(
        r#"{{"event":"observation","chain":[{{"sha256":"{P256_SHA256}","subject":"CN=x\u001b[2J\nFIELD forged\u202e"}}]}}"#
    );
    let path = temp_path("hostile.json");
    std::fs::write(&path, hostile).unwrap();
    let r = run(&["diff", "--against", &path, &ta], None);
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    for out in [&r.stdout, &r.stderr] {
        assert!(!out.contains('\u{1b}'), "{out:?}");
        assert!(!out.contains('\u{202e}'), "{out:?}");
    }
    assert!(
        r.stdout
            .contains(r"CN=x\u{001b}[2J\u{000a}FIELD forged\u{202e}"),
        "{}",
        r.stdout
    );
    // The forged line did not become a line: the table has one header.
    assert_eq!(
        r.stdout.lines().filter(|l| l.starts_with("FIELD")).count(),
        1
    );
    // In JSON the text is escaped by the encoder and comes back whole.
    let r = run(&["diff", "--against", &path, &ta, "--json"], None);
    assert!(!r.stdout.contains('\u{1b}') && !r.stdout.contains('\u{202e}'));
    let lines = json_lines(&r.stdout);
    let subject = events(&lines, "field")
        .into_iter()
        .find(|f| field(f, "field") == Some("cert[0].subject"))
        .unwrap();
    let Some(J::Arr(values)) = subject.get("values") else {
        panic!("values")
    };
    assert_eq!(
        field(&values[0], "value"),
        Some("CN=x\u{1b}[2J\nFIELD forged\u{202e}")
    );
    let _ = std::fs::remove_file(&path);
}

/// A port that is free on both loopback addresses, or `None` when this machine has no IPv6 loopback.
fn dual_port() -> Option<u16> {
    for _ in 0..50 {
        let Ok(v6) = TcpListener::bind("[::1]:0") else {
            return None;
        };
        let port = v6.local_addr().unwrap().port();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Some(port);
        }
    }
    None
}

#[test]
fn all_addresses_compares_every_address_of_one_name() {
    // An IP literal is its own one address; the family flags apply; a name that does not resolve is exit 4.
    let t = |host: &str| Target {
        host: host.to_owned(),
        port: 443,
    };
    assert_eq!(
        all_addresses(&t("192.0.2.7"), Family::Any).unwrap(),
        ["192.0.2.7:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        all_addresses(&t("2001:db8::1"), Family::V6).unwrap(),
        ["[2001:db8::1]:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        all_addresses(&t("192.0.2.7"), Family::V6).unwrap_err().code,
        2
    );
    assert_eq!(
        all_addresses(&t("name.invalid"), Family::Any)
            .unwrap_err()
            .code,
        4
    );
    const { assert!(MAX_ADDRESSES >= 16) };
    let local = all_addresses(&t("localhost"), Family::Any).unwrap();
    assert_ne!(local, []);
    let mut unique = local.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), local.len(), "no address twice: {local:?}");
    for (family, v4) in [(Family::V4, true), (Family::V6, false)] {
        if let Ok(found) = all_addresses(&t("localhost"), family) {
            assert!(found.iter().all(|a| a.is_ipv4() == v4), "{found:?}");
        }
    }

    // One address: there is nothing to compare, and the run says so.
    let a = Listener::p256(&[]);
    let r = run(&["diff", &a.target(), "--all-addresses", "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stderr.contains("is one address"), "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let resolved = events(&lines, "resolved");
    assert_eq!(strings(resolved[0], "addresses"), [a.target()]);
    assert_eq!(
        field(events(&lines, "observation")[0], "address_source"),
        Some("literal")
    );
    let result = lines.last().unwrap();
    assert_eq!(num(result, "fields"), Some(0.0));
    // With a baseline that one address is compared.
    let r = run(
        &[
            "diff",
            &a.target(),
            "--all-addresses",
            "--against",
            &data("p256.crt.pem"),
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("no difference: 10 field(s) compared across 2 side(s)")
    );

    // The real thing needs a name with an IPv4 and an IPv6 address: `localhost`, where this machine gives it both.
    let both = ("localhost", 1u16).to_socket_addrs().is_ok_and(|a| {
        let v: Vec<SocketAddr> = a.collect();
        v.iter().any(SocketAddr::is_ipv4) && v.iter().any(SocketAddr::is_ipv6)
    });
    let Some(port) = dual_port().filter(|_| both) else {
        // No IPv6 loopback here: `localhost` is then one address, which is the case tested above.
        eprintln!(
            "all_addresses: this machine has no dual-stack localhost; the two-address half was not run"
        );
        return;
    };
    let port_text = port.to_string();
    let (cert, key) = (data("p256.crt.pem"), data("p256.pk8.pem"));
    let (cert6, key6) = (data("p384.crt.pem"), data("p384.pk8.pem"));
    let v4 = Listener::start(&["listen", &port_text, "--cert", &cert, "--key", &key]);
    // The stale node: the IPv6 address serves another certificate.
    let v6 = Listener::start(&[
        "listen", &port_text, "--bind", "::1", "--cert", &cert6, "--key", &key6,
    ]);
    assert_eq!(v4.addr.port(), v6.addr.port());
    let name = format!("localhost:{port}");
    let (l4, l6) = (format!("127.0.0.1:{port}"), format!("[::1]:{port}"));

    let r = run(&["diff", &name, "--all-addresses", "--json"], None);
    assert_eq!(r.code, 8, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let resolved = events(&lines, "resolved");
    assert_eq!(field(resolved[0], "name"), Some(name.as_str()));
    let mut addresses = strings(resolved[0], "addresses");
    addresses.sort();
    assert_eq!(addresses, [l4.clone(), l6.clone()]);
    let seen = events(&lines, "observation");
    assert_eq!(seen.len(), 2);
    for o in &seen {
        // Each address is a target of its own, reached at that address, with the name in server_name.
        assert_eq!(field(o, "target"), field(o, "peer"));
        assert_eq!(field(o, "address_source"), Some("resolved"));
        assert_eq!(field(o, "sni"), Some("localhost"));
    }
    let key_row = events(&lines, "field")
        .into_iter()
        .find(|f| field(f, "field") == Some("cert[0].key"))
        .expect("the keys differ");
    let Some(J::Arr(values)) = key_row.get("values") else {
        panic!("values")
    };
    for v in values {
        let who = strings(v, "targets");
        match field(v, "value") {
            Some("EC P-256") => assert_eq!(who, [l4.as_str()]),
            Some("EC P-384") => assert_eq!(who, [l6.as_str()]),
            other => panic!("{other:?}"),
        }
    }
    // The table names the address that strays.
    let r = run(&["diff", &name, "--all-addresses"], None);
    assert_eq!(r.code, 8);
    assert!(
        field_rows(&r.stdout).contains(&(
            "cert[0].key".to_owned(),
            "EC P-384".to_owned(),
            l6.clone()
        )),
        "{}",
        r.stdout
    );
    assert!(r.stderr.contains("has 2 address(es)"), "{}", r.stderr);
    // --ipv4 leaves one address, and nothing to compare; against the saved chain of the good node it matches, and
    // over both addresses the saved chain finds the stale one.
    let r = run(
        &["diff", &name, "--all-addresses", "--ipv4", "--json"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(events(&json_lines(&r.stdout), "observation").len(), 1);
    let r = run(
        &[
            "diff",
            &name,
            "--all-addresses",
            "--ipv4",
            "--against",
            &cert,
            "--quiet",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(
        &["diff", &name, "--all-addresses", "--against", &cert],
        None,
    );
    assert_eq!(r.code, 8, "{}", r.stdout);
    assert!(
        field_rows(&r.stdout).contains(&(
            "cert[0].key".to_owned(),
            "EC P-256".to_owned(),
            format!("baseline, {l4}")
        )),
        "{}",
        r.stdout
    );
}

#[test]
fn sni_sends_one_name_to_every_target() {
    let a = Listener::p256(&[]);
    let b = Listener::p256(&[]);
    let r = run(
        &[
            "diff",
            &a.target(),
            &b.target(),
            "--sni",
            "www.example",
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let seen = events(&lines, "observation");
    assert_eq!(seen.len(), 2);
    for o in seen {
        assert_eq!(field(o, "sni"), Some("www.example"));
    }
}

#[test]
fn usage_errors_are_found_before_any_connection() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let t = l.local_addr().unwrap().to_string();
    let t = t.as_str();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for _ in l.incoming() {
            h.fetch_add(1, Ordering::SeqCst);
        }
    });
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec![], "no target"),
        (vec![t], "one target is nothing to compare"),
        (
            vec![t, t, "--all-addresses"],
            "--all-addresses is about the addresses of one name",
        ),
        (
            vec![t, "--all-addresses", "--address", "127.0.0.1"],
            "--all-addresses and --address exclude each other",
        ),
        (
            vec![t, t, "--address", "127.0.0.1"],
            "--address is about one server",
        ),
        (
            vec![t, t, "--concurrency", "0"],
            "--concurrency must be between 1 and 64",
        ),
        (
            vec![t, t, "--concurrency", "65"],
            "--concurrency must be between 1 and 64",
        ),
        (vec![t, t, "--timeout", "0"], "--timeout must be at least 1"),
        (vec![t, "no-port"], "no-port"),
        (
            vec![t, t, "--ipv4", "--ipv6"],
            "--ipv4 and --ipv6 exclude each other",
        ),
        (vec![t, t, "--suites", "nonsense"], "nonsense"),
        (vec![t, t, "--against"], "--against needs a value"),
        // What an observation cannot do, `diff` cannot do either.
        (vec![t, t, "--insecure"], "unknown flag `--insecure`"),
        (vec![t, t, "--pin", "sha256:00"], "unknown flag `--pin`"),
        (vec![t, t, "--send", "x"], "unknown flag `--send`"),
        (vec![t, t, "--show", "subject"], "unknown flag `--show`"),
        (vec![t, t, "-a"], "short flags are not supported"),
    ];
    for (extra, why) in cases {
        let mut args = vec!["diff"];
        args.extend(extra.iter().copied());
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains(why), "{args:?}: {}", r.stderr);
        assert!(r.stdout.is_empty(), "{args:?}: {}", r.stdout);
    }
    // One run compares at most 256 targets.
    let mut args = vec!["diff"];
    args.extend(vec![t; 257]);
    let r = run(&args, None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("257 targets: one run compares at most 256"),
        "{}",
        r.stderr
    );
    // --address with one target and a baseline is the address of that target.
    let a = Listener::p256(&[]);
    let named = format!("name.invalid:{}", a.addr.port());
    let r = run(
        &[
            "diff",
            "--against",
            &data("p256.crt.pem"),
            &named,
            "--address",
            "127.0.0.1",
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    assert_eq!(
        field(events(&lines, "observation")[0], "address_source"),
        Some("--address")
    );
    // A usage error of a --json run is still a result line.
    let r = run(&["diff", t, "--json"], None);
    assert_eq!(r.code, 2);
    let result = json_lines(&r.stdout).pop().unwrap();
    assert_eq!(field(&result, "outcome"), Some("usage"));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "no connection was made");

    // The help names the forms, the exit codes and an example of each.
    let r = run(&["diff", "--help"], None);
    assert_eq!(r.code, 0);
    for needle in [
        "--all-addresses",
        "--against FILE",
        "--chain-only",
        "NOTHING IS TRUSTED",
        "8 some compared field differs",
        "7 no field differs, but some target could not be observed",
        "tlskit diff www.example:443 --all-addresses",
        "tlskit diff --against saved.json www.example:443 --quiet",
    ] {
        assert!(r.stdout.contains(needle), "{needle}: {}", r.stdout);
    }
    assert_eq!(run(&["help", "diff"], None).stdout, r.stdout);
    assert!(run(&["--help"], None).stdout.contains("diff HOST:PORT..."));
}

#[test]
fn concurrency_bounds_the_connections_in_flight() {
    // A peer that accepts and says nothing: every target is held until the tool's timeout. It counts how many
    // connections were open at once.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().to_string();
    let most = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));
    let (m, t) = (most.clone(), total.clone());
    std::thread::spawn(move || {
        let mut open: Vec<TcpStream> = Vec::new();
        for s in l.incoming() {
            let Ok(s) = s else { break };
            s.set_nonblocking(true).unwrap();
            // One thread counts, and looks for closed connections first: a close the tool made before this connect is
            // already in the socket, whereas a thread per connection may not have been scheduled to see it yet.
            open.retain_mut(|c| {
                let mut sink = [0; 4096];
                loop {
                    match c.read(&mut sink) {
                        Ok(0) => break false,
                        Ok(_) => {}
                        Err(e) => break e.kind() == std::io::ErrorKind::WouldBlock,
                    }
                }
            });
            open.push(s);
            t.fetch_add(1, Ordering::SeqCst);
            m.fetch_max(open.len(), Ordering::SeqCst);
        }
    });
    let targets = vec![target.as_str(); 6];
    let mut args = vec!["diff"];
    args.extend(&targets);
    args.extend(["--concurrency", "2", "--timeout", "2", "--json"]);
    let r = run(&args, None);
    assert_eq!(r.code, 7, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let un = events(&lines, "unchecked");
    assert_eq!(un.len(), 6);
    // The rows come out in the order given, whatever order the workers finished in.
    let labels: Vec<&str> = un.iter().filter_map(|u| field(u, "target")).collect();
    assert_eq!(labels[0], target);
    for (i, l) in labels.iter().enumerate().skip(1) {
        assert_eq!(*l, format!("{target} ({})", i + 1));
    }
    assert_eq!(total.load(Ordering::SeqCst), 6, "every target was tried");
    assert_eq!(
        most.load(Ordering::SeqCst),
        2,
        "two at a time, and never more"
    );
}

// ---- the offer of `diff` is the offer of `cert HOST:PORT` ----

#[test]
fn a_baseline_cert_saved_matches_a_server_that_staples_because_diff_asks_as_cert_does() {
    let staple = temp_path("staple.der");
    std::fs::write(&staple, b"not a real OCSP response").unwrap();
    let stapling = Listener::p256(&["--ocsp-file", &staple]);
    let plain = Listener::p256(&[]);
    // `cert HOST:PORT` asks for the staple by default, so the saved observation says `stapled`.
    let saved = save_observation(&stapling.target(), &[]);
    // `diff` asks too: the same server against its own saved observation shows no difference, and `ocsp` is among
    // the compared fields with the value `stapled` on both sides.
    let r = run(
        &[
            "diff",
            "--against",
            &saved,
            &stapling.target(),
            "--all",
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    let ocsp = events(&lines, "field")
        .into_iter()
        .find(|f| field(f, "field") == Some("ocsp"))
        .expect("the ocsp field is compared");
    assert_eq!(ocsp.get("differs"), Some(&J::Bool(false)));
    let J::Arr(values) = ocsp.get("values").unwrap() else {
        panic!("{ocsp:?}")
    };
    assert_eq!(field(&values[0], "value"), Some("stapled"));
    // The observation of `diff` carries the detail of `cert`: it was asked for the staple and for the timestamps.
    let o = events(&lines, "observation")[0];
    let detail = o.get("detail").expect("detail");
    for member in ["ocsp", "scts"] {
        assert_eq!(
            detail.get(member).and_then(|m| m.get("asked")),
            Some(&J::Bool(true)),
            "{member}"
        );
    }
    // Two live servers, one stapling: the difference is seen without any flag.
    let r = run(
        &["diff", &stapling.target(), &plain.target(), "--json"],
        None,
    );
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(strings(events(&lines, "result")[0], "differing"), ["ocsp"]);
    // `--no-ocsp` and `--no-sct` decline, as on `cert`: nothing is asked, so nothing is stapled and the two agree.
    let r = run(
        &[
            "diff",
            &stapling.target(),
            &plain.target(),
            "--no-ocsp",
            "--no-sct",
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    let detail = events(&lines, "observation")[0].get("detail").unwrap();
    for member in ["ocsp", "scts"] {
        assert_eq!(
            detail.get(member).and_then(|m| m.get("asked")),
            Some(&J::Bool(false)),
            "{member}"
        );
    }
    // And a baseline saved with the staple differs from a run that declines it, in that one field.
    let r = run(
        &[
            "diff",
            "--against",
            &saved,
            &stapling.target(),
            "--no-ocsp",
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(strings(events(&lines, "result")[0], "differing"), ["ocsp"]);
    // The twins exclude each other, before any connection.
    for (yes, no) in [("--ocsp", "--no-ocsp"), ("--sct", "--no-sct")] {
        let r = run(
            &["diff", &stapling.target(), &plain.target(), yes, no],
            None,
        );
        assert_eq!(r.code, 2, "{}", r.stderr);
        assert!(r.stderr.contains("exclude each other"), "{}", r.stderr);
    }
}

// ---- what a second look found ----

fn parsed(argv: &[&str]) -> tlskit_cli::args::Args {
    let argv: Vec<String> = argv.iter().map(|a| (*a).to_owned()).collect();
    match tlskit_cli::args::parse(&tlskit_cli::diff::spec(), &argv) {
        Ok(tlskit_cli::args::Parsed::Args(a)) => a,
        other => panic!("{other:?}"),
    }
}

/// `--all-addresses` over more than one address, without asking this machine's resolver for a name that has two: the
/// addresses are handed to the command through the seam the tool itself resolves through. Each address is its own
/// connection, so two nodes that present different certificates differ (exit 8) and two that present the same do
/// not (exit 0); a command that dialled one address for every job would call the first pair equal.
#[test]
fn every_address_of_a_name_is_dialled_itself() {
    let a = Listener::p256(&[]);
    let stale = Listener::with("p384", &[]);
    let twin = Listener::p256(&[]);
    let quiet = tlskit_cli::out::Out {
        json: false,
        quiet: true,
    };
    let run_over = |addresses: Vec<SocketAddr>, extra: &[&str]| -> (i32, usize) {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let mut argv = vec![
            "node.invalid:443",
            "--all-addresses",
            "--quiet",
            "--timeout",
            "20",
        ];
        argv.extend_from_slice(extra);
        let code = tlskit_cli::diff::run_with(&parsed(&argv), &quiet, move |target, family| {
            count.fetch_add(1, Ordering::SeqCst);
            assert_eq!(target.host, "node.invalid");
            assert_eq!(family, Family::Any);
            Ok(addresses.clone())
        });
        (code, asked.load(Ordering::SeqCst))
    };
    assert_eq!(
        run_over(vec![a.addr, stale.addr], &[]),
        (8, 1),
        "a stray node"
    );
    assert_eq!(run_over(vec![stale.addr, a.addr], &[]), (8, 1));
    assert_eq!(
        run_over(vec![a.addr, twin.addr], &[]),
        (0, 1),
        "two that agree"
    );
    assert_eq!(run_over(vec![a.addr, twin.addr, stale.addr], &[]), (8, 1));
    // One of the addresses does not answer: nothing differs among the rest, and that is 7, not 0.
    let dead: SocketAddr = dead_target().parse().unwrap();
    assert_eq!(run_over(vec![a.addr, dead, twin.addr], &[]), (7, 1));
    assert_eq!(run_over(vec![a.addr, dead, stale.addr], &[]), (8, 1));
    // With a baseline, every address is compared with it too.
    let pem = data("p256.crt.pem");
    assert_eq!(
        run_over(
            vec![a.addr, twin.addr],
            &["--against", &pem, "--chain-only"]
        ),
        (0, 1)
    );
    assert_eq!(
        run_over(
            vec![a.addr, stale.addr],
            &["--against", &pem, "--chain-only"]
        ),
        (8, 1)
    );
    // The resolver's failure is the run's.
    let code = tlskit_cli::diff::run_with(
        &parsed(&["node.invalid:443", "--all-addresses", "--quiet"]),
        &quiet,
        |_, _| Err(tlskit_cli::common::Failure::io("cannot resolve")),
    );
    assert_eq!(code, 4);
}

/// `--ipv4` with a target that is an IPv6 literal is a mistake on the command line: exit 2 before the baseline is
/// opened or any connection made, not an unchecked row.
#[test]
fn a_literal_of_the_other_family_is_a_usage_error_in_diff_too() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let good = l.local_addr().unwrap().to_string();
    for args in [
        vec!["diff", good.as_str(), "[::1]:443", "--ipv4"],
        vec!["diff", "[::1]:443", "--all-addresses", "--ipv4"],
        vec![
            "diff",
            good.as_str(),
            "[::1]:443",
            "--ipv4",
            "--against",
            "no-such-file",
        ],
    ] {
        let mut args = args;
        args.push("--json");
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{args:?}: {}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        assert_eq!(lines.len(), 1, "{}", r.stdout);
        assert_eq!(field(&lines[0], "outcome"), Some("usage"));
        assert!(
            field(&lines[0], "error")
                .unwrap()
                .contains("::1 is not an IPv4 address"),
            "{}",
            r.stdout
        );
    }
    assert!(
        matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "nothing was connected to"
    );
}

#[test]
fn an_unchecked_target_without_an_address_has_the_address_members_as_null() {
    let l = Listener::p256(&[]);
    let r = run(
        &[
            "diff",
            &l.target(),
            "name.invalid:443",
            "--json",
            "--timeout",
            "20",
        ],
        None,
    );
    assert_eq!(r.code, 7, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    let un = events(&lines, "unchecked");
    assert_eq!(un.len(), 1);
    for member in ["peer", "address", "port", "address_source"] {
        assert_eq!(un[0].get(member), Some(&J::Null), "{member}: {}", r.stdout);
    }
}

/// An object with very many members is within every bound of the reader (octets, values, depth). Refusing a repeated
/// name must not cost the square of its width.
#[test]
fn a_very_wide_object_is_read_in_time_proportional_to_its_size() {
    let mut text = String::from("{");
    for i in 0..99_000 {
        if i > 0 {
            text.push(',');
        }
        text.push_str("\"member-number-");
        text.push_str(&i.to_string());
        text.push_str("\":0");
    }
    text.push('}');
    assert!(text.len() < tlskit_cli::saved::MAX_SAVED);
    let started = std::time::Instant::now();
    let values = parse_values(&text).expect("within the bounds");
    let took = started.elapsed();
    assert_eq!(values.len(), 1);
    assert!(
        took < std::time::Duration::from_secs(5),
        "{took:?} for {} octets",
        text.len()
    );
    // A repeated name is still found, also at the far end.
    let twice = format!("{},\"member-number-7\":1}}", &text[..text.len() - 1]);
    let started = std::time::Instant::now();
    let e = parse_values(&twice).unwrap_err();
    assert!(e.contains("names a member twice"), "{e}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // As a baseline it is refused for what it is not, promptly.
    let e = saved::load(text.as_bytes()).unwrap_err();
    assert!(e.contains("no `observation` object"), "{e}");
}

/// `cert HOST:PORT --save FILE` writes the baseline itself: no redirect, no shell that rewrites the text. A file
/// that a Windows shell redirect wrote in UTF-16 is refused with the reason.
#[test]
fn cert_saves_the_observation_that_against_reads() {
    let l = Listener::p256(&[]);
    let t = l.target();
    let path = temp_path("observation.json");
    let r = run(&["cert", &t, "--save", &path, "--quiet"], None);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 1, "one object on one line");
    assert!(text.ends_with('\n'));
    let object = parse_json(text.trim()).unwrap();
    assert_eq!(field(&object, "event"), Some("observation"));
    let saved = saved::load(text.as_bytes()).unwrap();
    assert_eq!(saved.kind, SavedKind::Observation);
    assert!(saved.facts.get("suite").is_some() && saved.facts.get("cert[0].fingerprint").is_some());
    // The same server against it: no difference, on the connection and on the chain.
    let r = run(
        &["diff", "--against", &path, &t, "--json", "--timeout", "20"],
        None,
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(
        field(events(&lines, "baseline")[0], "format"),
        Some("observation")
    );
    assert_eq!(num(lines.last().unwrap(), "fields"), Some(16.0));
    // Another server against it: exit 8.
    let other = Listener::with("p384", &[]);
    let r = run(
        &[
            "diff",
            "--against",
            &path,
            &other.target(),
            "--quiet",
            "--timeout",
            "20",
        ],
        None,
    );
    assert_eq!(r.code, 8, "{}{}", r.stdout, r.stderr);
    // The flag works beside the report, --json and --show, and the result says where the file is.
    for extra in [&[][..], &["--json"], &["--show", "fingerprint"]] {
        let again = temp_path("again.json");
        let mut args = vec!["cert", t.as_str(), "--save", again.as_str()];
        args.extend_from_slice(extra);
        let r = run(&args, None);
        assert_eq!(r.code, 0, "{extra:?}: {}", r.stderr);
        assert_eq!(
            saved::load(&std::fs::read(&again).unwrap()).unwrap().kind,
            SavedKind::Observation
        );
        if extra.contains(&"--json") {
            let lines = json_lines(&r.stdout);
            assert_eq!(field(lines.last().unwrap(), "saved"), Some(again.as_str()));
        }
        let _ = std::fs::remove_file(again);
    }
    // A run that did not observe the server leaves no file: nothing that looks like a baseline.
    let none = temp_path("none.json");
    let r = run(
        &["cert", &dead_target(), "--save", &none, "--timeout", "5"],
        None,
    );
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(!std::path::Path::new(&none).exists());
    let r = run(
        &[
            "cert",
            &t,
            "--save",
            &none,
            "--show",
            "fingerprint",
            "--cert-index",
            "7",
        ],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        !std::path::Path::new(&none).exists(),
        "a value that does not exist: no file"
    );
    // A path that cannot be written is the run's failure.
    let r = run(
        &[
            "cert",
            &t,
            "--save",
            "no-such-directory/x/y.json",
            "--quiet",
        ],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr.contains("--save no-such-directory/x/y.json: "),
        "{}",
        r.stderr
    );
    // Usage: stdout is --json's, and a file has no observation to save.
    let r = run(&["cert", &t, "--save", "-"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("--save takes a file path"),
        "{}",
        r.stderr
    );
    let r = run(&["cert", &data("p256.crt.pem"), "--save", &none], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(
        r.stderr.contains("--save applies to a server"),
        "{}",
        r.stderr
    );

    // What `tlskit cert ... --json > saved.json` leaves in Windows PowerShell 5.1: UTF-16 with a byte order mark.
    for bom in [[0xffu8, 0xfe], [0xfe, 0xff]] {
        let mut utf16 = bom.to_vec();
        for u in text.encode_utf16() {
            utf16.extend_from_slice(&if bom[0] == 0xff {
                u.to_le_bytes()
            } else {
                u.to_be_bytes()
            });
        }
        let e = saved::load(&utf16).unwrap_err();
        assert!(
            e.contains("UTF-16") && e.contains("--save FILE"),
            "the reason and the way out: {e}"
        );
        let file = temp_path("utf16.json");
        std::fs::write(&file, &utf16).unwrap();
        let r = run(&["diff", "--against", &file, &t, "--json"], None);
        assert_eq!(r.code, 1, "{}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        assert_eq!(
            field(lines.last().unwrap(), "outcome"),
            Some("baseline_unreadable")
        );
        let _ = std::fs::remove_file(file);
    }
    let _ = std::fs::remove_file(path);
}

/// `cert FILE --json` ends with the result line of every command, whatever happened, and `--against` still reads
/// what it wrote.
#[test]
fn cert_of_a_file_ends_its_json_with_a_result_line() {
    let pem = data("p256.crt.pem");
    let r = run(&["cert", &pem, "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(lines.len(), 2, "{}", r.stdout);
    assert_eq!(field(&lines[0], "event"), Some("cert"));
    let last = &lines[1];
    assert_eq!(field(last, "event"), Some("result"));
    assert_eq!(field(last, "outcome"), Some("ok"));
    assert_eq!(num(last, "exit_code"), Some(0.0));
    assert_eq!(last.get("error"), Some(&J::Null));
    assert_eq!(field(last, "trust"), Some("none"));
    assert_eq!(num(last, "certificates"), Some(1.0));
    let saved = saved::load(r.stdout.as_bytes()).unwrap();
    assert_eq!(saved.kind, SavedKind::Certificates);
    // Failures: not a certificate, a file that is not there, and a usage error the command itself finds.
    let junk = temp_path("junk.pem");
    std::fs::write(
        &junk,
        "-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n",
    )
    .unwrap();
    for (args, code, outcome, why) in [
        (
            vec!["cert", junk.as_str(), "--json"],
            1,
            "not_a_certificate",
            "no CERTIFICATE block",
        ),
        (
            vec!["cert", "no-such-file.pem", "--json"],
            4,
            "io_error",
            "no-such-file.pem",
        ),
        (
            vec!["cert", pem.as_str(), "--json", "--sni", "x.example"],
            2,
            "usage",
            "--sni applies to a server",
        ),
        (
            vec!["cert", pem.as_str(), "--json", "--cert-index", "0"],
            2,
            "usage",
            "give --show too",
        ),
    ] {
        let r = run(&args, None);
        assert_eq!(r.code, code, "{args:?}: {}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        assert_eq!(lines.len(), 1, "{args:?}: only the result: {}", r.stdout);
        let last = &lines[0];
        assert_eq!(field(last, "event"), Some("result"));
        assert_eq!(field(last, "outcome"), Some(outcome), "{args:?}");
        assert_eq!(num(last, "exit_code"), Some(f64::from(code)));
        let error = field(last, "error").expect("a failure says why");
        assert!(error.contains(why), "{args:?}: {error}");
        // The message is on stderr as well, as it always was.
        assert!(
            r.stderr.contains(error.lines().next().unwrap()),
            "{args:?}: {}",
            r.stderr
        );
    }
    let _ = std::fs::remove_file(junk);
    // Without --json nothing changed: no JSON on stdout.
    let r = run(&["cert", "no-such-file.pem"], None);
    assert_eq!(r.code, 4);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    assert!(r.stderr.contains("was read as a file name"), "{}", r.stderr);
}
