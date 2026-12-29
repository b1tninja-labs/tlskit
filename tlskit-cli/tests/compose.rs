//! The commands as one tool: a flag, a field and a result line mean the same wherever they appear, and the examples
//! of the reference and of `help` are command lines the parser takes. The features themselves are tested where they
//! were built (`observe`, `pretls`, `detail`, `diff`, `roots`); the tests that run them together through fakes are
//! at the end of `pretls.rs`, where the fakes are.
//!
//! No peer is involved here but a port on which nothing listens.

#![allow(clippy::too_many_lines)]

mod support;

use std::collections::BTreeMap;
use std::net::TcpListener;

use support::{J, json_lines, run};
use tlskit_cli::args::{Parsed, Spec, parse};
use tlskit_cli::{
    cert, connect, diff, dtls_cmd, expiry, facts, inspect, listen, pretls, probe, reach, roots,
    saved, show,
};

/// Every command, by the words that select it.
fn specs() -> Vec<(&'static str, Spec)> {
    vec![
        ("connect", connect::spec()),
        ("listen", listen::spec()),
        ("dtls connect", dtls_cmd::connect_spec()),
        ("dtls listen", dtls_cmd::listen_spec()),
        ("probe", probe::spec()),
        ("inspect", inspect::spec()),
        ("cert", cert::spec()),
        ("expiry", expiry::spec()),
        ("diff", diff::spec()),
        ("roots", roots::spec()),
        ("suites", facts::suites_spec()),
        ("groups", facts::groups_spec()),
        ("sigalgs", facts::sigalgs_spec()),
        ("versions", facts::versions_spec()),
    ]
}

fn spec_of(words: &str) -> Spec {
    let words = if words == "serve" { "listen" } else { words };
    specs()
        .into_iter()
        .find(|(n, _)| *n == words)
        .unwrap_or_else(|| panic!("`{words}` is not a command"))
        .1
}

fn has(spec: &Spec, flag: &str) -> bool {
    spec.flags.iter().any(|f| f.name == flag)
}

/// The commands that make a TCP connection to a server the user names.
const TCP_CLIENTS: [&str; 5] = ["connect", "cert", "expiry", "diff", "probe"];

#[test]
fn every_command_that_connects_takes_the_same_reach_and_pre_tls_flags() {
    let reach_names: Vec<&str> = reach::reach_flags().iter().map(|f| f.name).collect();
    let pre_tls_names: Vec<&str> = pretls::flags().iter().map(|f| f.name).collect();
    assert_eq!(reach_names, ["address", "ipv4", "ipv6"]);
    assert_eq!(
        pre_tls_names,
        [
            "starttls",
            "starttls-name",
            "proxy",
            "proxy-auth-file",
            "proxy-header"
        ]
    );
    for cmd in TCP_CLIENTS {
        let spec = spec_of(cmd);
        for f in reach_names.iter().chain(&pre_tls_names) {
            assert!(has(&spec, f), "`{cmd}` has no --{f}");
        }
        for f in ["timeout", "sni", "json", "quiet"] {
            assert!(has(&spec, f), "`{cmd}` has no --{f}");
        }
    }
    // Every command has `--json`.
    for (name, spec) in specs() {
        assert!(has(&spec, "json"), "`{name}` has no --json");
    }
    // UDP has an address to choose and no stream to upgrade or to tunnel.
    let dtls = spec_of("dtls connect");
    for f in &reach_names {
        assert!(has(&dtls, f), "`dtls connect` has no --{f}");
    }
    // Nothing else has them: a command that reads a file or lists what the build supports makes no connection.
    for (name, spec) in specs() {
        let connects = TCP_CLIENTS.contains(&name);
        for f in &pre_tls_names {
            assert_eq!(has(&spec, f), connects, "--{f} on `{name}`");
        }
        if !connects && name != "dtls connect" {
            for f in &reach_names {
                assert!(!has(&spec, f), "--{f} on `{name}`");
            }
        }
    }
    // The commands that only look decline the staple and the timestamps with the same two flags; `connect`, which
    // asks for neither by default, has the positive ones alone.
    for cmd in ["cert", "diff"] {
        for f in ["ocsp", "sct", "no-ocsp", "no-sct"] {
            assert!(has(&spec_of(cmd), f), "`{cmd}` has no --{f}");
        }
    }
    for f in ["no-ocsp", "no-sct"] {
        assert!(!has(&spec_of("connect"), f));
    }
    // Trust flags exist only where a trust decision is made.
    for (name, spec) in specs() {
        let decides = matches!(name, "connect" | "dtls connect");
        for f in ["pin", "insecure", "roots"] {
            if name == "roots" || name.ends_with("listen") {
                continue;
            }
            assert_eq!(has(&spec, f), decides, "--{f} on `{name}`");
        }
    }
}

/// Flags whose help differs between commands on purpose, with the reason. Every other flag that two commands share
/// has one help text and one placeholder.
const OWN_WORDING: &[(&str, &str)] = &[
    (
        "concurrency",
        "each command says what it runs at once, with its own default and ceiling",
    ),
    (
        "timeout",
        "probe's bounds one attempt and defaults to 5 s; the others bound one connection and default to 10 s",
    ),
    ("json", "probe names its lines"),
    (
        "quiet",
        "connect and cert drop a handshake report; probe, expiry and diff drop a table and say so",
    ),
];

/// `--quiet` is on the commands that print a report or a table beside their answer, and only there: for a command
/// whose whole output is the answer (a list, a decoded capture) it would print nothing at all. The reference says
/// which commands these are, in these words.
#[test]
fn quiet_is_on_the_commands_that_have_a_report_to_drop() {
    let with: Vec<&str> = specs()
        .into_iter()
        .filter(|(_, s)| has(s, "quiet"))
        .map(|(n, _)| n)
        .collect();
    assert_eq!(
        with,
        [
            "connect",
            "listen",
            "dtls connect",
            "dtls listen",
            "probe",
            "cert",
            "expiry",
            "diff",
            "roots"
        ]
    );
    let text = reference().replace('\n', " ");
    assert!(
        text.contains(
            "`--quiet` is on `connect`, `cert`, `expiry`, `diff`, `probe`, `roots`, `listen` and the two `dtls` commands"
        ),
        "docs/cli.md names the commands that take --quiet"
    );
    assert!(!text.contains("`--quiet` on every command that prints a report"));
    for cmd in ["suites", "groups", "sigalgs", "versions", "inspect"] {
        let mut args: Vec<&str> = vec![cmd];
        if cmd == "inspect" {
            args.push("no-such-file.hex");
        }
        args.push("--quiet");
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{cmd}: {}", r.stderr);
        assert!(
            r.stderr.contains("unknown flag `--quiet`"),
            "{cmd}: {}",
            r.stderr
        );
    }
    // The commands whose report is a table say that the table is what goes.
    for cmd in ["expiry", "diff", "probe"] {
        let spec = spec_of(cmd);
        let quiet = spec.flags.iter().find(|f| f.name == "quiet").unwrap();
        assert!(quiet.help.starts_with("no table"), "{cmd}: {}", quiet.help);
    }
}

/// The hello flags that ask for something are on the commands that show the answer: `expiry` shows dates, so it has
/// neither `--ocsp` nor `--sct`.
#[test]
fn a_flag_that_asks_for_something_is_only_where_the_answer_is_shown() {
    for cmd in ["connect", "cert", "diff"] {
        for f in ["ocsp", "sct"] {
            assert!(has(&spec_of(cmd), f), "`{cmd}` has no --{f}");
        }
    }
    for f in ["ocsp", "sct"] {
        assert!(!has(&spec_of("expiry"), f), "--{f} on `expiry`");
        assert!(!has(&spec_of("probe"), f), "--{f} on `probe`");
    }
}

/// The one flag that is a switch in one command and takes a value in another. It is the foundation's: `connect` and
/// `cert` take the floor (`--legacy-tls 1.0|1.1`), `probe` takes a switch that adds both versions to what it tries.
/// Whether to give `probe` the value form is the owner's decision; no second such flag may appear.
const OWN_SHAPE: &[(&str, &str)] = &[("legacy-tls", "a floor on connect, a switch on probe")];

/// One use of a flag: the command, the placeholder of its value, its help.
type Use = (&'static str, Option<&'static str>, &'static str);

#[test]
fn a_flag_means_the_same_in_every_command_that_has_it() {
    let mut seen: BTreeMap<&str, Vec<Use>> = BTreeMap::new();
    // Among the commands that connect to a server over TCP. A listener's `--alpn` (what it serves) and a client's
    // (what it offers) are rightly worded apart, as are the flags of the DTLS commands.
    for (cmd, spec) in specs() {
        if !TCP_CLIENTS.contains(&cmd) {
            continue;
        }
        for f in &spec.flags {
            seen.entry(f.name).or_default().push((cmd, f.value, f.help));
        }
    }
    let mut differing: Vec<String> = Vec::new();
    for (name, uses) in &seen {
        let (first_cmd, first_value, first_help) = uses[0];
        for (cmd, value, help) in &uses[1..] {
            // A switch in one command and a flag with a value in another would be two things under one name.
            if !OWN_SHAPE.iter().any(|(n, _)| n == name) {
                assert_eq!(
                    value.is_some(),
                    first_value.is_some(),
                    "--{name} takes a value in one of `{first_cmd}` and `{cmd}` and not in the other"
                );
            }
            if (*value, *help) != (first_value, first_help) && !differing.iter().any(|d| d == name)
            {
                differing.push((*name).to_owned());
            }
        }
    }
    let allowed: Vec<&str> = OWN_WORDING.iter().map(|(n, _)| *n).collect();
    let unexpected: Vec<&String> = differing
        .iter()
        .filter(|d| !allowed.contains(&d.as_str()) && !OWN_SHAPE.iter().any(|(n, _)| n == d))
        .collect();
    assert!(
        unexpected.is_empty(),
        "these flags are described differently by different commands: {unexpected:?}"
    );
    // The list of exceptions holds nothing that no longer differs.
    for (name, _) in OWN_SHAPE {
        let uses = &seen[name];
        assert!(
            uses.iter().any(|(_, v, _)| v.is_some()) && uses.iter().any(|(_, v, _)| v.is_none()),
            "--{name} is listed as shaped per command and is not"
        );
        assert!(
            differing.iter().any(|d| d == name),
            "--{name} has one description"
        );
    }
    for a in &allowed {
        assert!(
            differing.iter().any(|d| d == a),
            "--{a} is listed as worded per command and is not"
        );
    }
}

#[test]
fn the_fields_diff_compares_are_fields_show_prints() {
    let show_names: Vec<&str> = show::FIELDS.iter().map(|(n, ..)| *n).collect();
    let mut compared: Vec<&str> = saved::CONNECTION_FIELDS.iter().map(|(n, _)| *n).collect();
    compared.push(saved::CHAIN_LENGTH_FIELD);
    compared.extend(saved::CERT_FIELDS.iter().map(|(n, _)| *n));
    compared.push(saved::SANS_FIELD);
    for name in &compared {
        assert!(
            show_names.contains(name),
            "`diff` compares `{name}`, which is not a --show field"
        );
    }
    // The one field of `diff` that `--show` does not have under the same name: `ocsp` says whether a response was
    // stapled, where `--show ocsp-staple` prints the response. Two things, two names.
    assert!(!show_names.contains(&saved::OCSP_FIELD));
    assert!(show_names.contains(&"ocsp-staple"));
    // The table of `diff` names a certificate field as `cert[N].FIELD`.
    assert_eq!(
        diff::field_names(1, false),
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

fn members(j: &J) -> Vec<&str> {
    match j {
        J::Obj(o) => o.iter().map(|(n, _)| n.as_str()).collect(),
        other => panic!("not an object: {other:?}"),
    }
}

#[test]
fn the_result_line_starts_with_the_same_members_in_every_command() {
    const HEAD: [&str; 5] = ["event", "outcome", "exit_code", "error", "alert"];
    let check = |args: &[&str], code: i32, outcome: &str| {
        let r = run(args, None);
        assert_eq!(r.code, code, "{args:?}: {}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        let last = lines
            .last()
            .unwrap_or_else(|| panic!("{args:?} wrote no line"));
        assert_eq!(
            members(last)[..5],
            HEAD,
            "{args:?}: the result line is {last:?}"
        );
        assert_eq!(last.get("event").and_then(J::str), Some("result"));
        assert_eq!(
            last.get("outcome").and_then(J::str),
            Some(outcome),
            "{args:?}"
        );
        assert_eq!(
            last.get("exit_code").and_then(J::num),
            Some(f64::from(code))
        );
        assert!(
            matches!(last.get("error"), Some(J::Str(_))),
            "{args:?}: a failure says why"
        );
    };
    // A flag the parser refuses: every command, the same line.
    for (cmd, _) in specs() {
        let mut args: Vec<&str> = cmd.split(' ').collect();
        args.extend(["--no-such-flag", "--json"]);
        check(&args, 2, "usage");
    }
    // A usage error the command itself finds.
    check(&["diff", "127.0.0.1:1", "--json"], 2, "usage");
    check(
        &["cert", "127.0.0.1:1", "--ocsp", "--no-ocsp", "--json"],
        2,
        "usage",
    );
    check(
        &["connect", "127.0.0.1:1", "--system-roots", "--json"],
        2,
        "usage",
    );
    // The commands that wrote a line of their own make: the same five members, and `usage` for a usage error.
    check(
        &["inspect", "no-such-file.hex", "--format", "bogus", "--json"],
        2,
        "usage",
    );
    check(&["inspect", "no-such-file.hex", "--json"], 4, "error");
    check(&["probe", "not a target", "--json"], 2, "usage");
    check(
        &[
            "listen",
            "0",
            "--cert",
            "no-such-file.pem",
            "--key",
            "no-such-file.pem",
            "--json",
        ],
        2,
        "usage",
    );
    // A success has the same five, the last two null.
    let r = run(&["suites", "--json"], None);
    assert_eq!(r.code, 0);
    let lines = json_lines(&r.stdout);
    let last = lines.last().unwrap();
    assert_eq!(members(last)[..5], HEAD);
    assert_eq!(last.get("error"), Some(&J::Null));
    assert_eq!(last.get("alert"), Some(&J::Null));
    // Nothing listens: the commands that report one server fail with the same outcome and code.
    let dead = dead_target();
    let pin = format!("sha256:{}", "00".repeat(32));
    check(
        &["connect", &dead, "--pin", &pin, "--json", "--timeout", "5"],
        4,
        "io_error",
    );
    check(&["cert", &dead, "--json", "--timeout", "5"], 4, "io_error");
    check(&["probe", &dead, "--json", "--timeout", "5"], 4, "io_error");
    check(&["roots", "no-such-file.pem", "--json"], 4, "roots_missing");
    check(
        &["diff", "--against", "no-such-file.json", &dead, "--json"],
        4,
        "io_error",
    );
    // The commands that report many targets put a target's failure in its own line, under the same two names, and
    // end with `unchecked`.
    for (args, event) in [
        (vec!["expiry", dead.as_str()], "expiry"),
        (vec!["diff", dead.as_str(), dead.as_str()], "unchecked"),
    ] {
        let mut args = args;
        args.extend(["--json", "--timeout", "5"]);
        let r = run(&args, None);
        assert_eq!(r.code, 7, "{args:?}: {}{}", r.stdout, r.stderr);
        let lines = json_lines(&r.stdout);
        let row = lines
            .iter()
            .find(|l| l.get("event").and_then(J::str) == Some(event))
            .unwrap_or_else(|| panic!("no {event} line in {}", r.stdout));
        assert_eq!(
            row.get("target").and_then(J::str),
            Some(dead.as_str()),
            "{args:?}"
        );
        assert_eq!(
            row.get("error_kind").and_then(J::str),
            Some("io_error"),
            "{args:?}"
        );
        assert!(matches!(row.get("error"), Some(J::Str(_))), "{args:?}");
        let last = lines.last().unwrap();
        assert_eq!(members(last)[..5], HEAD);
        assert_eq!(last.get("outcome").and_then(J::str), Some("unchecked"));
        assert_eq!(last.get("trust").and_then(J::str), Some("none"));
        assert_eq!(
            last.get("unchecked").and_then(J::num),
            Some(if event == "expiry" { 1.0 } else { 2.0 })
        );
    }
}

// ---- the examples are command lines ----

/// Splits an example as a shell would, well enough for the examples: single and double quotes, a comment after two
/// spaces and `#`, and the end of the command at a pipe, a redirection or `||`.
fn words(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                in_word = true;
            }
            None if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            None => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    assert!(quote.is_none(), "an open quote in `{line}`");
    if in_word {
        out.push(cur);
    }
    let end = out
        .iter()
        .position(|w| matches!(w.as_str(), "|" | ">" | "||" | "&&" | "#" | "<"))
        .unwrap_or(out.len());
    out.truncate(end);
    out
}

/// Parses one example with the parser of the command it names.
fn check_example(line: &str, from: &str) {
    let w = words(line);
    assert_eq!(w.first().map(String::as_str), Some("tlskit"), "{line}");
    let (name, rest) = match w.get(1).map(String::as_str) {
        Some("dtls") => (format!("dtls {}", w[2]), &w[3..]),
        Some("help" | "--help" | "--version") => return,
        Some(c) => (c.to_owned(), &w[2..]),
        None => panic!("{from}: `{line}` names no command"),
    };
    let spec = spec_of(&name);
    match parse(&spec, rest) {
        Ok(Parsed::Args(_)) => {}
        Ok(Parsed::Help) => panic!("{from}: `{line}` asks for help"),
        Err(e) => panic!("{from}: `{line}` is not a command line the tool takes: {e}"),
    }
}

fn reference() -> String {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("docs");
    p.push("cli.md");
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        .replace("\r\n", "\n")
}

/// The example lines of a markdown text: the lines of fenced and of indented code that start with `tlskit `.
fn example_lines(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut fenced = false;
    for l in text.lines() {
        if l.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        let code = if fenced {
            Some(l.trim())
        } else {
            l.strip_prefix("    ").map(str::trim)
        };
        if let Some(c) = code {
            if c.starts_with("tlskit ") {
                v.push(c.to_owned());
            }
        }
    }
    v
}

#[test]
fn the_shell_words_of_an_example_are_read_as_a_shell_reads_them() {
    assert_eq!(
        words("tlskit connect h:1 --send 'GET / HTTP/1.0\\r\\n\\r\\n'   # a comment"),
        [
            "tlskit",
            "connect",
            "h:1",
            "--send",
            "GET / HTTP/1.0\\r\\n\\r\\n"
        ]
    );
    assert_eq!(
        words("tlskit cert h:443 --show ocsp-staple | xxd -r -p > staple.der"),
        ["tlskit", "cert", "h:443", "--show", "ocsp-staple"]
    );
    assert_eq!(
        words("tlskit expiry --targets-file hosts.txt --quiet || notify \"exit $?\""),
        ["tlskit", "expiry", "--targets-file", "hosts.txt", "--quiet"]
    );
    assert_eq!(
        words("tlskit cert h:443 --proxy-header 'X-Trace: abc'"),
        ["tlskit", "cert", "h:443", "--proxy-header", "X-Trace: abc"]
    );
}

#[test]
fn every_example_of_the_reference_and_of_help_is_a_command_line_the_parser_takes() {
    let text = reference();
    let lines = example_lines(&text);
    assert!(lines.len() > 65, "{} example lines found", lines.len());
    for l in &lines {
        check_example(l, "docs/cli.md");
    }
    // The examples `help COMMAND` prints.
    let mut from_help = 0;
    for (cmd, _) in specs() {
        let mut args = vec!["help"];
        args.extend(cmd.split(' '));
        let r = run(&args, None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        let Some((_, examples)) = r.stdout.split_once("\nExamples:\n") else {
            panic!("`help {cmd}` has no examples");
        };
        for l in examples.lines().map(str::trim).filter(|l| !l.is_empty()) {
            check_example(l, &format!("help {cmd}"));
            from_help += 1;
        }
    }
    assert!(from_help > 40, "{from_help} examples in the help texts");
    // A line the parser refuses is found: the check is not a formality.
    for bad in [
        "tlskit cert example.org:443 --pin sha256:00",
        "tlskit expiry example.org:443 --show expiry",
        "tlskit diff a:443 b:443 --insecure",
        "tlskit dtls connect lab:4444 --starttls smtp",
        "tlskit connect example.org:443 -k",
    ] {
        let caught = std::panic::catch_unwind(|| check_example(bad, "a bad example"));
        assert!(caught.is_err(), "`{bad}` was taken");
    }
}

#[test]
fn the_reference_opens_with_the_common_tasks_and_each_is_one_command() {
    let text = reference();
    let start = text
        .find("\n## Common tasks\n")
        .expect("docs/cli.md has a section `Common tasks`");
    let first_other = text.find("\n## ").expect("a section");
    assert_eq!(
        start, first_other,
        "`Common tasks` is the first section of the reference"
    );
    let body = &text[start + 1..];
    let end = body[3..].find("\n## ").map_or(body.len(), |i| i + 3);
    let section = &body[..end];
    let lines = example_lines(section);
    // One line that does each of the tasks: the command, and the flags that make it that task.
    for (task, needs) in [
        ("show a server's certificate", &["tlskit cert ", ":443"][..]),
        (
            "get one fingerprint",
            &["tlskit cert ", "--show fingerprint"][..],
        ),
        (
            "check expiry of many hosts",
            &["tlskit expiry ", "--targets-file"][..],
        ),
        ("see what a server supports", &["tlskit probe "][..]),
        (
            "save what a server presents",
            &["tlskit cert ", "--save saved.json"][..],
        ),
        (
            "compare with what was saved",
            &["tlskit diff ", "--against saved.json"][..],
        ),
        ("a mail server via STARTTLS", &["--starttls smtp"][..]),
        ("through a proxy", &["--proxy "][..]),
        ("a root file", &["tlskit roots "][..]),
        ("compare two servers", &["tlskit diff "][..]),
    ] {
        assert!(
            lines.iter().any(|l| needs.iter().all(|n| l.contains(n))),
            "no example for `{task}` in the common tasks: {lines:#?}"
        );
    }
    // No shell plumbing is needed for any of them: no pipe into the tool, no `echo`, and no redirect of its output
    // into a file the tool reads later (a shell may rewrite the text on the way: `--save` and `--save-chain` write the
    // file themselves).
    for l in section.lines() {
        assert!(
            !l.contains("| tlskit") && !l.trim_start().starts_with("echo "),
            "`{l}` feeds the tool through a pipe"
        );
        assert!(
            !(l.trim_start().starts_with("tlskit ") && l.contains(" > ")),
            "`{l}` needs a shell redirect"
        );
    }
    // Where a reader looks for it: validation against a root file, and what is refused.
    assert!(
        section.contains("--ca-file")
            && section.contains("--system-roots")
            && section.contains("refused"),
        "the common tasks show `connect --ca-file` and say that `--system-roots` is refused"
    );
    // The top-level help names every command of the reference's table.
    let r = run(&["--help"], None);
    assert_eq!(r.code, 0);
    for (cmd, _) in specs() {
        let word = cmd.split(' ').next_back().unwrap();
        assert!(r.stdout.contains(word), "`--help` does not name `{cmd}`");
    }
    assert!(
        text.contains("| `tlskit diff HOST:PORT...` |")
            && text.contains("| `tlskit roots PATH...` |")
    );
}
