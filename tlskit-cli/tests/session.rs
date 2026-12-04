//! Session resumption through `--session-file`: the file written by one run is used by the next, for TLS 1.3 and TLS 1.2.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_lossless,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod support;

use support::{Listener, run};

fn temp(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("tlskit-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn go(l: &Listener, file: &std::path::Path, extra: &[&str]) -> support::Run {
    let t = l.target();
    let mut a = vec![
        "connect",
        &t,
        "--insecure",
        "--send",
        "resume me",
        "--idle",
        "100",
        "--session-file",
        file.to_str().unwrap(),
    ];
    a.extend_from_slice(extra);
    run(&a, None)
}

#[test]
fn session_resumption_tls13_and_tls12() {
    let l = Listener::p256(&[]);
    for (label, extra) in [("1.3", &[][..]), ("1.2", &["--max-version", "1.2"][..])] {
        let f = temp(&format!("session-{label}"));
        // First run: a full handshake that stores a session.
        let r = go(&l, &f, extra);
        assert_eq!(
            (r.code, r.stdout.as_str()),
            (0, "resume me"),
            "{label}\n{}",
            r.stderr
        );
        assert!(
            r.stderr.contains("resumed      no") && r.stderr.contains("new session stored"),
            "{label}\n{}",
            r.stderr
        );
        assert!(r.stderr.contains("certificate chain"), "{}", r.stderr);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.starts_with("tlskit-session 1\nversion "), "{text}");
        // The stored file has no application data and the secret does not reach the output.
        let secret = text
            .lines()
            .find(|l| l.starts_with("psk ") || l.starts_with("main_secret "))
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .to_owned();
        assert!(!r.stderr.contains(&secret) && !r.stdout.contains(&secret));
        // Second run: resumed, no certificate exchanged, and a successor session stored.
        let r = go(&l, &f, extra);
        assert_eq!(
            (r.code, r.stdout.as_str()),
            (0, "resume me"),
            "{label}\n{}",
            r.stderr
        );
        assert!(
            r.stderr.contains("resumed      yes"),
            "{label}\n{}",
            r.stderr
        );
        assert!(r.stderr.contains("certificates none"), "{}", r.stderr);
        // And again (TLS 1.3 tickets are single use: the successor must be a fresh one).
        let r = go(&l, &f, extra);
        assert!(
            r.stderr.contains("resumed      yes"),
            "{label} third run\n{}",
            r.stderr
        );
        // The JSON says so too.
        let t = l.target();
        let r = run(
            &[
                "connect",
                &t,
                "--insecure",
                "--json",
                "--send",
                "x",
                "--idle",
                "100",
                "--session-file",
                f.to_str().unwrap(),
            ],
            None,
        );
        let lines = support::json_lines(&r.stdout);
        let hs = lines
            .iter()
            .find(|j| j.get("event").and_then(support::J::str) == Some("handshake"))
            .unwrap();
        assert_eq!(hs.get("resumed"), Some(&support::J::Bool(true)));
        assert_eq!(hs.get("trust").and_then(support::J::str), Some("resumed"));
        let _ = std::fs::remove_file(&f);
    }
    // A server that was restarted does not know the ticket: a full handshake, not a failure.
    let f = temp("session-restart");
    let t12 = ["--max-version", "1.2"];
    {
        let first = Listener::p256(&[]);
        assert_eq!(go(&first, &f, &t12).code, 0);
    }
    let second = Listener::p256(&[]);
    let r = go(&second, &f, &t12);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("resumed      no"), "{}", r.stderr);
    // A listener without tickets: nothing is stored.
    let nores = Listener::p256(&["--no-resume"]);
    let f2 = temp("session-none");
    let r = go(&nores, &f2, &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(!f2.exists(), "no ticket, no file");
    // A damaged file is a usage error, a file for another server name is ignored.
    std::fs::write(&f2, "tlskit-session 1\nversion 1.3\n").unwrap();
    assert_eq!(go(&nores, &f2, &[]).code, 2);
    let f3 = temp("session-name");
    assert_eq!(go(&second, &f3, &[]).code, 0);
    let t = second.target();
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--sni",
            "other.example",
            "--send",
            "x",
            "--idle",
            "100",
            "--session-file",
            f3.to_str().unwrap(),
        ],
        None,
    );
    assert!(r.stderr.contains("resumed      no"), "{}", r.stderr);
    for p in [f, f2, f3] {
        let _ = std::fs::remove_file(p);
    }
}
