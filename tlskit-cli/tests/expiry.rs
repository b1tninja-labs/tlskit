//! `tlskit expiry`: the window arithmetic, the table, the JSON lines, the exit codes and the bound on concurrency.
//! The peers are `tlskit listen` and sockets scripted in the test; no third-party peer is involved.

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
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use support::{HANG_SECS, J, Listener, data, json_lines, run};
use tlskit_cli::expiry::{Status, classify, parse_duration};

fn field<'a>(j: &'a J, k: &str) -> Option<&'a str> {
    j.get(k).and_then(J::str)
}

fn num(j: &J, k: &str) -> Option<f64> {
    j.get(k).and_then(J::num)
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
        "tlskit-expiry-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    p.to_string_lossy().into_owned()
}

#[test]
fn a_duration_is_a_whole_number_and_a_unit() {
    assert_eq!(parse_duration("90s"), Ok(90));
    assert_eq!(parse_duration("30m"), Ok(1800));
    assert_eq!(parse_duration("12h"), Ok(43_200));
    assert_eq!(parse_duration("30d"), Ok(2_592_000));
    assert_eq!(parse_duration("4w"), Ok(2_419_200));
    assert_eq!(parse_duration("0d"), Ok(0));
    assert_eq!(parse_duration("36500d"), Ok(36_500 * 86_400));
    for bad in [
        "",
        "30",
        "d",
        "-1d",
        "+1d",
        "1.5d",
        "1 d",
        "30D",
        "30days",
        "1y",
        "36501d",
        "99999999999999999999d",
        "18446744073709551615w",
        "١d",
    ] {
        assert!(parse_duration(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_window_is_closed_at_both_ends() {
    let (nb, na, day) = (1_000_000, 2_000_000, 86_400u64);
    // Before the period.
    assert_eq!(classify(nb, na, nb - 1, day), Status::NotYetValid);
    assert_eq!(classify(nb, na, nb, 0), Status::Ok);
    // The last second of the period is still valid; the next one is not.
    assert_eq!(classify(nb, na, na, 0), Status::Expiring);
    assert_eq!(classify(nb, na, na + 1, 0), Status::Expired);
    assert_eq!(classify(nb, na, na + 1, 36_500 * day), Status::Expired);
    // Exactly the window away counts as within it; one second more does not.
    assert_eq!(classify(nb, na, na - 86_400, day), Status::Expiring);
    assert_eq!(classify(nb, na, na - 86_401, day), Status::Ok);
    assert_eq!(classify(nb, na, na - 1, 0), Status::Ok);
    // No overflow at the ends of the range.
    assert_eq!(classify(i64::MIN, i64::MAX, 0, u64::MAX), Status::Expiring);
    assert_eq!(classify(i64::MIN, i64::MIN, i64::MAX, 0), Status::Expired);
    // The order is from good to bad: a chain's status is its worst certificate's.
    assert!(Status::Ok < Status::Expiring);
    assert!(Status::Expiring < Status::NotYetValid);
    assert!(Status::NotYetValid < Status::Expired);
}

#[test]
fn the_exit_code_says_expiring_or_unchecked_and_the_table_says_which_target() {
    let peer = Listener::p256(&[]);
    let good = peer.target();
    // The fixture is valid until 2036: a day's window finds nothing.
    let r = run(&["expiry", &good, "--within", "1d"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.stdout);
    assert!(lines[0].starts_with("TARGET"), "{}", r.stdout);
    for column in [
        "STATUS",
        "LEAF EXPIRES",
        "DAYS",
        "FIRST IN CHAIN",
        "ADDRESS",
    ] {
        assert!(lines[0].contains(column), "{column}: {}", lines[0]);
    }
    let cells: Vec<&str> = lines[1].split_whitespace().collect();
    assert_eq!(cells[0], good);
    assert_eq!(cells[1], "ok");
    assert_eq!(cells[2], "2036-12-01T20:28:36Z");
    assert_eq!(cells[4..6], ["[0]", "2036-12-01T20:28:36Z"]);
    assert_eq!(cells[3], cells[6], "the leaf is the only certificate");
    assert_eq!(cells[7], good);
    assert!(r.stderr.is_empty(), "{}", r.stderr);

    // A hundred years' window finds it: exit 6.
    let r = run(&["expiry", &good, "--within", "36500d"], None);
    assert_eq!(r.code, 6, "{}", r.stderr);
    assert_eq!(
        r.stdout.lines().nth(1).unwrap().split_whitespace().nth(1),
        Some("expiring")
    );
    assert!(
        r.stderr.contains("1 of 1 target(s) present a certificate"),
        "{}",
        r.stderr
    );

    // A target that cannot be reached, beside a good one: exit 7, and the row says why.
    let dead = dead_target();
    let r = run(
        &["expiry", &good, &dead, "--within", "1d", "--timeout", "5"],
        None,
    );
    assert_eq!(r.code, 7, "{}", r.stderr);
    let rows: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(rows.len(), 3, "{}", r.stdout);
    assert!(
        rows[1].starts_with(&good) && rows[1].contains(" ok "),
        "{}",
        rows[1]
    );
    assert!(
        rows[2].starts_with(&dead)
            && rows[2].contains("unchecked")
            && rows[2].contains("cannot connect to"),
        "{}",
        rows[2]
    );
    assert!(
        r.stderr.contains("1 of 2 target(s) could not be checked"),
        "{}",
        r.stderr
    );

    // Expiring wins over unchecked: the definite answer decides the code.
    let r = run(
        &[
            "expiry",
            &dead,
            &good,
            "--within",
            "36500d",
            "--timeout",
            "5",
        ],
        None,
    );
    assert_eq!(r.code, 6, "{}", r.stderr);
    // The default window is 30 days.
    let r = run(&["expiry", &good, "--json"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        num(json_lines(&r.stdout).last().unwrap(), "within_seconds"),
        Some(2_592_000.0)
    );
}

#[test]
fn json_lines_carry_every_certificate_and_a_result_with_the_counts() {
    let peer = Listener::p256(&[]);
    let (good, dead) = (peer.target(), dead_target());
    let r = run(
        &[
            "expiry",
            &good,
            &dead,
            "--within",
            "36500d",
            "--json",
            "--timeout",
            "5",
        ],
        None,
    );
    assert_eq!(r.code, 6, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(lines.len(), 3, "{}", r.stdout);
    let first = &lines[0];
    assert_eq!(field(first, "event"), Some("expiry"));
    assert_eq!(field(first, "target"), Some(good.as_str()));
    assert_eq!(field(first, "status"), Some("expiring"));
    assert_eq!(field(first, "peer"), Some(good.as_str()));
    assert_eq!(field(first, "address_source"), Some("literal"));
    let leaf = first.get("leaf").unwrap();
    assert_eq!(field(leaf, "not_after"), Some("2036-12-01T20:28:36Z"));
    assert_eq!(num(leaf, "not_after_unix"), Some(2_111_776_116.0));
    assert_eq!(field(leaf, "status"), Some("expiring"));
    assert_eq!(field(leaf, "subject"), Some("OU=Unit+CN=p256.example.test"));
    let now = num(lines.last().unwrap(), "now_unix").unwrap();
    assert_eq!(
        num(leaf, "days_left"),
        Some(((2_111_776_116.0 - now) / 86_400.0).floor())
    );
    assert_eq!(first.get("soonest"), first.get("leaf"));
    assert!(matches!(first.get("chain"), Some(J::Arr(c)) if c.len() == 1));
    assert_eq!(first.get("error"), Some(&J::Null));

    let second = &lines[1];
    assert_eq!(field(second, "target"), Some(dead.as_str()));
    assert_eq!(field(second, "status"), Some("unchecked"));
    assert_eq!(field(second, "error_kind"), Some("io_error"));
    assert!(
        field(second, "error")
            .unwrap()
            .contains("cannot connect to")
    );
    assert_eq!(second.get("leaf"), Some(&J::Null));

    let result = &lines[2];
    assert_eq!(field(result, "event"), Some("result"));
    assert_eq!(field(result, "outcome"), Some("expiring"));
    assert_eq!(field(result, "trust"), Some("none"));
    for (k, v) in [
        ("exit_code", 6.0),
        ("targets", 2.0),
        ("ok", 0.0),
        ("expiring", 1.0),
        ("unchecked", 1.0),
    ] {
        assert_eq!(num(result, k), Some(v), "{k}");
    }
    // Only unchecked: outcome and code 7.
    let r = run(&["expiry", &dead, "--json", "--timeout", "5"], None);
    assert_eq!(r.code, 7, "{}", r.stderr);
    let result = json_lines(&r.stdout).pop().unwrap();
    assert_eq!(field(&result, "outcome"), Some("unchecked"));
    assert_eq!(num(&result, "exit_code"), Some(7.0));
}

#[test]
fn the_chain_is_checked_beyond_the_leaf() {
    // A chain whose second certificate ends in 2027 while the leaf runs to 2036 (the listener serves what the file
    // holds; nothing validates that the second certificate issued the first).
    let chain = temp_path("chain.pem");
    std::fs::write(
        &chain,
        format!(
            "{}{}",
            std::fs::read_to_string(data("p256.crt.pem")).unwrap(),
            std::fs::read_to_string(data("leaf.crt.pem")).unwrap()
        ),
    )
    .unwrap();
    let key = data("p256.pk8.pem");
    let peer = Listener::start(&["listen", "0", "--cert", &chain, "--key", &key]);
    // 2027-12-04 is inside a window of 2000 days, 2036-12-01 is outside it, from 2026 until 2031.
    let r = run(
        &["expiry", &peer.target(), "--within", "2000d", "--json"],
        None,
    );
    let _ = std::fs::remove_file(&chain);
    assert_eq!(r.code, 6, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    let row = &lines[0];
    assert_ne!(field(row, "status"), Some("ok"));
    assert_eq!(
        field(row.get("leaf").unwrap(), "status"),
        Some("ok"),
        "the leaf alone is fine"
    );
    let soonest = row.get("soonest").unwrap();
    assert_eq!(num(soonest, "index"), Some(1.0));
    assert_eq!(field(soonest, "not_after"), Some("2027-12-04T20:45:50Z"));
    assert_eq!(
        field(soonest, "subject"),
        Some("CN=leaf.example.test,O=Leaf Org")
    );
    assert!(matches!(row.get("chain"), Some(J::Arr(c)) if c.len() == 2));
    // The table names the certificate that ends first.
    let r = run(&["expiry", &peer.target(), "--within", "2000d"], None);
    assert_eq!(r.code, 6);
    assert!(
        r.stdout.contains("[1] 2027-12-04T20:45:50Z"),
        "{}",
        r.stdout
    );
}

#[test]
fn targets_come_from_arguments_and_from_a_file_in_order() {
    let peer = Listener::p256(&[]);
    let good = peer.target();
    let dead = dead_target();
    let list = format!("# the lab\n\n  {good}  \n{dead}\r\n# end\n");
    let path = temp_path("targets.txt");
    std::fs::write(&path, &list).unwrap();
    let r = run(
        &[
            "expiry",
            &dead,
            "--targets-file",
            &path,
            "--within",
            "1d",
            "--json",
            "--timeout",
            "5",
        ],
        None,
    );
    let _ = std::fs::remove_file(&path);
    assert_eq!(r.code, 7, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let targets: Vec<&str> = lines.iter().filter_map(|l| field(l, "target")).collect();
    assert_eq!(targets, [dead.as_str(), good.as_str(), dead.as_str()]);
    assert_eq!(num(lines.last().unwrap(), "targets"), Some(3.0));
    // `-` is standard input.
    let r = run(
        &[
            "expiry",
            "--targets-file",
            "-",
            "--within",
            "1d",
            "--timeout",
            "5",
        ],
        Some(format!("{good}\n").as_bytes()),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.lines().nth(1).unwrap().starts_with(&good));
}

#[test]
fn usage_errors_are_found_before_any_connection() {
    let peer = Listener::p256(&[]);
    let good = peer.target();
    for (args, why) in [
        (vec![], "no target"),
        (vec![good.as_str(), "--within", "30"], "is not a duration"),
        (vec![good.as_str(), "--within", "1y"], "is not a duration"),
        (
            vec![good.as_str(), "--concurrency", "0"],
            "between 1 and 64",
        ),
        (
            vec![good.as_str(), "--concurrency", "65"],
            "between 1 and 64",
        ),
        (vec![good.as_str(), "not-a-target"], "is not HOST:PORT"),
        (
            vec![good.as_str(), "b.invalid:443", "--address", "127.0.0.1"],
            "needs exactly one target",
        ),
        (
            vec![good.as_str(), "b.invalid:443", "--sni", "x"],
            "needs exactly one target",
        ),
        (
            vec![good.as_str(), "--targets-file", "/no/such/file"],
            "--targets-file /no/such/file",
        ),
        (vec![good.as_str(), "--show", "expiry"], "unknown flag"),
        (vec![good.as_str(), "--pin", "x"], "unknown flag"),
        (vec![good.as_str(), "--send", "x"], "unknown flag"),
    ] {
        let mut a = vec!["expiry"];
        a.extend(args.iter().copied());
        let r = run(&a, None);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains(why), "{args:?}: {}", r.stderr);
        assert!(r.stdout.is_empty(), "{args:?}: {}", r.stdout);
    }
    // With --json a usage error is still a result line.
    let r = run(&["expiry", "--json", "--within", "soon", &good], None);
    assert_eq!(r.code, 2);
    let result = json_lines(&r.stdout).pop().unwrap();
    assert_eq!(field(&result, "outcome"), Some("usage"));
    // --address with one target is fine, and the name stays in the row.
    let name = format!("name.invalid:{}", peer.addr.port());
    let r = run(
        &["expiry", &name, "--address", "127.0.0.1", "--within", "1d"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let row = r.stdout.lines().nth(1).unwrap();
    assert!(row.starts_with(&name) && row.ends_with(&good), "{row}");
}

#[test]
fn concurrency_bounds_the_connections_in_flight() {
    // A peer that accepts and says nothing: every target is held until the tool's timeout. It counts how many
    // connections were open at once.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().to_string();
    let open = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));
    let (o, m, t) = (open.clone(), most.clone(), total.clone());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let (o, m, t) = (o.clone(), m.clone(), t.clone());
            std::thread::spawn(move || {
                t.fetch_add(1, Ordering::SeqCst);
                let now = o.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(now, Ordering::SeqCst);
                let mut sink = Vec::new();
                let _ = s.read_to_end(&mut sink);
                o.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let targets = vec![target.as_str(); 6];
    let mut args = vec!["expiry"];
    args.extend(&targets);
    args.extend(["--concurrency", "2", "--timeout", "2", "--json"]);
    let r = run(&args, None);
    assert_eq!(r.code, 7, "{}", r.stdout);
    let lines = json_lines(&r.stdout);
    assert_eq!(lines.len(), 7);
    for row in &lines[..6] {
        assert_eq!(field(row, "status"), Some("unchecked"));
        assert_eq!(field(row, "error_kind"), Some("timeout"));
    }
    assert_eq!(total.load(Ordering::SeqCst), 6, "every target was tried");
    assert_eq!(
        most.load(Ordering::SeqCst),
        2,
        "two at a time, and never more"
    );
    let _ = HANG_SECS;
}
