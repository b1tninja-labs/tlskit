//! `tlskit roots`, and the sources `--roots PATH` and `--system-roots` name: what loads, every way a source fails with
//! its reason code and exit code, the bounds, the choice of a system location, and the refusal of `--system-roots` on
//! `connect`; and `connect --ca-file` and `--roots`, which validate the chain the server sends (`ROADMAP.md` D31,
//! D37).
//!
//! The certificates are the fixtures of `tests/data`, and for the chains those of `tlskit-pki`; the peer of the
//! `connect` tests is `tlskit listen`. No third-party peer is involved.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod support;

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use support::{J, Listener, data, json_lines, pin_of, run};
use tlskit_cli::roots::{
    self, Kind, Location, MAX_ANCHORS, MAX_BLOCKS, MAX_ENTRIES, MAX_FILE, Origin, Os, Reason,
    Source,
};

/// A fresh directory for one test.
fn temp_dir(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
        "tlskit-roots-{}-{}-{name}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("temp dir");
    p
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn pem(name: &str) -> String {
    fs::read_to_string(data(name)).expect("fixture")
}

fn der(name: &str) -> Vec<u8> {
    tlskit_pki::pem::parse_all(&pem(name))
        .expect("fixture PEM")
        .remove(0)
        .data
        .clone()
}

/// The SHA-256 of a fixture as `tlskit cert` prints its pin (`sha256:<hex>`), without the prefix.
fn sha256_of(name: &str) -> String {
    pin_of(name, false).trim_start_matches("sha256:").to_owned()
}

fn field<'a>(j: &'a J, k: &str) -> Option<&'a str> {
    j.get(k).and_then(J::str)
}

fn num(j: &J, k: &str) -> Option<f64> {
    j.get(k).and_then(J::num)
}

fn arr<'a>(j: &'a J, k: &str) -> &'a [J] {
    match j.get(k) {
        Some(J::Arr(a)) => a,
        other => panic!("{k} is not an array: {other:?}"),
    }
}

/// The `roots` and `result` objects of a `--json` run.
fn json_of(args: &[&str]) -> (i32, Option<J>, J) {
    let mut a = vec!["roots"];
    a.extend_from_slice(args);
    a.push("--json");
    let r = run(&a, None);
    let lines = json_lines(&r.stdout);
    let find = |e: &str| lines.iter().find(|j| field(j, "event") == Some(e)).cloned();
    let result = find("result").unwrap_or_else(|| panic!("no result line in {}", r.stdout));
    assert_eq!(
        num(&result, "exit_code"),
        Some(f64::from(r.code)),
        "the result line and the process disagree"
    );
    (r.code, find("roots"), result)
}

#[test]
fn a_bundle_lists_every_certificate_once_in_the_order_of_the_file() {
    let dir = temp_dir("bundle");
    let bundle = dir.join("bundle.pem");
    // Explanatory text before, between and after the blocks (RFC 7468 section 5.2), and one certificate twice.
    let text = format!(
        "# a bundle\n{}\nSubject: the second one\n=====\n{}\n{}trailing words\n",
        pem("rsa.crt.pem"),
        pem("p256.crt.pem"),
        pem("rsa.crt.pem")
    );
    fs::write(&bundle, text).unwrap();

    let (code, listed, result) = json_of(&[&s(&bundle)]);
    assert_eq!(code, 0);
    assert_eq!(field(&result, "outcome"), Some("ok"));
    assert_eq!(field(&result, "trust"), Some("none"));
    let listed = listed.expect("a roots object");
    assert_eq!(listed.get("validated"), Some(&J::Bool(false)));
    assert_eq!(num(&listed, "count"), Some(2.0));
    assert_eq!(num(&listed, "duplicates"), Some(1.0));
    let certs = arr(&listed, "certificates");
    let got: Vec<&str> = certs.iter().map(|c| field(c, "sha256").unwrap()).collect();
    assert_eq!(
        got,
        [sha256_of("rsa.crt.pem"), sha256_of("p256.crt.pem")],
        "each certificate once, in the order first seen"
    );
    assert_eq!(field(&certs[0], "file"), Some(s(&bundle).as_str()));
    let sources = arr(&listed, "sources");
    assert_eq!(sources.len(), 1);
    assert_eq!(field(&sources[0], "kind"), Some("file"));
    assert_eq!(field(&sources[0], "origin"), Some("argument"));
    assert_eq!(sources[0].get("documented_by"), Some(&J::Null));

    // The text list: on stdout, with the statement that nothing was validated before the first certificate.
    let r = run(&["roots", &s(&bundle)], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .starts_with("tlskit roots: 2 certificate(s) from 1 source(s)\n"),
        "{}",
        r.stdout
    );
    let warned = r
        .stdout
        .find("NOT A TRUST DECISION")
        .expect("the statement");
    assert!(warned < r.stdout.find("[0]").unwrap());
    assert!(r.stdout.contains("duplicates   1"));
    assert!(
        r.stdout
            .contains(&format!("pin:      sha256:{}", sha256_of("p256.crt.pem")))
    );
    assert!(!r.stdout.contains("[2]"));
    assert_eq!(r.stderr, "");

    // --quiet: the exit code is the answer.
    let q = run(&["roots", &s(&bundle), "--quiet"], None);
    assert_eq!((q.code, q.stdout.as_str(), q.stderr.as_str()), (0, "", ""));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_der_file_is_one_certificate_and_several_sources_are_one_set() {
    let dir = temp_dir("der");
    let one = dir.join("one.der");
    fs::write(&one, der("p384.crt.pem")).unwrap();
    let two = dir.join("two.pem");
    fs::write(&two, pem("p256.crt.pem")).unwrap();

    let (code, listed, _) = json_of(&[&s(&one), &s(&two)]);
    assert_eq!(code, 0);
    let listed = listed.unwrap();
    assert_eq!(arr(&listed, "sources").len(), 2);
    let got: Vec<&str> = arr(&listed, "certificates")
        .iter()
        .map(|c| field(c, "sha256").unwrap())
        .collect();
    assert_eq!(got, [sha256_of("p384.crt.pem"), sha256_of("p256.crt.pem")]);

    // With more than one source each certificate says which file it came from.
    let r = run(&["roots", &s(&one), &s(&two)], None);
    assert!(
        r.stdout.contains(&format!("file:     {}", s(&two))),
        "{}",
        r.stdout
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_directory_reads_every_file_in_name_order_and_enters_no_subdirectory() {
    let dir = temp_dir("dir");
    fs::write(dir.join("b.pem"), pem("p256.crt.pem")).unwrap();
    fs::write(dir.join("a.der"), der("rsa.crt.pem")).unwrap();
    // A copy under another name, as a hash link beside a certificate is.
    fs::write(dir.join("c.0"), pem("p256.crt.pem")).unwrap();
    // A subdirectory is not entered: what is in it is neither read nor an error.
    fs::create_dir(dir.join("sub")).unwrap();
    fs::write(dir.join("sub").join("junk.pem"), "not a certificate").unwrap();
    fs::write(dir.join("sub").join("more.pem"), pem("p521.crt.pem")).unwrap();

    let (code, listed, _) = json_of(&[&s(&dir)]);
    assert_eq!(code, 0);
    let listed = listed.unwrap();
    let src = &arr(&listed, "sources")[0];
    assert_eq!(field(src, "kind"), Some("directory"));
    assert_eq!(num(src, "files"), Some(3.0));
    assert_eq!(num(src, "skipped_directories"), Some(1.0));
    assert_eq!(num(&listed, "duplicates"), Some(1.0));
    let certs = arr(&listed, "certificates");
    let got: Vec<&str> = certs.iter().map(|c| field(c, "sha256").unwrap()).collect();
    assert_eq!(got, [sha256_of("rsa.crt.pem"), sha256_of("p256.crt.pem")]);
    assert!(field(&certs[0], "file").unwrap().ends_with("a.der"));
    assert!(field(&certs[1], "file").unwrap().ends_with("b.pem"));

    let r = run(&["roots", &s(&dir)], None);
    assert!(
        r.stdout
            .contains("3 file(s) read, 1 subdirectory(ies) not entered"),
        "{}",
        r.stdout
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn every_way_a_source_can_fail_is_an_error_with_its_reason_and_no_list() {
    let dir = temp_dir("fail");
    let good = pem("p256.crt.pem");
    let cert = der("p256.crt.pem");
    let file = |name: &str, content: &[u8]| {
        let p = dir.join(name);
        fs::write(&p, content).unwrap();
        s(&p)
    };
    let folder = |name: &str, files: &[(&str, &[u8])]| {
        let p = dir.join(name);
        fs::create_dir(&p).unwrap();
        for (n, c) in files {
            fs::write(p.join(n), c).unwrap();
        }
        s(&p)
    };
    let mut trailing = cert.clone();
    trailing.push(0);
    let cut_block = good.replacen("\nM", "\n!", 1);
    assert_ne!(cut_block, good);
    let with_key = format!("{good}{}", pem("p256.pk8.pem"));
    let mut not_utf8 = good.clone().into_bytes();
    not_utf8.insert(0, 0xff);
    let only_sub = folder("only-sub", &[]);
    fs::create_dir(Path::new(&only_sub).join("inner")).unwrap();
    fs::write(Path::new(&only_sub).join("inner").join("x.pem"), &good).unwrap();

    let cases: Vec<(&str, String, &str, i32)> = vec![
        (
            "a path that does not exist",
            s(&dir.join("absent.pem")),
            "roots_missing",
            4,
        ),
        ("an empty file", file("empty.pem", b""), "roots_empty", 1),
        (
            "a file of blank lines",
            file("blank.pem", b"\n  \r\n\t\n"),
            "roots_empty",
            1,
        ),
        (
            "an empty directory",
            folder("empty-dir", &[]),
            "roots_empty",
            1,
        ),
        (
            "a directory of subdirectories only",
            only_sub,
            "roots_empty",
            1,
        ),
        (
            "a private key",
            file("key.pem", pem("p256.pk8.pem").as_bytes()),
            "roots_not_a_certificate",
            1,
        ),
        (
            "octets that are no DER",
            file("junk.der", b"hello, world"),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a certificate cut short",
            file("short.der", &cert[..cert.len() - 1]),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a certificate and one octet more",
            file("long.der", &trailing),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a bundle whose second block is a key",
            file("mixed.pem", with_key.as_bytes()),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a block that is not base64",
            file("bad64.pem", cut_block.as_bytes()),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a block without its END line",
            file(
                "open.pem",
                good.replace("-----END CERTIFICATE-----", "").as_bytes(),
            ),
            "roots_not_a_certificate",
            1,
        ),
        (
            "PEM text that is not UTF-8",
            file("latin.pem", &not_utf8),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a CERTIFICATE block that holds no certificate",
            file(
                "label.pem",
                b"-----BEGIN CERTIFICATE-----\naGVsbG8sIHdvcmxk\n-----END CERTIFICATE-----\n",
            ),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a directory with one file that is not a certificate",
            folder(
                "one-bad",
                &[("a.pem", good.as_bytes()), ("z.txt", b"notes")],
            ),
            "roots_not_a_certificate",
            1,
        ),
        (
            "a directory with an empty file",
            folder("one-empty", &[("a.pem", good.as_bytes()), ("b.pem", b"")]),
            "roots_empty",
            1,
        ),
    ];
    for (what, path, reason, exit) in &cases {
        let (code, listed, result) = json_of(&[path.as_str()]);
        assert_eq!(code, *exit, "{what}");
        assert_eq!(field(&result, "outcome"), Some(*reason), "{what}");
        assert!(
            listed.is_none(),
            "{what}: a list was written beside the failure"
        );
        assert!(
            field(&result, "error").is_some_and(|e| !e.is_empty()),
            "{what}"
        );
        // The text form: nothing on stdout, one line on stderr.
        let r = run(&["roots", path], None);
        assert_eq!((r.code, r.stdout.as_str()), (*exit, ""), "{what}");
        assert!(r.stderr.starts_with("tlskit: "), "{what}: {}", r.stderr);
        // A good source beside the bad one does not make a smaller set: still the failure, still no list.
        let good_file = dir.join("good-beside.pem");
        fs::write(&good_file, &good).unwrap();
        let (code, listed, result) = json_of(&[s(&good_file).as_str(), path.as_str()]);
        assert_eq!(code, *exit, "{what}, after a good source");
        assert_eq!(
            field(&result, "outcome"),
            Some(*reason),
            "{what}, after a good source"
        );
        assert!(listed.is_none(), "{what}, after a good source");
        fs::remove_file(good_file).unwrap();
    }
    let _ = fs::remove_dir_all(dir);
}

/// An entry of a directory that is neither a file nor a directory (a socket here; a pipe or a device is the same case)
/// is not opened: opening a pipe that nobody writes to never returns. It fails the source, as the same thing named
/// as a source does.
#[cfg(unix)]
#[test]
fn a_directory_entry_that_is_no_file_fails_the_source_without_being_opened() {
    let dir = temp_dir("special");
    fs::write(dir.join("a.pem"), pem("p256.crt.pem")).unwrap();
    let socket = dir.join("b.sock");
    let _listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("a socket in the directory");
    let e = roots::load(&s(&dir)).unwrap_err();
    assert_eq!(e.reason, Reason::Unreadable);
    assert_eq!(roots::exit_code(e.reason), 4);
    assert!(
        e.to_string().contains("b.sock")
            && e.to_string().contains("is neither a file nor a directory"),
        "{e}"
    );
    // A pipe, where the system has the command that makes one: the run returns, and at once.
    let pipe = dir.join("c.fifo");
    fs::remove_file(&socket).unwrap();
    if std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .is_ok_and(|s| s.success())
    {
        let started = std::time::Instant::now();
        let r = run(&["roots", &s(&dir), "--json"], None);
        assert_eq!(r.code, 4, "{}{}", r.stdout, r.stderr);
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
        let lines = json_lines(&r.stdout);
        assert_eq!(
            lines.last().unwrap().get("outcome").and_then(J::str),
            Some("roots_unreadable")
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_source_that_may_not_be_read_is_unreadable_and_a_dangling_link_is_missing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("perm");
    let locked = dir.join("locked.pem");
    fs::write(&locked, pem("p256.crt.pem")).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // A privileged user reads the file whatever its mode says: then there is nothing to observe.
    if fs::File::open(&locked).is_err() {
        let e = roots::load(&s(&locked)).unwrap_err();
        assert_eq!(e.reason, Reason::Unreadable);
        assert_eq!(roots::exit_code(e.reason), 4);
    }
    let links = dir.join("links");
    fs::create_dir(&links).unwrap();
    fs::write(links.join("a.pem"), pem("p256.crt.pem")).unwrap();
    std::os::unix::fs::symlink(links.join("gone.pem"), links.join("b.0")).unwrap();
    let e = roots::load(&s(&links)).unwrap_err();
    assert_eq!(
        e.reason,
        Reason::Missing,
        "a link that leads nowhere is not skipped"
    );
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o600));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_failure_names_the_path_and_never_what_the_file_holds() {
    let dir = temp_dir("leak");
    let key_text = pem("p256.pk8.pem");
    let key = dir.join("key.pem");
    fs::write(&key, &key_text).unwrap();
    let r = run(&["roots", &s(&key)], None);
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains(&s(&key)), "{}", r.stderr);
    assert!(
        r.stderr.contains("PEM block 1 is not a CERTIFICATE block"),
        "{}",
        r.stderr
    );
    let both = format!("{}{}", r.stdout, r.stderr);
    assert!(
        !both.contains("PRIVATE KEY"),
        "the label of the block was echoed: {both}"
    );
    for line in key_text
        .lines()
        .filter(|l| !l.starts_with("-----") && l.len() > 8)
    {
        assert!(!both.contains(line), "key material in the output");
    }

    // A file name is text somebody else chose: a bidirectional override in it reaches the terminal escaped.
    let hostile = dir.join("evil\u{202e}mep.txt");
    fs::write(&hostile, "no certificate").unwrap();
    let r = run(&["roots", &s(&hostile)], None);
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("evil\\u{202e}mep.txt"), "{}", r.stderr);
    assert!(!r.stderr.contains('\u{202e}'));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn the_bounds_on_a_source_are_errors_and_not_truncations() {
    let dir = temp_dir("bounds");
    let good = pem("p256.crt.pem");
    let too_large = |path: &Path| {
        let e = roots::load(&s(path)).unwrap_err();
        assert_eq!(e.reason, Reason::TooLarge, "{e}");
        assert_eq!(e.reason.code(), "roots_too_large");
        assert_eq!(roots::exit_code(e.reason), 1);
    };

    // One octet past the bound on a file; exactly the bound is read (and is then judged by what it holds).
    let big = dir.join("big.pem");
    let mut text = good.clone().into_bytes();
    text.resize(usize::try_from(MAX_FILE).unwrap() + 1, b'\n');
    fs::write(&big, &text).unwrap();
    too_large(&big);
    text.pop();
    fs::write(&big, &text).unwrap();
    assert_eq!(roots::load(&s(&big)).unwrap().anchors.len(), 1);
    fs::remove_file(&big).unwrap();

    // One block past the bound on PEM blocks; exactly the bound loads.
    let many = dir.join("many.pem");
    fs::write(&many, good.repeat(MAX_BLOCKS + 1)).unwrap();
    too_large(&many);
    fs::write(&many, good.repeat(MAX_BLOCKS)).unwrap();
    let at_bound = roots::load(&s(&many)).unwrap();
    assert_eq!(
        (at_bound.anchors.len(), at_bound.duplicates),
        (1, MAX_BLOCKS - 1)
    );

    // The bound on certificates counts every one read, duplicates included: three such files pass it.
    const { assert!(3 * MAX_BLOCKS > MAX_ANCHORS && 2 * MAX_BLOCKS <= MAX_ANCHORS) };
    let three = dir.join("three");
    fs::create_dir(&three).unwrap();
    for n in ["a.pem", "b.pem"] {
        fs::copy(&many, three.join(n)).unwrap();
    }
    assert_eq!(roots::load(&s(&three)).unwrap().duplicates, MAX_ANCHORS - 1);
    fs::copy(&many, three.join("c.pem")).unwrap();
    too_large(&three);

    // One entry past the bound on a directory.
    let wide = dir.join("wide");
    fs::create_dir(&wide).unwrap();
    for i in 0..MAX_ENTRIES {
        fs::create_dir(wide.join(format!("d{i}"))).unwrap();
    }
    fs::write(wide.join("cert.pem"), &good).unwrap();
    too_large(&wide);
    fs::remove_dir(wide.join("d0")).unwrap();
    let ok = roots::load(&s(&wide)).unwrap();
    assert_eq!(ok.sources[0].skipped_directories, MAX_ENTRIES - 1);
    let _ = fs::remove_dir_all(dir);
}

/// A tree under `root` that looks like the documented locations of a system.
fn plant(root: &Path, location: &str, kind: Kind, content: &str) {
    let p = root.join(location.trim_start_matches('/'));
    match kind {
        Kind::File => {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, content).unwrap();
        }
        Kind::Directory => {
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("one.pem"), content).unwrap();
        }
    }
}

#[test]
fn system_roots_reads_the_first_documented_location_that_exists_and_says_which() {
    // The table itself: the bundle before the directory, and the paths as the documents give them.
    let paths = |os| {
        roots::locations(os)
            .iter()
            .map(|l| l.path)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        paths(Os::Linux),
        ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs"]
    );
    assert_eq!(paths(Os::FreeBsd), ["/etc/ssl/cert.pem", "/etc/ssl/certs"]);
    assert_eq!(paths(Os::OpenBsd), ["/etc/ssl/cert.pem", "/etc/ssl/certs"]);
    assert_eq!(
        paths(Os::NetBsd),
        [
            "/etc/openssl/certs/ca-certificates.crt",
            "/etc/openssl/certs"
        ]
    );

    for os in [Os::Linux, Os::FreeBsd, Os::OpenBsd, Os::NetBsd] {
        let [bundle, directory]: [Location; 2] = roots::locations(os).try_into().unwrap();
        let root = temp_dir("system");

        // Nothing there: an error that names what was tried, never an empty set.
        let e = roots::system_sources(os, None, None, &root).unwrap_err();
        assert_eq!(e.reason, Reason::NoSystemSource);
        assert_eq!(
            (e.reason.code(), roots::exit_code(e.reason)),
            ("roots_no_system_source", 4)
        );
        assert!(
            e.message.contains(bundle.path) && e.message.contains(directory.path),
            "{e}"
        );

        // Only the directory.
        plant(&root, directory.path, Kind::Directory, &pem("p256.crt.pem"));
        let chosen = roots::system_sources(os, None, None, &root).unwrap();
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].origin, Origin::System(directory.documented_by));
        assert!(
            chosen[0]
                .path
                .ends_with(directory.path.trim_start_matches('/'))
        );
        let loaded = roots::load_sources(&chosen).unwrap();
        assert_eq!(loaded.sources[0].kind, Kind::Directory);
        assert_eq!(loaded.anchors[0].der, der("p256.crt.pem"));

        // The bundle as well: it is the one read, and the directory is not added to it.
        plant(&root, bundle.path, Kind::File, &pem("rsa.crt.pem"));
        let chosen = roots::system_sources(os, None, None, &root).unwrap();
        assert_eq!(chosen.len(), 1);
        assert!(
            chosen[0]
                .path
                .ends_with(bundle.path.trim_start_matches('/'))
        );
        assert_eq!(chosen[0].origin, Origin::System(bundle.documented_by));
        let loaded = roots::load_sources(&chosen).unwrap();
        assert_eq!(loaded.sources[0].kind, Kind::File);
        assert_eq!(loaded.anchors.len(), 1);
        assert_eq!(loaded.anchors[0].der, der("rsa.crt.pem"));

        // A bundle that exists and does not load is the failure: the directory is no fallback for it.
        plant(&root, bundle.path, Kind::File, "not a certificate");
        let chosen = roots::system_sources(os, None, None, &root).unwrap();
        assert!(
            chosen[0]
                .path
                .ends_with(bundle.path.trim_start_matches('/'))
        );
        assert_eq!(
            roots::load_sources(&chosen).unwrap_err().reason,
            Reason::NotACertificate
        );
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn the_environment_names_the_sources_instead_of_the_system_location() {
    let root = temp_dir("env-system");
    plant(
        &root,
        "/etc/ssl/certs/ca-certificates.crt",
        Kind::File,
        &pem("rsa.crt.pem"),
    );
    let dir = temp_dir("env");
    let file = dir.join("mine.pem");
    fs::write(&file, pem("p256.crt.pem")).unwrap();
    let d1 = dir.join("d1");
    let d2 = dir.join("d2");
    for (d, f) in [(&d1, "p384.crt.pem"), (&d2, "p521.crt.pem")] {
        fs::create_dir(d).unwrap();
        fs::write(d.join("x.pem"), pem(f)).unwrap();
    }

    // SSL_CERT_FILE: that file and nothing of the system.
    let chosen = roots::system_sources(Os::Linux, Some(&s(&file)), None, &root).unwrap();
    assert_eq!(chosen, [Source::new(file.clone(), Origin::EnvFile)]);
    assert_eq!(
        roots::load_sources(&chosen).unwrap().anchors[0].der,
        der("p256.crt.pem")
    );

    // SSL_CERT_DIR: a colon-separated list; with SSL_CERT_FILE the file comes first. (The list is split here
    // without touching the file system, so the names need not exist; a Windows path has a colon of its own, and
    // there the flag is refused before any of this.)
    let chosen =
        roots::system_sources(Os::Linux, Some("/x/mine.pem"), Some("/x/d1::/x/d2:"), &root)
            .unwrap();
    let want = |path: &str, origin| Source::new(PathBuf::from(path), origin);
    assert_eq!(
        chosen,
        [
            want("/x/mine.pem", Origin::EnvFile),
            want("/x/d1", Origin::EnvDir),
            want("/x/d2", Origin::EnvDir)
        ]
    );
    // Every one of them is read, in that order, as one set.
    let chosen = [
        Source::new(file.clone(), Origin::EnvFile),
        Source::new(d1, Origin::EnvDir),
        Source::new(d2, Origin::EnvDir),
    ];
    let loaded = roots::load_sources(&chosen).unwrap();
    let ders: Vec<&[u8]> = loaded.anchors.iter().map(|a| a.der.as_slice()).collect();
    assert_eq!(
        ders,
        [
            der("p256.crt.pem"),
            der("p384.crt.pem"),
            der("p521.crt.pem")
        ]
    );

    // Set and empty is not set: the system location is read.
    let chosen = roots::system_sources(Os::Linux, Some(""), Some(""), &root).unwrap();
    assert!(matches!(chosen[0].origin, Origin::System(_)));

    // A variable that names nothing readable is the failure: the system location is no fallback for it.
    let gone = s(&dir.join("gone.pem"));
    let chosen = roots::system_sources(Os::Linux, Some(&gone), None, &root).unwrap();
    assert_eq!(chosen[0].origin, Origin::EnvFile);
    let e = roots::load_sources(&chosen).unwrap_err();
    assert_eq!(e.reason, Reason::Missing);
    assert!(e.message.contains("SSL_CERT_FILE"), "{e}");
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn system_roots_is_refused_where_the_anchors_are_behind_a_platform_interface() {
    let dir = temp_dir("unavailable");
    let file = dir.join("mine.pem");
    fs::write(&file, pem("p256.crt.pem")).unwrap();
    for os in [Os::Windows, Os::MacOs, Os::Other] {
        assert_eq!(roots::locations(os), []);
        // Whatever the environment says: the flag means the system's anchors, and those cannot be read here.
        for env in [None, Some(s(&file))] {
            let e = roots::system_sources(os, env.as_deref(), env.as_deref(), Path::new(""))
                .unwrap_err();
            assert_eq!(e.reason, Reason::Unavailable, "{os:?}");
            assert_eq!(
                (e.reason.code(), roots::exit_code(e.reason)),
                ("roots_unavailable", 2)
            );
            assert!(e.message.contains("--roots PATH"), "{e}");
        }
    }

    // The command on the machine the test runs on.
    let run_env = |args: &[&str]| {
        let o = std::process::Command::new(support::BIN)
            .args(args)
            .env("SSL_CERT_FILE", &file)
            .env_remove("SSL_CERT_DIR")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run tlskit");
        (
            o.status.code().unwrap(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (code, stdout, stderr) = run_env(&["roots", "--system-roots", "--json"]);
    let lines = json_lines(&stdout);
    let result = lines.last().expect("a result line");
    if roots::locations(Os::current()).is_empty() {
        assert_eq!(code, 2, "{stderr}");
        assert_eq!(field(result, "outcome"), Some("roots_unavailable"));
        assert_eq!(lines.len(), 1, "nothing was listed");
        // A path given beside the flag does not turn the refusal into a smaller answer.
        let (code, stdout, _) = run_env(&["roots", &s(&file), "--system-roots"]);
        assert_eq!((code, stdout.as_str()), (2, ""));
    } else {
        assert_eq!(code, 0, "{stderr}");
        let listed = &lines[0];
        assert_eq!(
            field(&arr(listed, "sources")[0], "origin"),
            Some("SSL_CERT_FILE")
        );
        assert_eq!(num(listed, "count"), Some(1.0));
        let (code, stdout, _) = run_env(&["roots", "--system-roots"]);
        assert_eq!(code, 0);
        assert!(
            stdout.contains("named by the environment variable SSL_CERT_FILE"),
            "{stdout}"
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn roots_is_a_command_with_help_and_strict_flags() {
    let h = run(&["help", "roots"], None);
    assert_eq!(h.code, 0);
    for want in [
        "tlskit roots <PATH...>",
        "--system-roots",
        "--json",
        "--quiet",
        "NOTHING IS VALIDATED",
        "Exit codes: 0 every source loaded",
        "tlskit roots --system-roots",
    ] {
        assert!(
            h.stdout.contains(want),
            "help lacks `{want}`:\n{}",
            h.stdout
        );
    }
    assert_eq!(run(&["roots", "--help"], None).stdout, h.stdout);
    assert!(run(&["--help"], None).stdout.contains("  roots PATH..."));

    // No source named, an unknown flag, a flag of another command, an empty path: usage, exit 2.
    for bad in [
        &["roots"][..],
        &["roots", "--bogus"],
        &["roots", "x.pem", "--roots", "y.pem"],
        &["roots", "x.pem", "--insecure"],
        &["roots", ""],
    ] {
        let r = run(bad, None);
        assert_eq!(
            (r.code, r.stdout.as_str()),
            (2, ""),
            "{bad:?}: {}",
            r.stderr
        );
    }
    let (code, listed, result) = json_of(&[]);
    assert_eq!(code, 2);
    assert!(listed.is_none());
    assert_eq!(field(&result, "outcome"), Some("usage"));
}

#[test]
fn connect_refuses_system_roots_before_any_connection_and_never_lets_a_pin_stand_in() {
    let dir = temp_dir("connect");
    let bundle = dir.join("ca.pem");
    fs::write(&bundle, pem("p256.crt.pem")).unwrap();
    let bundle = s(&bundle);
    let directory = s(&dir);

    // A socket that counts who connects: nobody may.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().to_string();
    let (runs, connections) = support::serve_while(
        l,
        |_s| (),
        || {
            let mut runs = Vec::new();
            for args in [
                vec!["connect", target.as_str(), "--system-roots"],
                vec!["connect", target.as_str(), "--system-roots", "--insecure"],
                vec![
                    "connect",
                    target.as_str(),
                    "--system-roots",
                    "--ca-file",
                    bundle.as_str(),
                ],
                vec!["dtls", "connect", target.as_str(), "--system-roots"],
                vec![
                    "connect",
                    target.as_str(),
                    "--ca-file",
                    bundle.as_str(),
                    "--insecure",
                ],
                vec![
                    "connect",
                    target.as_str(),
                    "--ca-file",
                    bundle.as_str(),
                    "--roots",
                    bundle.as_str(),
                ],
                vec!["connect", target.as_str(), "--ca-file", directory.as_str()],
            ] {
                let mut json = args.clone();
                json.push("--json");
                runs.push((args.clone(), run(&args, None), run(&json, None)));
            }
            runs
        },
    );
    assert!(connections.is_empty(), "a refused command connected");
    for (args, text, json) in runs {
        assert_eq!(text.code, 2, "{args:?}");
        assert_eq!(text.stdout, "", "{args:?}");
        if args.contains(&"--system-roots") {
            assert!(
                text.stderr.contains("ROADMAP.md D37")
                    && text
                        .stderr
                        .contains("Nothing was connected and nothing was trusted"),
                "{args:?}: {}",
                text.stderr
            );
        }
        let result = json_lines(&json.stdout).pop().expect("a result line");
        assert_eq!(field(&result, "outcome"), Some("usage"), "{args:?}");
        assert_eq!(num(&result, "exit_code"), Some(2.0));
    }

    // With the right pin beside it the server would be accepted if --roots were dropped. It is refused instead.
    let server = Listener::p256(&[]);
    let pin = pin_of("p256.crt.pem", false);
    let pinned = run(
        &[
            "connect",
            &server.target(),
            "--pin",
            &pin,
            "--send",
            "x",
            "--timeout",
            support::HANG_SECS,
        ],
        None,
    );
    assert_eq!(pinned.code, 0, "the pin alone connects: {}", pinned.stderr);
    let target = server.target();
    let mut args = vec![
        "connect",
        target.as_str(),
        "--pin",
        pin.as_str(),
        "--send",
        "x",
    ];
    args.push("--system-roots");
    let r = run(&args, None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert_eq!(r.stdout, "");

    // The help says what the flags do today.
    let h = run(&["connect", "--help"], None).stdout;
    assert!(
        h.contains("--ca-file FILE") && h.contains("--roots PATH") && h.contains("NOT AVAILABLE"),
        "{h}"
    );
    let _ = fs::remove_dir_all(dir);
}

/// A fixture of the chain tests of `tlskit-pki` (`data/chain/generate.sh` says how they were made). They are valid
/// from 2020 to 2050, and the tool validates at this machine's clock.
fn chain_data(name: &str) -> String {
    s(&Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tlskit-pki/tests/data/chain")
        .join(name))
}

/// A `tlskit listen` (or `dtls listen`) that sends the certificates `names`, leaf first.
fn serving(command: &[&str], dir: &Path, names: &[&str]) -> Listener {
    let chain: String = names
        .iter()
        .map(|n| fs::read_to_string(chain_data(&format!("{n}.crt.pem"))).unwrap())
        .collect();
    let file = dir.join(format!("{}.chain.pem", names.join("-")));
    fs::write(&file, chain).unwrap();
    let file = s(&file);
    let key = chain_data("leaf.pk8.pem");
    let mut args = command.to_vec();
    args.extend(["0", "--cert", &file, "--key", &key]);
    Listener::start(&args)
}

/// One `connect --json`, with the name `good.example.test` unless `args` give another: the exit code, the last line
/// (`result`) and the text of both streams.
fn verified(command: &[&str], target: &str, args: &[&str]) -> (i32, J, String) {
    let mut all = command.to_vec();
    all.push(target);
    all.extend_from_slice(args);
    if !args.contains(&"--sni") {
        all.extend(["--sni", "good.example.test"]);
    }
    all.extend(["--send", "x", "--json", "--timeout", support::HANG_SECS]);
    let r = run(&all, None);
    let result = json_lines(&r.stdout)
        .pop()
        .unwrap_or_else(|| panic!("no result: {} {}", r.stdout, r.stderr));
    (r.code, result, format!("{}{}", r.stdout, r.stderr))
}

fn refused_as(got: &(i32, J, String), reason: &str) {
    let (code, result, text) = got;
    assert_eq!(*code, 3, "{reason}: {text}");
    assert_eq!(field(result, "outcome"), Some("trust_failure"), "{text}");
    assert_eq!(field(result, "reason"), Some(reason), "{text}");
    assert!(!text.contains("--pin sha256:"), "no pin is offered: {text}");
}

#[test]
fn connect_validates_the_chain_to_the_roots() {
    let dir = temp_dir("validate");
    let roots = temp_dir("validate-roots");
    fs::copy(chain_data("root.crt.pem"), roots.join("root.pem")).unwrap();
    let (root, other, roots_dir) = (
        chain_data("root.crt.pem"),
        chain_data("other.crt.pem"),
        s(&roots),
    );
    for version in ["1.3", "1.2"] {
        let server = serving(&["listen"], &dir, &["good", "int"]);
        let target = server.target();
        for anchors in [["--ca-file", &root], ["--roots", &roots_dir]] {
            let mut args = anchors.to_vec();
            args.extend(["--min-version", version, "--max-version", version]);
            let (code, result, text) = verified(&["connect"], &target, &args);
            assert_eq!(code, 0, "{version} {anchors:?}: {text}");
            assert_eq!(field(&result, "trust"), Some("validated"), "{text}");
        }
        refused_as(
            &verified(
                &["connect"],
                &target,
                &[
                    "--ca-file",
                    &other,
                    "--min-version",
                    version,
                    "--max-version",
                    version,
                ],
            ),
            "unknown_issuer",
        );
    }
    for (anchor, code) in [(&root, 0), (&other, 3)] {
        let server = serving(&["dtls", "listen"], &dir, &["good", "int"]);
        let got = verified(
            &["dtls", "connect"],
            &server.target(),
            &["--ca-file", anchor],
        );
        assert_eq!(got.0, code, "{}", got.2);
    }
    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(roots);
}

#[test]
fn a_refused_chain_has_a_specific_reason_in_text_and_json() {
    let dir = temp_dir("reasons");
    let root = chain_data("root.crt.pem");
    for (chain, reason, certificate) in [
        (&["expired", "int"][..], "expired", Some(0.0)),
        (&["future", "int"][..], "not_yet_valid", Some(0.0)),
        (&["client-eku", "int"][..], "wrong_purpose", Some(0.0)),
        (
            &["constrained", "nc"][..],
            "name_constraint_violation",
            Some(0.0),
        ),
        (&["good"][..], "unknown_issuer", None),
    ] {
        let server = serving(&["listen"], &dir, chain);
        let got = verified(&["connect"], &server.target(), &["--ca-file", &root]);
        refused_as(&got, reason);
        assert_eq!(num(&got.1, "certificate"), certificate, "{}", got.2);
        // The text of a run without `--json` says why, too.
        let r = run(
            &[
                "connect",
                &server.target(),
                "--ca-file",
                &root,
                "--sni",
                "good.example.test",
                "--send",
                "x",
            ],
            None,
        );
        assert_eq!(r.code, 3, "{}", r.stderr);
        assert!(r.stderr.contains("tlskit: "), "{}", r.stderr);
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn the_name_or_address_is_matched_against_subject_alt_name() {
    let dir = temp_dir("names");
    let root = chain_data("root.crt.pem");
    let server = serving(&["listen"], &dir, &["good", "int"]);
    let target = server.target();
    for name in ["192.0.2.1", "good.example.test"] {
        let got = verified(&["connect"], &target, &["--ca-file", &root, "--sni", name]);
        assert_eq!(got.0, 0, "{name}: {}", got.2);
    }
    for name in ["bad.example.test", "192.0.2.2"] {
        let got = verified(&["connect"], &target, &["--ca-file", &root, "--sni", name]);
        refused_as(&got, "name_mismatch");
    }
    // Without `--sni` the name is the HOST typed, here an address the certificate does not have.
    let r = run(
        &["connect", &target, "--ca-file", &root, "--send", "x"],
        None,
    );
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(r.stderr.contains("does not match"), "{}", r.stderr);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_weak_ecdsa_hash_is_the_callers_choice() {
    let dir = temp_dir("weak-hash");
    let root = chain_data("p384-root.crt.pem");
    let server = serving(&["listen"], &dir, &["p384-leaf"]);
    let target = server.target();
    let got = verified(&["connect"], &target, &["--ca-file", &root]);
    refused_as(&got, "unsupported_algorithm");
    let got = verified(
        &["connect"],
        &target,
        &["--ca-file", &root, "--allow-weak-ecdsa-hash"],
    );
    assert_eq!(got.0, 0, "{}", got.2);
    // Without anchors there is no chain for the rule to apply to, and a flag is never silently dropped.
    let r = run(&["connect", &target, "--allow-weak-ecdsa-hash"], None);
    assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_pin_and_roots_together_must_both_hold() {
    let dir = temp_dir("both");
    let (root, other) = (chain_data("root.crt.pem"), chain_data("other.crt.pem"));
    let server = serving(&["listen"], &dir, &["good", "int"]);
    let target = server.target();
    let right = run(&["cert", &chain_data("good.crt.pem")], None)
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("pin:").map(|p| p.trim().to_owned()))
        .expect("a pin line");
    let wrong = format!("sha256:{}", "00".repeat(32));
    let got = verified(
        &["connect"],
        &target,
        &["--ca-file", &root, "--pin", &right],
    );
    assert_eq!(got.0, 0, "{}", got.2);
    let got = verified(
        &["connect"],
        &target,
        &["--ca-file", &root, "--pin", &wrong],
    );
    refused_as(&got, "pin_mismatch");
    let got = verified(
        &["connect"],
        &target,
        &["--ca-file", &other, "--pin", &right],
    );
    refused_as(&got, "unknown_issuer");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_validated_connection_says_revocation_was_not_checked() {
    let dir = temp_dir("revocation");
    let root = chain_data("root.crt.pem");
    let server = serving(&["listen"], &dir, &["good", "int"]);
    let got = verified(&["connect"], &server.target(), &["--ca-file", &root]);
    assert_eq!(got.0, 0, "{}", got.2);
    assert_eq!(
        field(&got.1, "revocation"),
        Some("not_checked"),
        "{}",
        got.2
    );
    let r = run(
        &[
            "connect",
            &server.target(),
            "--ca-file",
            &root,
            "--sni",
            "good.example.test",
            "--send",
            "x",
        ],
        None,
    );
    assert!(r.stderr.contains("revocation NOT checked"), "{}", r.stderr);
    let _ = fs::remove_dir_all(dir);
}

/// A resumed handshake validates nothing, so a session is offered only under the anchors it was made under.
#[test]
fn a_session_made_under_other_anchors_is_not_resumed() {
    let dir = temp_dir("resume");
    let (root, other) = (chain_data("root.crt.pem"), chain_data("other.crt.pem"));
    let session = s(&dir.join("session"));
    let server = serving(&["listen"], &dir, &["good", "int"]);
    let target = server.target();
    let with = |anchor: &str| {
        verified(
            &["connect"],
            &target,
            &["--ca-file", anchor, "--session-file", &session],
        )
    };
    let first = with(&root);
    assert_eq!(first.0, 0, "{}", first.2);
    refused_as(&with(&other), "unknown_issuer");
    let _ = fs::remove_dir_all(dir);
}
