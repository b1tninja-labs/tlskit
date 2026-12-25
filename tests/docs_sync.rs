//! The documentation lists stay in step with the code and the notes directory (std only).
//!
//! * every `docs/notes/*.md` file is named in `docs/layout.md`, and the "Notes files" list names no file that is gone;
//! * every `pub mod` of `src/lib.rs` appears as a backticked name in the module table of the crate documentation
//!   (`src/lib.rs`), in the module table of `docs/layout.md` and in that of `README.md`;
//! * the prose keeps to the code (audit finding `docs-contradict-the-code`): no README says a crate is unpublished
//!   unless its manifest has `publish = false`, no "not provided" list names something that is built, the README
//!   backlog names only what an `[open]` row of `ROADMAP.md` names, and the client table of `docs/usage.md` lists
//!   every module with a `pub struct Client`;
//! * the documentation reads without the repository (finding `docs-rs-rendering`): the usage guide is a public module,
//!   the crate documentation names no file the package leaves out, the `pki` modules are built on docs.rs;
//! * the example of `src/auth.rs` verifies the handshake signature, and the guide says how to drive an engine from
//!   non-blocking code.

#![allow(clippy::case_sensitive_file_extension_comparisons)] // the files are ours and named in lower case

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The public module names of `src/lib.rs`: each `pub mod name;`, and each module of `cryptokit` it re-exports in
/// its `pub use cryptokit::{...};` list.
fn pub_mods() -> BTreeSet<String> {
    let lib = read("src/lib.rs");
    let declared = lib
        .lines()
        .filter_map(|l| l.strip_prefix("pub mod "))
        .filter_map(|l| l.strip_suffix(';'));
    let reexported = lib
        .split_once("pub use cryptokit::{")
        .and_then(|(_, rest)| rest.split_once("};"))
        .map_or("", |(list, _)| list)
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty());
    declared.chain(reexported).map(str::to_owned).collect()
}

/// The text of the module tables: Markdown table rows (`| ... |`), with a leading `//!` removed.
fn table_rows(text: &str) -> String {
    text.lines()
        .map(|l| l.trim_start().trim_start_matches("//!").trim_start())
        .filter(|l| l.starts_with('|'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn missing_modules(table: &str) -> Vec<String> {
    pub_mods()
        .into_iter()
        .filter(|m| !table.contains(&format!("`{m}`")))
        .collect()
}

/// The `.md` file names in `docs/notes`.
fn notes_files() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(root().join("docs/notes"))
        .expect("docs/notes")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".md"))
        .collect();
    v.sort();
    v
}

fn unmentioned_notes(layout: &str) -> Vec<String> {
    notes_files()
        .into_iter()
        .filter(|n| !layout.contains(&format!("`{n}`")))
        .collect()
}

#[test]
fn the_scan_finds_the_modules_and_the_notes() {
    // Guards against a scan that silently sees nothing and so "passes".
    let mods = pub_mods();
    for m in ["tls", "tls12", "tls13", "record", "wire", "sha2"] {
        assert!(mods.contains(m), "{m} not found in src/lib.rs");
    }
    assert!(notes_files().iter().any(|n| n == "tls13.md"));
    assert!(table_rows(&read("src/lib.rs")).contains("`wire`"));
}

#[test]
fn every_pub_mod_is_in_the_crate_documentation_table() {
    let missing = missing_modules(&table_rows(&read("src/lib.rs")));
    assert!(
        missing.is_empty(),
        "not in the table in src/lib.rs: {missing:?}"
    );
}

#[test]
fn every_pub_mod_is_in_the_layout_table() {
    let missing = missing_modules(&table_rows(&read("docs/layout.md")));
    assert!(
        missing.is_empty(),
        "not in the table in docs/layout.md: {missing:?}"
    );
}

#[test]
fn every_pub_mod_is_in_the_readme() {
    let missing = missing_modules(&table_rows(&read("README.md")));
    assert!(
        missing.is_empty(),
        "not in the table in README.md: {missing:?}"
    );
}

#[test]
fn every_notes_file_is_listed_in_the_layout_notes() {
    let missing = unmentioned_notes(&read("docs/layout.md"));
    assert!(
        missing.is_empty(),
        "docs/notes files not listed in docs/layout.md (one line each, name in backticks): {missing:?}"
    );
}

#[test]
fn the_layout_lists_no_notes_file_that_does_not_exist() {
    let layout = read("docs/layout.md");
    let (_, layout) = layout
        .split_once("## Notes files")
        .expect("the Notes files section");
    let have: BTreeSet<String> = notes_files().into_iter().collect();
    let listed: Vec<&str> = layout
        .lines()
        .filter_map(|l| l.strip_prefix("- `"))
        .filter_map(|l| l.split('`').next())
        .filter(|n| n.ends_with(".md"))
        .collect();
    assert!(listed.len() > 3, "the Notes files list has entries");
    let stale: Vec<&&str> = listed.iter().filter(|n| !have.contains(**n)).collect();
    assert!(
        stale.is_empty(),
        "listed in docs/layout.md but absent from docs/notes: {stale:?}"
    );
}

/// The crates of the workspace: the directory of each manifest, relative to the root (`""` is the core).
const CRATES: [&str; 4] = ["", "tlskit-io/", "tlskit-pki/", "tlskit-cli/"];

/// Whether the manifest in `dir` keeps its crate off the registry.
fn manifest_forbids_publishing(dir: &str) -> bool {
    read(&format!("{dir}Cargo.toml"))
        .lines()
        .any(|l| l.split_whitespace().collect::<String>() == "publish=false")
}

/// The ways a README has said "this crate is not on crates.io".
fn unpublished_claims(readme: &str) -> Vec<&'static str> {
    let lower = readme.to_lowercase();
    ["not published", "publish = false", "unpublished"]
        .into_iter()
        .filter(|claim| lower.contains(claim))
        .collect()
}

#[test]
fn no_readme_calls_a_published_crate_unpublished() {
    // The member READMEs are the crates.io landing pages. Three of them said "Not published: `publish = false`" for
    // two releases after the manifests had stopped saying so.
    for dir in CRATES {
        if manifest_forbids_publishing(dir) {
            continue;
        }
        let claims = unpublished_claims(&read(&format!("{dir}README.md")));
        assert!(
            claims.is_empty(),
            "{dir}README.md says {claims:?}, and {dir}Cargo.toml has no `publish = false`"
        );
    }
    assert_eq!(
        unpublished_claims("* Not published: `publish = false`."),
        ["not published", "publish = false"],
        "the scan sees the sentence it is there for"
    );
}

/// The text from the first line holding `start` up to the first later line for which `ends` holds (or the end).
fn span(text: &str, start: &str, ends: impl Fn(&str) -> bool) -> String {
    let mut lines = text.lines().skip_while(|l| !l.contains(start));
    let first = lines
        .next()
        .unwrap_or_else(|| panic!("no line holds {start:?}"));
    let mut out = String::from(first);
    for l in lines.take_while(|l| !ends(l)) {
        out.push('\n');
        out.push_str(l);
    }
    out
}

/// A phrase that says "this protocol version or role", and the module that holds it when it is built.
const BUILT_BY: [(&str, &str); 9] = [
    ("TLS 1.0", "tls10"),
    ("TLS 1.1", "tls10"),
    ("TLS 1.2", "tls12"),
    ("TLS 1.3", "tls13"),
    ("DTLS 1.2", "dtls"),
    ("DTLS 1.3", "dtls13"),
    ("DTLS client", "dtls"),
    ("DTLS server", "dtls_server"),
    ("TLS server", "tls13_server"),
];

/// Whether `text` holds `phrase` as a phrase of its own: "TLS 1.0" is not found inside "DTLS 1.0".
fn has_phrase(text: &str, phrase: &str) -> bool {
    text.match_indices(phrase).any(|(at, _)| {
        !text[..at]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
    })
}

/// What a "not provided" list names although the crate has it: a public module in backticks, or a protocol version
/// or role whose module exists.
fn named_but_built(not_provided: &str) -> Vec<String> {
    let mods = pub_mods();
    let mut found: Vec<String> = mods
        .iter()
        .filter(|m| not_provided.contains(&format!("`{m}`")))
        .cloned()
        .collect();
    for (phrase, module) in BUILT_BY {
        if mods.contains(module) && has_phrase(not_provided, phrase) {
            found.push(format!("{phrase} (`{module}`)"));
        }
    }
    found
}

#[test]
fn no_not_provided_list_names_something_that_is_built() {
    // README.md listed "TLS 1.0 and 1.1, DTLS 1.0 and 1.3" as not provided beside the paragraphs describing `tls10`
    // and `dtls13`; docs/usage.md said "No DTLS server" and "no TLS 1.0 or 1.1".
    let readme = span(&read("README.md"), "**Not provided, by design:**", |l| {
        l.trim().is_empty()
    });
    let lib = span(&read("src/lib.rs"), "//! Not provided:", |l| {
        l.trim() == "//!" || !l.starts_with("//!")
    });
    let usage = span(&read("docs/usage.md"), "## 9. What is not provided", |l| {
        l.starts_with('#')
    });
    for (file, text) in [
        ("README.md", &readme),
        ("src/lib.rs", &lib),
        ("docs/usage.md section 9", &usage),
    ] {
        assert!(
            text.len() > 80,
            "{file}: the list was not found whole: {text:?}"
        );
        let built = named_but_built(text);
        assert!(
            built.is_empty(),
            "{file}: listed as not provided, but built: {built:?}"
        );
    }
    // The scan sees what it is there for, and does not mistake DTLS 1.0 (not built) for TLS 1.0.
    assert_eq!(
        named_but_built("renegotiation, TLS 1.0 and 1.1, DTLS 1.0 and 1.3"),
        ["TLS 1.0 (`tls10`)"]
    );
    assert_eq!(
        named_but_built("No DTLS server, no DTLS 1.0 or 1.3."),
        ["DTLS server (`dtls_server`)"]
    );
    assert_eq!(named_but_built("no `dtls13` engine"), ["dtls13"]);
    assert_eq!(
        named_but_built("renegotiation, compression, DTLS 1.0"),
        Vec::<String>::new()
    );
}

/// The public modules that hold a client: each `src/<name>.rs` with a `pub struct Client`, under the name of the
/// public module that exports it when the file's own module is private (`tls13_client` is `tls13::Client`).
fn client_modules() -> BTreeSet<String> {
    let mods = pub_mods();
    let sources: Vec<(String, String)> = fs::read_dir(root().join("src"))
        .expect("src")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter_map(|n| n.strip_suffix(".rs").map(str::to_owned))
        .map(|stem| {
            let text = read(&format!("src/{stem}.rs"));
            (stem, text)
        })
        .collect();
    let declares = |text: &str| {
        text.lines()
            .any(|l| l.starts_with("pub struct Client<") || l.starts_with("pub struct Client "))
    };
    let mut out = BTreeSet::new();
    for (stem, text) in &sources {
        if !declares(text) {
            continue;
        }
        if mods.contains(stem) {
            out.insert(stem.clone());
            continue;
        }
        let exporters: Vec<&String> = sources
            .iter()
            .filter(|(m, t)| {
                mods.contains(m)
                    && t.lines().any(|l| {
                        l.starts_with(&format!("pub use crate::{stem}::")) && l.contains("Client")
                    })
            })
            .map(|(m, _)| m)
            .collect();
        assert!(
            !exporters.is_empty(),
            "src/{stem}.rs has a `pub struct Client` that no public module exports"
        );
        out.extend(exporters.into_iter().cloned());
    }
    out
}

#[test]
fn the_usage_guide_lists_every_client_type() {
    let clients = client_modules();
    for m in ["tls", "tls13", "tls12", "dtls"] {
        assert!(
            clients.contains(m),
            "the scan missed the client of `{m}`: {clients:?}"
        );
    }
    let usage = read("docs/usage.md");
    let (intro, _) = usage
        .split_once("## 1. The call pattern")
        .expect("section 1 of docs/usage.md");
    let table = table_rows(intro);
    let missing: Vec<&String> = clients
        .iter()
        .filter(|m| !table.contains(&format!("| `tlskit::{m}::Client` |")))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/usage.md: no row `tlskit::<module>::Client` in the client table for {missing:?}"
    );
    // The count in the sentence above the table is the count of rows.
    let words = [
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    ];
    let said = format!("There are {} client types", words[clients.len()]);
    assert!(intro.contains(&said), "docs/usage.md does not say: {said}");
}

/// The backticked terms of `text`, in order.
fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

#[test]
fn the_readme_backlog_names_only_open_rows() {
    // The backlog listed raw public keys, `signature_algorithms_cert`, `status_request`, `max_fragment_length` and
    // the combined server long after their rows were `[ok]`.
    let readme = read("README.md");
    let backlog = span(&readme, "**Backlog**", |l| l.starts_with("**"));
    let (_, bullets) = backlog.split_once('\n').expect("the backlog has bullets");
    let open: String = read("ROADMAP.md")
        .lines()
        .filter(|l| l.starts_with("| [open] |"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(open.len() > 100, "ROADMAP.md has open rows");
    let terms = backticked(bullets);
    assert!(terms.len() >= 3, "the backlog names its items: {terms:?}");
    let closed: Vec<&&str> = terms.iter().filter(|t| !open.contains(**t)).collect();
    assert!(
        closed.is_empty(),
        "README.md backlog names {closed:?}, which no `[open]` row of ROADMAP.md does"
    );
    assert_eq!(backticked("a `b` c `d`."), ["b", "d"]);
}

/// The crate documentation of `src/lib.rs`: its leading `//!` lines.
fn crate_docs() -> String {
    read("src/lib.rs")
        .lines()
        .take_while(|l| l.starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether a backticked term is a file of the repository (`ROADMAP.md`, `docs/notes/interop.md`, `tests/smoke.rs`).
fn is_repository_path(term: &str) -> bool {
    !term.contains(' ')
        && (term.ends_with(".md")
            || term.ends_with(".tsv")
            || ["docs/", "tests/", ".github/"]
                .iter()
                .any(|p| term.starts_with(p)))
}

#[test]
fn the_documentation_reads_without_the_repository() {
    let lib = read("src/lib.rs");
    let manifest = read("Cargo.toml");

    // The usage guide is a public, documented item, so docs.rs renders it; it used to hang on a private struct
    // under `cfg(doctest)` and was never shown.
    let (before, _) = lib
        .split_once("pub mod guide {}")
        .expect("src/lib.rs has `pub mod guide {}`");
    let attributes: Vec<&str> = before.lines().rev().take_while(|l| !l.is_empty()).collect();
    assert!(
        attributes.contains(&r#"#[doc = include_str!("../docs/usage.md")]"#),
        "`guide` is documented by docs/usage.md: {attributes:?}"
    );
    assert!(
        !attributes.iter().any(|l| l.starts_with("#[cfg")),
        "`guide` is built unconditionally: {attributes:?}"
    );
    assert!(
        manifest.contains(r#""/docs/usage.md""#),
        "docs/usage.md is in the package (`include` of Cargo.toml)"
    );

    // The crate documentation is read on docs.rs, where a bare file name leads nowhere: files of the repository are
    // links, and the guide is the module.
    let docs = crate_docs();
    assert!(
        docs.contains("[`guide`]"),
        "the crate documentation points at the guide"
    );
    assert!(
        docs.contains("//! # Quick start"),
        "the crate documentation starts with an example"
    );
    let bare: Vec<&str> = backticked(&docs)
        .into_iter()
        .filter(|t| is_repository_path(t))
        .collect();
    assert!(
        bare.is_empty(),
        "src/lib.rs names files the package does not hold, as text and not as links: {bare:?}"
    );
    assert!(is_repository_path("docs/notes/interop.md") && is_repository_path("ROADMAP.md"));
    assert!(!is_repository_path("tls::Random") && !is_repository_path("guide"));

    // docs.rs builds the `pki` modules, and each says which feature it needs.
    let (_, metadata) = manifest
        .split_once("[package.metadata.docs.rs]")
        .expect("Cargo.toml has [package.metadata.docs.rs]");
    let metadata = metadata.split("\n[").next().unwrap_or_default();
    assert!(
        metadata.lines().any(|l| l.trim() == "all-features = true"),
        "docs.rs builds `pki`: {metadata}"
    );
    assert!(
        metadata.contains("docsrs"),
        "docs.rs passes --cfg docsrs: {metadata}"
    );
    let gated: Vec<&str> = lib.split(r#"#[cfg(feature = "pki")]"#).skip(1).collect();
    let mut public = 0;
    for rest in gated {
        // The attributes that follow the `cfg`, then the item it guards.
        let attributes: Vec<&str> = rest
            .lines()
            .skip(1)
            .take_while(|l| l.starts_with("#["))
            .collect();
        let item = rest.lines().nth(1 + attributes.len()).unwrap_or_default();
        if !item.starts_with("pub mod ") {
            continue;
        }
        public += 1;
        assert!(
            attributes.contains(&r#"#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]"#),
            "`{item}` is behind `pki` and carries the docs.rs feature note: {attributes:?}"
        );
    }
    assert_eq!(
        public, 2,
        "`spki` and `pin` are the public modules behind `pki`"
    );
}

#[test]
fn the_auth_example_verifies_the_handshake_signature() {
    // The example of the trait itself returned `Accept` for a pinned certificate without checking the signature, so a
    // caller who copied it accepted anyone replaying that (public) certificate. The doctest now asserts that such a
    // peer is refused; this keeps the call from being edited out together with that assertion.
    let auth = read("src/auth.rs");
    let docs: Vec<&str> = auth
        .lines()
        .take_while(|l| !l.starts_with("use "))
        .collect();
    let example = docs.join("\n");
    let (_, example) = example
        .split_once("//! # Example")
        .expect("the module example");
    assert!(
        example.contains(
            "sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version)"
        ),
        "the example verifies the signature under the leaf key, by the rules of the negotiated version"
    );
    assert!(
        example.contains("Verdict::Reject(Alert::DecryptError)"),
        "the example shows a replayed certificate with a forged signature being refused"
    );
    let accepts = example.matches("=> Verdict::Accept").count();
    assert_eq!(
        accepts, 1,
        "the one `Accept` of the example is the arm of a verified signature"
    );
    assert!(example.contains("Ok(()) => Verdict::Accept"));
}

#[test]
fn the_usage_guide_says_how_to_drive_an_engine_from_async_code() {
    let usage = read("docs/usage.md");
    let section = span(&usage, "### Driving from non-blocking or async code", |l| {
        l.starts_with("## ")
    });
    for name in [
        "take_output",
        "transport_closed",
        "next_deadline",
        "handle_timeout",
        "WouldBlock",
    ] {
        assert!(
            section.contains(name),
            "the section on non-blocking code names `{name}`"
        );
    }
}
