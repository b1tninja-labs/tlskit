//! `tests/path_map.tsv` says which tests belong to which source file; this test keeps it true (std only).
//!
//! * every `src/*.rs` file has exactly one row, and no row names a file that is gone;
//! * every test a row names exists as `tests/<name>.rs`, and every `tests/*.rs` file is named by some row;
//! * the row of a `pub mod` is exactly the set of tests that name that module through the crate path (in the test
//!   file or in the support directories it declares with `mod`), so a new test that uses a module, or a test that stops
//!   using it, fails here until the map is edited;
//! * a private module's row (`=a,b`) names public modules whose source really uses it.
//!
//! The map is the reviewable statement of the layout (`docs/layout.md`, `docs/notes/ci-affected.md`); the selector in
//! `.github/workflows/ci.yml` still derives the full dependency closure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The file stems of `<dir>/*.rs`.
fn stems(dir: &str) -> BTreeSet<String> {
    fs::read_dir(root().join(dir))
        .unwrap_or_else(|e| panic!("{dir}: {e}"))
        .filter_map(Result::ok)
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".rs")
                .map(str::to_owned)
        })
        .collect()
}

/// Source lines that are not comment-only.
fn code(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `pub mod` and private `mod` names of `src/lib.rs`.
fn lib_mods() -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut public, mut private) = (BTreeSet::new(), BTreeSet::new());
    for l in read("src/lib.rs").lines() {
        if let Some(n) = l.strip_prefix("pub mod ").and_then(|l| l.strip_suffix(';')) {
            public.insert(n.to_owned());
        } else if let Some(n) = l.strip_prefix("mod ").and_then(|l| l.strip_suffix(';')) {
            private.insert(n.to_owned());
        }
    }
    (public, private)
}

/// Every `.rs` file under `dir`, read and concatenated.
fn read_tree(dir: &PathBuf, out: &mut String) {
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        let p = e.path();
        if p.is_dir() {
            read_tree(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push_str(&code(&fs::read_to_string(p).unwrap()));
            out.push('\n');
        }
    }
}

/// A test file's code plus the support directories (`mod name;` with `tests/name/`) and `#[path]` files it declares.
fn test_text(name: &str) -> String {
    let own = read(&format!("tests/{name}.rs"));
    let lines: Vec<&str> = own.lines().collect();
    let mut text = code(&own);
    for (i, l) in lines.iter().enumerate() {
        let Some(m) = l
            .trim()
            .strip_prefix("mod ")
            .and_then(|l| l.strip_suffix(';'))
        else {
            continue;
        };
        let dir = root().join("tests").join(m);
        if dir.is_dir() {
            read_tree(&dir, &mut text);
        } else if i > 0 {
            let prev = lines[i - 1].trim();
            if let Some(p) = prev
                .strip_prefix("#[path = \"")
                .and_then(|p| p.strip_suffix("\"]"))
            {
                text.push_str(&code(&read(&format!("tests/{p}"))));
            }
        }
    }
    text
}

fn ident(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

/// The first identifier after each `<crate>::` and, for a `{ ... }` list, of each top-level item.
fn crate_paths(text: &str) -> BTreeSet<String> {
    let needle = concat!("tlskit", "::");
    let mut found = BTreeSet::new();
    let mut rest = text;
    while let Some(at) = rest.find(needle) {
        rest = &rest[at + needle.len()..];
        if let Some(group) = rest.strip_prefix('{') {
            let (mut depth, mut item_start, mut end) = (1usize, 0usize, group.len());
            let mut items = Vec::new();
            for (i, c) in group.char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            items.push(&group[item_start..i]);
                            end = i;
                            break;
                        }
                    }
                    ',' if depth == 1 => {
                        items.push(&group[item_start..i]);
                        item_start = i + 1;
                    }
                    _ => {}
                }
            }
            for it in items {
                found.insert(ident(it.trim_start()).to_owned());
            }
            rest = &group[end..];
        } else {
            found.insert(ident(rest).to_owned());
        }
    }
    found
}

/// One row: the path column, and the tests column split on commas.
struct Row {
    path: String,
    /// `=a,b` rows (private modules) name public modules rather than tests.
    owners: bool,
    tests: Vec<String>,
}

fn rows() -> Vec<Row> {
    read("tests/path_map.tsv")
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let cols: Vec<&str> = l.split('\t').collect();
            assert_eq!(
                cols.len(),
                2,
                "path_map.tsv: want PATH<TAB>TESTS, got {l:?}"
            );
            let (owners, list) = cols[1]
                .strip_prefix('=')
                .map_or((false, cols[1]), |l| (true, l));
            Row {
                path: cols[0].to_owned(),
                owners,
                tests: list.split(',').map(str::to_owned).collect(),
            }
        })
        .collect()
}

#[test]
fn every_source_file_has_one_row_and_no_row_is_stale() {
    let mut want: BTreeSet<String> = stems("src")
        .into_iter()
        .map(|s| format!("src/{s}.rs"))
        .collect();
    want.insert("*".to_owned());
    let mut seen = BTreeSet::new();
    for r in rows() {
        assert!(
            seen.insert(r.path.clone()),
            "path_map.tsv: {} has two rows",
            r.path
        );
    }
    let missing: Vec<_> = want.difference(&seen).collect();
    let stale: Vec<_> = seen.difference(&want).collect();
    assert!(
        missing.is_empty(),
        "path_map.tsv has no row for {missing:?}"
    );
    assert!(
        stale.is_empty(),
        "path_map.tsv names files that do not exist: {stale:?}"
    );
}

#[test]
fn every_named_test_exists_and_every_test_is_named() {
    let have = stems("tests");
    let mut named = BTreeSet::new();
    for r in rows() {
        for t in &r.tests {
            if t == "-" || r.owners {
                continue;
            }
            assert!(
                have.contains(t),
                "path_map.tsv row {}: tests/{t}.rs does not exist",
                r.path
            );
            named.insert(t.clone());
        }
    }
    let unnamed: Vec<_> = have.difference(&named).collect();
    assert!(
        unnamed.is_empty(),
        "tests/*.rs named by no row of path_map.tsv: {unnamed:?}"
    );
}

#[test]
fn a_public_module_row_is_exactly_the_tests_that_name_it() {
    let (public, _) = lib_mods();
    let mut users: BTreeMap<String, BTreeSet<String>> = public
        .iter()
        .map(|m| (m.clone(), BTreeSet::new()))
        .collect();
    for t in stems("tests") {
        for used in crate_paths(&test_text(&t)) {
            // the root re-exports of src/lib.rs belong to `error`
            let m = if matches!(used.as_str(), "Alert" | "Error" | "Result") {
                "error".to_owned()
            } else {
                used
            };
            if let Some(set) = users.get_mut(&m) {
                set.insert(t.clone());
            }
        }
    }
    let by_path: BTreeMap<String, Row> = rows().into_iter().map(|r| (r.path.clone(), r)).collect();
    for m in &public {
        let row = by_path
            .get(&format!("src/{m}.rs"))
            .unwrap_or_else(|| panic!("no row for src/{m}.rs"));
        let listed: BTreeSet<String> = row.tests.iter().filter(|t| *t != "-").cloned().collect();
        let used = &users[m];
        assert_eq!(
            &listed, used,
            "src/{m}.rs: row lists {listed:?}, tests naming the module are {used:?}"
        );
    }
}

#[test]
fn a_private_module_row_names_public_modules_that_use_it() {
    let (public, private) = lib_mods();
    for r in rows() {
        if !r.owners {
            continue;
        }
        let stem = r
            .path
            .strip_prefix("src/")
            .and_then(|p| p.strip_suffix(".rs"))
            .expect("a src row");
        assert!(
            private.contains(stem) || stem == "tls12_resume",
            "{}: `=` rows are for private modules only",
            r.path
        );
        for owner in &r.tests {
            assert!(
                public.contains(owner.as_str()),
                "{}: `{owner}` is not a pub mod",
                r.path
            );
            let src = code(&read(&format!("src/{owner}.rs")));
            let uses_it = src.contains(&format!("{stem}::"))
                || src
                    .lines()
                    .any(|l| l.trim_start().starts_with("use ") && l.contains(stem));
            // a module attached with #[path] is part of its parent's file
            let attached = src.contains(&format!("\"{stem}.rs\""));
            assert!(
                uses_it || attached,
                "{}: src/{owner}.rs does not use `{stem}`",
                r.path
            );
        }
    }
}
