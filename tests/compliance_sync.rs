//! The conformance matrices in `docs/compliance/*.tsv` are checked against the test suite (std only).
//!
//! Each file is one RFC: a header line `id`, `level`, `role`, `statement`, `status`, `tests` (tab separated), then one
//! row per normative statement. The rules, for every `*.tsv` in the directory:
//!
//! * every row has six cells, a non-empty id (unique in the file), a level of RFC 2119 / RFC 8174, a role of `client`,
//!   `server` or `both`, a statement and a status;
//! * the status is `ok`, `partial`, `open`, `na: <reason>` or `deviation: <decision id and reason>`, nothing else;
//! * an `ok` or `partial` row names at least one test, and every test it names exists (`tests/<module>.rs` holding
//!   `fn <name>(`, or `<member>/tests/<module>::name` for a member crate) with `#[test]` and without `#[ignore]`;
//! * an `open` row names at least one test, and the first is an `#[ignore = "not implemented ..."]` stub that exists;
//! * a `na` row names no test (the reason is the content), a `deviation` row may name tests that pin the behaviour.
//!
//! The matrices say what each RFC asks and what the crate does; `ROADMAP.md` stays the plan (rows and stubs for the
//! open ones), `docs/compliance/README.md` the backlog.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const HEADER: [&str; 6] = ["id", "level", "role", "statement", "status", "tests"];
const LEVELS: [&str; 10] = [
    "MUST",
    "MUST NOT",
    "REQUIRED",
    "SHALL",
    "SHALL NOT",
    "SHOULD",
    "SHOULD NOT",
    "RECOMMENDED",
    "NOT RECOMMENDED",
    "MAY",
];

struct Row {
    file: String,
    line: usize,
    cells: Vec<String>,
}

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/compliance")
}

fn files() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir())
        .expect("docs/compliance exists")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "tsv"))
        .collect();
    v.sort();
    v
}

fn read_rows(path: &Path, problems: &mut Vec<String>) -> Vec<Row> {
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let text = std::fs::read_to_string(path).expect("readable");
    let mut rows = Vec::new();
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, h)) if h.split('\t').eq(HEADER) => {}
        _ => problems.push(format!("{name}: the header line is not {HEADER:?}")),
    }
    for (i, l) in lines {
        let l = l.trim_end_matches('\r');
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let cells: Vec<String> = l.split('\t').map(|c| c.trim().to_owned()).collect();
        if cells.len() != 6 {
            problems.push(format!(
                "{name}:{}: {} cells, a row has six",
                i + 1,
                cells.len()
            ));
            continue;
        }
        rows.push(Row {
            file: name.clone(),
            line: i + 1,
            cells,
        });
    }
    rows
}

/// What the test file says about `fn name(`: whether it is a test and its ignore reason.
fn test_state(root: &Path, test: &str) -> Result<(bool, Option<String>), String> {
    let (module, name) = test
        .rsplit_once("::")
        .ok_or_else(|| format!("{test:?} is not module::test_name"))?;
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    let path = match module.split('/').collect::<Vec<_>>().as_slice() {
        [m] if ident(m) => root.join("tests").join(format!("{m}.rs")),
        [member, "tests", m] if member.starts_with("tlskit-") && ident(m) => {
            root.join(member).join("tests").join(format!("{m}.rs"))
        }
        _ => return Err(format!("{test:?} names no test file of this workspace")),
    };
    let source = std::fs::read_to_string(&path)
        .map_err(|_| format!("{test}: {} does not exist", path.display()))?;
    let lines: Vec<&str> = source.lines().map(|l| l.trim_end_matches('\r')).collect();
    let needle = format!("fn {name}(");
    let at = lines
        .iter()
        .position(|l| {
            let t = l.trim_start();
            t.strip_prefix("pub ").unwrap_or(t).starts_with(&needle)
        })
        .ok_or_else(|| format!("{test}: no fn {name}"))?;
    let (mut is_test, mut ignore) = (false, None);
    let mut j = at;
    while j > 0 {
        j -= 1;
        let t = lines[j].trim();
        if t == "#[test]" {
            is_test = true;
        } else if let Some(rest) = t.strip_prefix("#[ignore") {
            ignore = Some(
                rest.trim_start_matches([' ', '='])
                    .trim_start_matches('"')
                    .to_owned(),
            );
        } else if !(t.starts_with("#[") || t.starts_with("///")) {
            break;
        }
    }
    Ok((is_test, ignore))
}

/// Every problem the matrices have, one line each.
fn problems_in(paths: &[PathBuf]) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for path in paths {
        let rows = read_rows(path, &mut out);
        let mut ids = BTreeSet::new();
        for r in rows {
            let who = format!("{}:{}", r.file, r.line);
            let [id, level, role, statement, status, tests] = &r.cells[..] else {
                unreachable!()
            };
            if id.is_empty() || !ids.insert(id.clone()) {
                out.push(format!("{who}: id {id:?} is empty or repeated"));
            }
            if !LEVELS.contains(&level.as_str()) {
                out.push(format!("{who}: level {level:?}"));
            }
            if !["client", "server", "both"].contains(&role.as_str()) {
                out.push(format!("{who}: role {role:?}"));
            }
            if statement.len() < 10 {
                out.push(format!("{who}: no statement"));
            }
            let (kind, reason) = match status.split_once(':') {
                Some((k, r)) => (k.trim(), r.trim()),
                None => (status.as_str(), ""),
            };
            let names: Vec<&str> = tests
                .split(';')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            match kind {
                "ok" | "partial" | "open" if !reason.is_empty() => {
                    out.push(format!("{who}: status {status:?} takes no reason"));
                }
                "na" | "deviation" if reason.is_empty() => {
                    out.push(format!("{who}: status {kind} needs a reason after a colon"));
                }
                "ok" | "partial" | "open" | "na" | "deviation" => {}
                _ => out.push(format!("{who}: unknown status {status:?}")),
            }
            if kind == "na" && !names.is_empty() {
                out.push(format!("{who}: a na row names no test"));
            }
            if matches!(kind, "ok" | "partial" | "open") && names.is_empty() {
                out.push(format!("{who}: {kind} row names no test"));
            }
            for (n, t) in names.iter().enumerate() {
                match test_state(root, t) {
                    Err(e) => out.push(format!("{who}: {e}")),
                    Ok((is_test, ignore)) => {
                        if !is_test && ignore.is_none() {
                            out.push(format!("{who}: {t} has no #[test]"));
                        }
                        let stub = ignore
                            .as_deref()
                            .is_some_and(|r| r.starts_with("not implemented"));
                        if ignore.is_some() && !stub {
                            out.push(format!("{who}: {t} is ignored without `not implemented`"));
                        }
                        match kind {
                            "ok" | "partial" if ignore.is_some() => {
                                out.push(format!("{who}: {kind} row names the ignored test {t}"));
                            }
                            "open" if n == 0 && !stub => {
                                out.push(format!("{who}: open row's first test {t} is not a stub"));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn the_compliance_matrices_agree_with_the_test_suite() {
    let paths = files();
    assert!(!paths.is_empty(), "no docs/compliance/*.tsv");
    let problems = problems_in(&paths);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_matrix_has_rows() {
    for p in files() {
        let mut problems = Vec::new();
        let rows = read_rows(&p, &mut problems);
        assert!(problems.is_empty(), "{problems:?}");
        assert!(rows.len() > 10, "{}: {} rows", p.display(), rows.len());
    }
}

#[test]
fn the_check_catches_each_kind_of_fault() {
    // A matrix with one fault of every kind the check claims to find, written outside the repository.
    let tmp = std::env::temp_dir().join(format!("tlskit-compliance-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let file = tmp.join("faulty.tsv");
    let head = HEADER.join("\t");
    let text = [
        head.as_str(),
        "1\tMUST\tboth\tthe statement is long enough\tok\t",
        "2\tMUST\tboth\tthe statement is long enough\tok\tcompliance_sync::no_such_test",
        "3\tCAN\tboth\tthe statement is long enough\tna: reason\t",
        "4\tMUST\tpeer\tthe statement is long enough\tna\t",
        "5\tMUST\tboth\tthe statement is long enough\tmaybe\t",
        "6\tMUST\tboth\tthe statement is long enough\tok\tcompliance_sync::every_matrix_has_rows",
        "6\tMUST\tboth\tthe statement is long enough\topen\tcompliance_sync::every_matrix_has_rows",
        "7\tMUST\tboth\tthe statement is long enough\tna: x\tcompliance_sync::every_matrix_has_rows",
        "8\tMUST\tboth\tshort",
    ]
    .join("\n");
    std::fs::write(&file, text).unwrap();
    let found = problems_in(&[file]);
    std::fs::remove_dir_all(&tmp).ok();
    for want in [
        "ok row names no test",
        "no fn no_such_test",
        "level \"CAN\"",
        "role \"peer\"",
        "needs a reason",
        "unknown status \"maybe\"",
        "is empty or repeated",
        "is not a stub",
        "a na row names no test",
        "cells, a row has six",
    ] {
        assert!(
            found.iter().any(|f| f.contains(want)),
            "not found: {want}\n{}",
            found.join("\n")
        );
    }
}
