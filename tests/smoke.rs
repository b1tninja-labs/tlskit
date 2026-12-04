//! Integration tests use only the public API, as a downstream user would.

#[test]
fn public_api_names_the_crate() {
    assert_eq!(tlskit::name(), "tlskit");
}

/// The crate takes no third-party code, not even for tests. The manifest is read as text with `std` only: a table
/// header whose name is `dependencies`, `dev-dependencies` or `build-dependencies` (bare, `target.<cfg>.` prefixed,
/// or `workspace.dependencies`, with the quoted or dotted forms of an entry) fails, and so does a dotted key such as
/// `dependencies.foo = "1"` or `[dependencies.foo]` under any of them.
#[test]
fn manifest_declares_no_dependencies() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let offenders = dependency_lines(&manifest);
    assert!(
        offenders.is_empty(),
        "tlskit takes no dependency of any kind; Cargo.toml has: {offenders:?}"
    );
}

/// The manifest lines that open or extend a dependency table.
fn dependency_lines(manifest: &str) -> Vec<String> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    // Any path segment equal to a kind (after trimming quotes) names a dependency table.
    let names_dependency = |path: &str| {
        path.split('.')
            .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\''))
            .any(|s| KINDS.contains(&s))
    };
    let mut found = Vec::new();
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let header = header.trim_start_matches('[');
            let end = header.find(']').unwrap_or(header.len());
            if names_dependency(&header[..end]) {
                found.push(line.to_string());
            }
        } else if let Some((key, _)) = line.split_once('=') {
            // A dotted key at the top level, such as `dependencies.foo = "1"` or `dependencies = { }`.
            if names_dependency(key) {
                found.push(line.to_string());
            }
        }
    }
    found
}

#[test]
fn dependency_scan_sees_every_spelling() {
    let none =
        "[package]\nname = \"x\"\n# [dependencies]\n[lints.rust]\nunsafe_code = \"forbid\"\n";
    assert_eq!(dependency_lines(none).len(), 0);
    for bad in [
        "[dependencies]",
        "[dev-dependencies]\nfoo = \"1\"",
        "[build-dependencies]",
        "[target.'cfg(unix)'.dependencies]",
        "[dependencies.foo]",
        "[workspace.dependencies]",
        "dependencies.foo = \"1\"",
        "dev-dependencies = { foo = \"1\" }",
        "[ \"dependencies\" ]",
    ] {
        assert!(!dependency_lines(bad).is_empty(), "missed: {bad}");
    }
}
