//! The `tlskit` command line. All the work is in the `tlskit_cli` library.

// Library code returns an error where it could panic (ROADMAP.md D40). Unit tests, tests and examples may panic.
#![cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    std::process::exit(tlskit_cli::run(&argv));
}
