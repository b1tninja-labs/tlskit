//! `tlskit expiry TARGET...`: when the certificates of some servers expire.
//!
//! Each target is observed once ([`crate::observe`]: one handshake, no application data, no trust decision) and the
//! validity period of every certificate it presented is compared with the wall clock and with `--within`. The table
//! says, for each target, when the leaf expires and which certificate of the chain expires first.
//!
//! The exit code answers the question a scheduled job asks: 0 when every certificate of every target is good for
//! longer than the window, [`exit::EXPIRING`] when some certificate has expired, expires within the window or is not
//! valid yet, and [`exit::UNCHECKED`] when nothing is expiring but some target could not be checked (it could not be
//! reached, the handshake failed, or a certificate could not be read). The validity dates are read for display and
//! arithmetic only: this is not certificate validation.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::Duration;

use tlskit_pki::summary;

use crate::args::{Args, Flag, Spec};
use crate::common::{ClientSettings, Failure, client_flags, now_unix_ms, timeout_secs};
use crate::json::Json;
use crate::names;
use crate::observe::{observe, widened};
use crate::out::{Out, exit};
use crate::reach::{Reach, address_json_or_null, reach_flags};
use crate::show::days_left;

/// The default of `--within`: 30 days.
pub const DEFAULT_WITHIN_SECS: u64 = 30 * 86_400;
/// The longest window: 100 years.
pub const MAX_WITHIN_SECS: u64 = 36_500 * 86_400;
/// The most targets of one run.
pub const MAX_TARGETS: usize = 10_000;
/// The most octets read from `--targets-file`.
pub const MAX_TARGETS_FILE: u64 = 1 << 20;
/// The default and the limit of `--concurrency`.
pub const DEFAULT_CONCURRENCY: u64 = 8;
/// The most handshakes in flight at once.
pub const MAX_CONCURRENCY: u64 = 64;

/// The `--help` of `expiry`.
#[must_use]
pub fn spec() -> Spec {
    let mut flags = vec![
        Flag {
            name: "within",
            value: Some("DURATION"),
            help: "the window: a certificate that expires within it counts as expiring (a whole number and a unit: 90s, 30m, 12h, 30d, 4w; default 30d)",
        },
        Flag {
            name: "targets-file",
            value: Some("PATH"),
            help: "more targets, one HOST:PORT per line (blank lines and lines starting with # are skipped; `-` is stdin)",
        },
        Flag {
            name: "concurrency",
            value: Some("N"),
            help: "targets checked at once (default 8, at most 64)",
        },
    ];
    flags.extend(reach_flags());
    flags.extend(crate::pretls::flags());
    // The hello flags of `connect`, without the two that ask for something this command never shows (`--ocsp`,
    // `--sct`), and with its own words for `--quiet`: there is no handshake report here to leave out.
    flags.extend(
        client_flags()
            .into_iter()
            .filter(|f| !matches!(f.name, "ocsp" | "sct"))
            .map(|f| {
                if f.name == "quiet" {
                    Flag {
                        help: QUIET_HELP,
                        ..f
                    }
                } else {
                    f
                }
            }),
    );
    Spec {
        name: "expiry",
        summary: "Say when the certificates of one or more servers expire: for each target the leaf's expiry and the first expiry in the chain it presents, as a table on stdout (or JSON lines).\nEach target is observed with one handshake; no application data is sent and NOTHING IS TRUSTED OR VALIDATED: the dates are read as they stand in the certificates, and the status `ok` says only that nothing expires within the window.\n--address and --sni need exactly one target.",
        positionals: &["TARGET..."],
        flags,
    }
}

/// The help of `--quiet` on the commands whose report is a table (`expiry`, `diff`).
pub const QUIET_HELP: &str = "no table and no NOT TRUSTED line: the exit code is the answer (warnings and the summary line of a non-zero exit are still printed)";

/// The statement that goes with every run: the status `ok` is about dates, not about the server.
pub const NOT_TRUSTED: &str = "NOT TRUSTED: the dates are read as the servers present them. No chain was validated, no name was checked and nothing was pinned; `ok` means not expiring within the window, not that the certificate is the right one.";

/// Parses a duration: a whole number and one unit, `s`, `m`, `h`, `d` or `w`.
///
/// # Errors
///
/// No unit, no number, an unknown unit, or more than [`MAX_WITHIN_SECS`].
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let bad = || {
        format!(
            "`{text}` is not a duration: a whole number and a unit (s, m, h, d or w), as in 30d or 12h"
        )
    };
    let unit = text.chars().last().ok_or_else(bad)?;
    let digits = &text[..text.len() - unit.len_utf8()];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let n: u64 = digits.parse().map_err(|_| bad())?;
    let scale = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        'w' => 7 * 86_400,
        _ => return Err(bad()),
    };
    n.checked_mul(scale)
        .filter(|s| *s <= MAX_WITHIN_SECS)
        .ok_or_else(|| format!("`{text}` is longer than 100 years"))
}

/// Where a certificate stands against the clock and the window. Ordered from good to bad.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Valid now and for longer than the window.
    Ok,
    /// Valid now, and `notAfter` is within the window.
    Expiring,
    /// `notBefore` is still in the future.
    NotYetValid,
    /// `notAfter` has passed.
    Expired,
}

impl Status {
    /// The word of the table and of the JSON.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Expiring => "expiring",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
        }
    }
}

/// Classifies one validity period (Unix seconds) at `now` with a window of `within` seconds. The last second of the
/// period is `not_after` itself: at that second the certificate is still valid, one second later it has expired.
#[must_use]
pub const fn classify(not_before: i64, not_after: i64, now: i64, within: u64) -> Status {
    if now > not_after {
        return Status::Expired;
    }
    if now < not_before {
        return Status::NotYetValid;
    }
    let window = if within > i64::MAX as u64 {
        i64::MAX
    } else {
        within as i64
    };
    if not_after.saturating_sub(now) <= window {
        Status::Expiring
    } else {
        Status::Ok
    }
}

/// One certificate of a chain, as far as this command is concerned.
#[derive(Clone, Debug)]
pub struct CertTimes {
    /// Its place in the chain, 0 for the leaf.
    pub index: usize,
    /// The subject, for the reader.
    pub subject: String,
    /// `notBefore` as text.
    pub not_before: String,
    /// `notAfter` as text.
    pub not_after: String,
    /// `notAfter` in Unix seconds.
    pub not_after_unix: i64,
    /// Whole days left.
    pub days_left: i64,
    /// Where it stands.
    pub status: Status,
}

impl CertTimes {
    fn of(index: usize, s: &summary::Summary, now: i64, within: u64) -> Self {
        Self {
            index,
            subject: s.subject.clone(),
            not_before: s.not_before.clone(),
            not_after: s.not_after.clone(),
            not_after_unix: s.not_after_unix,
            days_left: days_left(s.not_after_unix, now),
            status: classify(s.not_before_unix, s.not_after_unix, now, within),
        }
    }

    fn json(&self) -> Json {
        Json::obj(vec![
            ("index", Json::UInt(self.index as u64)),
            ("subject", Json::str(self.subject.clone())),
            ("not_before", Json::str(self.not_before.clone())),
            ("not_after", Json::str(self.not_after.clone())),
            ("not_after_unix", Json::Int(self.not_after_unix)),
            ("days_left", Json::Int(self.days_left)),
            ("status", Json::str(self.status.word())),
        ])
    }
}

/// The certificates of a chain against the clock, leaf first.
///
/// # Errors
///
/// An empty chain, or a certificate that does not parse: the target then counts as not checked, because a chain with
/// an unreadable certificate cannot be called good.
pub fn chain_times(chain: &[Vec<u8>], now: i64, within: u64) -> Result<Vec<CertTimes>, String> {
    if chain.is_empty() {
        return Err("the server presented no certificate".to_owned());
    }
    chain
        .iter()
        .enumerate()
        .map(|(i, der)| {
            summary::summarize(der)
                .map(|s| CertTimes::of(i, &s, now, within))
                .map_err(|e| format!("certificate [{i}] could not be read: {e}"))
        })
        .collect()
}

/// What became of one target.
#[derive(Clone, Debug)]
struct Row {
    target: String,
    peer: Option<(std::net::SocketAddr, crate::reach::AddressSource)>,
    outcome: Result<Vec<CertTimes>, Failure>,
}

impl Row {
    /// The worst status in the chain, or `None` when the target was not checked.
    fn status(&self) -> Option<Status> {
        self.outcome
            .as_ref()
            .ok()
            .and_then(|c| c.iter().map(|t| t.status).max())
    }

    /// The certificate that expires first.
    fn soonest(&self) -> Option<&CertTimes> {
        self.outcome
            .as_ref()
            .ok()
            .and_then(|c| c.iter().min_by_key(|t| t.not_after_unix))
    }

    fn json(&self) -> Json {
        let mut v = vec![
            ("event", Json::str("expiry")),
            ("target", Json::str(self.target.clone())),
            (
                "status",
                Json::str(self.status().map_or("unchecked", Status::word)),
            ),
        ];
        v.extend(address_json_or_null(self.peer));
        match &self.outcome {
            Ok(chain) => {
                v.push(("leaf", chain.first().map_or(Json::Null, CertTimes::json)));
                v.push((
                    "soonest",
                    self.soonest().map_or(Json::Null, CertTimes::json),
                ));
                v.push((
                    "chain",
                    Json::Arr(chain.iter().map(CertTimes::json).collect()),
                ));
                v.push(("error", Json::Null));
                v.push(("error_kind", Json::Null));
            }
            Err(f) => {
                v.push(("leaf", Json::Null));
                v.push(("soonest", Json::Null));
                v.push(("chain", Json::Arr(Vec::new())));
                v.push(("error", Json::str(f.message.clone())));
                v.push(("error_kind", Json::str(f.kind)));
            }
        }
        Json::obj(v)
    }
}

/// A target and where it was named: `None` for an argument, the line of `--targets-file` otherwise.
type Named = (String, Option<usize>);

/// The targets of `--targets-file` with their line numbers: one per line, blank lines and `#` lines skipped. A byte
/// order mark at the start is not part of the first target (editors and shells on Windows write one).
fn read_targets_file(path: &str) -> Result<Vec<Named>, String> {
    let mut raw = Vec::new();
    let shown = names::safe_text(path);
    let what = if path == "-" { "stdin" } else { &shown };
    if path == "-" {
        std::io::stdin()
            .lock()
            .take(MAX_TARGETS_FILE + 1)
            .read_to_end(&mut raw)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(MAX_TARGETS_FILE + 1).read_to_end(&mut raw))
    }
    .map_err(|e| format!("--targets-file {what}: {e}"))?;
    if raw.len() as u64 > MAX_TARGETS_FILE {
        return Err(format!(
            "--targets-file {what}: more than {MAX_TARGETS_FILE} octets"
        ));
    }
    let text = String::from_utf8(raw).map_err(|_| {
        format!(
            "--targets-file {what}: not UTF-8{}",
            if path == "-" {
                ""
            } else {
                " (a file a Windows shell wrote with `>` may be UTF-16: save it as UTF-8)"
            }
        )
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(text
        .lines()
        .enumerate()
        .map(|(i, l)| (l.trim(), i + 1))
        .filter(|(l, _)| !l.is_empty() && !l.starts_with('#'))
        .map(|(l, n)| (l.to_owned(), Some(n)))
        .collect())
}

struct Job {
    index: usize,
    target: String,
    reach: Reach,
    settings: ClientSettings,
}

fn check(job: &Job, timeout: Duration, now: i64, within: u64) -> Row {
    match observe(&job.reach, &job.settings, timeout) {
        Ok(o) => Row {
            target: job.target.clone(),
            peer: Some((o.peer, o.source)),
            outcome: chain_times(&o.chain, now, within).map_err(|m| Failure {
                code: exit::FAILURE,
                kind: "unreadable_certificate",
                message: m,
                alert: None,
            }),
        },
        Err(e) => Row {
            target: job.target.clone(),
            peer: e.peer,
            outcome: Err(e.failure),
        },
    }
}

fn run_all(jobs: Vec<Job>, workers: usize, timeout: Duration, now: i64, within: u64) -> Vec<Row> {
    let queue: Mutex<VecDeque<Job>> = Mutex::new(jobs.into());
    let results: Mutex<Vec<(usize, Row)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                    let Some(job) = next else { break };
                    let row = check(&job, timeout, now, within);
                    if let Ok(mut r) = results.lock() {
                        r.push((job.index, row));
                    }
                }
            });
        }
    });
    let mut v = results.into_inner().unwrap_or_default();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

fn table(rows: &[Row]) -> Vec<String> {
    let width = rows
        .iter()
        .map(|r| r.target.chars().count())
        .max()
        .unwrap_or(6)
        .clamp(6, 48);
    let mut v = vec![format!(
        "{:<width$}  {:<13}  {:<20}  {:>6}  {:<25}  {:>6}  ADDRESS",
        "TARGET", "STATUS", "LEAF EXPIRES", "DAYS", "FIRST IN CHAIN", "DAYS"
    )];
    for r in rows {
        let target = names::safe_text(&r.target);
        match &r.outcome {
            Ok(chain) => {
                let leaf = &chain[0];
                let soon = r.soonest().unwrap_or(leaf);
                v.push(format!(
                    "{:<width$}  {:<13}  {:<20}  {:>6}  {:<25}  {:>6}  {}",
                    target,
                    r.status().map_or("unchecked", Status::word),
                    names::safe_text(&leaf.not_after),
                    leaf.days_left,
                    format!("[{}] {}", soon.index, names::safe_text(&soon.not_after)),
                    soon.days_left,
                    r.peer
                        .map_or_else(|| "-".to_owned(), |(p, _)| p.to_string()),
                ));
            }
            Err(f) => v.push(format!(
                "{:<width$}  {:<13}  {}",
                target,
                "unchecked",
                names::safe_text(&f.message)
            )),
        }
    }
    v
}

/// Runs `expiry`.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    match run_inner(args, &out) {
        Ok(code) => code,
        Err(f) => {
            out.error(&f.message);
            out.event(&crate::common::result_json(Some(&f), Vec::new()));
            f.code
        }
    }
}

fn run_inner(args: &Args, out: &Out) -> Result<i32, Failure> {
    let within = match args.value("within") {
        Some(t) => parse_duration(t).map_err(|e| Failure::usage(format!("--within: {e}")))?,
        None => DEFAULT_WITHIN_SECS,
    };
    let workers = match args
        .number("concurrency")
        .map_err(|e| Failure::usage(e.0))?
    {
        None => DEFAULT_CONCURRENCY,
        Some(n) if (1..=MAX_CONCURRENCY).contains(&n) => n,
        Some(_) => {
            return Err(Failure::usage(format!(
                "--concurrency must be between 1 and {MAX_CONCURRENCY}"
            )));
        }
    };
    let timeout = Duration::from_secs(timeout_secs(args).map_err(Failure::usage)?);
    let mut targets: Vec<Named> = args.positionals.iter().map(|t| (t.clone(), None)).collect();
    let file = args.value("targets-file");
    if let Some(path) = file {
        targets.extend(read_targets_file(path).map_err(Failure::usage)?);
    }
    if targets.is_empty() {
        return Err(Failure::usage(
            "no target: give HOST:PORT arguments or --targets-file PATH",
        ));
    }
    if targets.len() > MAX_TARGETS {
        return Err(Failure::usage(format!(
            "{} targets: one run checks at most {MAX_TARGETS}",
            targets.len()
        )));
    }
    if targets.len() > 1 {
        if let Some(n) = ["address", "sni"].iter().find(|n| args.value(n).is_some()) {
            return Err(Failure::usage(format!(
                "--{n} is about one server: it needs exactly one target, and there are {}",
                targets.len()
            )));
        }
    }
    // Every target and every flag is checked before the first connection is made. The flags of `--proxy` and
    // `--starttls` are read once (the credentials file is opened once), then applied to each target.
    let plan = crate::pretls::Plan::from_args(args).map_err(Failure::usage)?;
    let mut jobs = Vec::with_capacity(targets.len());
    for (index, (target, line)) in targets.into_iter().enumerate() {
        // A mistake in one of many targets is named: which target, and which line of the file. The text of a target
        // from a file is not the user's own typing, so it is made safe for a terminal.
        let at = |e: String| {
            let place = match (line, file) {
                (Some(n), Some("-")) => format!(" (line {n} of stdin)"),
                (Some(n), Some(path)) => {
                    format!(" (line {n} of {})", names::safe_text(path))
                }
                _ => String::new(),
            };
            Failure::usage(format!(
                "target `{}`{place}: {}",
                names::safe_text(&target),
                names::safe_text(&e)
            ))
        };
        let reach = Reach::from_plan(args, &target, &plan).map_err(at)?;
        let settings = widened(ClientSettings::from_args(args, &reach.target.host).map_err(at)?);
        settings.config().map_err(at)?;
        jobs.push(Job {
            index,
            target,
            reach,
            settings,
        });
    }
    let now = i64::try_from(now_unix_ms() / 1000).unwrap_or(i64::MAX);
    let count = jobs.len();
    let workers = usize::try_from(workers).unwrap_or(1).min(count);
    // Once for the run, before the first connection: every target gets the same flags.
    if let Some(first) = jobs.first() {
        crate::pretls::warn(out, &first.reach);
    }
    out.info(NOT_TRUSTED);
    let rows = run_all(jobs, workers, timeout, now, within);

    for r in &rows {
        out.event(&r.json());
    }
    if !out.json && !out.quiet {
        let mut o = std::io::stdout().lock();
        for l in table(&rows) {
            let _ = writeln!(o, "{l}");
        }
        let _ = o.flush();
    }
    let good = rows
        .iter()
        .filter(|r| r.status() == Some(Status::Ok))
        .count();
    let unchecked = rows.iter().filter(|r| r.outcome.is_err()).count();
    let expiring = count - good - unchecked;
    let (code, outcome, error) = if expiring > 0 {
        (
            exit::EXPIRING,
            "expiring",
            Some(format!(
                "{expiring} of {count} target(s) present a certificate that has expired, expires within the window or is not valid yet"
            )),
        )
    } else if unchecked > 0 {
        (
            exit::UNCHECKED,
            "unchecked",
            Some(format!(
                "{unchecked} of {count} target(s) could not be checked"
            )),
        )
    } else {
        (exit::OK, "ok", None)
    };
    if let Some(e) = &error {
        out.error(e);
    }
    out.event(&Json::obj(vec![
        ("event", Json::str("result")),
        ("outcome", Json::str(outcome)),
        ("exit_code", Json::UInt(code as u64)),
        ("error", Json::opt_str(error)),
        ("alert", Json::Null),
        ("trust", Json::str("none")),
        ("targets", Json::UInt(count as u64)),
        ("ok", Json::UInt(good as u64)),
        ("expiring", Json::UInt(expiring as u64)),
        ("unchecked", Json::UInt(unchecked as u64)),
        ("within_seconds", Json::UInt(within)),
        ("now_unix", Json::Int(now)),
    ]));
    Ok(code)
}
