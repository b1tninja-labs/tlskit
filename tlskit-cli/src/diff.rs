//! `tlskit diff`: what two or more endpoints present, compared.
//!
//! Three forms, one comparison:
//!
//! * `tlskit diff TARGET TARGET...` observes each target and compares them;
//! * `tlskit diff HOST:PORT --all-addresses` resolves the name and compares every address it has, each with the same
//!   name in `server_name`: the way to find the one node behind a name that serves another certificate;
//! * `tlskit diff --against FILE TARGET...` adds a saved observation or a saved chain ([`crate::saved`]) as the first
//!   side, so a scheduled job can notice any change.
//!
//! Every live side is one [`crate::observe::observe`]: one handshake, no application data, no trust decision. There is
//! no second handshake path here. The values compared are the ones of [`crate::saved::facts_of_observation`], taken
//! from the JSON of the observation, so a live side and a saved one are compared on exactly what the tool prints.
//!
//! A field is compared among the sides that know it (a saved chain knows nothing of the connection). The table shows
//! the fields on which the sides differ, each with its distinct values and the targets that presented each; `--all`
//! shows the equal ones too. The exit code is [`exit::DIFFERENT`] when some field differs, [`exit::UNCHECKED`] when
//! none does but some target could not be observed, and 0 when every target was observed and all agree. That two
//! servers present the same says nothing about either being the right server.

use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use crate::args::{Args, Flag, Spec};
use crate::common::{ClientSettings, Failure, client_flags, result_json, timeout_secs};
use crate::expiry::{DEFAULT_CONCURRENCY, MAX_CONCURRENCY};
use crate::inspect::read_input;
use crate::json::Json;
use crate::names;
use crate::observe::{observe, widened};
use crate::out::{Out, exit};
use crate::pretls::Plan;
use crate::reach::{AddressSource, Family, Reach, Target, address_json_or_null, reach_flags};
use crate::saved::{
    self, CERT_FIELDS, CHAIN_LENGTH_FIELD, CONNECTION_FIELDS, Facts, OCSP_FIELD, SANS_FIELD, Val,
    cert_field,
};

/// The most targets of one run.
pub const MAX_TARGETS: usize = 256;
/// The most addresses of one name that `--all-addresses` compares. A name with more is refused: leaving some out
/// would report "no difference" about nodes that were never looked at.
pub const MAX_ADDRESSES: usize = 64;
/// The label of the saved side in the table and in the JSON.
pub const BASELINE: &str = "baseline";

/// The `--help` of `diff`.
#[must_use]
pub fn spec() -> Spec {
    let mut flags = vec![
        Flag {
            name: "all-addresses",
            value: None,
            help: "resolve the one HOST:PORT given and compare every address of the name (IPv4 and IPv6; --ipv4 or --ipv6 restricts), each with HOST in SNI",
        },
        Flag {
            name: "against",
            value: Some("FILE"),
            help: "compare with a saved file: what `tlskit cert HOST:PORT --save FILE` wrote, or the output of `tlskit cert HOST:PORT --json` (connection and chain), or a chain as PEM (`--save-chain`), DER or `tlskit cert FILE --json` (the chain only); `-` is stdin",
        },
        Flag {
            name: "all",
            value: None,
            help: "show every compared field, not only the ones that differ",
        },
        Flag {
            name: "chain-only",
            value: None,
            help: "compare the certificates only, not the version, suite, group, signature scheme, ALPN and OCSP stapling",
        },
        Flag {
            name: "concurrency",
            value: Some("N"),
            help: "targets observed at once (default 8, at most 64)",
        },
    ];
    flags.extend(reach_flags());
    flags.extend(crate::pretls::flags());
    // `--quiet` in the words of a command whose report is a table.
    flags.extend(client_flags().into_iter().map(|f| {
        if f.name == "quiet" {
            Flag {
                help: crate::expiry::QUIET_HELP,
                ..f
            }
        } else {
            f
        }
    }));
    flags.extend(crate::observe::looking_flags());
    Spec {
        name: "diff",
        summary: "Compare what two or more servers present: protocol version, cipher suite, group, signature scheme, ALPN, OCSP stapling, and the chain certificate by certificate (fingerprints, subject, issuer, serial, validity, key, names). The table on stdout shows the fields that differ, with each value and the targets that presented it.\nEvery target is looked at as `cert HOST:PORT` looks: the stapled OCSP response and signed certificate timestamps are asked for unless --no-ocsp or --no-sct says otherwise, and --starttls and --proxy apply to every target alike.\nGive two or more targets, or one target and --all-addresses (every address of the name), or --against FILE and one or more targets (a saved observation or chain as the first side).\nEach target is observed with one handshake; no application data is sent and NOTHING IS TRUSTED OR VALIDATED: equal means the servers present the same, not that either is the right one.\n--sni sends the same name to every target (two addresses of one service: `diff 192.0.2.1:443 192.0.2.2:443 --sni www.example`). --address needs exactly one target and no --all-addresses.",
        positionals: &["TARGET..."],
        flags,
    }
}

// ---- the comparison ----

/// One compared field: its distinct values in order of first appearance, each with the sides that have it (indices
/// into the list given to [`compare`]). Sides that do not know the field are in no group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDiff {
    /// The field: `suite`, `cert[0].not-after`.
    pub name: String,
    /// The values and who presented each.
    pub groups: Vec<(Val, Vec<usize>)>,
}

impl FieldDiff {
    /// Whether the sides that know the field disagree.
    #[must_use]
    pub fn differs(&self) -> bool {
        self.groups.len() > 1
    }
}

/// The names of the fields, in the order of the table, for chains of up to `chain_len` certificates.
#[must_use]
pub fn field_names(chain_len: usize, chain_only: bool) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if !chain_only {
        v.extend(CONNECTION_FIELDS.iter().map(|(n, _)| (*n).to_owned()));
        v.push(OCSP_FIELD.to_owned());
    }
    v.push(CHAIN_LENGTH_FIELD.to_owned());
    for i in 0..chain_len {
        v.extend(CERT_FIELDS.iter().map(|(n, _)| cert_field(i, n)));
        v.push(cert_field(i, SANS_FIELD));
    }
    v
}

/// Compares the sides field by field. A field enters the result when at least two sides know it.
#[must_use]
pub fn compare(sides: &[&Facts], chain_only: bool) -> Vec<FieldDiff> {
    let longest = sides.iter().map(|f| f.chain_len).max().unwrap_or(0);
    let mut out = Vec::new();
    for name in field_names(longest, chain_only) {
        let mut groups: Vec<(Val, Vec<usize>)> = Vec::new();
        let mut known = 0usize;
        for (i, facts) in sides.iter().enumerate() {
            let Some(v) = facts.get(&name) else { continue };
            known += 1;
            match groups.iter_mut().find(|(g, _)| *g == v) {
                Some((_, who)) => who.push(i),
                None => groups.push((v, vec![i])),
            }
        }
        if known >= 2 {
            out.push(FieldDiff { name, groups });
        }
    }
    out
}

// ---- the sides ----

/// One side of the comparison, as the report shows it.
struct Side {
    label: String,
    /// `observed`, `saved` or `unchecked`.
    status: &'static str,
    /// The address, the description of the saved file, or the reason it could not be observed.
    detail: String,
    facts: Option<Facts>,
    event: Json,
}

struct Job {
    index: usize,
    label: String,
    reach: Reach,
    settings: ClientSettings,
    /// `--all-addresses` sets the address of the reach itself, which would read as `--address`: where the address
    /// really came from (the resolver, or the literal of the target).
    source: Option<AddressSource>,
}

fn set_member(o: &mut Json, name: &str, value: Json) {
    if let Json::Obj(m) = o {
        if let Some((_, v)) = m.iter_mut().find(|(n, _)| n == name) {
            *v = value;
        }
    }
}

fn with_target(mut event: Json, label: &str) -> Json {
    if let Json::Obj(m) = &mut event {
        m.insert(1.min(m.len()), ("target".to_owned(), Json::str(label)));
    }
    event
}

fn unchecked(label: &str, peer: Option<(SocketAddr, AddressSource)>, f: &Failure) -> Side {
    let mut v = vec![
        ("event", Json::str("unchecked")),
        ("target", Json::str(label)),
    ];
    v.extend(address_json_or_null(peer));
    v.push(("error", Json::str(f.message.clone())));
    v.push(("error_kind", Json::str(f.kind)));
    Side {
        label: label.to_owned(),
        status: "unchecked",
        detail: f.message.clone(),
        facts: None,
        event: Json::obj(v),
    }
}

fn check(job: &Job, timeout: Duration) -> Side {
    let source = |s: AddressSource| job.source.unwrap_or(s);
    match observe(&job.reach, &job.settings, timeout) {
        Ok(o) => {
            let mut event = o.json();
            set_member(
                &mut event,
                "address_source",
                Json::str(source(o.source).word()),
            );
            match saved::facts_of_observation(&event) {
                Ok(facts) => Side {
                    label: job.label.clone(),
                    status: "observed",
                    detail: o.peer.to_string(),
                    facts: Some(facts),
                    event: with_target(event, &job.label),
                },
                Err(e) => unchecked(
                    &job.label,
                    Some((o.peer, source(o.source))),
                    &Failure {
                        code: exit::FAILURE,
                        kind: "output_failed",
                        message: format!("the observation could not be compared: {e}"),
                        alert: None,
                    },
                ),
            }
        }
        Err(e) => unchecked(&job.label, e.peer.map(|(p, s)| (p, source(s))), &e.failure),
    }
}

fn run_all(jobs: Vec<Job>, workers: usize, timeout: Duration) -> Vec<Side> {
    let queue: Mutex<VecDeque<Job>> = Mutex::new(jobs.into());
    let results: Mutex<Vec<(usize, Side)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let next = queue.lock().ok().and_then(|mut q| q.pop_front());
                    let Some(job) = next else { break };
                    let side = check(&job, timeout);
                    if let Ok(mut r) = results.lock() {
                        r.push((job.index, side));
                    }
                }
            });
        }
    });
    let mut v = results.into_inner().unwrap_or_default();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, s)| s).collect()
}

/// Every address of `target`'s name, in the resolver's order without repeats, restricted to `family`. An IP literal
/// is its own single address.
///
/// # Errors
///
/// The name does not resolve or has no address of the family (exit 4), has more than [`MAX_ADDRESSES`] (exit 4: a
/// comparison that leaves nodes out would claim more than it saw), or the literal is of the other family (usage).
pub fn all_addresses(target: &Target, family: Family) -> Result<Vec<SocketAddr>, Failure> {
    let admits = |ip: &IpAddr| match family {
        Family::Any => true,
        Family::V4 => ip.is_ipv4(),
        Family::V6 => ip.is_ipv6(),
    };
    let family_name = match family {
        Family::Any => "IP",
        Family::V4 => "IPv4",
        Family::V6 => "IPv6",
    };
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        if !admits(&ip) {
            return Err(Failure::usage(format!(
                "{ip} is not an {family_name} address"
            )));
        }
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }
    let host = target.host.as_str();
    let mut found: Vec<SocketAddr> = Vec::new();
    for a in (host, target.port)
        .to_socket_addrs()
        .map_err(|e| Failure::io(format!("cannot resolve {host}: {e}")))?
    {
        // The address is given to the reach as an IP and a port: a scope of an IPv6 address does not travel.
        let a = SocketAddr::new(a.ip(), a.port());
        if admits(&a.ip()) && !found.contains(&a) {
            if found.len() == MAX_ADDRESSES {
                return Err(Failure::io(format!(
                    "{host} has more than {MAX_ADDRESSES} addresses: --all-addresses compares all of them or none; name the ones to compare as targets with --sni {host}"
                )));
            }
            found.push(a);
        }
    }
    if found.is_empty() {
        return Err(Failure::io(format!("{host} has no {family_name} address")));
    }
    Ok(found)
}

// ---- output ----

fn val_text(v: &Val) -> String {
    match v {
        Val::Text(s) => names::safe_text(s),
        Val::Null => "-".to_owned(),
        Val::Absent => "(no certificate)".to_owned(),
    }
}

fn width(texts: impl Iterator<Item = usize>, least: usize, most: usize) -> usize {
    texts.max().unwrap_or(least).clamp(least, most)
}

fn sides_table(sides: &[Side]) -> Vec<String> {
    let w = width(sides.iter().map(|s| s.label.chars().count()), 6, 48);
    let mut v = vec![format!("{:<w$}  {:<9}  ADDRESS", "TARGET", "STATUS")];
    for s in sides {
        v.push(format!(
            "{:<w$}  {:<9}  {}",
            names::safe_text(&s.label),
            s.status,
            names::safe_text(&s.detail)
        ));
    }
    v
}

fn fields_table(rows: &[&FieldDiff], labels: &[&str]) -> Vec<String> {
    let texts: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.groups.iter().map(|(v, _)| val_text(v)).collect())
        .collect();
    let wf = width(rows.iter().map(|r| r.name.len()), 5, 32);
    let wv = width(texts.iter().flatten().map(|t| t.chars().count()), 5, 64);
    let mut v = vec![format!("{:<wf$}  {:<wv$}  TARGETS", "FIELD", "VALUE")];
    for (r, values) in rows.iter().zip(&texts) {
        for (n, ((_, who), text)) in r.groups.iter().zip(values).enumerate() {
            let targets = if r.differs() {
                who.iter()
                    .map(|i| names::safe_text(labels[*i]))
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                "all".to_owned()
            };
            v.push(format!(
                "{:<wf$}  {:<wv$}  {}",
                if n == 0 { r.name.as_str() } else { "" },
                text,
                targets
            ));
        }
    }
    v
}

fn field_json(r: &FieldDiff, labels: &[&str]) -> Json {
    Json::obj(vec![
        ("event", Json::str("field")),
        ("field", Json::str(r.name.clone())),
        ("differs", Json::Bool(r.differs())),
        (
            "values",
            Json::Arr(
                r.groups
                    .iter()
                    .map(|(v, who)| {
                        Json::obj(vec![
                            (
                                "value",
                                match v {
                                    Val::Text(s) => Json::str(s.clone()),
                                    Val::Null | Val::Absent => Json::Null,
                                },
                            ),
                            ("absent", Json::Bool(*v == Val::Absent)),
                            (
                                "targets",
                                Json::Arr(who.iter().map(|i| Json::str(labels[*i])).collect()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

/// The statement that goes with every comparison.
pub const NOT_TRUSTED: &str = "NOT TRUSTED: these are observations. No chain was validated, no name was checked and nothing was pinned; equal values say the servers present the same, not that either is the right server.";

/// Runs `diff`.
#[must_use]
pub fn run(args: &Args) -> i32 {
    let out = Out {
        json: args.flag("json"),
        quiet: args.flag("quiet"),
    };
    run_with(args, &out, all_addresses)
}

/// Runs `diff` with `resolve` as the way `--all-addresses` finds the addresses of the name ([`all_addresses`] in the
/// tool). The seam is for the tests: a name with two addresses is not something every machine has.
pub fn run_with(
    args: &Args,
    out: &Out,
    resolve: impl Fn(&Target, Family) -> Result<Vec<SocketAddr>, Failure>,
) -> i32 {
    match run_inner(args, out, &resolve) {
        Ok(code) => code,
        Err(f) => {
            out.error(&f.message);
            out.event(&result_json(Some(&f), vec![("trust", Json::str("none"))]));
            f.code
        }
    }
}

/// How `--all-addresses` finds the addresses.
type Resolve<'a> = &'a dyn Fn(&Target, Family) -> Result<Vec<SocketAddr>, Failure>;

fn load_baseline(path: &str) -> Result<Side, Failure> {
    let what = if path == "-" { "stdin" } else { path };
    let raw = read_input(path).map_err(|e| Failure::io(format!("--against: {e}")))?;
    let s = saved::load(&raw).map_err(|e| Failure {
        code: exit::FAILURE,
        kind: "baseline_unreadable",
        message: format!("--against {what}: {e}"),
        alert: None,
    })?;
    let detail = format!(
        "{what} ({}, {} certificate(s))",
        s.kind.phrase(),
        s.facts.chain_len
    );
    Ok(Side {
        label: BASELINE.to_owned(),
        status: "saved",
        event: Json::obj(vec![
            ("event", Json::str("baseline")),
            ("target", Json::str(BASELINE)),
            ("source", Json::str(what)),
            ("format", Json::str(s.kind.word())),
            ("certificates", Json::UInt(s.facts.chain_len as u64)),
            ("fields", Json::UInt(s.facts.fields.len() as u64)),
        ]),
        detail,
        facts: Some(s.facts),
    })
}

fn settings_for(args: &Args, reach: &Reach) -> Result<ClientSettings, Failure> {
    // The offer of `cert HOST:PORT` (`observe::looking`): a baseline that command saved and the sides observed here
    // are then of the same hello, so `ocsp` cannot differ only because one of the two did not ask.
    let settings = crate::observe::looking(
        args,
        widened(ClientSettings::from_args(args, &reach.target.host).map_err(Failure::usage)?),
    )
    .map_err(Failure::usage)?;
    settings.config().map_err(Failure::usage)?;
    Ok(settings)
}

/// One job per target. Every target and every flag is checked here, before the first connection is made.
fn target_jobs(args: &Args, plan: &Plan, targets: &[String]) -> Result<Vec<Job>, Failure> {
    let mut jobs = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let reach = Reach::from_plan(args, target, plan).map_err(Failure::usage)?;
        let settings = settings_for(args, &reach)?;
        // The same target twice is two observations of it: the second is told apart by a number.
        let earlier = targets[..index].iter().filter(|t| *t == target).count();
        let label = if earlier == 0 {
            target.clone()
        } else {
            format!("{target} ({})", earlier + 1)
        };
        jobs.push(Job {
            index,
            label,
            reach,
            settings,
            source: None,
        });
    }
    Ok(jobs)
}

/// One job per address of the one target of `--all-addresses`: the name stays the target (and goes into
/// `server_name`), the address is the one to connect to.
fn address_jobs(
    args: &Args,
    plan: &Plan,
    target: &str,
    resolve: Resolve<'_>,
) -> Result<Vec<Job>, Failure> {
    let first = Reach::from_plan(args, target, plan).map_err(Failure::usage)?;
    let mut jobs = Vec::new();
    for (index, addr) in resolve(&first.target, first.family)?
        .into_iter()
        .enumerate()
    {
        let mut reach = Reach::from_plan(args, target, plan).map_err(Failure::usage)?;
        reach.address = Some((addr.ip(), Some(addr.port())));
        let settings = settings_for(args, &reach)?;
        jobs.push(Job {
            index,
            label: addr.to_string(),
            reach,
            settings,
            source: Some(if crate::common::is_ip_literal(&first.target.host) {
                AddressSource::Literal
            } else {
                AddressSource::Resolved
            }),
        });
    }
    Ok(jobs)
}

fn run_inner(args: &Args, out: &Out, resolve: Resolve<'_>) -> Result<i32, Failure> {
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
    let targets = &args.positionals;
    let all_addresses_flag = args.flag("all-addresses");
    let against = args.value("against");
    let chain_only = args.flag("chain-only");
    if targets.is_empty() {
        return Err(Failure::usage(
            "no target: give two or more HOST:PORT, or one with --all-addresses, or --against FILE and one or more",
        ));
    }
    if targets.len() > MAX_TARGETS {
        return Err(Failure::usage(format!(
            "{} targets: one run compares at most {MAX_TARGETS}",
            targets.len()
        )));
    }
    if all_addresses_flag {
        if targets.len() != 1 {
            return Err(Failure::usage(format!(
                "--all-addresses is about the addresses of one name: it needs exactly one target, and there are {}",
                targets.len()
            )));
        }
        if args.value("address").is_some() {
            return Err(Failure::usage(
                "--all-addresses and --address exclude each other: one finds the addresses, the other names one",
            ));
        }
        // Through a proxy the TCP connection goes to the proxy, and an address set on the reach is the proxy's: the
        // addresses this machine's resolver finds for the name would never be dialled.
        if args.value("proxy").is_some() {
            return Err(Failure::usage(format!(
                "--all-addresses and --proxy exclude each other: the addresses are found by this machine's resolver, and through a proxy the connection goes to the proxy. Name the addresses as targets and send the name with --sni {}",
                names::safe_text(
                    &Target::parse(&targets[0]).map_or_else(|_| targets[0].clone(), |t| t.host)
                )
            )));
        }
    } else if targets.len() == 1 && against.is_none() {
        return Err(Failure::usage(format!(
            "one target is nothing to compare: give another target, or --all-addresses (every address of {}), or --against FILE (a saved observation)",
            targets[0]
        )));
    } else if targets.len() > 1 && args.value("address").is_some() {
        return Err(Failure::usage(format!(
            "--address is about one server: it needs exactly one target, and there are {}",
            targets.len()
        )));
    }
    // Usage first, then the saved side, then the network: a bad flag or a baseline that cannot be read ends the run
    // before a name is resolved or a connection made.
    let plan = Plan::from_args(args).map_err(Failure::usage)?;
    let prepared = target_jobs(args, &plan, targets)?;
    let mut sides: Vec<Side> = Vec::new();
    if let Some(path) = against {
        sides.push(load_baseline(path)?);
    }
    let baseline = !sides.is_empty();
    let jobs = if all_addresses_flag {
        address_jobs(args, &plan, &targets[0], resolve)?
    } else {
        prepared
    };
    let count = jobs.len();
    // Once for the run, before the first connection: every target gets the same flags.
    if let Some(first) = jobs.first() {
        crate::pretls::warn(out, &first.reach);
    }
    out.info(NOT_TRUSTED);
    if all_addresses_flag {
        out.info(&format!(
            "{} has {count} address(es); each is observed with the same name",
            names::safe_text(&targets[0])
        ));
        out.event(&Json::obj(vec![
            ("event", Json::str("resolved")),
            ("name", Json::str(targets[0].clone())),
            (
                "addresses",
                Json::Arr(jobs.iter().map(|j| Json::str(j.label.clone())).collect()),
            ),
        ]));
    }
    let workers = usize::try_from(workers).unwrap_or(1).min(count);
    sides.extend(run_all(jobs, workers, timeout));

    let compared: Vec<&Side> = sides.iter().filter(|s| s.facts.is_some()).collect();
    let facts: Vec<&Facts> = compared.iter().filter_map(|s| s.facts.as_ref()).collect();
    let labels: Vec<&str> = compared.iter().map(|s| s.label.as_str()).collect();
    let rows = compare(&facts, chain_only);
    let differing: Vec<&FieldDiff> = rows.iter().filter(|r| r.differs()).collect();
    let unchecked = sides.len() - compared.len();

    for s in &sides {
        out.event(&s.event);
    }
    let shown: Vec<&FieldDiff> = if args.flag("all") {
        rows.iter().collect()
    } else {
        differing.clone()
    };
    for r in &shown {
        out.event(&field_json(r, &labels));
    }
    if compared.len() < 2 && unchecked == 0 {
        out.warn(&format!(
            "{} is one address: there is nothing to compare it with",
            targets[0]
        ));
    }
    if !out.json && !out.quiet {
        let mut o = std::io::stdout().lock();
        for l in sides_table(&sides) {
            let _ = writeln!(o, "{l}");
        }
        let _ = writeln!(o);
        if !shown.is_empty() {
            for l in fields_table(&shown, &labels) {
                let _ = writeln!(o, "{l}");
            }
            let _ = writeln!(o);
        }
        let _ = if differing.is_empty() {
            writeln!(
                o,
                "no difference: {} field(s) compared across {} side(s)",
                rows.len(),
                compared.len()
            )
        } else {
            writeln!(
                o,
                "{} of {} compared field(s) differ{}",
                differing.len(),
                rows.len(),
                if args.flag("all") {
                    ""
                } else {
                    " (--all shows the equal ones too)"
                }
            )
        };
        let _ = o.flush();
    }
    let unchecked_text =
        (unchecked > 0).then(|| format!("{unchecked} of {count} target(s) could not be observed"));
    let (code, outcome, error) = if differing.is_empty() {
        match &unchecked_text {
            Some(t) => (exit::UNCHECKED, "unchecked", Some(t.clone())),
            None => (exit::OK, "ok", None),
        }
    } else {
        let mut text = format!(
            "the sides differ in {} field(s): {}",
            differing.len(),
            differing
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if let Some(t) = &unchecked_text {
            text.push_str("; ");
            text.push_str(t);
        }
        (exit::DIFFERENT, "different", Some(text))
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
        ("observed", Json::UInt((count - unchecked) as u64)),
        ("unchecked", Json::UInt(unchecked as u64)),
        ("baseline", Json::Bool(baseline)),
        ("fields", Json::UInt(rows.len() as u64)),
        (
            "differing",
            Json::Arr(
                differing
                    .iter()
                    .map(|r| Json::str(r.name.clone()))
                    .collect(),
            ),
        ),
    ]));
    Ok(code)
}
