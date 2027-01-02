//! `ROADMAP.md` M15, system trust anchors. The rules of what becomes an anchor are tested on every system through
//! `select`; the Windows store itself only on Windows, read only, with `certutil` as the second reader. Nothing here
//! adds, removes or changes a certificate or a setting.

#![cfg(feature = "system-trust")]

use std::collections::BTreeSet;
#[cfg(windows)]
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use tlskit_pki::trust::files::{Os, Reason};
use tlskit_pki::trust::select::{self, Candidate, Condition, Usage};
use tlskit_pki::trust::{Error, Purpose, Store, load, load_files};

const PEM: &str = include_str!("data/p256.crt.pem");

/// The fixture certificate, DER.
fn der() -> Vec<u8> {
    tlskit_pki::chain::TrustAnchors::from_pem(PEM)
        .unwrap()
        .certificates()
        .next()
        .unwrap()
        .to_vec()
}

fn candidate() -> Candidate {
    {
        let mut value = Candidate::new(der(), Usage::All);
        value.conditions = Vec::new();
        value.refused = false;
        value
    }
}

/// A DER `SEQUENCE` of the one object identifier of server authentication, then of code signing.
const SERVER_LIST: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
];
const CODE_LIST: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03,
];

fn condition(property: u32, value: &[u8]) -> Condition {
    Condition::new(property, value.to_vec())
}

/// Whether the one certificate, so described, becomes an anchor for server authentication.
fn kept(c: Candidate) -> bool {
    match select::select(vec![c], &BTreeSet::new(), Purpose::ServerAuth) {
        Ok((a, _)) => a.certificates().count() == 1,
        Err(Error::Empty) => false,
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn system_anchors_are_loaded_only_when_asked_for() {
    // The module is behind a feature that is off by default, which the core and the drivers never turn on, and the
    // command line, which reads certificate files through it, never calls a store loader.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |p: &str| {
        std::fs::read_to_string(root.join(p))
            .unwrap()
            .replace('\r', "")
    };
    let pki = read("tlskit-pki/Cargo.toml");
    assert!(
        pki.contains("\n[features]\ndefault = []\nsystem-trust = []\n"),
        "`system-trust` is off by default"
    );
    for manifest in ["Cargo.toml", "tlskit-io/Cargo.toml"] {
        assert!(!read(manifest).contains("system-trust"), "{manifest}");
    }
    assert!(read("tlskit-pki/src/lib.rs").contains("#[cfg(feature = \"system-trust\")]\n"));
    for e in std::fs::read_dir(root.join("tlskit-cli/src")).unwrap() {
        let path = e.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        for call in ["trust::load", "trust::Store"] {
            assert!(!code.contains(call), "{}: {call}", path.display());
        }
    }
}

#[test]
fn a_missing_or_empty_system_store_is_an_error() {
    let none = select::select(Vec::new(), &BTreeSet::new(), Purpose::ServerAuth);
    assert!(matches!(none, Err(Error::Empty)), "{none:?}");
    let mut unreadable = candidate();
    unreadable.der = b"not a certificate".to_vec();
    assert!(!kept(unreadable.clone()));
    // Beside a good one it is counted, not silently gone.
    let (_, excluded) = select::select(
        vec![unreadable, candidate(), candidate()],
        &BTreeSet::new(),
        Purpose::ServerAuth,
    )
    .unwrap();
    assert_eq!((excluded.unreadable, excluded.duplicates), (1, 1));
    // No documented location exists under an empty tree.
    let tree = scratch("empty");
    match load_files(Os::Linux, None, None, &tree, Purpose::ServerAuth) {
        Err(Error::Files(e)) => assert_eq!(e.reason, Reason::NoSystemSource),
        other => panic!("{other:?}"),
    }
    // A store of another system is refused, never read as empty.
    let other = if cfg!(windows) {
        Store::MacOs
    } else {
        Store::WindowsLocalMachine
    };
    assert!(matches!(
        load(other, Purpose::ServerAuth),
        Err(Error::Unavailable)
    ));
}

#[test]
fn distrusted_certificates_are_never_anchors() {
    assert!(kept(candidate()));
    // In the untrusted store.
    let (good, distrusted) = (candidate(), BTreeSet::from([der()]));
    assert!(matches!(
        select::select(vec![good], &distrusted, Purpose::ServerAuth),
        Err(Error::Empty)
    ));
    // Restricted to other uses, or to none, or not to be told.
    for usage in [
        Usage::Only(vec![select::CLIENT_AUTH.to_owned()]),
        Usage::Only(Vec::new()),
        Usage::Unknown,
    ] {
        assert!(
            !kept({
                let mut value = candidate();
                value.usage = usage.clone();
                value
            }),
            "{usage:?}"
        );
    }
    assert!(kept({
        let mut value = candidate();
        value.usage = Usage::Only(vec![select::SERVER_AUTH.to_owned()]);
        value
    }));
    assert!(!kept({
        let mut value = candidate();
        value.refused = true;
        value
    }));
    // The root program's properties.
    let with = |conditions: Vec<Condition>| {
        kept({
            let mut value = candidate();
            value.conditions = conditions;
            value
        })
    };
    for p in [
        select::PROP_NAME_CONSTRAINTS,
        select::PROP_DISABLED,
        select::PROP_DISABLED_CA,
        select::PROP_NOT_BEFORE,
        0,
    ] {
        assert!(!with(vec![condition(p, &[0; 8])]), "property {p}");
    }
    let not_before = condition(select::PROP_NOT_BEFORE, &[0; 8]);
    let limited = |list: &[u8]| condition(select::PROP_NOT_BEFORE_USES, list);
    assert!(with(vec![not_before.clone(), limited(CODE_LIST)]));
    assert!(!with(vec![not_before.clone(), limited(SERVER_LIST)]));
    assert!(with(vec![condition(
        select::PROP_DISALLOWED_USES,
        CODE_LIST
    )]));
    assert!(!with(vec![condition(
        select::PROP_DISALLOWED_USES,
        SERVER_LIST
    )]));
    // A list that cannot be read restricts: empty, truncated, another tag, trailing octets.
    for bad in [
        &[][..],
        &[0x30, 0x00],
        &CODE_LIST[..11],
        &[0x31, 0x03, 0x06, 0x01, 0x2b],
        &[0x30, 0x04, 0x06, 0x01, 0x2b, 0x00],
    ] {
        assert!(!with(vec![not_before.clone(), limited(bad)]), "{bad:?}");
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tlskit-pki-trust-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn unix_anchors_say_which_bundle_they_came_from() {
    let tree = scratch("unix");
    std::fs::create_dir_all(tree.join("etc/ssl/certs")).unwrap();
    std::fs::write(tree.join("etc/ssl/certs/ca-certificates.crt"), PEM).unwrap();
    let system = load_files(Os::Linux, None, None, &tree, Purpose::ServerAuth).unwrap();
    assert!(
        system.source.contains("ca-certificates.crt")
            && system.source.contains("update-ca-certificates(8)"),
        "{}",
        system.source
    );
    assert_eq!(system.anchors.certificates().count(), 1);
    let named = tree.join("etc/ssl/certs/ca-certificates.crt");
    let named = named.to_string_lossy();
    let system = load_files(Os::Linux, Some(&named), None, &tree, Purpose::ServerAuth).unwrap();
    assert!(system.source.contains("SSL_CERT_FILE"), "{}", system.source);
    // A bundle does not say what its certificates are for.
    assert!(matches!(
        load_files(Os::Linux, None, None, &tree, Purpose::ClientAuth),
        Err(Error::Unavailable)
    ));
    std::fs::remove_dir_all(&tree).unwrap();
}

#[test]
fn the_macos_trust_settings_exclude_and_an_unknown_status_fails() {
    let restricted = |status, n| select::macos_restricted(status, n);
    assert!(!restricted(select::MACOS_ITEM_NOT_FOUND, 0).unwrap());
    assert!(!restricted(select::MACOS_SUCCESS, 0).unwrap());
    assert!(restricted(select::MACOS_SUCCESS, 1).unwrap());
    assert!(matches!(restricted(-1, 0), Err(Error::Platform { .. })));
}

/// The SHA-1 hashes `certutil` lists for one physical or logical store (reading only). `None` when the store cannot be
/// listed.
#[cfg(windows)]
fn certutil(args: &[&str]) -> Option<BTreeSet<String>> {
    let out = std::process::Command::new("certutil")
        .args(args)
        .output()
        .expect("certutil is part of Windows");
    out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split_once("(sha1):"))
            .map(|(_, h)| h.split_whitespace().collect::<String>().to_lowercase())
            .collect()
    })
}

#[cfg(windows)]
#[test]
fn windows_anchors_come_from_the_named_root_store() {
    let sha1 = |der: &[u8]| {
        tlskit::sha1::sha1(der)
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    };
    for (store, scope, name) in [
        (Store::WindowsLocalMachine, &[][..], "local machine"),
        (Store::WindowsCurrentUser, &["-user"][..], "current user"),
    ] {
        let system = load(store, Purpose::ServerAuth).unwrap();
        assert!(system.source.ends_with(name), "{}", system.source);
        let listed = |store: &str| {
            let mut args = scope.to_vec();
            args.extend(["-store", store]);
            certutil(&args).unwrap_or_default()
        };
        // The logical `Root` store is made of several physical ones, and `certutil -store Root` of the local machine
        // lists only part of it; the others are listed by name.
        let mut oracle = listed("Root");
        oracle.extend(listed("AuthRoot"));
        for extra in [
            &["-store", "Root"][..],
            &["-store", "AuthRoot"],
            &["-enterprise", "-store", "Root"],
            &["-grouppolicy", "-store", "Root"],
        ] {
            oracle.extend(certutil(extra).unwrap_or_default());
        }
        let distrusted = listed("Disallowed");
        let anchors: Vec<String> = system.anchors.certificates().map(sha1).collect();
        assert!(!anchors.is_empty() && !oracle.is_empty());
        for a in &anchors {
            assert!(oracle.contains(a), "{name}: {a} is in no Root store");
            assert!(!distrusted.contains(a), "{name}: {a} is distrusted");
        }
        // Every entry is either an anchor or counted.
        assert!(
            anchors.len() + system.excluded.total() >= oracle.len(),
            "{name}"
        );
    }
}

/// The restrictions Windows keeps beside its roots reach the decision: on a Windows installation with the Microsoft
/// root program, some roots are for other purposes than server authentication and some carry a restricting property.
#[cfg(windows)]
#[test]
fn windows_purposes_and_root_program_properties_are_applied() {
    let server = load(Store::WindowsLocalMachine, Purpose::ServerAuth).unwrap();
    assert!(server.excluded.purpose > 0, "{:?}", server.excluded);
    assert!(server.excluded.restricted > 0, "{:?}", server.excluded);
}
