//! [`ChainAuthenticator`]: full `tls::Client` and `tls::Server` handshakes, TLS 1.3 and TLS 1.2, against chains that
//! must be refused and chains that must be accepted. `data/chain/generate.sh` says how the fixtures were made (Git's
//! OpenSSL, once; no test runs it). The peer is tlskit's own server: no third-party peer is involved.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

use certpath::Reason;
use certpath::hostname;
use tlskit::auth::{ClientAuthConfig, ClientCredential};
use tlskit::tls::{self, ConfigBuilder, ProtocolVersion, Random, RandomError};
use tlskit::{Alert, Error, tls12_server, tls13_server};
use tlskit_pki::chain::{ChainAuthenticator, Rejection, TrustAnchors};
use tlskit_pki::credential::Credential;
use tlskit_pki::verifier::TlskitVerifier;

/// 2027-12-28: inside every certificate that is meant to be valid, and inside the OCSP responses.
const NOW: i64 = 1_830_000_000;

macro_rules! data {
    ($n:literal) => {
        include_str!(concat!("data/chain/", $n))
    };
}

const ROOT: &str = data!("root.crt.pem");
const OTHER: &str = data!("other.crt.pem");
const INT: &str = data!("int.crt.pem");
const NC: &str = data!("nc.crt.pem");
const GOOD: &str = data!("good.crt.pem");
const EXPIRED: &str = data!("expired.crt.pem");
const FUTURE: &str = data!("future.crt.pem");
const CLIENT_EKU: &str = data!("client-eku.crt.pem");
const ANY_EKU: &str = data!("any-eku.crt.pem");
const WILDCARD: &str = data!("wildcard.crt.pem");
const CONSTRAINED: &str = data!("constrained.crt.pem");
const ALLOWED: &str = data!("allowed.crt.pem");
const PSS_ROOT: &str = data!("pss-root.crt.pem");
const PSS_LEAF: &str = data!("pss-leaf.crt.pem");
const P384_ROOT: &str = data!("p384-root.crt.pem");
const P384_LEAF: &str = data!("p384-leaf.crt.pem");
const ED_ROOT: &str = data!("ed-root.crt.pem");
const ED_LEAF: &str = data!("ed-leaf.crt.pem");
const SHA1_ROOT: &str = data!("sha1-root.crt.pem");
const SHA1_LEAF: &str = data!("sha1-leaf.crt.pem");
const SHA384_ROOT: &str = data!("sha384-root.crt.pem");
const SHA384_LEAF: &str = data!("sha384-leaf.crt.pem");
const P521_ROOT: &str = data!("p521-root.crt.pem");
const P521_LEAF: &str = data!("p521-leaf.crt.pem");
const LEAF_KEY: &str = data!("leaf.pk8.pem");

const OCSP_GOOD: &[u8] = include_bytes!("data/chain/ocsp-good.der");
const OCSP_REVOKED: &[u8] = include_bytes!("data/chain/ocsp-revoked.der");
const OCSP_UNKNOWN: &[u8] = include_bytes!("data/chain/ocsp-unknown.der");
const OCSP_FORGED: &[u8] = include_bytes!("data/chain/ocsp-forged.der");

const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];

struct Counter(u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(151);
            *b = self.0;
        }
        Ok(())
    }
}

fn rng(seed: u8) -> Box<dyn Random + Send> {
    Box::new(Counter(seed))
}

fn anchors(pem: &str) -> TrustAnchors {
    TrustAnchors::from_pem(pem).unwrap()
}

/// The Authenticator of the default case: the root, at [`NOW`].
fn auth() -> ChainAuthenticator {
    ChainAuthenticator::new(anchors(ROOT), NOW)
}

fn chain(certificates: &[&str]) -> Credential {
    Credential::from_pem(&certificates.concat(), LEAF_KEY).unwrap()
}

/// What each side of a handshake ended with.
struct Outcome {
    client: Option<Error>,
    server: Option<Error>,
    established: bool,
}

#[derive(Default)]
struct Setup {
    name: Option<&'static str>,
    staple: Option<&'static [u8]>,
    /// The client's chain, and the server's judge of it.
    client_chain: Option<&'static str>,
    client_judge: Option<ChainAuthenticator>,
}

fn handshake(
    c: &Credential,
    version: ProtocolVersion,
    client_auth: ChainAuthenticator,
    setup: Setup,
) -> Outcome {
    let mut b = ConfigBuilder::default()
        .with_server_name(setup.name.map(str::to_owned))
        .with_floor(version)
        .with_ceiling(version)
        .with_request_certificate_status(setup.staple.is_some());
    let tls13 = version == ProtocolVersion::Tls13;
    b.cipher_suites
        .retain(|s| (0x1301..=0x1303).contains(s) == tls13);
    let mut client = tls::Client::new(b.build().unwrap(), rng(1), client_auth).unwrap();
    if let Some(pem) = setup.client_chain {
        let k = Credential::from_pem(pem, LEAF_KEY).unwrap();
        client.set_client_credentials(vec![ClientCredential::new(
            k.chain().to_vec(),
            Box::new(k.signer(rng(9)).unwrap()),
        )]);
    }

    let request = setup
        .client_judge
        .is_some()
        .then(ClientAuthConfig::required);
    let config13 = tls13_server::ServerConfig::default().with_client_auth(request.clone());
    let mut credential13 =
        tls13_server::ServerCredential::new(c.chain().to_vec(), c.signer(rng(2)).unwrap());
    credential13.ocsp_response = setup.staple.map(<[u8]>::to_vec);
    let mut credential12 =
        tls12_server::Credential::ecdhe(c.chain().to_vec(), Box::new(c.signer(rng(3)).unwrap()));
    credential12.ocsp_response = setup.staple.map(<[u8]>::to_vec);
    let mut config12 = tls12_server::ServerConfig::new(vec![credential12]);
    config12.client_auth = request;
    let mut server = tls::Server::new(
        Some(tls::ServerTls13::with_credentials(
            config13,
            vec![credential13],
        )),
        Some(config12),
        rng(4),
    )
    .unwrap();
    if let Some(judge) = setup.client_judge {
        server = server.with_client_authenticator(Box::new(judge));
    }

    let (mut client_error, mut server_error) = (None, None);
    for _ in 0..10 {
        let up = client.take_output();
        if !up.is_empty() && server_error.is_none() {
            server_error = server.handle_input(&up).err();
        }
        let down = server.take_output();
        if !down.is_empty() && client_error.is_none() {
            client_error = client.handle_input(&down).err();
        }
    }
    Outcome {
        established: client.is_established()
            && server.is_established()
            && client_error.is_none()
            && server_error.is_none(),
        client: client_error,
        server: server_error,
    }
}

/// The client refuses `c` in both versions with `alert`, and the reason satisfies `is`.
fn refused(
    c: &Credential,
    make: impl Fn() -> ChainAuthenticator,
    name: Option<&'static str>,
    alert: Alert,
    is: impl Fn(&Rejection) -> bool,
) {
    for version in VERSIONS {
        let a = make();
        let why = a.rejections();
        let got = handshake(
            c,
            version,
            a,
            Setup {
                name,
                ..Setup::default()
            },
        );
        assert!(!got.established, "{version:?}");
        assert_eq!(got.client, Some(Error::Alert(alert)), "{version:?}");
        let r = why.last().expect("a reason");
        assert!(is(&r), "{version:?}: {r:?}");
        assert_eq!(r.alert(), alert);
    }
}

fn accepted(c: &Credential, make: impl Fn() -> ChainAuthenticator, name: Option<&'static str>) {
    for version in VERSIONS {
        let a = make();
        let why = a.rejections();
        let got = handshake(
            c,
            version,
            a,
            Setup {
                name,
                ..Setup::default()
            },
        );
        assert!(
            got.established,
            "{version:?}: {:?} {:?} {:?}",
            got.client,
            got.server,
            why.last()
        );
        assert_eq!(why.last(), None);
    }
}

fn path(reason: Reason, certificate: usize) -> impl Fn(&Rejection) -> bool {
    move |r| matches!(r, Rejection::Path { certificate: c, error } if error.reason == reason && *c == certificate)
}

const NAME: Option<&str> = Some("good.example.test");

#[test]
fn a_good_chain_is_accepted_by_name_and_by_address() {
    let good = chain(&[GOOD, INT]);
    accepted(&good, auth, NAME);
    accepted(&good, auth, Some("GOOD.example.TEST"));
    // A trailing period names the same host (`tls::Config` refuses it, so the check is asked directly).
    let ders: Vec<&[u8]> = good.chain().iter().map(Vec::as_slice).collect();
    auth()
        .check_server(&ders, Some("good.example.test."), &[])
        .unwrap();
    accepted(&good, auth, Some("192.0.2.1"));
    accepted(&good, auth, Some("2001:db8::1"));
    // Extra and unrelated certificates are candidates for a path and nothing more.
    accepted(&chain(&[GOOD, OTHER, NC, INT, ROOT]), auth, NAME);
    // The name the Authenticator was given wins over the connection's.
    accepted(
        &good,
        || auth().expect_name("good.example.test"),
        Some("elsewhere.test"),
    );
}

#[test]
fn an_expired_or_not_yet_valid_chain_is_refused() {
    let alert = Alert::CertificateExpired;
    refused(
        &chain(&[EXPIRED, INT]),
        auth,
        Some("expired"),
        alert,
        path(Reason::Expired, 0),
    );
    refused(
        &chain(&[FUTURE, INT]),
        auth,
        NAME,
        alert,
        path(Reason::NotYetValid, 0),
    );
    // The time is the caller's: the same good chain, asked about after its end.
    let late = || ChainAuthenticator::new(anchors(ROOT), 2_600_000_000);
    refused(&chain(&[GOOD, INT]), late, NAME, alert, |r| {
        r.code() == "expired"
    });
}

#[test]
fn a_wrong_name_or_address_is_refused() {
    let good = chain(&[GOOD, INT]);
    let mismatch = |r: &Rejection| *r == Rejection::Name(hostname::Error::Mismatch);
    for name in [
        "bad.example.test",
        "example.test",
        "192.0.2.2",
        "2001:db8::2",
    ] {
        let name: &'static str = name;
        refused(&good, auth, Some(name), Alert::BadCertificate, mismatch);
    }
}

#[test]
fn a_connection_without_a_name_is_refused_unless_asked_otherwise() {
    let good = chain(&[GOOD, INT]);
    refused(&good, auth, None, Alert::InternalError, |r| {
        *r == Rejection::NoReferenceName
    });
    accepted(&good, || auth().accept_unnamed_server(), None);
    accepted(&good, || auth().expect_name("good.example.test"), None);
}

#[test]
fn a_wildcard_stands_for_one_left_most_label() {
    let w = chain(&[WILDCARD, INT]);
    accepted(&w, auth, NAME);
    let mismatch = |r: &Rejection| *r == Rejection::Name(hostname::Error::Mismatch);
    for name in ["a.b.example.test", "example.test"] {
        let name: &'static str = name;
        refused(&w, auth, Some(name), Alert::BadCertificate, mismatch);
    }
    refused(
        &w,
        || auth().without_wildcards(),
        NAME,
        Alert::BadCertificate,
        mismatch,
    );
}

#[test]
fn a_leaf_not_for_server_authentication_is_refused() {
    let alert = Alert::UnsupportedCertificate;
    for leaf in [CLIENT_EKU, ANY_EKU] {
        refused(
            &chain(&[leaf, INT]),
            auth,
            NAME,
            alert,
            path(Reason::PurposeNotPermitted, 0),
        );
    }
}

#[test]
fn a_name_outside_the_constraints_of_its_issuer_is_refused() {
    refused(
        &chain(&[CONSTRAINED, NC]),
        auth,
        NAME,
        Alert::BadCertificate,
        |r| r.code() == "name_constraint_violation",
    );
    accepted(&chain(&[ALLOWED, NC]), auth, Some("www.allowed.test"));
}

#[test]
fn an_untrusted_or_incomplete_chain_is_refused() {
    let unknown = |r: &Rejection| *r == Rejection::UnknownIssuer;
    let other = || ChainAuthenticator::new(anchors(OTHER), NOW);
    refused(&chain(&[GOOD, INT]), other, NAME, Alert::UnknownCa, unknown);
    // The server leaves out the intermediate.
    refused(&chain(&[GOOD]), auth, NAME, Alert::UnknownCa, unknown);
    // A root in the server's chain is not thereby trusted.
    refused(
        &chain(&[GOOD, INT, ROOT]),
        other,
        NAME,
        Alert::UnknownCa,
        unknown,
    );
    // The leaf itself as an anchor is not a chain.
    let itself = || ChainAuthenticator::new(anchors(GOOD), NOW);
    refused(
        &chain(&[GOOD, INT]),
        itself,
        NAME,
        Alert::UnknownCa,
        unknown,
    );
}

#[test]
fn certificates_signed_with_pss_with_ed25519_and_with_a_hash_as_strong_as_the_curve_validate() {
    for (leaf, root) in [
        (PSS_LEAF, PSS_ROOT),
        (ED_LEAF, ED_ROOT),
        (SHA384_LEAF, SHA384_ROOT),
        (P521_LEAF, P521_ROOT),
    ] {
        let c = chain(&[leaf]);
        accepted(&c, || ChainAuthenticator::new(anchors(root), NOW), NAME);
        // A changed signature (the last octet of the certificate) is refused, so it was verified.
        let mut der = c.chain()[0].clone();
        *der.last_mut().unwrap() ^= 1;
        let a = ChainAuthenticator::new(anchors(root), NOW);
        let r = a
            .check_server(&[&der], NAME, &[])
            .expect_err("a forged signature");
        assert_eq!(r.alert(), Alert::UnknownCa, "{r:?}");
    }
}

/// `TlskitVerifier` is strict: a certificate signed with SHA-1, or with a hash weaker than the signing key's curve
/// (ECDSA with SHA-256 under a P-384 key), does not validate (`ROADMAP.md` D43).
#[test]
fn certificates_signed_with_sha1_or_a_hash_weaker_than_the_curve_are_refused() {
    for (leaf, root) in [(SHA1_LEAF, SHA1_ROOT), (P384_LEAF, P384_ROOT)] {
        refused(
            &chain(&[leaf]),
            || ChainAuthenticator::new(anchors(root), NOW),
            NAME,
            Alert::UnsupportedCertificate,
            path(Reason::SignatureUnsupported, 0),
        );
    }
}

/// The weak-hash rule is the caller's policy: allowing it admits the P-384 chain signed with SHA-256, still verifies
/// that signature, and admits no SHA-1.
#[test]
fn a_caller_may_admit_a_weak_ecdsa_hash_without_admitting_sha1() {
    let relaxed = TlskitVerifier::new().with_allow_weak_ecdsa_hash(true);
    let make = || ChainAuthenticator::new(anchors(P384_ROOT), NOW).with_verifier(relaxed);
    let c = chain(&[P384_LEAF]);
    accepted(&c, make, NAME);
    let mut der = c.chain()[0].clone();
    *der.last_mut().unwrap() ^= 1;
    let r = make()
        .check_server(&[&der], NAME, &[])
        .expect_err("a forged signature");
    assert_eq!(r.alert(), Alert::UnknownCa, "{r:?}");
    refused(
        &chain(&[SHA1_LEAF]),
        || ChainAuthenticator::new(anchors(SHA1_ROOT), NOW).with_verifier(relaxed),
        NAME,
        Alert::UnsupportedCertificate,
        path(Reason::SignatureUnsupported, 0),
    );
}

#[test]
fn the_handshake_signature_is_checked_under_the_leaf_key() {
    use tlskit::auth::{Authenticator, ProtocolVersion as V, ServerAuth, SignatureScheme};
    use tlskit::p256;
    use tlskit::signer::EcdsaSigner;
    let c = chain(&[GOOD, INT]);
    let content = b"what the signature covers";
    let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let right = EcdsaSigner::p256(match tlskit_pki::key::from_pem(LEAF_KEY).unwrap() {
        tlskit_pki::key::PrivateKey::P256(k) => k,
        other => panic!("{other:?}"),
    });
    let wrong = EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x43; 32]).unwrap());
    let mut a = auth();
    for (mut signer, want) in [
        (right, "Accept(Proof(verified))"),
        (wrong, "Reject(DecryptError)"),
    ] {
        let signature = signer.sign_with(scheme, content).unwrap();
        let got = a.authenticate_server(&{
            let mut value = ServerAuth::new(
                V::Tls13,
                c.chain().iter().map(Vec::as_slice).collect(),
                scheme,
                content,
                &signature,
            );
            value.server_name = NAME;
            value
        });
        assert_eq!(format!("{got:?}"), want);
    }
}

#[test]
fn a_stapled_response_that_does_not_say_good_is_refused() {
    let good = chain(&[GOOD, INT]);
    for version in VERSIONS {
        for (name, staple, ok) in [
            ("good", OCSP_GOOD, true),
            ("revoked", OCSP_REVOKED, false),
            ("unknown", OCSP_UNKNOWN, false),
            ("forged", OCSP_FORGED, false),
            ("not a response", &b"\x30\x03\x0a\x01\x00"[..], false),
        ] {
            let a = auth();
            let why = a.rejections();
            let got = handshake(
                &good,
                version,
                a,
                Setup {
                    name: NAME,
                    staple: Some(staple),
                    ..Setup::default()
                },
            );
            assert_eq!(got.established, ok, "{version:?} {name}: {:?}", why.last());
            if !ok {
                assert_eq!(
                    got.client,
                    Some(Error::Alert(Alert::BadCertificateStatusResponse)),
                    "{version:?} {name}"
                );
                assert!(matches!(
                    why.last(),
                    Some(Rejection::StapledStatus { certificate: 0, .. })
                ));
            }
        }
    }
}

/// A response is judged at the caller's time: before its `thisUpdate` and after its `nextUpdate` it is refused, and
/// a good one is reported.
#[test]
fn a_stapled_response_is_current_at_the_callers_time() {
    let c = chain(&[GOOD, INT]);
    let ders: Vec<&[u8]> = c.chain().iter().map(Vec::as_slice).collect();
    let check = |time, stapled: &[(usize, &[u8])]| {
        ChainAuthenticator::new(anchors(ROOT), time).check_server(&ders, NAME, stapled)
    };
    assert!(check(NOW, &[(0, OCSP_GOOD)]).unwrap().leaf_status_stapled);
    assert!(!check(NOW, &[]).unwrap().leaf_status_stapled);
    for time in [1_700_000_000, 2_450_000_000] {
        assert!(matches!(
            check(time, &[(0, OCSP_GOOD)]),
            Err(Rejection::StapledStatus { .. })
        ));
    }
}

/// The server's side: the client's chain must reach the server's anchors and be for client authentication.
#[test]
fn a_server_validates_the_clients_chain() {
    let server = chain(&[GOOD, INT]);
    for version in VERSIONS {
        for (name, client, judge_root, alert) in [
            ("good", [CLIENT_EKU, INT].concat(), ROOT, None),
            (
                "expired",
                [EXPIRED, INT].concat(),
                ROOT,
                Some(Alert::CertificateExpired),
            ),
            (
                "server purpose",
                [GOOD, INT].concat(),
                ROOT,
                Some(Alert::UnsupportedCertificate),
            ),
            (
                "untrusted",
                [CLIENT_EKU, INT].concat(),
                OTHER,
                Some(Alert::UnknownCa),
            ),
        ] {
            let judge = ChainAuthenticator::new(anchors(judge_root), NOW);
            let why = judge.rejections();
            let client: &'static str = Box::leak(client.into_boxed_str());
            let got = handshake(
                &server,
                version,
                auth(),
                Setup {
                    name: NAME,
                    client_chain: Some(client),
                    client_judge: Some(judge),
                    ..Setup::default()
                },
            );
            match alert {
                None => assert!(got.established, "{version:?} {name}: {:?}", why.last()),
                Some(a) => {
                    assert!(!got.established, "{version:?} {name}");
                    // The alert the server sent, as the client received it.
                    assert_eq!(got.client, Some(Error::Alert(a)), "{version:?} {name}");
                    assert!(got.server.is_some(), "{version:?} {name}");
                    assert_eq!(why.last().map(|r| r.alert()), Some(a));
                }
            }
        }
    }
}

#[test]
fn anchors_are_read_strictly_and_never_empty() {
    assert!(TrustAnchors::from_der(Vec::new()).is_err());
    assert!(TrustAnchors::from_der([vec![0x30, 0x00]]).is_err());
    assert!(TrustAnchors::from_pem("").is_err());
    assert!(TrustAnchors::from_pem(LEAF_KEY).is_err());
    let two = TrustAnchors::from_pem(&format!("text\n{ROOT}{OTHER}")).unwrap();
    assert_eq!(two.certificates().count(), 2);
    assert_eq!(format!("{two:?}"), "TrustAnchors(2 certificates)");
}
