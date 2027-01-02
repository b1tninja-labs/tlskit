//! The refusals of `tlskit_pki::ocsp` and the choice of `tlskit_pki::issuer`. Responses that verify are
//! `tlskit-cli/tests/detail.rs` (`a_stapled_ocsp_response_is_decoded_and_its_signature_and_binding_are_checked`).

use tlskit_pki::issuer::{IssuerSource, issuer_of, serial_number};
use tlskit_pki::{ocsp, pem};

fn certificate(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}.crt.pem", env!("CARGO_MANIFEST_DIR"));
    pem::parse_one(&std::fs::read_to_string(path).unwrap())
        .unwrap()
        .data
        .clone()
}

#[test]
fn an_error_status_and_junk_are_not_decoded_and_judge_nothing() {
    let try_later = [0x30, 0x03, 0x0a, 0x01, 0x03];
    assert_eq!(
        ocsp::decode(&try_later),
        Err("the responder answered tryLater")
    );
    for bad in [&b""[..], b"junk", &[0x30, 0x03, 0x0a, 0x01, 0x00]] {
        assert!(ocsp::decode(bad).is_err(), "{bad:?}");
    }
    let leaf = certificate("p256");
    let j = ocsp::judge(&try_later, &leaf, &[], None, 0);
    assert!(!j.signature_verified && !j.binding_verified && j.status.is_none());
    assert_eq!(j.issuer, None);
    // With an issuer at hand the response itself is read, and still gives nothing.
    let next = Some(leaf.as_slice());
    for bad in [&try_later[..], b"junk"] {
        let j = ocsp::judge(bad, &leaf, &[], next, 0);
        assert_eq!(j.issuer, Some(IssuerSource::Chain));
        assert!(!j.signature_verified && !j.binding_verified, "{bad:?}");
        assert!(j.status.is_none() && j.reason.is_some(), "{bad:?}");
    }
}

#[test]
fn the_issuer_is_taken_by_name_and_signature() {
    // A self-signed certificate is its own issuer.
    let own = certificate("p256");
    let next = Some(own.as_slice());
    assert_eq!(
        issuer_of(&own, &[], next, true),
        Some((IssuerSource::Chain, own.as_slice()))
    );
    // The caller's certificates replace the chain's, and one of another name is not taken.
    let other = [certificate("p384")];
    assert_eq!(issuer_of(&own, &other, next, false), None);
    // Of the right name and not signed by that key: taken only when a signature is not asked for.
    let mut unsigned = own.clone();
    *unsigned.last_mut().unwrap() ^= 1;
    assert_eq!(issuer_of(&unsigned, &[], next, true), None);
    assert_eq!(
        issuer_of(&unsigned, &[], next, false),
        Some((IssuerSource::Chain, own.as_slice()))
    );
    assert_eq!(serial_number(b"junk"), None);
    assert!(serial_number(&own).is_some());
}
