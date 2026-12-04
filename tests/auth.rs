//! The `Authenticator` boundary: what the engine hands over and what a verdict looks like.

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};

type Seen = (Vec<Vec<u8>>, u16, Vec<u8>, Vec<u8>, Option<String>);

struct Recorder {
    seen: Vec<Seen>,
    answer: Verdict,
}

impl Authenticator for Recorder {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.seen.push((
            a.certificates.iter().map(|c| c.to_vec()).collect(),
            a.scheme.0,
            a.signed_content.to_vec(),
            a.signature.to_vec(),
            a.server_name.map(str::to_owned),
        ));
        self.answer
    }
}

#[test]
fn authenticator_receives_chain_and_signed_data() {
    let mut rec = Recorder {
        seen: Vec::new(),
        answer: Verdict::Accept,
    };
    let (leaf, ca) = ([0x30u8, 0x01, 0xaa], [0x30u8, 0x01, 0xbb]);
    let auth = ServerAuth {
        server_name: Some("example.test"),
        certificates: vec![&leaf[..], &ca[..]],
        scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        signed_content: b"content",
        signature: b"sig",
    };
    let dynamic: &mut dyn Authenticator = &mut rec;
    assert_eq!(dynamic.authenticate_server(&auth), Verdict::Accept);
    assert_eq!(rec.seen.len(), 1);
    let (chain, scheme, content, sig, name) = &rec.seen[0];
    assert_eq!(chain, &[leaf.to_vec(), ca.to_vec()]);
    assert_eq!(*scheme, 0x0403);
    assert_eq!(content, b"content");
    assert_eq!(sig, b"sig");
    assert_eq!(name.as_deref(), Some("example.test"));
}

#[test]
#[ignore = "not implemented: rejection aborts with the right alert"]
fn rejection_aborts_with_the_right_alert() {
    let _ = Verdict::Reject(Alert::BadCertificate);
}
