//! What the examples share: a key made at start, and the client's trust in exactly that key.
//!
//! A real caller parses the certificate (a chain validator, or the pins of `tlskit-pki`). Here both ends are in one
//! process, so the client is simply handed the server's certificate octets and public key, and accepts nothing else:
//! the same octets, and a handshake signature that the matching private key made.

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::hash::Hash;
use tlskit::sha2::Sha256;
use tlskit::signer::EcdsaSigner;
use tlskit::{ecdsa, p256};

/// Stands for a certificate: the engines carry it as opaque octets.
pub const CERTIFICATE: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x00];

/// A new P-256 key from the operating system: the signer for the server, the public key for the client.
pub fn server_key() -> (EcdsaSigner, Pinned) {
    let mut octets = [0; 32];
    tlskit_io::os::fill_random(&mut octets).expect("the operating system's randomness");
    let key = p256::SecretKey::from_random_octets(&octets).expect("a scalar in range");
    let pinned = Pinned(key.public_key());
    (EcdsaSigner::p256(key), pinned)
}

/// Accepts the one server that holds the key.
pub struct Pinned(p256::PublicKey);

impl Authenticator for Pinned {
    fn authenticate_server(&mut self, server: &ServerAuth<'_>) -> Verdict {
        let digest = Sha256::digest(server.signed_content);
        if server.certificates.first().map(AsRef::as_ref) != Some(CERTIFICATE) {
            Verdict::Reject(Alert::BadCertificate)
        } else if server.scheme.0 == 0x0403
            && ecdsa::p256::verify_der(&self.0, digest.as_bytes(), server.signature).is_ok()
        {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}
