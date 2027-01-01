//! What the examples share: a key made at start, and the client's trust in exactly that key.
//!
//! A real caller parses the certificate (a chain validator, or the pins of `tlskit-pki`). Here both ends are in one
//! process, so the client is simply handed the server's certificate octets and public key, and accepts nothing else:
//! the same octets, and a handshake signature that the matching private key made.

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::p256;
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, PublicKeyMaterial};

/// A new P-256 key from the operating system: the signer and the certificate for the server, the pin for the client.
// Each example uses one of the two.
#[allow(dead_code)]
pub fn server_key() -> (EcdsaSigner, Vec<u8>, Pinned) {
    let (octets, certificate, pinned) = server_identity();
    (signer(&octets), certificate, pinned)
}

/// The signer of a key made by [`server_identity`].
pub fn signer(octets: &[u8; 32]) -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_random_octets(octets).expect("a scalar in range"))
}

/// As [`server_key`], with the key's octets, for a server that makes a signer per connection.
pub fn server_identity() -> ([u8; 32], Vec<u8>, Pinned) {
    let mut octets = [0; 32];
    tlskit_io::os::fill_random(&mut octets).expect("the operating system's randomness");
    let key = p256::SecretKey::from_random_octets(&octets).expect("a scalar in range");
    let public_key = key.public_key().to_sec1_uncompressed();
    // Stands for a certificate: the engines carry it as opaque octets, and it holds the public key.
    let certificate = public_key.to_vec();
    let pinned = Pinned {
        certificate: certificate.clone(),
        public_key,
    };
    (octets, certificate, pinned)
}

/// Accepts the one server that holds the key.
pub struct Pinned {
    certificate: Vec<u8>,
    public_key: [u8; 65],
}

impl Authenticator for Pinned {
    fn authenticate_server(&mut self, server: &ServerAuth<'_>) -> Verdict {
        if server.certificates.first().copied() != Some(&self.certificate[..]) {
            return Verdict::Reject(Alert::BadCertificate);
        }
        match sigverify::verify(
            server.scheme,
            &PublicKeyMaterial::Ec(&self.public_key),
            server.signed_content,
            server.signature,
            server.version,
        ) {
            Ok(proof) => Verdict::Accept(proof),
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}
