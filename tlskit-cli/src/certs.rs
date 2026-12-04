//! The CLI's one interface to certificate and key handling, over `tlskit-der`: DISPLAY ONLY summaries and
//! fingerprints, the leaf key for the handshake-signature check, and PEM loading for `listen`. Nothing here decides
//! whether a certificate is trustworthy.

use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::sigverify;
use tlskit_der::{key, pem, spki, summary};

use crate::names::hex;

/// What can be shown of one certificate. Every field is for display; a malformed certificate still has its
/// fingerprint.
#[derive(Clone, Debug)]
pub struct CertDisplay {
    /// SHA-256 of the whole encoding.
    pub sha256: [u8; 32],
    /// SHA-256 of the `subjectPublicKeyInfo`, when it could be found.
    pub spki_sha256: Option<[u8; 32]>,
    /// The summary, or `None` when the certificate did not parse.
    pub summary: Option<summary::Summary>,
    /// Why the summary is missing.
    pub error: Option<String>,
}

/// Describes a DER certificate; never fails.
#[must_use]
pub fn describe(der: &[u8]) -> CertDisplay {
    let sha256 = spki::fingerprint_sha256(der);
    let spki_sha256 = spki::spki_fingerprint_of_certificate(der).ok();
    match summary::summarize(der) {
        Ok(s) => CertDisplay {
            sha256,
            spki_sha256,
            summary: Some(s),
            error: None,
        },
        Err(e) => CertDisplay {
            sha256,
            spki_sha256,
            summary: None,
            error: Some(e.to_string()),
        },
    }
}

impl CertDisplay {
    /// `subject`, or a placeholder.
    #[must_use]
    pub fn subject(&self) -> String {
        self.summary
            .as_ref()
            .map_or_else(|| "(unparsed)".to_owned(), |s| s.subject.clone())
    }

    /// The human lines (indented by two spaces) for a certificate, DISPLAY ONLY.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut v = Vec::new();
        match &self.summary {
            Some(s) => {
                v.push(format!("subject:  {}", s.subject));
                v.push(format!("issuer:   {}", s.issuer));
                v.push(format!(
                    "validity: {} to {} (display only; not checked)",
                    s.not_before, s.not_after
                ));
                v.push(format!("key:      {}", s.public_key));
                v.push(format!("sig alg:  {}", s.signature_algorithm));
                v.push(format!("serial:   {}", s.serial_hex));
                if !s.san.is_empty() {
                    let names: Vec<String> = s
                        .san
                        .iter()
                        .map(|e| match e {
                            summary::SanEntry::Dns(d) => d.clone(),
                            summary::SanEntry::Ip(i) => i.to_string(),
                        })
                        .collect();
                    v.push(format!("names:    {}", names.join(", ")));
                }
                for w in &s.warnings {
                    v.push(format!("note:     {w}"));
                }
            }
            None => v.push(format!(
                "(not parsed: {})",
                self.error.as_deref().unwrap_or("unknown")
            )),
        }
        v.push(format!("sha256:   {}", spki::colon_hex(&self.sha256)));
        if let Some(p) = &self.spki_sha256 {
            v.push(format!("spki:     {}", spki::colon_hex(p)));
        }
        v
    }

    /// The `--pin` text that pins this certificate.
    #[must_use]
    pub fn pin(&self) -> String {
        format!("sha256:{}", hex(&self.sha256))
    }
}

/// The outcome of checking the handshake signature against the leaf certificate's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeafCheck {
    /// The signature verifies under the leaf's key.
    Verified,
    /// The leaf's key could not be read (an opaque or unsupported certificate): nothing was checked.
    KeyUnavailable(String),
    /// The key was read and the signature did not verify (or the scheme is not allowed): the alert to send.
    Failed(tlskit::Alert),
}

/// Verifies `signature` over `content` under the leaf's public key through `tlskit::sigverify`.
#[must_use]
pub fn verify_leaf(
    leaf: &[u8],
    scheme: SignatureScheme,
    content: &[u8],
    signature: &[u8],
    version: ProtocolVersion,
) -> LeafCheck {
    let public = match spki::spki_of_certificate(leaf).and_then(spki::public_key) {
        Ok(p) => p,
        Err(e) => return LeafCheck::KeyUnavailable(e.to_string()),
    };
    // The strict policy refuses a hash weaker than the curve in TLS 1.2 (SHA-256 on a P-384 key), which OpenSSL
    // servers choose with a P-384 certificate. The CLI admits that pairing (the key and the signature still have to
    // verify) but never a SHA-1 scheme, which `Policy::allow_legacy` would also admit.
    let policy = sigverify::Policy {
        allow_legacy: version == ProtocolVersion::Tls12 && !matches!(scheme.0, 0x0201 | 0x0203),
    };
    match sigverify::verify_with_policy(
        scheme,
        &public.material(),
        content,
        signature,
        version,
        policy,
    ) {
        Ok(()) => LeafCheck::Verified,
        Err(tlskit::Error::Alert(a)) => LeafCheck::Failed(a),
        Err(_) => LeafCheck::Failed(tlskit::Alert::IllegalParameter),
    }
}

/// The certificates of a file given to `cert`: PEM text (every `CERTIFICATE` block) or one DER certificate.
///
/// # Errors
///
/// The text is PEM but malformed or holds no certificate.
pub fn certificates_from_bytes(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let looks_pem = data.windows(11).take(4096).any(|w| w == b"-----BEGIN ");
    if !looks_pem {
        return Ok(vec![data.to_vec()]);
    }
    let text = std::str::from_utf8(data).map_err(|_| "the PEM text is not UTF-8".to_owned())?;
    let blocks = pem::decode_all(text).map_err(|e| e.to_string())?;
    let certs: Vec<Vec<u8>> = blocks
        .into_iter()
        .filter(|b| b.label == "CERTIFICATE")
        .map(|b| b.der.clone())
        .collect();
    if certs.is_empty() {
        return Err("no CERTIFICATE block in the PEM text".to_owned());
    }
    Ok(certs)
}

/// A private key and its text origin, loaded for a listener.
///
/// # Errors
///
/// The text holds no usable, unencrypted key.
pub fn load_private_key(pem_text: &str) -> Result<key::PrivateKey, String> {
    key::from_pem(pem_text).map_err(|e| e.to_string())
}

/// The certificate chain of a PEM file, leaf first, as DER.
///
/// # Errors
///
/// The text is not PEM or holds no certificate.
pub fn load_chain(pem_text: &str) -> Result<Vec<Vec<u8>>, String> {
    certificates_from_bytes(pem_text.as_bytes())
}
