//! Which certificate is the issuer of another, for [`crate::ct`] and [`crate::ocsp`]. It is a choice of the key to
//! check something under, **never a statement that the issuer is trusted**.

use certpath::{CertView, Inputs, SignatureRequest, SignatureVerifier, Verdict, WorkingKey, names};

use crate::verifier::TlskitVerifier;

/// Where the certificate used as the issuer came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerSource {
    /// The caller named it.
    Caller,
    /// It is the certificate that follows in the chain the peer sent.
    Chain,
}

pub(crate) fn read(der: &[u8]) -> Option<CertView<'_>> {
    CertView::read(der, &Inputs::new(0).read_policy).ok()
}

/// The serial number of a certificate, the contents octets of the INTEGER; `None` when it cannot be read.
#[must_use]
pub fn serial_number(certificate: &[u8]) -> Option<Vec<u8>> {
    read(certificate).map(|c| c.serial_number().to_vec())
}

/// Whether `issuer`'s key verifies the signature of `certificate`, with the strict verifier.
fn signed(certificate: &CertView<'_>, issuer: &CertView<'_>) -> bool {
    let key = WorkingKey::from_spki(issuer.spki());
    certificate.signature().is_some_and(|signature| {
        TlskitVerifier::new().verify(&SignatureRequest {
            key: &key,
            signature_algorithm: certificate.signature_algorithm(),
            signed: certificate.tbs_der(),
            signature,
        }) == Verdict::Accepted
    })
}

/// The issuer of `certificate`: among the certificates the caller named when there are any (and then only among
/// those), else the next one of the chain. Its subject must be the issuer name of `certificate`; one whose key signed
/// `certificate` is preferred, and with `must_have_signed` nothing else is taken.
///
/// `named` is what the caller names for this certificate, `next` the certificate after it in the chain.
#[must_use]
pub fn issuer_of<'a>(
    certificate: &[u8],
    named: &'a [Vec<u8>],
    next: Option<&'a [u8]>,
    must_have_signed: bool,
) -> Option<(IssuerSource, &'a [u8])> {
    let target = read(certificate)?;
    let candidates: Vec<(IssuerSource, &'a [u8])> = if named.is_empty() {
        next.into_iter().map(|c| (IssuerSource::Chain, c)).collect()
    } else {
        named
            .iter()
            .map(|c| (IssuerSource::Caller, c.as_slice()))
            .collect()
    };
    let mut by_name = None;
    for (source, der) in candidates {
        let Some(issuer) = read(der) else { continue };
        if !names::dn_matches(target.issuer(), issuer.subject()).unwrap_or(false) {
            continue;
        }
        if signed(&target, &issuer) {
            return Some((source, der));
        }
        by_name = by_name.or(Some((source, der)));
    }
    if must_have_signed { None } else { by_name }
}
