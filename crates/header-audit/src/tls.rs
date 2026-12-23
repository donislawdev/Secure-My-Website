//! TLS for the audited GET. Certificate decisions belong to the platform verifier.
use crate::{AuditError, certificate::parse_leaf};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, OtherError,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use rustls_platform_verifier::Verifier;
use std::{
    error, fmt, io,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use x509_parser::oid_registry::OID_CT_LIST_SCT;

/// The cryptography of every TLS connection the program makes: rustls with AWS-LC.
///
/// The HTTPS client, the HTTP/3 check and the test servers all ask for it here, so
/// they cannot drift apart. AWS-LC offers the post-quantum hybrid key exchange
/// X25519MLKEM768 first, as current browsers do, and still sends a classical X25519
/// share, so a server without ML-KEM needs no extra round trip.
pub(crate) fn crypto_provider() -> CryptoProvider {
    aws_lc_rs::default_provider()
}

pub(super) fn config() -> Result<ClientConfig, AuditError> {
    config_noting(&IncompleteChains::default())
}

/// [`config`] whose connections note in `chains` what the servers left out.
pub(super) fn config_noting(chains: &IncompleteChains) -> Result<ClientConfig, AuditError> {
    config_with_verifier(Verifier::new, chains)
}

pub(super) fn config_with_verifier(
    verifier: impl FnOnce(Arc<CryptoProvider>) -> Result<Verifier, Error>,
    chains: &IncompleteChains,
) -> Result<ClientConfig, AuditError> {
    let provider = Arc::new(crypto_provider());
    let verifier = verifier(provider.clone()).map_err(|_| AuditError::TlsSetup)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AuditError::TlsSetup)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AuditVerifier {
            platform: verifier,
            chains: chains.clone(),
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// The certificates of the servers that did not send the one that signed theirs. Windows
/// and macOS can download it, so their verifier accepts what other programs refuse.
#[derive(Clone, Debug, Default)]
pub(crate) struct IncompleteChains(Arc<Mutex<Vec<Vec<u8>>>>);

impl IncompleteChains {
    fn note(&self, leaf: &[u8]) {
        let mut noted = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        noted.push(leaf.to_vec());
    }

    /// Whether the server that sent `leaf` left out the certificate that signed it.
    pub(crate) fn hold(&self, leaf: &[u8]) -> bool {
        let noted = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        noted.iter().any(|known| known == leaf)
    }
}

/// Whether the certificate that signed `leaf` is missing from what the server sent.
///
/// A public authority never signs a site with a root that devices hold, so without the
/// certificate in between nobody can connect the two. A private one may do that. Only
/// certificates of public authorities carry a list of logs (RFC 6962, section 3.3).
fn misses_its_issuer(leaf: &CertificateDer<'_>, sent: &[CertificateDer<'_>]) -> bool {
    let Some(leaf) = parse_leaf(leaf.as_ref()) else {
        return false;
    };
    let public = leaf.extensions().iter().any(|e| e.oid == OID_CT_LIST_SCT);
    // One that cannot be read could be the one.
    public
        && sent.iter().all(|other| {
            parse_leaf(other.as_ref())
                .is_some_and(|other| other.subject().as_raw() != leaf.issuer().as_raw())
        })
}

/// Why no trusted authority was found, when the server is the one at fault.
#[derive(Debug)]
struct MissingIssuer;

impl fmt::Display for MissingIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server did not send the certificate that signed its own")
    }
}

impl error::Error for MissingIssuer {}

#[derive(Debug)]
struct AuditVerifier {
    platform: Verifier,
    chains: IncompleteChains,
}

impl ServerCertVerifier for AuditVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let incomplete = misses_its_issuer(leaf, intermediates);
        if incomplete {
            self.chains.note(leaf.as_ref());
        }
        self.platform
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
            .map_err(|error| match error {
                Error::InvalidCertificate(CertificateError::UnknownIssuer) if incomplete => {
                    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                        MissingIssuer,
                    ))))
                }
                error => clarify_validity(error, leaf, now),
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.platform
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.platform
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.platform.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.platform.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.platform.root_hint_subjects()
    }
}

// Some platforms use one error for either validity boundary, or give no typed
// reason. Only refine a rejection, using the leaf and time from that handshake.
fn clarify_validity(error: Error, leaf: &CertificateDer<'_>, now: UnixTime) -> Error {
    if !matches!(
        error,
        Error::InvalidCertificate(CertificateError::Expired | CertificateError::Other(_))
    ) {
        return error;
    }
    let Some(cert) = parse_leaf(leaf.as_ref()) else {
        return error;
    };
    let unix_time = |timestamp: i64| {
        u64::try_from(timestamp)
            .ok()
            .map(|s| UnixTime::since_unix_epoch(Duration::from_secs(s)))
    };
    let validity = cert.validity();
    if let Some(end) = unix_time(validity.not_after.timestamp())
        && now > end
    {
        Error::InvalidCertificate(CertificateError::ExpiredContext {
            time: now,
            not_after: end,
        })
    } else if let Some(start) = unix_time(validity.not_before.timestamp())
        && now < start
    {
        Error::InvalidCertificate(CertificateError::NotValidYetContext {
            time: now,
            not_before: start,
        })
    } else {
        error
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsFailure {
    Expired,
    NotYetValid,
    ValidityPeriod,
    Hostname,
    UnknownIssuer,
    IncompleteChain,
    Revoked,
    CertificateRejected,
    Handshake,
}

impl TlsFailure {
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::Expired => "error.tlsExpired",
            Self::NotYetValid => "error.tlsNotYetValid",
            Self::ValidityPeriod => "error.tlsValidityPeriod",
            Self::Hostname => "error.tlsHostname",
            Self::UnknownIssuer => "error.tlsUnknownIssuer",
            Self::IncompleteChain => "error.tlsIncompleteChain",
            Self::Revoked => "error.tlsRevoked",
            Self::CertificateRejected => "error.tlsCertificateRejected",
            Self::Handshake => "error.tlsHandshake",
        }
    }

    fn from_error(error: &Error) -> Self {
        use CertificateError as Cert;
        match error {
            Error::InvalidCertificate(reason) => match reason {
                Cert::ExpiredContext { .. } => Self::Expired,
                Cert::Expired => Self::ValidityPeriod,
                Cert::NotValidYet | Cert::NotValidYetContext { .. } => Self::NotYetValid,
                Cert::NotValidForName | Cert::NotValidForNameContext { .. } => Self::Hostname,
                Cert::UnknownIssuer => Self::UnknownIssuer,
                Cert::Other(OtherError(reason)) if reason.is::<MissingIssuer>() => {
                    Self::IncompleteChain
                }
                Cert::Revoked => Self::Revoked,
                _ => Self::CertificateRejected,
            },
            _ => Self::Handshake,
        }
    }
}

pub(super) fn failure(error: &(dyn error::Error + 'static)) -> Option<TlsFailure> {
    let mut cause = Some(error);
    while let Some(err) = cause {
        if let Some(tls) = err.downcast_ref::<Error>() {
            return Some(TlsFailure::from_error(tls));
        }
        // io::Error::source() skips the boxed error itself.
        cause = match err.downcast_ref::<io::Error>().and_then(io::Error::get_ref) {
            Some(inner) => Some(inner),
            None => err.source(),
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, CustomExtension, DnType, Issuer, KeyPair};

    /// A certificate authority by its name.
    fn authority(name: &str) -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        let own = params.self_signed(&key).unwrap().der().clone();
        (own, Issuer::new(params, key))
    }

    #[test]
    fn a_public_certificate_needs_the_one_that_signed_it() {
        let (signer, issuer) = authority("Signer");
        let (other, _) = authority("Other");
        let leaf = |logs: bool| {
            let mut params = CertificateParams::new(vec!["shop.test".into()]).unwrap();
            if logs {
                let list = [1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];
                // An empty list of logs in an octet string.
                let list = CustomExtension::from_oid_content(&list, vec![4, 2, 0, 0]);
                params.custom_extensions.push(list);
            }
            let key = KeyPair::generate().unwrap();
            params.signed_by(&key, &issuer).unwrap().der().clone()
        };
        let (public, private) = (leaf(true), leaf(false));
        let unreadable = CertificateDer::from(vec![1, 2, 3]);
        for (leaf, sent, expected) in [
            (&public, vec![], true),
            (&public, vec![other.clone()], true),
            // Some servers send their own certificate twice and nothing else.
            (&public, vec![public.clone()], true),
            (&public, vec![signer.clone()], false),
            (&public, vec![other, signer], false),
            (&public, vec![unreadable.clone()], false),
            (&private, vec![], false),
            (&unreadable, vec![], false),
        ] {
            assert_eq!(misses_its_issuer(leaf, &sent), expected);
        }
        let chains = IncompleteChains::default();
        chains.clone().note(&public);
        assert!(chains.hold(&public) && !chains.hold(&private));
        let missing = OtherError(Arc::new(MissingIssuer));
        let error = Error::InvalidCertificate(CertificateError::Other(missing));
        assert_eq!(failure(&error), Some(TlsFailure::IncompleteChain));
    }

    #[test]
    fn classify_only_typed_local_verification_errors() {
        for (cause, expected) in [
            (CertificateError::Revoked, TlsFailure::Revoked),
            (CertificateError::UnknownIssuer, TlsFailure::UnknownIssuer),
            (
                CertificateError::BadSignature,
                TlsFailure::CertificateRejected,
            ),
            (CertificateError::Expired, TlsFailure::ValidityPeriod),
        ] {
            assert_eq!(
                failure(&io::Error::other(Error::InvalidCertificate(cause))),
                Some(expected)
            );
        }
        assert_eq!(
            failure(&Error::AlertReceived(
                rustls::AlertDescription::CertificateExpired
            )),
            Some(TlsFailure::Handshake)
        );
        assert_eq!(failure(&io::Error::other("certificate expired")), None);
    }
}
