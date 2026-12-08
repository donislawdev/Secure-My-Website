//! TLS for the audited GET. Certificate decisions belong to the platform verifier.
use crate::{AuditError, certificate::parse_leaf};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use rustls_platform_verifier::Verifier;
use std::{error, io, sync::Arc, time::Duration};

/// The cryptography of every TLS connection the program makes: rustls with *ring*.
///
/// rustls deprecates its *ring* provider because *ring* has no post-quantum key
/// exchange. The other provider rustls ships is a native dependency of its own,
/// with its own build and licence to review, so the program keeps *ring* and asks
/// for it here and nowhere else. The connections still offer every classical key
/// exchange rustls has.
#[expect(
    deprecated,
    reason = "rustls deprecates the ring provider, which the program keeps on purpose"
)]
pub(crate) fn crypto_provider() -> CryptoProvider {
    ring::default_provider()
}

pub(super) fn config() -> Result<ClientConfig, AuditError> {
    config_with_verifier(Verifier::new)
}

pub(super) fn config_with_verifier(
    verifier: impl FnOnce(Arc<CryptoProvider>) -> Result<Verifier, Error>,
) -> Result<ClientConfig, AuditError> {
    let provider = Arc::new(crypto_provider());
    let verifier = verifier(provider.clone()).map_err(|_| AuditError::TlsSetup)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AuditError::TlsSetup)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AuditVerifier(verifier)))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

#[derive(Debug)]
struct AuditVerifier(Verifier);

impl ServerCertVerifier for AuditVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.0
            .verify_server_cert(leaf, intermediates, name, ocsp, now)
            .map_err(|error| clarify_validity(error, leaf, now))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.0.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.0.root_hint_subjects()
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
