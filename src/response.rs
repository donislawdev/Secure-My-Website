//! Closed response header input with explicit producer-supplied context.
//!
//! These facts are claims from a trusted adapter. They do not authenticate a
//! protocol message, verify TLS, or correlate browser events by themselves.

use crate::headers::HeaderBlock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditScope {
    Included,
    Excluded,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextAgreement {
    Confirmed,
    Unknown,
    Conflicting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseSection {
    MainHead,
    Informational,
    ProtocolSwitch,
    Trailers,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseView {
    NetworkMessage,
    BrowserEffective,
    BrowserGenerated,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseOrigin {
    /// Resource response fields not replaced by the auditing tool.
    ResourceServer,
    Proxy,
    ToolModified,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportSecurity {
    /// Verification applies to the relevant host and transport leg.
    VerifiedTls,
    Cleartext,
    UnverifiedTls,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKind {
    DomainName,
    IpLiteral,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderRepresentation {
    /// Separate occurrences and relevant value bytes were preserved.
    Preserved,
    Transformed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderOrder {
    /// Same-name occurrences retain their source order.
    Preserved,
    Unknown,
}

/// A value-only snapshot, not a complete observation identity or wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseContext {
    pub scope: AuditScope,
    pub correlation: ContextAgreement,
    pub section: ResponseSection,
    pub status: Option<u16>,
    pub view: ResponseView,
    pub origin: ResponseOrigin,
    pub transport: TransportSecurity,
    pub host: HostKind,
    pub representation: HeaderRepresentation,
    pub order: HeaderOrder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseValidationError {
    InvalidStatus,
    SectionStatusConflict,
}

/// Borrowed raw input. Closing a snapshot does not prove complete capture.
pub struct ResponseHeaderObservation<'a> {
    headers: HeaderBlock<'a>,
    context: ResponseContext,
}

impl<'a> ResponseHeaderObservation<'a> {
    /// Rejects known contradictions without inventing missing metadata.
    pub fn try_new(
        headers: HeaderBlock<'a>,
        context: ResponseContext,
    ) -> Result<Self, ResponseValidationError> {
        if let Some(status) = context.status {
            if !(100..=599).contains(&status) {
                return Err(ResponseValidationError::InvalidStatus);
            }
            let consistent = match context.section {
                ResponseSection::MainHead | ResponseSection::Trailers => status >= 200,
                ResponseSection::Informational => status < 200 && status != 101,
                ResponseSection::ProtocolSwitch => status == 101,
                ResponseSection::Unknown => true,
            };
            if !consistent {
                return Err(ResponseValidationError::SectionStatusConflict);
            }
        }
        Ok(Self { headers, context })
    }

    pub const fn context(&self) -> ResponseContext {
        self.context
    }

    pub(crate) const fn headers(&self) -> &HeaderBlock<'a> {
        &self.headers
    }
}
