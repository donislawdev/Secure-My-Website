//! Qualification and bounded parsing of response HSTS fields.
//!
//! Ready means that the first field can be parsed. It does not mean valid
//! syntax, an active browser policy, or a secure host.

use crate::headers::{HeaderEvidence, HeaderLookup, KnownHeader};
use crate::response::{
    AuditScope, ContextAgreement, HeaderOrder, HeaderRepresentation, HostKind, ResponseContext,
    ResponseHeaderObservation, ResponseOrigin, ResponseSection, ResponseView, TransportSecurity,
};

mod parser;

pub use parser::parse_hsts;

/// Explicit per-field budgets, independent of collector allocation limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HstsParseLimits {
    /// Original bytes, including whitespace, quotes, and quoting pairs.
    pub max_value_bytes: usize,
    pub max_directives: usize,
    /// One unit per prior name and one per compared equal-length byte pair.
    pub max_duplicate_work: usize,
}

/// Caller-owned scratch offsets, deliberately without formatting or raw bytes.
#[derive(Clone, Copy)]
pub struct HstsDirectiveSlot {
    start: usize,
    end: usize,
}

impl HstsDirectiveSlot {
    pub const EMPTY: Self = Self { start: 0, end: 0 };
}

/// A decimal duration, without saturation, a clock, or expiry calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsMaxAge {
    Seconds(u64),
    ExceedsU64,
}

/// Owned scalar facts from a fully validated field, not browser policy state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HstsDirectives {
    max_age: HstsMaxAge,
    include_subdomains: bool,
    preload_flag: bool,
    unknown_directives: usize,
}

impl HstsDirectives {
    pub const fn max_age(self) -> HstsMaxAge {
        self.max_age
    }

    pub const fn include_subdomains(self) -> bool {
        self.include_subdomains
    }

    /// A valueless preload extension was declared. Membership is external.
    pub const fn preload_flag(self) -> bool {
        self.preload_flag
    }

    pub const fn unknown_directives(self) -> usize {
        self.unknown_directives
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsSyntaxError {
    MalformedDirective,
    DuplicateDirective,
    MissingMaxAge,
    InvalidMaxAge,
    InvalidIncludeSubDomains,
}

/// Resource exhaustion is not evidence of invalid server syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsParseLimit {
    ValueBytes,
    DirectiveCapacity,
    DuplicateWork,
}

/// A complete scalar projection, or a bounded reason without partial facts.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsParseResult {
    Valid(HstsDirectives),
    Invalid(HstsSyntaxError),
    Limited(HstsParseLimit),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsDisposition {
    Ready,
    Missing,
    OutOfScope,
    NotApplicable,
    InsufficientEvidence,
}

/// Internal identifiers, deliberately not a serialized bit layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HstsIssue {
    ScopeExcluded,
    ScopeUnknown,
    CorrelationUnknown,
    CorrelationConflict,
    UnsupportedSection,
    SectionUnknown,
    StatusUnknown,
    UnsupportedView,
    ViewUnknown,
    ProxyResponse,
    ToolModifiedResponse,
    OriginUnknown,
    CleartextTransport,
    UnverifiedTransport,
    TransportUnknown,
    IpLiteralHost,
    HostUnknown,
    TransformedHeaders,
    RepresentationUnknown,
    IncompleteHeaders,
    OrderUnknown,
}

impl HstsIssue {
    const fn mask(self) -> u32 {
        match self {
            Self::ScopeExcluded => 1 << 0,
            Self::ScopeUnknown => 1 << 1,
            Self::CorrelationUnknown => 1 << 2,
            Self::CorrelationConflict => 1 << 3,
            Self::UnsupportedSection => 1 << 4,
            Self::SectionUnknown => 1 << 5,
            Self::StatusUnknown => 1 << 6,
            Self::UnsupportedView => 1 << 7,
            Self::ViewUnknown => 1 << 8,
            Self::ProxyResponse => 1 << 9,
            Self::ToolModifiedResponse => 1 << 10,
            Self::OriginUnknown => 1 << 11,
            Self::CleartextTransport => 1 << 12,
            Self::UnverifiedTransport => 1 << 13,
            Self::TransportUnknown => 1 << 14,
            Self::IpLiteralHost => 1 << 15,
            Self::HostUnknown => 1 << 16,
            Self::TransformedHeaders => 1 << 17,
            Self::RepresentationUnknown => 1 << 18,
            Self::IncompleteHeaders => 1 << 19,
            Self::OrderUnknown => 1 << 20,
        }
    }
}

/// A fixed-size set with no raw diagnostics or public bit constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HstsIssues {
    bits: u32,
}

impl HstsIssues {
    const fn empty() -> Self {
        Self { bits: 0 }
    }

    pub const fn contains(self, issue: HstsIssue) -> bool {
        self.bits & issue.mask() != 0
    }

    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    fn insert(&mut self, issue: HstsIssue) {
        self.bits |= issue.mask();
    }

    fn has_known_exclusion(self) -> bool {
        [
            HstsIssue::UnsupportedSection,
            HstsIssue::UnsupportedView,
            HstsIssue::ProxyResponse,
            HstsIssue::ToolModifiedResponse,
            HstsIssue::CleartextTransport,
            HstsIssue::UnverifiedTransport,
            HstsIssue::IpLiteralHost,
        ]
        .into_iter()
        .any(|issue| self.contains(issue))
    }
}

/// Value-free qualification evidence, still missing external run identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HstsInputEvidence {
    header: HeaderEvidence,
    disposition: HstsDisposition,
    issues: HstsIssues,
}

impl HstsInputEvidence {
    pub const fn header(self) -> HeaderEvidence {
        self.header
    }

    pub const fn disposition(self) -> HstsDisposition {
        self.disposition
    }

    pub const fn issues(self) -> HstsIssues {
        self.issues
    }
}

/// A selected raw value, not a validated HSTS directive set.
pub struct HstsValue<'a> {
    bytes: &'a [u8],
}

impl HstsValue<'_> {
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
    }
}

/// The parser path is available only for a qualified first field.
#[must_use]
pub enum HstsInput<'a> {
    Ready {
        value: HstsValue<'a>,
        evidence: HstsInputEvidence,
    },
    Missing(HstsInputEvidence),
    NotAssessed(HstsInputEvidence),
}

impl HstsInput<'_> {
    pub const fn evidence(&self) -> HstsInputEvidence {
        match self {
            Self::Ready { evidence, .. }
            | Self::Missing(evidence)
            | Self::NotAssessed(evidence) => *evidence,
        }
    }
}

/// Qualifies a closed response snapshot without parsing or copying values.
pub fn assess_hsts_input<'a>(observation: &ResponseHeaderObservation<'a>) -> HstsInput<'a> {
    let context = observation.context();
    let header = observation
        .headers()
        .evidence(KnownHeader::StrictTransportSecurity);
    let mut issues = context_issues(context);
    // Partial lookup never exposes a value to the parser path.
    let first_value = match observation
        .headers()
        .lookup(KnownHeader::StrictTransportSecurity)
    {
        HeaderLookup::Complete(mut values) => values.next(),
        _ => {
            issues.insert(HstsIssue::IncompleteHeaders);
            None
        }
    };
    if header.observed_fields() > 1 && context.order == HeaderOrder::Unknown {
        issues.insert(HstsIssue::OrderUnknown);
    }

    let disposition = if issues.contains(HstsIssue::ScopeExcluded) {
        HstsDisposition::OutOfScope
    } else if issues.contains(HstsIssue::ScopeUnknown)
        || issues.contains(HstsIssue::CorrelationUnknown)
        || issues.contains(HstsIssue::CorrelationConflict)
    {
        HstsDisposition::InsufficientEvidence
    } else if issues.has_known_exclusion() {
        HstsDisposition::NotApplicable
    } else if !issues.is_empty() {
        HstsDisposition::InsufficientEvidence
    } else if first_value.is_some() {
        HstsDisposition::Ready
    } else {
        HstsDisposition::Missing
    };
    let evidence = HstsInputEvidence {
        header,
        disposition,
        issues,
    };

    match (disposition, first_value) {
        (HstsDisposition::Ready, Some(bytes)) => HstsInput::Ready {
            value: HstsValue { bytes },
            evidence,
        },
        (HstsDisposition::Missing, _) => HstsInput::Missing(evidence),
        _ => HstsInput::NotAssessed(evidence),
    }
}

fn context_issues(context: ResponseContext) -> HstsIssues {
    let mut issues = HstsIssues::empty();
    match context.scope {
        AuditScope::Included => {}
        AuditScope::Excluded => issues.insert(HstsIssue::ScopeExcluded),
        AuditScope::Unknown => issues.insert(HstsIssue::ScopeUnknown),
    }
    match context.correlation {
        ContextAgreement::Confirmed => {}
        ContextAgreement::Unknown => issues.insert(HstsIssue::CorrelationUnknown),
        ContextAgreement::Conflicting => issues.insert(HstsIssue::CorrelationConflict),
    }
    match context.section {
        ResponseSection::MainHead => {
            if context.status.is_none() {
                issues.insert(HstsIssue::StatusUnknown);
            }
        }
        ResponseSection::Unknown => issues.insert(HstsIssue::SectionUnknown),
        ResponseSection::Informational
        | ResponseSection::ProtocolSwitch
        | ResponseSection::Trailers => {
            issues.insert(HstsIssue::UnsupportedSection);
        }
    }
    match context.view {
        ResponseView::NetworkMessage => {}
        ResponseView::BrowserEffective | ResponseView::BrowserGenerated => {
            issues.insert(HstsIssue::UnsupportedView);
        }
        ResponseView::Unknown => issues.insert(HstsIssue::ViewUnknown),
    }
    match context.origin {
        ResponseOrigin::ResourceServer => {}
        ResponseOrigin::Proxy => issues.insert(HstsIssue::ProxyResponse),
        ResponseOrigin::ToolModified => issues.insert(HstsIssue::ToolModifiedResponse),
        ResponseOrigin::Unknown => issues.insert(HstsIssue::OriginUnknown),
    }
    match context.transport {
        TransportSecurity::VerifiedTls => {}
        TransportSecurity::Cleartext => issues.insert(HstsIssue::CleartextTransport),
        TransportSecurity::UnverifiedTls => issues.insert(HstsIssue::UnverifiedTransport),
        TransportSecurity::Unknown => issues.insert(HstsIssue::TransportUnknown),
    }
    match context.host {
        HostKind::DomainName => {}
        HostKind::IpLiteral => issues.insert(HstsIssue::IpLiteralHost),
        HostKind::Unknown => issues.insert(HstsIssue::HostUnknown),
    }
    match context.representation {
        HeaderRepresentation::Preserved => {}
        HeaderRepresentation::Transformed => issues.insert(HstsIssue::TransformedHeaders),
        HeaderRepresentation::Unknown => issues.insert(HstsIssue::RepresentationUnknown),
    }
    issues
}
