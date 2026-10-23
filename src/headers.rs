//! Borrowed header input and value-free evidence for future audit rules.
//!
//! This module validates already separated fields. It does not parse HTTP or
//! protect allocations made by a collector before the fields arrive here.
//! Fully consuming a lookup or creating evidence scans the field list.
//! Borrowed views can keep their owner's larger backing buffer alive.

/// Untrusted borrowed bytes, deliberately excluded from debug output.
///
/// ```compile_fail
/// use audit_core::headers::RawHeaderField;
/// let field = RawHeaderField::new(b"Cookie", b"synthetic=value");
/// let _ = format!("{field:?}");
/// ```
pub struct RawHeaderField<'a> {
    name: &'a [u8],
    value: &'a [u8],
}

impl<'a> RawHeaderField<'a> {
    /// Stages input without validating it or copying its bytes.
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self { name, value }
    }
}

/// Explicit limits for one block, including repeated fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderLimits {
    pub max_fields: usize,
    pub max_name_bytes: usize,
    pub max_value_bytes: usize,
    /// Sum of name and value bytes, excluding framing and allocation overhead.
    pub max_total_bytes: usize,
}

/// A collector's claim about this observation, not the entire server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderCoverage {
    Complete,
    Partial(HeaderGap),
    Unavailable(HeaderGap),
}

/// A bounded reason that carries no untrusted diagnostic text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderGap {
    LimitReached,
    NotExposed,
    TransportLost,
    InvalidInput,
    PolicyFiltered,
}

/// Protocol identifiers supported by the initial projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownHeader {
    StrictTransportSecurity,
    ContentSecurityPolicy,
    ContentSecurityPolicyReportOnly,
    AccessControlAllowOrigin,
    AccessControlAllowCredentials,
    SetCookie,
    Authorization,
    Cookie,
}

impl KnownHeader {
    const fn name_bytes(self) -> &'static [u8] {
        match self {
            Self::StrictTransportSecurity => b"strict-transport-security",
            Self::ContentSecurityPolicy => b"content-security-policy",
            Self::ContentSecurityPolicyReportOnly => b"content-security-policy-report-only",
            Self::AccessControlAllowOrigin => b"access-control-allow-origin",
            Self::AccessControlAllowCredentials => b"access-control-allow-credentials",
            Self::SetCookie => b"set-cookie",
            Self::Authorization => b"authorization",
            Self::Cookie => b"cookie",
        }
    }
}

/// Presence is separate from value validity and capture completeness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderPresence {
    Present,
    Absent,
    Unknown,
}

/// A value-free projection, not a full finding or public report.
///
/// ```
/// use audit_core::headers::*;
/// let fields = [RawHeaderField::new(b"Set-Cookie", b"synthetic=value")];
/// let limits = HeaderLimits {
///     max_fields: 1, max_name_bytes: 10,
///     max_value_bytes: 32, max_total_bytes: 42,
/// };
/// let block = HeaderBlock::try_from_fields(&fields, HeaderCoverage::Complete, limits).unwrap();
/// let evidence = block.evidence(KnownHeader::SetCookie);
/// assert_eq!(evidence.presence(), HeaderPresence::Present);
/// let _ = format!("{evidence:?}");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderEvidence {
    header: KnownHeader,
    observed_fields: usize,
    coverage: HeaderCoverage,
}

impl HeaderEvidence {
    pub const fn header(self) -> KnownHeader {
        self.header
    }

    /// A lower bound when capture is partial.
    pub const fn observed_fields(self) -> usize {
        self.observed_fields
    }

    pub const fn coverage(self) -> HeaderCoverage {
        self.coverage
    }

    pub const fn presence(self) -> HeaderPresence {
        if self.observed_fields > 0 {
            HeaderPresence::Present
        } else {
            match self.coverage {
                HeaderCoverage::Complete => HeaderPresence::Absent,
                _ => HeaderPresence::Unknown,
            }
        }
    }
}

/// A rejection contains neither a field name nor a field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderValidationError {
    FieldCountLimit,
    UnavailableWithFields,
    NameBytesLimit { field_index: usize },
    ValueBytesLimit { field_index: usize },
    TotalBytesLimit { field_index: usize },
    InvalidName { field_index: usize },
    InvalidValue { field_index: usize },
}

/// Capture status must be handled before raw values can be iterated.
///
/// ```
/// use audit_core::headers::*;
/// let fields = [RawHeaderField::new(b"Cookie", b"synthetic=value")];
/// let limits = HeaderLimits {
///     max_fields: 1, max_name_bytes: 16,
///     max_value_bytes: 32, max_total_bytes: 48,
/// };
/// let block = HeaderBlock::try_from_fields(
///     &fields, HeaderCoverage::Partial(HeaderGap::NotExposed), limits,
/// ).unwrap();
/// match block.lookup(KnownHeader::Cookie) {
///     HeaderLookup::Partial { mut values, reason } => {
///         assert_eq!(reason, HeaderGap::NotExposed);
///         assert_eq!(values.next(), Some(&b"synthetic=value"[..]));
///     }
///     _ => panic!("capture status must be preserved"),
/// }
/// ```
///
/// ```compile_fail
/// use audit_core::headers::*;
/// let limits = HeaderLimits {
///     max_fields: 0, max_name_bytes: 0,
///     max_value_bytes: 0, max_total_bytes: 0,
/// };
/// let block = HeaderBlock::try_from_fields(&[], HeaderCoverage::Complete, limits).unwrap();
/// let mut lookup = block.lookup(KnownHeader::Cookie);
/// let _ = lookup.next();
/// ```
///
/// ```compile_fail
/// use audit_core::headers::*;
/// let limits = HeaderLimits {
///     max_fields: 0, max_name_bytes: 0,
///     max_value_bytes: 0, max_total_bytes: 0,
/// };
/// let block = HeaderBlock::try_from_fields(&[], HeaderCoverage::Complete, limits).unwrap();
/// let lookup = block.lookup(KnownHeader::Cookie);
/// let _ = format!("{lookup:?}");
/// ```
pub enum HeaderLookup<'a> {
    Complete(HeaderValues<'a>),
    Partial {
        values: HeaderValues<'a>,
        reason: HeaderGap,
    },
    Unavailable(HeaderGap),
}

/// Raw observed values for evaluation, not a safe report representation.
///
/// Partial capture may omit additional values from the source response.
///
/// ```compile_fail
/// use audit_core::headers::*;
/// let limits = HeaderLimits {
///     max_fields: 0, max_name_bytes: 0,
///     max_value_bytes: 0, max_total_bytes: 0,
/// };
/// let block = HeaderBlock::try_from_fields(&[], HeaderCoverage::Complete, limits).unwrap();
/// if let HeaderLookup::Complete(values) = block.lookup(KnownHeader::Cookie) {
///     let _ = format!("{values:?}");
/// }
/// ```
pub struct HeaderValues<'a> {
    fields: core::slice::Iter<'a, RawHeaderField<'a>>,
    header: KnownHeader,
}

impl<'a> HeaderValues<'a> {
    fn new(fields: &'a [RawHeaderField<'a>], header: KnownHeader) -> Self {
        Self {
            fields: fields.iter(),
            header,
        }
    }
}

impl<'a> Iterator for HeaderValues<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let name = self.header.name_bytes();
        self.fields
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .map(|field| field.value)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.fields.len()))
    }
}

impl core::iter::FusedIterator for HeaderValues<'_> {}

/// Validated input borrowed for evaluation, deliberately without debug output.
///
/// ```compile_fail
/// use audit_core::headers::*;
/// let limits = HeaderLimits {
///     max_fields: 0, max_name_bytes: 0,
///     max_value_bytes: 0, max_total_bytes: 0,
/// };
/// let block = HeaderBlock::try_from_fields(&[], HeaderCoverage::Complete, limits).unwrap();
/// let _ = format!("{block:?}");
/// ```
pub struct HeaderBlock<'a> {
    fields: &'a [RawHeaderField<'a>],
    coverage: HeaderCoverage,
}

impl<'a> HeaderBlock<'a> {
    /// Validates the entire input or returns a value-free rejection.
    pub fn try_from_fields(
        fields: &'a [RawHeaderField<'a>],
        coverage: HeaderCoverage,
        limits: HeaderLimits,
    ) -> Result<Self, HeaderValidationError> {
        if fields.len() > limits.max_fields {
            return Err(HeaderValidationError::FieldCountLimit);
        }
        if matches!(coverage, HeaderCoverage::Unavailable(_)) && !fields.is_empty() {
            return Err(HeaderValidationError::UnavailableWithFields);
        }

        let mut remaining_bytes = limits.max_total_bytes;
        for (field_index, field) in fields.iter().enumerate() {
            if field.name.len() > limits.max_name_bytes {
                return Err(HeaderValidationError::NameBytesLimit { field_index });
            }
            if field.value.len() > limits.max_value_bytes {
                return Err(HeaderValidationError::ValueBytesLimit { field_index });
            }
            // Subtracting each component avoids an overflowing combined length.
            remaining_bytes = remaining_bytes
                .checked_sub(field.name.len())
                .and_then(|remaining| remaining.checked_sub(field.value.len()))
                .ok_or(HeaderValidationError::TotalBytesLimit { field_index })?;

            if field.name.is_empty() || !field.name.iter().copied().all(is_token_byte) {
                return Err(HeaderValidationError::InvalidName { field_index });
            }
            if field
                .value
                .iter()
                .any(|byte| byte.is_ascii_control() && *byte != b'\t')
            {
                return Err(HeaderValidationError::InvalidValue { field_index });
            }
        }

        Ok(Self { fields, coverage })
    }

    pub const fn coverage(&self) -> HeaderCoverage {
        self.coverage
    }

    /// Returns raw evaluation access together with its capture status.
    /// Values are not copied or counted in advance.
    pub fn lookup(&self, header: KnownHeader) -> HeaderLookup<'a> {
        match self.coverage {
            HeaderCoverage::Complete => {
                HeaderLookup::Complete(HeaderValues::new(self.fields, header))
            }
            HeaderCoverage::Partial(reason) => HeaderLookup::Partial {
                values: HeaderValues::new(self.fields, header),
                reason,
            },
            HeaderCoverage::Unavailable(reason) => HeaderLookup::Unavailable(reason),
        }
    }

    /// Counts observed matches in one bounded pass without retaining values.
    pub fn evidence(&self, header: KnownHeader) -> HeaderEvidence {
        HeaderEvidence {
            header,
            observed_fields: HeaderValues::new(self.fields, header).count(),
            coverage: self.coverage,
        }
    }
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}
