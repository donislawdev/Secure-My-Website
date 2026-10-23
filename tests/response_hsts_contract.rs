use audit_core::headers::{
    HeaderBlock, HeaderCoverage, HeaderGap, HeaderLimits, HeaderPresence, RawHeaderField,
};
use audit_core::hsts::{HstsDisposition, HstsInput, HstsIssue, assess_hsts_input};
use audit_core::response::*;

fn confirmed_context() -> ResponseContext {
    ResponseContext {
        scope: AuditScope::Included,
        correlation: ContextAgreement::Confirmed,
        section: ResponseSection::MainHead,
        status: Some(200),
        view: ResponseView::NetworkMessage,
        origin: ResponseOrigin::ResourceServer,
        transport: TransportSecurity::VerifiedTls,
        host: HostKind::DomainName,
        representation: HeaderRepresentation::Preserved,
        order: HeaderOrder::Preserved,
    }
}

fn observation<'a>(
    fields: &'a [RawHeaderField<'a>],
    coverage: HeaderCoverage,
    context: ResponseContext,
) -> ResponseHeaderObservation<'a> {
    let block = HeaderBlock::try_from_fields(
        fields,
        coverage,
        HeaderLimits {
            max_fields: 16,
            max_name_bytes: 64,
            max_value_bytes: 1024,
            max_total_bytes: 4096,
        },
    )
    .unwrap();
    match ResponseHeaderObservation::try_new(block, context) {
        Ok(observation) => observation,
        Err(error) => panic!("fixture context must be consistent: {error:?}"),
    }
}

#[test]
fn complete_single_field_releases_only_its_borrowed_value() {
    let value = b"max-age=31536000";
    let fields = [RawHeaderField::new(b"Strict-Transport-Security", value)];
    let observation = observation(&fields, HeaderCoverage::Complete, confirmed_context());
    let input = assess_hsts_input(&observation);
    assert_eq!(input.evidence().disposition(), HstsDisposition::Ready);
    match input {
        HstsInput::Ready {
            value: selected,
            evidence,
        } => {
            assert_eq!(selected.as_bytes(), value);
            assert_eq!(selected.as_bytes().as_ptr(), value.as_ptr());
            assert!(evidence.issues().is_empty());
        }
        _ => panic!("confirmed input must expose its first field"),
    }
}

#[test]
fn complete_zero_is_missing_only_in_a_qualified_response() {
    let fields = [RawHeaderField::new(b"Content-Type", b"text/html")];
    let mut context = confirmed_context();
    context.order = HeaderOrder::Unknown;
    let observation = observation(&fields, HeaderCoverage::Complete, context);
    match assess_hsts_input(&observation) {
        HstsInput::Missing(evidence) => {
            assert_eq!(evidence.disposition(), HstsDisposition::Missing);
            assert_eq!(evidence.header().presence(), HeaderPresence::Absent);
            assert_eq!(evidence.header().observed_fields(), 0);
            assert!(evidence.issues().is_empty());
        }
        _ => panic!("only a complete qualified zero establishes absence"),
    }
}

#[test]
fn every_unknown_required_dimension_blocks_values_and_missing() {
    let base = confirmed_context();
    let cases = [
        (
            ResponseContext {
                scope: AuditScope::Unknown,
                ..base
            },
            HstsIssue::ScopeUnknown,
        ),
        (
            ResponseContext {
                correlation: ContextAgreement::Unknown,
                ..base
            },
            HstsIssue::CorrelationUnknown,
        ),
        (
            ResponseContext {
                correlation: ContextAgreement::Conflicting,
                ..base
            },
            HstsIssue::CorrelationConflict,
        ),
        (
            ResponseContext {
                section: ResponseSection::Unknown,
                ..base
            },
            HstsIssue::SectionUnknown,
        ),
        (
            ResponseContext {
                status: None,
                ..base
            },
            HstsIssue::StatusUnknown,
        ),
        (
            ResponseContext {
                view: ResponseView::Unknown,
                ..base
            },
            HstsIssue::ViewUnknown,
        ),
        (
            ResponseContext {
                origin: ResponseOrigin::Unknown,
                ..base
            },
            HstsIssue::OriginUnknown,
        ),
        (
            ResponseContext {
                transport: TransportSecurity::Unknown,
                ..base
            },
            HstsIssue::TransportUnknown,
        ),
        (
            ResponseContext {
                host: HostKind::Unknown,
                ..base
            },
            HstsIssue::HostUnknown,
        ),
        (
            ResponseContext {
                representation: HeaderRepresentation::Unknown,
                ..base
            },
            HstsIssue::RepresentationUnknown,
        ),
        (
            ResponseContext {
                representation: HeaderRepresentation::Transformed,
                ..base
            },
            HstsIssue::TransformedHeaders,
        ),
    ];
    let present = [RawHeaderField::new(
        b"Strict-Transport-Security",
        b"max-age=1",
    )];
    for (context, reason) in cases {
        for fields in [&present[..], &[][..]] {
            let observation = observation(fields, HeaderCoverage::Complete, context);
            match assess_hsts_input(&observation) {
                HstsInput::NotAssessed(evidence) => {
                    assert_eq!(
                        evidence.disposition(),
                        HstsDisposition::InsufficientEvidence,
                        "{reason:?}"
                    );
                    assert!(evidence.issues().contains(reason), "{reason:?}");
                    for other in ALL_ISSUES {
                        assert_eq!(
                            evidence.issues().contains(other),
                            other == reason,
                            "{reason:?}, {other:?}"
                        );
                    }
                }
                _ => panic!(
                    "a required unknown or conflict cannot release a value or confirm absence: {reason:?}"
                ),
            }
        }
    }
}

#[test]
fn known_exclusions_are_not_applicable_without_becoming_missing() {
    let base = confirmed_context();
    let cases = [
        (
            ResponseContext {
                section: ResponseSection::Informational,
                status: Some(103),
                ..base
            },
            HstsIssue::UnsupportedSection,
        ),
        (
            ResponseContext {
                section: ResponseSection::ProtocolSwitch,
                status: Some(101),
                ..base
            },
            HstsIssue::UnsupportedSection,
        ),
        (
            ResponseContext {
                section: ResponseSection::Trailers,
                ..base
            },
            HstsIssue::UnsupportedSection,
        ),
        (
            ResponseContext {
                view: ResponseView::BrowserEffective,
                ..base
            },
            HstsIssue::UnsupportedView,
        ),
        (
            ResponseContext {
                view: ResponseView::BrowserGenerated,
                ..base
            },
            HstsIssue::UnsupportedView,
        ),
        (
            ResponseContext {
                origin: ResponseOrigin::Proxy,
                ..base
            },
            HstsIssue::ProxyResponse,
        ),
        (
            ResponseContext {
                origin: ResponseOrigin::ToolModified,
                ..base
            },
            HstsIssue::ToolModifiedResponse,
        ),
        (
            ResponseContext {
                transport: TransportSecurity::Cleartext,
                ..base
            },
            HstsIssue::CleartextTransport,
        ),
        (
            ResponseContext {
                transport: TransportSecurity::UnverifiedTls,
                ..base
            },
            HstsIssue::UnverifiedTransport,
        ),
        (
            ResponseContext {
                host: HostKind::IpLiteral,
                ..base
            },
            HstsIssue::IpLiteralHost,
        ),
    ];
    let present = [RawHeaderField::new(
        b"Strict-Transport-Security",
        b"max-age=1",
    )];
    for (context, reason) in cases {
        for fields in [&present[..], &[][..]] {
            let observation = observation(fields, HeaderCoverage::Complete, context);
            match assess_hsts_input(&observation) {
                HstsInput::NotAssessed(evidence) => {
                    assert_eq!(
                        evidence.disposition(),
                        HstsDisposition::NotApplicable,
                        "{reason:?}"
                    );
                    for other in ALL_ISSUES {
                        assert_eq!(
                            evidence.issues().contains(other),
                            other == reason,
                            "{reason:?}, {other:?}"
                        );
                    }
                }
                _ => panic!(
                    "a known exclusion cannot release a value or confirm absence: {reason:?}"
                ),
            }
        }
    }
}

#[test]
fn partial_or_missing_headers_never_release_a_value() {
    let fields = [RawHeaderField::new(
        b"Strict-Transport-Security",
        b"max-age=1",
    )];
    for reason in [
        HeaderGap::LimitReached,
        HeaderGap::NotExposed,
        HeaderGap::TransportLost,
        HeaderGap::InvalidInput,
        HeaderGap::PolicyFiltered,
    ] {
        for input_fields in [&fields[..], &[][..]] {
            let capture = HeaderCoverage::Partial(reason);
            let observation = observation(input_fields, capture, confirmed_context());
            let result = assess_hsts_input(&observation);
            assert!(matches!(result, HstsInput::NotAssessed(_)));
            let evidence = result.evidence();
            assert_eq!(
                evidence.disposition(),
                HstsDisposition::InsufficientEvidence
            );
            assert!(evidence.issues().contains(HstsIssue::IncompleteHeaders));
            assert_eq!(evidence.header().coverage(), capture);
            assert_eq!(evidence.header().observed_fields(), input_fields.len());
            assert_eq!(
                evidence.header().presence(),
                if input_fields.is_empty() {
                    HeaderPresence::Unknown
                } else {
                    HeaderPresence::Present
                }
            );
        }
        let observation = observation(
            &[],
            HeaderCoverage::Unavailable(reason),
            confirmed_context(),
        );
        let result = assess_hsts_input(&observation);
        assert!(matches!(result, HstsInput::NotAssessed(_)));
        assert_eq!(
            result.evidence().disposition(),
            HstsDisposition::InsufficientEvidence
        );
        assert_eq!(
            result.evidence().header().coverage(),
            HeaderCoverage::Unavailable(reason)
        );
        assert_eq!(
            result.evidence().header().presence(),
            HeaderPresence::Unknown
        );
        assert!(
            result
                .evidence()
                .issues()
                .contains(HstsIssue::IncompleteHeaders)
        );
    }
}

#[test]
fn multiple_fields_require_confirmed_order() {
    let fields = [
        RawHeaderField::new(b"Strict-Transport-Security", b"max-age=0"),
        RawHeaderField::new(b"STRICT-TRANSPORT-SECURITY", b"max-age=31536000"),
    ];
    let mut context = confirmed_context();
    context.order = HeaderOrder::Unknown;
    let observation = observation(&fields, HeaderCoverage::Complete, context);
    let result = assess_hsts_input(&observation);
    assert!(matches!(result, HstsInput::NotAssessed(_)));
    assert_eq!(
        result.evidence().disposition(),
        HstsDisposition::InsufficientEvidence
    );
    assert_eq!(result.evidence().header().observed_fields(), 2);
    for issue in ALL_ISSUES {
        assert_eq!(
            result.evidence().issues().contains(issue),
            issue == HstsIssue::OrderUnknown
        );
    }
}

#[test]
fn unknown_order_does_not_block_a_confirmed_single_field() {
    let fields = [RawHeaderField::new(
        b"Strict-Transport-Security",
        b"max-age=1",
    )];
    let context = ResponseContext {
        order: HeaderOrder::Unknown,
        ..confirmed_context()
    };
    let observation = observation(&fields, HeaderCoverage::Complete, context);
    assert!(matches!(
        assess_hsts_input(&observation),
        HstsInput::Ready { .. }
    ));
}

#[test]
fn selection_preserves_the_first_field_without_parsing_or_skipping_it() {
    for first in [&b""[..], &b"invalid-first"[..], &b"max-age=0"[..]] {
        let fields = [
            RawHeaderField::new(b"sTrIcT-tRaNsPoRt-SeCuRiTy", first),
            RawHeaderField::new(b"X-Unrelated", b"synthetic"),
            RawHeaderField::new(b"Strict-Transport-Security", b"max-age=31536000"),
        ];
        let observation = observation(&fields, HeaderCoverage::Complete, confirmed_context());
        match assess_hsts_input(&observation) {
            HstsInput::Ready { value, evidence } => {
                assert_eq!(value.as_bytes(), first);
                assert_eq!(evidence.header().observed_fields(), 2);
                assert_eq!(evidence.header().presence(), HeaderPresence::Present);
            }
            _ => panic!("syntax belongs to the later parser, not field selection"),
        }
    }
}

#[test]
fn excluded_scope_preserves_other_gaps_without_releasing_input() {
    let context = ResponseContext {
        scope: AuditScope::Excluded,
        correlation: ContextAgreement::Conflicting,
        status: None,
        origin: ResponseOrigin::Proxy,
        transport: TransportSecurity::Unknown,
        representation: HeaderRepresentation::Unknown,
        ..confirmed_context()
    };
    let observation = observation(
        &[],
        HeaderCoverage::Unavailable(HeaderGap::TransportLost),
        context,
    );
    let result = assess_hsts_input(&observation);
    assert!(matches!(result, HstsInput::NotAssessed(_)));
    assert_eq!(result.evidence().disposition(), HstsDisposition::OutOfScope);
    for issue in [
        HstsIssue::ScopeExcluded,
        HstsIssue::CorrelationConflict,
        HstsIssue::StatusUnknown,
        HstsIssue::ProxyResponse,
        HstsIssue::TransportUnknown,
        HstsIssue::RepresentationUnknown,
        HstsIssue::IncompleteHeaders,
    ] {
        assert!(result.evidence().issues().contains(issue), "{issue:?}");
    }
}

#[test]
fn attribution_precedes_known_exclusion_but_all_reasons_remain() {
    for (scope, correlation) in [
        (AuditScope::Unknown, ContextAgreement::Confirmed),
        (AuditScope::Included, ContextAgreement::Unknown),
        (AuditScope::Included, ContextAgreement::Conflicting),
    ] {
        let context = ResponseContext {
            scope,
            correlation,
            transport: TransportSecurity::Cleartext,
            ..confirmed_context()
        };
        let observation = observation(&[], HeaderCoverage::Complete, context);
        let evidence = assess_hsts_input(&observation).evidence();
        assert_eq!(
            evidence.disposition(),
            HstsDisposition::InsufficientEvidence
        );
        assert!(evidence.issues().contains(HstsIssue::CleartextTransport));
    }
}

#[test]
fn known_exclusion_is_retained_alongside_unknown_metadata() {
    let context = ResponseContext {
        transport: TransportSecurity::Cleartext,
        host: HostKind::Unknown,
        ..confirmed_context()
    };
    let observation = observation(&[], HeaderCoverage::Partial(HeaderGap::NotExposed), context);
    let evidence = assess_hsts_input(&observation).evidence();
    assert_eq!(evidence.disposition(), HstsDisposition::NotApplicable);
    for issue in [
        HstsIssue::CleartextTransport,
        HstsIssue::HostUnknown,
        HstsIssue::IncompleteHeaders,
    ] {
        assert!(evidence.issues().contains(issue));
    }
}

#[test]
fn context_snapshot_does_not_follow_later_access_metadata_changes() {
    let mut context = confirmed_context();
    let observation = observation(&[], HeaderCoverage::Complete, context);
    context.correlation = ContextAgreement::Conflicting;
    context.scope = AuditScope::Excluded;
    assert_eq!(observation.context(), confirmed_context());
    assert_ne!(observation.context(), context);
    assert!(matches!(
        assess_hsts_input(&observation),
        HstsInput::Missing(_)
    ));
}

#[test]
fn evidence_outlives_raw_input_and_contains_no_input_text() {
    let evidence = {
        let secret = String::from("synthetic-private-marker-5649");
        let fields = [RawHeaderField::new(
            b"Strict-Transport-Security",
            secret.as_bytes(),
        )];
        let observation = observation(&fields, HeaderCoverage::Complete, confirmed_context());
        assess_hsts_input(&observation).evidence()
    };
    assert_eq!(evidence.disposition(), HstsDisposition::Ready);
    let text = format!("{evidence:?}");
    assert!(!text.contains("synthetic-private-marker-5649"));
    assert_eq!(evidence.header().observed_fields(), 1);
}

#[test]
fn legal_error_and_redirect_statuses_remain_eligible() {
    for status in [
        200, 204, 206, 299, 301, 302, 304, 307, 308, 399, 400, 401, 403, 404, 407, 429, 500, 503,
        599,
    ] {
        let context = ResponseContext {
            status: Some(status),
            ..confirmed_context()
        };
        let observation = observation(&[], HeaderCoverage::Complete, context);
        assert_eq!(
            assess_hsts_input(&observation).evidence().disposition(),
            HstsDisposition::Missing,
            "{status}"
        );
    }
}

#[test]
fn status_and_section_validation_rejects_known_contradictions() {
    for status in [0, 99, 600, u16::MAX] {
        let context = ResponseContext {
            status: Some(status),
            ..confirmed_context()
        };
        assert_context_error(context, ResponseValidationError::InvalidStatus);
    }
    for (section, status) in [
        (ResponseSection::MainHead, 100),
        (ResponseSection::MainHead, 101),
        (ResponseSection::MainHead, 199),
        (ResponseSection::Trailers, 103),
        (ResponseSection::Informational, 101),
        (ResponseSection::Informational, 200),
        (ResponseSection::ProtocolSwitch, 100),
        (ResponseSection::ProtocolSwitch, 200),
    ] {
        assert_context_error(
            ResponseContext {
                section,
                status: Some(status),
                ..confirmed_context()
            },
            ResponseValidationError::SectionStatusConflict,
        );
    }
    for (section, status) in [
        (ResponseSection::Informational, 100),
        (ResponseSection::Informational, 103),
        (ResponseSection::Informational, 199),
        (ResponseSection::ProtocolSwitch, 101),
        (ResponseSection::Trailers, 200),
        (ResponseSection::Trailers, 599),
        (ResponseSection::Unknown, 100),
        (ResponseSection::Unknown, 599),
    ] {
        let _observation = observation(
            &[],
            HeaderCoverage::Complete,
            ResponseContext {
                section,
                status: Some(status),
                ..confirmed_context()
            },
        );
    }
}

#[test]
fn absent_status_remains_legal_incomplete_metadata_for_every_section() {
    for section in [
        ResponseSection::MainHead,
        ResponseSection::Informational,
        ResponseSection::ProtocolSwitch,
        ResponseSection::Trailers,
        ResponseSection::Unknown,
    ] {
        let context = ResponseContext {
            section,
            status: None,
            ..confirmed_context()
        };
        let observation = observation(&[], HeaderCoverage::Complete, context);
        let result = assess_hsts_input(&observation);
        assert!(matches!(result, HstsInput::NotAssessed(_)));
    }
}

fn assert_context_error(context: ResponseContext, expected: ResponseValidationError) {
    let block = HeaderBlock::try_from_fields(
        &[],
        HeaderCoverage::Complete,
        HeaderLimits {
            max_fields: 0,
            max_name_bytes: 0,
            max_value_bytes: 0,
            max_total_bytes: 0,
        },
    )
    .unwrap();
    match ResponseHeaderObservation::try_new(block, context) {
        Err(error) => assert_eq!(error, expected),
        Ok(_) => panic!("known contradictory metadata must be rejected"),
    }
}

const ALL_ISSUES: [HstsIssue; 21] = [
    HstsIssue::ScopeExcluded,
    HstsIssue::ScopeUnknown,
    HstsIssue::CorrelationUnknown,
    HstsIssue::CorrelationConflict,
    HstsIssue::UnsupportedSection,
    HstsIssue::SectionUnknown,
    HstsIssue::StatusUnknown,
    HstsIssue::UnsupportedView,
    HstsIssue::ViewUnknown,
    HstsIssue::ProxyResponse,
    HstsIssue::ToolModifiedResponse,
    HstsIssue::OriginUnknown,
    HstsIssue::CleartextTransport,
    HstsIssue::UnverifiedTransport,
    HstsIssue::TransportUnknown,
    HstsIssue::IpLiteralHost,
    HstsIssue::HostUnknown,
    HstsIssue::TransformedHeaders,
    HstsIssue::RepresentationUnknown,
    HstsIssue::IncompleteHeaders,
    HstsIssue::OrderUnknown,
];
