use audit_core::headers::{
    HeaderBlock, HeaderCoverage as Coverage, HeaderGap as Gap, HeaderLimits, HeaderLookup,
    HeaderPresence as Presence, HeaderValidationError as Rejection, HeaderValues,
    KnownHeader as Header, RawHeaderField as Field,
};

fn complete_values<'a>(block: &HeaderBlock<'a>, header: Header) -> HeaderValues<'a> {
    match block.lookup(header) {
        HeaderLookup::Complete(values) => values,
        _ => panic!("complete capture expected"),
    }
}

fn limits() -> HeaderLimits {
    HeaderLimits {
        max_fields: 16,
        max_name_bytes: 64,
        max_value_bytes: 128,
        max_total_bytes: 1024,
    }
}

#[test]
fn complete_empty_capture_with_zero_budget_confirms_absence() {
    let block = HeaderBlock::try_from_fields(
        &[],
        Coverage::Complete,
        HeaderLimits {
            max_fields: 0,
            max_name_bytes: 0,
            max_value_bytes: 0,
            max_total_bytes: 0,
        },
    )
    .unwrap();
    let evidence = block.evidence(Header::StrictTransportSecurity);
    assert_eq!(evidence.observed_fields(), 0);
    assert_eq!(evidence.presence(), Presence::Absent);
    assert_eq!(evidence.coverage(), Coverage::Complete);
}

#[test]
fn missing_fields_are_unknown_without_complete_capture() {
    for gap in [
        Gap::LimitReached,
        Gap::NotExposed,
        Gap::TransportLost,
        Gap::InvalidInput,
        Gap::PolicyFiltered,
    ] {
        for coverage in [Coverage::Partial(gap), Coverage::Unavailable(gap)] {
            let block = HeaderBlock::try_from_fields(&[], coverage, limits()).unwrap();
            assert_eq!(block.coverage(), coverage);
            let evidence = block.evidence(Header::ContentSecurityPolicy);
            assert_eq!(evidence.presence(), Presence::Unknown);
            assert_eq!(evidence.observed_fields(), 0);
            assert_eq!(evidence.coverage(), coverage);
        }
    }
}

#[test]
fn empty_values_are_present_even_in_partial_capture() {
    let fields = [Field::new(b"Content-Security-Policy", b"")];
    let coverage = Coverage::Partial(Gap::LimitReached);
    let block = HeaderBlock::try_from_fields(&fields, coverage, limits()).unwrap();
    let evidence = block.evidence(Header::ContentSecurityPolicy);
    assert_eq!(evidence.presence(), Presence::Present);
    assert_eq!(evidence.observed_fields(), 1);
    assert_eq!(evidence.coverage(), coverage);
    assert_eq!(evidence.header(), Header::ContentSecurityPolicy);
    match block.lookup(Header::ContentSecurityPolicy) {
        HeaderLookup::Partial { mut values, reason } => {
            assert_eq!(reason, Gap::LimitReached);
            assert_eq!(values.next(), Some(&b""[..]));
        }
        _ => panic!("partial values must retain their capture status"),
    }
    assert_eq!(block.evidence(Header::Cookie).presence(), Presence::Unknown);
}

#[test]
fn repeated_fields_preserve_order_case_and_exact_bytes() {
    let fields = [
        Field::new(b"Set-Cookie", b"synthetic-a=1; Path=/"),
        Field::new(b"X-Custom", b"unrelated"),
        Field::new(b"sEt-CoOkIe", b"synthetic-b=2; SameSite=Lax"),
    ];
    let block = HeaderBlock::try_from_fields(&fields, Coverage::Complete, limits()).unwrap();
    let values: Vec<_> = complete_values(&block, Header::SetCookie).collect();
    assert_eq!(
        values,
        [
            &b"synthetic-a=1; Path=/"[..],
            &b"synthetic-b=2; SameSite=Lax"[..]
        ]
    );
    assert_eq!(block.evidence(Header::SetCookie).observed_fields(), 2);
    assert_eq!(
        block.evidence(Header::SetCookie).presence(),
        Presence::Present
    );
}

#[test]
fn every_known_identifier_matches_its_protocol_name() {
    let cases: &[(Header, &[u8])] = &[
        (
            Header::StrictTransportSecurity,
            b"Strict-Transport-Security",
        ),
        (Header::ContentSecurityPolicy, b"Content-Security-Policy"),
        (
            Header::ContentSecurityPolicyReportOnly,
            b"Content-Security-Policy-Report-Only",
        ),
        (
            Header::AccessControlAllowOrigin,
            b"Access-Control-Allow-Origin",
        ),
        (
            Header::AccessControlAllowCredentials,
            b"Access-Control-Allow-Credentials",
        ),
        (Header::SetCookie, b"Set-Cookie"),
        (Header::Authorization, b"Authorization"),
        (Header::Cookie, b"Cookie"),
    ];
    for &(header, name) in cases {
        let fields = [Field::new(name, b"synthetic")];
        let block = HeaderBlock::try_from_fields(&fields, Coverage::Complete, limits()).unwrap();
        assert_eq!(block.evidence(header).presence(), Presence::Present);
        assert_eq!(
            complete_values(&block, header).next(),
            Some(&b"synthetic"[..])
        );
    }
}

#[test]
fn unavailable_capture_cannot_contain_fields() {
    let fields = [Field::new(b"Cookie", b"synthetic=value")];
    assert_eq!(
        HeaderBlock::try_from_fields(&fields, Coverage::Unavailable(Gap::NotExposed), limits())
            .err(),
        Some(Rejection::UnavailableWithFields)
    );
}

#[test]
fn field_count_is_limited_before_field_validation() {
    let fields = [Field::new(b"invalid name", b"value")];
    let budget = HeaderLimits {
        max_fields: 0,
        ..limits()
    };
    assert_eq!(
        HeaderBlock::try_from_fields(&fields, Coverage::Complete, budget).err(),
        Some(Rejection::FieldCountLimit)
    );
}

#[test]
fn exact_byte_limits_succeed_and_each_smaller_limit_rejects() {
    let fields = [Field::new(b"X-A", b"12")];
    let exact = HeaderLimits {
        max_fields: 1,
        max_name_bytes: 3,
        max_value_bytes: 2,
        max_total_bytes: 5,
    };
    assert!(HeaderBlock::try_from_fields(&fields, Coverage::Complete, exact).is_ok());
    let cases = [
        (
            HeaderLimits {
                max_name_bytes: 2,
                ..exact
            },
            Rejection::NameBytesLimit { field_index: 0 },
        ),
        (
            HeaderLimits {
                max_value_bytes: 1,
                ..exact
            },
            Rejection::ValueBytesLimit { field_index: 0 },
        ),
        (
            HeaderLimits {
                max_total_bytes: 4,
                ..exact
            },
            Rejection::TotalBytesLimit { field_index: 0 },
        ),
    ];
    for (budget, expected) in cases {
        assert_eq!(
            HeaderBlock::try_from_fields(&fields, Coverage::Complete, budget).err(),
            Some(expected)
        );
    }
}

#[test]
fn aggregate_budget_counts_names_values_and_repeated_fields() {
    let fields = [Field::new(b"X-A", b"12"), Field::new(b"X-A", b"345")];
    let budget = HeaderLimits {
        max_total_bytes: 10,
        ..limits()
    };
    assert_eq!(
        HeaderBlock::try_from_fields(&fields, Coverage::Complete, budget).err(),
        Some(Rejection::TotalBytesLimit { field_index: 1 })
    );
    assert!(
        HeaderBlock::try_from_fields(
            &fields,
            Coverage::Complete,
            HeaderLimits {
                max_total_bytes: 11,
                ..budget
            }
        )
        .is_ok()
    );
}

#[test]
fn maximum_numeric_budgets_accept_small_input() {
    let fields = [Field::new(b"Cookie", b"synthetic=value")];
    let budget = HeaderLimits {
        max_fields: usize::MAX,
        max_name_bytes: usize::MAX,
        max_value_bytes: usize::MAX,
        max_total_bytes: usize::MAX,
    };
    let block = HeaderBlock::try_from_fields(&fields, Coverage::Complete, budget).unwrap();
    assert_eq!(block.evidence(Header::Cookie).presence(), Presence::Present);
}

#[test]
fn field_names_accept_exactly_the_token_alphabet() {
    let allowed = b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for byte in 0..=u8::MAX {
        let name = [byte];
        let fields = [Field::new(&name, b"")];
        let result = HeaderBlock::try_from_fields(&fields, Coverage::Complete, limits());
        if allowed.contains(&byte) {
            assert!(result.is_ok(), "allowed byte {byte}");
        } else {
            assert_eq!(
                result.err(),
                Some(Rejection::InvalidName { field_index: 0 }),
                "rejected byte {byte}"
            );
        }
    }
    let empty_name = [Field::new(b"", b"")];
    assert_eq!(
        HeaderBlock::try_from_fields(&empty_name, Coverage::Complete, limits()).err(),
        Some(Rejection::InvalidName { field_index: 0 })
    );
}

#[test]
fn field_values_reject_controls_except_horizontal_tab() {
    let rejected = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f";
    for byte in 0..=u8::MAX {
        let value = [byte];
        let fields = [Field::new(b"X-Test", &value)];
        let result = HeaderBlock::try_from_fields(&fields, Coverage::Complete, limits());
        if rejected.contains(&byte) {
            assert_eq!(
                result.err(),
                Some(Rejection::InvalidValue { field_index: 0 }),
                "rejected byte {byte}"
            );
        } else {
            assert!(result.is_ok(), "allowed byte {byte}");
        }
    }
}

#[test]
fn evaluation_keeps_whitespace_and_opaque_bytes_without_copying_values() {
    let value = b" \tSYNTHETIC-\xff\x80 ";
    let fields = [Field::new(b"Cookie", value)];
    let block = HeaderBlock::try_from_fields(&fields, Coverage::Complete, limits()).unwrap();
    let observed = complete_values(&block, Header::Cookie).next().unwrap();
    assert_eq!(observed, value);
    assert!(core::ptr::eq(observed.as_ptr(), value.as_ptr()));
}

#[test]
fn evidence_and_rejections_do_not_echo_untrusted_names_or_values() {
    let fields = [
        Field::new(b"Cookie", b"SYNTHETIC_PRIVATE_VALUE"),
        Field::new(b"SYNTHETIC_PRIVATE_NAME", b"SYNTHETIC_PRIVATE_VALUE"),
    ];
    let block =
        HeaderBlock::try_from_fields(&fields, Coverage::Partial(Gap::PolicyFiltered), limits())
            .unwrap();
    let evidence = block.evidence(Header::Cookie);
    let rendered = format!("{evidence:?}");
    assert!(!rendered.contains("SYNTHETIC_PRIVATE"));
    assert_eq!(evidence.observed_fields(), 1);
    assert_eq!(evidence.presence(), Presence::Present);
    let invalid = [Field::new(
        b"SYNTHETIC_PRIVATE_NAME:",
        b"SYNTHETIC_PRIVATE_VALUE",
    )];
    let error = HeaderBlock::try_from_fields(&invalid, Coverage::Complete, limits())
        .err()
        .unwrap();
    assert_eq!(error, Rejection::InvalidName { field_index: 0 });
    assert!(!format!("{error:?}").contains("SYNTHETIC_PRIVATE"));
}

#[test]
fn lookup_preserves_gaps_even_when_no_values_match() {
    for reason in [
        Gap::LimitReached,
        Gap::NotExposed,
        Gap::TransportLost,
        Gap::InvalidInput,
        Gap::PolicyFiltered,
    ] {
        let fields = [Field::new(b"X-Other", b"synthetic")];
        let partial =
            HeaderBlock::try_from_fields(&fields, Coverage::Partial(reason), limits()).unwrap();
        match partial.lookup(Header::Cookie) {
            HeaderLookup::Partial {
                mut values,
                reason: actual,
            } => {
                assert_eq!(actual, reason);
                assert_eq!(values.next(), None);
            }
            _ => panic!("missing partial values must not look complete"),
        }
        let unavailable =
            HeaderBlock::try_from_fields(&[], Coverage::Unavailable(reason), limits()).unwrap();
        assert!(
            matches!(unavailable.lookup(Header::Cookie), HeaderLookup::Unavailable(actual) if actual == reason)
        );
    }
}

#[test]
fn raw_iterator_keeps_order_and_stays_exhausted() {
    fn require_fused<I: core::iter::FusedIterator>(iterator: I) -> I {
        iterator
    }
    let fields = [
        Field::new(b"Cookie", b"synthetic-a=1"),
        Field::new(b"X-Other", b"synthetic"),
        Field::new(b"cookie", b"synthetic-b=2"),
    ];
    let block = HeaderBlock::try_from_fields(&fields, Coverage::Complete, limits()).unwrap();
    let mut values = require_fused(complete_values(&block, Header::Cookie));
    assert_eq!(values.size_hint(), (0, Some(3)));
    assert_eq!(values.next(), Some(&b"synthetic-a=1"[..]));
    assert_eq!(values.size_hint(), (0, Some(2)));
    assert_eq!(values.next(), Some(&b"synthetic-b=2"[..]));
    assert_eq!(values.size_hint(), (0, Some(0)));
    assert_eq!(values.next(), None);
    assert_eq!(values.next(), None);
}
