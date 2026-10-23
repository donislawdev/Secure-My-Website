use audit_core::headers::{HeaderBlock, HeaderCoverage, HeaderLimits, RawHeaderField};
use audit_core::hsts::{
    HstsDirectiveSlot, HstsInput, HstsMaxAge, HstsParseLimit, HstsParseLimits, HstsParseResult,
    HstsSyntaxError, assess_hsts_input, parse_hsts,
};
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

fn generous_limits() -> HstsParseLimits {
    HstsParseLimits {
        max_value_bytes: 16_384,
        max_directives: 16,
        max_duplicate_work: 4096,
    }
}

fn parse_with(
    bytes: &[u8],
    limits: HstsParseLimits,
    scratch: &mut [HstsDirectiveSlot],
) -> HstsParseResult {
    let fields = [RawHeaderField::new(b"Strict-Transport-Security", bytes)];
    let headers = HeaderBlock::try_from_fields(
        &fields,
        HeaderCoverage::Complete,
        HeaderLimits {
            max_fields: 1,
            max_name_bytes: 32,
            max_value_bytes: bytes.len(),
            max_total_bytes: bytes.len() + 32,
        },
    )
    .unwrap();
    let observation = ResponseHeaderObservation::try_new(headers, confirmed_context()).unwrap();
    match assess_hsts_input(&observation) {
        HstsInput::Ready { value, .. } => parse_hsts(&value, limits, scratch),
        _ => panic!("synthetic field must qualify for parsing"),
    }
}

fn parse(bytes: &[u8]) -> HstsParseResult {
    parse_with(
        bytes,
        generous_limits(),
        &mut [HstsDirectiveSlot::EMPTY; 16],
    )
}

fn assert_valid(result: HstsParseResult, age: HstsMaxAge, subdomains: bool, unknown: usize) {
    match result {
        HstsParseResult::Valid(directives) => {
            assert_eq!(directives.max_age(), age);
            assert_eq!(directives.include_subdomains(), subdomains);
            assert_eq!(directives.unknown_directives(), unknown);
        }
        other => panic!("expected complete directives, received {other:?}"),
    }
}

#[test]
fn parses_a_complete_field_into_owned_directives() {
    assert_valid(
        parse(b"max-age=31536000; includeSubDomains; synthetic=token"),
        HstsMaxAge::Seconds(31_536_000),
        true,
        1,
    );
}

#[test]
fn legal_whitespace_empty_segments_and_order_preserve_facts() {
    for (bytes, age, subdomains, unknown) in [
        (&b"max-age=0"[..], 0, false, 0),
        (&b" ;\t; MaX-AgE \t= \"00012\" ; ; "[..], 12, false, 0),
        (&b"includeSubDomains; max-age=0"[..], 0, true, 0),
        (
            &b"x=\"\"; MAX-AGE=1; preload; INCLUDESUBDOMAINS"[..],
            1,
            true,
            2,
        ),
        (
            &b"max-age=1; include-sub-domains; includeSubDomainsx"[..],
            1,
            false,
            2,
        ),
    ] {
        assert_valid(parse(bytes), HstsMaxAge::Seconds(age), subdomains, unknown);
    }
}

#[test]
fn empty_fields_and_similar_names_do_not_supply_required_max_age() {
    for bytes in [
        &b""[..],
        &b" ; \t; ;"[..],
        &b"max-agex=1"[..],
        &b"includeSubDomains"[..],
        &b"x=\"max-age=1\""[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::MissingMaxAge)
        );
    }
}

#[test]
fn malformed_grammar_precedes_semantic_errors_in_that_value() {
    for bytes in [
        &b"max-age="[..],
        &b"max-age=\"x"[..],
        &b"max-age=\"0\"extra"[..],
        &b"max-age=abc=1"[..],
        &b"max-age=1,2"[..],
        &b"max-age=1 x"[..],
        &b"max-age=1 (comment)"[..],
        &b"\"max-age\"=1"[..],
        &b"max-age=1; includeSubDomains="[..],
        &b"max-age=1; x=\"unterminated"[..],
        &b"max-age=1; x=\"a\" \"b\""[..],
        &b"max-age=1; x="[..],
        &b"max-age=1; =x"[..],
        &b"max-age=1; x/y=z"[..],
        &b"max-age=1;\xc2\xa0x"[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::MalformedDirective)
        );
    }
}

#[test]
fn recognized_directives_validate_their_own_meaning() {
    for bytes in [
        &b"max-age"[..],
        &b"max-age=\"\""[..],
        &b"max-age=+1"[..],
        &b"max-age=-1"[..],
        &b"max-age=1.5"[..],
        &b"max-age=1e3"[..],
        &b"max-age=0x10"[..],
        &b"max-age=\" 1\""[..],
        &b"max-age=\"1\t\""[..],
        &b"max-age=\"\xd9\xa1\""[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::InvalidMaxAge)
        );
    }
    for bytes in [
        &b"max-age=1; includeSubDomains=1"[..],
        &b"max-age=1; includeSubDomains=\"\""[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::InvalidIncludeSubDomains)
        );
    }
}

#[test]
fn decimal_range_is_not_saturated_or_confused_with_zero() {
    assert_valid(
        parse(b"max-age=18446744073709551615"),
        HstsMaxAge::Seconds(u64::MAX),
        false,
        0,
    );
    for bytes in [
        &b"max-age=18446744073709551616"[..],
        &b"max-age=\"184467440737095516160000\""[..],
    ] {
        assert_valid(parse(bytes), HstsMaxAge::ExceedsU64, false, 0);
    }
    let zeros = "0".repeat(4096);
    assert_valid(
        parse(format!("max-age={zeros}").as_bytes()),
        HstsMaxAge::Seconds(0),
        false,
        0,
    );
    assert_valid(
        parse(format!("max-age=\"{zeros}1\"").as_bytes()),
        HstsMaxAge::Seconds(1),
        false,
        0,
    );
}

#[test]
fn non_digit_after_overflow_is_invalid() {
    for bytes in [
        &b"max-age=18446744073709551616x"[..],
        &b"max-age=\"18446744073709551616\\x\""[..],
        &b"max-age=x18446744073709551616"[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::InvalidMaxAge)
        );
    }
}

#[test]
fn repeated_known_names_invalidate_the_whole_field() {
    for bytes in [
        &b"max-age=1; MAX-AGE=2"[..],
        &b"max-age=1; max-age="[..],
        &b"max-age=1; includeSubDomains; INCLUDESUBDOMAINS"[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::DuplicateDirective)
        );
    }
}

#[test]
fn duplicate_unknown_names_make_the_whole_field_invalid() {
    for bytes in [
        &b"max-age=1; synthetic; synthetic=other"[..],
        &b"max-age=1; SYNTHETIC=\"\"; synthetic"[..],
        &b"synthetic; Synthetic; max-age=1"[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::DuplicateDirective)
        );
    }
}

#[test]
fn quoting_uses_bytes_and_single_character_pairs() {
    // Hex fixtures represent source bytes rather than language escapes.
    let cases: &[(&[u8], Option<HstsMaxAge>, bool)] = &[
        (
            &[0x22, 0x5c, 0x30, 0x22],
            Some(HstsMaxAge::Seconds(0)),
            true,
        ),
        (
            &[0x22, 0x5c, 0x31, 0x32, 0x22],
            Some(HstsMaxAge::Seconds(12)),
            true,
        ),
        (&[0x22, 0x5c, 0x6e, 0x22], None, true),
        (&[0x22, 0x30, 0x09, 0x22], None, true),
        (&[0x22, 0x80, 0x22], None, true),
        (&[0x22, 0x5c, 0x80, 0x22], None, false),
        (&[0x22, 0x5c, 0x5c, 0x22], None, true),
        (&[0x22, 0x5c, 0x22, 0x22], None, true),
        (&[0x22, 0x5c], None, false),
        (&[0x22], None, false),
    ];
    for &(value, age, well_formed) in cases {
        let mut numeric = b"max-age=".to_vec();
        numeric.extend_from_slice(value);
        if let Some(age) = age {
            assert_valid(parse(&numeric), age, false, 0);
        } else {
            assert_eq!(
                parse(&numeric),
                HstsParseResult::Invalid(if well_formed {
                    HstsSyntaxError::InvalidMaxAge
                } else {
                    HstsSyntaxError::MalformedDirective
                })
            );
        }
        let mut extension = b"max-age=1;x=".to_vec();
        extension.extend_from_slice(value);
        if well_formed {
            assert_valid(parse(&extension), HstsMaxAge::Seconds(1), false, 1);
        } else {
            assert_eq!(
                parse(&extension),
                HstsParseResult::Invalid(HstsSyntaxError::MalformedDirective)
            );
        }
    }
    assert_valid(
        parse(br#"max-age=1;x="a;,=b\"\\";y=token"#),
        HstsMaxAge::Seconds(1),
        false,
        2,
    );
}

#[test]
fn every_literal_quoted_byte_respects_the_header_boundary() {
    for byte in u8::MIN..=u8::MAX {
        let mut bytes = b"max-age=1;x=\"".to_vec();
        bytes.extend_from_slice(&[byte, b'"']);
        if byte.is_ascii_control() && byte != b'\t' {
            let fields = [RawHeaderField::new(b"Strict-Transport-Security", &bytes)];
            let result = HeaderBlock::try_from_fields(
                &fields,
                HeaderCoverage::Complete,
                HeaderLimits {
                    max_fields: 1,
                    max_name_bytes: 32,
                    max_value_bytes: 64,
                    max_total_bytes: 96,
                },
            );
            assert!(result.is_err());
        } else if byte == b'"' || byte == b'\\' {
            assert_eq!(
                parse(&bytes),
                HstsParseResult::Invalid(HstsSyntaxError::MalformedDirective)
            );
        } else {
            assert_valid(parse(&bytes), HstsMaxAge::Seconds(1), false, 1);
        }
    }
}

#[test]
fn all_token_punctuation_is_accepted_as_an_extension_name() {
    for byte in b"!#$%&'*+-.^_\x60|~" {
        let mut bytes = b"max-age=1;".to_vec();
        bytes.push(*byte);
        assert_valid(parse(&bytes), HstsMaxAge::Seconds(1), false, 1);
    }
    for bytes in [&b"max-age=1;\x80"[..], &b"max-age=\x80"[..]] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::MalformedDirective)
        );
    }
}

#[test]
fn value_limit_counts_raw_quotes_pairs_and_empty_segments() {
    for bytes in [
        &b"max-age=1"[..],
        &b"max-age=\"\\1\""[..],
        &b"; ; max-age=1; ; "[..],
    ] {
        let mut limits = generous_limits();
        limits.max_value_bytes = bytes.len();
        assert_valid(
            parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
            HstsMaxAge::Seconds(1),
            false,
            0,
        );
        limits.max_value_bytes -= 1;
        assert_eq!(
            parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
            HstsParseResult::Limited(HstsParseLimit::ValueBytes)
        );
    }
    let mut limits = generous_limits();
    limits.max_value_bytes = 0;
    assert_eq!(
        parse_with(b"", limits, &mut []),
        HstsParseResult::Invalid(HstsSyntaxError::MissingMaxAge)
    );
    assert_eq!(
        parse_with(b"x", limits, &mut []),
        HstsParseResult::Limited(HstsParseLimit::ValueBytes)
    );
}

#[test]
fn capacity_and_work_limits_never_return_partial_directives() {
    let bytes = b"max-age=1;x";
    let mut limits = generous_limits();
    limits.max_directives = 1;
    assert_eq!(
        parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
        HstsParseResult::Limited(HstsParseLimit::DirectiveCapacity)
    );
    limits.max_directives = 16;
    assert_eq!(
        parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 1]),
        HstsParseResult::Limited(HstsParseLimit::DirectiveCapacity)
    );
    limits.max_duplicate_work = 0;
    assert_eq!(
        parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
        HstsParseResult::Limited(HstsParseLimit::DuplicateWork)
    );
    assert_valid(
        parse_with(b"max-age=1", limits, &mut [HstsDirectiveSlot::EMPTY; 1]),
        HstsMaxAge::Seconds(1),
        false,
        0,
    );
    limits.max_directives = 0;
    assert_eq!(
        parse_with(b"max-age=1", limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
        HstsParseResult::Limited(HstsParseLimit::DirectiveCapacity)
    );
    assert_eq!(
        parse_with(b" ;\t; ", limits, &mut []),
        HstsParseResult::Invalid(HstsSyntaxError::MissingMaxAge)
    );
}

#[test]
fn duplicate_budget_charges_lengths_and_input_order_exactly() {
    for (bytes, work, expected) in [
        (&b"max-age=1;x"[..], 1, None),
        (&b"max-age=1;a;bb"[..], 3, None),
        (
            &b"max-age=1;X;x"[..],
            4,
            Some(HstsSyntaxError::DuplicateDirective),
        ),
        (&b"max-age=1;aaaa;aaab"[..], 7, None),
    ] {
        let mut limits = generous_limits();
        limits.max_duplicate_work = work;
        let result = parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]);
        if let Some(error) = expected {
            assert_eq!(result, HstsParseResult::Invalid(error));
        } else {
            assert_valid(
                result,
                HstsMaxAge::Seconds(1),
                false,
                if work == 1 { 1 } else { 2 },
            );
        }
        limits.max_duplicate_work -= 1;
        assert_eq!(
            parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
            HstsParseResult::Limited(HstsParseLimit::DuplicateWork)
        );
    }
}

#[test]
fn boundary_capacity_duplicate_and_value_errors_follow_the_planned_order() {
    let mut limits = generous_limits();
    assert_eq!(
        parse_with(b"bad@name", limits, &mut []),
        HstsParseResult::Invalid(HstsSyntaxError::MalformedDirective)
    );
    let duplicate = b"max-age=1;MAX-AGE=";
    assert_eq!(
        parse_with(duplicate, limits, &mut [HstsDirectiveSlot::EMPTY; 1]),
        HstsParseResult::Limited(HstsParseLimit::DirectiveCapacity)
    );
    limits.max_duplicate_work = 0;
    assert_eq!(
        parse_with(duplicate, limits, &mut [HstsDirectiveSlot::EMPTY; 2]),
        HstsParseResult::Limited(HstsParseLimit::DuplicateWork)
    );
    limits.max_duplicate_work = 8;
    assert_eq!(
        parse_with(duplicate, limits, &mut [HstsDirectiveSlot::EMPTY; 2]),
        HstsParseResult::Invalid(HstsSyntaxError::DuplicateDirective)
    );
}

#[test]
fn extreme_configuration_uses_only_actual_scratch_capacity() {
    let limits = HstsParseLimits {
        max_value_bytes: usize::MAX,
        max_directives: usize::MAX,
        max_duplicate_work: usize::MAX,
    };
    assert_valid(
        parse_with(b"max-age=1;x", limits, &mut [HstsDirectiveSlot::EMPTY; 2]),
        HstsMaxAge::Seconds(1),
        false,
        1,
    );
    assert_eq!(
        parse_with(b"max-age=1;x;y", limits, &mut [HstsDirectiveSlot::EMPTY; 2]),
        HstsParseResult::Limited(HstsParseLimit::DirectiveCapacity)
    );
}

#[test]
fn scratch_reuse_discards_offsets_and_facts_after_every_outcome() {
    let mut scratch = [HstsDirectiveSlot::EMPTY; 16];
    let long = format!(
        "max-age=12;x=\"{}\";far_name;includeSubDomains",
        "a".repeat(1024)
    );
    assert_valid(
        parse_with(long.as_bytes(), generous_limits(), &mut scratch),
        HstsMaxAge::Seconds(12),
        true,
        2,
    );
    for bytes in [
        &b"max-age=1;x;X"[..],
        &b"max-age=1;x=\"unfinished"[..],
        &b"max-age=1;x;y"[..],
        &b"max-age=1"[..],
    ] {
        let mut limits = generous_limits();
        limits.max_directives = 2;
        let expected = parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 16]);
        assert_eq!(parse_with(bytes, limits, &mut scratch), expected);
        assert_valid(
            parse_with(b"max-age=0;y", generous_limits(), &mut scratch),
            HstsMaxAge::Seconds(0),
            false,
            1,
        );
    }
}

#[test]
fn selected_truncation_boundaries_have_independent_expected_results() {
    for bytes in [&b"max-age=0"[..], &b"max-age=0;"[..], &b"max-age=\"0\""[..]] {
        assert_valid(parse(bytes), HstsMaxAge::Seconds(0), false, 0);
    }
    for bytes in [
        &b"max-age="[..],
        &b"max-age=\""[..],
        &b"max-age=\"0"[..],
        &b"max-age=\"0\"extra"[..],
        &b"max-age=\"0\\"[..],
    ] {
        assert_eq!(
            parse(bytes),
            HstsParseResult::Invalid(HstsSyntaxError::MalformedDirective)
        );
    }
}

#[test]
fn bounded_prefix_corpus_is_repeatable_with_monotonic_resources() {
    let corpus: &[&[u8]] = &[
        b"max-age=1;X;x",
        b"max-age=\"12\\3\";x=\"a;b\\\"\";y",
        b"max-age=18446744073709551616x",
        b"max-age=0;includeSubDomains=;",
        b" ; ;\t",
        b"max-age=1;x=\"\x80\"",
    ];
    let mut scratch = [HstsDirectiveSlot::EMPTY; 4];
    for full in corpus {
        for length in 0..=full.len() {
            let bytes = &full[..length];
            for count in 0..=4 {
                for work in [0, 1, 3, 16, 64] {
                    let limits = HstsParseLimits {
                        max_value_bytes: 64,
                        max_directives: count,
                        max_duplicate_work: work,
                    };
                    let result = parse_with(bytes, limits, &mut scratch);
                    assert_eq!(
                        result,
                        parse_with(bytes, limits, &mut [HstsDirectiveSlot::EMPTY; 4])
                    );
                    if !matches!(result, HstsParseResult::Limited(_)) {
                        assert_eq!(result, parse(bytes));
                    }
                }
            }
        }
    }
}

#[test]
fn scalar_results_outlive_input_and_exclude_extension_text() {
    let results = {
        let private = b"max-age=1;synthetic-private-marker=\"synthetic-private-marker\"".to_vec();
        let invalid = b"max-age=1;x=\"synthetic-private-marker".to_vec();
        let mut limits = generous_limits();
        limits.max_duplicate_work = 0;
        [
            parse(&private),
            parse(&invalid),
            parse_with(&private, limits, &mut [HstsDirectiveSlot::EMPTY; 16]),
        ]
    };
    assert!(matches!(results[0], HstsParseResult::Valid(_)));
    assert!(matches!(results[1], HstsParseResult::Invalid(_)));
    assert!(matches!(results[2], HstsParseResult::Limited(_)));
    assert!(!format!("{results:?}").contains("synthetic-private-marker"));
}

#[test]
fn first_field_selection_and_qualification_evidence_are_preserved() {
    let fields = [
        RawHeaderField::new(b"Strict-Transport-Security", b"max-age=invalid"),
        RawHeaderField::new(b"Strict-Transport-Security", b"max-age=12"),
    ];
    let headers = HeaderBlock::try_from_fields(
        &fields,
        HeaderCoverage::Complete,
        HeaderLimits {
            max_fields: 2,
            max_name_bytes: 32,
            max_value_bytes: 64,
            max_total_bytes: 192,
        },
    )
    .unwrap();
    let observation = ResponseHeaderObservation::try_new(headers, confirmed_context()).unwrap();
    let input = assess_hsts_input(&observation);
    let before = input.evidence();
    assert_eq!(before.header().observed_fields(), 2);
    match &input {
        HstsInput::Ready { value, evidence } => {
            assert_eq!(
                parse_hsts(
                    value,
                    generous_limits(),
                    &mut [HstsDirectiveSlot::EMPTY; 16]
                ),
                HstsParseResult::Invalid(HstsSyntaxError::InvalidMaxAge)
            );
            assert_eq!(*evidence, before);
        }
        _ => panic!("ordered complete fields must qualify"),
    }
    assert_eq!(input.evidence(), before);
}
