use crate::{AuditError, Finding, Status, validate_headers};
use audit_core::{headers::*, hsts::*, response::*};
use reqwest::{Url, header::HeaderMap};

mod content_type;
mod cors;
mod csp;
mod framing;
mod guidance;
mod referrer;

fn finding(id: &'static str, status: Status, detail_key: &'static str) -> Finding {
    let title_key = match id {
        "https" => "check.https",
        "hsts" => "check.hsts",
        "csp" => "check.csp",
        "nosniff" => "check.nosniff",
        "referrer" => "check.referrer",
        "framing" => "check.framing",
        "permissions" => "check.permissions",
        _ => "check.cors",
    };
    Finding {
        id,
        status,
        title_key,
        detail_key,
        guidance_key: guidance::key(id, detail_key),
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}

/// Evaluates one HTTP-client response, not a browser's effective policy.
pub fn evaluate(
    url: &Url,
    status: u16,
    headers: &HeaderMap,
    redirect_stopped: bool,
) -> Result<Vec<Finding>, AuditError> {
    evaluate_chain(url, url, status, headers, redirect_stopped)
}

pub(super) fn evaluate_chain(
    entry: &Url,
    response_url: &Url,
    status: u16,
    headers: &HeaderMap,
    redirect_stopped: bool,
) -> Result<Vec<Finding>, AuditError> {
    validate_headers(headers)?;
    // The collector permits HTTP-to-HTTPS upgrades and refuses downgrades.
    let (transport, detail) = match (entry.scheme(), response_url.scheme()) {
        ("http", "https") => (Status::Warning, "detail.httpsAfterHttp"),
        (_, "https") => (Status::Pass, "detail.https"),
        _ => (Status::Warning, "detail.cleartext"),
    };
    let mut results = vec![finding("https", transport, detail)];
    let policy_checks = [
        "csp",
        "nosniff",
        "referrer",
        "framing",
        "permissions",
        "cors",
    ];
    if redirect_stopped {
        results.extend(
            std::iter::once("hsts")
                .chain(policy_checks)
                .map(|id| finding(id, Status::Review, "detail.redirectStopped")),
        );
        return Ok(results);
    }
    results.push(hsts(response_url, status, headers)?);
    if status == 304 {
        // A cache would combine this metadata with a stored response.
        results.extend(policy_checks.map(|id| finding(id, Status::Review, "detail.notModified")));
        return Ok(results);
    }
    let document = content_type::DocumentType::from_response(status, headers);
    let policies = match document {
        content_type::DocumentType::Html => csp::inspect(headers),
        _ => Ok(csp::Inspection::EMPTY),
    };
    results.push(document.check("csp", || csp::evaluate(headers, policies)));
    results.push(match single(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => {
            finding("nosniff", Status::Pass, "detail.nosniff")
        }
        _ => finding("nosniff", Status::Warning, "detail.nosniffMissing"),
    });
    results.push(document.check("referrer", || referrer::evaluate(headers)));
    results.push(document.check("framing", || framing::evaluate(headers, policies)));
    results.push(document.check("permissions", || {
        if headers.contains_key("permissions-policy") {
            finding("permissions", Status::Review, "detail.permissionsPresent")
        } else {
            finding("permissions", Status::Info, "detail.permissionsMissing")
        }
    }));
    results.push(cors::evaluate(headers));
    Ok(results)
}

fn hsts(url: &Url, status: u16, headers: &HeaderMap) -> Result<Finding, AuditError> {
    if url.scheme() != "https" {
        return Ok(finding("hsts", Status::NotApplicable, "detail.hstsHttp"));
    }
    if url.domain().is_none() {
        return Ok(finding("hsts", Status::NotApplicable, "detail.hstsIp"));
    }
    let fields: Vec<_> = headers
        .iter()
        .map(|(name, value)| RawHeaderField::new(name.as_str().as_bytes(), value.as_bytes()))
        .collect();
    let block = HeaderBlock::try_from_fields(
        &fields,
        HeaderCoverage::Complete,
        HeaderLimits {
            max_fields: crate::MAX_FIELDS,
            max_name_bytes: crate::MAX_HEADER_BYTES,
            max_value_bytes: crate::MAX_VALUE_BYTES,
            max_total_bytes: crate::MAX_HEADER_BYTES,
        },
    )
    .map_err(|_| AuditError::HeadersLimit)?;
    let observation = ResponseHeaderObservation::try_new(
        block,
        ResponseContext {
            scope: AuditScope::Included,
            correlation: ContextAgreement::Confirmed,
            section: ResponseSection::MainHead,
            status: Some(status),
            view: ResponseView::NetworkMessage,
            origin: ResponseOrigin::ResourceServer,
            transport: TransportSecurity::VerifiedTls,
            host: HostKind::DomainName,
            representation: HeaderRepresentation::Preserved,
            order: HeaderOrder::Unknown,
        },
    )
    .map_err(|_| AuditError::Response)?;
    let (result, detail) = match assess_hsts_input(&observation) {
        HstsInput::Missing(_) => (Status::Warning, "detail.hstsMissing"),
        HstsInput::NotAssessed(_) => (Status::Review, "detail.hstsUncertain"),
        HstsInput::Ready { value, .. } => {
            let mut scratch = [HstsDirectiveSlot::EMPTY; 64];
            match parse_hsts(
                &value,
                HstsParseLimits {
                    max_value_bytes: crate::MAX_VALUE_BYTES,
                    max_directives: 64,
                    max_duplicate_work: 65_536,
                },
                &mut scratch,
            ) {
                HstsParseResult::Invalid(_) => (Status::Warning, "detail.hstsInvalid"),
                HstsParseResult::Limited(_) => (Status::Review, "detail.hstsLimited"),
                HstsParseResult::Valid(v) => match v.max_age() {
                    HstsMaxAge::Seconds(0) => (Status::Warning, "detail.hstsDisabled"),
                    _ => (Status::Pass, "detail.hsts"),
                },
            }
        }
    };
    Ok(finding("hsts", result, detail))
}
