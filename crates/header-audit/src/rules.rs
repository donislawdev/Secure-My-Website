use crate::{AuditError, Finding, Status, validate_headers};
use audit_core::{headers::*, hsts::*, response::*};
use reqwest::{Url, header::HeaderMap};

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
    validate_headers(headers)?;
    let tls = url.scheme() == "https";
    let html = single(headers, "content-type").is_some_and(|v| {
        let mime = v.split(';').next().unwrap_or_default().trim();
        mime.eq_ignore_ascii_case("text/html") || mime.eq_ignore_ascii_case("application/xhtml+xml")
    });
    let mut results = vec![finding(
        "https",
        if tls { Status::Pass } else { Status::Warning },
        if tls {
            "detail.https"
        } else {
            "detail.cleartext"
        },
    )];
    if redirect_stopped {
        results.extend(
            [
                "hsts",
                "csp",
                "nosniff",
                "referrer",
                "framing",
                "permissions",
                "cors",
            ]
            .map(|id| finding(id, Status::Review, "detail.redirectStopped")),
        );
        return Ok(results);
    }
    results.push(hsts(url, status, headers)?);
    results.push(if !html {
        finding("csp", Status::NotApplicable, "detail.documentOnly")
    } else if headers.contains_key("content-security-policy") {
        finding("csp", Status::Review, "detail.cspPresent")
    } else if headers.contains_key("content-security-policy-report-only") {
        finding("csp", Status::Warning, "detail.cspReportOnly")
    } else {
        finding("csp", Status::Warning, "detail.cspMissing")
    });
    results.push(match single(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => {
            finding("nosniff", Status::Pass, "detail.nosniff")
        }
        _ => finding("nosniff", Status::Warning, "detail.nosniffMissing"),
    });
    results.push(if !html {
        finding("referrer", Status::NotApplicable, "detail.documentOnly")
    } else {
        match single(headers, "referrer-policy") {
            Some(
                "no-referrer" | "same-origin" | "strict-origin" | "strict-origin-when-cross-origin",
            ) => finding("referrer", Status::Pass, "detail.referrer"),
            Some(_) => finding("referrer", Status::Review, "detail.referrerReview"),
            None => finding("referrer", Status::Info, "detail.referrerMissing"),
        }
    });
    results.push(if !html {
        finding("framing", Status::NotApplicable, "detail.documentOnly")
    } else if single(headers, "x-frame-options")
        .is_some_and(|v| v.eq_ignore_ascii_case("deny") || v.eq_ignore_ascii_case("sameorigin"))
    {
        finding("framing", Status::Pass, "detail.framing")
    } else if headers.contains_key("content-security-policy") {
        finding("framing", Status::Review, "detail.framingCsp")
    } else {
        finding("framing", Status::Warning, "detail.framingMissing")
    });
    results.push(if !html {
        finding("permissions", Status::NotApplicable, "detail.documentOnly")
    } else if headers.contains_key("permissions-policy") {
        finding("permissions", Status::Review, "detail.permissionsPresent")
    } else {
        finding("permissions", Status::Info, "detail.permissionsMissing")
    });
    results.push(if !headers.contains_key("access-control-allow-origin") {
        finding("cors", Status::Info, "detail.corsMissing")
    } else if single(headers, "access-control-allow-origin") == Some("*")
        && single(headers, "access-control-allow-credentials") == Some("true")
    {
        finding("cors", Status::Review, "detail.corsWildcardCredentials")
    } else {
        finding("cors", Status::Review, "detail.corsPresent")
    });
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
