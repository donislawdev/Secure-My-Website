use crate::{
    AuditError, Finding, ObservedHsts, ObservedSettings, Status, auth::RequestAuthentication,
    certificate::CertificateSummary, checks, evidence::SettingFact, text::Language,
    validate_headers,
};
use audit_core::{headers::*, hsts::*, response::*};
use reqwest::{Url, header::HeaderMap};

pub(crate) mod caa;
pub(crate) mod cache;
pub(crate) mod content_type;
pub(crate) mod cookies;
pub(crate) mod cors;
pub(crate) mod csp;
pub(crate) mod date;
pub(crate) mod disclosure;
pub(crate) mod dnssec;
pub(crate) mod exposed_files;
mod framing;
pub(crate) mod integrity_policy;
pub(crate) mod ipv6;
pub(crate) mod isolation;
pub(crate) mod legacy;
pub(crate) mod mail;
pub(crate) mod mta_sts;
pub(crate) mod old_tls;
mod permissions;
pub(crate) mod preload_list;
pub(crate) mod redirect;
mod referrer;
mod renewal;
pub(crate) mod reporting;
pub(crate) mod securitytxt;
mod subresources;

/// An HSTS lifetime below six months (15,768,000 seconds) is judged short.
const HSTS_MIN_SECONDS: u64 = 15_768_000;
/// The shortest lifetime the HSTS preload list accepts, one year.
const PRELOAD_MIN_SECONDS: u64 = 31_536_000;

/// Most serious first.
const fn rank(status: Status) -> u8 {
    match status {
        Status::Warning => 0,
        Status::Review => 1,
        Status::Info => 2,
        Status::Pass => 3,
        Status::NotApplicable => 4,
    }
}

/// The first rows about a list kept within the budget of a report: how many there were, and
/// how many of them the list leaves out. `labels` are the text keys of the two.
fn totals(
    language: Language,
    labels: [&'static str; 2],
    seen: u16,
    listed: usize,
) -> Vec<(String, String)> {
    let row = |key, count: usize| (language.text(key).to_owned(), count.to_string());
    let seen = usize::from(seen);
    let mut rows = vec![row(labels[0], seen)];
    if seen > listed {
        rows.push(row(labels[1], seen - listed));
    }
    rows
}

fn finding(id: &'static str, status: Status, detail_key: &'static str) -> Finding {
    Finding {
        id,
        status,
        title_key: checks::title_key(id),
        detail_key,
        guidance_key: checks::guidance_key(id, detail_key),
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

/// Whether the final response is a page whose HTML the checks read.
pub(crate) fn reads_page(status: u16, headers: &HeaderMap) -> bool {
    (200..300).contains(&status)
        && matches!(
            content_type::DocumentType::inspect(status, headers).0,
            content_type::DocumentType::Html
        )
}

/// Evaluates one HTTP-client response, not a browser's effective policy.
pub fn evaluate(
    url: &Url,
    status: u16,
    headers: &HeaderMap,
    redirect_stopped: bool,
) -> Result<Vec<Finding>, AuditError> {
    evaluate_chain(
        url,
        url,
        status,
        headers,
        redirect_stopped,
        &mut ObservedSettings::default(),
    )
}

pub(super) fn evaluate_chain(
    entry: &Url,
    response_url: &Url,
    status: u16,
    headers: &HeaderMap,
    redirect_stopped: bool,
    settings: &mut ObservedSettings,
) -> Result<Vec<Finding>, AuditError> {
    evaluate_response(
        entry,
        response_url,
        status,
        headers,
        redirect_stopped,
        settings,
        Chain::new(RequestAuthentication::None),
    )
}

/// How the requests of one audit were sent, and what the checks collect from
/// every response, redirects included. Browsers store cookies from each of
/// them, and each one shows its headers to anyone who requests it, whatever
/// the status.
pub(crate) struct Chain {
    authentication: RequestAuthentication,
    cookies: cookies::Collector,
    disclosure: disclosure::Collector,
    /// Whether the first redirect over https sent HSTS the preload list accepts.
    /// The list reads that response, not the page it leads to.
    first_secure_redirect: Option<bool>,
}

impl Chain {
    pub(crate) fn new(authentication: RequestAuthentication) -> Self {
        Self {
            authentication,
            cookies: cookies::Collector::default(),
            disclosure: disclosure::Collector::default(),
            first_secure_redirect: None,
        }
    }

    /// A redirect the audit followed.
    pub(crate) fn observe_redirect(&mut self, url: &Url, status: u16, headers: &HeaderMap) {
        self.cookies.observe(url, headers);
        self.disclosure.observe(headers, false);
        if self.first_secure_redirect.is_none() && url.scheme() == "https" && url.domain().is_some()
        {
            self.first_secure_redirect =
                Some(read_hsts(status, headers).is_ok_and(|hsts| hsts.preload_ready()));
        }
    }
}

/// The final response, with what the chain already collected from earlier
/// responses of the same audit.
pub(super) fn evaluate_response(
    entry: &Url,
    response_url: &Url,
    status: u16,
    headers: &HeaderMap,
    redirect_stopped: bool,
    settings: &mut ObservedSettings,
    mut chain: Chain,
) -> Result<Vec<Finding>, AuditError> {
    let mut results = evaluate_policies(
        entry,
        response_url,
        status,
        headers,
        redirect_stopped,
        settings,
    )?;
    if chain.first_secure_redirect == Some(false)
        && let Some(slot) = results
            .iter_mut()
            .find(|f| f.detail_key == "detail.hstsPreloadHeader")
    {
        *slot = finding("hsts", Status::Review, "detail.hstsPreloadFirstResponse");
    }
    let sets_cookie = chain.cookies.observe(response_url, headers);
    chain.disclosure.observe(headers, true);
    if let Some(generator) = settings.page.as_ref().and_then(|p| p.generator.as_deref()) {
        chain.disclosure.observe_generator(generator);
    }
    results.push(chain.cookies.finish(settings));
    results.push(chain.disclosure.finish(settings));
    results.push(cache::evaluate(
        chain.authentication,
        status,
        headers,
        sets_cookie,
        settings,
    ));
    // Last, because it reads a request of its own, not this response. The scan
    // replaces it once it has checked http://<host>/.
    results.push(redirect::pending(entry));
    results.push(securitytxt::pending(entry));
    results.push(caa::pending(entry));
    results.push(dnssec::pending());
    results.push(ipv6::pending());
    results.extend(mail::pending());
    results.push(mta_sts::pending());
    // Only when the scan asks for them, which replaces these.
    results.push(preload_list::pending());
    results.push(exposed_files::pending());
    Ok(results)
}

/// The page came over HTTPS or it did not, and what its certificate says about it.
fn transport(entry: &Url, response_url: &Url, certificate: Option<&CertificateSummary>) -> Finding {
    // The collector permits HTTP-to-HTTPS upgrades and refuses downgrades. Moving a
    // visitor from HTTP to HTTPS is what a site should do. Only HSTS protects that
    // first request, and the HSTS check judges it.
    let reached = match (entry.scheme(), response_url.scheme()) {
        ("http", "https") => (Status::Pass, "detail.httpsAfterHttp"),
        (_, "https") => (Status::Pass, "detail.https"),
        _ => return finding("https", Status::Warning, "detail.cleartext"),
    };
    // A result has one text, so a problem with the certificate outranks the pass texts.
    let renewal = certificate.and_then(|found| renewal::assess(found, date::now()));
    let incomplete = certificate.is_some_and(|found| found.chain_incomplete);
    let (status, detail) = match renewal {
        Some(ending @ (Status::Warning, _)) => ending,
        _ if incomplete => (Status::Warning, "detail.certificateChain"),
        other => other.unwrap_or(reached),
    };
    finding("https", status, detail)
}

fn evaluate_policies(
    entry: &Url,
    response_url: &Url,
    status: u16,
    headers: &HeaderMap,
    redirect_stopped: bool,
    settings: &mut ObservedSettings,
) -> Result<Vec<Finding>, AuditError> {
    validate_headers(headers)?;
    let mut results = vec![transport(
        entry,
        response_url,
        settings.certificate.as_ref(),
    )];
    let policy_checks = [
        "csp",
        "nosniff",
        "referrer",
        "framing",
        "permissions",
        "cors",
        "isolation",
        "legacy",
        "mixed",
        "integrity",
        "cspload",
        "reporting",
    ];
    if redirect_stopped {
        results.extend(
            std::iter::once("hsts")
                .chain(policy_checks)
                .map(|id| finding(id, Status::Review, "detail.redirectStopped")),
        );
        return Ok(results);
    }
    results.push(hsts(response_url, status, headers, settings)?);
    if status == 304 {
        // A cache would combine this metadata with a stored response.
        results.extend(policy_checks.map(|id| finding(id, Status::Review, "detail.notModified")));
        return Ok(results);
    }
    let (document, declared) = content_type::DocumentType::inspect(status, headers);
    settings.content_type = Some(declared);
    // CSP meta elements of the page are further enforced policies.
    let meta = settings
        .page
        .as_ref()
        .map(|page| page.meta_values.clone())
        .unwrap_or_default();
    let combined = csp::with_meta(headers, &meta);
    let csp_headers = match &combined {
        Ok(Some(combined)) => combined,
        _ => headers,
    };
    let policies = match (document, &combined) {
        (content_type::DocumentType::Html, Err(issue)) => Err(*issue),
        (content_type::DocumentType::Html, Ok(_)) => csp::inspect(csp_headers, settings),
        _ => Ok(csp::Inspection::EMPTY),
    };
    let assessable = policies.is_ok();
    results.push(document.check("csp", || {
        csp::evaluate(csp_headers, policies, !meta.is_empty(), &mut settings.facts)
    }));
    results.push(match single(headers, "x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => {
            if matches!(document, content_type::DocumentType::Unknown) {
                finding("nosniff", Status::Review, "detail.nosniffTypeUncertain")
            } else {
                finding("nosniff", Status::Pass, "detail.nosniff")
            }
        }
        _ => {
            let mut fields = headers.get_all("x-content-type-options").iter();
            settings.nosniff = Some(match (fields.next(), fields.next()) {
                (None, _) => "observed.absent",
                (_, Some(_)) => "observed.repeated",
                _ => "observed.nosniffInvalid",
            });
            finding("nosniff", Status::Warning, "detail.nosniffMissing")
        }
    });
    let referrer_meta = settings
        .page
        .as_ref()
        .and_then(|page| page.referrer_meta.clone());
    results.push(document.check("referrer", || {
        referrer::evaluate(headers, referrer_meta.as_deref())
    }));
    results.push(document.check("framing", || framing::evaluate(headers, policies, settings)));
    results.push(document.check("permissions", || permissions::evaluate(headers, settings)));
    cors::collect_facts(headers, &mut settings.facts);
    results.push(cors::evaluate(headers, settings));
    results.push(isolation::evaluate(
        response_url,
        document,
        headers,
        settings,
    ));
    results.push(legacy::evaluate(headers, settings));
    let upgrades = csp::upgrades_requests(csp_headers);
    let has_policy = headers.contains_key("content-security-policy")
        || headers.contains_key("content-security-policy-report-only")
        || !meta.is_empty();
    if let Some(page) = settings.page.as_mut()
        && page.csp_load.is_some()
    {
        page.csp_load = Some(csp::fit::page_load(
            headers,
            &meta,
            &page.code,
            page.code_more,
            response_url,
            upgrades,
            assessable,
        ));
    }
    let page = settings.page.as_ref();
    results.push(document.check("mixed", || {
        subresources::mixed(page, response_url, upgrades)
    }));
    // Only a page that was read has its scripts and stylesheets to judge.
    let code = page
        .filter(|page| page.csp_load.is_some())
        .map(|page| page.code.as_slice());
    let integrity_policies = integrity_policy::inspect(headers, code);
    results.push(document.check("integrity", || {
        subresources::integrity(page, integrity_policies.as_ref())
    }));
    results.push(document.check("cspload", || {
        subresources::csp_load(page, has_policy, assessable)
    }));
    // Reporting is set up per document, like the policies that use it.
    let found = matches!(document, content_type::DocumentType::Html)
        .then(|| reporting::inspect(csp_headers, response_url))
        .flatten();
    results.push(document.check("reporting", || reporting::evaluate(found.as_ref())));
    settings.reporting = found;
    settings.integrity_policy = integrity_policies;
    Ok(results)
}

fn hsts(
    url: &Url,
    status: u16,
    headers: &HeaderMap,
    settings: &mut ObservedSettings,
) -> Result<Finding, AuditError> {
    if url.scheme() != "https" {
        return Ok(finding("hsts", Status::NotApplicable, "detail.hstsHttp"));
    }
    if url.domain().is_none() {
        return Ok(finding("hsts", Status::NotApplicable, "detail.hstsIp"));
    }
    let reading = read_hsts(status, headers)?;
    let (result, detail) = match reading {
        HstsReading::Missing => (Status::Warning, "detail.hstsMissing"),
        HstsReading::Uncertain => (Status::Review, "detail.hstsUncertain"),
        HstsReading::Invalid => (Status::Warning, "detail.hstsInvalid"),
        HstsReading::Limited => (Status::Review, "detail.hstsLimited"),
        HstsReading::Valid {
            max_age,
            include_subdomains,
            preload,
        } => {
            settings.facts.push(SettingFact::new(
                "fact.hsts.preload",
                if preload {
                    "value.flagPresent"
                } else {
                    "value.flagAbsent"
                },
            ));
            settings.hsts = Some(ObservedHsts {
                max_age_seconds: max_age.map(|seconds| seconds.to_string()),
                include_subdomains,
            });
            match max_age {
                Some(0) => (Status::Warning, "detail.hstsDisabled"),
                _ if preload && !reading.preload_ready() => {
                    (Status::Review, "detail.hstsPreloadRequirements")
                }
                // The redirect chain and the check of http:// settle the rest.
                _ if preload => (Status::Pass, "detail.hstsPreloadHeader"),
                // Six months, the Mozilla HTTP Observatory minimum. A short
                // lifetime is normal while rolling HSTS out.
                Some(seconds) if seconds < HSTS_MIN_SECONDS => (Status::Review, "detail.hstsShort"),
                _ => (Status::Pass, "detail.hsts"),
            }
        }
    };
    Ok(finding("hsts", result, detail))
}

/// What the HSTS header of one response says.
enum HstsReading {
    Missing,
    Uncertain,
    Invalid,
    Limited,
    Valid {
        /// None for a number too large for u64.
        max_age: Option<u64>,
        include_subdomains: bool,
        preload: bool,
    },
}

impl HstsReading {
    /// A lifetime, subdomain coverage and preload flag the preload list accepts.
    fn preload_ready(&self) -> bool {
        matches!(
            self,
            Self::Valid {
                max_age,
                include_subdomains: true,
                preload: true,
            } if max_age.is_none_or(|seconds| seconds >= PRELOAD_MIN_SECONDS)
        )
    }
}

fn read_hsts(status: u16, headers: &HeaderMap) -> Result<HstsReading, AuditError> {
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
    Ok(match assess_hsts_input(&observation) {
        HstsInput::Missing(_) => HstsReading::Missing,
        HstsInput::NotAssessed(_) => HstsReading::Uncertain,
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
                HstsParseResult::Invalid(_) => HstsReading::Invalid,
                HstsParseResult::Limited(_) => HstsReading::Limited,
                HstsParseResult::Valid(v) => HstsReading::Valid {
                    max_age: match v.max_age() {
                        HstsMaxAge::Seconds(seconds) => Some(seconds),
                        HstsMaxAge::ExceedsU64 => None,
                    },
                    include_subdomains: v.include_subdomains(),
                    preload: v.preload_flag(),
                },
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    fn inspect(
        fields: &[(&'static str, &str)],
        status: u16,
        stopped: bool,
    ) -> (Vec<Finding>, ObservedSettings) {
        let url = Url::parse("https://example.test").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        for (name, value) in fields {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        let mut settings = ObservedSettings::default();
        let findings =
            evaluate_chain(&url, &url, status, &headers, stopped, &mut settings).unwrap();
        (findings, settings)
    }

    #[test]
    fn only_a_cookie_the_final_response_keeps_marks_it_for_the_cache_check() {
        type Fields = &'static [(&'static str, &'static str)];
        const SC: &str = "set-cookie";
        let url = Url::parse("https://example.test/").unwrap();
        let map = |fields: Fields| {
            let mut headers = HeaderMap::new();
            for (name, value) in fields {
                headers.append(*name, HeaderValue::from_static(value));
            }
            headers
        };
        let cases: [(Fields, Fields, &str); 6] = [
            (
                &[],
                &[(SC, "sid=1; Secure; HttpOnly")],
                "detail.cacheCookieShared",
            ),
            (
                &[],
                &[(SC, "sid=1; Max-Age=0"), (SC, "lang=pl")],
                "detail.cacheCookieShared",
            ),
            (&[], &[(SC, "sid=1; Max-Age=0")], "detail.cacheNoMarker"),
            (
                &[],
                &[(SC, "theme=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT")],
                "detail.cacheNoMarker",
            ),
            // Rejected: the prefix requires Secure.
            (&[], &[(SC, "__Host-sid=1; Path=/")], "detail.cacheNoMarker"),
            // Only the final response is read by the cache check.
            (&[(SC, "hop=1")], &[], "detail.cacheNoMarker"),
        ];
        for (redirect, fields, expected) in cases {
            let mut chain = Chain::new(RequestAuthentication::None);
            chain.observe_redirect(&url, 301, &map(redirect));
            let mut headers = map(fields);
            headers.insert("content-type", HeaderValue::from_static("text/html"));
            let mut settings = ObservedSettings::default();
            let findings =
                evaluate_response(&url, &url, 200, &headers, false, &mut settings, chain).unwrap();
            let cache = findings.iter().find(|f| f.id == "cache").unwrap();
            assert_eq!(cache.detail_key, expected, "{redirect:?} {fields:?}");
            assert_eq!(
                settings.cache.unwrap().shared_cookie.is_some(),
                expected != "detail.cacheNoMarker"
            );
        }
    }

    #[test]
    fn declared_content_type_preserves_scope_and_handles_the_display_limit() {
        use crate::DeclaredContentType;
        let exact = format!("x/{}", "a".repeat(253));
        let long = format!("{exact}b");
        for (field, status, stopped, expected, csp_detail) in [
            (
                exact.as_str(),
                200,
                false,
                Some(DeclaredContentType::MediaType(exact.clone())),
                "detail.documentOnly",
            ),
            (
                long.as_str(),
                200,
                false,
                Some(DeclaredContentType::Limited),
                "detail.documentOnly",
            ),
            (
                "text/*",
                200,
                false,
                Some(DeclaredContentType::MediaType("text/*".into())),
                "detail.contentTypeUncertain",
            ),
            (
                "Text/HTML; x=private-canary",
                204,
                false,
                Some(DeclaredContentType::MediaType("text/html".into())),
                "detail.noDocument",
            ),
            (
                "application/json",
                205,
                false,
                Some(DeclaredContentType::MediaType("application/json".into())),
                "detail.noDocument",
            ),
            ("text/html", 304, false, None, "detail.notModified"),
            ("text/html", 302, true, None, "detail.redirectStopped"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_str(field).unwrap());
            let url = Url::parse("https://example.test").unwrap();
            let mut settings = ObservedSettings::default();
            let findings =
                evaluate_chain(&url, &url, status, &headers, stopped, &mut settings).unwrap();
            assert_eq!(settings.content_type, expected);
            assert_eq!(findings[2].detail_key, csp_detail);
        }
    }

    #[test]
    fn permissions_preserve_declared_sources_and_keep_other_header_data_private() {
        use crate::evidence::PermissionScope::*;
        use crate::evidence::{PermissionPolicy, Permissions};
        fn parsed(settings: &ObservedSettings) -> &Permissions {
            let PermissionPolicy::Parsed(features) =
                &settings.permission_policies.as_ref().unwrap().enforced
            else {
                panic!("expected parsed enforcing settings");
            };
            features
        }
        const POLICY: &str = "permissions-policy";
        let (findings, settings) = inspect(
            &[(
                POLICY,
                r#"camera=();report-to=private-canary, microphone=(self "https://MEDIA.example:443/" "https://*.media.example:8443" "https://media.example"), geolocation=(?1 * self)"#,
            )],
            200,
            false,
        );
        assert_eq!(findings[6].detail_key, "detail.permissionsAnyOrigin");
        let p = parsed(&settings);
        assert_eq!(p.camera, Empty);
        assert_eq!(
            p.microphone,
            Sources {
                includes_self: true,
                origins: vec![
                    "https://*.media.example:8443".into(),
                    "https://media.example".into()
                ],
                unrecognized: false,
            }
        );
        assert_eq!(p.geolocation, AnyOrigin);
        assert!(
            !serde_json::to_string(&settings)
                .unwrap()
                .contains("private-canary")
        );
        for (fields, expected) in [
            (vec![(POLICY, "camera=self, camera=()")], Empty),
            (
                vec![(POLICY, "camera=self"), (POLICY, "microphone=()")],
                SelfOnly,
            ),
            (
                vec![(POLICY, "camera=self"), (POLICY, "camera=*")],
                Unassessed,
            ),
            (
                vec![(POLICY, r#"fullscreen="camera=*, microphone=self""#)],
                Undeclared,
            ),
            (
                vec![(POLICY, r#"camera=("https://example.test/private")"#)],
                Unassessed,
            ),
            (vec![(POLICY, "camera=?1")], Unassessed),
            (
                vec![(POLICY, "camera=(self ?1)")],
                Sources {
                    includes_self: true,
                    origins: vec![],
                    unrecognized: true,
                },
            ),
            (
                vec![(
                    POLICY,
                    r#"camera=("https://ok.test" "https://bad.test/?private-canary")"#,
                )],
                Sources {
                    includes_self: false,
                    origins: vec!["https://ok.test".into()],
                    unrecognized: true,
                },
            ),
        ] {
            let (_, s) = inspect(&fields, 200, false);
            assert_eq!(parsed(&s).camera, expected);
        }
        for (policy, detail) in [
            (
                "camera=*, broken=(".to_owned(),
                "detail.permissionsUnassessed",
            ),
            (
                format!("camera=*, x=\"{}\"", "a".repeat(4096)),
                "detail.permissionsLimited",
            ),
        ] {
            let (f, s) = inspect(&[(POLICY, &policy)], 200, false);
            assert_eq!(f[6].detail_key, detail);
            assert!(matches!(
                s.permission_policies.unwrap().enforced,
                PermissionPolicy::Invalid | PermissionPolicy::Limited
            ));
        }
        for (status, stopped) in [(204, false), (205, false), (304, false), (302, true)] {
            let (_, s) = inspect(
                &[
                    (POLICY, "camera=*"),
                    ("permissions-policy-report-only", "camera=()"),
                ],
                status,
                stopped,
            );
            assert!(s.permission_policies.is_none());
        }
    }

    #[test]
    fn permission_modes_keep_independent_limits_errors_and_duplicate_features() {
        use crate::evidence::{PermissionPolicies, PermissionPolicy, PermissionScope, Permissions};
        const ENFORCED: &str = "permissions-policy";
        const REPORTED: &str = "permissions-policy-report-only";
        let parsed = PermissionPolicy::Parsed(Permissions {
            camera: PermissionScope::Empty,
            ..Permissions::for_inspection()
        });
        // Exactly 4096 bytes, including the ignored parameter, are accepted per mode.
        let boundary = format!("camera=();x=\"{}\"", "a".repeat(4082));
        assert_eq!(boundary.len(), 4096);
        for (value, state) in [
            ("camera=*, broken=(".to_owned(), PermissionPolicy::Invalid),
            (format!("{boundary} "), PermissionPolicy::Limited),
            (boundary, parsed.clone()),
        ] {
            for (name, other) in [(ENFORCED, REPORTED), (REPORTED, ENFORCED)] {
                let (findings, settings) =
                    inspect(&[(name, &value), (other, "camera=()")], 200, false);
                let policies = settings.permission_policies.unwrap();
                let (changed, preserved) = if name == ENFORCED {
                    (policies.enforced, policies.report_only)
                } else {
                    (policies.report_only, policies.enforced)
                };
                // Both modes parsed and the enforced one restricts the camera.
                let expected = if state == parsed {
                    Status::Pass
                } else {
                    Status::Review
                };
                assert_eq!(changed, state);
                assert_eq!(preserved, parsed);
                assert_eq!(findings[6].status, expected);
            }
        }
        let (findings, settings) = inspect(&[(REPORTED, "camera=()")], 200, false);
        assert_eq!(findings[6].detail_key, "detail.permissionsReportOnly");
        assert_eq!(findings[6].status, Status::Info);
        assert_eq!(
            settings.permission_policies.unwrap(),
            PermissionPolicies {
                enforced: PermissionPolicy::Missing,
                report_only: parsed.clone(),
            }
        );
        let (_, settings) = inspect(
            &[
                (ENFORCED, "camera=()"),
                (REPORTED, "camera=self"),
                (REPORTED, "camera=*"),
            ],
            200,
            false,
        );
        let policies = settings.permission_policies.unwrap();
        assert_eq!(policies.enforced, parsed);
        let PermissionPolicy::Parsed(reported) = policies.report_only else {
            panic!("expected parsed policy");
        };
        assert_eq!(reported.camera, PermissionScope::Unassessed);
        let (_, settings) = inspect(&[(REPORTED, "")], 200, false);
        assert_eq!(
            settings.permission_policies.unwrap().report_only,
            PermissionPolicy::Parsed(Permissions::for_inspection())
        );
        let (findings, settings) = inspect(&[], 200, false);
        assert_eq!(findings[6].status, Status::Info);
        assert_eq!(
            settings.permission_policies.unwrap(),
            PermissionPolicies {
                enforced: PermissionPolicy::Missing,
                report_only: PermissionPolicy::Missing,
            }
        );
    }

    #[test]
    fn cors_lists_preserve_custom_names_without_copying_header_values() {
        let fields = [
            ("vary", "Accept"),
            ("vary", "oRIgin"),
            ("access-control-allow-methods", "GET, get, PATCH, PATCH"),
            (
                "access-control-allow-headers",
                "aUThOrIzAtIoN, x-private-canary",
            ),
            ("x-private-canary", "secret-value-canary"),
        ];
        let (results, s) = inspect(&fields, 200, false);
        assert_eq!(results[7].detail_key, "detail.corsMissing");
        let values: Vec<_> = s
            .facts
            .iter()
            .filter(|f| f.belongs_to("cors"))
            .map(|f| f.value_key)
            .collect();
        assert_eq!(values, ["value.varyOrigin"]);
        assert_eq!(
            serde_json::to_value(s.cors_requests.as_ref().unwrap()).unwrap(),
            serde_json::json!({
                "methods":{"names":["GET","get","PATCH"]},
                "headers":{"names":["authorization","x-private-canary"]}
            })
        );
        assert!(
            !serde_json::to_string(&s)
                .unwrap()
                .contains("secret-value-canary")
        );
        for (vary, expected) in [
            ("*, Origin", "value.varyAll"),
            ("X-Origin", "value.originNotListed"),
            ("Origin, broken token", "value.unassessed"),
            (&format!("Origin{}", ",".repeat(64)), "value.unassessed"),
        ] {
            let (_, s) = inspect(&[("vary", vary)], 200, false);
            assert!(
                s.facts
                    .contains(&SettingFact::new("fact.cors.vary", expected))
            );
        }
        for (status, stopped) in [(304, false), (302, true)] {
            assert!(
                !inspect(&fields, status, stopped)
                    .1
                    .facts
                    .iter()
                    .any(|f| f.belongs_to("cors"))
            );
        }
    }

    #[test]
    fn csp_facts_keep_modes_fallbacks_and_policy_boundaries() {
        for (policy, wildcard) in [
            ("default-src *; script-src 'self'", false),
            ("script-src *", true),
            ("script-src *; script-src-elem", false),
            ("script-src https://example.test/private/*", false),
        ] {
            let (_, s) = inspect(
                &[
                    ("content-security-policy", policy),
                    ("content-security-policy-report-only", "script-src *"),
                ],
                200,
                false,
            );
            assert!(
                s.facts
                    .contains(&SettingFact::new("fact.csp.mode", "value.bothPolicies"))
            );
            assert!(s.facts.contains(&SettingFact::new(
                "fact.csp.elementWildcard",
                if wildcard {
                    "value.flagPresent"
                } else {
                    "value.flagAbsent"
                }
            )));
        }
        let (_, s) = inspect(
            &[(
                "content-security-policy",
                "default-src *; img-src 'self' data: https://cdn.example.test; script-src 'nonce-private-canary'",
            )],
            200,
            false,
        );
        assert!(
            s.display_rows("csp", crate::text::Language::En)
                .iter()
                .any(|(label, sources)| label.ends_with("img-src") && sources.contains("data:"))
        );
        assert!(
            !serde_json::to_string(&s)
                .unwrap()
                .contains("private-canary")
        );
        let (_, s) = inspect(
            &[("content-security-policy", "script-src *, script-src 'none'")],
            200,
            false,
        );
        assert_eq!(s.facts.iter().filter(|f| f.belongs_to("csp")).count(), 1);
    }

    #[test]
    fn csp_host_details_keep_directive_boundaries_and_bounded_independent_modes() {
        use crate::text::Language;
        let inspect_hosts = |value: &str| {
            let (_, settings) = inspect(
                &[
                    ("content-security-policy", value),
                    (
                        "content-security-policy-report-only",
                        "img-src https://report.example.test",
                    ),
                ],
                200,
                false,
            );
            assert!(settings.csp.as_ref().unwrap().valid());
            settings
        };
        let s = inspect_hosts(
            "script-src https://CDN.test/a https://cdn.test/b https://cdn.test 'nonce-private-canary'; script-src https://ignored.test; img-src *.images.test:*",
        );
        let encoded = serde_json::to_value(&s).unwrap();
        let p = &encoded["csp"]["enforced"]["policies"][0];
        assert_eq!(
            p["hostSources"]["script-src"],
            serde_json::json!([
                {"source":"https://cdn.test","pathOmitted":true},
                {"source":"https://cdn.test","pathOmitted":false},
            ])
        );
        assert_eq!(p["hostSources"]["img-src"][0]["source"], "*.images.test:*");
        assert!(!encoded.to_string().contains("private-canary"));
        assert!(!encoded.to_string().contains("ignored.test"));
        for language in [Language::En, Language::Pl] {
            let rows = s.display_rows("csp", language);
            assert!(rows.iter().any(|(_, value)| {
                value.contains(
                    &language
                        .text("csp.hostPathOmitted")
                        .replace("{source}", "https://cdn.test"),
                )
            }));
            assert!(
                rows.iter()
                    .any(|(_, value)| value == language.text("csp.hostScope"))
            );
        }
        for (value, limited) in [
            (
                format!(
                    "img-src {}",
                    (0..64)
                        .map(|i| format!("h{i}.test"))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                false,
            ),
            (
                format!(
                    "img-src {}",
                    (0..65)
                        .map(|i| format!("h{i}.test"))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                true,
            ),
            (format!("img-src {}", "a".repeat(2048)), false),
            (format!("img-src {}", "a".repeat(2049)), true),
            (format!("img-src {}; font-src b", "a".repeat(2048)), true),
            (format!("img-src {}; font-src a", "a".repeat(2047)), false),
        ] {
            let s = inspect_hosts(&value);
            let inventory = s.csp.unwrap();
            assert_eq!(
                matches!(inventory.enforced, Some(crate::PolicyList::Limit)),
                limited
            );
            assert!(matches!(
                inventory.report_only,
                Some(crate::PolicyList::Policies(_))
            ));
        }
        let s = inspect_hosts("default-src 'self'; img-src 'nonce-private-canary'");
        assert_eq!(
            serde_json::to_value(s).unwrap()["csp"]["enforced"]["policies"][0]["hostSources"],
            serde_json::json!({})
        );
    }

    #[test]
    fn csp_limits_and_unsupported_syntax_are_independent_for_each_mode() {
        let full = ["script-src 'self'; img-src data:; frame-ancestors 'none'; font-src https:";
            32]
            .join(",");
        let more_sources = full.replacen("img-src data:", "img-src data: https:", 1);
        for (report_only, state) in [
            (full.as_str(), "complete"),
            (more_sources.as_str(), "limit"),
            ("img-src \"quoted\"", "unsupported"),
            (", ; ,", "empty"),
        ] {
            let (findings, s) = inspect(
                &[
                    ("content-security-policy", "frame-ancestors 'self'"),
                    ("content-security-policy-report-only", report_only),
                ],
                200,
                false,
            );
            assert_eq!(findings[5].detail_key, "detail.framingCspSelf");
            let inventory = s.csp.unwrap();
            assert!(inventory.valid());
            let json = serde_json::to_value(inventory).unwrap();
            assert_eq!(json["enforced"]["policies"].as_array().unwrap().len(), 1);
            match state {
                "complete" => {
                    assert_eq!(json["reportOnly"]["policies"].as_array().unwrap().len(), 32)
                }
                "empty" => assert!(
                    json["reportOnly"]["policies"]
                        .as_array()
                        .unwrap()
                        .is_empty()
                ),
                _ => assert_eq!(json["reportOnly"], state),
            }
        }
        let (findings, s) = inspect(
            &[
                ("content-security-policy", "frame-ancestors \"bad\""),
                (
                    "content-security-policy-report-only",
                    "frame-ancestors 'none'",
                ),
            ],
            200,
            false,
        );
        assert_eq!(findings[5].detail_key, "detail.framingCspUncertain");
        assert!(matches!(
            s.csp.unwrap().report_only,
            Some(crate::PolicyList::Policies(_))
        ));
    }

    #[test]
    fn preload_is_a_validated_flag_and_the_duration_target_applies_only_to_submission() {
        for (policy, flag, detail) in [
            ("max-age=1; x=\"; preload\"", false, "detail.hstsShort"),
            ("max-age=1; preload=true", false, "detail.hstsShort"),
            ("max-age=15767999", false, "detail.hstsShort"),
            ("max-age=15768000", false, "detail.hsts"),
            ("max-age=1; PRELOAD", true, "detail.hstsPreloadRequirements"),
            (
                "max-age=31535999; preload; includesubdomains",
                true,
                "detail.hstsPreloadRequirements",
            ),
            (
                "max-age=31536000; preload",
                true,
                "detail.hstsPreloadRequirements",
            ),
            (
                "max-age=31536000; preload; includesubdomains",
                true,
                "detail.hstsPreloadHeader",
            ),
            (
                "max-age=99999999999999999999; preload; includesubdomains",
                true,
                "detail.hstsPreloadHeader",
            ),
            ("max-age=0; preload", true, "detail.hstsDisabled"),
        ] {
            let (f, s) = inspect(&[("strict-transport-security", policy)], 200, false);
            assert_eq!(f[1].detail_key, detail, "{policy}");
            assert!(s.facts.contains(&SettingFact::new(
                "fact.hsts.preload",
                if flag {
                    "value.flagPresent"
                } else {
                    "value.flagAbsent"
                }
            )));
        }
    }

    #[test]
    fn csp_meta_elements_are_judged_as_further_enforced_policies() {
        let url = Url::parse("https://example.test/").unwrap();
        let run = |header: Option<&'static str>, meta: &[&str], id: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("text/html"));
            if let Some(value) = header {
                headers.insert("content-security-policy", HeaderValue::from_static(value));
            }
            let mut settings = ObservedSettings {
                page: Some(crate::page::PageContent {
                    bytes: 100,
                    end: crate::page::PageEnd::Complete,
                    meta_policies: u8::try_from(meta.len()).unwrap(),
                    insecure: None,
                    external: None,
                    csp_load: None,
                    code: Vec::new(),
                    code_more: false,
                    referrer_meta: None,
                    generator: None,
                    meta_values: meta.iter().map(ToString::to_string).collect(),
                    folders: crate::page::folders::Folders::default(),
                    source_maps: crate::page::source_maps::SourceMaps::default(),
                }),
                ..ObservedSettings::default()
            };
            let chain = Chain::new(RequestAuthentication::None);
            let findings =
                evaluate_response(&url, &url, 200, &headers, false, &mut settings, chain).unwrap();
            findings
                .into_iter()
                .find(|f| f.id == id)
                .unwrap()
                .detail_key
        };
        const STRICT: &str = "script-src 'self'; object-src 'none'; base-uri 'none'";
        assert_eq!(run(None, &[], "csp"), "detail.cspMissing");
        // Without a header, a meta policy is judged as the same header would be.
        assert_eq!(run(None, &[STRICT], "csp"), run(Some(STRICT), &[], "csp"));
        assert_ne!(run(None, &[STRICT], "csp"), "detail.cspMissing");
        let weak = "script-src 'self' 'unsafe-inline'";
        assert_eq!(run(None, &[weak], "csp"), run(Some(weak), &[], "csp"));
        // Directives browsers ignore in a meta element are removed first.
        assert_eq!(
            run(
                None,
                &["frame-ancestors 'none'; report-uri /r; sandbox"],
                "csp"
            ),
            run(Some(" "), &[], "csp")
        );
        // A comma, too many elements or a value over the limit is not assessed.
        assert_eq!(
            run(None, &["script-src 'self', a"], "csp"),
            "detail.cspUncertain"
        );
        assert_eq!(run(None, &[STRICT; 17], "csp"), "detail.cspLimited");
        let long = format!("script-src {}", "a".repeat(crate::MAX_VALUE_BYTES));
        assert_eq!(run(None, &[&long], "csp"), "detail.cspLimited");
        // Frame protection reads only headers: frame-ancestors in meta does nothing.
        assert_eq!(
            run(None, &["frame-ancestors 'none'"], "framing"),
            run(None, &[], "framing")
        );
    }

    #[test]
    fn the_first_https_redirect_must_carry_the_preload_header_too() {
        const READY: &str = "max-age=31536000; includeSubDomains; preload";
        let headers = |hsts: Option<&'static str>| {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("text/html"));
            if let Some(value) = hsts {
                headers.insert("strict-transport-security", HeaderValue::from_static(value));
            }
            headers
        };
        let secure = Url::parse("https://example.test/").unwrap();
        let plain = Url::parse("http://example.test/").unwrap();
        let last = Url::parse("https://www.example.test/").unwrap();
        for (redirect, hsts, expected) in [
            (&secure, Some(READY), "detail.hstsPreloadHeader"),
            (&secure, None, "detail.hstsPreloadFirstResponse"),
            (
                &secure,
                Some("max-age=31536000"),
                "detail.hstsPreloadFirstResponse",
            ),
            // Over http a redirect cannot carry HSTS. The final response is the first https one.
            (&plain, None, "detail.hstsPreloadHeader"),
        ] {
            let mut chain = Chain::new(RequestAuthentication::None);
            chain.observe_redirect(redirect, 301, &headers(hsts));
            let mut settings = ObservedSettings::default();
            let findings = evaluate_response(
                redirect,
                &last,
                200,
                &headers(Some(READY)),
                false,
                &mut settings,
                chain,
            )
            .unwrap();
            let found = findings.iter().find(|f| f.id == "hsts").unwrap();
            assert_eq!(found.detail_key, expected, "{redirect} {hsts:?}");
        }
    }

    #[test]
    fn live_settings_preserve_validated_scalars_without_copying_header_values() {
        let url = Url::parse("https://example.test").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));
        headers.insert("x-frame-options", HeaderValue::from_static("SameOrigin"));
        for (policy, seconds, subdomains) in [
            ("max-age=000", Some("0"), false),
            (
                "max-age=31536000; includeSubDomains; x=secret-canary",
                Some("31536000"),
                true,
            ),
            (
                "max-age=18446744073709551615",
                Some("18446744073709551615"),
                false,
            ),
            ("max-age=18446744073709551616", None, false),
        ] {
            headers.insert(
                "strict-transport-security",
                HeaderValue::from_static(policy),
            );
            let mut settings = ObservedSettings::default();
            let findings = evaluate_chain(&url, &url, 200, &headers, false, &mut settings).unwrap();
            let hsts = settings.hsts.as_ref().unwrap();
            assert_eq!(hsts.max_age_seconds.as_deref(), seconds);
            assert_eq!(hsts.include_subdomains, subdomains);
            assert_eq!(settings.framing, Some("observed.xfoSameOrigin"));
            assert_eq!(settings.nosniff, Some("observed.absent"));
            assert!(
                !serde_json::to_string(&settings)
                    .unwrap()
                    .contains("secret-canary")
            );
            assert!(
                !serde_json::to_string(&findings)
                    .unwrap()
                    .contains("maxAgeSeconds")
            );
        }
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=1;max-age=2"),
        );
        headers.insert(
            "x-content-type-options",
            HeaderValue::from_static("secret-canary"),
        );
        headers.insert(
            "content-security-policy",
            HeaderValue::from_static("frame-ancestors 'self'"),
        );
        let mut settings = ObservedSettings::default();
        evaluate_chain(&url, &url, 200, &headers, false, &mut settings).unwrap();
        assert!(settings.hsts.is_none());
        assert!(settings.framing.is_none());
        assert_eq!(settings.nosniff, Some("observed.nosniffInvalid"));
        headers.append(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        let mut settings = ObservedSettings::default();
        evaluate_chain(&url, &url, 200, &headers, false, &mut settings).unwrap();
        assert_eq!(settings.nosniff, Some("observed.repeated"));
        for (status, stopped) in [(304, false), (302, true)] {
            let mut settings = ObservedSettings::default();
            evaluate_chain(&url, &url, status, &headers, stopped, &mut settings).unwrap();
            assert!(
                settings.nosniff.is_none() && settings.framing.is_none() && settings.hsts.is_none()
            );
        }
    }
}
