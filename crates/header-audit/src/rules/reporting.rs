//! Whether the reports a response asks browsers to send can reach anyone.
//!
//! CSP, COOP and COEP name an endpoint, and `Reporting-Endpoints` maps names to
//! addresses (W3C Reporting API). Browsers drop a report whose name has no
//! address, ignore an address that is not https, and ignore the whole header
//! when it is not a valid Structured Fields dictionary. The old `Report-To`
//! header still defines groups for some browsers and for Network Error Logging.
//! Nothing is requested: whether an endpoint answers is not checked.

use super::finding;
use crate::{Finding, Status};
use http::HeaderMap;
use reqwest::Url;
use serde::{Deserialize, Serialize};

/// Names kept per list.
pub const MAX_NAMES: usize = 16;
const MAX_NAME_BYTES: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reporting {
    /// Names in Reporting-Endpoints with an https address.
    pub endpoints: Vec<String>,
    /// Names whose address is not https, which browsers ignore.
    pub insecure_endpoints: Vec<String>,
    /// Reporting-Endpoints was sent, but browsers ignore all of it because it
    /// does not parse, or an address in it because it has no quotes.
    pub endpoints_unreadable: bool,
    /// Group names in the old Report-To header.
    pub legacy_groups: Vec<String>,
    /// Where headers send their reports.
    pub targets: Vec<ReportTarget>,
    /// Targets whose name is too long or has characters that cannot be shown.
    pub other_targets: u32,
    /// Addresses in CSP report-uri, and how many of them are not https.
    pub report_uri: u32,
    pub report_uri_insecure: u32,
    /// More names than the lists keep.
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportTarget {
    pub source: ReportSource,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReportSource {
    Csp,
    CspReportOnly,
    Coop,
    CoopReportOnly,
    Coep,
    CoepReportOnly,
    IntegrityPolicy,
    IntegrityPolicyReportOnly,
    Nel,
}

impl ReportSource {
    pub(crate) fn header(self) -> &'static str {
        match self {
            Self::Csp => "Content-Security-Policy",
            Self::CspReportOnly => "Content-Security-Policy-Report-Only",
            Self::Coop => "Cross-Origin-Opener-Policy",
            Self::CoopReportOnly => "Cross-Origin-Opener-Policy-Report-Only",
            Self::Coep => "Cross-Origin-Embedder-Policy",
            Self::CoepReportOnly => "Cross-Origin-Embedder-Policy-Report-Only",
            Self::IntegrityPolicy => "Integrity-Policy",
            Self::IntegrityPolicyReportOnly => "Integrity-Policy-Report-Only",
            Self::Nel => "NEL",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    Endpoint,
    Legacy,
    Insecure,
    Missing,
}

impl Reporting {
    /// Where a target's reports go, as browsers resolve its name.
    pub(crate) fn resolve(&self, target: &ReportTarget) -> Resolution {
        let named = |list: &[String]| list.contains(&target.name);
        if target.source != ReportSource::Nel && named(&self.endpoints) {
            Resolution::Endpoint
        } else if named(&self.legacy_groups) {
            Resolution::Legacy
        } else if target.source != ReportSource::Nel && named(&self.insecure_endpoints) {
            Resolution::Insecure
        } else {
            Resolution::Missing
        }
    }

    /// The declared endpoints, then where each header sends its reports.
    pub(crate) fn display_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let fill = |key: &str, values: &[(&str, String)]| {
            crate::text::fill(language.text(key), &values.iter().cloned().collect())
        };
        let mut rows = Vec::new();
        if !self.endpoints.is_empty() {
            rows.push(("reporting.endpoints", self.endpoints.join(", ")));
        }
        if !self.insecure_endpoints.is_empty() {
            rows.push((
                "reporting.insecureEndpoints",
                self.insecure_endpoints.join(", "),
            ));
        }
        if self.endpoints_unreadable {
            rows.push((
                "reporting.unreadable",
                language.text("reporting.unreadableValue").to_owned(),
            ));
        }
        if !self.legacy_groups.is_empty() {
            rows.push(("reporting.legacyGroups", self.legacy_groups.join(", ")));
        }
        if !self.targets.is_empty() {
            let targets = self
                .targets
                .iter()
                .map(|target| {
                    let state = match self.resolve(target) {
                        Resolution::Endpoint => "reporting.stateEndpoint",
                        Resolution::Legacy => "reporting.stateLegacy",
                        Resolution::Insecure => "reporting.stateInsecure",
                        Resolution::Missing => "reporting.stateMissing",
                    };
                    fill(
                        "reporting.target",
                        &[
                            ("header", target.source.header().to_owned()),
                            ("name", target.name.clone()),
                            ("state", language.text(state).to_owned()),
                        ],
                    )
                })
                .collect::<Vec<_>>();
            rows.push(("reporting.targets", targets.join("; ")));
        }
        if self.other_targets > 0 {
            rows.push(("reporting.otherTargets", self.other_targets.to_string()));
        }
        if self.report_uri > 0 {
            rows.push((
                "reporting.reportUri",
                fill(
                    "reporting.reportUriCounts",
                    &[
                        ("count", self.report_uri.to_string()),
                        ("insecure", self.report_uri_insecure.to_string()),
                    ],
                ),
            ));
        }
        rows
    }

    pub(crate) fn valid(&self) -> bool {
        let names = |list: &[String]| list.len() <= MAX_NAMES && list.iter().all(|n| shown_name(n));
        names(&self.endpoints)
            && names(&self.insecure_endpoints)
            && names(&self.legacy_groups)
            && self.targets.len() <= MAX_NAMES
            && self.targets.iter().all(|target| shown_name(&target.name))
            && self.report_uri_insecure <= self.report_uri
    }
}

/// A name the report can show: printable ASCII, not empty, bounded.
fn shown_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && name.bytes().all(|b| b.is_ascii_graphic())
}

fn push_name(list: &mut Vec<String>, name: &str, truncated: &mut bool) {
    if list.iter().any(|known| known == name) {
        return;
    }
    if list.len() < MAX_NAMES {
        list.push(name.to_owned());
    } else {
        *truncated = true;
    }
}

/// Reads the reporting setup of a response. `headers` already holds the CSP of
/// the page's meta elements. None when nothing in it asks for reports.
pub(super) fn inspect(headers: &HeaderMap, page: &Url) -> Option<Reporting> {
    let mut reader = Reader {
        headers,
        page,
        found: Reporting::default(),
        any: false,
    };
    reader.read_endpoints();
    reader.read_legacy_groups();
    reader.read_error_logging();
    reader.read_content_policies();
    reader.read_integrity_policies();
    reader.read_isolation_policies();
    reader.any.then_some(reader.found)
}

struct Reader<'a> {
    headers: &'a HeaderMap,
    page: &'a Url,
    found: Reporting,
    /// Something in the response asks for reports.
    any: bool,
}

impl<'a> Reader<'a> {
    fn values(&self, name: &str) -> Vec<&'a str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect()
    }

    fn joined(&self, name: &str) -> Option<String> {
        let values = self.values(name);
        (!values.is_empty()).then(|| values.join(", "))
    }

    fn read_endpoints(&mut self) {
        let Some(value) = self.joined("reporting-endpoints") else {
            return;
        };
        self.any = true;
        let Some(members) = dictionary(&value) else {
            self.found.endpoints_unreadable = true;
            return;
        };
        for (name, value) in members {
            // Browsers skip a member whose value is not a string. A number
            // such as a max_age copied from Report-To changes nothing
            // (www.dropbox.com, 2026-12-10), but an address without quotes
            // is a mistake that loses the endpoint.
            let address = match value {
                Item::Text(address) => address,
                Item::Token(token) if token.contains("://") => {
                    self.found.endpoints_unreadable = true;
                    continue;
                }
                _ => continue,
            };
            let list = if self.reaches_securely(&address) {
                &mut self.found.endpoints
            } else {
                &mut self.found.insecure_endpoints
            };
            push_name(list, &name, &mut self.found.truncated);
        }
    }

    fn read_legacy_groups(&mut self) {
        let Some(value) = self.joined("report-to") else {
            return;
        };
        self.any = true;
        for group in json_objects(&value) {
            let name = group
                .get("group")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("default");
            if shown_name(name) {
                push_name(
                    &mut self.found.legacy_groups,
                    name,
                    &mut self.found.truncated,
                );
            }
        }
    }

    fn read_error_logging(&mut self) {
        let Some(value) = self.joined("nel") else {
            return;
        };
        self.any = true;
        for policy in json_objects(&value) {
            if let Some(name) = policy.get("report_to").and_then(serde_json::Value::as_str) {
                self.add_target(ReportSource::Nel, name);
            }
        }
    }

    fn read_content_policies(&mut self) {
        for (header, source) in [
            ("content-security-policy", ReportSource::Csp),
            (
                "content-security-policy-report-only",
                ReportSource::CspReportOnly,
            ),
        ] {
            for value in self.values(header) {
                for policy in value.split(',') {
                    self.read_content_policy(source, policy);
                }
            }
        }
    }

    /// The first report-to and the first report-uri of one policy. Browsers ignore
    /// a repeated directive.
    fn read_content_policy(&mut self, source: ReportSource, policy: &str) {
        let mut directive = |wanted: &str| {
            let mut directives = policy.split(';').map(str::split_ascii_whitespace);
            let found = directives.find_map(|mut tokens| {
                tokens
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
                    .then_some(tokens)
            });
            self.any |= found.is_some();
            found
        };
        let report_to = directive("report-to");
        let report_uri = directive("report-uri");
        if let Some(endpoint) = report_to.and_then(|mut tokens| tokens.next()) {
            self.add_target(source, endpoint);
        }
        for address in report_uri.into_iter().flatten() {
            self.found.report_uri = self.found.report_uri.saturating_add(1);
            if !self.reaches_securely(address) {
                self.found.report_uri_insecure = self.found.report_uri_insecure.saturating_add(1);
            }
        }
    }

    fn read_integrity_policies(&mut self) {
        for (header, source) in [
            ("integrity-policy", ReportSource::IntegrityPolicy),
            (
                "integrity-policy-report-only",
                ReportSource::IntegrityPolicyReportOnly,
            ),
        ] {
            let members = self.joined(header).and_then(|value| dictionary(&value));
            for (key, value) in members.into_iter().flatten() {
                if let ("endpoints", Item::List(names)) = (key.as_str(), value) {
                    for name in names {
                        self.any = true;
                        self.add_target(source, &name);
                    }
                }
            }
        }
    }

    fn read_isolation_policies(&mut self) {
        for (header, source) in [
            ("cross-origin-opener-policy", ReportSource::Coop),
            (
                "cross-origin-opener-policy-report-only",
                ReportSource::CoopReportOnly,
            ),
            ("cross-origin-embedder-policy", ReportSource::Coep),
            (
                "cross-origin-embedder-policy-report-only",
                ReportSource::CoepReportOnly,
            ),
        ] {
            for value in self.values(header) {
                if let Some(name) = report_to_parameter(value) {
                    self.any = true;
                    self.add_target(source, &name);
                }
            }
        }
    }

    fn add_target(&mut self, source: ReportSource, name: &str) {
        let found = &mut self.found;
        if !shown_name(name) {
            found.other_targets = found.other_targets.saturating_add(1);
            return;
        }
        let known = |t: &ReportTarget| t.source == source && t.name == name;
        if found.targets.iter().any(known) {
            return;
        }
        if found.targets.len() < MAX_NAMES {
            found.targets.push(ReportTarget {
                source,
                name: name.to_owned(),
            });
        } else {
            found.truncated = true;
        }
    }

    /// Whether browsers send reports to this address, which may be relative to the page.
    fn reaches_securely(&self, address: &str) -> bool {
        self.page.join(address).is_ok_and(|url| secure_url(&url))
    }
}

pub(super) fn evaluate(found: Option<&Reporting>) -> Finding {
    let Some(found) = found else {
        return finding("reporting", Status::NotApplicable, "detail.reportingNone");
    };
    let resolved: Vec<_> = found
        .targets
        .iter()
        .map(|target| (target, found.resolve(target)))
        .collect();
    let any = |wanted: Resolution, nel: bool| {
        resolved.iter().any(|(target, resolution)| {
            *resolution == wanted && (nel || target.source != ReportSource::Nel)
        })
    };
    let csp_report_to = found
        .targets
        .iter()
        .any(|t| matches!(t.source, ReportSource::Csp | ReportSource::CspReportOnly));
    let (status, detail) = if any(Resolution::Missing, true) || found.other_targets > 0 {
        (Status::Warning, "detail.reportingUndefined")
    } else if any(Resolution::Insecure, true) {
        (Status::Warning, "detail.reportingInsecure")
    } else if found.endpoints_unreadable {
        (Status::Review, "detail.reportingUnreadable")
    } else if found.report_uri_insecure > 0 {
        (Status::Review, "detail.reportingUriInsecure")
    } else if any(Resolution::Legacy, false) {
        (Status::Review, "detail.reportingLegacy")
    } else if found.report_uri > 0 && !csp_report_to {
        (Status::Info, "detail.reportingUriOnly")
    } else {
        (Status::Pass, "detail.reporting")
    };
    finding("reporting", status, detail)
}

/// https, or http on a loopback host, which browsers also accept.
fn secure_url(url: &Url) -> bool {
    url.scheme() == "https" || (url.scheme() == "http" && crate::page::trustworthy(url))
}

/// The `report-to="name"` parameter of a COOP or COEP value.
fn report_to_parameter(value: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|parameter| {
        let (key, value) = parameter.trim_ascii().split_once('=')?;
        (key.trim_ascii() == "report-to")
            .then(|| sf_string(value.trim_ascii()))
            .flatten()
            .map(|(text, rest)| (text, rest.trim_ascii().is_empty()))
            .and_then(|(text, whole)| whole.then_some(text))
    })
}

/// The JSON objects of a Report-To or NEL value, which lists them with commas.
/// An unreadable value gives none.
fn json_objects(value: &str) -> Vec<serde_json::Map<String, serde_json::Value>> {
    if value.len() > crate::MAX_VALUE_BYTES {
        return Vec::new();
    }
    match serde_json::from_str::<serde_json::Value>(&format!("[{value}]")) {
        Ok(serde_json::Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| match item {
                serde_json::Value::Object(object) => Some(object),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// A Structured Fields dictionary (RFC 9651) as `Reporting-Endpoints` uses it:
/// each member's name and value. None when the text is not a dictionary, which
/// makes browsers ignore the whole header. A later member with the same name
/// replaces an earlier one.
pub(super) fn dictionary(text: &str) -> Option<Vec<(String, Item)>> {
    let mut members: Vec<(String, Item)> = Vec::new();
    let mut rest = text.trim_start_matches(' ');
    if rest.trim_ascii().is_empty() {
        return None;
    }
    loop {
        let (key, after) = sf_key(rest)?;
        rest = after;
        let value = if let Some(after) = rest.strip_prefix('=') {
            let (value, after) = bare_item(after)?;
            rest = after;
            value
        } else {
            Item::Other
        };
        rest = parameters(rest)?;
        members.retain(|(known, _)| *known != key);
        members.push((key, value));
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Some(members);
        }
        rest = rest.strip_prefix(',')?.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return None;
        }
    }
}

fn sf_key(text: &str) -> Option<(String, &str)> {
    let first = text.bytes().next()?;
    if !(first.is_ascii_lowercase() || first == b'*') {
        return None;
    }
    let end = text
        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || "_-.*".contains(c)))
        .unwrap_or(text.len());
    Some((text[..end].to_owned(), &text[end..]))
}

/// The value of a dictionary member.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Item {
    Text(String),
    /// A token, such as script or, written without quotes, an address.
    Token(String),
    /// The tokens of an inner list, without its strings or other items.
    List(Vec<String>),
    /// A number, byte sequence or boolean.
    Other,
}

/// A bare item, or an inner list, with the rest of the text after it.
fn bare_item(text: &str) -> Option<(Item, &str)> {
    if let Some(mut inner) = text.strip_prefix('(') {
        let mut tokens = Vec::new();
        loop {
            inner = inner.trim_start_matches(' ');
            if let Some(rest) = inner.strip_prefix(')') {
                return Some((Item::List(tokens), rest));
            }
            // Inner lists do not nest.
            if inner.starts_with('(') {
                return None;
            }
            let (item, rest) = bare_item(inner)?;
            if let Item::Token(token) = item {
                tokens.push(token);
            }
            inner = parameters(rest)?;
            if !inner.starts_with([' ', ')']) {
                return None;
            }
        }
    }
    if text.starts_with('"') {
        let (value, rest) = sf_string(text)?;
        return Some((Item::Text(value), rest));
    }
    let end = text.find([',', ';', ' ', '\t', ')']).unwrap_or(text.len());
    let word = &text[..end];
    let item = match word.bytes().next()? {
        b'a'..=b'z' | b'A'..=b'Z' | b'*' => Item::Token(word.to_owned()),
        // Numbers, byte sequences and booleans.
        _ => Item::Other,
    };
    Some((item, &text[end..]))
}

/// An sf-string: printable ASCII in quotes, with \" and \\ escapes.
fn sf_string(text: &str) -> Option<(String, &str)> {
    let inner = text.strip_prefix('"')?;
    let mut value = String::new();
    let mut chars = inner.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => return Some((value, &inner[index + 1..])),
            '\\' => match chars.next() {
                Some((_, escaped @ ('"' | '\\'))) => value.push(escaped),
                _ => return None,
            },
            ' '..='~' => value.push(c),
            _ => return None,
        }
    }
    None
}

fn parameters(mut text: &str) -> Option<&str> {
    while let Some(after) = text.strip_prefix(';') {
        let (_, after) = sf_key(after.trim_start_matches(' '))?;
        text = match after.strip_prefix('=') {
            Some(value) => bare_item(value)?.1,
            None => after,
        };
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::{
        Item, ReportSource, Reporting, dictionary, evaluate, inspect, report_to_parameter,
    };
    use crate::Status;
    use http::{HeaderMap, HeaderValue};
    use reqwest::Url;

    #[test]
    fn reporting_endpoints_parse_as_a_structured_fields_dictionary() {
        // None stands for a value that is not a string.
        let some = |pairs: &[(&str, Option<&str>)]| {
            Some(
                pairs
                    .iter()
                    .map(|(k, v)| {
                        let item = v.map_or(Item::Other, |v| Item::Text(v.to_owned()));
                        ((*k).to_owned(), item)
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let cases = [
            (
                r#"csp="https://r.test/csp""#,
                some(&[("csp", Some("https://r.test/csp"))]),
            ),
            (
                r#"a="/x", b="https://r.test/\"q\"";p=1 , *c=?1"#,
                some(&[
                    ("a", Some("/x")),
                    ("b", Some(r#"https://r.test/"q""#)),
                    ("*c", None),
                ]),
            ),
            (r#"a="1", a="2""#, some(&[("a", Some("2"))])),
            ("flag", some(&[("flag", None)])),
            ("a=3600", some(&[("a", None)])),
            (
                r#"a=("x" y;q=1 *z 4), b=tok"#,
                Some(vec![
                    ("a".to_owned(), Item::List(vec!["y".into(), "*z".into()])),
                    ("b".to_owned(), Item::Token("tok".into())),
                ]),
            ),
            (
                "blocked-destinations=(script style), endpoints=()",
                Some(vec![
                    (
                        "blocked-destinations".to_owned(),
                        Item::List(vec!["script".into(), "style".into()]),
                    ),
                    ("endpoints".to_owned(), Item::List(vec![])),
                ]),
            ),
            (
                "csp=https://r.test/csp",
                Some(vec![(
                    "csp".to_owned(),
                    Item::Token("https://r.test/csp".into()),
                )]),
            ),
            ("a=(x (y))", None),
            ("a=(x", None),
            ("a=(x)y", None),
            (r#"A="https://r.test""#, None),
            (r#"a="https://r.test","#, None),
            (r#"a="unterminated"#, None),
            ("a=\"tab\tinside\"", None),
            (r#"a="x" b="y""#, None),
            ("", None),
        ];
        for (text, expected) in cases {
            assert_eq!(dictionary(text), expected, "{text}");
        }
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    fn judged(pairs: &[(&'static str, &'static str)]) -> (Status, &'static str, Option<Reporting>) {
        let page = Url::parse("https://shop.test/").unwrap();
        let found = inspect(&headers(pairs), &page);
        let result = evaluate(found.as_ref());
        (result.status, result.detail_key, found)
    }

    #[test]
    fn each_reporting_setup_gets_the_result_of_the_design_table() {
        const ENDPOINTS: (&str, &str) = (
            "reporting-endpoints",
            r#"csp="https://r.test/csp", old="http://r.test/""#,
        );
        type Headers = &'static [(&'static str, &'static str)];
        let cases: [(Headers, Status, &str); 14] = [
            (&[], Status::NotApplicable, "detail.reportingNone"),
            (
                &[
                    ENDPOINTS,
                    (
                        "content-security-policy",
                        "default-src 'self'; report-to csp",
                    ),
                ],
                Status::Pass,
                "detail.reporting",
            ),
            (
                &[(
                    "content-security-policy",
                    "default-src 'self'; report-to csp",
                )],
                Status::Warning,
                "detail.reportingUndefined",
            ),
            (
                &[
                    ENDPOINTS,
                    (
                        "cross-origin-opener-policy",
                        r#"same-origin; report-to="missing""#,
                    ),
                ],
                Status::Warning,
                "detail.reportingUndefined",
            ),
            (
                &[
                    ENDPOINTS,
                    (
                        "content-security-policy-report-only",
                        "script-src 'self'; report-to old",
                    ),
                ],
                Status::Warning,
                "detail.reportingInsecure",
            ),
            (
                &[("reporting-endpoints", "csp=https://r.test/")],
                Status::Review,
                "detail.reportingUnreadable",
            ),
            (
                &[(
                    "content-security-policy",
                    "default-src 'self'; report-uri http://r.test/csp",
                )],
                Status::Review,
                "detail.reportingUriInsecure",
            ),
            (
                &[
                    (
                        "report-to",
                        r#"{"group":"g","max_age":1,"endpoints":[{"url":"https://r.test/"}]}"#,
                    ),
                    ("content-security-policy", "default-src 'self'; report-to g"),
                ],
                Status::Review,
                "detail.reportingLegacy",
            ),
            (
                &[(
                    "content-security-policy",
                    "default-src 'self'; report-uri /csp-report",
                )],
                Status::Info,
                "detail.reportingUriOnly",
            ),
            (
                &[
                    (
                        "report-to",
                        r#"{"max_age":1,"endpoints":[{"url":"https://r.test/"}]}"#,
                    ),
                    ("nel", r#"{"report_to":"default","max_age":1}"#),
                ],
                Status::Pass,
                "detail.reporting",
            ),
            (
                &[ENDPOINTS, ("nel", r#"{"report_to":"csp","max_age":1}"#)],
                Status::Warning,
                "detail.reportingUndefined",
            ),
            (
                &[
                    ENDPOINTS,
                    (
                        "content-security-policy",
                        "default-src 'self'; report-uri /r; report-to csp",
                    ),
                ],
                Status::Pass,
                "detail.reporting",
            ),
            (
                &[
                    (
                        "reporting-endpoints",
                        r#"csp="https://r.test/", max_age=86400"#,
                    ),
                    (
                        "content-security-policy",
                        "default-src 'self'; report-to csp",
                    ),
                ],
                Status::Pass,
                "detail.reporting",
            ),
            (
                &[
                    ("reporting-endpoints", "max_age=86400"),
                    (
                        "content-security-policy",
                        "default-src 'self'; report-to max_age",
                    ),
                ],
                Status::Warning,
                "detail.reportingUndefined",
            ),
        ];
        for (pairs, status, detail) in cases {
            let (got_status, got_detail, found) = judged(pairs);
            assert_eq!((got_status, got_detail), (status, detail), "{pairs:?}");
            assert!(found.is_none_or(|found| found.valid()), "{pairs:?}");
        }
    }

    #[test]
    fn names_are_recorded_bounded_and_without_impossible_shapes() {
        let (_, _, found) = judged(&[
            (
                "reporting-endpoints",
                r#"a="https://r.test/a", b="http://127.0.0.1/b""#,
            ),
            (
                "content-security-policy",
                "script-src 'self'; report-to a, img-src 'self'; report-to a",
            ),
            (
                "cross-origin-embedder-policy-report-only",
                r#"require-corp; report-to="b""#,
            ),
        ]);
        let found = found.unwrap();
        assert_eq!(found.endpoints, ["a", "b"]);
        assert_eq!(found.targets.len(), 2);
        assert_eq!(found.targets[1].source, ReportSource::CoepReportOnly);
        assert_eq!(report_to_parameter("same-origin; report-to=x"), None);
        assert_eq!(
            report_to_parameter(r#"same-origin;report-to="x";p=1"#).as_deref(),
            Some("x")
        );
        assert_eq!(
            report_to_parameter(r#"same-origin; report-to="x""#).as_deref(),
            Some("x")
        );
        let mut broken = found.clone();
        broken.report_uri_insecure = 1;
        assert!(!broken.valid());
        broken = found;
        broken.endpoints = vec!["bad name".into()];
        assert!(!broken.valid());
    }
}
