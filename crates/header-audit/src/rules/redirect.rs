//! The result of the HTTP to HTTPS redirect check, read from the saved check.
//!
//! The first redirect from http://<host>/ should go to https on the same host,
//! because only then does the browser get this host's HSTS on the way, and the
//! HSTS preload list requires it of a host that answers on port 80.

use super::finding;
use crate::{
    AuditError, Finding, Status,
    http_entry::{HttpEntry, HttpEntryEnd},
};
use reqwest::Url;

/// Before the check ran: an http:// address the user entered, or no check in this run.
pub(super) fn pending(entry: &Url) -> Finding {
    if entry.scheme() == "https" {
        finding(
            "redirect",
            Status::NotApplicable,
            "detail.redirectNotChecked",
        )
    } else {
        finding(
            "redirect",
            Status::NotApplicable,
            "detail.redirectEnteredHttp",
        )
    }
}

/// Puts the result of the http:// check in place, and settles whether a header
/// that asks for preload meets the list's redirect requirement too.
pub(crate) fn apply(findings: &mut [Finding], entry: &HttpEntry) {
    let (status, detail) = assess(entry);
    let preload = match detail {
        "detail.redirect" | "detail.redirectNoHttp" => {
            Some((Status::Pass, "detail.hstsPreloadReady"))
        }
        "detail.redirectMissing"
        | "detail.redirectLate"
        | "detail.redirectOtherHost"
        | "detail.redirectBroken" => Some((Status::Review, "detail.hstsPreloadRedirect")),
        // No answer on port 80 leaves the requirement unconfirmed.
        _ => None,
    };
    for slot in findings.iter_mut() {
        if slot.id == "redirect" {
            *slot = finding("redirect", status, detail);
        } else if slot.detail_key == "detail.hstsPreloadHeader"
            && let Some((status, detail)) = preload
        {
            *slot = finding("hsts", status, detail);
        }
    }
}

fn assess(entry: &HttpEntry) -> (Status, &'static str) {
    let Some(first) = entry.steps.first() else {
        return match &entry.end {
            HttpEntryEnd::Failed { key } if key == AuditError::Connection.key() => {
                (Status::Pass, "detail.redirectNoHttp")
            }
            HttpEntryEnd::Failed { key } if key == AuditError::Timeout.key() => {
                (Status::Info, "detail.redirectNoAnswer")
            }
            // Port 80 takes the connection and closes it, or answers with something
            // that is not HTTP: no page is served there either (www.gov.pl, 2026-12-10).
            HttpEntryEnd::Failed { key } if key == AuditError::Response.key() => {
                (Status::Info, "detail.redirectClosed")
            }
            _ => (Status::Review, "detail.redirectBroken"),
        };
    };
    let host = Url::parse(&first.address).ok();
    let host = host.as_ref().and_then(Url::host_str);
    let location = match &entry.end {
        HttpEntryEnd::OtherAddress { location } => Some(location.as_str()),
        _ => None,
    };
    // Every address on the way, the one not requested included.
    let sequence: Vec<Url> = entry
        .steps
        .iter()
        .map(|step| step.address.as_str())
        .chain(location)
        .filter_map(|address| Url::parse(address).ok())
        .collect();
    let secure_here = |url: &Url| url.scheme() == "https" && url.host_str() == host;
    let reached = sequence.iter().skip(1).position(secure_here);
    let last_plain = sequence.last().is_some_and(|url| url.scheme() == "http");
    let refused = entry.steps.last().is_some_and(|step| step.status >= 400);
    match (&entry.end, reached) {
        (HttpEntryEnd::Failed { .. }, _) => (Status::Review, "detail.redirectBroken"),
        // Large sites answer 403 to programs and redirect browsers, so an error proves
        // nothing about visitors.
        (HttpEntryEnd::Page {}, None) if last_plain && refused => {
            (Status::Review, "detail.redirectRefused")
        }
        (HttpEntryEnd::Page {}, None) if last_plain => (Status::Warning, "detail.redirectMissing"),
        (_, Some(0)) => (Status::Pass, "detail.redirect"),
        (_, Some(_)) => (Status::Review, "detail.redirectLate"),
        (HttpEntryEnd::OtherAddress { .. }, None) => (Status::Review, "detail.redirectOtherHost"),
        // Only a saved check can end on a page of another https host.
        (HttpEntryEnd::Page {}, None) => (Status::Review, "detail.redirectBroken"),
    }
}

#[cfg(test)]
mod tests {
    use super::{apply, assess, finding, pending};
    use crate::{
        Status,
        http_entry::{HttpEntry, HttpEntryEnd, HttpStep},
    };
    use reqwest::Url;

    fn steps(list: &[(&str, u16)]) -> Vec<HttpStep> {
        list.iter()
            .map(|(address, status)| HttpStep {
                address: (*address).into(),
                status: *status,
            })
            .collect()
    }

    fn page(list: &[(&str, u16)]) -> HttpEntry {
        HttpEntry {
            steps: steps(list),
            end: HttpEntryEnd::Page {},
        }
    }

    fn other(list: &[(&str, u16)], location: &str) -> HttpEntry {
        HttpEntry {
            steps: steps(list),
            end: HttpEntryEnd::OtherAddress {
                location: location.into(),
            },
        }
    }

    fn failed(list: &[(&str, u16)], key: &str) -> HttpEntry {
        HttpEntry {
            steps: steps(list),
            end: HttpEntryEnd::Failed { key: key.into() },
        }
    }

    const HTTP: (&str, u16) = ("http://shop.test/", 301);

    #[test]
    fn every_row_of_the_design_table_gets_its_result() {
        let cases = [
            (
                failed(&[], "error.connection"),
                Status::Pass,
                "detail.redirectNoHttp",
            ),
            (
                failed(&[], "error.timeout"),
                Status::Info,
                "detail.redirectNoAnswer",
            ),
            (
                failed(&[], "error.response"),
                Status::Info,
                "detail.redirectClosed",
            ),
            (
                failed(&[], "error.headersLimit"),
                Status::Review,
                "detail.redirectBroken",
            ),
            (
                page(&[("http://shop.test/", 200)]),
                Status::Warning,
                "detail.redirectMissing",
            ),
            (
                page(&[HTTP, ("http://shop.test/en/", 200)]),
                Status::Warning,
                "detail.redirectMissing",
            ),
            (
                page(&[("http://shop.test/", 403)]),
                Status::Review,
                "detail.redirectRefused",
            ),
            (
                page(&[HTTP, ("http://shop.test/en/", 404)]),
                Status::Review,
                "detail.redirectRefused",
            ),
            // An error over HTTPS is still an answer over HTTPS.
            (
                page(&[HTTP, ("https://shop.test/", 403)]),
                Status::Pass,
                "detail.redirect",
            ),
            (
                page(&[HTTP, ("https://shop.test/", 200)]),
                Status::Pass,
                "detail.redirect",
            ),
            (
                page(&[HTTP, ("https://shop.test:8443/", 200)]),
                Status::Pass,
                "detail.redirect",
            ),
            (
                other(&[HTTP], "https://shop.test:9443/"),
                Status::Pass,
                "detail.redirect",
            ),
            (
                other(
                    &[HTTP, ("https://shop.test/", 301)],
                    "https://www.shop.test/",
                ),
                Status::Pass,
                "detail.redirect",
            ),
            (
                failed(&[HTTP], "error.tls.certificateExpired"),
                Status::Review,
                "detail.redirectBroken",
            ),
            (
                page(&[
                    HTTP,
                    ("http://shop.test/en/", 301),
                    ("https://shop.test/en/", 200),
                ]),
                Status::Review,
                "detail.redirectLate",
            ),
            (
                other(&[HTTP], "https://www.shop.test/"),
                Status::Review,
                "detail.redirectOtherHost",
            ),
            (
                other(&[HTTP], "http://www.shop.test/"),
                Status::Review,
                "detail.redirectOtherHost",
            ),
            (
                failed(&[HTTP], "error.redirectLoop"),
                Status::Review,
                "detail.redirectBroken",
            ),
            (
                page(&[HTTP, ("https://other.test/", 200)]),
                Status::Review,
                "detail.redirectBroken",
            ),
        ];
        for (entry, status, detail) in cases {
            assert_eq!(assess(&entry), (status, detail), "{entry:?}");
        }
    }

    #[test]
    fn a_header_that_asks_for_preload_is_settled_by_the_redirect() {
        let cases = [
            (
                page(&[HTTP, ("https://shop.test/", 200)]),
                "detail.hstsPreloadReady",
            ),
            (failed(&[], "error.connection"), "detail.hstsPreloadReady"),
            (
                page(&[("http://shop.test/", 200)]),
                "detail.hstsPreloadRedirect",
            ),
            (
                other(&[HTTP], "https://www.shop.test/"),
                "detail.hstsPreloadRedirect",
            ),
            (
                failed(&[HTTP], "error.redirectLoop"),
                "detail.hstsPreloadRedirect",
            ),
            (failed(&[], "error.timeout"), "detail.hstsPreloadHeader"),
        ];
        for (entry, expected) in cases {
            let mut findings = [
                finding("hsts", Status::Pass, "detail.hstsPreloadHeader"),
                pending(&Url::parse("https://shop.test/").unwrap()),
            ];
            apply(&mut findings, &entry);
            assert_eq!(findings[0].detail_key, expected, "{entry:?}");
            assert_eq!(findings[1].detail_key, assess(&entry).1);
        }
        // Other HSTS results stay as they are.
        let mut findings = [finding("hsts", Status::Review, "detail.hstsShort")];
        apply(&mut findings, &failed(&[], "error.connection"));
        assert_eq!(findings[0].detail_key, "detail.hstsShort");
    }

    #[test]
    fn before_the_check_the_entered_scheme_decides_the_text() {
        let detail = |address: &str| pending(&Url::parse(address).unwrap()).detail_key;
        assert_eq!(detail("https://shop.test/"), "detail.redirectNotChecked");
        assert_eq!(detail("http://shop.test/"), "detail.redirectEnteredHttp");
    }
}
