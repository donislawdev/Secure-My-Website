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

pub(crate) fn evaluate(entry: &HttpEntry) -> Finding {
    let (status, detail) = assess(entry);
    finding("redirect", status, detail)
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
    match (&entry.end, reached) {
        (HttpEntryEnd::Failed { .. }, _) => (Status::Review, "detail.redirectBroken"),
        (HttpEntryEnd::Page, None) if last_plain => (Status::Warning, "detail.redirectMissing"),
        (_, Some(0)) => (Status::Pass, "detail.redirect"),
        (_, Some(_)) => (Status::Review, "detail.redirectLate"),
        (HttpEntryEnd::OtherAddress { .. }, None) => (Status::Review, "detail.redirectOtherHost"),
        // Only a saved check can end on a page of another https host.
        (HttpEntryEnd::Page, None) => (Status::Review, "detail.redirectBroken"),
    }
}

#[cfg(test)]
mod tests {
    use super::{assess, pending};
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
            end: HttpEntryEnd::Page,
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
                page(&[HTTP, ("http://shop.test/en/", 404)]),
                Status::Warning,
                "detail.redirectMissing",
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
    fn before_the_check_the_entered_scheme_decides_the_text() {
        let detail = |address: &str| pending(&Url::parse(address).unwrap()).detail_key;
        assert_eq!(detail("https://shop.test/"), "detail.redirectNotChecked");
        assert_eq!(detail("http://shop.test/"), "detail.redirectEnteredHttp");
    }
}
