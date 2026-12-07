//! Renderings of a report for people: an HTML page, Markdown and terminal text.
//!
//! The three share what a reader sees first and in which order: the response
//! facts, the notices that limit what the checks mean, the checks with problems
//! first, and for each check what was seen, what it means and the next step. The
//! order, glyphs and shapes of the statuses come from resources/status-marks.json,
//! which the desktop window reads too, so a status looks and sorts the same on
//! every surface. Each renderer escapes for its own format.

pub(crate) mod html;
pub(crate) mod markdown;
pub mod summary;
pub mod terminal;

use crate::{
    Finding, InspectionFailure, Report, Status, auth::RequestAuthentication, scan::ScanRun,
    text::Language,
};
use serde::Deserialize;
use std::sync::OnceLock;

/// How a status is drawn: a text glyph, and an SVG shape on a 16-unit grid.
#[derive(Debug, Deserialize)]
pub struct StatusMark {
    pub status: Status,
    pub text: String,
    pub filled: bool,
    pub body: String,
    pub mark: String,
}

/// Every status once, in the order a reader acts on them: problems first.
pub fn status_marks() -> &'static [StatusMark] {
    static MARKS: OnceLock<Vec<StatusMark>> = OnceLock::new();
    MARKS.get_or_init(|| {
        let marks: Vec<StatusMark> =
            serde_json::from_str(include_str!("../../../../resources/status-marks.json"))
                .expect("bundled status marks must be valid");
        for status in [
            Status::Pass,
            Status::Warning,
            Status::Review,
            Status::Info,
            Status::NotApplicable,
        ] {
            assert_eq!(
                marks.iter().filter(|mark| mark.status == status).count(),
                1,
                "bundled status marks must list every status once"
            );
        }
        marks
    })
}

pub fn status_mark(status: Status) -> &'static StatusMark {
    status_marks()
        .iter()
        .find(|mark| mark.status == status)
        .expect("every status has a mark")
}

fn priority(status: Status) -> usize {
    status_marks()
        .iter()
        .position(|mark| mark.status == status)
        .expect("every status has a mark")
}

/// Findings with problems first, the most serious first within a status. The
/// audit's own order breaks ties.
pub fn by_priority(findings: &[Finding]) -> Vec<&Finding> {
    let mut sorted: Vec<_> = findings.iter().collect();
    sorted.sort_by_key(|finding| {
        (
            priority(finding.status),
            std::cmp::Reverse(summary::weight(finding.detail_key)),
        )
    });
    sorted
}

/// How many findings have each status, in priority order, zeros included.
pub fn status_counts(findings: &[Finding]) -> Vec<(Status, usize)> {
    status_marks()
        .iter()
        .map(|mark| {
            let count = findings.iter().filter(|f| f.status == mark.status).count();
            (mark.status, count)
        })
        .collect()
}

/// The CSS class that gives an element its status colours (resources/status.css).
pub(crate) fn status_class(status: Status) -> &'static str {
    match status {
        Status::Pass => "status--pass",
        Status::Warning => "status--warning",
        Status::Review => "status--review",
        Status::Info => "status--info",
        Status::NotApplicable => "status--notApplicable",
    }
}

/// One fact about the response, labelled for people.
pub struct Fact {
    pub label: &'static str,
    pub value: String,
    /// Copied from the response rather than worded by the program.
    pub data: bool,
}

/// The facts shown above the checks, in the window's order. The final origin comes
/// first when it is not the address's own.
pub fn response_facts(
    report: &Report,
    final_origin: Option<&str>,
    language: Language,
) -> Vec<Fact> {
    let t = |key| language.text(key);
    let origin = final_origin.map(|origin| Fact {
        label: t("result.finalOrigin"),
        value: origin.to_owned(),
        data: true,
    });
    origin
        .into_iter()
        .chain([
            Fact {
                label: t("app.http"),
                value: report.http_status.to_string(),
                data: true,
            },
            Fact {
                label: t("protocol.response"),
                value: report
                    .http_version
                    .map(|version| version.label())
                    .unwrap_or(t("protocol.unknown"))
                    .to_owned(),
                data: report.http_version.is_some(),
            },
            Fact {
                label: t("result.http3"),
                value: t(crate::protocol::probe_key(report.http3_probe)).to_owned(),
                data: false,
            },
            Fact {
                label: t("app.redirects"),
                value: report.redirects_followed.to_string(),
                data: true,
            },
            Fact {
                label: t("app.headers"),
                value: report.header_count.to_string(),
                data: true,
            },
            Fact {
                label: t("result.time"),
                value: t("result.milliseconds").replace("{value}", &report.elapsed_ms.to_string()),
                data: true,
            },
            Fact {
                label: t("auth.mode"),
                value: t(report.authentication.key()).to_owned(),
                data: false,
            },
        ])
        .collect()
}

/// Statuses that occur in a report, with their counts, in priority order.
pub fn present_counts(report: &Report) -> Vec<(Status, usize)> {
    status_counts(&report.findings)
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// Why an address has no report, and the HTTP/3 check of its origin when one ran.
pub fn failure_lines(failure: &InspectionFailure, language: Language) -> Vec<String> {
    let t = |key| language.text(key);
    let mut lines = vec![t(failure.key).to_owned()];
    if let Some(probe) = failure.initial_origin_probe {
        lines.push(format!(
            "{}: {}",
            t("protocol.initialProbe"),
            t(crate::protocol::probe_key(probe))
        ));
    }
    lines
}

/// "Address 2 of 5", the heading of one address in a scan of several.
pub fn entry_heading(position: usize, total: usize, language: Language) -> String {
    language
        .text("scan.entry")
        .replace("{position}", &position.to_string())
        .replace("{total}", &total.to_string())
}

/// How many addresses a scan has, how many were checked and how many were not.
pub fn scan_summary(scan: &ScanRun, language: Language) -> String {
    let failed = scan.failures();
    language
        .text("scan.summary")
        .replace("{total}", &scan.entries.len().to_string())
        .replace("{checked}", &(scan.entries.len() - failed).to_string())
        .replace("{failed}", &failed.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Caution,
}

/// Something that limits what the checks mean, shown before them.
pub struct Notice {
    pub tone: Tone,
    pub title: Option<&'static str>,
    pub text: &'static str,
}

/// The same notices the window shows above the checks.
pub fn notices(report: &Report, language: Language) -> Vec<Notice> {
    let t = |key| language.text(key);
    let mut notices = Vec::new();
    if report.authentication == RequestAuthentication::Bearer {
        notices.push(Notice {
            tone: if matches!(report.http_status, 401 | 403) {
                Tone::Caution
            } else {
                Tone::Neutral
            },
            title: None,
            text: t(report.authentication.context_key(report.http_status)),
        });
    }
    if report.redirect_stopped {
        notices.push(Notice {
            tone: Tone::Caution,
            title: Some(t("result.redirectTitle")),
            text: t(match report.authentication {
                RequestAuthentication::None => "app.redirectNotice",
                RequestAuthentication::Bearer => "auth.redirectNotice",
            }),
        });
    } else if !(200..300).contains(&report.http_status) {
        notices.push(Notice {
            tone: Tone::Caution,
            title: Some(t("result.statusTitle")),
            text: t("app.statusNotice"),
        });
    }
    notices
}

/// What was seen for one check, as label and value pairs. A value can span lines.
pub fn evidence(report: &Report, finding: &Finding, language: Language) -> Vec<(String, String)> {
    report.settings.display_rows(finding.id, language)
}

/// A note that qualifies the evidence of a check, when it has one.
pub fn evidence_note(finding: &Finding, rows: &[(String, String)]) -> Option<&'static str> {
    match finding.id {
        "cors" if !rows.is_empty() => Some("finding.corsDeclarations"),
        "cookies" => Some("cookie.scope"),
        "disclosure" => Some("disclosure.scope"),
        "cache" => Some("cache.scope"),
        "isolation" => Some("isolation.scope"),
        "legacy" => Some("legacy.scope"),
        _ => None,
    }
}

/// Replaces control characters, so a value can never move the cursor of a
/// terminal or break the structure of a file. Line breaks are kept.
pub(crate) fn visible(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars().map(|ch| {
        if ch.is_control() && ch != '\n' {
            '\u{fffd}'
        } else {
            ch
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_sort_problems_first_and_keep_the_audit_order_within_a_status() {
        let order: Vec<_> = status_marks().iter().map(|mark| mark.status).collect();
        assert_eq!(
            order,
            [
                Status::Warning,
                Status::Review,
                Status::Info,
                Status::Pass,
                Status::NotApplicable
            ]
        );
        let finding = |id, status| Finding {
            id,
            status,
            title_key: "check.https",
            detail_key: "detail.https",
            guidance_key: "guidance.https",
        };
        let findings = [
            finding("a", Status::Pass),
            finding("b", Status::Warning),
            finding("c", Status::Pass),
            finding("d", Status::Review),
            finding("e", Status::Warning),
        ];
        let ids: Vec<_> = by_priority(&findings).iter().map(|f| f.id).collect();
        assert_eq!(ids, ["b", "e", "d", "a", "c"]);
        assert_eq!(
            status_counts(&findings),
            [
                (Status::Warning, 2),
                (Status::Review, 1),
                (Status::Info, 0),
                (Status::Pass, 2),
                (Status::NotApplicable, 0)
            ]
        );
    }

    #[test]
    fn control_characters_never_reach_the_output() {
        let text: String = visible("a\u{1b}[31mb\r\nc\u{7}").collect();
        assert_eq!(text, "a\u{fffd}[31mb\u{fffd}\nc\u{fffd}");
    }
}
