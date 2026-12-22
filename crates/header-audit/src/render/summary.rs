//! The answer at the top of a result: one sentence that says whether the site is
//! in order, and the warnings to fix first.
//!
//! How serious each result is comes from `checks`, so every surface orders problems
//! and picks the same ones to start with.

use crate::{Finding, Report, Status, checks};

/// One sentence for the whole result, and the warnings to fix first.
pub struct Summary<'a> {
    pub sentence_key: &'static str,
    /// The status whose glyph and colour the sentence wears.
    pub tone: Status,
    /// The most serious warnings the project does not accept, at most a few.
    pub start_with: Vec<&'a Finding>,
    /// Every warning of the report.
    pub warnings: usize,
    /// Warnings the project accepts. The sentence still counts them, because the
    /// page still has them, but none is suggested to start with.
    pub accepted: usize,
}

/// The summary of a report that no project judges, as reports show it.
pub fn summary(report: &Report) -> Summary<'_> {
    summary_with(report, |_| false)
}

/// The summary of a report, where `accepted` tells which warnings a project accepts.
pub fn summary_with<'a>(report: &'a Report, accepted: impl Fn(&Finding) -> bool) -> Summary<'a> {
    let warnings: Vec<_> = super::by_priority(&report.findings)
        .into_iter()
        .filter(|finding| finding.status == Status::Warning)
        .collect();
    let accepted_count = warnings.iter().filter(|finding| accepted(finding)).count();
    // An audit that did not reach the page cannot say the page is in order.
    let sentence_key = if report.redirect_stopped {
        "summary.redirectStopped"
    } else if report.http_status == 304 {
        "summary.notModified"
    } else if let Some(first) = warnings.first() {
        if checks::is_serious(first.detail_key) {
            "summary.fix"
        } else {
            "summary.minor"
        }
    } else if report.findings.iter().any(|f| f.status == Status::Review) {
        "summary.review"
    } else {
        "summary.good"
    };
    // A result the audit could not judge is worth a look, never in order.
    let tone = match sentence_key {
        "summary.fix" | "summary.minor" => Status::Warning,
        "summary.good" => Status::Pass,
        _ => Status::Review,
    };
    Summary {
        sentence_key,
        tone,
        start_with: warnings
            .iter()
            .copied()
            .filter(|finding| !accepted(finding))
            .take(checks::start_with())
            .collect(),
        warnings: warnings.len(),
        accepted: accepted_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::resource_key;
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Case {
        name: String,
        #[serde(default)]
        redirect_stopped: bool,
        http_status: u16,
        findings: Vec<(String, Status, String)>,
        order: Vec<String>,
        sentence: String,
        tone: Status,
        start_with: Vec<String>,
        /// Checks whose warning the project accepts.
        #[serde(default)]
        accepted_checks: Vec<String>,
        #[serde(default)]
        accepted: usize,
    }

    fn report(case: &Case) -> Report {
        let findings = case
            .findings
            .iter()
            .map(|(id, status, detail)| Finding {
                id: crate::check_ids()
                    .iter()
                    .copied()
                    .find(|c| *c == id.as_str())
                    .unwrap(),
                status: *status,
                title_key: "check.https",
                detail_key: resource_key(detail, "detail.").unwrap(),
                guidance_key: "guidance.https",
            })
            .collect();
        Report {
            settings: Default::default(),
            http_version: None,
            http3_probe: crate::protocol::Http3Probe::NotTested,
            authentication: crate::auth::RequestAuthentication::None,
            origin: "https://example.test".to_owned(),
            http_status: case.http_status,
            redirects_followed: 0,
            redirect_stopped: case.redirect_stopped,
            header_count: 0,
            elapsed_ms: 0,
            findings,
        }
    }

    /// The desktop window runs the same cases (apps/desktop/src/audit/summary.test.ts).
    #[test]
    fn the_summary_and_the_order_match_the_shared_cases() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../tests/fixtures/summary-cases.json")).unwrap();
        assert!(cases.len() >= 6);
        for case in &cases {
            let report = report(case);
            let order: Vec<_> = super::super::by_priority(&report.findings)
                .iter()
                .map(|f| f.id)
                .collect();
            assert_eq!(order, case.order, "{}", case.name);
            let summary = summary_with(&report, |finding| {
                case.accepted_checks.iter().any(|id| id == finding.id)
            });
            assert_eq!(summary.sentence_key, case.sentence, "{}", case.name);
            assert_eq!(summary.tone, case.tone, "{}", case.name);
            let start: Vec<_> = summary.start_with.iter().map(|f| f.id).collect();
            assert_eq!(start, case.start_with, "{}", case.name);
            assert_eq!(summary.accepted, case.accepted, "{}", case.name);
            let warnings = case.findings.iter().filter(|f| f.1 == Status::Warning);
            assert_eq!(summary.warnings, warnings.count(), "{}", case.name);
        }
    }
}
