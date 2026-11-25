//! Manual comparison of two validated reports, and the baseline rule for new warnings.

use crate::{Finding, Report, Status, auth::RequestAuthentication, import::ImportError};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_version: Option<crate::protocol::HttpVersion>,
    pub origin: String,
    pub authentication: RequestAuthentication,
    pub http_status: u16,
    pub redirects_followed: usize,
    pub redirect_stopped: bool,
}

impl From<&Report> for ResponseContext {
    fn from(report: &Report) -> Self {
        Self {
            http_version: report.http_version,
            origin: report.origin.clone(),
            authentication: report.authentication,
            http_status: report.http_status,
            redirects_followed: report.redirects_followed,
            redirect_stopped: report.redirect_stopped,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingChange {
    pub first: Finding,
    pub second: Finding,
    /// The second report warns where the first had no warning with the same explanation.
    pub new_warning: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportComparison {
    pub first: ResponseContext,
    pub second: ResponseContext,
    pub context_differs: bool,
    /// How many checks were compared, the same for both reports.
    pub compared: usize,
    /// Checks that differ, in the first report's order.
    pub changes: Vec<FindingChange>,
    pub new_warnings: usize,
    /// Warnings in the second report that the first already had with the same explanation.
    pub repeated_warnings: usize,
}

/// A warning is new unless the earlier report warned about the same check for the same
/// reason. A different explanation is a different problem. A check the earlier report did
/// not record cannot accept a warning, so the result errs toward reporting it.
fn is_new_warning(earlier: &Finding, later: &Finding) -> bool {
    later.status == Status::Warning
        && !(earlier.status == Status::Warning && earlier.detail_key == later.detail_key)
}

/// Inputs come from an audit or the schema 3 reader, which both hold every known check ID
/// once. Matching by ID preserves the first report's order without treating reordering as a
/// change. Put the baseline first so that "new" means new in the second report.
pub fn compare(first: &Report, second: &Report) -> Result<ReportComparison, ImportError> {
    if first.findings.len() != second.findings.len() {
        return Err(ImportError::Invalid);
    }
    let mut changes = Vec::new();
    let mut repeated_warnings = 0;
    for a in &first.findings {
        let b = second
            .findings
            .iter()
            .find(|b| b.id == a.id)
            .ok_or(ImportError::Invalid)?;
        let new_warning = is_new_warning(a, b);
        if b.status == Status::Warning && !new_warning {
            repeated_warnings += 1;
        }
        if a != b {
            changes.push(FindingChange {
                first: a.clone(),
                second: b.clone(),
                new_warning,
            });
        }
    }
    let new_warnings = changes.iter().filter(|c| c.new_warning).count();
    let first_context = ResponseContext::from(first);
    let second_context = ResponseContext::from(second);
    Ok(ReportComparison {
        context_differs: first_context != second_context,
        first: first_context,
        second: second_context,
        compared: first.findings.len(),
        changes,
        new_warnings,
        repeated_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &'static str, status: Status, detail_key: &'static str) -> Finding {
        Finding {
            id,
            status,
            title_key: "check.https",
            detail_key,
            guidance_key: "guidance.https",
        }
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            schema_version: 3,
            settings: None,
            http_version: None,
            http3_probe: None,
            authentication: RequestAuthentication::None,
            origin: "https://example.test".into(),
            http_status: 200,
            redirects_followed: 0,
            redirect_stopped: false,
            header_count: 0,
            elapsed_ms: 1,
            findings,
        }
    }

    #[test]
    fn only_a_warning_with_a_new_explanation_counts_as_new() {
        use Status::*;
        let w = |id, detail| finding(id, Warning, detail);
        let baseline = report(vec![
            w("a", "detail.same"),
            w("b", "detail.old"),
            finding("c", Pass, "detail.ok"),
            finding("d", NotApplicable, "detail.cookiesNotRecorded"),
            w("e", "detail.fixed"),
            finding("f", Review, "detail.look"),
        ]);
        let mut current = report(vec![
            finding("f", Warning, "detail.look"),
            w("e", "detail.fixed"),
            w("d", "detail.cookiesRejected"),
            w("c", "detail.broken"),
            w("b", "detail.other"),
            w("a", "detail.same"),
        ]);
        current.findings[1].status = Pass;
        current.findings[5].guidance_key = "guidance.changed";
        let result = compare(&baseline, &current).unwrap();
        let flagged: Vec<_> = result
            .changes
            .iter()
            .map(|c| (c.first.id, c.new_warning))
            .collect();
        assert_eq!(
            flagged,
            [
                ("a", false),
                ("b", true),
                ("c", true),
                ("d", true),
                ("e", false),
                ("f", true)
            ]
        );
        assert_eq!((result.compared, result.new_warnings), (6, 4));
        assert_eq!(result.repeated_warnings, 1);
        assert!(!result.context_differs);
        let same = compare(&baseline, &baseline).unwrap();
        assert!(same.changes.is_empty());
        assert_eq!((same.new_warnings, same.repeated_warnings), (0, 3));
    }

    #[test]
    fn reports_with_different_checks_are_not_compared() {
        let one = report(vec![finding("a", Status::Pass, "detail.ok")]);
        let other = report(vec![finding("b", Status::Pass, "detail.ok")]);
        let longer = report(vec![
            finding("a", Status::Pass, "detail.ok"),
            finding("b", Status::Pass, "detail.ok"),
        ]);
        for (first, second) in [(&one, &other), (&one, &longer), (&longer, &one)] {
            assert!(matches!(compare(first, second), Err(ImportError::Invalid)));
        }
    }
}
