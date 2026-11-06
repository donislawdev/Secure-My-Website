//! Manual comparison of two validated, saved observations.

use crate::{Finding, Report, auth::RequestAuthentication, import::ImportError};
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
pub struct FindingChange {
    pub first: Finding,
    pub second: Finding,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportComparison {
    pub first: ResponseContext,
    pub second: ResponseContext,
    pub context_differs: bool,
    pub changes: Vec<FindingChange>,
}

/// Inputs come from the schema 3 reader, which requires eight unique, known IDs.
/// Matching by ID preserves file order without treating reordering as a change.
pub fn compare(first: &Report, second: &Report) -> Result<ReportComparison, ImportError> {
    let mut changes = Vec::new();
    for a in &first.findings {
        let b = second
            .findings
            .iter()
            .find(|b| b.id == a.id)
            .ok_or(ImportError::Invalid)?;
        if a != b {
            changes.push(FindingChange {
                first: a.clone(),
                second: b.clone(),
            });
        }
    }
    let first = ResponseContext::from(first);
    let second = ResponseContext::from(second);
    Ok(ReportComparison {
        context_differs: first != second,
        first,
        second,
        changes,
    })
}
