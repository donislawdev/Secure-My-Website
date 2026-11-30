//! A single report as a scan of its origin, for tests about one report.

use crate::{
    Report,
    export::{ExportError, ReportFormat, render_scan},
    import::{ImportError, parse_scan},
    scan::{ScanOutcome, ScanRun},
    text::Language,
};
use serde_json::{Value, json};

pub(crate) fn scan_of(report: &Report) -> ScanRun {
    ScanRun::single(format!("{}/", report.origin), report.clone())
}

pub(crate) fn render_report(
    report: &Report,
    format: ReportFormat,
    language: Language,
) -> Result<Vec<u8>, ExportError> {
    render_scan(&scan_of(report), format, language)
}

/// The report of a saved scan of one address.
pub(crate) fn parse_report(bytes: &[u8]) -> Result<Report, ImportError> {
    match parse_scan(bytes)?.entries.as_slice() {
        [entry] => match &entry.outcome {
            ScanOutcome::Report(report) => Ok((**report).clone()),
            ScanOutcome::Failure(_) => Err(ImportError::Invalid),
        },
        _ => Err(ImportError::Invalid),
    }
}

/// The JSON of the report inside a saved scan of one address.
pub(crate) fn report_json(bytes: &[u8]) -> Value {
    let mut scan: Value = serde_json::from_slice(bytes).unwrap();
    scan["entries"][0]["report"].take()
}

/// Opens report JSON as the only entry of a saved scan of its origin.
pub(crate) fn parse_report_value(report: &Value) -> Result<Report, ImportError> {
    let origin = report["origin"].as_str().unwrap_or_default();
    let scan = json!({
        "schemaVersion": 3,
        "authentication": report["authentication"],
        "entries": [{"address": format!("{origin}/"), "report": report}],
    });
    parse_report(&serde_json::to_vec(&scan).unwrap())
}
