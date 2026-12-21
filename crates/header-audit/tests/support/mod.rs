//! A single report as a scan of its origin, for contract tests about one report.
#![allow(dead_code, reason = "each contract test uses a part of it")]

use header_audit::{
    Report,
    auth::BearerToken,
    export::{ExportError, ReportFormat, render_scan, save_scan, save_scan_with_token},
    import::{ImportError, load_scan, parse_scan},
    scan::{ScanOutcome, ScanRun},
    text::Language,
};
use serde_json::{Value, json};
use std::path::Path;

pub fn scan_of(report: &Report) -> ScanRun {
    ScanRun::single(format!("{}/", report.origin), report.clone())
}

pub fn render_report(
    report: &Report,
    format: ReportFormat,
    language: Language,
) -> Result<Vec<u8>, ExportError> {
    render_scan(&scan_of(report), format, language)
}

pub fn save_report(
    report: &Report,
    format: ReportFormat,
    language: Language,
    path: &Path,
) -> Result<(), ExportError> {
    save_scan(&scan_of(report), format, language, path)
}

pub fn save_report_with_token(
    report: &Report,
    format: ReportFormat,
    language: Language,
    path: &Path,
    token: &BearerToken,
) -> Result<(), ExportError> {
    save_scan_with_token(&scan_of(report), format, language, path, token)
}

fn only(scan: ScanRun) -> Result<Report, ImportError> {
    match scan.entries.as_slice() {
        [entry] => match &entry.outcome {
            ScanOutcome::Report(report) => Ok((**report).clone()),
            ScanOutcome::Failure(_) => Err(ImportError::Invalid),
        },
        _ => Err(ImportError::Invalid),
    }
}

/// The report of a saved scan of one address.
pub fn parse_report(bytes: &[u8]) -> Result<Report, ImportError> {
    only(parse_scan(bytes)?)
}

pub fn load_report(path: &Path) -> Result<Report, ImportError> {
    only(load_scan(path)?)
}

/// The JSON of the report inside a saved scan of one address.
pub fn report_json(bytes: &[u8]) -> Value {
    let mut scan: Value = serde_json::from_slice(bytes).unwrap();
    scan["entries"][0]["report"].take()
}

/// Report JSON as the only entry of a saved scan of its origin.
pub fn scan_value(report: &Value) -> Value {
    let origin = report["origin"].as_str().unwrap_or_default();
    json!({
        "schemaVersion": 3,
        "authentication": report["authentication"],
        "entries": [{"address": format!("{origin}/"), "report": report}],
    })
}

/// Opens report JSON as the only entry of a saved scan of its origin.
pub fn parse_report_value(report: &Value) -> Result<Report, ImportError> {
    parse_report(&serde_json::to_vec(&scan_value(report)).unwrap())
}
