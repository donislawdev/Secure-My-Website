//! The report as text in a terminal, always in English like the rest of the CLI.
//!
//! Facts line up in a column, checks come problems first, and every status is a
//! glyph and a word. Colour is an extra the caller turns on only for a terminal
//! that understands it; without it nothing is lost, and nothing in a pipe or a
//! file carries escape codes.

use super::{
    Tone, entry_heading, evidence, evidence_note, failure_lines, notices, present_counts,
    response_facts, scan_summary, status_counts, status_mark,
};
use crate::{
    InspectionFailure, Report, Status,
    comparison::{EntryComparison, EntrySide, ReportComparison, ResponseContext, ScanComparison},
    scan::{ScanOutcome, ScanRun},
    text::Language,
};
use std::io::{self, Write};

const LANGUAGE: Language = Language::En;
const INDENT: &str = "    ";

/// Escape codes for one kind of text, or nothing when colour is off.
#[derive(Clone, Copy)]
pub struct Style {
    color: bool,
}

impl Style {
    pub const fn new(color: bool) -> Self {
        Self { color }
    }

    fn paint(self, out: &mut impl Write, code: &str, text: &str) -> io::Result<()> {
        if self.color {
            write!(out, "\x1b[{code}m")?;
        }
        for ch in super::visible(text) {
            write!(out, "{ch}")?;
        }
        if self.color {
            write!(out, "\x1b[0m")?;
        }
        Ok(())
    }

    fn status_code(status: Status) -> &'static str {
        match status {
            Status::Pass => "32",
            Status::Warning => "33",
            Status::Review => "94",
            Status::Info => "39",
            Status::NotApplicable => "90",
        }
    }

    fn status(self, out: &mut impl Write, status: Status, text: &str) -> io::Result<()> {
        self.paint(out, Self::status_code(status), text)
    }

    fn strong(self, out: &mut impl Write, text: &str) -> io::Result<()> {
        self.paint(out, "1", text)
    }

    fn muted(self, out: &mut impl Write, text: &str) -> io::Result<()> {
        self.paint(out, "90", text)
    }
}

fn width(text: &str) -> usize {
    text.chars().count()
}

fn plain(out: &mut impl Write, text: &str) -> io::Result<()> {
    for ch in super::visible(text) {
        write!(out, "{ch}")?;
    }
    Ok(())
}

/// A value that may span lines: the first line where the cursor is, the rest
/// under it at the same column.
fn lines(out: &mut impl Write, value: &str, column: usize) -> io::Result<()> {
    for (index, line) in value.lines().enumerate() {
        if index > 0 {
            write!(out, "\n{}", " ".repeat(column))?;
        }
        plain(out, line)?;
    }
    writeln!(out)
}

fn status_label(status: Status) -> String {
    format!(
        "{} {}",
        status_mark(status).text,
        LANGUAGE.text(status.key())
    )
}

fn counts_text(counts: &[(Status, usize)]) -> Vec<(Status, String)> {
    counts
        .iter()
        .map(|(status, count)| {
            (
                *status,
                format!(
                    "{} {count} {}",
                    status_mark(*status).text,
                    LANGUAGE.text(status.key())
                ),
            )
        })
        .collect()
}

fn write_counts(out: &mut impl Write, counts: &[(Status, usize)], style: Style) -> io::Result<()> {
    for (index, (status, text)) in counts_text(counts).into_iter().enumerate() {
        if index > 0 {
            style.muted(out, " · ")?;
        }
        style.status(out, status, &text)?;
    }
    Ok(())
}

/// The whole scan, or only the checks with one status when `filter` is set. Several
/// addresses get a heading each and a closing summary that names any address without
/// a report.
pub fn write_scan(
    out: &mut impl Write,
    scan: &ScanRun,
    imported: bool,
    filter: Option<Status>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    if imported {
        style.muted(out, t("import.notice"))?;
        write!(out, "\n\n")?;
    }
    let total = scan.entries.len();
    for (index, entry) in scan.entries.iter().enumerate() {
        if total > 1 {
            if index > 0 {
                writeln!(out)?;
            }
            style.muted(out, &entry_heading(index + 1, total, LANGUAGE))?;
            writeln!(out)?;
        }
        style.strong(out, &entry.address)?;
        writeln!(out)?;
        match &entry.outcome {
            ScanOutcome::Report(report) => {
                write_report(out, report, entry.final_origin(), filter, style)?;
            }
            ScanOutcome::Failure(failure) => write_failure(out, failure, style)?,
        }
    }
    if total > 1 {
        write_scan_summary(out, scan, style)?;
    }
    Ok(())
}

fn write_failure(
    out: &mut impl Write,
    failure: &InspectionFailure,
    style: Style,
) -> io::Result<()> {
    style.status(
        out,
        Status::Warning,
        &format!(
            "{} {}",
            status_mark(Status::Warning).text,
            LANGUAGE.text("scan.notChecked")
        ),
    )?;
    writeln!(out)?;
    for line in failure_lines(failure, LANGUAGE) {
        write!(out, "{INDENT}")?;
        lines(out, &line, INDENT.len())?;
    }
    Ok(())
}

/// Every address once more, with its counts or that it has no report.
fn write_scan_summary(out: &mut impl Write, scan: &ScanRun, style: Style) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    writeln!(out)?;
    style.strong(out, t("scan.title"))?;
    write!(out, "  ")?;
    style.muted(out, &scan_summary(scan, LANGUAGE))?;
    writeln!(out)?;
    let number = scan.entries.len().to_string().len();
    for (index, entry) in scan.entries.iter().enumerate() {
        write!(out, "  {:>number$}  ", index + 1)?;
        plain(out, &entry.address)?;
        write!(out, "\n  {}  ", " ".repeat(number))?;
        match entry.report() {
            Some(report) => write_counts(out, &present_counts(report), style)?,
            None => style.status(
                out,
                Status::Warning,
                &format!(
                    "{} {}",
                    status_mark(Status::Warning).text,
                    t("scan.notChecked")
                ),
            )?,
        }
        writeln!(out)?;
    }
    if scan.failures() > 0 {
        writeln!(out)?;
        style.status(out, Status::Warning, &status_mark(Status::Warning).text)?;
        write!(out, " ")?;
        style.strong(out, &format!("{}.", t("scan.incompleteTitle")))?;
        write!(out, " ")?;
        lines(out, t("scan.incomplete"), 2)?;
    }
    Ok(())
}

/// One report: its facts, the notices that limit what it means and its checks.
fn write_report(
    out: &mut impl Write,
    report: &Report,
    final_origin: Option<&str>,
    filter: Option<Status>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    style.muted(out, t("report.lead"))?;
    write!(out, "\n\n")?;
    let facts = response_facts(report, final_origin, LANGUAGE);
    let column = facts
        .iter()
        .map(|fact| width(fact.label))
        .max()
        .unwrap_or(0)
        + 2;
    for fact in facts {
        write!(out, "  ")?;
        style.muted(out, fact.label)?;
        write!(out, "{}", " ".repeat(column - width(fact.label)))?;
        plain(out, &fact.value)?;
        writeln!(out)?;
    }
    for notice in notices(report, LANGUAGE) {
        writeln!(out)?;
        if notice.tone == Tone::Caution {
            style.status(out, Status::Warning, &status_mark(Status::Warning).text)?;
            write!(out, " ")?;
        }
        if let Some(title) = notice.title {
            style.strong(out, &format!("{title}."))?;
            write!(out, " ")?;
        }
        plain(out, notice.text)?;
        writeln!(out)?;
    }

    writeln!(out)?;
    style.strong(out, t("checks.title"))?;
    write!(out, "  ")?;
    write_counts(out, &status_counts(&report.findings), style)?;
    writeln!(out)?;
    let ordered = super::by_priority(&report.findings);
    let visible: Vec<_> = ordered
        .into_iter()
        .filter(|finding| filter.is_none_or(|status| finding.status == status))
        .collect();
    if let Some(status) = filter {
        let warnings = report
            .findings
            .iter()
            .filter(|finding| finding.status == Status::Warning)
            .count();
        style.muted(
            out,
            &t("filter.summary")
                .replace("{status}", t(status.key()))
                .replace("{shown}", &visible.len().to_string())
                .replace("{total}", &report.findings.len().to_string())
                .replace("{warnings}", &warnings.to_string()),
        )?;
        writeln!(out)?;
    }
    let column = status_marks_width() + 3;
    for finding in visible {
        writeln!(out)?;
        let label = status_label(finding.status);
        style.status(out, finding.status, &label)?;
        write!(out, "{}", " ".repeat(column - width(&label)))?;
        style.strong(out, t(finding.title_key))?;
        writeln!(out)?;
        write!(out, "{INDENT}")?;
        lines(out, t(finding.detail_key), INDENT.len())?;
        let rows = evidence(report, finding, LANGUAGE);
        if let Some(note) = evidence_note(finding, &rows) {
            write!(out, "{INDENT}")?;
            style.muted(out, t(note))?;
            writeln!(out)?;
        }
        for (label, value) in &rows {
            write!(out, "{INDENT}")?;
            style.muted(out, &format!("{label}:"))?;
            write!(out, " ")?;
            lines(out, value, INDENT.len() * 2)?;
        }
        write!(out, "{INDENT}")?;
        style.strong(out, &format!("{}:", t("finding.nextStep")))?;
        write!(out, " ")?;
        lines(out, t(finding.guidance_key), INDENT.len())?;
    }
    Ok(())
}

fn status_marks_width() -> usize {
    super::status_marks()
        .iter()
        .map(|mark| width(&status_label(mark.status)))
        .max()
        .unwrap_or(0)
}

fn context_facts(context: &ResponseContext) -> Vec<(&'static str, String)> {
    let t = |key| LANGUAGE.text(key);
    vec![
        (t("report.origin"), context.origin.clone()),
        (t("app.http"), context.http_status.to_string()),
        (
            t("protocol.response"),
            context
                .http_version
                .map(|version| version.label())
                .unwrap_or(t("protocol.unknown"))
                .to_owned(),
        ),
        (t("auth.mode"), t(context.authentication.key()).to_owned()),
        (t("app.redirects"), context.redirects_followed.to_string()),
        (
            t("compare.redirectLabel"),
            t(if context.redirect_stopped {
                "compare.stopped"
            } else {
                "compare.finished"
            })
            .to_owned(),
        ),
    ]
}

/// What a comparison puts side by side, which names its columns and says what the
/// exit code means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComparisonSides {
    /// Two saved reports in the order they were chosen.
    Files,
    /// A saved baseline, then a saved current report.
    SavedBaseline,
    /// A saved baseline, then the audit that has just run.
    AuditBaseline,
}

impl ComparisonSides {
    /// Title, notice, first column and second column.
    fn keys(self) -> [&'static str; 4] {
        match self {
            Self::Files => [
                "compare.title",
                "import.notice",
                "compare.first",
                "compare.second",
            ],
            Self::SavedBaseline => [
                "compare.baselineTitle",
                "import.notice",
                "compare.baseline",
                "compare.currentReport",
            ],
            Self::AuditBaseline => [
                "compare.baselineTitle",
                "compare.baselineNotice",
                "compare.baseline",
                "compare.thisAudit",
            ],
        }
    }
}

/// Two scans, address by address: the contexts side by side, then only the checks that
/// differ. An address on one side only, or without a report, says so. Against a
/// baseline, a closing summary says how many warnings are new and how many it already had.
pub fn write_comparison(
    out: &mut impl Write,
    result: &ScanComparison,
    sides: ComparisonSides,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let [title, notice, first_side, second_side] = sides.keys();
    style.strong(out, t(title))?;
    writeln!(out)?;
    style.muted(out, t(notice))?;
    writeln!(out)?;
    style.muted(out, t("compare.scope"))?;
    writeln!(out)?;
    let several = result.entries.len() > 1;
    for entry in &result.entries {
        writeln!(out)?;
        if several && let Some(address) = entry_address(entry) {
            style.strong(out, address)?;
            write!(out, "\n\n")?;
        }
        write_entry_comparison(out, entry, [first_side, second_side], style)?;
    }
    if sides != ComparisonSides::Files {
        write_baseline_summary(out, result.new_warnings, result.repeated_warnings, style)?;
    }
    Ok(())
}

/// The address both sides share, or the one side that lists it.
fn entry_address(entry: &EntryComparison) -> Option<&str> {
    entry
        .second
        .as_ref()
        .or(entry.first.as_ref())
        .map(|side| side.address.as_str())
}

fn write_entry_comparison(
    out: &mut impl Write,
    entry: &EntryComparison,
    sides: [&'static str; 2],
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    if let Some(result) = &entry.reports {
        write_contexts(out, result, [t(sides[0]), t(sides[1])], style)?;
        writeln!(out)?;
        if result.changes.is_empty() {
            plain(out, t("compare.noChanges"))?;
            writeln!(out)?;
        } else {
            write_changes(out, result, sides, style)?;
        }
        return Ok(());
    }
    for (key, side) in sides.into_iter().zip([&entry.first, &entry.second]) {
        style.muted(out, &format!("{}:", t(key)))?;
        write!(out, " ")?;
        match side {
            None => plain(out, t("compare.notListed"))?,
            Some(EntrySide {
                failure: Some(failure),
                ..
            }) => plain(out, &format!("{}: {}", t("scan.notChecked"), t(failure)))?,
            Some(EntrySide { failure: None, .. }) => plain(out, t("compare.checked"))?,
        }
        writeln!(out)?;
    }
    for finding in &entry.unmatched_warnings {
        write!(out, "{INDENT}")?;
        style.status(out, finding.status, &status_label(finding.status))?;
        write!(out, "  ")?;
        style.strong(out, t(finding.title_key))?;
        style.muted(out, "  |  ")?;
        style.status(out, Status::Warning, t("compare.newWarning"))?;
        writeln!(out)?;
    }
    Ok(())
}

fn write_contexts(
    out: &mut impl Write,
    result: &ReportComparison,
    names: [&str; 2],
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    let first = context_facts(&result.first);
    let second = context_facts(&result.second);
    let labels = first
        .iter()
        .map(|(label, _)| width(label))
        .max()
        .unwrap_or(0)
        + 2;
    let values = first
        .iter()
        .map(|(_, value)| width(value))
        .chain([width(names[0])])
        .max()
        .unwrap_or(0)
        + 2;
    write!(out, "  {}", " ".repeat(labels))?;
    style.strong(out, names[0])?;
    write!(out, "{}", " ".repeat(values - width(names[0])))?;
    style.strong(out, names[1])?;
    writeln!(out)?;
    for ((label, one), (_, two)) in first.iter().zip(&second) {
        write!(out, "  ")?;
        style.muted(out, label)?;
        write!(out, "{}", " ".repeat(labels - width(label)))?;
        plain(out, one)?;
        write!(out, "{}", " ".repeat(values - width(one)))?;
        plain(out, two)?;
        writeln!(out)?;
    }
    if result.context_differs {
        writeln!(out)?;
        style.status(out, Status::Warning, &status_mark(Status::Warning).text)?;
        write!(out, " ")?;
        plain(out, t("compare.differentContext"))?;
        writeln!(out)?;
    }
    Ok(())
}

fn write_changes(
    out: &mut impl Write,
    result: &ReportComparison,
    sides: [&'static str; 2],
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    style.strong(
        out,
        &t("compare.changed")
            .replace("{count}", &result.changes.len().to_string())
            .replace("{total}", &result.compared.to_string()),
    )?;
    writeln!(out)?;
    for change in &result.changes {
        writeln!(out)?;
        style.strong(out, t(change.first.title_key))?;
        write!(out, "  ")?;
        style.status(out, change.first.status, &status_label(change.first.status))?;
        style.muted(out, "  ->  ")?;
        style.status(
            out,
            change.second.status,
            &status_label(change.second.status),
        )?;
        if change.new_warning {
            style.muted(out, "  |  ")?;
            style.status(out, Status::Warning, t("compare.newWarning"))?;
        }
        writeln!(out)?;
        for (key, finding) in sides.into_iter().zip([&change.first, &change.second]) {
            write!(out, "{INDENT}")?;
            style.muted(out, &format!("{}:", t(key)))?;
            write!(out, " ")?;
            lines(out, t(finding.detail_key), INDENT.len())?;
            write!(out, "{INDENT}{INDENT}")?;
            style.muted(out, &format!("{}:", t("finding.nextStep")))?;
            write!(out, " ")?;
            lines(out, t(finding.guidance_key), INDENT.len() * 2)?;
        }
    }
    Ok(())
}

/// The gate result in words: a new warning fails it, a warning the baseline had does not.
fn write_baseline_summary(
    out: &mut impl Write,
    new_warnings: usize,
    repeated_warnings: usize,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    writeln!(out)?;
    let status = if new_warnings > 0 {
        Status::Warning
    } else {
        Status::Pass
    };
    style.status(out, status, &status_mark(status).text)?;
    write!(out, " ")?;
    style.strong(
        out,
        &t("compare.newWarnings").replace("{count}", &new_warnings.to_string()),
    )?;
    writeln!(out)?;
    if repeated_warnings > 0 {
        write!(out, "  ")?;
        lines(
            out,
            &t("compare.repeatedWarnings").replace("{count}", &repeated_warnings.to_string()),
            2,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_off_writes_no_escape_codes_and_colour_on_resets_after_each_run() {
        let mut plain_out = Vec::new();
        Style::new(false)
            .status(&mut plain_out, Status::Warning, "▲ x\u{1b}")
            .unwrap();
        assert_eq!(String::from_utf8(plain_out).unwrap(), "▲ x\u{fffd}");
        let mut painted = Vec::new();
        Style::new(true)
            .status(&mut painted, Status::Pass, "ok")
            .unwrap();
        assert_eq!(String::from_utf8(painted).unwrap(), "\x1b[32mok\x1b[0m");
    }
}
