//! The report as text in a terminal, always in English like the rest of the CLI.
//!
//! Facts line up in a column, checks come problems first, and every status is a
//! glyph and a word. Colour is an extra the caller turns on only for a terminal
//! that understands it; without it nothing is lost, and nothing in a pipe or a
//! file carries escape codes.

use super::{Tone, evidence, evidence_note, notices, response_facts, status_counts, status_mark};
use crate::{
    Report, Status,
    comparison::{ReportComparison, ResponseContext},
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

/// The whole report, or only the checks with one status when `filter` is set.
pub fn write_report(
    out: &mut impl Write,
    report: &Report,
    imported: bool,
    filter: Option<Status>,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    if imported {
        style.muted(out, t("import.notice"))?;
        write!(out, "\n\n")?;
    }
    style.strong(out, &report.origin)?;
    writeln!(out)?;
    style.muted(out, t("report.lead"))?;
    write!(out, "\n\n")?;
    let facts = response_facts(report, LANGUAGE);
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
    for (index, (status, count)) in status_counts(&report.findings).into_iter().enumerate() {
        if index > 0 {
            style.muted(out, " · ")?;
        }
        style.status(
            out,
            status,
            &format!("{} {count} {}", status_mark(status).text, t(status.key())),
        )?;
    }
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
                .unwrap_or(t("protocol.unrecorded"))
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

/// Two reports: their contexts side by side, then only the checks that differ. Against a
/// baseline, a closing summary says how many warnings are new and how many it already had.
pub fn write_comparison(
    out: &mut impl Write,
    result: &ReportComparison,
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
    write!(out, "\n\n")?;
    write_contexts(out, result, [t(first_side), t(second_side)], style)?;
    writeln!(out)?;
    if result.changes.is_empty() {
        plain(out, t("compare.noChanges"))?;
        writeln!(out)?;
    } else {
        write_changes(out, result, [first_side, second_side], style)?;
    }
    if sides != ComparisonSides::Files {
        write_baseline_summary(out, result, style)?;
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
    result: &ReportComparison,
    style: Style,
) -> io::Result<()> {
    let t = |key| LANGUAGE.text(key);
    writeln!(out)?;
    let status = if result.new_warnings > 0 {
        Status::Warning
    } else {
        Status::Pass
    };
    style.status(out, status, &status_mark(status).text)?;
    write!(out, " ")?;
    style.strong(
        out,
        &t("compare.newWarnings").replace("{count}", &result.new_warnings.to_string()),
    )?;
    writeln!(out)?;
    if result.repeated_warnings > 0 {
        write!(out, "  ")?;
        lines(
            out,
            &t("compare.repeatedWarnings")
                .replace("{count}", &result.repeated_warnings.to_string()),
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
