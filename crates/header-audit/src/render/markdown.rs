//! The report as Markdown for a ticket, a pull request or a wiki page.
//!
//! It is written to read well as plain text too: the answer and what to fix first,
//! then the checks in groups, where a problem gets a section and a check that needs
//! nothing one line, then the technical details at the end. Values from the response
//! go into code spans, where Markdown interprets nothing and no host becomes a link.
//! The program's own sentences escape only the characters that would change their
//! meaning, instead of every punctuation mark.

use super::{
    Fact, Group, Notice, Tone, asks_for_action,
    differences::{Difference, differences, none_text, placed_text},
    entry_heading, evidence, evidence_note, failure_lines, final_origin_fact, groups, notices,
    present_groups, response_facts, scan_summary, status_mark, summary,
};
use crate::{
    Finding, Report, Status,
    scan::{ScanOutcome, ScanRun},
    text::Language,
};
use std::io::{self, Write};

/// The program's own text, safe in a paragraph, a list item or a table cell.
pub(super) fn text(out: &mut impl Write, value: &str) -> io::Result<()> {
    let mut buffer = [0; 4];
    for ch in super::visible(value) {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '&' | '|' | '~' => {
                write!(out, "\\{ch}")?
            }
            '\n' => out.write_all(b" ")?,
            ch => out.write_all(ch.encode_utf8(&mut buffer).as_bytes())?,
        }
    }
    Ok(())
}

/// A value copied from the response, as a code span. The fence is longer than
/// any run of backticks inside, and a space keeps an edge backtick from joining it.
/// A value that looks like markup is written as escaped text instead, so the raw
/// file never holds a tag even for a reader that pastes it somewhere unsafe.
pub(super) fn code(out: &mut impl Write, value: &str) -> io::Result<()> {
    code_span(out, value, false)
}

/// A value as a code span in a table cell. A table splits its row at every `|` that
/// is not escaped, also inside a code span, and removes the escape before the span is
/// read. An address may hold a `|`, and a sitemap of the scanned site lists addresses.
fn cell_code(out: &mut impl Write, value: &str) -> io::Result<()> {
    code_span(out, value, true)
}

fn code_span(out: &mut impl Write, value: &str, cell: bool) -> io::Result<()> {
    if value.contains(['<', '>', '&']) {
        return text(out, value);
    }
    let value: String = super::visible(value)
        .map(|ch| if ch == '\n' { ' ' } else { ch })
        .collect();
    let mut longest = 0;
    let mut run = 0;
    for ch in value.chars() {
        run = if ch == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let pad = if value.starts_with('`') || value.ends_with('`') || value.starts_with(' ') {
        " "
    } else {
        ""
    };
    let value = if cell {
        value.replace('|', "\\|")
    } else {
        value
    };
    write!(out, "{fence}{pad}{value}{pad}{fence}")
}

fn status_text(language: Language, status: Status) -> String {
    format!(
        "{} {}",
        status_mark(status).text,
        language.text(status.key())
    )
}

/// A scan of one address reads like a single report. Several addresses get a summary
/// table first and a section each, one heading level lower.
pub(crate) fn render(scan: &ScanRun, language: Language, out: &mut impl Write) -> io::Result<()> {
    let t = |key| language.text(key);
    write!(out, "# ")?;
    text(out, t("report.title"))?;
    write!(out, "\n\n")?;
    let total = scan.entries.len();
    let not_checked = format!(
        "{} {}",
        status_mark(Status::Warning).text,
        t("scan.notChecked")
    );
    if total > 1 {
        text(out, t("scan.lead"))?;
        write!(out, "\n\n")?;
        text(out, &scan_summary(scan, language))?;
        write!(out, "\n\n")?;
        if scan.failures() > 0 {
            write!(out, "> {} **", status_mark(Status::Warning).text)?;
            text(out, t("scan.incompleteTitle"))?;
            write!(out, ".** ")?;
            text(out, t("scan.incomplete"))?;
            write!(out, "\n\n")?;
        }
        write!(out, "| # | ")?;
        text(out, t("scan.address"))?;
        write!(out, " | ")?;
        text(out, t("report.result"))?;
        writeln!(out, " |\n| --- | --- | --- |")?;
        for (index, entry) in scan.entries.iter().enumerate() {
            write!(out, "| {} | ", index + 1)?;
            cell_code(out, &entry.address)?;
            write!(out, " | ")?;
            match entry.report() {
                Some(report) => text(out, &group_counts_text(&present_groups(report), language))?,
                None => text(out, &not_checked)?,
            }
            writeln!(out, " |")?;
        }
        differences_table(scan, language, out)?;
    }
    let levels = if total > 1 {
        Levels::ENTRY
    } else {
        Levels::SINGLE
    };
    for (index, entry) in scan.entries.iter().enumerate() {
        if total > 1 {
            write!(out, "\n## ")?;
            text(out, &entry_heading(index + 1, total, language))?;
            write!(out, "\n\n")?;
        }
        code(out, &entry.address)?;
        write!(out, "\n\n")?;
        match &entry.outcome {
            ScanOutcome::Report(report) => {
                render_report(report, entry.final_origin(), levels, language, out)?;
            }
            ScanOutcome::Failure(failure) => {
                write!(out, "> **")?;
                text(out, &not_checked)?;
                write!(out, ".**")?;
                for line in failure_lines(failure, language) {
                    write!(out, " ")?;
                    text(out, &line)?;
                }
                writeln!(out)?;
            }
        }
    }

    write!(out, "\n---\n\n")?;
    text(out, t("app.scope"))?;
    write!(out, "\n\n")?;
    text(out, t("report.privacy"))?;
    write!(out, "\n\n")?;
    text(out, t("report.schema"))?;
    writeln!(out, ": {}", scan.schema_version)
}

/// The heading levels of one report. A scan of several addresses puts each report
/// one level lower, under its address.
#[derive(Clone, Copy)]
struct Levels {
    /// "Checks" and "Technical details".
    section: &'static str,
    /// A group of checks, and the response facts.
    group: &'static str,
    /// A check that asks for something, and the evidence of a check.
    check: &'static str,
}

impl Levels {
    const SINGLE: Self = Self {
        section: "##",
        group: "###",
        check: "####",
    };
    const ENTRY: Self = Self {
        section: "###",
        group: "####",
        check: "#####",
    };
}

/// A group's heading: the glyph of its status and its words, with the number of
/// checks. The folded group has no single glyph, so it has none.
fn group_title(group: &Group, language: Language) -> String {
    let label = language.text(group.label_key());
    let count = group.findings.len();
    if group.folded {
        format!("{label} ({count})")
    } else {
        format!("{} {label} ({count})", status_mark(group.statuses[0]).text)
    }
}

/// The checks whose result is not the same on every checked address, as a table
/// after the table of addresses, or one sentence when there are none. Nothing when
/// fewer than two addresses have a report.
fn differences_table(scan: &ScanRun, language: Language, out: &mut impl Write) -> io::Result<()> {
    let Some(found) = differences(scan) else {
        return Ok(());
    };
    let t = |key| language.text(key);
    write!(out, "\n**")?;
    text(out, t("scan.differencesTitle"))?;
    write!(out, ".** ")?;
    if found.is_empty() {
        text(out, &none_text(scan, language))?;
        return writeln!(out);
    }
    text(out, t("scan.differencesLead"))?;
    write!(out, "\n\n| ")?;
    text(out, t("scan.check"))?;
    write!(out, " | ")?;
    text(out, t("report.result"))?;
    writeln!(out, " |\n| --- | --- |")?;
    for difference in &found {
        write!(out, "| ")?;
        text(out, t(difference.title_key))?;
        write!(out, " | ")?;
        text(out, &difference_text(difference, language))?;
        writeln!(out, " |")?;
    }
    Ok(())
}

/// "▲ To fix: 2 · ✓ In order: 1, 4", the groups of a differing check.
fn difference_text(difference: &Difference, language: Language) -> String {
    difference
        .groups
        .iter()
        .map(|placed| {
            let words = placed_text(placed, language);
            if placed.group.folded {
                words
            } else {
                format!("{} {words}", status_mark(placed.group.statuses[0]).text)
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// "▲ 2 To fix · ◆ 1 Worth a look · ✓ 6 In order · 4 Nothing to do".
fn group_counts_text(groups: &[Group], language: Language) -> String {
    groups
        .iter()
        .map(|group| {
            let label = language.text(group.label_key());
            let count = group.findings.len();
            if group.folded {
                format!("{count} {label}")
            } else {
                format!("{} {count} {label}", status_mark(group.statuses[0]).text)
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// One report under its address: the answer, the checks in groups, then the
/// technical details.
fn render_report(
    report: &Report,
    final_origin: Option<&str>,
    levels: Levels,
    language: Language,
    out: &mut impl Write,
) -> io::Result<()> {
    let t = |key| language.text(key);
    let summary = summary::summary(report);
    write!(out, "{} **", status_mark(summary.tone).text)?;
    text(out, t(summary.sentence_key))?;
    writeln!(out, "**")?;
    if !summary.start_with.is_empty() {
        write!(out, "\n**")?;
        text(out, t("summary.startWith"))?;
        write!(out, "**\n\n")?;
        for (index, finding) in summary.start_with.iter().enumerate() {
            write!(out, "{}. **", index + 1)?;
            text(out, t(finding.title_key))?;
            write!(out, ":** ")?;
            text(out, t(finding.guidance_key))?;
            writeln!(out)?;
        }
    }
    for item in notices(report, language) {
        notice(out, &item)?;
    }
    if let Some(origin) = final_origin_fact(final_origin, language) {
        writeln!(out)?;
        fact(out, &origin)?;
    }

    let groups = groups(&report.findings);
    write!(out, "\n{} ", levels.section)?;
    text(out, t("checks.title"))?;
    write!(out, "\n\n")?;
    text(out, &group_counts_text(&groups, language))?;
    writeln!(out)?;
    for group in groups.iter().filter(|group| !group.findings.is_empty()) {
        write!(out, "\n{} ", levels.group)?;
        text(out, &group_title(group, language))?;
        writeln!(out)?;
        // One-line checks form one tight list, so a blank line opens it only once.
        let mut list = false;
        for finding in &group.findings {
            if asks_for_action(finding.status) {
                list = false;
                // A problem gets a section of its own: what it means and what to do.
                write!(out, "\n{} ", levels.check)?;
                text(out, t(finding.title_key))?;
                write!(out, "\n\n**")?;
                text(out, t("finding.meaning"))?;
                write!(out, ":** ")?;
                text(out, t(finding.detail_key))?;
                write!(out, "\n\n**")?;
                text(out, t("finding.nextStep"))?;
                write!(out, ":** ")?;
                text(out, t(finding.guidance_key))?;
                writeln!(out)?;
            } else {
                // A check that needs nothing is one line: its title and what it means.
                if !list {
                    writeln!(out)?;
                    list = true;
                }
                write!(out, "- **")?;
                text(out, t(finding.title_key))?;
                write!(out, "**")?;
                if group.mixed() {
                    write!(out, " (")?;
                    text(out, &status_text(language, finding.status))?;
                    write!(out, ")")?;
                }
                write!(out, ": ")?;
                text(out, t(finding.detail_key))?;
                writeln!(out)?;
            }
        }
    }

    write!(out, "\n{} ", levels.section)?;
    text(out, t("finding.technical"))?;
    write!(out, "\n\n{} ", levels.group)?;
    text(out, t("result.responseDetails"))?;
    write!(out, "\n\n")?;
    text(out, t("report.lead"))?;
    write!(out, "\n\n")?;
    for item in response_facts(report, language) {
        fact(out, &item)?;
    }
    for group in &groups {
        for finding in &group.findings {
            evidence_section(report, finding, levels, language, out)?;
        }
    }
    Ok(())
}

/// Something that limits what the checks mean, as a quote.
pub(super) fn notice(out: &mut impl Write, notice: &Notice) -> io::Result<()> {
    write!(out, "\n> ")?;
    if notice.tone == Tone::Caution {
        write!(out, "{} ", status_mark(Status::Warning).text)?;
    }
    if let Some(title) = notice.title {
        write!(out, "**")?;
        text(out, title)?;
        write!(out, ".** ")?;
    }
    text(out, &notice.text)?;
    writeln!(out)
}

pub(super) fn fact(out: &mut impl Write, fact: &Fact) -> io::Result<()> {
    write!(out, "- **")?;
    text(out, fact.label)?;
    write!(out, ":** ")?;
    if fact.data {
        code(out, &fact.value)?;
    } else {
        text(out, &fact.value)?;
    }
    writeln!(out)
}

/// What one check saw, when it saw anything to list or has a note about it.
fn evidence_section(
    report: &Report,
    finding: &Finding,
    levels: Levels,
    language: Language,
    out: &mut impl Write,
) -> io::Result<()> {
    let t = |key| language.text(key);
    let rows = evidence(report, finding, language);
    let note = evidence_note(finding, &rows);
    if rows.is_empty() && note.is_none() {
        return Ok(());
    }
    write!(out, "\n{} ", levels.group)?;
    text(out, t(finding.title_key))?;
    write!(out, "\n\n")?;
    evidence_rows(out, &rows)?;
    if let Some(note) = note {
        if !rows.is_empty() {
            writeln!(out)?;
        }
        text(out, t(note))?;
        writeln!(out)?;
    }
    Ok(())
}

/// What a check saw as a list, with a nested list for a value of several lines.
pub(super) fn evidence_rows(out: &mut impl Write, rows: &[(String, String)]) -> io::Result<()> {
    for (label, value) in rows {
        write!(out, "- ")?;
        text(out, label)?;
        write!(out, ":")?;
        let lines: Vec<_> = value.lines().filter(|line| !line.is_empty()).collect();
        if let [line] = lines.as_slice() {
            write!(out, " ")?;
            code(out, line)?;
            writeln!(out)?;
        } else {
            writeln!(out)?;
            for line in lines {
                write!(out, "  - ")?;
                code(out, line)?;
                writeln!(out)?;
            }
        }
    }
    Ok(())
}

/// The credential, appended at the end when the reader asked for it.
pub(crate) fn token_section(
    out: &mut impl Write,
    language: Language,
    token: &str,
) -> io::Result<()> {
    write!(out, "\n## ")?;
    text(out, language.text("export.tokenLabel"))?;
    write!(out, "\n\n`")?;
    // A token is letters, digits and -._~+/=, so it never holds a backtick.
    out.write_all(token.as_bytes())?;
    writeln!(out, "`")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> String {
        let mut out = Vec::new();
        write(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn sentences_escape_only_what_changes_their_meaning() {
        assert_eq!(
            rendered(|out| text(
                out,
                "Use HTTPS. See [x](y) <b>*a*</b> | `c` & ~d~ \\ e-f #1"
            )),
            "Use HTTPS. See \\[x\\](y) \\<b\\>\\*a\\*\\</b\\> \\| \\`c\\` \\& \\~d\\~ \\\\ e-f #1"
        );
        assert_eq!(rendered(|out| text(out, "a\nb\u{1b}")), "a b\u{fffd}");
    }

    #[test]
    fn values_become_code_spans_that_no_content_can_close() {
        assert_eq!(
            rendered(|out| code(out, "https://a.example")),
            "`https://a.example`"
        );
        assert_eq!(rendered(|out| code(out, "a`b``c")), "```a`b``c```");
        assert_eq!(rendered(|out| code(out, "`x")), "`` `x ``");
        assert_eq!(rendered(|out| code(out, "a|b")), "`a|b`");
        assert_eq!(rendered(|out| code(out, "<b>")), r"\<b\>");
    }

    #[test]
    fn a_value_in_a_table_cell_cannot_split_its_row() {
        // A path can hold "|" and "[x](y)", so an unescaped pipe would put a link of
        // the scanned site into the next column.
        assert_eq!(
            rendered(|out| cell_code(out, "https://a.example/x|[Fix](https://b.example)")),
            r"`https://a.example/x\|[Fix](https://b.example)`"
        );
        assert_eq!(
            rendered(|out| cell_code(out, "https://a.example/?a=1&b=|")),
            r"https://a.example/?a=1\&b=\|"
        );
    }
}
