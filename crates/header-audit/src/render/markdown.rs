//! The report as Markdown for a ticket, a pull request or a wiki page.
//!
//! It is written to read well as plain text too: facts as a list, the checks as
//! a table, then one section per check. Values from the response go into code
//! spans, where Markdown interprets nothing and no host becomes a link. The
//! program's own sentences escape only the characters that would change their
//! meaning, instead of every punctuation mark.

use super::{Tone, evidence, evidence_note, notices, response_facts, status_counts, status_mark};
use crate::{Report, Status, text::Language};
use std::io::{self, Write};

/// The program's own text, safe in a paragraph, a list item or a table cell.
fn text(out: &mut impl Write, value: &str) -> io::Result<()> {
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
fn code(out: &mut impl Write, value: &str) -> io::Result<()> {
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
    write!(out, "{fence}{pad}{value}{pad}{fence}")
}

fn status_text(language: Language, status: Status) -> String {
    format!(
        "{} {}",
        status_mark(status).text,
        language.text(status.key())
    )
}

pub(crate) fn render(report: &Report, language: Language, out: &mut impl Write) -> io::Result<()> {
    let t = |key| language.text(key);
    write!(out, "# ")?;
    text(out, t("report.title"))?;
    write!(out, "\n\n")?;
    code(out, &report.origin)?;
    write!(out, "\n\n")?;
    text(out, t("report.lead"))?;
    write!(out, "\n\n")?;
    for fact in response_facts(report, language) {
        write!(out, "- **")?;
        text(out, fact.label)?;
        write!(out, ":** ")?;
        if fact.data {
            code(out, &fact.value)?;
        } else {
            text(out, &fact.value)?;
        }
        writeln!(out)?;
    }
    for notice in notices(report, language) {
        write!(out, "\n> ")?;
        if notice.tone == Tone::Caution {
            write!(out, "{} ", status_mark(Status::Warning).text)?;
        }
        if let Some(title) = notice.title {
            write!(out, "**")?;
            text(out, title)?;
            write!(out, ".** ")?;
        }
        text(out, notice.text)?;
        writeln!(out)?;
    }

    let ordered = super::by_priority(&report.findings);
    write!(out, "\n## ")?;
    text(out, t("checks.title"))?;
    write!(out, "\n\n")?;
    let totals: Vec<String> = status_counts(&report.findings)
        .into_iter()
        .map(|(status, count)| format!("{} {count} {}", status_mark(status).text, t(status.key())))
        .collect();
    text(out, &totals.join(" · "))?;
    write!(out, "\n\n| ")?;
    text(out, t("report.check"))?;
    write!(out, " | ")?;
    text(out, t("report.result"))?;
    writeln!(out, " |\n| --- | --- |")?;
    for finding in &ordered {
        write!(out, "| ")?;
        text(out, t(finding.title_key))?;
        write!(out, " | ")?;
        text(out, &status_text(language, finding.status))?;
        writeln!(out, " |")?;
    }

    for finding in &ordered {
        write!(out, "\n## {} ", status_mark(finding.status).text)?;
        text(out, t(finding.title_key))?;
        write!(out, ": ")?;
        text(out, t(finding.status.key()))?;
        writeln!(out)?;
        let rows = evidence(report, finding, language);
        let note = evidence_note(finding, &rows);
        if !rows.is_empty() || note.is_some() {
            write!(out, "\n**")?;
            text(out, t("finding.seen"))?;
            write!(out, "**\n\n")?;
            for (label, value) in &rows {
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
            if let Some(note) = note {
                if !rows.is_empty() {
                    writeln!(out)?;
                }
                text(out, t(note))?;
                writeln!(out)?;
            }
        }
        write!(out, "\n**")?;
        text(out, t("finding.meaning"))?;
        write!(out, "**\n\n")?;
        text(out, t(finding.detail_key))?;
        write!(out, "\n\n**")?;
        text(out, t("finding.nextStep"))?;
        write!(out, "**\n\n")?;
        text(out, t(finding.guidance_key))?;
        writeln!(out)?;
    }

    write!(out, "\n---\n\n")?;
    text(out, t("app.scope"))?;
    write!(out, "\n\n")?;
    text(out, t("report.privacy"))?;
    write!(out, "\n\n")?;
    text(out, t("report.schema"))?;
    writeln!(out, ": {}", report.schema_version)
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
}
