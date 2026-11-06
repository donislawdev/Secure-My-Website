use header_audit::{
    comparison::{ReportComparison, ResponseContext},
    text::english as t,
};
use std::io::{self, Write};

fn context(value: &ResponseContext) -> String {
    t("compare.context")
        .replace("{status}", &value.http_status.to_string())
        .replace("{auth}", t(value.authentication.key()))
        .replace("{count}", &value.redirects_followed.to_string())
        .replace(
            "{redirect}",
            t(if value.redirect_stopped {
                "compare.stopped"
            } else {
                "compare.finished"
            }),
        )
        .replace("{origin}", &value.origin)
}

pub(super) fn print(out: &mut impl Write, result: &ReportComparison) -> io::Result<()> {
    writeln!(out, "{}", t("compare.title"))?;
    writeln!(out, "{}", t("import.notice"))?;
    writeln!(out, "{}", t("compare.scope"))?;
    for (key, entry) in [
        ("compare.first", &result.first),
        ("compare.second", &result.second),
    ] {
        writeln!(out, "{}: {}", t(key), context(entry))?;
        writeln!(
            out,
            "  {}: {}",
            t("protocol.response"),
            entry
                .http_version
                .map(|v| v.label())
                .unwrap_or(t("protocol.unrecorded"))
        )?;
    }
    if result.context_differs {
        writeln!(out, "{}", t("compare.differentContext"))?;
    }
    if result.changes.is_empty() {
        return writeln!(out, "{}", t("compare.noChanges"));
    }
    writeln!(
        out,
        "{}",
        t("compare.changed").replace("{count}", &result.changes.len().to_string())
    )?;
    for change in &result.changes {
        writeln!(out, "\n{}", t(change.first.title_key))?;
        for (key, finding) in [
            ("compare.first", &change.first),
            ("compare.second", &change.second),
        ] {
            writeln!(
                out,
                "{} [{}] {}",
                t(key),
                t(finding.status.key()),
                t(finding.detail_key)
            )?;
            writeln!(
                out,
                "  {}: {}",
                t("finding.nextStep"),
                t(finding.guidance_key)
            )?;
        }
    }
    Ok(())
}
