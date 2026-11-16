//! Offline report rendering and publication without replacing existing files.

use crate::auth::{BearerToken, RequestAuthentication};
use crate::{Report, Status, text::Language};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};
use zeroize::Zeroize;

const MAX_MARKDOWN_EXPORT_BYTES: usize = 524_288;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Markdown,
}

impl ReportFormat {
    fn max_export_bytes(self) -> usize {
        match self {
            Self::Json => crate::import::MAX_IMPORT_BYTES,
            Self::Markdown => MAX_MARKDOWN_EXPORT_BYTES,
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
        }
    }

    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Json => "export.json",
            Self::Markdown => "export.markdown",
        }
    }
}

impl Status {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Pass => "status.pass",
            Self::Warning => "status.warning",
            Self::Review => "status.review",
            Self::Info => "status.info",
            Self::NotApplicable => "status.notApplicable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportError {
    Render,
    InvalidPath,
    Exists,
    Write,
}

impl ExportError {
    pub const fn key(self) -> &'static str {
        match self {
            Self::Render => "error.exportRender",
            Self::InvalidPath => "error.exportPath",
            Self::Exists => "error.exportExists",
            Self::Write => "error.exportWrite",
        }
    }
}

struct ReportBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl ReportBuffer {
    fn new(format: ReportFormat) -> Self {
        Self {
            bytes: Vec::new(),
            limit: format.max_export_bytes(),
        }
    }
}

impl Write for ReportBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("report size limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Renders an existing observation without fetching or reassessing the target.
/// JSON preserves the report schema. Markdown is a human-readable view, not an import format.
pub fn render_report(
    report: &Report,
    format: ReportFormat,
    language: Language,
) -> Result<Vec<u8>, ExportError> {
    let mut buffer = ReportBuffer::new(format);
    render_into(report, format, language, None, &mut buffer)?;
    Ok(buffer.bytes)
}

fn render_into(
    report: &Report,
    format: ReportFormat,
    language: Language,
    token: Option<&BearerToken>,
    buffer: &mut ReportBuffer,
) -> Result<(), ExportError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct FileReport<'a> {
        #[serde(flatten)]
        report: &'a Report,
        #[serde(skip_serializing_if = "Option::is_none")]
        bearer_token: Option<&'a str>,
    }
    let bearer_token = token.map(BearerToken::for_file_export);
    match format {
        ReportFormat::Json => {
            let file_report = FileReport {
                report,
                bearer_token,
            };
            if serde_json::to_writer_pretty(&mut *buffer, &file_report).is_err()
                || buffer.bytes.len() == buffer.limit
            {
                // Retry without indentation, preserving every field and the same limit.
                // Erase the first attempt before shortening a buffer that may hold a token.
                buffer.bytes.as_mut_slice().zeroize();
                buffer.bytes.clear();
                serde_json::to_writer(&mut *buffer, &file_report)
                    .map_err(|_| ExportError::Render)?;
            }
            writeln!(buffer).map_err(|_| ExportError::Render)?;
        }
        ReportFormat::Markdown => {
            markdown(report, language, buffer).map_err(|_| ExportError::Render)?;
            if let Some(token) = bearer_token {
                writeln!(
                    buffer,
                    "\n{}\n\n`{token}`",
                    language.text("export.tokenLabel")
                )
                .map_err(|_| ExportError::Render)?;
            }
        }
    }
    Ok(())
}

fn markdown(report: &Report, language: Language, out: &mut impl Write) -> io::Result<()> {
    let t = |key| language.text(key);
    write!(out, "# ")?;
    markdown_text(out, t("report.title"))?;
    writeln!(out, "\n")?;
    markdown_text(out, t("app.scope"))?;
    writeln!(out, "\n")?;
    markdown_text(out, t("report.privacy"))?;
    writeln!(out, "\n")?;
    for (key, value) in [
        ("report.origin", report.origin.clone()),
        (
            "protocol.response",
            report
                .http_version
                .map(|v| v.label())
                .unwrap_or(t("protocol.unrecorded"))
                .to_owned(),
        ),
        (
            "protocol.availability",
            t(crate::protocol::probe_key(report.http3_probe)).to_owned(),
        ),
        ("auth.mode", t(report.authentication.key()).to_owned()),
        ("app.http", report.http_status.to_string()),
        ("app.headers", report.header_count.to_string()),
        ("app.redirects", report.redirects_followed.to_string()),
        ("app.duration", report.elapsed_ms.to_string()),
        ("report.schema", report.schema_version.to_string()),
    ] {
        write!(out, "- ")?;
        markdown_text(out, t(key))?;
        write!(out, ": ")?;
        markdown_text(out, &value)?;
        writeln!(out)?;
    }
    writeln!(out)?;
    markdown_text(
        out,
        t(report.authentication.context_key(report.http_status)),
    )?;
    writeln!(out)?;
    if report.redirect_stopped {
        writeln!(out)?;
        markdown_text(
            out,
            t(match report.authentication {
                crate::auth::RequestAuthentication::None => "app.redirectNotice",
                crate::auth::RequestAuthentication::Bearer => "auth.redirectNotice",
            }),
        )?;
        writeln!(out)?;
    }
    if !(200..300).contains(&report.http_status) {
        writeln!(out)?;
        markdown_text(out, t("app.statusNotice"))?;
        writeln!(out)?;
    }
    for finding in &report.findings {
        write!(out, "\n## ")?;
        markdown_text(out, t(finding.title_key))?;
        write!(out, " - ")?;
        markdown_text(out, t(finding.status.key()))?;
        writeln!(out, "\n")?;
        markdown_text(out, t(finding.detail_key))?;
        writeln!(out, "\n")?;
        if let Some(settings) = &report.settings {
            let rows = settings.display_rows(finding.id, language);
            if !rows.is_empty() {
                writeln!(
                    out,
                    "| {} | {} |\n| --- | --- |",
                    t("finding.setting"),
                    t("finding.observed")
                )?;
                for (label, value) in rows {
                    write!(out, "| ")?;
                    markdown_text(out, &label)?;
                    write!(out, " | ")?;
                    markdown_text(out, &value)?;
                    writeln!(out, " |")?;
                }
                writeln!(out)?;
                if finding.id == "cors" {
                    markdown_text(out, t("finding.corsDeclarations"))?;
                    writeln!(out, "\n")?;
                }
            }
        }
        markdown_text(out, t("finding.nextStep"))?;
        write!(out, ": ")?;
        markdown_text(out, t(finding.guidance_key))?;
        writeln!(out)?;
    }
    Ok(())
}

fn markdown_text(out: &mut impl Write, text: &str) -> io::Result<()> {
    for ch in text.chars() {
        match ch {
            '&' => write!(out, "&amp;")?,
            '<' => write!(out, "&lt;")?,
            '>' => write!(out, "&gt;")?,
            '\n' | '\r' => write!(out, " ")?,
            ch if ch.is_ascii_punctuation() => write!(out, "\\{ch}")?,
            ch => write!(out, "{ch}")?,
        }
    }
    Ok(())
}

/// Publishes a fully written report at a new path. Existing targets are never replaced.
/// A crash may leave a temporary file in the destination directory. Filesystem-level
/// durability and protection against a hostile writer of that directory are not promised.
pub fn save_report(
    report: &Report,
    format: ReportFormat,
    language: Language,
    path: &Path,
) -> Result<(), ExportError> {
    let bytes = render_report(report, format, language)?;
    publish_new(path, |file| file.write_all(&bytes))
}

/// The credential is written only through this explicit file-only entry point.
pub fn save_report_with_token(
    report: &Report,
    format: ReportFormat,
    language: Language,
    path: &Path,
    token: &BearerToken,
) -> Result<(), ExportError> {
    if report.authentication != RequestAuthentication::Bearer {
        return Err(ExportError::Render);
    }
    // Preallocate so a resize cannot leave earlier copies in the allocator.
    let mut buffer = ReportBuffer::new(format);
    buffer.bytes.reserve_exact(buffer.limit);
    let result = render_into(report, format, language, Some(token), &mut buffer);
    let bytes = zeroize::Zeroizing::new(buffer.bytes);
    result?;
    publish_new(path, |file| file.write_all(&bytes))
}

fn publish_new(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), ExportError> {
    let name = path.file_name().ok_or(ExportError::InvalidPath)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        // Alternate data streams are not independent report files.
        if name.encode_wide().any(|ch| ch == u16::from(b':')) {
            return Err(ExportError::InvalidPath);
        }
    }
    let _ = name;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::Builder::new()
        .prefix(".smw-report-")
        .tempfile_in(parent)
        .map_err(|_| ExportError::Write)?;
    write(temp.as_file_mut()).map_err(|_| ExportError::Write)?;
    temp.as_file_mut().flush().map_err(|_| ExportError::Write)?;
    temp.as_file().sync_all().map_err(|_| ExportError::Write)?;
    temp.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists || path.symlink_metadata().is_ok() {
            ExportError::Exists
        } else {
            ExportError::Write
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_buffers_accept_the_exact_budget_and_reject_an_extra_byte() {
        for format in [ReportFormat::Json, ReportFormat::Markdown] {
            let mut buffer = ReportBuffer::new(format);
            let bytes = vec![b'x'; format.max_export_bytes()];
            buffer.write_all(&bytes).unwrap();
            assert!(buffer.write_all(b"y").is_err());
            assert_eq!(buffer.bytes, bytes);
            assert_eq!(buffer.write(&[]).unwrap(), 0);
        }
    }

    #[test]
    fn a_failed_writer_never_publishes_partial_contents() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("report.json");
        let result = publish_new(&target, |file| {
            file.write_all(b"partial report")?;
            Err(io::Error::other("simulated write failure"))
        });
        assert_eq!(result, Err(ExportError::Write));
        assert!(!target.exists());
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn a_target_created_during_the_write_is_never_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("report.json");
        let result = publish_new(&target, |file| {
            file.write_all(b"complete report")?;
            std::fs::write(&target, b"created by another writer")
        });
        assert_eq!(result, Err(ExportError::Exists));
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"created by another writer"
        );
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    }
}
