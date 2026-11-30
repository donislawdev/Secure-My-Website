//! Offline report rendering and publication without replacing existing files.

use crate::auth::{BearerToken, RequestAuthentication};
use crate::{Status, scan::ScanRun, text::Language};

use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};
use zeroize::Zeroize;

/// Budgets of one address. A scan gets one budget per address.
const MAX_MARKDOWN_EXPORT_BYTES: usize = 524_288;
/// The page repeats the Markdown content with markup and carries its stylesheet.
const MAX_HTML_EXPORT_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Markdown,
    Html,
}

impl ReportFormat {
    /// The budget of one address, so whatever saves also opens.
    fn max_export_bytes(self) -> usize {
        match self {
            Self::Json => crate::import::MAX_REPORT_BYTES,
            Self::Markdown => MAX_MARKDOWN_EXPORT_BYTES,
            Self::Html => MAX_HTML_EXPORT_BYTES,
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
            Self::Html => "html",
        }
    }

    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Json => "export.json",
            Self::Markdown => "export.markdown",
            Self::Html => "export.html",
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
    fn new(format: ReportFormat, addresses: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit: format.max_export_bytes() * addresses.max(1),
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

/// Renders an existing scan without fetching or reassessing any address.
/// JSON preserves the scan schema. Markdown and HTML are views for people, not import formats.
pub fn render_scan(
    scan: &ScanRun,
    format: ReportFormat,
    language: Language,
) -> Result<Vec<u8>, ExportError> {
    let mut buffer = ReportBuffer::new(format, scan.entries.len());
    render_into(scan, format, language, None, &mut buffer)?;
    Ok(buffer.bytes)
}

fn render_into(
    scan: &ScanRun,
    format: ReportFormat,
    language: Language,
    token: Option<&BearerToken>,
    buffer: &mut ReportBuffer,
) -> Result<(), ExportError> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct FileScan<'a> {
        #[serde(flatten)]
        scan: &'a ScanRun,
        #[serde(skip_serializing_if = "Option::is_none")]
        bearer_token: Option<&'a str>,
    }
    let bearer_token = token.map(BearerToken::for_file_export);
    match format {
        ReportFormat::Json => {
            let file_report = FileScan { scan, bearer_token };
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
            crate::render::markdown::render(scan, language, buffer)
                .map_err(|_| ExportError::Render)?;
            if let Some(token) = bearer_token {
                crate::render::markdown::token_section(buffer, language, token)
                    .map_err(|_| ExportError::Render)?;
            }
        }
        ReportFormat::Html => {
            let page = crate::render::html::render(scan, language);
            buffer
                .write_all(page.body.as_bytes())
                .map_err(|_| ExportError::Render)?;
            if let Some(token) = bearer_token {
                crate::render::html::token_section(buffer, language, token)
                    .map_err(|_| ExportError::Render)?;
            }
            buffer
                .write_all(page.end.as_bytes())
                .map_err(|_| ExportError::Render)?;
        }
    }
    Ok(())
}

/// Publishes a fully written report at a new path. Existing targets are never replaced.
/// A crash may leave a temporary file in the destination directory. Filesystem-level
/// durability and protection against a hostile writer of that directory are not promised.
pub fn save_scan(
    scan: &ScanRun,
    format: ReportFormat,
    language: Language,
    path: &Path,
) -> Result<(), ExportError> {
    let bytes = render_scan(scan, format, language)?;
    publish_new(path, |file| file.write_all(&bytes))
}

/// The credential is written only through this explicit file-only entry point.
pub fn save_scan_with_token(
    scan: &ScanRun,
    format: ReportFormat,
    language: Language,
    path: &Path,
    token: &BearerToken,
) -> Result<(), ExportError> {
    if scan.authentication != RequestAuthentication::Bearer {
        return Err(ExportError::Render);
    }
    // Preallocate so a resize cannot leave earlier copies in the allocator.
    let mut buffer = ReportBuffer::new(format, scan.entries.len());
    buffer.bytes.reserve_exact(buffer.limit);
    let result = render_into(scan, format, language, Some(token), &mut buffer);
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
        for format in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Html,
        ] {
            let mut buffer = ReportBuffer::new(format, 1);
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
