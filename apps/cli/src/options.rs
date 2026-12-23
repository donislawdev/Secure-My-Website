//! The command line, read and checked before anything is opened, read or sent.

use header_audit::{Status, check_ids, export::ReportFormat};
use std::{ffi::OsString, path::PathBuf, slice::Iter};

#[derive(Default)]
pub struct Options {
    pub format: Option<ReportFormat>,
    pub output_path: Option<PathBuf>,
    pub report_path: Option<PathBuf>,
    pub comparison_path: Option<PathBuf>,
    pub baseline_path: Option<PathBuf>,
    pub list_path: Option<PathBuf>,
    pub project_path: Option<PathBuf>,
    pub save_project_path: Option<PathBuf>,
    /// An address whose links and sitemaps are searched for pages before the scan.
    pub find_pages: Option<String>,
    /// The same with the sitemaps alone.
    pub sitemap: Option<String>,
    /// A sitemap, CSV or text file of pages.
    pub pages_path: Option<PathBuf>,
    pub save_list_path: Option<PathBuf>,
    pub status_filter: Option<Status>,
    /// The check whose problem is written as a bug report instead of the result.
    pub bug_report: Option<&'static str>,
    pub dry_run: bool,
    pub bearer_stdin: bool,
    pub include_token: bool,
    pub probe_http3: bool,
    /// Ask hstspreload.org about each host. Turned on for each run, never saved in a
    /// project.
    pub preload_list: bool,
    /// Ask each origin for files that should never be public. Turned on for each
    /// run, never saved in a project.
    pub exposed_files: bool,
    /// A text file of paths to ask each origin for as well. Turns on `exposed_files`.
    pub own_paths_path: Option<PathBuf>,
    pub targets: Vec<String>,
}

/// Every option may appear once. A path may not start with `-`, so a forgotten value
/// cannot swallow the next option.
pub fn parse(args: &[OsString]) -> Result<Options, &'static str> {
    let mut options = Options::default();
    let mut arguments = args.iter();
    while let Some(arg) = arguments.next() {
        let arg = arg.to_str().ok_or("error.arguments")?;
        options.read(arg, &mut arguments)?;
    }
    // A file of paths turns on the requests it adds to, so every rule about
    // --exposed-files holds for it too.
    options.exposed_files |= options.own_paths_path.is_some();
    options.check()?;
    Ok(options)
}

/// Fills an option, or refuses it when it was given before.
fn once<T>(
    slot: &mut Option<T>,
    value: impl FnOnce() -> Result<T, &'static str>,
) -> Result<(), &'static str> {
    if slot.is_some() {
        return Err("error.arguments");
    }
    *slot = Some(value()?);
    Ok(())
}

const fn turn_on(flag: &mut bool) -> Result<(), &'static str> {
    if *flag {
        return Err("error.arguments");
    }
    *flag = true;
    Ok(())
}

fn status(value: Option<&OsString>) -> Result<Status, &'static str> {
    match value.and_then(|value| value.to_str()) {
        Some("pass") => Ok(Status::Pass),
        Some("warning") => Ok(Status::Warning),
        Some("review") => Ok(Status::Review),
        Some("info") => Ok(Status::Info),
        Some("not-applicable") => Ok(Status::NotApplicable),
        _ => Err("error.statusFilter"),
    }
}

/// A check by its name, as in the JSON report and in a project file.
fn check(value: Option<&OsString>) -> Result<&'static str, &'static str> {
    value
        .and_then(|value| value.to_str())
        .and_then(|value| check_ids().iter().find(|id| **id == value))
        .copied()
        .ok_or("error.checkName")
}

/// A file to read or write.
fn file(value: Option<&OsString>) -> Result<PathBuf, &'static str> {
    value
        .filter(|path| !path.is_empty() && !path.as_encoded_bytes().starts_with(b"-"))
        .map(PathBuf::from)
        .ok_or("error.arguments")
}

/// Where the report goes: a file, or `-` for standard output.
fn output(value: Option<&OsString>) -> Result<PathBuf, &'static str> {
    if value.is_some_and(|path| path == "-") {
        return Ok(PathBuf::from("-"));
    }
    file(value)
}

fn address(value: Option<&OsString>) -> Result<String, &'static str> {
    value
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty() && !value.starts_with('-'))
        .map(str::to_owned)
        .ok_or("error.arguments")
}

impl Options {
    /// Takes in one argument, and its value from the `rest` when it has one.
    fn read(&mut self, arg: &str, rest: &mut Iter<OsString>) -> Result<(), &'static str> {
        match arg {
            "--json" => once(&mut self.format, || Ok(ReportFormat::Json)),
            "--markdown" => once(&mut self.format, || Ok(ReportFormat::Markdown)),
            "--html" => once(&mut self.format, || Ok(ReportFormat::Html)),
            "--include-token" => turn_on(&mut self.include_token),
            "--dry-run" => turn_on(&mut self.dry_run),
            "--probe-http3" => turn_on(&mut self.probe_http3),
            "--preload-list" => turn_on(&mut self.preload_list),
            "--exposed-files" => turn_on(&mut self.exposed_files),
            "--bearer-stdin" => turn_on(&mut self.bearer_stdin),
            "--status" => once(&mut self.status_filter, || status(rest.next())),
            "--bug-report" => once(&mut self.bug_report, || check(rest.next())),
            "--output" => once(&mut self.output_path, || output(rest.next())),
            "--find-pages" => once(&mut self.find_pages, || address(rest.next())),
            "--sitemap" => once(&mut self.sitemap, || address(rest.next())),
            "--report" => once(&mut self.report_path, || file(rest.next())),
            "--compare" => once(&mut self.comparison_path, || file(rest.next())),
            "--baseline" => once(&mut self.baseline_path, || file(rest.next())),
            "--url-list" => once(&mut self.list_path, || file(rest.next())),
            "--project" => once(&mut self.project_path, || file(rest.next())),
            "--save-project" => once(&mut self.save_project_path, || file(rest.next())),
            "--pages-from" => once(&mut self.pages_path, || file(rest.next())),
            "--save-url-list" => once(&mut self.save_list_path, || file(rest.next())),
            "--exposed-files-from" => once(&mut self.own_paths_path, || file(rest.next())),
            _ if arg.starts_with('-') => Err("error.arguments"),
            _ => {
                self.targets.push(arg.to_owned());
                Ok(())
            }
        }
    }

    /// The pages of the scan are to be found first, on a site or in a file.
    const fn looks_for_pages(&self) -> bool {
        self.find_pages.is_some() || self.sitemap.is_some() || self.pages_path.is_some()
    }

    /// The text on the screen is to show a part of the result, or a bug report from it.
    const fn chooses_text(&self) -> bool {
        self.status_filter.is_some() || self.bug_report.is_some()
    }

    /// Options that cannot work together are refused before any file is read.
    fn check(&self) -> Result<(), &'static str> {
        let output_file = self
            .output_path
            .as_ref()
            .is_some_and(|path| path.as_os_str() != "-");
        if self.include_token && (!self.bearer_stdin || !output_file) {
            return Err("error.tokenExport");
        }
        let fail = |refused: bool| {
            if refused {
                Err("error.arguments")
            } else {
                Ok(())
            }
        };
        fail(self.output_path.is_some() && self.format.is_none())?;
        fail(self.status_filter.is_some() && self.bug_report.is_some())?;
        fail(self.chooses_text() && self.format.is_some())?;
        fail(
            self.comparison_path.is_some() && (self.report_path.is_none() || self.chooses_text()),
        )?;
        fail(
            self.baseline_path.is_some() && (self.comparison_path.is_some() || self.chooses_text()),
        )?;
        if self.report_path.is_some() {
            return fail(
                !self.targets.is_empty()
                    || self.list_path.is_some()
                    || self.project_path.is_some()
                    || self.looks_for_pages()
                    || self.save_list_path.is_some()
                    || self.save_project_path.is_some()
                    || self.bearer_stdin
                    || self.probe_http3
                    || self.preload_list
                    || self.exposed_files
                    || self.format.is_some()
                    || self.dry_run,
            );
        }
        // The addresses come from the arguments, a list file, a project or found pages,
        // only one of them.
        let sources = usize::from(!self.targets.is_empty())
            + usize::from(self.list_path.is_some())
            + usize::from(self.project_path.is_some())
            + usize::from(self.find_pages.is_some())
            + usize::from(self.sitemap.is_some())
            + usize::from(self.pages_path.is_some());
        fail(sources != 1)?;
        if self.save_list_path.is_some() {
            // Saving the found pages as a list replaces the scan and writes nothing else.
            return fail(
                !self.looks_for_pages()
                    || self.save_project_path.is_some()
                    || self.format.is_some()
                    || self.output_path.is_some()
                    || self.baseline_path.is_some()
                    || self.chooses_text()
                    || self.dry_run
                    || self.bearer_stdin
                    || self.include_token
                    || self.probe_http3
                    || self.preload_list
                    || self.exposed_files,
            );
        }
        // A project carries its own HTTP/3 setting.
        fail(self.project_path.is_some() && self.probe_http3)?;
        if self.save_project_path.is_some() {
            // Saving a project audits nothing and writes no report. Found pages are
            // searched first, which may send requests for them. A project never
            // turns on requests for exposed files or the question about the preload
            // list, so these options would do nothing.
            return fail(
                self.project_path.is_some()
                    || self.preload_list
                    || self.exposed_files
                    || self.format.is_some()
                    || self.output_path.is_some()
                    || self.baseline_path.is_some()
                    || self.chooses_text()
                    || self.dry_run
                    || self.include_token,
            );
        }
        // A preview of a file report must say where the file would go.
        fail(self.dry_run && self.format.is_some() && self.output_path.is_none())?;
        // The comparison takes stdout, so a report in a file format needs a file of its own.
        if self.baseline_path.is_some() && self.format.is_some() && !output_file {
            return Err("error.baselineOutput");
        }
        Ok(())
    }
}
