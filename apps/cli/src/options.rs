//! The command line, read and checked before anything is opened, read or sent.

use header_audit::{Status, export::ReportFormat};
use std::{ffi::OsString, path::PathBuf};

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
    /// A site or sitemap address whose pages are searched before the scan.
    pub sitemap: Option<String>,
    /// A sitemap, CSV or text file of pages.
    pub pages_path: Option<PathBuf>,
    pub save_list_path: Option<PathBuf>,
    pub status_filter: Option<Status>,
    pub dry_run: bool,
    pub bearer_stdin: bool,
    pub include_token: bool,
    pub probe_http3: bool,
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
        if matches!(arg, "--json" | "--markdown" | "--html") && options.format.is_none() {
            options.format = Some(match arg {
                "--json" => ReportFormat::Json,
                "--markdown" => ReportFormat::Markdown,
                _ => ReportFormat::Html,
            });
        } else if arg == "--include-token" && !options.include_token {
            options.include_token = true;
        } else if arg == "--dry-run" && !options.dry_run {
            options.dry_run = true;
        } else if arg == "--probe-http3" && !options.probe_http3 {
            options.probe_http3 = true;
        } else if arg == "--exposed-files" && !options.exposed_files {
            options.exposed_files = true;
        } else if arg == "--bearer-stdin" && !options.bearer_stdin {
            options.bearer_stdin = true;
        } else if arg == "--status" && options.status_filter.is_none() {
            options.status_filter = Some(match arguments.next().and_then(|value| value.to_str()) {
                Some("pass") => Status::Pass,
                Some("warning") => Status::Warning,
                Some("review") => Status::Review,
                Some("info") => Status::Info,
                Some("not-applicable") => Status::NotApplicable,
                _ => return Err("error.statusFilter"),
            });
        } else if arg == "--output" && options.output_path.is_none() {
            let path = arguments.next().ok_or("error.arguments")?;
            if path.is_empty()
                || path
                    .to_str()
                    .is_some_and(|s| s != "-" && s.starts_with('-'))
            {
                return Err("error.arguments");
            }
            options.output_path = Some(PathBuf::from(path));
        } else if arg == "--sitemap" && options.sitemap.is_none() {
            let address = arguments
                .next()
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty() && !value.starts_with('-'))
                .ok_or("error.arguments")?;
            options.sitemap = Some(address.to_owned());
        } else if matches!(
            arg,
            "--report"
                | "--compare"
                | "--baseline"
                | "--url-list"
                | "--project"
                | "--save-project"
                | "--pages-from"
                | "--save-url-list"
                | "--exposed-files-from"
        ) {
            let slot = match arg {
                "--report" => &mut options.report_path,
                "--compare" => &mut options.comparison_path,
                "--baseline" => &mut options.baseline_path,
                "--url-list" => &mut options.list_path,
                "--project" => &mut options.project_path,
                "--pages-from" => &mut options.pages_path,
                "--save-url-list" => &mut options.save_list_path,
                "--exposed-files-from" => &mut options.own_paths_path,
                _ => &mut options.save_project_path,
            };
            let path = arguments.next().ok_or("error.arguments")?;
            if slot.is_some() || path.is_empty() || path.as_encoded_bytes().starts_with(b"-") {
                return Err("error.arguments");
            }
            *slot = Some(PathBuf::from(path));
        } else if arg.starts_with('-') {
            return Err("error.arguments");
        } else {
            options.targets.push(arg.to_owned());
        }
    }
    // A file of paths turns on the requests it adds to, so every rule about
    // --exposed-files holds for it too.
    options.exposed_files |= options.own_paths_path.is_some();
    options.check()?;
    Ok(options)
}

impl Options {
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
        fail(self.status_filter.is_some() && self.format.is_some())?;
        fail(
            self.comparison_path.is_some()
                && (self.report_path.is_none() || self.status_filter.is_some()),
        )?;
        fail(
            self.baseline_path.is_some()
                && (self.comparison_path.is_some() || self.status_filter.is_some()),
        )?;
        if self.report_path.is_some() {
            return fail(
                !self.targets.is_empty()
                    || self.list_path.is_some()
                    || self.project_path.is_some()
                    || self.sitemap.is_some()
                    || self.pages_path.is_some()
                    || self.save_list_path.is_some()
                    || self.save_project_path.is_some()
                    || self.bearer_stdin
                    || self.probe_http3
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
            + usize::from(self.sitemap.is_some())
            + usize::from(self.pages_path.is_some());
        fail(sources != 1)?;
        if self.save_list_path.is_some() {
            // Saving the found pages as a list replaces the scan and writes nothing else.
            return fail(
                (self.sitemap.is_none() && self.pages_path.is_none())
                    || self.save_project_path.is_some()
                    || self.format.is_some()
                    || self.output_path.is_some()
                    || self.baseline_path.is_some()
                    || self.status_filter.is_some()
                    || self.dry_run
                    || self.bearer_stdin
                    || self.include_token
                    || self.probe_http3
                    || self.exposed_files,
            );
        }
        // A project carries its own HTTP/3 setting.
        fail(self.project_path.is_some() && self.probe_http3)?;
        if self.save_project_path.is_some() {
            // Saving a project audits nothing and writes no report. Found pages are
            // searched first, which may send requests for sitemaps. A project never
            // turns on requests for exposed files, so the option would do nothing.
            return fail(
                self.project_path.is_some()
                    || self.exposed_files
                    || self.format.is_some()
                    || self.output_path.is_some()
                    || self.baseline_path.is_some()
                    || self.status_filter.is_some()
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
