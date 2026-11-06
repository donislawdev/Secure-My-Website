mod comparison;

use header_audit::{
    Status,
    auth::BearerToken,
    export::{ReportFormat, render_report, save_report, save_report_with_token},
    text::{Language, english as t},
};
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
};

fn run() -> Result<u8, &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() || (args.len() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        writeln!(io::stdout().lock(), "{}", t("cli.help")).map_err(|_| "error.output")?;
        return Ok(0);
    }
    let mut format = None;
    let mut output_path = None;
    let mut report_path = None;
    let mut comparison_path = None;
    let mut status_filter = None;
    let mut dry_run = false;
    let mut bearer_stdin = false;
    let mut include_token = false;
    let mut probe_http3 = false;
    let mut target = None;
    let mut arguments = args.iter();
    while let Some(arg) = arguments.next() {
        let arg = arg.to_str().ok_or("error.arguments")?;
        if matches!(arg, "--json" | "--markdown") && format.is_none() {
            format = Some(if arg == "--json" {
                ReportFormat::Json
            } else {
                ReportFormat::Markdown
            });
        } else if arg == "--include-token" && !include_token {
            include_token = true;
        } else if arg == "--dry-run" && !dry_run {
            dry_run = true;
        } else if arg == "--probe-http3" && !probe_http3 {
            probe_http3 = true;
        } else if arg == "--bearer-stdin" && !bearer_stdin {
            bearer_stdin = true;
        } else if arg == "--status" && status_filter.is_none() {
            status_filter = Some(match arguments.next().and_then(|value| value.to_str()) {
                Some("pass") => Status::Pass,
                Some("warning") => Status::Warning,
                Some("review") => Status::Review,
                Some("info") => Status::Info,
                Some("not-applicable") => Status::NotApplicable,
                _ => return Err("error.statusFilter"),
            });
        } else if arg == "--output" && output_path.is_none() {
            let path = arguments.next().ok_or("error.arguments")?;
            if path.is_empty()
                || path
                    .to_str()
                    .is_some_and(|s| s != "-" && s.starts_with('-'))
            {
                return Err("error.arguments");
            }
            output_path = Some(PathBuf::from(path));
        } else if matches!(arg, "--report" | "--compare") {
            let slot = if arg == "--report" {
                &mut report_path
            } else {
                &mut comparison_path
            };
            let path = arguments.next().ok_or("error.arguments")?;
            if slot.is_some() || path.is_empty() || path.as_encoded_bytes().starts_with(b"-") {
                return Err("error.arguments");
            }
            *slot = Some(PathBuf::from(path));
        } else if arg.starts_with('-') || target.replace(arg).is_some() {
            return Err("error.arguments");
        }
    }
    if include_token
        && (!bearer_stdin
            || output_path
                .as_ref()
                .is_none_or(|path| path.as_os_str() == "-"))
    {
        return Err("error.tokenExport");
    }
    if (output_path.is_some() && format.is_none()) || (status_filter.is_some() && format.is_some())
    {
        return Err("error.arguments");
    }
    if comparison_path.is_some() && (report_path.is_none() || status_filter.is_some()) {
        return Err("error.arguments");
    }
    if let Some(path) = report_path {
        if target.is_some() || bearer_stdin || probe_http3 || format.is_some() || dry_run {
            return Err("error.arguments");
        }
        let report = header_audit::import::load_report(&path).map_err(|e| e.key())?;
        if let Some(second_path) = comparison_path {
            let second = header_audit::import::load_report(&second_path).map_err(|e| e.key())?;
            let result =
                header_audit::comparison::compare(&report, &second).map_err(|e| e.key())?;
            comparison::print(&mut io::stdout().lock(), &result).map_err(|_| "error.output")?;
            return Ok(0);
        }
        return print_report(&report, true, status_filter);
    }
    let target = target.ok_or("error.arguments")?;
    let parsed_target = header_audit::parse_target(target).map_err(|e| e.key())?;
    if bearer_stdin && parsed_target.scheme() != "https" {
        return Err("error.bearerHttps");
    }
    if dry_run {
        let path = output_path.as_ref().ok_or("error.arguments")?;
        let format = format.ok_or("error.arguments")?;
        let origin = parsed_target.origin().ascii_serialization();
        let plan = t("cli.dryRun")
            .replace("{origin}", &origin)
            .replace("{format}", format.extension())
            .replace(
                "{authentication}",
                t(if bearer_stdin {
                    "auth.bearer"
                } else {
                    "auth.none"
                }),
            )
            .replace("{destination}", &format!("{:?}", path.as_os_str()));
        writeln!(io::stdout().lock(), "{plan}").map_err(|_| "error.output")?;
        if probe_http3 {
            writeln!(io::stdout().lock(), "{}", t("protocol.probeHelp"))
                .map_err(|_| "error.output")?;
        }
        if include_token {
            writeln!(io::stdout().lock(), "{}", t("export.includeToken"))
                .map_err(|_| "error.output")?;
        }
        return Ok(0);
    }
    let token = if bearer_stdin {
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return Err("error.tokenTerminal");
        }
        let token = BearerToken::read_from(&mut stdin.lock()).map_err(|e| e.key())?;
        Some(token)
    } else {
        None
    };
    let report = match header_audit::inspect(target, token.as_ref(), probe_http3) {
        Ok(audit) => audit,
        Err(failure) => {
            let Some(probe) = failure.initial_origin_probe else {
                return Err(failure.key);
            };
            let mut err = io::stderr().lock();
            writeln!(err, "{}", t(failure.key)).map_err(|_| "error.output")?;
            writeln!(
                err,
                "{}: {}",
                t("protocol.initialProbe"),
                t(header_audit::protocol::probe_key(Some(probe)))
            )
            .map_err(|_| "error.output")?;
            return Ok(2);
        }
    };
    let Some(format) = format else {
        return print_report(&report, false, status_filter);
    };
    let code = u8::from(warning_count(&report) > 0);
    if let Some(path) = output_path.filter(|p| p.as_os_str() != "-") {
        if include_token {
            save_report_with_token(
                &report,
                format,
                Language::En,
                &path,
                token.as_ref().ok_or("error.tokenExport")?,
            )
        } else {
            save_report(&report, format, Language::En, &path)
        }
        .map_err(|e| e.key())?;
        writeln!(io::stderr().lock(), "{}", t("export.saved")).map_err(|_| "error.output")?;
        return Ok(code);
    }
    let bytes = render_report(&report, format, Language::En).map_err(|e| e.key())?;
    io::stdout()
        .lock()
        .write_all(&bytes)
        .map_err(|_| "error.output")?;
    Ok(code)
}

fn warning_count(report: &header_audit::Report) -> usize {
    report
        .findings
        .iter()
        .filter(|f| f.status == Status::Warning)
        .count()
}

fn print_report(
    report: &header_audit::Report,
    imported: bool,
    status_filter: Option<Status>,
) -> Result<u8, &'static str> {
    let mut out = io::stdout().lock();
    if imported {
        writeln!(out, "{}\n", t("import.notice")).map_err(|_| "error.output")?;
    }
    let summary = t("cli.summary")
        .replace("{origin}", &report.origin)
        .replace("{status}", &report.http_status.to_string());
    writeln!(out, "{summary}\n{}", t("app.scope")).map_err(|_| "error.output")?;
    writeln!(
        out,
        "{}: {}",
        t("protocol.response"),
        report
            .http_version
            .map(|v| v.label())
            .unwrap_or(t("protocol.unrecorded"))
    )
    .map_err(|_| "error.output")?;
    writeln!(
        out,
        "{}: {}",
        t("protocol.availability"),
        t(header_audit::protocol::probe_key(report.http3_probe))
    )
    .map_err(|_| "error.output")?;
    writeln!(
        out,
        "{}",
        t(report.authentication.context_key(report.http_status))
    )
    .map_err(|_| "error.output")?;
    if report.redirect_stopped {
        let key = match report.authentication {
            header_audit::auth::RequestAuthentication::None => "app.redirectNotice",
            header_audit::auth::RequestAuthentication::Bearer => "auth.redirectNotice",
        };
        writeln!(out, "{}", t(key)).map_err(|_| "error.output")?;
    } else if !(200..300).contains(&report.http_status) {
        writeln!(out, "{}", t("app.statusNotice")).map_err(|_| "error.output")?;
    }
    let warnings = warning_count(report);
    let visible = report
        .findings
        .iter()
        .filter(|f| status_filter.is_none_or(|s| f.status == s));
    if let Some(status) = status_filter {
        let summary = t("filter.summary")
            .replace("{status}", t(status.key()))
            .replace("{shown}", &visible.clone().count().to_string())
            .replace("{total}", &report.findings.len().to_string())
            .replace("{warnings}", &warnings.to_string());
        writeln!(out, "{summary}").map_err(|_| "error.output")?;
    }
    for f in visible {
        let line = t("cli.finding")
            .replace("{status}", t(f.status.key()))
            .replace("{title}", t(f.title_key))
            .replace("{detail}", t(f.detail_key));
        writeln!(out, "{line}").map_err(|_| "error.output")?;
        if let Some(settings) = &report.settings {
            let rows = settings.display_rows(f.id, Language::En);
            if f.id == "cors" && !rows.is_empty() {
                writeln!(out, "  {}", t("finding.corsDeclarations")).map_err(|_| "error.output")?;
            }
            for (label, value) in rows {
                writeln!(out, "  {label}: {value}").map_err(|_| "error.output")?;
            }
        }
        let guidance = t("cli.guidance")
            .replace("{label}", t("finding.nextStep"))
            .replace("{guidance}", t(f.guidance_key));
        writeln!(out, "{guidance}").map_err(|_| "error.output")?;
    }
    Ok(u8::from(warnings > 0))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(key) => {
            let _ = writeln!(io::stderr().lock(), "{}", t(key));
            ExitCode::from(2)
        }
    }
}
