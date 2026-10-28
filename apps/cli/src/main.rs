use header_audit::{
    Status, audit,
    export::{ReportFormat, render_report, save_report},
    text::{Language, english as t},
};
use std::{
    io::{self, Write},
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
    let mut dry_run = false;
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
        } else if arg == "--dry-run" && !dry_run {
            dry_run = true;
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
        } else if arg.starts_with('-') || target.replace(arg).is_some() {
            return Err("error.arguments");
        }
    }
    if output_path.is_some() && format.is_none() {
        return Err("error.arguments");
    }
    let target = target.ok_or("error.arguments")?;
    if dry_run {
        let path = output_path.as_ref().ok_or("error.arguments")?;
        let format = format.ok_or("error.arguments")?;
        let origin = header_audit::parse_target(target)
            .map_err(|e| e.key())?
            .origin()
            .ascii_serialization();
        let plan = t("cli.dryRun")
            .replace("{origin}", &origin)
            .replace("{format}", format.extension())
            .replace("{destination}", &format!("{:?}", path.as_os_str()));
        writeln!(io::stdout().lock(), "{plan}").map_err(|_| "error.output")?;
        return Ok(0);
    }
    let report = audit(target).map_err(|e| e.key())?;
    let code = u8::from(report.findings.iter().any(|f| f.status == Status::Warning));
    if let Some(path) = output_path.filter(|p| p.as_os_str() != "-") {
        save_report(
            &report,
            format.ok_or("error.arguments")?,
            Language::En,
            &path,
        )
        .map_err(|e| e.key())?;
        writeln!(io::stderr().lock(), "{}", t("export.saved")).map_err(|_| "error.output")?;
        return Ok(code);
    }
    let mut out = io::stdout().lock();
    if let Some(format) = format {
        let bytes = render_report(&report, format, Language::En).map_err(|e| e.key())?;
        out.write_all(&bytes).map_err(|_| "error.output")?;
    } else {
        let summary = t("cli.summary")
            .replace("{origin}", &report.origin)
            .replace("{status}", &report.http_status.to_string());
        writeln!(out, "{summary}\n{}", t("app.scope")).map_err(|_| "error.output")?;
        for f in &report.findings {
            let line = t("cli.finding")
                .replace("{status}", t(f.status.key()))
                .replace("{title}", t(f.title_key))
                .replace("{detail}", t(f.detail_key));
            writeln!(out, "{line}").map_err(|_| "error.output")?;
        }
    }
    Ok(code)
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
