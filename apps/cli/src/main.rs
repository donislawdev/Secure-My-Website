use header_audit::{Status, audit, text::english as t};
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn run() -> Result<u8, &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() || args.iter().any(|s| s == "--help" || s == "-h") {
        writeln!(io::stdout().lock(), "{}", t("cli.help")).map_err(|_| "error.output")?;
        return Ok(0);
    }
    let mut json = false;
    let mut target = None;
    for arg in &args {
        let arg = arg.to_str().ok_or("error.arguments")?;
        if arg == "--json" && !json {
            json = true;
        } else if arg.starts_with('-') || target.replace(arg).is_some() {
            return Err("error.arguments");
        }
    }
    let report = audit(target.ok_or("error.arguments")?).map_err(|e| e.key())?;
    let code = u8::from(report.findings.iter().any(|f| f.status == Status::Warning));
    let mut out = io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut out, &report).map_err(|_| "error.output")?;
        writeln!(out).map_err(|_| "error.output")?;
    } else {
        let summary = t("cli.summary")
            .replace("{origin}", &report.origin)
            .replace("{status}", &report.http_status.to_string());
        writeln!(out, "{summary}\n{}", t("app.scope")).map_err(|_| "error.output")?;
        for f in &report.findings {
            let key = match f.status {
                Status::Pass => "status.pass",
                Status::Warning => "status.warning",
                Status::Review => "status.review",
                Status::Info => "status.info",
                Status::NotApplicable => "status.notApplicable",
            };
            let line = t("cli.finding")
                .replace("{status}", t(key))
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
