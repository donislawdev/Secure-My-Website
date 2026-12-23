//! What a scan would do, written to stdout instead of doing it.

use crate::{Job, options::Options};
use header_audit::{
    accepted::Judge,
    exposed_files::{self, FILES as EXPOSED_FILES, MISSING_PAGE, OwnPaths},
    text::english as t,
};
use std::{
    io::{self, Write},
    path::Path,
};

type Outcome = Result<(), &'static str>;

/// The addresses, the options that change what is sent, and where the result goes.
/// Sends nothing.
pub fn explain(options: &Options, job: &Job, own_paths: &OwnPaths, judge: Judge<'_>) -> Outcome {
    let addresses: Vec<String> = job
        .plan
        .addresses()
        .iter()
        .enumerate()
        .map(|(index, address)| format!("  {}. {address}", index + 1))
        .collect();
    line(
        &t("cli.dryRun")
            .replace("{count}", &addresses.len().to_string())
            .replace("{addresses}", &addresses.join("\n"))
            .replace("{authentication}", t(job.plan.authentication().key())),
    )?;
    if let Some(path) = &options.project_path {
        line(&t("cli.dryRunProject").replace("{path}", &quoted(path)))?;
    }
    match (options.format, &options.output_path) {
        (Some(format), Some(path)) => line(
            &t("cli.dryRunFile")
                .replace("{format}", format.extension())
                .replace("{destination}", &quoted(path)),
        )?,
        _ if options.bug_report.is_some() => line(t("cli.dryRunBugReport"))?,
        _ => line(t("cli.dryRunText"))?,
    }
    line(t("cli.dryRunLimits"))?;
    explain_accepted(job, judge)?;
    if job.probe_http3 {
        line(t("protocol.probeHelp"))?;
    }
    if options.preload_list {
        line(t("preloadList.dryRun"))?;
    }
    if options.exposed_files {
        explain_exposed_files(own_paths)?;
    }
    if options.include_token {
        line(t("export.includeToken"))?;
    }
    if let Some(path) = &options.baseline_path {
        line(&t("cli.dryRunBaseline").replace("{path}", &quoted(path)))?;
    }
    Ok(())
}

fn explain_accepted(job: &Job, judge: Judge<'_>) -> Outcome {
    if job.accepted.is_empty() {
        return Ok(());
    }
    let count = job.accepted.as_slice().len().to_string();
    line(&t("cli.dryRunAccepted").replace("{count}", &count))?;
    let ended = judge.ended();
    if ended > 0 {
        line(&t("cli.dryRunAcceptedEnded").replace("{count}", &ended.to_string()))?;
    }
    Ok(())
}

fn explain_exposed_files(own_paths: &OwnPaths) -> Outcome {
    let paths: Vec<_> = std::iter::once(MISSING_PAGE)
        .chain(EXPOSED_FILES.iter().map(|file| file.path))
        .collect();
    line(&t("exposedFiles.dryRun").replace("{paths}", &paths.join(", ")))?;
    if !own_paths.is_empty() {
        let own = own_paths.as_slice().join(", ");
        line(&t("exposedFiles.dryRunOwn").replace("{paths}", &own))?;
    }
    // The folders and the scripts come from each page, so a dry run cannot name them.
    line(
        &t("exposedFiles.dryRunListings")
            .replace("{count}", &exposed_files::MAX_LISTING_FOLDERS.to_string()),
    )?;
    line(
        &t("exposedFiles.dryRunSourceMaps")
            .replace("{count}", &exposed_files::MAX_SOURCE_MAPS.to_string()),
    )
}

fn line(text: &str) -> Outcome {
    writeln!(io::stdout().lock(), "{text}").map_err(|_| "error.output")
}

fn quoted(path: &Path) -> String {
    format!("{:?}", path.as_os_str())
}
