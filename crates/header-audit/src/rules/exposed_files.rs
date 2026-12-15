//! The result of looking for exposed files, read from the saved answers.

use super::{finding, rank};
use crate::{
    Finding, Status,
    exposed_files::{ExposedFiles, FILES, FileKind, FileResult, listed},
};

/// Before the files were asked for, or when the scan did not ask for them.
pub(super) fn pending() -> Finding {
    finding(
        "exposedfiles",
        Status::NotApplicable,
        "detail.exposedFilesOff",
    )
}

/// Puts the result of the answers in place.
pub(crate) fn apply(findings: &mut [Finding], files: &ExposedFiles) {
    let (status, detail) = outcome(files);
    if let Some(slot) = findings.iter_mut().find(|slot| slot.id == "exposedfiles") {
        *slot = finding("exposedfiles", status, detail);
    }
}

/// The most serious file found: passwords before a repository before a log
/// before server details. Without a file found, whether every file was asked and
/// answered.
pub(crate) fn outcome(files: &ExposedFiles) -> (Status, &'static str) {
    let found = files
        .answers
        .iter()
        .filter(|answer| answer.result == FileResult::Found {})
        .filter_map(|answer| listed(&answer.path))
        .map(|file| meaning(file.kind))
        .min_by_key(|&(status, _, order)| (rank(status), order));
    if let Some((status, detail, _)) = found {
        return (status, detail);
    }
    let complete = files.answers.len() == FILES.len()
        && files
            .answers
            .iter()
            .all(|answer| answer.result == FileResult::NotFound {});
    if complete {
        (Status::Pass, "detail.exposedFiles")
    } else {
        (Status::Info, "detail.exposedFilesIncomplete")
    }
}

/// What a file found means, and its order among results of the same status:
/// lower is more serious.
const fn meaning(kind: FileKind) -> (Status, &'static str, u8) {
    use FileKind::*;
    match kind {
        // A heap dump holds passwords from the memory of the application. ELMAH,
        // the ASP.NET trace and the Symfony profiler show the cookies and headers
        // of other visitors.
        Env | WpConfig | JoomlaConfig | DrupalSettings | MediaWikiSettings | MagentoLocalXml
        | SymfonyParameters | RailsDatabase | GitCredentials | Htpasswd | Npmrc
        | AwsCredentials | DockerConfig | PrivateKey | TerraformState | SftpConfig | VscodeSftp
        | SymfonyProfiler | Elmah | AspNetTrace | Actuator => {
            (Status::Warning, "detail.exposedFilesSecrets", 0)
        }
        GitHead | GitConfig | HgRequires | SvnDb => {
            (Status::Warning, "detail.exposedFilesRepository", 1)
        }
        PhpErrorLog | LaravelLog => (Status::Warning, "detail.exposedFilesLog", 2),
        ServerStatus | ServerInfoPage | Phpinfo | ActuatorEnv | DockerCompose | WebXml => {
            (Status::Warning, "detail.exposedFilesServerInfo", 3)
        }
        DsStore => (Status::Review, "detail.exposedFilesFolderIndex", 4),
    }
}

#[cfg(test)]
mod tests {
    use super::outcome;
    use crate::Status;
    use crate::exposed_files::{ExposedFiles, FILES, FileAnswer, FileResult};

    fn answers(found: &[&str], last: Option<FileResult>, count: usize) -> ExposedFiles {
        for path in found {
            assert!(FILES.iter().any(|file| file.path == *path), "{path}");
        }
        let mut answers: Vec<_> = FILES[..count]
            .iter()
            .map(|file| {
                let found = found.contains(&file.path);
                FileAnswer {
                    path: file.path.to_owned(),
                    status: Some(if found { 200 } else { 404 }),
                    result: if found {
                        FileResult::Found {}
                    } else {
                        FileResult::NotFound {}
                    },
                }
            })
            .collect();
        if let Some(result) = last {
            let answer = answers.last_mut().unwrap();
            answer.status = match result {
                FileResult::RateLimited {} => Some(429),
                FileResult::Failed { .. } => None,
                _ => answer.status,
            };
            answer.result = result;
        }
        ExposedFiles {
            origin: "https://shop.test".into(),
            answers,
        }
    }

    #[test]
    fn the_most_serious_file_found_names_the_result() {
        let secrets = (Status::Warning, "detail.exposedFilesSecrets");
        let repository = (Status::Warning, "detail.exposedFilesRepository");
        let log = (Status::Warning, "detail.exposedFilesLog");
        let server = (Status::Warning, "detail.exposedFilesServerInfo");
        let cases: &[(&[&str], (Status, &str))] = &[
            (&[], (Status::Pass, "detail.exposedFiles")),
            (&["/.env"], secrets),
            (&["/.htpasswd"], secrets),
            (&["/wp-config.php~"], secrets),
            (&["/configuration.php.bak"], secrets),
            (&["/.ssh/id_ed25519"], secrets),
            (&["/terraform.tfstate"], secrets),
            // A heap dump on offer holds more than the settings of the application.
            (&["/actuator"], secrets),
            (&["/_profiler/phpinfo"], secrets),
            (&["/actuator/env"], server),
            (&["/.git/HEAD", "/.svn/wc.db"], repository),
            (&["/error_log"], log),
            (&["/storage/logs/laravel.log"], log),
            (&["/info.php"], server),
            (&["/docker-compose.yml"], server),
            (
                &["/.DS_Store"],
                (Status::Review, "detail.exposedFilesFolderIndex"),
            ),
            // The same status: passwords, then a repository, then a log, then
            // server details, wherever they are on the list.
            (&["/server-status", "/.git/config"], repository),
            (&["/.DS_Store", "/.env"], secrets),
            (&["/server-info", "/elmah.axd"], secrets),
            (&["/phpinfo.php", "/wp-content/debug.log"], log),
            (&["/.git/HEAD", "/trace.axd"], secrets),
        ];
        for (found, expected) in cases {
            let files = answers(found, None, FILES.len());
            assert!(files.valid(), "{found:?}");
            assert_eq!(outcome(&files), *expected, "{found:?}");
        }
    }

    #[test]
    fn a_list_cut_short_is_never_a_pass() {
        let failed = || FileResult::Failed {
            key: "error.timeout".into(),
        };
        for files in [
            answers(&[], Some(FileResult::RateLimited {}), 3),
            answers(&[], Some(failed()), 1),
            answers(&[], Some(failed()), FILES.len()),
        ] {
            assert!(files.valid());
            assert_eq!(
                outcome(&files),
                (Status::Info, "detail.exposedFilesIncomplete")
            );
        }
        // A file found before the list was cut still counts.
        let files = answers(&["/.env"], Some(FileResult::RateLimited {}), 2);
        assert_eq!(
            outcome(&files),
            (Status::Warning, "detail.exposedFilesSecrets")
        );
    }
}
