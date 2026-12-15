//! The result of looking for exposed files, read from the saved answers.

use super::{finding, rank};
use crate::{
    Finding, Status,
    exposed_files::{ExposedFile, ExposedFiles, FileResult},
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

/// The most serious file found, and the first on the list at the same level.
/// Without a file found, whether every file was asked and answered.
pub(crate) fn outcome(files: &ExposedFiles) -> (Status, &'static str) {
    let found = files
        .answers
        .iter()
        .filter(|answer| answer.result == FileResult::Found {})
        .map(|answer| meaning(answer.file))
        // Keeps the first of equal keys, so the first on the list.
        .min_by_key(|(status, _)| rank(*status));
    if let Some(found) = found {
        return found;
    }
    let complete = files.answers.len() == ExposedFile::ALL.len()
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

const fn meaning(file: ExposedFile) -> (Status, &'static str) {
    match file {
        ExposedFile::Env | ExposedFile::Htpasswd => (Status::Warning, "detail.exposedFilesSecrets"),
        ExposedFile::GitHead
        | ExposedFile::GitConfig
        | ExposedFile::HgRequires
        | ExposedFile::SvnDb => (Status::Warning, "detail.exposedFilesRepository"),
        ExposedFile::ServerStatus | ExposedFile::Phpinfo => {
            (Status::Warning, "detail.exposedFilesServerInfo")
        }
        ExposedFile::DsStore => (Status::Review, "detail.exposedFilesFolderIndex"),
    }
}

#[cfg(test)]
mod tests {
    use super::outcome;
    use crate::Status;
    use crate::exposed_files::{ExposedFile, ExposedFiles, FileAnswer, FileResult};

    fn answers(found: &[ExposedFile], last: Option<FileResult>, count: usize) -> ExposedFiles {
        let mut answers: Vec<_> = ExposedFile::ALL[..count]
            .iter()
            .map(|&file| {
                let found = found.contains(&file);
                FileAnswer {
                    file,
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
        use ExposedFile::*;
        let cases: [(&[ExposedFile], Status, &str); 8] = [
            (&[], Status::Pass, "detail.exposedFiles"),
            (&[Env], Status::Warning, "detail.exposedFilesSecrets"),
            (&[Htpasswd], Status::Warning, "detail.exposedFilesSecrets"),
            (
                &[GitHead, SvnDb],
                Status::Warning,
                "detail.exposedFilesRepository",
            ),
            (&[Phpinfo], Status::Warning, "detail.exposedFilesServerInfo"),
            (&[DsStore], Status::Review, "detail.exposedFilesFolderIndex"),
            // Equal level: the first on the list wins.
            (
                &[ServerStatus, GitConfig],
                Status::Warning,
                "detail.exposedFilesRepository",
            ),
            (
                &[DsStore, Env],
                Status::Warning,
                "detail.exposedFilesSecrets",
            ),
        ];
        for (found, status, detail) in cases {
            let files = answers(found, None, ExposedFile::ALL.len());
            assert!(files.valid(), "{found:?}");
            assert_eq!(outcome(&files), (status, detail), "{found:?}");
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
            answers(&[], Some(failed()), ExposedFile::ALL.len()),
        ] {
            assert!(files.valid());
            assert_eq!(
                outcome(&files),
                (Status::Info, "detail.exposedFilesIncomplete")
            );
        }
        // A file found before the list was cut still counts.
        let files = answers(&[ExposedFile::Env], Some(FileResult::RateLimited {}), 2);
        assert_eq!(
            outcome(&files),
            (Status::Warning, "detail.exposedFilesSecrets")
        );
    }
}
