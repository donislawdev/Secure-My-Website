//! The result of looking for exposed files, read from the saved answers.

use super::{finding, rank};
use crate::{
    Finding, Status,
    exposed_files::{
        ExposedFiles, FileKind, FileResult, Folder, PageProbe, PageResult, PathResult, listed,
    },
};

/// A debug page, at the missing page or on the list.
const DEBUG: (Status, &str, u8) = (Status::Warning, "detail.exposedFilesDebug", 3);

/// The default error page names the server with its version.
const SERVER_VERSION: (Status, &str, u8) = (Status::Review, "detail.exposedFilesServerVersion", 9);

/// A folder the page loads files from shows a list of them. It often lists only
/// files that are public anyway, so it is to be looked at, not a fault in itself.
const LISTING: (Status, &str, u8) = (Status::Review, "detail.exposedFilesListing", 5);

/// A script of the page has its source map next to it. Many teams publish maps
/// on purpose, and the maps of libraries are harmless, so it is to be looked at.
const SOURCE_MAP: (Status, &str, u8) = (Status::Review, "detail.exposedFilesSourceMap", 6);

/// A path the user added answers unlike the page that does not exist. Without a
/// signature, only the user can tell what it serves.
const OWN_PATH: (Status, &str, u8) = (Status::Review, "detail.exposedFilesOwn", 10);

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

/// The most serious thing found at the origin, in the folder or in the paths
/// taken from the page: passwords before a copy of the database before a
/// repository before a debug page before a log before server details. Of what is
/// to be looked at, a folder that lists its files before a source map before an
/// API description before a .DS_Store before a server version, and a path the
/// user added last. Without
/// anything found, whether the missing page and every file were asked and
/// answered in both places, and every path taken from the page asked.
pub(crate) fn outcome(files: &ExposedFiles) -> (Status, &'static str) {
    let from_page = files.page_paths().into_iter().flat_map(|(probe, paths)| {
        let meaning = match probe {
            PageProbe::Listing => LISTING,
            PageProbe::SourceMap => SOURCE_MAP,
        };
        paths
            .answers()
            .iter()
            .filter(|answer| answer.result == PathResult::Found {})
            .map(move |_| meaning)
    });
    let found = files
        .lists()
        .flat_map(|list| {
            let page = match list.missing_page.result {
                PageResult::Debug { .. } => Some(DEBUG),
                PageResult::ServerVersion { .. } => Some(SERVER_VERSION),
                _ => None,
            };
            list.answers
                .iter()
                .filter(|answer| answer.result == FileResult::Found {})
                .map(|answer| listed(&answer.path).map_or(OWN_PATH, |file| meaning(file.kind)))
                .chain(page)
        })
        .chain(from_page)
        .min_by_key(|&(status, _, order)| (rank(status), order));
    if let Some((status, detail, _)) = found {
        return (status, detail);
    }
    // A folder not asked leaves the result open, like a file not asked.
    let folder_asked = !matches!(
        files.folder,
        Some(Folder::OverLimit { .. } | Folder::Stopped { .. })
    );
    if folder_asked
        && files.lists().all(|list| list.clean())
        && files.page_paths().iter().all(|(_, paths)| paths.clean())
    {
        let detail = if files.own_paths.is_some() {
            "detail.exposedFilesWithOwn"
        } else {
            "detail.exposedFiles"
        };
        (Status::Pass, detail)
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
        // The data of the users, often with their password hashes, or the code
        // and settings of the site.
        SqlDump | SqlDumpGz | SqliteDatabase | ZipArchive | TarGzArchive => {
            (Status::Warning, "detail.exposedFilesData", 1)
        }
        GitHead | GitConfig | HgRequires | SvnDb => {
            (Status::Warning, "detail.exposedFilesRepository", 2)
        }
        IgnitionHealthCheck | WerkzeugConsole => DEBUG,
        PhpErrorLog | LaravelLog => (Status::Warning, "detail.exposedFilesLog", 4),
        ServerStatus | ServerInfoPage | Phpinfo | ActuatorEnv | DockerCompose | WebXml => {
            (Status::Warning, "detail.exposedFilesServerInfo", 5)
        }
        // Many APIs publish their description on purpose, so it is to be looked
        // at: it can also name operations meant only for staff.
        ApiDocs => (Status::Review, "detail.exposedFilesApiDocs", 7),
        DsStore => (Status::Review, "detail.exposedFilesFolderIndex", 8),
    }
}

#[cfg(test)]
mod tests {
    use super::outcome;
    use crate::Status;
    use crate::exposed_files::{
        DebugPage, ExposedFiles, FILES, FileAnswer, FileResult, Folder, MissingPage, PagePaths,
        PageResult, PathAnswer, PathResult, ServerSoftware,
    };

    fn missing(result: PageResult) -> MissingPage {
        let status = match result {
            PageResult::RateLimited {} => Some(429),
            PageResult::Failed { .. } => None,
            _ => Some(404),
        };
        MissingPage { status, result }
    }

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
            missing_page: missing(PageResult::Other {}),
            answers,
            own_paths: None,
            folder: None,
            listings: PagePaths::PageNotRead {},
            source_maps: PagePaths::PageNotRead {},
        }
    }

    /// Paths taken from the page with these results, the first at `paths[0]`.
    fn asked(results: &[PathResult], paths: [&str; 5], more: bool) -> PagePaths {
        let paths = results
            .iter()
            .zip(paths)
            .map(|(result, path)| PathAnswer {
                path: path.into(),
                status: match result {
                    PathResult::Found {} => Some(200),
                    PathResult::NotFound {} => Some(403),
                    PathResult::RateLimited {} => Some(429),
                    PathResult::Failed { .. } | PathResult::Stopped {} => None,
                },
                result: result.clone(),
            })
            .collect();
        PagePaths::Asked { paths, more }
    }

    /// The folders of the page's files with these results, the first at /a/.
    fn listings(results: &[PathResult], more: bool) -> PagePaths {
        asked(results, ["/a/", "/b/", "/c/", "/d/", "/e/"], more)
    }

    /// The maps of the page's scripts with these results, the first at /a.js.map.
    fn maps(results: &[PathResult], more: bool) -> PagePaths {
        let paths = [
            "/a.js.map",
            "/b.js.map",
            "/c.mjs.map",
            "/d.cjs.map",
            "/e.js.map",
        ];
        asked(results, paths, more)
    }

    #[test]
    fn a_folder_that_lists_its_files_is_to_be_looked_at() {
        use PathResult::*;
        let listing = (Status::Review, "detail.exposedFilesListing");
        let with = |found: &[&str], results: &[PathResult], more| ExposedFiles {
            listings: listings(results, more),
            ..answers(found, None, FILES.len())
        };
        let failed = || Failed {
            key: "error.timeout".into(),
        };
        let cases = [
            (with(&[], &[NotFound {}, Found {}], false), listing),
            // Below every warning, above .DS_Store and a server version.
            (
                with(&["/.git/HEAD"], &[Found {}], false),
                (Status::Warning, "detail.exposedFilesRepository"),
            ),
            (with(&["/.DS_Store"], &[Found {}], false), listing),
            // A listing found stays found when a later folder was not asked.
            (
                with(&[], &[Found {}, RateLimited {}, Stopped {}], true),
                listing,
            ),
            // The folders of a page are a sample: none, more or a page not read
            // keep a pass, as long as every folder asked answered.
            (
                with(&[], &[NotFound {}, NotFound {}], true),
                (Status::Pass, "detail.exposedFiles"),
            ),
            (with(&[], &[], false), (Status::Pass, "detail.exposedFiles")),
            (with(&[], &[], true), (Status::Pass, "detail.exposedFiles")),
            (
                answers(&[], None, FILES.len()),
                (Status::Pass, "detail.exposedFiles"),
            ),
            (
                with(&[], &[NotFound {}, RateLimited {}], false),
                (Status::Info, "detail.exposedFilesIncomplete"),
            ),
            (
                with(&[], &[failed()], false),
                (Status::Info, "detail.exposedFilesIncomplete"),
            ),
            (
                with(&[], &[Stopped {}], false),
                (Status::Info, "detail.exposedFilesIncomplete"),
            ),
        ];
        for (files, expected) in cases {
            assert!(files.valid(), "{files:?}");
            assert_eq!(outcome(&files), expected, "{files:?}");
        }
    }

    #[test]
    fn a_source_map_of_a_script_is_to_be_looked_at() {
        use PathResult::*;
        let map = (Status::Review, "detail.exposedFilesSourceMap");
        let with =
            |found: &[&str], folders: &[PathResult], results: &[PathResult], more| ExposedFiles {
                listings: listings(folders, false),
                source_maps: maps(results, more),
                ..answers(found, None, FILES.len())
            };
        let cases = [
            (with(&[], &[], &[NotFound {}, Found {}], false), map),
            // After a folder that lists its files, before .DS_Store and every
            // warning.
            (
                with(&[], &[Found {}], &[Found {}], false),
                (Status::Review, "detail.exposedFilesListing"),
            ),
            (with(&["/.DS_Store"], &[], &[Found {}], false), map),
            (with(&["/v3/api-docs"], &[], &[Found {}], false), map),
            (
                with(&["/.env"], &[], &[Found {}], false),
                (Status::Warning, "detail.exposedFilesSecrets"),
            ),
            // A sample, like the folders: more scripts keep a pass.
            (
                with(&[], &[NotFound {}], &[NotFound {}, NotFound {}], true),
                (Status::Pass, "detail.exposedFiles"),
            ),
            // A map not asked leaves the result open.
            (
                with(&[], &[NotFound {}], &[NotFound {}, Stopped {}], false),
                (Status::Info, "detail.exposedFilesIncomplete"),
            ),
            (
                with(&[], &[], &[RateLimited {}], false),
                (Status::Info, "detail.exposedFilesIncomplete"),
            ),
        ];
        for (files, expected) in cases {
            assert!(files.valid(), "{files:?}");
            assert_eq!(outcome(&files), expected, "{files:?}");
        }
    }

    /// The answers at the origin and the same files found in the folder /app/.
    fn in_folder(found: &[&str], page: PageResult) -> ExposedFiles {
        let folder = answers(found, None, FILES.len());
        ExposedFiles {
            folder: Some(Folder::Asked {
                path: "/app/".into(),
                missing_page: missing(page),
                answers: folder.answers,
            }),
            ..answers(&[], None, FILES.len())
        }
    }

    #[test]
    fn what_the_folder_shows_counts_with_the_origin() {
        let other = || PageResult::Other {};
        let mut origin_log = in_folder(&["/.env"], other());
        origin_log.answers = answers(&["/error_log"], None, FILES.len()).answers;
        let cases = [
            (
                in_folder(&[], other()),
                (Status::Pass, "detail.exposedFiles"),
            ),
            (
                in_folder(&["/.git/HEAD"], other()),
                (Status::Warning, "detail.exposedFilesRepository"),
            ),
            (
                in_folder(
                    &[],
                    PageResult::Debug {
                        page: DebugPage::Symfony,
                    },
                ),
                (Status::Warning, "detail.exposedFilesDebug"),
            ),
            // Passwords in the folder outrank a log at the origin.
            (origin_log, (Status::Warning, "detail.exposedFilesSecrets")),
        ];
        for (files, expected) in cases {
            assert!(files.valid(), "{files:?}");
            assert_eq!(outcome(&files), expected, "{files:?}");
        }
    }

    #[test]
    fn the_most_serious_file_found_names_the_result() {
        let secrets = (Status::Warning, "detail.exposedFilesSecrets");
        let repository = (Status::Warning, "detail.exposedFilesRepository");
        let log = (Status::Warning, "detail.exposedFilesLog");
        let server = (Status::Warning, "detail.exposedFilesServerInfo");
        let debug = (Status::Warning, "detail.exposedFilesDebug");
        let data = (Status::Warning, "detail.exposedFilesData");
        let api = (Status::Review, "detail.exposedFilesApiDocs");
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
            (&["/backup.sql"], data),
            (&["/db.sqlite3"], data),
            (&["/backup.tar.gz"], data),
            // A copy of the database outranks a repository, and passwords outrank it.
            (&["/.git/config", "/backup.zip"], data),
            (&["/dump.sql", "/.env"], secrets),
            (&["/error_log"], log),
            (&["/storage/logs/laravel.log"], log),
            (&["/info.php"], server),
            (&["/console"], debug),
            (&["/_ignition/health-check", "/error_log"], debug),
            (&["/_ignition/health-check", "/.git/HEAD"], repository),
            (&["/docker-compose.yml"], server),
            (
                &["/.DS_Store"],
                (Status::Review, "detail.exposedFilesFolderIndex"),
            ),
            (&["/openapi.json"], api),
            (&["/swagger/v1/swagger.json", "/swagger.json"], api),
            // To be looked at: before .DS_Store, after every warning.
            (&["/.DS_Store", "/openapi/v1.json"], api),
            (&["/v2/api-docs", "/WEB-INF/web.xml"], server),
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
    fn the_missing_page_counts_with_the_files() {
        let debug = (Status::Warning, "detail.exposedFilesDebug");
        let version = (Status::Review, "detail.exposedFilesServerVersion");
        let cases: &[(&[&str], PageResult, (Status, &str))] = &[
            (
                &[],
                PageResult::Debug {
                    page: DebugPage::Django,
                },
                debug,
            ),
            (
                &[],
                PageResult::ServerVersion {
                    server: ServerSoftware::Nginx,
                },
                version,
            ),
            // A debug page outranks a log, and a file with passwords outranks it.
            (
                &["/error_log"],
                PageResult::Debug {
                    page: DebugPage::Vite,
                },
                debug,
            ),
            (
                &["/.env"],
                PageResult::Debug {
                    page: DebugPage::Rails,
                },
                (Status::Warning, "detail.exposedFilesSecrets"),
            ),
            // A version is worth a look, below any warning and after .DS_Store.
            (
                &["/phpinfo.php"],
                PageResult::ServerVersion {
                    server: ServerSoftware::Apache,
                },
                (Status::Warning, "detail.exposedFilesServerInfo"),
            ),
            (
                &["/.DS_Store"],
                PageResult::ServerVersion {
                    server: ServerSoftware::Tomcat,
                },
                (Status::Review, "detail.exposedFilesFolderIndex"),
            ),
        ];
        for (found, page, expected) in cases {
            let mut files = answers(found, None, FILES.len());
            files.missing_page = missing(page.clone());
            assert!(files.valid(), "{page:?}");
            assert_eq!(outcome(&files), *expected, "{found:?} {page:?}");
        }
    }

    #[test]
    fn a_list_cut_short_is_never_a_pass() {
        let failed = || FileResult::Failed {
            key: "error.timeout".into(),
        };
        let failed_page = || PageResult::Failed {
            key: "error.timeout".into(),
        };
        let mut stopped_first = answers(&[], None, 0);
        stopped_first.missing_page = missing(PageResult::RateLimited {});
        let mut failed_first = answers(&[], None, 0);
        failed_first.missing_page = missing(failed_page());
        for files in [
            answers(&[], Some(FileResult::RateLimited {}), 3),
            answers(&[], Some(failed()), 1),
            answers(&[], Some(failed()), FILES.len()),
            stopped_first,
            failed_first,
            ExposedFiles {
                folder: Some(Folder::OverLimit {
                    path: "/app/".into(),
                }),
                ..answers(&[], None, FILES.len())
            },
            ExposedFiles {
                folder: Some(Folder::Stopped {
                    path: "/app/".into(),
                }),
                ..answers(&[], None, FILES.len())
            },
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
