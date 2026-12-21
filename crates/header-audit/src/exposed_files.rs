//! Requests for files that should never be public, such as /.git/HEAD and /.env,
//! and for a page that does not exist, to see whether its error page is a debug
//! page or names the server version. Sent only when the user turns them on.
//!
//! One GET for [`MISSING_PAGE`], then one per file of a fixed list, to the origin
//! the audit ended on and then to the first folder of its address, such as /app/,
//! without a token or cookies and without following redirects. At most
//! `MAX_READ_BYTES` of each body are read, compared with what that page or file
//! looks like, wiped and dropped. The report keeps which page or file was
//! recognized, never the contents. A 429 or a request that failed ends the list,
//! and no folder of that origin is asked after it.
//!
//! [`FILES`] is the one list. A test writes it to resources/exposed-files.json,
//! which the desktop app reads. The user can add paths of their own from a file
//! ([`own`]), asked at the origin after the list.

use crate::{
    AuditError, DEADLINE, client_builder, scan::Step, text::Language, tls, transport_error,
    validate_headers,
};
use reqwest::{Url, blocking::Client, header::HeaderMap};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

pub mod own;

pub use own::{OwnPaths, OwnPathsError, read_own_paths};

/// The most of one body that is read. Every signature sits near the start.
pub const MAX_READ_BYTES: usize = 8 * 1024;

/// The address asked first. No site has it, so the answer is the error page of
/// the site. It names this program, so the owner of the site can tell from the
/// log who asked.
pub const MISSING_PAGE: &str = "/secure-my-website-no-such-page";

/// The most folders of one origin asked in one scan. Each costs as many requests
/// as the origin itself.
pub const MAX_FOLDERS: usize = 3;

/// The time all the files of one origin, or of one folder, may take together:
/// about a second for each path on the list. Each request also stops at the
/// deadline of one request.
const BUDGET: Duration = Duration::from_secs(80);

/// The time each path the user added adds to the budget of the origin.
const PER_OWN_PATH: Duration = Duration::from_secs(1);

/// The most folders of the files of one page asked whether they show a list of
/// their files. Each costs one request.
pub const MAX_LISTING_FOLDERS: usize = 5;

/// The most source maps of the scripts of one page asked for. Each costs one
/// request.
pub const MAX_SOURCE_MAPS: usize = 5;

/// The longest path taken from a page, a folder of its files or the map of a
/// script: as long as an address may be. A longer one is left out.
pub const MAX_PAGE_PATH_BYTES: usize = crate::http_entry::MAX_ADDRESS_BYTES;

/// The time the paths of one kind taken from one page may take together: about
/// a second each.
const PAGE_PATHS_BUDGET: Duration = Duration::from_secs(5);

/// One file asked for: where it is and what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExposedFile {
    pub path: &'static str,
    pub kind: FileKind,
}

const fn file(path: &'static str, kind: FileKind) -> ExposedFile {
    ExposedFile { path, kind }
}

/// The files asked for, in the order they are sent: the files most often left
/// with passwords first, so a site that asks to slow down halfway has been asked
/// for those. Every path is a public name a scanner of any attacker asks for.
pub const FILES: &[ExposedFile] = {
    use FileKind::*;
    &[
        file("/.env", Env),
        file("/.git/HEAD", GitHead),
        file("/.git/config", GitConfig),
        file("/wp-config.php.bak", WpConfig),
        file("/wp-config.php~", WpConfig),
        file("/.env.local", Env),
        file("/.env.production", Env),
        file("/.env.prod", Env),
        file("/.env.development", Env),
        file("/.env.dev", Env),
        file("/.env.staging", Env),
        file("/.env.bak", Env),
        file("/.env.old", Env),
        file("/wp-config.php.old", WpConfig),
        file("/wp-config.php.orig", WpConfig),
        file("/wp-config.php.save", WpConfig),
        file("/wp-config.php.txt", WpConfig),
        file("/wp-config.bak", WpConfig),
        file("/wp-config.old", WpConfig),
        file("/configuration.php.bak", JoomlaConfig),
        file("/configuration.php~", JoomlaConfig),
        file("/configuration.php.old", JoomlaConfig),
        file("/sites/default/settings.php.bak", DrupalSettings),
        file("/sites/default/settings.php~", DrupalSettings),
        file("/sites/default/settings.php.old", DrupalSettings),
        file("/LocalSettings.php.bak", MediaWikiSettings),
        file("/LocalSettings.php~", MediaWikiSettings),
        file("/app/etc/local.xml", MagentoLocalXml),
        file("/app/config/parameters.yml", SymfonyParameters),
        file("/config/database.yml", RailsDatabase),
        file("/.git-credentials", GitCredentials),
        file("/.htpasswd", Htpasswd),
        file("/.npmrc", Npmrc),
        file("/.aws/credentials", AwsCredentials),
        file("/.docker/config.json", DockerConfig),
        file("/.ssh/id_rsa", PrivateKey),
        file("/.ssh/id_ed25519", PrivateKey),
        file("/terraform.tfstate", TerraformState),
        file("/sftp-config.json", SftpConfig),
        file("/.vscode/sftp.json", VscodeSftp),
        file("/.hg/requires", HgRequires),
        file("/.svn/wc.db", SvnDb),
        // Copies of the database and of the site, at the names people give them.
        file("/backup.sql", SqlDump),
        file("/dump.sql", SqlDump),
        file("/database.sql", SqlDump),
        file("/db.sql", SqlDump),
        file("/backup.sql.gz", SqlDumpGz),
        // Where Django and Laravel keep an SQLite database by default, published
        // when the folder of the project is the folder of the site.
        file("/db.sqlite3", SqliteDatabase),
        file("/database/database.sqlite", SqliteDatabase),
        file("/backup.zip", ZipArchive),
        file("/site.zip", ZipArchive),
        file("/www.zip", ZipArchive),
        file("/backup.tar.gz", TarGzArchive),
        // cPanel writes the PHP error log of a folder into the folder itself.
        file("/error_log", PhpErrorLog),
        file("/wp-content/debug.log", PhpErrorLog),
        file("/storage/logs/laravel.log", LaravelLog),
        file("/_ignition/health-check", IgnitionHealthCheck),
        file("/console", WerkzeugConsole),
        file("/_profiler/phpinfo", SymfonyProfiler),
        file("/elmah.axd", Elmah),
        file("/trace.axd", AspNetTrace),
        file("/actuator/env", ActuatorEnv),
        // The discovery page, never /actuator/heapdump itself: asking for it
        // makes the server write a dump of its whole memory.
        file("/actuator", Actuator),
        file("/server-status", ServerStatus),
        file("/server-info", ServerInfoPage),
        file("/phpinfo.php", Phpinfo),
        file("/info.php", Phpinfo),
        file("/docker-compose.yml", DockerCompose),
        file("/WEB-INF/web.xml", WebXml),
        // Where API frameworks publish the description of every operation by
        // default: FastAPI, ASP.NET Core 9 and later, Swashbuckle, springdoc and
        // Springfox, then the name many others use.
        file("/openapi.json", ApiDocs),
        file("/openapi/v1.json", ApiDocs),
        file("/swagger/v1/swagger.json", ApiDocs),
        file("/v3/api-docs", ApiDocs),
        file("/v2/api-docs", ApiDocs),
        file("/swagger.json", ApiDocs),
        file("/.DS_Store", DsStore),
    ]
};

/// The file on the list at `path`.
pub(crate) fn listed(path: &str) -> Option<&'static ExposedFile> {
    FILES.iter().find(|file| file.path == path)
}

/// What a file is: what it looks like and what finding it means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Env,
    GitHead,
    GitConfig,
    WpConfig,
    JoomlaConfig,
    DrupalSettings,
    MediaWikiSettings,
    MagentoLocalXml,
    SymfonyParameters,
    RailsDatabase,
    GitCredentials,
    Htpasswd,
    Npmrc,
    AwsCredentials,
    DockerConfig,
    PrivateKey,
    TerraformState,
    SftpConfig,
    VscodeSftp,
    HgRequires,
    SvnDb,
    SqlDump,
    SqlDumpGz,
    SqliteDatabase,
    ZipArchive,
    TarGzArchive,
    PhpErrorLog,
    LaravelLog,
    IgnitionHealthCheck,
    WerkzeugConsole,
    SymfonyProfiler,
    Elmah,
    AspNetTrace,
    ActuatorEnv,
    Actuator,
    ServerStatus,
    ServerInfoPage,
    Phpinfo,
    DockerCompose,
    WebXml,
    ApiDocs,
    DsStore,
}

impl FileKind {
    /// The text that says what a found file is.
    pub(crate) const fn found_key(self) -> &'static str {
        match self {
            Self::Env => "exposedFiles.foundEnv",
            Self::GitHead => "exposedFiles.foundGitHead",
            Self::GitConfig => "exposedFiles.foundGitConfig",
            Self::WpConfig => "exposedFiles.foundWpConfig",
            Self::JoomlaConfig => "exposedFiles.foundJoomlaConfig",
            Self::DrupalSettings => "exposedFiles.foundDrupalSettings",
            Self::MediaWikiSettings => "exposedFiles.foundMediaWikiSettings",
            Self::MagentoLocalXml => "exposedFiles.foundMagentoConfig",
            Self::SymfonyParameters => "exposedFiles.foundSymfonyParameters",
            Self::RailsDatabase => "exposedFiles.foundRailsDatabase",
            Self::GitCredentials => "exposedFiles.foundGitCredentials",
            Self::Htpasswd => "exposedFiles.foundHtpasswd",
            Self::Npmrc => "exposedFiles.foundNpmrc",
            Self::AwsCredentials => "exposedFiles.foundAwsCredentials",
            Self::DockerConfig => "exposedFiles.foundDockerConfig",
            Self::PrivateKey => "exposedFiles.foundPrivateKey",
            Self::TerraformState => "exposedFiles.foundTerraformState",
            Self::SftpConfig | Self::VscodeSftp => "exposedFiles.foundSftp",
            Self::HgRequires => "exposedFiles.foundHgRequires",
            Self::SvnDb => "exposedFiles.foundSvnDb",
            Self::SqlDump => "exposedFiles.foundSqlDump",
            Self::SqlDumpGz => "exposedFiles.foundSqlDumpGz",
            Self::SqliteDatabase => "exposedFiles.foundSqlite",
            Self::ZipArchive => "exposedFiles.foundZip",
            Self::TarGzArchive => "exposedFiles.foundTarGz",
            Self::PhpErrorLog => "exposedFiles.foundPhpErrorLog",
            Self::LaravelLog => "exposedFiles.foundLaravelLog",
            Self::IgnitionHealthCheck => "exposedFiles.foundIgnition",
            Self::WerkzeugConsole => "exposedFiles.foundWerkzeugConsole",
            Self::SymfonyProfiler => "exposedFiles.foundSymfonyProfiler",
            Self::Elmah => "exposedFiles.foundElmah",
            Self::AspNetTrace => "exposedFiles.foundAspNetTrace",
            Self::ActuatorEnv => "exposedFiles.foundActuatorEnv",
            Self::Actuator => "exposedFiles.foundActuator",
            Self::ServerStatus => "exposedFiles.foundServerStatus",
            Self::ServerInfoPage => "exposedFiles.foundServerInfo",
            Self::Phpinfo => "exposedFiles.foundPhpinfo",
            Self::DockerCompose => "exposedFiles.foundDockerCompose",
            Self::WebXml => "exposedFiles.foundWebXml",
            Self::ApiDocs => "exposedFiles.foundApiDocs",
            Self::DsStore => "exposedFiles.foundDsStore",
        }
    }

    /// Whether the start of a body is a file of this kind. `complete` is false
    /// when the body went on past `bytes`, so its last line may be cut.
    fn matches(self, bytes: &[u8], complete: bool, headers: &HeaderMap) -> bool {
        let text = || text(bytes, complete);
        let plain = || !html(headers);
        match self {
            Self::Env => plain() && text().is_some_and(env_file),
            Self::GitHead => text().is_some_and(git_head),
            Self::GitConfig => {
                contains(bytes, b"[core]") && contains(bytes, b"repositoryformatversion")
            }
            // Each as its installer writes it. The source came back as text, so
            // the server did not run it.
            Self::WpConfig => {
                plain() && text().is_some_and(|t| php_source(t) && t.contains("DB_PASSWORD"))
            }
            Self::JoomlaConfig => {
                plain()
                    && text().is_some_and(|t| {
                        php_source(t)
                            && t.contains("class JConfig")
                            && t.contains("public $password")
                    })
            }
            // A line of its own, not the example in a comment of default.settings.php.
            Self::DrupalSettings => {
                plain()
                    && text().is_some_and(|t| {
                        php_source(t) && line_starts(t, "$databases['default']['default']")
                    })
            }
            Self::MediaWikiSettings => {
                plain() && text().is_some_and(|t| php_source(t) && line_starts(t, "$wgDBpassword"))
            }
            // Filled in, not the template that ships with Magento.
            Self::MagentoLocalXml => {
                plain()
                    && contains(bytes, b"<default_setup>")
                    && contains(bytes, b"<crypt>")
                    && !contains(bytes, b"{{db_pass}}")
            }
            Self::SymfonyParameters => plain() && text().is_some_and(symfony_parameters),
            Self::RailsDatabase => plain() && text().is_some_and(rails_database),
            Self::GitCredentials => plain() && text().is_some_and(git_credentials),
            Self::Htpasswd => text().is_some_and(htpasswd),
            Self::Npmrc => plain() && text().is_some_and(npmrc),
            Self::AwsCredentials => plain() && text().is_some_and(aws_credentials),
            Self::DockerConfig => plain() && json_key(bytes, b"auths") && json_key(bytes, b"auth"),
            Self::PrivateKey => text().is_some_and(private_key),
            Self::TerraformState => {
                plain() && json_key(bytes, b"terraform_version") && json_key(bytes, b"lineage")
            }
            // Keys, not parsed JSON: both files allow // comments.
            Self::SftpConfig => {
                plain()
                    && contains(bytes, b"\"host\"")
                    && contains(bytes, b"\"user\"")
                    && contains(bytes, b"\"remote_path\"")
            }
            Self::VscodeSftp => {
                plain() && contains(bytes, b"\"host\"") && contains(bytes, b"\"remotePath\"")
            }
            Self::HgRequires => text().is_some_and(hg_requires),
            // The SQLite header string, NUL included, and .svn/wc.db is SQLite.
            Self::SvnDb | Self::SqliteDatabase => bytes.starts_with(SQLITE),
            Self::SqlDump => plain() && sql_dump(bytes),
            Self::SqlDumpGz => gunzipped(bytes, sql_dump),
            // The signature of a local file header, after the marker a split
            // archive starts with (PKWARE APPNOTE 4.3.7 and 8.5.3). An archive
            // with no file starts with the end of the directory instead.
            Self::ZipArchive => {
                bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x07\x08PK\x03\x04")
            }
            // The magic of a ustar header, at byte 257 of the first block (POSIX
            // pax). GNU tar writes "ustar  " and others "ustar" and a NUL.
            Self::TarGzArchive => gunzipped(bytes, |inner| {
                inner.get(257..262) == Some(b"ustar".as_slice())
            }),
            Self::PhpErrorLog => text().is_some_and(php_error_log),
            Self::LaravelLog => text().is_some_and(laravel_log),
            // Laravel answers this route only when debug mode lets Ignition run
            // its fixes.
            Self::IgnitionHealthCheck => plain() && json_key(bytes, b"can_execute_commands"),
            // The page of the console the Werkzeug debugger serves at /console.
            Self::WerkzeugConsole => {
                contains(bytes, b"<title>Console // Werkzeug Debugger</title>")
            }
            // The profiler shows phpinfo() at this address.
            Self::SymfonyProfiler | Self::Phpinfo => phpinfo(bytes),
            // The heading of the ELMAH error log page, in ELMAH 1 and 2.
            Self::Elmah => {
                contains(bytes, b"id=\"PageTitle\"") && contains(bytes, b"Error Log for ")
            }
            // The link that clears the trace. Every other text of the page is in
            // the language of the server.
            Self::AspNetTrace => contains(bytes, b"href=\"Trace.axd?clear=1\""),
            // The answer of the env endpoint of Spring Boot.
            Self::ActuatorEnv => {
                contains(bytes, b"\"activeProfiles\"") && contains(bytes, b"\"propertySources\"")
            }
            // A discovery page that links a heap dump. One that links only health,
            // as Spring Boot does by default, is not counted.
            Self::Actuator => contains(bytes, b"\"_links\"") && contains(bytes, b"\"heapdump\""),
            // The page mod_status writes.
            Self::ServerStatus => {
                contains(bytes, b"<title>Apache Status</title>")
                    || contains(bytes, b"<h1>Apache Server Status for")
            }
            // The page mod_info writes.
            Self::ServerInfoPage => {
                contains(bytes, b"<title>Server Information</title>")
                    && contains(bytes, b"Apache Server Information</h1>")
            }
            Self::DockerCompose => plain() && text().is_some_and(docker_compose),
            Self::WebXml => plain() && contains(bytes, b"<web-app"),
            Self::ApiDocs => api_description(bytes),
            // The header of the buddy allocator the Finder file is stored in.
            Self::DsStore => bytes.starts_with(b"\0\0\0\x01Bud1"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExposedFiles {
    /// The origin asked, which can differ from the address entered.
    pub origin: String,
    /// The answer to [`MISSING_PAGE`], asked first.
    pub missing_page: MissingPage,
    /// One answer for each file asked, in list order, then for each path in
    /// `own_paths`. Shorter when a 429 or a failed request ended the list, and
    /// empty when the missing page did.
    pub answers: Vec<FileAnswer>,
    /// The paths the user added, when there are any. Absent, never null or empty.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_own_paths"
    )]
    pub own_paths: Option<Vec<String>>,
    /// The first folder of the address, when it has one. Absent, never null.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_folder"
    )]
    pub folder: Option<Folder>,
    /// Whether the folders the page loads files from show a list of their files.
    pub listings: PagePaths,
    /// Whether the scripts the page loads have a source map next to them.
    pub source_maps: PagePaths,
}

fn deserialize_own_paths<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}

fn deserialize_folder<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Folder>, D::Error> {
    Folder::deserialize(deserializer).map(Some)
}

/// The first folder of the address, such as /app/ for /app/page, where an
/// application can be published apart from the rest of the site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum Folder {
    /// The missing page and the files, asked in the folder.
    Asked {
        path: String,
        missing_page: MissingPage,
        answers: Vec<FileAnswer>,
    },
    /// Not asked: the scan already asked [`MAX_FOLDERS`] folders of the origin.
    OverLimit { path: String },
    /// Not asked: a 429 or a failed request ended the list of the origin, or of
    /// a folder of it asked before, so the site gets no more requests.
    Stopped { path: String },
}

impl Folder {
    pub fn path(&self) -> &str {
        match self {
            Self::Asked { path, .. } | Self::OverLimit { path } | Self::Stopped { path } => path,
        }
    }
}

/// What a path taken from the audited page is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PageProbe {
    /// A folder the page loads files from: does it show a list of its files?
    Listing,
    /// The map of a script the page loads: can it be downloaded?
    SourceMap,
}

/// The texts of the rows of one kind of path taken from the page.
struct PageTexts {
    label: &'static str,
    not_read: &'static str,
    none: &'static str,
    asked: &'static str,
    found: &'static str,
    not_found: &'static str,
    stopped: &'static str,
    more: &'static str,
    more_text: &'static str,
}

impl PageProbe {
    /// The most paths of this kind asked for one address.
    pub(crate) const fn max(self) -> usize {
        match self {
            Self::Listing => MAX_LISTING_FOLDERS,
            Self::SourceMap => MAX_SOURCE_MAPS,
        }
    }

    /// Whether `path` is one the collector of the page writes for this kind.
    fn valid_path(self, path: &str) -> bool {
        let written = path.len() <= MAX_PAGE_PATH_BYTES
            && path.starts_with('/')
            && Url::parse(&format!("https://page.invalid{path}"))
                .is_ok_and(|url| url.path() == path);
        written
            && match self {
                Self::Listing => path.len() > 1 && path.ends_with('/'),
                Self::SourceMap => path
                    .strip_suffix(".map")
                    .is_some_and(crate::page::source_maps::script_file),
            }
    }

    /// Whether the start of a 2xx answer is what is looked for.
    fn found(self, bytes: &[u8], headers: &HeaderMap) -> bool {
        match self {
            Self::Listing => folder_listing(bytes, headers),
            Self::SourceMap => source_map(bytes),
        }
    }

    fn step(self, sent: usize, total: usize) -> Step {
        match self {
            Self::Listing => Step::Listings { sent, total },
            Self::SourceMap => Step::SourceMaps { sent, total },
        }
    }

    const fn texts(self) -> PageTexts {
        match self {
            Self::Listing => PageTexts {
                label: "exposedFiles.listings",
                not_read: "exposedFiles.listingsNotRead",
                none: "exposedFiles.listingsNone",
                asked: "exposedFiles.listingsAsked",
                found: "exposedFiles.listingFound",
                not_found: "exposedFiles.listingNot",
                stopped: "exposedFiles.listingsStopped",
                more: "exposedFiles.listingsMore",
                more_text: "exposedFiles.listingsMoreText",
            },
            Self::SourceMap => PageTexts {
                label: "exposedFiles.sourceMaps",
                not_read: "exposedFiles.sourceMapsNotRead",
                none: "exposedFiles.sourceMapsNone",
                asked: "exposedFiles.sourceMapsAsked",
                found: "exposedFiles.sourceMapFound",
                not_found: "exposedFiles.sourceMapNot",
                stopped: "exposedFiles.sourceMapsStopped",
                more: "exposedFiles.sourceMapsMore",
                more_text: "exposedFiles.sourceMapsMoreText",
            },
        }
    }
}

/// Paths of one kind chosen from the audited page: at most as many as its kind
/// asks, and whether the page has more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Chosen {
    pub paths: Vec<String>,
    pub more: bool,
}

impl From<(Vec<String>, bool)> for Chosen {
    fn from((paths, more): (Vec<String>, bool)) -> Self {
        Self { paths, more }
    }
}

/// The paths taken from the audited page for one address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PageFiles {
    /// The page was not read, so its files are not known.
    NotRead,
    /// The folders its files are in and the maps of its scripts.
    Read { folders: Chosen, maps: Chosen },
}

/// The answers of the paths of one kind taken from the page: the folders of its
/// files, or the maps of its scripts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum PagePaths {
    /// The page was not read, so the files it loads are not known.
    PageNotRead {},
    /// The paths chosen, in the order chosen, at most as many as the kind asks.
    /// Empty when the page loads no such file from its origin.
    Asked {
        paths: Vec<PathAnswer>,
        /// The page has more of them, not asked.
        more: bool,
    },
}

/// The answer of one path taken from the page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathAnswer {
    /// The path, such as /assets/js/ or /assets/app.js.map, as a parsed address
    /// writes it.
    pub path: String,
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: PathResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum PathResult {
    /// A 2xx answer whose start is what was looked for: a list of the files of
    /// the folder, or a source map.
    Found {},
    /// Any other answer: an error, a redirect, or something else.
    NotFound {},
    /// 429: the site asked to slow down. Nothing more is sent to it.
    RateLimited {},
    /// No usable response. Nothing more is sent to the origin.
    Failed { key: String },
    /// Not asked: a 429 or a failed request ended the requests to the origin
    /// before it.
    Stopped {},
}

impl PathResult {
    /// Whether nothing more is sent after this answer.
    const fn ends(&self) -> bool {
        matches!(self, Self::RateLimited {} | Self::Failed { .. })
    }
}

/// The answers of one place, the origin or one of its folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    pub missing_page: MissingPage,
    pub answers: Vec<FileAnswer>,
}

impl List {
    /// Whether a 429 or a failed request ended the list.
    fn ended(&self) -> bool {
        ListRef {
            base: "",
            missing_page: &self.missing_page,
            answers: &self.answers,
            own: &[],
        }
        .ended()
    }
}

/// One list as it is kept in the report.
#[derive(Clone, Copy)]
pub(crate) struct ListRef<'a> {
    /// Put before each path: empty at the origin, /app in the folder /app/.
    pub base: &'a str,
    pub missing_page: &'a MissingPage,
    pub answers: &'a [FileAnswer],
    /// The paths the user added, asked after the files. Empty in a folder.
    pub own: &'a [String],
}

impl<'a> ListRef<'a> {
    /// Every path of the list in the order asked: the files, then the paths the
    /// user added.
    fn paths(self) -> impl Iterator<Item = &'a str> {
        FILES
            .iter()
            .map(|file| file.path)
            .chain(self.own.iter().map(String::as_str))
    }

    fn len(self) -> usize {
        FILES.len() + self.own.len()
    }

    /// Whether a 429 or a failed request ended the list, also at its last path.
    fn ended(self) -> bool {
        self.missing_page.result.ends()
            || self.answers.last().is_some_and(|last| last.result.ends())
    }

    /// Whether the missing page and every path were asked and none was found.
    pub(crate) fn clean(self) -> bool {
        self.missing_page.result == PageResult::Other {}
            && self.answers.len() == self.len()
            && self
                .answers
                .iter()
                .all(|answer| answer.result == FileResult::NotFound {})
    }

    /// The missing page, then the paths in list order from the first, and nothing
    /// after a 429 or a failed request.
    fn valid(self) -> bool {
        if !self.missing_page.valid() {
            return false;
        }
        if self.missing_page.result.ends() {
            return self.answers.is_empty();
        }
        !self.answers.is_empty()
            && self.answers.len() <= self.len()
            && self
                .answers
                .iter()
                .zip(self.paths())
                .all(|(answer, path)| answer.path == path && answer.valid())
            && self.answers[..self.answers.len() - 1]
                .iter()
                .all(|answer| !answer.result.ends())
            && (self.answers.len() == self.len()
                || self.answers.last().is_some_and(|last| last.result.ends()))
    }
}

/// The first folder of `target`, such as /app/ for /app/page and for /app/, as
/// the address writes it. None for /, /app and /index.php.
pub(crate) fn first_folder(target: &Url) -> Option<String> {
    let mut segments = target.path_segments()?;
    let first = segments.next()?;
    // A folder is followed by something, even by an empty name as in /app/.
    segments.next()?;
    (!first.is_empty()).then(|| format!("/{first}/"))
}

/// A folder as [`first_folder`] writes it: one segment, as a parsed address
/// writes it.
fn valid_folder(path: &str) -> bool {
    Url::parse(&format!("https://folder.invalid{path}"))
        .is_ok_and(|url| url.path() == path && first_folder(&url).as_deref() == Some(path))
}

/// The answers of one scan, so each origin and each folder is asked once. A later
/// address of the same origin or folder reuses them.
pub(crate) struct Lists<F, G> {
    /// Asks the missing page, the files and the given paths of the user under a
    /// base address, such as https://shop.test or https://shop.test/app, and
    /// calls the last argument after each request.
    ask: F,
    /// Asks paths of one kind taken from a page under an origin, in order, as
    /// [`ask_page_paths`] does.
    ask_paths: G,
    /// Asked at each origin, never in a folder.
    own: OwnPaths,
    origins: Vec<(String, List)>,
    folders: Vec<(String, String, List)>,
    /// The paths taken from pages and asked, with their kind and origin.
    page_paths: Vec<(PageProbe, String, PathAnswer)>,
}

impl<F, G> Lists<F, G>
where
    F: FnMut(&str, &[String], &mut dyn FnMut()) -> List,
    G: FnMut(PageProbe, &str, &[String], &mut dyn FnMut()) -> Vec<PathAnswer>,
{
    pub(crate) const fn new(ask: F, ask_paths: G, own: OwnPaths) -> Self {
        Self {
            ask,
            ask_paths,
            own,
            origins: Vec::new(),
            folders: Vec::new(),
            page_paths: Vec::new(),
        }
    }

    /// Whether a 429 or a failed request ended a list of the origin or of one of
    /// its folders, or a path taken from one of its pages.
    fn ended(&self, origin: &str) -> bool {
        self.origins
            .iter()
            .any(|(seen, list)| seen == origin && list.ended())
            || self
                .folders
                .iter()
                .any(|(of, _, list)| of == origin && list.ended())
            || self
                .page_paths
                .iter()
                .any(|(_, of, answer)| of == origin && answer.result.ends())
    }

    /// The answers for the address an audit ended on: its origin, the first
    /// folder of its address, then the folders its page loads files from and the
    /// maps of its scripts. A folder or path asked before keeps its answers. Once
    /// a request to the origin ended, nothing new is asked. `step` hears each
    /// place asked and each request.
    pub(crate) fn for_address(
        &mut self,
        target: &Url,
        page: &PageFiles,
        step: &mut dyn FnMut(Step),
    ) -> ExposedFiles {
        let origin = target.origin().ascii_serialization();
        let root = match self.origins.iter().find(|(seen, _)| *seen == origin) {
            Some((_, list)) => list.clone(),
            None => {
                let own = self.own.as_slice();
                let total = 1 + FILES.len() + own.len();
                let list = counted(
                    step,
                    |sent| Step::ExposedFiles {
                        place: origin.clone(),
                        sent,
                        total,
                    },
                    |sent| (self.ask)(&origin, own, sent),
                );
                self.origins.push((origin.clone(), list.clone()));
                list
            }
        };
        let folder = first_folder(target).map(|path| {
            let asked = |path: String, list: List| Folder::Asked {
                path,
                missing_page: list.missing_page,
                answers: list.answers,
            };
            let seen: Vec<_> = self
                .folders
                .iter()
                .filter(|(of, _, _)| *of == origin)
                .map(|(_, folder, list)| (folder, list))
                .collect();
            if let Some((_, list)) = seen.iter().find(|(folder, _)| **folder == path) {
                return asked(path, (*list).clone());
            }
            let count = seen.len();
            if self.ended(&origin) {
                return Folder::Stopped { path };
            }
            if count >= MAX_FOLDERS {
                return Folder::OverLimit { path };
            }
            let base = format!("{origin}{}", path.trim_end_matches('/'));
            let list = counted(
                step,
                |sent| Step::ExposedFiles {
                    place: format!("{origin}{path}"),
                    sent,
                    total: 1 + FILES.len(),
                },
                |sent| (self.ask)(&base, &[], sent),
            );
            self.folders
                .push((origin.clone(), path.clone(), list.clone()));
            asked(path, list)
        });
        let (listings, source_maps) = match page {
            PageFiles::NotRead => (PagePaths::PageNotRead {}, PagePaths::PageNotRead {}),
            PageFiles::Read { folders, maps } => (
                self.paths_for(PageProbe::Listing, &origin, folders, step),
                self.paths_for(PageProbe::SourceMap, &origin, maps, step),
            ),
        };
        ExposedFiles {
            origin,
            missing_page: root.missing_page,
            answers: root.answers,
            own_paths: (!self.own.is_empty()).then(|| self.own.as_slice().to_vec()),
            folder,
            listings,
            source_maps,
        }
    }

    /// The paths of one kind taken from the page. A path asked before keeps its
    /// answer, the others are asked together unless a request to the origin
    /// ended. A path without an answer is recorded as stopped.
    fn paths_for(
        &mut self,
        probe: PageProbe,
        origin: &str,
        chosen: &Chosen,
        step: &mut dyn FnMut(Step),
    ) -> PagePaths {
        let known = |seen: &[(PageProbe, String, PathAnswer)], path: &str| {
            seen.iter()
                .find(|(kind, of, answer)| *kind == probe && of == origin && answer.path == path)
                .map(|(_, _, answer)| answer.clone())
        };
        let new: Vec<String> = chosen
            .paths
            .iter()
            .filter(|path| known(&self.page_paths, path).is_none())
            .cloned()
            .collect();
        if !new.is_empty() && !self.ended(origin) {
            let total = new.len();
            let answers = counted(
                step,
                |sent| probe.step(sent, total),
                |sent| (self.ask_paths)(probe, origin, &new, sent),
            );
            for answer in answers {
                if new.contains(&answer.path)
                    && answer.result != (PathResult::Stopped {})
                    && known(&self.page_paths, &answer.path).is_none()
                {
                    self.page_paths.push((probe, origin.to_owned(), answer));
                }
            }
        }
        let paths = chosen
            .paths
            .iter()
            .map(|path| {
                known(&self.page_paths, path).unwrap_or_else(|| PathAnswer {
                    path: path.clone(),
                    status: None,
                    result: PathResult::Stopped {},
                })
            })
            .collect();
        PagePaths::Asked {
            paths,
            more: chosen.more,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissingPage {
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: PageResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum PageResult {
    /// A page that shows the inside of the application to developers.
    Debug { page: DebugPage },
    /// The default error page of the server, with its version.
    ServerVersion { server: ServerSoftware },
    /// Any other answer: an error page, a redirect, or a page shown for every
    /// address.
    Other {},
    /// 429: the site asked to slow down. Nothing more is sent to it.
    RateLimited {},
    /// No usable response. Nothing more is sent to the origin.
    Failed { key: String },
}

/// A debug page recognized at an address that does not exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DebugPage {
    Django,
    Symfony,
    Rails,
    Vite,
}

impl DebugPage {
    pub const ALL: [Self; 4] = [Self::Django, Self::Symfony, Self::Rails, Self::Vite];

    /// The text that says what the page is.
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::Django => "exposedFiles.debugDjango",
            Self::Symfony => "exposedFiles.debugSymfony",
            Self::Rails => "exposedFiles.debugRails",
            Self::Vite => "exposedFiles.debugVite",
        }
    }

    /// Whether the start of a body is this page. Each mark sits in the first few
    /// KB, ahead of the styles and lists that follow it.
    fn matches(self, bytes: &[u8]) -> bool {
        match self {
            // technical_404.html, written only with DEBUG = True.
            Self::Django => {
                contains(bytes, b"<meta name=\"robots\" content=\"NONE,NOARCHIVE\">")
                    && contains(bytes, b"<title>Page not found at ")
                    && contains(bytes, b"Request Method:</th>")
            }
            Self::Symfony => symfony_exception(bytes),
            // The layout of every page Rails shows developers instead of an error.
            Self::Rails => contains(bytes, b"<title>Action Controller: Exception caught</title>"),
            // The development server puts its client first in <head>. A built site
            // never loads it.
            Self::Vite => contains(bytes, b"/@vite/client\"></script>"),
        }
    }
}

/// A server whose default error page was recognized with its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ServerSoftware {
    Nginx,
    Apache,
    Tomcat,
    AspNet,
}

impl ServerSoftware {
    pub const ALL: [Self; 4] = [Self::Nginx, Self::Apache, Self::Tomcat, Self::AspNet];

    /// The name of the server.
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::Nginx => "exposedFiles.serverNginx",
            Self::Apache => "exposedFiles.serverApache",
            Self::Tomcat => "exposedFiles.serverTomcat",
            Self::AspNet => "exposedFiles.serverAspNet",
        }
    }

    /// Whether a body is the default error page of this server with its version.
    /// Without a version, which is how these servers can be set up, it is not.
    fn version_shown(self, bytes: &[u8]) -> bool {
        match self {
            // The last line nginx writes when server_tokens is on.
            Self::Nginx => version_after(bytes, b"<center>nginx/"),
            // The signature Apache writes when ServerSignature is on, with the
            // version when ServerTokens allows it.
            Self::Apache => {
                version_after(bytes, b"<address>Apache/") && contains(bytes, b" Server at ")
            }
            // The ErrorReportValve with showServerInfo, which is on by default.
            Self::Tomcat => version_after(bytes, b"<h3>Apache Tomcat/"),
            // The version line of the English error page. Language packs
            // translate it.
            Self::AspNet => {
                contains(bytes, b"Microsoft .NET Framework Version:")
                    && contains(bytes, b"ASP.NET Version:")
            }
        }
    }
}

impl PageResult {
    /// Whether nothing more is sent after this answer.
    const fn ends(&self) -> bool {
        matches!(self, Self::RateLimited {} | Self::Failed { .. })
    }
}

impl MissingPage {
    fn valid(&self) -> bool {
        match (&self.result, self.status) {
            (PageResult::Failed { key }, None) => {
                crate::text::resource_key(key, "error.").is_some()
            }
            (PageResult::RateLimited {}, Some(code)) => code == 429,
            (
                PageResult::Debug { .. } | PageResult::ServerVersion { .. } | PageResult::Other {},
                Some(code),
            ) => (100..=599).contains(&code) && code != 429,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileAnswer {
    /// The path asked, one of [`FILES`].
    pub path: String,
    /// The HTTP status, when a response came.
    pub status: Option<u16>,
    pub result: FileResult,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum FileResult {
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// A 2xx answer whose start looks like the file.
    Found {},
    /// Any other answer: a redirect, 401, 403, 404, an error page, or a 2xx answer
    /// that is not the file, such as a page a site shows for every address.
    NotFound {},
    /// 429: the site asked to slow down. Nothing more is sent to it.
    RateLimited {},
    /// No usable response. Nothing more is sent to the origin.
    Failed { key: String },
}

impl FileResult {
    /// Whether nothing more is sent after this answer.
    const fn ends(&self) -> bool {
        matches!(self, Self::RateLimited {} | Self::Failed { .. })
    }
}

/// Asks `base`, an origin such as https://shop.test or a folder of it such as
/// https://shop.test/app, for the missing page, then for each file, then for
/// each path in `own`, and calls `sent` after each request.
pub(crate) fn ask_list(base: &str, own: &[String], sent: &mut dyn FnMut()) -> List {
    match tls::config().and_then(|tls| client_builder(tls).build().map_err(transport_error)) {
        Ok(client) => ask_all(&client, base, own, sent),
        Err(error) => List {
            missing_page: MissingPage {
                status: None,
                result: PageResult::Failed {
                    key: error.key().to_owned(),
                },
            },
            answers: Vec::new(),
        },
    }
}

/// [`ask_list`] with any client, so tests can use a local port.
fn ask_all(client: &Client, base: &str, own: &[String], sent: &mut dyn FnMut()) -> List {
    let budget = Budget::for_list(own.len());
    let (missing_page, missing_shape) = ask_missing_page(client, base, budget);
    sent();
    let files = FILES.iter().map(|file| (file.path, Some(file)));
    let own = own.iter().map(|path| (path.as_str(), None));
    let mut answers = Vec::new();
    for (path, file) in files.chain(own).take_while(|_| !missing_page.result.ends()) {
        let asked = match file {
            Some(file) => ask(client, base, file, budget),
            None => ask_own(client, base, path, budget, missing_shape.as_ref()),
        };
        sent();
        let (status, result) = match asked {
            Ok((status, result)) => (Some(status), result),
            Err(error) => (
                None,
                FileResult::Failed {
                    key: error.key().to_owned(),
                },
            ),
        };
        let ends = result.ends();
        answers.push(FileAnswer {
            path: path.to_owned(),
            status,
            result,
        });
        if ends {
            break;
        }
    }
    List {
        missing_page,
        answers,
    }
}

/// The error page: a debug page, a server named with its version, or neither.
/// The start of the body is read whatever the status, since a debug page is
/// usually a 404. For a 2xx answer, also what it looked like, so a path the user
/// added that answers alike is not taken for a file.
fn ask_missing_page(client: &Client, base: &str, budget: Budget) -> (MissingPage, Option<Shape>) {
    match request(
        client,
        base,
        MISSING_PAGE,
        budget,
        |status| status != 429,
        |bytes, complete, headers| {
            (
                recognize(bytes),
                Shape::of(bytes, complete, headers, MISSING_PAGE),
            )
        },
    ) {
        Ok((429, _)) => (
            MissingPage {
                status: Some(429),
                result: PageResult::RateLimited {},
            },
            None,
        ),
        Ok((status, checked)) => {
            let (result, shape) = checked.unzip();
            (
                MissingPage {
                    status: Some(status),
                    result: result.unwrap_or(PageResult::Other {}),
                },
                shape
                    .filter(|_| (200..300).contains(&status))
                    .map(|shape| Shape { status, ..shape }),
            )
        }
        Err(error) => (
            MissingPage {
                status: None,
                result: PageResult::Failed {
                    key: error.key().to_owned(),
                },
            },
            None,
        ),
    }
}

/// When the requests of one list must end.
#[derive(Clone, Copy)]
struct Budget {
    started: Instant,
    total: Duration,
}

impl Budget {
    /// [`BUDGET`], and [`PER_OWN_PATH`] more for each path the user added.
    fn for_list(own: usize) -> Self {
        let own = u32::try_from(own).unwrap_or(u32::MAX);
        Self::new(BUDGET.saturating_add(PER_OWN_PATH.saturating_mul(own)))
    }

    fn new(total: Duration) -> Self {
        Self {
            started: Instant::now(),
            total,
        }
    }

    /// The time left, or None once it is spent.
    fn remaining(self) -> Option<Duration> {
        self.total
            .checked_sub(self.started.elapsed())
            .filter(|left| !left.is_zero())
    }
}

/// What a 2xx answer looked like, as tools that guess paths compare answers: by
/// status, type and size, not by content, which a nonce changes on every visit.
/// The asked path is taken out of the body first, since a page shown for every
/// address often writes the address it was asked for. Kept in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shape {
    status: u16,
    content_type: Vec<u8>,
    /// The size of the body without the asked path. None when it is longer than
    /// [`MAX_READ_BYTES`], where the part not read could differ.
    size: Option<usize>,
}

impl Shape {
    /// The shape of a body read for `path`. The status is filled in by the caller.
    fn of(bytes: &[u8], complete: bool, headers: &HeaderMap, path: &str) -> Self {
        let content_type = headers
            .get_all("content-type")
            .iter()
            .flat_map(|value| value.as_bytes().iter().chain(b"\n"))
            .map(u8::to_ascii_lowercase)
            .collect();
        // Saturating, since a decoded path can sit inside the encoded one, as /% in /%25.
        let size = complete.then(|| {
            let decoded = own::decoded(path);
            let mut size = bytes
                .len()
                .saturating_sub(occurrences(bytes, path.as_bytes()) * path.len());
            if decoded != path.as_bytes() {
                size = size.saturating_sub(occurrences(bytes, &decoded) * decoded.len());
            }
            size
        });
        Self {
            status: 0,
            content_type,
            size,
        }
    }
}

/// How many times `needle` appears in `bytes` without overlapping.
fn occurrences(bytes: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut rest = bytes;
    while let Some(at) = rest
        .windows(needle.len())
        .position(|window| window == needle)
    {
        count += 1;
        rest = &rest[at + needle.len()..];
    }
    count
}

/// What the start of the error page is. A debug page wins over a version, since
/// a server in front of a debug page can sign it too.
fn recognize(bytes: &[u8]) -> PageResult {
    if let Some(page) = DebugPage::ALL.into_iter().find(|page| page.matches(bytes)) {
        PageResult::Debug { page }
    } else if let Some(server) = ServerSoftware::ALL
        .into_iter()
        .find(|server| server.version_shown(bytes))
    {
        PageResult::ServerVersion { server }
    } else {
        PageResult::Other {}
    }
}

/// Asks each path of one kind taken from a page under `origin`, such as
/// https://shop.test, in order and within [`PAGE_PATHS_BUDGET`]: each folder
/// whether it shows a list of its files, each source map whether it can be
/// downloaded. After a 429 or a failed request the rest are not asked. `sent` is
/// called after each request.
pub(crate) fn ask_page_paths(
    probe: PageProbe,
    origin: &str,
    paths: &[String],
    sent: &mut dyn FnMut(),
) -> Vec<PathAnswer> {
    match tls::config().and_then(|tls| client_builder(tls).build().map_err(transport_error)) {
        Ok(client) => ask_paths(&client, probe, origin, paths, sent),
        Err(error) => in_turn(paths, |_| {
            (
                None,
                PathResult::Failed {
                    key: error.key().to_owned(),
                },
            )
        }),
    }
}

/// [`ask_page_paths`] with any client, so tests can use a local port.
fn ask_paths(
    client: &Client,
    probe: PageProbe,
    origin: &str,
    paths: &[String],
    sent: &mut dyn FnMut(),
) -> Vec<PathAnswer> {
    let budget = Budget::new(PAGE_PATHS_BUDGET);
    in_turn(paths, |path| {
        let answer = ask_path(client, probe, origin, path, budget);
        sent();
        answer
    })
}

/// Runs `ask` with a count of the requests it sends, telling `step` before the
/// first and after each, so a long list shows how far it is.
fn counted<T>(
    step: &mut dyn FnMut(Step),
    at: impl Fn(usize) -> Step,
    ask: impl FnOnce(&mut dyn FnMut()) -> T,
) -> T {
    step(at(0));
    let mut sent = 0;
    ask(&mut || {
        sent += 1;
        step(at(sent));
    })
}

/// The answer of each path from `ask`, and stopped after one that ends.
fn in_turn(
    paths: &[String],
    mut ask: impl FnMut(&str) -> (Option<u16>, PathResult),
) -> Vec<PathAnswer> {
    let mut ended = false;
    paths
        .iter()
        .map(|path| {
            let (status, result) = if ended {
                (None, PathResult::Stopped {})
            } else {
                ask(path)
            };
            ended |= result.ends();
            PathAnswer {
                path: path.clone(),
                status,
                result,
            }
        })
        .collect()
}

fn ask_path(
    client: &Client,
    probe: PageProbe,
    origin: &str,
    path: &str,
    budget: Budget,
) -> (Option<u16>, PathResult) {
    match request(
        client,
        origin,
        path,
        budget,
        |status| (200..300).contains(&status),
        |bytes, _, headers| probe.found(bytes, headers),
    ) {
        Ok((429, _)) => (Some(429), PathResult::RateLimited {}),
        Ok((status, Some(true))) => (Some(status), PathResult::Found {}),
        Ok((status, _)) => (Some(status), PathResult::NotFound {}),
        Err(error) => (
            None,
            PathResult::Failed {
                key: error.key().to_owned(),
            },
        ),
    }
}

/// Titles web servers give the list of the files of a folder, followed by the
/// path of the folder: Apache mod_autoindex, nginx autoindex, lighttpd
/// mod_dirlisting, ASP.NET Core and Node http-server write "Index of", Python
/// http.server "Directory listing for", Tomcat in English "Directory Listing
/// For [", Express serve-index "listing directory".
const LISTING_TITLES: [&[u8]; 4] = [
    b"<title>Index of /",
    b"<title>Directory listing for /",
    b"<title>Directory Listing For [/",
    b"<title>listing directory /",
];

/// The start of the list Go net/http writes from 1.23 on, and the line it adds
/// after it in later versions. Before 1.23 the list starts at <pre>.
const GO_HEAD: &[u8] =
    b"<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n";
const GO_COLOR_SCHEME: &[u8] = b"<meta name=\"color-scheme\" content=\"light dark\">\n";

/// Whether the start of an answer is a list of the files of a folder, as a web
/// server writes it. Every such list is served as text/html.
fn folder_listing(bytes: &[u8], headers: &HeaderMap) -> bool {
    if !html(headers) {
        return false;
    }
    // Jetty writes "Directory: " in the title and the heading. The title alone
    // could be any page about a directory.
    let jetty = contains(bytes, b"<title>Directory: /")
        && contains(bytes, b"<h1 class=\"title\">Directory: /");
    LISTING_TITLES.iter().any(|title| contains(bytes, title)) || jetty || go_listing(bytes)
}

/// A list as Go writes it, from the first byte: <pre>, then a link to the first
/// file, or the end of the list of an empty folder.
fn go_listing(bytes: &[u8]) -> bool {
    let rest = match bytes.strip_prefix(GO_HEAD) {
        Some(rest) => rest.strip_prefix(GO_COLOR_SCHEME).unwrap_or(rest),
        None => bytes,
    };
    rest.strip_prefix(b"<pre>\n")
        .is_some_and(|rest| rest.starts_with(b"<a href=\"") || rest.starts_with(b"</pre>"))
}

/// The members of a source map (ECMA-426) other than version and file. One of
/// them at the top level next to "version": 3 tells a source map from any other
/// JSON.
const SOURCE_MAP_KEYS: [&str; 8] = [
    "mappings",
    "sources",
    "sourcesContent",
    "names",
    "sections",
    "sourceRoot",
    "ignoreList",
    "x_google_ignoreList",
];

/// Whether the start of an answer is a source map (ECMA-426): a JSON object with
/// "version": 3 and another member of a source map at its top level. Browsers
/// skip a first line that starts with )]}', and so does this. The members read
/// before the cut count, since generators often write "mappings" after the
/// whole source code in "sourcesContent".
fn source_map(bytes: &[u8]) -> bool {
    let mut rest = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if rest.starts_with(b")]}'") {
        let Some(end) = rest.iter().position(|b| matches!(b, b'\n' | b'\r')) else {
            return false;
        };
        rest = &rest[end..];
    }
    let (mut version, mut other) = (false, false);
    json_members(rest, &["version"], &mut |name, value| match value {
        // The number 3, written 3 or 3.0 as JSON allows, not "3".
        Some(value) => version = value.as_f64() == Some(3.0),
        None => other |= SOURCE_MAP_KEYS.contains(&name),
    });
    version && other
}

/// Whether the start of an answer is an API description: a JSON object whose top
/// level names the version of the specification it follows, "openapi" with a
/// version number such as "3.1.0" (OpenAPI 3) or "swagger": "2.0" (Swagger 2.0),
/// and "info", which both require. Generators write the two first, before the
/// operations.
fn api_description(bytes: &[u8]) -> bool {
    let (mut version, mut info) = (false, false);
    json_members(
        bytes,
        &["openapi", "swagger"],
        &mut |name, value| match (name, value) {
            ("openapi", Some(value)) => version |= value.as_str().is_some_and(openapi_version),
            ("swagger", Some(value)) => version |= value.as_str() == Some("2.0"),
            ("info", _) => info = true,
            _ => {}
        },
    );
    version && info
}

/// A version number of the OpenAPI Specification, such as 3.0.4 or 3.2.0: two or
/// three numbers, the first at least 3.
fn openapi_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    (2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && parts[0].parse::<u32>().is_ok_and(|major| major >= 3)
}

/// Reads the members at the top level of the JSON object at the start of an
/// answer, in order, as far as the answer goes. `member` hears the name of each,
/// with its value when the name is in `values`. The value of any other member is
/// skipped unread, so a member counts even when the read cuts its value. An
/// answer that is no JSON object gives no member.
fn json_members(
    bytes: &[u8],
    values: &[&str],
    member: &mut dyn FnMut(&str, Option<&serde_json::Value>),
) {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    // A cut answer ends in an error, after the members read before the cut.
    let _ = serde::Deserializer::deserialize_map(
        &mut serde_json::Deserializer::from_slice(bytes),
        Members { values, member },
    );
}

/// The visitor of [`json_members`].
struct Members<'a> {
    values: &'a [&'a str],
    member: &'a mut dyn FnMut(&str, Option<&serde_json::Value>),
}

impl<'de> serde::de::Visitor<'de> for Members<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(name) = map.next_key::<String>()? {
            if self.values.contains(&name.as_str()) {
                let value: serde_json::Value = map.next_value()?;
                (self.member)(&name, Some(&value));
            } else {
                (self.member)(&name, None);
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

fn ask(
    client: &Client,
    base: &str,
    file: &ExposedFile,
    budget: Budget,
) -> Result<(u16, FileResult), AuditError> {
    let (status, found) = request(
        client,
        base,
        file.path,
        budget,
        |status| (200..300).contains(&status),
        |bytes, complete, headers| file.kind.matches(bytes, complete, headers),
    )?;
    let result = match (status, found) {
        (429, _) => FileResult::RateLimited {},
        (_, Some(true)) => FileResult::Found {},
        _ => FileResult::NotFound {},
    };
    Ok((status, result))
}

/// A path the user added. Without a signature, a 2xx answer counts when it is
/// not shaped like the answer to the missing page, or when that was no 2xx.
fn ask_own(
    client: &Client,
    base: &str,
    path: &str,
    budget: Budget,
    missing: Option<&Shape>,
) -> Result<(u16, FileResult), AuditError> {
    let (status, shape) = request(
        client,
        base,
        path,
        budget,
        |status| (200..300).contains(&status),
        |bytes, complete, headers| Shape::of(bytes, complete, headers, path),
    )?;
    let shape = shape.map(|shape| Shape { status, ..shape });
    let result = match (status, shape) {
        (429, _) => FileResult::RateLimited {},
        (_, Some(shape)) if missing != Some(&shape) => FileResult::Found {},
        _ => FileResult::NotFound {},
    };
    Ok((status, result))
}

/// One GET of `path` under `base` within the budget: the status and, for a status `read_body`
/// accepts, what `check` makes of the start of the body. `check` is told whether
/// the body ended within the bytes it gets.
fn request<T>(
    client: &Client,
    base: &str,
    path: &str,
    budget: Budget,
    read_body: impl Fn(u16) -> bool,
    check: impl FnOnce(&[u8], bool, &HeaderMap) -> T,
) -> Result<(u16, Option<T>), AuditError> {
    let remaining = budget.remaining().ok_or(AuditError::Timeout)?.min(DEADLINE);
    let address = Url::parse(&format!("{base}{path}")).map_err(|_| AuditError::InvalidUrl)?;
    let response = client
        .get(address)
        .timeout(remaining)
        .header("accept", "*/*")
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    let status = response.status().as_u16();
    if !read_body(status) {
        return Ok((status, None));
    }
    let headers = response.headers().clone();
    let mut bytes = Vec::with_capacity(MAX_READ_BYTES + 1);
    let read = response
        .take(MAX_READ_BYTES as u64 + 1)
        .read_to_end(&mut bytes);
    let checked = read.is_ok().then(|| {
        let complete = bytes.len() <= MAX_READ_BYTES;
        check(
            &bytes[..bytes.len().min(MAX_READ_BYTES)],
            complete,
            &headers,
        )
    });
    // The body can hold secrets of the site. Wiping this copy does not reach the
    // buffers of the HTTP stack, but keeps it out of freed memory here.
    bytes.zeroize();
    read.map_err(|_| AuditError::Timeout)?;
    Ok((status, checked))
}

/// A Content-Type of text/html, which no file on the list is served as except the
/// pages, whose signatures are HTML anyway.
fn html(headers: &HeaderMap) -> bool {
    headers.get_all("content-type").iter().any(|value| {
        value
            .as_bytes()
            .split(|b| *b == b';')
            .next()
            .is_some_and(|media| media.trim_ascii().eq_ignore_ascii_case(b"text/html"))
    })
}

/// The header of an SQLite database file, NUL included.
const SQLITE: &[u8] = b"SQLite format 3\0";

/// The first bytes of a gzip file with deflate in it (RFC 1952 2.3.1).
const GZIP: &[u8] = &[0x1f, 0x8b, 0x08];

/// Whether `bytes` are gzip and what they hold passes `check`. Only the start is
/// decoded, at most [`MAX_READ_BYTES`], and a body cut by the read limit keeps
/// what came before the cut. A page sent with Content-Encoding gzip is gzip too,
/// so the check is on what is inside, never on the gzip header alone.
fn gunzipped(bytes: &[u8], check: impl FnOnce(&[u8]) -> bool) -> bool {
    if !bytes.starts_with(GZIP) {
        return false;
    }
    let mut inner = Vec::with_capacity(MAX_READ_BYTES);
    // An error ends the stream where the body was cut. What was decoded stays.
    let _ = flate2::read::GzDecoder::new(bytes)
        .take(MAX_READ_BYTES as u64)
        .read_to_end(&mut inner);
    let found = check(&inner);
    inner.zeroize();
    found
}

/// A database dump in SQL: a line that starts as mysqldump, mariadb-dump,
/// pg_dump or phpMyAdmin start their dumps, which MariaDB puts after a line of its
/// own, or as the XML of mysqldump does. Without them, as with --compact, a line
/// that makes or fills a table, in capitals as the tools write it or in lower
/// case, never as a sentence would.
fn sql_dump(bytes: &[u8]) -> bool {
    const STARTS: [&[u8]; 9] = [
        b"-- MySQL dump ",
        b"-- MariaDB dump ",
        b"-- PostgreSQL database dump",
        b"-- phpMyAdmin SQL Dump",
        b"<mysqldump ",
        b"CREATE TABLE ",
        b"INSERT INTO ",
        b"create table ",
        b"insert into ",
    ];
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    bytes.split(|b| *b == b'\n').any(|line| {
        let line = line.trim_ascii_start();
        STARTS.iter().any(|start| line.starts_with(start))
    })
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

/// A JSON key: the quoted name, then a colon after any white space. "auth" is not
/// found in "auths".
fn json_key(bytes: &[u8], name: &[u8]) -> bool {
    let quoted = [&b"\""[..], name, &b"\""[..]].concat();
    bytes
        .windows(quoted.len())
        .enumerate()
        .filter(|(_, window)| *window == quoted.as_slice())
        .any(|(at, _)| {
            bytes[at + quoted.len()..]
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                == Some(&b':')
        })
}

/// `start` followed by a digit: a name with its version, such as nginx/1.27.0.
fn version_after(bytes: &[u8], start: &[u8]) -> bool {
    bytes
        .windows(start.len() + 1)
        .any(|window| window.starts_with(start) && window[start.len()].is_ascii_digit())
}

/// The page Symfony shows in debug mode. It starts with a comment that repeats
/// its title, the message and the status, such as `<!-- No route found for "GET
/// https://shop.test/x" (404 Not Found) -->`, then the doctype.
fn symfony_exception(bytes: &[u8]) -> bool {
    let mut lines = bytes
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let (Some(first), Some(second)) = (lines.next(), lines.next()) else {
        return false;
    };
    let Some(message) = first
        .strip_prefix(b"<!-- ")
        .and_then(|line| line.strip_suffix(b" -->"))
    else {
        return false;
    };
    let status = message
        .strip_suffix(b")")
        .and_then(|rest| rest.rsplit(|b| *b == b'(').next())
        .is_some_and(|note| {
            note.len() > 4 && note[..3].iter().all(u8::is_ascii_digit) && note[3] == b' '
        });
    status
        && second.eq_ignore_ascii_case(b"<!DOCTYPE html>")
        && contains(
            bytes,
            &[&b"<title>"[..], message, &b"</title>"[..]].concat(),
        )
}

/// The page phpinfo() writes, whose title ends in "phpinfo()".
fn phpinfo(bytes: &[u8]) -> bool {
    contains(bytes, b"phpinfo()</title>") && contains(bytes, b"PHP Version")
}

/// The UTF-8 text of `bytes` without a BOM, and without the last line when the
/// body went on past them. None for bytes that are not UTF-8.
fn text(bytes: &[u8], complete: bool) -> Option<&str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        // A character cut by the read limit, not text that is not UTF-8.
        Err(error) if !complete && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Some(if complete {
        text
    } else {
        text.rfind('\n').map_or("", |end| &text[..end])
    })
}

/// Lines that are not blank and not a # comment, with their ends trimmed.
fn content_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The source of a PHP file, which starts with its opening tag.
fn php_source(text: &str) -> bool {
    text.trim_start().starts_with("<?php")
}

/// Whether a line, after its indent, starts with `start`.
fn line_starts(text: &str, start: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with(start))
}

/// Whether `text` starts with `shape`, where 0 stands for a digit, A for an
/// uppercase letter, a for a lowercase letter and any other byte for itself.
fn shaped(text: &str, shape: &str) -> bool {
    text.len() >= shape.len()
        && text.bytes().zip(shape.bytes()).all(|(c, s)| match s {
            b'0' => c.is_ascii_digit(),
            b'A' => c.is_ascii_uppercase(),
            b'a' => c.is_ascii_lowercase(),
            _ => c == s,
        })
}

/// NAME=value on every line, as dotenv files are written, where a quoted value
/// may go on over more lines, as a private key does. No standard exists, so this
/// asks for every other line to be an assignment, which a page or a script never is.
fn env_file(text: &str) -> bool {
    if text.trim_start().starts_with('<') {
        return false;
    }
    let mut assignments = 0;
    let mut open_quote = None;
    for line in text.lines() {
        if let Some(quote) = open_quote {
            if line.contains(quote) {
                open_quote = None;
            }
            continue;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((name, value)) = line.split_once('=') else {
            return false;
        };
        let name = name.trim_end();
        let mut chars = name.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return false;
        }
        let value = value.trim_start();
        if let Some(quote) = value
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))
            && !value[1..].contains(quote)
        {
            open_quote = Some(quote);
        }
        assignments += 1;
    }
    assignments > 0
}

/// ref: refs/... (a symref, the usual case) or the object name of a detached
/// HEAD, in SHA-1 or SHA-256.
fn git_head(text: &str) -> bool {
    let line = text.lines().next().unwrap_or_default().trim_end();
    line.starts_with("ref: refs/")
        || (matches!(line.len(), 40 | 64) && line.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A URL with a user name and a password on every line, as git-credential-store
/// writes them: https://user:pass@example.com.
fn git_credentials(text: &str) -> bool {
    let mut entries = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some((scheme, rest)) = line.split_once("://") else {
            return false;
        };
        let scheme_valid = scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        let authority = rest.split('/').next().unwrap_or_default();
        let Some((user_info, host)) = authority.rsplit_once('@') else {
            return false;
        };
        let Some((user, password)) = user_info.split_once(':') else {
            return false;
        };
        if !scheme_valid || user.is_empty() || password.is_empty() || host.is_empty() {
            return false;
        }
        entries += 1;
    }
    entries > 0
}

/// The parameters of a Symfony 2 or 3 application, as its parameters.yml.dist
/// shows: a parameters: section first, with the secret among them.
fn symfony_parameters(text: &str) -> bool {
    content_lines(text).next() == Some("parameters:") && line_starts(text, "secret:")
}

/// The database settings of a Rails application: an environment at the start of
/// a line and an adapter under it, as the generator writes them.
fn rails_database(text: &str) -> bool {
    let environment = text.lines().any(|line| {
        matches!(
            line.trim_end(),
            "production:" | "development:" | "test:" | "default: &default"
        )
    });
    environment && line_starts(text, "adapter:")
}

/// An ini file, as npm writes .npmrc, with a sign-in setting that has a value:
/// _authToken, _auth or _password, alone or for a registry, as in
/// //registry.npmjs.org/:_authToken=. Settings without one are not counted.
fn npmrc(text: &str) -> bool {
    let mut signed_in = false;
    for line in text.lines().map(str::trim) {
        let section = line.starts_with('[') && line.ends_with(']');
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // A key alone sets it to true.
            if line.contains(char::is_whitespace) || line.starts_with('<') {
                return false;
            }
            continue;
        };
        let key = key.trim_end();
        if key.is_empty() {
            return false;
        }
        let name = key.rsplit_once(':').map_or(key, |(_, name)| name);
        signed_in |=
            matches!(name, "_authToken" | "_auth" | "_password") && !value.trim().is_empty();
    }
    signed_in
}

/// The shared credentials file of the AWS tools: an access key and its secret,
/// each with a value.
fn aws_credentials(text: &str) -> bool {
    let has = |name: &str| {
        content_lines(text).any(|line| {
            line.split_once('=')
                .is_some_and(|(key, value)| key.trim() == name && !value.trim().is_empty())
        })
    };
    has("aws_access_key_id") && has("aws_secret_access_key")
}

/// A private key in PEM, OpenSSH or PKCS#8 form: -----BEGIN ... PRIVATE KEY-----.
fn private_key(text: &str) -> bool {
    let first = text
        .trim_start()
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end();
    first.starts_with("-----BEGIN ") && first.ends_with("PRIVATE KEY-----")
}

/// user:hash on every line, with a hash in one of the formats htpasswd writes:
/// bcrypt, Apache MD5, SHA-1, SHA-256 or SHA-512 crypt, or the 13 characters of crypt.
fn htpasswd(text: &str) -> bool {
    let mut entries = 0;
    for line in content_lines(text) {
        let Some((user, hash)) = line.split_once(':') else {
            return false;
        };
        let known = ["$2y$", "$2a$", "$2b$", "$apr1$", "{SHA}", "$5$", "$6$"]
            .iter()
            .any(|prefix| hash.starts_with(prefix))
            || (hash.len() == 13
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/'));
        if user.is_empty() || !known {
            return false;
        }
        entries += 1;
    }
    entries > 0
}

/// One requirement per line, and revlogv1 or store among them, which every
/// Mercurial repository since 0.9 has.
fn hg_requires(text: &str) -> bool {
    let mut base = false;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if !line
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        base |= line == "revlogv1" || line == "store";
    }
    base
}

/// The first line of the error log PHP writes: [15-Dec-2026 09:00:00 UTC] PHP
/// Warning: ..., with the time zone of the server after the time.
fn php_error_log(text: &str) -> bool {
    let first = text.lines().find(|line| !line.trim().is_empty());
    first
        .and_then(|line| line.strip_prefix('['))
        .and_then(|line| line.split_once("] "))
        .is_some_and(|(stamp, message)| {
            shaped(stamp, "00-Aaa-0000 00:00:00 ")
                && stamp.len() > "00-Aaa-0000 00:00:00 ".len()
                && message.starts_with("PHP ")
        })
}

/// The first line of the log Laravel writes through Monolog:
/// [2026-12-15 09:00:00] production.ERROR: ..., or with the date and time of
/// Monolog itself, 2026-12-15T09:00:00.000000+00:00.
fn laravel_log(text: &str) -> bool {
    const LEVELS: [&str; 8] = [
        "DEBUG",
        "INFO",
        "NOTICE",
        "WARNING",
        "ERROR",
        "CRITICAL",
        "ALERT",
        "EMERGENCY",
    ];
    let first = text.lines().find(|line| !line.trim().is_empty());
    first
        .and_then(|line| line.strip_prefix('['))
        .and_then(|line| line.split_once("] "))
        .is_some_and(|(stamp, message)| {
            let dated =
                shaped(stamp, "0000-00-00 00:00:00") || shaped(stamp, "0000-00-00T00:00:00");
            let level = message
                .split_once(": ")
                .and_then(|(head, _)| head.rsplit_once('.'))
                .is_some_and(|(channel, level)| {
                    !channel.is_empty()
                        && channel
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                        && LEVELS.contains(&level)
                });
            dated && level
        })
}

/// A Compose file: a services: section at the start of a line and an image or a
/// build under it.
fn docker_compose(text: &str) -> bool {
    text.lines().any(|line| line.trim_end() == "services:")
        && (line_starts(text, "image:") || line_starts(text, "build:"))
}

impl ExposedFiles {
    /// The list of the origin, then the list of the folder when it was asked.
    pub(crate) fn lists(&self) -> impl Iterator<Item = ListRef<'_>> {
        let folder = match &self.folder {
            Some(Folder::Asked {
                path,
                missing_page,
                answers,
            }) => Some(ListRef {
                base: path.trim_end_matches('/'),
                missing_page,
                answers,
                own: &[],
            }),
            _ => None,
        };
        std::iter::once(self.root()).chain(folder)
    }

    /// The list of the origin, with the paths the user added.
    fn root(&self) -> ListRef<'_> {
        ListRef {
            base: "",
            missing_page: &self.missing_page,
            answers: &self.answers,
            own: self.own_paths.as_deref().unwrap_or_default(),
        }
    }

    /// The origin and the rows of its list, then the folder and the rows of its
    /// list. Each list shows what the missing page showed, a row for each file
    /// found, a row for the other files of each answer, the answer that ended it
    /// and the files not asked. Files are grouped by answer, so a list of many
    /// files stays short to read.
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let mut rows = vec![(
            language.text("exposedFiles.origin").to_owned(),
            self.origin.clone(),
        )];
        let mut lists = self.lists();
        if let Some(root) = lists.next() {
            root.push_rows(language, &mut rows);
        }
        if let Some(folder) = &self.folder {
            let path = ("path", folder.path().to_owned());
            let value = match folder {
                Folder::Asked { .. } => fill(language, "exposedFiles.folderAsked", [path]),
                Folder::OverLimit { .. } => fill(
                    language,
                    "exposedFiles.folderOverLimit",
                    [path, ("count", MAX_FOLDERS.to_string())],
                ),
                Folder::Stopped { .. } => fill(language, "exposedFiles.folderStopped", [path]),
            };
            rows.push((language.text("exposedFiles.folder").to_owned(), value));
        }
        for folder in lists {
            folder.push_rows(language, &mut rows);
        }
        for (probe, paths) in self.page_paths() {
            paths.push_rows(probe, language, &mut rows);
        }
        rows
    }

    /// The paths taken from the page, each with its kind: the folders of its
    /// files, then the maps of its scripts.
    pub(crate) fn page_paths(&self) -> [(PageProbe, &PagePaths); 2] {
        [
            (PageProbe::Listing, &self.listings),
            (PageProbe::SourceMap, &self.source_maps),
        ]
    }

    /// Answers this program can write: a web origin, its list with the paths the
    /// user added, then a folder of one segment. Once the list of the origin
    /// ended, the folder is stopped. A folder asked before in the scan can stop it
    /// as well, so a stopped folder may follow a complete list.
    pub(crate) fn valid(&self) -> bool {
        let root = self.root();
        if !crate::rules::cors::supported_origin(&self.origin)
            || self
                .own_paths
                .as_deref()
                .is_some_and(|own| !own::valid_list(own))
            || !root.valid()
        {
            return false;
        }
        // The origin is asked first for each address, so once its list ended no
        // path taken from a page was asked, now or for an earlier address.
        for (probe, paths) in self.page_paths() {
            if !paths.valid(probe)
                || (root.ended()
                    && paths
                        .answers()
                        .iter()
                        .any(|answer| answer.result != PathResult::Stopped {}))
            {
                return false;
            }
        }
        let Some(folder) = &self.folder else {
            return true;
        };
        valid_folder(folder.path())
            && match folder {
                Folder::Asked { .. } => {
                    !root.ended() && self.lists().nth(1).is_some_and(ListRef::valid)
                }
                Folder::OverLimit { .. } => !root.ended(),
                Folder::Stopped { .. } => true,
            }
    }
}

/// A text with its values filled in.
fn fill<const N: usize>(language: Language, key: &str, values: [(&str, String); N]) -> String {
    crate::text::fill(language.text(key), &values.into_iter().collect())
}

impl PagePaths {
    /// The paths asked, empty when the page was not read.
    pub(crate) fn answers(&self) -> &[PathAnswer] {
        match self {
            Self::PageNotRead {} => &[],
            Self::Asked { paths, .. } => paths,
        }
    }

    /// Whether every path asked answered without what was looked for. True when
    /// none was asked: the files of the page are a sample, like the list of files.
    pub(crate) fn clean(&self) -> bool {
        self.answers()
            .iter()
            .all(|answer| answer.result == PathResult::NotFound {})
    }

    /// How many paths of this kind the page has, a row for each path where what
    /// was looked for was found, a row for the other paths of each answer, the
    /// answers that ended the requests, the paths not asked and whether there are
    /// more.
    fn push_rows(&self, probe: PageProbe, language: Language, rows: &mut Vec<(String, String)>) {
        let texts = probe.texts();
        let label = language.text(texts.label).to_owned();
        let Self::Asked { paths, more } = self else {
            rows.push((label, language.text(texts.not_read).to_owned()));
            return;
        };
        let value = if paths.is_empty() && !more {
            language.text(texts.none).to_owned()
        } else {
            fill(language, texts.asked, [("count", paths.len().to_string())])
        };
        rows.push((label, value));
        let status = |answer: &PathAnswer| {
            answer
                .status
                .map(|status| status.to_string())
                .unwrap_or_default()
        };
        let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
        let mut endings = Vec::new();
        let mut stopped = Vec::new();
        for answer in paths {
            let path = answer.path.as_str();
            match &answer.result {
                PathResult::Found {} => rows.push((
                    path.to_owned(),
                    fill(language, texts.found, [("status", status(answer))]),
                )),
                PathResult::NotFound {} => {
                    let label = fill(language, texts.not_found, [("status", status(answer))]);
                    match groups.iter_mut().find(|(seen, _)| *seen == label) {
                        Some((_, paths)) => paths.push(path),
                        None => groups.push((label, vec![path])),
                    }
                }
                PathResult::RateLimited {} => endings.push((
                    path.to_owned(),
                    fill(
                        language,
                        "exposedFiles.rateLimited",
                        [("status", status(answer))],
                    ),
                )),
                PathResult::Failed { key } => endings.push((
                    path.to_owned(),
                    fill(
                        language,
                        "exposedFiles.failed",
                        [("reason", language.text(key).to_owned())],
                    ),
                )),
                PathResult::Stopped {} => stopped.push(path),
            }
        }
        rows.extend(
            groups
                .into_iter()
                .map(|(label, paths)| (label, paths.join(", "))),
        );
        rows.extend(endings);
        if !stopped.is_empty() {
            rows.push((
                language.text(texts.stopped).to_owned(),
                fill(
                    language,
                    "exposedFiles.pathsStoppedText",
                    [("paths", stopped.join(", "))],
                ),
            ));
        }
        if *more {
            rows.push((
                language.text(texts.more).to_owned(),
                fill(
                    language,
                    texts.more_text,
                    [("count", probe.max().to_string())],
                ),
            ));
        }
    }

    /// Answers this program can write: at most as many paths as the kind asks,
    /// each once. A path asked for an earlier address keeps its answer, so a
    /// stopped path can come before an asked one.
    fn valid(&self, probe: PageProbe) -> bool {
        let paths = self.answers();
        paths.len() <= probe.max()
            && paths.iter().enumerate().all(|(at, answer)| {
                answer.valid(probe) && !paths[..at].iter().any(|seen| seen.path == answer.path)
            })
    }
}

impl PathAnswer {
    fn valid(&self, probe: PageProbe) -> bool {
        probe.valid_path(&self.path)
            && match (&self.result, self.status) {
                (PathResult::Found {}, Some(code)) => (200..300).contains(&code),
                (PathResult::NotFound {}, Some(code)) => (100..=599).contains(&code) && code != 429,
                (PathResult::RateLimited {}, Some(code)) => code == 429,
                (PathResult::Failed { key }, None) => {
                    crate::text::resource_key(key, "error.").is_some()
                }
                (PathResult::Stopped {}, None) => true,
                _ => false,
            }
    }
}

impl ListRef<'_> {
    fn push_rows(self, language: Language, rows: &mut Vec<(String, String)>) {
        let base = self.base;
        let status = |answer: &FileAnswer| answer.status.map(|s| s.to_string()).unwrap_or_default();
        rows.push((
            language.text("exposedFiles.missingPage").to_owned(),
            self.missing_page_text(language),
        ));
        if !self.own.is_empty() {
            rows.push((
                language.text("exposedFiles.own").to_owned(),
                fill(
                    language,
                    "exposedFiles.ownAsked",
                    [("count", self.own.len().to_string())],
                ),
            ));
        }
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        let mut ending = None;
        for answer in self.answers {
            let path = format!("{base}{}", answer.path);
            match &answer.result {
                FileResult::Found {} => {
                    let value = match listed(&answer.path) {
                        Some(file) => fill(
                            language,
                            "exposedFiles.found",
                            [
                                ("what", language.text(file.kind.found_key()).to_owned()),
                                ("status", status(answer)),
                            ],
                        ),
                        None => fill(
                            language,
                            "exposedFiles.ownFound",
                            [("status", status(answer))],
                        ),
                    };
                    rows.push((path, value));
                }
                FileResult::NotFound {} => {
                    // A 2xx answer that is not the file, such as a page shown for
                    // every address, answered, so "not downloadable" would be wrong.
                    let key = if answer.status.is_some_and(|s| (200..300).contains(&s)) {
                        "exposedFiles.answered"
                    } else {
                        "exposedFiles.notFound"
                    };
                    let label = fill(language, key, [("status", status(answer))]);
                    match groups.iter_mut().find(|(seen, _)| *seen == label) {
                        Some((_, paths)) => paths.push(path),
                        None => groups.push((label, vec![path])),
                    }
                }
                FileResult::RateLimited {} => {
                    let value = fill(
                        language,
                        "exposedFiles.rateLimited",
                        [("status", status(answer))],
                    );
                    ending = Some((path, value));
                }
                FileResult::Failed { key } => {
                    let value = fill(
                        language,
                        "exposedFiles.failed",
                        [("reason", language.text(key).to_owned())],
                    );
                    ending = Some((path, value));
                }
            }
        }
        rows.extend(
            groups
                .into_iter()
                .map(|(label, paths)| (label, paths.join(", "))),
        );
        rows.extend(ending);
        if self.answers.len() < self.len() {
            let rate_limited = match self.answers.last() {
                Some(last) => last.result == FileResult::RateLimited {},
                None => self.missing_page.result == PageResult::RateLimited {},
            };
            let key = if rate_limited {
                "exposedFiles.restRateLimited"
            } else {
                "exposedFiles.restFailed"
            };
            let paths: Vec<_> = self
                .paths()
                .skip(self.answers.len())
                .map(|path| format!("{base}{path}"))
                .collect();
            rows.push((
                language.text("exposedFiles.rest").to_owned(),
                fill(language, key, [("paths", paths.join(", "))]),
            ));
        }
    }

    /// What the missing page showed, as the value of its row.
    fn missing_page_text(self, language: Language) -> String {
        let page = self.missing_page;
        let path = ("path", format!("{}{MISSING_PAGE}", self.base));
        let status = (
            "status",
            page.status.map(|s| s.to_string()).unwrap_or_default(),
        );
        match &page.result {
            PageResult::Debug { page } => fill(
                language,
                "exposedFiles.missingPageDebug",
                [path, status, ("what", language.text(page.key()).to_owned())],
            ),
            PageResult::ServerVersion { server } => fill(
                language,
                "exposedFiles.missingPageVersion",
                [
                    path,
                    status,
                    ("server", language.text(server.key()).to_owned()),
                ],
            ),
            PageResult::Other {} if page.status.is_some_and(|s| (200..300).contains(&s)) => {
                fill(language, "exposedFiles.missingPageAnswered", [path, status])
            }
            PageResult::Other {} => fill(language, "exposedFiles.missingPageOther", [path, status]),
            PageResult::RateLimited {} => fill(language, "exposedFiles.rateLimited", [status]),
            PageResult::Failed { key } => fill(
                language,
                "exposedFiles.failed",
                [("reason", language.text(key).to_owned())],
            ),
        }
    }
}

impl FileAnswer {
    fn valid(&self) -> bool {
        match (&self.result, self.status) {
            (FileResult::Failed { key }, None) => {
                crate::text::resource_key(key, "error.").is_some()
            }
            (FileResult::Found {}, Some(code)) => (200..300).contains(&code),
            (FileResult::RateLimited {}, Some(code)) => code == 429,
            (FileResult::NotFound {}, Some(code)) => (100..=599).contains(&code) && code != 429,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests;
