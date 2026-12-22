//! The files asked for: where each one is and what it is.
//!
//! [`FILES`] is the one list. A test writes it to resources/exposed-files.json,
//! which the desktop app reads.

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
}
