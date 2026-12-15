//! Requests for files that should never be public, such as /.git/HEAD and /.env.
//! Sent only when the user turns them on for a scan.
//!
//! One GET per file of a fixed list, to the origin the audit ended on, without a
//! token or cookies and without following redirects. At most `MAX_READ_BYTES` of
//! each body are read, compared with what that file looks like, wiped and dropped.
//! The report keeps which files answered with their contents, never the contents.
//! A 429 or a request that failed ends the list for that origin.
//!
//! [`FILES`] is the one list. A test writes it to resources/exposed-files.json,
//! which the desktop app reads, so the window cannot ask about other paths.

use crate::{
    AuditError, DEADLINE, client_builder, text::Language, tls, transport_error, validate_headers,
};
use reqwest::{Url, blocking::Client, header::HeaderMap};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

/// The most of one body that is read. Every signature sits near the start.
pub const MAX_READ_BYTES: usize = 8 * 1024;

/// The time all the files of one origin may take together. Each request also
/// stops at the deadline of one request.
const BUDGET: Duration = Duration::from_secs(60);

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
        // cPanel writes the PHP error log of a folder into the folder itself.
        file("/error_log", PhpErrorLog),
        file("/wp-content/debug.log", PhpErrorLog),
        file("/storage/logs/laravel.log", LaravelLog),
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
    PhpErrorLog,
    LaravelLog,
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
            Self::PhpErrorLog => "exposedFiles.foundPhpErrorLog",
            Self::LaravelLog => "exposedFiles.foundLaravelLog",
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
            Self::SvnDb => bytes.starts_with(b"SQLite format 3\0"),
            Self::PhpErrorLog => text().is_some_and(php_error_log),
            Self::LaravelLog => text().is_some_and(laravel_log),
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
    /// One answer for each file asked, in list order. Shorter than the list when a
    /// 429 or a failed request ended it.
    pub answers: Vec<FileAnswer>,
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

/// Asks the origin of `target`, the address the audit ended on, for each file.
pub(crate) fn probe(target: &Url) -> ExposedFiles {
    let origin = target.origin().ascii_serialization();
    match tls::config().and_then(|tls| client_builder(tls).build().map_err(transport_error)) {
        Ok(client) => ask_all(&client, &origin),
        Err(error) => ExposedFiles {
            origin,
            answers: vec![FileAnswer {
                path: FILES[0].path.to_owned(),
                status: None,
                result: FileResult::Failed {
                    key: error.key().to_owned(),
                },
            }],
        },
    }
}

/// [`probe`] with any client and origin, so tests can use a local port.
fn ask_all(client: &Client, origin: &str) -> ExposedFiles {
    let started = Instant::now();
    let mut answers = Vec::new();
    for file in FILES {
        let (status, result) = match ask(client, origin, file, started) {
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
            path: file.path.to_owned(),
            status,
            result,
        });
        if ends {
            break;
        }
    }
    ExposedFiles {
        origin: origin.to_owned(),
        answers,
    }
}

fn ask(
    client: &Client,
    origin: &str,
    file: &ExposedFile,
    started: Instant,
) -> Result<(u16, FileResult), AuditError> {
    let remaining = BUDGET
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(AuditError::Timeout)?
        .min(DEADLINE);
    let address =
        Url::parse(&format!("{origin}{}", file.path)).map_err(|_| AuditError::InvalidUrl)?;
    let response = client
        .get(address)
        .timeout(remaining)
        .header("accept", "*/*")
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    let status = response.status().as_u16();
    if status == 429 {
        return Ok((status, FileResult::RateLimited {}));
    }
    if !(200..300).contains(&status) {
        return Ok((status, FileResult::NotFound {}));
    }
    let headers = response.headers().clone();
    let mut bytes = Vec::with_capacity(MAX_READ_BYTES + 1);
    let read = response
        .take(MAX_READ_BYTES as u64 + 1)
        .read_to_end(&mut bytes);
    let found = read.is_ok() && {
        let complete = bytes.len() <= MAX_READ_BYTES;
        let start = &bytes[..bytes.len().min(MAX_READ_BYTES)];
        file.kind.matches(start, complete, &headers)
    };
    // The body can hold secrets of the site. Wiping this copy does not reach the
    // buffers of the HTTP stack, but keeps it out of freed memory here.
    bytes.zeroize();
    read.map_err(|_| AuditError::Timeout)?;
    let result = if found {
        FileResult::Found {}
    } else {
        FileResult::NotFound {}
    };
    Ok((status, result))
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
    /// The origin, a row for each file found, a row for the other files of each
    /// answer, the answer that ended the list, then a row for the files not asked.
    /// Files are grouped by answer, so a list of many files stays short to read.
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let fill = |key: &str, values: &[(&str, String)]| {
            crate::text::fill(language.text(key), &values.iter().cloned().collect())
        };
        let status = |answer: &FileAnswer| answer.status.map(|s| s.to_string()).unwrap_or_default();
        let mut rows = vec![(
            language.text("exposedFiles.origin").to_owned(),
            self.origin.clone(),
        )];
        let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
        let mut ending = None;
        for answer in &self.answers {
            match &answer.result {
                FileResult::Found {} => {
                    let what = listed(&answer.path)
                        .map(|file| language.text(file.kind.found_key()).to_owned())
                        .unwrap_or_default();
                    rows.push((
                        answer.path.clone(),
                        fill(
                            "exposedFiles.found",
                            &[("what", what), ("status", status(answer))],
                        ),
                    ));
                }
                FileResult::NotFound {} => {
                    // A 2xx answer that is not the file, such as a page shown for
                    // every address, answered, so "not downloadable" would be wrong.
                    let key = if answer.status.is_some_and(|s| (200..300).contains(&s)) {
                        "exposedFiles.answered"
                    } else {
                        "exposedFiles.notFound"
                    };
                    let label = fill(key, &[("status", status(answer))]);
                    match groups.iter_mut().find(|(seen, _)| *seen == label) {
                        Some((_, paths)) => paths.push(&answer.path),
                        None => groups.push((label, vec![&answer.path])),
                    }
                }
                FileResult::RateLimited {} => {
                    ending = Some((
                        answer.path.clone(),
                        fill("exposedFiles.rateLimited", &[("status", status(answer))]),
                    ));
                }
                FileResult::Failed { key } => {
                    ending = Some((
                        answer.path.clone(),
                        fill(
                            "exposedFiles.failed",
                            &[("reason", language.text(key).to_owned())],
                        ),
                    ));
                }
            }
        }
        rows.extend(
            groups
                .into_iter()
                .map(|(label, paths)| (label, paths.join(", "))),
        );
        rows.extend(ending);
        if let Some(last) = self.answers.last()
            && self.answers.len() < FILES.len()
        {
            let key = match last.result {
                FileResult::RateLimited {} => "exposedFiles.restRateLimited",
                _ => "exposedFiles.restFailed",
            };
            let paths: Vec<_> = FILES[self.answers.len()..]
                .iter()
                .map(|file| file.path)
                .collect();
            rows.push((
                language.text("exposedFiles.rest").to_owned(),
                fill(key, &[("paths", paths.join(", "))]),
            ));
        }
        rows
    }

    /// Answers this program can write: a web origin, the files in list order from
    /// the first, and nothing after a 429 or a failed request.
    pub(crate) fn valid(&self) -> bool {
        let complete = self.answers.len() == FILES.len();
        crate::rules::cors::supported_origin(&self.origin)
            && !self.answers.is_empty()
            && self.answers.len() <= FILES.len()
            && self
                .answers
                .iter()
                .zip(FILES)
                .all(|(answer, file)| answer.path == file.path && answer.valid())
            && self.answers[..self.answers.len() - 1]
                .iter()
                .all(|answer| !answer.result.ends())
            && (complete || self.answers.last().is_some_and(|last| last.result.ends()))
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
