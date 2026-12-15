//! Requests for files that should never be public, such as /.git/HEAD and /.env.
//! Sent only when the user turns them on for a scan.
//!
//! One GET per file of a fixed list, to the origin the audit ended on, without a
//! token or cookies and without following redirects. At most `MAX_READ_BYTES` of
//! each body are read, compared with what that file looks like, wiped and dropped.
//! The report keeps which files answered with their contents, never the contents.
//! A 429 or a request that failed ends the list for that origin.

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
const BUDGET: Duration = Duration::from_secs(30);

/// The files asked for, in the order they are sent: files with passwords first,
/// so a site that asks to slow down halfway has been asked for those. At the same
/// level of a result, the first one found is the one the result names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExposedFile {
    Env,
    EnvLocal,
    EnvProduction,
    EnvBackup,
    GitHead,
    GitConfig,
    GitCredentials,
    Htpasswd,
    WpConfigBackup,
    WpConfigTilde,
    Npmrc,
    SftpConfig,
    VscodeSftp,
    HgRequires,
    SvnDb,
    ServerStatus,
    ServerInfoPage,
    Phpinfo,
    ActuatorEnv,
    Actuator,
    Elmah,
    DsStore,
}

impl ExposedFile {
    pub const ALL: [Self; 22] = [
        Self::Env,
        Self::EnvLocal,
        Self::EnvProduction,
        Self::EnvBackup,
        Self::GitHead,
        Self::GitConfig,
        Self::GitCredentials,
        Self::Htpasswd,
        Self::WpConfigBackup,
        Self::WpConfigTilde,
        Self::Npmrc,
        Self::SftpConfig,
        Self::VscodeSftp,
        Self::HgRequires,
        Self::SvnDb,
        Self::ServerStatus,
        Self::ServerInfoPage,
        Self::Phpinfo,
        Self::ActuatorEnv,
        Self::Actuator,
        Self::Elmah,
        Self::DsStore,
    ];

    pub const fn path(self) -> &'static str {
        match self {
            Self::Env => "/.env",
            Self::EnvLocal => "/.env.local",
            Self::EnvProduction => "/.env.production",
            Self::EnvBackup => "/.env.bak",
            Self::GitHead => "/.git/HEAD",
            Self::GitConfig => "/.git/config",
            Self::GitCredentials => "/.git-credentials",
            Self::Htpasswd => "/.htpasswd",
            Self::WpConfigBackup => "/wp-config.php.bak",
            Self::WpConfigTilde => "/wp-config.php~",
            Self::Npmrc => "/.npmrc",
            Self::SftpConfig => "/sftp-config.json",
            Self::VscodeSftp => "/.vscode/sftp.json",
            Self::HgRequires => "/.hg/requires",
            Self::SvnDb => "/.svn/wc.db",
            Self::ServerStatus => "/server-status",
            Self::ServerInfoPage => "/server-info",
            Self::Phpinfo => "/phpinfo.php",
            Self::ActuatorEnv => "/actuator/env",
            // The discovery page, never /actuator/heapdump itself: asking for it
            // makes the server write a dump of its whole memory.
            Self::Actuator => "/actuator",
            Self::Elmah => "/elmah.axd",
            Self::DsStore => "/.DS_Store",
        }
    }

    /// The text that says what a found file looks like.
    const fn found_key(self) -> &'static str {
        match self {
            Self::Env | Self::EnvLocal | Self::EnvProduction | Self::EnvBackup => {
                "exposedFiles.foundEnv"
            }
            Self::GitHead => "exposedFiles.foundGitHead",
            Self::GitConfig => "exposedFiles.foundGitConfig",
            Self::GitCredentials => "exposedFiles.foundGitCredentials",
            Self::Htpasswd => "exposedFiles.foundHtpasswd",
            Self::WpConfigBackup | Self::WpConfigTilde => "exposedFiles.foundWpConfig",
            Self::Npmrc => "exposedFiles.foundNpmrc",
            Self::SftpConfig | Self::VscodeSftp => "exposedFiles.foundSftp",
            Self::HgRequires => "exposedFiles.foundHgRequires",
            Self::SvnDb => "exposedFiles.foundSvnDb",
            Self::ServerStatus => "exposedFiles.foundServerStatus",
            Self::ServerInfoPage => "exposedFiles.foundServerInfo",
            Self::Phpinfo => "exposedFiles.foundPhpinfo",
            Self::ActuatorEnv => "exposedFiles.foundActuatorEnv",
            Self::Actuator => "exposedFiles.foundActuator",
            Self::Elmah => "exposedFiles.foundElmah",
            Self::DsStore => "exposedFiles.foundDsStore",
        }
    }

    /// Whether the start of a body is this file. `complete` is false when the body
    /// went on past `bytes`, so its last line may be cut.
    fn matches(self, bytes: &[u8], complete: bool, headers: &HeaderMap) -> bool {
        match self {
            Self::Env | Self::EnvLocal | Self::EnvProduction | Self::EnvBackup => {
                !html(headers) && text(bytes, complete).is_some_and(env_file)
            }
            Self::GitHead => text(bytes, complete).is_some_and(git_head),
            Self::GitConfig => {
                contains(bytes, b"[core]") && contains(bytes, b"repositoryformatversion")
            }
            Self::GitCredentials => {
                !html(headers) && text(bytes, complete).is_some_and(git_credentials)
            }
            Self::Htpasswd => text(bytes, complete).is_some_and(htpasswd),
            Self::WpConfigBackup | Self::WpConfigTilde => {
                !html(headers) && text(bytes, complete).is_some_and(wp_config)
            }
            Self::Npmrc => !html(headers) && text(bytes, complete).is_some_and(npmrc),
            // Keys, not parsed JSON: both files allow // comments.
            Self::SftpConfig => {
                !html(headers)
                    && contains(bytes, b"\"host\"")
                    && contains(bytes, b"\"user\"")
                    && contains(bytes, b"\"remote_path\"")
            }
            Self::VscodeSftp => {
                !html(headers) && contains(bytes, b"\"host\"") && contains(bytes, b"\"remotePath\"")
            }
            Self::HgRequires => text(bytes, complete).is_some_and(hg_requires),
            // The SQLite header string, NUL included, and .svn/wc.db is SQLite.
            Self::SvnDb => bytes.starts_with(b"SQLite format 3\0"),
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
            // The page phpinfo() writes, whose title ends in "phpinfo()".
            Self::Phpinfo => {
                contains(bytes, b"phpinfo()</title>") && contains(bytes, b"PHP Version")
            }
            // The answer of the env endpoint of Spring Boot.
            Self::ActuatorEnv => {
                contains(bytes, b"\"activeProfiles\"") && contains(bytes, b"\"propertySources\"")
            }
            // A discovery page that links a heap dump. One that links only health,
            // as Spring Boot does by default, is not counted.
            Self::Actuator => contains(bytes, b"\"_links\"") && contains(bytes, b"\"heapdump\""),
            // The heading of the ELMAH error log page, in ELMAH 1 and 2.
            Self::Elmah => {
                contains(bytes, b"id=\"PageTitle\"") && contains(bytes, b"Error Log for ")
            }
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
    pub file: ExposedFile,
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
                file: ExposedFile::ALL[0],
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
    for file in ExposedFile::ALL {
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
            file,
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
    file: ExposedFile,
    started: Instant,
) -> Result<(u16, FileResult), AuditError> {
    let remaining = BUDGET
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or(AuditError::Timeout)?
        .min(DEADLINE);
    let address =
        Url::parse(&format!("{origin}{}", file.path())).map_err(|_| AuditError::InvalidUrl)?;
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
        file.matches(start, complete, &headers)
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
/// two status pages, whose signatures are HTML anyway.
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

/// A PHP file that defines DB_PASSWORD, as wp-config.php does. Its source came
/// back as text, so the server did not run it.
fn wp_config(text: &str) -> bool {
    text.trim_start().starts_with("<?php") && text.contains("DB_PASSWORD")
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

impl ExposedFiles {
    /// The origin, one row per file asked, then a row for the files not asked.
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(String, String)> {
        let fill = |key: &str, values: &[(&str, String)]| {
            crate::text::fill(language.text(key), &values.iter().cloned().collect())
        };
        let status = |answer: &FileAnswer| answer.status.map(|s| s.to_string()).unwrap_or_default();
        let mut rows = vec![(
            language.text("exposedFiles.origin").to_owned(),
            self.origin.clone(),
        )];
        for answer in &self.answers {
            let value = match &answer.result {
                FileResult::Found {} => fill(
                    "exposedFiles.found",
                    &[
                        ("what", language.text(answer.file.found_key()).to_owned()),
                        ("status", status(answer)),
                    ],
                ),
                // A 2xx answer that is not the file, such as a page shown for
                // every address, answered, so "not downloadable" would be wrong.
                FileResult::NotFound {}
                    if answer.status.is_some_and(|s| (200..300).contains(&s)) =>
                {
                    fill("exposedFiles.answered", &[("status", status(answer))])
                }
                FileResult::NotFound {} => {
                    fill("exposedFiles.notFound", &[("status", status(answer))])
                }
                FileResult::RateLimited {} => {
                    fill("exposedFiles.rateLimited", &[("status", status(answer))])
                }
                FileResult::Failed { key } => fill(
                    "exposedFiles.failed",
                    &[("reason", language.text(key).to_owned())],
                ),
            };
            rows.push((answer.file.path().to_owned(), value));
        }
        if let Some(last) = self.answers.last()
            && self.answers.len() < ExposedFile::ALL.len()
        {
            let key = match last.result {
                FileResult::RateLimited {} => "exposedFiles.restRateLimited",
                _ => "exposedFiles.restFailed",
            };
            let paths: Vec<_> = ExposedFile::ALL[self.answers.len()..]
                .iter()
                .map(|file| file.path())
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
        let complete = self.answers.len() == ExposedFile::ALL.len();
        crate::rules::cors::supported_origin(&self.origin)
            && !self.answers.is_empty()
            && self
                .answers
                .iter()
                .zip(ExposedFile::ALL)
                .all(|(answer, file)| answer.file == file && answer.valid())
            && self.answers.len() <= ExposedFile::ALL.len()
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
