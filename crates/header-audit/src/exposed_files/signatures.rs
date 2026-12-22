//! What each kind of file looks like, so a page a site shows for every address is
//! not taken for a file.

use super::{
    body::{
        contains, content_lines, gunzipped, html, json_key, json_members, line_starts, shaped, text,
    },
    kinds::FileKind,
};
use reqwest::header::HeaderMap;

impl FileKind {
    /// Whether the start of a body is a file of this kind. `complete` is false
    /// when the body went on past `bytes`, so its last line may be cut.
    pub(crate) fn matches(self, bytes: &[u8], complete: bool, headers: &HeaderMap) -> bool {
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
            Self::JoomlaConfig => plain() && text().is_some_and(joomla_config),
            Self::DrupalSettings => plain() && text().is_some_and(drupal_settings),
            Self::MediaWikiSettings => {
                plain() && text().is_some_and(|t| php_source(t) && line_starts(t, "$wgDBpassword"))
            }
            Self::MagentoLocalXml => plain() && magento_local_xml(bytes),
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
            Self::ZipArchive => zip_archive(bytes),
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
            Self::ServerStatus => server_status(bytes),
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

/// The header of an SQLite database file, NUL included.
const SQLITE: &[u8] = b"SQLite format 3\0";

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

/// The page phpinfo() writes, whose title ends in "phpinfo()".
fn phpinfo(bytes: &[u8]) -> bool {
    contains(bytes, b"phpinfo()</title>") && contains(bytes, b"PHP Version")
}

/// The source of a PHP file, which starts with its opening tag.
fn php_source(text: &str) -> bool {
    text.trim_start().starts_with("<?php")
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

fn joomla_config(text: &str) -> bool {
    php_source(text) && text.contains("class JConfig") && text.contains("public $password")
}

/// A line of its own, not the example in a comment of default.settings.php.
fn drupal_settings(text: &str) -> bool {
    php_source(text) && line_starts(text, "$databases['default']['default']")
}

/// Filled in, not the template that ships with Magento.
fn magento_local_xml(bytes: &[u8]) -> bool {
    contains(bytes, b"<default_setup>")
        && contains(bytes, b"<crypt>")
        && !contains(bytes, b"{{db_pass}}")
}

/// The page mod_status writes.
fn server_status(bytes: &[u8]) -> bool {
    contains(bytes, b"<title>Apache Status</title>")
        || contains(bytes, b"<h1>Apache Server Status for")
}

/// The signature of a local file header, after the marker a split archive starts with
/// (PKWARE APPNOTE 4.3.7 and 8.5.3). An archive with no file starts with the end of the
/// directory instead.
fn zip_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x07\x08PK\x03\x04")
}

/// A Compose file: a services: section at the start of a line and an image or a
/// build under it.
fn docker_compose(text: &str) -> bool {
    text.lines().any(|line| line.trim_end() == "services:")
        && (line_starts(text, "image:") || line_starts(text, "build:"))
}
