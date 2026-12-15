//! Paths the user adds to the list of exposed files, one per line of a text file.
//! They have no signature, so one is reported when it answers unlike the page that
//! does not exist, and the user opens it to see what it is.

use super::{FILES, MISSING_PAGE};
use crate::{
    files::{self, ReadError},
    text::Language,
};
use reqwest::Url;
use serde::Serialize;
use std::path::Path;

/// The most paths a user can add. Each is one more request to every origin.
pub const MAX_OWN_PATHS: usize = 100;
/// The longest path, as an address writes it.
pub const MAX_OWN_PATH_BYTES: usize = 256;
/// A file of paths: room for the paths and their comments.
pub const MAX_OWN_PATHS_FILE_BYTES: usize = 256 * 1024;

/// Paths a user added, each written as an address writes it and asked after
/// the fixed list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct OwnPaths(Vec<String>);

/// Why a list of paths cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnPathsError {
    pub key: &'static str,
    /// The one-based line at fault, or the position in a list the window sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// For a repeated path, the line where it first appears.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<usize>,
}

impl From<&'static str> for OwnPathsError {
    fn from(key: &'static str) -> Self {
        Self {
            key,
            line: None,
            first: None,
        }
    }
}

impl OwnPathsError {
    const fn at(line: usize, key: &'static str) -> Self {
        Self {
            key,
            line: Some(line),
            first: None,
        }
    }

    /// The whole message, with the line and the limits filled in.
    pub fn message(&self, language: Language) -> String {
        let mut text = language
            .text(self.key)
            .replace("{max}", &MAX_OWN_PATHS.to_string())
            .replace("{bytes}", &MAX_OWN_PATH_BYTES.to_string());
        if let Some(line) = self.line {
            text = text.replace("{line}", &line.to_string());
        }
        if let Some(first) = self.first {
            text = text.replace("{first}", &first.to_string());
        }
        text
    }
}

impl OwnPaths {
    /// Paths as the window sends them, numbered from one in its messages.
    pub fn new(paths: &[String]) -> Result<Self, OwnPathsError> {
        Self::from_lines(
            paths
                .iter()
                .enumerate()
                .map(|(index, path)| (index + 1, path.as_str())),
        )
    }

    fn from_lines<'a>(
        lines: impl IntoIterator<Item = (usize, &'a str)>,
    ) -> Result<Self, OwnPathsError> {
        let mut paths: Vec<(usize, String)> = Vec::new();
        for (line, input) in lines {
            if paths.len() == MAX_OWN_PATHS {
                return Err(OwnPathsError::at(line, "error.ownPathsCount"));
            }
            let path = written(input).ok_or(OwnPathsError::at(line, "error.ownPathsInvalid"))?;
            if path.len() > MAX_OWN_PATH_BYTES {
                return Err(OwnPathsError::at(line, "error.ownPathsLong"));
            }
            if asked_anyway(&path) {
                return Err(OwnPathsError::at(line, "error.ownPathsListed"));
            }
            if harmful(&path) {
                return Err(OwnPathsError::at(line, "error.ownPathsHarmful"));
            }
            if let Some((first, _)) = paths.iter().find(|(_, seen)| *seen == path) {
                return Err(OwnPathsError {
                    first: Some(*first),
                    ..OwnPathsError::at(line, "error.ownPathsRepeated")
                });
            }
            paths.push((line, path));
        }
        if paths.is_empty() {
            return Err("error.ownPathsEmpty".into());
        }
        Ok(Self(paths.into_iter().map(|(_, path)| path).collect()))
    }

    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Reads one path per line. Blank lines and lines starting with `#` are skipped,
/// as in a list of addresses.
pub fn read_own_paths(path: &Path) -> Result<OwnPaths, OwnPathsError> {
    let mut bytes = Vec::new();
    files::read_limited(path, MAX_OWN_PATHS_FILE_BYTES, &mut bytes).map_err(|error| {
        OwnPathsError::from(match error {
            ReadError::Read => "error.ownPathsRead",
            ReadError::TooLarge => "error.ownPathsSize",
        })
    })?;
    parse_own_paths(&bytes)
}

pub fn parse_own_paths(bytes: &[u8]) -> Result<OwnPaths, OwnPathsError> {
    if bytes.len() > MAX_OWN_PATHS_FILE_BYTES {
        return Err("error.ownPathsSize".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "error.ownPathsText")?;
    OwnPaths::from_lines(files::list_lines(text))
}

/// The path as an address writes it, with spaces and letters outside ASCII
/// encoded. None when it does not start with one `/`, holds `?`, `#`, `\` or a
/// control character, or has a `.` or `..` segment, which would ask somewhere
/// else than written.
fn written(input: &str) -> Option<String> {
    if !input.starts_with('/')
        || input.starts_with("//")
        || input.contains(['?', '#', '\\'])
        || input.chars().any(char::is_control)
        || input.split('/').any(dot_segment)
    {
        return None;
    }
    let path = Url::parse(&format!("https://path.invalid{input}"))
        .ok()?
        .path()
        .to_owned();
    as_written(&path).then_some(path)
}

/// `.` or `..`, also with the dots encoded as `%2e`, which an address reads alike.
fn dot_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
        "." | ".."
    )
}

/// A path an address writes as it is: it starts with one `/` and has no query.
fn as_written(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && Url::parse(&format!("https://path.invalid{path}")).is_ok_and(|url| {
            url.path() == path && url.query().is_none() && url.fragment().is_none()
        })
}

/// The home page, the page that does not exist and the files on the list are
/// asked whether or not the user adds them.
fn asked_anyway(path: &str) -> bool {
    path == "/" || path == MISSING_PAGE || FILES.iter().any(|file| file.path == path)
}

/// A path whose GET changes the server. A heap dump endpoint, such as Spring Boot's
/// /actuator/heapdump, writes the whole memory of the application to a file. The
/// last segment is read as a server reads it: decoded and without `;` parameters.
fn harmful(path: &str) -> bool {
    path.rsplit('/')
        .find(|segment| !segment.is_empty())
        .is_some_and(|last| {
            let decoded = decoded(last);
            let name = decoded
                .split(|byte| *byte == b';')
                .next()
                .unwrap_or_default();
            name.eq_ignore_ascii_case(b"heapdump")
        })
}

/// The bytes of `text` with each `%` and two hex digits decoded.
pub(super) fn decoded(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        // Two hex digits only: from_str_radix would also take a sign.
        let hex = bytes
            .get(index + 1..index + 3)
            .filter(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[index], hex) {
            (b'%', Some(byte)) => {
                decoded.push(byte);
                index += 3;
            }
            (byte, _) => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    decoded
}

/// A list this program can write in a report: 1 to [`MAX_OWN_PATHS`] paths, each
/// as an address writes it, none asked anyway or harmful, none repeated.
pub(crate) fn valid_list(paths: &[String]) -> bool {
    (1..=MAX_OWN_PATHS).contains(&paths.len())
        && paths.iter().enumerate().all(|(index, path)| {
            path.len() <= MAX_OWN_PATH_BYTES
                && as_written(path)
                && !path.split('/').any(dot_segment)
                && !asked_anyway(path)
                && !harmful(path)
                && !paths[..index].contains(path)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(line: usize, key: &'static str) -> Result<Vec<String>, OwnPathsError> {
        Err(OwnPathsError::at(line, key))
    }

    fn parsed(text: &str) -> Result<Vec<String>, OwnPathsError> {
        parse_own_paths(text.as_bytes()).map(|paths| paths.0)
    }

    #[test]
    fn a_file_of_paths_is_read_as_a_list_of_addresses_is() {
        assert_eq!(
            parsed("\u{feff}# backups\r\n\r\n  /backup-2024.zip  \n/old site/ä.tar\n/admin/\n"),
            Ok(vec![
                "/backup-2024.zip".to_owned(),
                "/old%20site/%C3%A4.tar".to_owned(),
                "/admin/".to_owned(),
            ])
        );
        assert_eq!(parsed("# nothing\n\n"), Err("error.ownPathsEmpty".into()));
        assert_eq!(
            parse_own_paths(b"/a\xff\n").map(|p| p.0),
            Err("error.ownPathsText".into())
        );
        let full = vec![b'#'; MAX_OWN_PATHS_FILE_BYTES];
        assert_eq!(
            parse_own_paths(&full).map(|p| p.0),
            Err("error.ownPathsEmpty".into())
        );
        let over = vec![b'#'; MAX_OWN_PATHS_FILE_BYTES + 1];
        assert_eq!(
            parse_own_paths(&over).map(|p| p.0),
            Err("error.ownPathsSize".into())
        );
    }

    #[test]
    fn a_path_is_refused_with_its_line_when_it_would_ask_elsewhere_or_again() {
        let long = format!("/{}", "a".repeat(MAX_OWN_PATH_BYTES));
        // Short as typed, too long once each space is written as %20.
        let encoded_long = format!("/a{}b", " ".repeat(MAX_OWN_PATH_BYTES / 3));
        for (text, expected) in [
            ("backup-2024.zip", at(1, "error.ownPathsInvalid")),
            ("# x\n//cdn.test/a", at(2, "error.ownPathsInvalid")),
            ("/a?x=1", at(1, "error.ownPathsInvalid")),
            ("/a#top", at(1, "error.ownPathsInvalid")),
            ("/a\\b", at(1, "error.ownPathsInvalid")),
            ("/a\tb", at(1, "error.ownPathsInvalid")),
            ("/a/../b", at(1, "error.ownPathsInvalid")),
            ("/a/./b", at(1, "error.ownPathsInvalid")),
            ("/a/%2E%2e/b", at(1, "error.ownPathsInvalid")),
            ("/a/.%2e", at(1, "error.ownPathsInvalid")),
            ("https://shop.test/a", at(1, "error.ownPathsInvalid")),
            (long.as_str(), at(1, "error.ownPathsLong")),
            (encoded_long.as_str(), at(1, "error.ownPathsLong")),
            ("/", at(1, "error.ownPathsListed")),
            ("/ok\n/.env", at(2, "error.ownPathsListed")),
            (
                "/secure-my-website-no-such-page",
                at(1, "error.ownPathsListed"),
            ),
            ("/actuator/heapdump", at(1, "error.ownPathsHarmful")),
            ("/management/HEAPDUMP/", at(1, "error.ownPathsHarmful")),
            ("/actuator/heap%64ump", at(1, "error.ownPathsHarmful")),
            ("/actuator/heapdump;x=1", at(1, "error.ownPathsHarmful")),
        ] {
            assert_eq!(parsed(text), expected, "{text:?}");
        }
        // Written alike once encoded, so the second is the same request.
        assert_eq!(
            parsed("/a b\n/x\n/a%20b"),
            Err(OwnPathsError {
                key: "error.ownPathsRepeated",
                line: Some(3),
                first: Some(1),
            })
        );
        // Nearby names are other paths.
        assert_eq!(
            parsed("/heapdump.hprof\n/.ENV\n/a%2Fb\n/%+1"),
            Ok(vec![
                "/heapdump.hprof".to_owned(),
                "/.ENV".to_owned(),
                "/a%2Fb".to_owned(),
                "/%+1".to_owned(),
            ])
        );
    }

    #[test]
    fn a_list_has_a_limit_named_at_the_first_line_over_it() {
        let lines: Vec<String> = (0..=MAX_OWN_PATHS)
            .map(|index| format!("/p{index}"))
            .collect();
        assert_eq!(
            OwnPaths::new(&lines[..MAX_OWN_PATHS]).map(|p| p.0.len()),
            Ok(MAX_OWN_PATHS)
        );
        assert_eq!(
            parsed(&format!("# list\n{}", lines.join("\n"))),
            at(MAX_OWN_PATHS + 2, "error.ownPathsCount")
        );
        let error = OwnPathsError {
            key: "error.ownPathsRepeated",
            line: Some(3),
            first: Some(1),
        };
        let message = error.message(Language::En);
        assert!(message.contains('3') && message.contains('1'), "{message}");
        assert!(!message.contains('{'), "{message}");
    }

    #[test]
    fn a_saved_list_is_what_the_parser_writes() {
        let saved =
            |paths: &[&str]| valid_list(&paths.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>());
        assert!(saved(&["/backup-2024.zip", "/old%20site/"]));
        for paths in [
            &[][..],
            &["/a b"][..],
            &["/a/../b"][..],
            &["/a/%2e%2e/b"][..],
            &["/a?x"][..],
            &["/.env"][..],
            &["/actuator/heapdump"][..],
            &["/a", "/a"][..],
            &["a"][..],
        ] {
            assert!(!saved(paths), "{paths:?}");
        }
        let many: Vec<String> = (0..=MAX_OWN_PATHS)
            .map(|index| format!("/p{index}"))
            .collect();
        assert!(valid_list(&many[..MAX_OWN_PATHS]));
        assert!(!valid_list(&many));
    }
}
