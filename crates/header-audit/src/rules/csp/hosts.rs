//! A projection of CSP host-source syntax, not URL matching or DNS validation.

use serde::{Deserialize, Serialize};

pub(super) const MAX_HOST_SOURCES: usize = 64;
pub(super) const MAX_HOST_BYTES: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostSource {
    pub source: String,
    pub path_omitted: bool,
}

impl HostSource {
    pub(super) fn valid(&self) -> bool {
        self.source == self.source.to_ascii_lowercase()
            && (project(&self.source) == Some((self.source.as_str(), false))
                || (self.source == "*" && self.path_omitted))
    }

    pub(super) fn display(&self, language: crate::text::Language) -> String {
        if self.path_omitted {
            language
                .text("csp.hostPathOmitted")
                .replace("{source}", &self.source)
        } else {
            self.source.clone()
        }
    }
}

/// Keep the spelling of ports and trailing dots. A URL parser would resolve or
/// normalize information that is significant to this declaration inventory.
pub(super) fn project(token: &str) -> Option<(&str, bool)> {
    let authority = if let Some((scheme, rest)) = token
        .split_once("://")
        .filter(|(scheme, _)| !scheme.contains('/'))
    {
        if !scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return None;
        }
        rest
    } else {
        token
    };
    let (authority, path) = authority
        .split_once('/')
        .map_or((authority, None), |(a, p)| (a, Some(p)));
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port != "*" && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit())) {
            return None;
        }
        host
    } else {
        authority
    };
    if host != "*" {
        let host = host.strip_prefix("*.").unwrap_or(host);
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.is_empty()
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
    }
    if token == "*" || path.is_some_and(|p| !valid_path(p)) {
        return None;
    }
    let length = token.len() - path.map_or(0, |p| p.len() + 1);
    Some((&token[..length], path.is_some()))
}

fn valid_path(path: &str) -> bool {
    // RFC 3986 path-absolute: an optional nonempty first segment, followed by
    // pchar segments. CSP excludes literal comma and semicolon delimiters.
    if path.starts_with('/') {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !b.is_ascii_alphanumeric()
            && !matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            )
        {
            return false;
        }
    }
    true
}

#[derive(Default)]
pub(super) struct HostBudget {
    count: usize,
    bytes: usize,
}

impl HostBudget {
    pub(super) fn accept(&mut self, source: &str) -> bool {
        self.count += 1;
        self.bytes += source.len();
        self.count <= MAX_HOST_SOURCES && self.bytes <= MAX_HOST_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_host_projection_obeys_grammar_without_url_normalization_or_secret_retention() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/csp-host-sources.json"
        ))
        .unwrap();
        for case in cases.as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            let result = project(input)
                .map(|(source, path_omitted)| (source.to_ascii_lowercase(), path_omitted));
            let expected = case["source"]
                .as_str()
                .map(|source| (source.to_owned(), case["pathOmitted"].as_bool().unwrap()));
            assert_eq!(result, expected, "{input}");
        }
    }
}
