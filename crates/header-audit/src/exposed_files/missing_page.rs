//! The answer to an address no site has: a debug page, the default error page of a
//! server with its version, or any other answer.

use super::body::{contains, version_after};
use serde::{Deserialize, Serialize};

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
    pub(super) const fn ends(&self) -> bool {
        matches!(self, Self::RateLimited {} | Self::Failed { .. })
    }
}

impl MissingPage {
    pub(super) fn valid(&self) -> bool {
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

/// What the start of the error page is. A debug page wins over a version, since
/// a server in front of a debug page can sign it too.
pub(super) fn recognize(bytes: &[u8]) -> PageResult {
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
