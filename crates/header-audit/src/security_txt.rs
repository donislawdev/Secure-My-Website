//! The site's security.txt (RFC 9116), read once per host in a scan.
//!
//! One GET of https://<origin>/.well-known/security.txt, without a token.
//! Redirects are followed with the audit's limits, but only inside the origin. Any
//! other target is recorded and not requested (RFC 9116 section 5.2). The file is
//! read within the limits RFC 9116 section 5.4 suggests, and only its fields are
//! kept: the first contacts, the expiry as written, and counts.

use crate::http_entry::{MAX_ADDRESS_BYTES, saved_address, shown};
use crate::text::is_hidden;
use crate::{
    AuditError, DEADLINE, MAX_REDIRECTS, client_builder, redirect_destination, tls,
    transport_error, validate_headers,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{io::Read, time::Instant};

/// Largest file read, 32 KiB.
pub const MAX_FILE_BYTES: usize = 32 * 1024;
const MAX_LINES: usize = 1000;
const MAX_FIELD_BYTES: usize = 2048;
/// Contacts kept from the file.
pub const MAX_CONTACTS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityTxt {
    /// The address requested first.
    pub address: String,
    /// The status of the last response, when there was one.
    pub status: Option<u16>,
    pub end: SecurityTxtEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum SecurityTxtEnd {
    Found {
        file: SecurityFile,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// The last response was not 2xx.
    Missing {},
    /// A 2xx answer that is not UTF-8 text/plain, such as a web page.
    NotText {},
    /// Larger than 32 KiB, more than 1000 lines or a field over 2048 bytes.
    TooLarge {},
    /// A redirect out of the origin, not followed.
    OtherAddress {
        location: String,
    },
    Failed {
        key: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityFile {
    pub bytes: u32,
    pub contacts: Vec<String>,
    pub contact_count: u32,
    /// Contacts that are not a URI, or a web address that is not https.
    pub contacts_insecure: u32,
    /// The first Expires value that is an RFC 3339 date, as written.
    pub expires: Option<String>,
    pub expires_count: u32,
    pub canonical_count: u32,
    /// One Canonical field names the address the file came from.
    pub canonical_matches: bool,
    /// The file has an OpenPGP cleartext signature, which is not verified.
    pub signed: bool,
}

/// Checks the security.txt of `audited`, an https origin.
pub(crate) fn probe(audited: &Url) -> SecurityTxt {
    let mut start = audited.clone();
    start.set_path("/.well-known/security.txt");
    start.set_query(None);
    start.set_fragment(None);
    let _ = start.set_username("");
    let _ = start.set_password(None);
    fetch(start)
}

/// [`probe`] from any address, so tests can use a local port.
fn fetch(start: Url) -> SecurityTxt {
    let address = shown(&start);
    let mut status = None;
    let end = walk(start, &mut status).unwrap_or_else(|error| SecurityTxtEnd::Failed {
        key: error.key().to_owned(),
    });
    SecurityTxt {
        address,
        status,
        end,
    }
}

fn walk(mut target: Url, status: &mut Option<u16>) -> Result<SecurityTxtEnd, AuditError> {
    let started = Instant::now();
    let origin = target.origin();
    let client = client_builder(tls::config()?)
        .build()
        .map_err(transport_error)?;
    let mut previous: Vec<Url> = Vec::new();
    loop {
        let remaining = DEADLINE
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(AuditError::Timeout)?;
        let response = client
            .get(target.clone())
            .timeout(remaining)
            .header("accept", "text/plain")
            .send()
            .map_err(transport_error)?;
        validate_headers(response.headers())?;
        let code = response.status().as_u16();
        *status = Some(code);
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            let Some(next) = redirect_destination(&target, response.headers())? else {
                return Ok(SecurityTxtEnd::Missing {});
            };
            if shown(&next).len() > MAX_ADDRESS_BYTES {
                return Err(AuditError::RedirectInvalid);
            }
            if next.origin() != origin {
                return Ok(SecurityTxtEnd::OtherAddress {
                    location: shown(&next),
                });
            }
            if next == target || previous.contains(&next) {
                return Err(AuditError::RedirectLoop);
            }
            if previous.len() == MAX_REDIRECTS {
                return Err(AuditError::RedirectLimit);
            }
            previous.push(std::mem::replace(&mut target, next));
            continue;
        }
        if !(200..300).contains(&code) {
            return Ok(SecurityTxtEnd::Missing {});
        }
        if !plain_text(response.headers()) {
            return Ok(SecurityTxtEnd::NotText {});
        }
        let mut bytes = Vec::new();
        response
            .take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AuditError::Timeout)?;
        return Ok(read_file(&bytes, &target));
    }
}

/// text/plain with no charset or charset utf-8, and no content encoding.
fn plain_text(headers: &http::HeaderMap) -> bool {
    let encoded = headers.get_all("content-encoding").iter().any(|value| {
        !value
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"identity")
    });
    let Some(value) = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or_default().trim_ascii();
    let charset_ok = parts.all(|parameter| {
        let Some((name, value)) = parameter.split_once('=') else {
            return true;
        };
        !name.trim_ascii().eq_ignore_ascii_case("charset")
            || value
                .trim_ascii()
                .trim_matches('"')
                .eq_ignore_ascii_case("utf-8")
    });
    !encoded && media.eq_ignore_ascii_case("text/plain") && charset_ok
}

pub(crate) fn read_file(bytes: &[u8], retrieved: &Url) -> SecurityTxtEnd {
    if bytes.len() > MAX_FILE_BYTES {
        return SecurityTxtEnd::TooLarge {};
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return SecurityTxtEnd::NotText {};
    };
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    if lines.len() > MAX_LINES || lines.iter().any(|line| line.len() > MAX_FIELD_BYTES) {
        return SecurityTxtEnd::TooLarge {};
    }
    let mut file = SecurityFile {
        bytes: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        ..SecurityFile::default()
    };
    for line in content_lines(&lines, &mut file.signed) {
        let line = line.trim_end_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim_ascii();
        match name.to_ascii_lowercase().as_str() {
            "contact" => {
                file.contact_count = file.contact_count.saturating_add(1);
                if !contact_ok(value) {
                    file.contacts_insecure = file.contacts_insecure.saturating_add(1);
                }
                if file.contacts.len() < MAX_CONTACTS && shown_value(value) {
                    file.contacts.push(value.to_owned());
                }
            }
            "expires" => {
                file.expires_count = file.expires_count.saturating_add(1);
                if file.expires.is_none() && crate::rules::date::parse_rfc3339(value).is_some() {
                    file.expires = Some(value.to_owned());
                }
            }
            "canonical" => {
                file.canonical_count = file.canonical_count.saturating_add(1);
                if Url::parse(value).is_ok_and(|url| url == *retrieved) {
                    file.canonical_matches = true;
                }
            }
            _ => {}
        }
    }
    SecurityTxtEnd::Found { file }
}

/// The lines that carry fields: inside an OpenPGP cleartext signature only the
/// signed text, without dash escaping (RFC 4880 section 7.1).
fn content_lines<'a>(lines: &[&'a str], signed: &mut bool) -> Vec<&'a str> {
    let first = lines.iter().position(|line| !line.trim_ascii().is_empty());
    let Some(first) = first.filter(|&at| lines[at] == "-----BEGIN PGP SIGNED MESSAGE-----") else {
        return lines.to_vec();
    };
    *signed = true;
    lines[first + 1..]
        .iter()
        .skip_while(|line| !line.trim_ascii().is_empty())
        .skip(1)
        .take_while(|line| **line != "-----BEGIN PGP SIGNATURE-----")
        .map(|line| line.strip_prefix("- ").unwrap_or(line))
        .collect()
}

/// A URI, and https when it is a web address (RFC 9116 section 2.5.3).
fn contact_ok(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| url.scheme() != "http")
}

/// Contacts the report can show: bounded, and nothing in them is hidden.
fn shown_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_FIELD_BYTES && !value.chars().any(is_hidden)
}

impl SecurityTxt {
    /// The address and its answer, then the fields of the file.
    pub(crate) fn display_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let fill = |key: &str, values: &[(&str, String)]| {
            crate::text::fill(language.text(key), &values.iter().cloned().collect())
        };
        let address = match self.status {
            Some(status) => fill(
                "securityTxt.addressStatus",
                &[
                    ("address", self.address.clone()),
                    ("status", status.to_string()),
                ],
            ),
            None => self.address.clone(),
        };
        let mut rows = vec![("securityTxt.address", address)];
        let file = match &self.end {
            SecurityTxtEnd::Found { file } => file,
            SecurityTxtEnd::OtherAddress { location } => {
                rows.push(("securityTxt.redirect", location.clone()));
                return rows;
            }
            SecurityTxtEnd::Failed { key } => {
                rows.push(("securityTxt.result", language.text(key).to_owned()));
                return rows;
            }
            SecurityTxtEnd::Missing {} => {
                rows.push((
                    "securityTxt.result",
                    language.text("securityTxt.missing").to_owned(),
                ));
                return rows;
            }
            SecurityTxtEnd::NotText {} => {
                rows.push((
                    "securityTxt.result",
                    language.text("securityTxt.notText").to_owned(),
                ));
                return rows;
            }
            SecurityTxtEnd::TooLarge {} => {
                rows.push((
                    "securityTxt.result",
                    language.text("securityTxt.tooLarge").to_owned(),
                ));
                return rows;
            }
        };
        let contacts = if file.contacts.is_empty() {
            language.text("securityTxt.noContact").to_owned()
        } else {
            let mut shown = file.contacts.join(", ");
            let more = u64::from(file.contact_count).saturating_sub(file.contacts.len() as u64);
            if more > 0 {
                shown.push(' ');
                shown.push_str(&fill("securityTxt.andMore", &[("count", more.to_string())]));
            }
            shown
        };
        rows.push(("securityTxt.contacts", contacts));
        if file.contacts_insecure > 0 {
            rows.push((
                "securityTxt.contactsInsecure",
                file.contacts_insecure.to_string(),
            ));
        }
        let expires = match (&file.expires, file.expires_count) {
            (_, 0) => language.text("securityTxt.expiresMissing").to_owned(),
            (Some(value), 1) => value.clone(),
            (None, 1) => language.text("securityTxt.expiresUnreadable").to_owned(),
            (_, count) => fill("securityTxt.expiresMany", &[("count", count.to_string())]),
        };
        rows.push(("securityTxt.expires", expires));
        if file.canonical_count > 0 {
            let key = if file.canonical_matches {
                "securityTxt.canonicalMatches"
            } else {
                "securityTxt.canonicalOther"
            };
            rows.push(("securityTxt.canonical", language.text(key).to_owned()));
        }
        if file.signed {
            rows.push((
                "securityTxt.signed",
                language.text("securityTxt.signedValue").to_owned(),
            ));
        }
        rows
    }

    pub(crate) fn valid(&self) -> bool {
        let end = match &self.end {
            SecurityTxtEnd::Found { file } => file.valid(),
            SecurityTxtEnd::OtherAddress { location } => saved_address(location),
            SecurityTxtEnd::Failed { key } => {
                !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_graphic())
            }
            SecurityTxtEnd::Missing {}
            | SecurityTxtEnd::NotText {}
            | SecurityTxtEnd::TooLarge {} => true,
        };
        end && saved_address(&self.address)
            && Url::parse(&self.address).is_ok_and(|url| url.scheme() == "https")
    }
}

impl SecurityFile {
    fn valid(&self) -> bool {
        self.bytes as usize <= MAX_FILE_BYTES
            && self.contacts.len() <= MAX_CONTACTS
            && self.contacts.len() as u64 <= u64::from(self.contact_count)
            && self.contacts.iter().all(|contact| shown_value(contact))
            && self.contacts_insecure <= self.contact_count
            && self.expires.as_deref().is_none_or(|expires| {
                crate::rules::date::parse_rfc3339(expires).is_some() && self.expires_count > 0
            })
            && (!self.canonical_matches || self.canonical_count > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_FILE_BYTES, SecurityTxtEnd, fetch, read_file};
    use reqwest::Url;
    use std::io::{Read, Write};

    fn file(text: &str) -> super::SecurityFile {
        let url = Url::parse("https://shop.test/.well-known/security.txt").unwrap();
        match read_file(text.as_bytes(), &url) {
            SecurityTxtEnd::Found { file } => file,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_end_without_fields_is_written_bare_and_refuses_extra_fields() {
        for (end, kind) in [
            (SecurityTxtEnd::Missing {}, "missing"),
            (SecurityTxtEnd::NotText {}, "notText"),
            (SecurityTxtEnd::TooLarge {}, "tooLarge"),
        ] {
            let bare = format!(r#"{{"kind":"{kind}"}}"#);
            assert_eq!(serde_json::to_string(&end).unwrap(), bare);
            assert_eq!(serde_json::from_str::<SecurityTxtEnd>(&bare).unwrap(), end);
            let extra = format!(r#"{{"kind":"{kind}","extra":1}}"#);
            assert!(
                serde_json::from_str::<SecurityTxtEnd>(&extra).is_err(),
                "{extra}"
            );
        }
    }

    #[test]
    fn fields_are_counted_as_rfc_9116_defines_them() {
        let found = file(
            "# Our contact\r\nContact: mailto:security@shop.test\nCONTACT: http://shop.test/contact\ncontact: not a uri\nContact: tel:+1-201-555-0123\nExpires: 2027-01-01T00:00:00z\nExpires: soon\nCanonical: https://other.test/.well-known/security.txt\nCanonical: https://shop.test/.well-known/security.txt\nPolicy: https://shop.test/policy\nno colon here\n",
        );
        assert_eq!(
            (
                found.contact_count,
                found.contacts_insecure,
                found.contacts.len()
            ),
            (4, 2, 4)
        );
        assert_eq!(found.expires.as_deref(), Some("2027-01-01T00:00:00z"));
        assert_eq!(found.expires_count, 2);
        assert_eq!((found.canonical_count, found.canonical_matches), (2, true));
        assert!(!found.signed);
        assert!(found.valid());
    }

    #[test]
    fn a_signed_file_is_read_from_its_signed_text() {
        let found = file(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:a@shop.test\n- Expires: 2027-01-01T00:00:00Z\n-----BEGIN PGP SIGNATURE-----\nContact: mailto:outside@shop.test\n-----END PGP SIGNATURE-----\n",
        );
        assert!(found.signed);
        assert_eq!(found.contacts, ["mailto:a@shop.test"]);
        assert_eq!(found.expires.as_deref(), Some("2027-01-01T00:00:00Z"));
    }

    #[test]
    fn oversized_and_binary_files_are_not_read() {
        let url = Url::parse("https://shop.test/.well-known/security.txt").unwrap();
        let large = vec![b'#'; MAX_FILE_BYTES + 1];
        assert_eq!(read_file(&large, &url), SecurityTxtEnd::TooLarge {});
        let lines = "#\n".repeat(1001);
        assert_eq!(
            read_file(lines.as_bytes(), &url),
            SecurityTxtEnd::TooLarge {}
        );
        let long = format!("Contact: mailto:{}@shop.test\n", "a".repeat(2100));
        assert_eq!(
            read_file(long.as_bytes(), &url),
            SecurityTxtEnd::TooLarge {}
        );
        assert_eq!(
            read_file(&[0xFF, 0xFE, 0x00], &url),
            SecurityTxtEnd::NotText {}
        );
    }

    /// Answers each connection with the response for its request path.
    fn server(answer: fn(&str, u16) -> String) -> Url {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut request = [0; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let _ = stream.write_all(answer(&path, port).as_bytes());
            }
        });
        Url::parse(&format!("http://127.0.0.1:{port}/.well-known/security.txt")).unwrap()
    }

    fn response(status: &str, kind: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn real_answers_end_as_the_design_says() {
        let found = fetch(server(|_, _| {
            response(
                "200 OK",
                "text/plain; charset=utf-8",
                "Contact: mailto:a@b.test\nExpires: 2030-01-01T00:00:00Z\n",
            )
        }));
        assert!(
            matches!(found.end, SecurityTxtEnd::Found { .. }),
            "{found:?}"
        );
        assert_eq!(found.status, Some(200));
        let missing = fetch(server(|_, _| {
            response("404 Not Found", "text/html", "<p>no</p>")
        }));
        assert_eq!(
            (missing.status, missing.end),
            (Some(404), SecurityTxtEnd::Missing {})
        );
        let page = fetch(server(|_, _| {
            response("200 OK", "text/html", "<html></html>")
        }));
        assert_eq!(page.end, SecurityTxtEnd::NotText {});
        let moved = fetch(server(|path, port| {
            if path == "/.well-known/security.txt" {
                format!(
                    "HTTP/1.1 301 Moved\r\nLocation: http://127.0.0.1:{port}/security.txt?x=1\r\nContent-Length: 0\r\n\r\n"
                )
            } else {
                response("200 OK", "text/plain", "Contact: mailto:a@b.test\n")
            }
        }));
        assert!(
            matches!(moved.end, SecurityTxtEnd::Found { .. }),
            "{moved:?}"
        );
        let away = fetch(server(|_, _| {
            "HTTP/1.1 302 Found\r\nLocation: https://other.test/security.txt?token=1\r\nContent-Length: 0\r\n\r\n".to_owned()
        }));
        assert_eq!(
            away.end,
            SecurityTxtEnd::OtherAddress {
                location: "https://other.test/security.txt".into()
            }
        );
    }
}
