//! What a visitor reaches who types the site's host without https://.
//!
//! One GET of http://<host>/ per host in a scan. Redirects are followed with the
//! audit's limits, but only to the origins the scan may contact: the starting one,
//! https on port 443 of the same host, and the origin of the audited address. Any
//! other target is recorded and not requested, and the body is never read. Saved
//! addresses keep no query, fragment or user name, because those can carry tokens.

use crate::{
    ACCEPT, AuditError, DEADLINE, MAX_REDIRECTS, client_builder, redirect_destination, tls,
    transport_error, validate_headers,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Longest saved address, in bytes.
pub(crate) const MAX_ADDRESS_BYTES: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpEntry {
    /// Every response in order: the address requested and its status.
    pub steps: Vec<HttpStep>,
    pub end: HttpEntryEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpStep {
    pub address: String,
    pub status: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum HttpEntryEnd {
    // Empty braces, not a unit variant: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// The last step is a response whose redirect, if any, was not followed.
    Page {},
    /// The last step redirects to an address the scan does not contact.
    OtherAddress { location: String },
    /// The check stopped with this error key.
    Failed { key: String },
}

/// Checks http://<host>/ for the host of `audited`, an https origin.
pub(crate) fn probe(audited: &Url) -> HttpEntry {
    match start_of(audited) {
        Some(start) => follow(start, audited),
        None => failed(Vec::new(), AuditError::InvalidUrl),
    }
}

/// http://<host>/ on port 80, without the path, query or user name of `audited`.
fn start_of(audited: &Url) -> Option<Url> {
    let mut start = audited.clone();
    start.set_scheme("http").ok()?;
    start.set_port(None).ok()?;
    start.set_path("/");
    Some(shown(&start)).and_then(|text| Url::parse(&text).ok())
}

/// [`probe`] from any starting address, so tests can use a local port.
fn follow(start: Url, audited: &Url) -> HttpEntry {
    let mut https = start.clone();
    let _ = https.set_scheme("https");
    let _ = https.set_port(None);
    let allowed = [&start, &https, audited].map(|url| url.origin().ascii_serialization());
    let mut steps = Vec::new();
    match walk(start, &allowed, &mut steps) {
        Ok(end) => HttpEntry { steps, end },
        Err(error) => failed(steps, error),
    }
}

fn failed(steps: Vec<HttpStep>, error: AuditError) -> HttpEntry {
    HttpEntry {
        steps,
        end: HttpEntryEnd::Failed {
            key: error.key().to_owned(),
        },
    }
}

fn walk(
    mut target: Url,
    allowed: &[String],
    steps: &mut Vec<HttpStep>,
) -> Result<HttpEntryEnd, AuditError> {
    let start = Instant::now();
    let client = client_builder(tls::config()?)
        .build()
        .map_err(transport_error)?;
    let mut previous: Vec<Url> = Vec::new();
    loop {
        let remaining = DEADLINE
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(AuditError::Timeout)?;
        let response = client
            .get(target.clone())
            .timeout(remaining)
            .header("accept", ACCEPT)
            .send()
            .map_err(transport_error)?;
        validate_headers(response.headers())?;
        let status = response.status().as_u16();
        steps.push(HttpStep {
            address: shown(&target),
            status,
        });
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Ok(HttpEntryEnd::Page {});
        }
        let Some(next) = redirect_destination(&target, response.headers())? else {
            return Ok(HttpEntryEnd::Page {});
        };
        if shown(&next).len() > MAX_ADDRESS_BYTES {
            return Err(AuditError::RedirectInvalid);
        }
        if !allowed.contains(&next.origin().ascii_serialization()) {
            return Ok(HttpEntryEnd::OtherAddress {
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
    }
}

/// The address without query, fragment, user name or password.
pub(crate) fn shown(url: &Url) -> String {
    let mut url = url.clone();
    url.set_query(None);
    url.set_fragment(None);
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.into()
}

/// A saved address in the form [`shown`] writes.
pub(crate) fn saved_address(text: &str) -> bool {
    text.len() <= MAX_ADDRESS_BYTES
        && Url::parse(text).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https") && url.host().is_some() && shown(&url) == text
        })
}

impl HttpEntry {
    /// "http://shop.test/ (301) → https://shop.test/ (200)", then how the check ended
    /// when it was not on a page.
    pub(crate) fn display_rows(
        &self,
        language: crate::text::Language,
    ) -> Vec<(&'static str, String)> {
        let mut rows = Vec::new();
        if !self.steps.is_empty() {
            let steps = self
                .steps
                .iter()
                .map(|step| format!("{} ({})", step.address, step.status))
                .collect::<Vec<_>>()
                .join(" → ");
            rows.push(("redirect.steps", steps));
        }
        match &self.end {
            HttpEntryEnd::Page {} => {}
            HttpEntryEnd::OtherAddress { location } => {
                rows.push(("redirect.notFollowed", location.clone()));
            }
            HttpEntryEnd::Failed { key } => {
                rows.push(("redirect.stopped", language.text(key).to_owned()));
            }
        }
        rows
    }

    /// Whether a saved check has the shape a real one has.
    pub(crate) fn valid(&self) -> bool {
        self.steps.len() <= MAX_REDIRECTS + 1
            && self
                .steps
                .iter()
                .all(|step| saved_address(&step.address) && (100..=999).contains(&step.status))
            && match &self.end {
                HttpEntryEnd::Page {} => !self.steps.is_empty(),
                HttpEntryEnd::OtherAddress { location } => {
                    !self.steps.is_empty() && saved_address(location)
                }
                HttpEntryEnd::Failed { key } => crate::text::resource_key(key, "error.").is_some(),
            }
    }
}

#[cfg(test)]
mod tests {
    use super::{HttpEntry, HttpEntryEnd, HttpStep, follow, start_of};
    use reqwest::Url;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    /// Answers each connection with the response `answer` gives for the request path.
    fn server(answer: fn(&str, u16) -> String) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buffer = [0; 4096];
                let read = stream.read(&mut buffer).unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let _ = stream.write_all(answer(&path, port).as_bytes());
            }
        });
        Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap()
    }

    fn redirect(location: &str) -> String {
        format!(
            "HTTP/1.1 301 Moved\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    const PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    fn audited() -> Url {
        Url::parse("https://127.0.0.1:8443/").unwrap()
    }

    #[test]
    fn a_page_end_is_written_bare_and_refuses_extra_fields() {
        let bare = r#"{"kind":"page"}"#;
        assert_eq!(serde_json::to_string(&HttpEntryEnd::Page {}).unwrap(), bare);
        assert_eq!(
            serde_json::from_str::<HttpEntryEnd>(bare).unwrap(),
            HttpEntryEnd::Page {}
        );
        assert!(serde_json::from_str::<HttpEntryEnd>(r#"{"kind":"page","extra":1}"#).is_err());
    }

    #[test]
    fn a_page_without_a_redirect_ends_the_check() {
        let start = server(|_, _| PAGE.to_owned());
        let entry = follow(start.clone(), &audited());
        assert_eq!(
            entry.steps,
            [HttpStep {
                address: start.to_string(),
                status: 200
            }]
        );
        assert_eq!(entry.end, HttpEntryEnd::Page {});
        assert!(entry.valid());
    }

    #[test]
    fn redirects_inside_the_origin_are_followed_and_kept_without_query() {
        let start = server(|path, _| match path {
            "/" => redirect("/en/?session=private-canary#top"),
            _ => PAGE.to_owned(),
        });
        let entry = follow(start.clone(), &audited());
        let addresses: Vec<_> = entry
            .steps
            .iter()
            .map(|step| step.address.as_str())
            .collect();
        assert_eq!(addresses, [start.to_string(), format!("{start}en/")]);
        assert_eq!(entry.end, HttpEntryEnd::Page {});
        assert!(
            !serde_json::to_string(&entry)
                .unwrap()
                .contains("private-canary")
        );
    }

    #[test]
    fn an_address_outside_the_scan_is_recorded_and_not_requested() {
        // Port 9 is the discard port: nothing should ever connect to it here.
        let start = server(|_, _| redirect("https://127.0.0.1:9/login?next=private-canary"));
        let entry = follow(start, &audited());
        assert_eq!(entry.steps.len(), 1);
        assert_eq!(
            entry.end,
            HttpEntryEnd::OtherAddress {
                location: "https://127.0.0.1:9/login".into()
            }
        );
    }

    #[test]
    fn loops_limits_and_closed_ports_end_with_their_error() {
        let looping = server(|path, _| match path {
            "/" => redirect("/a"),
            _ => redirect("/"),
        });
        assert_eq!(
            follow(looping, &audited()).end,
            HttpEntryEnd::Failed {
                key: "error.redirectLoop".into()
            }
        );
        let endless = server(|path, _| redirect(&format!("{path}x")));
        let entry = follow(endless, &audited());
        assert_eq!(entry.steps.len(), 6);
        assert_eq!(
            entry.end,
            HttpEntryEnd::Failed {
                key: "error.redirectLimit".into()
            }
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        let entry = follow(closed, &audited());
        assert!(entry.steps.is_empty());
        assert_eq!(
            entry.end,
            HttpEntryEnd::Failed {
                key: "error.connection".into()
            }
        );
        assert!(entry.valid());
    }

    #[test]
    fn the_check_starts_at_port_80_and_the_root_of_the_host() {
        for (audited, start) in [
            ("https://shop.test/", "http://shop.test/"),
            ("https://shop.test:8443/cart?id=1#top", "http://shop.test/"),
            ("https://user:secret@[::1]:8443/", "http://[::1]/"),
            ("https://192.0.2.1/", "http://192.0.2.1/"),
        ] {
            let found = start_of(&Url::parse(audited).unwrap()).map(String::from);
            assert_eq!(found.as_deref(), Some(start), "{audited}");
        }
    }

    #[test]
    fn saved_checks_with_an_impossible_shape_are_rejected() {
        let step = |address: &str, status| HttpStep {
            address: address.into(),
            status,
        };
        let page = |steps| HttpEntry {
            steps,
            end: HttpEntryEnd::Page {},
        };
        for broken in [
            page(Vec::new()),
            page(vec![step("http://shop.test/?token=1", 200)]),
            page(vec![step("http://user@shop.test/", 200)]),
            page(vec![step("ftp://shop.test/", 200)]),
            page(vec![step("http://shop.test/", 99)]),
            page(vec![step("http://shop.test/", 301); 7]),
            HttpEntry {
                steps: Vec::new(),
                end: HttpEntryEnd::Failed {
                    key: "detail.https".into(),
                },
            },
            HttpEntry {
                steps: Vec::new(),
                end: HttpEntryEnd::OtherAddress {
                    location: "https://other.test/".into(),
                },
            },
        ] {
            assert!(!broken.valid(), "{broken:?}");
        }
        assert!(
            page(vec![
                step("http://shop.test/", 301),
                step("https://shop.test/", 200)
            ])
            .valid()
        );
    }
}
