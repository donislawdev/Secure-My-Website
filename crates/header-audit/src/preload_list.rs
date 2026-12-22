//! Whether browsers have the site on the HSTS preload list, asked at hstspreload.org
//! once per host in a scan. Only when the scan was asked to: the service gets the name
//! of the host.
//!
//! One GET without a token, which follows no redirect. The service has no documented
//! interface, so an answer this does not know counts as no answer, never as "not on the
//! list".
//! https://github.com/chromium/hstspreload.org/blob/main/api/domain_handlers.go

use crate::domain_name::{self, is_saved_name, levels};
use crate::text::Language;
use crate::{AuditError, client_builder, tls, transport_error, validate_headers};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::io::Read;

const SERVICE: &str = "https://hstspreload.org/api/v2/status";
/// Largest answer read. A real one has about 100 bytes.
const MAX_ANSWER_BYTES: usize = 8 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreloadList {
    pub host: String,
    pub end: PreloadListEnd,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum PreloadListEnd {
    Listed {
        /// The name on the list: the host, or a parent domain that covers it.
        domain: String,
        /// The host was added through hstspreload.org, which may remove it when the site
        /// stops meeting the requirements. Known only for the host itself.
        removable: bool,
    },
    // Empty braces, not unit variants: in a tagged enum serde skips the extra
    // fields of a unit variant even with deny_unknown_fields.
    /// On the list until the next change of it.
    Leaving {},
    /// Accepted, and not yet in browsers.
    Pending {},
    NotListed {},
    /// An IP address or a private name, so nothing was asked.
    NotPublic {},
    /// The service did not give an answer. The key says why.
    Failed {
        key: String,
    },
}

/// Asks about the host of `origin`.
pub(crate) fn probe(origin: &Url) -> PreloadList {
    let host = domain_name::host(origin);
    let end = if domain_name::is_public(origin) {
        ask(SERVICE, &host).unwrap_or_else(|error| PreloadListEnd::Failed {
            key: error.key().to_owned(),
        })
    } else {
        PreloadListEnd::NotPublic {}
    };
    PreloadList { host, end }
}

/// Asks `service` about `host`, so tests can use a local port.
fn ask(service: &str, host: &str) -> Result<PreloadListEnd, AuditError> {
    let address =
        Url::parse_with_params(service, [("domain", host)]).map_err(|_| AuditError::InvalidUrl)?;
    let response = client_builder(tls::config()?)
        .build()
        .map_err(transport_error)?
        .get(address)
        .header("accept", "application/json")
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    if response.status().as_u16() != 200 {
        return Err(AuditError::Response);
    }
    let mut body = Vec::new();
    response
        .take(MAX_ANSWER_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| AuditError::Timeout)?;
    if body.len() > MAX_ANSWER_BYTES {
        return Err(AuditError::Response);
    }
    read_answer(&body, host).ok_or(AuditError::Response)
}

/// The parts of an answer used here. Others may come and go.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceAnswer {
    name: String,
    status: String,
    #[serde(default)]
    bulk: bool,
    #[serde(default)]
    preloaded_domain: String,
}

pub(crate) fn read_answer(body: &[u8], host: &str) -> Option<PreloadListEnd> {
    let answer: ServiceAnswer = serde_json::from_slice(body).ok()?;
    if !answer.name.eq_ignore_ascii_case(host) {
        return None;
    }
    match answer.status.as_str() {
        "preloaded" => {
            let domain = answer.preloaded_domain;
            levels(host)
                .contains(&domain)
                .then(|| PreloadListEnd::Listed {
                    removable: answer.bulk && domain == host,
                    domain,
                })
        }
        "pending-removal" | "pending-automated-removal" => Some(PreloadListEnd::Leaving {}),
        "pending" => Some(PreloadListEnd::Pending {}),
        "unknown" | "removed" | "rejected" => Some(PreloadListEnd::NotListed {}),
        _ => None,
    }
}

impl PreloadList {
    pub(crate) fn display_rows(&self, language: Language) -> Vec<(&'static str, String)> {
        let asked = ("preloadList.asked", self.host.clone());
        match &self.end {
            PreloadListEnd::Listed { domain, .. } => {
                vec![asked, ("preloadList.listed", domain.clone())]
            }
            PreloadListEnd::Failed { key } => {
                vec![asked, ("preloadList.result", language.text(key).to_owned())]
            }
            PreloadListEnd::Leaving {}
            | PreloadListEnd::Pending {}
            | PreloadListEnd::NotListed {} => vec![asked],
            PreloadListEnd::NotPublic {} => Vec::new(),
        }
    }

    pub(crate) fn valid(&self) -> bool {
        is_saved_name(&self.host)
            && match &self.end {
                PreloadListEnd::Listed { domain, removable } => {
                    levels(&self.host).contains(domain) && (!removable || *domain == self.host)
                }
                PreloadListEnd::Failed { key } => {
                    !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_graphic())
                }
                PreloadListEnd::Leaving {}
                | PreloadListEnd::Pending {}
                | PreloadListEnd::NotListed {}
                | PreloadListEnd::NotPublic {} => true,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_ANSWER_BYTES, PreloadList, PreloadListEnd, ask, probe, read_answer};
    use crate::AuditError;
    use reqwest::Url;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
    };

    fn read(host: &str, status: &str, bulk: bool, listed: &str) -> Option<PreloadListEnd> {
        let body = format!(
            r#"{{"name":"{host}","status":"{status}","bulk":{bulk},"preloadedDomain":"{listed}","new":[]}}"#
        );
        read_answer(body.as_bytes(), host)
    }

    fn listed(domain: &str, removable: bool) -> Option<PreloadListEnd> {
        Some(PreloadListEnd::Listed {
            domain: domain.into(),
            removable,
        })
    }

    #[test]
    fn each_status_of_the_service_is_read_and_an_unknown_one_is_no_answer() {
        let site = "www.shop.dev";
        for (status, bulk, domain, expected) in [
            (
                "preloaded",
                true,
                "www.shop.dev",
                listed("www.shop.dev", true),
            ),
            (
                "preloaded",
                false,
                "www.shop.dev",
                listed("www.shop.dev", false),
            ),
            // The service tells only about the host whether it may be removed.
            ("preloaded", true, "shop.dev", listed("shop.dev", false)),
            ("preloaded", false, "dev", listed("dev", false)),
            ("preloaded", false, "other.dev", None),
            ("preloaded", false, "", None),
            ("pending", false, "", Some(PreloadListEnd::Pending {})),
            (
                "pending-removal",
                true,
                "",
                Some(PreloadListEnd::Leaving {}),
            ),
            (
                "pending-automated-removal",
                true,
                "",
                Some(PreloadListEnd::Leaving {}),
            ),
            ("unknown", false, "", Some(PreloadListEnd::NotListed {})),
            ("removed", false, "", Some(PreloadListEnd::NotListed {})),
            ("rejected", false, "", Some(PreloadListEnd::NotListed {})),
            ("moved", false, "", None),
        ] {
            let end = read(site, status, bulk, domain);
            assert_eq!(end, expected, "{status} {domain}");
            if let Some(end) = end {
                let host = site.to_owned();
                assert!(PreloadList { host, end }.valid(), "{status} {domain}");
            }
        }
        for body in [
            r#"{"name":"other.dev","status":"unknown"}"#,
            r#"{"status":"unknown"}"#,
            "<!doctype html>",
            "",
        ] {
            assert_eq!(read_answer(body.as_bytes(), site), None, "{body}");
        }
    }

    /// Answers one request with `response` and returns the request.
    fn server(response: String) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/status", listener.local_addr().unwrap());
        let (sent, received) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let _ = sent.send(String::from_utf8_lossy(&request[..read]).into_owned());
            let _ = stream.write_all(response.as_bytes());
        });
        (address, received)
    }

    fn response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nLocation: /other\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn one_request_names_only_the_host_and_anything_but_an_answer_is_a_failure() {
        let body = r#"{"name":"shop.dev","status":"unknown"}"#;
        let (address, request) = server(response("200 OK", body));
        let end = ask(&address, "shop.dev");
        assert_eq!(end, Ok(PreloadListEnd::NotListed {}));
        let request = request.recv().unwrap();
        assert!(
            request.starts_with("GET /status?domain=shop.dev HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(!request.to_ascii_lowercase().contains("authorization"));

        let long = format!("{body}{}", " ".repeat(MAX_ANSWER_BYTES));
        for (status, body) in [
            ("302 Found", body),
            ("500 Internal Server Error", body),
            ("200 OK", "Domain not specified."),
            ("200 OK", &long),
        ] {
            let (address, _request) = server(response(status, body));
            let end = ask(&address, "shop.dev");
            assert_eq!(end, Err(AuditError::Response), "{status}");
        }
    }

    #[test]
    fn a_private_name_is_never_sent_to_the_service() {
        for address in [
            "https://127.0.0.1/",
            "https://shop.test/",
            "https://intranet/",
        ] {
            let found = probe(&Url::parse(address).unwrap());
            assert_eq!(found.end, PreloadListEnd::NotPublic {}, "{address}");
            assert!(found.valid(), "{address}");
        }
    }

    #[test]
    fn a_saved_answer_that_contradicts_itself_is_refused() {
        for (host, end) in [
            ("", PreloadListEnd::NotListed {}),
            ("shop.dev", listed("other.dev", false).unwrap()),
            ("www.shop.dev", listed("shop.dev", true).unwrap()),
            ("shop.dev", PreloadListEnd::Failed { key: String::new() }),
        ] {
            let host = host.to_owned();
            let saved = PreloadList { host, end };
            assert!(!saved.valid(), "{saved:?}");
        }
        let extra = r#"{"host":"shop.dev","end":{"kind":"notListed","more":1}}"#;
        assert!(serde_json::from_str::<PreloadList>(extra).is_err());
    }
}
