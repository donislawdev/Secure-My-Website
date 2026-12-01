//! A search of a site for its sitemaps. Only the site's own origin, or its same-host
//! upgrade from HTTP to HTTPS, is requested, always without a token.

use super::{
    Collector, MAX_SITEMAP_BYTES, MAX_SITEMAP_FILES, PageSource, PagesError, absolute,
    robots::{self, MAX_ROBOTS_BYTES},
    sitemap::{self, Kind, SitemapError},
};
use crate::{AuditError, MAX_REDIRECTS, scan};
use reqwest::{Url, blocking::Client};
use std::{
    collections::{HashSet, VecDeque},
    io::{self, Read},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// The whole search. Each request gets the time that is left.
pub const SEARCH_DEADLINE: Duration = Duration::from_secs(60);

/// Finds the pages of a site from its sitemaps. `input` is the site, or the address of
/// a sitemap. Once `stop` is set, the search ends with `pages.stopped`.
pub fn find_on_site(input: &str, stop: &AtomicBool) -> Result<super::FoundPages, PagesError> {
    let target = crate::parse_target(input).map_err(|error| PagesError::from(error.key()))?;
    let client =
        crate::client_builder(crate::tls::config().map_err(|e| PagesError::from(e.key()))?)
            .build()
            .map_err(|error| PagesError::from(crate::transport_error(error).key()))?;
    search(
        &target,
        &mut Http { client },
        Instant::now() + SEARCH_DEADLINE,
        stop,
    )
}

/// One response, before its body is read.
pub(crate) struct Response {
    pub(crate) status: u16,
    /// The checked destination of a redirect status.
    pub(crate) location: Option<Url>,
    pub(crate) body: Box<dyn Read>,
}

/// Sends one GET. A separate trait so the search can be tested without a network.
pub(crate) trait Fetch {
    fn get(&mut self, url: &Url, timeout: Duration) -> Result<Response, AuditError>;
}

struct Http {
    client: Client,
}

impl Fetch for Http {
    fn get(&mut self, url: &Url, timeout: Duration) -> Result<Response, AuditError> {
        let response = self
            .client
            .get(url.clone())
            .timeout(timeout)
            .header(
                "accept",
                "application/xml,text/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
            )
            .send()
            .map_err(crate::transport_error)?;
        crate::validate_headers(response.headers())?;
        let status = response.status().as_u16();
        let location = if matches!(status, 301 | 302 | 303 | 307 | 308) {
            crate::redirect_destination(url, response.headers())?
        } else {
            None
        };
        Ok(Response {
            status,
            location,
            body: Box::new(response),
        })
    }
}

/// Why one document gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DocumentError {
    Request(AuditError),
    /// Not HTTP 200 after the permitted redirects.
    Status,
    Sitemap(SitemapError),
    Stopped,
}

impl DocumentError {
    const fn key(self) -> &'static str {
        match self {
            Self::Request(error) => error.key(),
            Self::Status => "pages.status",
            Self::Sitemap(error) => error.key(),
            Self::Stopped => "pages.stopped",
        }
    }

    /// The search was stopped, or the site did not answer at all, so searching it
    /// further is pointless.
    const fn ends_search(self) -> bool {
        matches!(
            self,
            Self::Stopped
                | Self::Request(
                    AuditError::Connection
                        | AuditError::Timeout
                        | AuditError::Tls(_)
                        | AuditError::TlsSetup
                )
        )
    }
}

/// A response body that fails once the search is stopped, so a stop does not wait
/// for a long sitemap to end.
struct Stoppable<'a, R> {
    inner: R,
    stop: &'a AtomicBool,
}

impl<R: Read> Read for Stoppable<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Acquire) {
            // Not ErrorKind::Interrupted, which readers retry.
            return Err(io::Error::other("stopped"));
        }
        self.inner.read(buf)
    }
}

pub(crate) fn search(
    target: &Url,
    fetch: &mut dyn Fetch,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<super::FoundPages, PagesError> {
    let mut site = target.clone();
    site.set_path("/");
    site.set_query(None);
    let mut collector = Collector::new(Some(site.clone()));
    let mut queue = VecDeque::new();
    let mut known = HashSet::new();
    let mut source = PageSource::Site {
        origin: site.origin().ascii_serialization(),
    };
    // The first failure, reported when no sitemap could be read at all.
    let mut first_error: Option<DocumentError> = None;
    let mut fallback = false;

    // A path other than "/" may name the sitemap itself.
    if target.path() != "/" {
        known.insert(target.as_str().to_owned());
        let mut children = Vec::new();
        match read_document(fetch, target, deadline, stop, &mut collector, &mut children) {
            Ok(()) => {
                collector.notes.sitemaps_read += 1;
                source = PageSource::Sitemap {
                    address: scan::address(target),
                };
                enqueue(&site, children, &mut queue, &mut known, &mut collector);
            }
            Err(error) if error.ends_search() => return Err(error.key().into()),
            Err(_) => collector.notes.not_sitemap = true,
        }
    }
    if matches!(source, PageSource::Site { .. }) {
        let robots_url = site.join("robots.txt").expect("a fixed relative path");
        let listed = match open(fetch, &robots_url, deadline, stop) {
            Ok(body) => read_robots(Stoppable { inner: body, stop }, &robots_url),
            Err(error) if error.ends_search() => return Err(error.key().into()),
            Err(_) => Vec::new(),
        };
        enqueue(&site, listed, &mut queue, &mut known, &mut collector);
        // Without a sitemap on the site in robots.txt, try the usual location.
        let default = site.join("sitemap.xml").expect("a fixed relative path");
        if queue.is_empty() && known.insert(default.as_str().to_owned()) {
            fallback = true;
            queue.push_back(default);
        }
    }

    while let Some(url) = queue.pop_front() {
        if stop.load(Ordering::Acquire) {
            return Err("pages.stopped".into());
        }
        let out_of_time = Instant::now() >= deadline;
        let attempted = collector.notes.sitemaps_read + collector.notes.sitemaps_failed;
        if out_of_time || collector.limit_reached() || attempted == MAX_SITEMAP_FILES {
            collector.notes.out_of_time |= out_of_time;
            collector.notes.sitemaps_skipped += 1 + queue.len();
            break;
        }
        let mut children = Vec::new();
        match read_document(fetch, &url, deadline, stop, &mut collector, &mut children) {
            Ok(()) => {
                collector.notes.sitemaps_read += 1;
                enqueue(&site, children, &mut queue, &mut known, &mut collector);
            }
            Err(_) if stop.load(Ordering::Acquire) => return Err("pages.stopped".into()),
            Err(error) => {
                collector.notes.sitemaps_failed += 1;
                collector.notes.out_of_time |= error == DocumentError::Request(AuditError::Timeout);
                first_error.get_or_insert(error);
            }
        }
    }
    if stop.load(Ordering::Acquire) {
        return Err("pages.stopped".into());
    }
    if collector.notes.sitemaps_read == 0 {
        // Nothing on the site looked like a sitemap, as opposed to a sitemap that broke.
        let none_found = match first_error {
            None => true,
            Some(DocumentError::Status | DocumentError::Sitemap(SitemapError::NotSitemap)) => {
                fallback
            }
            Some(_) => false,
        };
        let key = match first_error {
            _ if none_found && collector.notes.sitemaps_skipped > 0 => "pages.sitemapOtherHost",
            _ if none_found => "pages.noSitemap",
            Some(error) => error.key(),
            None => "pages.noSitemap",
        };
        return Err(key.into());
    }
    Ok(collector.finish(source))
}

/// Queues the sitemaps a document or robots.txt listed: each on the site, once, and
/// within the document limit. The others are counted as skipped.
fn enqueue<S: AsRef<str>>(
    site: &Url,
    listed: Vec<S>,
    queue: &mut VecDeque<Url>,
    known: &mut HashSet<String>,
    collector: &mut Collector,
) {
    for text in listed {
        let Some(url) = absolute(text.as_ref()) else {
            collector.notes.sitemaps_failed += 1;
            continue;
        };
        if !known.insert(url.as_str().to_owned()) {
            continue;
        }
        if crate::redirect_allowed(site, &url) && known.len() <= MAX_SITEMAP_FILES + 1 {
            queue.push_back(url);
        } else {
            collector.notes.sitemaps_skipped += 1;
        }
    }
}

fn read_robots(body: impl Read, robots_url: &Url) -> Vec<String> {
    let mut bytes = Vec::new();
    if body.take(MAX_ROBOTS_BYTES).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    robots::sitemaps(&text)
        .into_iter()
        // A relative value is resolved against robots.txt, as a browser would.
        .filter_map(|value| robots_url.join(value).ok())
        .map(String::from)
        .collect()
}

/// Reads one sitemap: its pages go to `collector`, the sitemaps it lists to `children`,
/// at most as many as one search may request.
fn read_document(
    fetch: &mut dyn Fetch,
    url: &Url,
    deadline: Instant,
    stop: &AtomicBool,
    collector: &mut Collector,
    children: &mut Vec<String>,
) -> Result<(), DocumentError> {
    let inner = open(fetch, url, deadline, stop)?;
    let mut over = 0;
    let body = Stoppable { inner, stop };
    sitemap::read(body, MAX_SITEMAP_BYTES, &mut |kind, loc| match kind {
        Kind::Pages => collector.offer(loc.and_then(absolute)),
        Kind::Index => match loc {
            Some(loc) if children.len() < MAX_SITEMAP_FILES => children.push(loc.to_owned()),
            Some(_) => over += 1,
            None => collector.notes.sitemaps_failed += 1,
        },
    })
    .map_err(DocumentError::Sitemap)?;
    collector.notes.sitemaps_skipped += over;
    Ok(())
}

/// Requests `url` and follows the redirects a scan would follow, then expects HTTP 200.
fn open(
    fetch: &mut dyn Fetch,
    url: &Url,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<Box<dyn Read>, DocumentError> {
    let mut target = url.clone();
    let mut previous: Vec<Url> = Vec::new();
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(DocumentError::Stopped);
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(DocumentError::Request(AuditError::Timeout))?;
        let response = fetch
            .get(&target, remaining)
            .map_err(DocumentError::Request)?;
        if let Some(next) = response.location {
            if !crate::redirect_allowed(&target, &next) {
                return Err(DocumentError::Status);
            }
            if next == target || previous.contains(&next) {
                return Err(DocumentError::Request(AuditError::RedirectLoop));
            }
            if previous.len() == MAX_REDIRECTS {
                return Err(DocumentError::Request(AuditError::RedirectLimit));
            }
            previous.push(target);
            target = next;
            continue;
        }
        if response.status != 200 {
            return Err(DocumentError::Status);
        }
        return Ok(response.body);
    }
}
