//! A search of a site for its pages, in the links of one page and in the sitemaps of the
//! site. Only the site's own origin, or its same-host upgrade from HTTP to HTTPS, is
//! requested, always without a token.

use super::{
    Collector, FoundPages, MAX_SITEMAP_BYTES, MAX_SITEMAP_FILES, PageSource, PagesError, absolute,
    robots::{self, MAX_ROBOTS_BYTES},
    sample,
    sitemap::{self, Kind, SitemapError},
};
use crate::{
    ACCEPT, AuditError, DEADLINE, MAX_REDIRECTS,
    page::{self, PARSE_BUDGET, PageEnd, links},
    scan,
};
use reqwest::{Url, blocking::Client};
use std::{
    collections::{HashSet, VecDeque},
    io::{self, Cursor, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

/// The whole search. A sitemap can be long, so it gets the time that is left. A page and
/// robots.txt get the time of any other request, so a silent site does not take all of it.
pub const SEARCH_DEADLINE: Duration = Duration::from_secs(60);
/// How often a waiting search looks whether it was stopped.
const LOOK_FOR_STOP: Duration = Duration::from_millis(100);

/// Where to look for the pages of a site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookIn {
    /// The sitemaps of the site, or the one sitemap at the address.
    Sitemaps,
    /// The links of the page at the address too, unless a sitemap is there.
    LinksAndSitemaps,
}

/// Finds the pages of a site. `input` is the address of the site, of one of its pages or
/// of a sitemap. Once `stop` is set, the search ends with `pages.stopped`.
pub fn find_on_site(
    input: &str,
    look_in: LookIn,
    stop: &AtomicBool,
) -> Result<FoundPages, PagesError> {
    let target = crate::parse_target(input).map_err(|error| PagesError::from(error.key()))?;
    let client =
        crate::client_for_many(crate::tls::config().map_err(|e| PagesError::from(e.key()))?)
            .build()
            .map_err(|error| PagesError::from(crate::transport_error(error).key()))?;
    let ended = Arc::new(AtomicBool::new(false));
    let (tell, told) = mpsc::channel();
    let flag = ended.clone();
    thread::spawn(move || {
        let found = search(
            &target,
            look_in,
            &mut Http { client },
            Instant::now() + SEARCH_DEADLINE,
            &flag,
        );
        // Nobody listens any more after a stop.
        let _ = tell.send(found);
    });
    unless_stopped(&told, stop, &ended)
}

/// What a search found, or that it was stopped. A silent site holds a request until its
/// time is up. A stop does not wait for that: it sets `ended`, after which the search sends
/// nothing more.
pub(crate) fn unless_stopped(
    told: &Receiver<Result<FoundPages, PagesError>>,
    stop: &AtomicBool,
    ended: &AtomicBool,
) -> Result<FoundPages, PagesError> {
    loop {
        match told.recv_timeout(LOOK_FOR_STOP) {
            Ok(found) => return found,
            Err(RecvTimeoutError::Timeout) if stop.load(Ordering::Acquire) => {
                ended.store(true, Ordering::Release);
                return Err(DocumentError::Stopped.key().into());
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err("error.worker".into()),
        }
    }
}

/// What a request hopes to get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// A page as a browser asks for it. Some servers answer 404 to anybody else.
    Page,
    Robots,
    Sitemap,
}

/// One response, before its body is read.
pub(crate) struct Response {
    pub(crate) status: u16,
    /// The checked destination of a redirect status.
    pub(crate) location: Option<Url>,
    /// Compressed, which no request asks for.
    pub(crate) encoded: bool,
    pub(crate) body: Box<dyn Read>,
}

/// Sends one GET. A separate trait so the search can be tested without a network.
pub(crate) trait Fetch {
    fn get(&mut self, url: &Url, wanted: Wanted, timeout: Duration)
    -> Result<Response, AuditError>;
}

struct Http {
    client: Client,
}

impl Fetch for Http {
    fn get(
        &mut self,
        url: &Url,
        wanted: Wanted,
        timeout: Duration,
    ) -> Result<Response, AuditError> {
        let accept = match wanted {
            Wanted::Page => ACCEPT,
            Wanted::Robots | Wanted::Sitemap => {
                "application/xml,text/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5"
            }
        };
        let response = self
            .client
            .get(url.clone())
            .timeout(timeout)
            .header("accept", accept)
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
            encoded: crate::encoded(response.headers()),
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
    /// A redirect to another site, which is not followed.
    Elsewhere,
    Sitemap(SitemapError),
    /// A page in a form this program does not read.
    Unreadable,
    Stopped,
}

impl DocumentError {
    /// What a search says when a sitemap was the last hope.
    const fn key(self) -> &'static str {
        match self {
            Self::Request(error) => error.key(),
            Self::Status | Self::Elsewhere | Self::Unreadable => "pages.status",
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
    look_in: LookIn,
    fetch: &mut dyn Fetch,
    deadline: Instant,
    stop: &AtomicBool,
) -> Result<FoundPages, PagesError> {
    let mut site = target.clone();
    site.set_path("/");
    site.set_query(None);
    let search = Search {
        collector: Collector::new(Some(site.clone())),
        site,
        fetch,
        deadline,
        stop,
        queue: VecDeque::new(),
        known: HashSet::new(),
        elsewhere: None,
    };
    search.run(target, look_in)
}

/// What the address a person entered turned out to be.
enum Entered {
    /// A sitemap, or the start of one that broke off. Its pages and the sitemaps it lists
    /// are noted.
    Sitemap,
    /// A page, at this address after redirects. Its links are noted.
    Page(Url),
    /// Nothing that can be read, or nothing was asked.
    Nothing(Option<DocumentError>),
}

struct Opened<'a> {
    /// The address after redirects.
    url: Url,
    encoded: bool,
    body: Stoppable<'a, Box<dyn Read>>,
}

struct Search<'a> {
    /// The home page of the site.
    site: Url,
    fetch: &'a mut dyn Fetch,
    deadline: Instant,
    stop: &'a AtomicBool,
    collector: Collector,
    /// Sitemaps to read.
    queue: VecDeque<Url>,
    /// Every sitemap address seen, so none is read twice.
    known: HashSet<String>,
    /// The first redirect to another site.
    elsewhere: Option<Url>,
}

impl<'a> Search<'a> {
    fn run(mut self, target: &Url, look_in: LookIn) -> Result<FoundPages, PagesError> {
        let entered = self
            .enter(target, look_in)
            .map_err(|error| PagesError::from(error.key()))?;
        let mut guessed = false;
        let mut silent = false;
        if !matches!(entered, Entered::Sitemap) {
            match self.look_for_sitemaps() {
                Ok(usual) => guessed = usual,
                // The links of the page are a result of their own.
                Err(error)
                    if matches!(entered, Entered::Page(_)) && error != DocumentError::Stopped =>
                {
                    silent = true;
                    self.note_silence(error);
                }
                Err(error) => return Err(error.key().into()),
            }
        }
        let before = self.collector.notes.listed;
        let first_error = self.read_sitemaps()?;
        let notes = &mut self.collector.notes;
        // A sitemap that broke off may have given pages too.
        let sitemaps =
            matches!(entered, Entered::Sitemap) || notes.sitemaps_read > 0 || notes.listed > before;
        // Nothing on the site looked like a sitemap, as opposed to a sitemap that broke.
        let none_found = match first_error {
            None => true,
            Some(
                DocumentError::Status
                | DocumentError::Elsewhere
                | DocumentError::Sitemap(SitemapError::NotSitemap),
            ) => guessed,
            Some(_) => false,
        };
        if !sitemaps && let Entered::Nothing(problem) = entered {
            let key = match (problem, first_error) {
                (Some(DocumentError::Elsewhere), _) if look_in == LookIn::LinksAndSitemaps => {
                    return Err(PagesError {
                        address: self.elsewhere.as_ref().map(scan::address),
                        ..PagesError::from("pages.redirectsAway")
                    });
                }
                _ if none_found && notes.sitemaps_skipped > 0 => "pages.sitemapOtherHost",
                _ if none_found && look_in == LookIn::LinksAndSitemaps => "pages.nothingFound",
                (_, Some(error)) if !none_found => error.key(),
                _ => "pages.noSitemap",
            };
            return Err(key.into());
        }
        if !sitemaps && none_found && !silent {
            // The usual address was only a guess, so it is no sitemap that failed.
            notes.sitemaps_failed -= usize::from(guessed && first_error.is_some());
            notes.no_sitemap = notes.sitemaps_skipped == 0;
        }
        let origin = self.site.origin().ascii_serialization();
        let source = match entered {
            Entered::Sitemap => PageSource::Sitemap {
                address: scan::address(target),
            },
            Entered::Page(url) => PageSource::Links {
                address: scan::address(&url),
                sitemaps_of: sitemaps.then_some(origin),
            },
            Entered::Nothing(_) => PageSource::Site { origin },
        };
        Ok(self.collector.finish(source))
    }

    /// Reads what is at the address a person entered: a sitemap, or a page with links.
    fn enter(&mut self, target: &Url, look_in: LookIn) -> Result<Entered, DocumentError> {
        let links = look_in == LookIn::LinksAndSitemaps;
        // A home page is never a sitemap.
        if !links && target.path() == "/" {
            return Ok(Entered::Nothing(None));
        }
        self.known.insert(target.as_str().to_owned());
        let wanted = if links { Wanted::Page } else { Wanted::Sitemap };
        let mut opened = match self.open(target, wanted) {
            Ok(opened) => opened,
            Err(error) if error.ends_search() => return Err(error),
            Err(error) => {
                self.collector.notes.page_unread = links;
                self.collector.notes.not_sitemap = !links;
                return Ok(Entered::Nothing(Some(error)));
            }
        };
        // The start of a page is kept, because it is read a second time for its links.
        let (start, end) = if links {
            page::first_bytes(&mut opened.body)
        } else {
            (Vec::new(), PageEnd::Complete)
        };
        let error = match self.read_sitemap(Cursor::new(&start).chain(&mut opened.body)) {
            Ok(()) => {
                self.collector.notes.sitemaps_read += 1;
                return Ok(Entered::Sitemap);
            }
            Err(error) => error,
        };
        // The start of a sitemap that broke off is worth keeping.
        if self.collector.notes.listed > 0 {
            self.collector.notes.sitemaps_failed += 1;
            return Ok(Entered::Sitemap);
        }
        let page = matches!(error, SitemapError::NotSitemap | SitemapError::Xml);
        if !links || !page {
            self.collector.notes.not_sitemap = true;
            return Ok(Entered::Nothing(Some(DocumentError::Sitemap(error))));
        }
        let end = if opened.encoded {
            PageEnd::Unreadable
        } else {
            self.read_links(&start, end, &opened.url)
        };
        match end {
            PageEnd::Unreadable => {
                self.collector.notes.page_unread = true;
                return Ok(Entered::Nothing(Some(DocumentError::Unreadable)));
            }
            PageEnd::Limit | PageEnd::Interrupted => self.collector.notes.page_in_part = true,
            PageEnd::Complete => {}
        }
        self.collector.notes.no_links = self.collector.notes.links == 0;
        Ok(Entered::Page(opened.url))
    }

    /// Notes the page itself, then the pages of the site it links to.
    fn read_links(&mut self, start: &[u8], end: PageEnd, page: &Url) -> PageEnd {
        let start = &start[..start.len().min(page::MAX_PAGE_BYTES)];
        let deadline = self.deadline.min(Instant::now() + PARSE_BUDGET);
        let mut itself = Some(page);
        let collector = &mut self.collector;
        let end = links::read(start, end, page, deadline, &mut |link| {
            if let Some(page) = itself.take() {
                collector.offer(absolute(page.as_str()));
            }
            collector.notes.links += 1;
            let url = link.url.and_then(|url| absolute(url.as_str()));
            let only_list = url
                .as_ref()
                .is_some_and(|url| link.download || sample::needs_a_choice(url));
            collector.offer_link(url, only_list);
        });
        if let Some(page) = itself
            && end != PageEnd::Unreadable
        {
            self.collector.offer(absolute(page.as_str()));
        }
        end
    }

    /// Queues the sitemaps robots.txt lists. When it lists none on the site, queues the
    /// usual address instead and says so.
    fn look_for_sitemaps(&mut self) -> Result<bool, DocumentError> {
        let robots_url = self.site.join("robots.txt").expect("a fixed relative path");
        let listed = match self.open(&robots_url, Wanted::Robots) {
            Ok(opened) => read_robots(opened.body, &robots_url),
            Err(error) if error.ends_search() => return Err(error),
            Err(_) => Vec::new(),
        };
        self.enqueue(listed);
        let usual = self
            .site
            .join("sitemap.xml")
            .expect("a fixed relative path");
        let guess = self.queue.is_empty() && self.known.insert(usual.as_str().to_owned());
        if guess {
            self.queue.push_back(usual);
        }
        Ok(guess)
    }

    /// The site answered with its page and then no more.
    fn note_silence(&mut self, error: DocumentError) {
        let notes = &mut self.collector.notes;
        if error == DocumentError::Request(AuditError::Timeout) && Instant::now() >= self.deadline {
            notes.out_of_time = true;
        } else {
            notes.site_silent = true;
        }
    }

    /// Reads the queued sitemaps and the ones they list. Returns the first failure, which
    /// matters when no sitemap could be read at all.
    fn read_sitemaps(&mut self) -> Result<Option<DocumentError>, PagesError> {
        let mut first_error = None;
        while let Some(url) = self.queue.pop_front() {
            self.go_on()?;
            let out_of_time = Instant::now() >= self.deadline;
            let limit_reached = self.collector.limit_reached();
            let notes = &mut self.collector.notes;
            let attempted = notes.sitemaps_read + notes.sitemaps_failed;
            if out_of_time || limit_reached || attempted >= MAX_SITEMAP_FILES {
                notes.out_of_time |= out_of_time;
                notes.sitemaps_skipped += 1 + self.queue.len();
                break;
            }
            let read = self.open(&url, Wanted::Sitemap).and_then(|opened| {
                self.read_sitemap(opened.body)
                    .map_err(DocumentError::Sitemap)
            });
            self.go_on()?;
            let notes = &mut self.collector.notes;
            match read {
                Ok(()) => notes.sitemaps_read += 1,
                Err(error) => {
                    notes.sitemaps_failed += 1;
                    notes.out_of_time |= error == DocumentError::Request(AuditError::Timeout);
                    first_error.get_or_insert(error);
                }
            }
        }
        self.go_on()?;
        Ok(first_error)
    }

    fn go_on(&self) -> Result<(), PagesError> {
        if self.stop.load(Ordering::Acquire) {
            Err("pages.stopped".into())
        } else {
            Ok(())
        }
    }

    /// Queues the sitemaps a document or robots.txt listed: each on the site, once, and
    /// within the document limit. The others are counted as skipped.
    fn enqueue(&mut self, listed: Vec<String>) {
        let notes = &mut self.collector.notes;
        for text in listed {
            let Some(url) = absolute(&text) else {
                notes.sitemaps_failed += 1;
                continue;
            };
            if !self.known.insert(url.as_str().to_owned()) {
                continue;
            }
            if crate::redirect_allowed(&self.site, &url)
                && self.known.len() <= MAX_SITEMAP_FILES + 1
            {
                self.queue.push_back(url);
            } else {
                notes.sitemaps_skipped += 1;
            }
        }
    }

    /// Reads one sitemap: its pages are noted and the sitemaps it lists queued, at most as
    /// many as one search may request.
    fn read_sitemap(&mut self, body: impl Read) -> Result<(), SitemapError> {
        let mut children = Vec::new();
        let mut over = 0;
        let collector = &mut self.collector;
        sitemap::read(body, MAX_SITEMAP_BYTES, &mut |kind, loc| match kind {
            Kind::Pages => collector.offer(loc.and_then(absolute)),
            Kind::Index => match loc {
                Some(loc) if children.len() < MAX_SITEMAP_FILES => children.push(loc.to_owned()),
                Some(_) => over += 1,
                None => collector.notes.sitemaps_failed += 1,
            },
        })?;
        self.collector.notes.sitemaps_skipped += over;
        self.enqueue(children);
        Ok(())
    }

    /// Requests `url` and follows the redirects a scan would follow, then expects HTTP 200.
    fn open(&mut self, url: &Url, wanted: Wanted) -> Result<Opened<'a>, DocumentError> {
        let mut target = url.clone();
        let mut previous: Vec<Url> = Vec::new();
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Err(DocumentError::Stopped);
            }
            let remaining = self
                .deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or(DocumentError::Request(AuditError::Timeout))?;
            let time = match wanted {
                Wanted::Page | Wanted::Robots => remaining.min(DEADLINE),
                Wanted::Sitemap => remaining,
            };
            let response = self
                .fetch
                .get(&target, wanted, time)
                .map_err(DocumentError::Request)?;
            if let Some(next) = response.location {
                if !crate::redirect_allowed(&target, &next) {
                    self.elsewhere.get_or_insert(next);
                    return Err(DocumentError::Elsewhere);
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
            return Ok(Opened {
                url: target,
                encoded: response.encoded,
                body: Stoppable {
                    inner: response.body,
                    stop: self.stop,
                },
            });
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
