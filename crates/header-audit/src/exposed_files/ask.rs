//! The requests: one GET for each path, within a time limit for the whole list.

use super::{
    MAX_READ_BYTES, MISSING_PAGE,
    answers::{FileAnswer, FileResult, List},
    kinds::{ExposedFile, FILES},
    missing_page::{MissingPage, PageResult, recognize},
    own,
    pace::{PATIENCE, ask_each},
    page_paths::{PageProbe, PathAnswer, PathResult},
};
use crate::{AuditError, DEADLINE, client_for_many, tls, transport_error, validate_headers};
use reqwest::{Url, blocking::Client, header::HeaderMap};
use std::{
    io::Read,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

/// The time all the files of one origin, or of one folder, may take together:
/// about a second for each path on the list. Each request also stops at the
/// deadline of one request.
pub(super) const BUDGET: Duration = Duration::from_secs(80);

/// The time each path the user added adds to the budget of the origin.
pub(super) const PER_OWN_PATH: Duration = Duration::from_secs(1);

/// The time the paths of one kind taken from one page may take together: about
/// a second each.
const PAGE_PATHS_BUDGET: Duration = Duration::from_secs(5);

/// Asks `base`, an origin such as https://shop.test or a folder of it such as
/// https://shop.test/app, for the missing page, then for each file, then for
/// each path in `own`, and calls `sent` after each answer.
pub(crate) fn ask_list(base: &str, own: &[String], sent: &mut dyn FnMut()) -> List {
    match tls::config().and_then(|tls| client_for_many(tls).build().map_err(transport_error)) {
        Ok(client) => ask_all(&client, base, own, PATIENCE, sent),
        Err(error) => List {
            missing_page: MissingPage {
                status: None,
                result: PageResult::Failed {
                    key: error.key().to_owned(),
                },
            },
            answers: Vec::new(),
        },
    }
}

/// [`ask_list`] with any client and patience, so tests can use a local port.
pub(super) fn ask_all(
    client: &Client,
    base: &str,
    own: &[String],
    patience: Duration,
    sent: &mut dyn FnMut(),
) -> List {
    let budget = Budget::for_list(own.len());
    let (missing_page, missing_shape) = ask_missing_page(client, base, budget);
    sent();
    let files = FILES.iter().map(|file| (file.path, Some(file)));
    let own = own.iter().map(|path| (path.as_str(), None));
    let paths: Vec<_> = files
        .chain(own)
        .take_while(|_| !missing_page.result.ends())
        .collect();
    let answer = |at: usize| {
        let (path, file) = paths[at];
        let asked = match file {
            Some(file) => ask(client, base, file, budget),
            None => ask_own(client, base, path, budget, missing_shape.as_ref()),
        };
        let (status, result) = match asked {
            Ok((status, result)) => (Some(status), result),
            Err(error) => (
                None,
                FileResult::Failed {
                    key: error.key().to_owned(),
                },
            ),
        };
        FileAnswer {
            path: path.to_owned(),
            status,
            result,
        }
    };
    let ends = |answer: &FileAnswer| answer.result.ends();
    List {
        missing_page,
        answers: ask_each(paths.len(), patience, answer, ends, sent),
    }
}

/// The error page: a debug page, a server named with its version, or neither.
/// The start of the body is read whatever the status, since a debug page is
/// usually a 404. For a 2xx answer, also what it looked like, so a path the user
/// added that answers alike is not taken for a file.
fn ask_missing_page(client: &Client, base: &str, budget: Budget) -> (MissingPage, Option<Shape>) {
    match request(
        client,
        base,
        MISSING_PAGE,
        budget,
        |status| status != 429,
        |bytes, complete, headers| {
            (
                recognize(bytes),
                Shape::of(bytes, complete, headers, MISSING_PAGE),
            )
        },
    ) {
        Ok((429, _)) => (
            MissingPage {
                status: Some(429),
                result: PageResult::RateLimited {},
            },
            None,
        ),
        Ok((status, checked)) => {
            let (result, shape) = checked.unzip();
            (
                MissingPage {
                    status: Some(status),
                    result: result.unwrap_or(PageResult::Other {}),
                },
                shape
                    .filter(|_| (200..300).contains(&status))
                    .map(|shape| Shape { status, ..shape }),
            )
        }
        Err(error) => (
            MissingPage {
                status: None,
                result: PageResult::Failed {
                    key: error.key().to_owned(),
                },
            },
            None,
        ),
    }
}

/// When the requests of one list must end.
#[derive(Clone, Copy)]
pub(super) struct Budget {
    started: Instant,
    pub(super) total: Duration,
}

impl Budget {
    /// [`BUDGET`], and [`PER_OWN_PATH`] more for each path the user added.
    pub(super) fn for_list(own: usize) -> Self {
        let own = u32::try_from(own).unwrap_or(u32::MAX);
        Self::new(BUDGET.saturating_add(PER_OWN_PATH.saturating_mul(own)))
    }

    fn new(total: Duration) -> Self {
        Self {
            started: Instant::now(),
            total,
        }
    }

    /// The time left, or None once it is spent.
    fn remaining(self) -> Option<Duration> {
        self.total
            .checked_sub(self.started.elapsed())
            .filter(|left| !left.is_zero())
    }
}

/// What a 2xx answer looked like, as tools that guess paths compare answers: by
/// status, type and size, not by content, which a nonce changes on every visit.
/// The asked path is taken out of the body first, since a page shown for every
/// address often writes the address it was asked for. Kept in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    status: u16,
    content_type: Vec<u8>,
    /// The size of the body without the asked path. None when it is longer than
    /// [`MAX_READ_BYTES`], where the part not read could differ.
    pub(super) size: Option<usize>,
}

impl Shape {
    /// The shape of a body read for `path`. The status is filled in by the caller.
    pub(super) fn of(bytes: &[u8], complete: bool, headers: &HeaderMap, path: &str) -> Self {
        let content_type = headers
            .get_all("content-type")
            .iter()
            .flat_map(|value| value.as_bytes().iter().chain(b"\n"))
            .map(u8::to_ascii_lowercase)
            .collect();
        // Saturating, since a decoded path can sit inside the encoded one, as /% in /%25.
        let size = complete.then(|| {
            let decoded = own::decoded(path);
            let mut size = bytes
                .len()
                .saturating_sub(occurrences(bytes, path.as_bytes()) * path.len());
            if decoded != path.as_bytes() {
                size = size.saturating_sub(occurrences(bytes, &decoded) * decoded.len());
            }
            size
        });
        Self {
            status: 0,
            content_type,
            size,
        }
    }
}

/// How many times `needle` appears in `bytes` without overlapping.
pub(super) fn occurrences(bytes: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut rest = bytes;
    while let Some(at) = rest
        .windows(needle.len())
        .position(|window| window == needle)
    {
        count += 1;
        rest = &rest[at + needle.len()..];
    }
    count
}

/// Asks each path of one kind taken from a page under `origin`, such as
/// https://shop.test, within [`PAGE_PATHS_BUDGET`]: each folder whether it shows a list of
/// its files, each source map whether it can be downloaded. After a 429 or a failed
/// request the rest are not asked. `sent` is called after each request.
pub(crate) fn ask_page_paths(
    probe: PageProbe,
    origin: &str,
    paths: &[String],
    sent: &mut dyn FnMut(),
) -> Vec<PathAnswer> {
    match tls::config().and_then(|tls| client_for_many(tls).build().map_err(transport_error)) {
        Ok(client) => ask_paths(&client, probe, origin, paths, PATIENCE, sent),
        Err(error) => {
            let failed = PathResult::Failed {
                key: error.key().to_owned(),
            };
            with_the_rest(paths, vec![(None, failed)])
        }
    }
}

/// [`ask_page_paths`] with any client and patience, so tests can use a local port.
pub(super) fn ask_paths(
    client: &Client,
    probe: PageProbe,
    origin: &str,
    paths: &[String],
    patience: Duration,
    sent: &mut dyn FnMut(),
) -> Vec<PathAnswer> {
    let budget = Budget::new(PAGE_PATHS_BUDGET);
    let answers = ask_each(
        paths.len(),
        patience,
        |at| ask_path(client, probe, origin, &paths[at], budget),
        |(_, result)| result.ends(),
        sent,
    );
    with_the_rest(paths, answers)
}

/// An answer for each path: the ones that came, then the paths that were not asked.
fn with_the_rest(paths: &[String], answers: Vec<(Option<u16>, PathResult)>) -> Vec<PathAnswer> {
    let not_asked = std::iter::repeat((None, PathResult::Stopped {}));
    let answers = answers.into_iter().chain(not_asked);
    let answer = |(path, (status, result)): (&String, _)| PathAnswer {
        path: path.clone(),
        status,
        result,
    };
    paths.iter().zip(answers).map(answer).collect()
}

fn ask_path(
    client: &Client,
    probe: PageProbe,
    origin: &str,
    path: &str,
    budget: Budget,
) -> (Option<u16>, PathResult) {
    match request(
        client,
        origin,
        path,
        budget,
        |status| (200..300).contains(&status),
        |bytes, _, headers| probe.found(bytes, headers),
    ) {
        Ok((429, _)) => (Some(429), PathResult::RateLimited {}),
        Ok((status, Some(true))) => (Some(status), PathResult::Found {}),
        Ok((status, _)) => (Some(status), PathResult::NotFound {}),
        Err(error) => (
            None,
            PathResult::Failed {
                key: error.key().to_owned(),
            },
        ),
    }
}

fn ask(
    client: &Client,
    base: &str,
    file: &ExposedFile,
    budget: Budget,
) -> Result<(u16, FileResult), AuditError> {
    let (status, found) = request(
        client,
        base,
        file.path,
        budget,
        |status| (200..300).contains(&status),
        |bytes, complete, headers| file.kind.matches(bytes, complete, headers),
    )?;
    let result = match (status, found) {
        (429, _) => FileResult::RateLimited {},
        (_, Some(true)) => FileResult::Found {},
        _ => FileResult::NotFound {},
    };
    Ok((status, result))
}

/// A path the user added. Without a signature, a 2xx answer counts when it is
/// not shaped like the answer to the missing page, or when that was no 2xx.
fn ask_own(
    client: &Client,
    base: &str,
    path: &str,
    budget: Budget,
    missing: Option<&Shape>,
) -> Result<(u16, FileResult), AuditError> {
    let (status, shape) = request(
        client,
        base,
        path,
        budget,
        |status| (200..300).contains(&status),
        |bytes, complete, headers| Shape::of(bytes, complete, headers, path),
    )?;
    let shape = shape.map(|shape| Shape { status, ..shape });
    let result = match (status, shape) {
        (429, _) => FileResult::RateLimited {},
        (_, Some(shape)) if missing != Some(&shape) => FileResult::Found {},
        _ => FileResult::NotFound {},
    };
    Ok((status, result))
}

/// One GET of `path` under `base` within the budget: the status and, for a status `read_body`
/// accepts, what `check` makes of the start of the body. `check` is told whether
/// the body ended within the bytes it gets.
fn request<T>(
    client: &Client,
    base: &str,
    path: &str,
    budget: Budget,
    read_body: impl Fn(u16) -> bool,
    check: impl FnOnce(&[u8], bool, &HeaderMap) -> T,
) -> Result<(u16, Option<T>), AuditError> {
    let remaining = budget.remaining().ok_or(AuditError::Timeout)?.min(DEADLINE);
    let address = Url::parse(&format!("{base}{path}")).map_err(|_| AuditError::InvalidUrl)?;
    let response = client
        .get(address)
        .timeout(remaining)
        .header("accept", "*/*")
        .send()
        .map_err(transport_error)?;
    validate_headers(response.headers())?;
    let status = response.status().as_u16();
    if !read_body(status) {
        return Ok((status, None));
    }
    let headers = response.headers().clone();
    let mut bytes = Vec::with_capacity(MAX_READ_BYTES + 1);
    let read = response
        .take(MAX_READ_BYTES as u64 + 1)
        .read_to_end(&mut bytes);
    let checked = read.is_ok().then(|| {
        let complete = bytes.len() <= MAX_READ_BYTES;
        check(
            &bytes[..bytes.len().min(MAX_READ_BYTES)],
            complete,
            &headers,
        )
    });
    // The body can hold secrets of the site. Wiping this copy does not reach the
    // buffers of the HTTP stack, but keeps it out of freed memory here.
    bytes.zeroize();
    read.map_err(|_| AuditError::Timeout)?;
    Ok((status, checked))
}
