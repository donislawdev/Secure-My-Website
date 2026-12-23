//! Requests for files that should never be public, such as /.git/HEAD and /.env,
//! and for a page that does not exist, to see whether its error page is a debug
//! page or names the server version. Sent only when the user turns them on.
//!
//! One GET for [`MISSING_PAGE`], then one per file of a fixed list, to the origin
//! the audit ended on and then to the first folder of its address, such as /app/,
//! without a token or cookies and without following redirects. At most
//! `MAX_READ_BYTES` of each body are read, compared with what that page or file
//! looks like, wiped and dropped. The report keeps which page or file was
//! recognized, never the contents. A 429 or a request that failed ends the list,
//! and no folder of that origin is asked after it.
//!
//! [`FILES`] is the fixed list. The user can add paths of their own from a file
//! ([`own`]), asked at the origin after the list. Paths taken from the audited page
//! come last: the folders of its files and the source maps of its scripts.

mod answers;
mod ask;
mod body;
mod kinds;
mod missing_page;
pub mod own;
mod pace;
mod page_paths;
mod places;
mod rows;
mod signatures;

pub(crate) use answers::List;
pub use answers::{ExposedFiles, FileAnswer, FileResult, Folder};
pub(crate) use ask::{ask_list, ask_page_paths};
pub(crate) use kinds::listed;
pub use kinds::{ExposedFile, FILES, FileKind};
#[cfg(any(test, fuzzing))]
pub(crate) use missing_page::recognize;
pub use missing_page::{DebugPage, MissingPage, PageResult, ServerSoftware};
pub use own::{OwnPaths, OwnPathsError, read_own_paths};
pub(crate) use page_paths::{PageFiles, PageProbe};
pub use page_paths::{PagePaths, PathAnswer, PathResult};
pub(crate) use places::Lists;

/// The most of one body that is read. Every signature sits near the start.
pub const MAX_READ_BYTES: usize = 8 * 1024;

/// The address asked first. No site has it, so the answer is the error page of
/// the site. It names this program, so the owner of the site can tell from the
/// log who asked.
pub const MISSING_PAGE: &str = "/secure-my-website-no-such-page";

/// The most folders of one origin asked in one scan. Each costs as many requests
/// as the origin itself.
pub const MAX_FOLDERS: usize = 3;

/// The most folders of the files of one page asked whether they show a list of
/// their files. Each costs one request.
pub const MAX_LISTING_FOLDERS: usize = 5;

/// The most source maps of the scripts of one page asked for. Each costs one
/// request.
pub const MAX_SOURCE_MAPS: usize = 5;

/// The longest path taken from a page, a folder of its files or the map of a
/// script: as long as an address may be. A longer one is left out.
pub const MAX_PAGE_PATH_BYTES: usize = crate::http_entry::MAX_ADDRESS_BYTES;

#[cfg(test)]
mod tests;
