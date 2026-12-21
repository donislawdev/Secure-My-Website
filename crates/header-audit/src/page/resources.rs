//! What the page loads, from the addresses in its HTML attributes.
//!
//! Only elements that make a browser load or send something count, never links
//! to other pages. Counts saturate, and at most `MAX_EXAMPLES` addresses are kept
//! per list, without query, fragment or user name, so a page with a million
//! images costs a few counters. Nothing is requested.

use super::{folders::Folders, source_maps::SourceMaps};
use crate::http_entry::{MAX_ADDRESS_BYTES, saved_address, shown};
use html5ever::tokenizer::Tag;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Addresses kept per list.
pub const MAX_EXAMPLES: usize = 5;
/// Origins of scripts, and of stylesheets, kept to help write a CSP.
pub const MAX_ORIGINS: usize = 20;
/// Scripts and stylesheets judged against the CSP. More are counted as `more`.
pub(crate) const MAX_CODE_ITEMS: usize = 1000;
/// Longer nonce attributes leave the element uncertain.
const MAX_NONCE_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResourceKind {
    Script,
    Style,
    Frame,
    Object,
    Image,
    Media,
    Form,
}

impl ResourceKind {
    /// Browsers block these over http:// on an https page.
    fn blockable(self) -> bool {
        matches!(
            self,
            Self::Script | Self::Style | Self::Frame | Self::Object
        )
    }

    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Script => "resource.script",
            Self::Style => "resource.style",
            Self::Frame => "resource.frame",
            Self::Object => "resource.object",
            Self::Image => "resource.image",
            Self::Media => "resource.media",
            Self::Form => "resource.form",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageResource {
    pub kind: ResourceKind,
    pub address: String,
}

/// http:// addresses on an https page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InsecureContent {
    /// Forms that send to http://.
    pub forms: u32,
    /// Of those, the ones that send to another host.
    pub forms_other_host: u32,
    /// Scripts, stylesheets, frames and objects, which browsers block.
    pub active: u32,
    /// Images, audio and video, which browsers load over https:// or block.
    pub passive: u32,
    pub examples: Vec<PageResource>,
}

/// Scripts and stylesheets from another origin than the page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalCode {
    pub total: u32,
    /// Without an integrity value browsers check.
    pub unchecked: u32,
    /// With one, but loaded without CORS, so browsers refuse them.
    pub blocked: u32,
    pub unchecked_examples: Vec<PageResource>,
    pub blocked_examples: Vec<PageResource>,
}

/// How the policies of the page treat its scripts and stylesheets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CspLoad {
    /// Scripts and stylesheets in the HTML, with an address or with text.
    pub found: u32,
    /// Blocked by an enforced policy.
    pub blocked: u32,
    /// Of those, written in the page itself.
    pub inline_blocked: u32,
    /// Allowed today, blocked once a Report-Only policy is enforced.
    pub report_only: u32,
    /// Allowed or not depending on a hash this check cannot compute.
    pub uncertain: u32,
    /// More elements than this check judges.
    pub more: bool,
    pub blocked_examples: Vec<PageResource>,
    pub report_only_examples: Vec<PageResource>,
    pub script_origins: Vec<String>,
    pub script_origin_count: u32,
    pub style_origins: Vec<String>,
    pub style_origin_count: u32,
}

impl CspLoad {
    pub(crate) fn valid(&self) -> bool {
        let examples = |list: &[PageResource], count: u32| {
            list.len() <= MAX_EXAMPLES
                && list.len() as u64 <= u64::from(count)
                && list.iter().all(|example| {
                    matches!(example.kind, ResourceKind::Script | ResourceKind::Style)
                        && saved_address(&example.address)
                })
        };
        let origins = |list: &[String], count: u32| {
            list.len() <= MAX_ORIGINS
                && list.len() as u64 <= u64::from(count)
                && list.iter().all(|origin| {
                    Url::parse(origin).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && url.origin().ascii_serialization() == *origin
                    })
                })
        };
        self.found as usize <= MAX_CODE_ITEMS
            && u64::from(self.blocked) + u64::from(self.report_only) + u64::from(self.uncertain)
                <= u64::from(self.found)
            && self.inline_blocked <= self.blocked
            && examples(&self.blocked_examples, self.blocked - self.inline_blocked)
            && examples(&self.report_only_examples, self.report_only)
            && origins(&self.script_origins, self.script_origin_count)
            && origins(&self.style_origins, self.style_origin_count)
            && u64::from(self.script_origin_count) + u64::from(self.style_origin_count)
                <= u64::from(self.found)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeKind {
    Script,
    Style,
}

/// A script or stylesheet as the CSP check needs it. Never saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeItem {
    pub(crate) kind: CodeKind,
    /// None for a script or style element with its text in the page.
    pub(crate) url: Option<Url>,
    pub(crate) nonce: Option<String>,
    /// CSP meta elements before this element, which apply to it.
    pub(crate) meta_before: u32,
    /// Something about it, such as a very long nonce, keeps it from being judged.
    pub(crate) uncertain: bool,
    /// It has integrity metadata browsers check and is requested with CORS, so
    /// an Integrity-Policy lets it load.
    pub(crate) checked: bool,
}

impl InsecureContent {
    pub(crate) fn total(&self) -> u64 {
        u64::from(self.forms) + u64::from(self.active) + u64::from(self.passive)
    }

    pub(crate) fn valid(&self) -> bool {
        self.forms_other_host <= self.forms
            && self.examples.len() <= MAX_EXAMPLES
            && self.examples.len() as u64 <= self.total()
            && self.examples.iter().all(|example| {
                let count = match example.kind {
                    ResourceKind::Form => self.forms,
                    kind if kind.blockable() => self.active,
                    _ => self.passive,
                };
                count > 0
                    && saved_address(&example.address)
                    && Url::parse(&example.address)
                        .is_ok_and(|url| url.scheme() == "http" && !trustworthy(&url))
            })
    }
}

impl ExternalCode {
    pub(crate) fn valid(&self) -> bool {
        let examples = |list: &[PageResource], count: u32| {
            list.len() <= MAX_EXAMPLES
                && list.len() as u64 <= u64::from(count)
                && list.iter().all(|example| {
                    matches!(example.kind, ResourceKind::Script | ResourceKind::Style)
                        && saved_address(&example.address)
                })
        };
        u64::from(self.unchecked) + u64::from(self.blocked) <= u64::from(self.total)
            && examples(&self.unchecked_examples, self.unchecked)
            && examples(&self.blocked_examples, self.blocked)
    }
}

/// Collects resources from the start tags of the page, outside template contents.
pub(crate) struct Collector {
    page: Url,
    base: Option<Url>,
    base_seen: bool,
    /// Only for an https page.
    insecure: Option<InsecureContent>,
    external: ExternalCode,
    code: Vec<CodeItem>,
    code_more: bool,
    /// A script or style element whose text is still being read, and whether it
    /// has any. Browsers skip an empty one.
    inline: Option<(CodeItem, bool)>,
    referrer: Option<&'static str>,
    generator: Option<String>,
    folders: Folders,
    source_maps: SourceMaps,
}

/// Referrer policies a meta element can set, after the HTML standard maps the
/// legacy names.
const REFERRER_POLICIES: [&str; 8] = [
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

/// Whether a saved referrer policy of a meta element is one a page can set.
pub(crate) fn referrer_policy(value: &str) -> bool {
    REFERRER_POLICIES.contains(&value)
}

/// The policy a `<meta name="referrer">` sets, as the HTML standard reads its
/// content: lower case, legacy names mapped, anything else ignored.
fn meta_referrer(content: &str) -> Option<&'static str> {
    let value = content.to_ascii_lowercase();
    let value = match value.as_str() {
        "never" => "no-referrer",
        "default" => "strict-origin-when-cross-origin",
        "always" => "unsafe-url",
        "origin-when-crossorigin" => "origin-when-cross-origin",
        other => other,
    };
    REFERRER_POLICIES
        .into_iter()
        .find(|policy| *policy == value)
}

/// The first bytes of a generator kept for the disclosure check.
const MAX_GENERATOR_BYTES: usize = 512;

/// What the collector found, for `PageContent`.
pub(crate) struct Collected {
    pub(crate) insecure: Option<InsecureContent>,
    pub(crate) external: ExternalCode,
    pub(crate) code: Vec<CodeItem>,
    pub(crate) code_more: bool,
    /// The policy of the last `<meta name="referrer">` with a valid one.
    pub(crate) referrer: Option<&'static str>,
    /// The content of the first `<meta name="generator">`, cut to 512 bytes.
    pub(crate) generator: Option<String>,
    pub(crate) folders: Folders,
    pub(crate) source_maps: SourceMaps,
}

impl Collector {
    pub(crate) fn new(page: &Url) -> Self {
        Self {
            page: page.clone(),
            base: None,
            base_seen: false,
            insecure: (page.scheme() == "https").then(InsecureContent::default),
            external: ExternalCode::default(),
            code: Vec::new(),
            code_more: false,
            inline: None,
            referrer: None,
            generator: None,
            folders: Folders::default(),
            source_maps: SourceMaps::default(),
        }
    }

    /// An element still open at the end of the file is dropped: a script the
    /// parser never closes does not run.
    pub(crate) fn finish(self) -> Collected {
        Collected {
            insecure: self.insecure,
            external: self.external,
            code: self.code,
            code_more: self.code_more,
            referrer: self.referrer,
            generator: self.generator,
            folders: self.folders,
            source_maps: self.source_maps,
        }
    }

    /// Text inside a script, style or other raw text element.
    pub(crate) fn text(&mut self) {
        if let Some((_, text)) = self.inline.as_mut() {
            *text = true;
        }
    }

    /// The end tag of a raw text element.
    pub(crate) fn end_raw(&mut self) {
        if let Some((item, true)) = self.inline.take() {
            self.push_code(item);
        }
    }

    fn push_code(&mut self, item: CodeItem) {
        if self.code.len() < MAX_CODE_ITEMS {
            self.code.push(item);
        } else {
            self.code_more = true;
        }
    }

    /// `cors` is whether the element is requested in CORS mode.
    fn code_item(
        tag: &Tag,
        kind: CodeKind,
        url: Option<Url>,
        meta_before: u32,
        cors: bool,
    ) -> CodeItem {
        let nonce = attribute(tag, "nonce");
        CodeItem {
            kind,
            url,
            nonce: nonce
                .filter(|nonce| nonce.len() <= MAX_NONCE_BYTES)
                .map(str::to_owned),
            meta_before,
            uncertain: nonce.is_some_and(|nonce| nonce.len() > MAX_NONCE_BYTES),
            checked: cors && attribute(tag, "integrity").is_some_and(checked_integrity),
        }
    }

    /// `meta_before` is the number of CSP meta elements before this tag.
    pub(crate) fn start(&mut self, tag: &Tag, meta_before: u32) {
        let attribute = |name: &str| attribute(tag, name);
        match &*tag.name {
            // Unlike a CSP, these count anywhere in the document (HTML standard,
            // "Standard metadata names"); the last valid referrer policy wins.
            "meta" => {
                let name = attribute("name").unwrap_or_default();
                let content = attribute("content").unwrap_or_default();
                if name.eq_ignore_ascii_case("referrer") {
                    if let Some(policy) = meta_referrer(content) {
                        self.referrer = Some(policy);
                    }
                } else if name.eq_ignore_ascii_case("generator") && self.generator.is_none() {
                    let content = content.trim_ascii();
                    if !content.is_empty() {
                        let mut end = content.len().min(MAX_GENERATOR_BYTES);
                        while !content.is_char_boundary(end) {
                            end -= 1;
                        }
                        self.generator = Some(content[..end].to_owned());
                    }
                }
            }
            "base" => {
                // Only the first base element with an address counts.
                if !self.base_seen
                    && let Some(href) = attribute("href")
                {
                    self.base_seen = true;
                    self.base = self.page.join(href.trim_ascii()).ok();
                }
            }
            "script" => {
                let Some(kind) = script_kind(attribute("type")) else {
                    return;
                };
                if let Some(src) = attribute("src") {
                    let cors = kind == ScriptKind::Module || attribute("crossorigin").is_some();
                    let url = self.code(ResourceKind::Script, src, attribute("integrity"), cors);
                    // A src that does not resolve loads nothing and runs nothing.
                    if let Some(url) = url {
                        let item =
                            Self::code_item(tag, CodeKind::Script, Some(url), meta_before, cors);
                        self.push_code(item);
                    }
                } else {
                    let item = Self::code_item(tag, CodeKind::Script, None, meta_before, false);
                    self.inline = Some((item, false));
                }
            }
            "style" => {
                let css = attribute("type").is_none_or(|value| {
                    let value = value.trim_ascii();
                    value.is_empty() || value.eq_ignore_ascii_case("text/css")
                });
                if css {
                    let item = Self::code_item(tag, CodeKind::Style, None, meta_before, false);
                    self.inline = Some((item, false));
                }
            }
            "link" => {
                let stylesheet = attribute("rel").is_some_and(|rel| {
                    rel.split_ascii_whitespace()
                        .any(|token| token.eq_ignore_ascii_case("stylesheet"))
                });
                if stylesheet && let Some(href) = attribute("href") {
                    let cors = attribute("crossorigin").is_some();
                    let url = self.code(ResourceKind::Style, href, attribute("integrity"), cors);
                    if let Some(url) = url {
                        let item =
                            Self::code_item(tag, CodeKind::Style, Some(url), meta_before, cors);
                        self.push_code(item);
                    }
                }
            }
            "iframe" | "frame" => self.load(ResourceKind::Frame, attribute("src")),
            "object" => self.load(ResourceKind::Object, attribute("data")),
            "embed" => self.load(ResourceKind::Object, attribute("src")),
            "img" => {
                self.load(ResourceKind::Image, attribute("src"));
                self.candidates(attribute("srcset"));
            }
            "source" => {
                self.load(ResourceKind::Media, attribute("src"));
                self.candidates(attribute("srcset"));
            }
            "audio" | "track" => self.load(ResourceKind::Media, attribute("src")),
            "video" => {
                self.load(ResourceKind::Media, attribute("src"));
                self.load(ResourceKind::Image, attribute("poster"));
            }
            "form" => self.load(ResourceKind::Form, attribute("action")),
            "button" | "input" => self.load(ResourceKind::Form, attribute("formaction")),
            _ => {}
        }
    }

    /// The address as the browser resolves it, when it is http or https. An empty
    /// address loads nothing, or sends a form to the page itself.
    fn resolve(&self, value: &str) -> Option<Url> {
        let value = value.trim_ascii();
        if value.is_empty() {
            return None;
        }
        let url = self.base.as_ref().unwrap_or(&self.page).join(value).ok()?;
        matches!(url.scheme(), "http" | "https").then_some(url)
    }

    fn load(&mut self, kind: ResourceKind, value: Option<&str>) {
        if let Some(url) = value.and_then(|value| self.resolve(value)) {
            self.used(kind, &url);
        }
    }

    /// Image candidates of a srcset: each address runs to white space, and its
    /// descriptors to the next comma (HTML, "parse a srcset attribute").
    fn candidates(&mut self, value: Option<&str>) {
        let Some(mut rest) = value else { return };
        loop {
            rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
            if rest.is_empty() {
                return;
            }
            let end = rest
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(rest.len());
            let (address, after) = rest.split_at(end);
            let trimmed = address.trim_end_matches(',');
            if let Some(url) = self.resolve(trimmed) {
                self.used(ResourceKind::Image, &url);
            }
            rest = if trimmed.len() < address.len() {
                after
            } else {
                after.find(',').map_or("", |comma| &after[comma + 1..])
            };
        }
    }

    /// A file the page loads, or a form it sends.
    fn used(&mut self, kind: ResourceKind, url: &Url) {
        self.insecure_use(kind, url);
        self.folders.record(kind, url, &self.page);
        self.source_maps.record(kind, url, &self.page);
    }

    fn insecure_use(&mut self, kind: ResourceKind, url: &Url) {
        let other_host = url.host_str() != self.page.host_str();
        let Some(insecure) = self.insecure.as_mut() else {
            return;
        };
        if url.scheme() != "http" || trustworthy(url) {
            return;
        }
        let count = match kind {
            ResourceKind::Form => {
                if other_host {
                    insecure.forms_other_host = insecure.forms_other_host.saturating_add(1);
                }
                &mut insecure.forms
            }
            kind if kind.blockable() => &mut insecure.active,
            _ => &mut insecure.passive,
        };
        *count = count.saturating_add(1);
        keep(&mut insecure.examples, kind, url);
    }

    /// A script or stylesheet: mixed content, and integrity when it comes from
    /// another origin.
    fn code(
        &mut self,
        kind: ResourceKind,
        value: &str,
        integrity: Option<&str>,
        cors: bool,
    ) -> Option<Url> {
        let url = self.resolve(value)?;
        self.used(kind, &url);
        if url.origin() == self.page.origin() {
            return Some(url);
        }
        let external = &mut self.external;
        external.total = external.total.saturating_add(1);
        if !integrity.is_some_and(checked_integrity) {
            external.unchecked = external.unchecked.saturating_add(1);
            keep(&mut external.unchecked_examples, kind, &url);
        } else if !cors {
            external.blocked = external.blocked.saturating_add(1);
            keep(&mut external.blocked_examples, kind, &url);
        }
        Some(url)
    }
}

pub(crate) fn keep(list: &mut Vec<PageResource>, kind: ResourceKind, url: &Url) {
    let address = shown(url);
    if list.len() < MAX_EXAMPLES && address.len() <= MAX_ADDRESS_BYTES {
        list.push(PageResource { kind, address });
    }
}

/// The first attribute of that name. The tokenizer already drops repeats.
fn attribute<'a>(tag: &'a Tag, name: &str) -> Option<&'a str> {
    tag.attrs
        .iter()
        .find(|attribute| &*attribute.name.local == name)
        .map(|attribute| &*attribute.value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptKind {
    Classic,
    Module,
}

/// Script types a browser fetches and runs. Other types are data blocks, and their
/// src is never loaded.
fn script_kind(value: Option<&str>) -> Option<ScriptKind> {
    let value = value.unwrap_or_default().trim_ascii().to_ascii_lowercase();
    if value == "module" {
        return Some(ScriptKind::Module);
    }
    (value.is_empty()
        || value.contains("javascript")
        || value.contains("ecmascript")
        || value == "text/jscript"
        || value == "text/livescript")
        .then_some(ScriptKind::Classic)
}

/// Whether at least one token names a hash browsers check (SRI, "parse metadata").
/// When in doubt the value is not counted as checked.
fn checked_integrity(value: &str) -> bool {
    value.split_ascii_whitespace().any(|token| {
        let digest = ["sha256-", "sha384-", "sha512-"]
            .iter()
            .find_map(|prefix| token.strip_prefix(prefix));
        digest.is_some_and(|digest| {
            let digest = digest.split('?').next().unwrap_or_default();
            !digest.is_empty()
                && digest.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                })
        })
    })
}

/// Loopback addresses, which browsers treat as secure even over http.
pub(crate) fn trustworthy(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if let Ok(ip) = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        return ip.is_loopback();
    }
    let name = host.trim_end_matches('.');
    name.eq_ignore_ascii_case("localhost")
        || name
            .get(name.len().saturating_sub(10)..)
            .is_some_and(|end| end.eq_ignore_ascii_case(".localhost"))
}
