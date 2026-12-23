//! What the relative addresses of a page start from.

use reqwest::Url;

/// The address of the page, or the one its first base element gives.
pub(crate) struct Base {
    page: Url,
    base: Option<Url>,
    seen: bool,
}

impl Base {
    pub(crate) fn new(page: &Url) -> Self {
        Self {
            page: page.clone(),
            base: None,
            seen: false,
        }
    }

    /// The address of the page itself.
    pub(crate) const fn page(&self) -> &Url {
        &self.page
    }

    /// A base element. Only the first one with an address counts.
    pub(crate) fn set(&mut self, href: Option<&str>) {
        if !self.seen
            && let Some(href) = href
        {
            self.seen = true;
            self.base = self.page.join(href.trim_ascii()).ok();
        }
    }

    /// The address as the browser resolves it.
    pub(crate) fn join(&self, value: &str) -> Option<Url> {
        self.base.as_ref().unwrap_or(&self.page).join(value).ok()
    }
}
