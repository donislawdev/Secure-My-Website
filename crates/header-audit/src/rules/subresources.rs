//! Mixed content and the integrity of external code, from the resources the page
//! loads according to its HTML attributes.
//!
//! Without a browser there is no telling what was actually loaded or blocked, so
//! the texts say what browsers do with such an address, not what happened. A
//! problem found in part of a page is a problem; finding none in part of a page is
//! only that.

use super::finding;
use crate::{
    Finding, Status,
    page::{PageContent, PageEnd},
};
use reqwest::Url;

/// `upgrades` is true when an enforced policy declares upgrade-insecure-requests:
/// browsers then request every resource, and forms to the same host, over https.
pub(super) fn mixed(page: Option<&PageContent>, page_url: &Url, upgrades: bool) -> Finding {
    if page_url.scheme() != "https" {
        return finding("mixed", Status::NotApplicable, "detail.mixedHttpPage");
    }
    let Some((page, found)) = read(page).and_then(|page| Some((page, page.insecure.as_ref()?)))
    else {
        return finding("mixed", Status::NotApplicable, "detail.pageNotRead");
    };
    let forms = if upgrades {
        found.forms_other_host
    } else {
        found.forms
    };
    let (status, detail) = if forms > 0 {
        (Status::Warning, "detail.mixedForm")
    } else if !upgrades && found.active > 0 {
        (Status::Warning, "detail.mixedActive")
    } else if !upgrades && found.passive > 0 {
        (Status::Review, "detail.mixedPassive")
    } else if found.total() > 0 {
        (Status::Review, "detail.mixedUpgraded")
    } else if page.partial() {
        (Status::Info, "detail.pagePartial")
    } else {
        (Status::Pass, "detail.mixedNone")
    };
    finding("mixed", status, detail)
}

pub(super) fn integrity(page: Option<&PageContent>) -> Finding {
    let Some((page, found)) = read(page).and_then(|page| Some((page, page.external.as_ref()?)))
    else {
        return finding("integrity", Status::NotApplicable, "detail.pageNotRead");
    };
    let (status, detail) = if found.blocked > 0 {
        (Status::Warning, "detail.integrityBlocked")
    } else if found.unchecked > 0 {
        (Status::Review, "detail.integrityMissing")
    } else if page.partial() {
        (Status::Info, "detail.pagePartial")
    } else if found.total == 0 {
        (Status::NotApplicable, "detail.integrityNone")
    } else {
        (Status::Pass, "detail.integrity")
    };
    finding("integrity", status, detail)
}

fn read(page: Option<&PageContent>) -> Option<&PageContent> {
    page.filter(|page| page.end != PageEnd::Unreadable)
}

#[cfg(test)]
mod tests {
    use super::{integrity, mixed};
    use crate::{
        Status,
        page::{ExternalCode, InsecureContent, PageContent, PageEnd},
    };
    use reqwest::Url;

    fn page(end: PageEnd, insecure: InsecureContent, external: ExternalCode) -> PageContent {
        PageContent {
            bytes: 10,
            end,
            meta_policies: 0,
            insecure: Some(insecure),
            external: Some(external),
            meta_values: Vec::new(),
        }
    }

    fn insecure(forms: u32, other: u32, active: u32, passive: u32) -> InsecureContent {
        InsecureContent {
            forms,
            forms_other_host: other,
            active,
            passive,
            examples: Vec::new(),
        }
    }

    #[test]
    fn mixed_content_follows_the_design_table() {
        let https = Url::parse("https://shop.test/").unwrap();
        let none = ExternalCode::default();
        let cases = [
            (
                insecure(1, 0, 0, 0),
                false,
                PageEnd::Complete,
                Status::Warning,
                "detail.mixedForm",
            ),
            (
                insecure(1, 0, 0, 0),
                true,
                PageEnd::Complete,
                Status::Review,
                "detail.mixedUpgraded",
            ),
            (
                insecure(2, 1, 0, 0),
                true,
                PageEnd::Complete,
                Status::Warning,
                "detail.mixedForm",
            ),
            (
                insecure(0, 0, 3, 1),
                false,
                PageEnd::Complete,
                Status::Warning,
                "detail.mixedActive",
            ),
            (
                insecure(0, 0, 0, 2),
                false,
                PageEnd::Limit,
                Status::Review,
                "detail.mixedPassive",
            ),
            (
                insecure(0, 0, 3, 2),
                true,
                PageEnd::Complete,
                Status::Review,
                "detail.mixedUpgraded",
            ),
            (
                insecure(0, 0, 0, 0),
                false,
                PageEnd::Complete,
                Status::Pass,
                "detail.mixedNone",
            ),
            (
                insecure(0, 0, 0, 0),
                false,
                PageEnd::Limit,
                Status::Info,
                "detail.pagePartial",
            ),
            (
                insecure(0, 0, 0, 0),
                true,
                PageEnd::Interrupted,
                Status::Info,
                "detail.pagePartial",
            ),
        ];
        for (found, upgrades, end, status, detail) in cases {
            let page = page(end, found, none.clone());
            let result = mixed(Some(&page), &https, upgrades);
            assert_eq!(
                (result.status, result.detail_key),
                (status, detail),
                "{page:?}"
            );
        }
        let http = Url::parse("http://shop.test/").unwrap();
        assert_eq!(mixed(None, &http, false).detail_key, "detail.mixedHttpPage");
        assert_eq!(mixed(None, &https, false).detail_key, "detail.pageNotRead");
        let mut unreadable = page(PageEnd::Unreadable, insecure(1, 0, 0, 0), none);
        assert_eq!(
            mixed(Some(&unreadable), &https, false).detail_key,
            "detail.pageNotRead"
        );
        unreadable.end = PageEnd::Complete;
        unreadable.insecure = None;
        assert_eq!(
            mixed(Some(&unreadable), &https, false).detail_key,
            "detail.pageNotRead"
        );
    }

    #[test]
    fn integrity_follows_the_design_table() {
        let external = |total, unchecked, blocked| ExternalCode {
            total,
            unchecked,
            blocked,
            ..ExternalCode::default()
        };
        let cases = [
            (
                external(3, 1, 1),
                PageEnd::Complete,
                Status::Warning,
                "detail.integrityBlocked",
            ),
            (
                external(3, 2, 0),
                PageEnd::Limit,
                Status::Review,
                "detail.integrityMissing",
            ),
            (
                external(3, 0, 0),
                PageEnd::Complete,
                Status::Pass,
                "detail.integrity",
            ),
            (
                external(3, 0, 0),
                PageEnd::Limit,
                Status::Info,
                "detail.pagePartial",
            ),
            (
                external(0, 0, 0),
                PageEnd::Complete,
                Status::NotApplicable,
                "detail.integrityNone",
            ),
            (
                external(0, 0, 0),
                PageEnd::Interrupted,
                Status::Info,
                "detail.pagePartial",
            ),
        ];
        for (found, end, status, detail) in cases {
            let page = page(end, insecure(0, 0, 0, 0), found);
            let result = integrity(Some(&page));
            assert_eq!(
                (result.status, result.detail_key),
                (status, detail),
                "{page:?}"
            );
        }
        assert_eq!(integrity(None).detail_key, "detail.pageNotRead");
    }
}
