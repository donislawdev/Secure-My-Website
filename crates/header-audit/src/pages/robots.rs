//! The `Sitemap:` lines of a robots.txt file. Every other rule is ignored: robots.txt
//! tells crawlers where not to go, and this search only reads sitemaps.

/// Bytes of robots.txt read. Google reads the first 500 KiB, the rest is ignored.
pub(crate) const MAX_ROBOTS_BYTES: u64 = 512 * 1024;

/// The values of the `Sitemap:` lines, in file order. The field name is matched
/// without regard to case and a `#` starts a comment.
pub(crate) fn sitemaps(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or_default();
            let (field, value) = line.split_once(':')?;
            let value = value.trim();
            (field.trim().eq_ignore_ascii_case("sitemap") && !value.is_empty()).then_some(value)
        })
        .collect()
}
