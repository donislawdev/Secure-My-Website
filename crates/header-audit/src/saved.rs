//! Lists a report holds in part: some of what was found, and how much there was.

/// How many there were, in the 32 bits a report has for a count.
pub(crate) fn count<T>(found: &[T]) -> u32 {
    u32::try_from(found.len()).unwrap_or(u32::MAX)
}

/// Whether a saved list holds everything that was found, or as much as it may.
pub(crate) fn all_or_the_most<T>(saved: &[T], found: u32, most: usize) -> bool {
    saved.len() <= most && (count(saved) == found || (saved.len() == most && count(saved) < found))
}
