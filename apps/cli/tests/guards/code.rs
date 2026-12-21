//! Questions about code whose comments and literals are already blanked out.

use super::lexer::is_word;

/// Every word of the code, with the position it starts at.
pub fn words(code: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut start = None;
    for (i, c) in code.char_indices().chain([(code.len(), ' ')]) {
        match (start, is_word(c)) {
            (None, true) => start = Some(i),
            (Some(from), false) => {
                found.push((from, &code[from..i]));
                start = None;
            }
            _ => {}
        }
    }
    found
}

/// The line a position is on, counted from 1.
pub fn line_of(code: &str, at: usize) -> usize {
    code[..at].matches('\n').count() + 1
}

/// Every place `text` stands in the code as whole words, by position.
pub fn places(code: &str, text: &str) -> Vec<usize> {
    let bounded = |at: usize| {
        let before = code[..at].chars().next_back();
        let after = code[at + text.len()..].chars().next();
        !(text.starts_with(is_word) && before.is_some_and(is_word)
            || text.ends_with(is_word) && after.is_some_and(is_word))
    };
    let found = code.match_indices(text).map(|(at, _)| at);
    found.filter(|&at| bounded(at)).collect()
}

/// The names that follow a path such as `std::`, alone or in a group:
/// `std::{fs, time::Instant}` gives `fs` and `time`.
pub fn names_after(code: &str, path: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for at in places(code, path) {
        let rest = &code[at + path.len()..];
        let mut names = Vec::new();
        match rest.strip_prefix('{') {
            Some(group) => names.extend(pieces(group).into_iter().map(first_word)),
            None => names.push(first_word(rest)),
        }
        found.extend(
            names
                .into_iter()
                .filter(|name| !name.is_empty())
                .map(|name| (at, name)),
        );
    }
    found
}

fn first_word(text: &str) -> String {
    text.trim_start()
        .chars()
        .take_while(|&c| is_word(c))
        .collect()
}

/// The parts of a group between its commas, up to the brace that closes it.
fn pieces(group: &str) -> Vec<&str> {
    let (mut out, mut depth, mut from) = (Vec::new(), 0, 0);
    for (i, c) in group.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => {
                out.push(&group[from..i]);
                break;
            }
            '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&group[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out
}

#[test]
fn names_are_found_alone_and_in_groups() {
    let code = "use std::{\n    fs,\n    time::{Duration, Instant},\n};\nstd::env::var(); xstd::net; use std::io;";
    let names: Vec<_> = names_after(code, "std::")
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(names, ["fs", "time", "env", "io"]);
    assert_eq!(line_of(code, places(code, "std::env")[0]), 5);
    assert_eq!(places("a.send(); b.resend(); c.send()", ".send()").len(), 2);
    assert_eq!(places("sender send send_all", "send"), [7]);
    assert_eq!(words("a_b(c1, é)"), [(0, "a_b"), (4, "c1"), (8, "é")]);
}
