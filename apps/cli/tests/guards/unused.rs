//! Public code that no program uses.
//!
//! The compiler reports a private function nobody calls, and stays silent about a public
//! one, because another crate might call it. Here every crate that could is in this
//! repository. A definition counts as used when code that is itself used names it, so two
//! functions that only call each other are both reported. Tests do not count as use.
//!
//! It goes by the name alone. Two definitions of one name keep each other alive, which
//! errs towards missing one and never reports code that is used.

use super::{
    code::{line_of, places, words},
    lexer::is_word,
    repository::{Source, shipped_rust, shipped_scripts},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

/// Parts of the workspace that no program uses yet.
const NOT_USED_YET: &[(&str, &str)] = &[
    (
        "crates/process-supervisor/",
        "runs the browser that will read single-page apps",
    ),
    (
        "src/lifecycle",
        "the states of a scan that can be paused, for the same work",
    ),
];

/// Single names that no program uses, each with the reason to keep it.
const KEPT: &[(&str, &str)] = &[
    (
        "HeaderPresence",
        "tells a header that is not there from one a browser may not have shown",
    ),
    ("presence", "gives a HeaderPresence"),
];

struct Definition {
    file: usize,
    name: String,
    span: Range<usize>,
    public: bool,
    /// Used without being named: `main`, and what a trait asks for.
    root: bool,
}

/// The items that carry a name others can use.
const ITEMS: &[&str] = &["fn", "struct", "enum", "trait", "const", "static", "type"];

/// The first `{` or `;` from `at` that is in no bracket, and the end of the item.
fn item_span(code: &str, at: usize) -> Range<usize> {
    let mut depth = 0usize;
    for (i, c) in code[at..].char_indices() {
        match c {
            '{' | '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at..at + i + 1;
                }
            }
            ';' if depth == 0 => return at..at + i + 1,
            _ => {}
        }
    }
    at..code.len()
}

/// The blocks that start with `impl`, and whether each is of a trait.
fn impl_blocks(code: &str) -> Vec<(Range<usize>, Range<usize>, bool)> {
    let mut found = Vec::new();
    for (at, _) in words(code).into_iter().filter(|(_, word)| *word == "impl") {
        // `&mut impl Write` is a type, not a block.
        let before = code[..at].trim_end().chars().next_back();
        if before.is_none_or(|c| matches!(c, ';' | '}' | '{' | ']')) {
            let span = item_span(code, at);
            let header = at..code[at..].find('{').map_or(span.end, |i| at + i);
            let of_trait = words(&code[header.clone()])
                .iter()
                .any(|(_, word)| *word == "for");
            found.push((header, span, of_trait));
        }
    }
    found
}

fn definitions(file: usize, code: &str) -> Vec<Definition> {
    let blocks = impl_blocks(code);
    let words = words(code);
    let mut found = Vec::new();
    for pair in words.windows(2) {
        let [(at, kind), (name_at, name)] = pair else {
            continue;
        };
        let adjacent = code[at + kind.len()..*name_at].trim().is_empty();
        if !ITEMS.contains(kind) || !adjacent || ITEMS.contains(name) || *name == "_" {
            continue;
        }
        // What stands before the keyword: `pub`, `pub(crate) const`, attributes.
        let before = code[..*at]
            .rsplit([';', '{', '}'])
            .next()
            .unwrap_or_default();
        let in_trait = blocks
            .iter()
            .any(|(_, span, of_trait)| *of_trait && span.contains(at));
        found.push(Definition {
            file,
            name: name.to_string(),
            span: item_span(code, *at),
            public: !places(before, "pub").is_empty(),
            root: in_trait || *name == "main",
        });
    }
    found
}

/// The places that name something, outside imports and the headers of `impl` blocks. A
/// type is not used because it has methods.
fn mentions(code: &str) -> Vec<(usize, &str)> {
    let mut skipped: Vec<_> = impl_blocks(code)
        .into_iter()
        .map(|(header, _, _)| header)
        .collect();
    let imports = words(code).into_iter().filter(|(_, word)| *word == "use");
    skipped.extend(imports.map(|(at, _)| at..code[at..].find(';').map_or(code.len(), |i| at + i)));
    let mut all = words(code);
    all.retain(|(at, _)| !skipped.iter().any(|range| range.contains(at)));
    all
}

/// The public definitions nothing reaches from a program.
fn unreached(sources: &[Source]) -> Vec<(String, usize, String)> {
    let mut all = Vec::new();
    for (file, source) in sources.iter().enumerate() {
        all.extend(definitions(file, &source.text));
    }
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, definition) in all.iter().enumerate() {
        by_name.entry(&definition.name).or_default().push(index);
    }
    // What each definition names. The code of no definition is always reached.
    let mut named: BTreeMap<Option<usize>, BTreeSet<usize>> = BTreeMap::new();
    for (file, source) in sources.iter().enumerate() {
        let local: Vec<_> = all
            .iter()
            .enumerate()
            .filter(|(_, d)| d.file == file)
            .collect();
        for (at, word) in mentions(&source.text) {
            let Some(targets) = by_name.get(word) else {
                continue;
            };
            let around = local.iter().filter(|(_, d)| d.span.contains(&at));
            let inside = around
                .min_by_key(|(_, d)| d.span.len())
                .map(|(index, _)| *index);
            named
                .entry(inside)
                .or_default()
                .extend(targets.iter().filter(|&&t| Some(t) != inside));
        }
    }
    let mut waiting: Vec<_> = (0..all.len()).filter(|&i| all[i].root).map(Some).collect();
    waiting.push(None);
    let mut reached = BTreeSet::new();
    while let Some(next) = waiting.pop() {
        if reached.insert(next) {
            waiting.extend(
                named
                    .get(&next)
                    .into_iter()
                    .flatten()
                    .map(|&index| Some(index)),
            );
        }
    }
    let left = all
        .iter()
        .enumerate()
        .filter(|(i, d)| d.public && !reached.contains(&Some(*i)));
    left.map(|(_, d)| {
        let source = &sources[d.file];
        (
            source.path.clone(),
            line_of(&source.text, d.span.start),
            d.name.clone(),
        )
    })
    .collect()
}

#[test]
fn every_public_definition_is_used_by_a_program() {
    let found = unreached(shipped_rust());
    for (part, _) in NOT_USED_YET {
        assert!(
            found.iter().any(|(path, _, _)| path.starts_with(part)),
            "{part} is used now, so take it off NOT_USED_YET"
        );
    }
    let found = found
        .iter()
        .filter(|(path, _, _)| !NOT_USED_YET.iter().any(|(part, _)| path.starts_with(part)));
    let (kept, unused): (Vec<_>, Vec<_>) =
        found.partition(|(_, _, name)| KEPT.iter().any(|(kept, _)| kept == name));
    assert!(unused.is_empty(), "only tests use these: {unused:#?}");
    assert_eq!(
        kept.len(),
        KEPT.len(),
        "KEPT lists something that is used or gone"
    );
}

#[test]
fn unused_definitions_are_found_and_used_ones_are_not() {
    let library = "use a::imported;\n\
        pub fn used() { helper() }\n\
        fn helper() { deep::<Kind>(LIMIT) }\n\
        pub fn deep<T>(a: usize) {}\n\
        pub const LIMIT: usize = 4;\n\
        pub struct Kind;\n\
        impl Kind { pub fn asked(&self) {} }\n\
        impl Display for Kind { fn fmt(&self) { shown() } }\n\
        pub fn shown() {}\n\
        pub fn left() { right() }\n\
        pub fn right() { left() }\n\
        pub fn alone(a: &mut impl Write) { alone(a) }\n\
        pub struct Empty;\n\
        impl Empty { pub fn method() {} }\n\
        pub fn imported() {}\n";
    let source = |path: &str, text: &str| Source {
        path: path.into(),
        text: text.into(),
    };
    let sources = [
        source("lib.rs", library),
        source("main.rs", "fn main() { lib::used(); kind.asked() }"),
    ];
    let found = unreached(&sources);
    let names: Vec<_> = found.iter().map(|(_, _, name)| name.as_str()).collect();
    assert_eq!(
        names,
        ["left", "right", "alone", "Empty", "method", "imported"]
    );
    assert_eq!(found[0].1, 10);
}

/// The exports nothing else in the window names, by file.
fn unused_exports(scripts: &[Source]) -> Vec<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for script in scripts {
        for (_, word) in words(&script.text) {
            *counts.entry(word).or_default() += 1;
        }
    }
    let mut found = Vec::new();
    for script in scripts {
        for (at, _) in script.text.match_indices("export ") {
            let item = script.text[at..]
                .trim_start_matches("export ")
                .trim_start_matches("async ");
            let (kind, name) = item.split_once(' ').unwrap_or_default();
            let name: String = name.chars().take_while(|&c| is_word(c)).collect();
            let named = matches!(
                kind,
                "function" | "const" | "class" | "type" | "interface" | "enum"
            );
            if named && counts.get(name.as_str()) == Some(&1) {
                found.push(format!(
                    "{}:{} {name}",
                    script.path,
                    line_of(&script.text, at)
                ));
            }
        }
    }
    found
}

#[test]
fn every_export_of_the_window_is_used_by_it() {
    let planted = Source {
        path: "a.ts".into(),
        text: "export const a = 1;\nexport async function b() { return a; }\nexport type C = D;"
            .into(),
    };
    assert_eq!(unused_exports(&[planted]), ["a.ts:2 b", "a.ts:3 C"]);

    // The catalogue shows the components of the window, so it keeps none of them alive.
    let mut scripts = shipped_scripts();
    scripts
        .retain(|script| !script.path.contains("/catalog/") && !script.path.contains("/social/"));
    let found = unused_exports(&scripts);
    assert!(
        found.is_empty(),
        "only tests or the catalogue use these: {found:#?}"
    );
}
