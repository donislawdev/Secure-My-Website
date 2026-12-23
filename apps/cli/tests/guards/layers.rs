//! Which part of the workspace may use which.
//!
//! The engine, `crates/header-audit`, does all the work and knows nothing of the
//! terminal or the window. The two programs only show what it returns, so they cannot
//! disagree. Inside the engine a rule judges what was already read and asks for nothing.
//!
//! What this cannot see: a name reached through a macro or a re-export under another
//! name, and a panic from an index or a slice.

use super::{
    code::{line_of, names_after, places},
    repository::{Source, crates, shipped_rust, toml},
};
use std::collections::{BTreeMap, BTreeSet};

/// Everything each crate links, by the folder of the crate. A new line here is a new
/// dependency: say in its manifest what it is for, and check its licence and version.
const DEPENDENCIES: &[(&str, &[&str])] = &[
    ("", &[]),
    ("crates/process-supervisor/", &["tokio"]),
    (
        "crates/header-audit/",
        &[
            "audit-core",
            "csv",
            "flate2",
            "h3",
            "h3-quinn",
            "hickory-resolver",
            "html5ever",
            "http",
            "psl",
            "quick-xml",
            "quinn",
            "reqwest",
            "rustls",
            "rustls-platform-verifier",
            "serde",
            "serde_json",
            "sfv",
            "tempfile",
            "time",
            "tokio",
            "x509-parser",
            "zeroize",
        ],
    ),
    ("apps/cli/", &["header-audit", "windows-sys"]),
    (
        "apps/desktop/src-tauri/",
        &[
            "header-audit",
            "serde",
            "serde_json",
            "tauri",
            "tauri-plugin-dialog",
            "webbrowser",
        ],
    ),
];

/// The names of `[dependencies]`, and of the same table for one system.
pub fn linked(manifest: &toml::Table) -> BTreeSet<String> {
    let systems = manifest.get("target").and_then(toml::Value::as_table);
    let tables = systems.into_iter().flat_map(|table| table.values());
    let tables = tables.map(|system| system.get("dependencies"));
    std::iter::once(manifest.get("dependencies"))
        .chain(tables)
        .flatten()
        .filter_map(toml::Value::as_table)
        .flat_map(|table| table.keys().cloned())
        .collect()
}

#[test]
fn every_crate_links_only_what_it_is_listed_with() {
    let folders: Vec<_> = DEPENDENCIES
        .iter()
        .map(|(folder, _)| folder.to_string())
        .collect();
    assert_eq!(
        folders.iter().collect::<BTreeSet<_>>(),
        crates().iter().collect::<BTreeSet<_>>(),
        "DEPENDENCIES has to list every crate"
    );
    for (folder, listed) in DEPENDENCIES {
        let found = linked(&toml(&format!("{folder}Cargo.toml")));
        let listed: BTreeSet<_> = listed.iter().map(|name| name.to_string()).collect();
        assert_eq!(found, listed, "{folder}Cargo.toml and DEPENDENCIES differ");
    }
}

#[test]
fn a_dependency_for_one_system_counts_too() {
    let manifest = "[dependencies]\na = \"1\"\n[dev-dependencies]\nb = \"1\"\n[target.'cfg(windows)'.dependencies]\nc = \"1\"\n";
    let found: Vec<_> = linked(&toml::from_str(manifest).unwrap())
        .into_iter()
        .collect();
    assert_eq!(found, ["a", "c"]);
}

const ENGINE: &str = "crates/header-audit/src/";

/// Parts of the engine that must not use other parts of it.
const EDGES: &[(&str, &[&str], &str)] = &[
    (
        "rules",
        &[
            "client_builder",
            "comparison",
            "export",
            "files",
            "import",
            "pages",
            "project",
            "protocol",
            "render",
            "scan",
            "tls",
        ],
        "a rule judges what was already read, without a request, a file or a report",
    ),
    (
        "page",
        &[
            "client_builder",
            "comparison",
            "export",
            "files",
            "import",
            "pages",
            "project",
            "protocol",
            "render",
            "rules",
            "scan",
            "tls",
        ],
        "reading a page says what is on it, and the rules say what it means",
    ),
    (
        "render",
        &[
            "client_builder",
            "export",
            "files",
            "import",
            "pages",
            "project",
            "tls",
        ],
        "a report is written from the result alone, into a writer it is given",
    ),
];

/// How many modules deep a file of the engine is: `lib.rs` 0, `rules.rs` 1.
fn depth(file: &str) -> usize {
    let module = file.trim_end_matches(".rs").trim_end_matches("/mod");
    if module == "lib" {
        0
    } else {
        module.split('/').count()
    }
}

/// The parts of the engine a file names, from `crate::` or from enough `super::`.
fn parts_used(file: &str, code: &str) -> Vec<(usize, String)> {
    let mut found = names_after(code, "crate::");
    if depth(file) > 0 {
        let up = "super::".repeat(depth(file));
        found.extend(names_after(code, &up));
    }
    found
}

fn wrong_edges(sources: &[Source]) -> Vec<String> {
    let mut found = Vec::new();
    for source in sources {
        let Some(file) = source.path.strip_prefix(ENGINE) else {
            continue;
        };
        let part = file
            .split('/')
            .next()
            .unwrap_or_default()
            .trim_end_matches(".rs");
        for (_, forbidden, why) in EDGES.iter().filter(|(from, _, _)| *from == part) {
            for (at, name) in parts_used(file, &source.text) {
                if forbidden.contains(&name.as_str()) {
                    let line = line_of(&source.text, at);
                    found.push(format!("{}:{line} uses {name}, but {why}", source.path));
                }
            }
        }
    }
    found
}

#[test]
fn the_parts_of_the_engine_use_only_the_parts_below_them() {
    let sources = shipped_rust();
    for (part, _, _) in EDGES {
        let folder = format!("{ENGINE}{part}");
        assert!(
            sources
                .iter()
                .any(|source| source.path.starts_with(&folder)),
            "{part} is gone"
        );
    }
    let found = wrong_edges(sources);
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn an_edge_is_found_however_it_is_written() {
    let source = |path: &str, text: &str| Source {
        path: format!("{ENGINE}{path}"),
        text: text.into(),
    };
    let sources = [
        source(
            "rules/csp/fit.rs",
            "use crate::{\n    text,\n    scan::ScanRun,\n};",
        ),
        source("rules.rs", "fn a() { super::client_builder(b); }"),
        source(
            "rules/cache.rs",
            "use super::render;\nuse super::super::export::save_scan;",
        ),
        source("scan.rs", "use crate::export;"),
        source("render/mod.rs", "use crate::scan::ScanRun;"),
    ];
    let found = wrong_edges(&sources);
    let places: Vec<_> = found
        .iter()
        .filter_map(|text| text.split_once(','))
        .collect();
    let places: Vec<_> = places
        .iter()
        .map(|(place, _)| place.replace(ENGINE, ""))
        .collect();
    assert_eq!(
        places,
        [
            "rules/csp/fit.rs:1 uses scan",
            "rules.rs:1 uses client_builder",
            "rules/cache.rs:2 uses export",
        ]
    );
}

/// What the code can ask of the machine, by the names that ask it.
fn questions(code: &str) -> BTreeSet<&'static str> {
    const MODULES: &[(&str, &str)] = &[
        ("fs", "files"),
        ("env", "environment"),
        ("process", "processes"),
        ("thread", "threads"),
        ("os", "the system"),
    ];
    const NAMES: &[(&str, &str)] = &[
        ("tempfile", "files"),
        ("SystemTime", "the date"),
        ("now_utc", "the date"),
        ("now_local", "the date"),
        ("Instant", "a timer"),
        ("stdin()", "the terminal"),
        ("stdout()", "the terminal"),
        ("stderr()", "the terminal"),
        ("print!", "the terminal"),
        ("println!", "the terminal"),
        ("eprint!", "the terminal"),
        ("eprintln!", "the terminal"),
        ("dbg!", "the terminal"),
    ];
    let mut found = BTreeSet::new();
    for (_, name) in names_after(code, "std::") {
        found.extend(
            MODULES
                .iter()
                .filter(|(module, _)| *module == name)
                .map(|(_, kind)| *kind),
        );
    }
    found.extend(
        NAMES
            .iter()
            .filter(|(name, _)| !places(code, name).is_empty())
            .map(|(_, kind)| *kind),
    );
    found
}

/// What the engine asks of the machine besides the network, and the only files that may.
const ASKED: &[(&str, &[&str], &str)] = &[
    (
        "a timer",
        &[
            "cors_probe.rs",
            "cors_probe/preflight.rs",
            "exposed_files/ask.rs",
            "exposed_files/pace.rs",
            "http_entry.rs",
            "lib.rs",
            "mail.rs",
            "old_tls.rs",
            "page.rs",
            "page/links.rs",
            "pages/site.rs",
            "security_txt.rs",
        ],
        "a request, the reading of a page or the questions to DNS stop at their time limit",
    ),
    (
        "files",
        &["files.rs"],
        "one place reads files within a limit and replaces them whole",
    ),
    (
        "the date",
        &["accepted.rs", "rules/date.rs"],
        "an accepted warning, a certificate and a security.txt have a last day",
    ),
    (
        "the system",
        &["files.rs"],
        "on Windows a name with a colon is a hidden part of another file",
    ),
    (
        "threads",
        &["exposed_files/pace.rs", "lib.rs", "pages/site.rs"],
        "checks run side by side, so a silent or slow server costs less time, and a search is stopped while it waits",
    ),
];

#[test]
fn the_engine_asks_the_machine_only_what_is_listed() {
    let mut found: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for source in shipped_rust() {
        // The core behind the engine asks nothing at all, so it has no list.
        let file = source.path.strip_prefix(ENGINE);
        if file.is_none() && !source.path.starts_with("src/") {
            continue;
        }
        for kind in questions(&source.text) {
            found
                .entry(kind)
                .or_default()
                .insert(file.unwrap_or(&source.path));
        }
    }
    let listed = ASKED
        .iter()
        .map(|(kind, files, _)| (*kind, files.iter().copied().collect()));
    assert_eq!(
        found,
        listed.collect(),
        "what the engine asks and ASKED differ"
    );
}

#[test]
fn every_way_of_asking_the_machine_is_noticed() {
    for (code, kind) in [
        ("use std::{fmt, fs};", "files"),
        ("std::env::var(a)", "environment"),
        ("OffsetDateTime::now_utc()", "the date"),
        ("std::io::stderr().write(a)", "the terminal"),
        ("println!()", "the terminal"),
        ("std::thread::spawn(a)", "threads"),
        ("std::process::exit(2)", "processes"),
    ] {
        assert_eq!(questions(code), BTreeSet::from([kind]), "{code}");
    }
    assert!(questions("use std::{fmt, io::Write}; self.files(process, instant)").is_empty());
}

/// Code that stops the program instead of returning an error.
const PANICS: &[&str] = &[
    ".unwrap()",
    "panic!",
    "unreachable!",
    "todo!",
    "unimplemented!",
    ".expect(",
];

/// Where the engine may panic, how many times and why the input cannot cause it. What a
/// website sends is hostile, so nothing it sends may end the program.
const MAY_PANIC: &[(&str, usize, &str)] = &[
    (
        "auth.rs",
        1,
        "the token was checked to be ASCII when it was made",
    ),
    (
        "checks.rs",
        4,
        "a file built into the program, read by its tests",
    ),
    (
        "evidence.rs",
        1,
        "a file built into the program, read by its tests",
    ),
    ("pages/site.rs", 2, "joins a path written in the code"),
    ("render/bug_report.rs", 1, "writing to memory cannot fail"),
    (
        "render/differences.rs",
        1,
        "a test holds every status to a group",
    ),
    ("render/mod.rs", 2, "a test holds every status to a group"),
    (
        "rules/caa/authorities.rs",
        1,
        "a file built into the program, read by its tests",
    ),
    (
        "rules/csp/sandbox.rs",
        1,
        "a file built into the program, read by its tests",
    ),
    (
        "rules/csp/selection.rs",
        1,
        "a file built into the program, read by its tests",
    ),
    (
        "rules/disclosure.rs",
        2,
        "a file built into the program, read by its tests",
    ),
    (
        "status_marks.rs",
        2,
        "a file built into the program, read by its tests",
    ),
    (
        "text.rs",
        1,
        "a file built into the program, read by its tests",
    ),
];

/// Counts what `count` finds in each file of the engine, for comparing with a list.
fn counted(count: impl Fn(&str) -> usize) -> BTreeMap<&'static str, usize> {
    let engine = shipped_rust().iter().filter_map(|source| {
        let file = source.path.strip_prefix(ENGINE)?;
        Some((file, count(&source.text)))
    });
    engine.filter(|(_, count)| *count > 0).collect()
}

fn listed(list: &'static [(&str, usize, &str)]) -> BTreeMap<&'static str, usize> {
    list.iter()
        .map(|(file, count, _)| (*file, *count))
        .collect()
}

fn panics(code: &str) -> usize {
    PANICS.iter().map(|name| places(code, name).len()).sum()
}

#[test]
fn the_engine_panics_only_where_a_website_cannot_cause_it() {
    assert_eq!(
        panics("a.unwrap(); b.unwrap_or(c); d.expect(e); panic!()"),
        3
    );
    assert_eq!(
        counted(panics),
        listed(MAY_PANIC),
        "the panics found and MAY_PANIC differ"
    );
}

/// How many times the code throws a result away without looking at it.
fn discards(code: &str) -> usize {
    let bound = places(code, "let _ =").into_iter().filter(|at| {
        // Writing into a String cannot fail.
        let value = code[at + "let _ =".len()..].trim_start();
        !value.starts_with("write!") && !value.starts_with("writeln!")
    });
    let dropped = code.match_indices(".ok();").filter(|(at, _)| {
        let statement = code[..*at]
            .rsplit([';', '{', '}'])
            .next()
            .unwrap_or_default();
        !statement.contains('=') && !statement.contains("return")
    });
    bound.count() + dropped.count() + places(code, "if let Err(_)").len()
}

/// Where the engine throws a result away, how many times and why that hides nothing.
const DISCARDS: &[(&str, usize, &str)] = &[
    (
        "exposed_files/body.rs",
        2,
        "an answer cut at its limit ends in an error, after what was read",
    ),
    (
        "exposed_files/pace.rs",
        1,
        "the receiver outlives every request, so it always hears the answer",
    ),
    ("files.rs", 1, "a name that only one system looks at"),
    (
        "http_entry.rs",
        4,
        "an address with a host always takes these changes",
    ),
    (
        "page.rs",
        1,
        "the tokenizer only says that it wants more text",
    ),
    (
        "pages/site.rs",
        1,
        "nobody waits for a search that was stopped",
    ),
    (
        "rules/csp/fit.rs",
        1,
        "an http address can always become an https one",
    ),
    (
        "security_txt.rs",
        2,
        "an address with a host always takes these changes",
    ),
];

#[test]
fn the_engine_drops_no_error_without_saying_why() {
    assert_eq!(
        discards(
            "let _ = a(); let _ = write!(b, c); d().ok(); let e = f().ok(); if let Err(_) = g {}"
        ),
        3
    );
    assert_eq!(
        counted(discards),
        listed(DISCARDS),
        "the discards found and DISCARDS differ"
    );
}

#[test]
fn the_libraries_forbid_unsafe_code() {
    for path in [
        "src/lib.rs",
        "crates/header-audit/src/lib.rs",
        "crates/process-supervisor/src/lib.rs",
    ] {
        let source = shipped_rust().iter().find(|source| source.path == path);
        let code = &source.unwrap_or_else(|| panic!("{path} is gone")).text;
        assert!(code.contains("#![forbid(unsafe_code)]"), "{path}");
    }
}

#[test]
fn a_closed_terminal_cannot_crash_a_program() {
    const WRITERS: &[&str] = &["print!", "println!", "eprint!", "eprintln!", "dbg!"];
    let found: Vec<_> = shipped_rust()
        .iter()
        .flat_map(|source| WRITERS.iter().map(move |name| (source, name)))
        .filter(|(source, name)| !places(&source.text, name).is_empty())
        .map(|(source, name)| format!("{} uses {name}", source.path))
        .collect();
    assert!(
        found.is_empty(),
        "these end the program when nothing reads its output: {found:#?}"
    );
}
