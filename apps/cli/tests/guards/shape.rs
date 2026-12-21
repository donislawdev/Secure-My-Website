//! The ceilings on the shape of a function stay on.
//!
//! Clippy enforces them, with the numbers in clippy.toml, and
//! `.github/scripts/shape_ceilings.py` proves in CI that each number is reached. Neither
//! can notice that it was turned off, which is what this guards.

use super::repository::{crates, files, read, toml};
use std::collections::BTreeSet;

const LINTS: &[&str] = &[
    "cognitive_complexity",
    "excessive_nesting",
    "too_many_lines",
];

fn keys(table: &toml::Table) -> BTreeSet<String> {
    table.keys().cloned().collect()
}

#[test]
fn the_workspace_turns_on_every_shape_lint_and_gives_it_a_ceiling() {
    let manifest = toml("Cargo.toml");
    let lints = manifest["workspace"]["lints"]["clippy"]
        .as_table()
        .expect("a table");
    assert_eq!(
        keys(lints),
        LINTS.iter().map(|lint| lint.to_string()).collect()
    );
    // `-D warnings` in CI makes them errors. An error here would also stop the check
    // that every ceiling is reached, at the first crate.
    assert!(
        lints.values().all(|level| level.as_str() == Some("warn")),
        "{lints:?}"
    );

    // Without its number a lint runs at the default of Clippy.
    let ceilings = toml("clippy.toml");
    let expected = LINTS
        .iter()
        .map(|lint| format!("{}-threshold", lint.replace('_', "-")));
    assert_eq!(keys(&ceilings), expected.collect());
    assert!(
        ceilings.values().all(|value| value.is_integer()),
        "{ceilings:?}"
    );
}

#[test]
fn every_crate_takes_the_lints_of_the_workspace() {
    for folder in crates() {
        let manifest = toml(&format!("{folder}Cargo.toml"));
        let inherits = manifest
            .get("lints")
            .and_then(|lints| lints.get("workspace"));
        assert_eq!(
            inherits.and_then(toml::Value::as_bool),
            Some(true),
            "{folder}Cargo.toml needs `[lints] workspace = true`"
        );
    }
}

#[test]
fn ci_still_enforces_the_ceilings_and_asks_whether_they_are_reached() {
    let workflow = read(".github/workflows/ci.yml");
    let commands: Vec<_> = workflow
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .trim_start_matches("- ")
                .strip_prefix("run: ")
        })
        .collect();
    for command in [
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        "python3 .github/scripts/shape_ceilings.py check",
    ] {
        assert!(commands.contains(&command), "CI no longer runs `{command}`");
    }
}

/// The places that switch a lint of Clippy off, or allow unsafe code.
fn exemptions(path: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let attribute = ["allow(", "expect("]
            .iter()
            .any(|word| line.contains(&format!("[{word}")));
        for lint in ["clippy::", "unsafe_code"] {
            if attribute && line.contains(lint) {
                found.push(format!("{path}:{} {lint}", number + 1));
            }
        }
    }
    found
}

#[test]
fn no_code_exempts_itself() {
    let planted = "#[allow(clippy::too_many_lines)]\n#![expect(clippy::all)]\n#[allow(unsafe_code)] // Why.\n#[allow(dead_code)]\n";
    assert_eq!(
        exemptions("a.rs", planted),
        ["a.rs:1 clippy::", "a.rs:2 clippy::", "a.rs:3 unsafe_code"]
    );
    let sources = files(|path| path.ends_with(".rs") && !path.ends_with("guards/shape.rs"));
    let found: Vec<_> = sources
        .iter()
        .flat_map(|source| exemptions(&source.path, &source.text))
        .map(|place| {
            place
                .split_once(':')
                .map(|(path, _)| path.to_owned())
                .unwrap_or_default()
        })
        .collect();
    // Reading the console mode, which has no safe call.
    assert_eq!(found, ["apps/cli/src/color.rs"]);
}
