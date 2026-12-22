//! The files the guards read.

use super::lexer::{self, Syntax};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// The folders at the root that git tracks.
const TRACKED: &[&str] = &[
    ".cargo",
    ".github",
    "apps",
    "crates",
    "resources",
    "src",
    "tests",
    "web",
];

/// Folders at the root that no checkout has: build output, tools and the state of git
/// and of editors.
const UNTRACKED: &[&str] = &[
    ".agents",
    ".claude",
    ".codex",
    ".git",
    ".idea",
    ".ruff_cache",
    ".vscode",
    "dist",
    "docs",
    "node_modules",
    "target",
    "tools",
];

/// Files that no checkout has, wherever they are.
const UNTRACKED_FILES: &[&str] = &[
    ".DS_Store",
    ".env",
    "AGENTS.md",
    "CHANGELOG-DEV.md",
    "CLAUDE.md",
    "Desktop.ini",
    "Thumbs.db",
];

/// Folders inside the tracked ones that hold what a build or a tool wrote.
const GENERATED: &[&str] = &[
    "__pycache__",
    "node_modules",
    "target",
    "apps/desktop/src-tauri/gen",
    "crates/header-audit/fuzz/artifacts",
    "crates/header-audit/fuzz/corpus",
    "crates/header-audit/fuzz/coverage",
    "web/public",
    "web/resources",
];

/// The parts of the workspace that ship, by the folder of their code.
pub const SHIPPED_CODE: &[&str] = &[
    "src/",
    "crates/header-audit/src/",
    "crates/process-supervisor/src/",
    "apps/cli/src/",
    "apps/desktop/src-tauri/src/",
];

pub struct Source {
    /// From the root of the repository, with forward slashes.
    pub path: String,
    pub text: String,
}

pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn toml(path: &str) -> toml::Table {
    toml::from_str(&read(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn json(path: &str) -> serde_json::Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The folder of every crate, from the root: the members and the root package, `""`.
pub fn crates() -> Vec<String> {
    let manifest = toml("Cargo.toml");
    let members = manifest["workspace"]["members"].as_array().expect("a list");
    let names = members
        .iter()
        .map(|m| format!("{}/", m.as_str().expect("a path")));
    let all: Vec<_> = std::iter::once(String::new()).chain(names).collect();
    assert!(all.len() >= 5, "read only {} crates", all.len());
    all
}

/// Every tracked file, by its path from the root.
fn paths() -> &'static BTreeSet<String> {
    static PATHS: OnceLock<BTreeSet<String>> = OnceLock::new();
    PATHS.get_or_init(|| {
        let mut found = BTreeSet::new();
        for (name, is_folder) in children("") {
            if is_folder && TRACKED.contains(&name.as_str()) {
                collect(&name, &mut found);
            } else if !is_folder && !UNTRACKED_FILES.contains(&name.as_str()) {
                found.insert(name);
            }
        }
        assert!(found.len() >= 400, "read only {} files", found.len());
        found
    })
}

fn children(folder: &str) -> Vec<(String, bool)> {
    let entries =
        std::fs::read_dir(root().join(folder)).unwrap_or_else(|e| panic!("{folder}: {e}"));
    let prefix = if folder.is_empty() {
        String::new()
    } else {
        format!("{folder}/")
    };
    entries
        .map(|entry| {
            let entry = entry.expect("a readable folder");
            let name = entry.file_name().into_string().expect("a UTF-8 name");
            (format!("{prefix}{name}"), entry.path().is_dir())
        })
        .collect()
}

fn collect(folder: &str, found: &mut BTreeSet<String>) {
    for (path, is_folder) in children(folder) {
        let name = path.rsplit('/').next().unwrap_or_default();
        let skipped = [GENERATED, UNTRACKED_FILES].concat();
        if skipped.contains(&name) || skipped.contains(&path.as_str()) {
            continue;
        }
        if is_folder {
            collect(&path, found);
        } else {
            found.insert(path);
        }
    }
}

/// The tracked files `wanted` picks by their path.
pub fn files(wanted: impl Fn(&str) -> bool) -> Vec<Source> {
    let chosen = paths().iter().filter(|path| wanted(path));
    chosen
        .map(|path| Source {
            path: path.clone(),
            text: read(path),
        })
        .collect()
}

/// The Rust code that ends up in the programs, without comments, literals and tests.
pub fn shipped_rust() -> &'static [Source] {
    static SOURCES: OnceLock<Vec<Source>> = OnceLock::new();
    SOURCES.get_or_init(|| {
        let rust = files(|path| {
            path.ends_with(".rs") && SHIPPED_CODE.iter().any(|folder| path.starts_with(folder))
        });
        let mut only_for_tests = BTreeSet::new();
        let mut code = Vec::new();
        for source in rust {
            let split = lexer::split(&source.text, Syntax::Rust).code;
            only_for_tests.extend(test_modules(&source.path, &split));
            code.push(Source {
                text: lexer::without_test_items(&source.path, &split),
                path: source.path,
            });
        }
        code.retain(|source| {
            let module = source.path.trim_end_matches(".rs");
            !only_for_tests
                .iter()
                .any(|test: &String| module == test || module.starts_with(&format!("{test}/")))
        });
        assert!(code.len() >= 60, "read only {} shipped files", code.len());
        code
    })
}

/// The modules a file declares only for tests, as paths without `.rs`.
fn test_modules(path: &str, code: &str) -> Vec<String> {
    let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = file.trim_end_matches(".rs");
    let home = match stem {
        "lib" | "main" | "mod" => folder.to_owned(),
        _ => format!("{folder}/{stem}"),
    };
    let mut rest = code;
    let items = std::iter::from_fn(move || {
        rest = &rest[lexer::next_test_item(rest)?.1..];
        Some(rest)
    });
    items
        .filter_map(|item| {
            let item = item.trim_start();
            let public = ["pub(crate)", "pub "]
                .iter()
                .find_map(|word| item.strip_prefix(word));
            let item = public.unwrap_or(item).trim_start();
            let name = item.strip_prefix("mod ")?.split_once(';')?.0.trim();
            name.chars()
                .all(lexer::is_word)
                .then(|| format!("{home}/{name}"))
        })
        .collect()
}

/// The code of the window, without its tests.
pub fn shipped_scripts() -> Vec<Source> {
    let mut scripts = files(|path| {
        path.starts_with("apps/desktop/src/")
            && (path.ends_with(".ts") || path.ends_with(".tsx"))
            && !path.ends_with(".test.ts")
    });
    assert!(scripts.len() >= 60, "read only {} scripts", scripts.len());
    for script in &mut scripts {
        script.text = lexer::split(&script.text, Syntax::Script).code;
    }
    scripts
}

#[test]
fn every_folder_at_the_root_is_read_or_known_to_be_outside_git() {
    let folders: Vec<_> = children("")
        .into_iter()
        .filter(|(_, folder)| *folder)
        .collect();
    for name in TRACKED {
        assert!(
            folders.iter().any(|(folder, _)| folder == name),
            "{name} is gone"
        );
    }
    let known = |name: &str| TRACKED.contains(&name) || UNTRACKED.contains(&name);
    let unknown: Vec<_> = folders.iter().filter(|(name, _)| !known(name)).collect();
    assert!(
        unknown.is_empty(),
        "no guard reads {unknown:?}. Add it to TRACKED, or to UNTRACKED if git ignores it."
    );
}

#[test]
fn modules_for_tests_are_found_from_their_declaration() {
    let code = "#[cfg(test)]\nmod a;\npub mod b;\n#[cfg(test)]\nmod c {}\n#[cfg(test)]\npub(crate) mod d;\n#[cfg(any(test, fuzzing))]\npub mod e;";
    assert_eq!(test_modules("x/lib.rs", code), ["x/a", "x/d", "x/e"]);
    assert_eq!(test_modules("x/y.rs", code), ["x/y/a", "x/y/d", "x/y/e"]);
    let shipped: Vec<_> = shipped_rust()
        .iter()
        .map(|source| source.path.as_str())
        .collect();
    assert!(shipped.contains(&"crates/header-audit/src/rules/cookies.rs"));
    assert!(
        !shipped
            .iter()
            .any(|path| path.contains("test") || path.contains("fuzzing")),
        "{shipped:?}"
    );
}
