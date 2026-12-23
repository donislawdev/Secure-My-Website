//! What people read in the repository is English and typed with plain punctuation.
//!
//! Only the texts of the window and of the website are translated, and those live in
//! files of their own. A dash is a flat hyphen and prose has no semicolons, so text from
//! different days reads the same.
//!
//! What this cannot see: a sentence that is English and wrong, and a Polish word without
//! Polish letters that is not on the list.

use super::{
    code::{line_of, words},
    lexer::{self, Syntax},
    repository::{Source, files, json},
};
use std::collections::BTreeSet;

const POLISH_LETTERS: &str = "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ";

/// Common Polish words written without Polish letters that are no English words.
const POLISH_WORDS: &[&str] = &[
    "albo",
    "bez",
    "bylo",
    "czy",
    "dla",
    "gdy",
    "gdzie",
    "jako",
    "jesli",
    "jest",
    "juz",
    "ktora",
    "ktory",
    "lub",
    "moze",
    "nie",
    "oraz",
    "poniewaz",
    "przez",
    "przy",
    "sie",
    "teraz",
    "tutaj",
    "tylko",
    "tym",
    "wiec",
    "wszystkie",
    "zeby",
    "zostaje",
];

/// Whether a file is written in another language on purpose.
fn translated(path: &str) -> bool {
    path == "resources/pl.json"
        || path.starts_with("web/content/pl/")
        || path.starts_with("web/data/pl/")
        || path.starts_with("web/i18n/pl")
}

/// Text nobody here wrote.
fn foreign(path: &str) -> bool {
    path == "LICENSE" || path.starts_with(".github/release/licence-texts/")
}

/// A piece of prose: a line of a comment or of a Markdown file.
struct Prose {
    path: String,
    line: usize,
    text: String,
}

/// The prose without what is quoted from code: fenced blocks and `code spans`.
fn without_code(lines: impl Iterator<Item = (usize, String)>) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let (mut fenced, mut span) = (false, false);
    for (number, line) in lines {
        let bare = line.trim_start_matches(['/', '!', '*', '#', ' ']);
        if bare.starts_with("```") || bare.starts_with("~~~") {
            fenced = !fenced;
            span = false;
            continue;
        }
        if fenced {
            continue;
        }
        if bare.trim().is_empty() {
            // A paragraph ends a code span that was never closed.
            span = false;
        }
        let mut text = String::new();
        for c in line.chars() {
            if c == '`' {
                span = !span;
            } else if !span {
                text.push(c);
            }
        }
        out.push((number, text));
    }
    out
}

/// The comments of a file line by line, each block of them on its own.
fn comment_lines(text: &str, syntax: Syntax) -> Vec<(usize, String)> {
    let mut blocks: Vec<Vec<(usize, String)>> = Vec::new();
    for comment in lexer::split(text, syntax).comments {
        let lines = comment.text.lines().enumerate();
        let lines: Vec<_> = lines
            .map(|(i, line)| (comment.line + i, line.to_owned()))
            .collect();
        let follows =
            |block: &Vec<(usize, String)>| block.last().is_some_and(|(l, _)| l + 1 == comment.line);
        match blocks.last_mut().filter(|block| follows(block)) {
            Some(block) => block.extend(lines),
            None => blocks.push(lines),
        }
    }
    blocks
        .into_iter()
        .flat_map(|block| without_code(block.into_iter()))
        .collect()
}

fn prose_of(source: &Source) -> Vec<Prose> {
    let lines = if source.path.ends_with(".md") {
        without_code(
            source
                .text
                .lines()
                .enumerate()
                .map(|(i, line)| (i + 1, line.to_owned())),
        )
    } else if let Some(syntax) = Syntax::of(&source.path) {
        comment_lines(&source.text, syntax)
    } else {
        Vec::new()
    };
    let path = &source.path;
    lines
        .into_iter()
        .map(|(line, text)| Prose {
            path: path.clone(),
            line,
            text,
        })
        .collect()
}

fn all_prose() -> Vec<Prose> {
    let sources =
        files(|path| !foreign(path) && (path.ends_with(".md") || Syntax::of(path).is_some()));
    assert!(sources.len() >= 300, "read only {} files", sources.len());
    let prose: Vec<_> = sources.iter().flat_map(prose_of).collect();
    assert!(
        prose.len() >= 3000,
        "read only {} lines of prose",
        prose.len()
    );
    prose
}

fn polish_in(text: &str) -> Option<String> {
    if let Some(letter) = text.chars().find(|&c| POLISH_LETTERS.contains(c)) {
        return Some(letter.to_string());
    }
    let lower = text.to_lowercase();
    let found = words(&lower)
        .into_iter()
        .find(|(_, word)| POLISH_WORDS.contains(word));
    found.map(|(_, word)| word.to_owned())
}

#[test]
fn comments_and_documents_are_in_english() {
    for (text, expected) in [
        ("Reads the zażółć file.", Some("ż")),
        ("Nie rusz.", Some("nie")),
        ("One line, nothing special.", None),
    ] {
        assert_eq!(polish_in(text).as_deref(), expected, "{text}");
    }
    let prose = all_prose();
    let found: Vec<_> = prose
        .iter()
        .filter(|prose| !translated(&prose.path))
        .filter_map(|prose| {
            Some(format!(
                "{}:{} {}",
                prose.path,
                prose.line,
                polish_in(&prose.text)?
            ))
        })
        .collect();
    assert!(found.is_empty(), "{found:#?}");
}

/// Punctuation that prose here does not use.
fn punctuation(text: &str) -> Option<char> {
    let mut rest = text.to_owned();
    // `&lt;` ends with a semicolon that no reader sees.
    for entity in ["&lt;", "&gt;", "&amp;", "&nbsp;", "&quot;"] {
        rest = rest.replace(entity, " ");
    }
    rest.chars()
        .find(|c| matches!(c, ';' | '\u{2010}'..='\u{2015}' | '\u{2212}'))
}

#[test]
fn prose_has_flat_hyphens_and_no_semicolons() {
    let source = |path: &str, text: &str| Source {
        path: path.into(),
        text: text.into(),
    };
    let planted = [
        source(
            "a.rs",
            "let a = 1; // One; two.\n/// `x;` is code.\n/// ```\n/// a();\n/// ```\n/// Three \u{2014} four.",
        ),
        source("a.md", "A &lt;tag&gt;.\n```\na;\n```\nB `c;\nd;` e; f"),
        source("a.py", "x = 'a; b'  # Not; this.\n"),
    ];
    let faults = |prose: &[Prose]| -> Vec<String> {
        let faults = prose
            .iter()
            .filter(|prose| punctuation(&prose.text).is_some());
        faults
            .map(|prose| format!("{}:{}", prose.path, prose.line))
            .collect()
    };
    let planted: Vec<_> = planted.iter().flat_map(prose_of).collect();
    assert_eq!(faults(&planted), ["a.rs:1", "a.rs:6", "a.md:6", "a.py:1"]);

    let found = faults(&all_prose());
    assert!(
        found.is_empty(),
        "a semicolon or a long dash in prose: {found:#?}"
    );
}

/// Texts of the window that quote a header, a DNS record or a line of configuration.
const QUOTED: &[&str] = &[
    "guidance.dmarcMissing",
    "guidance.dmarcUnreadable",
    "guidance.httpsOldTls",
    "guidance.mtaStsRecord",
    "guidance.preloadListAtRisk",
    "guidance.redirectMissing",
    "legacy.xss.block",
    "mtaSts.unreadable",
];

#[test]
fn the_texts_of_the_window_follow_the_same_punctuation() {
    for path in ["resources/en.json", "resources/pl.json"] {
        let texts = json(path);
        let texts = texts.as_object().expect("an object of texts");
        assert!(texts.len() >= 1000, "{path} has only {} texts", texts.len());
        let found: Vec<_> = texts
            .iter()
            .filter(|(_, text)| {
                text.as_str()
                    .is_some_and(|text| punctuation(text).is_some())
            })
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(found, QUOTED, "{path}");
    }
}

fn invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        || c.is_control() && !matches!(c, '\n' | '\r' | '\t')
}

#[test]
fn no_file_holds_a_character_nobody_can_see() {
    assert!("a\u{202e}b".chars().any(invisible) && !"a\tb\r\n\u{a0}ł".chars().any(invisible));
    const PICTURES: &[&str] = &["gif", "icns", "ico", "png", "ttf", "webp", "woff2"];
    // Inputs of the fuzz targets, where such a character is what is asked about.
    const SEEDS: &str = "crates/header-audit/fuzz/seeds/";
    let sources = files(|path| {
        let extension = path.rsplit('.').next().unwrap_or_default();
        !PICTURES.contains(&extension) && !path.starts_with(SEEDS)
    });
    let found: Vec<_> = sources
        .iter()
        .filter_map(|source| {
            let at = source.text.find(invisible)?;
            Some(format!("{}:{}", source.path, line_of(&source.text, at)))
        })
        .collect();
    assert!(found.is_empty(), "{found:#?}");
}

/// Words the Polish texts use that are English too.
const BOTH: &[&str] = &["fragment"];

/// Words of at least four letters that only the Polish texts of the window use, without
/// Polish letters, which is how such a word would look in a name.
fn polish_vocabulary() -> BTreeSet<String> {
    let texts = |path: &str| -> BTreeSet<String> {
        let texts = json(path);
        let texts = texts.as_object().expect("an object of texts");
        let texts = texts.values().filter_map(serde_json::Value::as_str);
        texts
            .flat_map(|text| {
                words(&text.to_lowercase())
                    .into_iter()
                    .map(|(_, w)| plain(w))
                    .collect::<Vec<_>>()
            })
            .filter(|word| word.len() >= 4 && word.chars().all(|c| c.is_ascii_lowercase()))
            .collect()
    };
    let english = texts("resources/en.json");
    let mut polish = texts("resources/pl.json");
    polish.retain(|word| !english.contains(word) && !BOTH.contains(&word.as_str()));
    polish
}

fn plain(word: &str) -> String {
    word.chars()
        .map(
            |c| match POLISH_LETTERS.chars().position(|letter| letter == c) {
                Some(at) => "acelnoszzACELNOSZZ".chars().nth(at).unwrap_or(c),
                None => c,
            },
        )
        .collect()
}

/// The words of a name: `readFile_now` gives `read`, `file` and `now`.
fn words_of_name(name: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut before = '_';
    for c in name.chars() {
        if c == '_' || c.is_uppercase() && !before.is_uppercase() {
            out.push(String::new());
        }
        if c != '_' {
            out.last_mut()
                .expect("never empty")
                .extend(c.to_lowercase());
        }
        before = c;
    }
    out.retain(|word| !word.is_empty());
    out
}

fn polish_names(source: &Source, vocabulary: &BTreeSet<String>) -> Vec<String> {
    let Some(syntax) = Syntax::of(&source.path) else {
        return Vec::new();
    };
    let code = lexer::split(&source.text, syntax).code;
    let foreign =
        |name: &str| !name.is_ascii() || words_of_name(name).iter().any(|w| vocabulary.contains(w));
    let names = words(&code).into_iter().filter(|(_, name)| foreign(name));
    names
        .map(|(at, name)| format!("{}:{} {name}", source.path, line_of(&code, at)))
        .collect()
}

#[test]
fn names_in_the_code_are_in_english() {
    let vocabulary = polish_vocabulary();
    assert!(vocabulary.len() >= 1000, "only {} words", vocabulary.len());
    assert!(
        vocabulary.contains("naglowek"),
        "the vocabulary lost its Polish letters"
    );
    let planted = Source {
        path: "a.rs".into(),
        text: "let headerNaglowek = \"nagłówek\"; // nagłówek\nfn read_header() {}\nlet błąd = 1;"
            .into(),
    };
    assert_eq!(
        polish_names(&planted, &vocabulary),
        ["a.rs:1 headerNaglowek", "a.rs:3 błąd"]
    );

    let code = files(|path| {
        [".rs", ".ts", ".tsx", ".mts", ".py"]
            .iter()
            .any(|extension| path.ends_with(extension))
    });
    let found: Vec<_> = code
        .iter()
        .flat_map(|source| polish_names(source, &vocabulary))
        .collect();
    assert!(found.is_empty(), "{found:#?}");
}
