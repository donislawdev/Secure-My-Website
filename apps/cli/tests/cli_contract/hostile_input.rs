//! Arguments nobody would type on purpose, and files that are damaged or are something
//! else than their name says. The program may refuse them, in words a person can read. It
//! may not fall over, send anything or change a file.
//!
//! A test draws the same input every time, so a red one is about the change.
//! .github/workflows/fuzz.yml sets SMW_SEED and SMW_ROUNDS and draws new ones. What the
//! engine does with such text is asked far more often there, by the targets in
//! crates/header-audit/fuzz.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const THREADS: u64 = 4;

/// Numbers that look random and are the same for the same start (SplitMix64).
struct Draw(u64);

impl Draw {
    fn number(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        usize::try_from(self.number() % end as u64).unwrap()
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

fn setting(name: &str, usual: u64) -> u64 {
    std::env::var(name).map_or(usual, |value| value.parse().expect("a number"))
}

fn run(folder: &Path, arguments: &[OsString]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_secure-my-website"))
        .current_dir(folder)
        .args(arguments)
        .output()
        .unwrap()
}

/// What is wrong with how the program ended, if anything is.
fn fault(output: &Output, codes: &[i32]) -> Option<String> {
    let code = output.status.code();
    if !code.is_some_and(|code| codes.contains(&code)) {
        let error = String::from_utf8_lossy(&output.stderr);
        return Some(format!("it ended with {code:?}: {error}"));
    }
    for bytes in [&output.stdout, &output.stderr] {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Some(format!("it wrote no text: {bytes:?}"));
        };
        let hidden =
            |ch: char| (ch.is_control() && ch != '\n') || ('\u{202a}'..='\u{202e}').contains(&ch);
        if text.contains(hidden) {
            return Some(format!("it wrote what a terminal does not show: {text:?}"));
        }
    }
    let refused = code == Some(2);
    if refused && (output.stderr.trim_ascii().is_empty() || !output.stdout.is_empty()) {
        return Some("it refused without saying why, or said it on the wrong channel".into());
    }
    None
}

fn seed(name: &str) -> Vec<u8> {
    let seeds = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/header-audit/fuzz/seeds"
    );
    fs::read(Path::new(seeds).join(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn files_in(folder: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let entries = fs::read_dir(folder).unwrap().map(|e| e.unwrap().path());
    entries
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect()
}

/// Every option the help names, so a new one is drawn from the day it is there.
fn options() -> Vec<OsString> {
    let help = header_audit::text::english("cli.help");
    let words = help.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'));
    let mut options: Vec<_> = words.filter(|word| word.starts_with("--")).collect();
    options.sort_unstable();
    options.dedup();
    assert!(options.len() >= 20, "{options:?}");
    options.into_iter().map(OsString::from).collect()
}

/// Text a system can hand over that is no Unicode.
fn no_unicode() -> OsString {
    #[cfg(windows)]
    return std::os::windows::ffi::OsStringExt::from_wide(&[0x61, 0xd800]);
    #[cfg(not(windows))]
    return std::os::unix::ffi::OsStringExt::from_vec(vec![b'a', 0xff]);
}

fn values() -> Vec<OsString> {
    let long = "a".repeat(5000);
    let mut values: Vec<OsString> = [
        "",
        " ",
        "-",
        "--",
        "---",
        "-h",
        "--json=1",
        "--JSON",
        "json",
        "warning",
        "csp",
        "report.json",
        "project.json",
        "list.txt",
        "paths.txt",
        "missing.txt",
        "new.txt",
        ".",
        "../../x",
        "..\\..\\x",
        "shop.example",
        "https://shop.example/a?b=c#d",
        "https://name:secret@shop.example/",
        "HTTP://SHOP.EXAMPLE:80",
        "http://[::1",
        "http://[::1]:65536/",
        "http://127.0.0.1:0/",
        "https://",
        "https:///",
        "://",
        "ftp://shop.example/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://shop.example/\u{1b}[31m",
        "https://shop.example/\u{202e}gnp.exe",
        "\u{1b}]0;title\u{7}",
        "\u{202e}elpmaxe.pohs",
        "caf\u{e9}.example",
        "\u{ff11}\u{ff12}\u{ff17}.0.0.1",
        "\u{1f95c}.example",
        "a\u{200b}b.example",
        "line\nline",
        "\r\n",
        "\t",
        "%00",
        "%s%n",
        "{address}",
        "$(whoami)",
        "0",
        "-1",
        "99999999999999999999",
    ]
    .map(OsString::from)
    .into();
    values.push(format!("https://shop.example/{long}").into());
    values.push(long.into());
    values.push(no_unicode());
    values
}

fn drawn_arguments(draw: &mut Draw, options: &[OsString], values: &[OsString]) -> Vec<OsString> {
    let mut arguments = Vec::new();
    for _ in 0..=draw.below(4) {
        let kind = draw.below(4);
        if kind != 0 {
            arguments.push(draw.pick(options).clone());
        }
        if kind < 3 {
            arguments.push(draw.pick(values).clone());
        }
    }
    // Nothing a test makes up may reach a network or write a file.
    if !arguments.iter().any(|argument| argument == "--dry-run") {
        arguments.push("--dry-run".into());
    }
    arguments
}

#[test]
fn whatever_the_arguments_are_the_program_answers_in_words() {
    let folder = tempfile::tempdir().unwrap();
    for (name, from) in [
        ("report.json", "saved_report/example"),
        ("project.json", "project/short"),
        ("list.txt", "lists/addresses"),
        ("paths.txt", "lists/paths"),
    ] {
        fs::write(folder.path().join(name), seed(from)).unwrap();
    }
    let before = files_in(folder.path());
    let (options, values) = (options(), values());
    let (start, rounds) = (setting("SMW_SEED", 1), setting("SMW_ROUNDS", 240));
    let accepted: usize = std::thread::scope(|scope| {
        let drawn = |thread: u64| {
            let mut draw = Draw(start.wrapping_mul(THREADS).wrapping_add(thread));
            let (folder, options, values) = (folder.path(), &options, &values);
            scope.spawn(move || {
                let mut accepted = 0;
                for _ in 0..rounds / THREADS {
                    let arguments = drawn_arguments(&mut draw, options, values);
                    let output = run(folder, &arguments);
                    if let Some(fault) = fault(&output, &[0, 2]) {
                        panic!("SMW_SEED={start}: {arguments:?}: {fault}");
                    }
                    accepted += usize::from(output.status.success());
                }
                accepted
            })
        };
        let threads: Vec<_> = (0..THREADS).map(drawn).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert!(accepted > 0, "nothing drawn was worth an answer");
    assert!(
        files_in(folder.path()) == before,
        "a dry run changed a file"
    );
}

#[test]
fn an_address_is_checked_before_it_is_shown() {
    let folder = tempfile::tempdir().unwrap();
    for address in ["\u{1b}[31mshop.example", "https://\u{202e}/", "a\u{7}"] {
        for option in ["--sitemap", "--find-pages"] {
            let output = run(folder.path(), &[option.into(), address.into()]);
            assert_eq!(output.status.code(), Some(2), "{option} {address:?}");
            assert_eq!(fault(&output, &[2]), None, "{option} {address:?}");
        }
    }
}

/// The same file after things that happen to files, and files that are something else.
fn damaged(file: &[u8], draw: &mut Draw) -> Vec<(String, Vec<u8>)> {
    let half = file.len() / 2;
    let text = String::from_utf8_lossy(file);
    let utf16 = |bytes: fn(u16) -> [u8; 2]| {
        let units = std::iter::once(0xfeff).chain(text.encode_utf16());
        units.flat_map(bytes).collect::<Vec<_>>()
    };
    let with = |inserted: &[u8]| [&file[..half], inserted, &file[half..]].concat();
    let mut files: Vec<(String, Vec<u8>)> = [
        ("empty", vec![]),
        ("only a byte order mark", b"\xef\xbb\xbf".to_vec()),
        ("the first half", file[..half].to_vec()),
        ("the second half", file[half..].to_vec()),
        ("without its last byte", file[..file.len() - 1].to_vec()),
        ("twice", [file, file].concat()),
        ("zeros", vec![0; file.len()]),
        ("UTF-16, low byte first", utf16(u16::to_le_bytes)),
        ("UTF-16, high byte first", utf16(u16::to_be_bytes)),
        ("Windows line ends", text.replace('\n', "\r\n").into_bytes()),
        ("a byte that is no text", with(b"\xff")),
        ("a zero inside", with(b"\0")),
        ("an escape inside", with(b"\x1b[31m\x07")),
        ("text that turns around", with("\u{202e}".as_bytes())),
        ("a picture", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec()),
        ("an archive", b"PK\x03\x04\x14\0\0\0\x08\0".to_vec()),
        (
            "compressed and cut",
            b"\x1f\x8b\x08\0\0\0\0\0\0\x03\x4b".to_vec(),
        ),
        ("very deep", vec![b'['; 100_000]),
        ("very deep elements", b"<a>".repeat(50_000)),
        ("one long line", vec![b'a'; 1 << 20]),
    ]
    .map(|(name, bytes)| (name.to_owned(), bytes))
    .into();
    for _ in 0..setting("SMW_ROUNDS", 240) / 60 {
        let mut bytes = file.to_vec();
        let mut changes = Vec::new();
        for _ in 0..=draw.below(6) {
            let (at, byte) = (draw.below(bytes.len()), draw.number().to_le_bytes()[0]);
            bytes[at] = byte;
            changes.push((at, byte));
        }
        files.push((format!("with other bytes at {changes:?}"), bytes));
    }
    files
}

#[test]
fn a_damaged_file_is_refused_in_words_or_read_for_what_it_says() {
    let page_file = |name: &str| {
        let file = seed(&format!("pages_file/{name}"));
        let end = file.iter().position(|byte| *byte == b'\n').unwrap();
        file[end + 1..].to_vec()
    };
    let report = seed("saved_report/example");
    // What reads the file, with the file name last, and the file.
    let cases: [(&[&str], Vec<u8>); 12] = [
        (&["--report", "file.json"], report.clone()),
        (
            &["--bug-report", "csp", "--report", "file.json"],
            report.clone(),
        ),
        (
            &["--report", "good", "--compare", "file.json"],
            report.clone(),
        ),
        (
            &["--report", "good", "--baseline", "file.json"],
            report.clone(),
        ),
        (
            &["--dry-run", "--bearer-stdin", "--project", "file.json"],
            seed("project/full"),
        ),
        (
            &["--dry-run", "--url-list", "file.txt"],
            seed("lists/addresses"),
        ),
        (
            &[
                "--dry-run",
                "shop.example",
                "--exposed-files-from",
                "file.txt",
            ],
            seed("lists/paths"),
        ),
        (
            &["--dry-run", "--pages-from", "file.xml"],
            page_file("sitemap"),
        ),
        (
            &["--dry-run", "--pages-from", "file.csv"],
            page_file("table"),
        ),
        (
            &["--dry-run", "--pages-from", "file.tsv"],
            page_file("tabs"),
        ),
        (
            &["--dry-run", "--pages-from", "file.txt"],
            page_file("list"),
        ),
        (
            &["--dry-run", "--pages-from", "file.gz"],
            page_file("compressed"),
        ),
    ];
    let start = setting("SMW_SEED", 1);
    std::thread::scope(|scope| {
        for (index, (arguments, file)) in (0..).zip(&cases) {
            let report = &report;
            scope.spawn(move || {
                let folder = tempfile::tempdir().unwrap();
                let place = folder.path().join(arguments.last().unwrap());
                fs::write(folder.path().join("good"), report).unwrap();
                let arguments: Vec<_> = arguments.iter().map(OsString::from).collect();
                fs::write(&place, file).unwrap();
                let whole = run(folder.path(), &arguments);
                assert_eq!(fault(&whole, &[0, 3]), None, "{arguments:?}, not damaged");
                for (damage, bytes) in damaged(file, &mut Draw(start.wrapping_add(index))) {
                    fs::write(&place, bytes).unwrap();
                    let output = run(folder.path(), &arguments);
                    if let Some(fault) = fault(&output, &[0, 1, 2, 3]) {
                        panic!("SMW_SEED={start}: {arguments:?}, {damage}: {fault}");
                    }
                }
                fs::remove_file(&place).unwrap();
                fs::create_dir(&place).unwrap();
                let folder_instead = run(folder.path(), &arguments);
                assert_eq!(
                    fault(&folder_instead, &[2]),
                    None,
                    "{arguments:?}, a folder"
                );
            });
        }
    });
}

#[test]
fn a_bad_answer_is_seen() {
    let folder = tempfile::tempdir().unwrap();
    let good = run(folder.path(), &["--version".into()]);
    assert_eq!(fault(&good, &[0]), None);
    let refused = run(folder.path(), &["--no-such-option".into()]);
    assert_eq!(fault(&refused, &[2]), None);
    let changed = |output: &Output, stdout: &str, stderr: &str| Output {
        status: output.status,
        stdout: stdout.into(),
        stderr: stderr.into(),
    };
    for (name, bad) in [
        ("another code", refused.clone()),
        ("an escape", changed(&good, "a\u{1b}[31m", "")),
        ("text that turns around", changed(&good, "", "a\u{202e}b")),
    ] {
        assert!(fault(&bad, &[0]).is_some(), "{name}");
    }
    for (name, bad) in [
        ("no word", changed(&refused, "", " \n")),
        ("the wrong channel", changed(&refused, "no", "no")),
    ] {
        assert!(fault(&bad, &[2]).is_some(), "{name}");
    }
}
