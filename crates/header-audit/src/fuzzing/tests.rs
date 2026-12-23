//! Every input saved in `fuzz/seeds`, on every system the tests run on. An input that
//! once broke a promise is saved there, so it is asked again on every change.

use super::{TARGETS, promises};
use std::{collections::BTreeSet, panic, path::PathBuf};

fn folder(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "fuzz", name].iter().collect()
}

fn names(folder: &PathBuf) -> BTreeSet<String> {
    std::fs::read_dir(folder)
        .unwrap_or_else(|error| panic!("{}: {error}", folder.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn every_promise_holds_for_every_saved_input() {
    for (name, target) in TARGETS {
        let seeds = folder("seeds").join(name);
        let inputs = names(&seeds);
        assert!(!inputs.is_empty(), "{name} has no saved input");
        for input in inputs {
            let data = std::fs::read(seeds.join(&input)).unwrap();
            if panic::catch_unwind(|| target(&data)).is_err() {
                panic!("fuzz/seeds/{name}/{input} breaks a promise, which is printed above");
            }
        }
    }
}

#[test]
fn every_target_is_run_and_has_saved_inputs() {
    let targets: BTreeSet<_> = TARGETS.iter().map(|(name, _)| (*name).to_owned()).collect();
    let mut run: BTreeSet<_> = names(&folder("fuzz_targets"))
        .iter()
        .map(|file| file.trim_end_matches(".rs").to_owned())
        .collect();
    assert!(run.remove("canary"));
    assert_eq!(run, targets);
    assert_eq!(names(&folder("seeds")), targets);
}

fn breaks(promise: impl FnOnce() + panic::UnwindSafe) -> bool {
    panic::catch_unwind(promise).is_err()
}

#[test]
fn a_broken_promise_is_seen() {
    for page in [
        "<p><script>x</script></p>",
        "<p onclick=\"x\">a</p>",
        "<a href=\"https://other.example/\">a</a>",
    ] {
        assert!(
            breaks(|| promises::a_page_has_only_our_elements(page)),
            "{page}"
        );
    }
    promises::a_page_has_only_our_elements("<p class=\"a\"><a href=\"#b\">&lt;script&gt;</a></p>");
    for text in ["", "a\u{1b}[31m", "a\u{202e}b"] {
        assert!(breaks(|| promises::people_can_read(text)), "{text:?}");
    }
    for command in [
        "rm -r x",
        "curl -sS \"https://a.example/$(id)\"",
        "curl -sS \"https://a.example/\"; id",
        "curl -sS \"https://a.example/",
        "dig +short TXT a.example|id",
    ] {
        let report = format!("text\n```\n{command}\n```\n");
        assert!(
            breaks(|| promises::commands_do_what_they_say(&report)),
            "{command}"
        );
    }
    promises::commands_do_what_they_say(
        "text\n```\ncurl -sSI -X GET \"https://a.example/b;c?d=e&f\"\n```\nrm -r x\n",
    );
    assert!(breaks(|| {
        let address = reqwest::Url::parse("https://shop.example/").unwrap();
        let mut report = super::plain_audit(&address);
        report.settings.cors_origin = Some("not an origin".to_owned());
        promises::every_report_opens_again(&address, report);
    }));
}
