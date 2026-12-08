//! The window's settings, kept in one small file in the user's settings folder.
//! Today the file holds only the language chosen in the top bar.

use header_audit::{
    files::{self, Existing},
    text::Language,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::{io::Write, path::Path};

/// The file inside the app's settings folder.
const FILE_NAME: &str = "settings.json";

/// The file holds a few dozen bytes. A larger file was not written by the window
/// and is not read.
const MAX_SETTINGS_BYTES: usize = 4 * 1024;

/// What the window shows when a choice could not be saved for the next start.
pub const NOT_SAVED: &str = "language.notSaved";

/// What saving writes: only the fields this version knows.
#[derive(Serialize)]
struct Settings {
    language: Language,
}

/// The language chosen in an earlier session. A missing, unreadable, too large or
/// damaged file, a file that is not a JSON object, or a language this version does
/// not know counts as no choice: the window then starts in the system language, and
/// the next choice replaces the file. Unknown fields are ignored, so a file from a
/// newer version still gives its language.
pub fn saved_language(folder: &Path) -> Option<Language> {
    let mut bytes = Vec::new();
    files::read_limited(&folder.join(FILE_NAME), MAX_SETTINGS_BYTES, &mut bytes).ok()?;
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    // Read as an object, not through a derived struct: serde would also take the
    // array ["pl"] as the struct's fields in order.
    let mut settings: Map<String, Value> = serde_json::from_slice(bytes).ok()?;
    serde_json::from_value(settings.remove("language")?).ok()
}

/// Remembers the language for the next start. The file is replaced in one step, so
/// a write that fails leaves the earlier choice in place.
pub fn save_language(folder: &Path, language: Language) -> Result<(), &'static str> {
    std::fs::create_dir_all(folder).map_err(|_| NOT_SAVED)?;
    let settings = Settings { language };
    files::publish(&folder.join(FILE_NAME), Existing::Replace, |file| {
        serde_json::to_writer_pretty(&mut *file, &settings)?;
        file.write_all(b"\n")
    })
    .map_err(|_| NOT_SAVED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_settings(folder: &Path, bytes: &[u8]) {
        fs::create_dir_all(folder).unwrap();
        fs::write(folder.join(FILE_NAME), bytes).unwrap();
    }

    #[test]
    fn a_saved_language_comes_back_and_a_later_choice_replaces_it() {
        let temp = tempfile::tempdir().unwrap();
        // The folder does not exist before the first choice.
        let folder = temp.path().join("dev.example.app");
        assert_eq!(saved_language(&folder), None);

        save_language(&folder, Language::Pl).unwrap();
        assert_eq!(saved_language(&folder), Some(Language::Pl));
        save_language(&folder, Language::En).unwrap();
        assert_eq!(saved_language(&folder), Some(Language::En));

        assert_eq!(
            fs::read_to_string(folder.join(FILE_NAME)).unwrap(),
            "{\n  \"language\": \"en\"\n}\n"
        );
        // Nothing but the settings file is left behind.
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
    }

    #[test]
    fn a_file_the_window_cannot_use_counts_as_no_choice() {
        let temp = tempfile::tempdir().unwrap();
        // Canary: the same path with a usable file gives its language, so a None
        // below comes from the content, not from a path that is never read.
        write_settings(temp.path(), br#"{"language": "pl"}"#);
        assert_eq!(saved_language(temp.path()), Some(Language::Pl));

        let unusable: [(&str, &[u8]); 9] = [
            ("empty", b""),
            ("damaged", br#"{"language": "#),
            ("an array", br#"["pl"]"#),
            ("a bare string", br#""pl""#),
            ("unknown language", br#"{"language": "de"}"#),
            ("upper case", br#"{"language": "PL"}"#),
            ("not a string", br#"{"language": 1}"#),
            ("no language", br#"{"language": null}"#),
            ("not UTF-8", b"{\"language\": \"\xFF\"}"),
        ];
        for (case, bytes) in unusable {
            write_settings(temp.path(), bytes);
            assert_eq!(saved_language(temp.path()), None, "{case}");
        }
    }

    #[test]
    fn unknown_fields_and_a_byte_order_mark_are_accepted() {
        let temp = tempfile::tempdir().unwrap();
        write_settings(
            temp.path(),
            b"\xEF\xBB\xBF{\"theme\": \"dark\", \"language\": \"pl\"}",
        );
        assert_eq!(saved_language(temp.path()), Some(Language::Pl));
    }

    #[test]
    fn a_file_over_the_limit_is_not_read() {
        let temp = tempfile::tempdir().unwrap();
        let json = br#"{"language": "pl"}"#;
        let mut padded = json.to_vec();
        padded.resize(MAX_SETTINGS_BYTES, b' ');
        write_settings(temp.path(), &padded);
        assert_eq!(saved_language(temp.path()), Some(Language::Pl));

        padded.push(b' ');
        write_settings(temp.path(), &padded);
        assert_eq!(saved_language(temp.path()), None);
    }

    #[test]
    fn a_save_that_cannot_write_says_so_and_changes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        // The settings folder is a file.
        let file = temp.path().join("file");
        fs::write(&file, b"keep").unwrap();
        assert_eq!(save_language(&file, Language::Pl), Err(NOT_SAVED));
        assert_eq!(fs::read(&file).unwrap(), b"keep");

        // The settings file is a folder.
        let folder = temp.path().join("folder");
        fs::create_dir_all(folder.join(FILE_NAME).join("inside")).unwrap();
        assert_eq!(save_language(&folder, Language::Pl), Err(NOT_SAVED));
        assert!(folder.join(FILE_NAME).join("inside").is_dir());
        assert_eq!(saved_language(&folder), None);
    }
}
