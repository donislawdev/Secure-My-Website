//! A scan project: the settings of a scan saved in a file, so the desktop app and
//! the CLI can run the same scan again. It never holds a token or a result.
//!
//! A project steers what a scan requests, so a setting this version does not know
//! is an error, never skipped: skipping it would run a different scan than the one
//! saved, without a word.

use crate::{
    accepted::{self, AcceptedWarningInput, AcceptedWarnings, MAX_ACCEPTED_WARNINGS},
    auth::RequestAuthentication,
    files::{self, Existing, PublishError, ReadError},
    scan::{PlanError, ScanPlan},
    text::Language,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::Value;
use std::{collections::HashSet, fmt, io::Write, path::Path};

/// The version of the project format.
pub const PROJECT_SCHEMA_VERSION: u8 = 1;
/// Twenty addresses and a hundred accepted warnings, each with an address of up to
/// 4096 bytes and the longest reason, fit with room to spare.
pub const MAX_PROJECT_BYTES: usize = 1_048_576;
/// The settings a project can hold, in the order they are written.
const SETTINGS: [&str; 5] = [
    "schemaVersion",
    "addresses",
    "authentication",
    "probeHttp3",
    "acceptedWarnings",
];
/// A setting name from the file is shown at most this many characters long.
const MAX_SHOWN_NAME_CHARS: usize = 64;

/// A checked scan project. Its plan is the same plan the addresses would give if
/// they were typed, so a saved project always runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanProject {
    plan: ScanPlan,
    probe_http3: bool,
    accepted: AcceptedWarnings,
}

impl ScanProject {
    /// `accepted` must have been checked against the pages of `plan`.
    pub const fn new(plan: ScanPlan, probe_http3: bool, accepted: AcceptedWarnings) -> Self {
        Self {
            plan,
            probe_http3,
            accepted,
        }
    }

    pub const fn plan(&self) -> &ScanPlan {
        &self.plan
    }

    pub const fn probe_http3(&self) -> bool {
        self.probe_http3
    }

    pub const fn accepted(&self) -> &AcceptedWarnings {
        &self.accepted
    }
}

impl Serialize for ScanProject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct FileProject<'a> {
            schema_version: u8,
            addresses: &'a [String],
            authentication: RequestAuthentication,
            probe_http3: bool,
            accepted_warnings: &'a AcceptedWarnings,
        }
        FileProject {
            schema_version: PROJECT_SCHEMA_VERSION,
            addresses: self.plan.requests(),
            authentication: self.plan.authentication(),
            probe_http3: self.probe_http3,
            accepted_warnings: &self.accepted,
        }
        .serialize(serializer)
    }
}

/// A project read from a file, with the file's name for the window to show.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenedProject {
    pub file_name: String,
    pub project: ScanProject,
}

/// Why a project cannot be read or saved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectError {
    pub key: &'static str,
    /// The setting the error is about, as named in the file and safe to display.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    /// The zero-based position of the address the error is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// The one-based line of a JSON syntax error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The zero-based position of the accepted warning the error is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted: Option<usize>,
    /// The zero-based position of an earlier accepted warning for the same warning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<usize>,
}

impl From<&'static str> for ProjectError {
    fn from(key: &'static str) -> Self {
        Self {
            key,
            setting: None,
            index: None,
            line: None,
            accepted: None,
            first: None,
        }
    }
}

/// The address at fault keeps its position in the list it came from.
impl From<PlanError> for ProjectError {
    fn from(error: PlanError) -> Self {
        Self {
            index: error.index,
            ..Self::from(error.key)
        }
    }
}

impl ProjectError {
    pub(crate) fn setting(key: &'static str, name: &str) -> Self {
        Self {
            setting: Some(shown_name(name)),
            ..Self::from(key)
        }
    }

    /// The same error, about the accepted warning at `index`.
    pub(crate) fn in_accepted(self, index: usize) -> Self {
        Self {
            accepted: Some(index),
            ..self
        }
    }

    /// The whole message, with the setting, line, address or accepted warning filled in.
    pub fn message(&self, language: Language) -> String {
        let mut text = language.text(self.key).to_owned();
        if let Some(line) = self.line {
            text = text.replace("{line}", &line.to_string());
        }
        if let Some(first) = self.first {
            text = text.replace("{first}", &(first + 1).to_string());
        }
        if let Some(setting) = &self.setting {
            // Filled last, so a name that looks like a placeholder stays as written.
            let expected = format!("project.expected.{setting}");
            text = text
                .replace("{expected}", language.text(&expected))
                .replace("{setting}", setting);
        }
        let (key, position) = match (self.index, self.accepted) {
            (Some(index), _) => ("project.addressError", index),
            (None, Some(index)) => ("project.acceptedError", index),
            (None, None) => return text,
        };
        language
            .text(key)
            .replace("{position}", &(position + 1).to_string())
            .replace("{message}", &text)
    }
}

/// A setting name from the file, safe to show in a terminal or a window: printable
/// ASCII only, and not longer than a short line.
fn shown_name(name: &str) -> String {
    let mut shown: String = name
        .chars()
        .take(MAX_SHOWN_NAME_CHARS)
        .map(|ch| {
            if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            }
        })
        .collect();
    if name.chars().count() > MAX_SHOWN_NAME_CHARS {
        shown.push_str("...");
    }
    shown
}

/// The settings of an object in their order, repeated names included. A map would
/// keep only the last of two equal names without a word.
struct Fields(Vec<(String, Setting)>);

/// The value of a setting. Each accepted warning is an object of its own, so its
/// settings are read the same way as the project's.
enum Setting {
    Plain(Value),
    List(ListValue),
}

/// The value of `acceptedWarnings`: a list, or anything else, which is wrong.
#[derive(Deserialize)]
#[serde(untagged)]
enum ListValue {
    Items(Vec<Item>),
    Other(IgnoredAny),
}

/// One item of `acceptedWarnings`: an object, or anything else, which is wrong.
#[derive(Deserialize)]
#[serde(untagged)]
enum Item {
    Object(Fields),
    Other(IgnoredAny),
}

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldsVisitor;
        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = Fields;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
                let mut fields = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    let value = if name == "acceptedWarnings" {
                        Setting::List(map.next_value()?)
                    } else {
                        Setting::Plain(map.next_value()?)
                    };
                    fields.push((name, value));
                }
                Ok(Fields(fields))
            }
        }
        deserializer.deserialize_map(FieldsVisitor)
    }
}

impl Fields {
    fn get(&self, name: &str) -> Option<&Setting> {
        self.0
            .iter()
            .find(|(seen, _)| seen == name)
            .map(|(_, value)| value)
    }

    fn plain(&self, name: &str) -> Option<&Value> {
        match self.get(name)? {
            Setting::Plain(value) => Some(value),
            Setting::List(_) => None,
        }
    }

    /// The first name that appears twice. An object within the size limit can hold
    /// thousands of names, so each is looked up once.
    fn repeated(&self) -> Option<&str> {
        let mut seen = HashSet::with_capacity(self.0.len());
        self.0
            .iter()
            .map(|(name, _)| name.as_str())
            .find(|name| !seen.insert(*name))
    }

    fn unknown(&self, known: &[&str]) -> Option<&str> {
        self.0
            .iter()
            .map(|(name, _)| name.as_str())
            .find(|name| !known.contains(name))
    }
}

/// An accepted warning as written in the file, before its values are checked.
fn accepted_input(item: &Item) -> Result<AcceptedWarningInput, ProjectError> {
    let Item::Object(fields) = item else {
        return Err(ProjectError::setting(
            "error.projectValue",
            "acceptedWarnings",
        ));
    };
    if let Some(name) = fields.repeated() {
        return Err(ProjectError::setting("error.projectRepeated", name));
    }
    if let Some(name) = fields.unknown(&accepted::FIELDS) {
        return Err(ProjectError::setting("error.projectUnknown", name));
    }
    let text = |name: &str| match fields.get(name) {
        None => Ok(None),
        Some(Setting::Plain(Value::String(text))) => Ok(Some(text.clone())),
        Some(_) => Err(ProjectError::setting("error.projectValue", name)),
    };
    let required =
        |name: &str| text(name)?.ok_or_else(|| ProjectError::setting("error.projectMissing", name));
    Ok(AcceptedWarningInput {
        check: required("check")?,
        detail: required("detail")?,
        address: text("address")?,
        reason: required("reason")?,
        last_day: text("lastDay")?,
    })
}

pub fn load_project(path: &Path) -> Result<ScanProject, ProjectError> {
    let mut bytes = Vec::with_capacity(MAX_PROJECT_BYTES + 1);
    files::read_limited(path, MAX_PROJECT_BYTES, &mut bytes).map_err(|error| {
        ProjectError::from(match error {
            ReadError::Read => "error.projectRead",
            ReadError::TooLarge => "error.projectSize",
        })
    })?;
    parse_project(&bytes)
}

pub fn parse_project(bytes: &[u8]) -> Result<ScanProject, ProjectError> {
    if bytes.len() > MAX_PROJECT_BYTES {
        return Err("error.projectSize".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "error.projectText")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let fields: Fields = serde_json::from_str(text).map_err(|error| match error.classify() {
        serde_json::error::Category::Data => ProjectError::from("error.projectObject"),
        _ => ProjectError {
            line: Some(error.line().max(1)),
            ..ProjectError::from("error.projectSyntax")
        },
    })?;
    if fields.get("entries").is_some() {
        return Err("error.projectIsReport".into());
    }
    if let Some(name) = fields.repeated() {
        return Err(ProjectError::setting("error.projectRepeated", name));
    }
    // A newer file gets the version message, not one for each setting it added.
    if fields.plain("schemaVersion").and_then(Value::as_u64)
        != Some(u64::from(PROJECT_SCHEMA_VERSION))
    {
        return Err("error.projectVersion".into());
    }
    if let Some(name) = fields.unknown(&SETTINGS) {
        return Err(ProjectError::setting("error.projectUnknown", name));
    }
    let field = |name: &str| fields.plain(name);
    let wrong = |name: &str| ProjectError::setting("error.projectValue", name);
    let addresses: Vec<&str> = match field("addresses") {
        None => return Err(ProjectError::setting("error.projectMissing", "addresses")),
        Some(Value::Array(items)) => items
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .ok_or_else(|| wrong("addresses"))?,
        Some(_) => return Err(wrong("addresses")),
    };
    let authentication = match field("authentication").map(Value::as_str) {
        None | Some(Some("none")) => RequestAuthentication::None,
        Some(Some("bearer")) => RequestAuthentication::Bearer,
        Some(_) => return Err(wrong("authentication")),
    };
    let probe_http3 = match field("probeHttp3") {
        None => false,
        Some(Value::Bool(probe)) => *probe,
        Some(_) => return Err(wrong("probeHttp3")),
    };
    let accepted: Vec<AcceptedWarningInput> = match fields.get("acceptedWarnings") {
        None => Vec::new(),
        Some(Setting::List(ListValue::Items(items))) if items.len() <= MAX_ACCEPTED_WARNINGS => {
            items
                .iter()
                .enumerate()
                .map(|(index, item)| accepted_input(item).map_err(|e| e.in_accepted(index)))
                .collect::<Result<_, _>>()?
        }
        Some(_) => return Err(wrong("acceptedWarnings")),
    };
    let plan = ScanPlan::new(&addresses, authentication == RequestAuthentication::Bearer)?;
    let accepted = AcceptedWarnings::new(&accepted, plan.addresses())?;
    Ok(ScanProject::new(plan, probe_http3, accepted))
}

/// The one form a project is written in: every setting in a fixed order, two-space
/// indentation and a final newline, so saving the same project twice gives the same
/// bytes and a file kept in version control changes only where the project did. A
/// project too large to be opened again is never written.
pub fn render_project(project: &ScanProject) -> Result<Vec<u8>, ProjectError> {
    let mut bytes = serde_json::to_vec_pretty(project).map_err(|_| "error.projectWrite")?;
    bytes.push(b'\n');
    if bytes.len() > MAX_PROJECT_BYTES {
        return Err("error.projectSize".into());
    }
    Ok(bytes)
}

/// What saving does when the path already names a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveMode {
    /// Never replace an existing file. For the CLI, which cannot ask.
    NewFile,
    /// Replace the file the user confirmed in a save dialog.
    Replace,
}

pub fn save_project(
    project: &ScanProject,
    path: &Path,
    mode: SaveMode,
) -> Result<(), ProjectError> {
    let bytes = render_project(project)?;
    let existing = match mode {
        SaveMode::NewFile => Existing::Keep,
        SaveMode::Replace => Existing::Replace,
    };
    files::publish(path, existing, |file| file.write_all(&bytes)).map_err(|error| {
        ProjectError::from(match error {
            PublishError::InvalidPath => "error.projectPath",
            PublishError::Exists => "error.projectExists",
            PublishError::Write => "error.projectWrite",
        })
    })
}

#[cfg(test)]
mod tests;
