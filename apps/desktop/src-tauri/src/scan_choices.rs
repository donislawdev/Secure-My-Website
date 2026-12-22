use header_audit::{exposed_files::OwnPaths, scan::ScanOptions};

/// The requests the user turned on for one scan, as the form sends them. Every switch
/// has to be there: one lost on the way is an error, not a check that stayed off.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanChoices {
    probe_http3: bool,
    preload_list: bool,
    exposed_files: bool,
    /// Paths the user added. They count only with the requests for exposed files.
    own_paths: Option<Vec<String>>,
}

impl ScanChoices {
    /// The paths were checked when their file was read. They come from the window, so
    /// they are checked again.
    pub fn into_options(self) -> Result<ScanOptions, &'static str> {
        let own_paths = match self.own_paths {
            Some(paths) => OwnPaths::new(&paths).map_err(|_| "error.ownPathsAgain")?,
            None => OwnPaths::default(),
        };
        Ok(ScanOptions {
            probe_http3: self.probe_http3,
            preload_list: self.preload_list,
            exposed_files: self.exposed_files.then_some(own_paths),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::ScanChoices;
    use header_audit::{exposed_files::OwnPaths, scan::ScanOptions};

    fn options(form: &str) -> Result<ScanOptions, String> {
        let choices: ScanChoices = serde_json::from_str(form).map_err(|e| e.to_string())?;
        choices.into_options().map_err(str::to_owned)
    }

    #[test]
    fn each_switch_of_the_form_turns_on_its_own_requests() {
        let off =
            r#"{"probeHttp3":false,"preloadList":false,"exposedFiles":false,"ownPaths":null}"#;
        assert_eq!(options(off), Ok(ScanOptions::default()));
        for (switch, expected) in [
            (
                "probeHttp3",
                ScanOptions {
                    probe_http3: true,
                    ..ScanOptions::default()
                },
            ),
            (
                "preloadList",
                ScanOptions {
                    preload_list: true,
                    ..ScanOptions::default()
                },
            ),
            (
                "exposedFiles",
                ScanOptions {
                    exposed_files: Some(OwnPaths::default()),
                    ..ScanOptions::default()
                },
            ),
        ] {
            let on = off.replace(
                &format!("\"{switch}\":false"),
                &format!("\"{switch}\":true"),
            );
            assert_eq!(options(&on), Ok(expected), "{switch}");
        }
    }

    #[test]
    fn a_lost_switch_or_a_changed_path_is_an_error() {
        let lost = r#"{"probeHttp3":false,"exposedFiles":false,"ownPaths":null}"#;
        assert!(options(lost).unwrap_err().contains("preloadList"));
        let path =
            r#"{"probeHttp3":false,"preloadList":false,"exposedFiles":true,"ownPaths":[""]}"#;
        assert_eq!(options(path), Err("error.ownPathsAgain".to_owned()));
    }
}
