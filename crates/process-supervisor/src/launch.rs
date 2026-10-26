use std::ffi::OsStr;
#[cfg(windows)]
use std::ffi::OsString;
use std::path::Path;
use std::process::Stdio;
use tokio::process::{Child, Command};

/// Fixed startup classifications without raw paths, environment or OS messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessStartError {
    InvalidPath,
    ArgumentsTooLarge,
    InvalidLimits,
    ExchangeTooLarge,
    RuntimeMissing,
    SpawnFailed,
    InvalidEnvironment,
}

/// Trusted program and working directory, never a shell command or imported plan.
///
/// Absolute paths do not establish filesystem locality, provenance or a sandbox.
/// Inheritance is disabled. Windows receives only a validated host SystemRoot
/// and the same value as WINDIR; other platforms receive no environment entries.
pub struct ProcessLaunch {
    command: Command,
    argument_count: usize,
    argument_bytes: usize,
}

impl ProcessLaunch {
    pub fn new(executable: &Path, working_directory: &Path) -> Result<Self, ProcessStartError> {
        for path in [executable, working_directory] {
            let bytes = path.as_os_str().as_encoded_bytes();
            if !path.is_absolute() || bytes.len() > 4096 || bytes.contains(&0) {
                return Err(ProcessStartError::InvalidPath);
            }
        }
        // Windows may implicitly invoke a command interpreter for batch files.
        #[cfg(windows)]
        if !executable
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(ProcessStartError::InvalidPath);
        }
        #[cfg(windows)]
        let windows_root = validated_windows_root(std::env::var_os("SystemRoot"))?;
        let mut command = Command::new(executable);
        command
            .current_dir(working_directory)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            command.env("SystemRoot", &windows_root);
            command.env("WINDIR", &windows_root);
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        Ok(Self {
            command,
            argument_count: 0,
            argument_bytes: 0,
        })
    }

    pub fn argument(&mut self, argument: &OsStr) -> Result<(), ProcessStartError> {
        let bytes = argument.as_encoded_bytes();
        if self.argument_count >= 16
            || bytes.len() > 4096
            || bytes.contains(&0)
            || bytes.len() > 16_384 - self.argument_bytes
        {
            return Err(ProcessStartError::ArgumentsTooLarge);
        }
        self.command.arg(argument);
        self.argument_count += 1;
        self.argument_bytes += bytes.len();
        Ok(())
    }

    pub(crate) fn spawn(mut self) -> Result<Child, ProcessStartError> {
        self.command
            .spawn()
            .map_err(|_| ProcessStartError::SpawnFailed)
    }
}

#[cfg(windows)]
fn validated_windows_root(value: Option<OsString>) -> Result<OsString, ProcessStartError> {
    use std::path::{Component, Prefix};

    let value = value.ok_or(ProcessStartError::InvalidEnvironment)?;
    let path = Path::new(&value);
    let bytes = value.as_encoded_bytes();
    if bytes.len() > 4096
        || bytes.contains(&0)
        || !path.is_absolute()
        || !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return Err(ProcessStartError::InvalidEnvironment);
    }
    Ok(value)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_root_preserves_local_absolute_paths_without_reading_them() {
        for path in [r"C:\Windows", r"D:\System Root", r"\\?\C:\Windows"] {
            let value = OsString::from(path);
            assert_eq!(validated_windows_root(Some(value.clone())), Ok(value));
        }
    }

    #[test]
    fn invalid_windows_roots_are_rejected_before_launch() {
        assert_eq!(
            validated_windows_root(None),
            Err(ProcessStartError::InvalidEnvironment)
        );
        for value in [
            OsString::new(),
            OsString::from("Windows"),
            OsString::from(r"C:Windows"),
            OsString::from(r"\Windows"),
            OsString::from(r"\\server\share\Windows"),
            OsString::from(r"\\?\UNC\server\share\Windows"),
            OsString::from("C:\\Win\0dows"),
            OsString::from(format!("C:\\{}", "w".repeat(4096))),
        ] {
            assert_eq!(
                validated_windows_root(Some(value)),
                Err(ProcessStartError::InvalidEnvironment)
            );
        }
    }
}
