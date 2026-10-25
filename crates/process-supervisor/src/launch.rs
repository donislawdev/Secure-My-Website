use std::ffi::OsStr;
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
}

/// Trusted program and working directory, never a shell command or imported plan.
///
/// Absolute paths do not establish filesystem locality, provenance or a sandbox.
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
        let mut command = Command::new(executable);
        command
            .current_dir(working_directory)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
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
