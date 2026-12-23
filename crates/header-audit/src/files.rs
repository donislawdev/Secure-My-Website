//! Bounded reading and atomic publishing of the files the application reads and
//! writes: address lists, saved scans, scan projects and the desktop app's settings.

use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Missing, not a regular file, or not readable.
    Read,
    TooLarge,
}

/// Whether text starts with the mark of UTF-16, in either byte order. Excel saves
/// "Unicode text" that way, and Windows PowerShell 5.1 everything written with `>`.
pub(crate) fn is_utf16(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff])
}

/// Reads a regular file of at most `limit` bytes into `bytes`. At most one byte over
/// the limit is read, even if the file grows after its size was checked.
pub fn read_limited(path: &Path, limit: usize, bytes: &mut Vec<u8>) -> Result<(), ReadError> {
    let check = |metadata: std::fs::Metadata| {
        if !metadata.is_file() {
            Err(ReadError::Read)
        } else if metadata.len() > limit as u64 {
            Err(ReadError::TooLarge)
        } else {
            Ok(())
        }
    };
    check(std::fs::metadata(path).map_err(|_| ReadError::Read)?)?;
    let file = File::open(path).map_err(|_| ReadError::Read)?;
    check(file.metadata().map_err(|_| ReadError::Read)?)?;
    file.take(limit as u64 + 1)
        .read_to_end(bytes)
        .map_err(|_| ReadError::Read)?;
    if bytes.len() > limit {
        return Err(ReadError::TooLarge);
    }
    Ok(())
}

/// [`read_limited`] for a file that may hold a secret. The buffer is cleared when it is
/// dropped, and it never grows, because growing would leave an uncleared copy behind.
pub(crate) fn read_secret(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, ReadError> {
    let size = std::fs::metadata(path).map_err(|_| ReadError::Read)?.len();
    let size = usize::try_from(size).unwrap_or(limit).min(limit);
    // One byte more than expected shows that there is more to read.
    let mut bytes = Zeroizing::new(Vec::with_capacity(size + 1));
    match read_limited(path, size, &mut bytes) {
        // The file grew after its size was read.
        Err(ReadError::TooLarge) if size < limit => {
            bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
            read_limited(path, limit, &mut bytes)?;
        }
        read => read?,
    }
    Ok(bytes)
}

/// The lines of a list file that hold a value, numbered from one: a UTF-8 BOM is
/// skipped, surrounding spaces are trimmed, and blank lines and lines starting
/// with `#` are left out.
pub(crate) fn list_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
}

/// What publishing does when the path already names a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existing {
    /// Fail and leave the existing file as it was.
    Keep,
    /// Replace it in one step. Only for a destination the user confirmed, or for a
    /// file the application owns, such as the desktop app's settings.
    Replace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    InvalidPath,
    Exists,
    Write,
}

/// Writes the whole file next to its destination first, then moves it into place,
/// so an interrupted write never leaves a partial or empty file at `path`. A crash may
/// leave a temporary file in the destination directory. Filesystem-level durability
/// and protection against a hostile writer of that directory are not promised.
pub fn publish(
    path: &Path,
    existing: Existing,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), PublishError> {
    let name = path.file_name().ok_or(PublishError::InvalidPath)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        // Alternate data streams are not independent files.
        if name.encode_wide().any(|ch| ch == u16::from(b':')) {
            return Err(PublishError::InvalidPath);
        }
    }
    let _ = name;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::Builder::new()
        .prefix(".smw-")
        .tempfile_in(parent)
        .map_err(|_| PublishError::Write)?;
    write(temp.as_file_mut()).map_err(|_| PublishError::Write)?;
    temp.as_file_mut()
        .flush()
        .map_err(|_| PublishError::Write)?;
    temp.as_file().sync_all().map_err(|_| PublishError::Write)?;
    match existing {
        Existing::Keep => temp.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == io::ErrorKind::AlreadyExists || path.symlink_metadata().is_ok()
            {
                PublishError::Exists
            } else {
                PublishError::Write
            }
        })?,
        Existing::Replace => {
            // Only a regular file is replaced, never a directory or a link.
            if path
                .symlink_metadata()
                .is_ok_and(|metadata| !metadata.file_type().is_file())
            {
                return Err(PublishError::InvalidPath);
            }
            temp.persist(path).map_err(|_| PublishError::Write)?
        }
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_writer_never_publishes_partial_contents() {
        for existing in [Existing::Keep, Existing::Replace] {
            let directory = tempfile::tempdir().unwrap();
            let target = directory.path().join("report.json");
            let result = publish(&target, existing, |file| {
                file.write_all(b"partial report")?;
                Err(io::Error::other("simulated write failure"))
            });
            assert_eq!(result, Err(PublishError::Write));
            assert!(!target.exists());
            assert_eq!(directory.path().read_dir().unwrap().count(), 0);
        }
    }

    #[test]
    fn a_target_created_during_the_write_is_never_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("report.json");
        let result = publish(&target, Existing::Keep, |file| {
            file.write_all(b"complete report")?;
            std::fs::write(&target, b"created by another writer")
        });
        assert_eq!(result, Err(PublishError::Exists));
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"created by another writer"
        );
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn a_confirmed_destination_is_replaced_whole_or_left_alone() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("project.json");
        std::fs::write(&target, b"old project").unwrap();
        let failed = publish(&target, Existing::Replace, |file| {
            file.write_all(b"new")?;
            Err(io::Error::other("simulated write failure"))
        });
        assert_eq!(failed, Err(PublishError::Write));
        assert_eq!(std::fs::read(&target).unwrap(), b"old project");
        publish(&target, Existing::Replace, |file| {
            file.write_all(b"new project")
        })
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new project");
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
        // A directory at the destination is not a file to replace.
        let folder = directory.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        assert_eq!(
            publish(&folder, Existing::Replace, |file| file.write_all(b"x")),
            Err(PublishError::InvalidPath)
        );
        assert!(folder.is_dir());
    }

    #[test]
    fn a_limited_read_takes_the_exact_limit_and_refuses_one_byte_more() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, vec![b'x'; 8]).unwrap();
        let mut bytes = Vec::new();
        read_limited(&path, 8, &mut bytes).unwrap();
        assert_eq!(bytes.len(), 8);
        let mut bytes = Vec::new();
        assert_eq!(read_limited(&path, 7, &mut bytes), Err(ReadError::TooLarge));
        let mut bytes = Vec::new();
        assert_eq!(
            read_limited(directory.path(), 8, &mut bytes),
            Err(ReadError::Read)
        );
        assert_eq!(
            read_limited(&directory.path().join("missing"), 8, &mut bytes),
            Err(ReadError::Read)
        );
    }

    #[test]
    fn a_secret_is_read_into_a_buffer_of_its_size_that_never_grows() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        // Around the size below which the standard library reads in small pieces.
        for size in [0, 1, 31, 32, 33, 5000] {
            let text = vec![b'x'; size];
            std::fs::write(&path, &text).unwrap();
            let bytes = read_secret(&path, 5000).unwrap();
            assert_eq!(*bytes, text);
            assert_eq!(bytes.capacity(), size + 1);
        }
        assert_eq!(read_secret(&path, 4999), Err(ReadError::TooLarge));
        assert_eq!(read_secret(directory.path(), 8), Err(ReadError::Read));
        let missing = directory.path().join("missing");
        assert_eq!(read_secret(&missing, 8), Err(ReadError::Read));
    }

    /// The system gives the files of /proc a size of 0, like a file that grows right
    /// after its size was read.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_file_larger_than_its_size_said_is_read_whole() {
        let path = Path::new("/proc/self/status");
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
        let bytes = read_secret(path, 64 * 1024).unwrap();
        assert!(bytes.starts_with(b"Name:") && bytes.ends_with(b"\n"));
        assert_eq!(bytes.capacity(), 64 * 1024 + 1);
        assert_eq!(read_secret(path, 10), Err(ReadError::TooLarge));
    }
}
