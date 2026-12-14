use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

/// The start of the name of each temp file [`temp_file_in`] creates, by
/// which [`remove_dead_temp_files`] knows one.
const TEMP_PREFIX: &str = ".raeva-tmp-";

/// Who may read a file [`write_file_atomic`] creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewFileAccess {
    /// Owner only (0600 on Unix), for credentials.
    Private,
    /// 0666 masked by the umask on Unix, as `File::create` gives. tempfile
    /// alone would create 0600 files, leaving `raeva.lock`, SBOMs and the files
    /// `raeva export-m2` writes unreadable to the other users of a shared
    /// checkout, `~/.m2` or CI cache.
    Shared,
}

/// Replaces `path` with `contents` so a reader sees the old file or the new
/// one, never a partial write. The bytes go to a temp file in the same
/// directory, which is synced and then renamed over `path`; the directory is
/// synced afterwards on a best-effort basis so the rename survives a power
/// loss. The temp file is removed if any step fails. On Windows the rename
/// replaces an existing file too.
///
/// The parent directory must exist. A path without one is written in the
/// current directory. A shared file it replaces keeps its mode.
pub fn write_file_atomic(path: &Path, contents: &[u8], access: NewFileAccess) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = temp_file_in(parent, access)?;
    #[cfg(unix)]
    if access == NewFileAccess::Shared
        && let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.is_file()
    {
        temp.as_file().set_permissions(meta.permissions())?;
    }
    temp.as_file_mut().write_all(contents)?;
    temp.as_file().sync_all()?;
    temp.persist(crate::long_path(path))
        .map_err(|err| err.error)?;
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// A temp file in `parent` with the mode `access` gives, removed on drop
/// unless persisted. For writers that stage several files before renaming
/// any of them. Its path is in the form [`crate::long_path`] gives, which
/// renaming it needs; persist it to that form of the target too.
///
/// The file is locked while it is open, so that
/// [`remove_dead_temp_files`] leaves it alone.
pub fn temp_file_in(parent: &Path, access: NewFileAccess) -> io::Result<tempfile::NamedTempFile> {
    let parent = &crate::long_path(parent);
    let mut builder = tempfile::Builder::new();
    builder.prefix(TEMP_PREFIX);
    // tempfile creates its files with 0600.
    #[cfg(unix)]
    if access == NewFileAccess::Shared {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o666));
    }
    #[cfg(not(unix))]
    let _ = access;
    let temp = builder.tempfile_in(parent).map_err(without_temp_name)?;
    // A file system without locks leaves the file to the age of
    // `remove_dead_temp_files`, which no write lasts.
    let _ = temp.as_file().try_lock();
    Ok(temp)
}

/// Removes from `dir` the temp files [`temp_file_in`] made there for a
/// writer that is gone, such as one killed before it renamed or removed
/// its file: those no open file holds locked, at least `min_age` old, or
/// dated ahead of the clock. The age covers the moment between a file's
/// creation and its lock. Nothing else is touched, and a file that cannot
/// be checked is kept.
pub fn remove_dead_temp_files(dir: &Path, min_age: Duration) {
    let Ok(entries) = std::fs::read_dir(crate::long_path(dir)) else {
        return;
    };
    for entry in entries.flatten() {
        // `DirEntry::file_type` does not follow a link.
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let old = (entry.metadata().and_then(|meta| meta.modified()))
            .is_ok_and(|modified| !modified.elapsed().is_ok_and(|age| age < min_age));
        let path = entry.path();
        if old && unheld_temp_file(&path) == Some(true) {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Whether the file at `path`, a temp file [`temp_file_in`] made, is one
/// no open file holds locked: its writer is gone. `None` for a file of
/// another name and for one whose lock cannot be checked.
pub fn unheld_temp_file(path: &Path) -> Option<bool> {
    let named = (path.file_name().and_then(|name| name.to_str()))
        .is_some_and(|name| name.starts_with(TEMP_PREFIX));
    if !named {
        return None;
    }
    match File::open(path).ok()?.try_lock() {
        Ok(()) => Some(true),
        Err(std::fs::TryLockError::WouldBlock) => Some(false),
        Err(std::fs::TryLockError::Error(_)) => None,
    }
}

/// tempfile ends its error with the random name of the file it could not
/// create, which tells the user nothing; callers name the file they write.
fn without_temp_name(err: io::Error) -> io::Error {
    match err.to_string().rsplit_once(" at path ") {
        Some((cause, _)) => io::Error::new(err.kind(), cause),
        None => err,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{NewFileAccess, remove_dead_temp_files, temp_file_in, write_file_atomic};

    /// A dead writer's temp file goes once old enough; a live writer's,
    /// a new one and any other file stay.
    #[test]
    fn only_a_dead_writers_temp_file_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let aged = |path: &std::path::Path, ago: Duration| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(SystemTime::now() - ago).unwrap();
        };
        let live = temp_file_in(dir.path(), NewFileAccess::Shared).unwrap();
        aged(live.path(), Duration::from_secs(3600));
        let left = temp_file_in(dir.path(), NewFileAccess::Shared)
            .unwrap()
            .keep()
            .unwrap()
            .1;
        let other = dir.path().join(".tmpAbCdEf");
        std::fs::write(&other, "x").unwrap();
        aged(&other, Duration::from_secs(3600));
        remove_dead_temp_files(dir.path(), Duration::from_secs(60));
        assert!(left.exists(), "a new file stays");
        aged(&left, Duration::from_secs(3600));
        remove_dead_temp_files(dir.path(), Duration::from_secs(60));
        assert!(!left.exists(), "a dead writer's file goes");
        assert!(live.path().exists(), "a live writer's file stays");
        assert!(other.exists(), "another program's file stays");
    }

    #[test]
    fn replaces_the_file_with_the_mode_of_its_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.txt");
        std::fs::write(&path, b"old").unwrap();
        write_file_atomic(&path, b"new", NewFileAccess::Shared).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temp file left"
        );
        let orphan = dir.path().join("missing").join("out.txt");
        assert!(write_file_atomic(&orphan, b"new", NewFileAccess::Shared).is_err());
        let err = write_file_atomic(&path.join("out.txt"), b"new", NewFileAccess::Shared)
            .expect_err("a file is not a directory");
        assert!(!err.to_string().contains("raeva-tmp"), "{err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &std::path::Path| {
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777
            };
            let private = dir.path().join("private");
            write_file_atomic(&private, b"x", NewFileAccess::Private).unwrap();
            assert_eq!(mode(&private), 0o600);
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o644)).unwrap();
            write_file_atomic(&private, b"y", NewFileAccess::Private).unwrap();
            assert_eq!(mode(&private), 0o600, "a private file is private again");
            let created = dir.path().join("created");
            std::fs::File::create(&created).unwrap();
            assert_eq!(mode(&path), mode(&created), "shared files follow the umask");
        }
    }

    /// Past 260 characters, where Windows reads a plain path only with long
    /// paths enabled, by a relative path too.
    #[test]
    fn writes_and_replaces_a_file_past_260_characters() {
        let dir = tempfile::tempdir().unwrap();
        let deep = (0..8).fold(dir.path().to_path_buf(), |deep, n| {
            deep.join(format!("{n}-{}", "d".repeat(40)))
        });
        std::fs::create_dir_all(&deep).unwrap();
        let path = deep.join("raeva.lock");
        assert!(path.as_os_str().len() > 300);
        write_file_atomic(&path, b"old", NewFileAccess::Shared).unwrap();
        write_file_atomic(&path, b"new", NewFileAccess::Private).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&deep).unwrap().count(), 1);
    }
}
