//! Directories one run keeps under a shared parent while it runs, and the
//! removal of those a run left when it died.
//!
//! Beside each directory `<name>` lies its owner file `<name>.lock`. The run
//! holds the owner file open from before the directory exists until after
//! it is gone, and on Unix holds an exclusive `flock` on it. The OS gives
//! both up when the process ends, however it ends, so a directory whose
//! owner file no process holds was left by a run that is gone, and
//! [`sweep`] removes it. A child started while [`RunDir::inherit`] lasts
//! holds the owner file too: on Unix it shares the lock, and on Windows its
//! open handle keeps a sweep from opening the file alone. Where a file
//! system emulates `flock` with POSIX locks, as NFS does, a child does not
//! share it, so a child that outlives its run does not keep the directory.
//!
//! The owner file exists, held, before the directory does, and goes after
//! it, so a sweep never sees a run's directory without its owner. On Unix a
//! sweep can take the lock of a new owner file before its run does; it then
//! finds no directory and removes the file, and the run, which checks that
//! its locked file is still the one at the name, starts again on another
//! name.
//!
//! Some network, FUSE and overlay file systems grant every `flock`. A run
//! on Unix therefore tells, by [`RunDir::excludes`], whether a second open
//! of its owner file was refused the lock, which its callers sweep only on.
//! That proves the lock excludes on this host alone: where hosts share the
//! parent and each locks only locally, a sweep on one can remove the live
//! directory of a run on another.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::{is_short_name_alias, opened_is_regular, plain_name_is_safe, unfollowed};

const OWNER_SUFFIX: &str = ".lock";

/// A directory of one run, removed with its owner file when dropped.
#[derive(Debug)]
pub struct RunDir {
    dir: PathBuf,
    owner_path: PathBuf,
    owner: Option<File>,
    excludes: bool,
    /// The second open, where its lock was not refused: closing it would
    /// let the run's lock go where POSIX locks stand in for `flock`.
    _probe: Option<File>,
}

/// While it lives, a child process started inherits the run's owner file.
/// Drop it once the child has started.
#[derive(Debug)]
pub struct Inherited<'a> {
    owner: &'a File,
}

impl RunDir {
    /// Create a new directory `<prefix><random>` in `parent`, owned by this
    /// process until it is dropped.
    pub fn create(parent: &Path, prefix: &str) -> io::Result<Self> {
        for _ in 0..8 {
            let temp = (tempfile::Builder::new())
                .prefix(prefix)
                .suffix(OWNER_SUFFIX)
                .tempfile_in(parent)?;
            // Above the descriptors launcher scripts redirect, as `3>&1`
            // does, which would close the one a child inherits; the first
            // closes before the lock, which closing it would let go where
            // POSIX locks stand in for `flock`.
            #[cfg(unix)]
            let high = rustix::io::fcntl_dupfd_cloexec(temp.as_file(), 10)?;
            let (owner, owner_path) = temp.keep().map_err(|err| err.error)?;
            #[cfg(unix)]
            let owner = {
                drop(owner);
                File::from(high)
            };
            let held = match hold(&owner, &owner_path) {
                Ok(true) => true,
                // A sweep took it first, and removes it.
                Ok(false) => continue,
                // Where the file system takes no lock, the directory is
                // left to this run alone, as a sweep there cannot test it
                // either.
                Err(err) if takes_no_lock(&err) => false,
                Err(err) => {
                    let _ = fs::remove_file(&owner_path);
                    return Err(err);
                }
            };
            #[cfg(unix)]
            let (excludes, probe) = if held {
                excluded(&owner_path)
            } else {
                (false, None)
            };
            #[cfg(windows)]
            let (excludes, probe) = (held && excluded(&owner_path), None);
            let dir = dir_of(&owner_path);
            match fs::create_dir(&dir) {
                Ok(()) => {
                    return Ok(Self {
                        dir,
                        owner_path,
                        owner: Some(owner),
                        excludes,
                        _probe: probe,
                    });
                }
                Err(err) => {
                    let _ = fs::remove_file(&owner_path);
                    if err.kind() != io::ErrorKind::AlreadyExists {
                        return Err(err);
                    }
                }
            }
        }
        Err(io::Error::other(format!(
            "could not make a directory of this run in {}",
            parent.display()
        )))
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Whether this run's lock refused a second one, so that a sweep here
    /// tells a live run's directory from a dead one's.
    pub fn excludes(&self) -> bool {
        self.excludes
    }

    /// Let the child processes started until the result drops inherit the
    /// owner file, so the directory stays owned while such a child runs,
    /// even after this process ends.
    pub fn inherit(&self) -> io::Result<Inherited<'_>> {
        let owner = (self.owner.as_ref()).expect("a live run holds its owner file");
        // The run's own handle, not a duplicate: where a file system
        // emulates `flock` with POSIX locks, as NFS does, closing any
        // descriptor of the file would let the run's lock go.
        inheritable(owner, true)?;
        Ok(Inherited { owner })
    }

    /// Remove the directory, then its owner file. When the directory cannot
    /// be removed whole, the owner file stays for a later [`sweep`].
    pub fn close(mut self) -> io::Result<()> {
        self.remove()
    }

    fn remove(&mut self) -> io::Result<()> {
        let owner = self.owner.take();
        match fs::remove_dir_all(&self.dir) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        // Removed while still held, so a sweep that opened it meanwhile
        // finds another file, or none, at the name.
        let removed = match fs::remove_file(&self.owner_path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        };
        drop(owner);
        removed
    }
}

impl Drop for Inherited<'_> {
    fn drop(&mut self) {
        let _ = inheritable(self.owner, false);
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if self.owner.is_some() {
            let _ = self.remove();
        }
    }
}

/// What a [`sweep`] did.
#[derive(Debug, Default)]
pub struct Swept {
    /// The directories it removed.
    pub removed: Vec<PathBuf>,
    /// The directories it left, though no run may own them, and why: one
    /// it could not remove whole, or one whose owner file it could not test
    /// (a file system without locks among them).
    pub left: Vec<(PathBuf, io::Error)>,
}

/// Remove each directory in `parent` that a [`RunDir`] with one of
/// `prefixes` made and that no process owns any more, with its owner file.
/// A directory a live run or its child owns stays, and so does `own`'s,
/// whose owner file is not even opened. Nothing is followed out of a
/// directory it removes, and nothing in it is read.
pub fn sweep(parent: &Path, prefixes: &[&str], own: Option<&RunDir>) -> Swept {
    let mut swept = Swept::default();
    let Ok(entries) = fs::read_dir(parent) else {
        return swept;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(stem) = (name.to_str()).and_then(|name| name.strip_suffix(OWNER_SUFFIX)) else {
            continue;
        };
        // A name Windows would read as another, as `mvn-x.` or the short
        // name `mvn-x~1` for `mvn-x`, is no run's.
        if !prefixes.iter().any(|prefix| stem.starts_with(prefix))
            || !plain_name_is_safe(stem.as_ref())
            || is_short_name_alias(stem)
        {
            continue;
        }
        let owner_path = entry.path();
        // Opening and closing it would let its lock go where the file
        // system emulates `flock` with POSIX locks.
        if own.is_some_and(|own| own.owner_path == owner_path) {
            continue;
        }
        let dir = dir_of(&owner_path);
        match sweep_one(&owner_path, &dir) {
            Ok(true) => swept.removed.push(dir),
            Ok(false) => {}
            Err(err) => swept.left.push((dir, err)),
        }
    }
    swept
}

/// Remove `dir` and `owner_path` if no process holds the owner file:
/// whether there was a directory to remove.
fn sweep_one(owner_path: &Path, dir: &Path) -> io::Result<bool> {
    let Some(owner) = unheld(owner_path)? else {
        return Ok(false);
    };
    let found = match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(dir).map(|()| true)?,
        // A link at the name goes, not what it leads to.
        Ok(_) => (fs::remove_file(dir).or_else(|_| fs::remove_dir(dir))).map(|()| true)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };
    // On Windows the sweep's own handle refuses the removal.
    #[cfg(windows)]
    drop(owner);
    match fs::remove_file(owner_path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    #[cfg(unix)]
    drop(owner);
    Ok(found)
}

/// Whether `err`, from taking a lock, says the file system takes none.
fn takes_no_lock(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(rustix::io::Errno::NOLCK.raw_os_error()) {
            return true;
        }
    }
    err.kind() == io::ErrorKind::Unsupported
}

/// The owner file at `path`, if no process holds it; held by the caller
/// then, so no other sweep takes it meanwhile.
fn unheld(path: &Path) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    // Opened alone, which fails while any process has it open.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
    let file = match unfollowed(&mut options).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(windows)]
        Err(err) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => return Ok(None),
        Err(err) => return Err(err),
    };
    if !opened_is_regular(&file.metadata()?) {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(hold(&file, path)?.then_some(file))
}

/// Take the exclusive lock of the owner file `file` at `path`: whether this
/// process now holds it, and it is still the file at `path`.
fn hold(file: &File, path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Ok(false),
            Err(fs::TryLockError::Error(err)) => return Err(err),
        }
        let held = file.metadata()?;
        let named = match fs::symlink_metadata(path) {
            Ok(named) => named,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        Ok((named.dev(), named.ino()) == (held.dev(), held.ino()))
    }
    // An open handle, which this process has from the file's creation,
    // keeps every other open alone from succeeding.
    #[cfg(windows)]
    {
        let _ = (file, path);
        Ok(true)
    }
}

/// Whether a second open of the owner file at `path`, whose lock this
/// process holds, is refused the lock; with that open where it was not.
#[cfg(unix)]
fn excluded(path: &Path) -> (bool, Option<File>) {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    match unfollowed(&mut options).open(path) {
        Ok(file) if matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)) => (true, None),
        Ok(file) => (false, Some(file)),
        Err(_) => (false, None),
    }
}

/// Whether a second open of the owner file at `path`, which this process
/// holds open, is refused for sharing it, as a sweep's open is. Some
/// drivers ignore share modes. Unlike a POSIX lock, nothing of the run's
/// hold goes with the second handle, so it is closed at once.
#[cfg(windows)]
fn excluded(path: &Path) -> bool {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
    match unfollowed(&mut options).open(path) {
        Ok(_) => false,
        Err(err) => err.raw_os_error() == Some(ERROR_SHARING_VIOLATION),
    }
}

/// `<name>` for the owner file `<name>.lock`.
fn dir_of(owner_path: &Path) -> PathBuf {
    let name = owner_path.file_name().and_then(|name| name.to_str());
    let stem = name.and_then(|name| name.strip_suffix(OWNER_SUFFIX));
    owner_path.with_file_name(stem.expect("an owner file is named <name>.lock"))
}

#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Let child processes started from now on inherit `file`, or not.
#[cfg(unix)]
fn inheritable(file: &File, inherit: bool) -> io::Result<()> {
    use rustix::io::{FdFlags, fcntl_setfd};
    let flags = match inherit {
        true => FdFlags::empty(),
        false => FdFlags::CLOEXEC,
    };
    Ok(fcntl_setfd(file, flags)?)
}

/// Let child processes started from now on inherit `file`, or not.
#[cfg(windows)]
#[allow(unsafe_code)]
fn inheritable(file: &File, inherit: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

    let flags = match inherit {
        true => HANDLE_FLAG_INHERIT,
        false => 0,
    };
    // SAFETY: `file` owns the handle and stays open for the call.
    let set = unsafe { SetHandleInformation(file.as_raw_handle(), HANDLE_FLAG_INHERIT, flags) };
    match set {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
