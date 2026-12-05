//! raeva.lock as a sync found it, put back over what the sync wrote when it
//! does not complete. raeva.toml and raeva.lock are a pair: a `--build`
//! sync that edits raeva.toml ([`super::build::Edited`]) owes both until it
//! keeps both at once.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rv_config::Config;
use rv_lock::LockfileGuard;

use crate::error::{CliError, Result};
use crate::output::Output;
use crate::restore::Owed;

/// What a [`PutBack`] knows of raeva.lock.
#[derive(Default)]
struct Known {
    /// raeva.lock as the sync read it under its lockfile guard, before it
    /// wrote any; `Some(None)` where there was none.
    found: Option<Option<Vec<u8>>>,
    /// Each text the sync wrote, or was about to.
    written: Vec<Vec<u8>>,
    /// Whether this process holds the lockfile guard, which a put-back then
    /// does not wait for.
    guarded: bool,
    /// Whether a put-back ran, after which the sync writes no more.
    put_back: bool,
}

fn known(known: &Mutex<Known>) -> MutexGuard<'_, Known> {
    known.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How a put-back left raeva.lock.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Restored {
    /// It held what the sync found.
    Unchanged,
    /// It held what the sync wrote, and holds what it found again.
    Back,
    /// It holds something else, which stays, or could not be put back.
    Other,
}

/// raeva.lock as a sync found it, owed until kept: put back on drop, also
/// by the signal watcher, over bytes the sync wrote, unless something else
/// changed it meanwhile.
pub(super) struct PutBack {
    known: Arc<Mutex<Known>>,
    lock_path: PathBuf,
    cache_dir: PathBuf,
    project_root: PathBuf,
    output: Output,
    owed: Option<Owed>,
}

impl PutBack {
    /// Owed from before the sync reads raeva.lock.
    pub(super) fn new(config: &Config, project_root: &Path, output: &Output) -> Self {
        let known = Arc::new(Mutex::new(Known::default()));
        let (lock_path, cache_dir) = (config.lock_path.clone(), config.paths.cache_dir.clone());
        let owed = {
            let known = known.clone();
            let (path, cache, root) = (
                lock_path.clone(),
                cache_dir.clone(),
                project_root.to_path_buf(),
            );
            crate::restore::owe(move || {
                let wait = Duration::from_secs(5);
                note(guarded_put_back(&known, &path, &cache, &root, wait, || {}))
            })
        };
        Self {
            known,
            lock_path,
            cache_dir,
            project_root: project_root.to_path_buf(),
            output: output.clone(),
            owed: Some(owed),
        }
    }

    /// Read raeva.lock as the sync finds it, under the lockfile guard this
    /// process holds until the result drops.
    pub(super) fn find(&self) -> Guarded<'_> {
        let guarded = self.guarded();
        let mut known = known(&self.known);
        if known.found.is_none() {
            // One that cannot be read is no state to put back.
            known.found = read(&self.lock_path).ok();
        }
        guarded
    }

    /// Note that this process holds the lockfile guard until the result
    /// drops, which it must do before the guard does.
    pub(super) fn guarded(&self) -> Guarded<'_> {
        known(&self.known).guarded = true;
        Guarded(&self.known)
    }

    /// raeva.lock as the sync found it, if there was one.
    pub(super) fn found(&self) -> Option<Vec<u8>> {
        known(&self.known).found.clone().flatten()
    }

    /// Write `text` to raeva.lock with `write`, noted first as the sync's
    /// own, so that a put-back meanwhile waits for the write and takes it
    /// back. Once one ran, nothing is written.
    pub(super) fn write(&self, text: Vec<u8>, write: impl FnOnce() -> Result<()>) -> Result<()> {
        let mut known = known(&self.known);
        if known.put_back {
            return Err(CliError::Message(
                "raeva.lock was put back as this sync found it, so the sync writes it no more"
                    .to_string(),
            ));
        }
        if !known.written.contains(&text) {
            known.written.push(text);
        }
        write()
    }

    /// Put raeva.lock back now, under the lockfile guard the caller holds,
    /// and owe nothing more: whether it holds what the sync found.
    pub(super) fn put_back(&mut self) -> Result<bool> {
        let Some(owed) = self.owed.take() else {
            return Ok(false);
        };
        known(&self.known).guarded = true;
        let restored = owed.discharge(|| put_back(&mut known(&self.known), &self.lock_path));
        known(&self.known).guarded = false;
        Ok(restored? != Restored::Other)
    }

    /// The sync completed: raeva.lock stays as it wrote it, once the debt
    /// returned is forgiven, with raeva.toml's.
    pub(super) fn keep(mut self) -> Option<Owed> {
        self.owed.take()
    }
}

impl Drop for PutBack {
    fn drop(&mut self) {
        let Some(owed) = self.owed.take() else {
            return;
        };
        // As a failed trace waits, before the process exits.
        let output = &self.output;
        let restored = owed.discharge(|| {
            guarded_put_back(
                &self.known,
                &self.lock_path,
                &self.cache_dir,
                &self.project_root,
                Duration::from_secs(60),
                || output.step("Waiting for another raeva sync of this project to finish..."),
            )
        });
        if let Some(note) = note(restored) {
            output.note(note);
        }
    }
}

/// That this process holds the lockfile guard, until dropped.
pub(super) struct Guarded<'a>(&'a Mutex<Known>);

impl Drop for Guarded<'_> {
    fn drop(&mut self) {
        known(self.0).guarded = false;
    }
}

/// [`put_back`] under the lockfile guard, waited for at most `wait`
/// unless this process holds it: then the sync was stopped while it held
/// it, and writes no more. A sync that wrote nothing needs no guard.
fn guarded_put_back(
    known_: &Mutex<Known>,
    path: &Path,
    cache: &Path,
    root: &Path,
    wait: Duration,
    on_wait: impl FnOnce(),
) -> Restored {
    let guarded = {
        let mut known = known(known_);
        if known.found.is_none() || known.written.is_empty() {
            known.put_back = true;
            return Restored::Unchanged;
        }
        known.guarded
    };
    let guard = match guarded {
        true => None,
        false => match LockfileGuard::acquire(cache, root, wait, on_wait) {
            Ok(guard) => Some(guard),
            Err(_) => return Restored::Other,
        },
    };
    let restored = put_back(&mut known(known_), path).unwrap_or(Restored::Other);
    drop(guard);
    restored
}

/// Put back at `path` what the sync found, unless it holds other bytes
/// than the sync wrote. Bytes the sync left as they were stay unwritten, as
/// a link raeva does not write through.
fn put_back(known: &mut Known, path: &Path) -> Result<Restored> {
    known.put_back = true;
    let Some(found) = &known.found else {
        return Ok(Restored::Unchanged);
    };
    let Ok(now) = read(path) else {
        return Ok(Restored::Other);
    };
    if now == *found {
        return Ok(Restored::Unchanged);
    }
    if !(now.as_ref()).is_some_and(|now| known.written.contains(now)) {
        return Ok(Restored::Other);
    }
    match found {
        Some(found) => crate::commands::util::write_atomic(path, found)?,
        None => std::fs::remove_file(path).map_err(CliError::io_at(path))?,
    }
    Ok(Restored::Back)
}

/// raeva.lock at `path` as [`super::lock_bytes`] reads it, `None` where
/// there is none, and an error where it cannot be read or is not a
/// regular file.
fn read(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    match std::fs::metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        // Opening a named pipe waits for a writer.
        Ok(meta) if !meta.is_file() => return Err(std::io::ErrorKind::InvalidInput.into()),
        Ok(_) => {}
    }
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    (file.take(rv_lock::MAX_LOCKFILE_BYTES + 1)).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// What a put-back that left raeva.lock `restored` says.
fn note(restored: Restored) -> Option<&'static str> {
    match restored {
        Restored::Unchanged => None,
        Restored::Back => Some("raeva.lock is as it was before this sync"),
        Restored::Other => Some(
            "raeva.lock may not be as this sync found it: something else changed it meanwhile, \
             or raeva could not put it back",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> (tempfile::TempDir, Config, Output) {
        let project = tempfile::TempDir::new().unwrap();
        let paths = rv_config::ResolvedPaths::for_testing().unwrap();
        let config = Config::for_testing(project.path().to_path_buf(), paths);
        let output = Output::new(
            crate::output::Mode::Human { quiet: true },
            String::new(),
            false,
        );
        (project, config, output)
    }

    /// A put-back of `found` over a sync's write of `on_disk`, which it
    /// notes as writing "written".
    fn written(
        config: &Config,
        root: &Path,
        output: &Output,
        found: Option<&str>,
        on_disk: &str,
    ) -> PutBack {
        let path = &config.lock_path;
        match found {
            Some(found) => std::fs::write(path, found).unwrap(),
            None => drop(std::fs::remove_file(path)),
        }
        let put_back = PutBack::new(config, root, output);
        drop(put_back.find());
        let write = || std::fs::write(path, on_disk).map_err(CliError::io_at(path));
        put_back.write(b"written".to_vec(), write).unwrap();
        put_back
    }

    /// A put-back writes what the sync found over what it wrote, removes a
    /// lock it made, and leaves a lock something else wrote.
    #[test]
    fn a_put_back_takes_back_only_what_the_sync_wrote() {
        let (project, config, output) = project();
        for (found, on_disk, kept) in [
            (Some("found"), "written", Some("found")),
            (None, "written", None),
            (Some("found"), "another's", Some("another's")),
            (None, "another's", Some("another's")),
        ] {
            drop(written(&config, project.path(), &output, found, on_disk));
            let now = std::fs::read_to_string(&config.lock_path).ok();
            assert_eq!(now.as_deref(), kept, "{found:?} under {on_disk}");
        }
    }

    /// A sync stopped while it holds the lockfile guard is put back without
    /// a wait for it, after which it writes no more; a put-back otherwise
    /// waits for another sync to release the guard, also past a second.
    #[test]
    fn a_put_back_waits_for_the_guard_only_when_another_holds_it() {
        let (project, config, output) = project();
        let (path, root) = (&config.lock_path, project.path());
        let cache = &config.paths.cache_dir;
        let acquire =
            || LockfileGuard::acquire(cache, root, Duration::from_secs(1), || {}).unwrap();
        let put_back = written(&config, root, &output, Some("found"), "written");
        let guard = acquire();
        let guarded = put_back.guarded();
        let wait = Duration::from_secs(5);
        let started = std::time::Instant::now();
        let restored = guarded_put_back(&put_back.known, path, cache, root, wait, || {});
        assert!(restored == Restored::Back && started.elapsed() < Duration::from_secs(1));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "found");
        let write = || std::fs::write(path, "written").map_err(CliError::io_at(path));
        assert!(put_back.write(b"written".to_vec(), write).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "found");
        drop(guarded);
        drop((guard, put_back));

        let put_back = written(&config, root, &output, Some("found"), "written");
        let guard = acquire();
        let other = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            drop(guard);
        });
        drop(put_back);
        other.join().unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "found");
    }

    /// A put-back that waits for another process's lockfile guard keeps no
    /// write of the sync waiting meanwhile.
    #[test]
    fn a_put_back_waiting_for_the_guard_holds_up_no_write() {
        let (project, config, output) = project();
        let (path, root) = (&config.lock_path, project.path());
        let cache = &config.paths.cache_dir;
        let put_back = written(&config, root, &output, Some("found"), "written");
        let guard = LockfileGuard::acquire(cache, root, Duration::from_secs(1), || {}).unwrap();
        let waiting = {
            let (known, path) = (put_back.known.clone(), path.clone());
            let (cache, root) = (cache.clone(), root.to_path_buf());
            std::thread::spawn(move || {
                guarded_put_back(&known, &path, &cache, &root, Duration::from_secs(3), || {})
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        let started = std::time::Instant::now();
        let write = || std::fs::write(path, "written").map_err(CliError::io_at(path));
        put_back.write(b"written".to_vec(), write).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        drop(guard);
        assert!(waiting.join().unwrap() == Restored::Back);
    }

    /// A raeva.lock the sync made that cannot be read is not taken for no
    /// raeva.lock at all.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_lock_is_not_taken_for_none() {
        use std::os::unix::fs::PermissionsExt;
        let (project, config, output) = project();
        let path = &config.lock_path;
        let put_back = written(&config, project.path(), &output, None, "written");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(path).is_ok() {
            // Root reads anyway.
            return;
        }
        let restored = super::put_back(&mut known(&put_back.known), path);
        let restored = restored.unwrap_or(Restored::Other);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(restored == Restored::Other);
        assert!(path.exists());
    }

    /// A put-back of a sync that wrote nothing returns at once, though
    /// another sync holds the lockfile guard, and says nothing.
    #[test]
    fn a_put_back_with_nothing_written_waits_for_no_guard() {
        let (project, config, output) = project();
        let (path, root) = (&config.lock_path, project.path());
        let cache = &config.paths.cache_dir;
        std::fs::write(path, "found").unwrap();
        let put_back = PutBack::new(&config, root, &output);
        drop(put_back.find());
        let guard = LockfileGuard::acquire(cache, root, Duration::from_secs(1), || {}).unwrap();
        let started = std::time::Instant::now();
        let wait = Duration::from_secs(3);
        let restored = guarded_put_back(&put_back.known, path, cache, root, wait, || {});
        drop(put_back);
        assert!(restored == Restored::Unchanged);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        drop(guard);
    }
}
