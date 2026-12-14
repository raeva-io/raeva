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
#[derive(Clone, PartialEq, Eq)]
enum Restored {
    /// It held what the sync found.
    Unchanged,
    /// It held what the sync wrote, and holds what it found again.
    Back,
    /// It holds bytes neither the sync found nor wrote, which stay.
    Changed,
    /// It may still hold what the sync wrote, for the reason given.
    Left(String),
}

/// How long a put-back waits for another raeva sync of the project to let
/// go of raeva.lock: as long as a sync waits to take it.
const GUARD_WAIT: Duration = Duration::from_secs(60);

/// What a [`PutBack`] shares with the put-back the signal watcher runs.
struct Shared {
    known: Mutex<Known>,
    /// Held while a put-back runs and says how it left raeva.lock, and true
    /// once one has: the drop and the watcher may both start one, and the
    /// second waits for the first and does nothing.
    done: Mutex<bool>,
    lock_path: PathBuf,
    cache_dir: PathBuf,
    project_root: PathBuf,
}

impl Shared {
    /// Put raeva.lock back unless a put-back ran, waiting for the lockfile
    /// guard at most [`GUARD_WAIT`], and `say` how that left raeva.lock
    /// before another caller goes on.
    fn put_back_once(&self, on_wait: impl FnOnce(), say: impl FnOnce(String)) {
        let mut done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        if *done {
            return;
        }
        let (path, cache) = (&self.lock_path, &self.cache_dir);
        let restored = guarded_put_back(
            &self.known,
            path,
            cache,
            &self.project_root,
            GUARD_WAIT,
            on_wait,
        );
        *done = true;
        let found = known(&self.known).found.clone();
        if let Some(note) = note(&restored, found.as_ref(), path, cache) {
            say(note);
        }
    }
}

/// raeva.lock as a sync found it, owed until kept: put back on drop, also
/// by the signal watcher, over bytes the sync wrote, unless something else
/// changed it meanwhile.
pub(super) struct PutBack {
    shared: Arc<Shared>,
    output: Output,
    owed: Option<Owed>,
}

impl PutBack {
    /// Owed from before the sync reads raeva.lock.
    pub(super) fn new(config: &Config, project_root: &Path, output: &Output) -> Self {
        let shared = Arc::new(Shared {
            known: Mutex::new(Known::default()),
            done: Mutex::new(false),
            lock_path: config.lock_path.clone(),
            cache_dir: config.paths.cache_dir.clone(),
            project_root: project_root.to_path_buf(),
        });
        let owed = {
            let shared = shared.clone();
            crate::restore::owe(move || {
                let mut said = None;
                shared.put_back_once(|| {}, |note| said = Some(note));
                said
            })
        };
        Self {
            shared,
            output: output.clone(),
            owed: Some(owed),
        }
    }

    /// Read raeva.lock as the sync finds it, under the lockfile guard this
    /// process holds until the result drops.
    pub(super) fn find(&self) -> Guarded<'_> {
        let guarded = self.guarded();
        let mut known = known(&self.shared.known);
        if known.found.is_none() {
            // One that cannot be read is no state to put back.
            known.found = read(&self.shared.lock_path).ok();
        }
        guarded
    }

    /// Note that this process holds the lockfile guard until the result
    /// drops, which it must do before the guard does.
    pub(super) fn guarded(&self) -> Guarded<'_> {
        known(&self.shared.known).guarded = true;
        Guarded(&self.shared.known)
    }

    /// raeva.lock as the sync found it, if there was one.
    pub(super) fn found(&self) -> Option<Vec<u8>> {
        known(&self.shared.known).found.clone().flatten()
    }

    /// Write `text` to raeva.lock with `write`, noted first as the sync's
    /// own, so that a put-back meanwhile waits for the write and takes it
    /// back. Once one ran, nothing is written.
    pub(super) fn write(&self, text: &[u8], write: impl FnOnce() -> Result<()>) -> Result<()> {
        let mut known = known(&self.shared.known);
        if known.put_back {
            return Err(CliError::Message(
                "raeva.lock was put back as this sync found it, so the sync writes it no more"
                    .to_string(),
            ));
        }
        if !known.written.iter().any(|bytes| bytes == text) {
            known.written.push(text.to_vec());
        }
        write()
    }

    /// Put raeva.lock back now, under the lockfile guard the caller holds,
    /// and owe nothing more: whether it holds what the sync found.
    pub(super) fn put_back(&mut self) -> Result<bool> {
        let Some(owed) = self.owed.take() else {
            return Ok(false);
        };
        let shared = &self.shared;
        known(&shared.known).guarded = true;
        let restored = owed.discharge(|| {
            let mut done = shared.done.lock().unwrap_or_else(PoisonError::into_inner);
            *done = true;
            put_back(&mut known(&shared.known), &shared.lock_path)
        });
        known(&shared.known).guarded = false;
        Ok(matches!(restored?, Restored::Unchanged | Restored::Back))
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
        let output = &self.output;
        owed.discharge(|| {
            self.shared.put_back_once(
                || output.step("Waiting for another raeva sync of this project to finish..."),
                |note| output.note(&note),
            );
        });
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
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                return Restored::Left(format!(
                    "another raeva sync of this project held raeva.lock for {} s",
                    wait.as_secs()
                ));
            }
            Err(err) => {
                return Restored::Left(format!(
                    "raeva could not wait for another raeva sync of this project ({err})"
                ));
            }
        },
    };
    let restored = (put_back(&mut known(known_), path))
        .unwrap_or_else(|err| Restored::Left(format!("raeva could not write it ({err})")));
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
    let now = match read(path) {
        Ok(now) => now,
        Err(err) => return Ok(Restored::Left(format!("raeva could not read it ({err})"))),
    };
    if now == *found {
        return Ok(Restored::Unchanged);
    }
    if !(now.as_ref()).is_some_and(|now| known.written.contains(now)) {
        return Ok(Restored::Changed);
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

/// What a put-back that left raeva.lock at `path` `restored` says, where
/// the sync `found` it as given. One that could not put it back saves what
/// the sync found under `cache`, and says how to put that back.
fn note(
    restored: &Restored,
    found: Option<&Option<Vec<u8>>>,
    path: &Path,
    cache: &Path,
) -> Option<String> {
    let why = match restored {
        Restored::Unchanged => return None,
        Restored::Back => return Some("raeva.lock is as it was before this sync".to_string()),
        Restored::Changed => {
            return Some(
                "raeva.lock stays as it is: something other than this sync changed it meanwhile"
                    .to_string(),
            );
        }
        Restored::Left(why) => why,
    };
    let word =
        |path: &Path| crate::commands::util::path_word(path, crate::commands::util::Shell::HERE);
    let after = "once no other raeva runs in this project";
    let how = match found {
        Some(Some(found)) => match save_found(cache, found) {
            Ok(saved) => format!(
                "The raeva.lock it found is saved: {after}, put it back with 'cp {} {}'",
                word(&saved),
                word(path)
            ),
            Err(_) => format!(
                "{after}, write it for the project as it is with '{}'",
                crate::output::command_line("sync")
            ),
        },
        Some(None) => format!(
            "There was none before it: {after}, remove it with 'rm {}'",
            word(path)
        ),
        None => String::new(),
    };
    Some(format!(
        "{} may still hold what this stopped sync wrote, not what it found: {why}. {how}",
        path.display()
    ))
}

/// Save `found`, raeva.lock as a sync found it, under `cache`, and return
/// where.
fn save_found(cache: &Path, found: &[u8]) -> Result<PathBuf> {
    let dir = cache.join("put-back");
    std::fs::create_dir_all(&dir).map_err(CliError::io_at(&dir))?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let saved = dir.join(format!("raeva.lock-{at}-{}", std::process::id()));
    crate::commands::util::write_atomic(&saved, found)?;
    Ok(saved)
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
        put_back.write(b"written", write).unwrap();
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
        let restored = guarded_put_back(&put_back.shared.known, path, cache, root, wait, || {});
        assert!(restored == Restored::Back && started.elapsed() < Duration::from_secs(1));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "found");
        let write = || std::fs::write(path, "written").map_err(CliError::io_at(path));
        assert!(put_back.write(b"written", write).is_err());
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
            let (shared, path) = (put_back.shared.clone(), path.clone());
            let (cache, root) = (cache.clone(), root.to_path_buf());
            std::thread::spawn(move || {
                let wait = Duration::from_secs(3);
                guarded_put_back(&shared.known, &path, &cache, &root, wait, || {})
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        let started = std::time::Instant::now();
        let write = || std::fs::write(path, "written").map_err(CliError::io_at(path));
        put_back.write(b"written", write).unwrap();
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
        let restored = super::put_back(&mut known(&put_back.shared.known), path);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(restored, Ok(Restored::Left(_))));
        assert!(path.exists());
    }

    /// A put-back the drop and the signal watcher both start while another
    /// process holds the lockfile guard runs once, past a second, and says
    /// how it left raeva.lock once.
    #[test]
    fn a_put_back_started_twice_runs_and_says_so_once() {
        let (project, config, output) = project();
        let (path, root) = (&config.lock_path, project.path());
        let cache = &config.paths.cache_dir;
        let put_back = written(&config, root, &output, Some("found"), "written");
        let guard = LockfileGuard::acquire(cache, root, Duration::from_secs(1), || {}).unwrap();
        let said = Arc::new(Mutex::new(Vec::new()));
        let starts: Vec<_> = (0..2)
            .map(|_| {
                let (shared, said) = (put_back.shared.clone(), said.clone());
                std::thread::spawn(move || {
                    let say = |note| said.lock().unwrap().push(note);
                    shared.put_back_once(|| {}, say);
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(1500));
        drop(guard);
        for start in starts {
            start.join().unwrap();
        }
        assert_eq!(
            *said.lock().unwrap(),
            ["raeva.lock is as it was before this sync"]
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), "found");
    }

    /// A put-back that cannot take the lockfile guard in time leaves what
    /// the sync wrote, saves what it found, and says which file holds what
    /// and how to put it back; with no raeva.lock found, how to remove it.
    #[test]
    fn a_put_back_that_cannot_wait_longer_says_how_to_put_the_lock_back() {
        let (project, config, output) = project();
        let (path, root) = (&config.lock_path, project.path());
        let cache = &config.paths.cache_dir;
        for found in [Some("found"), None] {
            let put_back = written(&config, root, &output, found, "written");
            let guard = LockfileGuard::acquire(cache, root, Duration::from_secs(1), || {}).unwrap();
            let wait = Duration::from_secs(1);
            let state = &put_back.shared.known;
            let restored = guarded_put_back(state, path, cache, root, wait, || {});
            assert!(matches!(&restored, Restored::Left(why) if why.contains("held raeva.lock")));
            assert_eq!(std::fs::read_to_string(path).unwrap(), "written");
            let found_ = known(state).found.clone();
            let note = note(&restored, found_.as_ref(), path, cache).unwrap();
            assert!(
                note.starts_with(&format!(
                    "{} may still hold what this stopped sync wrote",
                    path.display()
                )),
                "{note}"
            );
            match found {
                Some(found) => {
                    let saved = std::fs::read_dir(cache.join("put-back")).unwrap();
                    let saved = saved.map(|entry| entry.unwrap().path()).collect::<Vec<_>>();
                    assert_eq!(saved.len(), 1);
                    assert_eq!(std::fs::read_to_string(&saved[0]).unwrap(), found);
                    let cp = format!(
                        "'cp {} {}'",
                        crate::commands::util::path_word(
                            &saved[0],
                            crate::commands::util::Shell::HERE
                        ),
                        crate::commands::util::path_word(path, crate::commands::util::Shell::HERE)
                    );
                    assert!(note.contains(&cp), "{note}");
                }
                None => assert!(note.contains("There was none before it"), "{note}"),
            }
            drop((guard, put_back));
        }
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
        let restored = guarded_put_back(&put_back.shared.known, path, cache, root, wait, || {});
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
