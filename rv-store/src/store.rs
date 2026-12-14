use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::{PathPersistError, TempPath};

use crate::durability::Durability;
use crate::error::{IoResultExt, LockHolder, Result, StoreError};
use crate::index;
use crate::paths;
use crate::pin::StoredBlob;
use crate::sqlite;
use rv_fs::{
    is_nofollow_symlink, lock_exclusive_until, lock_shared_until, open_lock_file,
    opened_is_regular, unfollowed,
};
use rv_maven_types::{ArtifactCoord, BlobId};

pub(crate) const INDEX_DB: &str = "index.sqlite";

pub(crate) const TMP_DIR: &str = "tmp";
const LOCK_FILE: &str = ".lock";
/// The lock every open [`Store`] holds shared and `raeva store gc` takes
/// exclusive, apart from [`LOCK_FILE`], which a writer holds only briefly.
pub(crate) const GC_LOCK_FILE: &str = "gc.lock";
/// How long opening a store waits for a `raeva store gc` to finish with it.
const GC_WAIT: Duration = Duration::from_secs(600);
/// r2d2 pool size for the SQLite index: enough for the resolver's fan-out
/// without running into the per-process file-descriptor ceiling.
const POOL_SIZE: u32 = 8;

// foreign_keys is per connection and OFF by default. temp_store keeps temp
// B-trees in memory, so a crash leaves no temp files behind.
pub(crate) const INDEX: sqlite::Spec = sqlite::Spec {
    pragmas: "PRAGMA busy_timeout=5000;
              PRAGMA cache_size=-32000;
              PRAGMA synchronous=NORMAL;
              PRAGMA foreign_keys=ON;
              PRAGMA temp_store=MEMORY;",
    max_size: POOL_SIZE,
    generation: 4,
    init: index::init_db,
    lock: |path| Ok(Box::new(StoreLock::acquire(path.parent().unwrap_or(path))?)),
};
/// Files in `tmp/` older than this are removed when a store opens.
const STALE_TEMP_AGE: Duration = Duration::from_secs(24 * 3600);

/// The age from which a temp file of the store's own that no writer holds
/// locked is a dead writer's: it covers the moment between the file's
/// creation and its lock, and between the two locks a staged file takes.
const UNHELD_TEMP_AGE: Duration = Duration::from_secs(2);
/// How long a writer waits for the store lock before giving up.
const LOCK_TIMEOUT: Duration = Duration::from_secs(60);

/// Remove stale files from `tmp/`, unless another writer holds the store
/// lock; the next open retries then. Dropping the file releases the lock.
/// A `tmp` that is a link is left alone, as it may lead out of the store.
fn sweep_temp_dir(root: &Path) {
    let Ok(lock) = open_lock_file(&root.join(LOCK_FILE)) else {
        return;
    };
    let tmp = root.join(TMP_DIR);
    if lock.try_lock().is_ok() && fs::symlink_metadata(&tmp).is_ok_and(|meta| meta.is_dir()) {
        sweep_stale(&tmp);
    }
}

fn sweep_stale(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    // `DirEntry::file_type` does not follow symlinks, so a symlink, which
    // could steer the sweep at another file, is neither a file nor a
    // directory here.
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if file_type.is_dir() {
            sweep_stale(&path);
            let _ = fs::remove_dir(&path);
        } else if file_type.is_file() {
            let modified = entry.metadata().and_then(|meta| meta.modified()).ok();
            // A time ahead of the clock, which no age reaches, counts as old.
            let older = |limit: Duration| {
                modified.is_some_and(|modified| !modified.elapsed().is_ok_and(|age| age <= limit))
            };
            // A temp file of the store's own goes once its writer is gone,
            // such as one killed mid-download, and stays while it lives,
            // however long a download takes. Another file, or one whose
            // lock cannot be checked, goes a day after its last write.
            let stale = match rv_fs::unheld_temp_file(&path) {
                Some(unheld) => unheld && older(UNHELD_TEMP_AGE),
                None => older(STALE_TEMP_AGE),
            };
            if stale {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn verify_blob_at_path(path: &Path, expected: &BlobId) -> Result<()> {
    let file = match open_unfollowed(path) {
        Ok(file) => file,
        Err(err) if is_nofollow_symlink(&err) => {
            return Err(StoreError::IntegrityError(format!(
                "blob at {} is not a regular file",
                path.display()
            )));
        }
        Err(err) => {
            return Err(err).io_context(|| format!("failed to stat blob {}", path.display()));
        }
    };
    let meta = file
        .metadata()
        .io_context(|| format!("failed to stat blob {}", path.display()))?;
    if !opened_is_regular(&meta) {
        return Err(StoreError::IntegrityError(format!(
            "blob at {} is not a regular file",
            path.display()
        )));
    }
    let actual = BlobId::from_reader(file)?;
    if &actual == expected {
        Ok(())
    } else {
        Err(StoreError::IntegrityError(format!(
            "blob at {} has hash {actual} but expected {expected}",
            path.display()
        )))
    }
}

/// Whether `path` is a regular file. Symlinks, including those to a regular
/// file, are not.
pub(crate) fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

/// Open `path` without following a final symlink or reparse point.
fn open_unfollowed(path: &Path) -> std::io::Result<File> {
    unfollowed(OpenOptions::new().read(true)).open(path)
}

fn is_absent_or_symlink(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::NotFound || is_nofollow_symlink(err)
}

/// [`open_unfollowed_regular`] for a blob, with the path in the error.
pub(crate) fn open_regular_file(path: &Path) -> Result<Option<File>> {
    open_unfollowed_regular(path).io_context(|| format!("failed to open blob {}", path.display()))
}

/// Open `path` as a regular file without following a symlink. A missing
/// path, a symlink, or anything else that is not a regular file is
/// `Ok(None)`. Something swapped in for a regular file, such as a link or a
/// FIFO, is neither opened through nor blocks the open; on Windows the open
/// does not follow a reparse point and refuses the reparse point itself.
pub fn open_unfollowed_regular(path: &Path) -> std::io::Result<Option<File>> {
    match open_unfollowed(path) {
        Ok(file) => {
            let meta = file.metadata()?;
            Ok(opened_is_regular(&meta).then_some(file))
        }
        Err(err) if is_absent_or_symlink(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Locks `mutex`, recovering the data from a panicked holder.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Make a staged blob 0o444 so users other than the writer, such as `mvn`
/// under another uid in CI, can read it. tempfile creates 0o600 files.
#[cfg(unix)]
pub(crate) fn set_blob_readonly(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o444)) {
        tracing::debug!(path = %path.display(), error = %e, "failed to set 0o444 on staged CAS blob");
    }
}

#[cfg(not(unix))]
pub(crate) fn set_blob_readonly(_path: &Path) {}

/// Sync a blob file before it is published where its directories cannot be
/// synced later (see the `durability` module).
pub(crate) fn sync_before_publish(file: &File) -> Result<()> {
    if cfg!(unix) {
        return Ok(());
    }
    file.sync_all()
        .io_context(|| "failed to sync blob".to_string())
}

/// Move a staged file to a path unless an entry is there, refusing with
/// `AlreadyExists` if one is, and with `Unsupported` where the file system
/// has no way to.
type Exclusive = fn(TempPath, &Path) -> std::result::Result<(), PathPersistError>;

/// An exclusive rename, or a hard link where the file system has no such
/// rename. tempfile's `persist_noclobber` returns macOS's `ENOTSUP` without
/// trying the link, and returns Linux's `EPERM` from either call, which is a
/// refusal from a rename but from a link says the file system has no links.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn exclusive_rename(temp: TempPath, target: &Path) -> std::result::Result<(), PathPersistError> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use rustix::io::Errno;
    let lacking = |errno: Errno| [Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS].contains(&errno);
    let error = match renameat_with(CWD, &*temp, CWD, target, RenameFlags::NOREPLACE) {
        Ok(()) => {
            let _ = temp.keep();
            return Ok(());
        }
        Err(errno) if errno == Errno::INVAL || lacking(errno) => match fs::hard_link(&temp, target)
        {
            // Dropping the temporary path removes its name.
            Ok(()) => return Ok(()),
            Err(err) => match Errno::from_io_error(&err) {
                Some(errno)
                    if lacking(errno)
                        || (cfg!(any(target_os = "linux", target_os = "android"))
                            && errno == Errno::PERM) =>
                {
                    std::io::Error::new(std::io::ErrorKind::Unsupported, err)
                }
                _ => err,
            },
        },
        Err(errno) => errno.into(),
    };
    Err(PathPersistError { error, path: temp })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn exclusive_rename(temp: TempPath, target: &Path) -> std::result::Result<(), PathPersistError> {
    temp.persist_noclobber(rv_fs::long_path(target))
}

/// `temp` at `target` unless an entry is there. A file system with neither
/// an exclusive rename nor hard links, such as exFAT on macOS, gets a
/// check for the entry and a plain rename: every publisher holds the store
/// lock, which the caller holds too, so none comes between the two.
fn persist_unless_there(
    temp: TempPath,
    target: &Path,
    exclusive: Exclusive,
) -> std::result::Result<(), PathPersistError> {
    let temp = match exclusive(temp, target) {
        Err(err) if cfg!(unix) && err.error.kind() == std::io::ErrorKind::Unsupported => {
            tracing::debug!(path = %target.display(), error = %err.error, "no exclusive rename here; renaming under the store lock");
            err.path
        }
        done => return done,
    };
    match fs::symlink_metadata(target) {
        Ok(_) => Err(PathPersistError {
            error: std::io::ErrorKind::AlreadyExists.into(),
            path: temp,
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            temp.persist(rv_fs::long_path(target))
        }
        Err(error) => Err(PathPersistError { error, path: temp }),
    }
}

/// Link `temp` at `target` without replacing a file already there, so a
/// concurrent writer of the same bytes keeps its inode. A file found there is
/// reused if it hashes to `id`; a corrupt one is replaced once. Returns
/// whether this call published the file.
fn persist_blob(temp: TempPath, target: &Path, id: &BlobId, exclusive: Exclusive) -> Result<bool> {
    let mut temp = temp;
    for retry in [false, true] {
        match persist_unless_there(temp, target, exclusive) {
            Ok(()) => {
                if is_regular_file(target) {
                    return Ok(true);
                }
                // The temp path was replaced with a symlink (or other
                // non-file) before the link; do not leave it as a blob.
                let _ = fs::remove_file(target);
                return Err(StoreError::IntegrityError(format!(
                    "blob at {} is not a regular file",
                    target.display()
                )));
            }
            Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => temp = err.path,
            Err(err) => {
                let error = err.error;
                let message = format!("failed to persist blob to {}: {error}", target.display());
                return Err(StoreError::IoError(std::io::Error::new(
                    error.kind(),
                    message,
                )));
            }
        }
        match verify_blob_at_path(target, id) {
            Ok(()) => return Ok(false),
            // The run that found the file damaged warned about it; this only
            // replaces the bytes.
            Err(StoreError::IntegrityError(msg)) if !retry => {
                tracing::debug!(path = %target.display(), "detected corrupt blob, repairing: {msg}");
                fs::remove_file(target).io_context(|| {
                    format!("failed to remove corrupt blob at {}", target.display())
                })?;
            }
            // Removed between the link attempt and the check.
            Err(StoreError::IoError(err))
                if !retry && err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    unreachable!("the retry returns")
}

/// Publish the staged file `temp` as blob `id` of the store at `root` and
/// queue it for the next sync. Returns the sync ticket and whether this call
/// published the file.
/// A blob file staged in the store's `tmp/`, with the open file that holds
/// it locked until it is published: the sweep of `tmp/`, which the store
/// lock keeps from running while a blob is published, knows by the lock
/// that its writer lives.
#[derive(Debug)]
pub(crate) struct TempBlob {
    pub(crate) path: TempPath,
    pub(crate) held: File,
}

impl TempBlob {
    /// A new file in `tmp_dir`, held.
    pub(crate) fn new_in(tmp_dir: &Path) -> Result<Self> {
        let (held, path) = rv_fs::temp_file_in(tmp_dir, rv_fs::NewFileAccess::Private)
            .io_context(|| "failed to create temp file".to_string())?
            .into_parts();
        Ok(Self { path, held })
    }
}

pub(crate) fn publish_blob(root: &Path, temp: TempBlob, id: &BlobId) -> Result<(u64, bool)> {
    publish_blob_with(root, temp, id, exclusive_rename)
}

fn publish_blob_with(
    root: &Path,
    temp: TempBlob,
    id: &BlobId,
    exclusive: Exclusive,
) -> Result<(u64, bool)> {
    let target = root.join(paths::blob_path(id));
    let TempBlob { path, held } = temp;
    let created = {
        let _lock = StoreLock::acquire(root)?;
        // Closed before it is renamed, which Windows needs.
        drop(held);
        let parent = target.parent().expect("a blob path has a parent");
        fs::create_dir_all(parent)
            .io_context(|| format!("failed to create blob directory {}", parent.display()))?;
        persist_blob(path, &target, id, exclusive)?
    };
    let durability = &root_shared(root).durability;
    let ticket = durability.register(&paths::blob_root(root), &target, created)?;
    Ok((ticket, created))
}

/// Record the check of blob `id` when this process wrote it from bytes it
/// hashed and it is durable and unchanged since, so the first check of it
/// does not read it again.
pub(crate) fn record_hashed_stamp(
    conn: &rusqlite::Connection,
    root: &Path,
    id: &BlobId,
) -> Result<()> {
    let path = root.join(paths::blob_path(id));
    let Some(stamp) = root_shared(root).durability.hashed_stamp(&path) else {
        return Ok(());
    };
    let current = open_regular_file(&path).ok().flatten().and_then(|file| {
        let meta = file.metadata().ok()?;
        crate::pin::file_stamp(&file, &meta)
    });
    if current.as_deref() == Some(stamp.as_str()) {
        index::set_checked_stamp(conn, id, &stamp)?;
    }
    Ok(())
}

/// `task` on the blocking pool, holding `hold` until it ends: a caller that
/// is dropped does not stop the task.
pub(crate) async fn blocking<T: Send + 'static>(
    hold: &StoreHold,
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let hold = hold.clone();
    tokio::task::spawn_blocking(move || {
        let _hold = hold;
        task()
    })
    .await
    .map_err(|e| StoreError::IoError(std::io::Error::other(e)))?
}

/// A shared lock on the store's `gc.lock`, which `raeva store gc` takes
/// exclusive before it decides what to remove. Every clone of a [`Store`]
/// holds it; a blocking task that reads or writes blob files outside the
/// store's own methods carries one ([`Store::hold`]), so a task that
/// outlives its caller still holds off a GC.
#[derive(Clone)]
pub struct StoreHold(#[allow(dead_code)] Arc<File>);

impl StoreHold {
    /// Wait for a shared lock on `root`'s `gc.lock`, calling the notice
    /// [`on_gc_wait`] set when a GC holds it.
    fn acquire(root: &Path) -> Result<Self> {
        let path = root.join(GC_LOCK_FILE);
        let mut file = open_lock_file(&path)
            .io_context(|| format!("failed to open lock file {}", path.display()))?;
        match file.try_lock_shared() {
            Ok(()) => return Ok(Self(Arc::new(file))),
            Err(fs::TryLockError::WouldBlock) => {
                if let Some(notice) = GC_WAIT_NOTICE.get() {
                    notice(root);
                }
            }
            Err(fs::TryLockError::Error(e)) => {
                return Err(e).io_context(|| format!("failed to lock {}", path.display()));
            }
        }
        match lock_shared_until(&mut file, Instant::now() + GC_WAIT) {
            Ok(()) => Ok(Self(Arc::new(file))),
            Err(fs::TryLockError::WouldBlock) => Err(StoreError::LockTimeout {
                path,
                waited: GC_WAIT,
                holder: LockHolder::Gc,
            }),
            Err(fs::TryLockError::Error(e)) => {
                Err(e).io_context(|| format!("failed to lock {}", path.display()))
            }
        }
    }
}

impl StoreHold {
    /// Wait until `wait` has passed for an exclusive lock on `root`'s
    /// `gc.lock`, calling `on_wait` first when another holder has it.
    pub(crate) fn exclusive(root: &Path, wait: Duration, on_wait: impl FnOnce()) -> Result<Self> {
        let path = root.join(GC_LOCK_FILE);
        let mut file = open_lock_file(&path)
            .io_context(|| format!("failed to open lock file {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => return Ok(Self(Arc::new(file))),
            Err(fs::TryLockError::WouldBlock) => on_wait(),
            Err(fs::TryLockError::Error(e)) => {
                return Err(e).io_context(|| format!("failed to lock {}", path.display()));
            }
        }
        match lock_exclusive_until(&mut file, Instant::now() + wait) {
            Ok(()) => Ok(Self(Arc::new(file))),
            Err(fs::TryLockError::WouldBlock) => Err(StoreError::LockTimeout {
                path,
                waited: wait,
                holder: LockHolder::StoreUsers,
            }),
            Err(fs::TryLockError::Error(e)) => {
                Err(e).io_context(|| format!("failed to lock {}", path.display()))
            }
        }
    }
}

type GcWaitNotice = Box<dyn Fn(&Path) + Send + Sync>;

static GC_WAIT_NOTICE: OnceLock<GcWaitNotice> = OnceLock::new();

/// Set what a [`Store::open`] that waits for a `raeva store gc` says first,
/// given the store's path. Only the first call takes effect.
pub fn on_gc_wait(notice: impl Fn(&Path) + Send + Sync + 'static) {
    let _ = GC_WAIT_NOTICE.set(Box::new(notice));
}

/// The repository a coordinate's bytes were downloaded from, recorded by
/// [`Store::record_origins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The repository URL as raeva.lock records it: the declared repository,
    /// not a mirror that served it.
    pub repo_url: String,
    /// The repository or mirror URL that served the bytes. The index keeps
    /// both URLs as [`rv_config::stored_urls`] names them.
    pub endpoint_url: String,
    /// The id whose credentials the request carried: the mirror's under a
    /// mirror, else the repository's; empty for none.
    pub endpoint_id: String,
    /// Whether the bytes matched the repository's checksum file.
    pub checksum_verified: bool,
    /// Whether this repository served these bytes, rather than a lockfile
    /// recording it as their origin after they came from elsewhere.
    pub served: bool,
}

impl Origin {
    /// The route the bytes came through.
    pub fn route(&self) -> ServedRoute {
        ServedRoute {
            repo_url: self.repo_url.clone(),
            endpoint_url: self.endpoint_url.clone(),
            endpoint_id: self.endpoint_id.clone(),
        }
    }
}

/// A route a request takes for a repository: the repository URL raeva.lock
/// records, the endpoint asked, which is a mirror's under a mirror, and the
/// id whose credentials the request carried. The store keeps, per file, the
/// routes that served its bytes; a stored file is another read's answer only
/// through a route that served it, so bytes one id's credential fetched are
/// never another id's.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServedRoute {
    /// As [`Origin::repo_url`].
    pub repo_url: String,
    /// As [`Origin::endpoint_url`].
    pub endpoint_url: String,
    /// As [`Origin::endpoint_id`].
    pub endpoint_id: String,
}

/// Content-addressed artifact store: blobs named by the SHA-256 of their
/// bytes, and a SQLite index from Maven coordinates to blobs. Concurrent use
/// from several processes is safe through a file lock.
#[derive(Clone)]
pub struct Store {
    pub(crate) root: PathBuf,
    pub(crate) pool: Arc<sqlite::Db>,
    pub(crate) hold: StoreHold,
}

impl Store {
    /// Opens or creates the store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_held(path, StoreHold::acquire)
    }

    /// [`Store::open`] holding `gc.lock` as `hold` takes it.
    pub(crate) fn open_held(
        path: &Path,
        hold: impl FnOnce(&Path) -> Result<StoreHold>,
    ) -> Result<Self> {
        let blob_root = paths::blob_root(path);
        let tmp = path.join(TMP_DIR);
        for (dir, what) in [(path, "store"), (&blob_root, "blob"), (&tmp, "temp")] {
            fs::create_dir_all(dir)
                .io_context(|| format!("failed to create {what} directory {}", dir.display()))?;
        }

        let hold = hold(path)?;
        // Two processes must not race on switching to WAL or creating the
        // schema, so this takes the store lock; the sweep takes it with a
        // try-lock of its own.
        let pool = sqlite::open(&path.join(INDEX_DB), INDEX)?;
        sweep_temp_dir(path);
        tracing::debug!(path = %path.display(), "store opened");

        Ok(Self {
            root: path.to_path_buf(),
            pool,
            hold,
        })
    }

    /// Record that `lock_name`, the lock of the project in `project_dir`,
    /// was used now with the files `blobs` holds: what it pins and what a
    /// command wrote from the store beside it. `raeva store gc` keeps what a
    /// recent use and each project's lock hold. A use of the same files
    /// recorded within the last hour stands for this one, so a command
    /// that changes nothing does not write the index.
    pub async fn record_use(
        &self,
        project_dir: &Path,
        lock_name: &str,
        blobs: std::collections::BTreeSet<BlobId>,
    ) -> Result<()> {
        let pool = self.pool.clone();
        let project_dir = index::path_bytes(project_dir);
        let lock_name = lock_name.to_string();
        let used_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
            });
        blocking(&self.hold, move || {
            let pin_set = index::pin_set_id(&blobs);
            let recent = |conn: &mut rusqlite::Connection| {
                index::recently_used(conn, &project_dir, &lock_name, &pin_set, used_at)
            };
            if pool.run(recent)? {
                return Ok(());
            }
            pool.write(|conn| {
                index::record_use(conn, &project_dir, &lock_name, &pin_set, &blobs, used_at)
            })
        })
        .await
    }

    /// The shared lock this store holds on `gc.lock`, for a blocking task
    /// that reads or writes blob files by path ([`StoreHold`]).
    pub fn hold(&self) -> StoreHold {
        self.hold.clone()
    }

    /// Stores `bytes` and returns their blob id. Content already stored,
    /// and hashing to its id, is not written again.
    ///
    /// The blob is published without an fsync; the next index write makes
    /// it durable first (see the `durability` module).
    pub async fn put_bytes(&self, bytes: &[u8]) -> Result<BlobId> {
        let bytes: Arc<[u8]> = Arc::from(bytes);
        let store = self.clone();
        // Hashing multi-MB payloads would stall an async worker.
        blocking(&self.hold, move || {
            let id = BlobId::from_bytes(&bytes);
            store.put_bytes_blocking(id, &bytes)
        })
        .await
    }

    /// Like [`Self::put_bytes`], but reuses a caller-computed `id` so the
    /// same bytes are not hashed twice.
    pub async fn put_bytes_with_id(&self, id: BlobId, bytes: &[u8]) -> Result<BlobId> {
        let bytes: Arc<[u8]> = Arc::from(bytes);
        let store = self.clone();
        blocking(&self.hold, move || store.put_bytes_blocking(id, &bytes)).await
    }

    fn put_bytes_blocking(&self, id: BlobId, bytes: &[u8]) -> Result<BlobId> {
        let target = self.root.join(paths::blob_path(&id));
        // A file already at the path is reused only if it hashes to the
        // id; one torn by a crash goes through the repair.
        if self
            .stored_blob(&id)
            .is_ok_and(|stored| stored == StoredBlob::Intact)
        {
            tracing::debug!(sha256 = %id, size = bytes.len(), "blob already stored");
            let durability = &root_shared(&self.root).durability;
            durability.register(&paths::blob_root(&self.root), &target, false)?;
            return Ok(id);
        }
        tracing::debug!(sha256 = %id, size = bytes.len(), "storing blob");
        let tmp_dir = self.root.join(TMP_DIR);
        fs::create_dir_all(&tmp_dir)
            .io_context(|| format!("failed to create temp directory {}", tmp_dir.display()))?;
        let mut temp = TempBlob::new_in(&tmp_dir)?;
        temp.held
            .write_all(bytes)
            .io_context(|| "failed to write blob content".to_string())?;
        sync_before_publish(&temp.held)?;
        set_blob_readonly(&temp.path);
        publish_blob(&self.root, temp, &id)?;
        Ok(id)
    }

    /// Returns the filesystem path for a blob by its content hash.
    pub fn get_path(&self, id: &BlobId) -> PathBuf {
        self.root.join(paths::blob_path(id))
    }

    /// The file of blob `id`, opened as [`open_unfollowed_regular`] opens
    /// it, `None` when the store holds no regular file for it. Every read of
    /// a blob's bytes goes through this or that, so a FIFO or link put in
    /// the store neither blocks the read nor leads out of the store.
    pub fn open_blob(&self, id: &BlobId) -> Result<Option<File>> {
        open_regular_file(&self.get_path(id))
    }

    /// [`Self::read_blob`] on the blocking pool.
    pub async fn read_blob_async(&self, id: &BlobId) -> Result<Option<Vec<u8>>> {
        let (store, id) = (self.clone(), id.clone());
        blocking(&self.hold, move || store.read_blob(&id)).await
    }

    /// The bytes of blob `id`, read through [`Self::open_blob`].
    pub fn read_blob(&self, id: &BlobId) -> Result<Option<Vec<u8>>> {
        let Some(mut file) = self.open_blob(id)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .io_context(|| format!("failed to read blob {}", self.get_path(id).display()))?;
        Ok(Some(bytes))
    }

    /// Whether the blob's file exists. The bytes are not re-hashed.
    pub async fn exists_async(&self, id: &BlobId) -> bool {
        let found = tokio::fs::symlink_metadata(self.get_path(id))
            .await
            .is_ok_and(|meta| meta.is_file());
        tracing::debug!(sha256 = %id, hit = found, "blob lookup (async)");
        found
    }

    /// Records a mapping from a Maven coordinate to a blob in the index.
    pub async fn add_artifact(&self, key: &ArtifactCoord, id: &BlobId) -> Result<()> {
        tracing::debug!(%key, sha256 = %id, "indexing artifact");
        self.add_artifacts(vec![(key.clone(), id.clone())]).await
    }

    /// Records several coordinate to blob mappings in one transaction, in
    /// order, so a coordinate listed twice ends up naming its last blob.
    /// Every blob must be a regular file in the store.
    pub async fn add_artifacts(&self, rows: Vec<(ArtifactCoord, BlobId)>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let pool = self.pool.clone();
        let root = self.root.clone();
        blocking(&self.hold, move || {
            // A row may name a blob another process published and has not
            // synced, so every blob a row names is synced first, with
            // everything this process published so far.
            let durability = &root_shared(&root).durability;
            let mut ticket = durability.registered();
            for (_, id) in &rows {
                let path = root.join(paths::blob_path(id));
                if is_regular_file(&path) {
                    let queued = durability.register(&paths::blob_root(&root), &path, false)?;
                    ticket = ticket.max(queued);
                }
            }
            durability.make_durable(ticket)?;
            // The store lock keeps lock-holding writers out between the file
            // check and the row write.
            pool.write_locked(|conn| {
                for (key, id) in &rows {
                    let path = root.join(paths::blob_path(id));
                    match fs::symlink_metadata(&path) {
                        Ok(meta) if meta.is_file() => {}
                        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                            return Err(err)
                                .io_context(|| format!("failed to stat blob {}", path.display()));
                        }
                        _ => {
                            return Err(StoreError::IntegrityError(format!(
                                "refusing to index {key} -> {id}: blob file {} is not a regular file",
                                path.display()
                            )));
                        }
                    }
                }
                for (key, id) in &rows {
                    index::add_artifact(conn, key, id)?;
                    record_hashed_stamp(conn, &root, id)?;
                }
                Ok(())
            })
        })
        .await
    }

    /// Whether `key` is indexed as `id` and the blob file is present. The
    /// bytes are not re-hashed: an index row is only written for a durable
    /// blob that hashed to its id.
    pub async fn is_indexed(&self, key: &ArtifactCoord, id: &BlobId) -> Result<bool> {
        let pool = self.pool.clone();
        let path = self.get_path(id);
        let (key, id) = (key.clone(), id.clone());
        blocking(&self.hold, move || {
            Ok(pool
                .run(|conn| index::lookup_artifact(conn, &key))?
                .as_ref()
                == Some(&id)
                && is_regular_file(&path))
        })
        .await
    }

    /// Whether the index names `id` for `key` with its file present, as
    /// [`Self::is_indexed`] says, and the routes [`Self::served_by`] lists,
    /// in one index read.
    pub async fn indexed_and_served(
        &self,
        key: &ArtifactCoord,
        id: &BlobId,
    ) -> Result<(bool, Vec<ServedRoute>)> {
        let pool = self.pool.clone();
        let path = self.get_path(id);
        let (key, id) = (key.clone(), id.clone());
        blocking(&self.hold, move || {
            let (found, served_by) = pool.run(|conn| -> Result<_> {
                Ok((
                    index::lookup_artifact(conn, &key)?,
                    index::served_by(conn, &key, &id)?,
                ))
            })?;
            Ok((
                found.as_ref() == Some(&id) && is_regular_file(&path),
                served_by,
            ))
        })
        .await
    }

    /// Keep as evidence that each route served the blob for its coordinate,
    /// as a [served](Origin::served) origin does, without recording it as
    /// that route's answer.
    pub async fn record_served(
        &self,
        rows: Vec<(ArtifactCoord, BlobId, ServedRoute)>,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let pool = self.pool.clone();
        blocking(&self.hold, move || {
            pool.write(|conn| {
                for (key, id, route) in &rows {
                    index::add_served(conn, key, id, route)?;
                }
                Ok(())
            })
        })
        .await
    }

    /// Record which repository served each coordinate's blob, for
    /// [`Self::lookup_artifact_from`]. A row is a hint: the blob may be gone
    /// or changed, so a reader verifies it before use.
    pub async fn record_origins(&self, rows: Vec<(ArtifactCoord, BlobId, Origin)>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let pool = self.pool.clone();
        blocking(&self.hold, move || {
            pool.write(|conn| {
                for (key, id, origin) in &rows {
                    index::add_origin(conn, key, id, origin)?;
                }
                Ok(())
            })
        })
        .await
    }

    /// The routes [`Self::record_origins`] recorded as having
    /// [served](Origin::served) `id` for `key`. A hint, like
    /// [`Self::lookup_artifact`].
    pub async fn served_by(&self, key: &ArtifactCoord, id: &BlobId) -> Result<Vec<ServedRoute>> {
        let pool = self.pool.clone();
        let (key, id) = (key.clone(), id.clone());
        blocking(&self.hold, move || {
            pool.run(|conn| index::served_by(conn, &key, &id))
        })
        .await
    }

    /// For each `(key, id)`, returns the routes that served the blob when its
    /// regular file is present, or `None` when the file is absent. All rows
    /// share one blocking task and SQLite connection. This keeps bulk frozen
    /// checks from scheduling one task and connection checkout per file while
    /// retaining the same stat-then-index ordering as [`Self::served_by`].
    pub async fn existing_served_by(
        &self,
        rows: Vec<(ArtifactCoord, BlobId)>,
    ) -> Result<Vec<Option<Vec<ServedRoute>>>> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let pool = self.pool.clone();
        let root = self.root.clone();
        blocking(&self.hold, move || {
            pool.run(|conn| {
                rows.iter()
                    .map(|(key, id)| {
                        let path = root.join(paths::blob_path(id));
                        is_regular_file(&path)
                            .then(|| index::served_by(conn, key, id))
                            .transpose()
                    })
                    .collect()
            })
        })
        .await
    }

    /// Each row whose origin [`Self::record_origins`] has not recorded as its
    /// blob, in place, and `None` for one it has, in one index read.
    pub async fn unrecorded_origins(
        &self,
        rows: Vec<(ArtifactCoord, BlobId, Origin)>,
    ) -> Result<Vec<Option<(ArtifactCoord, BlobId, Origin)>>> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let pool = self.pool.clone();
        blocking(&self.hold, move || {
            let found = pool.run(|conn| {
                (rows.iter())
                    .map(|(key, _, origin)| {
                        index::lookup_origin(conn, key, &origin.route(), true, true)
                    })
                    .collect::<Result<Vec<_>>>()
            })?;
            Ok((rows.into_iter().zip(found))
                .map(|(row, found)| (found.as_ref() != Some(&row.1)).then_some(row))
                .collect())
        })
        .await
    }

    /// The blob `route` served for `key`, as [`Self::record_origins`]
    /// recorded it, skipping one admitted without a checksum unless
    /// `allow_unverified`, and one a lockfile recorded rather than the
    /// repository [served](Origin::served) unless `allow_recorded`. Unlike
    /// [`Self::lookup_artifact`], another route's bytes for the coordinate
    /// never answer. A hint, like [`Self::lookup_artifact`].
    pub async fn lookup_artifact_from(
        &self,
        key: &ArtifactCoord,
        route: &ServedRoute,
        allow_unverified: bool,
        allow_recorded: bool,
    ) -> Result<Option<BlobId>> {
        let pool = self.pool.clone();
        let (key, route) = (key.clone(), route.clone());
        blocking(&self.hold, move || {
            pool.run(|conn| {
                index::lookup_origin(conn, &key, &route, allow_unverified, allow_recorded)
            })
        })
        .await
    }

    /// Looks up the blob ID for a Maven coordinate, returning `None` if not indexed.
    ///
    /// This does not hold the store lock or check the file, so the returned
    /// id can name a blob that is missing or about to be removed by another
    /// process. Treat it as a cache hint, or use
    /// [`Self::lookup_artifact_locked`].
    pub async fn lookup_artifact(&self, key: &ArtifactCoord) -> Result<Option<BlobId>> {
        let pool = self.pool.clone();
        let owned = key.clone();
        let found = blocking(&self.hold, move || {
            pool.run(|conn| index::lookup_artifact(conn, &owned))
        })
        .await?;
        tracing::debug!(%key, hit = found.is_some(), "artifact lookup");
        Ok(found)
    }

    /// Lookup that takes the store lock for the index query and a stat of
    /// the file: `Some(id)` only if a row names a blob that exists on disk at
    /// lookup time. Another process can still remove the file after the lock
    /// is released: raeva removes a blob file when its bytes fail
    /// verification, and when the sync of a batch that published it fails.
    pub async fn lookup_artifact_locked(&self, key: &ArtifactCoord) -> Result<Option<BlobId>> {
        let pool = self.pool.clone();
        let root = self.root.clone();
        let key = key.clone();
        blocking(&self.hold, move || {
            pool.run_locked(|conn| {
                let Some(id) = index::lookup_artifact(conn, &key)? else {
                    return Ok(None);
                };
                match fs::symlink_metadata(root.join(paths::blob_path(&id))) {
                    Ok(meta) => Ok(meta.is_file().then_some(id)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(StoreError::IoError(e)),
                }
            })
        })
        .await
    }

    /// The ids among `ids` whose files hash to them, checking at most
    /// `parallelism` files at once. A file unchanged since it last hashed to
    /// its id is not read again (see [`Store::check_pin_unless_unchanged`]).
    /// The first error in `ids` order is returned.
    pub async fn verify_blobs(
        &self,
        ids: &[BlobId],
        parallelism: usize,
    ) -> Result<HashSet<BlobId>> {
        use futures_util::stream::{self, StreamExt};

        let mut results: Vec<(usize, Result<Option<BlobId>>)> = stream::iter(ids.iter().cloned())
            .enumerate()
            .map(|(index, id)| {
                let store = self.clone();
                async move {
                    let verified = blocking(&self.hold, move || {
                        Ok((store.stored_blob(&id)? == StoredBlob::Intact).then_some(id))
                    });
                    (index, verified.await)
                }
            })
            .buffer_unordered(parallelism.max(1))
            .collect()
            .await;
        results.sort_unstable_by_key(|(index, _)| *index);
        results
            .into_iter()
            .filter_map(|(_, result)| result.transpose())
            .collect()
    }
}

/// Cross-process exclusive lock on the store's `.lock` file. A query takes
/// it through [`sqlite::Db::run_locked`], never around [`sqlite::Db::run`].
///
/// `flock(2)` locks belong to open file descriptions, so separate opens of
/// `.lock` exclude each other within one process too. The `_intra` guard
/// queues this process's callers per store root first, so they wait on each
/// other in memory and a timeout names a thread here as the holder. Both
/// waits share one deadline.
pub(crate) struct StoreLock {
    file: File,
    _intra: IntraGuard,
}

/// State shared by every handle on one store root in this process: the
/// in-process half of the store lock and the queue of blobs to sync.
pub(crate) struct RootShared {
    lock: IntraLock,
    pub(crate) durability: Durability,
}

/// One leaked entry per store root, never removed: an entry must outlive
/// every `StoreLock` it produced. A process touches a handful of roots.
static STORE_ROOTS: OnceLock<Mutex<HashMap<PathBuf, &'static RootShared>>> = OnceLock::new();

pub(crate) fn root_shared(root: &Path) -> &'static RootShared {
    let key = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let map = STORE_ROOTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = lock(map);
    guard.entry(key).or_insert_with(|| {
        Box::leak(Box::new(RootShared {
            lock: IntraLock::default(),
            durability: Durability::for_blob_root(&paths::blob_root(root)),
        }))
    })
}

#[derive(Default)]
struct IntraLock {
    held: Mutex<bool>,
    released: Condvar,
}

struct IntraGuard(&'static IntraLock);

impl IntraLock {
    fn acquire(&'static self, deadline: Instant) -> Option<IntraGuard> {
        let mut held = lock(&self.held);
        while *held {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            held = self
                .released
                .wait_timeout(held, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        *held = true;
        Some(IntraGuard(self))
    }
}

impl Drop for IntraGuard {
    fn drop(&mut self) {
        *lock(&self.0.held) = false;
        self.0.released.notify_one();
    }
}

impl StoreLock {
    pub(crate) fn acquire(root: &Path) -> Result<Self> {
        Self::acquire_with_timeout(root, LOCK_TIMEOUT)
    }

    fn acquire_with_timeout(root: &Path, timeout: Duration) -> Result<Self> {
        let lock_path = root.join(LOCK_FILE);
        let deadline = Instant::now() + timeout;
        let intra =
            root_shared(root)
                .lock
                .acquire(deadline)
                .ok_or_else(|| StoreError::LockTimeout {
                    path: lock_path.clone(),
                    waited: timeout,
                    holder: LockHolder::Thread,
                })?;
        // Not truncated on open: a contender must not wipe the holder's info.
        let mut file = open_lock_file(&lock_path)
            .io_context(|| format!("failed to open lock file {}", lock_path.display()))?;
        match lock_exclusive_until(&mut file, deadline) {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                let mut info = String::new();
                let _ = (&file).read_to_string(&mut info);
                let info = info.trim();
                return Err(StoreError::LockTimeout {
                    path: lock_path,
                    waited: timeout,
                    holder: LockHolder::Process(
                        if info.is_empty() { "unknown" } else { info }.to_string(),
                    ),
                });
            }
            Err(fs::TryLockError::Error(e)) => return Err(StoreError::IoError(e)),
        }
        // Written before truncating, so a kill between the two calls never
        // leaves the file empty.
        let info = format!(
            "pid={} time={}\n",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        );
        (&file)
            .seek(SeekFrom::Start(0))
            .and_then(|_| (&file).write_all(info.as_bytes()))
            .and_then(|()| file.set_len(info.len() as u64))
            .io_context(|| format!("failed to write lock info to {}", lock_path.display()))?;
        Ok(Self {
            file,
            _intra: intra,
        })
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // The file lock first, then the in-process guard.
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    use bytes::Bytes;
    use futures_util::stream;
    use rv_maven_types::{ArtifactCoord, Digest, Sha1};
    use tempfile::tempdir;

    use super::{LOCK_FILE, Store, StoreLock, TMP_DIR, root_shared};
    use crate::BlobId;
    use crate::error::StoreError;
    use crate::verified::{Expect, Expectation, PutError};

    fn coord(artifact: &str, classifier: Option<&str>) -> ArtifactCoord {
        ArtifactCoord::new("com.example", artifact, "1.0.0", "jar", classifier)
    }

    /// A store lock that is a link is not followed, so the holder record
    /// does not overwrite the file it names.
    #[cfg(unix)]
    #[test]
    fn a_store_lock_that_is_a_link_is_refused() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        let root = dir.path().join("store");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(LOCK_FILE)).unwrap();
        let err = StoreLock::acquire_with_timeout(&root, Duration::from_millis(100)).err();
        assert!(format!("{err:?}").contains("symbolic link"), "{err:?}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
    }

    /// Another handle holding the file lock, as a second `raeva` process does,
    /// times the store out, and threads of one process take turns.
    #[test]
    fn store_lock_excludes_other_handles_and_threads() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let holder = super::open_lock_file(&root.join(LOCK_FILE)).unwrap();
        holder.lock().unwrap();
        let err = StoreLock::acquire_with_timeout(&root, Duration::from_millis(100)).err();
        assert!(
            matches!(err, Some(StoreError::LockTimeout { .. })),
            "{err:?}"
        );
        holder.unlock().unwrap();

        let (inside, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (root, inside, most) = (root.clone(), inside.clone(), most.clone());
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        let _lock = StoreLock::acquire(&root).unwrap();
                        most.fetch_max(inside.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(1));
                        inside.fetch_sub(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    fn route(repo: &str, endpoint: &str, id: &str) -> crate::ServedRoute {
        crate::ServedRoute {
            repo_url: repo.into(),
            endpoint_url: endpoint.into(),
            endpoint_id: id.into(),
        }
    }

    #[tokio::test]
    async fn only_unrecorded_origins_are_returned() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = store.put_bytes(b"bytes").await.unwrap();
        let other = store.put_bytes(b"other").await.unwrap();
        let row = |name, blob: &BlobId| {
            let origin = crate::Origin {
                repo_url: "https://repo.example/".into(),
                endpoint_url: "https://repo.example/".into(),
                endpoint_id: "repo".into(),
                checksum_verified: false,
                served: true,
            };
            (coord(name, None), blob.clone(), origin)
        };
        store.record_origins(vec![row("a", &blob)]).await.unwrap();
        let rows = vec![row("a", &blob), row("a", &other), row("b", &blob)];
        let unrecorded = store.unrecorded_origins(rows).await.unwrap();
        let unrecorded: Vec<_> = unrecorded.iter().map(Option::is_some).collect();
        assert_eq!(unrecorded, [false, true, true]);
    }

    /// A row a lockfile recorded names no repository that served the bytes,
    /// and a later answer at a route keeps the evidence of the earlier one,
    /// as two generations of a non-unique SNAPSHOT need.
    #[tokio::test]
    async fn served_by_leaves_out_origins_a_lock_recorded() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = coord("demo", None);
        let blob = store.put_bytes(b"bytes").await.unwrap();
        let row = |repo: &str, served| {
            let origin = crate::Origin {
                repo_url: repo.into(),
                endpoint_url: format!("{repo}mirror/"),
                endpoint_id: "mirror".into(),
                checksum_verified: false,
                served,
            };
            (key.clone(), blob.clone(), origin)
        };
        let rows = vec![
            row("https://a.example/", true),
            row("https://b.example/", false),
        ];
        store.record_origins(rows).await.unwrap();
        assert_eq!(
            store.served_by(&key, &blob).await.unwrap(),
            [route(
                "https://a.example/",
                "https://a.example/mirror/",
                "mirror"
            )]
        );
        let other = BlobId::from_bytes(b"other");
        assert!(store.served_by(&key, &other).await.unwrap().is_empty());

        let newer = store.put_bytes(b"newer").await.unwrap();
        let (_, _, origin) = row("https://a.example/", true);
        let b = route("https://b.example/", "https://b.example/mirror/", "mirror");
        let lookup = |allow_recorded| store.lookup_artifact_from(&key, &b, true, allow_recorded);
        assert_eq!(lookup(false).await.unwrap(), None);
        assert_eq!(lookup(true).await.unwrap(), Some(blob.clone()));
        store
            .record_origins(vec![(key.clone(), newer.clone(), origin)])
            .await
            .unwrap();
        assert_eq!(store.served_by(&key, &blob).await.unwrap().len(), 1);
        assert_eq!(store.served_by(&key, &newer).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn existing_served_by_keeps_input_order_and_marks_missing_files() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let present = store.put_bytes(b"present").await.unwrap();
        let missing = BlobId::from_bytes(b"missing");
        let key = coord("bulk", None);
        store
            .record_origins(vec![(
                key.clone(),
                present.clone(),
                crate::Origin {
                    repo_url: "https://repo.example/".into(),
                    endpoint_url: "https://repo.example/".into(),
                    endpoint_id: "repo".into(),
                    checksum_verified: true,
                    served: true,
                },
            )])
            .await
            .unwrap();

        let found = store
            .existing_served_by(vec![(key.clone(), missing), (key, present)])
            .await
            .unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].is_none());
        assert_eq!(found[1].as_ref().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn artifact_evidence_requires_the_declared_repository_serving_endpoint_and_id() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = coord("demo", None);
        let declared = "https://repo.example/";
        let mirror = "https://mirror.example/";
        for (endpoint, bytes) in [
            (mirror, b"mirror".as_slice()),
            (declared, b"origin".as_slice()),
        ] {
            let blob = store.put_bytes(bytes).await.unwrap();
            store
                .record_origins(vec![(
                    key.clone(),
                    blob,
                    crate::Origin {
                        repo_url: declared.into(),
                        endpoint_url: endpoint.into(),
                        endpoint_id: "private".into(),
                        checksum_verified: true,
                        served: true,
                    },
                )])
                .await
                .unwrap();
        }
        for (endpoint, bytes) in [
            (mirror, b"mirror".as_slice()),
            (declared, b"origin".as_slice()),
        ] {
            assert_eq!(
                store
                    .lookup_artifact_from(&key, &route(declared, endpoint, "private"), false, false)
                    .await
                    .unwrap(),
                Some(BlobId::from_bytes(bytes))
            );
            assert_eq!(
                store
                    .lookup_artifact_from(&key, &route(declared, endpoint, "public"), false, false)
                    .await
                    .unwrap(),
                None
            );
        }
        assert_eq!(
            store
                .lookup_artifact_from(&key, &route(mirror, mirror, "private"), false, false)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .lookup_artifact_from(
                    &key,
                    &route(declared, "https://other.example/", "private"),
                    false,
                    false,
                )
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn stores_and_indexes_blobs_across_reopens() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("store");
        let store = Store::open(&root).unwrap();
        assert!(root.join("index.sqlite").is_file());

        let id = store.put_bytes(b"hello").await.unwrap();
        assert_eq!(id, BlobId::from_bytes(b"hello"));
        assert_eq!(store.put_bytes(b"hello").await.unwrap(), id);
        assert_eq!(std::fs::read(store.get_path(&id)).unwrap(), b"hello");
        let empty = store.put_bytes(b"").await.unwrap();
        assert!(store.exists_async(&empty).await);
        assert!(!store.exists_async(&BlobId::from_bytes(b"missing")).await);

        // An empty classifier and none are the same coordinate.
        let (blank, none) = (coord("demo", Some("")), coord("demo", None));
        store.add_artifact(&blank, &empty).await.unwrap();
        store.add_artifact(&none, &id).await.unwrap();
        drop(store);
        let store = Store::open(&root).unwrap();
        assert_eq!(
            store.lookup_artifact(&blank).await.unwrap(),
            Some(id.clone())
        );
        assert_eq!(store.lookup_artifact_locked(&none).await.unwrap(), Some(id));
    }

    #[tokio::test]
    async fn verify_and_put_bytes_catch_a_torn_blob() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let id = store.put_bytes(b"whole content").await.unwrap();
        let good = store.put_bytes(b"good").await.unwrap();
        let path = store.get_path(&id);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"whole").unwrap();
        let missing = BlobId::from_bytes(b"missing");
        let all = [id.clone(), good.clone(), missing];
        assert_eq!(store.verify_blobs(&all, 2).await.unwrap(), [good].into());

        assert_eq!(store.put_bytes(b"whole content").await.unwrap(), id);
        assert_eq!(std::fs::read(&path).unwrap(), b"whole content");
    }

    /// A damaged index, as a partial CI cache restore leaves, is replaced
    /// at once instead of failing every later run.
    #[tokio::test]
    async fn open_replaces_a_damaged_index() {
        let dir = tempdir().unwrap();
        let index = dir.path().join("index.sqlite");
        std::fs::write(&index, b"not a sqlite database").unwrap();
        let started = std::time::Instant::now();
        let store = Store::open(dir.path()).unwrap();
        // A wait for the 5 s busy timeout would take longer.
        assert!(started.elapsed() < Duration::from_secs(5));
        let id = store.put_bytes(b"bytes").await.unwrap();
        for n in 0..500 {
            store
                .add_artifact(&coord(&format!("a{n}"), None), &id)
                .await
                .unwrap();
        }
        drop(store);
        let len = std::fs::metadata(&index).unwrap().len();
        std::fs::File::options()
            .write(true)
            .open(&index)
            .unwrap()
            .set_len(len / 2)
            .unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.add_artifact(&coord("b", None), &id).await.unwrap();
        assert_eq!(
            store.lookup_artifact(&coord("b", None)).await.unwrap(),
            Some(id)
        );
    }

    /// An index cut short on a page boundary keeps an intact first page;
    /// SQLite compares the page count it records with the file.
    #[tokio::test]
    async fn open_replaces_an_index_cut_on_a_page_boundary() {
        let dir = tempdir().unwrap();
        let index = dir.path().join("index.sqlite");
        let store = Store::open(dir.path()).unwrap();
        let id = store.put_bytes(b"bytes").await.unwrap();
        let rows = (0..3000).map(|n| (coord(&format!("a{n}"), None), id.clone()));
        store.add_artifacts(rows.collect()).await.unwrap();
        drop(store);
        let len = std::fs::metadata(&index).unwrap().len();
        assert!(len >= 16 * 4096, "{len}");
        std::fs::File::options()
            .write(true)
            .open(&index)
            .unwrap()
            .set_len(len / 2 / 4096 * 4096)
            .unwrap();
        let store = Store::open(dir.path()).unwrap();
        for n in (0..3000).step_by(25) {
            assert_eq!(
                store
                    .lookup_artifact(&coord(&format!("a{n}"), None))
                    .await
                    .unwrap(),
                None
            );
        }
    }

    /// Damage past the schema page passes the check at open, so the first
    /// query that reads it recreates the index, for every handle on it.
    #[tokio::test]
    async fn a_query_that_finds_the_index_damaged_recreates_it() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let id = store.put_bytes(b"bytes").await.unwrap();
        let rows = (0..3000).map(|n| (coord(&format!("a{n}"), None), id.clone()));
        store.add_artifacts(rows.collect()).await.unwrap();
        drop(store);
        crate::sqlite::damage_past_schema(&dir.path().join("index.sqlite"));
        let (store, other) = (
            Store::open(dir.path()).unwrap(),
            Store::open(dir.path()).unwrap(),
        );
        assert_eq!(
            store.lookup_artifact(&coord("a7", None)).await.unwrap(),
            None
        );
        other.add_artifact(&coord("b", None), &id).await.unwrap();
        assert_eq!(
            store.lookup_artifact(&coord("b", None)).await.unwrap(),
            Some(id)
        );
    }

    /// A damaged index that another process has open, or that a
    /// connection outside the pool still reads, is not deleted under it;
    /// a later handle recreates it once it is alone.
    #[tokio::test]
    async fn a_damaged_index_in_use_is_kept() {
        let dir = tempdir().unwrap();
        let index = dir.path().join("index.sqlite");
        let store = Store::open(dir.path()).unwrap();
        let id = store.put_bytes(b"bytes").await.unwrap();
        let rows = (0..3000).map(|n| (coord(&format!("a{n}"), None), id.clone()));
        store.add_artifacts(rows.collect()).await.unwrap();
        drop(store);
        crate::sqlite::damage_past_schema(&index);
        let damaged = std::fs::read(&index).unwrap();
        let corrupt = |result: Result<Option<BlobId>, StoreError>| {
            let err = result.unwrap_err();
            assert_eq!(err.db_failure(), Some(crate::DbFailure::Corrupt), "{err}");
        };

        let peer = std::fs::File::open(dir.path().join("index.sqlite.users")).unwrap();
        peer.lock_shared().unwrap();
        let mut header = damaged.clone();
        header[..16].fill(0x5a);
        std::fs::write(&index, &header).unwrap();
        assert!(Store::open(dir.path()).is_err());
        assert_eq!(std::fs::read(&index).unwrap(), header);
        std::fs::write(&index, &damaged).unwrap();
        let store = Store::open(dir.path()).unwrap();
        corrupt(store.lookup_artifact(&coord("a7", None)).await);
        drop((store, peer));
        assert_eq!(std::fs::read(&index).unwrap(), damaged);

        let store = Store::open(dir.path()).unwrap();
        let outside = store.pool.conn();
        corrupt(store.lookup_artifact(&coord("a7", None)).await);
        assert_eq!(std::fs::read(&index).unwrap(), damaged);
        drop(store);
        let users = std::fs::File::open(dir.path().join("index.sqlite.users")).unwrap();
        assert!(
            users.try_lock().is_err(),
            "the outside connection keeps it open"
        );
        drop((outside, users));

        let store = Store::open(dir.path()).unwrap();
        assert_eq!(
            store.lookup_artifact(&coord("a7", None)).await.unwrap(),
            None
        );
    }

    /// A newer raeva may stamp the index with a later generation while this
    /// handle has it open, keeping its tables readable. No write through
    /// the open handle reaches it then.
    #[tokio::test]
    async fn no_write_reaches_an_index_a_newer_raeva_stamped() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let id = store.put_bytes(b"bytes").await.unwrap();
        store.add_artifact(&coord("a", None), &id).await.unwrap();
        // A value this raeva cannot parse, which it would otherwise delete.
        store
            .pool
            .conn()
            .execute(
                "INSERT INTO artifacts VALUES ('com.example', 'b', '1.0.0', 'jar', '', 'sha512:00')",
                [],
            )
            .unwrap();
        let peer = rusqlite::Connection::open(dir.path().join("index.sqlite")).unwrap();
        peer.pragma_update(None, "user_version", super::INDEX.generation + 1)
            .unwrap();
        let version = || -> i64 {
            peer.pragma_query_value(None, "data_version", |row| row.get(0))
                .unwrap()
        };
        let before = version();
        let origin = crate::Origin {
            repo_url: "https://repo.example/".into(),
            endpoint_url: "https://repo.example/".into(),
            endpoint_id: "repo".into(),
            checksum_verified: true,
            served: true,
        };
        let pin = Digest::Sha256(BlobId::from_bytes(b"other"));
        let expect = Expect {
            sidecar: None,
            pin: None,
        };
        let errors = [
            store
                .add_artifact(&coord("c", None), &id)
                .await
                .unwrap_err(),
            (store
                .record_origins(vec![(coord("c", None), id.clone(), origin.clone())])
                .await)
                .unwrap_err(),
            (store
                .record_served(vec![(coord("c", None), id.clone(), origin.route())])
                .await)
                .unwrap_err(),
            store.lookup_artifact(&coord("b", None)).await.unwrap_err(),
            store.check_pin(&id, &pin).unwrap_err(),
            match put(&store, b"more", expect, Some(&coord("c", None))).await {
                Err(PutError::Store(err)) => err,
                other => panic!("{:?}", other.map(|verified| verified.blob)),
            },
        ];
        for err in errors {
            assert!(
                matches!(err, StoreError::NewerDatabase { found, .. } if found == super::INDEX.generation + 1),
                "{err}"
            );
        }
        assert_eq!(version(), before);
    }

    /// A query waiting for the store lock holds no connection, so the
    /// queries that need no lock run meanwhile.
    #[test]
    fn a_wait_for_the_store_lock_holds_no_connection() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let lookup = |conn: &mut rusqlite::Connection| {
            crate::index::lookup_artifact(conn, &coord("a", None))
        };
        let lock = StoreLock::acquire(dir.path()).unwrap();
        let waiting: Vec<_> = (0..super::POOL_SIZE)
            .map(|_| {
                let pool = Arc::clone(&store.pool);
                std::thread::spawn(move || pool.run_locked(lookup))
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        let started = std::time::Instant::now();
        assert_eq!(store.pool.run(lookup).unwrap(), None);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(lock);
        for thread in waiting {
            assert_eq!(thread.join().unwrap().unwrap(), None);
        }
    }

    /// A blob that cannot be published keeps the cause's kind, so a full
    /// volume or a permission problem is reported as such.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_publish_keeps_the_error_kind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let parent = store.get_path(&BlobId::from_bytes(b"bytes"));
        let parent = parent.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root writes anyway.
        let writable = std::fs::write(parent.join("probe"), b"").is_ok();
        let result = store.put_bytes(b"bytes").await;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        if writable {
            return;
        }
        match result {
            Err(StoreError::IoError(err)) => {
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn open_sweeps_stale_temp_files() {
        let dir = tempdir().unwrap();

        let root = dir.path().join("store");
        let stale = root.join(TMP_DIR).join("nested").join("stale.tmp");
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, b"x").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(48 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let fresh = root.join(TMP_DIR).join("fresh.tmp");
        std::fs::write(&fresh, b"x").unwrap();
        let ahead = root.join(TMP_DIR).join("ahead.tmp");
        std::fs::write(&ahead, b"x").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&ahead)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + Duration::from_secs(72 * 3600))
            .unwrap();
        Store::open(&root).unwrap();
        assert!(!stale.exists() && !stale.parent().unwrap().exists());
        assert!(!ahead.exists(), "a file dated ahead is swept");
        assert!(fresh.exists());
    }

    /// The partial download a killed writer left goes at the next open,
    /// however new, while a file a live download holds stays, however old,
    /// and is published.
    #[tokio::test]
    async fn open_removes_a_dead_writers_temp_file_and_keeps_a_live_ones() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("store");
        let aged = |path: &std::path::Path, ago: Duration| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(std::time::SystemTime::now() - ago)
                .unwrap();
        };
        let store = Store::open(&root).unwrap();
        let chunks = [Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"lib"))];
        let live = store
            .stage_stream(futures_util::stream::iter(chunks), false)
            .await
            .unwrap();
        aged(&live.temp.path, Duration::from_secs(48 * 3600));
        // Its writer, gone, no longer holds it.
        let dead = (super::TempBlob::new_in(&root.join(TMP_DIR)).unwrap().path)
            .keep()
            .unwrap();
        aged(&dead, Duration::from_secs(60));
        Store::open(&root).unwrap();
        assert!(!dead.exists(), "a dead writer's file stays");
        assert!(live.temp.path.exists(), "a live writer's file is gone");
        let id = live.blob().clone();
        store
            .publish_staged::<std::io::Error>(live, crate::Expect::default(), None)
            .await
            .unwrap();
        assert_eq!(std::fs::read(store.get_path(&id)).unwrap(), b"lib");
    }

    /// A link in place of `tmp/` is not swept: it could lead the sweep to
    /// files outside the store.
    #[cfg(unix)]
    #[test]
    fn open_does_not_sweep_through_a_linked_temp_dir() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let old_file = outside.join("old.txt");
        std::fs::write(&old_file, b"x").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(48 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&old_file)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let root = dir.path().join("store");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(TMP_DIR)).unwrap();
        Store::open(&root).unwrap();
        assert!(old_file.exists());
    }

    async fn put(
        store: &Store,
        body: &'static [u8],
        expect: Expect<'_>,
        key: Option<&ArtifactCoord>,
    ) -> Result<crate::Verified, PutError<std::io::Error>> {
        let chunks = vec![Ok(Bytes::from_static(body))];
        store
            .put_stream_verified(stream::iter(chunks), expect, key)
            .await
    }

    #[tokio::test]
    async fn verified_put_indexes_only_matching_bytes() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let body = b"served bytes";
        let sha1 = Digest::Sha1(Sha1::from_bytes(body));
        let sha256 = Digest::Sha256(BlobId::from_bytes(body));
        let locked = BlobId::from_bytes(b"locked bytes");
        let other = Digest::Sha256(locked.clone());

        let bad = coord("bad", None);
        for (sidecar, pin, failed) in [
            (&other, None, Expectation::Sidecar),
            (&sha1, Some(&locked), Expectation::Pin),
        ] {
            let expect = Expect {
                sidecar: Some(sidecar),
                pin,
            };
            match put(&store, body, expect, Some(&bad)).await {
                Err(PutError::Mismatch {
                    against,
                    expected,
                    actual,
                }) => {
                    assert_eq!((against, &expected, &actual), (failed, &other, &sha256));
                }
                other => panic!("expected a mismatch, got {other:?}"),
            }
        }
        // A failed check leaves no blob, row or temporary file behind.
        assert!(!store.get_path(&BlobId::from_bytes(body)).exists());
        assert_eq!(store.lookup_artifact(&bad).await.unwrap(), None);
        assert_eq!(
            std::fs::read_dir(dir.path().join(TMP_DIR)).unwrap().count(),
            0
        );

        let good = coord("good", None);
        let expect = Expect {
            sidecar: Some(&sha1),
            pin: Some(sha256.as_sha256().unwrap()),
        };
        let verified = put(&store, body, expect, Some(&good)).await.unwrap();
        assert_eq!(verified.size, body.len() as u64);
        assert_eq!(
            store.lookup_artifact(&good).await.unwrap(),
            Some(verified.blob)
        );
    }

    #[tokio::test]
    async fn index_writes_sync_found_blobs_and_refuse_missing_ones() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        // A blob another process published and did not sync.
        let found = BlobId::from_bytes(b"published elsewhere");
        let path = store.get_path(&found);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"published elsewhere").unwrap();
        let durability = &root_shared(&store.root).durability;
        let before = durability.registered();

        let (key, other) = (coord("demo", None), coord("other", None));
        let first = store.put_bytes(b"first").await.unwrap();
        store
            .add_artifacts(vec![
                (key.clone(), first.clone()),
                (other.clone(), found.clone()),
                (key.clone(), found.clone()),
            ])
            .await
            .unwrap();
        assert!(durability.registered() > before);
        assert!(durability.synced() >= durability.registered());
        assert!(store.is_indexed(&key, &found).await.unwrap());
        assert!(!store.is_indexed(&key, &first).await.unwrap());

        let missing = BlobId::from_bytes(b"never stored");
        let err = store.add_artifact(&other, &missing).await.unwrap_err();
        assert!(matches!(err, StoreError::IntegrityError(_)), "{err:?}");
        assert!(store.is_indexed(&other, &found).await.unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(!store.is_indexed(&other, &found).await.unwrap());
        assert_eq!(store.lookup_artifact_locked(&other).await.unwrap(), None);
    }

    #[tokio::test]
    async fn lookup_scrubs_an_unparseable_blob_id_row() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = coord("corrupt", None);
        let rows = || -> i64 {
            let conn = store.pool.conn();
            conn.query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))
                .unwrap()
        };
        let id = store.put_bytes(b"replacement").await.unwrap();
        for locked in [false, true] {
            store.pool.conn().execute(
                "INSERT OR REPLACE INTO artifacts VALUES ('com.example', 'corrupt', '1.0.0', 'jar', '', 'not-a-blob-id')",
                [],
            )
            .unwrap();
            let found = if locked {
                store.lookup_artifact_locked(&key).await
            } else {
                store.lookup_artifact(&key).await
            };
            assert_eq!(found.unwrap(), None);
            assert_eq!(rows(), 0);
        }
        store.add_artifact(&key, &id).await.unwrap();
        assert_eq!(store.lookup_artifact(&key).await.unwrap(), Some(id));
    }

    #[test]
    fn concurrent_opens_and_writers_of_one_blob_agree() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("store");
        let barrier = Arc::new(Barrier::new(2));
        let payload = b"concurrent-artifact-content";
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let (root, barrier) = (root.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let store = Store::open(&root).unwrap();
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    rt.block_on(store.put_bytes(payload)).unwrap()
                })
            })
            .collect();
        for writer in writers {
            assert_eq!(writer.join().unwrap(), BlobId::from_bytes(payload));
        }
        let store = Store::open(&root).unwrap();
        let path = store.get_path(&BlobId::from_bytes(payload));
        assert_eq!(std::fs::read(path).unwrap(), payload);
    }

    /// A file system with neither an exclusive rename nor hard links, as
    /// exFAT on macOS answers both. The store lock is held meanwhile.
    #[cfg(unix)]
    fn no_exclusive_rename(
        temp: tempfile::TempPath,
        target: &std::path::Path,
    ) -> Result<(), tempfile::PathPersistError> {
        let root = target.ancestors().nth(4).unwrap();
        let lock = super::open_lock_file(&root.join(LOCK_FILE)).unwrap();
        let held = matches!(lock.try_lock(), Err(std::fs::TryLockError::WouldBlock));
        assert!(held, "the store lock is not held");
        let lacks = std::io::Error::from(rustix::io::Errno::NOTSUP);
        let error = std::io::Error::new(std::io::ErrorKind::Unsupported, lacks);
        Err(tempfile::PathPersistError { error, path: temp })
    }

    /// The exclusive rename moves the file to a free name and refuses a
    /// taken one, keeping the staged file for the caller.
    #[cfg(unix)]
    #[test]
    fn an_exclusive_rename_refuses_a_taken_name() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let target = root.join("target");
        super::exclusive_rename(staged(root, b"first").path, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        let err = super::exclusive_rename(staged(root, b"second").path, &target).unwrap_err();
        assert_eq!(err.error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&err.path).unwrap(), b"second");
        drop(err);
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        assert_eq!(std::fs::read_dir(root.join(TMP_DIR)).unwrap().count(), 0);
    }

    /// A refusal of the exclusive rename, such as `EPERM` from an immutable
    /// directory, fails the publish, whether or not the blob is there.
    #[cfg(unix)]
    #[test]
    fn a_refused_exclusive_rename_is_no_missing_one() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let id = BlobId::from_bytes(b"lib");
        let refused = |temp: tempfile::TempPath, _: &std::path::Path| {
            let error = rustix::io::Errno::PERM.into();
            Err(tempfile::PathPersistError { error, path: temp })
        };
        let publish = || super::publish_blob_with(root, staged(root, b"lib"), &id, refused);
        assert!(publish().is_err());
        let path = root.join(super::paths::blob_path(&id));
        assert!(!path.exists());
        super::publish_blob(root, staged(root, b"lib"), &id).unwrap();
        assert!(publish().is_err());
        assert_eq!(std::fs::read_dir(root.join(TMP_DIR)).unwrap().count(), 0);
    }

    #[cfg(unix)]
    fn staged(root: &std::path::Path, bytes: &[u8]) -> super::TempBlob {
        use std::io::Write;
        std::fs::create_dir_all(root.join(TMP_DIR)).unwrap();
        let mut temp = super::TempBlob::new_in(&root.join(TMP_DIR)).unwrap();
        temp.held.write_all(bytes).unwrap();
        temp
    }

    /// Without an exclusive rename the store publishes a blob by the store
    /// lock: a new one is published, an intact one kept with its inode, a
    /// corrupt one replaced, and of two writers at once one publishes.
    #[cfg(unix)]
    #[test]
    fn a_blob_is_published_where_the_file_system_has_no_exclusive_rename() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempdir().unwrap();
        let root = dir.path();
        let id = BlobId::from_bytes(b"lib");
        let path = root.join(super::paths::blob_path(&id));
        let publish = |bytes: &[u8]| {
            super::publish_blob_with(root, staged(root, bytes), &id, no_exclusive_rename)
                .unwrap()
                .1
        };
        assert!(publish(b"lib"));
        assert_eq!(std::fs::read(&path).unwrap(), b"lib");
        let inode = std::fs::metadata(&path).unwrap().ino();
        assert!(!publish(b"lib"));
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);

        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"torn").unwrap();
        assert!(publish(b"lib"));
        assert_eq!(std::fs::read(&path).unwrap(), b"lib");
        assert_eq!(std::fs::read_dir(root.join(TMP_DIR)).unwrap().count(), 0);

        let other = BlobId::from_bytes(b"other");
        let barrier = Arc::new(Barrier::new(2));
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let (root, barrier, other) = (root.to_path_buf(), barrier.clone(), other.clone());
                std::thread::spawn(move || {
                    let temp = staged(&root, b"other");
                    barrier.wait();
                    super::publish_blob_with(&root, temp, &other, no_exclusive_rename)
                        .unwrap()
                        .1
                })
            })
            .collect();
        let created: Vec<bool> = writers.into_iter().map(|w| w.join().unwrap()).collect();
        assert_eq!(created.iter().filter(|created| **created).count(), 1);
        let path = root.join(super::paths::blob_path(&other));
        assert_eq!(std::fs::read(path).unwrap(), b"other");
        assert_eq!(std::fs::read_dir(root.join(TMP_DIR)).unwrap().count(), 0);
    }

    /// An exclusive rename the file system refuses for another reason fails
    /// the publish with that reason.
    #[cfg(unix)]
    #[test]
    fn a_failed_publish_says_why() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let id = BlobId::from_bytes(b"lib");
        let refused = |temp: tempfile::TempPath, _: &std::path::Path| {
            let error = std::io::Error::from_raw_os_error(rustix::io::Errno::IO.raw_os_error());
            Err(tempfile::PathPersistError { error, path: temp })
        };
        let err = super::publish_blob_with(root, staged(root, b"lib"), &id, refused).unwrap_err();
        let path = root.join(super::paths::blob_path(&id));
        let expected = format!("failed to persist blob to {}: ", path.display());
        let err = err.to_string();
        assert!(
            err.contains(&expected) && err.ends_with("(os error 5)"),
            "{err}"
        );
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(root.join(TMP_DIR)).unwrap().count(), 0);
    }

    fn count(store: &Store, sql: &str) -> i64 {
        (store.pool.conn())
            .query_row(sql, [], |row| row.get::<_, i64>(0))
            .unwrap()
    }

    /// A use adds its pin set once; a use of the same set again moves only
    /// its time, and another set is a use of its own.
    #[tokio::test]
    async fn a_use_records_its_pin_set_once() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let project = dir.path().join("project");
        let (a, b) = (BlobId::from_bytes(b"a"), BlobId::from_bytes(b"b"));
        let both: std::collections::BTreeSet<_> = [a.clone(), b].into();
        for blobs in [both.clone(), both, [a].into()] {
            (store.record_use(&project, "raeva.lock", blobs))
                .await
                .unwrap();
        }
        assert_eq!(count(&store, "SELECT count(*) FROM pin_sets"), 3);
        assert_eq!(
            count(&store, "SELECT count(DISTINCT pin_set) FROM pin_sets"),
            2
        );
        assert_eq!(count(&store, "SELECT count(*) FROM lock_uses"), 2);
        (store.pool.conn())
            .execute("UPDATE lock_uses SET used_at = 1", [])
            .unwrap();
        let again = || [BlobId::from_bytes(b"a")].into();
        (store.record_use(&project, "raeva.lock", again()))
            .await
            .unwrap();
        let used = "SELECT max(used_at) FROM lock_uses";
        assert!(count(&store, used) > 1);
        // A use within the hour stands for the next.
        let earlier = count(&store, used) - super::index::USE_GRANULARITY + 60;
        (store.pool.conn())
            .execute("UPDATE lock_uses SET used_at = ?1", [earlier])
            .unwrap();
        (store.record_use(&project, "raeva.lock", again()))
            .await
            .unwrap();
        assert_eq!(count(&store, used), earlier);
    }

    /// A project directory whose name is not UTF-8 is kept as its bytes.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_project_directory_is_kept_exactly() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let name = std::ffi::OsStr::from_bytes(b"caf\xe9");
        let project = dir.path().join(name);
        (store.record_use(&project, "raeva.lock", Default::default()))
            .await
            .unwrap();
        let kept: Vec<u8> = (store.pool.conn())
            .query_row("SELECT project_dir FROM lock_uses", [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, project.as_os_str().as_bytes());
    }

    /// The registry starts with the first use recorded in the index, as
    /// in a new one, and stays.
    #[tokio::test]
    async fn the_registry_starts_with_the_first_use() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let started = "SELECT started_at FROM gc_registry";
        assert_eq!(count(&store, "SELECT count(*) FROM gc_registry"), 0);
        let project = dir.path().join("project");
        let used = || store.record_use(&project, "raeva.lock", Default::default());
        used().await.unwrap();
        let now = (std::time::SystemTime::now())
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((count(&store, started) - now).abs() < 60);
        (store.pool.conn())
            .execute("UPDATE gc_registry SET started_at = 7", [])
            .unwrap();
        used().await.unwrap();
        assert_eq!(count(&store, started), 7);
        assert_eq!(count(&store, "SELECT count(*) FROM gc_registry"), 1);
    }

    /// A GC's exclusive lock waits for every open store and for a blocking
    /// task one started, after the store is dropped.
    ///
    /// Windows: `LockFileEx` locks per handle, and a closed handle's lock
    /// may be released only after `CloseHandle` returns.
    #[tokio::test]
    async fn an_open_store_and_its_tasks_hold_off_a_gc() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let gc = || rv_fs::open_lock_file(&dir.path().join(super::GC_LOCK_FILE)).unwrap();
        assert!(gc().try_lock().is_err());
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        let (done, finished) = std::sync::mpsc::channel::<()>();
        let task = super::blocking(&store.hold, move || {
            started.send(()).unwrap();
            let _ = wait.recv();
            done.send(()).unwrap();
            Ok(())
        });
        // The caller gives up while the task runs.
        assert!(futures_util::FutureExt::now_or_never(task).is_none());
        running.recv().unwrap();
        drop(store);
        assert!(gc().try_lock().is_err());
        finish.send(()).unwrap();
        finished.recv().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        rv_fs::lock_exclusive_until(&mut gc(), deadline).unwrap();
    }

    /// A store opened while a GC holds `gc.lock` says so and waits for it.
    #[test]
    fn opening_a_store_waits_for_a_gc() {
        static NOTICED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        super::on_gc_wait(|_| NOTICED.store(true, Ordering::SeqCst));
        let dir = tempdir().unwrap();
        drop(Store::open(dir.path()).unwrap());
        let gc = rv_fs::open_lock_file(&dir.path().join(super::GC_LOCK_FILE)).unwrap();
        gc.lock().unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            gc.unlock().unwrap();
        });
        Store::open(dir.path()).unwrap();
        assert!(NOTICED.load(Ordering::SeqCst));
        release.join().unwrap();
    }
}
