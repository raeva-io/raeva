//! What `raeva store gc` removes: each blob that no project's lock, recent
//! lock use, recent write or other hard link keeps, with its index rows.
//!
//! [`Gc::open`] holds the store's `gc.lock` exclusive from before it reads
//! anything until it is dropped, so no other raeva reads or writes the store
//! meanwhile. A removal (1) records the blobs it removes in `gc_intents`,
//! (2) moves each file into `gc-trash/`, keeping a blob whose file does not
//! move, (3) deletes the moved blobs' rows, by blob id, with their intents,
//! and (4) deletes the files in the trash. Each of those commits is synced.
//! The next [`Gc::open`] finishes a removal a crash cut short: a blob whose
//! file is still in `blobs/` keeps its rows, the rest lose theirs, and the
//! trash is emptied.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rv_maven_types::{ArtifactCoord, BlobId};

use crate::error::{DbResultExt, IoResultExt, Result, StoreError};
use crate::store::{INDEX, INDEX_DB, Store, StoreHold};
use crate::{index, paths, sqlite};

/// Where a removal moves files before it deletes them.
pub(crate) const TRASH_DIR: &str = "gc-trash";
/// The least time from the start of the record of lock uses to the first
/// removal, so each project in use has recorded a use by then.
pub const FIRST_RUN_DELAY: Duration = Duration::from_secs(30 * 86_400);
/// The tables that name blobs by id, whose rows go with a removed blob.
const BLOB_TABLES: [&str; 4] = [
    "artifacts",
    "artifact_origins_v4",
    "served_files_v2",
    "checked_blobs",
];
/// The tables that map a coordinate to a blob.
const COORD_TABLES: [&str; 3] = ["artifacts", "artifact_origins_v4", "served_files_v2"];

/// A project whose lock use the store recorded: the lock `lock_name` in
/// `dir`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Project {
    /// The project directory, as the use recorded it.
    pub dir: PathBuf,
    /// The lock's file name, a bare name.
    pub lock_name: String,
    dir_bytes: Vec<u8>,
}

impl Project {
    /// The lock file.
    pub fn lock_path(&self) -> PathBuf {
        self.dir.join(&self.lock_name)
    }
}

/// What a project that is still there keeps.
#[derive(Debug, Clone)]
pub enum Root {
    /// The lock as it reads now: the stored file of each pin.
    Pins(BTreeSet<BlobId>),
    /// The lock cannot be read: the files of its newest recorded use stand
    /// for it.
    Recorded,
}

/// A number of files and their summed lengths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    /// Files.
    pub files: u64,
    /// Bytes, each file's length once.
    pub bytes: u64,
}

impl Count {
    fn add(&mut self, len: u64) {
        self.files += 1;
        self.bytes += len;
    }
}

/// A blob nothing keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unused {
    /// The blob.
    pub blob: BlobId,
    /// Its file's length.
    pub len: u64,
    /// The coordinates the index maps to it, none for a file no row names.
    pub coords: BTreeSet<ArtifactCoord>,
}

/// What a [`Gc::collect`] found and did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// When the store began recording lock uses, `None` before any use.
    pub recording_since: Option<SystemTime>,
    /// Set while the record of lock uses is younger than GC requires
    /// ([`FIRST_RUN_DELAY`], or the keep period when longer): nothing is
    /// removed, and removals can start at this time. A dry run with
    /// recorded uses still lists what a run would remove if it could.
    pub waiting_until: Option<SystemTime>,
    /// The blobs removed, or that a dry run would remove.
    pub removed: Vec<Unused>,
    /// Blobs to remove whose file could not be moved, such as one another
    /// program has open on Windows. They stay, with their rows.
    pub refused: Vec<Unused>,
    /// Files nothing else keeps that another hard link holds: removing this
    /// link would free nothing.
    pub kept_by_link: Count,
    /// What each project's lock keeps of the store's files. A file two
    /// projects keep counts for each.
    pub projects: Vec<(Project, Count)>,
    /// Files an interrupted removal left in the trash, deleted now.
    pub recovered: u64,
    /// Files left in the trash because deleting them failed, this run's
    /// and an interrupted one's, which the next run retries.
    pub left_in_trash: u64,
}

/// What a [`Gc::plan`] found: the report so far, the blobs to remove, and
/// the time no later than which a lock use counts as old.
struct Plan {
    report: Report,
    unused: Vec<Unused>,
    cutoff: i64,
}

enum Db {
    /// The store held exclusive.
    Held(Store),
    /// A dry run's: read only, without the store's set-up, holding the
    /// index's `.users` lock shared as its other users do, so no raeva
    /// replaces a damaged index under it. The connection closes first.
    ReadOnly(Connection, #[allow(dead_code)] Option<fs::File>),
    /// A dry run's store without an index, or with one of an earlier
    /// generation, which the next open recreates: nothing is recorded.
    Unrecorded,
}

/// The store at one path, opened for `raeva store gc`.
pub struct Gc {
    root: PathBuf,
    db: Db,
    recovered: u64,
    /// The trash files recovery failed to delete.
    left_at_open: u64,
    /// The index's recreations at the open: a damaged index created again
    /// since holds none of the rows the decisions read.
    recreated: u64,
    /// Whether a stored file has another hard link: [`other_links`].
    links: fn(&Path, &fs::Metadata) -> std::io::Result<bool>,
}

impl Gc {
    /// The store at `path`, held exclusive, after finishing what an
    /// interrupted removal left: other raeva commands wait for it until it
    /// is dropped. Waits until `wait` has passed for other users of the
    /// store, calling `on_wait` first when there are any. `None` when no
    /// store is there.
    ///
    /// The process must hold no other [`Store`] of `path`, whose hold this
    /// would wait for.
    pub fn open(path: &Path, wait: Duration, on_wait: impl FnOnce()) -> Result<Option<Self>> {
        if !path.is_dir() {
            return Ok(None);
        }
        let store = Store::open_held(path, |root| StoreHold::exclusive(root, wait, on_wait))?;
        refuse_linked_blobs(path)?;
        let mut gc = Self {
            root: path.to_path_buf(),
            recreated: store.pool.recreations(),
            db: Db::Held(store),
            recovered: 0,
            left_at_open: 0,
            links: other_links,
        };
        (gc.recovered, gc.left_at_open) = gc.recover()?;
        Ok(Some(gc))
    }

    /// The store at `path` for a dry run, which creates no file and writes
    /// no row, and does not wait for other raeva commands. `None` when no
    /// store is there.
    pub fn inspect(path: &Path) -> Result<Option<Self>> {
        if !path.is_dir() {
            return Ok(None);
        }
        refuse_linked_blobs(path)?;
        let index = path.join(INDEX_DB);
        // SQLite's NOFOLLOW refuses a link anywhere in the path, so it gets
        // the store directory resolved: a link to or above the store is
        // taken as the store's own open takes it, and one put in later, at
        // the index or above it, is refused.
        let resolved = match cfg!(unix) {
            true => (fs::canonicalize(path))
                .io_context(|| format!("failed to resolve {}", path.display()))?
                .join(INDEX_DB),
            false => index.clone(),
        };
        let db = match fs::symlink_metadata(&resolved) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Db::Unrecorded,
            Err(err) => {
                return Err(err).io_context(|| format!("failed to stat {}", index.display()));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(StoreError::IntegrityError(format!(
                    "{} is not a regular file",
                    index.display()
                )));
            }
            Ok(_) => {
                // Opened for writing, which it refuses, so that closing the
                // last connection removes the journal files as it does for
                // the store's own; a read-only one would leave them. One
                // this user cannot write is opened read only.
                let users = index_users(&resolved)?;
                let flags = OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let conn = (Connection::open_with_flags(
                    &resolved,
                    flags | OpenFlags::SQLITE_OPEN_READ_WRITE,
                ))
                .or_else(|_| {
                    Connection::open_with_flags(&resolved, flags | OpenFlags::SQLITE_OPEN_READ_ONLY)
                })
                .db_context(|| format!("failed to open {}", index.display()))?;
                conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")
                    .db_context(|| format!("failed to open {}", index.display()))?;
                let found: i64 = conn
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .db_context(|| {
                        format!("failed to read the generation of {}", index.display())
                    })?;
                if found > INDEX.generation {
                    return Err(StoreError::NewerDatabase {
                        path: index,
                        found,
                        supported: INDEX.generation,
                    });
                }
                match found < INDEX.generation {
                    true => Db::Unrecorded,
                    false => Db::ReadOnly(conn, users),
                }
            }
        };
        Ok(Some(Self {
            root: path.to_path_buf(),
            db,
            recovered: 0,
            left_at_open: 0,
            recreated: 0,
            links: other_links,
        }))
    }

    /// The projects whose lock uses the store recorded. A row whose lock
    /// name is not a bare file name names none.
    pub fn projects(&self) -> Result<Vec<Project>> {
        if matches!(self.db, Db::Unrecorded) {
            return Ok(Vec::new());
        }
        let rows = self.read(|conn| {
            let mut statement = conn
                .prepare("SELECT DISTINCT project_dir, lock_name FROM lock_uses")
                .db_context(|| "failed to read the recorded lock uses")?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
                })
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
                .db_context(|| "failed to read the recorded lock uses")?;
            Ok(rows)
        })?;
        let mut projects: Vec<Project> = (rows.into_iter())
            .filter(|(_, name)| Path::new(name).file_name() == Some(name.as_ref()))
            .filter_map(|(dir_bytes, lock_name)| {
                let dir = index::path_from_bytes(&dir_bytes)?;
                Some(Project {
                    dir,
                    lock_name,
                    dir_bytes,
                })
            })
            .collect();
        projects.sort();
        Ok(projects)
    }

    /// Find what nothing keeps and, unless this is a dry run, remove it and
    /// forget the lock uses older than `keep`, apart from the current one of
    /// each root. `roots` holds each project of [`Gc::projects`] that is
    /// still there. A blob stays when a root keeps it, when a lock use
    /// within `keep` recorded it, when its file was written within `keep`
    /// (a time in the future counting as now), or when its file has another
    /// hard link.
    pub fn collect(self, roots: &[(Project, Root)], keep: Duration) -> Result<Report> {
        let Plan {
            mut report,
            unused,
            cutoff,
        } = self.plan(roots, keep)?;
        if report.waiting_until.is_some() || !matches!(self.db, Db::Held(_)) {
            report.removed = unused;
            return Ok(report);
        }
        let (moved, refused) = self.move_to_trash(unused)?;
        let rooted: HashSet<(&[u8], &str)> = (roots.iter())
            .map(|(project, _)| (project.dir_bytes.as_slice(), project.lock_name.as_str()))
            .collect();
        self.forget(&refused, cutoff, &rooted)?;
        report.left_in_trash += self.delete_trashed(&moved);
        report.removed = moved;
        report.refused.extend(refused);
        Ok(report)
    }

    /// What [`Gc::collect`] would remove, and the report of what it keeps.
    fn plan(&self, roots: &[(Project, Root)], keep: Duration) -> Result<Plan> {
        let now = unix_secs(SystemTime::now());
        let mut report = Report {
            recovered: self.recovered,
            left_in_trash: self.left_at_open,
            ..Report::default()
        };
        let keep_secs = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
        let delay = i64::try_from(keep.max(FIRST_RUN_DELAY).as_secs()).unwrap_or(i64::MAX);
        let recorded = self.registry_start()?;
        report.recording_since = recorded.map(at_secs);
        let started = recorded.unwrap_or(now);
        if now < started.saturating_add(delay) {
            report.waiting_until = Some(at_secs(started.saturating_add(delay)));
            // A dry run goes on to list what a run would remove once it may,
            // where there are recorded uses to tell that by.
            if recorded.is_none() || matches!(self.db, Db::Held(_)) {
                return Ok(Plan {
                    report,
                    unused: Vec::new(),
                    cutoff: 0,
                });
            }
        }
        // A recorded use stands for later uses of its files within the
        // granularity, so the last of them may be that much later.
        let cutoff = if keep.is_zero() {
            now
        } else {
            now.saturating_sub(keep_secs)
                .saturating_sub(index::USE_GRANULARITY)
        };
        let (kept, root_sets) = self.read(|conn| {
            let mut root_sets = Vec::new();
            for (project, root) in roots {
                root_sets.push(root_blobs(conn, project, root)?);
            }
            let mut kept: HashSet<BlobId> = root_sets.iter().flatten().cloned().collect();
            if !keep.is_zero() {
                kept.extend(used_since(conn, cutoff)?);
            }
            Ok((kept, root_sets))
        })?;

        let blobs = walk_blobs(&self.root)?;
        let lens: HashMap<&BlobId, u64> = blobs.iter().map(|blob| (&blob.id, blob.len)).collect();
        for ((project, _), set) in roots.iter().zip(&root_sets) {
            let mut count = Count::default();
            for len in set.iter().filter_map(|blob| lens.get(blob)) {
                count.add(*len);
            }
            report.projects.push((project.clone(), count));
        }
        let young_after = now.saturating_sub(keep_secs);
        let mut unused = Vec::new();
        for blob in &blobs {
            if kept.contains(&blob.id) || (!keep.is_zero() && blob.written.min(now) > young_after) {
                continue;
            }
            let file = Unused {
                blob: blob.id.clone(),
                len: blob.len,
                coords: BTreeSet::new(),
            };
            match (self.links)(&blob.path, &blob.meta) {
                Ok(false) => unused.push(file),
                Ok(true) => report.kept_by_link.add(blob.len),
                // On Windows a file another program opened without sharing
                // it cannot be opened to count its links; it stays.
                Err(err) => {
                    tracing::debug!(path = %blob.path.display(), error = %err, "GC kept a file whose links it cannot count");
                    report.refused.push(file);
                }
            }
        }
        let ids: HashSet<&BlobId> = (unused.iter().chain(&report.refused))
            .map(|unused| &unused.blob)
            .collect();
        let mut coords = self.read(|conn| coords_of(conn, &ids))?;
        self.index_unchanged()?;
        for unused in unused.iter_mut().chain(&mut report.refused) {
            unused.coords = coords.remove(&unused.blob).unwrap_or_default();
        }
        unused.sort_by(|a, b| (&a.coords, &a.blob).cmp(&(&b.coords, &b.blob)));
        Ok(Plan {
            report,
            unused,
            cutoff,
        })
    }

    /// When the record of lock uses started, `None` before any use. A
    /// time before 1970 or after 9999, which no date shows, is a damaged
    /// index.
    fn registry_start(&self) -> Result<Option<i64>> {
        /// 9999-12-31T23:59:59Z.
        const LAST_DATE: i64 = 253_402_300_799;
        if matches!(self.db, Db::Unrecorded) {
            return Ok(None);
        }
        let started = self.read(|conn| {
            conn.query_row("SELECT min(started_at) FROM gc_registry", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .db_context(|| "failed to read when the record of lock uses started")
        })?;
        match started {
            Some(secs) if !(0..=LAST_DATE).contains(&secs) => {
                Err(StoreError::IntegrityError(format!(
                    "{} is damaged: it says its record of lock uses started {secs} seconds \
                     after 1970, which is no date",
                    self.root.join(INDEX_DB).display()
                )))
            }
            started => Ok(started),
        }
    }

    /// Refuse to go on once the index was created again since the open.
    fn index_unchanged(&self) -> Result<()> {
        let recreations = match &self.db {
            Db::Held(store) => store.pool.recreations(),
            Db::ReadOnly(..) | Db::Unrecorded => 0,
        };
        if recreations == self.recreated {
            return Ok(());
        }
        Err(StoreError::IntegrityError(
            "the store index was damaged and created again while GC ran, so GC stopped; \
             run it again"
                .to_string(),
        ))
    }

    fn read<T>(&self, mut op: impl FnMut(&Connection) -> Result<T>) -> Result<T> {
        match &self.db {
            Db::Held(store) => store.pool.run(|conn| op(conn)),
            Db::ReadOnly(conn, _) => op(conn),
            Db::Unrecorded => Err(StoreError::IntegrityError(
                "the store has no record of lock uses".to_string(),
            )),
        }
    }

    /// `op` in a write transaction whose commit is synced before it
    /// returns, so a step after it can rely on it across a power loss.
    fn write_synced<T>(&self, mut op: impl FnMut(&Connection) -> Result<T>) -> Result<T> {
        let Db::Held(store) = &self.db else {
            unreachable!("only a held store is written");
        };
        let path = self.root.join(INDEX_DB);
        store.pool.run(|conn| {
            // A write that found the index damaged runs again on the one
            // created anew, which holds none of the rows GC decided on.
            self.index_unchanged()?;
            conn.pragma_update(None, "synchronous", "FULL")
                .db_context(|| format!("failed to set up a write to {}", path.display()))?;
            let tx = sqlite::write_transaction(conn, &path, INDEX.generation)?;
            let value = op(&tx)?;
            tx.commit()
                .db_context(|| format!("failed to commit a write to {}", path.display()))?;
            Ok(value)
        })
    }

    /// The trash directory, created if absent; anything there but a
    /// directory is refused.
    fn trash(&self, create: bool) -> Result<Option<PathBuf>> {
        let trash = self.root.join(TRASH_DIR);
        if create {
            match fs::create_dir(&trash) {
                Err(err) if err.kind() != std::io::ErrorKind::AlreadyExists => {
                    return Err(err).io_context(|| format!("failed to create {}", trash.display()));
                }
                _ => {}
            }
        }
        match fs::symlink_metadata(&trash) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).io_context(|| format!("failed to stat {}", trash.display())),
            Ok(meta) if meta.is_dir() => Ok(Some(trash)),
            Ok(_) => Err(StoreError::IntegrityError(format!(
                "{} is not a directory; remove it so GC can use the path",
                trash.display()
            ))),
        }
    }

    /// Steps 1 and 2: record the intents, then move each file into the
    /// trash. Returns the moved blobs and those whose file did not move.
    fn move_to_trash(&self, unused: Vec<Unused>) -> Result<(Vec<Unused>, Vec<Unused>)> {
        if unused.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        self.write_synced(|tx| {
            let mut insert = tx
                .prepare_cached("INSERT OR IGNORE INTO gc_intents (blob_id) VALUES (?1)")
                .db_context(|| "failed to record what GC removes")?;
            for unused in &unused {
                insert
                    .execute([unused.blob.as_str()])
                    .db_context(|| "failed to record what GC removes")?;
            }
            Ok(())
        })?;
        self.index_unchanged()?;
        let trash = self.trash(true)?.ok_or_else(|| {
            StoreError::IntegrityError(format!("{TRASH_DIR} went away as GC created it"))
        })?;
        let (mut moved, mut refused) = (Vec::new(), Vec::new());
        let mut moved_from = BTreeSet::new();
        for unused in unused {
            let from = self.root.join(paths::blob_path(&unused.blob));
            match fs::rename(&from, trash.join(unused.blob.as_str())) {
                Ok(()) => {
                    moved_from.extend(from.parent().map(Path::to_path_buf));
                    moved.push(unused);
                }
                Err(err) => {
                    tracing::debug!(path = %from.display(), error = %err, "GC could not move a blob");
                    refused.push(unused);
                }
            }
        }
        // The rows go only once the moves are on disk: a move a power loss
        // undid would leave a blob without them.
        moved_from.insert(trash);
        for dir in &moved_from {
            sync_dir(dir)?;
        }
        Ok((moved, refused))
    }

    /// Step 3: drop the intents of `refused`, delete the rows of the blobs
    /// left in `gc_intents` with them, and forget the lock uses not after
    /// `cutoff`, apart from the current one of each project in `rooted`,
    /// with the pin sets no use names any more.
    fn forget(
        &self,
        refused: &[Unused],
        cutoff: i64,
        rooted: &HashSet<(&[u8], &str)>,
    ) -> Result<()> {
        self.write_synced(|tx| {
            let mut drop = tx
                .prepare_cached("DELETE FROM gc_intents WHERE blob_id = ?1")
                .db_context(|| "failed to drop a GC intent")?;
            for unused in refused {
                drop.execute([unused.blob.as_str()])
                    .db_context(|| "failed to drop a GC intent")?;
            }
            delete_intended_rows(tx)?;
            let old = old_uses(tx, cutoff)?;
            let mut forget = tx
                .prepare_cached(
                    "DELETE FROM lock_uses WHERE project_dir = ?1 AND lock_name = ?2 AND pin_set = ?3",
                )
                .db_context(|| "failed to forget old lock uses")?;
            for (dir, name, pin_set, current) in &old {
                if !(*current && rooted.contains(&(dir.as_slice(), name.as_str()))) {
                    forget
                        .execute(params![dir, name, pin_set])
                        .db_context(|| "failed to forget old lock uses")?;
                }
            }
            tx.execute_batch(
                "DELETE FROM lock_current WHERE NOT EXISTS (SELECT 1 FROM lock_uses AS uses
                     WHERE uses.project_dir = lock_current.project_dir
                         AND uses.lock_name = lock_current.lock_name
                         AND uses.pin_set = lock_current.pin_set);
                 DELETE FROM pin_sets WHERE pin_set NOT IN (SELECT pin_set FROM lock_uses);",
            )
            .db_context(|| "failed to forget unused pin sets")?;
            Ok(())
        })
    }

    /// Step 4: delete the moved files. Returns how many stayed.
    fn delete_trashed(&self, moved: &[Unused]) -> u64 {
        let trash = self.root.join(TRASH_DIR);
        let left = moved.iter().filter(|unused| {
            let path = trash.join(unused.blob.as_str());
            fs::remove_file(&path)
                .inspect_err(|err| {
                    tracing::debug!(path = %path.display(), error = %err, "GC left a file in its trash");
                })
                .is_err()
        });
        u64::try_from(left.count()).unwrap_or(u64::MAX)
    }

    /// Finish an interrupted removal: an intent whose file is in `blobs/`,
    /// still or again, is dropped; the other intents' rows are deleted; the
    /// trash is emptied. Returns how many files left the trash and how many
    /// stayed.
    fn recover(&self) -> Result<(u64, u64)> {
        let intents = self.read(|conn| {
            let mut statement = conn
                .prepare("SELECT blob_id FROM gc_intents")
                .db_context(|| "failed to read what an earlier GC removed")?;
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
                .db_context(|| "failed to read what an earlier GC removed")
        })?;
        if !intents.is_empty() {
            let mut stored = HashSet::new();
            for intent in &intents {
                let Ok(id) = BlobId::from_str(intent) else {
                    continue;
                };
                let path = self.root.join(paths::blob_path(&id));
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() => {
                        stored.insert(intent);
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    // A file that may still be there keeps its rows.
                    Err(err) => {
                        return Err(err)
                            .io_context(|| format!("failed to stat {}", path.display()));
                    }
                }
            }
            // As in a removal, the rows of a moved file go only once its
            // move is on disk.
            let mut moved_from = BTreeSet::from([self.root.join(TRASH_DIR)]);
            for intent in intents.iter().filter(|intent| !stored.contains(intent)) {
                if let Ok(id) = BlobId::from_str(intent) {
                    let path = self.root.join(paths::blob_path(&id));
                    moved_from.extend(path.parent().map(Path::to_path_buf));
                }
            }
            for dir in moved_from.iter().filter(|dir| dir.is_dir()) {
                sync_dir(dir)?;
            }
            self.write_synced(|tx| {
                for intent in &stored {
                    tx.execute("DELETE FROM gc_intents WHERE blob_id = ?1", [intent])
                        .db_context(|| "failed to drop a GC intent")?;
                }
                delete_intended_rows(tx)
            })?;
        }
        let Some(trash) = self.trash(false)? else {
            return Ok((0, 0));
        };
        let entries =
            fs::read_dir(&trash).io_context(|| format!("failed to read {}", trash.display()))?;
        let (mut removed, mut left) = (0, 0);
        for entry in entries.flatten() {
            // A file or link GC named, not a directory, which may lead
            // elsewhere.
            let named =
                (entry.file_name().to_str()).is_some_and(|name| BlobId::from_str(name).is_ok());
            if !named || entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            match fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(err) => {
                    tracing::debug!(path = %entry.path().display(), error = %err, "GC left a file in its trash");
                    left += 1;
                }
            }
        }
        Ok((removed, left))
    }
}

/// Delete the rows of each blob in `gc_intents`, then the intents. Rows
/// are matched by blob id only: another blob's row for the same
/// coordinate stays.
fn delete_intended_rows(tx: &Connection) -> Result<()> {
    for table in BLOB_TABLES {
        tx.execute(
            &format!("DELETE FROM {table} WHERE blob_id IN (SELECT blob_id FROM gc_intents)"),
            [],
        )
        .db_context(|| format!("failed to delete the rows of removed blobs from {table}"))?;
    }
    tx.execute("DELETE FROM gc_intents", [])
        .db_context(|| "failed to clear the GC intents")?;
    Ok(())
}

/// A recorded lock use: project directory, lock name, pin set, and whether
/// it is the project's current one.
type LockUse = (Vec<u8>, String, String, bool);

/// Each lock use recorded no later than `cutoff`.
fn old_uses(tx: &Connection, cutoff: i64) -> Result<Vec<LockUse>> {
    let mut statement = tx
        .prepare(
            "SELECT uses.project_dir, uses.lock_name, uses.pin_set,
                 current.pin_set IS uses.pin_set
             FROM lock_uses AS uses LEFT JOIN lock_current AS current
                 USING (project_dir, lock_name)
             WHERE uses.used_at <= ?1",
        )
        .db_context(|| "failed to read the old lock uses")?;
    statement
        .query_map([cutoff], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .db_context(|| "failed to read the old lock uses")
}

/// Refuse a `blobs` that is not a directory of its own, such as a link to
/// another store's, whose files another store's roots would keep.
fn refuse_linked_blobs(root: &Path) -> Result<()> {
    let blobs = paths::blob_root(root);
    match fs::symlink_metadata(&blobs) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).io_context(|| format!("failed to stat {}", blobs.display())),
        Ok(_) => Err(StoreError::IntegrityError(format!(
            "{} is a link or not a directory, so GC cannot tell which store's projects need \
             its files",
            blobs.display()
        ))),
    }
}

/// The `.users` lock of the store index at `index`, held shared, `None`
/// where no raeva opened the index yet.
fn index_users(index: &Path) -> Result<Option<fs::File>> {
    let mut path = index.as_os_str().to_owned();
    path.push(".users");
    let path = PathBuf::from(path);
    let mut file = match rv_fs::unfollowed(fs::OpenOptions::new().read(true)).open(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) if rv_fs::is_nofollow_symlink(&err) => {
            return Err(StoreError::IntegrityError(format!(
                "{} is a symbolic link, which raeva does not follow",
                path.display()
            )));
        }
        result => result.io_context(|| format!("failed to open {}", path.display()))?,
    };
    let meta = (file.metadata()).io_context(|| format!("failed to stat {}", path.display()))?;
    if !rv_fs::opened_is_regular(&meta) {
        return Err(StoreError::IntegrityError(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let waited = Duration::from_secs(5);
    match rv_fs::lock_shared_until(&mut file, std::time::Instant::now() + waited) {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Err(StoreError::LockTimeout {
            path: index.to_path_buf(),
            waited,
            holder: crate::LockHolder::IndexRebuild,
        }),
        Err(fs::TryLockError::Error(err)) => {
            Err(err).io_context(|| format!("failed to lock {}", path.display()))
        }
    }
}

/// Sync the directory `dir`, so the renames in it are on disk.
fn sync_dir(dir: &Path) -> Result<()> {
    if cfg!(unix) {
        fs::File::open(dir)
            .and_then(|dir| dir.sync_all())
            .io_context(|| format!("failed to sync {}", dir.display()))?;
    }
    Ok(())
}

/// The blobs `root` keeps for `project`.
fn root_blobs(conn: &Connection, project: &Project, root: &Root) -> Result<HashSet<BlobId>> {
    let mut blobs = HashSet::new();
    match root {
        Root::Pins(pins) => blobs.extend(pins.iter().cloned()),
        Root::Recorded => {
            let current: Option<String> = conn
                .query_row(
                    "SELECT pin_set FROM lock_current WHERE project_dir = ?1 AND lock_name = ?2",
                    params![project.dir_bytes, project.lock_name],
                    |row| row.get(0),
                )
                .optional()
                .db_context(|| "failed to read the recorded lock uses")?;
            if let Some(pin_set) = current {
                blobs.extend(pin_set_blobs(conn, &pin_set)?);
            }
        }
    }
    Ok(blobs)
}

fn pin_set_blobs(conn: &Connection, pin_set: &str) -> Result<Vec<BlobId>> {
    let mut statement = conn
        .prepare_cached("SELECT blob_id FROM pin_sets WHERE pin_set = ?1")
        .db_context(|| "failed to read a recorded pin set")?;
    let rows = statement
        .query_map([pin_set], |row| row.get::<_, String>(0))
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .db_context(|| "failed to read a recorded pin set")?;
    Ok(rows
        .iter()
        .filter_map(|row| BlobId::from_str(row).ok())
        .collect())
}

/// The blobs of the lock uses recorded after `cutoff`.
fn used_since(conn: &Connection, cutoff: i64) -> Result<Vec<BlobId>> {
    let mut statement = conn
        .prepare(
            "SELECT DISTINCT sets.blob_id FROM pin_sets AS sets
             JOIN lock_uses AS uses ON uses.pin_set = sets.pin_set
             WHERE uses.used_at > ?1",
        )
        .db_context(|| "failed to read the recent lock uses")?;
    let rows = statement
        .query_map([cutoff], |row| row.get::<_, String>(0))
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .db_context(|| "failed to read the recent lock uses")?;
    Ok(rows
        .iter()
        .filter_map(|row| BlobId::from_str(row).ok())
        .collect())
}

/// The coordinates each of `ids` is mapped from.
fn coords_of(
    conn: &Connection,
    ids: &HashSet<&BlobId>,
) -> Result<HashMap<BlobId, BTreeSet<ArtifactCoord>>> {
    let mut coords: HashMap<BlobId, BTreeSet<ArtifactCoord>> = HashMap::new();
    if ids.is_empty() {
        return Ok(coords);
    }
    for table in COORD_TABLES {
        let mut statement = conn
            .prepare(&format!(
                "SELECT group_id, artifact_id, version, packaging, classifier, blob_id FROM {table}"
            ))
            .db_context(|| format!("failed to read {table}"))?;
        let mut rows = statement
            .query([])
            .db_context(|| format!("failed to read {table}"))?;
        while let Some(row) = rows
            .next()
            .db_context(|| format!("failed to read {table}"))?
        {
            let blob: String = row
                .get(5)
                .db_context(|| format!("failed to read {table}"))?;
            let Some(id) = BlobId::from_str(&blob).ok().filter(|id| ids.contains(id)) else {
                continue;
            };
            let part = |i| row.get::<_, String>(i);
            let (group, artifact, version, packaging, classifier) =
                (part(0), part(1), part(2), part(3), part(4));
            let read = || -> rusqlite::Result<ArtifactCoord> {
                let classifier = classifier?;
                Ok(ArtifactCoord::new(
                    &group?,
                    &artifact?,
                    &version?,
                    &packaging?,
                    Some(classifier.as_str()),
                ))
            };
            let coord = read().db_context(|| format!("failed to read {table}"))?;
            coords.entry(id).or_default().insert(coord);
        }
    }
    Ok(coords)
}

struct StoredFile {
    id: BlobId,
    path: PathBuf,
    meta: fs::Metadata,
    len: u64,
    written: i64,
}

/// Each blob file of the store at `root`, at the path its id gives. The
/// walk enters only directories that are not links, two hex digits each,
/// and takes only regular files; anything else is left alone.
fn walk_blobs(root: &Path) -> Result<Vec<StoredFile>> {
    let mut found = Vec::new();
    for first in shard_dirs(&paths::blob_root(root))? {
        for second in shard_dirs(&first)? {
            let entries = fs::read_dir(&second)
                .io_context(|| format!("failed to read {}", second.display()))?;
            for entry in entries {
                let entry = entry.io_context(|| format!("failed to read {}", second.display()))?;
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                let name = entry.file_name();
                let Some(id) = name.to_str().and_then(|name| BlobId::from_str(name).ok()) else {
                    continue;
                };
                let path = entry.path();
                if path != root.join(paths::blob_path(&id)) {
                    continue;
                }
                let meta = entry
                    .metadata()
                    .io_context(|| format!("failed to stat {}", path.display()))?;
                let written = meta.modified().map_or(i64::MAX, unix_secs);
                found.push(StoredFile {
                    id,
                    len: meta.len(),
                    written,
                    path,
                    meta,
                });
            }
        }
    }
    Ok(found)
}

/// The directories in `dir` named by two lowercase hex digits, links left
/// out. A missing `dir` has none.
fn shard_dirs(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result.io_context(|| format!("failed to read {}", dir.display()))?,
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.io_context(|| format!("failed to read {}", dir.display()))?;
        let name = entry.file_name();
        let shard = name.to_str().is_some_and(|name| {
            name.len() == 2
                && name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if shard && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

/// Whether the file has a hard link besides `path`.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn other_links(_path: &Path, meta: &fs::Metadata) -> std::io::Result<bool> {
    Ok(std::os::unix::fs::MetadataExt::nlink(meta) > 1)
}

/// Whether the file has a hard link besides `path`. Its count is read from
/// a handle, which a file another program opened without sharing refuses.
#[cfg(windows)]
#[allow(unsafe_code)]
fn other_links(path: &Path, _meta: &fs::Metadata) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };
    let Some(file) = crate::store::open_unfollowed_regular(path)? else {
        return Err(std::io::Error::other("not a regular file"));
    };
    let mut info = FILE_STANDARD_INFO::default();
    let size = u32::try_from(size_of::<FILE_STANDARD_INFO>()).map_err(std::io::Error::other)?;
    // SAFETY: the handle stays open for the call and `info` is a writable
    // FILE_STANDARD_INFO of `size` bytes, the struct this class fills in.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&raw mut info).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.NumberOfLinks > 1)
}

fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| {
        i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
    })
}

fn at_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;
    use std::time::{Duration, Instant, SystemTime};

    use rv_maven_types::{ArtifactCoord, BlobId};
    use tempfile::tempdir;

    use super::{Count, Gc, INDEX_DB, Project, Root, TRASH_DIR};
    use crate::{Origin, Store, index};

    const DAY: u64 = 86_400;
    const WEEK: Duration = Duration::from_secs(7 * DAY);
    // A subprocess started by a parallel test can briefly inherit
    // the last store handle between fork and exec.
    const AFTER_CLOSE: Duration = Duration::from_secs(5);

    fn coord(name: &str) -> ArtifactCoord {
        ArtifactCoord::new("org.test", name, "1", "jar", None)
    }

    /// Set the file's modification time `secs` from now, back for a
    /// negative one.
    fn set_written(path: &Path, secs: i64) {
        let mut permissions = fs::metadata(path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions).unwrap();
        let shift = Duration::from_secs(secs.unsigned_abs());
        let now = SystemTime::now();
        let at = if secs < 0 { now - shift } else { now + shift };
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(at).unwrap();
    }

    fn sql(store: &Store, statement: &str) {
        store.pool.conn().execute_batch(statement).unwrap();
    }

    /// Store `body` indexed at `coord(name)`, written 40 days ago.
    async fn put_old(store: &Store, name: &str, body: &[u8]) -> BlobId {
        let blob = store.put_bytes(body).await.unwrap();
        store.add_artifact(&coord(name), &blob).await.unwrap();
        set_written(&store.get_path(&blob), -40 * 86_400);
        blob
    }

    /// Record a use of `blobs` by `project`'s raeva.lock `days` ago.
    async fn use_at(store: &Store, project: &Path, blobs: &[&BlobId], days: u64) {
        let blobs: BTreeSet<BlobId> = blobs.iter().map(|blob| (*blob).clone()).collect();
        let pin_set = index::pin_set_id(&blobs);
        store
            .record_use(project, "raeva.lock", blobs)
            .await
            .unwrap();
        sql(
            store,
            &format!(
                "UPDATE lock_uses SET used_at = used_at - {} WHERE pin_set = '{pin_set}'",
                days * DAY
            ),
        );
    }

    /// Start the record of lock uses 40 days ago.
    fn age_registry(store: &Store) {
        let started = format!(
            "UPDATE gc_registry SET started_at = started_at - {}",
            40 * DAY
        );
        sql(store, &started);
    }

    fn open(path: &Path) -> Gc {
        Gc::open(path, AFTER_CLOSE, || {}).unwrap().unwrap()
    }

    fn rows_of(store: &Store, blob: &BlobId) -> i64 {
        let conn = store.pool.conn();
        let mut rows = 0;
        for table in super::BLOB_TABLES {
            let query = format!("SELECT count(*) FROM {table} WHERE blob_id = ?1");
            rows += conn
                .query_row(&query, [blob.as_str()], |row| row.get::<_, i64>(0))
                .unwrap();
        }
        rows
    }

    fn removed(report: &super::Report) -> Vec<BlobId> {
        report
            .removed
            .iter()
            .map(|unused| unused.blob.clone())
            .collect()
    }

    /// The project at `dir`'s raeva.lock, as GC lists it.
    fn project(gc: &Gc, dir: &Path) -> Project {
        let projects = gc.projects().unwrap();
        projects
            .into_iter()
            .find(|project| project.dir == dir)
            .unwrap()
    }

    /// Each rule keeps its blob: the lock's pin, a use within the keep
    /// period, a recent write, one in the future, another hard link. An old
    /// use, a file no row names and an unpinned file go, with their rows.
    #[tokio::test]
    async fn a_blob_stays_while_anything_keeps_it() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("store");
        let project_dir = dir.path().join("project");
        let store = Store::open(&root).unwrap();
        let pinned = put_old(&store, "pinned", b"pinned").await;
        let recent = put_old(&store, "recent", b"recent").await;
        let old_use = put_old(&store, "old-use", b"old use").await;
        let young = put_old(&store, "young", b"young").await;
        set_written(&store.get_path(&young), -86_400);
        let future = put_old(&store, "future", b"future").await;
        set_written(&store.get_path(&future), 100 * 86_400);
        let linked = put_old(&store, "linked", b"linked").await;
        fs::hard_link(store.get_path(&linked), dir.path().join("link")).unwrap();
        let unrowed = store.put_bytes(b"no row").await.unwrap();
        set_written(&store.get_path(&unrowed), -40 * 86_400);
        let unpinned = put_old(&store, "unpinned", b"unpinned").await;
        use_at(&store, &project_dir, &[&old_use], 40).await;
        use_at(&store, &project_dir, &[&recent], 6).await;
        age_registry(&store);
        drop(store);
        fs::create_dir(&project_dir).unwrap();

        let gc = open(&root);
        let roots = [(
            project(&gc, &project_dir),
            Root::Pins([pinned.clone()].into()),
        )];
        let report = gc.collect(&roots, WEEK).unwrap();
        let expected = vec![unrowed.clone(), old_use.clone(), unpinned.clone()];
        assert_eq!(removed(&report), expected);
        let coords = report.removed.iter().map(|unused| unused.coords.clone());
        assert_eq!(
            coords.collect::<Vec<_>>(),
            [vec![], vec![coord("old-use")], vec![coord("unpinned")]]
                .map(|coords| coords.into_iter().collect::<BTreeSet<_>>())
        );
        assert_eq!(report.kept_by_link, Count { files: 1, bytes: 6 });
        assert_eq!(report.projects[0].1, Count { files: 1, bytes: 6 });
        assert!(report.refused.is_empty() && report.left_in_trash == 0);

        let store = Store::open(&root).unwrap();
        for blob in [&pinned, &recent, &young, &future, &linked] {
            assert!(store.get_path(blob).is_file(), "{blob} was removed");
            assert!(rows_of(&store, blob) > 0, "{blob} lost its rows");
        }
        for blob in &expected {
            assert!(!store.get_path(blob).exists(), "{blob} stayed");
            assert_eq!(rows_of(&store, blob), 0, "{blob} kept rows");
        }
        let trash = fs::read_dir(root.join(TRASH_DIR)).unwrap();
        assert_eq!(trash.count(), 0);
    }

    /// A second blob of the same coordinate, as another route served it,
    /// keeps its rows when the first goes.
    #[tokio::test]
    async fn only_the_removed_blobs_rows_go() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = coord("lib");
        let first = put_old(&store, "lib", b"first route").await;
        let second = put_old(&store, "lib", b"second route").await;
        for (blob, repo) in [
            (&first, "https://one.test/"),
            (&second, "https://two.test/"),
        ] {
            let origin = Origin {
                repo_url: repo.to_string(),
                endpoint_url: repo.to_string(),
                endpoint_id: String::new(),
                checksum_verified: true,
                served: true,
            };
            let rows = vec![(key.clone(), blob.clone(), origin)];
            store.record_origins(rows).await.unwrap();
        }
        use_at(&store, dir.path(), &[&second], 0).await;
        age_registry(&store);
        let before = rows_of(&store, &second);
        drop(store);

        let report = open(dir.path()).collect(&[], WEEK).unwrap();
        assert_eq!(removed(&report), std::slice::from_ref(&first));
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(rows_of(&store, &first), 0);
        assert_eq!(rows_of(&store, &second), before);
        assert_eq!(store.lookup_artifact(&key).await.unwrap(), Some(second));
    }

    /// The uses older than the keep period go, apart from the current one
    /// of each project still there, which stands for a lock that cannot be
    /// read; so do the pin sets no use names any more.
    #[tokio::test]
    async fn old_uses_go_apart_from_each_projects_current_one() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("store");
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        let store = Store::open(&root).unwrap();
        let older = put_old(&store, "older", b"older").await;
        let newer = put_old(&store, "newer", b"newer").await;
        use_at(&store, &one, &[&older], 50).await;
        use_at(&store, &one, &[&newer], 40).await;
        use_at(&store, &two, &[&older], 2).await;
        age_registry(&store);
        drop(store);

        let gc = open(&root);
        let roots = [(project(&gc, &one), Root::Recorded)];
        let report = gc.collect(&roots, WEEK).unwrap();
        assert!(report.removed.is_empty(), "{report:?}");
        let store = Store::open(&root).unwrap();
        let conn = store.pool.conn();
        let count = |query: &str| {
            conn.query_row(query, [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(count("SELECT count(*) FROM lock_uses"), 2);
        assert_eq!(count("SELECT count(DISTINCT pin_set) FROM pin_sets"), 2);
        drop(conn);
        drop(store);

        let gc = open(&root);
        let roots = [(project(&gc, &one), Root::Recorded)];
        let report = gc.collect(&roots, Duration::ZERO);
        assert_eq!(removed(&report.unwrap()), [older]);
        // The project not passed as a root, gone, keeps no use.
        let store = Store::open(&root).unwrap();
        let conn = store.pool.conn();
        let count = |query: &str| {
            conn.query_row(query, [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(count("SELECT count(*) FROM lock_uses"), 1);
        assert_eq!(count("SELECT count(*) FROM lock_current"), 1);
    }

    /// A lock that cannot be read keeps the files of the pin set its
    /// project used last, also when that use was within the hour of an
    /// earlier one of the same set, which stands for it.
    #[tokio::test]
    async fn the_pin_set_used_last_stands_for_an_unreadable_lock() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let first = put_old(&store, "first", b"first").await;
        let second = put_old(&store, "second", b"second").await;
        let shift = |pin_set: &BlobId, secs: u64| {
            let set = index::pin_set_id(&[pin_set.clone()].into());
            sql(
                &store,
                &format!("UPDATE lock_uses SET used_at = used_at - {secs} WHERE pin_set = '{set}'"),
            );
        };
        use_at(&store, dir.path(), &[&first], 0).await;
        shift(&first, 1200);
        use_at(&store, dir.path(), &[&second], 0).await;
        shift(&second, 600);
        use_at(&store, dir.path(), &[&first], 0).await;
        age_registry(&store);
        drop(store);

        let gc = open(dir.path());
        let roots = [(project(&gc, dir.path()), Root::Recorded)];
        let report = gc.collect(&roots, Duration::ZERO).unwrap();
        assert_eq!(removed(&report), [second]);
    }

    /// Nothing goes until the record of lock uses is 30 days old, or as old
    /// as the keep period when that is longer; a store with no record
    /// starts it now.
    #[tokio::test]
    async fn a_fresh_record_of_uses_removes_nothing() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        drop(store);
        let before = SystemTime::now();
        let report = open(dir.path()).collect(&[], Duration::ZERO).unwrap();
        let until = report.waiting_until.unwrap();
        assert!(until >= before + super::FIRST_RUN_DELAY - Duration::from_secs(1));
        assert!(report.removed.is_empty());

        let store = Store::open(dir.path()).unwrap();
        use_at(&store, dir.path(), &[], 0).await;
        sql(
            &store,
            &format!(
                "UPDATE gc_registry SET started_at = started_at - {}",
                20 * DAY
            ),
        );
        drop(store);
        let started = SystemTime::now() - Duration::from_secs(20 * DAY);
        let report = open(dir.path()).collect(&[], WEEK).unwrap();
        let until = report.waiting_until.unwrap();
        let expected = started + super::FIRST_RUN_DELAY;
        assert!(
            until
                .duration_since(expected)
                .unwrap_or_else(|e| e.duration())
                < Duration::from_secs(5)
        );
        let report = open(dir.path()).collect(&[], 60 * WEEK / 7).unwrap();
        let until = report.waiting_until.unwrap();
        let expected = started + 60 * WEEK / 7;
        assert!(
            until
                .duration_since(expected)
                .unwrap_or_else(|e| e.duration())
                < Duration::from_secs(5)
        );
        assert!(Store::open(dir.path()).unwrap().get_path(&blob).is_file());
    }

    /// Each step of a removal, cut short, and the recovery in the next
    /// open: the blob stays with all its rows, or goes with all of them,
    /// and the trash and intents end up empty.
    #[tokio::test]
    async fn a_removal_cut_short_after_each_step_is_finished_or_undone() {
        for steps in 1..=3 {
            let dir = tempdir().unwrap();
            let store = Store::open(dir.path()).unwrap();
            let blob = put_old(&store, "lib", b"lib").await;
            use_at(&store, dir.path(), &[], 0).await;
            age_registry(&store);
            drop(store);

            let gc = open(dir.path());
            let plan = gc.plan(&[], Duration::ZERO).unwrap();
            assert_eq!(plan.unused.len(), 1);
            if steps == 1 {
                gc.write_synced(|tx| {
                    tx.execute(
                        "INSERT INTO gc_intents (blob_id) VALUES (?1)",
                        [blob.as_str()],
                    )
                    .unwrap();
                    Ok(())
                })
                .unwrap();
            } else {
                let (moved, refused) = gc.move_to_trash(plan.unused).unwrap();
                if steps == 3 {
                    gc.forget(&refused, plan.cutoff, &std::collections::HashSet::new())
                        .unwrap();
                }
                assert_eq!(moved.len(), 1);
            }
            drop(gc);

            let gc = open(dir.path());
            assert_eq!(gc.recovered, u64::from(steps > 1), "after step {steps}");
            drop(gc);
            let store = Store::open(dir.path()).unwrap();
            let stored = store.get_path(&blob).is_file();
            assert_eq!(stored, steps == 1, "after step {steps}");
            assert_eq!(rows_of(&store, &blob) > 0, stored, "after step {steps}");
            let conn = store.pool.conn();
            let intents: i64 =
                (conn.query_row("SELECT count(*) FROM gc_intents", [], |row| row.get(0))).unwrap();
            assert_eq!(intents, 0);
            assert_eq!(
                fs::read_dir(dir.path().join(TRASH_DIR)).map_or(0, Iterator::count),
                0
            );
        }
    }

    /// A blob a sync stored again after a removal was cut short past its
    /// move keeps the rows the sync wrote; the copy in the trash goes.
    #[tokio::test]
    async fn a_blob_stored_again_after_an_interrupted_removal_keeps_its_rows() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);
        drop(store);
        let gc = open(dir.path());
        let plan = gc.plan(&[], Duration::ZERO).unwrap();
        gc.move_to_trash(plan.unused).unwrap();
        drop(gc);

        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.put_bytes(b"lib").await.unwrap(), blob);
        store.add_artifact(&coord("lib"), &blob).await.unwrap();
        drop(store);
        assert_eq!(open(dir.path()).recovered, 1);
        let store = Store::open(dir.path()).unwrap();
        assert!(store.get_path(&blob).is_file());
        assert_eq!(
            store.lookup_artifact(&coord("lib")).await.unwrap(),
            Some(blob)
        );
    }

    /// A blob whose file does not move into the trash stays, with its
    /// rows, and its intent is dropped.
    ///
    /// Windows: a refusal there comes from another program holding the
    /// file open without sharing its deletion; this test stands in with a
    /// directory at the trash path, which a rename refuses on both.
    #[tokio::test]
    async fn a_blob_whose_file_does_not_move_stays_with_its_rows() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        let other = put_old(&store, "other", b"other").await;
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);
        drop(store);
        let blocker = dir.path().join(TRASH_DIR).join(blob.as_str());
        fs::create_dir_all(blocker.join("inside")).unwrap();

        let gc = open(dir.path());
        assert_eq!(gc.recovered, 0);
        let report = gc.collect(&[], Duration::ZERO).unwrap();
        assert_eq!(removed(&report), std::slice::from_ref(&other));
        let refused: Vec<_> = report.refused.iter().map(|unused| &unused.blob).collect();
        assert_eq!(refused, [&blob]);
        let store = Store::open(dir.path()).unwrap();
        assert!(store.get_path(&blob).is_file());
        assert!(rows_of(&store, &blob) > 0);
        assert_eq!(rows_of(&store, &other), 0);
        let conn = store.pool.conn();
        let intents: i64 =
            (conn.query_row("SELECT count(*) FROM gc_intents", [], |row| row.get(0))).unwrap();
        assert_eq!(intents, 0);
    }

    /// A blob file that recovery cannot tell is gone keeps its rows and its
    /// intent until it can.
    #[cfg(unix)]
    #[tokio::test]
    async fn recovery_keeps_the_rows_of_a_file_it_cannot_see() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        sql(
            &store,
            &format!(
                "INSERT INTO gc_intents (blob_id) VALUES ('{}')",
                blob.as_str()
            ),
        );
        let shard = store.get_path(&blob).parent().unwrap().to_path_buf();
        drop(store);
        // A link to itself in place of the directory, which no lookup gets
        // through, unlike a mode that root overrides.
        let aside = shard.with_extension("aside");
        fs::rename(&shard, &aside).unwrap();
        std::os::unix::fs::symlink(shard.file_name().unwrap(), &shard).unwrap();
        let opened = Gc::open(dir.path(), AFTER_CLOSE, || {});
        fs::remove_file(&shard).unwrap();
        fs::rename(&aside, &shard).unwrap();
        let err = opened.err().expect("recovery refused").to_string();
        assert!(err.contains("failed to stat"), "{err}");
        drop(open(dir.path()));
        let store = Store::open(dir.path()).unwrap();
        assert!(store.get_path(&blob).is_file());
        assert!(rows_of(&store, &blob) > 0);
    }

    /// GC refuses a `blobs` that links elsewhere, such as to another
    /// store's, and leaves the trash's files it did not name.
    #[cfg(unix)]
    #[tokio::test]
    async fn gc_refuses_linked_blobs_and_keeps_foreign_trash() {
        let dir = tempdir().unwrap();
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        drop(Store::open(&one).unwrap());
        fs::create_dir_all(&two).unwrap();
        std::os::unix::fs::symlink(one.join("blobs"), two.join("blobs")).unwrap();
        assert!(Gc::open(&two, AFTER_CLOSE, || {}).is_err());
        assert!(Gc::inspect(&two).is_err());

        fs::create_dir_all(one.join(TRASH_DIR)).unwrap();
        fs::write(one.join(TRASH_DIR).join("notes.txt"), "mine").unwrap();
        drop(open(&one));
        assert!(one.join(TRASH_DIR).join("notes.txt").is_file());
    }

    /// A trash file an interrupted removal left that recovery fails to
    /// delete counts as left in the trash.
    #[cfg(unix)]
    #[tokio::test]
    async fn recovery_counts_what_it_leaves_in_the_trash() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        drop(Store::open(dir.path()).unwrap());
        let trash = dir.path().join(TRASH_DIR);
        fs::create_dir(&trash).unwrap();
        fs::write(trash.join("ab".repeat(32)), "left").unwrap();
        fs::set_permissions(&trash, fs::Permissions::from_mode(0o555)).unwrap();
        // Root writes anyway.
        let writable = fs::write(trash.join("probe"), b"").is_ok();
        let report = open(dir.path()).collect(&[], Duration::ZERO);
        fs::set_permissions(&trash, fs::Permissions::from_mode(0o755)).unwrap();
        if writable {
            return;
        }
        let report = report.unwrap();
        assert_eq!((report.recovered, report.left_in_trash), (0, 1));
    }

    /// The rows of the moved files go from the index GC planned on: when
    /// their deletion finds it damaged and created anew, GC stops instead
    /// of deleting from the new one and reporting success.
    #[tokio::test]
    async fn a_removal_stops_when_its_index_is_created_anew() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        let rows = (0..3000).map(|n| (coord(&format!("a{n}")), blob.clone()));
        store.add_artifacts(rows.collect()).await.unwrap();
        use_at(&store, dir.path(), &[&blob], 0).await;
        age_registry(&store);
        drop(store);

        let gc = open(dir.path());
        let plan = gc.plan(&[], Duration::ZERO).unwrap();
        assert_eq!(plan.unused.len(), 1);
        let (moved, refused) = gc.move_to_trash(plan.unused).unwrap();
        assert_eq!(moved.len(), 1);
        crate::sqlite::damage_past_schema(&dir.path().join(INDEX_DB));
        let err = gc.forget(&refused, plan.cutoff, &std::collections::HashSet::new());
        assert!(err.unwrap_err().to_string().contains("created again"));
    }

    /// The index of another store this process has open, created again
    /// while GC runs, leaves this store's GC going.
    #[tokio::test]
    async fn another_stores_index_created_anew_leaves_a_removal_going() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);
        drop(store);
        let other_dir = tempdir().unwrap();
        let other = Store::open(other_dir.path()).unwrap();
        let other_blob = other.put_bytes(b"other").await.unwrap();
        let rows = (0..3000).map(|n| (coord(&format!("a{n}")), other_blob.clone()));
        other.add_artifacts(rows.collect()).await.unwrap();
        drop(other);

        let gc = open(dir.path());
        let plan = gc.plan(&[], Duration::ZERO).unwrap();
        let (moved, refused) = gc.move_to_trash(plan.unused).unwrap();
        let moved: Vec<_> = moved.iter().map(|unused| &unused.blob).collect();
        assert_eq!(moved, [&blob]);
        crate::sqlite::damage_past_schema(&other_dir.path().join(INDEX_DB));
        let other = Store::open(other_dir.path()).unwrap();
        assert_eq!(other.lookup_artifact(&coord("a7")).await.unwrap(), None);
        gc.forget(&refused, plan.cutoff, &std::collections::HashSet::new())
            .unwrap();
    }

    /// A file whose links cannot be counted stays with its rows, reported
    /// as one GC could not handle, not as one another link holds.
    #[tokio::test]
    async fn a_file_whose_links_cannot_be_counted_stays() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);
        drop(store);

        let mut gc = open(dir.path());
        gc.links = |_, _| Err(std::io::ErrorKind::PermissionDenied.into());
        let report = gc.collect(&[], Duration::ZERO).unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(report.kept_by_link, Count::default());
        let refused: Vec<_> = report.refused.iter().map(|unused| &unused.blob).collect();
        assert_eq!(refused, [&blob]);
        assert_eq!(report.refused[0].coords, [coord("lib")].into());
        let store = Store::open(dir.path()).unwrap();
        assert!(store.get_path(&blob).is_file());
        assert!(rows_of(&store, &blob) > 0);
    }

    /// Windows: a file another program opened without sharing it refuses
    /// the open that counts its links; it stays, and not as a hard link.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_file_open_unshared_stays_and_is_no_hard_link() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);
        let path = store.get_path(&blob);
        drop(store);

        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        let report = open(dir.path()).collect(&[], Duration::ZERO).unwrap();
        drop(held);
        assert!(report.removed.is_empty());
        assert_eq!(report.kept_by_link, Count::default());
        let refused: Vec<_> = report.refused.iter().map(|unused| &unused.blob).collect();
        assert_eq!(refused, [&blob]);
        assert!(path.is_file());
    }

    /// A dry run lists what would go and changes nothing: no file, row or
    /// directory, and it waits for no other user of the store.
    #[tokio::test]
    async fn a_dry_run_changes_nothing() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("store");
        assert!(Gc::inspect(&root).unwrap().is_none());
        let store = Store::open(&root).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        let report = Gc::inspect(&root)
            .unwrap()
            .unwrap()
            .collect(&[], Duration::ZERO);
        assert!(report.unwrap().waiting_until.is_some());
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);

        let listing = |dir: &Path| {
            let mut names: Vec<_> = (fs::read_dir(dir).unwrap())
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        drop(store);
        let before = listing(&root);
        let gc = Gc::inspect(&root).unwrap().unwrap();
        // A raeva that finds the index damaged replaces it only when no
        // one has it open, a dry run included.
        let mut users = fs::File::open(root.join(format!("{INDEX_DB}.users"))).unwrap();
        assert!(users.try_lock().is_err());
        let report = gc.collect(&[], Duration::ZERO).unwrap();
        rv_fs::lock_exclusive_until(&mut users, Instant::now() + AFTER_CLOSE).unwrap();
        users.unlock().unwrap();
        assert_eq!(removed(&report), std::slice::from_ref(&blob));
        assert_eq!(report.removed[0].coords, [coord("lib")].into());
        assert_eq!(listing(&root), before);
        let store = Store::open(&root).unwrap();
        assert!(store.get_path(&blob).is_file());
        assert!(rows_of(&store, &blob) > 0);
    }

    /// A store reached through a link in a directory above it, as macOS's
    /// `/var` and `/tmp` are, is inspected and collected alike, and an
    /// index that is itself a link is refused by both.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_link_above_the_store_is_taken_and_one_at_its_index_refused() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", dir.path().join("linked")).unwrap();
        let root = dir.path().join("linked/store");
        let store = Store::open(&root).unwrap();
        let blob = put_old(&store, "lib", b"lib").await;
        use_at(&store, dir.path(), &[], 0).await;
        age_registry(&store);
        drop(store);
        let inspected = Gc::inspect(&root).unwrap().unwrap();
        let planned = inspected.collect(&[], Duration::ZERO).unwrap();
        assert_eq!(removed(&planned), std::slice::from_ref(&blob));
        let report = open(&root).collect(&[], Duration::ZERO).unwrap();
        assert_eq!(removed(&report), removed(&planned));

        let index = dir.path().join("real/store").join(INDEX_DB);
        let elsewhere = dir.path().join("elsewhere");
        fs::rename(&index, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &index).unwrap();
        let refused = Gc::inspect(&root).err().expect("a linked index");
        assert!(
            refused.to_string().contains("not a regular file"),
            "{refused}"
        );
        assert!(Gc::open(&root, AFTER_CLOSE, || {}).is_err());
        assert!(fs::symlink_metadata(&index).unwrap().is_symlink());

        fs::remove_file(&index).unwrap();
        fs::rename(&elsewhere, &index).unwrap();
        let users = dir.path().join(format!("real/store/{INDEX_DB}.users"));
        fs::remove_file(&users).unwrap();
        fs::write(&elsewhere, "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &users).unwrap();
        let refused = Gc::inspect(&root).err().expect("a linked users file");
        assert!(refused.to_string().contains("symbolic link"), "{refused}");
        assert!(Gc::open(&root, AFTER_CLOSE, || {}).is_err());
        assert!(fs::read(&elsewhere).unwrap().is_empty());
    }

    /// A GC waits for the stores open on its path and gives up once its
    /// wait has passed, having said that it waits.
    #[tokio::test]
    async fn a_gc_waits_for_an_open_store() {
        let dir = tempdir().unwrap();
        assert!(
            Gc::open(dir.path(), Duration::ZERO, || panic!("waited"))
                .unwrap()
                .is_some()
        );
        let store = Store::open(dir.path()).unwrap();
        let mut waited = false;
        let opened = Gc::open(dir.path(), Duration::from_millis(50), || waited = true);
        assert!(matches!(opened, Err(crate::StoreError::LockTimeout { .. })));
        assert!(waited);
        drop(store);
        drop(open(dir.path()));
    }

    /// A recorded lock name that is not a bare file name names no project,
    /// so GC reads no file outside a project directory.
    #[tokio::test]
    async fn a_lock_name_with_a_directory_names_no_project() {
        let dir = tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for name in ["raeva.lock", "../raeva.lock", "sub/raeva.lock", ".."] {
            store
                .record_use(dir.path(), name, BTreeSet::new())
                .await
                .unwrap();
        }
        drop(store);
        let names: Vec<String> = (open(dir.path()).projects().unwrap())
            .into_iter()
            .map(|project| project.lock_name)
            .collect();
        assert_eq!(names, ["raeva.lock"]);
    }

    /// A removal's writes are synced before the next step relies on them.
    #[tokio::test]
    async fn a_removals_writes_are_synced() {
        let dir = tempdir().unwrap();
        drop(Store::open(dir.path()).unwrap());
        let gc = open(dir.path());
        let level: i64 = gc
            .write_synced(|tx| {
                Ok(tx
                    .pragma_query_value(None, "synchronous", |row| row.get(0))
                    .unwrap())
            })
            .unwrap();
        assert_eq!(level, 2);
    }
}
