use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

/// Why a store operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
    /// A file operation failed, or a blocking task could not be joined.
    #[error("io error: {0}")]
    IoError(#[from] std::io::Error),
    /// Database error with the operation that failed. The SQLite error is
    /// kept so callers can classify it by its result code.
    #[error("{ctx}: {source}")]
    DbContext {
        /// The operation that failed.
        ctx: String,
        /// The SQLite error.
        #[source]
        source: rusqlite::Error,
    },
    /// The index connection pool could not hand out or open a connection.
    #[error("connection pool error: {0}")]
    PoolError(String),
    /// A computed digest did not parse as a blob id.
    #[error("invalid blob id: {0}")]
    InvalidBlobId(rv_maven_types::DigestError),
    /// A stored blob is not what its id or the index requires, for example
    /// its bytes hash to another id or its file is missing.
    #[error("integrity error: {0}")]
    IntegrityError(String),
    /// A lock of the store was not acquired before the timeout.
    #[error("{}", lock_timeout(path, *.waited, holder))]
    LockTimeout {
        /// The lock file, or for [`LockHolder::IndexRebuild`] the index.
        path: PathBuf,
        /// How long the wait was.
        waited: Duration,
        /// Who holds the lock.
        holder: LockHolder,
    },
    /// SQLite did not switch the index to WAL journal mode.
    #[error(
        "SQLite refused to enable WAL journal mode at {}: got journal_mode={mode}. \
         Network filesystems (NFS, SMB) often reject WAL; move it to local storage.",
        path.display()
    )]
    WalUnavailable {
        /// The database file.
        path: PathBuf,
        /// The journal mode SQLite reported instead.
        mode: String,
    },
    /// A newer raeva wrote the database, at a later schema generation than
    /// this one knows. It is left as it is.
    #[error(
        "{} was written by a newer raeva (schema generation {found}, this raeva knows up to \
         {supported}), so this one leaves it alone",
        path.display()
    )]
    NewerDatabase {
        /// The database file.
        path: PathBuf,
        /// The generation the file names.
        found: i64,
        /// The latest generation this raeva knows.
        supported: i64,
    },
}

pub(crate) type Result<T> = std::result::Result<T, StoreError>;

/// Who held a lock of the store through a [`StoreError::LockTimeout`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockHolder {
    /// `raeva store gc`, which holds the store while it removes files.
    Gc,
    /// The raeva commands that use the store, which a GC waits for.
    StoreUsers,
    /// Another raeva process, with what its lock file says about it.
    Process(String),
    /// Another thread of this process.
    Thread,
    /// A raeva command that replaces the damaged store index.
    IndexRebuild,
}

fn lock_timeout(path: &Path, waited: Duration, holder: &LockHolder) -> String {
    let secs = waited.as_secs();
    let store = path.parent().unwrap_or(path).display();
    let path = path.display();
    match holder {
        LockHolder::Gc => format!(
            "`raeva store gc` was still removing files from the store at {store} after \
             {secs} seconds; run this command again once it has finished"
        ),
        LockHolder::StoreUsers => format!(
            "other raeva commands were still using the store at {store} after {secs} \
             seconds, so `raeva store gc` removed nothing; run it again once they have \
             finished"
        ),
        LockHolder::Process(info) => format!(
            "another raeva process ({info}) still held the store lock {path} after {secs} \
             seconds. Wait for that process to finish, or stop it, and retry. Do not \
             delete the lock file while that process runs: a new process would lock a \
             new file at the same path, and both would proceed at once."
        ),
        LockHolder::Thread => format!(
            "another thread of this raeva still held the store lock {path} after {secs} \
             seconds"
        ),
        LockHolder::IndexRebuild => format!(
            "a raeva command was still replacing the damaged store index {path} after \
             {secs} seconds; run this command again once it has finished"
        ),
    }
}

/// What a failed SQLite call says about the database, from its result code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DbFailure {
    /// The disk or the database is full.
    DiskFull,
    /// SQLite could not grow the database's shared-memory (`-shm`) file,
    /// most often because the volume is full; an I/O error can cause it
    /// too.
    SharedMemory,
    /// The database file could not be opened.
    CannotOpen,
    /// The database, its directory, or its `-wal` file cannot be written.
    ReadOnly,
    /// The file is damaged or is not an SQLite database.
    Corrupt,
    /// Any other result code.
    Other,
}

impl StoreError {
    /// For a database error, what its SQLite result code says; `None` for
    /// any other error.
    pub fn db_failure(&self) -> Option<DbFailure> {
        match self {
            StoreError::DbContext { source, .. } => Some(DbFailure::of(source)),
            _ => None,
        }
    }

    /// Whether the volume ran out of space or the user out of quota.
    pub fn is_disk_full(&self) -> bool {
        match self {
            StoreError::IoError(err) => out_of_space(err),
            _ => self.db_failure() == Some(DbFailure::DiskFull),
        }
    }
}

pub(crate) fn out_of_space(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded
    )
}

impl DbFailure {
    pub(crate) fn of(source: &rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        let Some(error) = source.sqlite_error() else {
            return DbFailure::Other;
        };
        match error.code {
            ErrorCode::DiskFull => DbFailure::DiskFull,
            // A full volume shows as this I/O error rather than SQLITE_FULL.
            ErrorCode::SystemIoFailure
                if error.extended_code == rusqlite::ffi::SQLITE_IOERR_SHMSIZE =>
            {
                DbFailure::SharedMemory
            }
            ErrorCode::CannotOpen => DbFailure::CannotOpen,
            ErrorCode::ReadOnly | ErrorCode::PermissionDenied => DbFailure::ReadOnly,
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => DbFailure::Corrupt,
            // A read past the end of a file cut short inside a page, not a
            // failed read (`SQLITE_IOERR_READ`).
            ErrorCode::SystemIoFailure
                if error.extended_code == rusqlite::ffi::SQLITE_IOERR_SHORT_READ =>
            {
                DbFailure::Corrupt
            }
            _ => DbFailure::Other,
        }
    }
}

/// Extension trait to simplify error wrapping with context.
pub(crate) trait IoResultExt<T> {
    fn io_context(self, context: impl FnOnce() -> String) -> Result<T>;
}

impl<T, E> IoResultExt<T> for std::result::Result<T, E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    fn io_context(self, context: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|e| {
            let err = anyhow::Error::new(e).context(context());
            // Keep the kind of an io::Error in the chain.
            let kind = err
                .chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>().map(|io| io.kind()))
                .unwrap_or(std::io::ErrorKind::Other);
            // The message carries the cause, which a reader of the error's
            // own text would not see.
            StoreError::IoError(std::io::Error::new(kind, format!("{err:#}")))
        })
    }
}

pub(crate) trait DbResultExt<T> {
    /// Names the failed operation and keeps the SQLite error.
    fn db_context<C: Into<String>>(self, ctx: impl FnOnce() -> C) -> Result<T>;
}

impl<T> DbResultExt<T> for std::result::Result<T, rusqlite::Error> {
    fn db_context<C: Into<String>>(self, ctx: impl FnOnce() -> C) -> Result<T> {
        self.map_err(|source| StoreError::DbContext {
            ctx: ctx().into(),
            source,
        })
    }
}

pub(crate) fn pool_error(ctx: &str, err: r2d2::Error) -> StoreError {
    StoreError::PoolError(format!("{ctx}: {err}"))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{DbFailure, DbResultExt, LockHolder, StoreError};

    #[test]
    fn classifies_database_errors_by_code() {
        use rusqlite::ffi;
        for (code, failure) in [
            (ffi::SQLITE_FULL, DbFailure::DiskFull),
            (ffi::SQLITE_CANTOPEN, DbFailure::CannotOpen),
            (ffi::SQLITE_READONLY, DbFailure::ReadOnly),
            (ffi::SQLITE_READONLY_DIRECTORY, DbFailure::ReadOnly),
            (ffi::SQLITE_PERM, DbFailure::ReadOnly),
            (ffi::SQLITE_CORRUPT, DbFailure::Corrupt),
            (ffi::SQLITE_NOTADB, DbFailure::Corrupt),
            (ffi::SQLITE_BUSY, DbFailure::Other),
            (ffi::SQLITE_IOERR_SHMSIZE, DbFailure::SharedMemory),
            (ffi::SQLITE_IOERR_WRITE, DbFailure::Other),
            (ffi::SQLITE_IOERR_READ, DbFailure::Other),
            (ffi::SQLITE_IOERR_SHORT_READ, DbFailure::Corrupt),
        ] {
            let err = Err::<(), _>(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
                .db_context(|| "failed to upsert artifact")
                .unwrap_err();
            assert_eq!(err.db_failure(), Some(failure));
        }
        assert_eq!(StoreError::PoolError("timed out".into()).db_failure(), None);
    }

    /// A lock wait that ran out says who held the store and what to do,
    /// in words true on every platform.
    #[test]
    fn a_lock_timeout_says_who_held_the_store_and_what_to_do() {
        let message = |path: &str, holder| {
            StoreError::LockTimeout {
                path: path.into(),
                waited: Duration::from_secs(60),
                holder,
            }
            .to_string()
        };
        let users = message("/s/store/gc.lock", LockHolder::StoreUsers);
        assert!(users.starts_with("other raeva commands were still using the store at /s/store after 60 seconds, so `raeva store gc` removed nothing"), "{users}");
        let gc = message("/s/store/gc.lock", LockHolder::Gc);
        assert!(
            gc.contains("store at /s/store after 60 seconds") && !gc.contains("gc.lock"),
            "{gc}"
        );
        let process = message("/s/store/.lock", LockHolder::Process("pid=12345".into()));
        assert!(process.contains("(pid=12345)") && process.contains("Do not delete the lock file"));
        for holder in [
            LockHolder::Gc,
            LockHolder::StoreUsers,
            LockHolder::Process("pid=1".into()),
            LockHolder::Thread,
            LockHolder::IndexRebuild,
        ] {
            let text = message("/s/store/.lock", holder).to_lowercase();
            assert!(
                !text.contains("inode") && !text.contains("advisory"),
                "{text}"
            );
        }
    }
}
