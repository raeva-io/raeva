use crate::error::{DbResultExt, Result};
use rusqlite::{Connection, OptionalExtension, params};
use rv_maven_types::{ArtifactCoord, BlobId};
use std::str::FromStr;

const KEY_MATCHES: &str = "group_id = ?1 AND artifact_id = ?2 AND version = ?3
     AND packaging = ?4 AND classifier = ?5";

pub(crate) fn init_db(conn: &Connection) -> Result<()> {
    let path = std::path::Path::new(conn.path().unwrap_or_default());
    let tx = crate::sqlite::write_transaction(conn, path, crate::store::INDEX.generation)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS artifacts (
            group_id   TEXT NOT NULL,
            artifact_id TEXT NOT NULL,
            version    TEXT NOT NULL,
            packaging  TEXT NOT NULL,
            classifier TEXT NOT NULL,
            blob_id    TEXT NOT NULL,
            PRIMARY KEY (group_id, artifact_id, version, packaging, classifier)
        );
        CREATE TABLE IF NOT EXISTS artifact_origins_v4 (
            group_id    TEXT NOT NULL,
            artifact_id TEXT NOT NULL,
            version     TEXT NOT NULL,
            packaging   TEXT NOT NULL,
            classifier  TEXT NOT NULL,
            repo_url    TEXT NOT NULL,
            endpoint_url TEXT NOT NULL,
            endpoint_id TEXT NOT NULL,
            blob_id     TEXT NOT NULL,
            checksum_verified INTEGER NOT NULL,
            PRIMARY KEY (group_id, artifact_id, version, packaging, classifier, repo_url,
                endpoint_url, endpoint_id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS served_files_v2 (
            group_id    TEXT NOT NULL,
            artifact_id TEXT NOT NULL,
            version     TEXT NOT NULL,
            packaging   TEXT NOT NULL,
            classifier  TEXT NOT NULL,
            repo_url    TEXT NOT NULL,
            endpoint_url TEXT NOT NULL,
            endpoint_id TEXT NOT NULL,
            blob_id     TEXT NOT NULL,
            PRIMARY KEY (group_id, artifact_id, version, packaging, classifier, repo_url,
                endpoint_url, endpoint_id, blob_id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS checked_blobs (
            blob_id TEXT PRIMARY KEY,
            stamp   TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS pin_sets (
            pin_set TEXT NOT NULL,
            blob_id TEXT NOT NULL,
            PRIMARY KEY (pin_set, blob_id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS lock_uses (
            project_dir BLOB NOT NULL,
            lock_name   TEXT NOT NULL,
            pin_set     TEXT NOT NULL,
            used_at     INTEGER NOT NULL,
            PRIMARY KEY (project_dir, lock_name, pin_set)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS lock_current (
            project_dir BLOB NOT NULL,
            lock_name   TEXT NOT NULL,
            pin_set     TEXT NOT NULL,
            PRIMARY KEY (project_dir, lock_name)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS gc_registry (started_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS gc_intents (blob_id TEXT PRIMARY KEY) WITHOUT ROWID;",
    )
    .db_context(|| "failed to initialize artifacts table")?;
    let generation: i64 = tx
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .db_context(|| "failed to read the database generation")?;
    if generation < crate::store::INDEX.generation {
        tx.pragma_update(None, "user_version", crate::store::INDEX.generation)
            .db_context(|| "failed to write the database generation")?;
    }
    tx.commit()
        .db_context(|| "failed to initialize artifacts table")?;
    Ok(())
}

pub(crate) fn add_artifact(conn: &Connection, key: &ArtifactCoord, id: &BlobId) -> Result<()> {
    conn.execute(
        "INSERT INTO artifacts (group_id, artifact_id, version, packaging, classifier, blob_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(group_id, artifact_id, version, packaging, classifier)
         DO UPDATE SET blob_id = excluded.blob_id",
        params![
            key.group_id(),
            key.artifact_id(),
            key.version(),
            key.extension(),
            key.classifier_key(),
            id.as_str()
        ],
    )
    .db_context(|| format!("failed to upsert artifact {key}"))?;
    Ok(())
}

pub(crate) fn lookup_artifact(conn: &Connection, key: &ArtifactCoord) -> Result<Option<BlobId>> {
    let columns = params![
        key.group_id(),
        key.artifact_id(),
        key.version(),
        key.extension(),
        key.classifier_key()
    ];
    let Some(value) = conn
        .prepare_cached(&format!(
            "SELECT blob_id FROM artifacts WHERE {KEY_MATCHES}"
        ))
        .and_then(|mut statement| statement.query_row(columns, |row| row.get::<_, String>(0)))
        .optional()
        .db_context(|| format!("failed to lookup artifact {key}"))?
    else {
        return Ok(None);
    };
    if let Ok(id) = BlobId::from_str(&value) {
        return Ok(Some(id));
    }
    // A row whose blob_id does not parse can never resolve to a file. It is
    // deleted and reported as a miss, so the artifact is fetched again. The
    // unlocked lookup runs without the store lock, so only a row still
    // holding the bad value is deleted: a concurrent upsert survives.
    tracing::debug!(%key, blob_id = %value, "index row has unparseable blob_id; deleting it");
    let path = std::path::Path::new(conn.path().unwrap_or_default());
    let tx = crate::sqlite::write_transaction(conn, path, crate::store::INDEX.generation)?;
    tx.execute(
        &format!("DELETE FROM artifacts WHERE {KEY_MATCHES} AND blob_id = ?6"),
        params![
            key.group_id(),
            key.artifact_id(),
            key.version(),
            key.extension(),
            key.classifier_key(),
            value
        ],
    )
    .db_context(|| format!("failed to scrub corrupt index row for {key}"))?;
    tx.commit()
        .db_context(|| format!("failed to scrub corrupt index row for {key}"))?;
    Ok(None)
}

/// Record `origin` as the answer for `key` at its route and, when the route
/// served the bytes, keep that as evidence: a later answer replaces the
/// first, the evidence stays.
pub(crate) fn add_origin(
    conn: &Connection,
    key: &ArtifactCoord,
    id: &BlobId,
    origin: &crate::Origin,
) -> Result<()> {
    let route = origin.route();
    let (repo_url, endpoint_url) = stored(&route);
    let row = params![
        key.group_id(),
        key.artifact_id(),
        key.version(),
        key.extension(),
        key.classifier_key(),
        repo_url,
        endpoint_url,
        route.endpoint_id,
        id.as_str(),
        origin.checksum_verified
    ];
    conn.prepare_cached(
        "INSERT INTO artifact_origins_v4 (group_id, artifact_id, version, packaging, classifier,
             repo_url, endpoint_url, endpoint_id, blob_id, checksum_verified)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(group_id, artifact_id, version, packaging, classifier, repo_url, endpoint_url,
             endpoint_id)
         DO UPDATE SET blob_id = excluded.blob_id, checksum_verified = excluded.checksum_verified",
    )
    .and_then(|mut statement| statement.execute(row))
    .db_context(|| format!("failed to record the origin of artifact {key}"))?;
    if origin.served {
        add_served(conn, key, id, &route)?;
    }
    Ok(())
}

/// The URLs of `route` as the index keeps them: each as
/// [`rv_config::stored_urls`] names it, so the index holds no token a
/// mirror URL takes, and the repository URL as
/// [`rv_config::stored_repository`] does.
fn stored(route: &crate::ServedRoute) -> (String, String) {
    (
        rv_config::stored_urls(rv_config::stored_repository(&route.repo_url)).into_owned(),
        rv_config::stored_urls(&route.endpoint_url).into_owned(),
    )
}

/// Keep as evidence that `route` served `id` for `key`.
pub(crate) fn add_served(
    conn: &Connection,
    key: &ArtifactCoord,
    id: &BlobId,
    route: &crate::ServedRoute,
) -> Result<()> {
    let (repo_url, endpoint_url) = stored(route);
    conn.prepare_cached(
        "INSERT OR IGNORE INTO served_files_v2 (group_id, artifact_id, version, packaging,
             classifier, repo_url, endpoint_url, endpoint_id, blob_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .and_then(|mut statement| {
        statement.execute(params![
            key.group_id(),
            key.artifact_id(),
            key.version(),
            key.extension(),
            key.classifier_key(),
            repo_url,
            endpoint_url,
            route.endpoint_id,
            id.as_str(),
        ])
    })
    .db_context(|| format!("failed to record the origin of artifact {key}"))?;
    Ok(())
}

/// The routes that served `id` for `key`.
pub(crate) fn served_by(
    conn: &Connection,
    key: &ArtifactCoord,
    id: &BlobId,
) -> Result<Vec<crate::ServedRoute>> {
    conn.prepare_cached(&format!(
        "SELECT repo_url, endpoint_url, endpoint_id FROM served_files_v2
         WHERE {KEY_MATCHES} AND blob_id = ?6"
    ))
    .and_then(|mut statement| {
        let columns = params![
            key.group_id(),
            key.artifact_id(),
            key.version(),
            key.extension(),
            key.classifier_key(),
            id.as_str()
        ];
        statement
            .query_map(columns, |row| {
                let url = |at: usize| -> rusqlite::Result<String> {
                    let url: String = row.get(at)?;
                    Ok(rv_config::restored_urls(&url).into_owned())
                };
                Ok(crate::ServedRoute {
                    repo_url: url(0)?,
                    endpoint_url: url(1)?,
                    endpoint_id: row.get(2)?,
                })
            })?
            .collect()
    })
    .db_context(|| format!("failed to look up the origins of artifact {key}"))
}

/// The answer recorded for `key` at `route`. Unless `allow_recorded`, only
/// bytes that route served count, not ones a lock recorded there.
pub(crate) fn lookup_origin(
    conn: &Connection,
    key: &ArtifactCoord,
    route: &crate::ServedRoute,
    allow_unverified: bool,
    allow_recorded: bool,
) -> Result<Option<BlobId>> {
    let (repo_url, endpoint_url) = stored(route);
    let value: Option<String> = conn
        .prepare_cached(&format!(
            "SELECT blob_id FROM artifact_origins_v4 AS o WHERE {KEY_MATCHES} AND repo_url = ?6
             AND endpoint_url = ?7 AND endpoint_id = ?8 AND (checksum_verified OR ?9)
             AND (?10 OR EXISTS (SELECT 1 FROM served_files_v2 AS s
                 WHERE s.group_id = o.group_id AND s.artifact_id = o.artifact_id
                 AND s.version = o.version AND s.packaging = o.packaging
                 AND s.classifier = o.classifier AND s.repo_url = o.repo_url
                 AND s.endpoint_url = o.endpoint_url AND s.endpoint_id = o.endpoint_id
                 AND s.blob_id = o.blob_id))"
        ))
        .and_then(|mut statement| {
            let columns = params![
                key.group_id(),
                key.artifact_id(),
                key.version(),
                key.extension(),
                key.classifier_key(),
                repo_url,
                endpoint_url,
                route.endpoint_id,
                allow_unverified,
                allow_recorded
            ];
            statement.query_row(columns, |row| row.get(0))
        })
        .optional()
        .db_context(|| format!("failed to look up the origin of artifact {key}"))?;
    // A row that does not parse is a miss; the download replaces it.
    Ok(value.and_then(|value| BlobId::from_str(&value).ok()))
}

pub(crate) fn checked_stamp(conn: &Connection, id: &BlobId) -> Result<Option<String>> {
    conn.prepare_cached("SELECT stamp FROM checked_blobs WHERE blob_id = ?1")
        .and_then(|mut statement| statement.query_row([id.as_str()], |row| row.get(0)))
        .optional()
        .db_context(|| format!("failed to look up the check of blob {id}"))
}

pub(crate) fn set_checked_stamp(conn: &Connection, id: &BlobId, stamp: &str) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO checked_blobs (blob_id, stamp) VALUES (?1, ?2)
         ON CONFLICT(blob_id) DO UPDATE SET stamp = excluded.stamp",
    )
    .and_then(|mut statement| statement.execute(params![id.as_str(), stamp]))
    .db_context(|| format!("failed to record the check of blob {id}"))?;
    Ok(())
}

pub(crate) fn clear_checked_stamp(conn: &Connection, id: &BlobId) -> Result<()> {
    conn.prepare_cached("DELETE FROM checked_blobs WHERE blob_id = ?1")
        .and_then(|mut statement| statement.execute([id.as_str()]))
        .db_context(|| format!("failed to invalidate the check of blob {id}"))?;
    Ok(())
}

/// The id of the pin set of `blobs`: the SHA-256 of their ids, sorted, one
/// per line.
pub(crate) fn pin_set_id(blobs: &std::collections::BTreeSet<BlobId>) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for blob in blobs {
        hasher.update(blob.as_str().as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// `path` as the index keeps a project directory: its bytes on Unix, its
/// UTF-16 units on Windows, so a name that is not UTF-8 is kept exactly.
pub(crate) fn path_bytes(path: &std::path::Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec()
    }
    #[cfg(windows)]
    {
        std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str())
            .flat_map(u16::to_le_bytes)
            .collect()
    }
}

/// A project directory [`path_bytes`] stored, `None` for bytes it cannot
/// have written.
pub(crate) fn path_from_bytes(bytes: &[u8]) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        Some(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(bytes).into())
    }
    #[cfg(windows)]
    {
        let units = bytes.chunks(2).map(|pair| {
            let pair: [u8; 2] = pair.try_into().ok()?;
            Some(u16::from_le_bytes(pair))
        });
        let units: Option<Vec<u16>> = units.collect();
        Some(<std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&units?).into())
    }
}

/// How long a recorded use stands for later uses of the same pin set: a
/// write costs a command far more than the read that finds it recent.
pub(crate) const USE_GRANULARITY: i64 = 3600;

/// Whether `pin_set` is the one `lock_name` of `project_dir` used last, in
/// a use recorded within [`USE_GRANULARITY`] of `now`.
pub(crate) fn recently_used(
    conn: &Connection,
    project_dir: &[u8],
    lock_name: &str,
    pin_set: &str,
    now: i64,
) -> Result<bool> {
    conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM lock_current AS current
             JOIN lock_uses AS uses USING (project_dir, lock_name, pin_set)
             WHERE project_dir = ?1 AND lock_name = ?2 AND pin_set = ?3 AND used_at > ?4)",
    )
    .and_then(|mut statement| {
        statement.query_row(
            params![project_dir, lock_name, pin_set, now - USE_GRANULARITY],
            |row| row.get(0),
        )
    })
    .db_context(|| "failed to read the recorded lock uses")
}

/// Record that the lock `lock_name` of `project_dir` was used at `used_at`
/// with the files `blobs` holds, adding the pin set when it is new, and
/// make it the project's current one. The first use starts the registry:
/// a new index has recorded no use before.
pub(crate) fn record_use(
    conn: &Connection,
    project_dir: &[u8],
    lock_name: &str,
    pin_set: &str,
    blobs: &std::collections::BTreeSet<BlobId>,
    used_at: i64,
) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO gc_registry (started_at)
         SELECT ?1 WHERE NOT EXISTS (SELECT 1 FROM gc_registry)",
    )
    .and_then(|mut statement| statement.execute([used_at]))
    .db_context(|| "failed to start the record of lock uses")?;
    let known: bool = conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM pin_sets WHERE pin_set = ?1)")
        .and_then(|mut statement| statement.query_row([pin_set], |row| row.get(0)))
        .db_context(|| "failed to read the recorded pin sets")?;
    if !known {
        let mut insert = conn
            .prepare_cached("INSERT OR IGNORE INTO pin_sets (pin_set, blob_id) VALUES (?1, ?2)")
            .db_context(|| "failed to record a pin set")?;
        for blob in blobs {
            insert
                .execute(params![pin_set, blob.as_str()])
                .db_context(|| "failed to record a pin set")?;
        }
    }
    conn.prepare_cached(
        "INSERT INTO lock_uses (project_dir, lock_name, pin_set, used_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(project_dir, lock_name, pin_set)
         DO UPDATE SET used_at = max(used_at, excluded.used_at)",
    )
    .and_then(|mut statement| statement.execute(params![project_dir, lock_name, pin_set, used_at]))
    .db_context(|| format!("failed to record the use of {lock_name}"))?;
    conn.prepare_cached(
        "INSERT INTO lock_current (project_dir, lock_name, pin_set) VALUES (?1, ?2, ?3)
         ON CONFLICT(project_dir, lock_name) DO UPDATE SET pin_set = excluded.pin_set",
    )
    .and_then(|mut statement| statement.execute(params![project_dir, lock_name, pin_set]))
    .db_context(|| format!("failed to record the use of {lock_name}"))?;
    Ok(())
}
