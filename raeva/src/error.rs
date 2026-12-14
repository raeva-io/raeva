use std::path::PathBuf;

use thiserror::Error;

mod classify;
mod diagnose;
pub(crate) mod report;
mod status;

pub(crate) use classify::ErrorClass;
pub(crate) use diagnose::{Diagnostic, HintEnv, proxy_label, sync_creates_lock};
pub(crate) use status::ExitStatus;

pub(crate) type Result<T> = std::result::Result<T, CliError>;

/// Why a check did not fetch again the files the store holds as fetched
/// through another route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refetch {
    /// `--offline` forbids it.
    Offline,
    /// The network did not reach the repositories, for the reason given
    /// when the failure is known.
    Unreached(Option<String>),
    /// Repositories answered with a status the fetch retries, such as a
    /// 429: each answer as `<host> answered <status>`, once.
    Answered(Vec<String>),
}

impl Refetch {
    /// Of a failure of the network class: a repository's answer, or the
    /// network's failure to reach it.
    pub(crate) fn of(err: &rv_repo::RepoError) -> Self {
        match err.cause() {
            rv_repo::RepoError::HttpStatus { status, url, .. }
                if matches!(
                    err.class(),
                    rv_repo::ErrorClass::Status { retried: true, .. }
                ) =>
            {
                Self::Answered(vec![format!("{} answered {status}", report::host(url))])
            }
            _ => Self::Unreached(Some(rv_repo::failure_reason(err))),
        }
    }

    /// Of two failures of one check: their answers, where a repository
    /// answered.
    pub(crate) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Answered(mut answers), Self::Answered(more)) => {
                for answer in more {
                    if !answers.contains(&answer) {
                        answers.push(answer);
                    }
                }
                Self::Answered(answers)
            }
            (Self::Answered(answers), _) | (_, Self::Answered(answers)) => Self::Answered(answers),
            // One reason would be said of every host.
            (Self::Unreached(one), Self::Unreached(other)) if one != other => Self::Unreached(None),
            (one, _) => one,
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum CliError {
    #[error("configuration error: {0}")]
    Config(#[from] rv_config::ConfigError),

    /// raeva.lock could not be read, written or used.
    #[error("configuration error: {0}")]
    Lock(#[from] rv_lock::LockError),

    #[error("configuration error: {0}")]
    Platform(#[from] rv_lock::InvalidPlatform),

    #[error("dependency resolution failed: {0}")]
    Resolve(#[from] rv_resolver::ResolveError),

    #[error("repository error: {0}")]
    Repo(#[from] rv_repo::RepoError),

    /// Artifacts that could not be downloaded. `first` decides the class.
    #[error("failed to download {} artifact(s): {first}", failures.len())]
    Download {
        failures: Vec<String>,
        first: rv_repo::RepoError,
    },

    /// `cause`, a check that could not fetch, or offline read, files that
    /// the store holds as fetched through the `rerouted` routes, which these
    /// settings do not take. When `whole`, those files are all `cause`
    /// failed on, and their message stands for it.
    #[error("{}", report::rerouted_files(rerouted, refetch))]
    Rerouted {
        cause: Box<CliError>,
        rerouted: Vec<rv_repo::Rerouted>,
        refetch: Refetch,
        whole: bool,
    },

    #[error("artifact store error: {0}")]
    Store(#[from] rv_store::StoreError),

    #[error("export error: {0}")]
    Export(#[from] crate::commands::export_m2::ExportError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    // Wrapper used when the offending path is known at the call site, so
    // the displayed message points at the file instead of just "No such
    // file or directory". Prefer this over the bare `Io` variant.
    #[error("I/O error: {path}: {source}")]
    IoWithPath {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("vulnerability error: {0}")]
    Vuln(#[from] rv_vuln::VulnError),

    /// `raeva vuln` could not finish its scan. The cause gives the message,
    /// hints and status, except that a cause with status 1 exits 2, since
    /// `raeva vuln` exits 1 for findings ([`ExitStatus::of_failed_scan`]).
    #[error("vulnerability scan failed: {0}")]
    VulnerabilityScan(Box<CliError>),

    /// The plugin check of an offline `sync --frozen` failed. The cause gives
    /// the message and status.
    #[error("{0}")]
    OfflinePlugins(Box<CliError>),

    /// OSV named vulnerability records that could not be fetched, so the
    /// scan is incomplete. The status follows the fetch errors.
    #[error("OSV named {} vulnerability record(s) that could not be fetched", failures.len())]
    VulnRecordsUnfetched { failures: Vec<rv_vuln::FailedFetch> },

    #[error("SBOM generation failed: {0}")]
    Sbom(#[from] rv_sbom::SbomError),

    // Our own serialization (output envelopes, doctor reports) failed. The
    // raw serde message names internal fields and is unactionable, so it
    // sits behind a "please file a bug" prefix.
    #[error("internal serialization error (please file a bug): {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("internal error (please file a bug): {0}")]
    Internal(String),

    /// A sync cannot write a lock its own frozen check would pass: resolved
    /// again with each range, `LATEST` and `RELEASE` held at the version it
    /// took, the project gives another result, or fails with `cause`.
    /// `details` names the module, the versions held and what differs.
    #[error("{details}")]
    UnreplayedLock {
        details: String,
        cause: Option<Box<CliError>>,
    },

    /// The command line asks for something that cannot be done.
    #[error("{0}")]
    Usage(String),

    /// Two repository declarations that raeva.lock would record as one
    /// project-relative origin name different directories. The URLs are
    /// redacted.
    #[error(
        "repositories {first} and {second} name different directories, which raeva.lock would \
         record as the one origin {origin}; declare each directory with a path of its own"
    )]
    RepositoryOriginAlias {
        origin: String,
        first: String,
        second: String,
    },

    /// A project file such as pom.xml that raeva cannot use.
    #[error("invalid {path}: {reason}")]
    InvalidProjectInput { path: PathBuf, reason: String },

    #[error(
        "lockfile not found: {}{}",
        from_working_dir(path),
        project.as_ref().map(EnclosingProject::note).unwrap_or_default()
    )]
    LockfileMissing {
        path: PathBuf,
        /// The project's own raeva.lock beside its pom.xml, which `raeva
        /// sync` creates.
        sync_creates: bool,
        project: Option<EnclosingProject>,
    },

    #[error(
        "lockfile path is not a regular file: {path} (expected a raeva.lock file; remove the existing entry or pick a different project root)"
    )]
    LockfileNotAFile { path: PathBuf },

    /// raeva.lock is not a lockfile this raeva can use. `regenerate` when a
    /// sync reads enough of it to replace it, which it cannot for a file too
    /// large or not UTF-8: whether a plain sync keeps its pins, or only
    /// `--update` replaces it. `conflict` when it holds Git merge conflict
    /// markers.
    #[error("raeva.lock cannot be used: {reason}")]
    LockfileIncompatible {
        reason: String,
        regenerate: Option<bool>,
        conflict: bool,
    },

    /// raeva.lock is not a lockfile this raeva can use, and a plain sync
    /// cannot replace it: it cannot read it whole, or keep its pins, or the
    /// build needs a sync that names it, as `raeva mvn` says. `hint` says
    /// what replaces it.
    #[error("raeva.lock cannot be used: {reason}")]
    LockfileUnreplaced { reason: String, hint: String },

    /// An explicit lock input that is not the project's own,
    /// which this raeva cannot read: a sync of this project would not
    /// replace it.
    #[error("{} cannot be used: {reason}", path.display())]
    LockInput { path: PathBuf, reason: String },

    /// raeva.lock, or the lock at `path` the command was given
    /// in its place, has a schema a later raeva wrote. A sync with this one
    /// would rewrite it in the older schema, so nothing regenerates it.
    #[error(
        "{} has schema version {found}, which a newer raeva wrote; this raeva reads schema {expected}",
        path.as_ref().map_or("raeva.lock".to_string(), |path| path.display().to_string())
    )]
    LockfileTooNew {
        found: u32,
        expected: u32,
        path: Option<PathBuf>,
    },

    /// raeva.lock no longer matches what it was written for. `hint` says what
    /// fixes it; without one, the fix is a plain `raeva sync`.
    /// `unlocked_build` when it does not lock the plugins of the build that
    /// runs ([`CliError::unlocked_build`]).
    #[error("{details}")]
    LockfileMismatch {
        details: String,
        hint: Option<String>,
        unlocked_build: bool,
    },

    /// A repository no longer serves POMs raeva.lock pins, which `gone`
    /// names with the repositories the lock records for them, one a line.
    #[error(
        "raeva.lock pins {} that the repository it records no longer serves; the \
         repository removed {} or cannot be reached:\n{}",
        if gone.len() == 1 { "a POM" } else { "POMs" },
        if gone.len() == 1 { "it" } else { "them" },
        gone.join("\n")
    )]
    PinnedFilesGone { gone: Vec<String> },

    /// raeva.lock parses, but holds a value this command cannot use, such as a
    /// malformed digest or a graph edge that points nowhere.
    #[error(
        "raeva.lock is invalid: {details} (run '{}' to rewrite it)",
        crate::output::command_line("sync")
    )]
    LockfileDefect { details: String },

    /// Another raeva process holds the project's lockfile guard.
    #[error(
        "raeva.lock in {} is in use by another raeva process: {source}. Wait for it to finish and run the command again",
        project_root.display()
    )]
    LockfileBusy {
        project_root: PathBuf,
        source: std::io::Error,
    },

    /// raeva.lock has no section for `platform`. `recorded` lists the
    /// platforms it has, sorted.
    #[error(
        "raeva.lock has no section for platform {platform}{}",
        if recorded.is_empty() {
            "; it records no platform".to_string()
        } else {
            format!("; it records {}", recorded.join(", "))
        }
    )]
    PlatformMissing {
        platform: String,
        recorded: Vec<String>,
        /// Raised by `sync --frozen`, which can check the recorded
        /// platforms instead.
        frozen: bool,
        /// The run is offline, as that check can be.
        offline: bool,
    },

    #[error(
        "raeva.lock pins a file of {file} from repository '{repo}', which only the build of {0} declares, \
         so a run without {0} cannot trust it",
        platforms.join(", ")
    )]
    OtherPlatformOrigin {
        file: String,
        repo: String,
        platforms: Vec<String>,
    },

    #[error(
        "cannot export to the configured local repository {path}: {reason}; pass --m2-path to choose the destination"
    )]
    LocalRepository { path: String, reason: &'static str },

    #[error("project file not found: {path}")]
    ProjectFileMissing { path: PathBuf },

    /// `raeva why` found no path to the coordinate in the selected modules.
    #[error("no path found for {target} (not a dependency in the selected module graph(s))")]
    NoDependencyPath { target: String },

    /// `raeva doctor` checks failed. `status` follows the kind of failures.
    #[error("{failed} check(s) failed")]
    DoctorChecksFailed { failed: usize, status: ExitStatus },

    /// `raeva lock diff --check` found violations of the policy read from
    /// `policy`, the default policy where `None`.
    #[error(
        "lock check failed: {violations} violation{} of the policy",
        if *violations == 1 { "" } else { "s" }
    )]
    LockCheckFailed {
        violations: usize,
        policy: Option<String>,
    },

    #[error("{count} package version target{} missed", if *count == 1 { "" } else { "s" })]
    VersionTargetMissed { count: usize },

    /// A lock check could not run. The cause gives the message;
    /// its status stays, but 1, which means violations, becomes 2.
    #[error("{0}")]
    LockCheck(Box<CliError>),

    /// The base lock of `raeva lock diff --check` has a schema this raeva
    /// does not read, so the check cannot compare with it.
    #[error(
        "the base lock {lock} has schema version {found} and this raeva reads schema \
         {expected}, so the check cannot compare the locks"
    )]
    BaseLockSchema {
        lock: String,
        found: u32,
        expected: u32,
    },

    /// A lock `raeva lock diff --check` compares records no platform, so it
    /// pins nothing: `base` for the base lock at `lock`, `project` for the
    /// project's own raeva.lock as the new one.
    #[error("{}", lock_without_platform(lock, *base))]
    CheckLockWithoutPlatform {
        lock: String,
        base: bool,
        project: bool,
    },

    /// The resolution reads the JDK version, which neither the JDK nor
    /// `JAVA_VERSION` names: `reader` says what reads it.
    #[error(
        "the resolution depends on the JDK version, and neither the release file of the JDK \
         from JAVA_HOME or PATH nor JAVA_VERSION names it{}",
        reader.as_ref().map(|reader| format!(": {reader}")).unwrap_or_default()
    )]
    JdkVersionUnnamed { reader: Option<String> },

    /// `raeva vuln` found vulnerabilities at or above `--fail-on`, new ones
    /// that a `--baseline` lacks where `vex` holds the `--vex` files of
    /// such a scan.
    #[error("{}", vulnerabilities_found(*findings, threshold, vex.is_some()))]
    VulnerabilitiesFound {
        findings: usize,
        threshold: &'static str,
        vex: Option<Vec<String>>,
    },

    #[error("{0}")]
    Message(String),

    /// The project's Maven launcher, which raeva cannot tell the Maven of.
    #[error("{0}")]
    Launcher(String),

    /// The project's Maven launcher runs a release whose build raeva does
    /// not lock; `hint` says how to have it run one raeva does.
    #[error("{message}")]
    UnlockableMaven { message: String, hint: String },

    /// `cause`, with `hint` after its own hints where it is a lock that is
    /// missing, invalid or out of date, and before them where a repository
    /// could not be reached.
    #[error("{cause}")]
    WithHint { cause: Box<CliError>, hint: String },

    /// A raeva Cloud command could not be set up, or Cloud refused or failed
    /// it. The message names the host, never the token.
    #[error("{message}")]
    Cloud {
        failure: CloudFailure,
        message: String,
        hints: Vec<String>,
    },
}

/// What kind of failure ended a raeva Cloud command, which decides its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloudFailure {
    /// No URL, org or token, or one raeva refuses.
    Config,
    /// raeva Cloud answered 401 or 403.
    Auth,
    /// A proxy refused the request.
    ProxyAuth,
    /// The server certificate failed verification.
    Tls,
    /// raeva Cloud could not be reached, or stayed busy.
    Network,
    /// raeva Cloud refused the request or failed it.
    Refused,
}

/// The Maven project a directory without a raeva.lock of its own is part
/// of: the reactor that lists it, or one of its parents, as a module, or else
/// the project whose root is above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnclosingProject {
    pub(crate) root: PathBuf,
    /// The directory is a module of the reactor in `root`, or below one.
    pub(crate) module: bool,
    /// `root` holds a raeva.lock.
    pub(crate) locked: bool,
    /// A hint gives the command to run in `root`.
    pub(crate) rerun: bool,
}

impl EnclosingProject {
    fn note(&self) -> String {
        let word = crate::commands::util::path_word(&self.root, crate::commands::util::Shell::HERE);
        let root = self.root.display();
        let part_of = format!("this directory is part of the Maven project in {root}");
        let add = match self.rerun {
            true => String::new(),
            false => format!(": add -C {word}"),
        };
        match (self.locked, self.module) {
            (false, _) => format!(" ({part_of}, which has no raeva.lock yet)"),
            (true, true) => format!(" ({part_of}, whose raeva.lock covers every module{add})"),
            (true, false) => format!(" ({part_of}{add})"),
        }
    }
}

/// `path` relative to the working directory when it lies under it: a CI
/// log reads `raeva.lock` better than the runner's checkout path.
fn from_working_dir(path: &std::path::Path) -> String {
    // Both sides resolve links, as macOS's /var does.
    let relative = || {
        let cwd = dunce::canonicalize(std::env::current_dir().ok()?).ok()?;
        let dir = dunce::canonicalize(path.parent()?).ok()?;
        Some(dir.strip_prefix(cwd).ok()?.join(path.file_name()?))
    };
    relative().as_deref().unwrap_or(path).display().to_string()
}

fn lock_without_platform(lock: &str, base: bool) -> String {
    match base {
        true => format!(
            "the base lock {lock} records no platform, so the check has nothing to compare \
             against"
        ),
        false => format!("{lock} records no platform, so it pins nothing to check"),
    }
}

fn vulnerabilities_found(findings: usize, threshold: &str, new: bool) -> String {
    let (one, many, against) = match new {
        true => (
            "new known vulnerability",
            "new known vulnerabilities",
            ", which the baseline does not have",
        ),
        false => ("known vulnerability", "known vulnerabilities", ""),
    };
    let found = crate::commands::util::plural(findings, one, many);
    if threshold == "any" {
        format!("found {found}{against}")
    } else {
        format!("found {found} at {threshold} severity or above{against}")
    }
}

impl CliError {
    pub(crate) fn lockfile_mismatch(reason: impl std::fmt::Display) -> Self {
        CliError::LockfileMismatch {
            details: reason.to_string(),
            hint: None,
            unlocked_build: false,
        }
    }

    /// A lockfile mismatch that `hint` says how to fix.
    pub(crate) fn lockfile_mismatch_with(
        reason: impl std::fmt::Display,
        hint: impl Into<String>,
    ) -> Self {
        CliError::LockfileMismatch {
            details: reason.to_string(),
            hint: Some(hint.into()),
            unlocked_build: false,
        }
    }

    /// A lockfile mismatch of plugin tables that are not those of the build
    /// that runs: none, or tables of other inputs, goals, Maven release or
    /// recording, which `raeva sync --build` with the build's phases and
    /// goals writes again.
    pub(crate) fn unlocked_build(reason: impl std::fmt::Display, hint: impl Into<String>) -> Self {
        CliError::LockfileMismatch {
            details: reason.to_string(),
            hint: Some(hint.into()),
            unlocked_build: true,
        }
    }

    /// Maps an I/O error to [`CliError::IoWithPath`] for `path`.
    pub(crate) fn io_at(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.into();
        |source| CliError::IoWithPath { path, source }
    }

    pub(crate) fn task_failed(what: &str, err: tokio::task::JoinError) -> Self {
        CliError::Internal(format!("{what} task failed: {err}"))
    }
}
