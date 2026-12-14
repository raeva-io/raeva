//! The one place that decides what a [`CliError`] tells the user and which
//! exit status it gives.

use std::path::PathBuf;

use rv_repo::RepoError;
use rv_resolver::ResolveError;

use super::report::{self, Rendered};
use super::{CliError, ErrorClass, ExitStatus};
use crate::commands::export_m2::ExportError;
use crate::output::command_line;

#[derive(Clone, Debug)]
pub(crate) struct HintEnv {
    pub(crate) store_dir: Option<PathBuf>,
    pub(crate) user_config: Option<PathBuf>,
    pub(crate) metadata_cache: Option<PathBuf>,
    /// The Maven settings file the configuration read.
    pub(crate) settings_file: Option<PathBuf>,
    /// The proxies `HTTPS_PROXY` and `HTTP_PROXY` gave, as `host:port from
    /// VARIABLE`.
    pub(crate) env_proxies: Vec<String>,
    /// The proxies config.toml and settings.xml name, as `host:port`. The
    /// proxy variables are not read while there are any.
    pub(crate) file_proxies: Vec<String>,
    /// Maven 3.10's credential scope, and the ids whose username and
    /// password come from settings.xml, which it binds.
    pub(crate) credential_scope: Option<(rv_config::CredentialScope, Vec<String>)>,
    /// The ids of the settings.xml servers whose encrypted password raeva
    /// could not decrypt, which give no credential.
    pub(crate) dropped_passwords: Vec<String>,
    /// The core extensions the project loads, which may make a model no
    /// pom.xml gives.
    pub(crate) core_extensions: Vec<String>,
}

/// `proxy` as `host:port`, an IPv6 literal bracketed, as in a URL. A host
/// with credentials is refused before any request.
pub(crate) fn proxy_label(proxy: &rv_config::ProxyConfig) -> String {
    let host = &proxy.host;
    match host.contains(':') && !host.starts_with('[') {
        true => format!("[{host}]:{}", proxy.port),
        false => format!("{host}:{}", proxy.port),
    }
}

impl HintEnv {
    pub(crate) fn from_paths(paths: Option<&rv_config::ResolvedPaths>) -> Self {
        Self {
            store_dir: paths.map(|paths| paths.store_dir.clone()),
            user_config: paths.map(|paths| rv_fs::plain_path(&paths.config_file_path())),
            metadata_cache: paths.map(rv_config::ResolvedPaths::metadata_db_path),
            settings_file: None,
            env_proxies: Vec::new(),
            file_proxies: Vec::new(),
            credential_scope: None,
            dropped_passwords: Vec::new(),
            core_extensions: Vec::new(),
        }
    }

    /// The directories and files `config` names.
    pub(crate) fn for_config(config: &rv_config::Config) -> Self {
        let (env_proxies, file_proxies) = Self::proxy_labels(config);
        Self {
            settings_file: config.settings_path.clone(),
            env_proxies,
            file_proxies,
            credential_scope: (config.credential_scope())
                .map(|scope| (scope.clone(), settings_password_ids(config))),
            dropped_passwords: (config.auth_layers().settings().iter())
                .filter(|entry| entry.password_dropped)
                .filter_map(|entry| entry.id.clone())
                .collect(),
            core_extensions: crate::commands::doctor::model_extensions(&config.mvn_dir()),
            ..Self::from_paths(Some(&config.paths))
        }
    }

    /// Why a project input raeva cannot read may still build in Maven: a
    /// core extension it loads.
    pub(crate) fn core_extension_hint(&self) -> Option<String> {
        let names = match self.core_extensions.as_slice() {
            [] => return None,
            [one] => format!("the core extension {one}"),
            many => format!("the core extensions {}", many.join(", ")),
        };
        Some(format!(
            "Maven loads {names} from .mvn/extensions.xml. A core extension may make a module's \
             model where there is no pom.xml, as Tycho's pomless build does, or set a value no \
             POM gives, such as a version computed from git. raeva reads POM files only and runs \
             no core extension, so it cannot lock what one makes"
        ))
    }

    /// Whether sync keeps the settings.xml username and password of `id`
    /// from `url` in the Maven 3.10 mode, as Maven's credential scope does.
    pub(crate) fn scope_withholds(&self, id: &str, url: &str) -> bool {
        (self.credential_scope.as_ref()).is_some_and(|(scope, ids)| {
            ids.iter().any(|known| known == id) && !scope.sends(id, url)
        })
    }

    /// Whether the settings.xml server `id` gave no credential because its
    /// password could not be decrypted.
    pub(crate) fn password_dropped(&self, id: &str) -> bool {
        self.dropped_passwords.iter().any(|dropped| dropped == id)
    }

    /// The labels of `config`'s proxies, for [`Self::env_proxies`] and
    /// [`Self::file_proxies`].
    fn proxy_labels(config: &rv_config::Config) -> (Vec<String>, Vec<String>) {
        let (mut env, mut files) = (Vec::new(), Vec::new());
        for proxy in config.proxies() {
            let label = proxy_label(proxy);
            match &proxy.environment {
                Some(environment) => env.push(format!("{label} from {}", environment.variable)),
                None if !files.contains(&label) => files.push(label),
                None => {}
            }
        }
        (env, files)
    }

    /// The directories as this process would discover them, for errors
    /// raised before any configuration was loaded.
    pub(crate) fn discover() -> Self {
        Self::from_paths(rv_config::ResolvedPaths::discover().ok().as_ref())
    }

    pub(crate) fn store_location(&self) -> String {
        shown(&self.store_dir, "the raeva store directory")
    }

    pub(crate) fn user_config_location(&self) -> String {
        shown(
            &self.user_config,
            "config.toml in the raeva config directory",
        )
    }

    pub(crate) fn metadata_cache_location(&self) -> String {
        shown(
            &self.metadata_cache,
            "metadata.db in the raeva data directory",
        )
    }

    pub(crate) fn settings_location(&self) -> String {
        shown(&self.settings_file, "~/.m2/settings.xml")
    }
}

/// The hint on a missing raeva.lock that `sync`, a `raeva sync` command,
/// creates.
pub(crate) fn sync_creates_lock(sync: &str) -> String {
    format!(
        "Run '{sync}' to create it and commit raeva.lock; CI checks it with '{}'",
        crate::output::ci_command_line("sync --frozen")
    )
}

fn shown(path: &Option<PathBuf>, unknown: &str) -> String {
    path.as_ref()
        .map_or_else(|| unknown.to_string(), |path| path.display().to_string())
}

/// What a failed command reports: a stable `code` for scripts, the message,
/// the suggestions, and the exit status.
#[derive(Clone, Debug)]
pub(crate) struct Diagnostic {
    pub(crate) status: ExitStatus,
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) hints: Vec<String>,
    pub(crate) location: Option<Location>,
}

/// Where a failure happened: the reactor module's POM path, the
/// `group:artifact:version` of each POM from the module's direct dependency
/// down to the one that declares the failed dependency, and the platform
/// whose resolution failed when a run resolves several.
#[derive(Clone, Debug, Default)]
pub(crate) struct Location {
    pub(crate) module: String,
    pub(crate) via: Vec<String>,
    pub(crate) platform: Option<String>,
}

impl Location {
    fn line(&self) -> Option<String> {
        let on =
            (self.platform.as_ref()).map_or_else(String::new, |platform| format!(" on {platform}"));
        match (self.module.as_str(), self.via.as_slice()) {
            ("", []) => (self.platform.as_ref()).map(|platform| format!("  On {platform}")),
            (module, []) => Some(format!("  In {module}{on}")),
            ("", via) => Some(format!("  Through {}{on}", via.join(" -> "))),
            (module, via) => Some(format!("  In {module}{on}, through {}", via.join(" -> "))),
        }
    }
}

impl Diagnostic {
    fn new(status: ExitStatus, code: &'static str, rendered: Rendered) -> Self {
        Self {
            status,
            code,
            message: rendered.message,
            hints: rendered.hints,
            location: None,
        }
    }

    fn plain(status: ExitStatus, code: &'static str, message: impl Into<String>) -> Self {
        Self::new(status, code, Rendered::plain(message))
    }

    pub(crate) fn human(&self) -> String {
        report::join_hints(&self.message, &self.hints)
    }
}

impl CliError {
    /// The message, hints and exit status for this error. The exit status
    /// depends on the error that encloses a cause, not only on the
    /// innermost one: a repository refusal under resolution is still an
    /// authentication problem, but a store failure nested in a repository
    /// error is a store failure, not a resolution failure.
    pub(crate) fn diagnose(&self, env: &HintEnv) -> Diagnostic {
        use ExitStatus as S;
        let (status, code) = match self {
            CliError::Resolve(err) => return diagnose_resolve(err, env),
            CliError::Repo(err) => return diagnose_repo(err, None, env),
            CliError::Download { failures, first } => {
                let cause = diagnose_repo(first, None, env);
                let mut message = format!(
                    "failed to download {} artifact(s): {}\n",
                    failures.len(),
                    cause.message.trim_end()
                );
                let failures: Vec<String> = (failures.iter())
                    .map(|line| crate::output::inline_text(line).into_owned())
                    .collect();
                report::list_failures(&mut message, "Failed", &failures);
                return Diagnostic { message, ..cause };
            }
            CliError::Rerouted {
                cause,
                rerouted,
                refetch,
                whole,
            } => {
                let held = report::rerouted_files(rerouted, refetch);
                let cause = cause.diagnose(env);
                if *whole {
                    return Diagnostic {
                        message: held,
                        hints: Vec::new(),
                        location: None,
                        ..cause
                    };
                }
                let mut message = format!("{held}\n\n{}", cause.message);
                if !message.ends_with('\n') {
                    message.push('\n');
                }
                return Diagnostic { message, ..cause };
            }
            CliError::Store(err) => {
                return Diagnostic::new(S::Failure, "STORE", report::render_store_error(err, env));
            }
            CliError::Export(err) => return diagnose_export(err, env),
            CliError::Vuln(err) => {
                let (status, code) = vuln_class(err);
                return Diagnostic::new(status, code, report::render_vuln_error(err));
            }
            CliError::VulnRecordsUnfetched { failures } => {
                // One status for all: the shared one, or the service's own
                // failure when the causes differ.
                let mut classes = failures.iter().map(|failed| vuln_class(&failed.error));
                let first = classes
                    .next()
                    .unwrap_or((S::Failure, "VULNERABILITY_SERVICE"));
                let shared = classes.all(|class| class == first);
                let (status, code) = if shared {
                    first
                } else {
                    (S::Failure, "VULNERABILITY_SERVICE")
                };
                let mut rendered = report::render_unfetched_records(failures, shared);
                rendered.message = format!("{self}: {}", rendered.message);
                return Diagnostic::new(status, code, rendered);
            }
            CliError::VulnerabilityScan(cause) => {
                // A scan with no lock to read never started, also where
                // dispatch added a hint to the missing lock.
                let read = match &**cause {
                    CliError::WithHint { cause, .. } => cause,
                    cause => cause,
                };
                let started = !matches!(
                    read,
                    CliError::LockfileMissing { .. }
                        | CliError::LockfileNotAFile { .. }
                        | CliError::LockfileIncompatible { .. }
                        | CliError::LockfileTooNew { .. }
                );
                let cause = cause.diagnose(env);
                return Diagnostic {
                    status: cause.status.of_failed_scan(),
                    message: match started {
                        true => format!("vulnerability scan failed: {}", cause.message),
                        false => cause.message.clone(),
                    },
                    ..cause
                };
            }
            CliError::LockCheck(cause) => {
                let cause = cause.diagnose(env);
                return Diagnostic {
                    status: cause.status.of_failed_scan(),
                    ..cause
                };
            }
            CliError::BaseLockSchema { .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(
                    "Use a base lock from raeva 0.7.0 or 0.8. For a newer lock, upgrade raeva in CI."
                        .to_string(),
                );
                return Diagnostic::new(S::Config, "LOCK_CHECK_SCHEMA", rendered);
            }
            CliError::CheckLockWithoutPlatform { base, project, .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(match (base, project) {
                    (true, _) => "Compare against a base revision or path whose raeva.lock \
                                  records the project's platforms"
                        .to_string(),
                    (false, true) => {
                        format!("Run '{}' and commit raeva.lock", command_line("sync"))
                    }
                    (false, false) => "Name as NEW a lock that records the project's platforms, \
                                       such as the raeva.lock a sync of the project writes"
                        .to_string(),
                });
                return Diagnostic::new(S::Config, "LOCKFILE_INVALID", rendered);
            }
            CliError::WithHint { cause, hint } => {
                let mut cause = cause.diagnose(env);
                let lock = matches!(cause.code, "LOCKFILE_MISSING" | "LOCKFILE_INVALID");
                if cause.status == S::LockMismatch || lock {
                    cause.hints.push(hint.clone());
                } else if cause.status == S::Network {
                    cause.hints.insert(0, hint.clone());
                }
                return cause;
            }
            CliError::OfflinePlugins(cause) => {
                let mut cause = cause.diagnose(env);
                if cause.code == "OFFLINE_NOT_CACHED" {
                    cause.hints = vec![format!(
                        "Run '{}' online once, or restore a seed, to make this home ready \
                         offline: a plain 'raeva sync' does not download what the plugin check \
                         reads",
                        command_line("sync --frozen")
                    )];
                }
                return cause;
            }
            CliError::UnreplayedLock { details, cause } => {
                let message = match cause.as_ref().map(|cause| cause.diagnose(env)) {
                    // A repository that did not answer, or a file that did
                    // not read, is its own failure.
                    Some(cause) if !matches!(cause.status, S::Resolution | S::LockMismatch) => {
                        return cause;
                    }
                    Some(cause) => format!("{details}\n\n{}", cause.message),
                    None => details.clone(),
                };
                let mut rendered = Rendered::plain(message);
                rendered.hints.push(
                    "raeva.lock is as it was. This is a limit of raeva, not an error in the \
                     project: please report it with the lines above. One version in place of \
                     a range, LATEST or RELEASE they name lets the sync write the lock"
                        .to_string(),
                );
                return Diagnostic::new(S::Resolution, "UNREPLAYED_LOCK", rendered);
            }
            CliError::Config(_) | CliError::Platform(_) => (S::Config, "CONFIG"),
            CliError::Lock(err) => match err {
                rv_lock::LockError::Io { .. } => (S::Failure, "IO"),
                rv_lock::LockError::UnrecordableOrigin(_) => (S::Config, "REPOSITORY_CONFIG"),
                _ => (S::Config, "LOCKFILE_INVALID"),
            },
            CliError::InvalidProjectInput { .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.extend(env.core_extension_hint());
                return Diagnostic::new(S::Config, "INVALID_PROJECT_INPUT", rendered);
            }
            CliError::RepositoryOriginAlias { .. } => (S::Config, "REPOSITORY_ORIGIN_ALIAS"),
            CliError::ProjectFileMissing { .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(
                    "Run raeva in the directory of the root pom.xml, or name that directory \
                     with -C <dir>"
                        .to_string(),
                );
                return Diagnostic::new(S::Config, "PROJECT_FILE_MISSING", rendered);
            }
            CliError::LocalRepository { .. } => (S::Config, "LOCAL_REPOSITORY"),
            CliError::LockfileMissing {
                sync_creates,
                project,
                ..
            } => {
                let mut rendered = Rendered::plain(self.to_string());
                if *sync_creates && project.is_none() {
                    rendered
                        .hints
                        .push(sync_creates_lock(&command_line("sync")));
                }
                return Diagnostic::new(S::Config, "LOCKFILE_MISSING", rendered);
            }
            CliError::LockfileNotAFile { .. } => (S::Config, "LOCKFILE_NOT_A_FILE"),
            CliError::LockfileIncompatible {
                regenerate,
                conflict,
                ..
            } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(match (regenerate, conflict) {
                    (Some(true), true) => format!(
                        "Run '{}', which keeps the pins of both sides of the merge conflict, \
                         then read 'git diff raeva.lock' and commit it",
                        command_line("sync")
                    ),
                    (_, true) => crate::commands::util::conflict_hint(),
                    (Some(true), false) => format!(
                        "Keep the old lock for rollback. Run '{}' to regenerate it, read 'git diff raeva.lock' and commit it",
                        command_line("sync")
                    ),
                    (Some(false), false) => format!(
                        "Run '{}' to regenerate it without its pins, which a plain sync cannot \
                         keep, or delete raeva.lock",
                        command_line("sync --update")
                    ),
                    (None, false) => format!(
                        "Delete raeva.lock and run '{}', which cannot read this one to keep the \
                         platforms it names",
                        command_line("sync")
                    ),
                });
                return Diagnostic::new(S::Config, "LOCKFILE_INVALID", rendered);
            }
            CliError::LockfileUnreplaced { hint, .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(hint.clone());
                return Diagnostic::new(S::Config, "LOCKFILE_INVALID", rendered);
            }
            CliError::LockfileDefect { .. } | CliError::LockInput { .. } => {
                (S::Config, "LOCKFILE_INVALID")
            }
            CliError::LockfileTooNew { found, .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(format!(
                    "Upgrade raeva to a release that reads schema {found}, here and where CI \
                     installs it"
                ));
                return Diagnostic::new(S::Config, "LOCKFILE_INVALID", rendered);
            }
            CliError::PlatformMissing {
                platform,
                recorded,
                frozen,
                offline,
            } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(format!(
                    "Run '{}' to add it; the sync keeps the platforms raeva.lock records",
                    command_line(&format!("sync --platforms {platform}"))
                ));
                if *frozen && !recorded.is_empty() {
                    rendered.hints.push(format!(
                        "Or check only the recorded platforms: '{}'",
                        command_line(&format!(
                            "sync --frozen{} --platforms {}",
                            if *offline { " --offline" } else { "" },
                            recorded.join(",")
                        ))
                    ));
                }
                let unknown: Vec<&str> = recorded
                    .iter()
                    .map(String::as_str)
                    .filter(|name| !crate::commands::SUPPORTED_PLATFORMS.contains(name))
                    .collect();
                if !unknown.is_empty() {
                    rendered.hints.push(format!(
                        "No machine checks {}: raeva names platforms {}",
                        unknown.join(", "),
                        crate::commands::SUPPORTED_PLATFORMS.join(", ")
                    ));
                }
                return Diagnostic::new(S::Config, "PLATFORM_MISSING", rendered);
            }
            CliError::OtherPlatformOrigin { .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(format!(
                    "Run '{}', or '{}', without --platforms: it resolves every platform, \
                     through the repositories each one's build declares",
                    command_line("sync --frozen"),
                    command_line("sync")
                ));
                return Diagnostic::new(S::Config, "OTHER_PLATFORM_ORIGIN", rendered);
            }
            CliError::LockfileMismatch { details, hint, .. } => {
                let mut rendered = Rendered::plain(details.clone());
                rendered.hints.push(hint.clone().unwrap_or_else(|| {
                    format!("Run '{}' to update raeva.lock", command_line("sync"))
                }));
                return Diagnostic::new(S::LockMismatch, "LOCKFILE_MISMATCH", rendered);
            }
            CliError::PinnedFilesGone { .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(
                    "Check that the repository is where the project's POMs and settings say and \
                     that it can be read; the build needs the files raeva.lock pins"
                        .to_string(),
                );
                return Diagnostic::new(S::Resolution, "NOT_FOUND", rendered);
            }
            CliError::LockfileBusy { .. } => (S::Failure, "LOCKFILE_BUSY"),
            CliError::Usage(_) => (S::Usage, "USAGE"),
            CliError::IoWithPath { path, source }
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(format!(
                    "Check the permissions of {} and of its directory",
                    path.display()
                ));
                return Diagnostic::new(S::Failure, "IO", rendered);
            }
            CliError::Io(_) | CliError::IoWithPath { .. } => (S::Failure, "IO"),
            CliError::Sbom(_) => (S::Failure, "SBOM"),
            CliError::Serialization(_) | CliError::Internal(_) => (S::Failure, "INTERNAL"),
            CliError::NoDependencyPath { .. } => (S::Failure, "NOT_FOUND"),
            CliError::DoctorChecksFailed { status, .. } => (*status, "DOCTOR_CHECKS_FAILED"),
            CliError::VulnerabilitiesFound { vex, .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.extend(vex.as_ref().map(|vex| {
                    match &vex[..] {
                        [] => "No --vex was given, so no statement accepts a finding; raeva \
                               vuln triage with --author creates a VEX file, which the check \
                               reads once it is given with --vex, as CI does from the base branch"
                            .to_string(),
                        files => format!(
                            "The check reads VEX statements from {} alone, which CI takes from \
                             the base branch, never from the pull request: a statement takes \
                             effect once it is merged there",
                            files.join(" and ")
                        ),
                    }
                }));
                return Diagnostic::new(S::Failure, "VULNERABILITIES_FOUND", rendered);
            }
            CliError::JdkVersionUnnamed { .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(
                    "Set JAVA_HOME to the JDK the build uses, or JAVA_VERSION to its version, or \
                     list the JDKs in [lock] jdks in raeva.toml"
                        .to_string(),
                );
                return Diagnostic::new(S::Config, "JDK_VERSION_UNNAMED", rendered);
            }
            CliError::VersionTargetMissed { .. } => (S::Failure, "VERSION_TARGET_MISSED"),
            CliError::LockCheckFailed { policy, .. } => {
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.push(match policy {
                    Some(path) => format!(
                        "The check reads [policy] from {path} alone, which CI takes from the base \
                         branch, never from the pull request: an entry takes effect once it is \
                         merged there"
                    ),
                    None => "No --policy was given, so every rule is on with no exception; pass \
                             the base branch's raeva.toml with --policy to apply its [policy]"
                        .to_string(),
                });
                return Diagnostic::new(S::Failure, "LOCK_CHECK_FAILED", rendered);
            }
            CliError::Message(_) => (S::Failure, "ERROR"),
            CliError::Launcher(_) => (S::Config, "CONFIG"),
            CliError::UnlockableMaven { message, hint } => {
                let mut rendered = Rendered::plain(message.clone());
                rendered.hints.push(hint.clone());
                return Diagnostic::new(S::Config, "CONFIG", rendered);
            }
            CliError::Cloud { failure, hints, .. } => {
                use crate::error::CloudFailure as F;
                let (status, code) = match failure {
                    F::Config => (S::Config, "CONFIG"),
                    F::Auth => (S::Config, "AUTH"),
                    F::ProxyAuth => (S::Config, "PROXY_AUTH"),
                    F::Tls => (S::Config, "TLS"),
                    F::Network => (S::Network, "NETWORK"),
                    F::Refused => (S::Resolution, "CLOUD"),
                };
                let mut rendered = Rendered::plain(self.to_string());
                rendered.hints.clone_from(hints);
                return Diagnostic::new(status, code, rendered);
            }
        };
        Diagnostic::plain(status, code, self.to_string())
    }
}

/// The status and code of an OSV failure. As for downloads, only what a
/// retry could fix is the network; a 500 or a redirect loop is the
/// service's own.
fn vuln_class(err: &rv_vuln::VulnError) -> (ExitStatus, &'static str) {
    use rv_vuln::VulnError;
    // A proxy's 407, to the tunnel or to a plain request, as a download
    // classes it; another refusal of the tunnel is the network's.
    let proxy = || {
        (
            ErrorClass::ProxyAuth.exit_status(),
            class_code(ErrorClass::ProxyAuth),
        )
    };
    match err {
        VulnError::Http(source) => match rv_http::transient::tunnel_refusal(source) {
            Some(rv_http::transient::TunnelRefusal::AuthRequired) => proxy(),
            Some(rv_http::transient::TunnelRefusal::Refused) => (ExitStatus::Network, "NETWORK"),
            None if rv_http::tls_cause(source).is_some_and(rv_http::tls_failure_is_permanent) => {
                (ExitStatus::Config, "TLS")
            }
            None if rv_http::transient::transport_is_transient(source) => {
                (ExitStatus::Network, "NETWORK")
            }
            None => (ExitStatus::Failure, "VULNERABILITY_SERVICE"),
        },
        VulnError::HttpStatus { status, .. }
            if *status == reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED =>
        {
            proxy()
        }
        VulnError::RateLimited { .. } | VulnError::Truncated { .. } => {
            (ExitStatus::Network, "NETWORK")
        }
        VulnError::HttpStatus { status, .. }
            if rv_http::transient::status_is_transient(*status) =>
        {
            (ExitStatus::Network, "NETWORK")
        }
        _ => (ExitStatus::Failure, "VULNERABILITY_SERVICE"),
    }
}

fn diagnose_repo(
    err: &RepoError,
    searched: Option<&[rv_resolver::RepoSearchStatus]>,
    env: &HintEnv,
) -> Diagnostic {
    let class = ErrorClass::of(err);
    Diagnostic::new(
        class.exit_status(),
        class_code(class),
        report::render_repo_error(err, searched, env),
    )
}

pub(crate) fn class_code(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::Auth => "AUTH",
        ErrorClass::ProxyAuth => "PROXY_AUTH",
        ErrorClass::Network => "NETWORK",
        ErrorClass::Tls => "TLS",
        ErrorClass::Config => "REPOSITORY_CONFIG",
        ErrorClass::Integrity(
            rv_repo::IntegritySource::Sidecar
            | rv_repo::IntegritySource::Sha1WithoutSha256
            | rv_repo::IntegritySource::Header,
        ) => "INTEGRITY",
        ErrorClass::Integrity(rv_repo::IntegritySource::LockPin) => "LOCKFILE_MISMATCH",
        ErrorClass::NotFound => "NOT_FOUND",
        ErrorClass::Store => "STORE",
        ErrorClass::Offline => "OFFLINE_NOT_CACHED",
        ErrorClass::Lockfile => "LOCKFILE_INVALID",
        ErrorClass::Internal => "INTERNAL",
        ErrorClass::Other => "REPOSITORY",
    }
}

pub(crate) fn diagnose_resolve(err: &ResolveError, env: &HintEnv) -> Diagnostic {
    use ExitStatus as S;
    // Exhaustive: a new variant needs an explicit decision here.
    match err {
        ResolveError::Repo {
            coord,
            source,
            searched,
        } => {
            let mut diagnostic = diagnose_repo(source, Some(searched), env);
            if let Some(coord) = coord {
                diagnostic.message = format!(
                    "While fetching {}:\n\n{}",
                    crate::output::inline_text(coord),
                    diagnostic.message
                );
            }
            diagnostic
        }
        ResolveError::Store(source) => {
            Diagnostic::new(S::Failure, "STORE", report::render_store_error(source, env))
        }
        ResolveError::SearchedModel { error, searched } => {
            let mut diagnostic = diagnose_resolve(error, env);
            report::append_searched_section(&mut diagnostic.message, Some(searched));
            if (searched.iter()).any(|entry| entry.status == rv_resolver::RepoStatus::Filtered) {
                diagnostic.hints.insert(0, report::FILTERED_HINT.to_string());
            }
            diagnostic
        }
        ResolveError::MultipleArtifactErrors { first, rest } => {
            let first_diagnostic = diagnose_resolve(first, env);
            Diagnostic {
                location: first_diagnostic.location,
                ..Diagnostic::new(
                    first_diagnostic.status,
                    first_diagnostic.code,
                    report::render_multiple_artifact_errors(first, rest, env),
                )
            }
        }
        ResolveError::Plugin {
            plugin,
            searched,
            error,
        } => {
            let mut diagnostic = diagnose_resolve(error, env);
            diagnostic.message = format!(
                "While resolving the {}:\n\n{}",
                crate::output::inline_text(plugin),
                diagnostic.message
            );
            if let ResolveError::Pom(rv_maven_model::PomError::ParentNotFound(..)) = error.cause()
                && !searched.is_empty()
                && !names_searched_model(error)
            {
                diagnostic.message.push_str(
                    "\n  None of the repositories the plugin pass searched for this plugin has it:\n",
                );
                for url in searched {
                    let url = rv_config::redact_url(url);
                    diagnostic.message.push_str(&format!("    - {url}\n"));
                }
            }
            diagnostic
        }
        ResolveError::Declared {
            module,
            via,
            error,
            platform,
        } => {
            let mut diagnostic = diagnose_resolve(error, env);
            let location = Location {
                module: module.clone(),
                via: via.clone(),
                platform: platform.clone(),
            };
            if let Some(line) = location.line() {
                // After the line that names the failure; "While fetching x:"
                // only introduces it.
                let message = &diagnostic.message;
                let at = (message.match_indices('\n').map(|(at, _)| at))
                    .find(|&at| {
                        let line = message[..at].rsplit('\n').next().unwrap_or_default();
                        !line.trim().is_empty() && !line.ends_with(':')
                    })
                    .unwrap_or(message.len());
                let (head, rest) = message.split_at(at);
                let rest = rest.trim_start_matches('\n');
                let separator = if rest.is_empty() { "" } else { "\n" };
                diagnostic.message = format!("{head}\n\n{line}\n{separator}{rest}");
            }
            diagnostic.location = Some(location);
            diagnostic
        }
        ResolveError::ArtifactNotFound {
            coord,
            searched,
            dropped_repos,
            classifier_like,
        } => {
            let rendered = report::render_dependency_not_found(
                coord,
                searched,
                dropped_repos,
                classifier_like.as_deref(),
            );
            Diagnostic::new(S::Resolution, "ARTIFACT_NOT_FOUND", rendered)
        }
        ResolveError::VersionConflict {
            coord,
            requested,
            selected,
        } => Diagnostic::new(
            S::Resolution,
            "VERSION_CONFLICT",
            report::render_version_conflict(coord, requested, selected),
        ),
        ResolveError::Pom(source @ rv_maven_model::PomError::SecretCoordinate { .. }) => {
            Diagnostic::plain(S::Config, "INVALID_POM", source.to_string())
        }
        // Maven builds a model raeva cannot lock the same way: a refusal.
        ResolveError::Pom(source) => Diagnostic::new(
            match source {
                rv_maven_model::PomError::Unlockable(_) => S::Config,
                _ => S::Resolution,
            },
            "INVALID_POM",
            report::render_pom_error(source),
        ),
        ResolveError::LocalPom { path, source } => {
            let mut rendered = report::render_local_pom_error(path, source);
            rendered.hints.splice(0..0, env.core_extension_hint());
            Diagnostic::new(S::Config, "INVALID_POM", rendered)
        }
        ResolveError::Config(_) => Diagnostic::plain(S::Config, "CONFIG", err.to_string()),
        ResolveError::UnrecordableScope { .. } => {
            Diagnostic::plain(S::Config, "INVALID_POM", err.to_string())
        }
        ResolveError::Io(_) => Diagnostic::plain(S::Failure, "IO", err.to_string()),
        ResolveError::InternalError(_) | ResolveError::MissingRepoClient => {
            Diagnostic::plain(S::Failure, "INTERNAL", err.to_string())
        }
        ResolveError::WorkspaceStalled { .. } => Diagnostic::new(
            S::Failure,
            "INTERNAL",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "This is a bug in raeva, not in your project; please report it with this message"
                        .to_string(),
                    format!(
                        "Set {} to raise the limit, or to 0 to disable the check",
                        crate::commands::sync::WORKSPACE_STALL_TIMEOUT_ENV
                    ),
                ],
            },
        ),
        ResolveError::UndefinedProperty { property, .. } => {
            let unread = rv_config::unread_jvm_option(property);
            let is_unread = unread.is_some();
            let (severity, code) = match rv_maven_model::jvm_owned(property) || unread.is_some() {
                true => (S::Config, "INVALID_POM"),
                false => (S::Resolution, "RESOLUTION"),
            };
            Diagnostic::new(
            severity,
            code,
            Rendered {
                message: err.to_string(),
                hints: vec![match property.as_str() {
                    property if is_unread => format!(
                        "mvn's JVM may take {property} from its options, where {}, which \
                         raeva cannot read exactly; write that option plainly, or define \
                         {property} on the command line of both raeva and mvn: \
                         -D{property}=<value>",
                        unread.as_deref().unwrap_or_default()
                    ),
                    property if property.starts_with("os.detected.") => format!(
                        "Only os-maven-plugin sets {property}, as a build extension, and this \
                         build does not load it, so Maven fails here too: declare \
                         kr.motd.maven:os-maven-plugin in <build><extensions> of a module, or \
                         define the value: {}",
                        command_line(&format!("sync -D{property}=<value>"))
                    ),
                    property if rv_maven_model::jvm_owned(property) => format!(
                        "Maven takes {property} from the JVM, which raeva does not read from \
                         the host or which differs across the hosts the lock covers, so a lock \
                         cannot follow it. Define it in .mvn/maven.config or on the command \
                         line: {}",
                        command_line(&format!("sync -D{property}=<value>"))
                    ),
                    _ => format!(
                        "Define it in .mvn/maven.config or on the command line: {}. In a Maven \
                         build a build extension or plugin that raeva does not run may set it. \
                         raeva resolves every reactor module, so one a build skips with -pl can \
                         still fail the sync",
                        command_line(&format!(
                            "sync -D{}=<value>",
                            rv_maven_types::bounded(property)
                        ))
                    ),
                }],
            },
        )
        }
        ResolveError::ReadsNoPom { .. } => Diagnostic::new(
            S::Resolution,
            "RESOLUTION",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "Declare a repository that serves this POM, as a <pluginRepository> for a \
                     plugin, or resolve as Maven 3.10 does, which reads each module's and \
                     plugin's POMs apart, with maven = \"3.10\" under [lock] in raeva.toml"
                        .to_string(),
                ],
            },
        ),
        ResolveError::OnePomPerVersion { .. } => Diagnostic::new(
            S::Resolution,
            "RESOLUTION",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "Declare one repository that serves this POM for every module and plugin \
                     that reads it"
                        .to_string(),
                ],
            },
        ),
        ResolveError::ReactorModuleUnordered { .. } => Diagnostic::new(
            S::Resolution,
            "RESOLUTION",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "Declare the reactor module as a <dependency> of the plugin in the POM \
                     that uses it, which makes Maven build it first"
                        .to_string(),
                ],
            },
        ),
        ResolveError::SharedDescriptorDiffers { .. } => Diagnostic::new(
            S::Resolution,
            "RESOLUTION",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "Declare the repository that serves this POM for every module and plugin \
                     that reads it, as a <pluginRepository> for a plugin. Where one finds no \
                     POM, resolving as Maven 3.10 does, with maven = \"3.10\" under [lock] in \
                     raeva.toml, also locks it"
                        .to_string(),
                ],
            },
        ),
        ResolveError::ConflictingCompanionPomBytes(_)
        | ResolveError::ConflictingSupportCompanionPom { .. }
        | ResolveError::ConflictingSupportPomBytes(_)
        | ResolveError::ConflictingResolvedPomBytes(_) => {
            let readers = match err {
                ResolveError::ConflictingResolvedPomBytes(_) => "all that read it",
                _ => "every module",
            };
            Diagnostic::new(
                S::Resolution,
                "RESOLUTION",
                Rendered {
                    message: err.to_string(),
                    hints: vec![format!(
                        "Make one repository serve this POM to {readers}: remove or restrict the \
                         <repository> that serves the other bytes in the POM that declares it, \
                         or take it off [security] transitive_repository_allowlist, or point a \
                         mirror at the repository you trust (a settings.xml <mirror>, or \
                         [[mirrors]] in config.toml, whose mirror_of is the other repository's \
                         id)"
                    )],
                },
            )
        }
        ResolveError::ConflictingPomPackagedBytes { .. } => Diagnostic::new(
            S::Resolution,
            "RESOLUTION",
            Rendered {
                message: err.to_string(),
                hints: vec![format!("Re-run '{}'", command_line("sync --update"))],
            },
        ),
        ResolveError::ParentBehindWrittenMirror { mirror, .. } => Diagnostic::new(
            S::Resolution,
            "INVALID_POM",
            Rendered {
                message: err.to_string(),
                hints: vec![format!(
                    "If mirror '{mirror}' holds the parent, add its URL as a repository in \
                     raeva.toml"
                )],
            },
        ),
        ResolveError::MirroredImportRepository { id, .. } => Diagnostic::new(
            S::Config,
            "REPOSITORY_CONFIG",
            Rendered {
                message: err.to_string(),
                hints: vec![format!(
                    "Declare repository '{id}' in the project POM or a settings profile, so \
                     the mirror serves it for the project"
                )],
            },
        ),
        ResolveError::RedeclaredRepository { .. } => Diagnostic::new(
            S::Config,
            "REPOSITORY_CONFIG",
            Rendered {
                message: err.to_string(),
                hints: vec!["Allow the redeclared URL with [security] \
                     transitive_repository_allowlist in config.toml, or give the project a \
                     mirror that serves both URLs"
                    .to_string()],
            },
        ),
        ResolveError::UnreadRepositoryAhead { id, .. } => Diagnostic::new(
            S::Config,
            "REPOSITORY_CONFIG",
            Rendered {
                message: err.to_string(),
                hints: vec![format!(
                    "Allow repository '{id}' with [security] transitive_repository_allowlist \
                     in config.toml, or declare it in the project POM"
                )],
            },
        ),
        ResolveError::RepositoryIdUnfollowed { .. } => Diagnostic::new(
            S::Config,
            "REPOSITORY_CONFIG",
            Rendered {
                message: err.to_string(),
                hints: vec!["Write the id out in that POM, or name its value in the \
                     <mirrorOf> of the mirror that should serve it"
                    .to_string()],
            },
        ),
        ResolveError::MirrorRouteSplit { .. } => Diagnostic::new(
            S::Config,
            "REPOSITORY_CONFIG",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "Give the URL without an expression, or name the repository's id in the \
                     <mirrorOf> of the mirror that should serve it, or exclude it with !id"
                        .to_string(),
                ],
            },
        ),
        ResolveError::NoSnapshotRepository { .. } => Diagnostic::new(
            S::Config,
            "REPOSITORY_CONFIG",
            Rendered {
                message: err.to_string(),
                hints: vec![
                    "Add the repository that publishes this SNAPSHOT to [[repositories]] in \
                     raeva.toml with snapshots = true, or to settings.xml with snapshots \
                     enabled, or depend on a released version"
                        .to_string(),
                ],
            },
        ),
        ResolveError::RelocationCycle(_)
        | ResolveError::UnmediatedCycle(_)
        | ResolveError::WorkspaceDependencyCycle { .. }
        | ResolveError::ReactorChoice { .. }
        | ResolveError::SplitListing { .. }
        | ResolveError::ConflictingArtifactBytes { .. }
        | ResolveError::MissingVersion { .. }
        | ResolveError::InvalidVersionRequirement { .. }
        | ResolveError::VersionNotFound { .. }
        | ResolveError::UnrecordedChoice { .. }
        | ResolveError::GraphLimitExceeded { .. }
        | ResolveError::MediationDiverged { .. }
        | ResolveError::UnrecordableSnapshotBuild { .. }
        | ResolveError::UnrecordablePomBuild { .. }
        | ResolveError::PluginSnapshot { .. }
        | ResolveError::RecordedSnapshot { .. }
        | ResolveError::UnorderedTestClasspath { .. }
        | ResolveError::ConflictingPluginBytes { .. }
        | ResolveError::UnrecordablePluginPom { .. }
        | ResolveError::UnreadableJar { .. }
        | ResolveError::MavenHome(_)
        | ResolveError::MavenData { .. }
        | ResolveError::Version(_) => {
            Diagnostic::plain(S::Resolution, "RESOLUTION", err.to_string())
        }
    }
}

/// Whether `err` lists how the repositories answered for the parent or BOM
/// it misses.
fn names_searched_model(err: &ResolveError) -> bool {
    match err {
        ResolveError::SearchedModel { .. } => true,
        ResolveError::Declared { error, .. } => names_searched_model(error),
        _ => false,
    }
}

fn diagnose_export(err: &ExportError, env: &HintEnv) -> Diagnostic {
    use ExitStatus as S;
    let sync = command_line("sync");
    let (status, code, hint) = match err {
        ExportError::StoreError(source) => {
            let rendered = report::render_store_error(source, env);
            return Diagnostic::new(S::Failure, "STORE", rendered);
        }
        ExportError::PinMismatch { .. } => (
            S::LockMismatch,
            "LOCKFILE_MISMATCH",
            Some(format!("Run '{sync}' first")),
        ),
        // A `--platforms` sync downloads only the platforms it names, and an
        // export covers every platform raeva.lock records.
        ExportError::MissingBlob { .. } => (
            S::LockMismatch,
            "LOCKFILE_MISMATCH",
            Some(format!(
                "Run '{sync}' to download the locked files of every platform in raeva.lock, then \
                 retry the export"
            )),
        ),
        // Every sync checks the stored files of raeva.lock and downloads a
        // damaged one again.
        ExportError::CorruptBlob { .. } => (
            S::LockMismatch,
            "LOCKFILE_MISMATCH",
            Some(format!(
                "Run '{sync}' to download the damaged file again, then retry the export"
            )),
        ),
        // Every sync that may reach the network restores the pinned bytes and
        // verifies the digest; `--offline` cannot.
        ExportError::MissingPinnedPom { .. } => (
            S::LockMismatch,
            "LOCKFILE_MISMATCH",
            Some(format!(
                "Run '{sync}' with network access to restore the locked POMs, then retry the export"
            )),
        ),
        // A sync through these settings fetches the files again and records
        // the route; `--offline` cannot.
        ExportError::FetchedElsewhere { .. } => (
            S::LockMismatch,
            "LOCKFILE_MISMATCH",
            Some(format!(
                "Run '{sync}' once with these settings and network access, so raeva fetches the \
                 locked files through the repositories and mirrors they name, then retry the \
                 export"
            )),
        ),
        ExportError::NotStored(_) => (
            S::LockMismatch,
            "LOCKFILE_MISMATCH",
            Some(format!(
                "Run '{sync}' with network access to download and check every locked file of \
                 every platform, then retry"
            )),
        ),
        ExportError::UnpinnedPom { .. } => (
            S::Config,
            "LOCKFILE_INVALID",
            Some(format!("Run '{sync} --update' to rewrite raeva.lock")),
        ),
        ExportError::ConflictingPinnedPom { .. }
        | ExportError::ConflictingPomPackagedPin { .. }
        | ExportError::ConflictingExportSources { .. } => (
            S::Config,
            "LOCKFILE_INVALID",
            Some(format!("Run '{sync}' to rewrite raeva.lock")),
        ),
        ExportError::EqualSpellings { coordinate, .. } => (
            S::Config,
            "LOCKFILE_INVALID",
            Some(format!(
                "Give {coordinate} one version in the project, such as in \
                 <dependencyManagement>, so that no range chooses between them. If raeva.lock \
                 was edited by hand, run '{sync} --update' to rewrite it"
            )),
        ),
        ExportError::UnversionedPlugin { .. } => (
            S::Config,
            "LOCKFILE_INVALID",
            Some(format!(
                "Set [plugins] lock = true in raeva.toml and run '{sync}', or give the plugin \
                 a version in the POM"
            )),
        ),
        ExportError::ConflictingMarkers { .. }
        | ExportError::SecretOrigin { .. }
        | ExportError::InvalidCoordinate(_)
        | ExportError::WindowsUnsafeName { .. }
        | ExportError::ShortNameAlias { .. } => (S::Config, "LOCKFILE_INVALID", None),
        // The coordinates are valid by now: a link inside the destination
        // leads out of it, or may to another directory there.
        ExportError::PathTraversal(_)
        | ExportError::LinkedDirectory(_)
        | ExportError::Destination { .. } => (S::Config, "LOCAL_REPOSITORY", None),
        ExportError::DestinationCollision { .. } => (
            S::Config,
            "LOCAL_REPOSITORY",
            Some(
                "--overwrite does not help, as both need that path; when one is a sources or \
                 javadoc file, export without --with-sources or --with-javadocs"
                    .to_string(),
            ),
        ),
        ExportError::CaseCollision { path, .. } | ExportError::PlanCaseCollision { path, .. } => {
            let metadata = path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.starts_with("maven-metadata-")
                    && (name.ends_with(".xml") || name.contains(".xml."))
            });
            let export = match err {
                ExportError::PlanCaseCollision { .. } => "--m2-path in place of --plan-json",
                _ => "--m2-path",
            };
            let hint = if metadata {
                format!(
                    "Rename the repositories so that their ids differ in more than letter case \
                     or Unicode normalization, or export with {export} to a volume that keeps \
                     the names apart"
                )
            } else {
                format!(
                    "Export with {export} to a volume that keeps the names apart: a \
                     case-sensitive one, though APFS treats names that differ only in Unicode \
                     normalization as one either way"
                )
            };
            (S::Config, "LOCAL_REPOSITORY", Some(hint))
        }
        ExportError::DestinationMismatch { .. } => (
            S::Failure,
            "EXPORT",
            Some("Rerun with --overwrite to replace it".to_string()),
        ),
        ExportError::UnreadableDestination { .. } => (
            S::Failure,
            "EXPORT",
            Some("Close what holds it, or rerun with --overwrite to replace it unread".to_string()),
        ),
        // `ExportError` is non-exhaustive: an error this build predates is a
        // plain export failure.
        _ => (S::Failure, "EXPORT", None),
    };
    let rendered = Rendered {
        message: format!("export error: {err}"),
        hints: hint.into_iter().collect(),
    };
    Diagnostic::new(status, code, rendered)
}

/// The ids whose credential sync takes from a settings.xml username and
/// password, as `AuthStore::lookup_auth` picks it: the first entry of a file
/// for the id decides, unless it has none of the fields raeva reads, when
/// the next file does.
fn settings_password_ids(config: &rv_config::Config) -> Vec<String> {
    let layers = config.auth_layers();
    let mut ids: Vec<String> = Vec::new();
    for id in layers
        .settings()
        .iter()
        .filter_map(|entry| entry.id.as_deref())
    {
        let picked = [layers.project(), layers.user(), layers.settings()]
            .into_iter()
            .enumerate()
            .filter_map(|(file, entries)| {
                let entry = entries
                    .iter()
                    .find(|entry| entry.id.as_deref() == Some(id))?;
                (entry.token.is_some() || entry.username.is_some() || entry.password.is_some())
                    .then_some((file == 2, entry))
            })
            .next();
        if matches!(picked, Some((true, entry)) if entry.token.is_none())
            && !ids.iter().any(|known| known == id)
        {
            ids.push(id.to_string());
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::{CliError, ExitStatus, HintEnv};
    use rv_repo::RepoError;
    use rv_resolver::ResolveError;

    /// Two hosts not reached for different reasons are said without one.
    #[test]
    fn hosts_unreached_for_different_reasons_name_neither_reason() {
        use crate::error::Refetch;
        let refused = || Refetch::Unreached(Some("connection refused".to_string()));
        let timed_out = Refetch::Unreached(Some("connection timed out".to_string()));
        assert_eq!(refused().and(refused()), refused());
        assert_eq!(refused().and(timed_out), Refetch::Unreached(None));
    }

    fn env() -> HintEnv {
        HintEnv {
            store_dir: Some("/home/u/.raeva/store".into()),
            user_config: Some("/home/u/.config/raeva/config.toml".into()),
            metadata_cache: Some("/home/u/.raeva/metadata.db".into()),
            settings_file: None,
            env_proxies: Vec::new(),
            file_proxies: Vec::new(),
            credential_scope: None,
            dropped_passwords: Vec::new(),
            core_extensions: Vec::new(),
        }
    }

    /// The metadata cache is `metadata.db` beside the store, not the cache
    /// directory, so deleting what its errors name clears it.
    #[test]
    fn metadata_cache_errors_name_metadata_db() {
        let paths = rv_config::ResolvedPaths::from_raeva_home("/home/u/raeva");
        assert_eq!(
            HintEnv::from_paths(Some(&paths)).metadata_cache_location(),
            paths.metadata_db_path().display().to_string()
        );
    }

    fn status(err: CliError) -> ExitStatus {
        err.diagnose(&env()).status
    }

    fn timeout() -> RepoError {
        RepoError::Transfer(std::io::Error::new(std::io::ErrorKind::TimedOut, "slow"))
    }

    /// A transient failure during resolution is a network failure, whether
    /// or not resolution recorded the repositories it searched.
    #[test]
    fn network_errors_under_resolution_exit_network() {
        assert_eq!(
            status(CliError::Resolve(ResolveError::Repo {
                coord: Some("g:a:1".to_string()),
                source: Box::new(timeout()),
                searched: Vec::new(),
            })),
            ExitStatus::Network
        );
        assert_eq!(status(CliError::Repo(timeout())), ExitStatus::Network);
    }

    /// docs/json-output.md lists every error code this file can give, once,
    /// and no other. Every `code` comes from a string literal here, so the
    /// codes are the upper-case literals above the tests.
    #[test]
    fn the_docs_list_exactly_the_error_codes() {
        let source =
            rv_test_support::fixtures::without_inline_test_module(include_str!("diagnose.rs"));
        let in_code: std::collections::BTreeSet<String> =
            rv_test_support::fixtures::uppercase_string_literals(&source)
                .into_iter()
                .map(|(_, code)| code.to_string())
                .collect();
        let documented = rv_test_support::fixtures::markdown_first_column(
            &rv_test_support::fixtures::workspace_file("docs/json-output.md"),
            "## Error codes",
        );
        let listed: std::collections::BTreeSet<String> = documented.iter().cloned().collect();
        assert_eq!(listed.len(), documented.len(), "a code is listed twice");
        assert_eq!(listed, in_code, "docs/json-output.md error table");
    }

    /// The Exit column of the error table in docs/json-output.md names every
    /// status this file gives a code: the status written beside the code
    /// in the same call or tuple, and for a repository error class, the
    /// class's status. A status of 1 for a code only `raeva vuln` gives is
    /// documented as the 2 that `raeva vuln` exits with.
    #[test]
    fn the_docs_give_the_exit_status_of_every_error_code() {
        use super::{ErrorClass, class_code};
        use rv_repo::IntegritySource;
        use strum::IntoEnumIterator;

        let documented: std::collections::BTreeMap<String, Vec<u8>> =
            rv_test_support::fixtures::markdown_table(
                &rv_test_support::fixtures::workspace_file("docs/json-output.md"),
                "## Error codes",
            )
            .into_iter()
            .map(|row| {
                let exits = row[1]
                    .split(|c: char| !c.is_ascii_digit())
                    .filter(|number| !number.is_empty())
                    .map(|number| number.parse::<u8>().expect("exit status"))
                    .collect();
                (row[0].clone(), exits)
            })
            .collect();
        let by_name: std::collections::BTreeMap<String, ExitStatus> = ExitStatus::iter()
            .map(|status| (format!("{status:?}"), status))
            .collect();
        let mut given: Vec<(String, ExitStatus)> = Vec::new();

        let source =
            rv_test_support::fixtures::without_inline_test_module(include_str!("diagnose.rs"));
        for (index, code) in rv_test_support::fixtures::uppercase_string_literals(&source) {
            let call = &source[..index];
            let call = &call[call.rfind('(').unwrap_or(0)..];
            let status = ["S::", "ExitStatus::"].iter().find_map(|prefix| {
                let at = call.rfind(prefix)?;
                let name: String = call[at + prefix.len()..]
                    .chars()
                    .take_while(char::is_ascii_alphanumeric)
                    .collect();
                by_name.get(&name).copied()
            });
            if let Some(status) = status {
                given.push((code.to_string(), status));
            }
        }
        let classes = [
            ErrorClass::Auth,
            ErrorClass::ProxyAuth,
            ErrorClass::Network,
            ErrorClass::Tls,
            ErrorClass::Config,
            ErrorClass::Integrity(IntegritySource::Sidecar),
            ErrorClass::Integrity(IntegritySource::LockPin),
            ErrorClass::NotFound,
            ErrorClass::Store,
            ErrorClass::Offline,
            ErrorClass::Lockfile,
            ErrorClass::Internal,
            ErrorClass::Other,
        ];
        for class in classes {
            // A new class fails to compile here until it is listed above.
            match class {
                ErrorClass::Auth
                | ErrorClass::ProxyAuth
                | ErrorClass::Network
                | ErrorClass::Tls
                | ErrorClass::Config
                | ErrorClass::Integrity(_)
                | ErrorClass::NotFound
                | ErrorClass::Store
                | ErrorClass::Offline
                | ErrorClass::Lockfile
                | ErrorClass::Internal
                | ErrorClass::Other => {}
            }
            given.push((class_code(class).to_string(), class.exit_status()));
        }

        assert!(given.len() > 40, "the scan found {} codes", given.len());
        for (code, status) in given {
            let exits = documented
                .get(&code)
                .unwrap_or_else(|| panic!("{code} is not documented"));
            let shown = if code == "VULNERABILITY_SERVICE" {
                status.of_failed_scan()
            } else {
                status
            };
            assert!(
                exits.contains(&shown.code()),
                "{code} exits {} ({status:?}), but docs/json-output.md gives {exits:?}",
                shown.code()
            );
        }
    }

    /// What each kind of error tells the user, pinned in a golden file: the
    /// code, the exit status, the message and the suggestions.
    #[test]
    fn errors_render_as_the_golden_file_shows() {
        use rv_export::ExportError as Export;
        use rv_maven_model::PomError;
        use rv_resolver::{DroppedRepo, RepoSearchStatus, RepoStatus};
        use rv_store::StoreError as Store;
        use rv_store::metadata_cache::CacheError as Cache;
        use rv_vuln::{FailedFetch, VulnError};
        use std::io::ErrorKind;

        let s = |text: &str| text.to_string();
        let io = |kind| std::io::Error::new(kind, "io detail");
        // The mirror `stored` at old.example, with a password in its URL,
        // or the repository itself for no id; the mirror `current` at the
        // same URL, or at new.example under the same id.
        // A 429 from the mirror at old.example, after the fetch's retries.
        let too_many = || RepoError::Retried {
            error: Box::new(RepoError::HttpStatus {
                status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                url: s("https://user:pw@old.example/m2/g/a/0/a-0.jar"),
                redirected_to: None,
                retry_after: None,
            }),
            attempts: 4,
        };
        let rerouted = |stored: &str, current: &str, files: usize| {
            let route = |id: &str, host: &str| rv_store::ServedRoute {
                repo_url: s("https://repo.example/m2/"),
                endpoint_url: match id {
                    "" => s("https://repo.example/m2/"),
                    _ => format!("https://user:pw@{host}.example/m2/"),
                },
                endpoint_id: s(id),
            };
            let host = if stored == current { "new" } else { "old" };
            rv_repo::Rerouted {
                stored: route(stored, "old"),
                current: route(current, host),
                files: (0..files)
                    .map(|n| {
                        rv_maven_types::ArtifactCoord::of(
                            rv_maven_types::Gav::new("g", "a", &n.to_string()),
                            "jar",
                            None,
                        )
                    })
                    .collect(),
            }
        };
        let sqlite = |code| rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None);
        let db = |code| Store::DbContext {
            ctx: s("open"),
            source: sqlite(code),
        };
        let pool = || Store::PoolError(s("busy"));
        let newer = |file: &str| Store::NewerDatabase {
            path: format!("/raeva/{file}").into(),
            found: 2,
            supported: 1,
        };
        let searched =
            |code| RepoSearchStatus::new("https://repo.example/m2/", RepoStatus::Http(code));
        let refused_with = |code, id: Option<&str>, sent| {
            let mut status = searched(code);
            let (id, url) = (id.map(s), s("https://repo.example/m2/"));
            status.refused_by = Some(rv_resolver::CredentialTarget {
                id,
                url,
                sent,
                redirect_target: false,
            });
            status
        };
        let refused = |code, id| refused_with(code, id, None);
        let sent = |id: &str, file, unset: &[&str]| {
            Some(rv_repo::SentCredential {
                id: Some(s(id)),
                file,
                unset_variables: unset.iter().map(|name| s(name)).collect(),
            })
        };
        let unset = sent("raeva", rv_repo::CredentialFile::Settings, &["RAEVA_TOKEN"]);
        let wrong = sent("raeva", rv_repo::CredentialFile::Settings, &[]);
        let user = sent("corp", rv_repo::CredentialFile::User, &[]);
        let repo = |source, searched| {
            ResolveError::Repo {
                coord: Some(s("g:a:1")),
                source: Box::new(source),
                searched,
            }
            .into()
        };
        let auth = |code| RepoError::Unauthorized {
            status: reqwest::StatusCode::from_u16(code).unwrap(),
            url: s("https://repo.example/m2/a.pom"),
            redirected_to: None,
            sent: None,
            kept: false,
        };
        let pinned = |mirror: Option<&str>, unlike| RepoError::ChecksumMismatch {
            subject: "g/a/1/a-1.pom".into(),
            artifact: None,
            expected: rv_maven_types::Digest::of_bytes(rv_maven_types::HashAlgorithm::Sha256, b"a"),
            actual: rv_maven_types::Digest::of_bytes(rv_maven_types::HashAlgorithm::Sha256, b"b"),
            check: rv_repo::IntegritySource::LockPin,
            served: Some(Box::new(rv_repo::Served {
                repo_id: Some(s("corp")),
                repo_url: s("https://repo.example/m2/"),
                mirror: mirror.map(s),
                unlike,
            })),
        };
        let pom = |err| CliError::Resolve(ResolveError::Pom(err));
        let malformed = || PomError::NotWellFormed {
            reason: "bad",
            line: 3,
        };
        let not_found = |coord: &str, searched| ResolveError::ArtifactNotFound {
            coord: s(coord),
            searched,
            dropped_repos: Vec::new(),
            classifier_like: None,
        };
        let mut dropped = not_found("g:a:1", vec![searched(404)]);
        if let ResolveError::ArtifactNotFound { dropped_repos, .. } = &mut dropped {
            for url in ["https://corp.example/a/", "https://corp.example/a"] {
                let declared_by = s("g:dep:1");
                let (releases_enabled, snapshots_enabled) = (true, false);
                dropped_repos.push(DroppedRepo {
                    url: s(url),
                    declared_by,
                    releases_enabled,
                    snapshots_enabled,
                    http_blocked: false,
                });
            }
            dropped_repos.push(DroppedRepo {
                url: s("http://old.example/m2/"),
                declared_by: s("g:legacy:1"),
                releases_enabled: true,
                snapshots_enabled: false,
                http_blocked: true,
            });
        }
        let fetch = |n, error| {
            let purls = (0..4).map(|p| format!("pkg:maven/g/a{p}@1")).collect();
            FailedFetch::new(format!("GHSA-{n}"), purls, std::sync::Arc::new(error))
        };
        let shared = (0..12)
            .map(|n| fetch(n, VulnError::InvalidResponse(s("x"))))
            .collect();
        let mixed = vec![
            fetch(1, VulnError::RateLimited { retry_after: None }),
            fetch(2, VulnError::InvalidPurl(s("x"))),
        ];
        let errors: Vec<CliError> = vec![
            Store::IoError(io(ErrorKind::StorageFull)).into(),
            Store::IoError(io(ErrorKind::QuotaExceeded)).into(),
            Store::IoError(io(ErrorKind::PermissionDenied)).into(),
            Store::IoError(io(ErrorKind::NotFound)).into(),
            Store::IoError(io(ErrorKind::Other)).into(),
            db(13).into(),
            db(14).into(),
            db(11).into(),
            db(1).into(),
            db(rusqlite::ffi::SQLITE_IOERR_SHMSIZE).into(),
            Store::IntegrityError(s("bad")).into(),
            Store::LockTimeout {
                path: "/raeva/store/.lock".into(),
                waited: std::time::Duration::from_secs(60),
                holder: rv_store::LockHolder::Process(s("pid 7")),
            }
            .into(),
            Store::LockTimeout {
                path: "/raeva/store/gc.lock".into(),
                waited: std::time::Duration::from_secs(60),
                holder: rv_store::LockHolder::StoreUsers,
            }
            .into(),
            newer("index.sqlite").into(),
            ResolveError::Store(pool()).into(),
            Export::StoreError(pool()).into(),
            RepoError::Cache(Cache::Db {
                ctx: s("read"),
                source: Box::new(sqlite(1)),
            })
            .into(),
            RepoError::Cache(Cache::Pool(s("x"))).into(),
            RepoError::Cache(Cache::Io(io(ErrorKind::Other))).into(),
            RepoError::Cache(Cache::Io(io(ErrorKind::StorageFull))).into(),
            RepoError::Cache(Cache::Setup(Box::new(pool()))).into(),
            RepoError::Cache(Cache::Setup(Box::new(newer("metadata.db")))).into(),
            RepoError::Cache(Cache::Setup(Box::new(db(
                rusqlite::ffi::SQLITE_IOERR_SHMSIZE,
            ))))
            .into(),
            RepoError::Store(pool()).into(),
            RepoError::UnpinnedLockRow(s("g:a:1")).into(),
            RepoError::InvalidMetadata(s("bad xml")).into(),
            RepoError::AuthSetup(s("no token")).into(),
            auth(407).into(),
            repo(auth(403), vec![refused(403, None)]),
            repo(auth(401), vec![refused(401, Some("9a\\b"))]),
            repo(auth(401), vec![refused_with(401, Some("raeva"), wrong)]),
            repo(auth(401), vec![refused_with(401, Some("raeva"), unset)]),
            repo(auth(403), vec![refused_with(403, Some("corp"), user)]),
            repo(pinned(None, None), Vec::new()),
            repo(
                pinned(
                    Some("https://gate.example/"),
                    Some(rv_repo::Unlike::HtmlForPom),
                ),
                Vec::new(),
            ),
            repo(timeout(), Vec::new()),
            repo(
                RepoError::HttpStatus {
                    status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                    url: s("https://repo.example/m2/a.pom"),
                    redirected_to: None,
                    retry_after: None,
                },
                Vec::new(),
            ),
            repo(
                RepoError::HttpStatus {
                    status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
                    url: s("https://repo.example/m2/a.pom"),
                    redirected_to: None,
                    retry_after: None,
                },
                vec![searched(500)],
            ),
            repo(RepoError::NoTransport, {
                let mut gems =
                    RepoSearchStatus::new("mavengem:https://rubygems.org", RepoStatus::Other);
                gems.repo_id = Some(s("mavengems"));
                vec![gems, searched(404)]
            }),
            pom(PomError::ParentNotFound(s("g"), s("p"), s("1-SNAPSHOT"))),
            pom(PomError::InvalidSystemPath(s("x"))),
            pom(malformed()),
            pom(PomError::MissingField("version")),
            ResolveError::LocalPom {
                path: s("app/pom.xml"),
                source: malformed(),
            }
            .into(),
            dropped.into(),
            not_found("g:a:1", Vec::new()).into(),
            ResolveError::Declared {
                module: s("app/pom.xml"),
                via: vec![s("g:dep:1")],
                error: Box::new(not_found(
                    "g:a:1",
                    vec![RepoSearchStatus::new(
                        "https://repo1.maven.org/maven2/",
                        RepoStatus::Http(404),
                    )],
                )),
                platform: None,
            }
            .into(),
            not_found("g:a:1", {
                let mut central =
                    RepoSearchStatus::new("https://repo1.maven.org/maven2/", RepoStatus::Http(404));
                central.served_by = Some(s("https://mirror.example/all/"));
                vec![central]
            })
            .into(),
            ResolveError::NoSnapshotRepository {
                coord: s("g:a:1.0-SNAPSHOT"),
                message: s("none of the configured repositories (central) have snapshots enabled"),
            }
            .into(),
            // Two declarations of Central behind different mirrors.
            not_found("g:a:1", {
                let mirrored = |url: &str, mirror: &str| {
                    let mut status = RepoSearchStatus::new(url, RepoStatus::Http(404));
                    status.served_by = Some(s(mirror));
                    status
                };
                vec![
                    mirrored(
                        "https://repo1.maven.org/maven2/",
                        "https://mirror.example/a/",
                    ),
                    mirrored(
                        "https://repo.maven.apache.org/maven2/",
                        "https://mirror.example/b/",
                    ),
                ]
            })
            .into(),
            ResolveError::Declared {
                module: s("app/pom.xml"),
                via: Vec::new(),
                error: Box::new(ResolveError::MissingVersion {
                    group_id: s("g"),
                    artifact_id: s("a"),
                }),
                platform: None,
            }
            .into(),
            ResolveError::MultipleArtifactErrors {
                first: Box::new(not_found("g:a:first", Vec::new())),
                rest: (0..12)
                    .map(|n| not_found(&format!("g:a:{n}"), Vec::new()))
                    .collect(),
            }
            .into(),
            ResolveError::VersionConflict {
                coord: s("g:a"),
                requested: s("1"),
                selected: s("2"),
            }
            .into(),
            ResolveError::Io(io(ErrorKind::Other)).into(),
            CliError::IoWithPath {
                path: "/p/raeva.lock".into(),
                source: io(ErrorKind::PermissionDenied),
            },
            ResolveError::InternalError(s("x")).into(),
            ResolveError::Plugin {
                plugin: s("plugin t:p:1-SNAPSHOT"),
                searched: Vec::new(),
                error: Box::new(ResolveError::PluginSnapshot {
                    coord: s("t:p:1-SNAPSHOT:jar"),
                }),
            }
            .into(),
            ResolveError::ConflictingPluginBytes {
                coord: s("t:p:1:jar"),
            }
            .into(),
            ResolveError::ConflictingResolvedPomBytes(Box::new(rv_resolver::ConflictingPom::new(
                "t:pp:1",
                ("https://ra.example/", "f98c"),
                ("https://rb.example/", "91dc"),
            )))
            .into(),
            ResolveError::ConflictingSupportPomBytes(Box::new(rv_resolver::ConflictingPom::new(
                "t:pp:1",
                ("a/pom.xml from https://ra.example/", "f98c"),
                ("b/pom.xml from https://rb.example/", "91dc"),
            )))
            .into(),
            ResolveError::WorkspaceStalled {
                modules: s("app"),
                stalled_for_secs: 9,
            }
            .into(),
            ResolveError::ConflictingPomPackagedBytes {
                coord: s("g:a"),
                artifact_sha256: s("1"),
                pom_sha256: s("2"),
            }
            .into(),
            ResolveError::RelocationCycle(s("a -> b")).into(),
            Export::PinMismatch {
                key: s("k"),
                expected: s("1"),
                actual: s("2"),
            }
            .into(),
            Export::MissingBlob { key: s("k") }.into(),
            Export::CorruptBlob {
                path: "/home/u/.raeva/store/blobs/1".into(),
                actual: s("2"),
                expected: s("1"),
            }
            .into(),
            Export::MissingPinnedPom {
                coordinate: s("k"),
                digest: s("1"),
            }
            .into(),
            Export::FetchedElsewhere {
                file: s("k"),
                digest: s("1"),
            }
            .into(),
            Export::UnpinnedPom { coordinate: s("k") }.into(),
            Export::InvalidCoordinate(s("k")).into(),
            Export::PathTraversal("x".into()).into(),
            Export::CaseCollision {
                first: s("A"),
                second: s("a"),
                path: "x".into(),
            }
            .into(),
            Export::PlanCaseCollision {
                first: s("A"),
                second: s("a"),
                path: "x".into(),
            }
            .into(),
            Export::DestinationMismatch {
                key: s("k"),
                path: "x".into(),
                expected: s("1"),
                actual: s("2"),
            }
            .into(),
            Export::IoError(io(ErrorKind::Other)).into(),
            CliError::VulnRecordsUnfetched { failures: shared },
            CliError::VulnerabilityScan(Box::new(CliError::VulnRecordsUnfetched {
                failures: mixed,
            })),
            CliError::Download {
                failures: vec![s("g:a:1: gone")],
                first: RepoError::NotFound(s("a").into()),
            },
            CliError::Download {
                failures: (0..12).map(|n| format!("g:a{n}:1: refused")).collect(),
                first: auth(401),
            },
            CliError::Rerouted {
                cause: Box::new(CliError::Download {
                    failures: Vec::new(),
                    first: timeout(),
                }),
                rerouted: vec![rerouted("q07-mirror-b", "q07-mirror-c", 4)],
                refetch: crate::error::Refetch::Unreached(None),
                whole: true,
            },
            CliError::Rerouted {
                cause: Box::new(CliError::Download {
                    failures: Vec::new(),
                    first: timeout(),
                }),
                rerouted: vec![
                    rerouted("q07-mirror-a", "q07-mirror-c", 3),
                    rerouted("q07-mirror-b", "q07-mirror-c", 1),
                ],
                refetch: crate::error::Refetch::Unreached(None),
                whole: true,
            },
            CliError::Rerouted {
                cause: Box::new(CliError::Download {
                    failures: Vec::new(),
                    first: timeout(),
                }),
                rerouted: vec![
                    rerouted("q07-mirror-b", "q07-mirror-c", 2),
                    rerouted("q07-mirror-b", "q07-mirror-d", 1),
                ],
                refetch: crate::error::Refetch::Unreached(None),
                whole: true,
            },
            CliError::Rerouted {
                cause: Box::new(CliError::Download {
                    failures: vec![s("g:b:1:jar: transfer failed: slow")],
                    first: timeout(),
                }),
                rerouted: vec![
                    rerouted("q07-mirror-b", "q07-mirror-c", 1),
                    rerouted("m", "m", 2),
                ],
                refetch: crate::error::Refetch::Unreached(None),
                whole: false,
            },
            CliError::Rerouted {
                cause: Box::new(RepoError::OfflineNotCached(s("g/a/1/a-1.pom")).into()),
                rerouted: vec![
                    rerouted("q07-mirror-b", "q07-mirror-c", 1),
                    rerouted("", "central", 2),
                ],
                refetch: crate::error::Refetch::Offline,
                whole: true,
            },
            CliError::Rerouted {
                cause: Box::new(repo(
                    RepoError::OfflineNotCached(s("g/b/1/b-1.pom")),
                    Vec::new(),
                )),
                rerouted: vec![rerouted("q07-mirror-b", "q07-mirror-c", 2)],
                refetch: crate::error::Refetch::Offline,
                whole: false,
            },
            CliError::Rerouted {
                cause: Box::new(repo(timeout(), Vec::new())),
                rerouted: vec![rerouted("m", "m", 2)],
                refetch: crate::error::Refetch::Unreached(None),
                whole: false,
            },
            CliError::Rerouted {
                cause: Box::new(CliError::Download {
                    failures: Vec::new(),
                    first: too_many(),
                }),
                rerouted: vec![rerouted("q07-mirror-b", "q07-mirror-c", 4)],
                refetch: crate::error::Refetch::of(&too_many()),
                whole: true,
            },
            CliError::PlatformMissing {
                platform: s("linux-x86_64"),
                recorded: vec![s("darwin-arm64")],
                frozen: false,
                offline: false,
            },
            CliError::PlatformMissing {
                platform: s("linux-x86_64"),
                recorded: vec![s("macos-aarch64"), s("windows-x86_64")],
                frozen: true,
                offline: false,
            },
            CliError::OtherPlatformOrigin {
                file: s("org.test:s:1:jar"),
                repo: s("https://repo-b.example/"),
                platforms: vec![s("windows-x86_64")],
            },
            CliError::LockfileTooNew {
                found: 10,
                expected: 9,
                path: None,
            },
            CliError::LockfileMissing {
                path: "/p/raeva.lock".into(),
                sync_creates: true,
                project: None,
            },
            CliError::ProjectFileMissing {
                path: "pom.xml".into(),
            },
            CliError::LockfileBusy {
                project_root: "p".into(),
                source: io(ErrorKind::TimedOut),
            },
            io(ErrorKind::Other).into(),
            CliError::Sbom(rv_sbom::SbomError::InvalidComponent(s("x"))),
            CliError::Message(s("plain")),
            CliError::Usage(s("x")),
            CliError::UnreplayedLock {
                details: s("raeva cannot write raeva.lock: resolved again, pom.xml differs"),
                cause: None,
            },
            CliError::RepositoryOriginAlias {
                origin: s("./repo/"),
                first: s("a"),
                second: s("b"),
            },
            CliError::DoctorChecksFailed {
                failed: 1,
                status: ExitStatus::Partial,
            },
        ];
        // A project that loads a core extension, which may make a module
        // with no pom.xml or a version no POM gives.
        let extended = HintEnv {
            core_extensions: vec![s("org.eclipse.tycho:tycho-build")],
            ..env()
        };
        let with_extension: Vec<CliError> = vec![
            CliError::InvalidProjectInput {
                path: "/p/pom.xml".into(),
                reason: s("child module `a` (a/pom.xml) declared by pom.xml does not exist"),
            },
            ResolveError::LocalPom {
                path: s("/p/pom.xml"),
                source: PomError::InvalidModel(s(
                    "'version' must be a constant version but is '${dynamic.version}'.",
                )),
            }
            .into(),
        ];
        let rendered: Vec<String> = (errors.iter().map(|err| (err, env())))
            .chain(with_extension.iter().map(|err| (err, extended.clone())))
            .map(|(err, env)| {
                let diagnostic = err.diagnose(&env);
                format!(
                    "{} {:?}\n{}",
                    diagnostic.code,
                    diagnostic.status,
                    diagnostic.human()
                )
            })
            .collect();
        let golden = rv_test_support::fixtures::path("error-golden/diagnostics.txt");
        rv_test_support::golden::assert_golden(&golden, &rendered.join("\n----\n"));
    }
}
