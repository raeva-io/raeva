use rv_maven_types::bounded;
use thiserror::Error;

pub(crate) type Result<T> = std::result::Result<T, ResolveError>;

/// One repository a failed lookup tried, and how it answered. Not-found and
/// repository errors carry one per repository, in the order they were tried.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepoSearchStatus {
    /// The repository's URL as configured or declared, before mirror
    /// substitution. Not redacted: it can hold userinfo, so pass it through
    /// [`rv_config::redact_url`] before showing it.
    pub repo_url: String,
    /// The repository's id as configured or declared, which a settings.xml
    /// `<mirrorOf>` names; `None` when it has none.
    pub repo_id: Option<String>,
    /// How the repository answered.
    pub status: RepoStatus,
    /// The repository that answered 401 or 403, after mirror substitution:
    /// its id and URL are the ones credentials are looked up under, which
    /// differ from `repo_url` when a mirror served the request.
    pub refused_by: Option<CredentialTarget>,
    /// The URL of the mirror the request went to, when one served
    /// `repo_url`. Not redacted.
    pub served_by: Option<String>,
    /// The origin, scheme, host and port, of a redirect raeva refused to
    /// follow from it.
    pub redirect_refused: Option<String>,
}

/// The id and endpoint a credential would have to be stored under, and the
/// credential the refused request carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialTarget {
    /// The repository or mirror id, `None` when it declares none.
    pub id: Option<String>,
    /// The repository or mirror URL, not redacted.
    pub url: String,
    /// The credential sent, `None` when the request carried none.
    pub sent: Option<rv_repo::SentCredential>,
    /// Whether it answered a redirect to another origin rather than the
    /// repository searched; [`Self::id`] is then `None` and [`Self::url`]
    /// the redacted URL it answered for.
    pub redirect_target: bool,
}

impl RepoSearchStatus {
    /// A status for `repo_url` with no refusing repository recorded.
    pub fn new(repo_url: impl Into<String>, status: RepoStatus) -> Self {
        Self {
            repo_url: repo_url.into(),
            repo_id: None,
            status,
            refused_by: None,
            served_by: None,
            redirect_refused: None,
        }
    }

    pub(crate) fn from_error(repo_url: impl Into<String>, err: &rv_repo::RepoError) -> Self {
        let mut status = Self::new(repo_url, RepoStatus::from_repo_error(err));
        if let rv_repo::RepoError::RedirectRejected { target, .. } = err.cause() {
            status.redirect_refused.clone_from(target);
        }
        status
    }

    /// Record a failed fetch from `repo`, naming the mirror the request went
    /// to, if any, and the repository that served it, after mirroring, when
    /// the failure was an authentication refusal.
    pub(crate) fn from_fetch_error(
        repo: &rv_repo::Repository,
        err: &rv_repo::RepoError,
        effective_repository: impl FnOnce(&rv_repo::Repository) -> rv_repo::Repository,
    ) -> Self {
        let mut status = Self::from_error(repo.url.as_str(), err);
        status.repo_id = repo.id.clone();
        let served_by = effective_repository(repo);
        if served_by.url != repo.url {
            status.served_by = Some(served_by.url.clone());
        }
        if let rv_repo::RepoError::Unauthorized {
            status: code,
            sent,
            url,
            ..
        } = err
            && matches!(code.as_u16(), 401 | 403)
        {
            let origin = |url: &str| url::Url::parse(url).ok().map(|url| url.origin());
            let redirect_target = origin(url) != origin(&served_by.url);
            status.refused_by = Some(match redirect_target {
                true => CredentialTarget {
                    id: None,
                    url: url.clone(),
                    sent: sent.as_deref().cloned(),
                    redirect_target,
                },
                false => CredentialTarget {
                    id: served_by.id,
                    url: served_by.url,
                    sent: sent.as_deref().cloned(),
                    redirect_target,
                },
            });
        }
        status
    }
}

/// A transitive repository ignored by the default-deny policy.
/// Not-found errors include it when its declaring POM is on the dependency path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedRepo {
    /// The repository URL as the POM declared it, not redacted.
    pub url: String,
    /// `group:artifact:version` of the POM that declared the repository.
    pub declared_by: String,
    /// Whether the declaration enables releases.
    pub releases_enabled: bool,
    /// Whether the declaration enables snapshots.
    pub snapshots_enabled: bool,
    /// Whether it was refused as plain HTTP to a host that is not
    /// loopback, rather than for being transitive.
    pub http_blocked: bool,
}

/// How one repository answered a request, as a not-found or repository
/// error lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RepoStatus {
    /// An HTTP status code.
    Http(u16),
    /// The request or the body transfer timed out.
    Timeout,
    /// The TLS handshake or certificate check failed.
    Tls,
    /// No connection could be made.
    Connect,
    /// Any other transport failure, including a body transfer cut short.
    Network,
    /// Credentials for the repository could not be set up.
    Auth,
    /// The repository's `maven-metadata.xml` was malformed or lacked the
    /// data the lookup needed.
    InvalidMetadata,
    /// A local I/O failure while handling the response.
    Io,
    /// A failure that fits none of the other kinds.
    Other,
    /// A remote repository filter kept the request from the repository.
    Filtered,
    /// The 404 an earlier run met, which the metadata cache kept: the
    /// repository was not asked again.
    KeptNotFound,
}

impl std::fmt::Display for RepoStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(code) => write!(f, "{code}"),
            Self::Timeout => f.write_str("timeout"),
            Self::Tls => f.write_str("TLS error"),
            Self::Connect => f.write_str("connect error"),
            Self::Network => f.write_str("network error"),
            Self::Auth => f.write_str("auth error"),
            Self::InvalidMetadata => f.write_str("invalid metadata"),
            Self::Io => f.write_str("I/O error"),
            Self::Other => f.write_str("error"),
            Self::Filtered => f.write_str("not allowed by the remote repository filters"),
            Self::KeptNotFound => f.write_str("404, remembered from an earlier run"),
        }
    }
}

impl RepoStatus {
    pub(crate) fn from_repo_error(err: &rv_repo::RepoError) -> Self {
        if err.is_filtered() {
            return RepoStatus::Filtered;
        }
        if err.is_kept_miss() {
            return RepoStatus::KeptNotFound;
        }
        if let Some(code) = err.status_code() {
            return RepoStatus::Http(code);
        }

        match err.cause() {
            rv_repo::RepoError::Http(err) if err.is_timeout() => RepoStatus::Timeout,
            rv_repo::RepoError::Http(err) if rv_http::tls_cause(err).is_some() => RepoStatus::Tls,
            rv_repo::RepoError::Http(err) if err.is_connect() => RepoStatus::Connect,
            rv_repo::RepoError::Http(_) => RepoStatus::Network,
            rv_repo::RepoError::Transfer(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                RepoStatus::Timeout
            }
            rv_repo::RepoError::Transfer(_) => RepoStatus::Network,
            rv_repo::RepoError::AuthSetup(_) => RepoStatus::Auth,
            rv_repo::RepoError::InvalidMetadata(_) => RepoStatus::InvalidMetadata,
            rv_repo::RepoError::Io(_) => RepoStatus::Io,
            _ => RepoStatus::Other,
        }
    }
}

/// Which parts of a reactor disagreed about a POM's bytes, and what each one
/// resolved.
///
/// Boxed into the `Conflicting*PomBytes` variants: five inline `String`s would
/// make every `Result` in the crate wider for the sake of one error nobody
/// hits twice.
#[derive(Debug)]
#[non_exhaustive]
pub struct ConflictingPom {
    /// The POM's bare `g:a:v`.
    pub coord: String,
    /// Where the first observation came from: a reactor module path, or a
    /// `platform/module` pair when the two sides are on different platforms,
    /// and the repository that served it. Within one resolution, the
    /// repository alone, empty where none had the POM.
    pub first_origin: String,
    /// Where the second observation came from, in the same form.
    pub second_origin: String,
    /// SHA-256 of the first origin's bytes, as 64 lowercase hex characters.
    pub first_sha256: String,
    /// SHA-256 of the second origin's bytes, in the same form.
    pub second_sha256: String,
}

impl ConflictingPom {
    /// `coord`'s POM as `first` and `second` observed it: each where it came
    /// from and the SHA-256 of its bytes.
    pub fn new(coord: &str, first: (&str, &str), second: (&str, &str)) -> Self {
        Self {
            coord: coord.to_string(),
            first_origin: first.0.to_string(),
            second_origin: second.0.to_string(),
            first_sha256: first.1.to_string(),
            second_sha256: second.1.to_string(),
        }
    }
}

/// Why a resolution, or assembling resolutions into lock rows, failed.
#[derive(Debug, Error)]
pub enum ResolveError {
    /// Hard version ranges (`[1.0]`, `[1.0,2.0)`) requested for one group
    /// and artifact leave no acceptable version: no candidate seen so far
    /// satisfies all of them.
    #[error(
        "version conflict for {}: requested {}, selected {}",
        bounded(coord),
        bounded(requested),
        bounded(selected)
    )]
    VersionConflict {
        /// `group:artifact` of the conflicting dependency.
        /// The artifact coordinate as raeva.lock records it.
        coord: String,
        /// The hard requirement of the declaration that failed.
        requested: String,
        /// The version selected before that declaration.
        selected: String,
    },
    /// Following `<relocation>` elements returned to a coordinate already
    /// on the chain. Holds the chain, coordinates joined by ` -> `.
    #[error("relocation cycle detected: {0}")]
    RelocationCycle(String),
    /// A reactor module links, directly or transitively, to a module that
    /// links back to it: through a dependency, a parent, or in the 3.10 mode
    /// an import, as Maven's `ProjectSorter` links them, also when a build
    /// plugin or extension link it added first is on the cycle.
    #[error("workspace dependency cycle detected: {cycle}")]
    WorkspaceDependencyCycle {
        /// `group:artifact` of each module on the cycle, joined by ` -> `,
        /// ending where it starts.
        cycle: String,
    },
    /// A range that Maven resolves among reactor modules by what raeva does
    /// not know while it collects: the order the reactor builds them in, or
    /// what a module's build has attached.
    #[error(
        "{} {} resolves among reactor modules {}, and raeva cannot match \
         Maven's choice here: {reason}",
        bounded(coord),
        bounded(requested),
        modules.join(", ")
    )]
    ReactorChoice {
        /// The `group:artifact` requested.
        coord: String,
        /// The range as requested.
        requested: String,
        /// The POM path of each module Maven may choose.
        modules: Vec<String>,
        /// Why Maven's choice depends on that.
        reason: String,
    },
    /// One repository id, after mirror selection, listed different versions
    /// of one `group:artifact` at two URLs. Maven keeps one listing per id.
    #[error(
        "repository id {} lists different versions of {} at {}: Maven keeps one version \
         list per repository id, taken from the URL of the module that reads it first, so \
         raeva cannot lock its choice; give the repositories distinct ids, or use one URL",
        bounded(id),
        bounded(coord),
        urls.join(" and ")
    )]
    SplitListing {
        /// The repository id.
        id: String,
        /// The `group:artifact` listed.
        coord: String,
        /// The URLs, sorted, with credentials redacted.
        urls: Vec<String>,
    },
    /// Two modules of one platform resolved different bytes for one artifact
    /// coordinate; a platform's artifact rows are shared, so raeva.lock cannot
    /// pin both. Returned by [`crate::lock::assemble`].
    #[error(
        "artifact {coord} resolved to different bytes in reactor modules \
         {first_origin} ({first_blob}) and {second_origin} ({second_blob}); Maven reuses the \
         copy of whichever module resolves it first in the build, so one lockfile cannot pin both"
    )]
    ConflictingArtifactBytes {
        /// The artifact coordinate as raeva.lock records it.
        coord: String,
        /// POM path of the module whose row was recorded first, and the
        /// repository, redacted, that served its bytes.
        first_origin: String,
        /// POM path of the module that disagreed, and its repository.
        second_origin: String,
        /// SHA-256 (the content-store blob id) of the first module's bytes.
        first_blob: String,
        /// SHA-256 of the second module's bytes.
        second_blob: String,
    },
    /// Two modules fetched different bytes for one parent or imported BOM.
    /// Returned by [`crate::lock::assemble`].
    #[error(
        "support POM {} (parent or imported BOM) resolved to different bytes in reactor \
         modules {} ({}) and {} ({}); one lockfile cannot pin both",
        .0.coord, .0.first_origin, .0.first_sha256, .0.second_origin, .0.second_sha256
    )]
    ConflictingSupportPomBytes(Box<ConflictingPom>),
    /// In the Maven 3.9 mode, two modules read different POMs for one
    /// artifact, or one read none and the other one that is not empty, or a
    /// module and a plugin set, or two plugin sets, read it in any two ways:
    /// Maven 3.9 reuses one reading for all, depending on the build's order.
    /// Returned by [`crate::lock::assemble`] for two modules.
    #[error(
        "{}; Maven 3.9 reuses the reading of whichever resolves it first, so the order of \
         the build, -T and -pl decide what both get{}",
        descriptor_reads(coord, first, poms.0.as_deref(), second, poms.1.as_deref()),
        idle.as_deref().map(idle_reader).unwrap_or_default()
    )]
    SharedDescriptorDiffers {
        /// The artifact read both ways.
        coord: String,
        /// The module or plugin set that read it first in order.
        first: String,
        /// The other one.
        second: String,
        /// The POM each read, as its digest and where known the repository
        /// that served it, `None` for none.
        poms: Box<(Option<String>, Option<String>)>,
        /// The one of them that is a plugin a module declares with no
        /// execution, no `<extensions>` and no binding from its packaging.
        idle: Option<Box<str>>,
    },
    /// One module read a POM as a support POM, a parent, an imported BOM
    /// or a losing version's, and another resolved the same file as an
    /// artifact's with other bytes. Returned by [`crate::lock::assemble`].
    #[error(
        "{coord} has one POM for {support_module} and another for {row_module}; Maven has one \
         local-repository path per coordinate, so one lockfile cannot pin both"
    )]
    ConflictingSupportCompanionPom {
        /// The POM's bare `g:a:v`.
        coord: String,
        /// The module that read it as a support POM.
        support_module: String,
        /// The module whose dependency rows pin the other bytes.
        row_module: String,
    },
    /// Two modules, possibly on different platforms, parsed different
    /// companion `.pom` bytes for one `g:a:v`, each origin with the
    /// repository that served it. Returned by [`crate::lock::assemble`].
    #[error(
        "companion POM for {} resolved to different bytes in {} ({}) and {} ({}); \
         Maven reuses the copy of whichever module resolves it first in the build, so one \
         lockfile cannot pin both",
        .0.coord, .0.first_origin, .0.first_sha256, .0.second_origin, .0.second_sha256
    )]
    ConflictingCompanionPomBytes(Box<ConflictingPom>),
    /// A `pom`-packaged dependency without a classifier resolved different
    /// bytes for its artifact and its companion POM, which are one file in
    /// Maven's layout.
    #[error(
        "pom-packaged dependency {coord} resolved its artifact to {artifact_sha256} and its \
         companion POM to {pom_sha256}, but for packaging=pom those are the same Maven file; \
         one lockfile row cannot pin both"
    )]
    ConflictingPomPackagedBytes {
        /// The resolved coordinate.
        coord: String,
        /// SHA-256 of the artifact bytes.
        artifact_sha256: String,
        /// SHA-256 of the companion POM bytes.
        pom_sha256: String,
    },
    /// One module's resolution fetched a POM more than once and got
    /// different bytes back.
    #[error(
        "POM {} was fetched more than once during resolution and returned different \
         bytes ({}, {}); one lockfile cannot pin both",
        .0.coord,
        served_by(&.0.first_sha256, &.0.first_origin),
        served_by(&.0.second_sha256, &.0.second_origin)
    )]
    ConflictingResolvedPomBytes(Box<ConflictingPom>),
    /// No repository had the metadata or the file for `coord`, and none
    /// failed in a way that [`ResolveError::Repo`] reports instead.
    #[error("artifact not found: {coord}")]
    ArtifactNotFound {
        /// `group:artifact` when version metadata was missing, the full
        /// coordinate when a file was.
        coord: String,
        /// Each repository tried, in order. Empty when the error does not
        /// come from a fetch, such as a resolved node left without a pin.
        searched: Vec<RepoSearchStatus>,
        /// Ignored transitive repositories declared on the path to `coord`.
        dropped_repos: Vec<DroppedRepo>,
        /// os-maven-plugin's `os.detected.classifier` for the platform, when
        /// the missing file's classifier is exactly that with the
        /// `os.detection.classifierWithLikes` entry the plugin appends on
        /// this machine.
        classifier_like: Option<String>,
    },
    /// A dependency declares no `<version>` and neither dependency
    /// management nor a platform constraint supplies one.
    #[error(
        "missing version for dependency {}:{}",
        bounded(group_id),
        bounded(artifact_id)
    )]
    MissingVersion {
        /// The dependency's group id.
        group_id: String,
        /// The dependency's artifact id.
        artifact_id: String,
    },
    /// A `<version>` that is neither a version, a range, nor `RELEASE` /
    /// `LATEST`, or uses dynamic syntax raeva does not support.
    #[error(
        "invalid version requirement for {}: {}",
        bounded(coord),
        bounded(value)
    )]
    InvalidVersionRequirement {
        /// `group:artifact` of the dependency.
        coord: String,
        /// The requirement as written, trimmed.
        value: String,
    },
    /// A dependency's coordinate still holds a `${...}` once its POM is
    /// interpolated: no property defines the name.
    #[error(
        "property {} is not defined: {} declares {}",
        bounded(property),
        bounded(declared_by),
        bounded(coord)
    )]
    UndefinedProperty {
        /// The dependency's coordinate as interpolated.
        coord: String,
        /// The first name left undefined.
        property: String,
        /// The POM that declares the dependency: a project POM's path or a
        /// `group:artifact:version`.
        declared_by: String,
    },
    /// Version metadata was found but no listed version satisfies the
    /// requirement.
    #[error(
        "no available version for {} matching {}",
        bounded(coord),
        bounded(requirement)
    )]
    VersionNotFound {
        /// `group:artifact` of the dependency.
        coord: String,
        /// The requirement nothing matched.
        requirement: String,
    },
    /// A frozen replay offers each use of a range, `RELEASE`, `LATEST` or
    /// a plugin without a version only the choice raeva.lock records for
    /// it, and it records none for this one.
    #[error(
        "raeva.lock records no version of {} for {}",
        bounded(coord),
        bounded(requirement)
    )]
    UnrecordedChoice {
        /// `group:artifact` of the dependency, parent or plugin.
        coord: String,
        /// The use: `the range [2,3)`, `the parent range [1,3)`, `RELEASE`,
        /// or a plugin or build extension declared without a version.
        requirement: String,
    },
    /// The dependency graph reached one of the solver's fixed bounds, which
    /// stop a hostile or runaway graph from growing without limit.
    #[error("dependency graph exceeds {limit} {what} at {}", bounded(coord))]
    GraphLimitExceeded {
        /// What the bound counts.
        what: &'static str,
        /// The bound that was reached.
        limit: u64,
        /// `group:artifact` of the declaration past the bound.
        coord: String,
    },
    /// In the 3.9 mode, conflict resolution left a cycle of dependencies in
    /// the graph, through a node of a group it had not gathered, which
    /// Maven 3.9's resolver walks without end. Holds the cycle,
    /// coordinates joined by ` -> `.
    #[error(
        "Maven 3.9 fails on this graph with a StackOverflowError: conflict resolution leaves \
         the cycle {} in it, which its resolver walks without end; Maven 3.10 resolves it, \
         under [lock] maven = \"3.10\"",
        bounded(.0)
    )]
    UnmediatedCycle(String),
    /// Declarations kept overturning the winner of one artifact, so its
    /// mediation has no version to settle on.
    #[error(
        "mediation of {} did not settle after {changes} changes of its version",
        bounded(coord)
    )]
    MediationDiverged {
        /// `group:artifact` of the dependency.
        coord: String,
        /// The bound on winner changes that was reached.
        changes: u32,
    },
    /// A resolution step that needs the network ran without a repository
    /// client. [`crate::Resolver`] always holds one, so this marks a bug.
    #[error("repository client missing from resolve context")]
    MissingRepoClient,
    /// A `-SNAPSHOT` version is needed and no configured repository enables
    /// snapshots.
    #[error(
        "no snapshot-enabled repository available for {}: {message}",
        bounded(coord)
    )]
    NoSnapshotRepository {
        /// The snapshot coordinate.
        coord: String,
        /// Which repositories were considered (ids bounded), and the fix.
        message: String,
    },
    /// A timestamped snapshot's build number does not fit the `u32` raeva.lock
    /// stores.
    #[error(
        "snapshot {} has a build number above {}, which raeva.lock cannot record",
        bounded(coord),
        u32::MAX
    )]
    UnrecordableSnapshotBuild {
        /// The resolved snapshot coordinate.
        coord: String,
    },
    /// A SNAPSHOT's metadata names a POM build raeva.lock cannot record as
    /// a timestamp and a build number, such as `1-abc-02`, whose padded
    /// number names another file when written back.
    #[error(
        "the metadata of {} names the POM build {}, which raeva.lock cannot record as a \
         timestamp and a build number",
        bounded(coord),
        bounded(build)
    )]
    UnrecordablePomBuild {
        /// The SNAPSHOT coordinate.
        coord: String,
        /// The POM version the metadata names.
        build: String,
    },
    /// A dependency has a scope Maven keeps as written and raeva.lock
    /// cannot record, such as one with a control character.
    #[error(
        "{}, a dependency of {}, has the scope {}, which Maven keeps as written and \
         raeva.lock cannot record: a scope Maven does not know must be 1 to 255 characters, \
         without control or invisible characters",
        bounded(dependency),
        bounded(parent),
        rv_maven_types::quoted(scope)
    )]
    UnrecordableScope {
        /// The dependency's coordinate.
        dependency: String,
        /// The coordinate of the node it is a dependency of.
        parent: String,
        /// The scope, as declared.
        scope: String,
    },
    /// Configuration could not be used, including a root `pom.xml` over the
    /// project input size limit.
    #[error("config error: {0}")]
    Config(#[from] rv_config::ConfigError),
    /// The content store failed.
    #[error("store error: {0}")]
    Store(#[from] rv_store::StoreError),
    /// A repository failed in a way other than not having the file, such as
    /// a refusal, a transport error or a bad checksum.
    #[error("repo error: {source}")]
    Repo {
        /// The coordinate being fetched, when the failure concerns a file or metadata.
        coord: Option<String>,
        /// The repository failure being reported.
        #[source]
        source: Box<rv_repo::RepoError>,
        /// Each repository tried, in order.
        searched: Vec<RepoSearchStatus>,
    },
    /// A POM, one of its parents or an imported BOM could not be parsed or
    /// built into a model, or a remote parent of the root declares a
    /// repository whose URL scheme is not `http`, `https` or `file`.
    #[error("pom error: {0}")]
    Pom(#[from] rv_maven_model::PomError),
    /// A reactor module's own `pom.xml` could not be parsed or built into a
    /// model: invalid build coordinates, a `system` dependency without an
    /// absolute `<systemPath>`, a property cycle, a `<parent>` that keeps a
    /// `${...}`, or a repository it or a local parent declares whose URL
    /// scheme is not `http`, `https` or `file`.
    #[error("invalid pom.xml at {path}: {source}")]
    LocalPom {
        /// The module POM's path, [`crate::Workspace::root`] joined with the
        /// module's, as [`std::path::Path::display`] prints it.
        path: String,
        /// What is wrong with it.
        #[source]
        source: rv_maven_model::PomError,
    },
    /// A version string could not be parsed.
    #[error("version error: {0}")]
    Version(#[from] rv_maven_types::VersionError),
    /// A local read failed, such as the root `pom.xml` being missing or
    /// unreadable.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// The all-reactor resolution raised no progress event for
    /// `stalled_for_secs`: no module started or finished a phase, no request
    /// was attempted, no response or failure came back, no blob was verified,
    /// no support POM was written. That is not slowness (real work raises
    /// events as it goes, and a failing repository raises them too); it means
    /// the resolution can no longer make progress, so this fails loudly
    /// instead of hanging a build forever.
    #[error(
        "reactor resolution stalled: no progress for {stalled_for_secs}s while resolving {modules}"
    )]
    WorkspaceStalled {
        /// The modules that were still in flight, comma separated. Empty when
        /// the stall happened between phases.
        modules: String,
        /// How long nothing happened, in whole seconds.
        stalled_for_secs: u64,
    },
    /// A state the resolver's stages should rule out, such as a resolved
    /// artifact with no companion POM recorded, a module whose model
    /// resolves to another GAV than discovery found, or a cancelled
    /// resolution task. Holds the description.
    #[error("internal error: {0}")]
    InternalError(String),
    /// A parent or imported BOM that no repository served, and how each
    /// searched repository answered: for a BOM always, for a parent when a
    /// remote repository filter kept one of them out.
    #[error("{error}")]
    SearchedModel {
        /// The parent or BOM not found.
        error: Box<ResolveError>,
        /// Each repository searched for it, in order.
        searched: Vec<RepoSearchStatus>,
    },
    /// A failure that concerns one declared dependency, with where it is
    /// declared.
    #[error("{error}")]
    Declared {
        /// The POM path, relative to the reactor root, of the module whose
        /// graph failed. Empty until the reactor pass names it.
        module: String,
        /// `group:artifact:version` of each POM from the module's direct
        /// dependency down to the one that declares the failed dependency.
        /// Empty when the module declares it.
        via: Vec<String>,
        /// The failure itself.
        error: Box<ResolveError>,
        /// The platform whose resolution failed, named when a run resolves
        /// several.
        platform: Option<String>,
    },
    /// A plugin set's class path holds a SNAPSHOT build, which the plugin
    /// tables do not pin.
    #[error("{coord} is a SNAPSHOT build, which plugin locking does not pin")]
    PluginSnapshot {
        /// The coordinate of the build.
        coord: String,
    },
    /// A recorded build downloaded a SNAPSHOT build, which the plugin
    /// tables do not pin.
    #[error(
        "the recorded build downloaded {coord}, a SNAPSHOT build, which plugin locking does not pin: have the plugin that downloads it use a release, or leave its goal or phase out of [plugins] record and run it online"
    )]
    RecordedSnapshot {
        /// The local repository path of the build.
        coord: String,
    },
    /// The test class path holds versions of an artifact whose order,
    /// which decides Surefire's test framework provider, the order of a POM
    /// below a direct dependency gives, which raeva.lock does not keep.
    #[error(
        "the test class path holds versions {versions} of {coord}: Surefire picks its test \
         framework provider by the one Maven lists last, which the order of a POM below a \
         direct dependency decides and raeva cannot tell; declare the artifacts of {coord} \
         as direct dependencies, in the order the build needs"
    )]
    UnorderedTestClasspath {
        /// The `groupId:artifactId` of the artifact.
        coord: String,
        /// Its versions, comma-separated.
        versions: String,
    },
    /// Two plugin sets read other bytes for one file, which `mvn -o` finds
    /// at one path.
    #[error("two plugin sets read different bytes for {coord}")]
    ConflictingPluginBytes {
        /// The coordinate of the file.
        coord: String,
    },
    /// Plugins read a file the modules read too, with or without its POM,
    /// where raeva.lock cannot record which builds read the POM.
    #[error(
        "plugins read the POM of {coord} from other repositories than the modules do, which raeva.lock cannot record for each build that reads it, so mvn -o would read the POM where Maven does not or miss it where Maven reads it"
    )]
    UnrecordablePluginPom {
        /// The coordinate of the file.
        coord: String,
    },
    /// A repository a model build may read a parent or an imported BOM
    /// through goes to another mirror as written than interpolated. Maven
    /// keeps the mirror of the URL as written for those reads, and the
    /// dependencies use the interpolated URL's route.
    #[error(
        "the URL of repository '{id}' goes to mirror '{written}' as written and to {} once interpolated; Maven reads parents and imported BOMs through the mirror of the URL as written, which raeva does not follow",
        match interpolated { Some(mirror) => format!("mirror '{mirror}'"), None => "no mirror".to_string() }
    )]
    MirrorRouteSplit {
        /// The repository's id, as [`rv_maven_types::bounded`] shows it.
        id: String,
        /// The id of the mirror the URL as written goes to.
        written: String,
        /// The id of the mirror the interpolated URL goes to, if any.
        interpolated: Option<String>,
    },
    /// A dependency's parent that no repository raeva searches holds. Maven
    /// also looks it up through the mirror a repository of the dependency's
    /// POMs reaches as written, which raeva does not search.
    #[error(
        "Parent POM not found: {parent}; Maven also looks it up through mirror '{mirror}', where the URL of repository '{id}' as written goes, and raeva does not search that mirror for the parent of a dependency"
    )]
    ParentBehindWrittenMirror {
        /// The parent's coordinates, bounded.
        parent: String,
        /// The id of the repository, bounded.
        id: String,
        /// The id of the mirror its URL as written goes to, bounded.
        mirror: String,
    },
    /// An imported BOM's build read a POM through a mirror of a repository
    /// only imported BOMs declare, which a sync cannot fetch again.
    #[error(
        "{pom} comes from repository '{id}', which only the imported BOM {bom} declares, \
         through mirror '{mirror}'; raeva.lock would record that repository, which the project \
         does not declare, so a sync could not fetch the POM again"
    )]
    MirroredImportRepository {
        /// The POM's `g:a:v`.
        pom: String,
        /// The `g:a:v` of the BOM that declares the repository.
        bom: String,
        /// The repository's id, bounded.
        id: String,
        /// The mirror's id, bounded.
        mirror: String,
    },
    /// A POM of a build, or the super POM that declares `central`,
    /// redeclares a repository id the build searches, at another URL, and
    /// imports a BOM after it: Maven reads that import through the
    /// redeclared repository, which raeva does not read.
    #[error(
        "a POM, or the super POM every POM inherits, redeclares repository '{id}' at a URL \
         raeva does not read, and {maven} reads \
         the BOMs imported after it from that URL in place of the one raeva searches"
    )]
    RedeclaredRepository {
        /// The repository's id, bounded.
        id: String,
        /// The Maven releases that read it so.
        maven: &'static str,
    },
    /// A build reads a POM none of the repositories Maven searches before
    /// one raeva does not read holds, so Maven may read it from that one.
    #[error(
        "{pom} is in none of the repositories {maven} searches before repository '{id}', which \
         raeva does not read"
    )]
    UnreadRepositoryAhead {
        /// The POM's coordinates, bounded.
        pom: String,
        /// The repository's id, bounded.
        id: String,
        /// The Maven release that searches so.
        maven: &'static str,
    },
    /// A fetched POM whose repositories the build reads declares one raeva
    /// cannot read as Maven does: its `<id>` takes a `${...}` that decides
    /// its route ([`rv_repo::expression_id_refusal`]).
    #[error("the <id> of repository '{id}', which {declared_by} declares, {refusal}")]
    RepositoryIdUnfollowed {
        /// The repository's id once interpolated, bounded.
        id: String,
        /// The POM that declares it, as "a fetched parent of the project"
        /// or its coordinates.
        declared_by: String,
        /// Why, from [`rv_repo::expression_id_refusal`].
        refusal: String,
    },
    /// The Maven a command runs, by its home directory, is no Maven raeva
    /// can read the data of.
    #[error(transparent)]
    MavenHome(#[from] rv_config::LauncherMavenError),
    /// The Maven release the project selects is in no repository, or its
    /// jars give raeva no data.
    #[error("raeva cannot read the data of Maven {version}: {reason}")]
    MavenData {
        /// The release.
        version: String,
        /// Why.
        reason: String,
    },
    /// A jar whose descriptors raeva reads, an extension's or a plugin's,
    /// does not read, or one of its entries does not.
    #[error(
        "raeva cannot read the jar of {coord}{}: {reason}",
        .entry.as_deref().map(|entry| format!(", entry {}", bounded(entry))).unwrap_or_default()
    )]
    UnreadableJar {
        /// The coordinate of the jar.
        coord: String,
        /// The entry that does not read, `None` for the jar itself.
        entry: Option<String>,
        /// Why it does not read.
        reason: String,
    },
    /// In the Maven 3.9 mode with plugins locked, a module, plugin, build
    /// extension, processor path or test provider read a file without a
    /// POM, as a winner, a losing version, a range's candidate or a
    /// relocation's target: Maven 3.9 keeps that reading for the session
    /// and hands it to whichever module or plugin reads the file later.
    #[error(
        "{reader} reads {coord} from repositories that serve no POM for it; Maven 3.9 keeps that reading for the whole build and gives it to every module and plugin that reads it after {reader}, in an order raeva.lock does not record"
    )]
    ReadsNoPom {
        /// The file read without a POM.
        coord: String,
        /// The module, or the role and coordinates of the set.
        reader: String,
    },
    /// Outside the Maven 3.9 mode, or against a core extension, two readers
    /// read two POMs for one `group:artifact:version`, or a POM for one
    /// file and none for another: Maven reads each, but a local repository
    /// holds one POM per version.
    #[error(
        "{coord} has one POM for {first} and another, or none, for {second}; Maven reads each, but a local repository holds one POM per version, so raeva.lock cannot record both and mvn -o would give both the same one"
    )]
    OnePomPerVersion {
        /// The file's coordinate, or `group:artifact:version`.
        coord: String,
        /// One reader.
        first: String,
        /// The other.
        second: String,
    },
    /// In the Maven 3.9 mode, a plugin reaches a reactor module through
    /// an artifact from a repository, which Maven 3.9 does not order the
    /// reactor by.
    #[error(
        "{set} reaches the reactor module {coord} through an artifact from a repository; Maven 3.9 does not build that module before the plugin runs, so the plugin may read its POM from the reactor and its jar from a repository"
    )]
    ReactorModuleUnordered {
        /// The reactor module's file.
        coord: String,
        /// The role and coordinates of the set.
        set: String,
    },
    /// A plugin, extension or processor path of a module's build did not
    /// resolve.
    #[error("{plugin}: {error}")]
    Plugin {
        /// The role and coordinates of the set.
        plugin: String,
        /// The URLs of the set's repositories, before mirrors. Not redacted.
        searched: Vec<String>,
        /// The failure itself.
        error: Box<ResolveError>,
    },
    /// More than one artifact of a module failed to download. The errors
    /// follow the graph's order, not the order downloads finished in.
    #[error("{} artifact fetch error(s), first: {first}", .rest.len() + 1)]
    MultipleArtifactErrors {
        /// The first failure in graph order.
        first: Box<ResolveError>,
        /// The other failures, in graph order.
        rest: Vec<ResolveError>,
    },
}

impl ResolveError {
    /// The failure without the [`ResolveError::Declared`] context around it.
    pub fn cause(&self) -> &ResolveError {
        match self {
            Self::Declared { error, .. } | Self::SearchedModel { error, .. } => error.cause(),
            other => other,
        }
    }

    /// This failure, for a dependency declared below the POMs `via` names.
    pub(crate) fn declared_via(self, via: Vec<String>) -> Self {
        match self {
            Self::Declared { .. } => self,
            error => Self::Declared {
                module: String::new(),
                via,
                error: Box::new(error),
                platform: None,
            },
        }
    }

    /// This failure, met while loading the model of `coord`, a relocation
    /// or management target: a fault in that model, or in one below it that
    /// already names its POM, is put below `coord`.
    pub(crate) fn in_model_of(self, coord: &rv_maven_types::Coord) -> Self {
        let coord = format!("{}:{}:{}", coord.group_id, coord.artifact_id, coord.version);
        match self {
            Self::Declared {
                module,
                mut via,
                error,
                platform,
            } if module.is_empty() => {
                via.insert(0, coord);
                Self::Declared {
                    module,
                    via,
                    error,
                    platform,
                }
            }
            Self::Pom(_) => self.declared_via(vec![coord]),
            other => other,
        }
    }

    /// This failure, raised while resolving the graph of the module at
    /// `module`. Failures that name their file or concern no dependency
    /// stay as they are.
    /// This failure with how the repositories answered, by `search`, for
    /// an imported BOM it misses, or for a parent it misses when a remote
    /// repository filter kept one of them out.
    pub(crate) fn naming_model_searches(
        self,
        search: &impl Fn((&str, &str, &str)) -> Option<std::sync::Arc<[RepoSearchStatus]>>,
    ) -> Self {
        match self {
            Self::Declared {
                module,
                via,
                error,
                platform,
            } => Self::Declared {
                module,
                via,
                error: Box::new(error.naming_model_searches(search)),
                platform,
            },
            Self::Plugin {
                plugin,
                searched,
                error,
            } => Self::Plugin {
                plugin,
                searched,
                error: Box::new(error.naming_model_searches(search)),
            },
            Self::MultipleArtifactErrors { first, rest } => Self::MultipleArtifactErrors {
                first: Box::new(first.naming_model_searches(search)),
                rest: (rest.into_iter())
                    .map(|error| error.naming_model_searches(search))
                    .collect(),
            },
            Self::Pom(rv_maven_model::PomError::ImportNotFound(
                ref group,
                ref artifact,
                ref version,
            )) => match search((group, artifact, version)) {
                Some(searched) => Self::SearchedModel {
                    error: Box::new(self),
                    searched: searched.to_vec(),
                },
                None => self,
            },
            Self::Pom(rv_maven_model::PomError::ParentNotFound(
                ref group,
                ref artifact,
                ref version,
            )) => match search((group, artifact, version)) {
                Some(searched)
                    if searched
                        .iter()
                        .any(|entry| entry.status == RepoStatus::Filtered) =>
                {
                    Self::SearchedModel {
                        error: Box::new(self),
                        searched: searched.to_vec(),
                    }
                }
                _ => self,
            },
            other => other,
        }
    }

    pub(crate) fn in_module(self, module: &str) -> Self {
        match self {
            Self::Declared {
                module: named,
                via,
                error,
                platform,
            } if named.is_empty() => Self::Declared {
                module: module.to_string(),
                via,
                error,
                platform,
            },
            Self::MultipleArtifactErrors { first, rest } => Self::MultipleArtifactErrors {
                first: Box::new(first.in_module(module)),
                rest: rest.into_iter().map(|err| err.in_module(module)).collect(),
            },
            Self::Declared { .. }
            | Self::LocalPom { .. }
            | Self::Config(_)
            | Self::Store(_)
            | Self::Io(_)
            | Self::InternalError(_)
            | Self::MissingRepoClient
            | Self::WorkspaceStalled { .. }
            | Self::WorkspaceDependencyCycle { .. } => self,
            error => Self::Declared {
                module: module.to_string(),
                via: Vec::new(),
                error: Box::new(error),
                platform: None,
            },
        }
    }

    /// This failure, raised while resolving `platform` in a run that
    /// resolves several: each failure of a module's dependencies names it.
    pub fn on_platform(self, platform: &str) -> Self {
        match self {
            Self::Declared {
                module,
                via,
                error,
                platform: None,
            } => Self::Declared {
                module,
                via,
                error,
                platform: Some(platform.to_string()),
            },
            Self::MultipleArtifactErrors { first, rest } => Self::MultipleArtifactErrors {
                first: Box::new(first.on_platform(platform)),
                rest: (rest.into_iter())
                    .map(|error| error.on_platform(platform))
                    .collect(),
            },
            Self::Plugin {
                plugin,
                searched,
                error,
            } => Self::Plugin {
                plugin,
                searched,
                error: Box::new(error.on_platform(platform)),
            },
            other => other,
        }
    }
}

/// `sha256` and the repository that served those bytes, if one did.
fn served_by(sha256: &str, repo: &str) -> String {
    match repo {
        "" => sha256.to_string(),
        repo => format!("{sha256} from {repo}"),
    }
}

/// The first `${name}` left in the coordinate `text`, the name of a
/// property nothing defined. Each part is interpolated alone, so an
/// expression ends in its own part.
pub(crate) fn undefined_property(text: &str) -> Option<&str> {
    text.split(':').find_map(|part| {
        let start = part.find("${")? + 2;
        Some(&part[start..start + part[start..].find('}')?])
    })
}

/// Which POM each of two readers read of `coord`, whether a different one
/// or one and none. Both `None` where the readings differ otherwise, as
/// along a relocation or in a POM that gives Maven nothing to keep.
fn descriptor_reads(
    coord: &str,
    first: &str,
    first_pom: Option<&str>,
    second: &str,
    second_pom: Option<&str>,
) -> String {
    match (first_pom, second_pom) {
        (Some(one), Some(other)) => {
            format!("{coord} has a different POM for {first} ({one}) than for {second} ({other})")
        }
        (Some(one), None) => format!("{coord} has a POM for {first} ({one}) and none for {second}"),
        (None, Some(other)) => {
            format!("{coord} has a POM for {second} ({other}) and none for {first}")
        }
        (None, None) => {
            format!("{coord} has a different POM, or none, for {first} than for {second}")
        }
    }
}

/// What Maven reads `reader`, a plugin declared with no execution, for.
fn idle_reader(reader: &str) -> String {
    format!(
        ", though Maven reads {reader} only when a goal names it or a goal's prefix lookup \
         reaches it, as no execution, <extensions> or packaging binds it"
    )
}

/// A POM a reader read, as [`ResolveError::SharedDescriptorDiffers`] names
/// it: its SHA-256 and the repository that served it, redacted.
pub fn pom_read(sha256: &str, origin: Option<&str>) -> String {
    let short = sha256.get(..12).unwrap_or(sha256);
    match origin {
        Some(origin) => format!(
            "sha256 {short} from {}",
            rv_config::redact_repository_url(origin)
        ),
        None => format!("sha256 {short}"),
    }
}

#[cfg(test)]
mod tests {
    use super::ResolveError;

    /// A refusal from the repository names it; one from a redirect target
    /// on another origin names that target alone.
    #[test]
    fn a_refusing_redirect_target_is_named_in_place_of_the_repository() {
        let repo = rv_repo::Repository::new(
            Some("corp".to_string()),
            "https://repo.example/m2/",
            true,
            false,
        );
        let sent = rv_repo::SentCredential {
            id: None,
            file: rv_repo::CredentialFile::Redirect,
            unset_variables: Vec::new(),
        };
        for (url, redirect_target) in [
            ("https://repo.example/files/a-1.pom", false),
            ("https://cdn.example/files/a-1.pom", true),
        ] {
            let err = rv_repo::RepoError::Unauthorized {
                status: reqwest::StatusCode::UNAUTHORIZED,
                url: url.to_string(),
                redirected_to: None,
                sent: Some(Box::new(sent.clone())),
                kept: false,
            };
            let status = super::RepoSearchStatus::from_fetch_error(&repo, &err, Clone::clone);
            let target = status.refused_by.expect("refused");
            assert_eq!(target.redirect_target, redirect_target, "{url}");
            assert_eq!(target.sent.as_ref(), Some(&sent));
            match redirect_target {
                true => assert_eq!((target.id, target.url.as_str()), (None, url)),
                false => assert_eq!(
                    (target.id.as_deref(), target.url.as_str()),
                    (Some("corp"), "https://repo.example/m2/")
                ),
            }
        }
    }

    #[test]
    fn an_undefined_property_ends_in_its_part() {
        assert_eq!(
            super::undefined_property("com.${foo:bar:${ver}"),
            Some("ver")
        );
        assert_eq!(super::undefined_property("g:a:${a.${b}}"), Some("a.${b"));
        assert_eq!(super::undefined_property("g:a:1"), None);
    }

    #[test]
    fn multiple_artifact_errors_shows_count_and_first_error() {
        let not_found = |coord: &str| ResolveError::ArtifactNotFound {
            coord: coord.to_string(),
            searched: vec![],
            dropped_repos: vec![],
            classifier_like: None,
        };
        let err = ResolveError::MultipleArtifactErrors {
            first: Box::new(not_found("com.example:first:1.0")),
            rest: vec![
                not_found("com.example:second:2.0"),
                not_found("com.example:third:3.0"),
            ],
        };
        let rendered = err.to_string();
        assert!(rendered.contains("3 artifact fetch error(s)"), "{rendered}");
        assert!(rendered.contains("com.example:first:1.0"), "{rendered}");
    }
}
