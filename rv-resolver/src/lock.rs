//! Assembling the resolutions of every requested platform into one lockfile.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use foldhash::{HashMap, HashMapExt};
use rv_config::{Config, redact_repository_url};
use rv_lock::{
    AmbientInput, LockArtifact, LockError, LockModule, LockModulePackage, LockOrigins,
    LockPlatform, Lockfile, Platform, SupportPom, is_recordable_repo_id,
};
use rv_maven_model::HostInput;
use rv_maven_types::{ArtifactCoord, BlobId, Digest, Gav, MavenMode, Sha256, SnapshotStamp};
use rv_repo::{Repository, normalize_repo_url};

use crate::error::{ConflictingPom, ResolveError};
use crate::graph::{DescriptorKey, PomReading};
use crate::output::{ResolvedArtifact, ResolvedPackage};
use crate::resolver::{SupportPomProvenance, WorkspaceResolution, pom_digest_text};

/// What one platform's entry in raeva.lock records about the model that
/// resolution started from.
#[derive(Debug, Clone, Copy)]
pub struct PlatformModel<'a> {
    /// The active profile ids used to compute the model hash.
    pub active_profiles: &'a [String],
    /// The digest of each module and local parent POM,
    /// keyed by path.
    pub pom_hashes: &'a BTreeMap<String, Sha256>,
    /// The same digests with each module's covering the whole reactor,
    /// recorded when [`WorkspaceResolution::reactor_through_dependencies`].
    pub whole_reactor_pom_hashes: &'a BTreeMap<String, Sha256>,
}

/// A lockfile assembled from fresh resolutions. Its repository origins are
/// still absolute: check them for aliases, then call
/// [`Lockfile::relativize_origins`].
#[derive(Debug)]
#[non_exhaustive]
pub struct AssembledLock {
    /// The assembled lockfile, not yet written anywhere.
    pub lock: Lockfile,
    /// The repositories resolution approved, one per id and normalized URL.
    pub trusted_repositories: Vec<Repository>,
    /// When more than one platform resolved, what each one's builds read:
    /// the reads of its reactor and of each module, unmerged.
    pub platform_reads: Vec<(Platform, Vec<BTreeSet<HostInput>>)>,
}

/// Why resolutions cannot become one lockfile.
#[derive(Debug, thiserror::Error)]
pub enum AssembleError {
    /// Modules or platforms disagree about bytes raeva.lock pins once (the
    /// `Conflicting*Bytes` variants), or a recorded digest does not parse.
    #[error(transparent)]
    Resolve(#[from] Box<ResolveError>),
    /// [`Lockfile`] refused a repository id or support POM pin it cannot
    /// record.
    #[error(transparent)]
    Lock(#[from] LockError),
    /// A `system` dependency whose file raeva.lock cannot record, named by the
    /// POM that declares it.
    #[error("invalid {}: {reason}", path.display())]
    SystemFile {
        /// The declaring module's POM, joined to the project root.
        path: PathBuf,
        /// The dependency and why its file cannot be recorded.
        reason: String,
    },
}

impl From<ResolveError> for AssembleError {
    fn from(error: ResolveError) -> Self {
        Self::Resolve(Box::new(error))
    }
}

/// The property and variable names among `reads`, as raeva.lock lists them.
/// A name it cannot hold fails the sync where the run's reads are listed.
fn read_names(reads: &BTreeSet<HostInput>) -> BTreeSet<AmbientInput> {
    (reads.iter())
        .filter_map(|input| match input {
            HostInput::UserProperty(name) => AmbientInput::user_property(name).ok(),
            HostInput::UserOverride(name) => AmbientInput::user_override(name).ok(),
            HostInput::SettingsProperty(name) => AmbientInput::settings_property(name).ok(),
            HostInput::Env(name) => AmbientInput::env(name).ok(),
            // A condition the lock cannot list, or one past its limit, is
            // listed as the variable it tests.
            HostInput::Property { name, .. } => {
                let name = name.strip_prefix('!').unwrap_or(name);
                AmbientInput::env(name.strip_prefix("env.")?).ok()
            }
            _ => None,
        })
        .collect()
}

/// Turn the resolution of each platform into raeva.lock's rows.
///
/// Artifacts are shared by the modules of a platform, so two modules that
/// resolved different bytes for one coordinate fail, as do two modules or
/// platforms with different bytes for one companion or support POM: raeva.lock
/// pins one of each. When modules reach one artifact through different
/// repositories, the row names the one configured first and lists the others.
pub fn assemble(
    config: &Config,
    resolutions: Vec<(PlatformModel<'_>, WorkspaceResolution)>,
) -> Result<AssembledLock, AssembleError> {
    let mut lock = Lockfile::new();
    lock.maven = config.lock.maven.mode();
    let mut trusted_repositories: BTreeMap<(String, Option<String>), Repository> = BTreeMap::new();
    let mut support_poms: BTreeMap<String, AggregateSupportPom> = BTreeMap::new();
    let mut companion_poms: BTreeMap<Gav, AggregateCompanionPom> = BTreeMap::new();
    let mut order = RepoOrder::new(config);
    let mut files = rv_lock::SystemFiles::new(&config.project_root);
    // What aggregation leaves over is freed with the graphs, off this thread.
    let mut graphs = Vec::new();
    let mut leftovers = Vec::new();
    let split_reads = resolutions.len() > 1;
    let mut platform_reads = Vec::new();
    for (model, result) in resolutions {
        let mut repo_ids = rv_lock::RepoIds::new();
        let mut reads = Vec::new();
        let mut modules = Vec::with_capacity(result.modules.len());
        let mut module_reads = BTreeMap::new();
        let mut artifacts: BTreeMap<ArtifactCoord, AggregateArtifact> = BTreeMap::new();
        let mut platform_support: BTreeMap<String, AggregateSupportPom> = BTreeMap::new();
        let mut descriptors: BTreeMap<DescriptorKey, Vec<(usize, PomReading)>> = BTreeMap::new();
        let mut module_paths = Vec::new();
        let platform = result.platform;
        let pom_hashes = if result.reactor_through_dependencies {
            model.whole_reactor_pom_hashes
        } else {
            model.pom_hashes
        };

        for module in result.modules {
            let mut resolution = module.resolution;
            for (key, read) in std::mem::take(&mut resolution.graph.descriptors) {
                (descriptors.entry(key).or_default()).push((module_paths.len(), read));
            }
            module_paths.push(format!("module {}", module.pom_path));
            for repo in &resolution.trusted_repositories {
                trusted_repositories
                    .entry((normalize_repo_url(&repo.url), repo.id.clone()))
                    .or_insert_with(|| repo.clone());
            }
            for (url, id) in &resolution.repositories {
                // The URL is checked too: an unparsable POM URL is kept
                // verbatim and may hold a line break, or read as a
                // project-relative origin.
                if !is_recordable_repo_id(id)
                    || !is_recordable_repo_id(url)
                    || !order.origins.records_declaration(url)
                {
                    continue;
                }
                repo_ids.entry(url.clone()).or_default().insert(id.clone());
            }
            for (coord, provenance) in &resolution.support_pom_provenance {
                let read = (
                    provenance,
                    &*module.pom_path,
                    resolution.lost_poms.contains(coord),
                );
                merge_support_pom(&mut support_poms, coord, read)?;
                merge_support_pom(&mut platform_support, coord, read)?;
            }
            let mut duplicates = Vec::new();

            let mut packages = Vec::with_capacity(resolution.packages.len());
            for mut package in resolution.packages {
                let artifact = package
                    .artifact
                    .take()
                    .map(|artifact| (package.coordinate.clone(), artifact));
                packages.push(module_package(
                    &mut files,
                    &config.project_root,
                    &module.pom_path,
                    package,
                    &platform,
                )?);
                let Some((coordinate, resolved)) = artifact else {
                    continue;
                };
                merge_companion_pom(
                    &mut companion_poms,
                    &coordinate,
                    &resolved,
                    &platform,
                    &module.pom_path,
                )?;
                let rank = order.rank(&resolved.repo_url);
                // The POM may come from another repository than the jar, and
                // a read from repositories that lack it served none.
                let pom_origin = (resolved.companion_pom.is_some())
                    .then(|| (resolved.pom_repo_url.as_ref()).unwrap_or(&resolved.repo_url));
                if let Some(existing) = artifacts.get_mut(&coordinate) {
                    if existing.blob != resolved.blob {
                        return Err(ResolveError::ConflictingArtifactBytes {
                            coord: coordinate.to_string(),
                            first_origin: existing.first_reader.clone(),
                            second_origin: format!(
                                "{} from {}",
                                module.pom_path,
                                redact_repository_url(&resolved.repo_url)
                            ),
                            first_blob: existing.blob.to_string(),
                            second_blob: resolved.blob.to_string(),
                        }
                        .into());
                    }
                    insert_new(&mut existing.origins, &resolved.repo_url);
                    if let Some(pom_origin) = pom_origin {
                        insert_new(&mut existing.pom_origins, pom_origin);
                    }
                    if order.precedes(
                        (rank, &resolved.repo_url),
                        (existing.repo_rank, &existing.artifact.repo_url),
                    ) {
                        let read = lock_artifact(coordinate, resolved);
                        let other = std::mem::replace(&mut existing.artifact, read);
                        carry_pom(&mut existing.artifact, &other);
                        existing.repo_rank = rank;
                    } else {
                        carry_pom(
                            &mut existing.artifact,
                            &lock_artifact(coordinate.clone(), resolved.clone()),
                        );
                        duplicates.push((coordinate, resolved));
                    }
                    continue;
                }
                let (mut origins, mut pom_origins) = (BTreeSet::new(), BTreeSet::new());
                insert_new(&mut origins, &resolved.repo_url);
                if let Some(pom_origin) = pom_origin {
                    insert_new(&mut pom_origins, pom_origin);
                }
                let blob = resolved.blob.clone();
                let first_reader = format!(
                    "{} from {}",
                    module.pom_path,
                    redact_repository_url(&resolved.repo_url)
                );
                artifacts.insert(
                    coordinate.clone(),
                    AggregateArtifact {
                        artifact: lock_artifact(coordinate, resolved),
                        blob,
                        first_reader,
                        repo_rank: rank,
                        origins,
                        pom_origins,
                    },
                );
            }

            module_reads.insert(module.pom_path.clone(), read_names(&resolution.host_reads));
            let mut host_reads = resolution.host_reads;
            if split_reads {
                reads.push(std::mem::take(&mut host_reads));
            }
            modules.push({
                let mut module = LockModule::new(
                    module.pom_path,
                    resolution.module_gav,
                    resolution.module_packaging,
                );
                module.packages = packages;
                module.edges = resolution.edges;
                module.parent_ranges = resolution.parent_ranges;
                module.parents = resolution.parents;
                module.evicted_ranges = resolution.evicted_ranges;
                module.metadata_versions = resolution.metadata_versions;
                module.range_versions = resolution.range_versions;
                module.support_poms = (resolution.support_pom_provenance.iter())
                    .map(|(coord, _)| coord.clone())
                    .collect();
                module.support_poms.sort();
                module.extensions = resolution.extensions;
                module.extensions.sort();
                module
            });
            graphs.push(resolution.graph);
            leftovers.push((
                duplicates,
                resolution.support_pom_provenance,
                resolution.trusted_repositories,
                host_reads,
            ));
        }
        if config.lock.maven.mode() == MavenMode::Maven39 {
            refuse_shared_descriptors(&descriptors, &module_paths)?;
        }

        let mut entry = LockPlatform::new(platform, String::new());
        entry.artifacts = artifacts
            .into_values()
            .map(|mut aggregate| {
                let row = &mut aggregate.artifact;
                // A list that names the file's own origins is left out.
                if row.pom_sha256.is_some() && aggregate.pom_origins != aggregate.origins {
                    row.pom_repo_urls = aggregate.pom_origins.into_iter().collect();
                }
                aggregate.origins.remove(&row.repo_url);
                row.other_repo_urls = aggregate.origins.into_iter().collect();
                aggregate.artifact
            })
            .collect();
        entry.modules = modules;
        for (coord, aggregate) in platform_support {
            let provenance = aggregate.provenance;
            let sha256 = provenance.sha256.parse().map_err(|err| {
                ResolveError::InternalError(format!("support POM digest for {coord}: {err}"))
            })?;
            let other_repo_urls = provenance.other_repo_urls();
            let origins = std::iter::once((provenance.repo_url.clone(), provenance.repo_id))
                .chain(provenance.other_origins);
            for (url, id) in origins {
                if !id.is_empty()
                    && is_recordable_repo_id(&id)
                    && is_recordable_repo_id(&url)
                    && order.origins.records_declaration(&url)
                {
                    repo_ids.entry(url).or_default().insert(id);
                }
            }
            let mut pin = SupportPom::new(provenance.repo_url, sha256);
            pin.other_repo_urls = other_repo_urls;
            pin.snapshot = provenance.snapshot;
            pin.lost = aggregate.lost;
            entry.support_poms.insert(coord, pin);
        }
        entry.repo_ids = Some(repo_ids);
        entry.set_model_inputs(model.active_profiles, pom_hashes);
        let inputs = entry.model_inputs.as_mut().expect("model inputs");
        inputs.ambient_inputs = read_names(&result.host_reads);
        if split_reads {
            reads.push(result.host_reads);
            platform_reads.push((entry.platform.clone(), reads));
        }
        inputs.module_ambient_inputs = module_reads;
        lock.platforms.push(entry);
    }

    crate::util::drop_in_background((graphs, leftovers));
    lock.platforms.sort_by_key(|p| p.platform.os_arch());
    rv_lock::merge::adopt_served_poms(&mut lock.platforms);
    rv_lock::merge::settle_lost_poms(&mut lock.platforms);
    refuse_support_companion_conflict(&lock, &companion_poms)?;

    // Each platform holds every id it used until the lock splits them.
    let reads: Vec<_> = (lock.platforms.iter())
        .map(|entry| {
            let mut reads = rv_lock::TargetReads::default();
            reads.repo_ids = entry.repo_ids.clone().unwrap_or_default();
            reads
        })
        .collect();
    lock.set_target_reads(&reads)?;

    Ok(AssembledLock {
        lock,
        trusted_repositories: trusted_repositories.into_values().collect(),
        platform_reads,
    })
}

fn module_package(
    files: &mut rv_lock::SystemFiles<'_>,
    project_root: &Path,
    pom_path: &str,
    package: ResolvedPackage,
    platform: &Platform,
) -> Result<LockModulePackage, AssembleError> {
    let mut row = LockModulePackage::new(package.coordinate, package.direct_scope);
    row.scope = package.scope;
    row.optional = package.optional;
    row.type_ = package
        .type_
        .filter(|ty| rv_maven_types::lock_text_recordable(ty));
    row.workspace_module = package.workspace_module;
    row.managed = package.managed;
    if let Some(path) = &package.system_path {
        let file = files
            .record(Path::new(path))
            .map_err(|err| AssembleError::SystemFile {
                path: crate::workspace::lexically_normal(&project_root.join(pom_path)),
                reason: format!(
                    "system-scoped dependency {} for the locked platform {}: {err}{}",
                    rv_maven_types::bounded(&row.coordinate.to_string()),
                    platform.os_arch(),
                    unexpanded(path),
                ),
            })?;
        row.system_path = Some(file.path);
        row.system_sha256 = Some(file.sha256);
    }
    Ok(row)
}

/// Why a system path still holds `${...}`: a model takes no host path,
/// which would put this host's layout into raeva.lock, and has no value
/// for other names.
fn unexpanded(path: &str) -> String {
    let Some(start) = path.find("${") else {
        return String::new();
    };
    let name = path[start + 2..].split('}').next().unwrap_or_default();
    match name {
        "java.home" | "user.home" | "user.dir" => format!(
            " (raeva does not expand ${{{name}}} in a POM as Maven does: it is a path of this \
             host)"
        ),
        _ => " (it names a property that has no value)".to_string(),
    }
}

/// Inserts `url` unless it is empty or already there.
fn insert_new(set: &mut BTreeSet<String>, url: &str) {
    if !url.is_empty() && !set.contains(url) {
        set.insert(url.to_string());
    }
}

/// Which of two repositories an artifact row names: the earlier configured
/// one, then the lower origin key. Both are worked out once per URL.
struct RepoOrder {
    origins: LockOrigins,
    precedence: HashMap<String, usize>,
    known: HashMap<String, (usize, String)>,
}

impl RepoOrder {
    fn new(config: &Config) -> Self {
        let mut precedence = HashMap::new();
        for (index, repo) in config.repositories().iter().enumerate() {
            precedence
                .entry(normalize_repo_url(&repo.url))
                .or_insert(index);
        }
        Self {
            origins: LockOrigins::for_root(&config.project_root),
            precedence,
            known: HashMap::new(),
        }
    }

    fn known(&mut self, url: &str) -> &(usize, String) {
        if !self.known.contains_key(url) {
            let rank =
                (self.precedence.get(&normalize_repo_url(url)).copied()).unwrap_or(usize::MAX);
            let key = (self.origins.declared(url)).unwrap_or_else(|| normalize_repo_url(url));
            self.known.insert(url.to_string(), (rank, key));
        }
        &self.known[url]
    }

    fn rank(&mut self, url: &str) -> usize {
        self.known(url).0
    }

    /// Whether `a`, a rank and URL, comes before `b`.
    fn precedes(&mut self, a: (usize, &str), b: (usize, &str)) -> bool {
        if a.0 != b.0 {
            return a.0 < b.0;
        }
        self.known(a.1);
        self.known(b.1);
        self.known[a.1].1 < self.known[b.1].1
    }
}

struct AggregateArtifact {
    artifact: LockArtifact,
    blob: BlobId,
    /// The first module that read it, and the repository it read from.
    first_reader: String,
    repo_rank: usize,
    /// Every repository that served it to a module.
    origins: BTreeSet<String>,
    /// Every repository that served its companion POM to a module.
    pom_origins: BTreeSet<String>,
}

/// One support POM's aggregated provenance, plus the module that contributed
/// it so a byte-level conflict can name where each side came from.
struct AggregateSupportPom {
    provenance: SupportPomProvenance,
    module_path: String,
    /// Whether every module that read it read it only below a node that
    /// lost mediation.
    lost: bool,
}

/// One GAV's companion-POM pin, plus where it was first seen.
struct AggregateCompanionPom {
    blob: Option<BlobId>,
    origin: String,
    /// The platform and module path of the read that gave `blob`.
    module: (Platform, String),
}

/// Fold one resolved artifact's companion-POM pin into the reactor-wide map.
///
/// A GAV has exactly one companion `.pom`, and `raeva export-m2` writes it to
/// exactly one path in `~/.m2`. Two modules, or two platforms, that resolved
/// different bytes for it therefore cannot both be honoured: the lockfile would
/// pin one and the other's build would compile against a POM it never resolved
/// against. Caught here, before the lockfile is written, so the run fails with
/// both origins named rather than producing a lockfile export has to reject.
/// Maven 3.9 keeps one descriptor per artifact, its type included, for a
/// whole build, whatever repositories a module reads it from, losing
/// versions' too: a module resolves with the POM of whichever module reads
/// it first, which the build's order, `-T` and `-pl` decide. So every
/// reading of an artifact must be alike: the same bytes, or none and an
/// empty POM. The first artifact in order is named.
fn refuse_shared_descriptors(
    reads: &BTreeMap<DescriptorKey, Vec<(usize, PomReading)>>,
    modules: &[String],
) -> Result<(), ResolveError> {
    for (key, reads) in reads {
        let [(first, reading), rest @ ..] = reads.as_slice() else {
            continue;
        };
        if let Some((second, other)) = rest.iter().find(|(_, other)| other != reading) {
            // One POM each, or one and none, is named; a relocation's chain
            // or a POM that gives Maven nothing is not.
            let one = |reading: &PomReading| match reading {
                PomReading::Bytes(blobs) => match blobs.as_slice() {
                    [Some(blob)] => Some(Some(crate::pom_read(blob.as_ref(), None))),
                    [None] => Some(None),
                    _ => None,
                },
                PomReading::Empty => None,
            };
            let (first_pom, second_pom) = match (one(reading), one(other)) {
                (Some(first), Some(second)) => (first, second),
                _ => (None, None),
            };
            return Err(ResolveError::SharedDescriptorDiffers {
                coord: key.to_string(),
                first: modules[*first].clone(),
                second: modules[*second].clone(),
                poms: Box::new((first_pom, second_pom)),
                idle: None,
            });
        }
    }
    Ok(())
}

/// One read without a POM, from repositories that lack it, beside one with
/// it is no conflict: the row takes that POM (`adopt_served_poms`).
fn merge_companion_pom(
    aggregate: &mut BTreeMap<Gav, AggregateCompanionPom>,
    coordinate: &ArtifactCoord,
    artifact: &ResolvedArtifact,
    platform: &Platform,
    module_path: &str,
) -> Result<(), ResolveError> {
    let gav = &coordinate.gav;
    let repo = artifact.pom_repo_url.as_ref().unwrap_or(&artifact.repo_url);
    let origin = || {
        format!(
            "{platform}/{module_path} from {}",
            redact_repository_url(repo)
        )
    };
    match aggregate.get_mut(gav) {
        Some(existing) if existing.blob.is_none() => {
            if artifact.companion_pom.is_some() {
                existing.blob = artifact.companion_pom.clone();
                existing.origin = origin();
                existing.module = (platform.clone(), module_path.to_string());
            }
            Ok(())
        }
        Some(existing)
            if artifact.companion_pom.is_some() && existing.blob != artifact.companion_pom =>
        {
            Err(ResolveError::ConflictingCompanionPomBytes(Box::new(
                ConflictingPom {
                    coord: gav.to_string(),
                    first_origin: existing.origin.clone(),
                    second_origin: origin(),
                    first_sha256: pom_digest_text(existing.blob.as_ref()),
                    second_sha256: pom_digest_text(artifact.companion_pom.as_ref()),
                },
            )))
        }
        Some(_) => Ok(()),
        None => {
            aggregate.insert(
                gav.clone(),
                AggregateCompanionPom {
                    blob: artifact.companion_pom.clone(),
                    origin: origin(),
                    module: (platform.clone(), module_path.to_string()),
                },
            );
            Ok(())
        }
    }
}

/// Fold one module's record for a support POM into a platform's or the
/// reactor-wide map, by the rules a single resolution applies
/// (`SupportPomProvenance::absorb`): a later module's repository replaces one
/// without an id, and different bytes are an error naming both modules. This
/// is the cross-module backstop, where the two sides are separate
/// resolutions. An id the lock cannot record is recorded as empty, as
/// `_remote.repositories` then names no repository. A POM only a losing
/// node read (`lost`) decides nothing: other bytes keep the record of a
/// parent or BOM, else the first.
fn merge_support_pom(
    aggregate: &mut BTreeMap<String, AggregateSupportPom>,
    coord: &str,
    (provenance, module_path, lost): (&SupportPomProvenance, &str, bool),
) -> Result<(), ResolveError> {
    let recordable = is_recordable_repo_id(&provenance.repo_id);
    let recorded = || {
        let mut provenance = provenance.clone();
        if !recordable {
            provenance.repo_id.clear();
        }
        provenance
    };
    match aggregate.get_mut(coord) {
        Some(existing) if lost && existing.provenance.sha256 != provenance.sha256 => Ok(()),
        Some(existing) if existing.lost && existing.provenance.sha256 != provenance.sha256 => {
            *existing = AggregateSupportPom {
                provenance: recorded(),
                module_path: module_path.to_string(),
                lost,
            };
            Ok(())
        }
        Some(existing) if existing.provenance.sha256 != provenance.sha256 => Err(
            ResolveError::ConflictingSupportPomBytes(Box::new(ConflictingPom {
                coord: coord.to_string(),
                first_origin: format!(
                    "{} from {}",
                    existing.module_path,
                    redact_repository_url(&existing.provenance.repo_url)
                ),
                second_origin: format!(
                    "{module_path} from {}",
                    redact_repository_url(&provenance.repo_url)
                ),
                first_sha256: existing.provenance.sha256.clone(),
                second_sha256: provenance.sha256.clone(),
            })),
        ),
        Some(existing) => {
            existing.lost &= lost;
            let keep_module = !(existing.provenance.repo_id.is_empty()
                && recordable
                && !provenance.repo_id.is_empty());
            existing.provenance.absorb(coord, &recorded())?;
            if !keep_module {
                existing.module_path = module_path.to_string();
            }
            Ok(())
        }
        None => {
            aggregate.insert(
                coord.to_string(),
                AggregateSupportPom {
                    provenance: recorded(),
                    module_path: module_path.to_string(),
                    lost,
                },
            );
            Ok(())
        }
    }
}

/// A support POM and an artifact row that pin other bytes for one `.pom`,
/// named by the module that read each, and the platform where the lock has
/// several. A row without a POM agrees, as the lockfile accepts.
fn refuse_support_companion_conflict(
    lock: &Lockfile,
    companions: &BTreeMap<Gav, AggregateCompanionPom>,
) -> Result<(), ResolveError> {
    let Some(coord) = lock.support_companion_conflict() else {
        return Ok(());
    };
    let name = |platform: &Platform, path: &str| match lock.platforms.len() {
        1 => format!("module {path}"),
        _ => format!("module {path} on {platform}"),
    };
    let support_module = (lock.platforms.iter())
        .flat_map(|entry| (entry.modules.iter()).map(move |module| (&entry.platform, module)))
        .find(|(_, module)| module.support_poms.contains(&coord))
        .map_or_else(
            || "a module".to_string(),
            |(platform, module)| name(platform, &module.path),
        );
    let row_module = (rv_lock::split_support_pom_coord(&coord))
        .and_then(|(group, artifact, version)| companions.get(&Gav::new(group, artifact, version)))
        .filter(|companion| companion.blob.is_some())
        .map_or_else(
            || "a module".to_string(),
            |companion| name(&companion.module.0, &companion.module.1),
        );
    Err(ResolveError::ConflictingSupportCompanionPom {
        coord,
        support_module,
        row_module,
    })
}

/// Give `row`, read without its POM, the POM `other` read for the same file.
fn carry_pom(row: &mut LockArtifact, other: &LockArtifact) {
    if row.pom_sha256.is_none()
        && let Some(sha256) = &other.pom_sha256
    {
        take_pom(row, sha256, other.pom_base, other.pom_build());
    }
}

/// Pin on `row` the POM `sha256` of build `build`, or the base file when
/// `base`, spelled against the row's own build.
fn take_pom(row: &mut LockArtifact, sha256: &Sha256, base: bool, build: Option<&SnapshotStamp>) {
    row.pom_sha256 = Some(sha256.clone());
    row.pom_base = base;
    row.pom_snapshot = build
        .filter(|build| !base && Some(*build) != row.snapshot.as_ref())
        .cloned();
}

pub(crate) fn lock_artifact(coordinate: ArtifactCoord, artifact: ResolvedArtifact) -> LockArtifact {
    let mut row = LockArtifact::new(coordinate, artifact.repo_url);
    row.checksums = vec![Digest::Sha256(artifact.blob)];
    row.snapshot = artifact.snapshot;
    row.pom_snapshot = artifact.pom_snapshot;
    row.pom_base = artifact.pom_base;
    // Pinned from the resolution that produced this row, never from the
    // store's coordinate index: the index is last-writer-wins across every
    // project sharing the store, so by the time the lock is written it can
    // name a POM this graph was never built from.
    row.pom_sha256 = artifact.companion_pom;
    row
}

#[cfg(test)]
mod tests;
