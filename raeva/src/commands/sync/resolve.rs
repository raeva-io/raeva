use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use rv_config::Config;
use rv_lock::{Lockfile, Platform};
use rv_maven_model::HostInput;
use rv_repo::{RepoClient, Repository};
use rv_resolver::lock::{AssembleError, AssembledLock, PlatformModel};
use rv_resolver::{Resolver, RootRepositories};
use rv_store::Store;

use super::download::check_repinned;
use crate::commands::lock_inputs::{ReactorModel, declared_repository_urls, model_change_note};
use crate::error::{CliError, Result};
use crate::output::Output;

/// Refuse a project in which two repository URLs, from configuration or from
/// `urls`, name different directories that raeva.lock would record as the same
/// `./dir/` origin: a later run could not tell which directory resolution
/// read.
pub(super) fn check_origin_aliases(
    config: &Config,
    urls: impl IntoIterator<Item = String>,
) -> Result<()> {
    // Mirrors are endpoints, never recorded origins, so they cannot alias.
    let configured = config.repositories().iter().map(|repo| repo.url.clone());
    let urls: Vec<String> = configured.chain(urls).collect();
    match rv_lock::LockOrigins::for_root(&config.project_root)
        .alias(urls.iter().map(String::as_str))
    {
        None => Ok(()),
        Some(alias) => Err(CliError::RepositoryOriginAlias {
            origin: alias.origin,
            first: rv_lock::redact_origin(&alias.first),
            second: rv_lock::redact_origin(&alias.second),
        }),
    }
}

/// A lock whose inputs are unchanged, whose versions chosen for ranges,
/// `LATEST` and `RELEASE` a resolution keeps
/// ([`Resolver::with_locked_versions`]).
pub(super) struct Replay<'a> {
    lock: &'a Lockfile,
    /// The lock that holds the plugin tables, whose ranges the exported
    /// repository lists beside the modules': the lock as written, where a
    /// sync has taken the tables out of `lock`.
    tables: &'a Lockfile,
}

/// The lock a sync writes: what a frozen check of it replays. A resolution
/// offered every listed version reads, as Maven does, each version a range
/// lists up to the one it takes. A replay of its choices reads none of
/// those below, and where it gives the same graphs, its lock is the one
/// written. Where a module's graph differs, a version below decides what
/// the build takes, as the dependencies Maven 3.10 does not read of a node
/// it expects to lose: that module's resolution marks no POM lost, and the
/// replay offers its ranges every version it pins.
pub(super) async fn resolve_written_lock(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    platforms: &[Platform],
    models: &[ReactorModel],
    observer: Option<RootRepositories>,
) -> Result<ResolvedReactorLock> {
    let resolve = async |pinned: &[(Platform, String)], observer| {
        let (store, client) = (store.clone(), client.clone());
        let pass = Pass::Listed(pinned);
        resolve_reactor_pass(config, store, client, platforms, models, pass, observer).await
    };
    let replay = async |lock: &Lockfile| {
        let forced = forced_replay(lock);
        let lock = forced.as_ref().unwrap_or(lock);
        let (store, client) = (store.clone(), client.clone().holding_lock_choices());
        let pass = Pass::Replay(lock, lock);
        resolve_reactor_pass(config, store, client, platforms, models, pass, None).await
    };
    let listed = resolve(&[], observer).await?;
    // A parent's range records its version too.
    let ranged = (listed.lock.platforms.iter())
        .flat_map(|platform| &platform.modules)
        .any(|module| !module.range_versions.is_empty());
    if !listed.ranged && !ranged {
        return Ok(listed);
    }
    let changed = |replayed: &Result<ResolvedReactorLock>| {
        changed_graphs(
            &listed.lock,
            replayed.as_ref().ok().map(|replayed| &replayed.lock),
        )
    };
    let mut replayed = replay(&listed.lock).await;
    let mut differing = changed(&replayed);
    // What one module pins below a version its range took is listed for
    // every module that reads the repository, so it may decide another's.
    let mut pinned: Vec<(Platform, String)> = Vec::new();
    while differing.iter().any(|module| !pinned.contains(module)) {
        let more: Vec<_> = (differing.iter())
            .filter(|module| !pinned.contains(module))
            .cloned()
            .collect();
        pinned.extend(more);
        let resolved = resolve(&pinned, None).await?;
        replayed = replay(&resolved.lock).await;
        differing = changed(&replayed);
    }
    match (replayed, differing.first()) {
        // The Maven 3.9 checks of the plugins read what Maven reads.
        (Ok(replayed), None) => Ok(ResolvedReactorLock {
            pom_reads: listed.pom_reads,
            ..replayed
        }),
        (Err(cause), _) => Err(unreplayed(&listed.lock, None, Some(cause))),
        (Ok(replayed), Some(differing)) => {
            let differing = Some((differing, &replayed.lock));
            Err(unreplayed(&listed.lock, differing, None))
        }
    }
}

/// How many of the versions a replay held [`unreplayed`] names.
const HELD_SHOWN: usize = 10;

/// A sync's refusal to write `listed`, which a frozen check would not pass:
/// its replay resolves the module of `differing` otherwise, into the lock
/// given with it, or fails with `cause`.
fn unreplayed(
    listed: &Lockfile,
    differing: Option<(&(Platform, String), &Lockfile)>,
    cause: Option<CliError>,
) -> CliError {
    let held = |module: &rv_lock::LockModule| {
        let ranges = (module.range_versions.iter())
            .map(|row| format!("{}:{} {}", row.group, row.artifact, row.version));
        let markers = (module.metadata_versions.iter())
            .map(|row| format!("{}:{} {}", row.group, row.artifact, row.version));
        ranges.chain(markers).collect::<Vec<_>>()
    };
    let module_of = |lock: &Lockfile, (platform, path): &(Platform, String)| {
        let entry = (lock.platforms.iter()).find(|entry| entry.platform == *platform)?;
        (entry.modules.iter())
            .find(|module| module.path == *path)
            .cloned()
    };
    let (outcome, held, changes) = match differing {
        Some((at, replayed)) => {
            let module = module_of(listed, at);
            let graph = (module.as_ref().zip(module_of(replayed, at)))
                .is_some_and(|(a, b)| a.packages == b.packages && a.edges == b.edges);
            let target = match listed.platforms.len() {
                1 => String::new(),
                _ => format!(" for {}", at.0),
            };
            let outcome = match graph {
                true => format!("the files {}{target} takes come out differently", at.1),
                false => format!("{}{target} takes other dependencies", at.1),
            };
            let changes = super::diff::format_frozen_diff(listed, replayed);
            (
                outcome,
                module.as_ref().map(held).unwrap_or_default(),
                changes,
            )
        }
        None => {
            let modules = (listed.platforms.iter()).flat_map(|platform| &platform.modules);
            let outcome = "the project does not resolve".to_string();
            (outcome, modules.flat_map(held).collect(), String::new())
        }
    };
    CliError::UnreplayedLock {
        details: unreplayed_details(&outcome, held, &changes),
        cause: cause.map(Box::new),
    }
}

/// The versions the ranges and the plugins without one took in `tables`,
/// as [`unreplayed_tables`] names them.
pub(super) fn held_in(tables: &rv_lock::PluginTables) -> Vec<String> {
    let ranges = (tables.range_versions.iter())
        .map(|row| format!("{}:{} {}", row.group, row.artifact, row.version));
    let markers = (tables.metadata_versions.iter())
        .map(|row| format!("{}:{} {}", row.group, row.artifact, row.version));
    ranges.chain(markers).collect()
}

/// [`unreplayed`] for the plugin tables of `platform`, whose replay with
/// their versions `held` fails with `cause`.
pub(super) fn unreplayed_tables(
    held: Vec<String>,
    platform: &Platform,
    cause: CliError,
) -> CliError {
    let outcome = format!("the plugins of {platform} do not resolve");
    CliError::UnreplayedLock {
        details: unreplayed_details(&outcome, held, ""),
        cause: Some(Box::new(cause)),
    }
}

/// What [`CliError::UnreplayedLock`] says: the `outcome` of the replay, the
/// versions `held` and the entries that change.
fn unreplayed_details(outcome: &str, mut held: Vec<String>, changes: &str) -> String {
    held.sort();
    held.dedup();
    let more = held.len().saturating_sub(HELD_SHOWN);
    held.truncate(HELD_SHOWN);
    let mut details = format!(
        "raeva cannot write raeva.lock: resolved again with each range, LATEST and RELEASE \
         held at the version it took, as '{}' resolves, {outcome}",
        crate::output::command_line("sync --frozen")
    );
    if !held.is_empty() {
        details.push_str(&format!("\n  held: {}", held.join(", ")));
    }
    if more > 0 {
        details.push_str(&format!(" and {more} more"));
    }
    // The diff's own last line says a sync lists the rest.
    let changes: String = (changes.lines())
        .filter(|line| !line.trim_start().starts_with("... and "))
        .map(|line| format!("\n{line}"))
        .collect();
    if !changes.is_empty() {
        details.push_str(&format!("\n  these entries change:{changes}"));
    }
    details
}

/// `lock` with the version of the test hook `rv_config::replayed_range` in
/// the range rows of its artifact, where the hook is set.
fn forced_replay(lock: &Lockfile) -> Option<Lockfile> {
    let (artifact, version) = rv_config::replayed_range()?;
    let mut lock = lock.clone();
    let rows = (lock.platforms.iter_mut())
        .flat_map(|platform| &mut platform.modules)
        .flat_map(|module| &mut module.range_versions);
    for row in rows.filter(|row| format!("{}:{}", row.group, row.artifact) == artifact) {
        row.version.clone_from(&version);
    }
    Some(lock)
}

/// The modules, each a platform and a POM path, whose graph `replayed`
/// resolves differently from `listed`: every module when there is no
/// replay, or when the rows of its platform differ and no module's graph
/// does.
fn changed_graphs(listed: &Lockfile, replayed: Option<&Lockfile>) -> Vec<(Platform, String)> {
    let mut changed = Vec::new();
    for platform in &listed.platforms {
        let other = replayed.and_then(|lock| {
            (lock.platforms.iter()).find(|other| other.platform == platform.platform)
        });
        let same = |module: &&rv_lock::LockModule| {
            (other.into_iter().flat_map(|other| &other.modules)).any(|other| {
                other.path == module.path
                    && other.packages == module.packages
                    && other.edges == module.edges
            })
        };
        let rows = other.is_some_and(|other| other.artifacts == platform.artifacts);
        let modules: Vec<_> = platform
            .modules
            .iter()
            .filter(|module| !same(module))
            .collect();
        let modules = match (modules.is_empty(), rows) {
            (true, false) => platform.modules.iter().collect(),
            _ => modules,
        };
        changed.extend(
            (modules.into_iter()).map(|module| (platform.platform.clone(), module.path.clone())),
        );
    }
    changed
}

/// A replay of the choices of `lock`, whose inputs are unchanged: what a
/// plain sync writes in place of a lock a frozen check refuses, which
/// drops what a sync does not pin and moves no choice. Where it gives a
/// module another graph than `lock` holds, it stands only if a replay of
/// its own lock gives it again.
pub(super) async fn replay_of(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    held: Option<&Lockfile>,
    platforms: &[Platform],
    models: &[ReactorModel],
) -> Option<ResolvedReactorLock> {
    let selected = lock.select_platforms(platforms).ok()?;
    let (lock, tables) = (&*selected.without_plugins(), held.unwrap_or(&*selected));
    let (replay, client) = (Replay { lock, tables }, client.holding_lock_choices());
    let replayed = resolve_reactor_lock(
        config,
        store.clone(),
        client.clone(),
        platforms,
        models,
        Some(&replay),
        None,
    )
    .await;
    let replayed = replayed.ok()?;
    if changed_graphs(lock, Some(&replayed.lock)).is_empty() {
        return Some(replayed);
    }
    let again = Replay {
        lock: &replayed.lock,
        tables,
    };
    let again = resolve_reactor_lock(config, store, client, platforms, models, Some(&again), None);
    let again = again.await.ok()?;
    (changed_graphs(&replayed.lock, Some(&again.lock)).is_empty()).then_some(replayed)
}

/// The replay of the choices of `lock` under `models` that an edit
/// changed, where the frozen check passes it: the edit changed no
/// dependency, so a plain sync writes this resolution, which differs from
/// `lock` in what it records of the models alone.
pub(super) async fn held_through_edit(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    held: Option<&Lockfile>,
    models: &[ReactorModel],
) -> Option<ResolvedReactorLock> {
    let (lock, tables) = (&*lock.without_plugins(), held.unwrap_or(lock));
    let platforms: Vec<_> = models.iter().map(|model| model.platform.clone()).collect();
    let (replay, client) = (Replay { lock, tables }, client.not_reading_ahead());
    let resolved = resolve_reactor_lock(
        config,
        store,
        client,
        &platforms,
        models,
        Some(&replay),
        None,
    );
    let mut resolved = resolved.await.ok()?;
    // The check compares the lock with the platforms this run leaves out
    // merged in, which the sync does for the lock it writes.
    let written = resolved.lock.clone();
    let (reads, trusted) = (&resolved.reads, &resolved.trusted_repositories);
    super::merge::merge_previous(
        config,
        &mut resolved.lock,
        Some(lock),
        None,
        models,
        reads,
        trusted,
        None,
    )
    .ok()?;
    check_repinned(lock, &resolved.lock).ok()?;
    let stands = drift(config, lock, &resolved, false).is_none();
    resolved.lock = written;
    stands.then_some(resolved)
}

/// What one resolution of the reactor offers a range.
#[derive(Clone, Copy)]
enum Pass<'a> {
    /// Every version the repositories list, marking no POM lost that
    /// these modules read ([`Resolver::pinning_reads_of`]).
    Listed(&'a [(Platform, String)]),
    /// The choices this lock records, and the lock that holds its plugin
    /// tables ([`Resolver::with_locked_versions`]).
    Replay(&'a Lockfile, &'a Lockfile),
}

pub(super) async fn resolve_reactor_lock(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    platforms: &[Platform],
    models: &[ReactorModel],
    replay: Option<&Replay<'_>>,
    observer: Option<RootRepositories>,
) -> Result<ResolvedReactorLock> {
    let pass = replay.map_or(Pass::Listed(&[]), |replay| {
        Pass::Replay(replay.lock, replay.tables)
    });
    resolve_reactor_pass(config, store, client, platforms, models, pass, observer).await
}

async fn resolve_reactor_pass(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    platforms: &[Platform],
    models: &[ReactorModel],
    pass: Pass<'_>,
    observer: Option<RootRepositories>,
) -> Result<ResolvedReactorLock> {
    // Platforms resolve concurrently. They share only the parsed-POM cache,
    // keyed by the POM's bytes; every module on every platform gets its own
    // metadata, project and missing-parent caches.
    let resolver = Resolver::new(Arc::new(config.clone()), store, client)
        .with_stall_timeout(workspace_stall_timeout())
        .observing_root_repositories(observer);
    let resolver = match pass {
        Pass::Listed(pinned) => resolver.pinning_reads_of(pinned),
        Pass::Replay(lock, tables) => resolver.with_locked_versions(lock, tables),
    };
    let futures: Vec<_> = platforms
        .iter()
        .map(|platform| {
            let model = super::model_for(models, platform).clone();
            let resolver = &resolver;
            let several = platforms.len() > 1;
            async move {
                let resolution = resolver
                    .resolve_workspace(&model.workspace, platform)
                    .await
                    .map_err(|error| match several {
                        true => error.on_platform(&platform.to_string()),
                        false => error,
                    })?;
                Ok::<_, rv_resolver::ResolveError>((model, resolution))
            }
        })
        .collect();

    // Every platform runs to the end, so the warnings do not depend on which
    // one fails first, and the error reported is the first in platform
    // order.
    let resolved = futures::future::join_all(futures).await;
    // Freeing the parsed POMs takes a while and nothing waits for it.
    drop(std::thread::Builder::new().spawn(move || drop(resolver)));
    let resolved = resolved
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let (models_resolved, resolutions): (Vec<ReactorModel>, Vec<_>) = resolved.into_iter().unzip();
    let platform_repositories = resolutions
        .iter()
        .map(|resolution| {
            let modules = resolution.modules.iter().map(|module| &module.resolution);
            PlatformRepositories {
                platform: resolution.platform.clone(),
                trusted: (modules.clone())
                    .flat_map(|module| module.trusted_repositories.iter().cloned())
                    .collect(),
                modules: (resolution.modules.iter())
                    .map(|module| {
                        let trusted = &module.resolution.trusted_repositories;
                        (module.pom_path.clone(), trusted.clone())
                    })
                    .collect(),
                imports: modules
                    .flat_map(|module| module.import_repositories.iter().cloned())
                    .collect(),
            }
        })
        .collect();
    let pom_reads = (resolutions.iter())
        .map(|resolution| {
            let modules = (resolution.modules.iter())
                .map(|module| (module.pom_path.clone(), module.resolution.pom_reads.clone()));
            (resolution.platform.clone(), modules.collect())
        })
        .collect();
    let ranged = (resolutions.iter())
        .flat_map(|resolution| &resolution.modules)
        .any(|module| module.resolution.ranged);
    let resolutions = models_resolved
        .iter()
        .map(|model| PlatformModel {
            active_profiles: &model.active_profiles,
            pom_hashes: &model.pom_hashes,
            whole_reactor_pom_hashes: &model.whole_reactor_pom_hashes,
        })
        .zip(resolutions)
        .collect();
    let AssembledLock {
        mut lock,
        trusted_repositories,
        platform_reads,
        ..
    } = rv_resolver::lock::assemble(config, resolutions).map_err(|err| match err {
        AssembleError::Resolve(err) => CliError::Resolve(*err),
        AssembleError::Lock(err) => CliError::Lock(err),
        AssembleError::SystemFile { path, reason } => {
            CliError::InvalidProjectInput { path, reason }
        }
    })?;
    check_origin_aliases(
        config,
        declared_repository_urls(config, models)
            .chain(trusted_repositories.iter().map(|repo| repo.url.clone()))
            .chain(lock.repo_ids.keys().cloned()),
    )?;
    // The spelling raeva.lock records, so the frozen comparison, the diff and
    // the carry-forward of an earlier lock all compare like with like.
    let origins = rv_lock::LockOrigins::for_root(&config.project_root);
    lock.relativize_origins(&origins)?;
    let platforms = lock.platforms.iter();
    let file_origins = (platforms.clone().flat_map(|platform| &platform.artifacts))
        .flat_map(|artifact| artifact.origins());
    let pom_origins = (platforms
        .clone()
        .flat_map(|platform| platform.support_poms.values()))
    .map(|pin| pin.repo_url.as_str());
    let range_origins = platforms.flat_map(rv_lock::LockPlatform::range_origins);
    if (file_origins.chain(pom_origins).chain(range_origins)).any(str::is_empty)
        && let Some(refusal) = empty_origin_refusal(
            &rv_repo::LockRepositorySelector::new(config, &origins, &trusted_repositories)
                .select("", None),
        )
    {
        return Err(CliError::Lock(rv_lock::LockError::UnrecordableOrigin(
            refusal.to_string(),
        )));
    }

    Ok(ResolvedReactorLock {
        lock,
        trusted_repositories,
        platform_repositories,
        reads: PlatformReads(platform_reads),
        pom_reads,
        ranged,
    })
}

pub(crate) struct ResolvedReactorLock {
    pub(super) lock: Lockfile,
    pub(super) trusted_repositories: Vec<Repository>,
    platform_repositories: Vec<PlatformRepositories>,
    pub(super) reads: PlatformReads,
    /// What each platform's modules read of POMs, by module, for the Maven
    /// 3.9 checks of the plugins.
    pub(super) pom_reads: ModulePomReads,
    /// Whether a dependency range of a module read a list of versions.
    ranged: bool,
}

/// Each platform's modules' POM reads, by module path.
pub(crate) type ModulePomReads = Vec<(Platform, Vec<(String, rv_lock::PomReads)>)>;

/// The repositories one platform's resolution admitted.
struct PlatformRepositories {
    platform: Platform,
    /// Those it searched for artifacts and support POMs.
    trusted: Vec<Repository>,
    /// Those each module searched, by its POM path.
    modules: Vec<(String, Vec<Repository>)>,
    /// Each support POM an imported BOM's build read, with a repository
    /// only imported BOMs declare that the read searched.
    imports: Vec<(String, Repository)>,
}

/// When a run resolved several platforms, what each one's builds read.
pub(crate) struct PlatformReads(pub(super) Vec<(Platform, Vec<BTreeSet<HostInput>>)>);

impl ResolvedReactorLock {
    pub(super) fn repositories_for(&self, platform: &Platform) -> &[Repository] {
        self.platform(platform)
            .map_or(&[], |repositories| &repositories.trusted)
    }

    /// What `platform`'s imported BOMs searched; see
    /// [`PlatformRepositories::imports`].
    fn import_repositories_for(&self, platform: &Platform) -> &[(String, Repository)] {
        self.platform(platform)
            .map_or(&[], |repositories| &repositories.imports)
    }

    /// What the module of `path` searched on `platform`.
    fn module_repositories_for(&self, platform: &Platform, path: &str) -> &[Repository] {
        (self.platform(platform).iter())
            .flat_map(|repositories| &repositories.modules)
            .find(|(module, _)| module == path)
            .map_or(&[], |(_, trusted)| trusted)
    }

    fn platform(&self, platform: &Platform) -> Option<&PlatformRepositories> {
        (self.platform_repositories.iter()).find(|repositories| repositories.platform == *platform)
    }
}

/// How many of the files `lock` pins for `platforms` the store lacks, and
/// how many it pins, counting a stored file only where one of `trusted`,
/// the configuration or the row's origin served it. When the store holds a
/// file's bytes from another repository and `resolve` holds models, first
/// adds to `trusted` the repositories a resolution of them trusts, a remote
/// parent's included: a restore that fell back to one keeps the configured
/// origin. A resolution that fails adds none.
pub(crate) async fn count_stored(
    config: &Config,
    store: Arc<Store>,
    client: &RepoClient,
    lock: &Lockfile,
    platforms: &[Platform],
    trusted: &mut Vec<Repository>,
    resolve: Option<&[ReactorModel]>,
) -> Result<(usize, usize)> {
    let configs = platform_configs(config, platforms);
    let clients = platform_clients(&configs, client);
    let count = async |trusted: &[Repository]| {
        let contexts = restore_contexts(&configs, platforms, &clients, trusted);
        rv_repo::count_missing(&store, lock, &contexts).await
    };
    let (missing, unserved, files) = count(trusted).await?;
    let Some(models) = resolve.filter(|_| unserved > 0) else {
        return Ok((missing, files));
    };
    let platforms: Vec<_> = models.iter().map(|model| model.platform.clone()).collect();
    let resolved = resolve_reactor_lock(
        config,
        store.clone(),
        client.clone(),
        &platforms,
        models,
        None,
        None,
    )
    .await;
    let Ok(resolved) = resolved else {
        return Ok((missing, files));
    };
    trusted.extend(resolved.trusted_repositories);
    let (missing, _, files) = count(trusted).await?;
    Ok((missing, files))
}

/// Each of `platforms`' own configuration.
pub(crate) fn platform_configs(config: &Config, platforms: &[Platform]) -> Vec<Config> {
    (platforms.iter())
        .map(|platform| config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]))
        .collect()
}

/// A client for each of `configs`, with that platform's filters and
/// credentials.
pub(crate) fn platform_clients(configs: &[Config], client: &RepoClient) -> Vec<RepoClient> {
    (configs.iter())
        .map(|config| client.for_platform(config))
        .collect()
}

/// A restore context for each of `platforms`, whose own configuration and
/// client `configs` and `clients` hold in order, trusting `trusted`.
pub(crate) fn restore_contexts<'a>(
    configs: &'a [Config],
    platforms: &'a [Platform],
    clients: &'a [RepoClient],
    trusted: &'a [Repository],
) -> Vec<rv_repo::RestoreContext<'a>> {
    (configs.iter().zip(clients).zip(platforms))
        .map(|((config, client), platform)| rv_repo::RestoreContext {
            config,
            client,
            platforms: std::slice::from_ref(platform),
            trusted_repositories: trusted,
        })
        .collect()
}

/// The repositories a resolution of `models` trusts, as the frozen check
/// fetches pinned files from them: remote parents' and those dependency
/// POMs declare that the policy admits. Offline the resolution reads every
/// model before any file, so they are here even when it then stops at a
/// file the store holds from no route it admits. The resolution replays
/// `lock`'s version choices, and reports a module's repositories only for
/// a graph of the lock's rows, as a passing frozen check solves: a seed's
/// unpinned rows cannot steer it to a POM that declares others. Beside
/// them, the repositories imported BOMs declare, for the support POMs
/// their builds read through them.
pub(crate) async fn resolution_trust(
    config: &Config,
    store: Arc<Store>,
    client: &RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
) -> ResolutionTrust {
    let (lock, tables) = (&*lock.without_plugins(), lock);
    let replay = Replay { lock, tables };
    let platforms: Vec<_> = models.iter().map(|model| model.platform.clone()).collect();
    let learned = Arc::new(std::sync::Mutex::new(ResolutionTrust::default()));
    let observer: RootRepositories = Arc::new({
        let learned = Arc::clone(&learned);
        move |_: &Platform, repos: &[Repository], imports: &[(String, Repository)]| {
            let mut learned = learned
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            learned.repositories.extend(repos.iter().cloned());
            learned.imports.extend(imports.iter().cloned());
        }
    });
    // What it learned stands whether or not it finishes.
    let failed = resolve_reactor_lock(
        config,
        store,
        client.clone().holding_lock_choices(),
        &platforms,
        models,
        Some(&replay),
        Some(observer),
    )
    .await
    .err();
    let learned = std::mem::take(
        &mut *learned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    ResolutionTrust { failed, ..learned }
}

/// What [`resolution_trust`] learned.
#[derive(Default)]
pub(crate) struct ResolutionTrust {
    /// The repositories the resolution trusts for every file.
    pub(crate) repositories: Vec<Repository>,
    /// Each support POM an imported BOM's build read, by `g:a:v`, with a
    /// repository only imported BOMs declare that the read searched: the
    /// frozen check takes that POM, and nothing else, from it.
    pub(crate) imports: Vec<(String, Repository)>,
    /// Why the resolution failed, if it did.
    pub(crate) failed: Option<CliError>,
}

/// Resolve current models and validate the result without rewriting the lock.
/// Both frozen sync and freshness checks use this gate. Platforms left out
/// follow plain sync's preservation rules, so one it would drop is drift.
/// Returns the fresh resolution, which names the reactor's current versions,
/// and the repositories it trusted, a remote parent's included.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn validate_frozen_resolution(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    held: Option<&Lockfile>,
    models: &[ReactorModel],
    models_match: bool,
    output: &Output,
) -> Result<(Lockfile, Vec<Repository>)> {
    let resolved = recompute(
        config,
        store,
        client,
        lock,
        held,
        models,
        models_match,
        output,
    )
    .await?;
    Ok((resolved.lock, resolved.trusted_repositories))
}

/// [`validate_frozen_resolution`], returning the whole resolution. A lock
/// it finds out of date names the profiles turned on or off since first.
#[allow(clippy::too_many_arguments)]
pub(super) async fn recompute(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    held: Option<&Lockfile>,
    models: &[ReactorModel],
    models_match: bool,
    output: &Output,
) -> Result<ResolvedReactorLock> {
    let again = resolve_again(
        config,
        store,
        client,
        lock,
        held,
        models,
        models_match,
        output,
    );
    again.await.map_err(|err| {
        // Without the network a profile's new file shows as one raeva
        // cannot fetch.
        let err = match unpinned_pom(&err, lock) {
            Some(coord) if models_changed_profiles(lock, models) => {
                CliError::lockfile_mismatch(format!(
                    "raeva.lock is out of date: the build reads {coord}, which raeva.lock \
                         does not pin"
                ))
            }
            _ => err,
        };
        crate::commands::lock_inputs::with_profile_change(err, lock, models)
    })
}

fn models_changed_profiles(lock: &Lockfile, models: &[ReactorModel]) -> bool {
    models.iter().any(|model| {
        matches!(
            lock.model_drift(&[model.current(lock)]),
            Some(rv_lock::inputs::ModelDrift::Profiles { .. })
        )
    })
}

/// The POM `error`, a resolution's failure, could not fetch, where `lock`
/// pins no such POM: what a changed build reads, which an up-to-date lock
/// pins every one of.
pub(crate) fn unpinned_pom(error: &CliError, lock: &Lockfile) -> Option<String> {
    use rv_resolver::ResolveError as E;
    let CliError::Resolve(error) = error else {
        return None;
    };
    let mut error: &E = error;
    let coord = loop {
        error = match error {
            E::Repo {
                coord: Some(coord), ..
            } => break coord,
            E::SearchedModel { error, .. }
            | E::Declared { error, .. }
            | E::Plugin { error, .. }
            | E::MultipleArtifactErrors { first: error, .. } => &**error,
            _ => return None,
        };
    };
    let plain = |part: &&str| {
        !part.is_empty()
            && (part.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let parts: Vec<&str> = coord.split(':').collect();
    let [group, artifact, version] = parts[..] else {
        return None;
    };
    if !parts.iter().all(plain) || version.ends_with("SNAPSHOT") {
        return None;
    }
    let path = rv_maven_types::layout::artifact_path_from_parts(
        group, artifact, version, version, "pom", None,
    );
    (!lock.pinned_paths().contains_key(&path)).then(|| coord.clone())
}

/// [`recompute`] without the profiles.
///
/// `models_match` says the inputs are unchanged, so the lock's version
/// choices stand as a plain sync would keep them: the resolution replays
/// them, offering a range, `LATEST` or `RELEASE` only the versions the lock
/// records, and the lock passes only when the replay matches it. A failed
/// replay is explained by [`replay_failed`].
///
/// Unchanged inputs are first checked from what raeva holds: the replay
/// under the lock's choices ([`RepoClient::holding_lock_choices`]). When
/// that does not pass, its result is dropped and the check above runs
/// from scratch ([`RepoClient::with_fresh_memory`]), and only its result
/// counts.
#[allow(clippy::too_many_arguments)]
async fn resolve_again(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    held: Option<&Lockfile>,
    models: &[ReactorModel],
    models_match: bool,
    output: &Output,
) -> Result<ResolvedReactorLock> {
    // The plugin tables are checked on their own.
    let (lock, tables) = (&*lock.without_plugins(), held.unwrap_or(lock));
    let client = client.not_reading_ahead();
    let (_prefetch, observer) =
        super::download::prefetch_pinned(config, &client, &store, lock, models);
    let platforms: Vec<_> = models.iter().map(|model| model.platform.clone()).collect();
    if client.is_offline() {
        seed_support_poms(config, &store, &client, lock, models).await;
    }
    let resolve = async |client: &RepoClient, replay: Option<&Replay<'_>>| {
        let (store, client, observer) = (store.clone(), client.clone(), observer.clone());
        let mut resolved = match replay {
            Some(_) => {
                resolve_reactor_lock(config, store, client, &platforms, models, replay, observer)
                    .await?
            }
            None => {
                resolve_written_lock(config, store, client, &platforms, models, observer).await?
            }
        };
        super::merge::merge_previous(
            config,
            &mut resolved.lock,
            Some(lock),
            None,
            models,
            &resolved.reads,
            &resolved.trusted_repositories,
            None,
        )?;
        check_repinned(lock, &resolved.lock)?;
        match drift(config, lock, &resolved, models_match) {
            Some(err) => Err(naming_the_plugins_use(err, lock, tables, &resolved.lock)),
            None => Ok(resolved),
        }
    };
    // Edited POMs too replay the lock's choices: a use it records none for
    // fails, and only then does a resolution offered every listed version
    // say what the lock would become.
    let (held, replay) = (Replay { lock, tables }, Some(Replay { lock, tables }));
    let check = async |client: &RepoClient| match resolve(client, replay.as_ref()).await {
        Err(err) => Err(replay_failed(err, async || resolve(client, None).await).await),
        resolved => resolved,
    };
    // Unchanged inputs are first checked from what raeva holds, under the
    // lock's choices. Anything but a pass is checked again from scratch.
    let first = match models_match {
        true => resolve(&client.clone().holding_lock_choices(), Some(&held)).await,
        false => check(&client).await,
    };
    let resolved = match first {
        Ok(resolved) => resolved,
        Err(first) if models_match => check(&client.with_fresh_memory())
            .await
            .map_err(|second| checked_again(config, first, second))?,
        Err(err) => return Err(err),
    };
    if let Some(note) = model_change_note(lock, &resolved.lock, models) {
        output.note(&note);
    }
    Ok(resolved)
}

/// The error `second` of a check made again after its first pass, from
/// what raeva holds, ended in `first`. When the second could not reach a
/// repository, it also names what the first found, the lock's trouble
/// there.
pub(super) fn checked_again(config: &Config, first: CliError, second: CliError) -> CliError {
    let env = crate::error::HintEnv::for_config(config);
    let network = |err: &CliError| err.diagnose(&env).status == crate::error::ExitStatus::Network;
    if !network(&second) || network(&first) {
        return second;
    }
    CliError::WithHint {
        cause: Box::new(second),
        hint: format!("{FIRST_FOUND}{first}"),
    }
}

const FIRST_FOUND: &str = "From what raeva holds, the check found: ";

/// `err`, with what the first pass of `checked` found ([`checked_again`]),
/// for a later step's failure that stands in for it.
pub(super) fn with_first_finding(err: CliError, checked: &CliError) -> CliError {
    match checked {
        CliError::WithHint { hint, .. } if hint.starts_with(FIRST_FOUND) => CliError::WithHint {
            cause: Box::new(err),
            hint: hint.clone(),
        },
        _ => err,
    }
}

/// The error of a frozen check whose replay of the lock's version choices
/// failed with `replayed`. A replay of a use the lock records no choice
/// for is out of date: the error is the drift of a resolution offered every
/// listed version, `unrestricted`, which names what the lock would become,
/// and else a mismatch that names the use. That resolution's result never
/// passes the check.
pub(super) async fn replay_failed<T>(
    replayed: CliError,
    unrestricted: impl AsyncFnOnce() -> Result<T>,
) -> CliError {
    let Some(unlisted) = unrecorded_choice(&replayed) else {
        return replayed;
    };
    let mut details = unlisted.to_string();
    if let CliError::Resolve(rv_resolver::ResolveError::Declared { module, via, .. }) = &replayed {
        let through = (!via.is_empty()).then(|| format!("through {}", via.join(" -> ")));
        let module = (!module.is_empty()).then(|| format!("in {module}"));
        let place: Vec<String> = module.into_iter().chain(through).collect();
        if !place.is_empty() {
            details.push_str(&format!(", {}", place.join(", ")));
        }
    }
    let update = crate::output::command_line("sync --update");
    let mut hint = format!(
        "Run '{update}' to choose among the versions listed now, read 'git diff raeva.lock' and \
         commit it"
    );
    match unrestricted().await {
        Err(drift @ CliError::LockfileMismatch { .. }) => return drift,
        Err(other) => {
            let reason = other.to_string();
            let first = reason.lines().next().unwrap_or_default();
            details.push_str(&format!(
                "\nA resolution offered every listed version failed too: {first}"
            ));
            // Which is what sync --update runs.
            hint = format!(
                "Fix what the resolution offered every listed version fails on, such as a \
                 range no listed version is in, then run '{update}', read 'git diff \
                 raeva.lock' and commit it"
            );
        }
        Ok(_) => {}
    }
    CliError::lockfile_mismatch_with(details, hint)
}

/// The resolution error of a replay of a use the lock records no choice
/// for.
pub(super) fn unrecorded_choice(err: &CliError) -> Option<&rv_resolver::ResolveError> {
    let CliError::Resolve(err) = err else {
        return None;
    };
    let err = match err.cause() {
        rv_resolver::ResolveError::Plugin { error, .. } => error.cause(),
        err => err,
    };
    matches!(err, rv_resolver::ResolveError::UnrecordedChoice { .. }).then_some(err)
}

/// Cache the support POMs `lock` pins for the platforms of `models` that
/// the store holds from the repository it records, which the
/// configuration or the models' POMs declare, as a restore does, for an
/// offline resolution to read when the metadata cache lost them. One it
/// cannot cache is left for the resolution to report.
async fn seed_support_poms(
    config: &Config,
    store: &Store,
    client: &RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
) {
    let client = client.clone().with_lock_pins(lock).keeping_cached_poms();
    for model in models {
        let platform = &model.platform;
        let Some(entry) = (lock.platforms.iter()).find(|entry| entry.platform == *platform) else {
            continue;
        };
        let declared = (client.policy())
            .admit(
                model.declared_repositories(),
                rv_repo::Declaration::LocalPom,
            )
            .admitted;
        let config = config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
        let client = client.for_platform(&config);
        let context = rv_repo::RestoreContext {
            config: &config,
            client: &client,
            platforms: std::slice::from_ref(platform),
            trusted_repositories: &declared,
        };
        rv_repo::seed_support_poms(store, &context, &entry.support_poms).await;
    }
}

/// A row of `lock` whose recorded origin is not the one `resolved` took,
/// held by a module that does not search it: `selector` gives, for a
/// platform, the selection among a module's repositories. Maven builds such
/// a module offline only from a repository it searches, so the file the
/// export labels with the other repository's id fails its build.
fn unsearched_origin(
    lock: &Lockfile,
    resolved: &ResolvedReactorLock,
    selector: impl Fn(&Platform, &[Repository]) -> rv_repo::LockRepositorySelector,
) -> Option<rv_lock::drift::ResolutionDrift> {
    for entry in &lock.platforms {
        let Some(fresh) =
            (resolved.lock.platforms.iter()).find(|other| other.platform == entry.platform)
        else {
            continue;
        };
        for row in &entry.artifacts {
            let moved = (fresh.artifacts.iter())
                .any(|other| other.coordinate == row.coordinate && other.repo_url != row.repo_url);
            if !moved {
                continue;
            }
            let holders = (fresh.modules.iter()).filter(|module| {
                (module.packages.iter()).any(|package| package.coordinate == row.coordinate)
            });
            for module in holders {
                let trusted = resolved.module_repositories_for(&entry.platform, &module.path);
                if (selector(&entry.platform, trusted)
                    .select(&row.repo_url, None)
                    .declared())
                .is_none()
                {
                    return Some(rv_lock::drift::ResolutionDrift::Artifact {
                        platform: entry.platform.clone(),
                        coord: row.coordinate.to_string(),
                    });
                }
            }
        }
    }
    None
}

/// The mismatch of `lock` with a resolution merged under its mode's
/// platform rules, if they differ; `inputs_match` when the lock's inputs
/// are unchanged.
fn drift(
    config: &Config,
    lock: &Lockfile,
    resolved: &ResolvedReactorLock,
    inputs_match: bool,
) -> Option<CliError> {
    let origins = rv_lock::LockOrigins::for_root(&config.project_root);
    let selectors: HashMap<_, _> = lock
        .platforms
        .iter()
        .map(|entry| {
            let platform = &entry.platform;
            let config = config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
            let trusted = resolved.repositories_for(platform);
            let selector = rv_repo::LockRepositorySelector::new(&config, &origins, trusted);
            (platform, (selector, config))
        })
        .collect();
    let platform = |platform: &Platform| selectors.get(platform).expect("recorded platform");
    let declared =
        |at: &Platform, url: &str| (platform(at).0.select(url, None).declared()).is_some();
    let declared_for_support_poms = |at: &Platform, coord: &str, url: &str| {
        let searched: Vec<_> = (resolved.import_repositories_for(at).iter())
            .filter(|(read, _)| read == coord)
            .map(|(_, repository)| repository.clone())
            .collect();
        !searched.is_empty()
            && (rv_repo::LockRepositorySelector::new(&platform(at).1, &origins, &searched))
                .select(url, None)
                .declared()
                .is_some()
    };
    let drift = match unsearched_origin(lock, resolved, |at, trusted| {
        rv_repo::LockRepositorySelector::new(&platform(at).1, &origins, trusted)
    }) {
        Some(drift) => drift,
        None => lock.resolution_drift(&resolved.lock, declared, declared_for_support_poms)?,
    };
    if let Some(gone) = pinned_poms_gone(lock, &resolved.lock) {
        return Some(gone);
    }
    let diff = super::diff::format_frozen_diff(lock, &resolved.lock);
    let uses = unrecorded_uses(lock, &resolved.lock);
    let drift = match uses.is_empty() {
        true => drift.to_string(),
        false => format!(
            "{drift}; raeva.lock records no choice for {}",
            crate::commands::util::join_and(uses)
        ),
    };
    let details = if diff.is_empty() {
        format!("{DRIFTED}{drift}")
    } else {
        format!("{DRIFTED}{drift}; these entries change:\n{diff}")
    };
    Some(match crate::commands::lock_inputs::jdk_hint(config, lock) {
        Some(hint) => CliError::lockfile_mismatch_with(details, hint),
        None if inputs_match => CliError::lockfile_mismatch_with(details, inputs_match_hint()),
        None => CliError::lockfile_mismatch(details),
    })
}

/// How many uses a frozen check's message names.
const NAMED_USES: usize = 3;

/// The uses a module of `fresh` takes a version of from a range, `RELEASE`
/// or `LATEST` that the same module of `lock` records no choice for, such
/// as a dependency edited to a range, as `group:artifact (a range) in
/// path`.
fn unrecorded_uses(lock: &Lockfile, fresh: &Lockfile) -> Vec<String> {
    let mut uses = BTreeSet::new();
    for entry in &fresh.platforms {
        let Some(old) = (lock.platforms.iter()).find(|other| other.platform == entry.platform)
        else {
            continue;
        };
        for module in &entry.modules {
            let Some(was) = (old.modules.iter()).find(|other| other.path == module.path) else {
                continue;
            };
            let ranged: BTreeSet<(&str, &str)> = (was.range_versions.iter())
                .map(|taken| (taken.group.as_str(), taken.artifact.as_str()))
                .chain(
                    (was.evicted_ranges.iter())
                        .map(|lost| (lost.group.as_str(), lost.artifact.as_str())),
                )
                .collect();
            for taken in &module.range_versions {
                if !ranged.contains(&(taken.group.as_str(), taken.artifact.as_str())) {
                    let (group, artifact) = (&taken.group, &taken.artifact);
                    uses.insert(format!("{group}:{artifact} (a range) in {}", module.path));
                }
            }
            for taken in &module.metadata_versions {
                let recorded = (was.metadata_versions.iter()).any(|other| {
                    (&other.group, &other.artifact, other.kind)
                        == (&taken.group, &taken.artifact, taken.kind)
                });
                let kind = match taken.kind {
                    rv_lock::MetadataVersionKind::Release => "RELEASE",
                    rv_lock::MetadataVersionKind::Latest => "LATEST",
                    rv_lock::MetadataVersionKind::Range => continue,
                };
                if !recorded {
                    let (group, artifact) = (&taken.group, &taken.artifact);
                    uses.insert(format!("{group}:{artifact} ({kind}) in {}", module.path));
                }
            }
        }
    }
    let count = uses.len();
    let mut named: Vec<String> = uses.into_iter().take(NAMED_USES).collect();
    if count > NAMED_USES {
        named.push(format!("{} more", count - NAMED_USES));
    }
    named
}

/// The POMs `lock` pins for which the resolution that gave `fresh` found no
/// file, each named with the repositories `lock` records for it. A warm
/// home holds the jars, so this is what tells it, as an empty home's
/// downloads do, that a repository lost the files or cannot be reached.
fn pinned_poms_gone(lock: &Lockfile, fresh: &Lockfile) -> Option<CliError> {
    let mut gone = BTreeSet::new();
    for entry in &lock.platforms {
        let Some(now) = (fresh.platforms.iter()).find(|other| other.platform == entry.platform)
        else {
            continue;
        };
        let rows: HashMap<_, _> = (now.artifacts.iter())
            .map(|row| (&row.coordinate, row))
            .collect();
        for row in &entry.artifacts {
            let (Some(pin), Some(found)) = (&row.pom_sha256, rows.get(&row.coordinate)) else {
                continue;
            };
            if found.pom_sha256.is_some() || row.is_own_pom() {
                continue;
            }
            let pom = rv_maven_types::ArtifactCoord::of(row.pom_gav(), "pom", None);
            let file = row.pom_gav().version().to_string();
            let path = rv_maven_types::layout::artifact_path(&pom, &row.directory_version(), &file);
            let origins: Vec<String> = row.pom_origins().map(rv_lock::redact_origin).collect();
            let pin = pin.to_string();
            gone.insert(format!(
                "  {path} (sha256 {}) from {}",
                &pin[..12.min(pin.len())],
                origins.join(", ")
            ));
        }
    }
    (!gone.is_empty()).then(|| CliError::PinnedFilesGone {
        gone: gone.into_iter().collect(),
    })
}

/// `mismatch` with a line for each version a module of `fresh` takes that
/// `lock` does not give it and `tables` records for a range of the plugins:
/// the exported repository lists that version for both uses, so the line
/// names the artifact, the module, what the module recorded, and the
/// plugins' range.
fn naming_the_plugins_use(
    mismatch: CliError,
    lock: &Lockfile,
    tables: &Lockfile,
    fresh: &Lockfile,
) -> CliError {
    let (mut details, hint, unlocked_build) = match mismatch {
        CliError::LockfileMismatch {
            details,
            hint,
            unlocked_build,
        } => (details, hint, unlocked_build),
        other => return other,
    };
    let mut lines = std::collections::BTreeSet::new();
    for entry in &fresh.platforms {
        let at = |other: &&rv_lock::LockPlatform| other.platform == entry.platform;
        let plugins = tables.platforms.iter().find(at);
        let (Some(held), Some(plugins)) = (
            lock.platforms.iter().find(at),
            plugins.and_then(|at| at.plugins.as_ref()),
        ) else {
            continue;
        };
        for module in &entry.modules {
            let Some(before) = (held.modules.iter()).find(|other| other.path == module.path) else {
                continue;
            };
            let holds = |module: &rv_lock::LockModule, gav: &rv_maven_types::Gav| {
                (module.packages.iter()).any(|package| package.coordinate.gav == *gav)
            };
            for package in &module.packages {
                let gav = &package.coordinate.gav;
                let (group, artifact) = (gav.group.as_str(), gav.artifact.as_str());
                let of_plugins = (plugins.range_versions.iter()).any(|row| {
                    row.group == group && row.artifact == artifact && row.version == gav.version()
                });
                if package.workspace_module.is_some() || holds(before, gav) || !of_plugins {
                    continue;
                }
                let reactor = (before.packages.iter()).find(|package| {
                    let held = &package.coordinate.gav;
                    package.workspace_module.is_some()
                        && held.group.as_str() == group
                        && held.artifact.as_str() == artifact
                });
                let rows: Vec<&str> = (before.range_versions.iter())
                    .filter(|row| row.group == group && row.artifact == artifact)
                    .map(|row| row.version.as_str())
                    .collect();
                let recorded = match (reactor, rows.is_empty()) {
                    (Some(package), _) => {
                        format!("the reactor's {}", package.coordinate.gav.version())
                    }
                    (None, false) => rows.join(" and "),
                    (None, true) => "no version".to_string(),
                };
                lines.insert(format!(
                    "\n  {group}:{artifact}: {} now takes {}, the version raeva.lock records \
                     for a range of the plugins, where it records {recorded} for this module; \
                     the offline repository lists the plugins' version for both",
                    module.path,
                    gav.version()
                ));
            }
        }
    }
    details.extend(lines);
    CliError::LockfileMismatch {
        details,
        hint,
        unlocked_build,
    }
}

/// How a frozen check's refusal of a lock that the resolution of its
/// dependencies no longer gives begins.
const DRIFTED: &str = "raeva.lock is out of date: resolving again gives other results: ";

/// Whether `error` is a frozen check's refusal of a lock that the
/// resolution of its dependencies no longer gives, which its plugin tables
/// have no part in, with the profile change that caused it named or not.
pub(crate) fn dependencies_drifted(error: &CliError) -> bool {
    let drift = &DRIFTED["raeva.lock is out of date: ".len()..];
    matches!(error, CliError::LockfileMismatch { details, .. }
        if details.starts_with(DRIFTED)
            || (details.starts_with("raeva.lock is out of date: ")
                && details.contains(&format!(", and with it {drift}"))))
}

/// What to run for a lock whose inputs match but whose check fails, as
/// one can in a home without the answers another home kept: a plain sync
/// makes the same check and writes such a lock again from its choices.
pub(super) fn inputs_match_hint() -> String {
    format!(
        "Run '{}' and commit raeva.lock: its inputs are unchanged, so it writes what resolving \
         again gives and keeps what each version range, LATEST, RELEASE and SNAPSHOT chose \
         where those choices still resolve; '{}' moves them. Read 'git diff raeva.lock' first",
        crate::output::command_line("sync"),
        crate::output::command_line("sync --update")
    )
}

/// Overrides the resolver's stall timeout, in whole seconds. `0` disables
/// the watchdog. An unparseable value keeps the default.
pub(crate) const WORKSPACE_STALL_TIMEOUT_ENV: &str = "RAEVA_WORKSPACE_STALL_TIMEOUT_SECS";

const DEFAULT_WORKSPACE_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(900);

fn workspace_stall_timeout() -> Option<std::time::Duration> {
    let Ok(raw) = std::env::var(WORKSPACE_STALL_TIMEOUT_ENV) else {
        return Some(DEFAULT_WORKSPACE_STALL_TIMEOUT);
    };
    match raw.trim().parse::<u64>() {
        Ok(0) => None,
        Ok(secs) => Some(std::time::Duration::from_secs(secs)),
        Err(_) => {
            tracing::warn!(
                sec_code = "SETTING_IGNORED",
                env = WORKSPACE_STALL_TIMEOUT_ENV,
                value = %raw,
                "ignoring unparseable stall timeout; using the default"
            );
            Some(DEFAULT_WORKSPACE_STALL_TIMEOUT)
        }
    }
}

/// Why the lock may not record the empty origin, which stands for the one
/// repository a mirror serves whose URL raeva.lock cannot record, given
/// what that origin selects: with several no run could tell them apart, and
/// with none no run could fetch from it.
fn empty_origin_refusal<T>(selection: &rv_lock::OriginSelection<T>) -> Option<&'static str> {
    match selection {
        rv_lock::OriginSelection::Declared(_) => None,
        rv_lock::OriginSelection::Ambiguous => Some(
            "several repositories whose URLs do not parse or have a scheme raeva cannot \
             fetch are served by mirrors, and raeva.lock records none of their URLs, so it \
             cannot tell which one served a file or listed a version; correct their URLs",
        ),
        rv_lock::OriginSelection::Undeclared => Some(
            "a file or version list came from a repository whose URL raeva.lock cannot \
             record, and no repository with such a URL that a mirror serves is declared, so \
             no run could fetch it again; correct the repository's URL or the mirror that \
             serves it",
        ),
    }
}

#[cfg(test)]
mod empty_origin_tests {
    use rv_lock::OriginSelection;

    /// The refusal names several repositories only when there are several.
    #[test]
    fn the_refusal_counts_the_repositories() {
        assert_eq!(
            super::empty_origin_refusal(&OriginSelection::Declared(())),
            None
        );
        let several = super::empty_origin_refusal::<()>(&OriginSelection::Ambiguous).unwrap();
        assert!(several.starts_with("several repositories"), "{several}");
        let none = super::empty_origin_refusal::<()>(&OriginSelection::Undeclared).unwrap();
        assert!(!none.contains("several"), "{none}");
        assert!(none.contains("no repository with such a URL"), "{none}");
    }
}

#[cfg(test)]
mod replay_tests {
    use super::replay_failed;
    use crate::error::CliError;

    fn not_listed() -> CliError {
        rv_resolver::ResolveError::UnrecordedChoice {
            coord: "org.test:w".into(),
            requirement: "the range [1,3)".into(),
        }
        .into()
    }

    /// A resolution offered every listed version only explains a failed
    /// replay: when it matches the lock, the check fails naming the use
    /// the lock records nothing for.
    #[tokio::test]
    async fn an_unrestricted_resolution_never_passes() {
        let err = replay_failed(not_listed(), async || Ok(())).await;
        assert!(matches!(err, CliError::LockfileMismatch { .. }), "{err}");
        assert!(
            err.to_string().contains("no version of org.test:w"),
            "{err}"
        );
        let drift = CliError::lockfile_mismatch("w 2 -> 2.5");
        let err = replay_failed(drift, async || Ok(())).await;
        assert!(err.to_string().contains("w 2 -> 2.5"), "{err}");
    }

    /// The mismatch names the module that declares the use, and the POMs
    /// the use came through.
    #[tokio::test]
    async fn an_unrecorded_use_is_named_with_its_module() {
        let declared = |via: &[&str]| -> CliError {
            rv_resolver::ResolveError::Declared {
                module: "b/pom.xml".into(),
                via: via.iter().map(|pom| pom.to_string()).collect(),
                platform: None,
                error: Box::new(rv_resolver::ResolveError::UnrecordedChoice {
                    coord: "org.test:w".into(),
                    requirement: "the range [1,3)".into(),
                }),
            }
            .into()
        };
        let err = replay_failed(declared(&[]), async || Ok(())).await;
        let text = err.to_string();
        assert!(text.contains("the range [1,3), in b/pom.xml"), "{text}");
        let err = replay_failed(declared(&["org.test:x:1"]), async || Ok(())).await;
        let text = err.to_string();
        assert!(
            text.contains("in b/pom.xml, through org.test:x:1"),
            "{text}"
        );
    }

    /// When the unrestricted resolution fails for another reason, the check
    /// still names the use the lock records nothing for, and keeps the first
    /// line of that reason.
    #[tokio::test]
    async fn a_failed_unrestricted_resolution_keeps_its_reason() {
        let failed = async || -> crate::error::Result<()> {
            Err(
                rv_resolver::ResolveError::InternalError("the repository timed out\nmore".into())
                    .into(),
            )
        };
        let err = replay_failed(not_listed(), failed).await;
        assert!(matches!(err, CliError::LockfileMismatch { .. }), "{err}");
        let text = err.to_string();
        assert!(text.contains("no version of org.test:w"), "{text}");
        assert!(text.contains("the repository timed out"), "{text}");
        assert!(!text.contains("more"), "{text}");
    }

    /// The drift of the unrestricted resolution is the error only when the
    /// replay met a use the lock records nothing for.
    #[tokio::test]
    async fn the_unrestricted_drift_explains_a_range_no_longer_listed() {
        let drift =
            async || -> crate::error::Result<()> { Err(CliError::lockfile_mismatch("w 2 -> 2.5")) };
        let err = replay_failed(not_listed(), drift).await;
        assert!(err.to_string().contains("w 2 -> 2.5"), "{err}");
        let other = CliError::lockfile_mismatch("lib 1 -> 2");
        let err = replay_failed(other, drift).await;
        assert!(err.to_string().contains("lib 1 -> 2"), "{err}");
    }
}
