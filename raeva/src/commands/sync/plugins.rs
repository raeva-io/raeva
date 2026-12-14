//! The plugin tables of raeva.lock, resolved and checked when the
//! `[plugins]` table of raeva.toml asks for them.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

use rv_config::Config;
use rv_lock::{LockPlatform, Lockfile, Platform, PluginFiles};
use rv_maven_model::MavenRelease;
use rv_maven_types::{MavenFingerprint, Sha256};
use rv_repo::RepoClient;
use rv_resolver::{PluginRequest, Resolver, SetReads};
use rv_store::Store;

use super::Mode;
use super::resolve::ModulePomReads;
use super::trace::traces_hold;
use crate::commands::lock_inputs::ReactorModel;
use crate::error::{CliError, Result};
use crate::output::Output;

/// Whether raeva.lock holds the plugin tables: `plugins.lock` says so.
pub(super) fn wanted(config: &Config) -> bool {
    config.plugins.is_some()
}

/// Refuse, without plugin tables, a build where a repository id names one
/// repository for the dependencies and another for the plugins: Maven 3.9
/// and 3.10 give a module the POM an extension or an earlier module's
/// plugin read under that id, with its dependencies, and only the plugin
/// tables see what those read.
pub(super) fn refuse_split_repository_id(config: &Config, models: &[ReactorModel]) -> Result<()> {
    if wanted(config) {
        return Ok(());
    }
    let Some((id, repository, plugin_repository)) =
        (models.iter()).find_map(|model| model.workspace.split_repository_id(config))
    else {
        return Ok(());
    };
    Err(CliError::InvalidProjectInput {
        path: config.project_root.join("pom.xml"),
        reason: format!(
            "the repository id '{}' names {} for dependencies and {} for plugins: Maven gives a \
             module the POM an extension or plugin read under that id, which raeva sees only \
             with '[plugins] lock = true' in raeva.toml; set that, or run '{}', which writes \
             it, or give the two repositories ids of their own",
            rv_maven_types::bounded(&id),
            rv_config::redact_url(&repository),
            rv_config::redact_url(&plugin_repository),
            crate::output::command_line("sync --build <phases>"),
        ),
    })
}

/// The goals `[plugins]` names, when it locks the plugins.
fn goals(config: &Config) -> &[String] {
    config
        .plugins
        .as_ref()
        .map_or(&[], |plugins| &plugins.goals)
}

/// `[plugins]` locking the plugins and tracing a build with `arg`.
#[cfg(test)]
pub(super) fn traced(arg: &str) -> rv_config::PluginsConfig {
    let mut trace = rv_config::PluginTrace::default();
    trace.args = vec![arg.to_string()];
    let mut plugins = rv_config::PluginsConfig::default();
    plugins.record = Some(trace);
    plugins
}

/// Tables raeva.toml does not ask for.
fn unwanted() -> CliError {
    CliError::lockfile_mismatch_with(
        "raeva.lock holds plugin tables, which raeva.toml does not ask for with [plugins] \
         lock = true"
            .to_string(),
        format!(
            "Run '{}' and commit raeva.lock",
            crate::output::command_line("sync")
        ),
    )
}

/// `lock` without its plugin tables, which the dependency resolution
/// neither reads nor writes, and the lock as it was when it had any.
pub(super) fn strip(lock: &mut Lockfile) -> Option<Lockfile> {
    match lock.without_plugins() {
        std::borrow::Cow::Borrowed(_) => None,
        std::borrow::Cow::Owned(stripped) => Some(std::mem::replace(lock, stripped)),
    }
}

/// Whether every platform of `lock` that `platforms` names holds plugin
/// tables that stay, with a trace that stays.
pub(super) fn fresh(
    config: &Config,
    policy: &rv_repo::RepositoryPolicy,
    lock: &Lockfile,
    models: &[ReactorModel],
    platforms: &[Platform],
) -> Result<bool> {
    if lock.maven_release.as_ref() != config.lock.maven.release.fingerprint() {
        return Ok(false);
    }
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        let Some(files) = entry.plugin_files() else {
            return Ok(false);
        };
        if !trace_stays(config, &entry.platform, &files.tables, false)?
            || !stays(config, policy, lock, entry, &files, models)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The platforms of `platforms` whose plugin tables in `lock` fail the
/// frozen check, which a sync runs before it keeps the tables of a
/// raeva.lock this home neither wrote nor checked. One that fails, or
/// cannot resolve, is resolved again; the others keep their tables.
pub(super) async fn checked(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
    platforms: &[Platform],
) -> Vec<Platform> {
    let client = client.with_lock_pins(lock);
    let mut failed = Vec::new();
    for entry in (lock.platforms.iter())
        .filter(|entry| platforms.contains(&entry.platform) && entry.plugin_files().is_some())
    {
        let platform = std::slice::from_ref(&entry.platform);
        let (store, client) = (Arc::clone(&store), client.clone());
        if check_resolved(config, store, client, lock, models, platform)
            .await
            .is_err()
        {
            failed.push(entry.platform.clone());
        }
    }
    failed
}

/// Whether a sync may keep `files`, the plugin tables of `entry` in
/// `lock`, without resolving them, as a frozen check would: resolved from
/// the current inputs, naming only repositories the configuration and
/// `models` declare, with rows that record the checksums a resolution
/// writes.
fn stays(
    config: &Config,
    policy: &rv_repo::RepositoryPolicy,
    lock: &Lockfile,
    entry: &LockPlatform,
    files: &PluginFiles,
    models: &[ReactorModel],
) -> Result<bool> {
    let inputs = inputs_digest(
        config,
        goals(config),
        lock,
        entry,
        &files.tables.host_inputs,
    )?;
    let repos = PluginRepositories::new(config, policy, models, &entry.platform, None);
    Ok(files.tables.inputs == inputs
        && repos.undeclared(entry, files).is_none()
        && (files.artifacts.iter()).all(rv_lock::LockArtifact::checksums_as_resolved))
}

/// Whether a sync may keep `platform` of `lock` without resolving it: it
/// holds the plugin tables raeva.toml asks for, resolved from the inputs
/// `lock` records and with the trace raeva.toml names, which `--frozen`
/// checks.
pub(super) fn kept(config: &Config, lock: &Lockfile, platform: &Platform) -> Result<bool> {
    let Some(entry) = (lock.platforms.iter()).find(|entry| entry.platform == *platform) else {
        return Ok(false);
    };
    match entry.plugins.as_ref() {
        _ if !wanted(config) => Ok(true),
        Some(tables)
            if lock.maven == config.lock.maven.mode()
                && lock.maven_release.as_ref() == config.lock.maven.release.fingerprint() =>
        {
            let inputs = inputs_digest(config, goals(config), lock, entry, &tables.host_inputs)?;
            Ok(tables.inputs == inputs && traces_hold(config, tables))
        }
        _ => Ok(false),
    }
}

/// Whether the trace `tables` hold, if any, stays: a current one, or a
/// stale one of this machine's OS and architecture, whose rows pin what the
/// trace that replaces it fetches, unless `update`.
fn trace_stays(
    config: &Config,
    platform: &Platform,
    tables: &rv_lock::PluginTables,
    update: bool,
) -> Result<bool> {
    Ok(traces_hold(config, tables)
        || (config.plugin_trace().is_some()
            && !update
            && platform.os_arch() == Platform::current()?.os_arch()))
}

/// Give each platform of `lock` that `models` resolved plugin tables from
/// the current inputs: `held`'s when they still hold, `client` does not
/// update and their platform is not in `failed`, the platforms whose
/// tables failed the frozen check (checked here when that is not known),
/// else resolved again, and put the files they pin in the store. Another
/// platform keeps `held`'s. `carried` holds the pins of a lock that does
/// not read, whose traces stay as a stale trace of `held` does.
#[allow(clippy::too_many_arguments)]
pub(super) async fn attach(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &mut Lockfile,
    models: &[ReactorModel],
    held: Option<&Lockfile>,
    carried: Option<&Lockfile>,
    failed: Option<Vec<Platform>>,
    output: &Output,
    pom_reads: Option<&ModulePomReads>,
) -> Result<Tables> {
    let goals = goals(config);
    let release = release_data(config)?;
    lock.maven_release = Some(release.clone());
    // `held`'s tables stay only where it records the release resolved now.
    let held_release = held.and_then(|held| held.maven_release.as_ref());
    let same_release = held_release == Some(release);
    let module_reads = |platform: &Platform| {
        (pom_reads.into_iter().flatten())
            .find(|(read, _)| read == platform)
            .map(|(_, modules)| modules.as_slice())
    };
    let update = client.updates();
    // `held`'s tables of a platform stay only once a check of them passed.
    let checked_here = failed.is_none() && held.is_some() && !update;
    let failed = match (failed, held.filter(|_| !update)) {
        (Some(failed), _) => Some(failed),
        (None, Some(held)) => {
            let platforms: Vec<Platform> =
                models.iter().map(|model| model.platform.clone()).collect();
            let (store, client) = (Arc::clone(&store), client.clone());
            Some(checked(config, store, client, held, models, &platforms).await)
        }
        (None, None) => None,
    };
    let verified =
        |platform: &Platform| (failed.as_ref()).is_some_and(|failed| !failed.contains(platform));
    let resolver = Resolver::new(Arc::new(config.clone()), Arc::clone(&store), client.clone());
    let mut stepped = false;
    let platforms: Vec<Platform> = (lock.platforms.iter())
        .map(|entry| entry.platform.clone())
        .collect();
    let mut resolved: Vec<(Platform, PluginFiles)> = Vec::new();
    let mut tables = Tables::Resolved;
    for at in 0..lock.platforms.len() {
        let entry = &lock.platforms[at];
        let recorded = (held.into_iter())
            .flat_map(|held| &held.platforms)
            .find(|other| other.platform == entry.platform);
        let kept = recorded.and_then(LockPlatform::plugin_files);
        let model = models.iter().find(|model| model.platform == entry.platform);
        let mut files = match (kept, model) {
            // A platform kept from `held`, whose tables held there. Every
            // name `held` records has its value still, so the configuration
            // hash differs only by names the platforms resolved here read.
            (Some(_), None) if !same_release => {
                return Err(stale(format!(
                    "raeva.lock's plugin tables for {} were resolved for {}, and this sync \
                     does not resolve that platform for Maven {}",
                    entry.platform,
                    held_release.map_or("no recorded Maven release".to_string(), |held| {
                        format!("Maven {}", held.version)
                    }),
                    release.version
                )));
            }
            (Some(mut kept), None) => {
                kept.tables.inputs =
                    inputs_digest(config, goals, lock, entry, &kept.tables.host_inputs)?;
                kept
            }
            (Some(kept), Some(_))
                if !update
                    && same_release
                    && verified(&entry.platform)
                    && stays(config, client.policy(), lock, entry, &kept, models)? =>
            {
                tables = match (checked_here, tables) {
                    (true, Tables::Resolved) => Tables::CheckedHere,
                    (true, tables) => tables,
                    (false, _) => Tables::Unchecked,
                };
                kept
            }
            (kept, Some(model)) => {
                if !stepped {
                    output.step("Resolving plugins...");
                    stepped = true;
                }
                let modules = module_reads(&entry.platform);
                // Tables stale through the bytes of the POMs alone keep
                // the versions they took where that leaves their sets as
                // they are, as a frozen check holds them.
                let mut again = None;
                if let (Some(kept), Some(held), Some(recorded), false, true) =
                    (kept.as_ref(), held, recorded, update, same_release)
                    && kept.tables.inputs
                        == digest(
                            config,
                            goals,
                            lock,
                            entry,
                            &recorded.model_hash,
                            &kept.tables.host_inputs,
                        )?
                {
                    let capped =
                        Resolver::new(Arc::new(config.clone()), Arc::clone(&store), client.clone())
                            .with_locked_plugin_versions(held);
                    let files = resolve(config, &capped, goals, entry, model, lock, modules, false);
                    again = files.await.ok().filter(|files| {
                        let (policy, at) = (client.policy(), &entry.platform);
                        let repos =
                            PluginRepositories::new(config, policy, models, at, Some(files));
                        plugin_drift(entry, kept, files, &lock.repo_ids, &repos, true).is_none()
                    });
                }
                let mut files = match again {
                    Some(files) => files,
                    None => {
                        resolve(config, &resolver, goals, entry, model, lock, modules, false)
                            .await?
                    }
                };
                // The tables a frozen check replays: offered no other
                // spelling of the version a range took, they read none.
                if !files.tables.range_versions.is_empty() {
                    // The replay holds a plugin without a version at the
                    // one taken, and reads nothing of the host to choose it.
                    let read = files.tables.host_inputs.clone();
                    let held = super::resolve::held_in(&files.tables);
                    let mut replayed = lock.clone();
                    replayed.platforms[at].set_plugins(files, &lock.repo_ids)?;
                    let capped = Resolver::new(
                        Arc::new(config.clone()),
                        Arc::clone(&store),
                        client.clone().holding_lock_choices(),
                    )
                    .with_locked_plugin_versions(&replayed);
                    let again = resolve(config, &capped, goals, entry, model, lock, modules, false);
                    files = match again.await {
                        Ok(files) => files,
                        Err(cause) => {
                            let platform = &entry.platform;
                            return Err(super::resolve::unreplayed_tables(held, platform, cause));
                        }
                    };
                    files.tables.host_inputs.extend(read);
                    files.tables.inputs =
                        inputs_digest(config, goals, lock, entry, &files.tables.host_inputs)?;
                }
                let fresh = files.clone();
                // A trace stays only from tables a check passed.
                if let Some(kept) = kept.filter(|_| !update && verified(&entry.platform)) {
                    carry_trace(&mut files, kept);
                }
                if let Some(carried) = carried.filter(|_| !update) {
                    carry_traces(&mut files, carried, &entry.platform, &platforms);
                }
                // A trace carried from raeva.lock that names a repository
                // neither the POMs nor this resolution do is dropped, for
                // the next trace to replace.
                let repos = PluginRepositories::new(
                    config,
                    client.policy(),
                    models,
                    &entry.platform,
                    Some(&fresh),
                );
                if repos.undeclared(entry, &files).is_some() {
                    files.retain_sets(|set| set.role != rv_lock::PluginRole::Record);
                }
                resolved.push((entry.platform.clone(), fresh));
                files
            }
            (None, None) => continue,
        };
        if !trace_stays(config, &entry.platform, &files.tables, update)? {
            files.retain_sets(|set| set.role != rv_lock::PluginRole::Record);
        }
        lock.platforms[at].set_plugins(files, &lock.repo_ids)?;
    }
    // Kept tables are not resolved again, but the modules' reads still meet
    // the Maven 3.9 refusal of a read without a POM.
    if config.lock.maven.mode() == rv_maven_types::MavenMode::Maven39 {
        for (_, modules) in pom_reads.into_iter().flatten() {
            refuse_maven39_reads(modules, &[])?;
        }
    }
    let platforms: Vec<Platform> = models.iter().map(|model| model.platform.clone()).collect();
    fetch(config, store, client, lock, models, &platforms, &resolved).await?;
    Ok(tables)
}

/// How [`attach`] gave `models`' platforms their plugin tables.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tables {
    /// Every one was resolved again.
    Resolved,
    /// Some were kept from `held` once the frozen check of `held`'s tables
    /// passed in this run, which stands for a check of the lock written only
    /// where that lock is `held`.
    CheckedHere,
    /// Some were kept unchecked here.
    Unchecked,
}

/// Add the trace `kept` holds to `files`, which a resolution gave.
fn carry_trace(files: &mut PluginFiles, mut kept: PluginFiles) {
    kept.retain_sets(|set| set.role == rv_lock::PluginRole::Record);
    let mut origins: Vec<String> = Vec::new();
    for artifact in kept.artifacts {
        if !(files.artifacts.iter()).any(|held| held.coordinate == artifact.coordinate) {
            origins.push(artifact.repo_url.clone());
            origins.extend(artifact.other_repo_urls.iter().cloned());
            origins.extend(artifact.pom_repo_urls.iter().cloned());
            files.artifacts.push(artifact);
        }
    }
    for (coordinate, pom) in kept.poms {
        if let std::collections::btree_map::Entry::Vacant(entry) = files.poms.entry(coordinate) {
            origins.extend(pom.origins().map(str::to_string));
            entry.insert(pom);
        }
    }
    for (coordinate, read) in kept.tables.shared_pom_origins {
        origins.extend(read.iter().cloned());
        (files
            .tables
            .shared_pom_origins
            .entry(coordinate)
            .or_default())
        .extend(read);
    }
    for (coordinate, read) in kept.tables.shared_origins {
        origins.extend(read.iter().cloned());
        (files.tables.shared_origins.entry(coordinate).or_default()).extend(read);
    }
    for (coordinate, read) in kept.tables.shared_without_pom {
        (files
            .tables
            .shared_without_pom
            .entry(coordinate)
            .or_default())
        .extend(read);
    }
    for origin in origins {
        if let Some(ids) = kept.tables.repo_ids.get(&origin) {
            (files.tables.repo_ids.entry(origin).or_default()).extend(ids.iter().cloned());
        }
    }
    files.tables.sets.extend(kept.tables.sets);
}

/// Add to `files`, resolved for `platform`, the traces that the versions
/// of a lock that does not read, `carried`, hold for it, and for a platform
/// of its OS and architecture the new lock, of `platforms`, leaves out: one
/// trace of `platform` as it is, else one stale trace of all their rows,
/// which the next trace replaces.
fn carry_traces(
    files: &mut PluginFiles,
    carried: &Lockfile,
    platform: &Platform,
    platforms: &[Platform],
) {
    let mut traces: Vec<(bool, PluginFiles)> = Vec::new();
    for version in (carried.platforms.iter()).filter(|version| {
        version.platform == *platform
            || (version.platform.os_arch() == platform.os_arch()
                && !platforms.contains(&version.platform))
    }) {
        if let Some(mut kept) = version.plugin_files() {
            kept.retain_sets(|set| set.role == rv_lock::PluginRole::Record);
            if !kept.tables.sets.is_empty() {
                traces.push((version.platform == *platform, kept));
            }
        }
    }
    let Some((_, first)) = traces.first() else {
        return;
    };
    let one = |(exact, kept): &(bool, PluginFiles)| *exact && kept.tables.sets == first.tables.sets;
    if first.tables.sets.len() == 1 && traces.iter().all(one) {
        carry_trace(files, first.clone());
        return;
    }
    let mut merged = PluginFiles::new(files.tables.inputs.clone());
    let mut keys = String::from("merged\n");
    let mut set = rv_lock::PluginSet::new("", rv_lock::PluginRole::Record);
    for (_, kept) in traces {
        for each in kept.tables.sets {
            keys.push_str(&format!("{}\n", each.key));
            set.artifacts.extend(each.artifacts);
            set.poms.extend(each.poms);
        }
        for artifact in kept.artifacts {
            if !(merged.artifacts.iter()).any(|held| held.coordinate == artifact.coordinate) {
                merged.artifacts.push(artifact);
            }
        }
        merged.poms.extend(kept.poms);
        for (coordinate, read) in kept.tables.shared_origins {
            (merged.tables.shared_origins.entry(coordinate).or_default()).extend(read);
        }
        for (coordinate, read) in kept.tables.shared_pom_origins {
            (merged
                .tables
                .shared_pom_origins
                .entry(coordinate)
                .or_default())
            .extend(read);
        }
        for (coordinate, read) in kept.tables.shared_without_pom {
            (merged
                .tables
                .shared_without_pom
                .entry(coordinate)
                .or_default())
            .extend(read);
        }
        for (origin, ids) in kept.tables.repo_ids {
            merged
                .tables
                .repo_ids
                .entry(origin)
                .or_default()
                .extend(ids);
        }
    }
    // No build's key: the trace is stale wherever it stays.
    set.key = format!("sha256:{}", Sha256::from_bytes(keys.as_bytes()));
    merged.tables.sets.push(set);
    carry_trace(files, merged);
}

/// Refuse what `modules` and `sets` read in the Maven 3.9 mode that the
/// build's order decides: a version a set reads another way than a module
/// or another set, then a file one of them reads without a POM.
fn refuse_maven39_reads(modules: &[(String, rv_lock::PomReads)], sets: &[SetReads]) -> Result<()> {
    let names: Vec<String> = (modules.iter())
        .map(|(path, _)| format!("module {path}"))
        .collect();
    let readers: Vec<rv_lock::PomReader<'_>> = (modules.iter().zip(&names))
        .map(|((_, reads), name)| rv_lock::PomReader {
            name,
            role: None,
            reads,
        })
        .chain(sets.iter().map(|set| rv_lock::PomReader {
            name: &set.name,
            role: Some(set.role),
            reads: &set.poms,
        }))
        .collect();
    if let Some(reads) = rv_lock::read_difference(&readers) {
        let shown = |pom: Option<rv_maven_types::Sha256>| {
            pom.map(|pom| rv_resolver::pom_read(pom.as_ref(), None))
        };
        let idle = (sets.iter())
            .find(|set| set.idle && (set.name == reads.first || set.name == reads.second))
            .map(|set| set.name.as_str().into());
        return Err(rv_resolver::ResolveError::SharedDescriptorDiffers {
            coord: reads.coord,
            first: reads.first,
            second: reads.second,
            poms: Box::new((shown(reads.first_pom), shown(reads.second_pom))),
            idle,
        }
        .into());
    }
    match rv_lock::pomless_read(&readers) {
        Some((coord, reader)) => Err(rv_resolver::ResolveError::ReadsNoPom {
            coord: coord.to_string(),
            reader: reader.to_string(),
        }
        .into()),
        None => Ok(()),
    }
}

/// The plugin files of `entry`'s build in `lock`, with what the resolution
/// read from the host and the inputs digest that covers it. `modules` holds
/// what its modules read of POMs, by path, where this run resolved them;
/// `checked` is set for a frozen check, which writes nothing.
#[allow(clippy::too_many_arguments)]
async fn resolve(
    config: &Config,
    resolver: &Resolver,
    goals: &[String],
    entry: &LockPlatform,
    model: &ReactorModel,
    lock: &Lockfile,
    modules: Option<&[(String, rv_lock::PomReads)]>,
    checked: bool,
) -> Result<PluginFiles> {
    let mut request = PluginRequest::new(goals.to_vec());
    request.test_classpaths = (entry.modules.iter())
        .map(|module| (module.path.clone(), module.clone()))
        .collect();
    let (mut files, reads, sets) = resolver
        .resolve_plugins(
            &model.workspace,
            &entry.platform,
            &request,
            Sha256::from_bytes(b""),
        )
        .await?;
    files.relativize_read_origins(&rv_lock::LockOrigins::for_root(&config.project_root))?;
    let maven39 = config.lock.maven.mode() == rv_maven_types::MavenMode::Maven39;
    let split_id = model.workspace.split_repository_id(config).is_some();
    if let Some(reads) = files
        .descriptor_differences(entry, maven39, split_id)
        .into_iter()
        .next()
    {
        let (coord, first, second) = (reads.coord, reads.first, reads.second);
        let shown = |pom: Option<rv_maven_types::Sha256>| {
            pom.map(|pom| rv_resolver::pom_read(pom.as_ref(), None))
        };
        return Err(match maven39 {
            true => rv_resolver::ResolveError::SharedDescriptorDiffers {
                coord,
                first,
                second,
                poms: Box::new((shown(reads.first_pom), shown(reads.second_pom))),
                idle: None,
            },
            false => rv_resolver::ResolveError::OnePomPerVersion {
                coord,
                first,
                second,
            },
        }
        .into());
    }
    if maven39 {
        // Where this run did not resolve the modules, raeva.lock's record of
        // them stands in.
        let recorded;
        let modules = match modules {
            Some(modules) => modules,
            None => {
                recorded = entry.module_pom_reads();
                &recorded
            }
        };
        refuse_maven39_reads(modules, &sets)?;
        let later = (sets.iter()).find_map(|set| Some((set.reactor_later.first()?, &set.name)));
        if let Some((coord, set)) = later {
            return Err(rv_resolver::ResolveError::ReactorModuleUnordered {
                coord: coord.clone(),
                set: set.clone(),
            }
            .into());
        }
    }
    // A frozen check compares the reads beside the lock's rows by what they
    // record instead, as this host may read a file elsewhere than the host
    // that wrote the lock.
    let unlabelled = (!checked)
        .then(|| files.unlabelled_row_pom(entry, &lock.repo_ids))
        .flatten();
    (unlabelled.map_or_else(|| files.pin_poms_rows_lack(entry), Err))
        .map_err(|coord| rv_resolver::ResolveError::UnrecordablePluginPom { coord })?;
    let (host_inputs, _) = crate::commands::lock_inputs::recorded_inputs(config, reads, false)?;
    files.tables.inputs = inputs_digest(config, goals, lock, entry, &host_inputs)?;
    files.tables.host_inputs = host_inputs;
    Ok(files)
}

/// Refuse plugin tables raeva.toml does not give, without resolving: tables
/// it does not ask for, none where it asks for them, tables resolved from
/// other inputs, and a trace of another build. `lock` is raeva.lock with its
/// tables, if it has any.
pub(crate) fn check_held(
    config: &Config,
    lock: Option<&Lockfile>,
    platforms: &[Platform],
) -> Result<()> {
    let lock = lock.filter(|lock| lock.platforms.iter().any(|entry| entry.plugins.is_some()));
    if !wanted(config) {
        return lock.map_or(Ok(()), |_| Err(unwanted()));
    }
    let Some(lock) = lock else {
        return Err(stale(
            "raeva.toml sets [plugins] lock = true, but raeva.lock has no plugin tables"
                .to_string(),
        ));
    };
    check_release(config, lock)?;
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        let on = format!("platform '{}'", entry.platform);
        let Some(tables) = entry.plugins.as_ref() else {
            return Err(stale(format!("raeva.lock has no plugin tables for {on}")));
        };
        let inputs = inputs_digest(config, goals(config), lock, entry, &tables.host_inputs)?;
        if tables.inputs != inputs {
            let host = other_host_values(config, entry, &tables.host_inputs);
            // The tables record no plugin groups, which only a prefix reads.
            let groups = match config.plugin_groups() {
                [] => "this host has none".to_string(),
                groups => format!("this host's: {}", groups.join(", ")),
            };
            let what = format!(
                "the plugin tables of {on} were resolved from other inputs, such as other \
                 [plugins] goals in raeva.toml{} other <pluginGroups> in settings.xml \
                 ({groups}){host}",
                if host.is_empty() { " or" } else { "," }
            );
            let reads_java_version = config.lock.jdks.is_empty()
                && (tables.host_inputs).contains(&rv_lock::AmbientInput::JavaVersion);
            // Before the sync's, which would lock them without the options
            // of the run that locked them, or for this JDK alone.
            let first = misses_read_define(config, &tables.host_inputs)
                .or(reads_java_version.then(|| JDKS_HINT.to_string()));
            return Err(match first {
                Some(first) => CliError::WithHint {
                    cause: Box::new(CliError::unlocked_build(what, first)),
                    hint: sync_hint(),
                },
                None => stale(what),
            });
        }
        if !traces_hold(config, tables) {
            return Err(match config.plugin_trace() {
                Some(_) => recording_changed(&on),
                None => stale(format!(
                    "raeva.lock holds a recording for {on}, which raeva.toml does not ask for with \
                     [plugins] record"
                )),
            });
        }
    }
    Ok(())
}

/// What can be told of the host values `read`, which the plugin tables of
/// `entry` were resolved from: raeva.lock names them and records no value
/// but a condition's outcome, so only a condition can be shown to differ,
/// the inputs it holds no value for are named, up to [`NAMED_INPUTS`] of
/// them, and a `-D` of this run that they read is named.
fn other_host_values(
    config: &Config,
    entry: &LockPlatform,
    read: &BTreeSet<rv_lock::AmbientInput>,
) -> String {
    if read.is_empty() {
        return String::new();
    }
    let platform = &entry.platform;
    let scoped = config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
    let mut known: Vec<String> = Vec::new();
    let mut unrecorded: Vec<String> = Vec::new();
    for input in read {
        let now = crate::commands::lock_inputs::current_value(&scoped, input);
        match (input, now) {
            (rv_lock::AmbientInput::Condition { condition, holds }, Some(now)) => {
                if now != holds.to_string() {
                    known.push(format!("{condition} is now {now}"));
                }
            }
            _ => unrecorded.push(input.to_string()),
        }
    }
    let given: BTreeSet<&str> = (config.command_line().defines.iter())
        .map(|define| rv_config::maven_config::define_property(define).0)
        .collect();
    let set: BTreeSet<&str> = (read.iter())
        .filter_map(rv_lock::AmbientInput::user_property_name)
        .map(|(name, _)| name)
        .filter(|name| given.contains(name))
        .collect();
    let options = |names: BTreeSet<&str>| {
        crate::commands::util::join_and(
            (names.into_iter()).map(|name| crate::commands::util::shell_word(&format!("-D{name}"))),
        )
    };
    let unset: BTreeSet<&str> = (read.iter())
        .filter_map(rv_lock::AmbientInput::user_property_name)
        .map(|(name, _)| name)
        .filter(|name| !given.contains(name) && !answered_by_host(name))
        .collect();
    if !set.is_empty() {
        known.push(format!("this run sets {}, which they read", options(set)));
    }
    if !unset.is_empty() {
        known.push(format!(
            "this run passes no {}, which they read",
            options(unset)
        ));
    }
    let unnamed = "which raeva.lock names without recording their values";
    let mut said = match unrecorded.len() {
        0 if known.is_empty() => return String::new(),
        0 => ", or other values of what they read from this host".to_string(),
        1..=NAMED_INPUTS => format!(
            ", or other values of what they read from this host ({}), {unnamed}",
            unrecorded.join(", ")
        ),
        count => {
            format!(", or other values of the {count} inputs they read from this host, {unnamed}")
        }
    };
    for known in known {
        said.push_str("; ");
        said.push_str(&known);
    }
    said
}

/// Why the recording raeva.lock holds for `on` is of another build.
fn recording_changed(on: &str) -> CliError {
    CliError::unlocked_build(
        format!(
            "raeva.lock holds a recording for {on} of another build: the phases and goals of \
             [plugins] record, plugins.mvn or the build's plugins changed since it was recorded"
        ),
        format!(
            "Record the build again with '{}' and commit raeva.lock",
            crate::output::command_line("sync --build <the phases and goals> --record")
        ),
    )
}

/// The release the plugin tables follow: the one the project names
/// exactly, else the one `recorded`, raeva.lock's record, names where it is
/// of the selected line, else the one raeva carries for the line.
fn target_release(
    config: &Config,
    recorded: Option<&MavenFingerprint>,
) -> (MavenRelease, rv_config::MavenModeSource) {
    let selected = &config.lock.maven;
    match recorded {
        Some(record)
            if !selected.exact
                && rv_maven_types::MavenMode::of_release(&record.version)
                    == Some(selected.mode()) =>
        {
            let release = (MavenRelease::of_version(&record.version))
                .unwrap_or_else(|| selected.release.clone());
            (release, rv_config::MavenModeSource::Lock)
        }
        _ => (selected.release.clone(), selected.source.clone()),
    }
}

/// Have `config` follow the release [`target_release`] gives for `lock`,
/// with its data where raeva carries it or the store holds the jars the
/// lock records, for a check that fetches nothing.
pub(crate) fn follow_recorded_release(config: &mut Config, lock: &Lockfile) -> Result<()> {
    let (mut target, source) = target_release(config, lock.maven_release.as_ref());
    // The data of a release the lock records, from the jars in the store,
    // also where raeva carries other jars of it, as a launcher's may be.
    let launcher = matches!(source, rv_config::MavenModeSource::Launcher(_));
    if let Some(record) = (lock.maven_release.as_ref()).filter(|record| {
        !launcher && target.fingerprint() != Some(record) && record.version == target.version()
    }) && let Ok(store) = Store::open(&config.paths.store_dir)
        && let Some(read) = rv_resolver::stored_maven_release(&store, record)
    {
        target = read;
    }
    if target != config.lock.maven.release {
        config.set_maven_release(target, source)?;
    }
    Ok(())
}

/// Give `config` the data of the Maven release the plugin tables follow
/// ([`target_release`]) before any model is built, from the jars of that
/// release, which the store holds or the plugin repositories serve,
/// checked against the lock's record. `launcher`, the home of the Maven
/// that will run the build, wins over raeva.toml and the wrapper, and its
/// own jars give the data. `frozen` refuses a lock resolved for another
/// release before anything is fetched.
pub(crate) async fn select_release(
    config: &mut Config,
    frozen: bool,
    mode: Mode,
    launcher: Option<&Path>,
) -> Result<()> {
    if let Some(home) = launcher {
        let release = rv_resolver::read_maven_home(home)?;
        if wanted(config) {
            // In the store, a later run without this Maven finds the jars
            // the lock records.
            let store = Store::open(&config.paths.store_dir)?;
            let (_, core, model_builder) =
                rv_config::maven_home_jars(home).map_err(rv_resolver::ResolveError::from)?;
            for jar in [core, model_builder] {
                store.put_bytes(&std::fs::read(&jar)?).await?;
            }
        }
        config.select_launcher_maven(release, home)?;
    }
    if !wanted(config) {
        return Ok(());
    }
    let recorded = (crate::commands::util::read_lockfile_at(&config.lock_path).ok())
        .and_then(|lock| lock.maven_release);
    // A frozen check of a lock that records no release refuses it, or the
    // missing lock, without that release's data.
    if frozen && recorded.is_none() {
        return Ok(());
    }
    let (target, source) = target_release(config, recorded.as_ref());
    if let Some(why) = target.unlockable_build() {
        return Err(CliError::Config(rv_config::ConfigError::Invalid {
            origin: rv_config::ConfigOrigin::ProjectConfig(config.project_root.join("raeva.toml")),
            message: format!("{source} selects Maven {}: {why}", target.version()),
        }));
    }
    if frozen
        && let Some(record) = &recorded
        && record.version != target.version()
    {
        return Err(stale(format!(
            "raeva.lock's plugin tables were resolved for Maven {}, but {} selects Maven {}",
            record.version,
            config.lock.maven.source,
            target.version()
        )));
    }
    let pinned = recorded
        .as_ref()
        .filter(|record| record.version == target.version());
    // The jars a launcher's Maven gave the record, where the store holds
    // them, over the other jars raeva carries of that release.
    let stored = (pinned.filter(|record| {
        launcher.is_none() && target.has_data() && target.fingerprint() != Some(record)
    }))
    .and_then(|record| {
        let store = Store::open(&config.paths.store_dir).ok()?;
        rv_resolver::stored_maven_release(&store, record)
    });
    // Otherwise a release with data keeps it even where the record names
    // other jars: check_release refuses, or the resolution follows, the
    // jars that run.
    if let Some(read) = stored {
        config.set_maven_release(read, source)?;
    } else if !target.has_data() {
        let store = Store::open(&config.paths.store_dir)?;
        let client = mode.client(config).await?;
        let read =
            rv_resolver::fetch_maven_release(config, &client, &store, &target, pinned).await?;
        config.set_maven_release(read, source)?;
    } else if target != config.lock.maven.release {
        config.set_maven_release(target, source)?;
    }
    Ok(())
}

/// The fingerprint of the release `config` follows, which plugin
/// resolution needs the data of.
fn release_data(config: &Config) -> Result<&MavenFingerprint> {
    let release = &config.lock.maven.release;
    release.fingerprint().ok_or_else(|| {
        CliError::Resolve(rv_resolver::ResolveError::MavenData {
            version: release.version().to_string(),
            reason: format!(
                "its jars are not in the store; run '{}' with network access first",
                crate::output::command_line("sync --frozen")
            ),
        })
    })
}

/// Refuse plugin tables resolved for another Maven release than the
/// project selects, or from other files of it.
fn check_release(config: &Config, lock: &Lockfile) -> Result<()> {
    let selected = &config.lock.maven;
    let Some(recorded) = lock.maven_release.as_ref() else {
        return Err(stale(format!(
            "raeva.lock's plugin tables record no Maven release; {} selects Maven {}",
            selected.source,
            selected.release.version()
        )));
    };
    if recorded.version != selected.release.version() {
        return Err(stale(format!(
            "raeva.lock's plugin tables were resolved for Maven {}, but {} selects Maven {}",
            recorded.version,
            selected.source,
            selected.release.version()
        )));
    }
    if (selected.release.fingerprint()).is_some_and(|read| read != recorded) {
        let version = &recorded.version;
        let made = format!(
            "raeva.lock's plugin tables were made with a Maven {version} whose own jars differ \
             from the ones this run reads"
        );
        // A release without data raeva carries is read from the jars the
        // lock records, and the store answers for them where it holds them:
        // other jars are a launcher's or those raeva carries the data of.
        return Err(match &selected.source {
            rv_config::MavenModeSource::Launcher(_) => CliError::unlocked_build(
                format!("{made}: those of {}", selected.source),
                format!(
                    "Run the build with the Maven raeva.lock was made with, or make raeva.lock \
                     again for this Maven with '{}' and commit it",
                    crate::output::command_line("sync --build <the phases and goals>")
                ),
            ),
            _ => CliError::unlocked_build(
                format!(
                    "{made}: this run has the data raeva carries of the released {version} \
                     jars, as this raeva home's store lacks the jars raeva.lock records"
                ),
                format!(
                    "Run the check through '{}' with the Maven raeva.lock was made with, which \
                     also puts its jars in this home's store, or make raeva.lock again for the \
                     released jars with '{}' and commit it",
                    crate::output::command_line("mvn"),
                    crate::output::command_line("sync")
                ),
            ),
        });
    }
    Ok(())
}

fn stale(what: String) -> CliError {
    CliError::unlocked_build(what, sync_hint())
}

fn sync_hint() -> String {
    format!(
        "Run '{}' and commit raeva.lock",
        crate::output::command_line("sync")
    )
}

/// How many host inputs a refusal of plugin tables names, past which it
/// counts them.
const NAMED_INPUTS: usize = 5;

/// What to do first where plugin tables of other inputs read the host JDK's
/// full version, without `[lock] jdks`.
const JDKS_HINT: &str = "The plugin tables read this JDK's full version (java.version), which \
     a patch release changes: list the JDKs in [lock] jdks in raeva.toml, such as jdks = \
     [\"21\"], and they hold for every patch release of those";

/// Whether the host answers the property `name`, as `java.version`, where
/// no `-D` sets it: a `-D` of it is no option a lock was written with.
fn answered_by_host(name: &str) -> bool {
    rv_maven_model::PLATFORM_PROPERTIES.contains(&name)
}

/// What to check first where the plugin tables `read` a user property,
/// which a `-D` or a `-P` of a settings.xml profile may set, that this run
/// passes no `-D` of: this command with a `-D` of each, whose value
/// raeva.lock does not record, and where `.mvn/maven.config` sets none of
/// those either, that file. Which `-P` they read raeva.lock does not tell.
fn misses_read_define(config: &Config, read: &BTreeSet<rv_lock::AmbientInput>) -> Option<String> {
    let names = |line: &rv_config::maven_config::CommandLine| -> BTreeSet<String> {
        (line.defines.iter())
            .map(|define| {
                rv_config::maven_config::define_property(define)
                    .0
                    .to_string()
            })
            .collect()
    };
    let (run, build) = (
        names(config.command_line()),
        names(&config.maven_command_line()),
    );
    let missing: Vec<&str> = (read.iter())
        .filter_map(rv_lock::AmbientInput::user_property_name)
        .map(|(name, _)| name)
        .filter(|name| !run.contains(*name) && !answered_by_host(name))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let options = crate::commands::util::join_and(
        (missing.iter()).map(|name| crate::commands::util::shell_word(&format!("-D{name}"))),
    );
    let values = match missing.len() {
        1 => "the value it was written with, which raeva.lock does not record",
        _ => "the values it was written with, which raeva.lock does not record",
    };
    let first = match crate::output::command_setting(&missing) {
        Some(command) => {
            format!("If raeva.lock was written with {options}, run '{command}' with {values}")
        }
        None => format!("If raeva.lock was written with {options}, pass the same options"),
    };
    Some(match missing.iter().all(|name| build.contains(*name)) {
        true => first,
        false => format!(
            "{first}; an option the build always needs can go in .mvn/maven.config, where \
             Maven and raeva both read it"
        ),
    })
}

/// `--frozen`: refuse plugin tables of `compared` that [`check_held`]
/// refuses or that a resolution of the same inputs does not give, and put
/// the files the tables of `platforms`, among `compared`, pin in the store,
/// each checked against its pin.
pub(crate) async fn check_frozen(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: Option<&Lockfile>,
    models: &[ReactorModel],
    compared: &[Platform],
    platforms: &[Platform],
) -> Result<()> {
    check_held(config, lock, compared)?;
    let Some(lock) = lock.filter(|_| wanted(config)) else {
        return Ok(());
    };
    // The plugin rows' pins vouch for the POMs they cache, as the
    // dependencies' do.
    let client = client.with_lock_pins(lock);
    // Offline, a home a plain sync filled lacks what this check reads.
    let offline = client.is_offline();
    let readied = |err| match err {
        CliError::LockfileMismatch { .. } => err,
        _ if offline => CliError::OfflinePlugins(Box::new(err)),
        _ => err,
    };
    let resolved = check_resolved(
        config,
        Arc::clone(&store),
        client.clone(),
        lock,
        models,
        compared,
    )
    .await
    .map_err(readied)?;
    fetch(config, store, client, lock, models, platforms, &resolved)
        .await
        .map_err(readied)
}

/// Refuse a lock whose section of this machine, among `platforms`, holds
/// no trace of the build `[plugins] record` names.
pub(crate) fn check_traced(config: &Config, lock: &Lockfile, platforms: &[Platform]) -> Result<()> {
    if config.plugin_trace().is_none() {
        return Ok(());
    }
    let checked = (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform));
    let host_jdk = config.host().named_java_version();
    let here = crate::commands::util::host_section(checked.clone().map(|e| &e.platform), host_jdk)?;
    match here.and_then(|at| checked.clone().nth(at)) {
        Some(entry) if !super::trace::traced(config, entry) => Err(stale(format!(
            "raeva.lock has no recording for {} of the build [plugins] record and mvn in \
             raeva.toml name",
            entry.platform
        ))),
        _ => Ok(()),
    }
}

/// Refuse plugin tables of `lock`'s `platforms`, which [`check_held`]
/// passed, that a resolution of the same inputs does not give. Returns
/// each platform's resolution.
pub(crate) async fn check_resolved(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
    platforms: &[Platform],
) -> Result<Vec<(Platform, PluginFiles)>> {
    release_data(config)?;
    let client = client.not_reading_ahead();
    if client.is_offline() {
        seed_poms(config, &store, &client, lock, models, platforms).await;
    }
    let goals = goals(config);
    let policy = client.policy().clone();
    let policy = &policy;
    let config_arc = Arc::new(config.clone());
    // The tables' version choices stand, as the dependencies' do, and only
    // a replay of them passes, after a POM edit too, where a plain sync
    // holds them as well: a use they record no choice for fails. Tables
    // stale through another input must also agree with a resolution
    // without those choices, as a plain sync then resolves them again.
    // Unchanged inputs are first checked from what raeva holds, under the
    // lock's choices; anything but a pass is checked again from scratch.
    let held_resolver = Resolver::new(
        Arc::clone(&config_arc),
        Arc::clone(&store),
        client.clone().holding_lock_choices(),
    )
    .with_locked_plugin_versions(lock);
    let client = client.with_fresh_memory();
    let uncapped = Resolver::new(Arc::clone(&config_arc), Arc::clone(&store), client.clone());
    let capped = Resolver::new(config_arc, store, client).with_locked_plugin_versions(lock);
    let mut each = Vec::new();
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        let held = entry
            .plugin_files()
            .expect("check_held refuses a platform without tables");
        let model = super::model_for(models, &entry.platform);
        let inputs =
            current_inputs_digest(config, goals, lock, entry, model, &held.tables.host_inputs)?;
        let inputs_match = held.tables.inputs == inputs;
        let recorded = inputs_digest(config, goals, lock, entry, &held.tables.host_inputs)?;
        let edited = !inputs_match && held.tables.inputs == recorded;
        let check = async |resolver: &Resolver, held_choices: bool| -> Result<PluginFiles> {
            let resolved = resolve(config, resolver, goals, entry, model, lock, None, true).await?;
            let repos =
                PluginRepositories::new(config, policy, models, &entry.platform, Some(&resolved));
            match plugin_drift(
                entry,
                &held,
                &resolved,
                &lock.repo_ids,
                &repos,
                held_choices,
            ) {
                Some(what) => {
                    let what = format!("{what} on platform '{}'", entry.platform);
                    Err(match inputs_match {
                        true => CliError::lockfile_mismatch_with(
                            what,
                            super::resolve::inputs_match_hint(),
                        ),
                        false => stale(what),
                    })
                }
                None => Ok(resolved),
            }
        };
        let again = async || match check(&capped, true).await {
            Err(err) => {
                let unrestricted = async || check(&uncapped, false).await;
                Err(super::resolve::replay_failed(err, unrestricted).await)
            }
            resolved => resolved,
        };
        let resolved = if edited {
            again().await?
        } else if !inputs_match {
            again().await?;
            check(&uncapped, false).await?
        } else {
            match check(&held_resolver, true).await {
                Ok(resolved) => resolved,
                Err(first) => (again().await)
                    .map_err(|second| super::resolve::checked_again(config, first, second))?,
            }
        };
        each.push((entry.platform.clone(), resolved));
    }
    Ok(each)
}

/// Cache the POMs the plugin tables of `lock`'s `platforms` pin that the
/// store holds from a repository they record, as a restore does, for an
/// offline resolution to read when the metadata cache lost them. Only
/// bytes the store says that repository served are cached, so an edited
/// origin caches nothing, and one left out is for the resolution to report.
/// The empty origin is the declaration whose URL the lock cannot record.
async fn seed_poms(
    config: &Config,
    store: &Store,
    client: &RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
    platforms: &[Platform],
) {
    let client = client.clone().with_lock_pins(lock).keeping_cached_poms();
    let lock_origins = rv_lock::LockOrigins::for_root(&config.project_root);
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        let Some(held) = entry.plugin_files() else {
            continue;
        };
        let repos = PluginRepositories::new(config, client.policy(), models, &entry.platform, None);
        for file in held.pinned_files() {
            if file.key.extension() != "pom" {
                continue;
            }
            let sha256 = &file.pin;
            for repo in (file.origins.iter())
                .filter(|url| url.is_empty())
                .flat_map(|url| repos.known_at(url))
            {
                let _ = rv_repo::cache_pinned_pom(store, &client, repo, &file.key, sha256).await;
            }
            // Each id of the URL may route through its own mirror. A
            // declaration at the URL keeps the spelling the sync stored the
            // POM under, such as a link's; an id none carries, such as a
            // remote parent's, is read at the URL as recorded, a
            // project-relative origin at the directory it names here.
            for url in file.origins.iter().filter(|url| !url.is_empty()) {
                let recorded = held.tables.repo_ids.get(*url);
                let declared: Vec<_> = (repos.known_at(url))
                    .filter(|repo| {
                        recorded
                            .is_none_or(|ids| repo.id.as_ref().is_some_and(|id| ids.contains(id)))
                    })
                    .collect();
                for repo in &declared {
                    let _ =
                        rv_repo::cache_pinned_pom(store, &client, repo, &file.key, sha256).await;
                }
                let ids = recorded.into_iter().flatten();
                let ids: Vec<_> = ids.cloned().map(Some).collect();
                let at = match rv_lock::is_project_relative_origin(url) {
                    true => lock_origins.project_url(url),
                    false => Some(url.to_string()),
                };
                let Some(at) = at else {
                    continue;
                };
                let ids = if ids.is_empty() { vec![None] } else { ids };
                for id in ids
                    .into_iter()
                    .filter(|id| declared.iter().all(|repo| repo.id != *id))
                {
                    let repo = rv_repo::Repository::new(id, at.as_str(), true, true);
                    let _ =
                        rv_repo::cache_pinned_pom(store, &client, &repo, &file.key, sha256).await;
                }
            }
        }
    }
}

/// Put the files the plugin tables of `lock`'s `platforms` pin in the
/// store, each checked against its pin, from the repositories
/// [`PluginRepositories`] gives with the tables of `resolved`, which this
/// run resolved. A file the modules use too is the dependencies' restore's.
pub(super) async fn fetch(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    models: &[ReactorModel],
    platforms: &[Platform],
    resolved: &[(Platform, PluginFiles)],
) -> Result<()> {
    let mut wanted = Vec::new();
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        let Some(held) = entry.plugin_files() else {
            continue;
        };
        let resolved = (resolved.iter())
            .find(|(platform, _)| *platform == entry.platform)
            .map(|(_, files)| files);
        let repos =
            PluginRepositories::new(config, client.policy(), models, &entry.platform, resolved);
        let used = UsedFiles::of(entry);
        let reads = ReadingSets::of(&held.tables.sets);
        for file in held.pinned_files().filter(|file| !used.holds(file)) {
            let candidates =
                repos.candidates(client.policy(), &held.tables.repo_ids, &reads, &file)?;
            wanted.push((file.key, file.pin, candidates));
        }
    }
    // The pins also let an offline resolution read the POMs, as a restore
    // of the dependencies caches theirs.
    let client = client.with_lock_pins(lock);
    let origins = rv_lock::LockOrigins::for_root(&config.project_root);
    // The first failure in the tables' order, not the first to finish, so
    // the same lock gives the same error and exit code on every run.
    rv_repo::in_order(
        wanted,
        config.network.fetch_concurrency(),
        |(coordinate, pin, candidates)| {
            let (store, client, origins) = (&store, &client, &origins);
            async move {
                let fetched = async {
                    let repo = fetch_pinned(store, client, origins, &coordinate, &pin, &candidates)
                        .await?;
                    if coordinate.extension() == "pom" {
                        rv_repo::cache_pinned_pom(store, client, repo, &coordinate, &pin).await?;
                    }
                    Ok::<_, CliError>(())
                };
                fetched.await
            }
        },
    )
    .await
    .into_iter()
    .try_for_each(|fetched| fetched)
}

/// Put `coordinate`, pinned to `pin`, in the store from the first of
/// `candidates` that serves it, the recorded repository first, and return
/// that repository. A file stored intact from one of them is kept, which
/// the export takes from there. As a restore of the dependencies does, the
/// search goes on only past a repository that lacks the file: other bytes,
/// bytes without their checksum file and a failing server end it.
async fn fetch_pinned<'r>(
    store: &Store,
    client: &RepoClient,
    origins: &rv_lock::LockOrigins,
    coordinate: &rv_maven_types::ArtifactCoord,
    pin: &rv_maven_types::Sha256,
    candidates: &'r [rv_repo::Repository],
) -> Result<&'r rv_repo::Repository> {
    let served = store.served_by(coordinate, pin).await?;
    // The store names a repository whose URL the lock cannot record by its
    // stand-in. Only the route a request for the candidate takes, its
    // endpoint and id, counts.
    let stored = (candidates.iter()).find(|repo| {
        let route = client.served_route(repo);
        (served.iter()).any(|row| rv_repo::same_route(origins, row, &route))
    });
    if let Some(repo) = stored
        && (store.verify_blobs(std::slice::from_ref(pin), 1).await?).contains(pin)
    {
        return Ok(repo);
    }
    let request = rv_repo::ArtifactRequest::from(coordinate);
    let mut first = None;
    let mut fallback = rv_repo::RepositoryFallback::default();
    for repo in candidates {
        let options = rv_repo::FetchArtifact {
            pin: Some(pin),
            index: Some(coordinate),
        };
        match client.fetch_artifact(repo, &request, store, options).await {
            Ok(fetched) => {
                fallback.served(&client.effective_repository(repo), &request, fetched.path);
                return Ok(repo);
            }
            Err(
                err @ (rv_repo::RepoError::ChecksumMismatch { .. }
                | rv_repo::RepoError::MissingChecksum { .. }),
            ) => return Err(err.into()),
            Err(err) if err.is_transient() || matches!(err.status_code(), Some(500..=599)) => {
                return Err(err.into());
            }
            Err(err) => {
                fallback.failed(&client.effective_repository(repo), &err);
                first.get_or_insert(err);
            }
        }
    }
    Err(first.map_or_else(
        || CliError::Internal(format!("no repository to fetch {coordinate} from")),
        CliError::from,
    ))
}

/// How `held`'s sets, other than a trace, and the files they pin and the
/// repositories that serve them differ from `resolved`'s, if they do. A row
/// the modules of `entry` read too keeps the origins their check covers;
/// `row_ids` are the ids of the rows' origins. A mirror that serves several
/// repositories answers for the first one searched, so a release file
/// whose SHA-256 pin agrees may be recorded under other repositories with
/// and without it, as a dependency row may, while `repos` declares each
/// origin `held` records for it. `capped` says the resolution held the
/// version choices of `held`, as a frozen check of unchanged inputs does.
fn plugin_drift(
    entry: &LockPlatform,
    held: &PluginFiles,
    resolved: &PluginFiles,
    row_ids: &rv_lock::RepoIds,
    repos: &PluginRepositories<'_>,
    capped: bool,
) -> Option<String> {
    let sets: Vec<_> = (held.tables.sets.iter())
        .filter(|set| set.role != rv_lock::PluginRole::Record)
        .collect();
    // A set searches a recorded origin under its URL, or under Central's
    // other name where the ids agree, as a row the modules use records it.
    let read_ids = &held.tables.repo_ids;
    let holds = |origin: &str, searched: &str| {
        rv_lock::same_origin(origin, searched, row_ids, read_ids)
            || rv_lock::same_origin(origin, searched, read_ids, read_ids)
    };
    let mut fresh = resolved.tables.clone();
    fresh
        .sets
        .sort_by(|a, b| (&a.key, &a.role).cmp(&(&b.key, &b.role)));
    if sets.len() != fresh.sets.len() || sets.iter().zip(&fresh.sets).any(|(a, b)| *a != b) {
        let names = |sets: &mut dyn Iterator<Item = &rv_lock::PluginSet>| {
            sets.flat_map(|set| set.coordinates.iter().cloned())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = names(&mut sets.iter().copied());
        let after = names(&mut fresh.sets.iter());
        let changed: Vec<_> = before.symmetric_difference(&after).cloned().collect();
        return Some(match changed.is_empty() {
            true => "the plugin sets differ from a resolution of the same inputs".to_string(),
            false => format!(
                "the plugin sets differ from a resolution of the same inputs ({})",
                changed.join(", ")
            ),
        });
    }
    // A frozen check holds a plugin without a version at the version the
    // lock took and skips the newer ones, whose `requiredJavaVersion` the
    // sync may have read the JDK for. Held at the lock's choices, it also
    // skips what their POMs read, such as a parent's profile activated by
    // a property; `check_held` covers the values of all the tables list.
    let held_back = (held.tables.metadata_versions.iter())
        .any(|read| read.kind == rv_lock::MetadataVersionKind::Release);
    let skipped = |input: &rv_lock::AmbientInput| {
        held_back && (capped || *input == rv_lock::AmbientInput::JavaVersion)
    };
    if !fresh.host_inputs.is_subset(&held.tables.host_inputs)
        || !(held.tables.host_inputs.difference(&fresh.host_inputs)).all(skipped)
    {
        return Some(
            "the host inputs the plugin tables list differ from a resolution of the same inputs"
                .to_string(),
        );
    }
    // A prefix the lock records from another repository than the
    // resolution's still serves from a declared one each set of its plugin
    // searches, as the modules that build with it do.
    let prefixes = |all: &[rv_lock::PluginPrefix]| -> BTreeSet<(String, String, String)> {
        (all.iter())
            .map(|row| (row.group.clone(), row.prefix.clone(), row.artifact.clone()))
            .collect()
    };
    let searched = |row: &rv_lock::PluginPrefix| {
        let plugin = format!("{}:{}:", row.group, row.artifact);
        let named = |set: &&&rv_lock::PluginSet| {
            (set.coordinates.iter()).any(|coordinate| coordinate.starts_with(&plugin))
        };
        repos.declares(&row.repo_url)
            && (sets.iter().filter(named))
                .all(|set| (set.repo_urls.iter()).any(|read| same_repository(read, &row.repo_url)))
    };
    if held.tables.prefixes != fresh.prefixes
        && (prefixes(&held.tables.prefixes) != prefixes(&fresh.prefixes)
            || !held.tables.prefixes.iter().all(searched))
    {
        return Some("the plugin prefixes differ from a resolution of the same inputs".to_string());
    }
    // The ids are what the export labels each file with; a trace adds
    // those of the declared repositories its files came from, under the
    // ids they are declared with. A file from a repository nothing
    // declares is refused below, or when it is fetched.
    let traced = (held.tables.sets.iter()).any(|set| set.role == rv_lock::PluginRole::Record);
    let ids_kept = (fresh.repo_ids.iter()).all(|(origin, ids)| {
        (held.tables.repo_ids.get(origin)).is_some_and(|held| held.is_superset(ids))
    });
    // An origin nothing declares is refused below, with what names it.
    let refused = repos.undeclared(entry, held).is_some();
    let ids_traced = refused
        || (held.tables.repo_ids.iter()).all(|(origin, ids)| {
            let read = fresh.repo_ids.get(origin);
            let rows = (row_ids.iter()).filter(|(url, _)| same_repository(url, origin));
            let rows: BTreeSet<&String> = rows.flat_map(|(_, ids)| ids).collect();
            (ids.iter()).all(|id| {
                read.is_some_and(|read| read.contains(id))
                    || rows.contains(id)
                    || repos.names(origin, id)
            })
        });
    if !ids_kept || !ids_traced || (!traced && held.tables.repo_ids != fresh.repo_ids) {
        return Some(
            "the plugin repository ids differ from a resolution of the same inputs".to_string(),
        );
    }
    if held.tables.metadata_versions != fresh.metadata_versions {
        return Some(
            "the versions the plugin tables took from repository metadata differ from a \
             resolution of the same inputs"
                .to_string(),
        );
    }
    // The export lists each range's versions under the repositories the
    // lock records, which decide what an offline build of each set can take,
    // and the tables do not record which set read which list.
    if held.tables.range_versions != fresh.range_versions {
        return Some(
            "the versions the plugin tables' ranges took differ from a resolution of the same \
             inputs"
                .to_string(),
        );
    }
    let used = entry.module_rows();
    let read: std::collections::BTreeSet<&String> = (entry.modules.iter())
        .flat_map(|module| &module.support_poms)
        .collect();
    let origins = |urls: &mut dyn Iterator<Item = &str>| {
        urls.map(rv_repo::normalize_repo_url)
            .collect::<std::collections::BTreeSet<_>>()
    };
    // Where the origins differ, the lock's still serve: each is declared,
    // and each set that reads the file searches one, under whose id
    // `mvn -o` takes it.
    let serve = |reads: &dyn Fn(&rv_lock::PluginSet) -> bool, recorded: &[&str]| {
        recorded.iter().all(|url| repos.declares(url))
            && (sets.iter().filter(|set| reads(set))).all(|set| {
                (set.repo_urls.iter()).any(|url| recorded.iter().any(|origin| holds(origin, url)))
            })
    };
    // A set reads a file once, from the first repository it searches that
    // serves it, so each origin the lock records for the file must be the
    // first of them some set that reads it searches. Which of those serves
    // first can change while the pin holds the bytes: a repository that
    // lacked the file serves it since, or a `*` mirror answers for the
    // first one searched, so the resolution's origins are not compared.
    // `beside` are origins the lock records that a set may reach first
    // without each needing a set that does, as a row the modules use keeps
    // its own for the dependencies' check.
    let read_first = |reads: &dyn Fn(&rv_lock::PluginSet) -> bool,
                      held: BTreeSet<String>,
                      fresh: BTreeSet<String>,
                      beside: &BTreeSet<String>| {
        // Central's two names under one id are one origin.
        let first = |set: &rv_lock::PluginSet| {
            (set.repo_urls.iter())
                .find(|searched| (held.iter().chain(beside)).any(|origin| holds(origin, searched)))
                .cloned()
        };
        let read: Vec<String> = (sets.iter().filter(|set| reads(set)))
            .filter_map(|set| first(set))
            .collect();
        held == fresh
            || held
                .iter()
                .all(|origin| read.iter().any(|url| holds(origin, url)))
    };
    // The sets that read a file of the row's version and search one of
    // `recorded`, which read its POM where `recorded` served it: the files
    // of one version, a classifier's too, share the POM the export labels.
    let readers = |row: &rv_lock::LockArtifact, recorded: &[&str]| -> Vec<usize> {
        (sets.iter().enumerate())
            .filter(|(_, set)| (set.artifacts.iter()).any(|file| file.gav == row.coordinate.gav))
            .filter(|(_, set)| {
                (set.repo_urls.iter()).any(|url| recorded.iter().any(|origin| holds(origin, url)))
            })
            .map(|(at, _)| at)
            .collect()
    };
    // `shared` and `fresh_shared` are the origins the sets read a file the
    // modules use from beside the row's, in the lock and in the resolution.
    let relocated = |row: &rv_lock::LockArtifact,
                     fresh: &rv_lock::LockArtifact,
                     shared: &BTreeSet<String>,
                     fresh_shared: &BTreeSet<String>| {
        let reads = |set: &rv_lock::PluginSet| set.artifacts.contains(&row.coordinate);
        let poms: Vec<&str> = row.pom_origins().collect();
        let files: Vec<&str> = match used.contains(&row.coordinate) {
            true => (row.file_origins())
                .chain(shared.iter().map(String::as_str))
                .collect(),
            false => row.file_origins().collect(),
        };
        // The origins of a row the modules use are the dependencies' to
        // check; those the sets add beside them are the tables'.
        let first = match used.contains(&row.coordinate) {
            true => read_first(
                &reads,
                shared.clone(),
                fresh_shared.clone(),
                &origins(&mut row.file_origins()),
            ),
            false => {
                read_first(
                    &reads,
                    origins(&mut row.file_origins()),
                    origins(&mut fresh.file_origins()),
                    &BTreeSet::new(),
                ) && read_first(
                    &reads,
                    origins(&mut row.pom_origins()),
                    origins(&mut fresh.pom_origins()),
                    &BTreeSet::new(),
                )
            }
        };
        !row.is_snapshot()
            && first
            && serve(&reads, &files)
            && (files.iter().chain(&poms)).all(|url| repos.serves(url, row.coordinate.version()))
            && (used.contains(&row.coordinate)
                || row.pom_sha256.is_none()
                || (poms
                    .iter()
                    .all(|url| repos.declares(url) && !readers(row, &[url]).is_empty())
                    && readers(row, &poms)
                        == readers(row, &fresh.pom_origins().collect::<Vec<_>>())))
    };
    for artifact in &resolved.artifacts {
        let same = (held.artifacts.iter()).find(|row| row.coordinate == artifact.coordinate);
        let shared = (held.tables.shared_origins.get(&artifact.coordinate)).into_iter();
        let shared = origins(&mut shared.flatten().map(String::as_str));
        // A trace gives a row whose POM the resolution did not read the one
        // the build read.
        let pom_read = artifact.pom_sha256.is_some() || !traced;
        // The origins the export leaves the row's POM off.
        let without = (held.tables.shared_without_pom.get(&artifact.coordinate)).into_iter();
        let without = origins(&mut without.flatten().map(String::as_str));
        if same.is_none_or(|row| {
            // The dependencies' check holds a row they use to its checksums.
            (match used.contains(&row.coordinate) {
                true => row.sha256() != artifact.sha256(),
                false => row.checksums != artifact.checksums,
            }) || (artifact.pom_sha256.is_some() && row.pom_sha256 != artifact.pom_sha256)
                || (!used.contains(&row.coordinate)
                    && (origins(&mut row.file_origins()) != origins(&mut artifact.file_origins())
                        || (pom_read
                            && origins(&mut row.pom_origins())
                                != origins(&mut artifact.pom_origins())))
                    && !relocated(row, artifact, &shared, &BTreeSet::new()))
                || (used.contains(&row.coordinate) && {
                    let fresh = origins(&mut rv_lock::unrecorded_origins(
                        row,
                        artifact,
                        row_ids,
                        &resolved.tables.repo_ids,
                    ));
                    // A trace adds the origins its files came from.
                    (!fresh.is_subset(&shared) || (!traced && fresh != shared))
                        && !relocated(row, artifact, &shared, &fresh)
                })
                || (used.contains(&row.coordinate) && row.pom_sha256.is_some() && {
                    // The origins that served the file without the row's
                    // POM decide which builds `mvn -o` gives the POM.
                    let held = (held.tables.shared_without_pom.get(&artifact.coordinate))
                        .into_iter()
                        .flatten();
                    let held = origins(&mut held.map(String::as_str));
                    let fresh = match artifact.pom_sha256 {
                        Some(_) => BTreeSet::new(),
                        None => origins(&mut rv_lock::unrecorded_origins(
                            row,
                            artifact,
                            row_ids,
                            &resolved.tables.repo_ids,
                        )),
                    };
                    !fresh.is_subset(&held) || (!traced && fresh != held)
                })
                || (used.contains(&row.coordinate)
                    && row.pom_sha256.is_some()
                    && artifact.pom_sha256.is_none()
                    && !traced
                    && {
                        // The sets read the file without the row's POM, so
                        // the export must leave it off each origin they add;
                        // a trace may have read it.
                        !shared.is_subset(&without)
                    })
                || (used.contains(&row.coordinate)
                    && row.pom_sha256.is_some()
                    && artifact.pom_sha256.is_some()
                    && {
                        // The export labels the row's POM with its POM
                        // origins and those the sets add, under one of which
                        // each set that reads the file takes the POM, or the
                        // sets read it only from them, along a POM's path
                        // that adds one.
                        let labels: Vec<&str> = (row.pom_origins())
                            .chain(shared.difference(&without).map(String::as_str))
                            .collect();
                        let labelled = |url: &str| labels.iter().any(|label| holds(label, url));
                        !(artifact.pom_origins().all(labelled)
                            || (sets.iter())
                                .filter(|set| set.artifacts.contains(&row.coordinate))
                                .all(|set| set.repo_urls.iter().any(|url| labelled(url))))
                    })
        }) {
            return Some(format!(
                "the plugin file {} differs from a resolution of the same inputs",
                artifact.coordinate
            ));
        }
    }
    // The export labels a support POM's path for a row of its version
    // without a POM too, whose readers `mvn -o` would give the POM under
    // a repository Maven reads none from, so it stays where the resolution
    // read it.
    let companion = |coordinate: &str| {
        (entry.artifacts.iter().chain(&held.artifacts)).any(|row| {
            let gav = &row.coordinate;
            row.pom_sha256.is_none()
                && format!("{}:{}:{}", gav.group_id(), gav.artifact_id(), gav.version())
                    == coordinate
        })
    };
    // The origins the export labels the POM of `coordinate`'s version with
    // for the rows of that version: a support POM may move only among them,
    // as one elsewhere would give the POM to a set that reads a file of the
    // version there, which a row's pin does not show it read.
    let row_labels = |coordinate: &str| -> Vec<String> {
        (entry.artifacts.iter().chain(&held.artifacts))
            .filter(|row| {
                let gav = &row.coordinate;
                format!("{}:{}:{}", gav.group_id(), gav.artifact_id(), gav.version()) == coordinate
            })
            .flat_map(|row| {
                let tables = &held.tables;
                let shared = tables.shared_origins.get(&row.coordinate).into_iter();
                let without = tables.shared_without_pom.get(&row.coordinate);
                (row.pom_origins().map(str::to_string)).chain(
                    shared
                        .flatten()
                        .filter(move |url| without.is_none_or(|without| !without.contains(*url)))
                        .cloned(),
                )
            })
            .collect()
    };
    // `labels` are the origins the export labels a POM with, `added` those
    // of them the sets add, and `fresh` those the resolution read it from.
    let relocated_pom = |coordinate: &str,
                         row: &rv_lock::SupportPom,
                         labels: BTreeSet<String>,
                         added: BTreeSet<String>,
                         fresh: BTreeSet<String>| {
        let reads = |set: &rv_lock::PluginSet| set.poms.iter().any(|pom| pom == coordinate);
        let urls: Vec<&str> = labels.iter().map(String::as_str).collect();
        row.snapshot.is_none()
            && !companion(coordinate)
            && {
                let rows = row_labels(coordinate);
                rows.is_empty()
                    || (labels.iter()).all(|url| rows.iter().any(|label| holds(label, url)))
            }
            && rv_lock::split_support_pom_coord(coordinate).is_some_and(|(_, _, version)| {
                !rv_maven_types::is_snapshot_version(version)
                    && urls.iter().all(|url| repos.serves(url, version))
            })
            && serve(&reads, &urls)
            && {
                let beside = labels.difference(&added).cloned().collect();
                read_first(&reads, added, fresh, &beside)
            }
    };
    for (coordinate, pom) in &resolved.poms {
        // The modules' check holds the row of a POM they read too, and the
        // tables the other origins the sets read it from.
        let shared = |row: &rv_lock::SupportPom| {
            let own = origins(&mut row.origins());
            let fresh = origins(&mut pom.origins());
            let fresh: BTreeSet<String> = fresh.difference(&own).cloned().collect();
            let held = (held.tables.shared_pom_origins.get(coordinate)).into_iter();
            let held = origins(&mut held.flatten().map(String::as_str));
            (!fresh.is_subset(&held) || (!traced && fresh != held)) && {
                // The row's own origins are the modules' to check.
                let labels = own.union(&held).cloned().collect();
                !relocated_pom(coordinate, row, labels, held, fresh)
            }
        };
        if held.poms.get(coordinate).is_none_or(|row| {
            row.sha256 != pom.sha256
                || (!read.contains(coordinate)
                    && origins(&mut row.origins()) != origins(&mut pom.origins())
                    && !relocated_pom(
                        coordinate,
                        row,
                        origins(&mut row.origins()),
                        origins(&mut row.origins()),
                        origins(&mut pom.origins()),
                    ))
                || (read.contains(coordinate) && shared(row))
        }) {
            return Some(format!(
                "the plugin POM {coordinate} differs from a resolution of the same inputs"
            ));
        }
    }
    // A trace adds the origins its files came from, each one declared.
    repos.undeclared(entry, held).map(undeclared)
}

/// What a refusal of the undeclared repository `url` says.
fn undeclared(url: &str) -> String {
    format!(
        "raeva.lock names the plugin repository {}, which neither the configuration nor the \
         project's POMs declare, nor a resolution of the plugins reads",
        rv_config::redact_url(url)
    )
}

pub(crate) fn same_repository(a: &str, b: &str) -> bool {
    rv_repo::normalize_repo_url(a) == rv_repo::normalize_repo_url(b)
}

/// The repositories the configuration and the project's POMs declare, the
/// POMs' as `policy` admits them. The plugin repositories plugin resolution
/// reads come first, so their policies win at a URL and id they share; a
/// POM's `<pluginRepositories>` and the super POM's come with its own.
pub(super) fn known_repositories<'a>(
    config: &Config,
    policy: &rv_repo::RepositoryPolicy,
    models: impl IntoIterator<Item = &'a ReactorModel>,
) -> Vec<rv_repo::Repository> {
    let declared = (models.into_iter()).flat_map(|model| {
        (model.vouched_plugin_repositories()).chain(model.vouched_repositories())
    });
    (config.profile_plugin_repositories().iter())
        .chain(config.plugin_repositories())
        .chain(config.all_repositories())
        .map(rv_repo::Repository::from)
        .chain(
            policy
                .admit(declared, rv_repo::Declaration::LocalPom)
                .admitted,
        )
        .collect()
}

/// The repositories the plugin tables of one platform may take a file
/// from. raeva.lock comes from a checkout, so a URL only it records gains
/// nothing by being recorded: no request goes there and no credential
/// follows it. A repository the configuration or the platform's POMs
/// declare serves as declared, under an id the tables record only among
/// those at its exact URL. One only a resolution of the tables in this run
/// read, such as a remote parent's, serves as that resolution read it.
pub(crate) struct PluginRepositories<'a> {
    origins: rv_lock::LockOrigins,
    known: Vec<rv_repo::Repository>,
    /// The origin key of each of `known`, which every file's candidates
    /// compare.
    known_keys: Vec<Option<String>>,
    resolved: Option<&'a PluginFiles>,
}

impl<'a> PluginRepositories<'a> {
    /// The repositories of `platform`: those `config` and its `models`
    /// declare, and those `resolved`, its tables as this run resolved
    /// them, read.
    pub(crate) fn new(
        config: &Config,
        policy: &rv_repo::RepositoryPolicy,
        models: &[ReactorModel],
        platform: &Platform,
        resolved: Option<&'a PluginFiles>,
    ) -> Self {
        // A platform the run has no model of, such as the one a trace
        // picks that a partial sync leaves out, takes the run's models'.
        let own = models.iter().any(|model| model.platform == *platform);
        let models = (models.iter()).filter(|model| !own || model.platform == *platform);
        Self::of(
            rv_lock::LockOrigins::for_root(&config.project_root),
            known_repositories(config, policy, models),
            resolved,
        )
    }

    fn of(
        origins: rv_lock::LockOrigins,
        known: Vec<rv_repo::Repository>,
        resolved: Option<&'a PluginFiles>,
    ) -> Self {
        let known_keys = (known.iter()).map(|repo| origins.key(&repo.url)).collect();
        Self {
            origins,
            known,
            known_keys,
            resolved,
        }
    }

    /// Those the configuration and the POMs declare.
    pub(crate) fn known(&self) -> &[rv_repo::Repository] {
        &self.known
    }

    /// Those at `url`, as [`rv_lock::LockOrigins::matches`] compares them.
    fn known_at<'s>(
        &'s self,
        url: &str,
    ) -> impl Iterator<Item = &'s rv_repo::Repository> + use<'s> {
        let recorded = rv_lock::recorded_key(url);
        (self.known.iter().zip(&self.known_keys))
            .filter(move |(_, key)| key.as_deref() == Some(recorded.as_str()))
            .map(|(repo, _)| repo)
    }

    fn resolved_at(&self, url: &str) -> bool {
        self.resolved
            .is_some_and(|files| recorded_urls(files).any(|read| same_repository(read, url)))
    }

    /// Whether one of these is at `url`.
    pub(super) fn declares(&self, url: &str) -> bool {
        self.known_at(url).next().is_some() || self.resolved_at(url)
    }

    /// Whether every one of these at `url` serves `version` under its
    /// policy, as a resolution asks only such a repository and the lock
    /// does not say which declaration a set searched; one only a resolution
    /// names serves what it read there.
    fn serves(&self, url: &str, version: &str) -> bool {
        let mut known = self.known_at(url).peekable();
        match known.peek() {
            Some(_) => known.all(|repo| repo.allows_version(version)),
            None => self.resolved_at(url),
        }
    }

    /// The first origin a row or POM of `files`, the plugin tables of
    /// `entry`, records that none of these declares: what [`fetch`] would
    /// ask, or what the export would label a file the modules use with.
    /// The origins of a row or POM `entry`'s modules use too are the
    /// dependencies' to check, those the sets add to it the tables'. The
    /// sets' lists of the repositories they resolve from, such as a remote
    /// parent's snapshot repository that serves no row, name none.
    pub(super) fn undeclared<'f>(
        &self,
        entry: &LockPlatform,
        files: &'f PluginFiles,
    ) -> Option<&'f str> {
        let used = UsedFiles::of(entry);
        (files.pinned_files())
            .filter(|file| !used.holds(file))
            .flat_map(|file| file.origins)
            .chain((files.tables.shared_origins.values().flatten()).map(String::as_str))
            .chain((files.tables.shared_pom_origins.values().flatten()).map(String::as_str))
            .find(|url| !self.declares(url))
    }

    /// Whether `id` is one a repository declared at `url` goes by.
    fn names(&self, url: &str, id: &str) -> bool {
        self.known_at(url)
            .any(|repo| repo.id.as_deref() == Some(id))
    }

    /// The repositories to ask for `file`, which the plugin tables record
    /// with `repo_ids` and whose sets `reads` indexes: the one its row
    /// records, then the other ids declared at that URL, each with its own
    /// route and credential, then those of the row's other origins, those
    /// this run's resolution read it from and those of these the sets that
    /// read it search, once by URL and id.
    pub(crate) fn candidates(
        &self,
        policy: &rv_repo::RepositoryPolicy,
        repo_ids: &rv_lock::RepoIds,
        reads: &ReadingSets<'_>,
        file: &rv_lock::PinnedFile<'_>,
    ) -> Result<Vec<rv_repo::Repository>> {
        let mut candidates: Vec<rv_repo::Repository> = Vec::new();
        let mut add = |repo: rv_repo::Repository| {
            if !(candidates.iter())
                .any(|known| same_repository(&known.url, &repo.url) && known.id == repo.id)
            {
                candidates.push(repo);
            }
        };
        let (recorded, others) = file.origins.split_first().expect("a file has an origin");
        add(self.repository(policy, repo_ids, recorded)?);
        let others_at = (self.known_at(recorded))
            .filter(|repo| repo.id.is_some() && repo.allows_version(file.key.version()));
        for repo in others_at {
            add(repo.clone());
        }
        for url in others {
            add(self.repository(policy, repo_ids, url)?);
        }
        if let Some(files) = self.resolved {
            let read = (files.pinned_files())
                .find(|read| read.key == file.key && read.pin == file.pin)
                .map(|read| read.origins)
                .unwrap_or_default();
            for url in read {
                add(self.repository(policy, &files.tables.repo_ids, url)?);
            }
        }
        // Then the other repositories the sets that read the file search,
        // as Maven would ask them.
        // Many sets search one URL; a URL gives the same repository each
        // time, which `add` keeps once.
        let mut seen = std::collections::HashSet::new();
        let searched = (reads.of_file(file).flat_map(|set| &set.repo_urls))
            .filter(|url| seen.insert(url.as_str()));
        for url in searched.filter(|url| self.declares(url)) {
            if let Ok(repo) = self.repository(policy, repo_ids, url)
                && repo.allows_version(file.key.version())
            {
                add(repo);
            }
        }
        Ok(candidates)
    }

    /// `url`, which the plugin tables record with `repo_ids`, as raeva may
    /// fetch from it.
    pub(super) fn repository(
        &self,
        policy: &rv_repo::RepositoryPolicy,
        repo_ids: &rv_lock::RepoIds,
        url: &str,
    ) -> Result<rv_repo::Repository> {
        // A URL may serve under several ids, each with its own credential.
        let ids = repo_ids.get(url);
        let recorded = self.known_at(url).find(|repo| {
            (repo.id.as_ref()).is_some_and(|id| ids.is_some_and(|ids| ids.contains(id)))
        });
        if let Some(repo) = recorded.or_else(|| self.known_at(url).next()) {
            return Ok(repo.clone());
        }
        let refused = || stale(undeclared(url));
        let Some(files) = self.resolved.filter(|_| self.resolved_at(url)) else {
            return Err(refused());
        };
        let read = (files.tables.repo_ids.iter()).find(|(origin, _)| same_repository(origin, url));
        let id = read.and_then(|(_, ids)| ids.iter().next().cloned());
        // A directory of the project is read as the checkout holds it, as the
        // resolution read a <pluginRepository> there; the pins check its files.
        if rv_lock::is_project_relative_origin(url) {
            return match self.origins.project_url(url) {
                Some(directory) => Ok(rv_repo::Repository::new(id, directory, true, false)),
                None => Err(refused()),
            };
        }
        // Admitted to the client, so what its provenance allows, such as a
        // proxy, holds for the fetch.
        let resolved = rv_repo::Repository::new(id, url, true, false);
        let admission = policy.admit([resolved], rv_repo::Declaration::RemoteParent);
        admission.admitted.into_iter().next().ok_or_else(refused)
    }
}

/// The plugin tables of `entry` of `lock` as a resolution gives them now,
/// when `models` holds its platform's.
pub(super) async fn resolved(
    config: &Config,
    store: Arc<Store>,
    client: RepoClient,
    lock: &Lockfile,
    entry: &LockPlatform,
    models: &[ReactorModel],
) -> Result<Option<PluginFiles>> {
    let Some(model) = models.iter().find(|model| model.platform == entry.platform) else {
        return Ok(None);
    };
    let resolver = Resolver::new(Arc::new(config.clone()), store, client);
    let files = resolve(
        config,
        &resolver,
        goals(config),
        entry,
        model,
        lock,
        None,
        false,
    )
    .await?;
    Ok(Some(files))
}

/// Each repository URL the plugin tables of `files` record.
fn recorded_urls(files: &PluginFiles) -> impl Iterator<Item = &str> {
    let tables = &files.tables;
    (files.pinned_files().flat_map(|file| file.origins))
        .chain((tables.sets.iter()).flat_map(|set| set.repo_urls.iter().map(String::as_str)))
        .chain(tables.repo_ids.keys().map(String::as_str))
        .chain((tables.shared_origins.values()).flat_map(|read| read.iter().map(String::as_str)))
        .chain(
            (tables.shared_pom_origins.values()).flat_map(|read| read.iter().map(String::as_str)),
        )
}

/// The plugin sets of a platform that read each file, by row and by
/// support POM, as the tables order them.
pub(crate) struct ReadingSets<'s> {
    sets: &'s [rv_lock::PluginSet],
    rows: HashMap<&'s rv_maven_types::ArtifactCoord, Vec<usize>>,
    poms: HashMap<&'s str, Vec<usize>>,
}

impl<'s> ReadingSets<'s> {
    pub(crate) fn of(sets: &'s [rv_lock::PluginSet]) -> Self {
        let mut rows: HashMap<_, Vec<usize>> = HashMap::new();
        let mut poms: HashMap<_, Vec<usize>> = HashMap::new();
        for (index, set) in sets.iter().enumerate() {
            for row in &set.artifacts {
                let at = rows.entry(row).or_default();
                if at.last() != Some(&index) {
                    at.push(index);
                }
            }
            for pom in &set.poms {
                let at = poms.entry(pom.as_str()).or_default();
                if at.last() != Some(&index) {
                    at.push(index);
                }
            }
        }
        Self { sets, rows, poms }
    }

    /// The sets that read `file`.
    pub(crate) fn of_file(
        &self,
        file: &rv_lock::PinnedFile<'_>,
    ) -> impl Iterator<Item = &'s rv_lock::PluginSet> + use<'s, '_> {
        let at = match file.row {
            rv_lock::PinnedRow::File(row) | rv_lock::PinnedRow::Pom(row) => {
                self.rows.get(&row.coordinate)
            }
            rv_lock::PinnedRow::Support(coordinate, _) => self.poms.get(coordinate),
        };
        let sets = self.sets;
        at.into_iter().flatten().map(move |&index| &sets[index])
    }
}

/// The rows and support POMs a platform's modules use, which the
/// dependencies' restore puts in the store and their checks cover.
struct UsedFiles<'a> {
    rows: BTreeSet<&'a rv_maven_types::ArtifactCoord>,
    poms: BTreeSet<&'a str>,
}

impl<'a> UsedFiles<'a> {
    fn of(entry: &'a LockPlatform) -> Self {
        Self {
            rows: entry.module_rows(),
            poms: (entry.modules.iter().flat_map(|module| &module.support_poms))
                .map(String::as_str)
                .collect(),
        }
    }

    fn holds(&self, file: &rv_lock::PinnedFile<'_>) -> bool {
        match file.row {
            rv_lock::PinnedRow::File(row) | rv_lock::PinnedRow::Pom(row) => {
                self.rows.contains(&row.coordinate)
            }
            rv_lock::PinnedRow::Support(coordinate, _) => self.poms.contains(coordinate),
        }
    }
}

/// What decides `entry`'s plugin tables besides the POMs and configuration
/// `lock` records: the goals, `.mvn/extensions.xml`, the dependencies of
/// each module, whose test frameworks pick test providers, the Maven
/// version the tables follow, and this host's values of `host_inputs`,
/// what the plugin resolution read from the host and of the `-D` values,
/// `.mvn/extensions.xml` included.
pub(crate) fn inputs_digest(
    config: &Config,
    goals: &[String],
    lock: &Lockfile,
    entry: &LockPlatform,
    host_inputs: &std::collections::BTreeSet<rv_lock::AmbientInput>,
) -> Result<Sha256> {
    digest(config, goals, lock, entry, &entry.model_hash, host_inputs)
}

/// [`inputs_digest`] with the hash `model`, the current POMs, gives in
/// place of the one `lock` records.
fn current_inputs_digest(
    config: &Config,
    goals: &[String],
    lock: &Lockfile,
    entry: &LockPlatform,
    model: &ReactorModel,
    host_inputs: &std::collections::BTreeSet<rv_lock::AmbientInput>,
) -> Result<Sha256> {
    let model_hash = model.current(lock).model_hash;
    digest(config, goals, lock, entry, &model_hash, host_inputs)
}

fn digest(
    config: &Config,
    goals: &[String],
    lock: &Lockfile,
    entry: &LockPlatform,
    model_hash: &str,
    host_inputs: &std::collections::BTreeSet<rv_lock::AmbientInput>,
) -> Result<Sha256> {
    // The release the tables follow and the jars its data came from; for
    // a check that has not read them, those raeva.lock records for it.
    let release = &config.lock.maven.release;
    let recorded =
        (lock.maven_release.as_ref()).filter(|record| record.version == release.version());
    let mut text = match release.fingerprint().or(recorded) {
        Some(fingerprint) => format!(
            "maven {} {} {}\n",
            fingerprint.version,
            fingerprint.maven_core_sha256,
            fingerprint.maven_model_builder_sha256
        ),
        None => format!("maven {} unread\n", release.version()),
    };
    text.push_str(&format!(
        "config {}\nline {}\nmodel {model_hash}\n",
        lock.config_hash.as_deref().unwrap_or("-"),
        lock.maven.as_str(),
    ));
    // `config_hash` covers it as well, but doctor checks the tables without
    // that hash.
    let extensions = config.mvn_dir().join("extensions.xml");
    let extensions = rv_config::read_optional_project_input(&extensions)?;
    let extensions = extensions.map(|bytes| rv_lock::inputs::text_sha256(&bytes).to_string());
    text.push_str(&format!(
        "extensions {}\n",
        extensions.as_deref().unwrap_or("-")
    ));
    // The settings.xml plugin repositories of the profiles active on the
    // entry's platform; the lock's configuration hash covers their
    // definitions.
    let platform = &entry.platform;
    let scoped = config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
    let profile = (scoped.profile_plugin_repositories().iter()).map(|repo| ("profile", repo));
    let request = (scoped.named_plugin_repositories().iter()).map(|repo| ("request", repo));
    for (list, repo) in profile.chain(request) {
        // With the project's and the user's home directories as markers,
        // as the configuration hash spells them, so the lock holds on
        // another checkout path.
        let mut repo = repo.clone();
        repo.url = config.portable_location(&repo.url);
        repo.declared_url = (repo.declared_url.as_deref()).map(|url| config.portable_location(url));
        let repo = serde_json::to_string(&repo).unwrap_or_default();
        text.push_str(&format!("plugin-repository {list} {repo}\n"));
    }
    for goal in goals {
        text.push_str(&format!("goal {goal}\n"));
    }
    for group in config.plugin_groups() {
        text.push_str(&format!("plugin group {group}\n"));
    }
    text.push_str(&host_values(&scoped, host_inputs));
    // raeva.lock reads the modules and their packages back in another order
    // than a resolution lists them.
    let mut modules: Vec<_> = entry.modules.iter().collect();
    modules.sort_by(|a, b| a.path.cmp(&b.path));
    for module in modules {
        text.push_str(&format!("module {}\n", module.path));
        let mut packages: Vec<String> = (module.packages.iter())
            .map(|package| package.coordinate.to_string())
            .collect();
        packages.sort();
        for package in packages {
            text.push_str(&format!("package {package}\n"));
        }
    }
    Ok(Sha256::from_bytes(text.as_bytes()))
}

/// This host's values of `host_inputs`, what a plugin resolution under
/// `scoped`, the configuration of one platform, read from the host and of
/// the `-D` values, one line each, as digests: the lock names them and never
/// holds them.
fn host_values(scoped: &Config, host_inputs: &BTreeSet<rv_lock::AmbientInput>) -> String {
    // An active settings.xml profile property of a user property's name
    // ranks below `-D` values and above `.mvn/jvm.config`, as for
    // `config_hash`.
    let (mut names, mut overrides) = (BTreeSet::new(), BTreeSet::new());
    for (name, system) in host_inputs
        .iter()
        .filter_map(rv_lock::AmbientInput::user_property_name)
    {
        match system {
            true => names.insert(name.to_string()),
            false => overrides.insert(name.to_string()),
        };
    }
    let mut properties = scoped.user_override_inputs(&overrides);
    properties.extend(scoped.user_property_inputs(&names));
    let companions = (properties.into_iter())
        .filter(|(_, inputs)| !inputs.defined())
        .map(|(name, _)| rv_lock::AmbientInput::SettingsProperty(name))
        .filter(|settings| !host_inputs.contains(settings));
    let mut text = String::new();
    for input in host_inputs.iter().cloned().chain(companions) {
        let value = crate::commands::lock_inputs::current_value(scoped, &input);
        let value = value.map_or("-".to_string(), |value| {
            Sha256::from_bytes(value.as_bytes()).to_string()
        });
        text.push_str(&format!("host {input} {value}\n"));
    }
    text
}

/// This host's values of what the plugin tables of `lock` read from the
/// host, which [`stays`] and [`kept`] read too, as one digest: `None` for
/// tables that read nothing there.
pub(super) fn tables_host_values(config: &Config, lock: &Lockfile) -> Option<Sha256> {
    let mut text = String::new();
    for entry in &lock.platforms {
        let Some(tables) = entry
            .plugins
            .as_ref()
            .filter(|tables| !tables.host_inputs.is_empty())
        else {
            continue;
        };
        let platform = &entry.platform;
        let scoped = config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
        text.push_str(&format!("platform {platform}\n"));
        text.push_str(&host_values(&scoped, &tables.host_inputs));
    }
    (!text.is_empty()).then(|| Sha256::from_bytes(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use rv_repo::Provenance;

    /// A jar of stored `entries`.
    fn jar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut directory) = (Vec::new(), Vec::new());
        for (name, contents) in entries {
            let offset = out.len() as u32;
            let sizes = [contents.len() as u32; 2].map(u32::to_le_bytes).concat();
            out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
            out.extend_from_slice(&sizes);
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(contents);
            directory.extend_from_slice(b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
            directory.extend_from_slice(&sizes);
            directory.extend_from_slice(&(name.len() as u16).to_le_bytes());
            directory.extend_from_slice(&[0; 12]);
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let start = out.len() as u32;
        let count = (entries.len() as u16).to_le_bytes();
        out.extend_from_slice(&directory);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&[count, count].concat());
        out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// A Maven home of `version` whose jars hold the data files of the
    /// checked-in release `data`.
    fn maven_home(version: &str, data: &str) -> tempfile::TempDir {
        let file = |name: &str| {
            std::fs::read(format!(
                "{}/../rv-maven-model/maven-releases/{data}/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        let mut core = vec![(
            "org/apache/maven/messages/build.properties",
            file("build.properties"),
        )];
        if data.starts_with("3.10") {
            core.push((
                "org/apache/maven/lifecycle/providers/plugin-versions.properties",
                file("plugin-versions.properties"),
            ));
        } else {
            core.push((
                "META-INF/plexus/default-bindings.xml",
                file("default-bindings.xml"),
            ));
            core.push(("META-INF/plexus/components.xml", file("components.xml")));
        }
        let entries = |files: &[(&'static str, Vec<u8>)]| -> Vec<u8> {
            let borrowed: Vec<(&str, &[u8])> = files
                .iter()
                .map(|(name, bytes)| (*name, bytes.as_slice()))
                .collect();
            jar(&borrowed)
        };
        let home = tempfile::TempDir::new().unwrap();
        let lib = home.path().join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            lib.join(format!("maven-core-{version}.jar")),
            entries(&core),
        )
        .unwrap();
        std::fs::write(
            lib.join(format!("maven-model-builder-{version}.jar")),
            entries(&[(
                "org/apache/maven/model/pom-4.0.0.xml",
                file("pom-4.0.0.xml"),
            )]),
        )
        .unwrap();
        home
    }

    /// The Maven that runs the build wins over the wrapper: its own jars
    /// give the tables' data, nothing is fetched, and a lock resolved for
    /// the wrapper's release or other jars is refused naming that home. A
    /// home of the other line is refused.
    #[tokio::test]
    async fn the_launcher_maven_wins_over_the_wrapper() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = rv_config::Config::for_testing(
            dir.path().to_path_buf(),
            rv_config::ResolvedPaths::from_raeva_home(dir.path().join("home")),
        );
        config.plugins = Some(rv_config::PluginsConfig::default());
        let wrapper = rv_config::MavenModeSource::Wrapper {
            path: dir.path().join(".mvn/wrapper/maven-wrapper.properties"),
            version: "3.9.14".to_string(),
        };
        let release = rv_maven_model::MavenRelease::of_version("3.9.14").unwrap();
        config.set_maven_release(release, wrapper).unwrap();
        let home = maven_home("3.9.12", "3.9.12");
        // A linked jar, as Debian's Maven links its own, is read.
        #[cfg(unix)]
        {
            let core = home.path().join("lib/maven-core-3.9.12.jar");
            std::fs::rename(&core, home.path().join("maven-core.jar")).unwrap();
            std::os::unix::fs::symlink(home.path().join("maven-core.jar"), &core).unwrap();
        }
        // Offline, so a fetch would fail.
        let mode = super::Mode::check(true);
        super::select_release(&mut config, false, mode, Some(home.path()))
            .await
            .unwrap();
        let selected = &config.lock.maven;
        assert_eq!(selected.release.version(), "3.9.12");
        assert_eq!(
            selected.release.fingerprint().unwrap(),
            &rv_config::maven_home_fingerprint(home.path()).unwrap()
        );
        assert_eq!(
            selected.source,
            rv_config::MavenModeSource::Launcher(home.path().to_path_buf())
        );
        let store = rv_store::Store::open(&config.paths.store_dir).unwrap();
        let stored =
            rv_resolver::stored_maven_release(&store, selected.release.fingerprint().unwrap());
        assert_eq!(
            stored.as_ref(),
            Some(&selected.release),
            "the home's jars are stored"
        );
        assert_eq!(
            (config.model_environment("linux", "x86_64", None))
                .maven_release()
                .version(),
            "3.9.12",
            "maven.version activation follows the launcher"
        );

        let mut lock = rv_lock::Lockfile::new();
        lock.maven_release = selected.release.fingerprint().cloned();
        super::check_release(&config, &lock).unwrap();
        let mut other = lock.maven_release.clone().unwrap();
        other.maven_core_sha256 = "0".repeat(64);
        lock.maven_release = Some(other);
        let error = super::check_release(&config, &lock)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("made with a Maven 3.9.12 whose own jars differ"),
            "{error}"
        );
        assert!(
            error.contains(&home.path().display().to_string()),
            "{error}"
        );
        lock.maven_release =
            rv_maven_model::MavenRelease::builtin(rv_maven_types::MavenMode::Maven39)
                .fingerprint()
                .cloned();
        let error = super::check_release(&config, &lock)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("resolved for Maven 3.9.16, but the Maven in"),
            "{error}"
        );

        let other_line = maven_home("3.10.0", "3.10.0");
        let error = super::select_release(&mut config, false, mode, Some(other_line.path()))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("is Maven 3.10.0"), "{error}");
        assert!(error.contains("set maven = \"3.10.0\""), "{error}");
    }

    /// A stale trace stays only on this machine's OS and architecture, for
    /// the trace that replaces it, and not under `--update`.
    #[test]
    fn a_stale_trace_stays_only_for_the_trace_that_replaces_it() {
        use rv_lock::{Platform, PluginFiles, PluginSet};
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = rv_config::Config::for_testing(
            dir.path().to_path_buf(),
            rv_config::ResolvedPaths::from_raeva_home(dir.path().join("home")),
        );
        let mut tables = PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"inputs")).tables;
        tables
            .sets
            .push(PluginSet::new("sha256:old", rv_lock::PluginRole::Record));
        let host = Platform::current().unwrap();
        let other = match host.os() {
            "windows" => Platform::new("linux", host.arch()),
            _ => Platform::new("windows", host.arch()),
        }
        .unwrap();
        let stays = |config: &rv_config::Config, platform: &Platform, update: bool| {
            super::trace_stays(config, platform, &tables, update).unwrap()
        };
        let none = PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"inputs")).tables;
        assert!(
            super::trace_stays(&config, &host, &none, true).unwrap(),
            "no trace"
        );
        assert!(
            !stays(&config, &host, false),
            "raeva.toml asks for no recording"
        );
        config.plugins = Some(super::traced("verify"));
        assert!(stays(&config, &host, false));
        assert!(!stays(&config, &host, true), "--update traces again");
        assert!(!stays(&config, &other, false), "no trace here replaces it");
    }

    /// The traces of a conflicted lock's versions: one that both hold stays
    /// as it is, and two under one key, or of another JDK, become one stale
    /// trace with the rows of both, which a lock can hold.
    #[test]
    fn the_traces_of_a_conflicted_lock_stay_as_one() {
        use rv_lock::{LockArtifact, LockPlatform, Lockfile, Platform, PluginFiles, PluginSet};
        use rv_maven_types::{ArtifactCoord, Digest, Sha256};
        let inputs = Sha256::from_bytes(b"inputs");
        let host = Platform::current().unwrap();
        let version = |platform: &Platform, artifact: &str| {
            let coordinate = ArtifactCoord::new("g", artifact, "1", "jar", None);
            let mut row = LockArtifact::new(coordinate.clone(), "https://r.example/");
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(artifact.as_bytes()))];
            let mut files = PluginFiles::new(inputs.clone());
            let mut set = PluginSet::new("sha256:key", rv_lock::PluginRole::Record);
            set.artifacts.push(coordinate);
            files.tables.sets.push(set);
            files.artifacts.push(row);
            let mut entry = LockPlatform::new(platform.clone(), "");
            entry.set_plugins(files, &rv_lock::RepoIds::new()).unwrap();
            entry
        };
        let carried = |entries: Vec<LockPlatform>| {
            let mut lock = Lockfile::new();
            lock.platforms = entries;
            let mut files = PluginFiles::new(inputs.clone());
            super::carry_traces(&mut files, &lock, &host, std::slice::from_ref(&host));
            let mut entry = LockPlatform::new(host.clone(), "");
            entry.set_plugins(files, &rv_lock::RepoIds::new()).unwrap();
            entry.plugin_files().unwrap()
        };
        let same = carried(vec![version(&host, "a"), version(&host, "a")]);
        assert_eq!(same.tables.sets.len(), 1);
        assert_eq!(same.tables.sets[0].key, "sha256:key");
        let both = carried(vec![version(&host, "a"), version(&host, "b")]);
        assert_eq!(both.tables.sets.len(), 1);
        assert_ne!(both.tables.sets[0].key, "sha256:key");
        assert_eq!(both.tables.sets[0].artifacts.len(), 2);
        assert_eq!(both.artifacts.len(), 2);
        // A JDK the new lock leaves out, beside an entry of the host without
        // a trace.
        let jdk = host.clone().with_jdk("17");
        let mut untraced = version(&host, "a");
        untraced.remove_plugins();
        let other = carried(vec![untraced, version(&jdk, "a")]);
        assert_ne!(other.tables.sets[0].key, "sha256:key");
    }

    /// A pinned file the first candidate answers 410 for comes from the
    /// next one, with a warning of the 410.
    #[tokio::test]
    async fn a_pinned_file_past_a_gone_repository_warns() {
        use crate::output::{WarningCode, WarningCollector, WarningCollectorLayer};
        use rv_test_support::http::{Response, StubServer};
        use tracing_subscriber::layer::SubscriberExt;

        const JAR: &[u8] = b"pinned jar";
        let pin = rv_maven_types::Sha256::from_bytes(JAR);
        let gone = StubServer::start(|_| Response::new(410, ""));
        let sidecar = pin.as_str().to_string();
        let serving = StubServer::start(move |request| match request.path.as_str() {
            "/t/demo/1/demo-1.jar" => Response::new(200, JAR),
            "/t/demo/1/demo-1.jar.sha256" => Response::new(200, sidecar.clone()),
            _ => Response::new(404, ""),
        });
        let urls = [&gone, &serving].map(|server| format!("http://{}/", server.addr()));
        let dir = tempfile::TempDir::new().unwrap();
        let config = rv_config::Config::for_testing_with_repos(
            dir.path().to_path_buf(),
            rv_config::ResolvedPaths::from_raeva_home(dir.path().join("home")),
            vec![
                rv_config::RepoConfig::new(Some("gone"), &urls[0]),
                rv_config::RepoConfig::new(Some("serving"), &urls[1]),
            ],
        );
        let client = rv_repo::RepoClient::new(&config).await.unwrap();
        let store = rv_store::Store::open(&config.paths.store_dir).unwrap();
        let candidates = [("gone", &urls[0]), ("serving", &urls[1])]
            .map(|(id, url)| rv_repo::Repository::new(Some(id.to_string()), url, true, false));
        let coordinate = rv_maven_types::ArtifactCoord::new("t", "demo", "1", "jar", None);

        let collector = std::sync::Arc::new(WarningCollector::default());
        let sink = collector.clone();
        let subscriber =
            tracing_subscriber::registry().with(WarningCollectorLayer::new(move |warning| {
                sink.push(warning)
            }));
        let _default = tracing::subscriber::set_default(subscriber);
        let origins = rv_lock::LockOrigins::for_root(dir.path());
        let repo = super::fetch_pinned(&store, &client, &origins, &coordinate, &pin, &candidates)
            .await
            .unwrap();
        assert_eq!(repo.id.as_deref(), Some("serving"));
        let warnings = collector.take();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].code, WarningCode::RepositoryFallback);
        assert!(
            warnings[0].message.contains("HTTP 410"),
            "{}",
            warnings[0].message
        );
    }

    /// A repository the configuration declares keeps what it may do, and
    /// of two declared at one URL, the one under the recorded id serves.
    /// One only the tables name serves nothing, another path of a
    /// configured origin included; one this run's resolution read serves as
    /// a fetched POM's, under the id the resolution read, never a file path.
    #[tokio::test]
    async fn a_repository_only_the_tables_name_serves_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = rv_config::Config::for_testing_with_repos(
            dir.path().to_path_buf(),
            rv_config::ResolvedPaths::from_raeva_home(dir.path().join("home")),
            vec![
                rv_config::RepoConfig::new(Some("corp"), "https://corp.example/maven/"),
                rv_config::RepoConfig::new(Some("corp-plugins"), "https://corp.example/maven/"),
            ],
        );
        config.security.allow_transitive_repositories = true;
        let client = rv_repo::RepoClient::new(&config).await.unwrap();
        let policy = client.policy();
        let platform: rv_lock::Platform = "linux-x86_64".parse().unwrap();
        let mut repo_ids = rv_lock::RepoIds::new();
        for url in ["https://other.example/", "https://corp.example/other/"] {
            repo_ids.insert(url.to_string(), ["corp".to_string()].into());
        }
        let lock_only = super::PluginRepositories::new(&config, policy, &[], &platform, None);
        let repo = |repos: &super::PluginRepositories<'_>, url: &str| {
            repos.repository(policy, &repo_ids, url)
        };
        assert_eq!(
            repo(&lock_only, "https://corp.example/maven/")
                .unwrap()
                .provenance(),
            Provenance::Configured
        );
        let mut plugin_ids = repo_ids.clone();
        plugin_ids.insert(
            "https://corp.example/maven/".to_string(),
            ["corp-plugins".to_string()].into(),
        );
        let recorded = lock_only.repository(policy, &plugin_ids, "https://corp.example/maven/");
        assert_eq!(recorded.unwrap().id.as_deref(), Some("corp-plugins"));
        for url in [
            "https://other.example/",
            "https://corp.example/other/",
            "./repo/",
        ] {
            assert!(repo(&lock_only, url).is_err(), "{url}");
        }
        assert!(!client.trusts_origin("https://other.example/"));

        let mut files = rv_lock::PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new("sha256:key", rv_lock::PluginRole::Plugin);
        set.repo_urls = ["https://other.example/", "./repo/", "file:///etc/"]
            .map(String::from)
            .into();
        files.tables.sets.push(set);
        (files.tables.repo_ids).insert(
            "https://other.example/".to_string(),
            ["vendor".to_string()].into(),
        );
        let read = super::PluginRepositories::new(&config, policy, &[], &platform, Some(&files));
        let other = repo(&read, "https://other.example/").unwrap();
        assert_eq!(other.provenance(), Provenance::FetchedPom);
        assert_eq!(other.id.as_deref(), Some("vendor"));
        // The allowlist trusts it on the client that fetches from it, as
        // it did in the resolution that read it.
        assert!(client.trusts_origin("https://other.example/"));
        assert!(repo(&read, "file:///etc/").is_err());
        assert!(repo(&read, "https://corp.example/other/").is_err());
        // A directory of the project, read as the resolution read it.
        let local = repo(&read, "./repo/").unwrap();
        let origins = rv_lock::LockOrigins::for_root(dir.path());
        assert_eq!(Some(local.url), origins.project_url("./repo/"));
    }

    /// The repositories `https://r.example/` and `https://first.example/`,
    /// the latter with the id `first`, as the configuration declares them.
    fn declared() -> super::PluginRepositories<'static> {
        let repo = |id: Option<&str>, url: &str| {
            rv_repo::Repository::new(id.map(str::to_string), url, true, false)
        };
        super::PluginRepositories::of(
            rv_lock::LockOrigins::for_root(std::path::Path::new("/project")),
            vec![
                repo(None, "https://r.example/"),
                repo(Some("first"), "https://first.example/"),
            ],
            None,
        )
    }

    /// A POM the trace gave a row a resolution leaves without one is no
    /// drift; a POM pin the lock drops is. A row recorded under another
    /// declared repository its set searches, as a mirror of both records
    /// it, is no drift either; one under a repository nothing declares, or
    /// one its set does not search, is.
    #[test]
    fn a_pom_pin_counts_where_the_resolution_has_one() {
        use rv_maven_types::{ArtifactCoord, Sha256};
        let files = |pom: Option<&[u8]>| {
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let coordinate = ArtifactCoord::new("g", "a", "1", "jar", None);
            let mut row = rv_lock::LockArtifact::new(coordinate, "https://r.example/");
            row.checksums = vec![rv_maven_types::Digest::Sha256(Sha256::from_bytes(b"jar"))];
            row.pom_sha256 = pom.map(Sha256::from_bytes);
            files.artifacts.push(row);
            files
        };
        let entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let drift = |held, resolved| {
            super::plugin_drift(
                &entry,
                &held,
                &resolved,
                &rv_lock::RepoIds::new(),
                &declared(),
                true,
            )
        };
        assert_eq!(drift(files(Some(b"pom")), files(None)), None);
        assert!(drift(files(None), files(Some(b"pom"))).is_some());
        assert!(drift(files(Some(b"old")), files(Some(b"pom"))).is_some());
        let mut moved = files(None);
        moved.artifacts[0].repo_url = "https://elsewhere.example/".to_string();
        assert!(drift(moved, files(None)).is_some());
        let searching = |files: rv_lock::PluginFiles, repos: &[&str]| {
            let mut files = files;
            let mut set = rv_lock::PluginSet::new("sha256:key", rv_lock::PluginRole::Plugin);
            set.artifacts.push(files.artifacts[0].coordinate.clone());
            set.repo_urls = repos.iter().map(ToString::to_string).collect();
            files.tables.sets.push(set);
            files
        };
        let both = ["https://first.example/", "https://r.example/"];
        let mut first = files(Some(b"pom"));
        first.artifacts[0].repo_url = both[0].to_string();
        let resolved = searching(files(Some(b"pom")), &both);
        assert_eq!(
            drift(searching(first.clone(), &both), resolved.clone()),
            None
        );
        let resolved = searching(files(Some(b"pom")), &both[1..]);
        assert!(drift(searching(first, &both[1..]), resolved).is_some());
        // A POM recorded under a repository another set searches would
        // serve that set too, where the resolution's does not.
        let pom_from = |pom: &str| {
            let mut files = searching(files(Some(b"pom")), &both);
            let mut set = rv_lock::PluginSet::new("sha256:other", rv_lock::PluginRole::Plugin);
            set.artifacts.push(files.artifacts[0].coordinate.clone());
            set.repo_urls = vec![both[1].to_string()];
            files.tables.sets.push(set);
            let row = &mut files.artifacts[0];
            row.repo_url = both[0].to_string();
            row.other_repo_urls = vec![both[1].to_string()];
            row.pom_repo_urls = vec![pom.to_string()];
            files
        };
        assert_eq!(drift(pom_from(both[0]), pom_from(both[0])), None);
        assert!(drift(pom_from(both[1]), pom_from(both[0])).is_some());
        // Nor under one no set that reads it searches, where the
        // resolution's came from a repository a POM along the path added.
        let unsearched = |pom: &str| {
            let mut files = searching(files(Some(b"pom")), &both[..1]);
            files.artifacts[0].repo_url = both[0].to_string();
            files.artifacts[0].pom_repo_urls = vec![pom.to_string()];
            files
        };
        let added = "https://added.example/";
        assert!(drift(unsearched(both[1]), unsearched(added)).is_some());
        // A support POM moves to another declared repository its sets
        // search, unless a row pins a file of its coordinate, whose readers
        // it would serve too.
        let parent_of = |pom: Option<&[u8]>, key: &str, at: &str| {
            let mut files = searching(files(pom), &both);
            files.tables.sets[0].poms.push(key.to_string());
            (files.poms).insert(
                key.to_string(),
                rv_lock::SupportPom::new(at, Sha256::from_bytes(b"parent")),
            );
            files
        };
        let parent = |key: &str, at: &str| parent_of(None, key, at);
        assert_eq!(
            drift(parent("g:p:1", both[0]), parent("g:p:1", both[1])),
            None
        );
        assert!(drift(parent("g:a:1", both[0]), parent("g:a:1", both[1])).is_some());
        // Beside a row that pins the POM, only to the row's own POM origin.
        let pinned = |at: &str| parent_of(Some(b"parent"), "g:a:1", at);
        assert_eq!(drift(pinned(both[1]), pinned(both[0])), None);
        assert!(drift(pinned(both[0]), pinned(both[1])).is_some());
    }

    /// A plugin file recorded under a declared repository its set searches,
    /// before or after the one a resolution reads it from, is no drift, as
    /// the pin holds the bytes; one whose policy refuses releases, which no
    /// resolution asks, is. Nor is a POM moved where another set that reads
    /// a file of its version, a classifier's, would take it too.
    #[test]
    fn a_plugin_file_keeps_a_repository_that_serves_its_version() {
        use rv_maven_types::{ArtifactCoord, Digest, Sha256};
        let both = ["https://first.example/", "https://r.example/"];
        let row = |coordinate: &ArtifactCoord, at: &str| {
            let mut row = rv_lock::LockArtifact::new(coordinate.clone(), at);
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(b"jar"))];
            row.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            row
        };
        let jar = ArtifactCoord::new("g", "a", "1", "jar", None);
        let tests = ArtifactCoord::new("g", "a", "1", "jar", Some("tests"));
        let files = |at: &str, poms: &[&str], sibling: bool| {
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut set = rv_lock::PluginSet::new("sha256:p", rv_lock::PluginRole::Plugin);
            set.artifacts.push(jar.clone());
            set.repo_urls = both.iter().map(ToString::to_string).collect();
            files.tables.sets.push(set);
            let mut file = row(&jar, at);
            file.pom_repo_urls = poms.iter().map(ToString::to_string).collect();
            files.artifacts.push(file);
            if sibling {
                let mut set = rv_lock::PluginSet::new("sha256:q", rv_lock::PluginRole::Plugin);
                set.artifacts.push(tests.clone());
                set.repo_urls = vec![both[1].to_string()];
                files.tables.sets.push(set);
                let mut file = row(&tests, both[1]);
                file.pom_repo_urls = vec![both[0].to_string()];
                files.artifacts.push(file);
            }
            files
        };
        let entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let drift = |held: &rv_lock::PluginFiles,
                     resolved: &rv_lock::PluginFiles,
                     repos: &super::PluginRepositories<'_>| {
            super::plugin_drift(
                &entry,
                held,
                resolved,
                &rv_lock::RepoIds::new(),
                repos,
                true,
            )
        };
        let resolved = files(both[0], &[], false);
        let later = files(both[1], &[both[0]], false);
        assert_eq!(drift(&later, &resolved, &declared()), None);
        assert_eq!(drift(&resolved, &later, &declared()), None);
        let mut known = declared().known;
        known[0] = rv_repo::Repository::new(None, both[1], false, false);
        let no_releases = super::PluginRepositories::of(
            rv_lock::LockOrigins::for_root(std::path::Path::new("/project")),
            known,
            None,
        );
        assert!(drift(&later, &resolved, &no_releases).is_some());
        let resolved = files(both[0], &[], true);
        assert_eq!(drift(&resolved, &resolved, &declared()), None);
        let moved = files(both[0], &[both[1]], true);
        assert!(drift(&moved, &resolved, &declared()).is_some());
    }

    /// A trace carries the origin it read a row the modules use from, and a
    /// frozen check takes it as the trace's addition where a repository is
    /// declared there under the id the tables record.
    #[test]
    fn a_trace_keeps_the_origin_it_read_a_shared_row_from() {
        use rv_maven_types::{ArtifactCoord, Digest, Gav, Sha256};
        let coordinate = ArtifactCoord::new("g", "a", "1", "jar", None);
        let traced = "https://first.example/".to_string();
        let mut row = rv_lock::LockArtifact::new(coordinate.clone(), "https://r.example/");
        row.checksums = vec![Digest::Sha256(Sha256::from_bytes(b"jar"))];
        let mut kept = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new("sha256:key", rv_lock::PluginRole::Record);
        set.artifacts.push(coordinate.clone());
        kept.tables.sets.push(set);
        (kept.tables.shared_origins).insert(coordinate.clone(), [traced.clone()].into());
        (kept.tables.repo_ids).insert(traced.clone(), ["first".into()].into());
        let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        super::carry_trace(&mut files, kept.clone());
        assert_eq!(files.tables.shared_origins, kept.tables.shared_origins);
        assert!(files.tables.repo_ids.contains_key(&traced));
        let mut entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let mut module = rv_lock::LockModule::new("pom.xml", Gav::new("g", "app", "1"), "jar");
        (module.packages).push(rv_lock::LockModulePackage::new(coordinate.clone(), None));
        entry.modules.push(module);
        kept.artifacts.push(row.clone());
        let mut resolved = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        resolved.artifacts.push(row);
        let drift = |kept: &rv_lock::PluginFiles| {
            super::plugin_drift(
                &entry,
                kept,
                &resolved,
                &rv_lock::RepoIds::new(),
                &declared(),
                true,
            )
        };
        assert_eq!(drift(&kept), None);
        // An edit that names a repository nothing declares, or an id the
        // declared one does not go by, is drift.
        let mut elsewhere = kept.clone();
        let other = "https://t.example/".to_string();
        (elsewhere.tables.shared_origins).insert(coordinate.clone(), [other.clone()].into());
        (elsewhere.tables.repo_ids).insert(other, ["first".into()].into());
        assert!(drift(&elsewhere).is_some());
        let mut renamed = kept.clone();
        (renamed.tables.repo_ids).insert(traced, ["evil".into()].into());
        assert!(drift(&renamed).is_some());
        // Nor an id for a repository only the dependencies read from, as
        // a dependency's POM adds one, but the one they record.
        let added = "https://added.example/".to_string();
        let rows: rv_lock::RepoIds = [(added.clone(), ["added".into()].into())].into();
        let relabelled = |id: &str| {
            let mut kept = kept.clone();
            (kept.tables.repo_ids).insert(added.clone(), [id.to_string()].into());
            super::plugin_drift(&entry, &kept, &resolved, &rows, &declared(), true)
        };
        assert_eq!(relabelled("added"), None);
        assert!(relabelled("evil").is_some());
    }

    /// A row the modules use, which a plugin also reads from the same
    /// repository, holds no other origin for the plugin that no read backs:
    /// the set reads it from the first of its repositories that serves it.
    #[test]
    fn a_shared_row_holds_no_plugin_origin_no_read_backs() {
        use rv_maven_types::{ArtifactCoord, Digest, Gav, Sha256};
        let coordinate = ArtifactCoord::new("g", "a", "1", "jar", None);
        let mut row = rv_lock::LockArtifact::new(coordinate.clone(), "https://r.example/");
        row.checksums = vec![Digest::Sha256(Sha256::from_bytes(b"jar"))];
        let mut resolved = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new("sha256:key", rv_lock::PluginRole::Plugin);
        set.artifacts.push(coordinate.clone());
        set.repo_urls = vec!["https://r.example/".into(), "https://first.example/".into()];
        resolved.tables.sets.push(set);
        resolved.artifacts.push(row);
        let mut entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let mut module = rv_lock::LockModule::new("pom.xml", Gav::new("g", "app", "1"), "jar");
        (module.packages).push(rv_lock::LockModulePackage::new(coordinate.clone(), None));
        entry.modules.push(module);
        let drift = |held: &rv_lock::PluginFiles| {
            super::plugin_drift(
                &entry,
                held,
                &resolved,
                &rv_lock::RepoIds::new(),
                &declared(),
                false,
            )
        };
        assert_eq!(drift(&resolved), None);
        let mut added = resolved.clone();
        (added.tables.shared_origins)
            .insert(coordinate, ["https://first.example/".to_string()].into());
        assert!(drift(&added).is_some());
    }

    /// A row the modules use under Central's default name serves a set that
    /// searches Central under Maven 3.9's super POM's name first, where both
    /// carry one id, as `mvn -o` reads the file under it; under another id
    /// the set searches another repository first, which never served it.
    #[test]
    fn a_shared_row_under_centrals_other_name_serves_a_set_under_one_id() {
        use rv_maven_types::{ArtifactCoord, Digest, Gav, Sha256};
        const REPO1: &str = "https://repo1.maven.org/maven2/";
        const SUPER: &str = "https://repo.maven.apache.org/maven2/";
        const FIRST: &str = "https://first.example/";
        let coordinate = ArtifactCoord::new("g", "a", "1", "jar", None);
        let files = |at: &str| {
            let mut row = rv_lock::LockArtifact::new(coordinate.clone(), at);
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(b"jar"))];
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut set = rv_lock::PluginSet::new("sha256:key", rv_lock::PluginRole::Plugin);
            set.artifacts.push(coordinate.clone());
            set.repo_urls = vec![SUPER.into(), FIRST.into()];
            files.tables.sets.push(set);
            let ids = |id: &str| std::collections::BTreeSet::from([id.to_string()]);
            files.tables.repo_ids = [
                (SUPER.to_string(), ids("central")),
                (FIRST.into(), ids("first")),
            ]
            .into_iter()
            .collect();
            files.artifacts.push(row);
            files
        };
        let mut entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let mut module = rv_lock::LockModule::new("pom.xml", Gav::new("g", "app", "1"), "jar");
        (module.packages).push(rv_lock::LockModulePackage::new(coordinate.clone(), None));
        entry.modules.push(module);
        let repo =
            |id: &str, url: &str| rv_repo::Repository::new(Some(id.to_string()), url, true, false);
        let repos = super::PluginRepositories::of(
            rv_lock::LockOrigins::for_root(std::path::Path::new("/project")),
            vec![
                repo("central", REPO1),
                repo("central", SUPER),
                repo("first", FIRST),
            ],
            None,
        );
        let drift = |id: &str| {
            let row_ids = [(REPO1.to_string(), [id.to_string()].into())]
                .into_iter()
                .collect();
            super::plugin_drift(
                &entry,
                &files(REPO1),
                &files(FIRST),
                &row_ids,
                &repos,
                false,
            )
        };
        assert_eq!(drift("central"), None);
        assert!(drift("other").is_some());
    }

    /// A parent the modules and the plugins read, recorded where the
    /// resolution's plugins did not read it, holds while each set that reads
    /// it searches the recorded repository first; it fails once a set that
    /// reads it does not search there.
    #[test]
    fn a_shared_parent_keeps_a_repository_each_set_that_reads_it_searches() {
        use rv_maven_types::{Gav, Sha256};
        const KEY: &str = "g:p:1";
        let [first, r] = ["https://first.example/", "https://r.example/"];
        let mut entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let mut module = rv_lock::LockModule::new("pom.xml", Gav::new("g", "app", "1"), "jar");
        module.support_poms.push(KEY.to_string());
        entry.modules.push(module);
        let files = |at: &str, second: &[&str]| {
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            for (key, repos) in [("sha256:a", &[first, r][..]), ("sha256:b", second)] {
                let mut set = rv_lock::PluginSet::new(key, rv_lock::PluginRole::Plugin);
                set.poms.push(KEY.to_string());
                set.repo_urls = repos.iter().map(ToString::to_string).collect();
                files.tables.sets.push(set);
            }
            (files.poms).insert(
                KEY.to_string(),
                rv_lock::SupportPom::new(at, Sha256::from_bytes(b"parent")),
            );
            files
        };
        let drift = |held, resolved| {
            super::plugin_drift(
                &entry,
                &held,
                &resolved,
                &rv_lock::RepoIds::new(),
                &declared(),
                true,
            )
        };
        assert_eq!(drift(files(r, &[r]), files(first, &[r])), None);
        assert!(drift(files(r, &[first]), files(first, &[first])).is_some());
    }

    /// Repositories at `urls`, `a`, `b` and so on, each under its own id,
    /// for the plugin tests of recorded origins.
    fn known(urls: &[&str]) -> super::PluginRepositories<'static> {
        super::PluginRepositories::of(
            rv_lock::LockOrigins::for_root(std::path::Path::new("/project")),
            (urls.iter())
                .map(|url| rv_repo::Repository::new(Some(url.to_string()), *url, true, false))
                .collect(),
            None,
        )
    }

    /// The export labels the POM of a row the modules use with the row's
    /// POM origins and the origins the sets add: a set that reads the POM
    /// must search one of them, so an origin edited out of
    /// `shared_origins` fails though the file comes from the row's own.
    #[test]
    fn a_shared_row_keeps_a_pom_label_for_each_set_that_reads_it() {
        use rv_maven_types::{ArtifactCoord, Digest, Gav, Sha256};
        let [a, b, c] = [
            "https://a.example/",
            "https://b.example/",
            "https://c.example/",
        ];
        let coordinate = ArtifactCoord::new("g", "x", "1", "jar", None);
        let files = |pom_at: &[&str], shared: &[&str], second: bool| {
            let mut row = rv_lock::LockArtifact::new(coordinate.clone(), a);
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(b"jar"))];
            row.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            row.pom_repo_urls = pom_at.iter().map(ToString::to_string).collect();
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut set = rv_lock::PluginSet::new("sha256:key", rv_lock::PluginRole::Plugin);
            set.artifacts.push(coordinate.clone());
            set.repo_urls = vec![b.into(), a.into()];
            files.tables.sets.push(set);
            if second {
                let mut set = rv_lock::PluginSet::new("sha256:other", rv_lock::PluginRole::Plugin);
                set.artifacts.push(coordinate.clone());
                set.repo_urls = vec![a.into(), c.into()];
                files.tables.sets.push(set);
            }
            if !shared.is_empty() {
                let shared = shared.iter().map(ToString::to_string).collect();
                files
                    .tables
                    .shared_origins
                    .insert(coordinate.clone(), shared);
            }
            files.artifacts.push(row);
            files
        };
        let mut entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let mut module = rv_lock::LockModule::new("pom.xml", Gav::new("g", "app", "1"), "jar");
        (module.packages).push(rv_lock::LockModulePackage::new(coordinate.clone(), None));
        entry.modules.push(module);
        let repos = known(&[a, b, c]);
        let drift = |held: &rv_lock::PluginFiles, second: bool| {
            let read: &[&str] = if second { &[b, c] } else { &[b] };
            let resolved = files(read, &[], second);
            let ids = rv_lock::RepoIds::new();
            super::plugin_drift(&entry, held, &resolved, &ids, &repos, false)
        };
        assert_eq!(drift(&files(&[c], &[b], false), false), None);
        assert!(drift(&files(&[c], &[], false), false).is_some());
        // Another set that reads the POM where the lock labels it does not
        // make up for the first.
        assert_eq!(drift(&files(&[c], &[b], true), true), None);
        assert!(drift(&files(&[c], &[], true), true).is_some());
        // Nor does an origin the export leaves the POM off, though a
        // recorded build may have read the file there without it.
        let recorded = |mut files: rv_lock::PluginFiles| {
            let set = rv_lock::PluginSet::new("sha256:build", rv_lock::PluginRole::Record);
            files.tables.sets.push(set);
            files
        };
        let mut without = recorded(files(&[c], &[b], false));
        (without.tables.shared_without_pom).insert(coordinate.clone(), [b.to_string()].into());
        let resolved = files(&[b], &[], false);
        let ids = rv_lock::RepoIds::new();
        assert_eq!(
            super::plugin_drift(&entry, &without, &resolved, &ids, &repos, false),
            Some("the plugin file g:x:1:jar differs from a resolution of the same inputs".into())
        );
        let held = recorded(files(&[c], &[b], false));
        assert_eq!(
            super::plugin_drift(&entry, &held, &resolved, &ids, &repos, false),
            None
        );
        // Where the sets read the file without the POM, an origin added
        // beside the row's would give it to them.
        let mut pomless = files(&[c], &[], false);
        pomless.artifacts[0].pom_sha256 = None;
        pomless.artifacts[0].pom_repo_urls.clear();
        let ids = rv_lock::RepoIds::new();
        let check = |held: &rv_lock::PluginFiles| {
            super::plugin_drift(&entry, held, &pomless, &ids, &repos, false)
        };
        assert_eq!(check(&files(&[c], &[], false)), None);
        assert!(check(&files(&[c], &[b], false)).is_some());
    }

    /// A support POM beside a row that pins the same POM moves to the
    /// row's own POM origin, which the export labels the path with anyway;
    /// moved elsewhere it would give the POM to a set that reads a file of
    /// its version there, which the row's pin does not show it read.
    #[test]
    fn a_support_pom_beside_a_pinned_row_keeps_the_sets_of_its_files() {
        use rv_maven_types::{ArtifactCoord, Digest, Sha256};
        const KEY: &str = "g:a:1";
        let [a, b] = ["https://a.example/", "https://b.example/"];
        let coordinate = ArtifactCoord::new("g", "a", "1", "jar", None);
        let files = |pom_at: &str, file_set: &[&str]| {
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut row = rv_lock::LockArtifact::new(coordinate.clone(), b);
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(b"jar"))];
            row.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            files.artifacts.push(row);
            let mut reads_file = rv_lock::PluginSet::new("sha256:a", rv_lock::PluginRole::Plugin);
            reads_file.artifacts.push(coordinate.clone());
            reads_file.repo_urls = file_set.iter().map(ToString::to_string).collect();
            let mut reads_pom = rv_lock::PluginSet::new("sha256:b", rv_lock::PluginRole::Plugin);
            reads_pom.poms.push(KEY.to_string());
            reads_pom.repo_urls = vec![a.into(), b.into()];
            files.tables.sets = vec![reads_file, reads_pom];
            (files.poms).insert(
                KEY.to_string(),
                rv_lock::SupportPom::new(pom_at, Sha256::from_bytes(b"pom")),
            );
            files
        };
        let entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let repos = known(&[a, b]);
        let drift = |held, resolved| {
            let ids = rv_lock::RepoIds::new();
            super::plugin_drift(&entry, &held, &resolved, &ids, &repos, true)
        };
        assert_eq!(drift(files(b, &[a, b]), files(a, &[a, b])), None);
        assert!(drift(files(a, &[a, b]), files(b, &[a, b])).is_some());
        // An origin the sets add to the row labels it too, unless the sets
        // read the file there without the POM.
        let shared = |without: bool| {
            let mut files = files(a, &[a, b]);
            let tables = &mut files.tables;
            (tables.shared_origins).insert(coordinate.clone(), [a.to_string()].into());
            if without {
                (tables.shared_without_pom).insert(coordinate.clone(), [a.to_string()].into());
            }
            files
        };
        assert_eq!(drift(shared(false), files(b, &[a, b])), None);
        assert!(drift(shared(true), files(b, &[a, b])).is_some());
    }

    /// A parent the modules read from a repository the plugins do not
    /// search, and the plugins from their own, passes where both read it
    /// from Central now; one the plugins' sets no longer search fails.
    #[test]
    fn a_shared_parent_holds_only_the_plugins_origins_to_their_search_order() {
        use rv_maven_types::{Gav, Sha256};
        const KEY: &str = "g:p:1";
        let [modules, plugins, central] = [
            "https://m.example/",
            "https://p.example/",
            "https://z.example/",
        ];
        let mut entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let mut module = rv_lock::LockModule::new("pom.xml", Gav::new("g", "app", "1"), "jar");
        module.support_poms.push(KEY.to_string());
        entry.modules.push(module);
        let files = |at: &str, shared: &[&str], searched: &[&str]| {
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut set = rv_lock::PluginSet::new("sha256:a", rv_lock::PluginRole::Plugin);
            set.poms.push(KEY.to_string());
            set.repo_urls = searched.iter().map(ToString::to_string).collect();
            files.tables.sets.push(set);
            (files.poms).insert(
                KEY.to_string(),
                rv_lock::SupportPom::new(at, Sha256::from_bytes(b"parent")),
            );
            if !shared.is_empty() {
                let shared = shared.iter().map(ToString::to_string).collect();
                files
                    .tables
                    .shared_pom_origins
                    .insert(KEY.to_string(), shared);
            }
            files
        };
        let repos = known(&[modules, plugins, central]);
        let drift = |searched: &[&str]| {
            let held = files(modules, &[plugins], searched);
            let resolved = files(central, &[], searched);
            let ids = rv_lock::RepoIds::new();
            super::plugin_drift(&entry, &held, &resolved, &ids, &repos, true)
        };
        assert_eq!(drift(&[plugins, central]), None);
        assert!(drift(&[central]).is_some());
    }

    /// A plugin's range listed by another repository fails, though it took
    /// the same version: the export lists the version under the recorded
    /// repository, and the tables do not say which set read which list.
    #[test]
    fn a_plugin_range_listed_by_another_repository_fails() {
        let [a, b, c] = [
            "https://a.example/",
            "https://b.example/",
            "https://c.example/",
        ];
        let files = |version: &str, origin: &str| {
            let mut files = rv_lock::PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"in"));
            let mut set = rv_lock::PluginSet::new("sha256:a", rv_lock::PluginRole::Plugin);
            set.repo_urls = vec![a.into(), b.into()];
            files.tables.sets.push(set);
            files.tables.range_versions.push(rv_lock::RangeVersion {
                group: "g".to_string(),
                artifact: "d".to_string(),
                version: version.to_string(),
                origin: origin.to_string(),
            });
            files
        };
        let entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let repos = known(&[a, b, c]);
        let drift = |version: &str, origin: &str| {
            let ids = rv_lock::RepoIds::new();
            super::plugin_drift(
                &entry,
                &files(version, origin),
                &files("1", b),
                &ids,
                &repos,
                true,
            )
        };
        assert_eq!(drift("1", b), None);
        assert!(drift("1", a).is_some());
        assert!(drift("2", b).is_some());
        assert!(drift("1", "https://undeclared.example/").is_some());
        assert!(drift("1", c).is_some());
    }

    /// A declared repository serves a version only under its own policy,
    /// though a resolution lists it among the repositories it searched, and
    /// under every declaration at its URL; one only a resolution names
    /// serves what that resolution read.
    #[test]
    fn a_declared_repository_serves_by_its_own_policy() {
        let [snapshots, remote] = ["https://s.example/", "https://remote.example/"];
        let mut resolved = rv_lock::PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"in"));
        let mut set = rv_lock::PluginSet::new("sha256:a", rv_lock::PluginRole::Plugin);
        set.repo_urls = vec![snapshots.into(), remote.into()];
        resolved.tables.sets.push(set);
        let origins = || rv_lock::LockOrigins::for_root(std::path::Path::new("/project"));
        let repos = super::PluginRepositories::of(
            origins(),
            vec![rv_repo::Repository::new(None, snapshots, false, true)],
            Some(&resolved),
        );
        assert!(!repos.serves(snapshots, "1"));
        assert!(repos.serves(snapshots, "1-SNAPSHOT"));
        assert!(repos.serves(remote, "1"));
        let both = super::PluginRepositories::of(
            origins(),
            vec![
                rv_repo::Repository::new(None, snapshots, false, true),
                rv_repo::Repository::new(None, snapshots, true, true),
            ],
            Some(&resolved),
        );
        assert!(!both.serves(snapshots, "1"));
    }

    /// A frozen check that holds a plugin at the version the lock took
    /// may not read what the sync read for a newer version it skipped: the
    /// JDK, or a host input of that version's POMs. Without the lock's
    /// choices only the JDK may be left unread, and the check may never
    /// read an input the tables do not list.
    #[test]
    fn a_held_plugin_version_may_leave_the_host_unread() {
        use rv_lock::AmbientInput::{JavaHome, JavaVersion, UserProperty};
        let files = |held: bool, inputs: &[rv_lock::AmbientInput]| {
            let mut files = rv_lock::PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"in"));
            if held {
                files
                    .tables
                    .metadata_versions
                    .push(rv_lock::MetadataVersion {
                        group: "g".to_string(),
                        artifact: "p".to_string(),
                        kind: rv_lock::MetadataVersionKind::Release,
                        version: "1".to_string(),
                    });
            }
            files.tables.host_inputs = inputs.iter().cloned().collect();
            files
        };
        let entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let drift = |held, resolved, capped| {
            super::plugin_drift(
                &entry,
                &held,
                &resolved,
                &rv_lock::RepoIds::new(),
                &declared(),
                capped,
            )
        };
        let staging = || UserProperty("apache.staging".to_string());
        for capped in [true, false] {
            assert_eq!(
                drift(files(true, &[JavaVersion]), files(true, &[]), capped),
                None
            );
            assert!(drift(files(false, &[JavaVersion]), files(false, &[]), capped).is_some());
            assert!(drift(files(true, &[]), files(true, &[JavaVersion]), capped).is_some());
            assert!(drift(files(true, &[]), files(true, &[staging()]), capped).is_some());
            assert!(drift(files(false, &[JavaHome]), files(false, &[]), capped).is_some());
            assert_eq!(
                drift(files(true, &[JavaHome]), files(true, &[JavaHome]), capped),
                None
            );
        }
        assert_eq!(
            drift(files(true, &[JavaHome, staging()]), files(true, &[]), true),
            None
        );
        assert!(drift(files(true, &[staging()]), files(true, &[]), false).is_some());
        assert!(drift(files(true, &[JavaHome]), files(true, &[]), false).is_some());
    }

    /// An id the tables record for a plugin repository other than the
    /// resolution's is drift: the export would label the files with it.
    #[test]
    fn a_plugin_repository_id_counts() {
        use rv_maven_types::Sha256;
        let files = |id: &str| {
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            (files.tables.repo_ids).insert("https://r.example/".to_string(), [id.into()].into());
            files
        };
        let entry = rv_lock::LockPlatform::new("linux-x86_64".parse().unwrap(), "");
        let drift = |held, resolved| {
            super::plugin_drift(
                &entry,
                &held,
                &resolved,
                &rv_lock::RepoIds::new(),
                &declared(),
                true,
            )
        };
        assert_eq!(drift(files("vendor"), files("vendor")), None);
        assert!(drift(files("central"), files("vendor")).is_some());
        let mut added = files("vendor");
        (added.tables.repo_ids).insert("https://other.example/".to_string(), ["x".into()].into());
        assert!(drift(added, files("vendor")).is_some());
    }
}
