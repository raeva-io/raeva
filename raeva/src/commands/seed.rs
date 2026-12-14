//! `raeva seed`: carry the store's copies of the locked files between CI
//! jobs, checked against raeva.lock's pins when they come back.

use rv_store::ServedRoute;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use clap::{Args, Subcommand};
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt;

use rv_config::{Config, UpdatePolicy};
use rv_lock::{LockOrigins, Lockfile, PinnedFiles, Platform};
use rv_maven_types::{ArtifactCoord, BlobId, Digest};
use rv_store::metadata_cache::{CacheError, CacheTable, Expiry, MetadataCache, now_epoch_seconds};
use rv_store::{Expect, PinCheck, PutError, Store};

use crate::commands::read_lockfile;
use crate::error::{CliError, Result};
use crate::output::{CommandOutput, Human, Report};
use crate::session::Session;

/// Bumped when the manifest, the key material or what a row's expiry
/// means changes.
const FORMAT: u32 = 4;
const MANIFEST: &str = "seed.json";
const BLOBS: &str = "blobs";
const METADATA: &str = "metadata";
/// The largest POM or version listing a download takes.
const ROW_LIMIT: u64 = rv_repo::MAX_METADATA_SIZE;
/// No lock pins so many files that its manifest comes near this.
const MANIFEST_LIMIT: u64 = 64 << 20;
/// The bytes of all the rows one restore writes into the metadata cache; a
/// large build's seed holds some tens of MiB.
const METADATA_LIMIT: u64 = 2 << 30;

#[derive(Debug, Args)]
#[command(after_long_help = format!(
    "{}{}",
    "A seed is a directory with the files raeva.lock pins, as the store holds them, \
which repository served each one, and the metadata cache rows a resolution reads. \
A CI cache keyed on `raeva seed key` carries \
it from one job to the next. The key covers the pins, the raeva version, this \
machine's platform, and the repositories and mirrors the configuration declares.

`raeva seed restore` refuses a seed saved for another key, and hashes every file \
and pinned POM against its pin as the store takes it: one that does not match \
refuses the whole seed, and the cache takes no row of it. Make the Maven repository afterwards with `raeva export-m2`.

",
    crate::commands::util::help_examples(&[
        ("seed key", "Print the key of this lock's seed"),
        ("seed save \"$RUNNER_TEMP/seed\"", "Save the seed after `raeva sync --frozen`"),
        ("seed restore \"$RUNNER_TEMP/seed\"", "Fill an empty store from a seed"),
    ])
))]
pub(crate) struct SeedArgs {
    #[command(subcommand)]
    pub command: SeedCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SeedCommand {
    /// Print the cache key of this lock's seed
    Key,
    /// Copy the locked files from the store into a new seed directory
    Save {
        /// The seed directory, missing or empty
        dir: PathBuf,
    },
    /// Fill the store from a seed, checking every file against its pin
    Restore {
        /// The seed directory `raeva seed save` wrote
        dir: PathBuf,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    key: String,
    files: Vec<SeedFile>,
    /// The metadata cache rows a resolution reads: POMs, version listings
    /// and the answers repositories gave for files they lack.
    metadata: Vec<SeedRow>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SeedRow {
    table: RowTable,
    scope: String,
    path: String,
    sha256: String,
    fetched_at: i64,
    expires_at: i64,
    checksum_checked: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RowTable {
    Pom,
    VersionList,
    Miss,
}

impl RowTable {
    const ALL: [RowTable; 3] = [RowTable::Pom, RowTable::VersionList, RowTable::Miss];

    fn table(self) -> CacheTable {
        match self {
            RowTable::Pom => CacheTable::Pom,
            RowTable::VersionList => CacheTable::VersionList,
            RowTable::Miss => CacheTable::Miss,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SeedFile {
    coordinate: String,
    sha256: String,
    /// The (repository, endpoint, id) routes the store records as having
    /// served these bytes for the coordinate, one inside the project as
    /// raeva.lock records it, so the seed restores in another checkout.
    served: Vec<(String, String, String)>,
}

pub(crate) async fn run(args: &SeedArgs, session: &Session) -> Result<Report> {
    let config = session
        .blocking("config load", Session::lock_config)
        .await?;
    let lock = read_lockfile(&config)?;
    let mut files = lock.pinned_files();
    add_plugin_origins(&lock, &mut files);
    add_extension_jars(&lock, &mut files);
    let unrouted = unrouted_pins(&lock, &files);
    let key = seed_key(&config, &lock, &files, &unrouted)?;
    match &args.command {
        SeedCommand::Key => Ok(Report::data(KeyReport { key })),
        SeedCommand::Save { dir } => save(&config, &lock, &files, &unrouted, key, dir).await,
        SeedCommand::Restore { dir } => restore(&config, &lock, &files, &unrouted, key, dir).await,
    }
}

/// A file the store keeps for a lock that no repository serves to the
/// frozen check, which reads it by its pin alone, such as a
/// `[maven_release]` jar: a seed carries its bytes without a route.
struct Unrouted {
    key: ArtifactCoord,
    pin: BlobId,
    /// Whether the frozen check reads it. The check of a release whose
    /// data raeva carries, from the jars the lock records, reads neither,
    /// and a store need not hold them.
    required: bool,
}

/// The files of [`Unrouted`] for `lock`, beside `files`. A plain
/// `-SNAPSHOT` extension jar is left out, as [`add_extension_jars`] says.
fn unrouted_pins(lock: &Lockfile, files: &PinnedFiles<'_>) -> Vec<Unrouted> {
    let snapshots: HashSet<(ArtifactCoord, BlobId)> = (lock.platforms.iter())
        .flat_map(|entry| &entry.modules)
        .flat_map(|module| &module.extensions)
        .filter(|jar| rv_maven_types::resolves_through_snapshot_metadata(jar.gav.version()))
        .map(|jar| (jar.coord(), jar.sha256.clone()))
        .collect();
    let release: HashSet<ArtifactCoord> = (lock.maven_release.iter())
        .flat_map(|record| {
            ["maven-core", "maven-model-builder"].map(|artifact| {
                let gav = rv_maven_types::Gav::new("org.apache.maven", artifact, &record.version);
                ArtifactCoord::of(gav, "jar", None)
            })
        })
        .collect();
    let carried = (lock.maven_release.as_ref()).is_some_and(|record| {
        rv_maven_model::MavenRelease::of_version(&record.version)
            .is_some_and(|release| release.fingerprint() == Some(record))
    });
    (lock.store_pins().into_iter())
        .filter(|pin| !files.contains_key(pin))
        .filter(|pin| !snapshots.contains(pin))
        .map(|(key, pin)| Unrouted {
            required: !(carried && release.contains(&key)),
            key,
            pin,
        })
        .collect()
}

/// Of the routes `served` names for each of `files`, those a restore takes:
/// one the file's origins record, or one `sync --frozen` would take the
/// stored file through. That is the frozen check's rule with the
/// repositories it fetches pinned files from: the configuration's and the
/// project POMs', and, when they leave a file without a route, those an
/// offline resolution trusts once `before_resolving` has run, remote
/// parents' and dependency POMs' included. Save and restore take the same
/// ones, so a seed that saves restores. Also returns why that resolution
/// failed, if it ran and did.
async fn admitted(
    config: &Config,
    store: &Store,
    lock: &Lockfile,
    files: &PinnedFiles<'_>,
    served: &[Vec<ServedRoute>],
    before_resolving: impl AsyncFnOnce() -> Result<()>,
) -> Result<(Vec<Vec<ServedRoute>>, Option<CliError>)> {
    use crate::commands::sync;
    let platforms: Vec<Platform> = (lock.platforms.iter())
        .map(|entry| entry.platform.clone())
        .collect();
    let config = config.for_platforms(
        (platforms.iter()).map(|platform| (platform.os(), platform.arch(), platform.jdk())),
    );
    let models = crate::commands::lock_inputs::discover_reactor_models(&config, &platforms).ok();
    let client = (sync::Mode::check(true).client(&config).await?).with_lock_pins(lock);
    let store = Arc::new(store.clone());
    let declared = models.iter().flatten();
    let declared =
        declared.flat_map(crate::commands::lock_inputs::ReactorModel::declared_repositories);
    let mut trusted = (client.policy())
        .admit(declared, rv_repo::Declaration::LocalPom)
        .admitted;
    let lock_origins = LockOrigins::for_root(&config.project_root);
    let configs = sync::platform_configs(&config, &platforms);
    let clients = sync::platform_clients(&configs, &client);
    let inputs: Vec<_> = (files.iter().zip(served))
        .map(|(((key, pin), _), served)| (key, pin, served.as_slice()))
        .collect();
    let support_poms = only_support_poms(lock);
    let plugin_routes = plugin_routes(lock, &configs, &clients, models.as_deref());
    let judge = |trusted: &[rv_repo::Repository], imports: &[(String, rv_repo::Repository)]| {
        let contexts = sync::restore_contexts(&configs, &platforms, &clients, trusted);
        let mut found = rv_repo::admitted_routes(&store, lock, &contexts, &inputs);
        // The frozen check takes the repository the lock records for a
        // support POM when an imported BOM's build read the POM through it,
        // though only BOMs declare it; no other file may come from there.
        for (at, (input, origins)) in inputs.iter().zip(files.values()).enumerate() {
            let Some(coord) = support_poms.get(input.0) else {
                continue;
            };
            let recorded = |repository: &rv_repo::Repository| {
                (configs.iter()).any(|config| {
                    let only = std::slice::from_ref(repository);
                    let selector =
                        rv_repo::LockRepositorySelector::new(config, &lock_origins, only);
                    (origins.iter()).any(|origin| {
                        (selector.select(origin, None).declared())
                            .is_some_and(|declared| declared.url == repository.url)
                    })
                })
            };
            let searched =
                (imports.iter()).filter(|(read, repository)| read == coord && recorded(repository));
            let widened: Vec<_> = (trusted.iter().cloned())
                .chain(searched.map(|(_, repository)| repository.clone()))
                .collect();
            if widened.len() > trusted.len() {
                let contexts = sync::restore_contexts(&configs, &platforms, &clients, &widened);
                let input = std::slice::from_ref(input);
                found[at] = rv_repo::admitted_routes(&store, lock, &contexts, input).remove(0);
            }
        }
        (files.keys().zip(served).zip(found))
            .map(|((file, served), found)| {
                let plugin = plugin_routes.get(file).map_or(&[][..], Vec::as_slice);
                (served.iter())
                    .filter(|route| found.contains(route) || takes(&lock_origins, plugin, route))
                    .cloned()
                    .collect()
            })
            .collect::<Vec<_>>()
    };
    let routes = judge(&trusted, &[]);
    let Some(models) = models.filter(|_| routes.iter().any(Vec::is_empty)) else {
        return Ok((routes, None));
    };
    before_resolving().await?;
    let learned = sync::resolution_trust(&config, store.clone(), &client, lock, &models).await;
    trusted.extend(learned.repositories);
    Ok((judge(&trusted, &learned.imports), learned.failed))
}

/// The `g:a:v` of each file `lock` pins only as a support POM, by the key
/// of its file: one an artifact row also pins is the row's file too.
fn only_support_poms(lock: &Lockfile) -> HashMap<ArtifactCoord, String> {
    let rows: HashSet<ArtifactCoord> = (lock.platforms.iter())
        .flat_map(|platform| &platform.artifacts)
        .flat_map(|row| [row.coord(), ArtifactCoord::of(row.pom_gav(), "pom", None)])
        .collect();
    (lock.platforms.iter())
        .flat_map(|platform| &platform.support_poms)
        .filter_map(|(coord, pin)| {
            let key = ArtifactCoord::of(pin.file_gav(coord)?, "pom", None);
            (!rows.contains(&key)).then(|| (key, coord.clone()))
        })
        .collect()
}

/// Add to each file a plugin set reads the repositories that set resolves
/// from: its offline resolution takes the file as one of them served it,
/// which need not be the repository the file's row records.
fn add_plugin_origins<'a>(lock: &'a Lockfile, files: &mut PinnedFiles<'a>) {
    let mut read: BTreeMap<(ArtifactCoord, BlobId), BTreeSet<&str>> = BTreeMap::new();
    for platform in &lock.platforms {
        let Some(tables) = &platform.plugins else {
            continue;
        };
        let reads = crate::commands::sync::ReadingSets::of(&tables.sets);
        for file in platform.pinned_files() {
            let mut sets = reads.of_file(&file).peekable();
            if sets.peek().is_none() {
                continue;
            }
            // A set records the repositories it started from; one a POM of
            // its closure declared is among those the tables name ids for.
            let urls = sets.flat_map(|set| &set.repo_urls);
            let urls = urls.chain(tables.repo_ids.keys()).map(String::as_str);
            read.entry((file.key, file.pin)).or_default().extend(urls);
        }
    }
    for (file, origins) in files.iter_mut() {
        origins.extend(read.get(file).into_iter().flatten());
    }
}

/// The origin of a file whose repository raeva.lock does not record: a
/// seed takes it as any repository served it, as the pin vouches for it.
const ANY_REPOSITORY: &str = "*";

/// Add the build extension jars the modules pin, which a resolution reads
/// offline as one of the module's plugin repositories served it. The lock
/// records no repository for one that no plugin table pins, as Maven takes
/// it from the plugin repositories of the configuration and the POMs, the
/// super POM's among them; a dependency row's repository is not one of
/// those. A plain `-SNAPSHOT` jar has no pin, as its file can be
/// redeployed.
fn add_extension_jars<'a>(lock: &'a Lockfile, files: &mut PinnedFiles<'a>) {
    for platform in &lock.platforms {
        let tabled: HashSet<&ArtifactCoord> = (platform.plugins.iter())
            .flat_map(|tables| &tables.sets)
            .flat_map(|set| &set.artifacts)
            .collect();
        let rows: HashMap<_, _> = (platform.artifacts.iter())
            .map(|row| (row.coord(), &row.coordinate))
            .collect();
        let jars = (platform.modules.iter())
            .flat_map(|module| &module.extensions)
            .filter(|jar| !rv_maven_types::resolves_through_snapshot_metadata(jar.gav.version()));
        for jar in jars {
            let key = jar.coord();
            let in_table = rows.get(&key).is_some_and(|row| tabled.contains(row));
            let origins = files.entry((key, jar.sha256.clone()));
            let origins = origins.or_default();
            if !in_table {
                origins.insert(ANY_REPOSITORY);
            }
        }
    }
}

/// The key names everything a seed's use depends on: the pins, which
/// raeva reads and exports them, for which platform, and the repositories
/// and mirrors that decide which endpoint a locked file comes from, on any
/// platform the lock records, as the frozen check evaluates them.
fn seed_key(
    config: &Config,
    lock: &Lockfile,
    files: &PinnedFiles<'_>,
    unrouted: &[Unrouted],
) -> Result<String> {
    fn of(platform: &Platform) -> (&str, &str, Option<&str>) {
        (platform.os(), platform.arch(), platform.jdk())
    }
    let each: Vec<Config> = (lock.platforms.iter())
        .map(|entry| config.for_platforms([of(&entry.platform)]))
        .collect();
    let config = config.for_platforms((lock.platforms.iter()).map(|entry| of(&entry.platform)));
    // As `sync --frozen`, which would refuse the settings this key names.
    config.settings_activation()?;
    let target = Platform::current()?.os_arch();
    let version = env!("CARGO_PKG_VERSION");
    let pins: Vec<_> = (files.iter())
        .map(|((key, pin), origins)| (key.to_string(), pin.to_string(), origins))
        .collect();
    // A URL that holds a secret is named as the seed names it, so a later
    // job's own token keeps the key, which is no digest of a token.
    let names = Mirrors::of(&config);
    let mirrors: Vec<_> = (config.mirrors().iter())
        .map(|mirror| {
            (
                &mirror.id,
                names.urls.get(&rv_repo::normalize_repo_url(&mirror.url)),
                &mirror.mirror_of,
                &mirror.mirror_of_layouts,
                mirror.blocked,
            )
        })
        .collect();
    let repositories = |repos: &[rv_config::RepoConfig]| -> Vec<rv_config::RepoConfig> {
        (repos.iter())
            .map(|repo| {
                let mut repo = repo.clone();
                if rv_config::url_holds_secret(&repo.url) {
                    repo.url.clear();
                }
                repo
            })
            .collect()
    };
    let material = serde_json::json!({
        "format": FORMAT,
        "raeva": version,
        "target": target,
        "config": lock.config_hash,
        "pins": pins,
        "unrouted": (unrouted.iter())
            .map(|file| (file.key.to_string(), file.pin.to_string()))
            .collect::<Vec<_>>(),
        // Each platform's own profiles: merged, one id would keep only the
        // last profile's repository.
        "repositories": (each.iter())
            .map(|config| {
                [
                    repositories(config.repositories()),
                    repositories(config.profile_plugin_repositories()),
                    repositories(config.plugin_repositories()),
                ]
            })
            .collect::<Vec<_>>(),
        "mirrors": mirrors,
    });
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&material)?));
    Ok(format!(
        "raeva-seed-{FORMAT}-{version}-{target}-{}",
        &digest[..32]
    ))
}

fn not_held(details: String, hint: impl Into<String>) -> CliError {
    CliError::lockfile_mismatch_with(details, hint)
}

/// Whether `key` has the shape [`seed_key`] gives one:
/// `raeva-seed-{format}-{version}-{os}-{arch}-{digest}`, where only the
/// version can hold a `-`.
fn well_formed(key: &str) -> bool {
    let Some((head, digest)) =
        (key.strip_prefix("raeva-seed-")).and_then(|rest| rest.rsplit_once('-'))
    else {
        return false;
    };
    let parts: Vec<&str> = head.split('-').collect();
    digest.len() == 32
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && parts.len() >= 4
        && parts.iter().all(|part| !part.is_empty())
        && parts[0].bytes().all(|byte| byte.is_ascii_digit())
}

fn save_again() -> String {
    format!(
        "Delete the seed and save it again with '{}' after '{}'",
        crate::output::command_line("seed save"),
        crate::output::command_line("sync --frozen")
    )
}

fn changed_seed() -> String {
    format!(
        "Delete the seed: someone changed it after it was saved. '{}' downloads the files",
        crate::output::command_line("sync --frozen")
    )
}

/// Names the first few `files`, and how many more there are.
fn listed(files: &[String]) -> String {
    let mut text = files.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if files.len() > 3 {
        text.push_str(&format!(" and {} more", files.len() - 3));
    }
    text
}

async fn save(
    config: &Config,
    lock: &Lockfile,
    files: &PinnedFiles<'_>,
    unrouted: &[Unrouted],
    key: String,
    dir: &Path,
) -> Result<Report> {
    match fs::read_dir(dir) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(CliError::Usage(format!(
                    "{} is not empty; a seed is saved into a new directory",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => {
            return Err(CliError::Usage(format!(
                "{} is not a directory; a seed is saved into a new directory",
                dir.display()
            )));
        }
        Err(err) => return Err(CliError::io_at(dir)(err)),
    }
    // A seed holds what a passing `sync --frozen` fetched, so the inputs it
    // refuses fail here as there.
    crate::commands::sync::check_frozen_inputs(config)?;
    let store = Store::open(&config.paths.store_dir)?;
    let lock_origins = LockOrigins::for_root(&config.project_root);
    let mirrors = Mirrors::of(config);
    let checks = stream::iter(files.keys())
        .map(|(key, pin)| {
            let store = &store;
            async move {
                if store
                    .check_pin_async(pin, &Digest::Sha256(pin.clone()))
                    .await?
                    != PinCheck::Match
                {
                    return Ok::<_, CliError>(None);
                }
                let served = store.served_by(key, pin).await?;
                Ok(Some((pin.clone(), served)))
            }
        })
        .buffered(config.network.fetch_concurrency())
        .collect::<Vec<_>>()
        .await;
    let checks: Vec<_> = checks.into_iter().collect::<Result<_>>()?;
    let served: Vec<_> = (checks.iter())
        .map(|check| {
            check
                .as_ref()
                .map_or_else(Vec::new, |(_, served)| served.clone())
        })
        .collect();
    let (routes, failed) = admitted(config, &store, lock, files, &served, async || Ok(())).await?;
    let relative = |origin: &str, url: &String| {
        let saved = mirrors.saved(origin, url)?;
        Some(match saved == *url {
            true => (lock_origins.declared(url))
                .filter(|declared| lock_origins.project_url(declared).is_some())
                .unwrap_or(saved),
            false => saved,
        })
    };
    let mut seeded = Vec::new();
    let (mut lacking, mut unadmitted, mut unnamed) = (Vec::new(), Vec::new(), Vec::new());
    let mut lacked = HashSet::new();
    // No check compares a POM raeva.lock marks lost, so a seed carries one
    // the store holds and leaves out one it lacks.
    let only_lost = lock.lost_pins();
    let mut lost = Vec::new();
    for ((key, pin), (check, routes)) in files.keys().zip(checks.into_iter().zip(routes)) {
        let named: Vec<_> = (routes.iter())
            .filter_map(|route| {
                let repo = &route.repo_url;
                Some((
                    relative(repo, repo)?,
                    relative(repo, &route.endpoint_url)?,
                    route.endpoint_id.clone(),
                ))
            })
            .collect();
        match check {
            None if only_lost.contains(&(key.clone(), pin.clone())) => lost.push(key),
            None => {
                lacking.push(key.to_string());
                lacked.insert(key);
            }
            Some(_) if routes.is_empty() => unadmitted.push(key.to_string()),
            Some(_) if named.is_empty() => unnamed.push(key.to_string()),
            Some((blob, _)) => seeded.push((key, blob, named)),
        }
    }
    let mut left_out = Vec::new();
    for file in unrouted {
        let held = store
            .check_pin_async(&file.pin, &Digest::Sha256(file.pin.clone()))
            .await?;
        if held == PinCheck::Match {
            seeded.push((&file.key, file.pin.clone(), Vec::new()));
        } else if file.required {
            lacking.push(file.key.to_string());
        } else {
            left_out.push(&file.key);
        }
    }
    if !lacking.is_empty() {
        // A `--frozen --platforms` check restores only its platforms, so
        // name those whose files a seed still lacks.
        let platforms: Vec<String> = (lock.platforms.iter())
            .filter(|entry| (entry.pinned_files()).any(|file| lacked.contains(&file.key)))
            .map(|entry| entry.platform.to_string())
            .collect();
        let hint = match platforms.as_slice() {
            platforms if platforms.is_empty() || platforms.len() == lock.platforms.len() => {
                format!(
                    "Run '{}' first, then '{}' again",
                    crate::output::command_line("sync --frozen"),
                    crate::output::command_line("seed save")
                )
            }
            platforms => format!(
                "A seed holds the files of every platform raeva.lock records; run '{}' without \
                 --platforms, which restores those of {} too, then '{}' again",
                crate::output::command_line("sync --frozen"),
                platforms.join(", "),
                crate::output::command_line("seed save")
            ),
        };
        return Err(not_held(
            format!(
                "the store does not hold every file raeva.lock pins: {}",
                listed(&lacking)
            ),
            &hint,
        ));
    }
    if !unadmitted.is_empty() {
        // Why the resolution that decides the trust failed says more than
        // the files it left without a route.
        if let Some(failed) = failed {
            return Err(failed);
        }
        return Err(not_held(
            format!(
                "the store holds files raeva.lock pins only from repositories 'raeva sync \
                 --frozen' does not take them from here: {}",
                listed(&unadmitted)
            ),
            "Save the seed with the configuration and options of the 'raeva sync --frozen' \
             that passed",
        ));
    }
    if !unnamed.is_empty() {
        return Err(not_held(
            format!(
                "files raeva.lock pins came only through a mirror whose URL holds a secret and \
                 whose id is missing or shared with another such mirror, which a seed cannot \
                 name: {}",
                listed(&unnamed)
            ),
            "Give that mirror an <id> of its own in settings.xml",
        ));
    }
    let blobs = dir.join(BLOBS);
    fs::create_dir_all(&blobs).map_err(CliError::io_at(&blobs))?;
    let mut copied = BTreeSet::new();
    let mut bytes = 0;
    for (_, blob, _) in &seeded {
        if copied.insert(blob.clone()) {
            let target = blobs.join(blob.as_str());
            let source = store.get_path(blob);
            let mut from = (store.open_blob(blob)?).ok_or_else(|| {
                CliError::io_at(&source)(io::Error::new(
                    io::ErrorKind::NotFound,
                    "the store holds no regular file there",
                ))
            })?;
            let mut to = fs::File::create(&target).map_err(CliError::io_at(&target))?;
            bytes += io::copy(&mut from, &mut to).map_err(CliError::io_at(&target))?;
        }
    }
    let metadata = save_metadata(config, mirrors, &dir.join(METADATA)).await?;
    let manifest = Manifest {
        format: FORMAT,
        key: key.clone(),
        metadata,
        files: (seeded.into_iter())
            .map(|(key, blob, served)| SeedFile {
                coordinate: key.to_string(),
                sha256: blob.to_string(),
                served,
            })
            .collect(),
    };
    // Written last: a directory without it is not a seed.
    crate::commands::write_atomic(&dir.join(MANIFEST), &serde_json::to_vec(&manifest)?)?;
    crate::restore::keep([]);
    crate::commands::util::record_use(config, &store, lock, []).await?;
    Ok(Report::data(SeedReport {
        action: "Saved",
        key,
        files: manifest.files.len(),
        blobs: copied.len(),
        bytes,
        metadata: manifest.metadata.len(),
        dir: dir.display().to_string(),
        left_out: left_out.into_iter().cloned().collect(),
        lost: lost.into_iter().cloned().collect(),
    }))
}

/// Copy the metadata cache's rows into `dir`, one file per distinct content,
/// and list them. A row whose scope could carry a credential, or names an
/// endpoint `mirrors` does not, stays behind.
async fn save_metadata(config: &Config, mirrors: Mirrors, dir: &Path) -> Result<Vec<SeedRow>> {
    let path = config.paths.metadata_db_path();
    let cache = MetadataCache::new(&path).map_err(rv_repo::RepoError::from)?;
    let dir = dir.to_path_buf();
    let task = tokio::task::spawn_blocking(move || -> Result<Vec<SeedRow>> {
        fs::create_dir_all(&dir).map_err(CliError::io_at(&dir))?;
        let mut rows = Vec::new();
        let mut written = BTreeSet::new();
        for table in RowTable::ALL {
            let entries = cache
                .rows(table.table())
                .map_err(rv_repo::RepoError::from)?;
            for (scope, path, entry) in entries {
                let origin = rv_repo::cache_scope_repository(&scope);
                // A row whose repository is no http, https or file URL may
                // hold a secret in that text, so it is not seeded.
                if rv_config::stored_repository(origin) != origin {
                    continue;
                }
                let scope = rv_repo::map_scope_urls(&scope, |url| mirrors.saved(origin, url));
                let Some(scope) = scope.filter(|scope| rv_repo::shareable_cache_scope(scope))
                else {
                    continue;
                };
                if !valid_row_path(&path) {
                    continue;
                }
                let sha256 = entry.sha256.to_string();
                if written.insert(sha256.clone()) {
                    let target = dir.join(&sha256);
                    fs::write(&target, &entry.content).map_err(CliError::io_at(&target))?;
                }
                rows.push(SeedRow {
                    table,
                    scope,
                    path,
                    sha256,
                    fetched_at: entry.fetched_at,
                    expires_at: entry.expires_at,
                    checksum_checked: entry.checksum_checked,
                });
            }
        }
        Ok(rows)
    });
    task.await
        .map_err(|err| CliError::task_failed("seed metadata", err))?
}

/// Whether `path` is a relative repository path that names no directory
/// outside the repository.
fn valid_row_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn read_manifest(dir: &Path) -> Result<Option<Manifest>> {
    let path = dir.join(MANIFEST);
    let file = match rv_store::open_unfollowed_regular(&path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => return Ok(None),
        Err(err) => return Err(CliError::io_at(&path)(err)),
    };
    if (file.metadata().map_err(CliError::io_at(&path))?).len() > MANIFEST_LIMIT {
        return Ok(None);
    }
    let mut text = Vec::new();
    (file.take(MANIFEST_LIMIT))
        .read_to_end(&mut text)
        .map_err(CliError::io_at(&path))?;
    // A manifest this raeva cannot read is a seed of another format.
    Ok(serde_json::from_slice(&text).ok())
}

/// The (repository, endpoint) routes among `served` whose repository is one
/// the lock records for the file, `origins`: only those vouch for it, as a
/// sync that downloaded it would have recorded.
/// What a seed names a mirror whose URL holds a secret by, before its id.
const MIRROR: &str = "mirror:";

/// `id` with each byte other than a letter, digit, `.`, `_` or `-` written
/// as `%XX`, so a name holds no `/` or `%` of the id and each id has one.
fn mirror_name(id: &str) -> String {
    let mut name = String::with_capacity(id.len());
    for byte in id.bytes() {
        match byte.is_ascii_alphanumeric() || b"._-".contains(&byte) {
            true => name.push(char::from(byte)),
            false => name.push_str(&format!("%{byte:02X}")),
        }
    }
    name
}

/// The mirrors of the configuration, by the URL their requests go to. A seed
/// names a mirror whose URL holds a secret by its id, which the
/// configuration that restores the seed resolves, and leaves out an
/// endpoint that is neither its repository's own URL nor a configured
/// mirror's, such as one an earlier token spelled.
#[derive(Clone, Default)]
struct Mirrors {
    /// Each mirror's URL and what a seed names it: the URL itself, its
    /// [`MIRROR`] reference, or `None` for one with a secret and no id of
    /// its own.
    urls: HashMap<String, Option<String>>,
}

impl Mirrors {
    fn of(config: &Config) -> Self {
        let secret = |mirror: &rv_config::MirrorConfig| rv_config::url_holds_secret(&mirror.url);
        let mut ids: HashMap<&str, usize> = HashMap::new();
        for mirror in config.mirrors().iter().filter(|mirror| secret(mirror)) {
            *ids.entry(mirror.id.as_deref().unwrap_or_default())
                .or_default() += 1;
        }
        let named = |id: &str| !id.is_empty() && ids.get(id) == Some(&1);
        let mut urls: HashMap<String, Option<String>> = HashMap::new();
        for mirror in config.mirrors() {
            let url = rv_repo::normalize_repo_url(&mirror.url);
            let name = match secret(mirror) {
                false => Some(url.clone()),
                true => (mirror.id.as_deref())
                    .filter(|id| named(id))
                    .map(|id| format!("{MIRROR}{}/", mirror_name(id))),
            };
            // The first mirror of a URL with a name keeps it.
            let known = urls.entry(url).or_default();
            if known.is_none() {
                *known = name;
            }
        }
        Self { urls }
    }

    /// What a seed names `url`, which a request for the repository at
    /// `origin` went to; `None` to leave it out.
    fn saved(&self, origin: &str, url: &str) -> Option<String> {
        // As the mirrors are keyed, so `file:/x` is the mirror `file:///x`.
        let normalized = rv_repo::normalize_repo_url(url);
        match self.urls.get(&normalized) {
            Some(name) => name.clone(),
            None => (url == origin || !normalized.contains("://")).then(|| url.to_string()),
        }
    }

    /// The URL a seed's `name` stands for here; `None` for a mirror this
    /// configuration does not name so.
    fn restored(&self, name: &str) -> Option<String> {
        if !name.starts_with(MIRROR) {
            return Some(name.to_string());
        }
        (self.urls.iter())
            .find(|(_, saved)| saved.as_deref() == Some(name))
            .map(|(url, _)| url.clone())
    }
}

/// For each plugin file and build extension jar of `lock`, the routes
/// `sync --frozen` takes a stored copy through: those of the plugin
/// repositories it asks for the file, each platform with its own
/// configuration and client. An extension jar the plugin tables do not
/// hold is asked of every plugin repository the platform declares.
fn plugin_routes(
    lock: &Lockfile,
    configs: &[Config],
    clients: &[rv_repo::RepoClient],
    models: Option<&[crate::commands::lock_inputs::ReactorModel]>,
) -> HashMap<(ArtifactCoord, BlobId), Vec<ServedRoute>> {
    let mut routes: HashMap<_, Vec<ServedRoute>> = HashMap::new();
    for ((entry, config), client) in lock.platforms.iter().zip(configs).zip(clients) {
        let policy = client.policy();
        let repositories = crate::commands::sync::PluginRepositories::new(
            config,
            policy,
            models.unwrap_or_default(),
            &entry.platform,
            None,
        );
        let route = |repo: &rv_repo::Repository| ServedRoute {
            repo_url: rv_config::stored_repository(&repo.url).to_string(),
            ..client.served_route(repo)
        };
        if let Some(tables) = &entry.plugins {
            // A repository declared only by a plugin POM serves under the
            // ids recorded for this platform. Admit that list once.
            let recorded = (tables.repo_ids.iter())
                .filter(|(url, _)| !rv_lock::is_project_relative_origin(url))
                .flat_map(|(url, ids)| {
                    ids.iter()
                        .map(move |id| rv_repo::Repository::new(Some(id.clone()), url, true, false))
                });
            let extra = policy.admit(recorded, rv_repo::Declaration::RemoteParent);
            let extra: BTreeSet<_> = extra.admitted.iter().map(route).collect();
            let reads = crate::commands::sync::ReadingSets::of(&tables.sets);
            for file in entry.pinned_files() {
                if reads.of_file(&file).next().is_none() {
                    continue;
                }
                let candidates = repositories.candidates(policy, &tables.repo_ids, &reads, &file);
                let known = routes.entry((file.key, file.pin)).or_default();
                known.extend(candidates.unwrap_or_default().iter().map(route));
                known.extend(extra.iter().cloned());
            }
        }
        // Each module can inherit the same extension and repositories.
        // Only distinct jar/route pairs matter to the membership check.
        let jars: BTreeSet<_> = entry
            .modules
            .iter()
            .flat_map(|module| &module.extensions)
            .collect();
        if !jars.is_empty() {
            let shared: BTreeSet<_> = repositories.known().iter().map(route).collect();
            for jar in jars {
                routes
                    .entry((jar.coord(), jar.sha256.clone()))
                    .or_default()
                    .extend(shared.iter().cloned());
            }
        }
    }
    routes
}

/// Whether `route` is one of `routes`, as the frozen check compares them.
fn takes(origins: &LockOrigins, routes: &[ServedRoute], route: &ServedRoute) -> bool {
    (routes.iter()).any(|known| rv_repo::same_route(origins, route, known))
}

/// The manifest entry for the file `key` pinned at `pin`. One coordinate
/// may name files of other bytes, such as a dependency's `maven-core`
/// beside the release jar the lock records, so the entry with those bytes
/// is taken. Else a `required` file takes another entry of its coordinate,
/// which its pin then refuses; an optional file the seed lacks has none.
fn seed_entry<'a>(
    entries: &BTreeMap<&str, Vec<&'a SeedFile>>,
    key: &ArtifactCoord,
    pin: &BlobId,
    required: bool,
) -> Option<&'a SeedFile> {
    let found = entries.get(key.to_string().as_str())?;
    let exact = (found.iter()).find(|file| file.sha256.eq_ignore_ascii_case(pin.as_str()));
    exact.or(found.first().filter(|_| required)).copied()
}

/// Why a seed file is not restored.
enum Refused {
    Missing,
    Mismatch,
    /// Larger than [`rv_config::NetworkConfig::max_artifact_size`].
    TooLarge,
}

async fn restore(
    config: &Config,
    lock: &Lockfile,
    files: &PinnedFiles<'_>,
    unrouted: &[Unrouted],
    key: String,
    dir: &Path,
) -> Result<Report> {
    crate::commands::sync::check_frozen_inputs(config)?;
    let manifest = read_manifest(dir)?;
    let Some(manifest) = manifest.filter(|manifest| manifest.format == FORMAT) else {
        return Err(not_held(
            format!(
                "{} holds no seed this raeva reads ({MANIFEST} is missing or of another format)",
                dir.display()
            ),
            format!(
                "Save a seed with '{}' after '{}'",
                crate::output::command_line("seed save"),
                crate::output::command_line("sync --frozen")
            ),
        ));
    };
    if !well_formed(&manifest.key) {
        return Err(not_held(
            format!(
                "the seed in {} has a key that is not a valid seed key: {}",
                dir.display(),
                rv_maven_types::bounded(&manifest.key)
            ),
            save_again(),
        ));
    }
    // The key starts `raeva-seed-{FORMAT}-{version}-{target}-`; only its
    // last part is a digest.
    let saved_here = key.rsplit_once('-').map(|(head, _)| format!("{head}-"));
    if manifest.key.starts_with(&format!("raeva-seed-{FORMAT}-"))
        && saved_here.is_some_and(|head| !manifest.key.starts_with(&head))
    {
        return Err(not_held(
            format!(
                "the seed in {} was saved by another raeva release or on another platform: its \
                 key is {}, and this one's is {key}",
                dir.display(),
                rv_maven_types::bounded(&manifest.key)
            ),
            format!(
                "Save a seed with this raeva: '{}' after '{}'",
                crate::output::command_line("seed save"),
                crate::output::command_line("sync --frozen")
            ),
        ));
    }
    if manifest.key != key {
        return Err(not_held(
            format!(
                "the seed in {} is for another lock or configuration: its key is {}, and this \
                 lock's is {key}",
                dir.display(),
                rv_maven_types::bounded(&manifest.key)
            ),
            format!(
                "Restore the seed saved under this lock's key, or save one with '{}' after '{}'",
                crate::output::command_line("seed save"),
                crate::output::command_line("sync --frozen")
            ),
        ));
    }
    let mut entries: BTreeMap<&str, Vec<&SeedFile>> = BTreeMap::new();
    for file in &manifest.files {
        entries
            .entry(file.coordinate.as_str())
            .or_default()
            .push(file);
    }
    let entry = |key: &ArtifactCoord, pin: &BlobId, required: bool| {
        seed_entry(&entries, key, pin, required)
    };
    let blobs = dir.join(BLOBS);
    // A blob path is opened without following its last component only, so
    // the directory above it must be the seed's own.
    if !fs::symlink_metadata(&blobs).is_ok_and(|meta| meta.is_dir()) {
        return Err(not_held(
            format!("the seed in {} has no {BLOBS} directory", dir.display()),
            save_again(),
        ));
    }
    let only_lost = lock.lost_pins();
    let (files, lost): (PinnedFiles<'_>, PinnedFiles<'_>) = (files.iter())
        .map(|(file, origins)| (file.clone(), origins.clone()))
        .partition(|(file, _)| {
            !only_lost.contains(file) || entry(&file.0, &file.1, false).is_some()
        });
    let files = &files;
    let store = Store::open(&config.paths.store_dir)?;
    let lock_origins = LockOrigins::for_root(&config.project_root);
    let mirrors = Mirrors::of(config);
    let outcomes = stream::iter(files.keys())
        .map(|(key, pin)| {
            let (store, blobs, lock_origins) = (&store, &blobs, &lock_origins);
            let mirrors = &mirrors;
            let entry = entry(key, pin, true);
            async move {
                let Some(entry) = entry else {
                    return Ok::<_, CliError>(Err(Refused::Missing));
                };
                // A project-relative origin this checkout cannot place
                // names no URL, not even an unrecorded one.
                let absolute = |url: &String| match rv_lock::is_project_relative_origin(url) {
                    true => lock_origins.project_url(url),
                    false => mirrors.restored(url),
                };
                let served: Vec<_> = (entry.served.iter())
                    .filter_map(|(repo, endpoint, id)| {
                        Some(ServedRoute {
                            repo_url: absolute(repo)?,
                            endpoint_url: absolute(endpoint)?,
                            endpoint_id: id.clone(),
                        })
                    })
                    .collect();
                let limit = config.network.max_artifact_size;
                let restored = restore_file(store, blobs, pin, entry, limit).await?;
                Ok(restored.map(|(blob, size)| (blob, size, served)))
            }
        })
        .buffered(config.network.fetch_concurrency())
        .collect::<Vec<_>>()
        .await;
    let (mut missing, mut mismatched, mut too_large) = (Vec::new(), Vec::new(), Vec::new());
    let mut restored = Vec::new();
    for ((key, _), outcome) in files.keys().zip(outcomes) {
        match outcome? {
            Ok((blob, size, served)) => restored.push((key, blob, size, served)),
            Err(Refused::Missing) => missing.push(key.to_string()),
            Err(Refused::Mismatch) => mismatched.push(key.to_string()),
            Err(Refused::TooLarge) => too_large.push(key.to_string()),
        }
    }
    let mut bare = Vec::new();
    let mut left_out = Vec::new();
    for file in unrouted {
        let outcome = match entry(&file.key, &file.pin, file.required) {
            Some(entry) => {
                let limit = config.network.max_artifact_size;
                restore_file(&store, &blobs, &file.pin, entry, limit).await?
            }
            None if file.required => Err(Refused::Missing),
            None => {
                left_out.push(&file.key);
                continue;
            }
        };
        match outcome {
            Ok((blob, size)) => bare.push((&file.key, blob, size)),
            Err(Refused::Missing) => missing.push(file.key.to_string()),
            Err(Refused::Mismatch) => mismatched.push(file.key.to_string()),
            Err(Refused::TooLarge) => too_large.push(file.key.to_string()),
        }
    }
    let artifact_rows = restored
        .iter()
        .map(|(key, blob, ..)| ((*key).clone(), blob.clone()))
        .chain(
            bare.iter()
                .map(|(key, blob, _)| ((*key).clone(), blob.clone())),
        )
        .collect();
    // Index every content match before reporting a later mismatch, as the
    // old per-file restore did; provenance is still recorded only below once
    // admission accepts every route.
    store.add_artifacts(artifact_rows).await?;
    if !too_large.is_empty() {
        return Err(not_held(
            format!(
                "the seed in {} holds files over the size limit of {} bytes for {}",
                dir.display(),
                config.network.max_artifact_size,
                listed(&too_large)
            ),
            format!(
                "Raise the limit with {} if the files are that large, else delete the seed: \
                 '{}' downloads the files",
                rv_config::MAX_ARTIFACT_SIZE_ENV,
                crate::output::command_line("sync --frozen")
            ),
        ));
    }
    if !mismatched.is_empty() {
        return Err(not_held(
            format!(
                "the seed in {} holds other bytes than raeva.lock pins for {}",
                dir.display(),
                listed(&mismatched)
            ),
            changed_seed(),
        ));
    }
    let lacks = |missing: &[String]| {
        not_held(
            format!(
                "the seed in {} lacks files raeva.lock pins, or the repository the lock records \
                 as serving them: {}",
                dir.display(),
                listed(missing)
            ),
            save_again(),
        )
    };
    if !missing.is_empty() {
        return Err(lacks(&missing));
    }
    let metadata = check_metadata(lock, lock_origins, mirrors, dir, manifest.metadata).await?;
    let rows = metadata.len();
    // An offline resolution reads the rows: they go in first when it runs.
    let mut metadata = Some(metadata);
    let served: Vec<_> = restored
        .iter()
        .map(|(_, _, _, served)| served.clone())
        .collect();
    let write_rows = async || write_metadata(config, metadata.take().unwrap_or_default()).await;
    let (routes, _) = admitted(config, &store, lock, files, &served, write_rows).await?;
    let missing: Vec<_> = (restored.iter().zip(&routes))
        .filter(|(_, routes)| routes.is_empty())
        .map(|((key, ..), _)| key.to_string())
        .collect();
    if !missing.is_empty() {
        return Err(lacks(&missing));
    }
    // The evidence is recorded only once every file matched its pin, so a
    // refused seed leaves blobs no restore takes without a download.
    let (mut served, mut origins) = (Vec::new(), Vec::new());
    for ((key, blob, ..), routes) in restored.iter().zip(&routes) {
        for route in routes {
            served.push(((*key).clone(), blob.clone(), route.clone()));
            // As a restore from the lock records them: the pin, not the
            // route, vouches for the bytes, so a resolving sync takes them
            // only while raeva.lock pins them.
            let origin = rv_store::Origin {
                repo_url: route.repo_url.clone(),
                endpoint_url: route.endpoint_url.clone(),
                endpoint_id: route.endpoint_id.clone(),
                checksum_verified: false,
                served: false,
            };
            origins.push(((*key).clone(), blob.clone(), origin));
        }
    }
    store.record_served(served).await?;
    let unrecorded = store.unrecorded_origins(origins).await?;
    (store.record_origins(unrecorded.into_iter().flatten().collect())).await?;
    if let Some(metadata) = metadata {
        write_metadata(config, metadata).await?;
    }
    let sizes: BTreeMap<_, _> = (restored.iter())
        .map(|(_, blob, size, _)| (blob, *size))
        .chain(bare.iter().map(|(_, blob, size)| (blob, *size)))
        .collect();
    let (blobs, bytes) = (sizes.len(), sizes.values().sum());
    crate::commands::util::record_use(config, &store, lock, []).await?;
    Ok(Report::data(SeedReport {
        action: "Restored",
        key,
        files: restored.len() + bare.len(),
        blobs,
        bytes,
        metadata: rows,
        dir: dir.display().to_string(),
        left_out: left_out.into_iter().cloned().collect(),
        lost: lost.into_keys().map(|(key, _)| key).collect(),
    }))
}

/// A metadata row read back from a seed, ready for the cache.
struct CheckedRow {
    table: CacheTable,
    scope: String,
    path: String,
    /// Shared by the rows of one digest, which a seed may repeat.
    content: Arc<[u8]>,
    fetched_at: i64,
    expires_at: i64,
    checksum_checked: bool,
}

/// Read every metadata row of the seed in `dir` and check it: a scope
/// without a credential, a repository path, bytes that hash to the row's
/// digest, and, for a POM raeva.lock pins, the pinned bytes. One row that
/// fails refuses the seed. A home that other projects share can cache
/// other bytes under a pinned path from a repository the lock does not
/// record for it; such a row is not the pinned POM and stays behind.
///
/// A row raeva.lock does not pin, such as a version listing or the POM of a
/// version the resolution rejected, is taken as the default-branch run that
/// saved the seed cached it. It only steers the resolution `sync --frozen`
/// runs again, whose result must still equal raeva.lock, every file of it
/// matching its pin, with the lock's versions as the caps on each range.
async fn check_metadata(
    lock: &Lockfile,
    lock_origins: LockOrigins,
    mirrors: Mirrors,
    dir: &Path,
    rows: Vec<SeedRow>,
) -> Result<Vec<CheckedRow>> {
    let mut pins = lock.pinned_paths();
    // The plugin pass reads its POMs from the repositories of the plugin
    // tables, which a row of the dependencies need not record.
    for files in lock
        .platforms
        .iter()
        .filter_map(|platform| platform.plugin_files())
    {
        let tables = &files.tables;
        let sets = tables.sets.iter().flat_map(|set| &set.repo_urls);
        let urls: BTreeSet<_> = sets.chain(tables.repo_ids.keys()).collect();
        for file in files.pinned_files() {
            if let Some((_, origins)) = pins.get_mut(&file.path()) {
                origins.extend(urls.iter().map(|url| url.to_string()));
            }
        }
    }
    let dir = dir.join(METADATA);
    let seed = dir.parent().map(Path::to_path_buf).unwrap_or_default();
    let task = tokio::task::spawn_blocking(move || -> Result<Vec<CheckedRow>> {
        let refused = |what: &str, path: &str| {
            not_held(
                format!(
                    "the seed in {} holds {what} for {}",
                    seed.display(),
                    rv_maven_types::bounded(path)
                ),
                changed_seed(),
            )
        };
        if !rows.is_empty() && !fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            return Err(refused("no metadata directory", METADATA));
        }
        let mut contents: HashMap<String, Arc<[u8]>> = HashMap::new();
        let mut checked = Vec::with_capacity(rows.len());
        let mut written: u64 = 0;
        for row in rows {
            if !rv_repo::shareable_cache_scope(&row.scope) || !valid_row_path(&row.path) {
                return Err(refused("a metadata row it cannot use", &row.path));
            }
            let Ok(sha256) = rv_maven_types::Sha256::from_str(&row.sha256) else {
                return Err(refused("a metadata row it cannot use", &row.path));
            };
            let content = match contents.get(sha256.as_str()) {
                Some(content) => Arc::clone(content),
                None => {
                    let path = dir.join(sha256.as_str());
                    let file = rv_store::open_unfollowed_regular(&path)
                        .map_err(CliError::io_at(&path))?
                        .ok_or_else(|| refused("no copy of the metadata", &row.path))?;
                    let mut content = Vec::new();
                    (file.take(ROW_LIMIT + 1))
                        .read_to_end(&mut content)
                        .map_err(CliError::io_at(&path))?;
                    if content.len() as u64 > ROW_LIMIT
                        || rv_maven_types::Sha256::from_bytes(&content) != sha256
                    {
                        return Err(refused("other metadata than it lists", &row.path));
                    }
                    let content: Arc<[u8]> = content.into();
                    contents.insert(sha256.as_str().to_string(), Arc::clone(&content));
                    content
                }
            };
            if let (RowTable::Pom, Some((pin, origins))) = (row.table, pins.get(&row.path))
                && rv_maven_types::Sha256::from_bytes(&content) != *pin
            {
                let repo = rv_repo::cache_scope_repository(&row.scope);
                if origins.is_empty()
                    || (origins.iter()).any(|origin| lock_origins.matches(origin, repo))
                {
                    return Err(refused("other bytes than raeva.lock pins", &row.path));
                }
                continue;
            }
            // A row of a mirror this configuration does not name stays behind.
            let Some(scope) = rv_repo::map_scope_urls(&row.scope, |url| mirrors.restored(url))
            else {
                continue;
            };
            written += content.len() as u64;
            if written > METADATA_LIMIT {
                return Err(refused("over 2 GiB of metadata rows", "metadata.db"));
            }
            checked.push(CheckedRow {
                table: row.table.table(),
                scope,
                path: row.path,
                content,
                fetched_at: row.fetched_at,
                expires_at: row.expires_at,
                checksum_checked: row.checksum_checked,
            });
        }
        Ok(checked)
    });
    task.await
        .map_err(|err| CliError::task_failed("seed metadata", err))?
}

/// Write `rows` into the metadata cache, keeping a row the cache already
/// holds. Each row expires when it did in the cache it was saved from, or
/// once the update policy its scope records runs out from now if that is
/// sooner, as a clock that ran ahead leaves it. A `daily` row keeps when it
/// was fetched, so it is due by this run's zone as it would be in the cache
/// it was saved from.
async fn write_metadata(config: &Config, rows: Vec<CheckedRow>) -> Result<()> {
    let path = config.paths.metadata_db_path();
    let cache = MetadataCache::new(&path).map_err(rv_repo::RepoError::from)?;
    let task = tokio::task::spawn_blocking(move || -> std::result::Result<(), CacheError> {
        let now = now_epoch_seconds();
        for row in rows {
            if cache.get(row.table, &row.scope, &row.path)?.is_some() {
                continue;
            }
            let policy = rv_repo::cache_scope_update_policy(&row.scope);
            if row.expires_at < 0 && policy.is_none_or(|policy| policy == UpdatePolicy::Daily) {
                cache.insert_fetched_at(
                    row.table,
                    &row.scope,
                    &row.path,
                    &row.content,
                    Expiry::Daily,
                    row.fetched_at,
                    row.checksum_checked,
                )?;
                continue;
            }
            let ttl = row.expires_at.saturating_sub(now);
            let ttl = policy.map_or(ttl, |policy| ttl.min(policy.ttl_secs()));
            cache.insert(
                row.table,
                &row.scope,
                &row.path,
                &row.content,
                Expiry::After(ttl),
                row.checksum_checked,
            )?;
        }
        Ok(())
    });
    (task.await)
        .map_err(|err| CliError::task_failed("seed metadata", err))?
        .map_err(rv_repo::RepoError::from)?;
    Ok(())
}

/// Put the seed's copy into the store, which takes it only when it matches
/// `pin`, reading no more than `limit` bytes and one chunk.
async fn restore_file(
    store: &Store,
    blobs: &Path,
    pin: &BlobId,
    entry: &SeedFile,
    limit: u64,
) -> Result<std::result::Result<(BlobId, u64), Refused>> {
    let Ok(blob) = BlobId::from_str(&entry.sha256) else {
        return Ok(Err(Refused::Mismatch));
    };
    if *pin != blob {
        return Ok(Err(Refused::Mismatch));
    }
    let path = blobs.join(blob.as_str());
    let open = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || rv_store::open_unfollowed_regular(&path))
    };
    let file = open
        .await
        .map_err(|err| CliError::task_failed("seed read", err))?
        .map_err(CliError::io_at(&path))?;
    let Some(file) = file else {
        return Ok(Err(Refused::Missing));
    };
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let start = (tokio::fs::File::from_std(file), 0_u64, over.clone());
    let chunks = stream::try_unfold(start, move |(mut file, total, over)| async move {
        let mut chunk = vec![0; 1 << 20];
        let read = file.read(&mut chunk).await?;
        chunk.truncate(read);
        let total = total + read as u64;
        if total > limit {
            over.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(io::Error::other("over the size limit"));
        }
        Ok::<_, io::Error>((read > 0).then(|| (chunk.into(), (file, total, over))))
    });
    let expect = Expect {
        sidecar: None,
        pin: Some(pin),
    };
    match store.put_stream_verified(chunks, expect, None).await {
        Ok(verified) if verified.blob == blob => Ok(Ok((verified.blob, verified.size))),
        Ok(_) | Err(PutError::Mismatch { .. }) => Ok(Err(Refused::Mismatch)),
        Err(PutError::Stream(_)) if over.load(std::sync::atomic::Ordering::Relaxed) => {
            Ok(Err(Refused::TooLarge))
        }
        Err(PutError::Stream(err)) => Err(CliError::io_at(&path)(err)),
        Err(PutError::Store(err)) => Err(err.into()),
    }
}

struct KeyReport {
    key: String,
}

impl CommandOutput for KeyReport {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        Ok(serde_json::json!({ "key": self.key }))
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        human.line(&self.key)
    }
}

struct SeedReport {
    action: &'static str,
    key: String,
    files: usize,
    blobs: usize,
    bytes: u64,
    metadata: usize,
    dir: String,
    /// The jars of a Maven release whose data raeva carries that the seed
    /// does not hold, which `raeva mvn` counts among the lock's files.
    left_out: Vec<ArtifactCoord>,
    /// The POMs raeva.lock pins only as `lost` that the seed does not hold.
    lost: Vec<ArtifactCoord>,
}

/// How a report names `left_out`, the `[maven_release]` jars a seed does
/// not hold: no check reads them, as raeva carries that release's data.
fn left_out_note(left_out: &[ArtifactCoord]) -> Option<String> {
    let version = left_out.first()?.version().to_string();
    let jars: Vec<String> = (left_out.iter())
        .map(|key| key.artifact_id().to_string())
        .collect();
    let (jar, them) = match left_out.len() {
        1 => ("jar", "it"),
        _ => ("jars", "them"),
    };
    Some(format!(
        "raeva.lock also pins the {} {jar} of Maven {version}, which raeva carries the data \
         of, so no check reads {them} and the seed leaves {them} out",
        crate::commands::util::join_and(jars),
    ))
}

/// How a report names `lost`, the POMs raeva.lock marks lost that the seed
/// does not hold.
fn lost_note(lost: &[ArtifactCoord]) -> Option<String> {
    let first = lost.first()?;
    let names: Vec<String> = lost.iter().map(ToString::to_string).collect();
    Some(match lost.len() {
        1 => format!(
            "the seed leaves out {first}, a POM raeva.lock marks lost that the store does not \
             hold: no check compares it"
        ),
        n => format!(
            "the seed leaves out {n} POMs raeva.lock marks lost that the store does not hold \
             ({}): no check compares them",
            listed(&names)
        ),
    })
}

impl CommandOutput for SeedReport {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        Ok(serde_json::json!({
            "key": self.key,
            "files": self.files,
            "blobs": self.blobs,
            "bytes": self.bytes,
            "metadata": self.metadata,
            "path": self.dir,
            "left_out": (self.left_out.iter()).map(ToString::to_string).collect::<Vec<_>>(),
            "left_out_lost": (self.lost.iter()).map(ToString::to_string).collect::<Vec<_>>(),
        }))
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        let preposition = if self.action == "Saved" { "to" } else { "from" };
        human.done(
            self.action,
            format!(
                "{} locked files ({} blobs, {} bytes) and {} metadata cache rows {preposition} {}",
                self.files, self.blobs, self.bytes, self.metadata, self.dir
            ),
        )?;
        human.line(&self.key)?;
        if let Some(note) = lost_note(&self.lost) {
            human.note(note)?;
        }
        match left_out_note(&self.left_out) {
            Some(note) => human.note(note),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use super::{RowTable, SeedRow, check_metadata, valid_row_path};

    /// The rows of one digest share its bytes, so a seed that repeats a
    /// row holds one copy of them.
    #[tokio::test]
    async fn rows_of_one_digest_share_their_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"<metadata/>";
        let sha256 = rv_maven_types::Sha256::from_bytes(content);
        std::fs::create_dir(dir.path().join(super::METADATA)).unwrap();
        std::fs::write(dir.path().join("metadata").join(sha256.as_str()), content).unwrap();
        let row = || SeedRow {
            table: RowTable::VersionList,
            scope: "https://repo.example/\u{1f}https://repo.example/\u{1f}id=r".to_string(),
            path: "g/a/maven-metadata.xml".to_string(),
            sha256: sha256.as_str().to_string(),
            fetched_at: 0,
            expires_at: 0,
            checksum_checked: false,
        };
        let lock = rv_lock::Lockfile::new();
        let origins = rv_lock::LockOrigins::for_root(dir.path());
        let mirrors = super::Mirrors::default();
        let rows = check_metadata(&lock, origins, mirrors, dir.path(), vec![row(), row()]);
        let rows = rows.await;
        let rows = rows.unwrap();
        assert!(Arc::ptr_eq(&rows[0].content, &rows[1].content));
    }

    /// A version listing as large as a download takes, over 16 MiB, is
    /// restored from the seed that saved it.
    #[tokio::test]
    async fn a_listing_as_large_as_a_download_takes_is_restored() {
        let dir = tempfile::tempdir().unwrap();
        let content = vec![b'x'; 17 << 20];
        let sha256 = rv_maven_types::Sha256::from_bytes(&content);
        std::fs::create_dir(dir.path().join(super::METADATA)).unwrap();
        std::fs::write(dir.path().join("metadata").join(sha256.as_str()), &content).unwrap();
        let row = SeedRow {
            table: RowTable::VersionList,
            scope: "https://repo.example/\u{1f}https://repo.example/\u{1f}id=r".to_string(),
            path: "g/a/maven-metadata.xml".to_string(),
            sha256: sha256.as_str().to_string(),
            fetched_at: 0,
            expires_at: 0,
            checksum_checked: false,
        };
        let lock = rv_lock::Lockfile::new();
        let origins = rv_lock::LockOrigins::for_root(dir.path());
        let mirrors = super::Mirrors::default();
        let rows = check_metadata(&lock, origins, mirrors, dir.path(), vec![row]).await;
        assert_eq!(rows.unwrap().len(), 1);
    }

    /// Rows that share one file still count once each toward what a
    /// restore writes, so a seed that repeats a large row is refused.
    #[tokio::test]
    async fn a_seed_that_writes_too_much_metadata_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let content = vec![b'x'; super::ROW_LIMIT as usize];
        let sha256 = rv_maven_types::Sha256::from_bytes(&content);
        std::fs::create_dir(dir.path().join(super::METADATA)).unwrap();
        std::fs::write(dir.path().join("metadata").join(sha256.as_str()), &content).unwrap();
        let rows = (0..=super::METADATA_LIMIT / super::ROW_LIMIT)
            .map(|at| SeedRow {
                table: RowTable::VersionList,
                scope: "https://repo.example/\u{1f}https://repo.example/\u{1f}id=r".to_string(),
                path: format!("g/a{at}/maven-metadata.xml"),
                sha256: sha256.as_str().to_string(),
                fetched_at: 0,
                expires_at: 0,
                checksum_checked: false,
            })
            .collect();
        let lock = rv_lock::Lockfile::new();
        let origins = rv_lock::LockOrigins::for_root(dir.path());
        let mirrors = super::Mirrors::default();
        let checked = check_metadata(&lock, origins, mirrors, dir.path(), rows).await;
        assert!(checked.is_err());
    }

    /// Of two manifest entries for one coordinate, a file takes the one
    /// with its bytes; an optional file the seed lacks takes neither, and a
    /// required one another, which its pin refuses.
    #[test]
    fn a_seed_entry_is_found_by_coordinate_and_digest() {
        use rv_maven_types::{ArtifactCoord, Sha256};
        let key = ArtifactCoord::new("org.apache.maven", "maven-core", "3.9.16", "jar", None);
        let (dependency, release) = (Sha256::from_bytes(b"dep"), Sha256::from_bytes(b"rel"));
        let file = |sha256: &Sha256| super::SeedFile {
            coordinate: key.to_string(),
            sha256: sha256.to_string(),
            served: Vec::new(),
        };
        let files = [file(&dependency), file(&release)];
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(key.to_string(), files.iter().collect::<Vec<_>>());
        let entries = (entries.iter())
            .map(|(coordinate, found)| (coordinate.as_str(), found.clone()))
            .collect();
        let found = |pin: &Sha256, required| {
            super::seed_entry(&entries, &key, pin, required).map(|entry| entry.sha256.clone())
        };
        assert_eq!(found(&release, false), Some(release.to_string()));
        assert_eq!(found(&dependency, true), Some(dependency.to_string()));
        let absent = Sha256::from_bytes(b"absent");
        assert_eq!(found(&absent, false), None);
        assert_eq!(found(&absent, true), Some(dependency.to_string()));
        // A digest the manifest spells in upper case is the same digest.
        let upper = super::SeedFile {
            coordinate: key.to_string(),
            sha256: release.to_string().to_ascii_uppercase(),
            served: Vec::new(),
        };
        let entries = std::collections::BTreeMap::from([(key.to_string(), vec![&upper])]);
        let entries = (entries.iter())
            .map(|(coordinate, found)| (coordinate.as_str(), found.clone()))
            .collect();
        let found = super::seed_entry(&entries, &key, &release, false);
        assert!(found.is_some());
    }

    /// A mirror keeps its name beside a mirror of the same URL with none.
    #[test]
    fn a_named_mirror_keeps_its_name_beside_another_of_its_url() {
        let url = "https://user:secret@mirror.example/";
        let mirror = |id: Option<&str>, of: &str| {
            let mut mirror = rv_config::MirrorConfig::new(id, url);
            mirror.mirror_of = vec![of.to_string()];
            mirror
        };
        let dir = tempfile::tempdir().unwrap();
        let paths = rv_config::ResolvedPaths::for_testing().unwrap();
        let config = rv_config::Config::for_testing(dir.path().to_path_buf(), paths)
            .with_mirrors(vec![mirror(Some("m"), "central"), mirror(None, "other")]);
        let mirrors = super::Mirrors::of(&config);
        let name = &mirrors.urls[&rv_repo::normalize_repo_url(url)];
        assert_eq!(
            name.as_deref(),
            Some(format!("{}m/", super::MIRROR).as_str())
        );
    }

    /// Two mirrors whose URLs hold a secret and that share an id, or one
    /// without an id, have no name, so a seed carries nothing through them.
    #[test]
    fn a_secret_mirror_without_an_id_of_its_own_has_no_name() {
        let urls = [
            "https://user:a@one.example/",
            "https://user:b@two.example/",
            "https://user:c@three.example/",
        ];
        let dir = tempfile::tempdir().unwrap();
        let paths = rv_config::ResolvedPaths::for_testing().unwrap();
        let mirrors = [(Some("m"), urls[0]), (Some("m"), urls[1]), (None, urls[2])]
            .map(|(id, url)| rv_config::MirrorConfig::new(id, url));
        let config = rv_config::Config::for_testing(dir.path().to_path_buf(), paths)
            .with_mirrors(mirrors.to_vec());
        let mirrors = super::Mirrors::of(&config);
        for url in urls {
            assert_eq!(mirrors.saved("https://repo.example/", url), None, "{url}");
        }
    }

    /// Every id has a name of its own, without a `/`, and an id of letters,
    /// digits, `.`, `_` and `-` is its own name.
    #[test]
    fn each_mirror_id_has_one_name() {
        let ids = [
            "nexus",
            "corp:nexus",
            "corp%3Anexus",
            "corp+nexus",
            "nexus~1",
            "a/b",
        ];
        let names: BTreeSet<_> = ids.iter().map(|id| super::mirror_name(id)).collect();
        assert_eq!(names.len(), ids.len(), "{names:?}");
        assert!(names.iter().all(|name| !name.contains('/')), "{names:?}");
        assert_eq!(super::mirror_name("my-repo_1.0"), "my-repo_1.0");
        assert_eq!(super::mirror_name("corp:nexus"), "corp%3Anexus");
    }

    #[test]
    fn a_row_path_stays_inside_the_repository() {
        assert!(valid_row_path("org/example/lib/1.0/lib-1.0.pom"));
        assert!(valid_row_path("org/example/lib/maven-metadata.xml"));
        for path in ["", "/etc/passwd", "a/../b", "a//b", "./a", "a\\b", "a/b\n"] {
            assert!(!valid_row_path(path), "{path:?}");
        }
    }
}
