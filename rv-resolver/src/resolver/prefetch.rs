//! POMs fetched before the resolution reads them.
//!
//! The solver reads each dependency's POM, and model building each parent
//! and imported BOM, one after another along every chain, so a cold
//! resolution would wait for one round trip per POM on its longest chain.
//! A hint names a POM the resolution is about to read; the prefetcher
//! fetches it in the background, at most [`RANGE_FETCHES_PER_SLOT`] times
//! `network.concurrency` at a time, as POMs are small and a repository
//! searched first can take far longer to answer a miss than to serve a
//! file, through [`PomSource::prefetch_pom`], which leaves the bytes where the
//! later read finds them, and then the POM's parent chain and its imported
//! BOMs the same way, all at once. Every repository the read may search is
//! asked at once, so a POM waits for no miss of a repository before it; the
//! read still takes the answers in its order.
//!
//! A range is read from its lowest version up, each version's POM in turn,
//! until one relocates, so those POMs are read for certain rather than
//! guessed at. They never wait behind guesses, in a lane of their own as
//! wide. A range a queued
//! declaration names is listed in the same lane as soon as it is queued,
//! and its versions fetched the same way.
//!
//! Artifacts are hinted as the solver places them in the graph, and
//! downloaded the same way, through [`RepoClient::prefetch_artifact`], so
//! the downloads overlap the rest of the resolution. One at the version the
//! root's management fixes is hinted as soon as its POM is fetched, from the
//! repository the artifact pass asks first, unless that POM names a
//! relocation. Their
//! bytes wait, unchecked and unpublished, until the artifact pass fetches
//! them.
//!
//! A dependency's POM the walk hints is also read ahead: once it and its
//! lineage arrive, the POMs of the dependencies it declares are hinted, for
//! [`AHEAD_LEVELS`] generations below the walk, at the versions the root's
//! management or the lineage's own text gives them, leaving out what the
//! walk would not read below it (test, provided and optional ones and the
//! exclusions in force). At most [`MAX_UNREAD_AHEAD`] such POMs the walk has
//! not read yet are fetched at a time, across the modules of a resolution.
//! A client offline, under the lock's choices or checking raeva.lock reads
//! nothing ahead ([`RepoClient::reads_ahead`]).
//!
//! Nothing here decides what the resolution reads or from where: every read
//! still goes through the usual path, with its checks, in its usual order.
//! A hint for a POM or an artifact that is never read costs only its
//! requests.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use futures::StreamExt;
use futures::stream::{FuturesOrdered, FuturesUnordered};
use rv_maven_model::{Pom, parent_has_expression};
use rv_maven_types::{ArtifactCoord, BlobId, Coord, is_snapshot_version};
use rv_repo::{ArtifactRequest, Metadata, PomArrival, RepoClient, RepoError, Repository};
use rv_store::Store;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use super::pom_source::PomSource;
use super::scope::parent_coord;
use crate::context::RepoContext;
use crate::parsed_pom_cache::ParsedPomCache;
use crate::solver::{ExclusionKey, Management, excludes, extend_exclusions, is_legacy_core_of};
use crate::util::lock;
use crate::workspace::Workspace;

const MAX_PREFETCHES: usize = 20_000;

/// How many parents or imports away from a hinted POM are prefetched.
const MAX_HOPS: usize = 16;

/// The POMs fetched at a time for guesses, and for range versions, per
/// artifact downloaded.
const RANGE_FETCHES_PER_SLOT: usize = 4;

/// How many generations of dependencies below a POM the walk hints are
/// read ahead.
pub(crate) const AHEAD_LEVELS: u8 = 3;

/// The most POMs read ahead that the walk has not read.
const MAX_UNREAD_AHEAD: usize = 256;

/// The most parsed POMs kept for the lineages of those read ahead: past it
/// a lineage is not whole, and nothing is read below it.
const MAX_AHEAD_POMS: usize = 4096;

/// What the dependencies of a hinted POM are hinted with once it and its
/// lineage arrive: the root's management, the exclusions in force below
/// the POM, whether wagon providers are dropped below a Maven 2 core
/// artifact, as a plugin's resolution does, the reactor, and how many
/// generations to go.
#[derive(Clone)]
pub(crate) struct Ahead {
    pub(crate) management: Arc<Management>,
    pub(crate) exclusions: Arc<[ExclusionKey]>,
    pub(crate) drops_wagons: bool,
    /// The reactor whose modules the walk reads from the project.
    pub(crate) reactor: Option<Arc<Workspace>>,
    pub(crate) levels: u8,
}

/// The POMs a resolution read ahead of the walk, by repository URL and
/// path, and which of them the walk read.
#[derive(Default)]
pub(crate) struct Speculation(Mutex<Speculated>);

#[derive(Default)]
struct Speculated {
    fetched: HashSet<(String, String)>,
    read: HashSet<(String, String)>,
}

impl Speculated {
    fn unread(&self) -> usize {
        self.fetched.len() - self.read.len()
    }
}

impl Speculation {
    fn has_room(&self) -> bool {
        lock(&self.0).unread() < MAX_UNREAD_AHEAD
    }

    fn fetched(&self, key: (String, String)) {
        lock(&self.0).fetched.insert(key);
    }

    fn read(&self, key: (String, String)) {
        let mut speculated = lock(&self.0);
        if speculated.fetched.contains(&key) {
            speculated.read.insert(key);
        }
    }
}

impl Drop for Speculation {
    fn drop(&mut self) {
        let speculated = match self.0.get_mut() {
            Ok(speculated) => speculated,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !speculated.fetched.is_empty() {
            tracing::info!(
                fetched = speculated.fetched.len(),
                unread = speculated.unread(),
                "POMs read ahead of the walk"
            );
        }
    }
}

pub(crate) struct Prefetcher {
    shared: Arc<Shared>,
    /// Dropping the prefetcher cancels what is still running.
    tasks: Mutex<JoinSet<()>>,
}

/// Whether artifacts the store lacks are downloaded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Downloads {
    Open,
    /// Until released, with whether one was wanted meanwhile.
    Held {
        wanted: bool,
    },
    Dropped,
}

struct Shared {
    source: Arc<dyn PomSource>,
    parsed: Arc<ParsedPomCache>,
    permits: Semaphore,
    range_permits: Semaphore,
    /// Every repository URL and POM path hinted so far.
    seen: Mutex<HashSet<(String, String)>>,
    /// The POMs each repository URL served and lacked so far, per groupId
    /// and, under the empty groupId, in all.
    answered: Mutex<HashMap<(String, String), (usize, usize)>>,
    /// Every range listed so far, per repository context.
    listed: Mutex<HashSet<(String, RepoContext)>>,
    artifacts: Option<(RepoClient, Arc<Store>)>,
    artifact_permits: Semaphore,
    /// Every repository URL and artifact path hinted so far.
    artifacts_seen: Mutex<HashSet<(String, String)>>,
    downloads: watch::Sender<Downloads>,
    /// Who served each POM fetched so far, by the key of `seen`.
    served: Mutex<HashMap<(String, String), ServedBy>>,
    /// Every first repository URL and artifact path hinted early so far.
    early: Mutex<HashSet<(String, String)>>,
    /// Whether POMs are read ahead of the walk.
    ahead: bool,
    speculation: Arc<Speculation>,
    /// The generations read ahead below each POM so far, by the key of
    /// `seen`.
    levels: Mutex<HashMap<(String, String), u8>>,
    /// Each POM fetched so far, by `groupId:artifactId:version`.
    poms: Mutex<HashMap<String, Arc<Pom>>>,
}

/// `None` until a POM's fetch ends, then the repository that served it, or
/// `None` when none did or the POM names a relocation.
type ServedBy = watch::Sender<Option<Option<Repository>>>;

impl Prefetcher {
    /// POMs come from `source`; artifacts come through `artifacts`, a
    /// client and the store their bytes wait in, when given. Artifacts
    /// download at most `concurrency` at a time, and guessed POMs and range
    /// versions each [`RANGE_FETCHES_PER_SLOT`] times that.
    #[cfg(test)]
    pub(crate) fn new(
        source: Arc<dyn PomSource>,
        parsed: Arc<ParsedPomCache>,
        artifacts: Option<(RepoClient, Arc<Store>)>,
        concurrency: usize,
    ) -> Self {
        Self::reading_ahead(source, parsed, artifacts, concurrency, None)
    }

    /// [`Self::new`], reading POMs ahead of the walk into `speculation`
    /// when given.
    pub(crate) fn reading_ahead(
        source: Arc<dyn PomSource>,
        parsed: Arc<ParsedPomCache>,
        artifacts: Option<(RepoClient, Arc<Store>)>,
        concurrency: usize,
        speculation: Option<Arc<Speculation>>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                source,
                parsed,
                permits: Semaphore::new(concurrency * RANGE_FETCHES_PER_SLOT),
                range_permits: Semaphore::new(concurrency * RANGE_FETCHES_PER_SLOT),
                seen: Mutex::default(),
                answered: Mutex::default(),
                listed: Mutex::default(),
                artifacts,
                artifact_permits: Semaphore::new(concurrency),
                artifacts_seen: Mutex::default(),
                downloads: watch::Sender::new(Downloads::Open),
                served: Mutex::default(),
                early: Mutex::default(),
                ahead: speculation.is_some(),
                speculation: speculation.unwrap_or_default(),
                levels: Mutex::default(),
                poms: Mutex::default(),
            }),
            tasks: Mutex::new(JoinSet::new()),
        }
    }

    /// Hold back every artifact download, hinted or not, until
    /// [`Self::release_artifacts`].
    pub(crate) fn hold_artifacts(&self) {
        self.shared
            .downloads
            .send_replace(Downloads::Held { wanted: false });
    }

    /// Start the artifact downloads held back, or, unless `start`, drop them
    /// and any later one. Only the first release counts.
    pub(crate) fn release_artifacts(&self, start: bool) {
        self.shared.downloads.send_if_modified(|downloads| {
            let held = matches!(downloads, Downloads::Held { .. });
            if held {
                *downloads = if start {
                    Downloads::Open
                } else {
                    Downloads::Dropped
                };
            }
            held
        });
    }

    /// Whether a download was held back before the release, which comes
    /// first.
    pub(crate) async fn downloads_wanted(&self) -> bool {
        let mut downloads = self.shared.downloads.subscribe();
        let wanted = downloads.wait_for(|now| *now != Downloads::Held { wanted: false });
        matches!(
            wanted.await.as_deref(),
            Ok(Downloads::Held { wanted: true })
        )
    }

    /// Once the artifacts are released.
    pub(crate) async fn downloads_released(&self) {
        let mut downloads = self.shared.downloads.subscribe();
        let released = downloads.wait_for(|now| !matches!(now, Downloads::Held { .. }));
        let _ = released.await;
    }

    /// Whether an artifact the store lacks may be downloaded, once that is
    /// decided.
    pub(crate) async fn may_download(&self) -> bool {
        self.shared.may_download().await
    }

    /// Start downloading the artifact of `request` from the first of `repos`,
    /// in the order the artifact pass asks them, that does not answer 404,
    /// unless the store already indexes one under `key`. Outside a Tokio
    /// runtime this does nothing.
    pub(crate) fn hint_artifact(
        &self,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        key: ArtifactCoord,
    ) {
        let Some(first) = repos.first() else {
            return;
        };
        if self.shared.artifacts.is_none() {
            return;
        }
        {
            let mut seen = lock(&self.shared.artifacts_seen);
            if seen.len() >= MAX_PREFETCHES || !seen.insert((first.url.clone(), request.to_path()))
            {
                return;
            }
        }
        let shared = Arc::clone(&self.shared);
        self.spawn(async move { shared.prefetch_artifact(repos, request, key).await });
    }

    /// [`Self::hint_artifact`] from the repositories among `repos` the walk
    /// asks, in its order, once the POM of `request` is fetched, unless it
    /// names a relocation. The POM is hinted from `repos` before this.
    pub(crate) fn hint_artifact_after_pom(
        &self,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        key: ArtifactCoord,
    ) {
        let Some(first) = repos.first() else {
            return;
        };
        if self.shared.artifacts.is_none() {
            return;
        }
        let pom = (first.url.clone(), request.pom().to_path());
        // Only a hinted POM's fetch ends with who served it.
        if !lock(&self.shared.seen).contains(&pom)
            || !lock(&self.shared.early).insert((first.url.clone(), request.to_path()))
        {
            return;
        }
        let Some(mut served) = self.shared.served_by(&pom, ServedBy::subscribe) else {
            return;
        };
        let shared = Arc::clone(&self.shared);
        self.spawn(async move {
            let repo = match served.wait_for(Option::is_some).await {
                Ok(served) => served.clone().flatten(),
                Err(_) => None,
            };
            // The walk asks a release's file of its own repositories that
            // may serve it, in order, and a SNAPSHOT's of the first of them
            // at the URL whose metadata named the build, which served the
            // POM. The POM's search may be another module's, behind the
            // same first repository.
            let version = &request.version;
            let Some(served) = repo else {
                return;
            };
            let asked: Vec<Repository> = match is_snapshot_version(version) {
                true => (repos.into_iter())
                    .find(|own| own.url == served.url)
                    .filter(|own| own.asked_alike(&served))
                    .into_iter()
                    .collect(),
                false => (repos.into_iter())
                    .filter(|own| own.allows_version(version))
                    .collect(),
            };
            let Some(first) = asked.first() else {
                return;
            };
            {
                let mut seen = lock(&shared.artifacts_seen);
                if seen.len() >= MAX_PREFETCHES
                    || !seen.insert((first.url.clone(), request.to_path()))
                {
                    return;
                }
            }
            shared.prefetch_artifact(asked, request, key).await;
        });
    }

    fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut tasks = lock(&self.tasks);
        while tasks.try_join_next().is_some() {}
        tasks.spawn_on(task, &runtime);
    }

    /// Start fetching the POM of `request` from the first of `repos` that
    /// serves it, as the read searches them, then its parents and imported
    /// BOMs the same way; a `range` version's lineage skips the guesses'
    /// queue. Outside a Tokio runtime this does nothing.
    pub(crate) fn hint(&self, repos: Vec<Repository>, request: ArtifactRequest, range: bool) {
        if !self.shared.first_sight(&repos, &request) {
            return;
        }
        let shared = Arc::clone(&self.shared);
        self.spawn(shared.prefetch_lineage(repos, request, range));
    }

    /// [`Self::hint`] for a dependency's POM, whose own dependencies are
    /// then read ahead as `ahead` says. A POM hinted before is read ahead
    /// again only for more generations than before.
    pub(crate) fn hint_ahead(
        &self,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        ahead: Ahead,
    ) {
        if !self.shared.ahead {
            return self.hint(repos, request, false);
        }
        let Some(first) = repos.first() else {
            return;
        };
        let key = (first.url.clone(), request.pom().to_path());
        if !self.shared.raise_levels(&key, ahead.levels) {
            return;
        }
        self.shared.first_sight(&repos, &request);
        let shared = Arc::clone(&self.shared);
        self.spawn(shared.prefetch_ahead(repos, request, ahead));
    }

    /// Note that the walk read the POM of `request` from `repos`.
    pub(crate) fn note_read(&self, repos: &[Repository], request: &ArtifactRequest) {
        if let Some(first) = repos.first() {
            (self.shared.speculation).read((first.url.clone(), request.pom().to_path()));
        }
    }

    /// What a read of a POM from `repos` hands its bytes to, unverified, so
    /// that the POM's parent and imported BOMs are hinted while its checksum
    /// file is still being asked for; see [`rv_repo::announcing_poms`].
    pub(crate) fn arrival(self: &Arc<Self>, repos: &[Repository]) -> PomArrival {
        let (prefetcher, repos) = (Arc::clone(self), repos.to_vec());
        Arc::new(move |bytes: &bytes::Bytes| {
            if let Some(pom) = prefetcher.shared.parse(bytes) {
                for next in lineage(&pom) {
                    prefetcher.hint(repos.clone(), next, false);
                }
            }
        })
    }

    /// Run the task `listing` makes, which lists the range `key` names
    /// through the [`RangeListing`] it is given and hints its versions,
    /// unless that range was listed before.
    pub(crate) fn hint_range<F>(
        &self,
        key: (String, RepoContext),
        listing: impl FnOnce(RangeListing) -> F,
    ) where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        {
            let mut listed = lock(&self.shared.listed);
            if listed.len() >= MAX_PREFETCHES || !listed.insert(key) {
                return;
            }
        }
        self.spawn(listing(RangeListing(Arc::clone(&self.shared))));
    }
}

/// Reads the version lists of a range for [`Prefetcher::hint_range`], in
/// the range versions' lane.
pub(crate) struct RangeListing(Arc<Shared>);

impl RangeListing {
    /// The version list of `coord` that `repo` serves, as
    /// [`PomSource::prefetch_metadata`] reads it.
    pub(crate) async fn metadata(&self, repo: &Repository, coord: &Coord) -> Option<Metadata> {
        let _permit = self.0.range_permits.acquire().await.ok()?;
        self.0.source.prefetch_metadata(repo, coord).await
    }
}

impl Shared {
    /// Whether `repo` has lacked more of the POMs of `group` asked of it
    /// than it served, or, before any was asked, of all POMs. A repository
    /// serves a few groups whole, so the group tells best.
    fn likely_lacks(&self, repo: &Repository, group: &str) -> bool {
        let answered = lock(&self.answered);
        let counts = |group: &str| answered.get(&(repo.url.clone(), group.to_string()));
        (counts(group).or_else(|| counts(""))).is_some_and(|(served, lacked)| lacked > served)
    }

    fn answered(&self, repo: &Repository, group: &str, served: bool) {
        let mut answered = lock(&self.answered);
        for group in [group, ""] {
            let (hits, misses) =
                (answered.entry((repo.url.clone(), group.to_string()))).or_default();
            *if served { hits } else { misses } += 1;
        }
    }

    /// `with` the channel of who served the POM under `key`, unless too
    /// many are kept.
    fn served_by<T>(&self, key: &(String, String), with: impl FnOnce(&ServedBy) -> T) -> Option<T> {
        let mut served = lock(&self.served);
        if served.len() >= MAX_PREFETCHES && !served.contains_key(key) {
            return None;
        }
        let sender = served.entry(key.clone());
        Some(with(sender.or_insert_with(|| watch::channel(None).0)))
    }

    /// Record that `repo` served the POM under `key`, or none did.
    fn serve(&self, key: &(String, String), repo: Option<Repository>) {
        self.served_by(key, |sender| {
            sender.send_if_modified(|now| {
                let first = now.is_none();
                if first {
                    *now = Some(repo);
                }
                first
            })
        });
    }

    /// Whether POMs are to be read ahead `levels` generations below the
    /// POM under `key`, more than before, recording it.
    fn raise_levels(&self, key: &(String, String), levels: u8) -> bool {
        let mut known = lock(&self.levels);
        if known.len() >= MAX_PREFETCHES && !known.contains_key(key) {
            return false;
        }
        match known.entry(key.clone()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(levels);
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let raised = levels > *entry.get();
                if raised {
                    entry.insert(levels);
                }
                raised
            }
        }
    }

    /// Fetch the POM of `request` and its lineage, then read ahead below
    /// it as `ahead` says, the POMs it names the same way.
    async fn prefetch_ahead(
        self: Arc<Self>,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        ahead: Ahead,
    ) {
        let mut pending = FuturesUnordered::new();
        pending.push(Arc::clone(&self).lineage(repos.clone(), request, false, Some(ahead), false));
        while let Some(next) = pending.next().await {
            for (request, ahead) in next {
                let key = (repos[0].url.clone(), request.pom().to_path());
                let fresh = !lock(&self.seen).contains(&key);
                if fresh && !self.speculation.has_room() {
                    continue;
                }
                if !self.raise_levels(&key, ahead.levels) {
                    continue;
                }
                if fresh {
                    if !self.first_sight(&repos, &request) {
                        continue;
                    }
                    self.speculation.fetched(key);
                }
                pending.push(Arc::clone(&self).lineage(
                    repos.clone(),
                    request,
                    false,
                    Some(ahead),
                    true,
                ));
            }
        }
    }

    /// The dependency POMs to read ahead below `pom`, as the walk would ask
    /// for them, with what to read ahead below each: none when the lineage
    /// fetched so far names repositories, which the walk would search too.
    fn ahead_requests(&self, pom: &Arc<Pom>, ahead: &Ahead) -> Vec<(ArtifactRequest, Ahead)> {
        let Some(levels) = ahead.levels.checked_sub(1) else {
            return Vec::new();
        };
        let poms = lock(&self.poms);
        let chain = |pom: &Arc<Pom>| {
            let mut chain = vec![Arc::clone(pom)];
            while chain.len() <= MAX_HOPS
                && let Some(parent) = chain.last().and_then(|pom| pom.parent.as_ref())
                && let Some(parent) = poms.get(&format!(
                    "{}:{}:{}",
                    parent.group_id, parent.artifact_id, parent.version
                ))
            {
                chain.push(Arc::clone(parent));
            }
            chain
        };
        let lineage = chain(pom);
        let declares_repositories = |pom: &Arc<Pom>| {
            !pom.repositories.is_empty()
                || (pom.profiles.iter()).any(|profile| !profile.repositories.is_empty())
        };
        // Only a whole lineage, none of it naming repositories, is read below.
        let whole = lineage.last().is_some_and(|pom| pom.parent.is_none());
        if !whole || pom.relocates() || lineage.iter().any(declares_repositories) {
            return Vec::new();
        }
        let props = properties(&lineage);
        // The lineage's own management, its imports' after it, for what the
        // root's leaves unmanaged.
        let mut managed: HashMap<(String, String), String> = HashMap::new();
        let mut manage = |pom: &Pom, props: &HashMap<String, String>| {
            for dep in pom
                .dependency_management
                .iter()
                .flat_map(|dm| &dm.dependencies)
            {
                if dep.scope.as_deref() == Some("import") {
                    continue;
                }
                if let (Some(group), Some(artifact), Some(version)) = (
                    interpolate(&dep.group_id, props),
                    interpolate(&dep.artifact_id, props),
                    dep.version.as_deref().and_then(|v| interpolate(v, props)),
                ) {
                    managed.entry((group, artifact)).or_insert(version);
                }
            }
        };
        for pom in &lineage {
            manage(pom, &props);
        }
        for import in lineage.iter().flat_map(|pom| import_requests(pom)) {
            let key = format!(
                "{}:{}:{}",
                import.group_id, import.artifact_id, import.version
            );
            if let Some(bom) = poms.get(&key) {
                manage(bom, &properties(&chain(bom)));
            }
        }
        let mut requests = Vec::new();
        for dep in lineage.iter().flat_map(|pom| &pom.dependencies) {
            if !dep.is_followed_transitively() || dep.scope.as_deref() == Some("system") {
                continue;
            }
            let (Some(group), Some(artifact)) = (
                interpolate(&dep.group_id, &props),
                interpolate(&dep.artifact_id, &props),
            ) else {
                continue;
            };
            if excludes(&ahead.exclusions, &group, &artifact) {
                continue;
            }
            let mut like = dep.clone();
            (like.group_id, like.artifact_id) = (group.clone(), artifact.clone());
            // The walk reads a `war` but nothing below it.
            if like.includes_dependencies_in(ahead.management.types()) {
                continue;
            }
            let entry = ahead.management.managed(&like);
            let version = (entry.and_then(|entry| entry.version.clone()))
                .or_else(|| dep.version.as_deref().and_then(|v| interpolate(v, &props)))
                .or_else(|| managed.get(&(group.clone(), artifact.clone())).cloned());
            // Only a fixed release the reactor does not hold: a range, a
            // snapshot or LATEST is read through metadata.
            let Some(version) = version.filter(|version| {
                !version.starts_with(['[', '('])
                    && !version.contains("${")
                    && !matches!(version.as_str(), "LATEST" | "RELEASE")
                    && !rv_maven_types::is_snapshot_version(version)
            }) else {
                continue;
            };
            if (ahead.reactor.as_deref()).is_some_and(|reactor| {
                (reactor.candidates(&group, &artifact))
                    .any(|module| module.gav().version == version)
            }) {
                continue;
            }
            let wagons = ahead.drops_wagons && is_legacy_core_of(&group, &artifact, &version);
            let declared = [
                &dep.exclusions[..],
                entry.map_or(&[][..], |entry| &entry.exclusions),
            ];
            let exclusions = extend_exclusions(&ahead.exclusions, &declared.concat(), wagons);
            requests.push((
                ArtifactRequest {
                    group_id: group,
                    artifact_id: artifact,
                    version,
                    packaging: "pom".to_string(),
                    classifier: None,
                },
                Ahead {
                    exclusions,
                    levels,
                    ..ahead.clone()
                },
            ));
        }
        requests
    }

    /// Wait for each parent of the POM under `key` that another hint is
    /// fetching from the same repositories, until one is neither kept nor
    /// being fetched, as far up as a lineage is followed: parents may name
    /// each other in a cycle.
    async fn await_lineage(&self, repos: &[Repository], key: &str) {
        let Some(first) = repos.first() else {
            return;
        };
        let mut key = key.to_string();
        for _ in 0..MAX_HOPS {
            let parent = lock(&self.poms)
                .get(&key)
                .and_then(|pom| pom.parent.clone());
            let Some(parent) = parent.filter(|parent| !parent_has_expression(parent)) else {
                return;
            };
            let Ok(coord) = parent_coord(&parent) else {
                return;
            };
            key = format!("{}:{}:{}", coord.group_id, coord.artifact_id, coord.version);
            if lock(&self.poms).contains_key(&key) {
                continue;
            }
            let fetching = (
                first.url.clone(),
                ArtifactRequest::from_coord(&coord).pom().to_path(),
            );
            if !lock(&self.seen).contains(&fetching) {
                return;
            }
            let Some(mut served) = self.served_by(&fetching, ServedBy::subscribe) else {
                return;
            };
            if served.wait_for(Option::is_some).await.is_err()
                || !lock(&self.poms).contains_key(&key)
            {
                return;
            }
        }
    }

    /// Whether `request` from `repos` was not hinted before, recording it.
    fn first_sight(&self, repos: &[Repository], request: &ArtifactRequest) -> bool {
        let Some(first) = repos.first() else {
            return false;
        };
        let mut seen = lock(&self.seen);
        seen.len() < MAX_PREFETCHES && seen.insert((first.url.clone(), request.pom().to_path()))
    }

    async fn prefetch_lineage(
        self: Arc<Self>,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        range: bool,
    ) {
        self.lineage(repos, request, range, None, false).await;
    }

    /// [`Self::prefetch_lineage`], then the requests to read ahead below
    /// the POM of `request` as `ahead` says, once its lineage is in. Every
    /// POM a `speculative` one fetches counts as read ahead.
    async fn lineage(
        self: Arc<Self>,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        range: bool,
        ahead: Option<Ahead>,
        speculative: bool,
    ) -> Vec<(ArtifactRequest, Ahead)> {
        let top = format!(
            "{}:{}:{}",
            request.group_id, request.artifact_id, request.version
        );
        let permits = if range {
            &self.range_permits
        } else {
            &self.permits
        };
        // A POM's bytes are read for its parent and imports as soon as they
        // arrive: its checksum file may take far longer to answer, and
        // these are only hints.
        let (arrivals, mut arrived) = tokio::sync::mpsc::unbounded_channel();
        let fetch = |request: ArtifactRequest, hops: usize| {
            let (shared, repos) = (&self, &repos);
            let arrivals = arrivals.clone();
            let key = (repos.first()).map(|first| (first.url.clone(), request.pom().to_path()));
            async move {
                // The repositories are asked in the read's order, and one
                // the read has not reached yet only when every one before
                // it has mostly lacked the POMs asked of it so far and it
                // is sent no credential. The answers are taken in order, as
                // the read takes them, and so is a POM's arrival: one from
                // a repository the read has not reached waits.
                let repos: Vec<_> = (repos.iter())
                    .filter(|repo| repo.allows_version(&request.version))
                    .collect();
                let reached = Arc::new(Mutex::new((0, vec![None; repos.len()])));
                let ask = |index: usize| {
                    let (reached, arrivals) = (Arc::clone(&reached), arrivals.clone());
                    let arrival: PomArrival = Arc::new(move |bytes: &bytes::Bytes| {
                        let mut reached = lock(&reached);
                        if index <= reached.0 {
                            let _ = arrivals.send((bytes.clone(), hops));
                        } else {
                            reached.1[index] = Some(bytes.clone());
                        }
                    });
                    let prefetch = shared.prefetch(permits, repos[index], &request, arrival);
                    rv_repo::guessing(speculative, prefetch)
                };
                let (mut answers, mut asked, mut at) = (FuturesOrdered::new(), 0, 0);
                loop {
                    while asked < repos.len()
                        && (asked == at
                            || (shared.likely_lacks(repos[asked - 1], &request.group_id)
                                && !shared.source.sends_credential(repos[asked])))
                    {
                        answers.push_back(ask(asked));
                        asked += 1;
                    }
                    let Some(answer) = answers.next().await else {
                        break;
                    };
                    match answer {
                        Ok(Some(bytes)) => {
                            shared.answered(repos[at], &request.group_id, true);
                            // Kept before its end is told, for a lineage
                            // read ahead that waits for it.
                            if shared.ahead
                                && let Some(pom) = shared.parse(&bytes)
                                && let Some(key) = pom_key(&pom)
                            {
                                let mut poms = lock(&shared.poms);
                                if poms.len() < MAX_AHEAD_POMS {
                                    poms.insert(key, pom);
                                }
                            }
                            if let Some(key) = &key {
                                let relocates = (bytes.windows(b"<relocation".len()))
                                    .any(|tag| tag == b"<relocation");
                                shared.serve(key, (!relocates).then(|| repos[at].clone()));
                            }
                            return (Some(bytes), hops);
                        }
                        // The read moves on after these, and stops after
                        // any other failure, such as a retried timeout. A
                        // guess, asked once, stops after a timeout or a
                        // failed lookup too.
                        Err(err)
                            if (matches!(err, RepoError::NotFound(_))
                                || err.moves_to_next_repository())
                                && !(speculative
                                    && (err.is_transient() || err.is_unreachable())) =>
                        {
                            shared.answered(repos[at], &request.group_id, false);
                            at += 1;
                            let mut reached = lock(&reached);
                            reached.0 = at;
                            if let Some(bytes) = reached.1.get_mut(at).and_then(Option::take) {
                                let _ = arrivals.send((bytes, hops));
                            }
                        }
                        _ => break,
                    }
                }
                if let Some(key) = &key {
                    shared.serve(key, None);
                }
                (None, hops)
            }
        };
        let mut pending = FuturesUnordered::new();
        pending.push(fetch(request, 0));
        loop {
            // An arrival is sent before its fetch ends, so none is missed.
            let (bytes, hops) = if pending.is_empty() {
                match arrived.try_recv() {
                    Ok(arrival) => arrival,
                    Err(_) => break,
                }
            } else {
                tokio::select! {
                    biased;
                    Some(arrival) = arrived.recv() => arrival,
                    Some((bytes, hops)) = pending.next() => match bytes {
                        Some(bytes) => (bytes, hops),
                        None => continue,
                    },
                }
            };
            let Some(pom) = self.parse(&bytes) else {
                continue;
            };
            if hops == MAX_HOPS {
                continue;
            }
            for next in lineage(&pom) {
                // A POM read ahead brings its lineage only while there is room.
                if speculative && !self.speculation.has_room() {
                    break;
                }
                if self.first_sight(&repos, &next) {
                    if speculative && let Some(first) = repos.first() {
                        (self.speculation).fetched((first.url.clone(), next.pom().to_path()));
                    }
                    pending.push(fetch(next, hops + 1));
                }
            }
        }
        let Some(ahead) = ahead else {
            return Vec::new();
        };
        self.await_lineage(&repos, &top).await;
        let pom = lock(&self.poms).get(&top).cloned();
        pom.map(|pom| self.ahead_requests(&pom, &ahead))
            .unwrap_or_default()
    }

    /// The artifact of `request` from the first of `repos` that does not
    /// answer 404, asked in turn as the artifact pass asks them, so it
    /// starts as soon as it is hinted and no other repository is asked.
    async fn prefetch_artifact(
        &self,
        repos: Vec<Repository>,
        request: ArtifactRequest,
        key: ArtifactCoord,
    ) {
        let Some((client, store)) = &self.artifacts else {
            return;
        };
        for repo in repos {
            let Ok(permit) = self.artifact_permits.acquire().await else {
                return;
            };
            // A -SNAPSHOT the artifact pass fetches again is fetched here
            // too, stored or not. Pinned bytes the store holds are not,
            // whatever route fetched them: which ids' requests a resolution
            // makes before it ends would otherwise depend on timing. The
            // lookup admits nothing: `repos` are only those the walk likely
            // asks.
            let renew = client.renews(&key);
            if !renew && client.holds_locked_bytes(store, &key) {
                return;
            }
            let stored = client.holds_stored_artifact(store, &repo, &key).await;
            if !(renew || matches!(stored, Ok(false))) || !self.may_download().await {
                return;
            }
            let prefetch = client.prefetch_artifact(&repo, &request, store, permit);
            if !rv_repo::guessing(true, prefetch).await {
                return;
            }
        }
    }

    async fn may_download(&self) -> bool {
        self.downloads.send_if_modified(|downloads| {
            let first = *downloads == Downloads::Held { wanted: false };
            if first {
                *downloads = Downloads::Held { wanted: true };
            }
            first
        });
        let mut downloads = self.downloads.subscribe();
        let decided = downloads.wait_for(|now| !matches!(now, Downloads::Held { .. }));
        matches!(decided.await.as_deref(), Ok(Downloads::Open))
    }

    async fn prefetch(
        &self,
        permits: &Semaphore,
        repo: &Repository,
        request: &ArtifactRequest,
        arrival: PomArrival,
    ) -> Result<Option<bytes::Bytes>, RepoError> {
        // Pinned bytes the store holds are not fetched, whatever route
        // fetched them, as for an artifact: a guess from a parent's own
        // properties can name a POM the lock pins from another repository,
        // whose cached copy this repository's read would never find.
        if let Some((client, store)) = &self.artifacts {
            let pom = request.pom();
            let key = ArtifactCoord::new(
                &pom.group_id,
                &pom.artifact_id,
                &pom.version,
                &pom.packaging,
                None,
            );
            if client.holds_locked_bytes(store, &key) {
                return Ok(None);
            }
        }
        let Ok(_permit) = permits.acquire().await else {
            return Ok(None);
        };
        rv_repo::announcing_poms(arrival, self.source.prefetch_pom(repo, request)).await
    }

    fn parse(&self, bytes: &[u8]) -> Option<Arc<Pom>> {
        self.parsed.parse(&BlobId::from_bytes(bytes), bytes).ok()
    }
}

/// `groupId:artifactId:version` of `pom`, the parent's group and version
/// where it inherits them.
fn pom_key(pom: &Pom) -> Option<String> {
    let parent = pom.parent.as_ref();
    let group = (pom.group_id.as_deref()).or(parent.map(|p| p.group_id.as_str()))?;
    let version = (pom.version.as_deref()).or(parent.map(|p| p.version.as_str()))?;
    Some(format!("{group}:{}:{version}", pom.artifact_id.as_deref()?))
}

/// The properties of a POM whose lineage, itself first, is `lineage`, with
/// the `project.*` values its dependencies name most.
fn properties(lineage: &[Arc<Pom>]) -> HashMap<String, String> {
    let mut props = HashMap::new();
    for pom in lineage.iter().rev() {
        for (key, value) in pom.properties.iter() {
            props.insert(key.clone(), value.clone());
        }
    }
    if let Some(pom) = lineage.first() {
        let parent = pom.parent.as_ref();
        let group = (pom.group_id.clone()).or(parent.map(|p| p.group_id.clone()));
        let version = (pom.version.clone()).or(parent.map(|p| p.version.clone()));
        for (keys, value) in [
            (["project.groupId", "pom.groupId", "groupId"], group),
            (["project.version", "pom.version", "version"], version),
            (
                ["project.artifactId", "pom.artifactId", "artifactId"],
                pom.artifact_id.clone(),
            ),
        ] {
            if let Some(value) = value {
                for key in keys {
                    props.insert(key.to_string(), value.clone());
                }
            }
        }
        if let Some(parent) = parent {
            props.insert("project.parent.version".to_string(), parent.version.clone());
            props.insert(
                "project.parent.groupId".to_string(),
                parent.group_id.clone(),
            );
        }
    }
    props
}

/// `value` with each `${name}` replaced from `props`; `None` when one is
/// left or it is empty.
fn interpolate(value: &str, props: &HashMap<String, String>) -> Option<String> {
    let mut value = value.trim().to_string();
    for _ in 0..8 {
        let Some(start) = value.find("${") else {
            break;
        };
        let end = start + value[start..].find('}')?;
        let name = rv_maven_types::expression_key(&value[start + 2..end]);
        let replacement = props.get(name)?.trim().to_string();
        value.replace_range(start..=end, &replacement);
    }
    (!value.is_empty() && !value.contains("${")).then_some(value)
}

/// The requests for the parent of `pom` and the BOMs it imports, as far as
/// its own text names them.
fn lineage(pom: &Pom) -> impl Iterator<Item = ArtifactRequest> + '_ {
    let parent = pom.parent.as_ref().and_then(|parent| {
        if parent_has_expression(parent) {
            return None;
        }
        parent_coord(parent)
            .ok()
            .map(|coord| ArtifactRequest::from_coord(&coord))
    });
    parent.into_iter().chain(import_requests(pom))
}

/// The requests for the BOMs `pom` imports by coordinates that are literal
/// or a single property of its own `<properties>`, as BOMs that pin their
/// imports' versions write them. Model building may still interpolate
/// them otherwise; a wrong guess costs only its request.
fn import_requests(pom: &Pom) -> impl Iterator<Item = ArtifactRequest> + '_ {
    let literal = |value: &str| -> Option<String> {
        let value = match value.strip_prefix("${").and_then(|v| v.strip_suffix('}')) {
            Some(name) => pom
                .properties
                .get(rv_maven_types::expression_key(name))?
                .trim(),
            None => value,
        };
        (!value.is_empty() && !value.contains("${")).then(|| value.to_string())
    };
    let managed = pom.dependency_management.as_ref();
    managed
        .into_iter()
        .flat_map(|management| &management.dependencies)
        .filter(|dep| dep.scope.as_deref() == Some("import") && dep.type_.as_deref() == Some("pom"))
        .filter_map(move |dep| {
            let version = literal(dep.version.as_deref()?)?;
            if version.starts_with(['[', '(']) {
                return None;
            }
            Some(ArtifactRequest {
                group_id: literal(&dep.group_id)?,
                artifact_id: literal(&dep.artifact_id)?,
                version,
                packaging: "pom".to_string(),
                classifier: None,
            })
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use futures::future::BoxFuture;
    use rv_maven_types::Coord;
    use rv_repo::{
        Admission, ArtifactRequest, Declaration, Metadata, RepoError, Repository,
        SnapshotResolution,
    };

    use super::{MAX_AHEAD_POMS, PomSource, Prefetcher, RANGE_FETCHES_PER_SLOT};
    use crate::parsed_pom_cache::ParsedPomCache;
    use crate::resolver::pom_source::MemoryPomSource;

    /// A [`MemoryPomSource`] that also prefetches, and holds the prefetches
    /// of the two sibling BOMs until both have started.
    struct Prefetching(MemoryPomSource, tokio::sync::Barrier);

    impl PomSource for Prefetching {
        fn admit(&self, repos: Vec<Repository>, from: Declaration) -> Admission {
            self.0.admit(repos, from)
        }
        fn effective_repository(&self, repo: &Repository) -> Repository {
            self.0.effective_repository(repo)
        }
        fn sends_credential(&self, repo: &Repository) -> bool {
            self.0.sends_credential(repo)
        }
        fn pom<'a>(
            &'a self,
            repo: &'a Repository,
            request: &'a ArtifactRequest,
        ) -> BoxFuture<'a, Result<(Bytes, String), RepoError>> {
            self.0.pom(repo, request)
        }
        fn prefetch_pom<'a>(
            &'a self,
            repo: &'a Repository,
            request: &'a ArtifactRequest,
        ) -> BoxFuture<'a, Result<Option<Bytes>, RepoError>> {
            Box::pin(async move {
                if request.artifact_id.starts_with("bom-") {
                    self.1.wait().await;
                }
                let (bytes, _) = self.0.pom(repo, request).await?;
                Ok(Some(bytes))
            })
        }
        fn metadata<'a>(
            &'a self,
            repo: &'a Repository,
            coord: &'a Coord,
        ) -> BoxFuture<'a, Result<Metadata, RepoError>> {
            self.0.metadata(repo, coord)
        }
        fn snapshot<'a>(
            &'a self,
            repo: &'a Repository,
            coord: &'a Coord,
        ) -> BoxFuture<'a, Result<SnapshotResolution, RepoError>> {
            self.0.snapshot(repo, coord)
        }
    }

    fn pom(group: &str, artifact: &str, body: &str) -> (String, Vec<u8>) {
        let path = format!("{}/{artifact}/1/{artifact}-1.pom", group.replace('.', "/"));
        let xml = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>{group}</groupId>\
             <artifactId>{artifact}</artifactId><version>1</version>{body}</project>"
        );
        (path, xml.into_bytes())
    }

    fn import(artifact: &str, version: &str) -> String {
        format!(
            "<dependency><groupId>g</groupId><artifactId>{artifact}</artifactId>\
             <version>{version}</version><type>pom</type><scope>import</scope></dependency>"
        )
    }

    /// An early jar waits for its POM only once, and only for a POM hinted
    /// before it, whose fetch ends by naming who served it.
    #[tokio::test]
    async fn an_early_jar_waits_once_and_only_for_a_hinted_pom() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = rv_config::Config::for_testing_with_repos(
            std::env::temp_dir(),
            rv_config::ResolvedPaths::for_testing().unwrap(),
            Vec::new(),
        );
        let store_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rv_store::Store::open(store_dir.path()).unwrap());
        let client = rv_repo::RepoClient::new(&config).await.unwrap();
        let source = Arc::new(MemoryPomSource::new(rv_config::SecurityConfig::default()));
        let parsed = Arc::new(ParsedPomCache::default());
        let prefetcher = Prefetcher::new(source, parsed, Some((client, store)), 1);
        let repos = vec![Repository::new(None, "https://r.example/", true, false)];
        let request = ArtifactRequest::from_coord(&Coord::parse("g:a:1").unwrap());
        let key = rv_maven_types::ArtifactCoord::new("g", "a", "1", "jar", None);
        let early =
            || prefetcher.hint_artifact_after_pom(repos.clone(), request.clone(), key.clone());
        // The tasks run only once the test awaits.
        early();
        assert!(crate::util::lock(&prefetcher.tasks).is_empty());
        prefetcher.hint(repos.clone(), request.clone(), false);
        early();
        early();
        assert_eq!(crate::util::lock(&prefetcher.tasks).len(), 2);
        // The tasks hold the store and the client, with files open in the
        // directories this test removes.
        let mut tasks = std::mem::take(&mut *crate::util::lock(&prefetcher.tasks));
        tasks.shutdown().await;
    }

    /// Once as many POMs were hinted as a prefetcher notes, none is read
    /// ahead either.
    #[tokio::test]
    async fn nothing_is_read_ahead_past_the_hints_noted() {
        let dependency = "<dependencies><dependency><groupId>g</groupId>\
                          <artifactId>lib</artifactId><version>1</version></dependency>\
                          </dependencies>";
        let files: std::collections::HashMap<_, _> =
            [pom("g", "app", dependency), pom("g", "lib", "")].into();
        let source = Arc::new(Prefetching(
            MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://repo.example", &files),
            tokio::sync::Barrier::new(2),
        ));
        let prefetcher = Prefetcher::reading_ahead(
            Arc::clone(&source) as Arc<dyn PomSource>,
            Arc::new(ParsedPomCache::default()),
            None,
            1,
            Some(Arc::default()),
        );
        (crate::util::lock(&prefetcher.shared.seen))
            .extend((0..super::MAX_PREFETCHES).map(|i| (String::new(), i.to_string())));
        let repo = Repository::new(None, "https://repo.example", true, false);
        let request = ArtifactRequest::from_coord(&Coord::parse("g:app:1").unwrap());
        let ahead = super::Ahead {
            management: Arc::default(),
            exclusions: Arc::from(Vec::new()),
            drops_wagons: false,
            reactor: None,
            levels: 3,
        };
        let read = Arc::clone(&prefetcher.shared).prefetch_ahead(vec![repo], request, ahead);
        tokio::time::timeout(std::time::Duration::from_secs(10), read)
            .await
            .unwrap();
        assert_eq!(
            source.0.requests(),
            ["https://repo.example/g/app/1/app-1.pom"]
        );
    }

    /// A range version's POM is fetched while guesses hold every slot
    /// guesses have.
    #[tokio::test]
    async fn range_versions_skip_the_guesses() {
        let stuck = (0..RANGE_FETCHES_PER_SLOT).map(|i| format!("bom-stuck{i}"));
        let files: std::collections::HashMap<_, _> = (stuck.clone())
            .map(|artifact| pom("g", &artifact, ""))
            .chain([pom("g", "ranged", "")])
            .collect();
        let source = Arc::new(Prefetching(
            MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://repo.example", &files),
            tokio::sync::Barrier::new(RANGE_FETCHES_PER_SLOT + 1),
        ));
        let prefetcher = Prefetcher::new(
            Arc::clone(&source) as Arc<dyn PomSource>,
            Arc::new(ParsedPomCache::default()),
            None,
            1,
        );
        let repo = Repository::new(None, "https://repo.example", true, false);
        let request = |artifact: &str| {
            ArtifactRequest::from_coord(&Coord::parse(&format!("g:{artifact}:1")).unwrap())
        };
        let shared = &prefetcher.shared;
        let guesses: Vec<_> = stuck
            .map(|artifact| {
                let guess = Arc::clone(shared).prefetch_lineage(
                    vec![repo.clone()],
                    request(&artifact),
                    false,
                );
                tokio::spawn(guess)
            })
            .collect();
        while shared.permits.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        let range = Arc::clone(shared).prefetch_lineage(vec![repo], request("ranged"), true);
        tokio::time::timeout(std::time::Duration::from_secs(10), range)
            .await
            .expect("a range version waits for no guess");
        assert!(
            (source.0.requests().iter())
                .any(|url| url == "https://repo.example/g/ranged/1/ranged-1.pom")
        );
        guesses.iter().for_each(tokio::task::JoinHandle::abort);
    }

    /// The parsed POMs kept for the lineages of POMs read ahead stop at
    /// [`MAX_AHEAD_POMS`], however many more are fetched.
    #[tokio::test]
    async fn the_poms_kept_for_lineages_stop_at_their_cap() {
        let count = MAX_AHEAD_POMS + 1000;
        let files: std::collections::HashMap<_, _> =
            (0..count).map(|i| pom("g", &format!("p{i}"), "")).collect();
        let source = Arc::new(Prefetching(
            MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://repo.example", &files),
            tokio::sync::Barrier::new(1),
        ));
        let prefetcher = Prefetcher::reading_ahead(
            Arc::clone(&source) as Arc<dyn PomSource>,
            Arc::new(ParsedPomCache::default()),
            None,
            4,
            Some(Arc::default()),
        );
        let repo = Repository::new(None, "https://repo.example", true, false);
        for i in 0..count {
            let request = ArtifactRequest::from_coord(&Coord::parse(&format!("g:p{i}:1")).unwrap());
            prefetcher.hint(vec![repo.clone()], request, false);
        }
        let mut tasks = std::mem::take(&mut *crate::util::lock(&prefetcher.tasks));
        while tasks.join_next().await.is_some() {}
        assert_eq!(source.0.requests().len(), count);
        let kept = crate::util::lock(&prefetcher.shared.poms).len();
        assert_eq!(kept, MAX_AHEAD_POMS);
    }

    /// Guesses are fetched [`RANGE_FETCHES_PER_SLOT`] per slot: POMs are
    /// small, and a guess holds its slot while a repository searched first
    /// answers its miss, which can take a far longer round trip than a hit.
    #[tokio::test]
    async fn guesses_are_fetched_several_per_slot() {
        let names: Vec<_> = (0..RANGE_FETCHES_PER_SLOT)
            .map(|i| format!("bom-{i}"))
            .collect();
        let files: std::collections::HashMap<_, _> = names
            .iter()
            .map(|artifact| pom("g", artifact, ""))
            .collect();
        let source = Arc::new(Prefetching(
            MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://repo.example", &files),
            tokio::sync::Barrier::new(RANGE_FETCHES_PER_SLOT),
        ));
        let prefetcher = Prefetcher::new(
            Arc::clone(&source) as Arc<dyn PomSource>,
            Arc::new(ParsedPomCache::default()),
            None,
            1,
        );
        let repo = Repository::new(None, "https://repo.example", true, false);
        let guesses = names.iter().map(|artifact| {
            let request =
                ArtifactRequest::from_coord(&Coord::parse(&format!("g:{artifact}:1")).unwrap());
            Arc::clone(&prefetcher.shared).prefetch_lineage(vec![repo.clone()], request, false)
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            futures::future::join_all(guesses),
        )
        .await
        .expect("the guesses are fetched at once");
    }

    /// A lineage asks the repositories the read may search at once once the
    /// earlier ones have mostly lacked POMs, so a POM waits for no miss of
    /// a repository before it; on spring-cloud-gateway each POM waited for
    /// the milestone 404 and the release 401 before Central was asked. The answers are taken as the
    /// read takes them: past a repository that lacks or refuses the POM,
    /// but not past one that kept failing a retried request, such as a 503,
    /// so the second repository's lineage is not followed then. A
    /// repository that takes no releases is not asked for one.
    #[tokio::test]
    async fn a_lineage_asks_every_repository_at_once() {
        for (code, moves_on) in [(404, true), (401, true), (500, true), (503, false)] {
            let parent = "<parent><groupId>g</groupId><artifactId>parent</artifactId>\
                          <version>1</version></parent>";
            let files: std::collections::HashMap<_, _> =
                [pom("g", "bom-app", parent), pom("g", "parent", "")].into();
            let mut source = MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://second.example", &files);
            if code != 404 {
                source = source.with_refusal("https://first.example", code);
            }
            let source = Arc::new(Prefetching(source, tokio::sync::Barrier::new(2)));
            let prefetcher = Prefetcher::new(
                Arc::clone(&source) as Arc<dyn PomSource>,
                Arc::new(ParsedPomCache::default()),
                None,
                1,
            );
            let snapshots = Repository::new(None, "https://snapshots.example", false, true);
            let repos = vec![
                Repository::new(None, "https://first.example", true, false),
                snapshots,
                Repository::new(None, "https://second.example", true, false),
            ];
            prefetcher.shared.answered(&repos[0], "g", false);
            let request = ArtifactRequest::from_coord(&Coord::parse("g:bom-app:1").unwrap());
            let lineage = Arc::clone(&prefetcher.shared).prefetch_lineage(repos, request, false);
            tokio::time::timeout(std::time::Duration::from_secs(10), lineage)
                .await
                .expect("both repositories are asked at once");
            let asked = |repo: &str, artifact: &str| {
                let url = format!("https://{repo}.example/g/{artifact}/1/{artifact}-1.pom");
                source.0.requests().contains(&url)
            };
            assert!(
                asked("first", "bom-app") && !asked("snapshots", "bom-app"),
                "{code}"
            );
            assert_eq!(asked("second", "parent"), moves_on, "{code}");
        }
    }

    /// A repository the read has not reached is asked ahead only when the
    /// one before it has lacked more POMs of the group than it served, or of
    /// all groups when it was asked none of this one, and only when it is
    /// sent no credential. The two answer only together, so the lineage ends
    /// only if the second was asked ahead.
    #[tokio::test(start_paused = true)]
    async fn a_repository_is_asked_ahead_only_after_misses_and_without_credential() {
        #[rustfmt::skip]
        let cases = [
            (0, 0, 0, false, false), (1, 0, 0, false, true), (1, 2, 0, false, false),
            (1, 0, 1, false, false), (2, 0, 1, false, false), (1, 0, 0, true, false),
        ];
        for (lacked, served, served_here, credential, ahead) in cases {
            let files: std::collections::HashMap<_, _> = [pom("g", "bom-lib", "")].into();
            let mut source = MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://first.example", &files)
                .with_files("https://second.example", &files);
            if credential {
                source = source.with_credential("https://second.example");
            }
            let together = tokio::sync::Barrier::new(2);
            let source = Arc::new(Prefetching(source, together));
            let prefetcher = Prefetcher::new(
                Arc::clone(&source) as Arc<dyn PomSource>,
                Arc::new(ParsedPomCache::default()),
                None,
                1,
            );
            let repos = ["first", "second"]
                .map(|name| Repository::new(None, format!("https://{name}.example"), true, false));
            let answers = [(lacked, "other", false), (served, "other", true)];
            for (times, group, served) in answers.into_iter().chain([(served_here, "g", true)]) {
                (0..times).for_each(|_| prefetcher.shared.answered(&repos[0], group, served));
            }
            let request = ArtifactRequest::from_coord(&Coord::parse("g:bom-lib:1").unwrap());
            let lineage =
                Arc::clone(&prefetcher.shared).prefetch_lineage(repos.to_vec(), request, false);
            let ended = tokio::time::timeout(std::time::Duration::from_secs(10), lineage).await;
            let case = format!("{lacked} {served} {served_here} {credential}");
            assert_eq!(ended.is_ok(), ahead, "{case}");
        }
    }

    /// Under `--update` a -SNAPSHOT artifact is prefetched again past its
    /// stored copy, which the artifact pass does not take either.
    #[tokio::test]
    async fn an_updated_snapshot_artifact_is_prefetched_past_its_stored_copy() {
        use rv_test_support::http::{Response, StubServer};

        const JAR: &str = "/g/a/1.0-SNAPSHOT/a-1.0-20240101.010101-1.jar";
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = StubServer::start(|request| match request.path.as_str() {
            JAR => Response::new(200, rv_test_support::jar(b"snapshot")),
            "/g/a/1.0-SNAPSHOT/maven-metadata.xml" => Response::new(
                200,
                "<metadata><versioning><snapshotVersions><snapshotVersion><extension>jar\
                 </extension><value>1.0-20240101.010101-1</value></snapshotVersion>\
                 </snapshotVersions></versioning></metadata>",
            ),
            _ => Response::new(404, ""),
        });
        let url = format!("http://{}/", server.addr());
        let config = rv_config::Config::for_testing_with_repos(
            std::env::temp_dir(),
            rv_config::ResolvedPaths::for_testing().unwrap(),
            vec![rv_config::RepoConfig::new(None, &url)],
        );
        let store_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rv_store::Store::open(store_dir.path()).unwrap());
        let repo = Repository::new(None, url, true, true);
        let request = ArtifactRequest::from_coord(&Coord::parse("g:a:1.0-SNAPSHOT").unwrap());
        let key = rv_maven_types::ArtifactCoord::new("g", "a", "1.0-SNAPSHOT", "jar", None);
        // Each run is a new client.
        let client = || async {
            (rv_repo::RepoClient::new(&config).await.unwrap()).with_allow_missing_checksums(true)
        };
        (client()
            .await
            .fetch_artifact_to_store_and_index(&repo, &request, &store, &key))
        .await
        .unwrap();
        let client = (client().await).with_freshness(rv_repo::Freshness::Update {
            since: std::time::Instant::now(),
        });
        let prefetcher = Prefetcher::new(
            Arc::new(MemoryPomSource::new(rv_config::SecurityConfig::default())),
            Arc::new(ParsedPomCache::default()),
            Some((client, store)),
            1,
        );
        prefetcher
            .shared
            .prefetch_artifact(vec![repo], request, key)
            .await;
        let asked = || {
            (server.requests().iter())
                .filter(|request| request.path == JAR)
                .count()
        };
        for _ in 0..100 {
            if asked() == 2 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("{JAR} was not prefetched again");
    }

    /// An early download goes on in the order the artifact pass asks: past
    /// a repository that answers 404, 401 or 403, which the pass moves past
    /// too, to the next, and no further than the first that serves the
    /// file. A busy answer, which the pass asks again, ends it there.
    #[tokio::test]
    async fn an_early_download_goes_on_past_a_miss_in_order() {
        use rv_test_support::http::{Response, StubServer};

        const JAR: &str = "/g/a/1/a-1.jar";
        let _ = rustls::crypto::ring::default_provider().install_default();
        for (first, asked) in [(404, [1, 1, 0]), (401, [1, 1, 0]), (503, [1, 0, 0])] {
            let serving = |status: u16| {
                StubServer::start(move |request| match request.path.as_str() {
                    JAR if status == 200 => Response::new(200, rv_test_support::jar(b"a")),
                    JAR => Response::new(status, ""),
                    _ => Response::new(404, ""),
                })
            };
            let servers = [serving(first), serving(200), serving(200)];
            let repos: Vec<Repository> = (servers.iter())
                .map(|server| {
                    Repository::new(None, format!("http://{}/", server.addr()), true, true)
                })
                .collect();
            let config = rv_config::Config::for_testing_with_repos(
                std::env::temp_dir(),
                rv_config::ResolvedPaths::for_testing().unwrap(),
                (repos.iter())
                    .map(|repo| rv_config::RepoConfig::new(None, &repo.url))
                    .collect(),
            );
            let store_dir = tempfile::tempdir().unwrap();
            let store = Arc::new(rv_store::Store::open(store_dir.path()).unwrap());
            let client = (rv_repo::RepoClient::new(&config).await.unwrap())
                .with_allow_missing_checksums(true);
            let prefetcher = Prefetcher::new(
                Arc::new(MemoryPomSource::new(rv_config::SecurityConfig::default())),
                Arc::new(ParsedPomCache::default()),
                Some((client, store)),
                1,
            );
            let request = ArtifactRequest::from_coord(&Coord::parse("g:a:1").unwrap());
            let key = rv_maven_types::ArtifactCoord::new("g", "a", "1", "jar", None);
            prefetcher
                .shared
                .prefetch_artifact(repos, request, key)
                .await;
            let jar_requests = (servers.iter())
                .map(|server| {
                    (server.requests().iter())
                        .filter(|request| request.path == JAR)
                        .count()
                })
                .collect::<Vec<_>>();
            assert_eq!(jar_requests, asked, "{first}");
        }
    }

    /// A POM's arrival from a repository the read has not reached waits for
    /// the read to reach it. Here the first repository's copy fails its
    /// checksum, slowly, so the read stops there and never takes the
    /// second's, whose parent is not asked for either.
    #[tokio::test]
    async fn an_arrival_waits_for_the_repositories_before_it() {
        use rv_test_support::http::{Response, StubServer};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let first = StubServer::start(|request| match request.path.as_str() {
            "/g/bom-app/1/bom-app-1.pom" => Response::new(200, pom("g", "bom-app", "").1),
            "/g/bom-app/1/bom-app-1.pom.sha1" => {
                std::thread::sleep(std::time::Duration::from_millis(300));
                Response::new(200, "0".repeat(40))
            }
            _ => Response::new(404, ""),
        });
        let second = StubServer::start(|request| {
            match request.path.as_str() {
            "/g/bom-app/1/bom-app-1.pom" => Response::new(
                200,
                pom("g", "bom-app", "<parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version></parent>").1,
            ),
            _ => Response::new(404, ""),
        }
        });
        let urls = [first.addr(), second.addr()].map(|addr| format!("http://{addr}/"));
        let config = rv_config::Config::for_testing_with_repos(
            std::env::temp_dir(),
            rv_config::ResolvedPaths::for_testing().unwrap(),
            urls.iter()
                .map(|url| rv_config::RepoConfig::new(None, url))
                .collect(),
        );
        let client =
            (rv_repo::RepoClient::new(&config).await.unwrap()).with_allow_missing_checksums(true);
        let source = Arc::new(crate::resolver::pom_source::RepoPomSource(client));
        let prefetcher = Prefetcher::new(source, Arc::new(ParsedPomCache::default()), None, 1);
        let repos = urls
            .map(|url| Repository::new(None, url, true, false))
            .to_vec();
        prefetcher.shared.answered(&repos[0], "g", false);
        let request = ArtifactRequest::from_coord(&Coord::parse("g:bom-app:1").unwrap());
        Arc::clone(&prefetcher.shared)
            .prefetch_lineage(repos, request, false)
            .await;
        let asked = [&first, &second].map(|server| server.requests());
        assert!((asked.iter().flatten()).all(|request| !request.path.contains("parent")));
        assert!(
            asked[1]
                .iter()
                .any(|request| request.path.contains("bom-app"))
        );
    }

    /// A hinted POM's parents and imported BOMs are fetched, nested imports
    /// included and sibling imports at once, when their coordinates are
    /// literal or a property of the POM's own. A range, an unknown property
    /// and a managed dependency that is not an import are left alone.
    #[tokio::test]
    async fn parents_and_imports_are_prefetched() {
        let parent = format!(
            "<properties><b.version>1</b.version></properties><dependencyManagement>\
             <dependencies>{}{}{}{}<dependency><groupId>g</groupId>\
             <artifactId>managed</artifactId><version>1</version></dependency>\
             </dependencies></dependencyManagement>",
            import("bom-a", "1"),
            import("bom-b", "${b.version}"),
            import("bom-r", "[1,2)"),
            import("bom-u", "${unknown}"),
        );
        let nested = format!(
            "<dependencyManagement><dependencies>{}</dependencies></dependencyManagement>",
            import("nested", "1")
        );
        let files: std::collections::HashMap<_, _> = [
            pom(
                "g",
                "app",
                "<parent><groupId>g</groupId><artifactId>par</artifactId><version>1</version></parent>",
            ),
            pom("g", "par", &parent),
            pom("g", "bom-a", &nested),
            pom("g", "bom-b", ""),
            pom("g", "nested", ""),
        ]
        .into_iter()
        .collect();
        let source = Arc::new(Prefetching(
            MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://repo.example", &files),
            tokio::sync::Barrier::new(2),
        ));
        let prefetcher = Prefetcher::new(
            Arc::clone(&source) as Arc<dyn PomSource>,
            Arc::new(ParsedPomCache::default()),
            None,
            4,
        );
        let repo = Repository::new(None, "https://repo.example", true, false);
        let request = ArtifactRequest::from_coord(&Coord::parse("g:app:1").unwrap());
        let lineage = Arc::clone(&prefetcher.shared).prefetch_lineage(vec![repo], request, false);
        tokio::time::timeout(std::time::Duration::from_secs(10), lineage)
            .await
            .expect("sibling imports are fetched at once");
        let mut requested = source.0.requests();
        requested.sort();
        assert_eq!(
            requested,
            ["app", "bom-a", "bom-b", "nested", "par"]
                .map(|a| format!("https://repo.example/g/{a}/1/{a}-1.pom"))
        );
    }

    /// A repository whose connection timed out is passed over by a read,
    /// after its retries, and by a lineage it prefetches, but not by a
    /// POM read ahead, which asks once: the read may yet reach that
    /// repository and never ask the next.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_pom_read_ahead_stops_at_a_repository_that_timed_out_connecting() {
        struct Silent(MemoryPomSource, String);
        impl PomSource for Silent {
            fn admit(&self, repos: Vec<Repository>, from: Declaration) -> Admission {
                self.0.admit(repos, from)
            }
            fn effective_repository(&self, repo: &Repository) -> Repository {
                self.0.effective_repository(repo)
            }
            fn sends_credential(&self, repo: &Repository) -> bool {
                self.0.sends_credential(repo)
            }
            fn pom<'a>(
                &'a self,
                repo: &'a Repository,
                request: &'a ArtifactRequest,
            ) -> BoxFuture<'a, Result<(Bytes, String), RepoError>> {
                self.0.pom(repo, request)
            }
            fn prefetch_pom<'a>(
                &'a self,
                repo: &'a Repository,
                request: &'a ArtifactRequest,
            ) -> BoxFuture<'a, Result<Option<Bytes>, RepoError>> {
                Box::pin(async move {
                    if repo.url.contains("first") {
                        let client = rv_http::client_builder()
                            .no_proxy()
                            .connect_timeout(std::time::Duration::from_millis(50))
                            .build()
                            .unwrap();
                        let sent = client.get(&self.1).send().await;
                        return Err(RepoError::Http(sent.unwrap_err()));
                    }
                    let (bytes, _) = self.0.pom(repo, request).await?;
                    Ok(Some(bytes))
                })
            }
            fn metadata<'a>(
                &'a self,
                repo: &'a Repository,
                coord: &'a Coord,
            ) -> BoxFuture<'a, Result<Metadata, RepoError>> {
                self.0.metadata(repo, coord)
            }
            fn snapshot<'a>(
                &'a self,
                repo: &'a Repository,
                coord: &'a Coord,
            ) -> BoxFuture<'a, Result<SnapshotResolution, RepoError>> {
                self.0.snapshot(repo, coord)
            }
        }

        let _ = rustls::crypto::ring::default_provider().install_default();
        let port = rv_test_support::net::SilentPort::bind();
        let silent = format!("http://{}/", port.addr());
        // A host name that does not resolve, which the read asks again.
        let unknown = "http://unknown.invalid/".to_string();
        for (guess, first) in [(false, &silent), (true, &silent), (true, &unknown)] {
            let files: std::collections::HashMap<_, _> = [pom("g", "lib", "")].into();
            let source = MemoryPomSource::new(rv_config::SecurityConfig::default())
                .with_files("https://second.example", &files)
                .with_credential("https://second.example");
            let source = Arc::new(Silent(source, first.clone()));
            let prefetcher = Prefetcher::new(
                Arc::clone(&source) as Arc<dyn PomSource>,
                Arc::new(ParsedPomCache::default()),
                None,
                1,
            );
            let repos = ["first", "second"]
                .map(|name| Repository::new(None, format!("https://{name}.example"), true, false));
            let request = ArtifactRequest::from_coord(&Coord::parse("g:lib:1").unwrap());
            let lineage =
                Arc::clone(&prefetcher.shared).lineage(repos.to_vec(), request, false, None, guess);
            tokio::time::timeout(std::time::Duration::from_secs(10), lineage)
                .await
                .unwrap();
            let asked = source.0.requests();
            let second = "https://second.example/g/lib/1/lib-1.pom".to_string();
            assert_eq!(
                asked.contains(&second),
                !guess,
                "{guess} {first}: {asked:?}"
            );
        }
    }
}
