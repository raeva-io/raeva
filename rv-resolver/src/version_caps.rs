//! What raeva.lock records for each use of a version choice, which a
//! frozen check replays: each range, `LATEST`, `RELEASE` and plugin
//! without a version takes the choice its module recorded and reads no
//! listing or marker, so no version published, delisted or recorded for
//! another use since moves it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use indexmap::IndexSet;
use rv_lock::{
    CENTRAL_ORIGINS, LockOrigins, LockPlatform, MetadataVersion, MetadataVersionKind, PluginRole,
    RangeVersion, is_central_origin, recorded_key, split_support_pom_coord,
};
use rv_maven_types::{MavenMode, Version, VersionReq, snapshot_base_version};

/// The versions one platform records for each `(groupId, artifactId)`:
/// for its dependencies, artifact rows, module graph nodes, support POMs,
/// parent range selections and the versions ranges listed; for its plugin
/// tables, the rows and POMs of their sets and the versions their ranges
/// took.
#[derive(Debug, Default)]
pub(crate) struct VersionCaps {
    /// Each spelling once: two that one mode takes as equal may differ in
    /// the other.
    versions: HashMap<(String, String), Vec<Version>>,
    /// The `RELEASE` and `LATEST` versions each `(groupId, artifactId)`
    /// recorded, which a moved marker is capped at instead, and the
    /// spellings ranges took among listed versions that compare equal.
    markers: HashMap<(String, String, MetadataVersionKind), Vec<Version>>,
    /// The spellings parent ranges took, as dependency ranges' are in
    /// `markers`.
    parents: HashMap<(String, String), Vec<Version>>,
    /// The versions a plugin or build extension without a version is held
    /// at, by module POM path, whether a build extension, and
    /// `groupId:artifactId`.
    pub(crate) held: BTreeMap<(String, bool, String), Vec<String>>,
    /// The plugin prefixes the plugin tables record: the group, the key of
    /// the origin whose group metadata named it, the prefix and the
    /// plugin's `artifactId`.
    prefixes: Vec<(String, String, String, String)>,
    /// The `(groupId, artifactId, version)` of each artifact row, a
    /// SNAPSHOT build under its base version.
    rows: HashSet<(String, String, String)>,
    /// The pin of each POM only nodes that lost mediation read, by
    /// `groupId:artifactId:version`.
    lost_poms: HashMap<String, rv_maven_types::Sha256>,
    /// The `groupId:artifactId:version` of each support POM pinned and not
    /// marked lost.
    pinned_poms: HashSet<String>,
    /// The caps of the build extensions' realms, which only the jars the
    /// modules' extensions lines pin give, and which cap no other range.
    realms: Option<Arc<VersionCaps>>,
    /// The caps of launcher/core extension realms, kept apart from build
    /// extension ranges because Maven resolves the two collections with
    /// separate model caches.
    core_realms: Option<Arc<VersionCaps>>,
    /// What each use of a range recorded, by module POM path; the plugin
    /// tables record theirs under the empty path. `None` for the caps of a
    /// realm, which records no use.
    choices: Option<HashMap<String, Choices>>,
    /// What the ranges of every module recorded of each `(groupId,
    /// artifactId)`: the version and the key of the origin whose list named
    /// it. The exported repository holds one list per repository, which
    /// every module that reads the repository reads.
    listed: HashMap<(String, String), Vec<(String, String)>>,
    /// What the platform's other resolution recorded for ranges, as
    /// [`Self::listed`] holds it: the plugin tables' for the modules' caps,
    /// the modules' for the tables'. The exported repository lists both in
    /// one list, under one name for Maven Central.
    others: HashMap<(String, String), Vec<(String, String)>>,
    /// The ranges of each `(groupId, artifactId)` that lost, over every
    /// module, for the listings the exported repository shares.
    lost: HashMap<(String, String), Vec<rv_lock::EvictedListing>>,
    /// The project's origins, which turn a repository's URL into the key
    /// of the origin the lock records for it.
    origins: Option<LockOrigins>,
}

/// What one module's ranges recorded: the version each took, as its list
/// spelled it, and the whole listing of each range that lost; each by the
/// key of the origin whose list named it ([`recorded_key`]).
/// Versions, each with the keys of the origins that named it.
type Listed = Vec<(String, Vec<String>)>;

#[derive(Debug, Default)]
struct Choices {
    taken: HashMap<(String, String), Vec<(String, String)>>,
    lost: HashMap<(String, String, String), Listed>,
    markers: HashMap<(String, String, MetadataVersionKind), Vec<Version>>,
    /// The versions the module pins a POM of, as a node or not marked lost,
    /// with the keys of the origins that served it.
    read: HashMap<(String, String), Listed>,
}

impl Choices {
    fn take(&mut self, read: &RangeVersion) {
        let key = (read.group.clone(), read.artifact.clone());
        let entry = (read.version.clone(), recorded_key(&read.origin));
        self.taken.entry(key).or_default().push(entry);
    }

    fn read<'a>(
        &mut self,
        coordinates: impl IntoIterator<Item = ((&'a str, &'a str, &'a str), Vec<&'a str>)>,
    ) {
        for ((group, artifact, version), origins) in coordinates {
            let key = (group.to_string(), artifact.to_string());
            let origins = origins.into_iter().map(recorded_key).collect();
            (self.read.entry(key).or_default()).push((version.to_string(), origins));
        }
    }

    fn mark(&mut self, marker: &MetadataVersion) {
        if let Ok(version) = Version::parse(&marker.version) {
            let key = (marker.group.clone(), marker.artifact.clone(), marker.kind);
            self.markers.entry(key).or_default().push(version);
        }
    }
}

impl VersionCaps {
    /// The caps of `platform`'s dependency resolution, whose origins are
    /// `origins`'.
    pub(crate) fn of(platform: &LockPlatform, origins: LockOrigins) -> Self {
        let mut caps = Self {
            origins: Some(origins),
            ..Self::default()
        };
        let mut choices: HashMap<String, Choices> = HashMap::new();
        for module in &platform.modules {
            let own = choices.entry(module.path.clone()).or_default();
            module.range_versions.iter().for_each(|read| own.take(read));
            module
                .metadata_versions
                .iter()
                .for_each(|marker| own.mark(marker));
            for read in &module.range_versions {
                let key = (read.group.clone(), read.artifact.clone());
                let listed = (read.version.clone(), recorded_key(&read.origin));
                caps.listed.entry(key).or_default().push(listed);
            }
            for range in &module.evicted_ranges {
                let key = (
                    range.group.clone(),
                    range.artifact.clone(),
                    range.range.clone(),
                );
                let listed = (recorded_key(&range.origin), range.versions.clone());
                own.lost.entry(key).or_default().push(listed);
            }
        }
        for listing in
            rv_lock::EvictedListing::collect(std::slice::from_ref(platform), recorded_key)
        {
            caps.lost
                .entry((listing.group.clone(), listing.artifact.clone()))
                .or_default()
                .push(listing);
        }
        caps.choices = Some(choices);
        caps.pinned_poms = (platform.support_poms.iter())
            .filter(|(_, pin)| !pin.lost)
            .map(|(coordinate, _)| coordinate.clone())
            .collect();
        caps.lost_poms = (platform.support_poms.iter())
            .filter(|(_, pin)| pin.lost)
            .map(|(coordinate, pin)| (coordinate.clone(), pin.sha256.clone()))
            .collect();
        let coordinates = (platform
            .artifacts
            .iter()
            .map(|artifact| &artifact.coordinate))
        .chain(
            platform
                .modules
                .iter()
                .flat_map(|module| module.packages.iter().map(|package| &package.coordinate)),
        );
        for artifact in &platform.artifacts {
            let gav = &artifact.coordinate.gav;
            let version = gav.version();
            let base = snapshot_base_version(version).unwrap_or_else(|| version.to_string());
            (caps.rows).insert((gav.group.to_string(), gav.artifact.to_string(), base));
        }
        for coordinate in coordinates {
            let gav = &coordinate.gav;
            caps.record(gav.group.as_str(), gav.artifact.as_str(), gav.version());
        }
        // A range that lost still lists the versions it listed then.
        for range in (platform.modules.iter()).flat_map(|module| &module.evicted_ranges) {
            for version in &range.versions {
                caps.record_listed(&range.group, &range.artifact, version);
            }
        }
        for read in (platform.modules.iter()).flat_map(|module| &module.range_versions) {
            caps.record_listed(&read.group, &read.artifact, &read.version);
        }
        // A listing may name the build of a SNAPSHOT a range read below the
        // version it took.
        for (coordinate, pom) in &platform.support_poms {
            if let (Some(stamp), Some((group, artifact, version))) =
                (&pom.snapshot, split_support_pom_coord(coordinate))
                && let Some(build) = stamp.resolved_version(version)
            {
                caps.record_listed(group, artifact, &build);
            }
        }
        let selections = (platform.modules.iter())
            .flat_map(|module| &module.parent_ranges)
            .map(|range| range.selected.as_str());
        for gav in (platform.support_poms.keys().map(String::as_str))
            .chain(selections)
            .filter_map(split_support_pom_coord)
        {
            caps.record(gav.0, gav.1, gav.2);
        }
        caps.record_markers((platform.modules.iter()).flat_map(|module| &module.metadata_versions));
        let parents = (platform.modules.iter())
            .flat_map(|module| &module.parent_ranges)
            .filter_map(|range| split_support_pom_coord(&range.selected));
        for (group, artifact, version) in parents {
            if let Ok(version) = Version::parse(version) {
                let key = (group.to_string(), artifact.to_string());
                caps.parents.entry(key).or_default().push(version);
            }
        }
        for module in &platform.modules {
            // A SNAPSHOT's build is listed as its base version.
            let base = |version: &str| {
                snapshot_base_version(version).unwrap_or_else(|| version.to_string())
            };
            // Another extension's realm may hold another version of an
            // extension declared without one, whose marker names its own.
            let own = |jar: &&rv_lock::ExtensionJar| {
                (module.metadata_versions.iter()).any(|marker| {
                    marker.kind == MetadataVersionKind::Release
                        && (marker.group.as_str(), marker.artifact.as_str())
                            == (jar.gav.group.as_str(), jar.gav.artifact.as_str())
                        && base(&marker.version) == base(jar.gav.version())
                })
            };
            for jar in &module.extensions {
                if !jar.role.is_build() {
                    continue;
                }
                let same = |other: &&rv_lock::ExtensionJar| {
                    other.role.is_build()
                        && (&other.gav.group, &other.gav.artifact)
                            == (&jar.gav.group, &jar.gav.artifact)
                };
                if !own(&jar)
                    && module
                        .extensions
                        .iter()
                        .filter(same)
                        .any(|other| own(&other))
                {
                    continue;
                }
                let key = format!("{}:{}", jar.gav.group, jar.gav.artifact);
                let held = caps.held.entry((module.path.clone(), true, key));
                held.or_default().push(base(jar.gav.version()));
            }
        }
        caps.realms = Some(Self::of_realms(platform, false));
        caps.core_realms = Some(Self::of_realms(platform, true));
        caps
    }

    /// The caps of one extension role's realms: the versions of the jars the
    /// modules' extensions lines pin. A reactor's modules share a realm, so
    /// they are the platform's.
    fn of_realms(platform: &LockPlatform, core: bool) -> Arc<Self> {
        let mut caps = Self::default();
        for jar in (platform.modules.iter()).flat_map(|module| &module.extensions) {
            if (core && !jar.role.is_core()) || (!core && !jar.role.is_build()) {
                continue;
            }
            let gav = &jar.gav;
            caps.record(gav.group.as_str(), gav.artifact.as_str(), gav.version());
        }
        Arc::new(caps)
    }

    /// The caps of a build extension's realm.
    pub(crate) fn realms(&self) -> Option<Arc<Self>> {
        self.realms.clone()
    }

    /// The caps of a launcher/core extension's realm.
    pub(crate) fn core_realms(&self) -> Option<Arc<Self>> {
        self.core_realms.clone()
    }

    /// The caps of `platform`'s plugin resolution, from its plugin tables:
    /// the rows and POMs their sets read, the versions their ranges took
    /// and the markers they read, and each plugin and build extension
    /// without a version held, for each module that builds with it, at the
    /// version it took.
    pub(crate) fn of_plugins(platform: &LockPlatform, origins: LockOrigins) -> Self {
        let mut caps = Self {
            realms: Some(Self::of_realms(platform, false)),
            core_realms: Some(Self::of_realms(platform, true)),
            origins: Some(origins),
            ..Self::default()
        };
        let Some(tables) = &platform.plugins else {
            return caps;
        };
        // A plugin's resolution reads the modules' models too, whose parent
        // ranges the modules record.
        let mut choices = Choices::default();
        let parents = (platform.modules.iter()).flat_map(|module| {
            let selected: Vec<&str> = (module.parent_ranges.iter())
                .map(|range| range.selected.as_str())
                .collect();
            (module.range_versions.iter()).filter(move |read| {
                let coordinate = format!("{}:{}:{}", read.group, read.artifact, read.version);
                selected.contains(&coordinate.as_str())
            })
        });
        (tables.range_versions.iter().chain(parents)).for_each(|read| choices.take(read));
        tables
            .metadata_versions
            .iter()
            .for_each(|marker| choices.mark(marker));
        let rows: HashMap<&rv_maven_types::ArtifactCoord, &rv_lock::LockArtifact> = (platform
            .artifacts)
            .iter()
            .map(|row| (&row.coordinate, row))
            .collect();
        for set in &tables.sets {
            choices.read((set.poms.iter()).filter_map(|coordinate| {
                let pin = platform.support_poms.get(coordinate)?;
                Some((
                    split_support_pom_coord(coordinate)?,
                    pin.origins().collect(),
                ))
            }));
            choices.read((set.artifacts.iter()).filter_map(|coordinate| {
                let gav = &coordinate.gav;
                let row = rows.get(coordinate)?;
                let coordinate = (gav.group.as_str(), gav.artifact.as_str(), gav.version());
                Some((coordinate, row.pom_origins().collect()))
            }));
        }
        caps.choices = Some(HashMap::from([(String::new(), choices)]));
        let sets = (tables.sets.iter()).filter(|set| set.role != PluginRole::Record);
        for set in sets.clone() {
            for coordinate in &set.artifacts {
                let gav = &coordinate.gav;
                caps.record(gav.group.as_str(), gav.artifact.as_str(), gav.version());
            }
            for (group, artifact, version) in set
                .poms
                .iter()
                .filter_map(|pom| split_support_pom_coord(pom))
            {
                caps.record(group, artifact, version);
            }
        }
        for read in &tables.range_versions {
            caps.record_listed(&read.group, &read.artifact, &read.version);
        }
        (platform.modules.iter())
            .flat_map(|module| &module.range_versions)
            .for_each(|read| caps.list_range(read));
        // The tables keep no parent range selections: a range that took a
        // POM a set reads as a parent or import took a parent's spelling.
        let poms: std::collections::BTreeSet<&str> = (sets.clone())
            .flat_map(|set| set.poms.iter().map(String::as_str))
            .collect();
        for read in &tables.range_versions {
            let coordinate = format!("{}:{}:{}", read.group, read.artifact, read.version);
            if poms.contains(coordinate.as_str())
                && let Ok(version) = Version::parse(&read.version)
            {
                let key = (read.group.clone(), read.artifact.clone());
                let parents = caps.parents.entry(key).or_default();
                if !parents.iter().any(|kept| kept.as_str() == version.as_str()) {
                    parents.push(version);
                }
            }
        }
        caps.record_markers(&tables.metadata_versions);
        caps.prefixes = (tables.prefixes.iter())
            .map(|named| {
                let origin = recorded_key(&named.repo_url);
                let (group, prefix) = (named.group.clone(), named.prefix.clone());
                (group, origin, prefix, named.artifact.clone())
            })
            .collect();
        let taken: std::collections::BTreeSet<String> = (tables.metadata_versions.iter())
            .filter(|read| read.kind == MetadataVersionKind::Release)
            .map(|read| format!("{}:{}:{}", read.group, read.artifact, read.version))
            .collect();
        let sets = sets.filter(|set| {
            matches!(
                set.role,
                PluginRole::Plugin | PluginRole::BuildExtension | PluginRole::VersionCheck
            )
        });
        for set in sets {
            let extension = set.role == PluginRole::BuildExtension;
            let taken = (set.coordinates.iter()).filter(|coordinate| taken.contains(*coordinate));
            for (key, version) in taken.filter_map(|coordinate| coordinate.rsplit_once(':')) {
                for module in &set.modules {
                    let held = caps
                        .held
                        .entry((module.clone(), extension, key.to_string()));
                    held.or_default().push(version.to_string());
                }
            }
        }
        caps
    }

    fn record_markers<'a>(&mut self, markers: impl IntoIterator<Item = &'a MetadataVersion>) {
        for marker in markers {
            self.record(&marker.group, &marker.artifact, &marker.version);
            let Ok(version) = Version::parse(&marker.version) else {
                continue;
            };
            let key = (marker.group.clone(), marker.artifact.clone(), marker.kind);
            self.markers.entry(key).or_default().push(version);
        }
    }

    /// The highest `kind` marker of `group:artifact` the lock records, in
    /// `mode`'s order, that `admits` accepts, if any.
    pub(crate) fn marker(
        &self,
        group: &str,
        artifact: &str,
        kind: MetadataVersionKind,
        mode: MavenMode,
        admits: impl Fn(&Version) -> bool,
    ) -> Option<&Version> {
        let recorded = self.markers_of(group, artifact, kind);
        (recorded.iter().filter(|version| admits(version))).max_by(|a, b| a.cmp_in(b, mode))
    }

    fn markers_of(&self, group: &str, artifact: &str, kind: MetadataVersionKind) -> &[Version] {
        let key = (group.to_string(), artifact.to_string(), kind);
        self.markers.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Records `read`, a range row of the platform's other resolution.
    pub(crate) fn list_range(&mut self, read: &RangeVersion) {
        let origins = match is_central_origin(&read.origin) {
            true => CENTRAL_ORIGINS.map(str::to_string).to_vec(),
            false => vec![recorded_key(&read.origin)],
        };
        let key = (read.group.clone(), read.artifact.clone());
        let others = self.others.entry(key).or_default();
        others.extend(
            origins
                .into_iter()
                .map(|origin| (read.version.clone(), origin)),
        );
        self.record_listed(&read.group, &read.artifact, &read.version);
    }

    /// Whether the lock records `version` of `group:artifact` for a range
    /// of the platform's other resolution and for none of this one, read
    /// by the module at `module`.
    pub(crate) fn of_the_other_resolution(
        &self,
        module: Option<&str>,
        (group, artifact): (&str, &str),
        version: &str,
    ) -> bool {
        let key = (group.to_string(), artifact.to_string());
        let names = |rows: Option<&Vec<(String, String)>>| {
            (rows.into_iter().flatten()).any(|(listed, _)| listed == version)
        };
        let own = (self.choices.as_ref()).and_then(|choices| {
            choices
                .get(Self::chooser(choices, module)?)?
                .taken
                .get(&key)
        });
        names(self.others.get(&key)) && !names(self.listed.get(&key)) && !names(own)
    }

    fn record(&mut self, group: &str, artifact: &str, version: &str) {
        // A SNAPSHOT build is listed under its base version.
        let base = snapshot_base_version(version);
        self.record_listed(group, artifact, base.as_deref().unwrap_or(version));
    }

    /// [`Self::record`] of a version as a listing spells it, which may be a
    /// SNAPSHOT's timestamped build.
    fn record_listed(&mut self, group: &str, artifact: &str, version: &str) {
        let Ok(version) = Version::parse(version) else {
            return;
        };
        let key = (group.to_string(), artifact.to_string());
        let versions = self.versions.entry(key).or_default();
        if !versions
            .iter()
            .any(|held| held.as_str() == version.as_str())
        {
            versions.push(version);
        }
    }

    /// The versions a replay offers a range `req` of `group:artifact` that
    /// the module at `module` declares or reads, by the key of the origin
    /// whose list named them: its own listing where it lost, else the
    /// versions in it that the ranges of any module or plugin recorded, as
    /// the exported repository lists them for every module and plugin that
    /// reads the repository. `None` for caps that keep no such record, as a realm's,
    /// where listings are read and capped. `Some` and empty where the lock
    /// records nothing for this use.
    pub(crate) fn recorded_lists(
        &self,
        module: Option<&str>,
        (group, artifact): (&str, &str),
        (req, reactor): (&VersionReq, Option<&Version>),
        mode: MavenMode,
    ) -> Option<BTreeMap<String, Vec<String>>> {
        let choices = self.choices.as_ref()?;
        let module = Self::chooser(choices, module)?;
        let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let Some(own) = choices.get(module) else {
            return Some(lists);
        };
        let key = (group.to_string(), artifact.to_string());
        let lost = (key.0.clone(), key.1.clone(), req.to_string());
        for (origin, versions) in own.lost.get(&lost).into_iter().flatten() {
            lists
                .entry(origin.clone())
                .or_default()
                .extend(versions.iter().cloned());
        }
        let mut top: Option<Version> = reactor.cloned();
        let listed = (self.listed.get(&key).into_iter().flatten())
            .chain(own.taken.get(&key).into_iter().flatten())
            .chain(self.others.get(&key).into_iter().flatten());
        for (version, origin) in listed {
            let Ok(parsed) = Version::parse(version) else {
                continue;
            };
            if req.matches_in(&parsed, mode) {
                lists
                    .entry(origin.clone())
                    .or_default()
                    .push(version.clone());
                if top
                    .as_ref()
                    .is_none_or(|top| parsed.cmp_in(top, mode).is_gt())
                {
                    top = Some(parsed);
                }
            }
        }
        for lost in self.lost.get(&key).into_iter().flatten() {
            let Ok(range) = VersionReq::parse_in(&lost.range, mode) else {
                continue;
            };
            let pinned = |version: &str| {
                let coordinate = format!("{group}:{artifact}:{version}");
                self.has_row(group, artifact, version)
                    || self.pinned_poms.contains(&coordinate)
                    || self.lost_poms.contains_key(&coordinate)
            };
            for version in lost.selected(&range, mode, pinned) {
                if Version::parse(version).is_ok_and(|v| req.matches_in(&v, mode)) {
                    lists
                        .entry(lost.origin.clone())
                        .or_default()
                        .push(version.to_string());
                }
            }
        }
        // For the plugin tables, whose ranges record the version taken
        // alone: the versions below it, or below the one the reactor gave,
        // that they pin and do not mark lost, by the origins that served
        // them.
        let lost_range = own.lost.contains_key(&lost);
        for (version, origins) in (own.read.get(&key).into_iter().flatten()).filter(|_| !lost_range)
        {
            let below = Version::parse(version).is_ok_and(|parsed| {
                req.matches_in(&parsed, mode)
                    && top
                        .as_ref()
                        .is_some_and(|top| parsed.cmp_in(top, mode).is_lt())
            });
            if below {
                for origin in origins {
                    lists
                        .entry(origin.clone())
                        .or_default()
                        .push(version.clone());
                }
            }
        }
        for versions in lists.values_mut() {
            versions.sort();
            versions.dedup();
        }
        Some(lists)
    }

    /// The version a replay takes for the `kind` marker of `group:artifact`
    /// that the module at `module` reads: the one it recorded, the highest
    /// in `mode`'s order where it recorded several. As
    /// [`Self::recorded_lists`], `None` for caps that keep no such record and
    /// `Some(None)` where the lock records none for this use.
    pub(crate) fn recorded_marker(
        &self,
        module: Option<&str>,
        (group, artifact): (&str, &str),
        kind: MetadataVersionKind,
        mode: MavenMode,
    ) -> Option<Option<&Version>> {
        let choices = self.choices.as_ref()?;
        let module = Self::chooser(choices, module)?;
        let key = (group.to_string(), artifact.to_string(), kind);
        Some(
            (choices.get(module))
                .and_then(|own| own.markers.get(&key))
                .and_then(|versions| versions.iter().max_by(|a, b| a.cmp_in(b, mode))),
        )
    }

    /// The key of `choices` that holds the choices of a use the module at
    /// `module` reads: the plugin tables' one for every module.
    /// The plugins the lock records the group metadata of `group` at the
    /// repository `url` as naming `prefix`.
    pub(crate) fn prefixed<'a>(
        &'a self,
        group: &'a str,
        url: &str,
        prefix: &'a str,
    ) -> impl Iterator<Item = &'a str> {
        let origin = self.origin_key(url);
        (self.prefixes.iter())
            .filter(move |(of_group, of_origin, named, _)| {
                of_group == group && Some(of_origin) == origin.as_ref() && named == prefix
            })
            .map(|(.., artifact)| artifact.as_str())
    }

    /// The keys of the origins whose lists the lock records as naming
    /// `version` of `group:artifact` for a range of the module at `module`:
    /// `None` for caps that keep no such record.
    pub(crate) fn taken_origins(
        &self,
        module: Option<&str>,
        (group, artifact): (&str, &str),
        version: &str,
    ) -> Option<Vec<String>> {
        let choices = self.choices.as_ref()?;
        let own = choices.get(Self::chooser(choices, module)?);
        let taken = own.and_then(|own| own.taken.get(&(group.to_string(), artifact.to_string())));
        let origins = (taken.into_iter().flatten()).filter(|(taken, _)| taken == version);
        Some(origins.map(|(_, origin)| origin.clone()).collect())
    }

    fn chooser<'a>(choices: &HashMap<String, Choices>, module: Option<&'a str>) -> Option<&'a str> {
        match module {
            _ if choices.contains_key("") => Some(""),
            module => module,
        }
    }

    /// The key of the origin the lock records for a repository at `url`.
    pub(crate) fn origin_key(&self, url: &str) -> Option<String> {
        self.origins.as_ref()?.key(url)
    }

    /// Whether a replay offers each use of a range the choice the lock
    /// records for it, rather than capping a listing.
    pub(crate) fn replays_choices(&self) -> bool {
        self.choices.is_some()
    }

    /// The versions the caps of a realm offer the range `req` of
    /// `group:artifact`: those of the jars the lock records for the realm.
    /// Empty for caps that record each use, and for a range that took no
    /// jar into the realm, which reads its listing.
    pub(crate) fn realm_versions(
        &self,
        (group, artifact): (&str, &str),
        req: &VersionReq,
        mode: MavenMode,
    ) -> Vec<String> {
        let recorded = (self.versions).get(&(group.to_string(), artifact.to_string()));
        (recorded.into_iter().flatten())
            .filter(|locked| self.choices.is_none() && req.matches_in(locked, mode))
            .map(|locked| locked.as_str().to_string())
            .collect()
    }

    /// Whether a replay offers a range every version the lock's modules
    /// record that a list named for it. The plugin tables record the
    /// version a range took alone.
    pub(crate) fn replays_lists(&self) -> bool {
        (self.choices.as_ref()).is_some_and(|choices| !choices.contains_key(""))
    }

    /// Whether the lock has an artifact row of `version` of
    /// `group:artifact`.
    pub(crate) fn has_row(&self, group: &str, artifact: &str, version: &str) -> bool {
        let base = snapshot_base_version(version).unwrap_or_else(|| version.to_string());
        (self.rows).contains(&(group.to_string(), artifact.to_string(), base))
    }

    /// The highest version of `group:artifact` the lock records, in `mode`'s
    /// order, that `admits` accepts, if any.
    pub(crate) fn cap(
        &self,
        group: &str,
        artifact: &str,
        mode: MavenMode,
        admits: impl Fn(&Version) -> bool,
    ) -> Option<&Version> {
        let versions = (self.versions).get(&(group.to_string(), artifact.to_string()))?;
        (versions.iter().filter(|version| admits(version))).max_by(|a, b| a.cmp_in(b, mode))
    }

    /// Whether raeva.lock pins the support POM of `coordinate`,
    /// `groupId:artifactId:version`, and does not mark it lost. A replay
    /// marks no such POM lost: where a version a range read below the one
    /// it took decides the graph, the sync that wrote the lock pinned what
    /// the module read, for the replay to read it again.
    pub(crate) fn pins_pom(&self, coordinate: &str) -> bool {
        self.pinned_poms.contains(coordinate)
    }

    /// The pin of the POM of `coordinate`, `groupId:artifactId:version`,
    /// where raeva.lock records that only nodes that lost mediation read it.
    pub(crate) fn lost_pom(&self, coordinate: &str) -> Option<&rv_maven_types::Sha256> {
        self.lost_poms.get(coordinate)
    }

    /// Whether a listed `version` of `group:artifact` may be chosen for
    /// `req`: the lock records that very spelling. Nothing published since
    /// moves a replayed range, and [`Self::order_taken`] keeps the order
    /// the whole listing gives equal spellings from moving it. A range
    /// that matches no locked version is not capped.
    pub(crate) fn admits(
        &self,
        group: &str,
        artifact: &str,
        req: &VersionReq,
        version: &Version,
        mode: MavenMode,
    ) -> bool {
        let Some(recorded) = (self.versions).get(&(group.to_string(), artifact.to_string())) else {
            return true;
        };
        if !recorded.iter().any(|locked| req.matches_in(locked, mode)) {
            return true;
        }
        recorded
            .iter()
            .any(|other| other.as_str() == version.as_str())
    }

    /// Move the spelling of `group:artifact` a range took, as the lock
    /// records, to the place among the others of `listing`, sorted as Maven
    /// lists them, that compare equal where a range takes it: the first
    /// when `first`, else the last. The order of equal spellings changes as
    /// a listing grows, and the others stay, as Maven reads their POMs too.
    pub(crate) fn order_taken<T>(
        &self,
        (group, artifact): (&str, &str),
        listing: &mut [T],
        version: impl Fn(&T) -> &Version,
        mode: MavenMode,
        first: bool,
    ) {
        let taken = self.markers_of(group, artifact, MetadataVersionKind::Range);
        self.order(taken, listing, version, mode, first);
    }

    /// [`Self::order_taken`] for a parent range, which takes the last of
    /// equal spellings, at the spelling a parent range took.
    pub(crate) fn order_parent_taken(
        &self,
        (group, artifact): (&str, &str),
        listing: &mut [Version],
        mode: MavenMode,
    ) {
        let key = (group.to_string(), artifact.to_string());
        let taken = self.parents.get(&key).map_or(&[][..], Vec::as_slice);
        self.order(taken, listing, |version| version, mode, false);
    }

    /// Two spellings taken among one set of equal ones, by uses whose
    /// listings ordered it apart, leave its order as listed.
    fn order<T>(
        &self,
        taken: &[Version],
        listing: &mut [T],
        version: impl Fn(&T) -> &Version,
        mode: MavenMode,
        first: bool,
    ) {
        for spelling in taken {
            let equal = |item: &T| version(item).cmp_in(spelling, mode).is_eq();
            let Some(start) = listing.iter().position(equal) else {
                continue;
            };
            let end = start
                + (listing[start..].iter())
                    .take_while(|item| equal(item))
                    .count();
            let group = &listing[start..end];
            let position = |taken: &Version| {
                (group.iter()).position(|item| version(item).as_str() == taken.as_str())
            };
            let Some(at) = position(spelling).map(|at| start + at) else {
                continue;
            };
            if taken
                .iter()
                .filter(|other| position(other).is_some())
                .count()
                > 1
            {
                continue;
            }
            let place = if first { start } else { end - 1 };
            if at != place {
                match first {
                    true => listing[start..=at].rotate_right(1),
                    false => listing[at..end].rotate_left(1),
                }
            }
        }
    }

    /// Whether a range that took `version` of `group:artifact` took it
    /// among listed spellings that compare equal, as the lock records,
    /// where [`Self::admits`] left the others of `listed` out.
    pub(crate) fn tied(
        &self,
        group: &str,
        artifact: &str,
        version: &Version,
        listed: &IndexSet<String>,
        mode: MavenMode,
    ) -> bool {
        let taken = self.markers_of(group, artifact, MetadataVersionKind::Range);
        taken.iter().any(|taken| taken.as_str() == version.as_str())
            && (self.replays_choices()
                || (listed.iter()).any(|other| {
                    other != version.as_str()
                        && Version::parse(other)
                            .is_ok_and(|other| other.cmp_in(version, mode).is_eq())
                }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `alpha` and `0` are one version in Maven 3.9 and two in 3.10, which
    /// sorts `alpha` below `0`: the caps keep both spellings.
    #[test]
    fn versions_equal_in_one_mode_are_both_kept() {
        let mut caps = VersionCaps::default();
        for version in ["alpha", "0"] {
            caps.record("g", "a", version);
        }
        let req = VersionReq::parse("[0,1)").unwrap();
        let cap = caps.cap("g", "a", MavenMode::Maven310, |locked| {
            req.matches_in(locked, MavenMode::Maven310)
        });
        assert_eq!(cap.map(Version::as_str), Some("0"));
        assert!(!caps.admits(
            "g",
            "a",
            &req,
            &Version::parse("0.9").unwrap(),
            MavenMode::Maven310
        ));
    }

    #[test]
    fn a_range_is_capped_at_the_highest_locked_version_it_matches() {
        let mut caps = VersionCaps::default();
        for version in ["1.2", "2.0", "3.1-SNAPSHOT"] {
            caps.record("g", "a", version);
        }
        caps.record("g", "b", "9");
        let admits = |req: &str, version: &str| {
            let req = VersionReq::parse(req).unwrap();
            caps.admits(
                "g",
                "a",
                &req,
                &Version::parse(version).unwrap(),
                MavenMode::Maven39,
            )
        };
        assert!(admits("[1,2)", "1.2") && admits("[2,3)", "2.0"));
        // Neither a version above nor one below a locked one is offered,
        // nor another spelling of one.
        assert!(!admits("[1,2)", "1.3") && !admits("[1,2)", "1.1"));
        assert!(!admits("[1,2)", "1.2-ga"));
        assert!(admits("[1,)", "3.1-SNAPSHOT") && !admits("[1,)", "3.2"));
        // A range that matches no locked version, or a coordinate the lock
        // lacks, is offered every listed version.
        assert!(admits("[4,5)", "4.9"));
        let req = VersionReq::parse("[1,2)").unwrap();
        assert!(caps.admits(
            "g",
            "c",
            &req,
            &Version::parse("1.9").unwrap(),
            MavenMode::Maven39
        ));
    }

    /// A build extension's realm is capped at the jars the extensions
    /// lines pin, and those caps leave a dependency's range alone.
    #[test]
    fn an_extension_jar_caps_only_a_realm() {
        let mut module =
            rv_lock::LockModule::new("pom.xml", rv_maven_types::Gav::new("t", "app", "1"), "jar");
        module.extensions.push(rv_lock::ExtensionJar {
            gav: rv_maven_types::Gav::new("g", "a", "1"),
            classifier: None,
            sha256: rv_maven_types::Sha256::from_bytes(b"a"),
            role: rv_lock::ExtensionRole::Build,
        });
        let mut platform = LockPlatform::new("linux-x86_64".parse().unwrap(), String::new());
        platform.modules.push(module);
        let req = VersionReq::parse("[1,)").unwrap();
        let two = Version::parse("2").unwrap();
        for caps in [
            VersionCaps::of(&platform, LockOrigins::for_root(std::path::Path::new("/"))),
            VersionCaps::of_plugins(&platform, LockOrigins::for_root(std::path::Path::new("/"))),
        ] {
            assert!(caps.admits("g", "a", &req, &two, MavenMode::Maven39));
            let realms = caps.realms().unwrap();
            assert!(!realms.admits("g", "a", &req, &two, MavenMode::Maven39));
        }
    }

    #[test]
    fn another_module_reads_the_exported_versions_of_a_losing_range() {
        let module = |name: &str| {
            rv_lock::LockModule::new(name, rv_maven_types::Gav::new("g", name, "1"), "jar")
        };
        let mut app = module("app");
        app.packages.push(rv_lock::LockModulePackage::new(
            rv_maven_types::ArtifactCoord::new("g", "x", "2", "jar", None),
            None,
        ));
        app.evicted_ranges.push(rv_lock::EvictedRange {
            group: "g".into(),
            artifact: "x".into(),
            range: "[2,5)".into(),
            origin: CENTRAL_ORIGINS[0].into(),
            versions: vec!["2".into(), "3".into(), "4".into()],
        });
        let mut platform = LockPlatform::new("linux-x86_64".parse().unwrap(), String::new());
        platform.modules = vec![app, module("other")];
        let mut caps = VersionCaps::of(&platform, LockOrigins::for_root(std::path::Path::new("/")));
        caps.pinned_poms.insert("g:x:3".into());
        let versions = |mode, range| {
            let req = VersionReq::parse(range).unwrap();
            caps.recorded_lists(Some("other"), ("g", "x"), (&req, None), mode)
                .unwrap()
        };
        let origin = CENTRAL_ORIGINS[0];
        assert_eq!(versions(MavenMode::Maven39, "[1,5)")[origin], ["2", "3"]);
        assert_eq!(
            versions(MavenMode::Maven310, "[1,5)")[origin],
            ["2", "3", "4"]
        );
        assert_eq!(versions(MavenMode::Maven310, "[2,3)")[origin], ["2"]);

        // A second module saw the same range but kept x:1, outside it.
        // Its listing must keep both pinned candidates even without a winner.
        let mut second = module("second");
        second.evicted_ranges = platform.modules[0].evicted_ranges.clone();
        second.packages.push(rv_lock::LockModulePackage::new(
            rv_maven_types::ArtifactCoord::new("g", "x", "1", "jar", None),
            None,
        ));
        platform.modules = vec![second, module("other")];
        let mut caps = VersionCaps::of(&platform, LockOrigins::for_root(std::path::Path::new("/")));
        caps.pinned_poms.insert("g:x:2".into());
        caps.pinned_poms.insert("g:x:3".into());
        let req = VersionReq::parse("[2,5)").unwrap();
        let lists = caps
            .recorded_lists(Some("other"), ("g", "x"), (&req, None), MavenMode::Maven39)
            .unwrap();
        assert_eq!(lists[origin], ["2", "3"]);
    }

    /// A module's caps hold what the plugin tables' ranges recorded and the
    /// tables' caps what the modules' did, under either name of Maven
    /// Central: the export writes one list.
    #[test]
    fn the_caps_hold_the_range_rows_of_the_other_resolution() {
        let read = |version: &str, origin: &str| RangeVersion {
            group: "t".to_string(),
            artifact: "lib".to_string(),
            version: version.to_string(),
            origin: origin.to_string(),
        };
        let mut module =
            rv_lock::LockModule::new("pom.xml", rv_maven_types::Gav::new("t", "app", "1"), "jar");
        module.range_versions = vec![read("1", CENTRAL_ORIGINS[0])];
        let mut tables =
            rv_lock::PluginFiles::new(rv_maven_types::Sha256::from_bytes(b"inputs")).tables;
        tables.range_versions = vec![read("2", CENTRAL_ORIGINS[1])];
        let mut platform = LockPlatform::new("linux-x86_64".parse().unwrap(), String::new());
        platform.modules.push(module);
        let origins = || LockOrigins::for_root(std::path::Path::new("/"));
        let mut of_modules = VersionCaps::of(&platform, origins());
        of_modules.list_range(&tables.range_versions[0]);
        platform.plugins = Some(tables);
        let of_tables = VersionCaps::of_plugins(&platform, origins());
        let req = VersionReq::parse("[1,3)").unwrap();
        for (caps, module, own) in [(of_modules, "pom.xml", 0), (of_tables, "", 1)] {
            let lists = |req| {
                caps.recorded_lists(Some(module), ("t", "lib"), (&req, None), MavenMode::Maven39)
                    .unwrap()
            };
            let both = lists(req.clone());
            for (index, origin) in CENTRAL_ORIGINS.iter().enumerate() {
                let held: &[&str] = if index == own {
                    &["1", "2"]
                } else {
                    &[["2"], ["1"]][own]
                };
                assert_eq!(both[*origin], held, "{origin}");
            }
            assert!(lists(VersionReq::parse("[3,4)").unwrap()).is_empty());
        }
    }

    /// Of two locked spellings that compare equal, a range is offered both,
    /// with the one the lock records a range took where the collector
    /// takes it, and replays its tie where the listing holds another.
    #[test]
    fn a_tie_is_offered_the_spelling_a_range_took() {
        let mut caps = VersionCaps::default();
        caps.record("g", "a", "1.0-alpha-1");
        let taken = MetadataVersion {
            group: "g".to_string(),
            artifact: "a".to_string(),
            kind: MetadataVersionKind::Range,
            version: "1.0-a1".to_string(),
        };
        caps.record_markers([&taken]);
        let req = VersionReq::parse("[1.0-alpha-1,2.0)").unwrap();
        for mode in [MavenMode::Maven39, MavenMode::Maven310] {
            let admits = |version: &str| {
                caps.admits("g", "a", &req, &Version::parse(version).unwrap(), mode)
            };
            assert!(admits("1.0-a1") && admits("1.0-alpha-1"), "{mode:?}");
            for first in [true, false] {
                let mut listing: Vec<_> = ["0.1", "1.0-a1", "1.0-alpha-1", "1.5"]
                    .map(|version| Version::parse(version).unwrap())
                    .into();
                caps.order_taken(("g", "a"), &mut listing, |version| version, mode, first);
                let spelled: Vec<_> = listing.iter().map(Version::as_str).collect();
                let tie = match first {
                    true => ["1.0-a1", "1.0-alpha-1"],
                    false => ["1.0-alpha-1", "1.0-a1"],
                };
                assert_eq!(spelled, ["0.1", tie[0], tie[1], "1.5"], "{mode:?}");
            }
            // Two uses that took both spellings leave them as listed.
            let mut both = VersionCaps::default();
            let alpha = MetadataVersion {
                version: "1.0-alpha-1".to_string(),
                ..taken.clone()
            };
            both.record_markers([&taken, &alpha]);
            let mut listing: Vec<_> = ["1.0-alpha-1", "1.0-a1"]
                .map(|version| Version::parse(version).unwrap())
                .into();
            both.order_taken(("g", "a"), &mut listing, |version| version, mode, true);
            let spelled: Vec<_> = listing.iter().map(Version::as_str).collect();
            assert_eq!(spelled, ["1.0-alpha-1", "1.0-a1"], "{mode:?}");
            let a1 = Version::parse("1.0-a1").unwrap();
            let listed = |versions: &[&str]| versions.iter().map(|v| v.to_string()).collect();
            assert!(caps.tied(
                "g",
                "a",
                &a1,
                &listed(&["0.1", "1.0-alpha-1", "1.0-a1"]),
                mode
            ));
            assert!(!caps.tied("g", "a", &a1, &listed(&["0.1", "1.0-a1"]), mode));
            let alpha = Version::parse("1.0-alpha-1").unwrap();
            assert!(!caps.tied("g", "a", &alpha, &listed(&["1.0-alpha-1", "1.0-a1"]), mode));
        }
    }
}
