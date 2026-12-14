//! `raeva lock diff --check`: the rules a new lock is held to against the
//! base lock, over every file each target of the new lock pins.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::rc::Rc;

use rv_config::{LockPolicy, PolicyRule, Repinned};
use rv_lock::{
    CENTRAL_ORIGINS, LockPlatform, Lockfile, PinnedRow, compared_origin, recorded_key,
    redact_origin,
};
use rv_maven_types::{Digest, HashAlgorithm};
use serde::Serialize;

use super::{LockDiffReport, PackageKey};
use crate::commands::lock_adapter::file_purl;
use crate::output::Human;

/// What the check found, as `check` in the JSON output.
#[derive(Serialize)]
pub(super) struct CheckReport {
    /// The policy file, or `None` for the default policy.
    policy: Option<String>,
    /// The ids of the rules that were on.
    rules: Vec<&'static str>,
    violations: Vec<Violation>,
    /// Maven Central's names, when the two locks record both, which the
    /// rules compare as one origin.
    central_names: Vec<&'static str>,
}

impl CheckReport {
    pub(super) fn failed(&self) -> usize {
        self.violations.len()
    }
}

#[derive(Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    platform: String,
    /// The module's POM path, for a file a module reads.
    module: Option<String>,
    /// The role and coordinates of a plugin set, or the key of a recording,
    /// for a file a set reads.
    plugin: Option<String>,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct CauseRef {
    kind: &'static str,
    pom: String,
    old_versions: Vec<String>,
    new_versions: Vec<String>,
}

#[derive(Serialize)]
struct Violation {
    rule: &'static str,
    /// `failed` where the locks show the rule broken, `unknown` where they
    /// cannot show it kept, which fails it too.
    outcome: &'static str,
    /// `group:artifact:version:extension[:classifier]`, with the timestamped
    /// version of a snapshot build.
    coordinate: String,
    /// The purl `raeva vuln` and `changes[].purl` name the file's package
    /// by; for a file no module package reads, its extension stands for
    /// the type.
    purl: Option<String>,
    /// The SHA-256 the new lock pins for the file, `None` where its places
    /// pin different bytes or none.
    sha256: Option<String>,
    /// The file below a repository root.
    path: String,
    /// `file` for an artifact row's file, `pom` for its companion POM,
    /// `support_pom` for a parent or BOM, `extension_jar` for a build
    /// extension's jar, `system` for a system-scoped file of the project.
    file: &'static str,
    /// The digests or redacted origins of the base lock, empty for a new
    /// origin.
    old: Vec<String>,
    new: Vec<String>,
    places: Vec<Place>,
    causes: Vec<CauseRef>,
    /// Whether the origins differ in a part that is not shown: an origin in
    /// `old` or `new` prints as another origin of the locks does.
    unshown_difference: bool,
    /// Every origin the base lock records for the file, with ids.
    old_origins: Vec<OriginIds>,
    /// Every origin the new lock records for the file, with ids.
    new_origins: Vec<OriginIds>,
    hint: Hint,
}

/// An origin as shown, with the ids `[metadata] repo_ids` gives it: labels
/// a POM or settings file chose, which grant no access.
#[derive(Serialize)]
struct OriginIds {
    origin: String,
    ids: Vec<String>,
}

impl OriginIds {
    fn line(&self) -> String {
        match &self.ids[..] {
            [] => self.origin.clone(),
            [id] => format!("{} (id {id})", self.origin),
            ids => format!("{} (ids {})", self.origin, ids.join(", ")),
        }
    }
}

/// What accepts a violation: the `[policy]` key, the TOML to merge into
/// the base branch's raeva.toml, `None` where no value can be given, and
/// what it accepts.
#[derive(Serialize, Clone, PartialEq, Eq)]
struct Hint {
    key: Option<&'static str>,
    toml: Option<String>,
    text: String,
}

/// One file a target pins, as the check compares it.
struct Pin<'a> {
    path: String,
    /// The row: an artifact row's coordinate, with the `-SNAPSHOT` version
    /// of a snapshot build, a support POM's `group:artifact:version`, a
    /// system file's path.
    row: String,
    coordinate: String,
    file: &'static str,
    digests: BTreeSet<Digest>,
    /// The row's `repo_url`, where it has one, by [`compared_origin`].
    primary: Option<String>,
    /// The origins the row itself records for the file, by [`compared_origin`]:
    /// a companion POM's `pom_repo_urls`, else the row's.
    own: BTreeSet<String>,
    /// Every origin recorded for the file, `own` and those the plugin
    /// tables add, by [`compared_origin`].
    origins: BTreeSet<String>,
    /// The row's `repo_url` by [`recorded_key`], which the output lists
    /// first: `pom_repo_urls` and `other_repo_urls` are sorted sets.
    recorded_primary: Option<String>,
    /// `own` by [`recorded_key`].
    recorded_own: BTreeSet<String>,
    /// `origins` by [`recorded_key`], as the output lists them.
    recorded: BTreeSet<String>,
    /// Whether the file's name can be redeployed: a plain `-SNAPSHOT`
    /// file. A timestamped build names one file for good.
    snapshot: bool,
    /// Build reader lists and package URLs only when reporting a violation.
    details: &'a dyn Fn() -> Details,
}

struct Details {
    places: Vec<Place>,
    /// The module packages that read the row.
    packages: Vec<PackageRead>,
    /// See [`Violation::purl`].
    purl: Option<String>,
}

/// A module's package, `group:artifact:type[:classifier]` at `version`,
/// on a platform, as the diff's `changes` name it.
#[derive(Clone)]
struct PackageRead {
    platform: String,
    module: String,
    package: String,
    version: String,
    purl: Option<String>,
}

/// What the base lock records of one file.
#[derive(Clone, Default)]
struct Seen {
    digests: BTreeSet<Digest>,
    primaries: BTreeSet<String>,
    owns: BTreeSet<String>,
    origins: BTreeSet<String>,
    recorded_primaries: BTreeSet<String>,
    recorded_owns: BTreeSet<String>,
    recorded: BTreeSet<String>,
}

impl Seen {
    fn add(&mut self, pin: &Pin<'_>) {
        self.digests.extend(pin.digests.iter().cloned());
        self.primaries.extend(pin.primary.iter().cloned());
        self.owns.extend(pin.own.iter().cloned());
        self.origins.extend(pin.origins.iter().cloned());
        self.recorded_owns.extend(pin.recorded_own.iter().cloned());
        (self.recorded_primaries).extend(pin.recorded_primary.iter().cloned());
        self.recorded.extend(pin.recorded.iter().cloned());
    }

    /// The origins as recorded, those recorded first ahead of the others.
    fn listed(&self) -> Vec<String> {
        let rest = self.recorded.difference(&self.recorded_primaries);
        (self.recorded_primaries.iter().chain(rest))
            .cloned()
            .collect()
    }
}

impl Pin<'_> {
    /// The file, as the bytes rule identifies it: a system file's path is
    /// the project's, not a repository's.
    fn file_key(&self) -> String {
        match self.file {
            "system" => format!("\0{}", self.path),
            _ => self.path.clone(),
        }
    }

    /// The row, as the origin rules identify it: one file can be both an
    /// artifact's companion POM and a support POM, or the file of two
    /// coordinates, each row with its own `repo_url`, and a SNAPSHOT row
    /// keeps its origin when it resolves to a newer build.
    fn row_key(&self) -> RowKey {
        (self.file, self.row.clone())
    }
}

fn shown(origin: &str) -> String {
    if origin.is_empty() {
        "(no recorded origin)".to_string()
    } else {
        redact_origin(origin)
    }
}

fn pin_listed(pin: &Pin<'_>) -> Vec<String> {
    let rest =
        (pin.recorded.iter()).filter(|origin| Some(*origin) != pin.recorded_primary.as_ref());
    (pin.recorded_primary.iter().chain(rest)).cloned().collect()
}

/// Each file `platform` pins: every artifact row's file and companion POM,
/// plugin rows included, every support POM, and every build extension jar,
/// with the modules and plugin sets that read it.
fn for_each_pin(platform: &LockPlatform, mut visit: impl FnMut(Pin<'_>)) {
    let id = platform.platform.to_string();
    let place = |module: Option<&str>, plugin: Option<String>| Place {
        platform: id.clone(),
        module: module.map(str::to_string),
        plugin,
    };
    let sets = platform.plugins.as_ref().map(|tables| &tables.sets[..]);
    let sets = sets.unwrap_or_default();
    let shared = platform
        .plugins
        .as_ref()
        .map(|tables| (&tables.shared_origins, &tables.shared_without_pom));
    let shared_poms = (platform.plugins.as_ref()).map(|tables| &tables.shared_pom_origins);
    let index = OnceCell::new();
    let readers = || {
        index.get_or_init(|| {
            // Who reads each row, indexed once: a lock has thousands of rows.
            let mut readers: HashMap<
                &rv_maven_types::ArtifactCoord,
                Vec<(&str, &rv_lock::LockModulePackage)>,
            > = HashMap::new();
            let mut support_readers: HashMap<&str, Vec<Place>> = HashMap::new();
            for module in &platform.modules {
                for package in &module.packages {
                    if let Some(coordinate) = package.repository_file() {
                        readers
                            .entry(coordinate)
                            .or_default()
                            .push((module.path.as_str(), package));
                    }
                }
                for key in &module.support_poms {
                    (support_readers.entry(key.as_str()).or_default())
                        .push(place(Some(&module.path), None));
                }
            }
            let mut set_readers: HashMap<&rv_maven_types::ArtifactCoord, Vec<Place>> =
                HashMap::new();
            for set in sets {
                // A recording names no coordinates, so its key names it.
                let name = match set.coordinates.is_empty() {
                    true => format!("{} {}", set.role.as_str(), set.key),
                    false => format!("{} {}", set.role.as_str(), set.coordinates.join(", ")),
                };
                for coordinate in &set.artifacts {
                    (set_readers.entry(coordinate).or_default())
                        .push(place(None, Some(name.clone())));
                }
                for key in &set.poms {
                    (support_readers.entry(key.as_str()).or_default())
                        .push(place(None, Some(name.clone())));
                }
            }
            (readers, support_readers, set_readers)
        })
    };
    for file in platform.pinned_files() {
        let own: BTreeSet<String> = file.origins.iter().map(|o| recorded_key(o)).collect();
        let mut recorded = own.clone();
        let (kind, row_id, primary, digests) = match file.row {
            PinnedRow::File(row) | PinnedRow::Pom(row) => {
                let pom = matches!(file.row, PinnedRow::Pom(_));
                if let Some((all, without_pom)) = shared
                    && let Some(extra) = all.get(&row.coordinate)
                {
                    let skip = (without_pom.get(&row.coordinate)).filter(|_| pom);
                    recorded.extend(
                        (extra.iter())
                            .filter(|origin| skip.is_none_or(|skip| !skip.contains(*origin)))
                            .map(|origin| recorded_key(origin)),
                    );
                }
                let primary =
                    (!pom || row.pom_repo_urls.is_empty()).then(|| recorded_key(&row.repo_url));
                let digests: BTreeSet<Digest> = if pom {
                    BTreeSet::from([Digest::Sha256(file.pin.clone())])
                } else {
                    row.checksums.iter().cloned().collect()
                };
                let kind = if pom { "pom" } else { "file" };
                (kind, row.coordinate.to_string(), primary, digests)
            }
            PinnedRow::Support(key, pin) => {
                let extra = shared_poms.and_then(|all| all.get(key));
                recorded.extend(extra.into_iter().flatten().map(|o| recorded_key(o)));
                let primary = Some(recorded_key(&pin.repo_url));
                let digests = BTreeSet::from([Digest::Sha256(file.pin.clone())]);
                ("support_pom", key.to_string(), primary, digests)
            }
        };
        let path = file.path();
        visit(Pin {
            snapshot: rv_maven_types::layout::is_mutable_snapshot_path(&path),
            path,
            row: row_id,
            coordinate: file.key.to_string(),
            file: kind,
            digests,
            primary: primary.as_deref().map(compared_origin),
            own: own.iter().map(|origin| compared_origin(origin)).collect(),
            origins: recorded
                .iter()
                .map(|origin| compared_origin(origin))
                .collect(),
            recorded_primary: primary,
            recorded_own: own,
            recorded,
            details: &|| {
                let (modules, support, plugins) = readers();
                match file.row {
                    PinnedRow::File(row) | PinnedRow::Pom(row) => {
                        let reads = modules.get(&row.coordinate).map_or(&[][..], Vec::as_slice);
                        let mut places: Vec<_> = reads
                            .iter()
                            .map(|(module, _)| place(Some(module), None))
                            .collect();
                        places.extend(plugins.get(&row.coordinate).into_iter().flatten().cloned());
                        let packages: Vec<_> = reads
                            .iter()
                            .map(|(module, package)| PackageRead {
                                platform: id.clone(),
                                module: (*module).to_owned(),
                                package: PackageKey::of(package).coordinate(),
                                version: row.file_version(),
                                purl: crate::commands::lock_adapter::vulnerability_purl(package),
                            })
                            .collect();
                        let purl = packages
                            .iter()
                            .find_map(|read| read.purl.clone())
                            .or_else(|| file_purl(&row.coordinate));
                        Details {
                            places,
                            packages,
                            purl,
                        }
                    }
                    PinnedRow::Support(key, _) => {
                        let purl = match key.split(':').collect::<Vec<_>>()[..] {
                            [group, artifact, version] => {
                                file_purl(&rv_maven_types::ArtifactCoord::new(
                                    group, artifact, version, "pom", None,
                                ))
                            }
                            _ => None,
                        };
                        Details {
                            places: support.get(key).cloned().unwrap_or_default(),
                            packages: Vec::new(),
                            purl,
                        }
                    }
                }
            },
        });
    }
    for module in &platform.modules {
        for package in &module.packages {
            let (Some(path), Some(sha256)) = (&package.system_path, &package.system_sha256) else {
                continue;
            };
            visit(Pin {
                path: path.clone(),
                row: path.clone(),
                coordinate: package.coordinate.to_string(),
                file: "system",
                digests: BTreeSet::from([Digest::Sha256(sha256.clone())]),
                primary: None,
                own: BTreeSet::new(),
                origins: BTreeSet::new(),
                recorded_primary: None,
                recorded_own: BTreeSet::new(),
                recorded: BTreeSet::new(),
                // The project's file, which no repository deploys again.
                snapshot: false,
                details: &|| Details {
                    places: vec![place(Some(&module.path), None)],
                    packages: Vec::new(),
                    purl: crate::commands::lock_adapter::vulnerability_purl(package),
                },
            });
        }
    }
    for (path, jar) in platform.extension_jars() {
        visit(Pin {
            path,
            row: jar.to_string(),
            coordinate: jar.coord().to_string(),
            file: "extension_jar",
            digests: BTreeSet::from([Digest::Sha256(jar.sha256.clone())]),
            primary: None,
            own: BTreeSet::new(),
            origins: BTreeSet::new(),
            recorded_primary: None,
            recorded_own: BTreeSet::new(),
            recorded: BTreeSet::new(),
            snapshot: false,
            details: &|| {
                let places = (platform.modules.iter())
                    .filter(|module| module.extensions.contains(jar))
                    .map(|module| place(Some(&module.path), None))
                    .collect();
                Details {
                    places,
                    packages: Vec::new(),
                    purl: file_purl(&jar.coord()),
                }
            },
        });
    }
}

/// The repository path of the release file a `repinned` entry names: two
/// coordinates, such as `g:a:1:gz:x.tar` and `g:a:1:tar.gz:x`, can name one.
fn repinned_path(entry: &Repinned) -> String {
    let parts: Vec<&str> = entry.coordinate.split(':').collect();
    let [group, artifact, version, extension, ref classifier @ ..] = parts[..] else {
        return String::new();
    };
    let directory = rv_maven_types::snapshot_base_version(version);
    rv_maven_types::layout::artifact_path_from_parts(
        group,
        artifact,
        directory.as_deref().unwrap_or(version),
        version,
        extension,
        classifier.first().copied(),
    )
}

/// Whether `old` and `new` may name other bytes: a digest of an algorithm
/// both record that differs, `Some(true)`, or an algorithm only one
/// records, which can change the digest a download is checked against,
/// `None`, as only the bytes could settle that.
fn bytes_differ(old: &BTreeSet<Digest>, new: &BTreeSet<Digest>) -> Option<bool> {
    let algorithms = |set: &BTreeSet<Digest>| -> BTreeSet<HashAlgorithm> {
        set.iter().map(Digest::algorithm).collect()
    };
    let common: Vec<HashAlgorithm> = (algorithms(old).intersection(&algorithms(new)))
        .copied()
        .collect();
    let of = |set: &BTreeSet<Digest>, algorithm| -> BTreeSet<Digest> {
        set.iter()
            .filter(|d| d.algorithm() == algorithm)
            .cloned()
            .collect()
    };
    if (common.iter()).any(|&algorithm| of(old, algorithm) != of(new, algorithm)) {
        return Some(true);
    }
    match algorithms(new) == algorithms(old) {
        true => Some(false),
        false => None,
    }
}

/// A violation's rule, by its index in [`PolicyRule::ALL`], file (see
/// [`Pin::file_key`]), outcome, and old and new values.
type ViolationKey = (usize, String, &'static str, Vec<String>, Vec<String>);

/// A row's kind and identity; see [`Pin::row_key`].
type RowKey = (&'static str, String);

/// Where a violation sits and what the locks record of its file.
struct Found {
    places: Vec<Place>,
    /// The packages that read the file.
    packages: Vec<PackageRead>,
    path: String,
    coordinate: String,
    /// Every coordinate the file is pinned under, for a system file's
    /// `repinned` entries, which hold for their coordinate alone.
    coordinates: Vec<String>,
    file: &'static str,
    purl: Option<String>,
    /// The SHA-256 pins of the new lock's places.
    sha256: BTreeSet<String>,
    /// The origins of the base and the new lock as recorded, those listed
    /// first ahead.
    old_origins: Vec<String>,
    new_origins: Vec<String>,
}

fn push_new(list: &mut Vec<String>, values: impl IntoIterator<Item = String>) {
    for value in values {
        if !list.contains(&value) {
            list.push(value);
        }
    }
}

/// The violations of `policy` that `new` holds against `base`. `report`
/// is the diff of the two, which names the parent or BOM behind a version
/// change.
pub(super) fn check(
    base: &Lockfile,
    new: &Lockfile,
    policy: &LockPolicy,
    policy_path: Option<String>,
    report: &LockDiffReport,
) -> CheckReport {
    // A single pin normally supplies all five lookups. Split the shared
    // evidence only when a second row contributes to the same key.
    fn index<K: Eq + std::hash::Hash>(
        map: &mut HashMap<K, Rc<Seen>>,
        key: K,
        record: &Rc<Seen>,
        pin: &Pin<'_>,
    ) {
        map.entry(key)
            .and_modify(|seen| Rc::make_mut(seen).add(pin))
            .or_insert_with(|| Rc::clone(record));
    }
    let mut by_platform: HashMap<String, HashMap<RowKey, Rc<Seen>>> = HashMap::new();
    let mut by_row = HashMap::new();
    let mut by_file = HashMap::new();
    let mut by_platform_file = HashMap::new();
    let mut by_platform_pin = HashMap::new();
    let mut known = BTreeSet::new();
    let mut origins = BTreeSet::new();
    for platform in &base.platforms {
        let id = platform.platform.to_string();
        let seen = by_platform.entry(id.clone()).or_default();
        for_each_pin(platform, |pin| {
            known.extend(pin.origins.iter().cloned());
            origins.extend(pin.recorded.iter().cloned());
            let mut record = Seen::default();
            record.add(&pin);
            let record = Rc::new(record);
            index(seen, pin.row_key(), &record, &pin);
            index(&mut by_row, pin.row_key(), &record, &pin);
            index(&mut by_file, pin.file_key(), &record, &pin);
            index(
                &mut by_platform_file,
                (id.clone(), pin.file_key()),
                &record,
                &pin,
            );
            index(
                &mut by_platform_pin,
                (id.clone(), pin.row_key(), pin.file_key()),
                &record,
                &pin,
            );
        });
    }
    let allowed: BTreeSet<String> = (policy.allow_origins.iter())
        .map(|origin| compared_origin(origin))
        .collect();
    let rule_index = |rule: PolicyRule| PolicyRule::ALL.iter().position(|r| *r == rule).unwrap();

    let mut found: BTreeMap<ViolationKey, Found> = BTreeMap::new();
    let mut add = |rule: PolicyRule,
                   outcome: &'static str,
                   pin: &Pin<'_>,
                   (old, new): (Vec<String>, Vec<String>),
                   before: Option<&Seen>| {
        let details = (pin.details)();
        let entry = found
            .entry((rule_index(rule), pin.file_key(), outcome, old, new))
            .or_insert_with(|| Found {
                places: Vec::new(),
                packages: Vec::new(),
                path: pin.path.clone(),
                coordinate: pin.coordinate.clone(),
                coordinates: Vec::new(),
                file: pin.file,
                purl: details.purl,
                sha256: BTreeSet::new(),
                old_origins: Vec::new(),
                new_origins: Vec::new(),
            });
        entry.places.extend(details.places);
        entry.packages.extend(details.packages);
        push_new(&mut entry.coordinates, [pin.coordinate.clone()]);
        entry
            .sha256
            .extend(pin.digests.iter().filter_map(|digest| match digest {
                Digest::Sha256(sha) => Some(sha.to_string()),
                _ => None,
            }));
        push_new(
            &mut entry.old_origins,
            before.map(Seen::listed).unwrap_or_default(),
        );
        push_new(&mut entry.new_origins, pin_listed(pin));
    };

    for platform in &new.platforms {
        let id = platform.platform.to_string();
        let here = by_platform.get(&id);
        for_each_pin(platform, |pin| {
            origins.extend(pin.recorded.iter().cloned());
            let file = by_file.get(&pin.file_key());
            // Two rows of one path, such as a dependency's jar that a build
            // extension also loads, can pin it with other algorithms.
            let this_pin = by_platform_pin.get(&(id.clone(), pin.row_key(), pin.file_key()));
            // A file each platform pins apart, as a system file may be.
            let this_file = by_platform_file.get(&(id.clone(), pin.file_key()));
            let bytes = this_pin.or(this_file).or(file);
            if policy.applies(PolicyRule::ChangedReleaseBytes)
                && let Some(before) = bytes
                && !pin.snapshot
                && !before.digests.is_empty()
            {
                let accepted = |digest: &Digest| {
                    (policy.repinned.iter()).any(|entry| {
                        (entry.coordinate == pin.coordinate
                            || (pin.file != "system" && repinned_path(entry) == pin.path))
                            && matches!(digest, Digest::Sha256(sha) if sha.as_str() == entry.sha256)
                    })
                };
                let outcome = match bytes_differ(&before.digests, &pin.digests) {
                    Some(false) => None,
                    _ if pin.digests.iter().any(accepted) => None,
                    Some(true) => Some("failed"),
                    None => Some("unknown"),
                };
                if let Some(outcome) = outcome {
                    let list = |set: &BTreeSet<Digest>| set.iter().map(Digest::to_string).collect();
                    add(
                        PolicyRule::ChangedReleaseBytes,
                        outcome,
                        &pin,
                        (list(&before.digests), list(&pin.digests)),
                        Some(before),
                    );
                }
            }
            let row = pin.row_key();
            // A file a platform of the base lock pins in another row, as a
            // parent POM it read as a companion POM, keeps that platform's
            // origins.
            let base_row = (here.and_then(|seen| seen.get(&row)))
                .or(this_file)
                .or_else(|| by_row.get(&row))
                .or(file)
                .map(Rc::as_ref);
            if policy.applies(PolicyRule::NewOrigin) {
                for origin in &pin.origins {
                    if !known.contains(origin) && !allowed.contains(origin) {
                        let names = (pin_listed(&pin).into_iter())
                            .filter(|recorded| compared_origin(recorded) == *origin)
                            .collect();
                        add(
                            PolicyRule::NewOrigin,
                            "failed",
                            &pin,
                            (Vec::new(), names),
                            base_row,
                        );
                    }
                }
            }
            if policy.applies(PolicyRule::ChangedOrigin) && !pin.origins.is_empty() {
                let before = base_row;
                // A file the base lock records no origin for, such as a
                // build extension's jar, has none to change from.
                if let Some(before) = before.filter(|before| !before.origins.is_empty()) {
                    let moved = (pin.primary.as_ref()).is_some_and(|primary| {
                        !before.primaries.is_empty() && !before.primaries.contains(primary)
                    });
                    // Without a `repo_url` on either side, as for a companion
                    // POM with its own `pom_repo_urls`, the row's own origins
                    // are where its bytes come from first, a sorted set.
                    let unordered = pin.primary.is_none() || before.primaries.is_empty();
                    // A row that drops an origin and gains another moved a
                    // reader off the one it dropped, wherever `repo_url` is.
                    // As recorded, but no move where only Central's names
                    // changed.
                    let gained = !pin.recorded_own.is_subset(&before.recorded_owns);
                    let own_moved = gained
                        && (unordered || !before.recorded_owns.is_subset(&pin.recorded_own))
                        && pin.own != before.owns;
                    // An origin the row gains beside the same `repo_url` that
                    // the base lock records for another file is no switch;
                    // one it never recorded is `new-origin`'s and this one's.
                    let gained_unknown = (pin.origins.difference(&before.origins))
                        .any(|origin| !known.contains(origin));
                    // A plugin's origins for the file are a set of their own,
                    // and a first one is no move. As recorded: a plugin that
                    // read the file under Central's other name took it from
                    // an origin of its own, and one that only changes
                    // Central's name keeps it.
                    let plugins_before: BTreeSet<String> =
                        (before.recorded.difference(&before.recorded_owns))
                            .map(|origin| compared_origin(origin))
                            .collect();
                    let shared_moved = !plugins_before.is_empty()
                        && (pin.recorded.difference(&pin.recorded_own)).any(|origin| {
                            !before.recorded.contains(origin)
                                && !plugins_before.contains(&compared_origin(origin))
                        });
                    if moved || own_moved || gained_unknown || shared_moved {
                        add(
                            PolicyRule::ChangedOrigin,
                            "failed",
                            &pin,
                            (before.listed(), pin_listed(&pin)),
                            Some(before),
                        );
                    }
                }
            }
        });
    }

    // Origins are compared as recorded and printed redacted, with the
    // secrets of the run masked, so two can print the same.
    let printed_as = |origin: &str| rv_config::redact_secrets(&shown(origin)).into_owned();
    let mut printed: HashMap<String, usize> = HashMap::new();
    for origin in &origins {
        *printed.entry(printed_as(origin)).or_default() += 1;
    }
    let bytes_rule = rule_index(PolicyRule::ChangedReleaseBytes);
    let moved_files: BTreeSet<String> = (found.keys())
        .filter(|key| key.0 == rule_index(PolicyRule::ChangedOrigin))
        .map(|key| key.1.clone())
        .collect();
    let ids_of = |lock: &Lockfile| {
        let mut ids: HashMap<String, BTreeSet<String>> = HashMap::new();
        for (origin, names) in &lock.repo_ids {
            (ids.entry(recorded_key(origin)).or_default()).extend(names.iter().cloned());
        }
        ids
    };
    let (base_ids, new_ids) = (ids_of(base), ids_of(new));
    let with_ids = |list: &[String], ids: &HashMap<String, BTreeSet<String>>| {
        (list.iter())
            .map(|origin| OriginIds {
                origin: shown(origin),
                ids: ids.get(origin).into_iter().flatten().cloned().collect(),
            })
            .collect()
    };
    let violations = found
        .into_iter()
        .map(|((rule, file_key, outcome, old, new), mut found)| {
            found.places.sort();
            found.places.dedup();
            let rule = PolicyRule::ALL[rule];
            let sha256 = match found.sha256.len() {
                1 => found.sha256.pop_first(),
                _ => None,
            };
            let hidden = rule_index(rule) != bytes_rule
                && (old.iter().chain(&new))
                    .any(|origin| printed.get(&printed_as(origin)).is_some_and(|n| *n > 1));
            let hint = match rule {
                PolicyRule::ChangedReleaseBytes => {
                    let coordinates = match found.file {
                        "system" => &found.coordinates[..],
                        _ => std::slice::from_ref(&found.coordinate),
                    };
                    bytes_hint(coordinates, sha256.as_deref())
                }
                PolicyRule::NewOrigin => origin_hint(
                    new.first().map_or("", String::as_str),
                    |origin| printed_as(origin) == origin && !hidden,
                    moved_files.contains(&file_key),
                ),
                PolicyRule::ChangedOrigin => {
                    let old: Vec<String> = old.iter().map(|o| shown(o)).collect();
                    moved_hint(&old, hidden)
                }
            };
            let (old, new) = match rule {
                PolicyRule::ChangedReleaseBytes => (old, new),
                _ => {
                    let show = |list: Vec<String>| list.iter().map(|o| shown(o)).collect();
                    (show(old), show(new))
                }
            };
            Violation {
                rule: rule.as_str(),
                outcome,
                coordinate: found.coordinate,
                purl: found.purl,
                sha256,
                path: found.path,
                file: found.file,
                old,
                new,
                places: found.places,
                causes: causes_of(report, &found.packages),
                unshown_difference: hidden,
                old_origins: with_ids(&found.old_origins, &base_ids),
                new_origins: with_ids(&found.new_origins, &new_ids),
                hint,
            }
        })
        .collect();
    let origin_rules = [PolicyRule::NewOrigin, PolicyRule::ChangedOrigin];
    let central_names: Vec<&'static str> = (CENTRAL_ORIGINS.into_iter())
        .filter(|name| origins.contains(*name))
        .filter(|_| origin_rules.into_iter().any(|rule| policy.applies(rule)))
        .collect();
    CheckReport {
        policy: policy_path,
        rules: (PolicyRule::ALL.into_iter())
            .filter(|rule| policy.applies(*rule))
            .map(PolicyRule::as_str)
            .collect(),
        violations,
        central_names: match central_names.len() {
            2 => central_names,
            _ => Vec::new(),
        },
    }
}

/// `value` as a TOML basic string.
fn toml_string(value: &str) -> String {
    serde_json::to_string(value).expect("a string serializes")
}

/// The hint of a `changed-release-bytes` violation of the file pinned
/// under `coordinates`, whose new pin is `sha256`.
fn bytes_hint(coordinates: &[String], sha256: Option<&str>) -> Hint {
    let key = Some("repinned");
    let coordinate = coordinates.join(" and ");
    let valid =
        (coordinates.iter()).all(|coordinate| rv_config::is_repinned_coordinate(coordinate));
    match sha256.filter(|_| valid) {
        Some(sha256) => Hint {
            key,
            toml: Some(
                (coordinates.iter())
                    .map(|coordinate| {
                        format!(
                            "[[policy.repinned]]\ncoordinate = {}\nsha256 = {}\nreason = {}\n",
                            toml_string(coordinate),
                            toml_string(sha256),
                            toml_string("<why these bytes are accepted>"),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            text: format!(
                "repinned accepts these bytes of {coordinate} and no others; say in reason why"
            ),
        },
        None => Hint {
            key,
            toml: None,
            text: format!(
                "no repinned entry accepts {coordinate}, as the new lock pins no one SHA-256 \
                 for it; off = [\"changed-release-bytes\"] turns the rule off for every file"
            ),
        },
    }
}

/// The hint of a `new-origin` violation whose origin is recorded as
/// `origin`. `shown_whole` tells whether the origin prints as recorded;
/// `moved`, whether the file also fails `changed-origin`, which
/// `allow_origins` does not accept.
fn origin_hint(origin: &str, shown_whole: impl Fn(&str) -> bool, moved: bool) -> Hint {
    let key = Some("allow_origins");
    let also = match moved {
        true => "; the file's changed-origin violation needs its own step",
        false => "",
    };
    if origin.is_empty() {
        return Hint {
            key,
            toml: None,
            text: format!(
                "no allow_origins entry can name the empty origin, which raeva.lock records for \
                 a repository whose URL it cannot record{also}"
            ),
        };
    }
    if !rv_config::is_allowed_origin(origin) {
        return Hint {
            key,
            toml: None,
            text: format!("allow_origins takes no origin of this kind{also}"),
        };
    }
    if !shown_whole(origin) {
        return Hint {
            key,
            toml: None,
            text: format!(
                "allow_origins takes the origin as raeva.lock records it, which is not shown in \
                 full here; it admits every file from that origin{also}"
            ),
        };
    }
    Hint {
        key,
        toml: Some(format!(
            "[policy]\nallow_origins = [{}]\n",
            toml_string(origin)
        )),
        text: format!("allow_origins admits every file from {origin}, not only this one{also}"),
    }
}

/// The hint of a `changed-origin` violation of a file that came from
/// `old` in the base lock; `hidden` where an origin prints like another.
fn moved_hint(old: &[String], hidden: bool) -> Hint {
    let from = match hidden {
        true => "its old origin again, which prints like the new one here".to_string(),
        false => format!("{} again", old.join(", ")),
    };
    Hint {
        key: Some("off"),
        toml: Some("[policy]\noff = [\"changed-origin\"]\n".to_string()),
        text: format!(
            "no entry accepts one file's move: take the file from {from}, or switch \
             changed-origin off for every file"
        ),
    }
}

/// The parents and BOMs the diff names behind a version change of one of
/// `packages` to the version the new lock reads.
fn causes_of(report: &LockDiffReport, packages: &[PackageRead]) -> Vec<CauseRef> {
    let mut found = BTreeSet::new();
    for cause in &report.causes {
        let moved = cause
            .changes
            .iter()
            .filter_map(|&index| report.changes.get(index));
        let hit = moved.into_iter().any(|change| {
            packages.iter().any(|read| {
                read.platform == change.platform
                    && read.module == change.module
                    && read.package == change.coordinate
                    && change.new_version.as_deref() == Some(read.version.as_str())
            })
        });
        if hit {
            found.extend(cause.sources.iter().map(|source| CauseRef {
                kind: source.kind,
                pom: source.pom.clone(),
                old_versions: source.old_versions.clone(),
                new_versions: source.new_versions.clone(),
            }));
        }
    }
    found.into_iter().collect()
}

impl CheckReport {
    pub(super) fn render(&self, human: &mut Human<'_>) -> io::Result<()> {
        human.heading("Lock check")?;
        if self.violations.is_empty() {
            if self.rules.is_empty() {
                return human.line("  passed: the policy turns every rule off");
            }
            human.line(format!(
                "  passed: checked {} against the base lock, and found no violation",
                crate::commands::util::join_and(self.rules.iter().map(|rule| rule.to_string()))
            ))?;
            return self.render_central_names(human);
        }
        for violation in &self.violations {
            let unknown = if violation.outcome == "unknown" {
                " (cannot tell)"
            } else {
                ""
            };
            human.line(format!(
                "  {}{unknown}: {}",
                violation.rule, violation.coordinate
            ))?;
            human.line(format!(
                "    {} {}",
                violation.file.replace('_', " "),
                violation.path
            ))?;
            let bytes = violation.rule == PolicyRule::ChangedReleaseBytes.as_str();
            if let Some(sha256) = violation.sha256.as_ref().filter(|_| !bytes) {
                human.line(format!("    sha256 {sha256}"))?;
            }
            let mut platforms: Vec<&str> = Vec::new();
            for place in &violation.places {
                if !platforms.contains(&place.platform.as_str()) {
                    platforms.push(&place.platform);
                }
            }
            for platform in &platforms {
                let names: Vec<String> = (violation.places.iter())
                    .filter(|place| place.platform == *platform)
                    .map(|place| match (&place.module, &place.plugin) {
                        (Some(module), _) => module.clone(),
                        (_, Some(plugin)) => plugin.clone(),
                        _ => String::new(),
                    })
                    .collect();
                human.line(format!("    on {platform}: {}", names.join("; ")))?;
            }
            if violation.places.is_empty() {
                human.line("    read by no module or plugin set")?;
            }
            let side = |values: &[String]| {
                if values.is_empty() {
                    "none".to_string()
                } else {
                    values.join(", ")
                }
            };
            let named = |origins: &[OriginIds]| -> Vec<String> {
                origins.iter().map(OriginIds::line).collect()
            };
            let (old, new) = match bytes {
                true => {
                    let from = |values: &[String], origins: &[OriginIds]| match origins {
                        [] => side(values),
                        _ => format!("{} from {}", side(values), named(origins).join(", ")),
                    };
                    (
                        from(&violation.old, &violation.old_origins),
                        from(&violation.new, &violation.new_origins),
                    )
                }
                false => {
                    let with = |values: &[String], origins: &[OriginIds]| {
                        let shown: Vec<String> = (values.iter())
                            .map(|value| match origins.iter().find(|o| o.origin == *value) {
                                Some(origin) => origin.line(),
                                None => value.clone(),
                            })
                            .collect();
                        side(&shown)
                    };
                    (
                        with(&violation.old, &violation.old_origins),
                        with(&violation.new, &violation.new_origins),
                    )
                }
            };
            human.line(format!("    old {old}"))?;
            human.line(format!("    new {new}"))?;
            if violation.unshown_difference {
                human.line("    the origins differ in a part that is not shown")?;
            }
            for cause in &violation.causes {
                let label = if cause.kind == "import" {
                    "BOM"
                } else {
                    "parent"
                };
                human.line(format!(
                    "    via {label} {} {} -> {}",
                    cause.pom,
                    side(&cause.old_versions),
                    side(&cause.new_versions)
                ))?;
            }
        }
        human.line(format!(
            "  {} violation{}",
            self.violations.len(),
            if self.violations.len() == 1 { "" } else { "s" }
        ))?;
        self.render_hints(human)?;
        self.render_central_names(human)
    }

    /// The `[policy]` entries that accept the violations, merged, then what
    /// each accepts, once.
    fn render_hints(&self, human: &mut Human<'_>) -> io::Result<()> {
        let mut policy: Vec<String> = Vec::new();
        let mut repinned: Vec<&str> = Vec::new();
        let mut notes: Vec<(&str, &str)> = Vec::new();
        for violation in &self.violations {
            let hint = &violation.hint;
            if !notes.contains(&(violation.rule, &hint.text)) {
                notes.push((violation.rule, &hint.text));
            }
            let Some(toml) = hint.toml.as_deref() else {
                continue;
            };
            match toml.strip_prefix("[policy]\n") {
                Some(line) => policy.push(line.trim_end().to_string()),
                None if !repinned.contains(&toml) => repinned.push(toml),
                None => {}
            }
        }
        // One line per key, its values merged in the order found.
        let mut merged: Vec<(String, Vec<String>)> = Vec::new();
        for line in policy {
            let Some((key, values)) = line.split_once(" = [") else {
                continue;
            };
            let values = values.trim_end_matches(']').to_string();
            match merged.iter_mut().find(|(known, _)| *known == key) {
                Some((_, list)) if !list.contains(&values) => list.push(values),
                Some(_) => {}
                None => merged.push((key.to_string(), vec![values])),
            }
        }
        if !merged.is_empty() || !repinned.is_empty() {
            let accepted = (self.violations.iter())
                .filter(|violation| violation.hint.toml.is_some())
                .count();
            let which = match (accepted, self.violations.len()) {
                (1, 1) => "it".to_string(),
                (accepted, all) if accepted == all => "them".to_string(),
                (accepted, _) => format!("{accepted} of them"),
            };
            human.line(format!(
                "  To accept {which}, merge this into the base branch's raeva.toml:"
            ))?;
            if !merged.is_empty() {
                human.line("    [policy]")?;
            }
            for (key, values) in &merged {
                human.line(format!("    {key} = [{}]", values.join(", ")))?;
            }
            for (index, entry) in repinned.iter().enumerate() {
                if index > 0 || !merged.is_empty() {
                    human.line("")?;
                }
                for line in entry.lines() {
                    match line {
                        "" => human.line("")?,
                        line => human.line(format!("    {line}"))?,
                    }
                }
            }
        }
        for (rule, text) in notes {
            human.line(format!("  {rule}: {text}"))?;
        }
        Ok(())
    }

    fn render_central_names(&self, human: &mut Human<'_>) -> io::Result<()> {
        match &self.central_names[..] {
            [first, second] => human.line(format!(
                "  Maven Central's names {first} and {second} count as one origin"
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use rv_config::{LockPolicy, PolicyRule};
    use rv_lock::{ExtensionJar, LockArtifact, LockPlatform, Lockfile, Platform, SupportPom};
    use rv_maven_types::{ArtifactCoord, Digest, Gav, HashAlgorithm, Sha256};
    use serde_json::{Value, json};

    use super::super::LockDiffReport;

    const A: &str = "https://a.example/";
    const B: &str = "https://b.example/";

    fn row(artifact: &str, version: &str, origin: &str, bytes: &[u8]) -> LockArtifact {
        let coordinate = ArtifactCoord::new("com.example", artifact, version, "jar", None);
        let mut row = LockArtifact::new(coordinate, origin.to_string());
        row.checksums = vec![Digest::Sha256(Sha256::from_bytes(bytes))];
        row
    }

    fn lock(platforms: &[(&str, Vec<LockArtifact>)]) -> Lockfile {
        let mut lock = Lockfile::new();
        for (os, rows) in platforms {
            lock.platforms.push(LockPlatform::single_module(
                Platform::new(*os, "x86_64").unwrap(),
                Gav::new("com.example", "root", "1"),
                "pom",
                rows.clone(),
            ));
        }
        lock
    }

    fn check_of(old: &Lockfile, new: &Lockfile, policy: &LockPolicy) -> Value {
        let report =
            LockDiffReport::between(String::new(), String::new(), old, new, false).unwrap();
        serde_json::to_value(super::check(old, new, policy, None, &report)).unwrap()
    }

    fn violations_with(old: &Lockfile, new: &Lockfile, policy: &LockPolicy) -> Vec<Value> {
        let found = check_of(old, new, policy);
        found["violations"].as_array().unwrap().clone()
    }

    fn violations(old: &Lockfile, new: &Lockfile) -> Vec<(String, String)> {
        (violations_with(old, new, &LockPolicy::default()).iter())
            .map(|v| {
                let rule = v["rule"].as_str().unwrap().to_string();
                (rule, v["coordinate"].as_str().unwrap().to_string())
            })
            .collect()
    }

    fn found(rule: &str, coordinate: &str) -> (String, String) {
        (rule.to_string(), coordinate.to_string())
    }

    #[test]
    fn identical_locks_pass() {
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        assert_eq!(violations(&old, &old), []);
    }

    /// Both origins served files of the base lock, so no origin is new,
    /// but the file's own `repo_url` moved.
    #[test]
    fn a_switch_between_two_known_origins_is_a_changed_origin() {
        let old = lock(&[(
            "linux",
            vec![row("lib", "1", A, b"lib"), row("other", "1", B, b"other")],
        )]);
        let new = lock(&[(
            "linux",
            vec![row("lib", "1", B, b"lib"), row("other", "1", B, b"other")],
        )]);
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:lib:1:jar")]
        );
        let detail = &violations_with(&old, &new, &LockPolicy::default())[0];
        assert_eq!(detail["old"], json!([A]));
        assert_eq!(detail["new"], json!([B]));
    }

    /// A row that keeps its `repo_url` and gains an origin the base lock
    /// records for another file has not moved. One whose `repo_url` moves
    /// to that origin has, also where it keeps the old one beside it, and
    /// a SNAPSHOT row, which the bytes rule leaves alone, too.
    #[test]
    fn a_known_origin_beside_the_same_repo_url_is_no_move() {
        let other = row("other", "1", B, b"other");
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib"), other.clone()])]);
        let mut beside = row("lib", "1", A, b"lib");
        beside.other_repo_urls = vec![B.to_string()];
        let new = lock(&[("linux", vec![beside, other.clone()])]);
        assert_eq!(violations(&old, &new), []);
        let mut first = row("lib", "1", B, b"lib");
        first.other_repo_urls = vec![A.to_string()];
        let new = lock(&[("linux", vec![first, other.clone()])]);
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:lib:1:jar")]
        );
        let old = lock(&[(
            "linux",
            vec![row("lib", "1-SNAPSHOT", A, b"one"), other.clone()],
        )]);
        let mut first = row("lib", "1-SNAPSHOT", B, b"two");
        first.other_repo_urls = vec![A.to_string()];
        let new = lock(&[("linux", vec![first, other])]);
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:lib:1-SNAPSHOT:jar")]
        );
    }

    /// A row that keeps its `repo_url` but trades another origin for one the
    /// base lock knows moved the reader of the one it dropped; dropping one
    /// alone is no move.
    #[test]
    fn a_row_that_trades_an_origin_for_another_moves() {
        const C: &str = "https://c.example/";
        let mut both = row("lib", "1", A, b"lib");
        both.other_repo_urls = vec![B.to_string()];
        let other = row("other", "1", C, b"other");
        let old = lock(&[("linux", vec![both, other.clone()])]);
        let mut traded = row("lib", "1", A, b"lib");
        traded.other_repo_urls = vec![C.to_string()];
        let new = lock(&[("linux", vec![traded, other.clone()])]);
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:lib:1:jar")]
        );
        let new = lock(&[("linux", vec![row("lib", "1", A, b"lib"), other])]);
        assert_eq!(violations(&old, &new), []);
    }

    /// A companion POM that takes `pom_repo_urls` of its own, while the
    /// jar keeps its `repo_url`, no longer comes from the jar's origin
    /// first: a move, also when it lists that origin beside a known one.
    #[test]
    fn a_pom_that_takes_origins_of_its_own_moves() {
        let mut lib = row("lib", "1", A, b"lib");
        lib.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
        let other = row("other", "1", B, b"other");
        let old = lock(&[("linux", vec![lib.clone(), other.clone()])]);
        for urls in [vec![B], vec![A, B]] {
            let mut own = lib.clone();
            own.pom_repo_urls = urls.iter().map(|url| url.to_string()).collect();
            let new = lock(&[("linux", vec![own, other.clone()])]);
            assert_eq!(
                violations(&old, &new),
                [found("changed-origin", "com.example:lib:1:pom")],
                "{urls:?}"
            );
        }
    }

    /// `other_repo_urls` is a set; only an origin it gains counts.
    #[test]
    fn other_origins_compare_as_a_set() {
        let mut both = row("lib", "1", A, b"lib");
        both.other_repo_urls = vec![B.to_string()];
        let old = lock(&[("linux", vec![both.clone()])]);
        assert_eq!(violations(&old, &old), []);
        let mut fewer = both.clone();
        fewer.other_repo_urls.clear();
        assert_eq!(
            violations(&old, &lock(&[("linux", vec![fewer.clone()])])),
            []
        );
        let gained = violations(&lock(&[("linux", vec![fewer])]), &old);
        assert_eq!(
            gained,
            [
                found("new-origin", "com.example:lib:1:jar"),
                found("changed-origin", "com.example:lib:1:jar"),
            ]
        );
    }

    #[test]
    fn other_bytes_of_a_release_break_the_bytes_rule_and_a_snapshot_does_not() {
        let old = lock(&[(
            "linux",
            vec![
                row("lib", "1", A, b"lib"),
                row("snap", "1-SNAPSHOT", A, b"s1"),
                row("built", "1-20240101.010101-1", A, b"b1"),
            ],
        )]);
        let new = lock(&[(
            "linux",
            vec![
                row("lib", "1", A, b"other"),
                row("snap", "1-SNAPSHOT", B, b"s2"),
                row("built", "1-20240101.010101-1", A, b"b2"),
            ],
        )]);
        assert_eq!(
            violations(&old, &new),
            [
                found(
                    "changed-release-bytes",
                    "com.example:built:1-20240101.010101-1:jar"
                ),
                found("changed-release-bytes", "com.example:lib:1:jar"),
                found("new-origin", "com.example:snap:1-SNAPSHOT:jar"),
                found("changed-origin", "com.example:snap:1-SNAPSHOT:jar"),
            ]
        );
    }

    /// A SNAPSHOT row that resolves to a newer build is the same row: a
    /// move of its `repo_url` to an origin the base lock knows is a
    /// changed origin.
    #[test]
    fn a_snapshot_row_keeps_its_origin_across_builds() {
        let stamp = |timestamp: &str| rv_lock::SnapshotStamp::new(timestamp, 1).unwrap();
        let mut old_row = row("snap", "1-SNAPSHOT", A, b"s1");
        old_row.snapshot = Some(stamp("20240101.010101"));
        let mut new_row = row("snap", "1-SNAPSHOT", B, b"s2");
        new_row.snapshot = Some(stamp("20240202.020202"));
        let other = row("other", "1", B, b"other");
        let old = lock(&[("linux", vec![old_row, other.clone()])]);
        let new = lock(&[("linux", vec![new_row, other])]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        let rules: Vec<&str> = found.iter().map(|v| v["rule"].as_str().unwrap()).collect();
        assert_eq!(rules, ["changed-origin"], "{found:?}");
        assert_eq!(found[0]["old"], json!([A]));
    }

    /// A platform only the new lock has is compared with what any platform
    /// of the base lock records.
    #[test]
    fn a_new_platform_is_checked_against_the_whole_base_lock() {
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        let new = lock(&[
            ("linux", vec![row("lib", "1", A, b"lib")]),
            ("macos", vec![row("lib", "1", B, b"other")]),
        ]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        let rules: Vec<&str> = found.iter().map(|v| v["rule"].as_str().unwrap()).collect();
        assert_eq!(
            rules,
            ["changed-release-bytes", "new-origin", "changed-origin"]
        );
        for violation in &found {
            assert_eq!(
                violation["places"],
                json!([{"platform": "macos-x86_64", "module": "pom.xml", "plugin": null}])
            );
        }
    }

    #[test]
    fn the_policy_switches_rules_off_allows_origins_and_accepts_bytes() {
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        let new = lock(&[("linux", vec![row("lib", "1", B, b"other")])]);
        let rules = |policy: &LockPolicy| -> Vec<String> {
            (violations_with(&old, &new, policy).iter())
                .map(|v| v["rule"].as_str().unwrap().to_string())
                .collect()
        };
        let mut policy = LockPolicy::default();
        policy.rules = vec![PolicyRule::NewOrigin];
        assert_eq!(rules(&policy), ["new-origin"]);

        let mut policy = LockPolicy::default();
        policy.allow_origins = vec!["https://b.example".to_string()];
        assert_eq!(rules(&policy), ["changed-release-bytes", "changed-origin"]);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raeva.toml");
        let accept = |sha256: &str| {
            std::fs::write(
                &path,
                format!(
                    "[[policy.repinned]]\ncoordinate = 'com.example:lib:1:jar'\n\
                     sha256 = '{sha256}'\nreason = 'rebuilt by the vendor'\n"
                ),
            )
            .unwrap();
            rv_config::load_policy(&path).unwrap()
        };
        let other = Sha256::from_bytes(b"other");
        assert_eq!(
            rules(&accept(other.as_str())),
            ["new-origin", "changed-origin"]
        );
        let wrong = Sha256::from_bytes(b"wrong");
        assert_eq!(
            rules(&accept(wrong.as_str())),
            ["changed-release-bytes", "new-origin", "changed-origin"]
        );
    }

    #[test]
    fn support_poms_and_extension_jars_are_pinned_files() {
        let mut old = lock(&[("linux", vec![])]);
        let platform = &mut old.platforms[0];
        platform.support_poms.insert(
            "com.example:parent:1".to_string(),
            SupportPom::new(A, Sha256::from_bytes(b"parent")),
        );
        platform.modules[0].extensions.push(ExtensionJar {
            gav: Gav::new("com.example", "ext", "1"),
            classifier: None,
            sha256: Sha256::from_bytes(b"ext"),
            role: rv_lock::ExtensionRole::Build,
        });
        let mut new = old.clone();
        let platform = &mut new.platforms[0];
        platform.support_poms.insert(
            "com.example:parent:1".to_string(),
            SupportPom::new(B, Sha256::from_bytes(b"other parent")),
        );
        platform.modules[0].extensions[0].sha256 = Sha256::from_bytes(b"other ext");
        let found = violations_with(&old, &new, &LockPolicy::default());
        let summary: Vec<(String, String, String)> = (found.iter())
            .map(|v| {
                let text = |key: &str| v[key].as_str().unwrap().to_string();
                (text("rule"), text("coordinate"), text("file"))
            })
            .collect();
        let line = |rule: &str, coordinate: &str, file: &str| {
            (rule.to_string(), coordinate.to_string(), file.to_string())
        };
        assert_eq!(
            summary,
            [
                line(
                    "changed-release-bytes",
                    "com.example:ext:1:jar",
                    "extension_jar"
                ),
                line(
                    "changed-release-bytes",
                    "com.example:parent:1:pom",
                    "support_pom"
                ),
                line("new-origin", "com.example:parent:1:pom", "support_pom"),
                line("changed-origin", "com.example:parent:1:pom", "support_pom"),
            ]
        );
    }

    /// A SHA-1 added beside the SHA-256 the base lock pins is a digest only
    /// the bytes could show names the same file.
    #[test]
    fn a_digest_the_base_lock_lacks_is_unknown() {
        let pinned = row("lib", "1", A, b"lib");
        let mut both = pinned.clone();
        both.checksums
            .push(Digest::of_bytes(HashAlgorithm::Sha1, b"lib"));
        let old = lock(&[("linux", vec![pinned])]);
        let new = lock(&[("linux", vec![both])]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["outcome"], "unknown");
    }

    /// One file as a companion POM from B and a support POM from A: the
    /// support POM moving to B is a move of its own row.
    #[test]
    fn each_row_keeps_its_own_origin() {
        let mut old = lock(&[("linux", vec![row("a", "1", B, b"a")])]);
        let pom = Sha256::from_bytes(b"pom");
        old.platforms[0].artifacts[0].pom_sha256 = Some(pom.clone());
        old.platforms[0].support_poms.insert(
            "com.example:a:1".to_string(),
            SupportPom::new(A, pom.clone()),
        );
        let mut new = old.clone();
        new.platforms[0]
            .support_poms
            .insert("com.example:a:1".to_string(), SupportPom::new(B, pom));
        let found = violations_with(&old, &new, &LockPolicy::default());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["rule"], "changed-origin");
        assert_eq!(found[0]["file"], "support_pom");
        assert_eq!(found[0]["old"], json!([A]));
    }

    /// A file the base lock records only as a build extension's jar, with
    /// no origin, has no origin to move from.
    #[test]
    fn a_first_recorded_origin_is_no_move() {
        let mut old = lock(&[("linux", vec![row("other", "1", B, b"other")])]);
        old.platforms[0].modules[0].extensions.push(ExtensionJar {
            gav: Gav::new("com.example", "ext", "1"),
            classifier: None,
            sha256: Sha256::from_bytes(b"ext"),
            role: rv_lock::ExtensionRole::Build,
        });
        let mut new = old.clone();
        new.platforms[0].artifacts.push(row("ext", "1", B, b"ext"));
        assert_eq!(violations(&old, &new), []);
    }

    #[test]
    fn a_system_file_with_other_bytes_breaks_the_bytes_rule() {
        let mut old = lock(&[("linux", vec![])]);
        let mut package = rv_lock::LockModulePackage::new(
            ArtifactCoord::new("com.example", "vendored", "1", "jar", None),
            Some(rv_lock::Scope::System),
        );
        package.system_path = Some("lib/vendored.jar".to_string());
        package.system_sha256 = Some(Sha256::from_bytes(b"vendored"));
        old.platforms[0].modules[0].packages.push(package);
        let mut new = old.clone();
        new.platforms[0].modules[0].packages[0].system_sha256 = Some(Sha256::from_bytes(b"other"));
        let found = violations_with(&old, &new, &LockPolicy::default());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["rule"], "changed-release-bytes");
        assert_eq!(found[0]["file"], "system");
        assert_eq!(found[0]["path"], "lib/vendored.jar");
    }

    /// A module now reading the companion POM only from an origin that
    /// served it to a plugin before is a move of the module's row.
    #[test]
    fn a_pom_taken_from_an_origin_only_a_plugin_used_is_a_move() {
        let mut both = row("a", "1", A, b"a");
        both.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
        let mut old = lock(&[("linux", vec![both])]);
        let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new(
            &format!("sha256:{}", "0".repeat(64)),
            rv_lock::PluginRole::Plugin,
        );
        set.coordinates = vec!["com.example:a:1".to_string()];
        set.artifacts = vec![old.platforms[0].artifacts[0].coordinate.clone()];
        files.tables.sets.push(set);
        let mut shared = old.platforms[0].artifacts[0].clone();
        shared.repo_url = B.to_string();
        files.artifacts.push(shared);
        old.platforms[0]
            .set_plugins(files, &rv_lock::RepoIds::new())
            .unwrap();
        let shared = &old.platforms[0].plugins.as_ref().unwrap().shared_origins;
        assert!(
            !shared.is_empty(),
            "the plugin's origin is recorded beside the row"
        );
        let mut new = old.clone();
        new.platforms[0].artifacts[0].pom_repo_urls = vec![B.to_string()];
        let found = violations_with(&old, &new, &LockPolicy::default());
        let rules: Vec<(&str, &str)> = (found.iter())
            .map(|v| (v["rule"].as_str().unwrap(), v["file"].as_str().unwrap()))
            .collect();
        assert_eq!(rules, [("changed-origin", "pom")], "{found:?}");
    }

    /// A plugin that now takes a file from another origin the base lock
    /// knows, while the module's row keeps its own, moved.
    #[test]
    fn a_plugin_that_switches_between_known_origins_moves() {
        const C: &str = "https://c.example/";
        let mut old = lock(&[(
            "linux",
            vec![row("a", "1", A, b"a"), row("c", "1", C, b"c")],
        )]);
        let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new(
            &format!("sha256:{}", "0".repeat(64)),
            rv_lock::PluginRole::Plugin,
        );
        set.coordinates = vec!["com.example:a:1".to_string()];
        set.artifacts = vec![old.platforms[0].artifacts[0].coordinate.clone()];
        files.tables.sets.push(set);
        let mut shared = old.platforms[0].artifacts[0].clone();
        shared.repo_url = B.to_string();
        files.artifacts.push(shared);
        old.platforms[0]
            .set_plugins(files, &rv_lock::RepoIds::new())
            .unwrap();
        assert_eq!(violations(&old, &old), []);
        let mut new = old.clone();
        let tables = new.platforms[0].plugins.as_mut().unwrap();
        for origins in tables.shared_origins.values_mut() {
            *origins = std::collections::BTreeSet::from([C.to_string()]);
        }
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:a:1:jar")]
        );
    }

    /// A file only a plugin reads, which the base lock records from one
    /// origin, moved when the new lock records it from another, though the
    /// base lock records that origin for other files.
    #[test]
    fn a_plugin_only_file_moved_to_an_origin_known_for_other_files_moves() {
        const C: &str = "https://c.example/";
        let with_plugin = |origin: &str| {
            let mut lock = lock(&[("linux", vec![row("c", "1", C, b"c")])]);
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut set = rv_lock::PluginSet::new(
                &format!("sha256:{}", "0".repeat(64)),
                rv_lock::PluginRole::Plugin,
            );
            let plugin = row("p", "1", origin, b"p");
            set.coordinates = vec!["com.example:p:1".to_string()];
            set.artifacts = vec![plugin.coordinate.clone()];
            files.tables.sets.push(set);
            files.artifacts.push(plugin);
            lock.platforms[0]
                .set_plugins(files, &rv_lock::RepoIds::new())
                .unwrap();
            lock
        };
        let (old, new) = (with_plugin(A), with_plugin(C));
        assert_eq!(violations(&old, &old), []);
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:p:1:jar")]
        );
    }

    /// A plugin that takes a file from an origin the base lock knows,
    /// where no plugin took it before, has not moved it.
    #[test]
    fn a_plugin_first_taking_a_file_from_a_known_origin_passes() {
        const C: &str = "https://c.example/";
        let old = lock(&[(
            "linux",
            vec![row("a", "1", A, b"a"), row("c", "1", C, b"c")],
        )]);
        let mut new = old.clone();
        let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new(
            &format!("sha256:{}", "0".repeat(64)),
            rv_lock::PluginRole::Plugin,
        );
        set.coordinates = vec!["com.example:a:1".to_string()];
        set.artifacts = vec![new.platforms[0].artifacts[0].coordinate.clone()];
        files.tables.sets.push(set);
        let mut shared = new.platforms[0].artifacts[0].clone();
        shared.repo_url = C.to_string();
        files.artifacts.push(shared);
        new.platforms[0]
            .set_plugins(files, &rv_lock::RepoIds::new())
            .unwrap();
        let tables = new.platforms[0].plugins.as_ref().unwrap();
        assert!(!tables.shared_origins.is_empty());
        assert_eq!(violations(&old, &new), []);
    }

    /// A parent's `other_repo_urls` and the origins plugins read it through,
    /// `plugins.shared_pom_origins`, are origins of the file: one the base
    /// lock records beside the same `repo_url` passes, one it never
    /// recorded is new and a change. A `range_versions` row names a
    /// repository whose list named a version, and pins no file.
    #[test]
    fn a_parent_s_other_origins_and_a_range_s_list_follow_the_origin_rules() {
        const C: &str = "https://c.example/";
        let parent = "com.example:parent:1";
        let mut old = lock(&[("linux", vec![row("other", "1", B, b"other")])]);
        let pin = SupportPom::new(A, Sha256::from_bytes(b"parent"));
        old.platforms[0]
            .support_poms
            .insert(parent.to_string(), pin.clone());
        let gained = |origin: &str| {
            let mut new = old.clone();
            let mut beside = pin.clone();
            beside.add_origin(origin);
            new.platforms[0]
                .support_poms
                .insert(parent.to_string(), beside);
            new
        };
        let read = |origin: &str| {
            let mut new = old.clone();
            let files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            new.platforms[0]
                .set_plugins(files, &rv_lock::RepoIds::new())
                .unwrap();
            (new.platforms[0]
                .plugins
                .as_mut()
                .unwrap()
                .shared_pom_origins)
                .insert(parent.to_string(), [origin.to_string()].into());
            new
        };
        let pom = "com.example:parent:1:pom";
        for new in [gained(B), read(B)] {
            assert_eq!(violations(&old, &new), []);
        }
        for new in [gained(C), read(C)] {
            assert_eq!(
                violations(&old, &new),
                [found("new-origin", pom), found("changed-origin", pom)]
            );
        }
        let mut listed = old.clone();
        listed.platforms[0].modules[0]
            .range_versions
            .push(rv_lock::RangeVersion {
                group: "com.example".to_string(),
                artifact: "other".to_string(),
                version: "1".to_string(),
                origin: C.to_string(),
            });
        assert_eq!(violations(&old, &listed), []);
    }

    /// A `version-check` set's files follow the rules of any plugin's.
    #[test]
    fn a_version_check_set_s_files_follow_the_origin_rules() {
        const C: &str = "https://c.example/";
        let old = lock(&[("linux", vec![row("a", "1", A, b"a")])]);
        let mut new = old.clone();
        let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let mut set = rv_lock::PluginSet::new(
            &format!("sha256:{}", "0".repeat(64)),
            rv_lock::PluginRole::VersionCheck,
        );
        set.coordinates = vec!["com.example:versions:1".to_string()];
        set.artifacts = vec![new.platforms[0].artifacts[0].coordinate.clone()];
        files.tables.sets.push(set);
        let mut shared = new.platforms[0].artifacts[0].clone();
        shared.repo_url = C.to_string();
        files.artifacts.push(shared);
        new.platforms[0]
            .set_plugins(files, &rv_lock::RepoIds::new())
            .unwrap();
        let jar = "com.example:a:1:jar";
        assert_eq!(
            violations(&old, &new),
            [found("new-origin", jar), found("changed-origin", jar)]
        );
    }

    /// A jar that a dependency row pins with two algorithms and a build
    /// extension pins with SHA-256 compares row by row.
    #[test]
    fn a_dependency_jar_that_a_build_extension_loads_passes_against_itself() {
        let mut ext = row("ext", "1", A, b"ext");
        ext.checksums
            .push(Digest::of_bytes(HashAlgorithm::Sha1, b"ext"));
        let mut old = lock(&[("linux", vec![ext])]);
        old.platforms[0].modules[0].extensions.push(ExtensionJar {
            gav: Gav::new("com.example", "ext", "1"),
            classifier: None,
            sha256: Sha256::from_bytes(b"ext"),
            role: rv_lock::ExtensionRole::Build,
        });
        assert_eq!(violations(&old, &old), []);
    }

    /// A platform of the base lock keeps its own origin for a file that a
    /// new row pins there, here a companion POM now read as a parent.
    #[test]
    fn a_file_in_another_row_keeps_its_platforms_origin() {
        let pom = |origin: &str| {
            let mut lib = row("lib", "1", origin, b"lib");
            lib.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            lib
        };
        let old = lock(&[("linux", vec![pom(A)]), ("windows", vec![pom(B)])]);
        let mut new = old.clone();
        new.platforms[0].artifacts.clear();
        new.platforms[0].support_poms.insert(
            "com.example:lib:1".to_string(),
            SupportPom::new(B, Sha256::from_bytes(b"pom")),
        );
        assert_eq!(
            violations(&old, &new),
            [found("changed-origin", "com.example:lib:1:pom")]
        );
    }

    /// A `repinned` entry accepts the file it names under either of two
    /// coordinates that name one path.
    #[test]
    fn a_repinned_entry_holds_for_each_coordinate_of_its_path() {
        let file = |extension: &str, classifier: &str, bytes: &[u8]| {
            let coordinate =
                ArtifactCoord::new("com.example", "a", "1", extension, Some(classifier));
            let mut row = LockArtifact::new(coordinate, A.to_string());
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(bytes))];
            row
        };
        let old = lock(&[(
            "linux",
            vec![file("gz", "x.tar", b"a"), file("tar.gz", "x", b"a")],
        )]);
        let new = lock(&[(
            "linux",
            vec![file("gz", "x.tar", b"b"), file("tar.gz", "x", b"b")],
        )]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raeva.toml");
        std::fs::write(
            &path,
            format!(
                "[[policy.repinned]]\ncoordinate = 'com.example:a:1:gz:x.tar'\n\
                 sha256 = '{}'\nreason = 'rebuilt by the vendor'\n",
                Sha256::from_bytes(b"b").as_str()
            ),
        )
        .unwrap();
        let policy = rv_config::load_policy(&path).unwrap();
        assert_eq!(violations_with(&old, &new, &policy), Vec::<Value>::new());
    }

    /// A valid lock compared with itself passes, also where its platforms
    /// pin one path apart.
    #[test]
    fn a_lock_with_platforms_that_pin_a_path_apart_passes_against_itself() {
        let old = lock(&[
            ("linux", vec![row("lib", "1", A, b"linux")]),
            ("macos", vec![row("lib", "1", A, b"macos")]),
        ]);
        assert_eq!(violations(&old, &old), []);
    }

    /// Two origins that print the same stay two: each is its own new
    /// origin, and every block they stand in says that the origins differ
    /// in a part that is not shown.
    #[test]
    fn origins_that_print_the_same_stay_apart_with_a_note() {
        const DOT: &str = "https://c.example/a/./m2/";
        const PLAIN: &str = "https://c.example/a/m2/";
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        let mut both = row("lib", "1", DOT, b"lib");
        both.other_repo_urls = vec![PLAIN.to_string()];
        let new = lock(&[("linux", vec![both])]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        let summary: Vec<(&str, &Value, &Value)> = (found.iter())
            .map(|v| {
                (
                    v["rule"].as_str().unwrap(),
                    &v["new"],
                    &v["unshown_difference"],
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("new-origin", &json!([PLAIN]), &json!(true)),
                ("new-origin", &json!([PLAIN]), &json!(true)),
                ("changed-origin", &json!([PLAIN, PLAIN]), &json!(true)),
            ],
            "{found:?}"
        );
        let apart = lock(&[("linux", vec![row("lib", "1", B, b"lib")])]);
        let found = violations_with(&old, &apart, &LockPolicy::default());
        assert!(!found.is_empty());
        assert!(
            found
                .iter()
                .all(|v| v["unshown_difference"] == json!(false)),
            "{found:?}"
        );
        let report = super::check(
            &old,
            &new,
            &LockPolicy::default(),
            None,
            &LockDiffReport::between(String::new(), String::new(), &old, &new, false).unwrap(),
        );
        let (stdout, stderr) = crate::output::testing::render(false, |human| report.render(human));
        let text = format!("{stdout}{stderr}");
        let notes = text
            .matches("the origins differ in a part that is not shown")
            .count();
        assert_eq!(notes, 3, "{text}");
        assert!(!text.contains("/./"), "{text}");
    }

    /// Origins that trade places between a row and a plugin print the
    /// same lists, but no origin prints as another: nothing is hidden.
    #[test]
    fn origins_that_trade_places_hide_nothing() {
        const C: &str = "https://c.example/";
        let with = |other: &str, plugin: &str| {
            let mut read = row("lib", "1", A, b"lib");
            read.other_repo_urls = vec![other.to_string()];
            let mut lock = lock(&[("linux", vec![read])]);
            let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            let mut set = rv_lock::PluginSet::new(
                &format!("sha256:{}", "0".repeat(64)),
                rv_lock::PluginRole::Plugin,
            );
            set.coordinates = vec!["com.example:p:1".to_string()];
            set.artifacts = vec![lock.platforms[0].artifacts[0].coordinate.clone()];
            files.tables.sets.push(set);
            let mut shared = lock.platforms[0].artifacts[0].clone();
            shared.repo_url = plugin.to_string();
            shared.other_repo_urls = Vec::new();
            files.artifacts.push(shared);
            lock.platforms[0]
                .set_plugins(files, &rv_lock::RepoIds::new())
                .unwrap();
            lock
        };
        let found = violations_with(&with(B, C), &with(C, B), &LockPolicy::default());
        let changed: Vec<_> = (found.iter())
            .filter(|v| v["rule"] == "changed-origin")
            .collect();
        assert!(!changed.is_empty(), "{found:?}");
        for violation in changed {
            assert_eq!(violation["old"], violation["new"], "{violation}");
            assert_eq!(violation["unshown_difference"], json!(false), "{violation}");
        }
    }

    /// Origins that print the same only once the run's secrets are masked
    /// differ in a part that is not shown too.
    #[test]
    fn origins_that_print_the_same_once_secrets_are_masked_say_so() {
        rv_config::register_secret("alpha1234x");
        rv_config::register_secret("bravo5678x");
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        let mut both = row("lib", "1", "https://c.example/alpha1234x/", b"lib");
        both.other_repo_urls = vec!["https://c.example/bravo5678x/".to_string()];
        let new = lock(&[("linux", vec![both])]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        let new_origins: Vec<&Value> = (found.iter())
            .filter(|v| v["rule"] == "new-origin")
            .map(|v| &v["unshown_difference"])
            .collect();
        assert_eq!(new_origins, [&json!(true), &json!(true)], "{found:?}");
    }

    /// A recording names no coordinates; a file it reads names it by its
    /// key, as the diff's plugin changes do.
    #[test]
    fn a_recording_is_named_by_its_key() {
        const C: &str = "https://c.example/";
        let old = lock(&[("linux", vec![row("a", "1", A, b"a")])]);
        let mut new = old.clone();
        let mut files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let key = format!("sha256:{}", "e".repeat(64));
        let mut set = rv_lock::PluginSet::new(&key, rv_lock::PluginRole::Record);
        let traced = row("traced", "1", C, b"traced");
        set.artifacts = vec![traced.coordinate.clone()];
        files.tables.sets.push(set);
        files.artifacts.push(traced);
        new.platforms[0]
            .set_plugins(files, &rv_lock::RepoIds::new())
            .unwrap();
        let found = violations_with(&old, &new, &LockPolicy::default());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["rule"], "new-origin");
        assert_eq!(
            found[0]["places"],
            json!([{"platform": "linux-x86_64", "module": null, "plugin": format!("record {key}")}])
        );
    }

    const REPO1: &str = "https://repo1.maven.org/maven2/";
    const SUPER: &str = "https://repo.maven.apache.org/maven2/";

    /// A file that moves between Maven Central's two names keeps its
    /// origin, also where the base lock records only the other name, and
    /// either name in `allow_origins` names Central.
    #[test]
    fn central_s_two_names_are_one_origin() {
        let both = json!([REPO1, SUPER]);
        for (from, to, names) in [
            (REPO1, SUPER, &both),
            (SUPER, REPO1, &both),
            (REPO1, "https://REPO1.Maven.org:443/maven2", &json!([])),
        ] {
            let old = lock(&[("linux", vec![row("lib", "1", from, b"lib")])]);
            let new = lock(&[("linux", vec![row("lib", "1", to, b"lib")])]);
            assert_eq!(violations(&old, &new), [], "{from} -> {to}");
            let found = check_of(&old, &new, &LockPolicy::default());
            assert_eq!(&found["central_names"], names, "{to}");
        }
        let other = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        let new = lock(&[(
            "linux",
            vec![row("lib", "1", A, b"lib"), row("new", "1", SUPER, b"new")],
        )]);
        let mut policy = LockPolicy::default();
        policy.allow_origins = vec![REPO1.to_string()];
        assert_eq!(violations_with(&other, &new, &policy), Vec::<Value>::new());
    }

    /// Only Maven Central's two `https` names at `/maven2/` on the default
    /// port are Central: a file that moves from Central to any other URL,
    /// such as one with another scheme, path, port or host, moves, and
    /// prints the names the locks record.
    #[test]
    fn a_move_off_central_s_names_still_fails() {
        for to in [
            "http://repo1.maven.org/maven2/",
            "http://repo.maven.apache.org/maven2/",
            "https://repo1.maven.org/maven2/releases/",
            "https://repo1.maven.org/MAVEN2/",
            "https://repo1.maven.org/",
            "https://repo1.maven.org:8443/maven2/",
            "https://repo1.maven.org.example/maven2/",
            "https://repo1-maven.org/maven2/",
            "https://repo.maven.apache.org.example/maven2/",
            B,
        ] {
            let old = lock(&[("linux", vec![row("lib", "1", SUPER, b"lib")])]);
            let new = lock(&[("linux", vec![row("lib", "1", to, b"lib")])]);
            let seen = violations_with(&old, &new, &LockPolicy::default());
            let rules: Vec<&str> = (seen.iter()).map(|v| v["rule"].as_str().unwrap()).collect();
            assert_eq!(rules, ["new-origin", "changed-origin"], "{to}: {seen:?}");
            assert_eq!(seen[1]["old"], json!([SUPER]), "{to}");
            // A move to an origin the base lock knows for another file.
            let old = lock(&[(
                "linux",
                vec![row("lib", "1", REPO1, b"lib"), row("o", "1", to, b"o")],
            )]);
            let new = lock(&[(
                "linux",
                vec![row("lib", "1", to, b"lib"), row("o", "1", to, b"o")],
            )]);
            assert_eq!(
                violations(&old, &new),
                [found("changed-origin", "com.example:lib:1:jar")],
                "{to}"
            );
            let back = violations_with(&new, &old, &LockPolicy::default());
            let rules: Vec<&str> = (back.iter()).map(|v| v["rule"].as_str().unwrap()).collect();
            assert_eq!(rules, ["new-origin", "changed-origin"], "{to}: {back:?}");
            assert_eq!(back[1]["old"], json!([to]), "{to}");
            assert_eq!(back[1]["new"], json!([REPO1]), "{to}");
        }
    }

    /// A row that trades Central under one name for another origin, or a
    /// plugin that took a parent from another origin and now takes it under
    /// Central's other name, has moved a reader, though Central stays among
    /// the origins under the row's own name.
    #[test]
    fn a_trade_of_one_central_name_for_another_origin_moves() {
        const X: &str = "https://x.example/";
        let lib = |other: &str| {
            let mut lib = row("lib", "1", REPO1, b"lib");
            lib.other_repo_urls = vec![other.to_string()];
            lock(&[("linux", vec![lib, row("x", "1", X, b"x")])])
        };
        assert_eq!(violations(&lib(SUPER), &lib(SUPER)), []);
        for (old, new) in [(SUPER, X), (X, SUPER)] {
            assert_eq!(
                violations(&lib(old), &lib(new)),
                [found("changed-origin", "com.example:lib:1:jar")],
                "{old} -> {new}"
            );
        }
        let only_repo1 = lock(&[(
            "linux",
            vec![row("lib", "1", REPO1, b"lib"), row("x", "1", X, b"x")],
        )]);
        assert_eq!(violations(&only_repo1, &lib(SUPER)), []);
        let pom = |origins: &[&str]| {
            let mut lib = row("lib", "1", REPO1, b"lib");
            lib.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            lib.pom_repo_urls = origins.iter().map(|o| o.to_string()).collect();
            lock(&[("linux", vec![lib, row("x", "1", X, b"x")])])
        };
        assert_eq!(violations(&pom(&[REPO1]), &pom(&[SUPER])), []);
        assert_eq!(
            violations(&pom(&[X, REPO1]), &pom(&[SUPER])),
            [found("changed-origin", "com.example:lib:1:pom")]
        );
        let parent = "com.example:parent:1";
        let read = |by_plugin: &str| {
            let mut lock = lock(&[("linux", vec![row("x", "1", X, b"x")])]);
            let pin = SupportPom::new(REPO1, Sha256::from_bytes(b"parent"));
            lock.platforms[0]
                .support_poms
                .insert(parent.to_string(), pin);
            let files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            lock.platforms[0]
                .set_plugins(files, &rv_lock::RepoIds::new())
                .unwrap();
            (lock.platforms[0].plugins.as_mut().unwrap())
                .shared_pom_origins
                .insert(parent.to_string(), [by_plugin.to_string()].into());
            lock
        };
        assert_eq!(
            violations(&read(X), &read(SUPER)),
            [found("changed-origin", "com.example:parent:1:pom")]
        );
    }

    /// A plugin that read a parent from Central under one name and now
    /// reads it under the other has not moved it, beside a row at another
    /// origin too.
    #[test]
    fn a_plugin_that_only_changes_central_s_name_keeps_its_origin() {
        const X: &str = "https://x.example/";
        let parent = "com.example:parent:1";
        let read = |by_plugin: &str| {
            let mut lock = lock(&[("linux", vec![row("o", "1", A, b"o")])]);
            let pin = SupportPom::new(X, Sha256::from_bytes(b"parent"));
            lock.platforms[0]
                .support_poms
                .insert(parent.to_string(), pin);
            let files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
            lock.platforms[0]
                .set_plugins(files, &rv_lock::RepoIds::new())
                .unwrap();
            (lock.platforms[0].plugins.as_mut().unwrap())
                .shared_pom_origins
                .insert(parent.to_string(), [by_plugin.to_string()].into());
            lock
        };
        assert_eq!(violations(&read(REPO1), &read(SUPER)), []);
        assert_eq!(violations(&read(SUPER), &read(REPO1)), []);
    }

    /// A row that drops another origin passes, whether or not its
    /// `repo_url` also moves to Central's other name.
    #[test]
    fn a_dropped_origin_beside_a_central_rename_is_a_drop() {
        const X: &str = "https://x.example/";
        let lib = |at: &str, others: &[&str]| {
            let mut lib = row("lib", "1", at, b"lib");
            lib.other_repo_urls = others.iter().map(|o| o.to_string()).collect();
            lock(&[("linux", vec![lib])])
        };
        let base = lib(REPO1, &[SUPER, X]);
        assert_eq!(violations(&base, &lib(REPO1, &[SUPER])), []);
        assert_eq!(violations(&base, &lib(SUPER, &[REPO1])), []);
    }

    /// A file new to Central under both names comes from one new origin.
    #[test]
    fn both_central_names_new_to_the_base_are_one_new_origin() {
        let old = lock(&[("linux", vec![row("o", "1", A, b"o")])]);
        let mut lib = row("lib", "1", REPO1, b"lib");
        lib.other_repo_urls = vec![SUPER.to_string()];
        let new = lock(&[("linux", vec![row("o", "1", A, b"o"), lib])]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["rule"], "new-origin");
        assert_eq!(found[0]["new"], json!([REPO1, SUPER]));
    }

    /// Other bytes from Central under its other name break the bytes rule.
    #[test]
    fn other_bytes_under_central_s_other_name_fail() {
        let old = lock(&[("linux", vec![row("lib", "1", REPO1, b"lib")])]);
        let new = lock(&[("linux", vec![row("lib", "1", SUPER, b"other")])]);
        assert_eq!(
            violations(&old, &new),
            [found("changed-release-bytes", "com.example:lib:1:jar")]
        );
    }

    /// The gs-maven bump: a module now reads a parent through raeva's
    /// default Central name, which plugins read through the super POM's.
    /// A plugin that then takes it from an origin the base lock knows only
    /// for another file has moved it, as without Central's two names.
    #[test]
    fn a_parent_plugins_read_under_central_s_other_name() {
        const C: &str = "https://c.example/";
        let parent = "org.apache:apache:33";
        let with = |own: &str, read: Option<&str>| {
            let mut lock = lock(&[("linux", vec![row("c", "1", C, b"c")])]);
            let pin = SupportPom::new(own, Sha256::from_bytes(b"parent"));
            lock.platforms[0]
                .support_poms
                .insert(parent.to_string(), pin);
            if let Some(read) = read {
                let files = rv_lock::PluginFiles::new(Sha256::from_bytes(b"inputs"));
                lock.platforms[0]
                    .set_plugins(files, &rv_lock::RepoIds::new())
                    .unwrap();
                (lock.platforms[0].plugins.as_mut().unwrap())
                    .shared_pom_origins
                    .insert(parent.to_string(), [read.to_string()].into());
            }
            lock
        };
        let base = with(SUPER, None);
        let bumped = with(REPO1, Some(SUPER));
        assert_eq!(violations(&base, &bumped), []);
        let pom = "org.apache:apache:33:pom";
        assert_eq!(
            violations(&bumped, &with(REPO1, Some(C))),
            [found("changed-origin", pom)]
        );
        assert_eq!(
            violations(&base, &with(C, Some(SUPER))),
            [found("changed-origin", pom)]
        );
    }

    /// Every field the check serializes is named in the lock diff section
    /// of docs/json-output.md.
    #[test]
    fn the_docs_name_every_check_field() {
        let keys = rv_test_support::fixtures::serde_serialize_fields(include_str!("check.rs"));
        let docs = rv_test_support::fixtures::workspace_file("docs/json-output.md");
        let section = rv_test_support::fixtures::markdown_section(&docs, "## `raeva lock diff`");
        rv_test_support::fixtures::assert_markdown_names(
            section,
            "docs/json-output.md lock diff section",
            &keys,
        );
    }

    /// A hint gives an entry only where one accepts the violation as
    /// written, and each entry it gives loads as the policy it names.
    #[test]
    fn hints_give_an_entry_only_where_it_holds() {
        let load = |toml: &str| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("raeva.toml");
            std::fs::write(&path, toml).unwrap();
            rv_config::load_policy(&path).unwrap()
        };
        let whole = |_: &str| true;
        let hint = super::origin_hint(A, whole, false);
        assert_eq!(load(hint.toml.as_deref().unwrap()).allow_origins, [A]);
        assert!(hint.text.ends_with("not only this one"), "{}", hint.text);
        let moved = super::origin_hint(A, whole, true);
        assert!(moved.text.ends_with("needs its own step"), "{}", moved.text);
        for hint in [
            super::origin_hint("", whole, false),
            super::origin_hint(A, |_| false, false),
            super::origin_hint("not a url", whole, false),
        ] {
            assert_eq!(hint.key, Some("allow_origins"));
            assert_eq!(hint.toml, None, "{}", hint.text);
        }

        let digest = Sha256::from_bytes(b"new").to_string();
        let coordinate = "com.example:a:1:jar:tests";
        let hint = super::bytes_hint(&[coordinate.to_string()], Some(&digest));
        let policy = load(hint.toml.as_deref().unwrap());
        assert_eq!(policy.repinned.len(), 1);
        assert_eq!(policy.repinned[0].coordinate, coordinate);
        assert_eq!(policy.repinned[0].sha256, digest);
        for hint in [
            super::bytes_hint(&[coordinate.to_string()], None),
            super::bytes_hint(&["com.example:a".to_string()], Some(&digest)),
        ] {
            assert_eq!(hint.toml, None, "{}", hint.text);
            assert!(hint.text.contains("off = [\"changed-release-bytes\"]"));
        }

        let hint = super::moved_hint(&[A.to_string()], false);
        let policy = load(hint.toml.as_deref().unwrap());
        assert!(!policy.applies(PolicyRule::ChangedOrigin));
        assert!(policy.applies(PolicyRule::NewOrigin));
        assert!(policy.applies(PolicyRule::ChangedReleaseBytes));
    }

    /// The violations left once the base's policy is the one hint of the
    /// only violation of `old` against `new`.
    fn left_after_the_hint(old: &Lockfile, new: &Lockfile) -> Vec<Value> {
        let found = violations_with(old, new, &LockPolicy::default());
        assert_eq!(found.len(), 1, "{found:?}");
        let toml = found[0]["hint"]["toml"].as_str().expect("an entry");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raeva.toml");
        std::fs::write(&path, toml).unwrap();
        violations_with(old, new, &rv_config::load_policy(&path).unwrap())
    }

    /// A timestamped build pinned under two coordinates of one path: the
    /// entry the hint gives holds for both, as it does for a release.
    #[test]
    fn the_repinned_hint_holds_for_both_coordinates_of_a_snapshot_build() {
        let file = |extension: &str, classifier: &str, bytes: &[u8]| {
            let coordinate = ArtifactCoord::new(
                "com.example",
                "a",
                "1-SNAPSHOT",
                extension,
                Some(classifier),
            );
            let mut row = LockArtifact::new(coordinate, A.to_string());
            row.snapshot = Some(rv_lock::SnapshotStamp::new("20240101.010101", 1).unwrap());
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(bytes))];
            row
        };
        let old = lock(&[(
            "linux",
            vec![file("gz", "x.tar", b"a"), file("tar.gz", "x", b"a")],
        )]);
        let new = lock(&[(
            "linux",
            vec![file("gz", "x.tar", b"b"), file("tar.gz", "x", b"b")],
        )]);
        assert_eq!(left_after_the_hint(&old, &new), Vec::<Value>::new());
    }

    /// Two system dependencies of one file: the hint accepts the new bytes
    /// under each coordinate, as a system file's entry holds for its
    /// coordinate alone.
    #[test]
    fn the_repinned_hint_of_a_system_file_names_each_coordinate() {
        let mut old = lock(&[("linux", vec![])]);
        for artifact in ["vendored", "vendored-alias"] {
            let mut package = rv_lock::LockModulePackage::new(
                ArtifactCoord::new("com.example", artifact, "1", "jar", None),
                Some(rv_lock::Scope::System),
            );
            package.system_path = Some("lib/vendored.jar".to_string());
            package.system_sha256 = Some(Sha256::from_bytes(b"vendored"));
            old.platforms[0].modules[0].packages.push(package);
        }
        let mut new = old.clone();
        for package in &mut new.platforms[0].modules[0].packages {
            package.system_sha256 = Some(Sha256::from_bytes(b"other"));
        }
        assert_eq!(left_after_the_hint(&old, &new), Vec::<Value>::new());
    }

    /// Where some violations have no entry, the text says how many the
    /// merged entries accept.
    #[test]
    fn the_merged_entries_say_how_many_violations_they_accept() {
        const DOT: &str = "https://c.example/a/./m2/";
        const PLAIN: &str = "https://c.example/a/m2/";
        let old = lock(&[("linux", vec![row("lib", "1", A, b"lib")])]);
        let mut hidden = row("other", "1", DOT, b"other");
        hidden.other_repo_urls = vec![PLAIN.to_string()];
        let new = lock(&[("linux", vec![row("lib", "1", A, b"lib2"), hidden])]);
        let report = super::check(
            &old,
            &new,
            &LockPolicy::default(),
            None,
            &LockDiffReport::between(String::new(), String::new(), &old, &new, false).unwrap(),
        );
        assert_eq!(report.violations.len(), 3);
        let (stdout, _) = crate::output::testing::render(false, |human| report.render(human));
        assert!(
            stdout.contains(
                "  3 violations\n  To accept 1 of them, merge this into the base branch's \
                 raeva.toml:\n    [[policy.repinned]]\n"
            ),
            "{stdout}"
        );
    }

    /// A move between two origins that print the same names no origin to
    /// take the file from again, which would read as the one it has now.
    #[test]
    fn a_move_between_origins_that_print_the_same_names_neither() {
        const DOT: &str = "https://c.example/a/./m2/";
        const PLAIN: &str = "https://c.example/a/m2/";
        let old = lock(&[("linux", vec![row("lib", "1", DOT, b"lib")])]);
        let new = lock(&[("linux", vec![row("lib", "1", PLAIN, b"lib")])]);
        let found = violations_with(&old, &new, &LockPolicy::default());
        let moved = (found.iter())
            .find(|v| v["rule"] == "changed-origin")
            .unwrap_or_else(|| panic!("{found:?}"));
        assert_eq!(moved["unshown_difference"], json!(true));
        assert_eq!(
            moved["hint"]["text"],
            "no entry accepts one file's move: take the file from its old origin again, which \
             prints like the new one here, or switch changed-origin off for every file"
        );
    }
}
