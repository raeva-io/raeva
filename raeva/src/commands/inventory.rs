//! One projection of resolved packages for local queries and Cloud inventory.

use crate::error::{CliError, Result};
use rv_lock::{LockArtifact, LockModule, LockPlatform, Lockfile, PackageSource, PluginRole, Scope};
use rv_maven_types::ArtifactCoord;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryPlatform {
    pub(super) platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) jdk: Option<String>,
    pub(super) modules: Vec<InventoryModule>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryModule {
    pub(super) path: String,
    pub(super) group: String,
    pub(super) artifact: String,
    pub(super) version: String,
    pub(super) packaging: String,
    pub(super) packages: Vec<InventoryPackage>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryPackage {
    pub(super) group: String,
    pub(super) artifact: String,
    pub(super) version: String,
    #[serde(rename = "type")]
    pub(super) type_: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) classifier: Option<String>,
    pub(super) kind: String,
    pub(super) scope: Option<String>,
    pub(super) direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sha256: Option<String>,
    pub(super) repositories: Vec<String>,
}

/// What identifies a package in its module, as Cloud does.
impl InventoryPackage {
    fn key(&self) -> (&str, &str, &str, &str, Option<&str>, &str) {
        (
            &self.group,
            &self.artifact,
            &self.version,
            &self.type_,
            self.classifier.as_deref(),
            &self.kind,
        )
    }
}

pub(super) fn platform(
    lock: &Lockfile,
    entry: &LockPlatform,
    include: impl Fn(&ArtifactCoord) -> bool,
) -> InventoryPlatform {
    let rows: HashMap<&ArtifactCoord, &LockArtifact> = (entry.artifacts.iter())
        .map(|row| (&row.coordinate, row))
        .collect();
    let tables = entry.plugins.as_ref();
    // A plugin row's origins include those the plugin sets read it from.
    let ids = |row: &LockArtifact, plugin: bool| -> Vec<String> {
        let maps = [
            Some(entry.repo_ids.as_ref().unwrap_or(&lock.repo_ids)),
            tables.filter(|_| plugin).map(|tables| &tables.repo_ids),
        ];
        let shared = (tables.filter(|_| plugin))
            .and_then(|tables| tables.shared_origins.get(&row.coordinate));
        let origins = (std::iter::once(&row.repo_url).chain(&row.other_repo_urls))
            .chain(shared.into_iter().flatten());
        let ids: BTreeSet<&String> = origins
            .flat_map(|origin| maps.iter().flatten().filter_map(|map| map.get(origin)))
            .flatten()
            .collect();
        ids.into_iter().cloned().collect()
    };
    let modules = (entry.modules.iter())
        .map(|module| {
            let mut packages = Vec::new();
            for package in &module.packages {
                if !include(&package.coordinate) {
                    continue;
                }
                let row = rows.get(&package.coordinate).copied();
                let (kind, sha256, repositories) = match package.source() {
                    PackageSource::Repository => (
                        "dependency",
                        row.and_then(row_sha256),
                        row.map(|row| ids(row, false)).unwrap_or_default(),
                    ),
                    PackageSource::Module(_) => ("module", None, Vec::new()),
                    PackageSource::System(_) => (
                        "system",
                        package
                            .system_sha256
                            .as_ref()
                            .map(|d| d.as_str().to_string()),
                        Vec::new(),
                    ),
                };
                let scope = match package.scope {
                    Scope::Empty => "?".to_string(),
                    scope => scope.lock_text().into_owned(),
                };
                packages.push(InventoryPackage {
                    group: package.coordinate.group_id().to_string(),
                    artifact: package.coordinate.artifact_id().to_string(),
                    version: package.coordinate.version().to_string(),
                    type_: package.maven_type().to_string(),
                    classifier: package.coordinate.classifier().map(str::to_string),
                    kind: kind.to_string(),
                    scope: Some(scope),
                    direct: package.direct_scope.is_some(),
                    sha256,
                    repositories,
                });
            }
            let build = |coordinate: &ArtifactCoord, kind: &str, direct: bool| {
                let row = rows.get(coordinate).copied();
                InventoryPackage {
                    group: coordinate.group_id().to_string(),
                    artifact: coordinate.artifact_id().to_string(),
                    version: coordinate.version().to_string(),
                    type_: coordinate.extension().to_string(),
                    classifier: coordinate.classifier().map(str::to_string),
                    kind: kind.to_string(),
                    scope: None,
                    direct,
                    sha256: row.and_then(row_sha256),
                    repositories: row.map(|row| ids(row, true)).unwrap_or_default(),
                }
            };
            for jar in &module.extensions {
                let coordinate = jar.coord();
                if !include(&coordinate) {
                    continue;
                }
                let mut push_extension = |role: PluginRole| {
                    let mut package = build(&coordinate, role.as_str(), true);
                    package.sha256 = Some(jar.sha256.as_str().to_string());
                    packages.push(package);
                };
                if jar.role.is_build() {
                    push_extension(PluginRole::BuildExtension);
                }
                if jar.role.is_core() {
                    push_extension(PluginRole::CoreExtension);
                }
            }
            // A trace names no module, so its files belong to none.
            let sets = (tables.iter().flat_map(|tables| &tables.sets))
                .filter(|set| set.role != PluginRole::Record && set.modules.contains(&module.path));
            for set in sets {
                let own: Vec<Declared<'_>> = (set.coordinates.iter())
                    .filter_map(|coordinate| declared(set.role, coordinate))
                    .collect();
                for coordinate in &set.artifacts {
                    if !include(coordinate) {
                        continue;
                    }
                    let direct = own.iter().any(|declared| declared.names(coordinate));
                    packages.push(build(coordinate, set.role.as_str(), direct));
                }
            }
            // Stable order keeps the first package's provenance. A plugin file
            // can be direct in one set and transitive in another.
            packages.sort_by(|a, b| a.key().cmp(&b.key()));
            packages.dedup_by(|next, first| {
                if next.key() != first.key() {
                    return false;
                }
                first.direct |= next.direct;
                true
            });
            inventory_module(module, packages)
        })
        .collect();
    InventoryPlatform {
        platform: entry.platform.os_arch(),
        jdk: entry.platform.jdk().map(str::to_string),
        modules,
    }
}

fn inventory_module(module: &LockModule, packages: Vec<InventoryPackage>) -> InventoryModule {
    InventoryModule {
        path: module.path.clone(),
        group: module.gav.group.as_str().to_string(),
        artifact: module.gav.artifact.as_str().to_string(),
        version: module.gav.version().to_string(),
        packaging: module.packaging.clone(),
        packages,
    }
}

fn row_sha256(row: &LockArtifact) -> Option<String> {
    row.sha256().map(ToString::to_string)
}

/// A file a plugin set declares: its own coordinate.
struct Declared<'a> {
    group: &'a str,
    artifact: &'a str,
    extension: &'a str,
    classifier: Option<&'a str>,
    version: &'a str,
}

impl Declared<'_> {
    fn names(&self, coordinate: &ArtifactCoord) -> bool {
        coordinate.group_id() == self.group
            && coordinate.artifact_id() == self.artifact
            && coordinate.version() == self.version
            && coordinate.extension() == self.extension
            && coordinate.classifier() == self.classifier
    }
}

/// A plugin set's coordinate: `group:artifact:version` for a plugin or an
/// extension, the jar; `group:artifact:type[:classifier]:version` for a
/// processor path or test provider entry, where `test-jar` is the `tests`
/// jar.
fn declared(role: PluginRole, coordinate: &str) -> Option<Declared<'_>> {
    let parts: Vec<&str> = coordinate.split(':').collect();
    let (group, artifact, type_, classifier, version) = match (role, parts.as_slice()) {
        (PluginRole::ProcessorPath | PluginRole::TestProvider, [g, a, t, v]) => {
            (*g, *a, *t, None, *v)
        }
        (PluginRole::ProcessorPath | PluginRole::TestProvider, [g, a, t, c, v]) => {
            (*g, *a, *t, Some(*c), *v)
        }
        (PluginRole::ProcessorPath | PluginRole::TestProvider, _) => return None,
        (_, [g, a, v]) => (*g, *a, "jar", None, *v),
        _ => return None,
    };
    let (extension, classifier) = match type_ {
        "test-jar" => ("jar", classifier.or(Some("tests"))),
        "jar" | "maven-plugin" => ("jar", classifier),
        other => (other, classifier),
    };
    Some(Declared {
        group,
        artifact,
        extension,
        classifier,
        version,
    })
}

pub(super) fn is_maven_id(id: &str) -> bool {
    (1..=255).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) enum PackageQuery<'a> {
    Name(&'a str),
    Exact {
        group: &'a str,
        artifact: &'a str,
        version: Option<&'a str>,
    },
}

impl<'a> PackageQuery<'a> {
    pub(super) fn parse(value: &'a str) -> Result<Self> {
        let Some((group, rest)) = value.split_once(':') else {
            if !is_maven_id(value) {
                return Err(CliError::Usage(
                    "Use part of a Maven group or artifact name, such as log4j".into(),
                ));
            }
            return Ok(Self::Name(value));
        };
        let (artifact, version) = rest
            .split_once(':')
            .map_or((rest, None), |(a, v)| (a, Some(v)));
        for (label, id) in [("group", group), ("artifact", artifact)] {
            if !is_maven_id(id) {
                return Err(CliError::Usage(format!(
                    "The {label} {} is not a Maven id: use 1 to 255 of A-Z, a-z, 0-9, '.', '_' and '-'",
                    crate::output::inline_text(id)
                )));
            }
        }
        if version == Some("") {
            return Err(CliError::Usage(
                "Specify a version or remove the trailing ':'".into(),
            ));
        }
        Ok(Self::Exact {
            group,
            artifact,
            version,
        })
    }

    pub(super) fn matches(&self, coord: &ArtifactCoord) -> bool {
        match self {
            Self::Name(name) => [coord.group_id(), coord.artifact_id()]
                .into_iter()
                .any(|id| {
                    id.as_bytes()
                        .windows(name.len())
                        .any(|word| word.eq_ignore_ascii_case(name.as_bytes()))
                }),
            Self::Exact {
                group,
                artifact,
                version,
            } => {
                coord.group_id() == *group
                    && coord.artifact_id() == *artifact
                    && version.is_none_or(|v| coord.version() == v)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plugin_sets_become_packages_of_their_modules_once_per_role() {
        use rv_lock::{PluginFiles, PluginRole, PluginSet};
        use rv_maven_types::{Digest, Gav, Sha256};
        let pinned = |coordinate: &ArtifactCoord, origin: &str| {
            let mut row = LockArtifact::new(coordinate.clone(), origin);
            row.checksums = vec![Digest::Sha256(Sha256::from_bytes(
                coordinate.to_string().as_bytes(),
            ))];
            row.pom_sha256 = Some(Sha256::from_bytes(b"pom"));
            row
        };
        let coordinate =
            |artifact: &str| ArtifactCoord::new("org.example", artifact, "1.0", "jar", None);
        let mut entry = LockPlatform::single_module(
            "linux-x86_64".parse().unwrap(),
            Gav::new("com.example", "app", "1.0"),
            "jar",
            vec![pinned(&coordinate("lib"), "https://repo.example/")],
        );
        let mut files = PluginFiles::new(Sha256::from_bytes(b"inputs"));
        let plugins = "https://plugins.example/";
        for (key, role, own, extra, declared) in [
            (
                'a',
                PluginRole::Plugin,
                "compiler",
                "shared",
                "org.example:compiler:1.0",
            ),
            (
                'b',
                PluginRole::Plugin,
                "surefire",
                "shared",
                "org.example:surefire:1.0",
            ),
            (
                'c',
                PluginRole::BuildExtension,
                "ext",
                "shared",
                "org.example:ext:1.0",
            ),
            (
                'd',
                PluginRole::ProcessorPath,
                "proc",
                "lib",
                "org.example:proc:jar:1.0",
            ),
        ] {
            let mut set = PluginSet::new(&format!("sha256:{}", key.to_string().repeat(64)), role);
            set.coordinates = vec![declared.to_string()];
            set.repo_urls = vec![plugins.to_string()];
            set.artifacts = vec![coordinate(own), coordinate(extra)];
            set.modules = vec!["pom.xml".to_string()];
            files.tables.sets.push(set);
            files.artifacts.push(pinned(&coordinate(own), plugins));
        }
        files.artifacts.push(pinned(&coordinate("shared"), plugins));
        let mut trace = PluginSet::new(&format!("sha256:{}", "e".repeat(64)), PluginRole::Record);
        trace.artifacts = vec![coordinate("traced")];
        files.tables.sets.push(trace);
        files.artifacts.push(pinned(&coordinate("traced"), plugins));
        // The processor path reads the module's lib from the plugin
        // repository too.
        (files.tables.shared_origins).insert(coordinate("lib"), [plugins.to_string()].into());
        let ids = files
            .tables
            .repo_ids
            .entry(plugins.to_string())
            .or_default();
        ids.extend(["plugins".to_string(), "central".to_string()]);
        entry.set_plugins(files, &rv_lock::RepoIds::new()).unwrap();
        let mut lock = Lockfile::new();
        lock.repo_ids.insert(
            "https://repo.example/".to_string(),
            ["corp".to_string()].into(),
        );
        entry.modules[0].extensions.push(rv_lock::ExtensionJar {
            gav: Gav::new("org.example", "modext", "1.0"),
            classifier: None,
            sha256: Sha256::from_bytes(b"modext"),
            role: rv_lock::ExtensionRole::Build,
        });
        lock.platforms.push(entry);
        let document = platform(&lock, &lock.platforms[0], |_| true);
        for name in ["modext", "shared", "surefire", "ignored"] {
            let filtered = platform(&lock, &lock.platforms[0], |c| c.artifact_id() == name);
            let rows = &filtered.modules[0].packages;
            let expected: Vec<_> = document.modules[0]
                .packages
                .iter()
                .filter(|p| p.artifact == name)
                .collect();
            assert_eq!(
                serde_json::to_value(rows).unwrap(),
                serde_json::to_value(expected).unwrap()
            );
        }
        let summary: Vec<String> = (document.modules[0].packages.iter())
            .map(|package| {
                format!(
                    "{} {} {:?} direct={} repos={} sha256={}",
                    package.artifact,
                    package.kind,
                    package.scope,
                    package.direct,
                    package.repositories.join(","),
                    package.sha256.is_some()
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                "compiler plugin None direct=true repos=central,plugins sha256=true",
                "ext build-extension None direct=true repos=central,plugins sha256=true",
                "lib dependency Some(\"compile\") direct=true repos=corp sha256=true",
                "lib processor-path None direct=false repos=central,corp,plugins sha256=true",
                "modext build-extension None direct=true repos= sha256=true",
                "proc processor-path None direct=true repos=central,plugins sha256=true",
                "shared build-extension None direct=false repos=central,plugins sha256=true",
                "shared plugin None direct=false repos=central,plugins sha256=true",
                "surefire plugin None direct=true repos=central,plugins sha256=true",
            ]
        );
    }

    #[test]
    fn a_declared_path_names_its_own_file_only() {
        let jar = |classifier| ArtifactCoord::new("g", "a", "1", "jar", classifier);
        let path = declared(PluginRole::ProcessorPath, "g:a:jar:1").unwrap();
        assert!(path.names(&jar(None)));
        assert!(!path.names(&jar(Some("sources"))));
        let tests = declared(PluginRole::TestProvider, "g:a:test-jar:1").unwrap();
        assert!(tests.names(&jar(Some("tests"))));
        let classified = declared(PluginRole::ProcessorPath, "g:a:jar:x:1").unwrap();
        assert!(classified.names(&jar(Some("x"))));
        let plugin = declared(PluginRole::Plugin, "g:a:1").unwrap();
        assert!(plugin.names(&jar(None)));
        assert!(!plugin.names(&jar(Some("x"))));
        assert!(declared(PluginRole::Plugin, "g:a:jar:1").is_none());
    }
}
