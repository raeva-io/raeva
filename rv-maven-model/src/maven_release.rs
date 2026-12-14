//! The data of one Maven release that plugin resolution follows: its
//! version properties, the plugin versions its default lifecycle bindings
//! name and its super POM's plugin management, read from the files of its
//! `maven-core` and `maven-model-builder` jars. How each line uses them is
//! modelled in code (see `plugin::lifecycle`); the versions are data.
//!
//! raeva carries the files of the newest release of each line it follows
//! exactly, 3.9.16 and 3.10.2, which a project that names only the line
//! resolves for.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

use rv_maven_types::{MavenFingerprint, MavenMode};

use crate::plugin::DEFAULT_PLUGIN_GROUP;

/// The entry of `maven-core-<v>.jar` with the release's version and build.
pub const BUILD_PROPERTIES_ENTRY: &str = "org/apache/maven/messages/build.properties";
/// The entry of a Maven 3.9 `maven-core-<v>.jar` with the default
/// lifecycle bindings of each packaging.
pub const DEFAULT_BINDINGS_ENTRY: &str = "META-INF/plexus/default-bindings.xml";
/// The entry of a Maven 3.9 `maven-core-<v>.jar` with the `clean` and
/// `site` lifecycles.
pub const COMPONENTS_ENTRY: &str = "META-INF/plexus/components.xml";
/// The entry of a Maven 3.10 `maven-core-<v>.jar` with the versions its
/// lifecycle providers bind.
pub const PLUGIN_VERSIONS_ENTRY: &str =
    "org/apache/maven/lifecycle/providers/plugin-versions.properties";
/// The entry of `maven-model-builder-<v>.jar` with the super POM.
pub const SUPER_POM_ENTRY: &str = "org/apache/maven/model/pom-4.0.0.xml";

/// The plugins of `org.apache.maven.plugins` that the default lifecycle
/// bindings of every packaging raeva models name, with `clean` and `site`.
pub(crate) const BOUND_PLUGINS: [&str; 13] = [
    "maven-clean-plugin",
    "maven-site-plugin",
    "maven-resources-plugin",
    "maven-compiler-plugin",
    "maven-surefire-plugin",
    "maven-jar-plugin",
    "maven-install-plugin",
    "maven-deploy-plugin",
    "maven-ejb-plugin",
    "maven-plugin-plugin",
    "maven-war-plugin",
    "maven-rar-plugin",
    "maven-ear-plugin",
];

/// The data files of a release, as its jars hold them.
#[derive(Debug, Clone, Copy, Default)]
pub struct MavenFiles<'a> {
    /// [`BUILD_PROPERTIES_ENTRY`].
    pub build_properties: Option<&'a str>,
    /// [`SUPER_POM_ENTRY`].
    pub super_pom: Option<&'a str>,
    /// [`DEFAULT_BINDINGS_ENTRY`], which Maven 3.9 has.
    pub default_bindings: Option<&'a str>,
    /// [`COMPONENTS_ENTRY`], which Maven 3.9 has.
    pub components: Option<&'a str>,
    /// [`PLUGIN_VERSIONS_ENTRY`], which Maven 3.10 has.
    pub plugin_versions: Option<&'a str>,
}

/// Why a release's files do not give raeva its data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct MavenDataError(String);

impl MavenDataError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// The data of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MavenTables {
    build_version: String,
    /// The version each plugin the `clean` and `site` lifecycles bind
    /// takes, and in 3.10 each of [`BOUND_PLUGINS`].
    bound: BTreeMap<String, String>,
    /// In 3.9, the `default` lifecycle mappings of each packaging.
    mappings: Option<Mappings>,
    /// The super POM's `<pluginManagement>`, as `groupId`, `artifactId`
    /// and version.
    managed: Vec<(String, String, String)>,
    fingerprint: MavenFingerprint,
}

/// The Maven release models are built for: its line, its version and,
/// once raeva has read them, its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenRelease(Arc<Inner>);

#[derive(Debug, PartialEq, Eq)]
struct Inner {
    mode: MavenMode,
    version: String,
    tables: Option<MavenTables>,
}

impl Default for MavenRelease {
    fn default() -> Self {
        Self::builtin(MavenMode::default())
    }
}

/// The files and jar checksums of 3.9.16 and 3.10.2.
const BUILTIN_39: (&str, &str, MavenFiles<'static>) = (
    "5d45c72e3dbfab8b68d15ad4f12777b7d9b5fe4d4adc99c3bd51fb9641fab009",
    "002be86d1f53b36f559a0786034a17598d71087f1935f205a1f9e51d4dd124b3",
    MavenFiles {
        build_properties: Some(include_str!("../maven-releases/3.9.16/build.properties")),
        super_pom: Some(include_str!("../maven-releases/3.9.16/pom-4.0.0.xml")),
        default_bindings: Some(include_str!(
            "../maven-releases/3.9.16/default-bindings.xml"
        )),
        components: Some(include_str!("../maven-releases/3.9.16/components.xml")),
        plugin_versions: None,
    },
);
const BUILTIN_310: (&str, &str, MavenFiles<'static>) = (
    "82f4a36e1b3736e8c19e5c7ae9db28cdfe4f3c37ee624ac2b4c466f579880bb3",
    "0f240468b42efc793d21c764447783282b7931f54f6beb46eedb680a8cbce857",
    MavenFiles {
        build_properties: Some(include_str!("../maven-releases/3.10.2/build.properties")),
        super_pom: Some(include_str!("../maven-releases/3.10.2/pom-4.0.0.xml")),
        default_bindings: None,
        components: None,
        plugin_versions: Some(include_str!(
            "../maven-releases/3.10.2/plugin-versions.properties"
        )),
    },
);

fn builtin_release(mode: MavenMode) -> MavenRelease {
    let (core, model_builder, files) = match mode {
        MavenMode::Maven39 => BUILTIN_39,
        MavenMode::Maven310 => BUILTIN_310,
    };
    let fingerprint = MavenFingerprint {
        version: mode.version().to_string(),
        maven_core_sha256: core.to_string(),
        maven_model_builder_sha256: model_builder.to_string(),
    };
    MavenRelease::read(&files, fingerprint).expect("raeva's built-in Maven data reads")
}

static BUILTIN: LazyLock<[MavenRelease; 2]> = LazyLock::new(|| {
    [
        builtin_release(MavenMode::Maven39),
        builtin_release(MavenMode::Maven310),
    ]
});

impl MavenRelease {
    /// The release of `mode` whose data raeva carries: 3.9.16 or 3.10.2.
    pub fn builtin(mode: MavenMode) -> Self {
        BUILTIN[usize::from(mode == MavenMode::Maven310)].clone()
    }

    /// The release `version`, with raeva's data when it carries that
    /// release's, else without data until [`Self::read`] reads it. `None`
    /// for a version of no line raeva resolves as.
    pub fn of_version(version: &str) -> Option<Self> {
        let mode = MavenMode::of_release(version)?;
        if mode.version() == version {
            return Some(Self::builtin(mode));
        }
        Some(Self(Arc::new(Inner {
            mode,
            version: version.to_string(),
            tables: None,
        })))
    }

    /// The release `fingerprint` names, from its files.
    pub fn read(
        files: &MavenFiles<'_>,
        fingerprint: MavenFingerprint,
    ) -> Result<Self, MavenDataError> {
        let version = fingerprint.version.as_str();
        let mode = MavenMode::of_exact_release(version).ok_or_else(|| {
            MavenDataError::new(format!(
                "{} is no Maven 3.9.x or 3.10.x release",
                rv_maven_types::quoted(version)
            ))
        })?;
        let missing = |entry: &str, jar: &str| {
            MavenDataError::new(format!(
                "{jar}-{version}.jar has no {entry}, which raeva reads the release's data from"
            ))
        };
        let build = files
            .build_properties
            .ok_or_else(|| missing(BUILD_PROPERTIES_ENTRY, "maven-core"))?;
        let build_version = build_version(build, version)?;
        let mut mappings = None;
        let bound = match mode {
            MavenMode::Maven39 => {
                let bindings = files
                    .default_bindings
                    .ok_or_else(|| missing(DEFAULT_BINDINGS_ENTRY, "maven-core"))?;
                let components = files
                    .components
                    .ok_or_else(|| missing(COMPONENTS_ENTRY, "maven-core"))?;
                let (bound, read) = bindings_39(bindings, components, version)?;
                mappings = Some(read);
                bound
            }
            MavenMode::Maven310 => {
                let properties = files
                    .plugin_versions
                    .ok_or_else(|| missing(PLUGIN_VERSIONS_ENTRY, "maven-core"))?;
                bound_versions_310(properties, version)?
            }
        };
        let super_pom = files
            .super_pom
            .ok_or_else(|| missing(SUPER_POM_ENTRY, "maven-model-builder"))?;
        let managed = super_pom_management(super_pom, version)?;
        Ok(Self(Arc::new(Inner {
            mode,
            version: version.to_string(),
            tables: Some(MavenTables {
                build_version,
                bound,
                mappings,
                managed,
                fingerprint,
            }),
        })))
    }

    /// The line the release's behaviour follows.
    pub fn mode(&self) -> MavenMode {
        self.0.mode
    }

    /// Its `maven.version`, such as `3.9.16`.
    pub fn version(&self) -> &str {
        &self.0.version
    }

    /// Whether the release has `change`: the one place raeva asks which
    /// release of a line behaves which way. A pre-release such as
    /// `3.10.0-rc-1` counts as the release it precedes.
    pub fn has(&self, change: MavenChange) -> bool {
        let numbers = self.0.version.split('-').next().unwrap_or_default();
        let mut parts = numbers
            .split('.')
            .skip(1)
            .map(|part| part.parse().unwrap_or(0));
        let release: (u32, u32) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
        let (since, until) = change.releases();
        since <= release && until.is_none_or(|until| release < until)
    }

    /// The changes beyond picking plugins that this release has and 3.9.12
    /// or 3.10.0 lacks, or the reverse, by name: what a graph resolved for it
    /// reads besides the line. Those releases stay when the line's default
    /// moves, so a lock resolved for the line before a move is resolved
    /// again where the new default builds otherwise.
    pub fn graph_differences(&self) -> Vec<String> {
        let baseline = match self.mode() {
            MavenMode::Maven39 => "3.9.12",
            MavenMode::Maven310 => "3.10.0",
        };
        let baseline = Self::of_version(baseline).expect("a release of the line");
        <MavenChange as strum::IntoEnumIterator>::iter()
            .filter(|change| !change.picks_plugins_only())
            .filter(|change| self.has(*change) != baseline.has(*change))
            .map(|change| format!("{change:?}"))
            .collect()
    }

    /// Why raeva locks the dependencies but no build of this release.
    pub fn unlockable_build(&self) -> Option<String> {
        (!self.has(MavenChange::BuildsFollowed) && self.mode() == MavenMode::Maven39).then(|| {
            format!(
                "Maven {} orders some versions and reads some -D values otherwise than later \
                 releases, so raeva locks its dependencies but not its build; Maven 3.9.1 is the \
                 first release whose build raeva locks",
                self.version()
            )
        })
    }

    /// Why raeva cannot lock `construct` for this release, which does not
    /// follow `change` as the releases raeva matches do.
    pub fn unfollowed(&self, construct: &str, change: MavenChange) -> String {
        let release = |(minor, patch): (u32, u32)| format!("3.{minor}.{patch}");
        let (since, until) = change.releases();
        let followed = match (self.has(change), until) {
            (true, Some(until)) => format!(
                "Maven {} and {}",
                release((since.0, since.1.saturating_sub(1))),
                release(until)
            ),
            _ => format!("Maven {} and later", release(since)),
        };
        format!(
            "Maven {} reads {construct} unlike {followed}, which raeva follows, so raeva cannot \
             lock it exactly; have the project use one of those releases, or remove it",
            self.version()
        )
    }

    /// Its `maven.build.version`, once raeva has read its data.
    pub fn build_version(&self) -> Option<&str> {
        Some(&self.0.tables.as_ref()?.build_version)
    }

    /// Whether raeva has the release's data.
    pub fn has_data(&self) -> bool {
        self.0.tables.is_some()
    }

    /// The version and jar checksums the data was read from.
    pub fn fingerprint(&self) -> Option<&MavenFingerprint> {
        Some(&self.0.tables.as_ref()?.fingerprint)
    }

    /// The version the default lifecycle bindings give the plugin
    /// `org.apache.maven.plugins:<artifact_id>`.
    pub(crate) fn bound_version(&self, artifact_id: &str) -> Option<&str> {
        let tables = self.0.tables.as_ref()?;
        tables.bound.get(artifact_id).map(String::as_str)
    }

    /// The `default` lifecycle mapping of `packaging` the release's own
    /// files give, as `Some(None)` for a packaging they do not map; `None`
    /// where the mappings are raeva's model of the line, in 3.10 or
    /// without the data.
    pub(crate) fn mapping(&self, packaging: &str) -> Option<Option<&[BoundMojo]>> {
        let mappings = self.0.tables.as_ref()?.mappings.as_ref()?;
        Some(
            (mappings.iter())
                .find(|(hint, _)| hint == packaging)
                .map(|(_, mojos)| mojos.as_slice()),
        )
    }

    /// The super POM's `<pluginManagement>` as `groupId`, `artifactId` and
    /// version; empty without the data.
    pub(crate) fn managed_plugins(&self) -> &[(String, String, String)] {
        self.0
            .tables
            .as_ref()
            .map_or(&[], |tables| tables.managed.as_slice())
    }
}

/// A behaviour that changed between releases of one Maven line, which
/// [`MavenRelease::has`] answers for a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumIter)]
pub enum MavenChange {
    /// Maven orders versions and reads `-D` values as later releases do
    /// (MNG-7714, MNG-7726): from 3.9.1. raeva locks no build of 3.9.0.
    BuildsFollowed,
    /// `mvn` expands `${...}` in its `-D` values and other options
    /// (MNG-7774): from 3.9.2. Before, a `-D` value stays as written for
    /// the models to expand, and a `-P` or `-s` value is taken literally.
    CommandLineInterpolated,
    /// `.mvn/maven.config` is read as UTF-8: from 3.9.12. Before, in the
    /// JVM's default charset, which on Windows is often another.
    MavenConfigUtf8,
    /// A `<file>` condition reads `${project.basedir}` as the project
    /// directory, as `${basedir}` (MNG-7895): from 3.9.5.
    ProjectBasedirInFileActivation,
    /// `${...}` in `<property>`, `<os>` and `<jdk>` conditions is
    /// interpolated, as in `<file>` ones (MNG-8081): from 3.9.7. Before,
    /// Maven compares them as written.
    ActivationConditionsInterpolated,
    /// An `<os>` `<version>` is compared with `os.version` as written, or
    /// matched as a `regex:` (MNG-5726): from 3.9.7. Before, plexus-utils'
    /// `Os.isVersion` decides, which raeva does not follow.
    OsVersionAsWritten,
    /// An `<os>` condition reads `os.name`, `os.arch` and `os.version` as
    /// a `-D` of `mvn` sets them (MNG-5726): from 3.9.7. Before, the JVM's
    /// own values.
    OsConditionsReadUserProperties,
    /// An `<os>` `<name>`, `<family>`, `<arch>` or `<version>` is compared
    /// without lowercasing it (MNG-8135): 3.9.7 only.
    OsConditionsCaseSensitive,
    /// Of a POM's profiles that share an id, each takes the activation of
    /// the last (MNG-8141): 3.9.7 only, which raeva does not follow.
    DuplicateProfileIdsShareActivation,
    /// A versionless plugin's version must meet the `requiredJavaVersion`
    /// of its descriptor (MNG-7566): from 3.9.12.
    PluginJavaPrerequisite,
    /// A `1.8` JDK meets a `requiredJavaVersion` of `8` in a range too, as
    /// `8`: from 3.9.13. 3.9.12 reads only a requirement of exactly `8` as
    /// `1.8`.
    PluginJavaEightInRanges,
    /// The plugin groups of the project's own plugins join the group
    /// metadata a goal prefix is looked up in: from 3.9.12.
    ProjectPluginGroups,
    /// A goal prefix is looked up in the group metadata before the
    /// project's plugins: 3.9.12 to 3.9.15. Before, all of the project's
    /// plugins, then the managed ones, come first.
    PrefixMetadataFirst,
    /// A goal prefix is looked up first in the project's plugins whose
    /// artifactId holds it, then in its other build plugins: from 3.9.16.
    PrefixNamedPluginsFirst,
    /// Breadth-first collection expands a node a range or `[x]` asked for
    /// even where another version of the artifact was expanded first, and
    /// does not take it for that artifact's winner (maven-resolver 2.0.25,
    /// #2208): from 3.10.1.
    RangeCandidatesExpanded,
    /// A model read from a repository activates its profiles without its
    /// own `<properties>` (#13390): from 3.10.1. 3.10.0 reads them below
    /// the system properties.
    RepositoryProfilesWithoutOwnProperties,
    /// `maven.model.dependencyInterpolation.full=true` reads a model from a
    /// repository with all its profiles too, as a project's (#13347): from
    /// 3.10.1. 3.10.0 lifts only the restricted interpolation.
    FullInterpolationActivatesProfiles,
    /// A parent's `<inherited>false</inherited>` plugin reaches a child
    /// only with an execution that says it is inherited (MNG-6373): from
    /// 3.10.2. Before, it reaches the child without executions, with its
    /// version and dependencies.
    UninheritedPluginNeedsExecution,
    /// A dependency's import of a BOM no longer takes a project build's,
    /// as Maven caches the imports of builds that track locations apart:
    /// from 3.10.2.
    DependencyImportsApart,
    /// The breadth-first dependency collector keys its skipper by the full
    /// artifact coordinate, including the version, so a conflicting version
    /// remains available to conflict resolution (Maven #14155). This
    /// release also orders conflict cycles by strongly connected component
    /// (Resolver 2.0.27, #2325). Both apply from 3.10.3.
    VersionedBfSkipper,
    /// A BOM whose POM comes from this reactor is built as a project when a
    /// project imports it, rather than as an external model (Maven #14124):
    /// from 3.10.3.
    ReactorBomAsProject,
    /// A packaging core maps takes core's lifecycle mapping over a build
    /// extension's (#13582): 3.10.1 only. Otherwise the extension's wins.
    CoreMappingsBeatExtensions,
    /// `${rootDirectory}` is no longer `${project.rootDirectory}`, so a
    /// property of that name answers it (#13883): from 3.10.1.
    RootDirectoryPrefixedOnly,
    /// `mvn` takes one `?` off a `-P` id after its `!`, `-` or `+`, as
    /// Maven 4 marks an optional profile, and skips an id left empty: in
    /// 3.10.2, not in 3.10.0; 3.10.1 is not checked. Before, the `?` is
    /// part of the id.
    OptionalProfileIds,
}

impl MavenChange {
    /// Whether it changes only how a plugin version or prefix is picked,
    /// which plugin tables record with the release.
    fn picks_plugins_only(self) -> bool {
        matches!(
            self,
            Self::PluginJavaPrerequisite
                | Self::PluginJavaEightInRanges
                | Self::ProjectPluginGroups
                | Self::PrefixMetadataFirst
                | Self::PrefixNamedPluginsFirst
        )
    }

    /// The first release that has it and the first after that does not,
    /// as minor and patch numbers of Maven 3.
    fn releases(self) -> ((u32, u32), Option<(u32, u32)>) {
        match self {
            Self::BuildsFollowed => ((9, 1), None),
            Self::CommandLineInterpolated => ((9, 2), None),
            Self::ProjectBasedirInFileActivation => ((9, 5), None),
            Self::ActivationConditionsInterpolated
            | Self::OsVersionAsWritten
            | Self::OsConditionsReadUserProperties => ((9, 7), None),
            Self::OsConditionsCaseSensitive | Self::DuplicateProfileIdsShareActivation => {
                ((9, 7), Some((9, 8)))
            }
            Self::PluginJavaPrerequisite | Self::ProjectPluginGroups | Self::MavenConfigUtf8 => {
                ((9, 12), None)
            }
            Self::PluginJavaEightInRanges => ((9, 13), None),
            Self::PrefixMetadataFirst => ((9, 12), Some((9, 16))),
            Self::PrefixNamedPluginsFirst => ((9, 16), None),
            Self::RangeCandidatesExpanded
            | Self::RepositoryProfilesWithoutOwnProperties
            | Self::FullInterpolationActivatesProfiles
            | Self::RootDirectoryPrefixedOnly => ((10, 1), None),
            Self::UninheritedPluginNeedsExecution
            | Self::DependencyImportsApart
            | Self::OptionalProfileIds => ((10, 2), None),
            Self::VersionedBfSkipper | Self::ReactorBomAsProject => ((10, 3), None),
            Self::CoreMappingsBeatExtensions => ((10, 1), Some((10, 2))),
        }
    }
}

/// A plugin version as raeva takes it from a release's files.
fn checked_version(text: &str, what: impl Fn() -> String) -> Result<&str, MavenDataError> {
    // A version is one path segment of the plugin's files: it starts with
    // a letter or digit, so it is never `..`, and holds no separator.
    let valid = text.len() <= 64
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && (text.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if valid {
        Ok(text)
    } else {
        Err(MavenDataError::new(format!(
            "{} names the version {}, which is not a plugin version",
            what(),
            rv_maven_types::quoted(text)
        )))
    }
}

/// The `key=value` or `key:value` lines of a Maven-written properties
/// file, the last of a key winning as in `java.util.Properties`. A line
/// with an escape or a continuation is refused rather than misread.
fn properties<'a>(
    text: &'a str,
    source: &str,
) -> Result<BTreeMap<&'a str, &'a str>, MavenDataError> {
    let mut entries = BTreeMap::new();
    // Java ends a line at \n, \r or \r\n.
    for line in text
        .split(['\n', '\r'])
        .map(|line| line.trim_start_matches([' ', '\t', '\x0c']))
    {
        if line.is_empty() || line.starts_with(['#', '!']) {
            continue;
        }
        if line.contains('\\') {
            return Err(MavenDataError::new(format!(
                "{source} has a line with an escape raeva does not read"
            )));
        }
        let Some(at) = line.find(['=', ':', ' ', '\t', '\x0c']) else {
            entries.insert(line, "");
            continue;
        };
        let (key, rest) = line.split_at(at);
        let value = rest.trim_start_matches([' ', '\t', '\x0c']);
        let value = value.strip_prefix(['=', ':']).unwrap_or(value);
        // Java keeps the value's trailing whitespace.
        entries.insert(key, value.trim_start_matches([' ', '\t', '\x0c']));
    }
    Ok(entries)
}

/// `maven.build.version` as Maven 3 prints it: `Apache Maven 3.9.12
/// (848fbb…)`.
fn build_version(text: &str, version: &str) -> Result<String, MavenDataError> {
    let source = format!("{BUILD_PROPERTIES_ENTRY} of maven-core-{version}.jar");
    let properties = properties(text, &source)?;
    let named = properties.get("version").copied();
    if named != Some(version) {
        return Err(MavenDataError::new(format!(
            "{BUILD_PROPERTIES_ENTRY} of maven-core-{version}.jar names the version {}, not {version}",
            rv_maven_types::quoted(named.unwrap_or_default())
        )));
    }
    let (Some(name), Some(build)) = (
        properties.get("distributionName"),
        properties.get("buildNumber"),
    ) else {
        return Err(MavenDataError::new(format!(
            "{BUILD_PROPERTIES_ENTRY} of maven-core-{version}.jar has no distributionName or \
             buildNumber"
        )));
    };
    let printable = |text: &str| text.chars().all(|c| !c.is_control()) && text.len() <= 128;
    if !printable(name) || !printable(build) {
        return Err(MavenDataError::new(format!(
            "{BUILD_PROPERTIES_ENTRY} of maven-core-{version}.jar has an unprintable \
             distributionName or buildNumber"
        )));
    }
    Ok(format!("{name} {version} ({build})"))
}

/// Record `artifact_id` at `version`, refusing a second version.
fn bind(
    bound: &mut BTreeMap<String, String>,
    artifact_id: &str,
    version: &str,
    source: &str,
) -> Result<(), MavenDataError> {
    match bound.get(artifact_id) {
        Some(known) if known != version => Err(MavenDataError::new(format!(
            "{source} binds {artifact_id} at both {known} and {version}"
        ))),
        _ => {
            bound.insert(artifact_id.to_string(), version.to_string());
            Ok(())
        }
    }
}

fn complete(
    bound: BTreeMap<String, String>,
    source: &str,
) -> Result<BTreeMap<String, String>, MavenDataError> {
    if let Some(absent) = BOUND_PLUGINS.iter().find(|id| !bound.contains_key(**id)) {
        return Err(MavenDataError::new(format!(
            "{source} names no version of {absent}"
        )));
    }
    Ok(bound)
}

/// A mojo a Maven 3.9 release's `default-bindings.xml` binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundMojo {
    pub(crate) phase: String,
    pub(crate) group_id: String,
    pub(crate) artifact_id: String,
    pub(crate) version: String,
    pub(crate) goal: String,
}

/// A Maven id: letters, digits, `.`, `_` and `-`.
fn is_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && (id.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// The `default` lifecycle mappings of each packaging of a 3.9 release, as
/// Maven binds them (in its `HashMap` order, which
/// [`crate::parse_lifecycle_mappings`] keeps), and the versions of the
/// `clean` and `site` lifecycles' plugins.
#[allow(clippy::type_complexity)]
/// The default lifecycle's mojos of each packaging, in Maven's order.
type Mappings = Vec<(String, Vec<BoundMojo>)>;

/// Refuse a `default-bindings.xml` whose mappings bind what raeva does
/// not model: one packaging mapped twice, or a packaging's own `clean`
/// or `site` lifecycle, which Maven takes over the `components.xml` one.
fn refuse_unmodelled_mappings(bindings: &str, source: &str) -> Result<(), MavenDataError> {
    let set = crate::plugin::descriptor::root(bindings, "default-bindings.xml")
        .map_err(|error| MavenDataError::new(format!("{source} does not read: {error}")))?;
    let mut packagings = BTreeSet::new();
    let components = (set.child("components").into_iter()).flat_map(|list| &list.children);
    for component in components.filter(|component| {
        component.child_value("role") == Some("org.apache.maven.lifecycle.mapping.LifecycleMapping")
    }) {
        let packaging = component.child_value("role-hint").unwrap_or_default();
        if !packagings.insert(packaging) {
            return Err(MavenDataError::new(format!(
                "{source} maps the packaging {} twice",
                rv_maven_types::quoted(packaging)
            )));
        }
        let lifecycles = (component.child("configuration"))
            .and_then(|configuration| configuration.child("lifecycles"));
        let ids: Vec<Option<&str>> = (lifecycles.into_iter())
            .flat_map(|lifecycles| &lifecycles.children)
            .map(|lifecycle| lifecycle.child_value("id"))
            .collect();
        // Maven binds nothing for a lifecycle without an id.
        if ids.contains(&None) {
            return Err(MavenDataError::new(format!(
                "{source} maps a lifecycle without an id for the packaging {}",
                rv_maven_types::quoted(packaging)
            )));
        }
        if let Some(id) = ids.iter().flatten().find(|id| **id != "default") {
            return Err(MavenDataError::new(format!(
                "{source} maps the {} lifecycle for the packaging {}, which raeva does not \
                 model",
                rv_maven_types::quoted(id),
                rv_maven_types::quoted(packaging)
            )));
        }
        if ids.len() > 1 {
            return Err(MavenDataError::new(format!(
                "{source} maps the default lifecycle twice for the packaging {}",
                rv_maven_types::quoted(packaging)
            )));
        }
    }
    Ok(())
}

fn bindings_39(
    bindings: &str,
    components: &str,
    version: &str,
) -> Result<(BTreeMap<String, String>, Mappings), MavenDataError> {
    let source = format!("{DEFAULT_BINDINGS_ENTRY} of maven-core-{version}.jar");
    let read = crate::parse_lifecycle_mappings(bindings)
        .map_err(|error| MavenDataError::new(format!("{source} does not read: {error}")))?;
    refuse_unmodelled_mappings(bindings, &source)?;
    if let Some(packaging) = (crate::plugin::lifecycle::MODELLED_PACKAGINGS.iter())
        .find(|packaging| !read.iter().any(|(hint, _)| hint == *packaging))
    {
        return Err(MavenDataError::new(format!(
            "{source} maps no packaging {packaging}"
        )));
    }
    let mut mappings = Vec::new();
    for (packaging, mapping) in read {
        let mut bound = Vec::new();
        for mojo in mapping.default {
            let Some(text) = mojo.version.as_deref() else {
                return Err(MavenDataError::new(format!(
                    "{source} binds {} without a version",
                    mojo.artifact_id
                )));
            };
            let checked = checked_version(text, || source.clone())?;
            if !is_id(&mojo.group_id) || !is_id(&mojo.artifact_id) || !is_id(&mojo.goal) {
                return Err(MavenDataError::new(format!(
                    "{source} binds a plugin whose coordinates or goal are not Maven ids"
                )));
            }
            bound.push(BoundMojo {
                phase: mojo.phase,
                group_id: mojo.group_id,
                artifact_id: mojo.artifact_id,
                version: checked.to_string(),
                goal: mojo.goal,
            });
        }
        // Maven reads a mapping's mojos from shapes other than `<phases>`
        // too; raeva reads none from those, and would bind nothing.
        if bound.is_empty() {
            return Err(MavenDataError::new(format!(
                "{source} binds no plugin for the packaging {}",
                rv_maven_types::quoted(&packaging)
            )));
        }
        mappings.push((packaging, bound));
    }
    let source = format!("{COMPONENTS_ENTRY} of maven-core-{version}.jar");
    let set = crate::plugin::descriptor::root(components, "components.xml")
        .map_err(|error| MavenDataError::new(format!("{source} does not read: {error}")))?;
    let components = (set.child("components").into_iter()).flat_map(|list| &list.children);
    let mut bound = BTreeMap::new();
    // The phases and goals raeva's model of the line binds them to.
    for (lifecycle, expected) in [
        ("clean", &[("clean", "maven-clean-plugin", "clean")][..]),
        (
            "site",
            &[
                ("site", "maven-site-plugin", "site"),
                ("site-deploy", "maven-site-plugin", "deploy"),
            ][..],
        ),
    ] {
        let component = components.clone().find(|component| {
            component.child_value("role") == Some("org.apache.maven.lifecycle.Lifecycle")
                && component.child_value("role-hint") == Some(lifecycle)
        });
        let phases = (component.and_then(|component| component.child("configuration")))
            .and_then(|configuration| configuration.child("default-phases"));
        let Some(phases) = phases else {
            return Err(MavenDataError::new(format!(
                "{source} has no default phases of the {lifecycle} lifecycle"
            )));
        };
        let mut read = Vec::new();
        for phase in &phases.children {
            let spec = phase.value.as_deref().unwrap_or_default();
            let parts: Vec<&str> = spec.split(':').map(str::trim).collect();
            let [DEFAULT_PLUGIN_GROUP, artifact_id, version, goal] = parts[..] else {
                return Err(MavenDataError::new(format!(
                    "{source} binds the phase {} to {}, which is no \
                     org.apache.maven.plugins:artifact:version:goal",
                    phase.name,
                    rv_maven_types::quoted(spec)
                )));
            };
            let checked = checked_version(version, || source.clone())?;
            bind(&mut bound, artifact_id, checked, &source)?;
            read.push((phase.name.as_str(), artifact_id, goal));
        }
        read.sort_unstable();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        if read != expected {
            return Err(MavenDataError::new(format!(
                "{source} binds the {lifecycle} lifecycle otherwise than raeva models Maven 3.9"
            )));
        }
    }
    Ok((bound, mappings))
}

fn bound_versions_310(
    text: &str,
    version: &str,
) -> Result<BTreeMap<String, String>, MavenDataError> {
    let source = format!("{PLUGIN_VERSIONS_ENTRY} of maven-core-{version}.jar");
    let mut bound = BTreeMap::new();
    for (key, value) in properties(text, &source)? {
        if BOUND_PLUGINS.contains(&key) {
            let checked = checked_version(value, || source.clone())?;
            bind(&mut bound, key, checked, &source)?;
        }
    }
    complete(bound, &source)
}

fn super_pom_management(
    text: &str,
    version: &str,
) -> Result<Vec<(String, String, String)>, MavenDataError> {
    let source = format!("{SUPER_POM_ENTRY} of maven-model-builder-{version}.jar");
    let project = crate::plugin::descriptor::root(text, "the super POM")
        .map_err(|error| MavenDataError::new(format!("{source} does not read: {error}")))?;
    let named_project = crate::document::root_element(text).is_ok_and(|root| {
        (root.strip_prefix("<project")).is_some_and(|rest| {
            rest.starts_with(|c: char| c == '>' || c == '/' || c.is_whitespace())
        })
    });
    if !named_project
        || project.child_value("modelVersion") != Some("4.0.0")
        || project.child("build").is_none()
    {
        return Err(MavenDataError::new(format!(
            "{source} is no super POM: it is no project of modelVersion 4.0.0 with a build"
        )));
    }
    let plugins = (project.child("build"))
        .and_then(|build| build.child("pluginManagement"))
        .and_then(|management| management.child("plugins"))
        .map(|plugins| plugins.children.as_slice())
        .unwrap_or_default();
    let mut managed = Vec::new();
    for plugin in plugins.iter().filter(|plugin| plugin.name == "plugin") {
        let group_id = plugin
            .child_value("groupId")
            .unwrap_or(DEFAULT_PLUGIN_GROUP);
        let (Some(artifact_id), Some(text)) = (
            plugin.child_value("artifactId"),
            plugin.child_value("version"),
        ) else {
            return Err(MavenDataError::new(format!(
                "{source} manages a plugin without an artifactId or version"
            )));
        };
        let checked = checked_version(text, || source.clone())?;
        let valid_id = |id: &str| {
            !id.is_empty()
                && id.len() <= 255
                && (id.bytes())
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        };
        if !valid_id(group_id) || !valid_id(artifact_id) {
            return Err(MavenDataError::new(format!(
                "{source} manages a plugin whose coordinates are not Maven ids"
            )));
        }
        managed.push((
            group_id.to_string(),
            artifact_id.to_string(),
            checked.to_string(),
        ));
    }
    Ok(managed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// maven-core 3.9.16's and maven-model-builder 3.9.16's files, with
    /// the SHA-256 of those jars on Maven Central.
    pub(crate) fn maven_3_9_16() -> MavenRelease {
        MavenRelease::read(&files_3_9_16(), fingerprint_3_9_16()).unwrap()
    }

    fn files_3_9_16() -> MavenFiles<'static> {
        MavenFiles {
            build_properties: Some(include_str!("../maven-releases/3.9.16/build.properties")),
            super_pom: Some(include_str!("../maven-releases/3.9.16/pom-4.0.0.xml")),
            default_bindings: Some(include_str!(
                "../maven-releases/3.9.16/default-bindings.xml"
            )),
            components: Some(include_str!("../maven-releases/3.9.16/components.xml")),
            plugin_versions: None,
        }
    }

    fn fingerprint_3_9_16() -> MavenFingerprint {
        MavenFingerprint {
            version: "3.9.16".to_string(),
            maven_core_sha256: "5d45c72e3dbfab8b68d15ad4f12777b7d9b5fe4d4adc99c3bd51fb9641fab009"
                .to_string(),
            maven_model_builder_sha256:
                "002be86d1f53b36f559a0786034a17598d71087f1935f205a1f9e51d4dd124b3".to_string(),
        }
    }

    /// maven-core 3.9.12's and maven-model-builder 3.9.12's files, with
    /// the SHA-256 of those jars on Maven Central.
    pub(crate) fn maven_3_9_12() -> MavenRelease {
        MavenRelease::read(&files_3_9_12(), fingerprint_3_9_12()).unwrap()
    }

    fn files_3_9_12() -> MavenFiles<'static> {
        MavenFiles {
            build_properties: Some(include_str!("../maven-releases/3.9.12/build.properties")),
            super_pom: Some(include_str!("../maven-releases/3.9.12/pom-4.0.0.xml")),
            default_bindings: Some(include_str!(
                "../maven-releases/3.9.12/default-bindings.xml"
            )),
            components: Some(include_str!("../maven-releases/3.9.12/components.xml")),
            plugin_versions: None,
        }
    }

    fn fingerprint_3_9_12() -> MavenFingerprint {
        MavenFingerprint {
            version: "3.9.12".to_string(),
            maven_core_sha256: "1ee217c759a895771a07a2018c026bba01373305d9bad0099f06dbbdbcf2c332"
                .to_string(),
            maven_model_builder_sha256:
                "1cb12b9e51b9855599dd1d02e77f08ff88772e9d4b4a7c4ee1e5d7a4f2b9b9ea".to_string(),
        }
    }

    /// The version the `jar` packaging's bindings give `artifact_id`.
    fn default_version<'a>(release: &'a MavenRelease, artifact_id: &str) -> Option<&'a str> {
        let bindings = crate::plugin::lifecycle::default_lifecycle_bindings("jar", release)?;
        (bindings.into_iter())
            .find(|mojo| mojo.artifact_id == artifact_id)
            .and_then(|mojo| mojo.version)
    }

    #[test]
    fn each_release_binds_its_own_versions() {
        let builtin = MavenRelease::builtin(MavenMode::Maven39);
        assert_eq!(builtin.version(), "3.9.16");
        assert_eq!(builtin, maven_3_9_16());
        assert_eq!(
            builtin.build_version(),
            Some("Apache Maven 3.9.16 (2bdd9fddda4b155ebf8000e807eb73fd829a51d5)")
        );
        for (plugin, version) in [
            ("maven-resources-plugin", "3.4.0"),
            ("maven-compiler-plugin", "3.15.0"),
            ("maven-surefire-plugin", "3.5.4"),
            ("maven-install-plugin", "3.1.4"),
            ("maven-clean-plugin", "3.2.0"),
            ("maven-site-plugin", "3.12.1"),
        ] {
            assert_eq!(default_version(&builtin, plugin), Some(version), "{plugin}");
        }
        let release = maven_3_9_12();
        assert_eq!(release.mode(), MavenMode::Maven39);
        assert_eq!(
            release.build_version(),
            Some("Apache Maven 3.9.12 (848fbb4bf2d427b72bdb2471c22fced7ebd9a7a1)")
        );
        assert_eq!(
            default_version(&release, "maven-resources-plugin"),
            Some("3.3.1")
        );
        // The super POM manages the same four plugins as 3.9.16's.
        assert_eq!(release.managed_plugins(), builtin.managed_plugins());
        assert_eq!(builtin.managed_plugins().len(), 4);
        let maven_310 = MavenRelease::builtin(MavenMode::Maven310);
        assert_eq!(
            maven_310.build_version(),
            Some("Apache Maven 3.10.2 (61b8bc355f4c4325463c22aa9afe4e7811a290f8)")
        );
        assert_eq!(
            maven_310.bound_version("maven-surefire-plugin"),
            Some("3.6.1")
        );
        assert!(maven_310.managed_plugins().is_empty());
    }

    /// A graph depends on the release where it changes more than picking
    /// plugins, measured from the release raeva carries for the line.
    #[test]
    fn a_release_names_where_its_graphs_differ() {
        let differences = |version: &str| {
            MavenRelease::of_version(version)
                .unwrap()
                .graph_differences()
        };
        assert!(differences("3.9.12").is_empty());
        assert!(differences("3.9.16").is_empty());
        assert!(differences("3.10.0").is_empty());
        assert_eq!(differences("3.9.11"), ["MavenConfigUtf8"]);
        assert!(differences("3.9.6").contains(&"ActivationConditionsInterpolated".to_string()));
        // A lock of the 3.10 line, which follows 3.10.2, differs from one
        // resolved for the line before its default moved from 3.10.0.
        assert_eq!(
            MavenRelease::builtin(MavenMode::Maven310).graph_differences(),
            differences("3.10.2")
        );
        assert_eq!(
            differences("3.10.2"),
            [
                "RangeCandidatesExpanded",
                "RepositoryProfilesWithoutOwnProperties",
                "FullInterpolationActivatesProfiles",
                "UninheritedPluginNeedsExecution",
                "DependencyImportsApart",
                "RootDirectoryPrefixedOnly",
                "OptionalProfileIds",
            ]
        );
    }

    #[test]
    fn a_release_has_the_changes_of_its_patch() {
        use MavenChange::*;
        // Each change with the last release without it and the first with
        // it, then the first without it again where it ended.
        let bounds: [(MavenChange, &[&str]); 25] = [
            (BuildsFollowed, &["3.9.0", "3.9.1"]),
            (MavenConfigUtf8, &["3.9.11", "3.9.12"]),
            (RootDirectoryPrefixedOnly, &["3.10.0", "3.10.1"]),
            (CoreMappingsBeatExtensions, &["3.10.0", "3.10.1", "3.10.2"]),
            (CommandLineInterpolated, &["3.9.1", "3.9.2"]),
            (ProjectBasedirInFileActivation, &["3.9.4", "3.9.5"]),
            (ActivationConditionsInterpolated, &["3.9.6", "3.9.7"]),
            (OsVersionAsWritten, &["3.9.6", "3.9.7"]),
            (OsConditionsReadUserProperties, &["3.9.6", "3.9.7"]),
            (OsConditionsCaseSensitive, &["3.9.6", "3.9.7", "3.9.8"]),
            (
                DuplicateProfileIdsShareActivation,
                &["3.9.6", "3.9.7", "3.9.8"],
            ),
            (PluginJavaPrerequisite, &["3.9.11", "3.9.12"]),
            (PluginJavaEightInRanges, &["3.9.12", "3.9.13"]),
            (ProjectPluginGroups, &["3.9.11", "3.9.12"]),
            (PrefixMetadataFirst, &["3.9.11", "3.9.12", "3.9.16"]),
            (PrefixNamedPluginsFirst, &["3.9.15", "3.9.16"]),
            (RangeCandidatesExpanded, &["3.10.0", "3.10.1"]),
            (
                RepositoryProfilesWithoutOwnProperties,
                &["3.10.0", "3.10.1"],
            ),
            (FullInterpolationActivatesProfiles, &["3.10.0", "3.10.1"]),
            (UninheritedPluginNeedsExecution, &["3.10.1", "3.10.2"]),
            (DependencyImportsApart, &["3.10.1", "3.10.2"]),
            (VersionedBfSkipper, &["3.10.2", "3.10.3"]),
            (ReactorBomAsProject, &["3.10.2", "3.10.3"]),
            (OptionalProfileIds, &["3.10.1", "3.10.2"]),
            (PluginJavaPrerequisite, &["3.8.6", "3.10.0-rc-1"]),
        ];
        let has = |version: &str, change| MavenRelease::of_version(version).unwrap().has(change);
        for change in <MavenChange as strum::IntoEnumIterator>::iter() {
            assert!(
                bounds.iter().any(|(bounded, _)| *bounded == change),
                "{change:?}"
            );
        }
        for (change, releases) in bounds {
            for (index, version) in releases.iter().enumerate() {
                assert_eq!(
                    has(version, change),
                    index % 2 == 1,
                    "{change:?} in {version}"
                );
            }
        }
        for change in [ProjectBasedirInFileActivation, PrefixNamedPluginsFirst] {
            assert!(!has("3.8.6", change) && has("3.10.2", change), "{change:?}");
        }
        for change in [VersionedBfSkipper, ReactorBomAsProject] {
            assert!(
                !has("3.10.2", change) && has("3.10.3", change),
                "{change:?}"
            );
        }
        // A project that names only the line follows 3.9.16 or 3.10.2.
        assert_eq!(
            MavenRelease::builtin(MavenMode::Maven39).version(),
            "3.9.16"
        );
        assert_eq!(
            MavenRelease::builtin(MavenMode::Maven310).version(),
            "3.10.2"
        );
    }

    /// probes.py expects the differences between releases this table
    /// gives, so it holds each change once, with the releases `has` uses.
    #[test]
    fn the_probe_table_names_each_change_with_its_releases() {
        let table = include_str!("../../test-fixtures/maven-releases/probe-changes.txt");
        let rows: Vec<Vec<&str>> = (table.lines())
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.split_whitespace().collect())
            .collect();
        let release = |(minor, patch)| format!("3.{minor}.{patch}");
        for change in <MavenChange as strum::IntoEnumIterator>::iter() {
            let (from, until) = change.releases();
            let until = until.map_or("-".to_string(), release);
            let name = format!("{change:?}");
            let found: Vec<_> = rows.iter().filter(|row| row[0] == name).collect();
            assert_eq!(found.len(), 1, "{name} has no single row");
            let want = [name.as_str(), found[0][1], &release(from), &until];
            assert_eq!(found[0][..], want, "{name}");
        }
        assert_eq!(
            rows.len(),
            <MavenChange as strum::IntoEnumIterator>::iter().count()
        );
    }

    #[test]
    fn an_exact_version_without_data_has_none() {
        assert_eq!(
            MavenRelease::of_version("3.9.16"),
            Some(MavenRelease::builtin(MavenMode::Maven39))
        );
        let release = MavenRelease::of_version("3.9.12").unwrap();
        assert_eq!(
            (release.mode(), release.version()),
            (MavenMode::Maven39, "3.9.12")
        );
        assert!(!release.has_data());
        assert_eq!(release.build_version(), None);
        assert_eq!(release.bound_version("maven-jar-plugin"), None);
        let release = MavenRelease::of_version("3.10.3").unwrap();
        assert_eq!(
            (release.mode(), release.version()),
            (MavenMode::Maven310, "3.10.3")
        );
        assert!(!release.has_data());
        assert!(release.has(MavenChange::VersionedBfSkipper));
        assert!(release.has(MavenChange::ReactorBomAsProject));
        assert!(MavenRelease::of_version("4.0.0").is_none());
    }

    /// Files cut short, of another release, or naming what raeva does not
    /// take as a version each give a diagnostic.
    #[test]
    fn damaged_files_give_a_diagnostic() {
        let files = files_3_9_16();
        let read = |files: MavenFiles<'_>| {
            MavenRelease::read(&files, fingerprint_3_9_16())
                .unwrap_err()
                .to_string()
        };
        let bindings = files.default_bindings.unwrap();
        let truncated = &bindings[..bindings.len() / 2];
        let error = read(MavenFiles {
            default_bindings: Some(truncated),
            ..files
        });
        assert!(
            error.contains("default-bindings.xml of maven-core-3.9.16.jar"),
            "{error}"
        );
        let error = read(MavenFiles {
            default_bindings: None,
            ..files
        });
        assert!(
            error.contains("maven-core-3.9.16.jar has no META-INF/plexus/default-bindings.xml"),
            "{error}"
        );
        let other = include_str!("../maven-releases/3.9.12/build.properties");
        let error = read(MavenFiles {
            build_properties: Some(other),
            ..files
        });
        assert!(
            error.contains("names the version \"3.9.12\", not 3.9.16"),
            "{error}"
        );
        let odd = bindings.replace(
            "maven-jar-plugin:3.5.0:jar",
            "maven-jar-plugin:3.5.0 bad:jar",
        );
        let error = read(MavenFiles {
            default_bindings: Some(&odd),
            ..files
        });
        assert!(error.contains("not a plugin version"), "{error}");
        let site = files.components.unwrap().replace(
            "maven-site-plugin:3.12.1:deploy",
            "maven-deploy-plugin:3.1.4:deploy",
        );
        let error = read(MavenFiles {
            components: Some(&site),
            ..files
        });
        assert!(
            error.contains("binds the site lifecycle otherwise"),
            "{error}"
        );
        for super_pom in [
            "<garbage/>",
            "<other><modelVersion>4.0.0</modelVersion><build/></other>",
        ] {
            let error = read(MavenFiles {
                super_pom: Some(super_pom),
                ..files
            });
            assert!(error.contains("is no super POM"), "{error}");
        }
        // A packaging's own clean lifecycle, or a packaging mapped twice,
        // is not what raeva models.
        let bindings = files.default_bindings.unwrap();
        let (head, tail) = bindings.split_at(bindings.find("<id>default</id>").unwrap());
        let own_clean = format!(
            "{head}<id>clean</id><phases><clean>x:y:1:clean</clean></phases></lifecycle>\
             <lifecycle>{tail}"
        );
        let error = read(MavenFiles {
            default_bindings: Some(&own_clean),
            ..files
        });
        assert!(error.contains("maps the \"clean\" lifecycle"), "{error}");
        // Maven binds nothing for a lifecycle without an id, and raeva
        // reads no mojos from a `<lifecyclePhases>` map.
        let unnamed = bindings.replacen("<id>default</id>", "", 1);
        let error = read(MavenFiles {
            default_bindings: Some(&unnamed),
            ..files
        });
        assert!(error.contains("maps a lifecycle without an id"), "{error}");
        let mapped = bindings
            .replacen("<phases>", "<lifecyclePhases>", 1)
            .replacen("</phases>", "</lifecyclePhases>", 1);
        let error = read(MavenFiles {
            default_bindings: Some(&mapped),
            ..files
        });
        assert!(
            error.contains("binds no plugin for the packaging"),
            "{error}"
        );
        let start = bindings.find("<component>").unwrap();
        let end = bindings.find("</component>").unwrap() + "</component>".len();
        let twice = format!(
            "{}{}{}",
            &bindings[..end],
            &bindings[start..end],
            &bindings[end..]
        );
        let error = read(MavenFiles {
            default_bindings: Some(&twice),
            ..files
        });
        assert!(error.contains("twice"), "{error}");
        let error = read(MavenFiles {
            components: Some("<component-set><components/></component-set>"),
            ..files
        });
        assert!(
            error.contains("no default phases of the clean lifecycle"),
            "{error}"
        );
        let error = read(MavenFiles {
            super_pom: Some(
                "<project><modelVersion>4.0.0</modelVersion><build><pluginManagement><plugins><plugin>\
                             <artifactId>x</artifactId></plugin></plugins></pluginManagement>\
                             </build></project>",
            ),
            ..files
        });
        assert!(
            error.contains("without an artifactId or version"),
            "{error}"
        );
        for text in ["", "\u{0}\u{1}garbage<", "<project>"] {
            read(MavenFiles {
                super_pom: Some(text),
                ..files
            });
            read(MavenFiles {
                default_bindings: Some(text),
                ..files
            });
        }
        // Maven 3.10's properties must name every bound plugin.
        let fingerprint = MavenFingerprint {
            version: "3.10.0".to_string(),
            ..fingerprint_3_9_16()
        };
        let properties = include_str!("../maven-releases/3.10.0/plugin-versions.properties")
            .replace("maven-war-plugin=3.5.1", "");
        let error = MavenRelease::read(
            &MavenFiles {
                build_properties: Some(include_str!("../maven-releases/3.10.0/build.properties")),
                super_pom: Some(include_str!("../maven-releases/3.10.0/pom-4.0.0.xml")),
                plugin_versions: Some(&properties),
                ..MavenFiles::default()
            },
            fingerprint,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("names no version of maven-war-plugin"),
            "{error}"
        );
    }

    /// A 3.9 release binds what its own `default-bindings.xml` maps, such
    /// as the `addPluginArtifactMetadata` goal 3.9.9 binds for
    /// `maven-plugin`, in Maven's order.
    #[test]
    fn a_39_release_binds_its_own_mappings() {
        let files = files_3_9_16();
        let original = files.default_bindings.unwrap();
        let (head, tail) = original.split_at(original.find("maven-plugin-lifecycle").unwrap());
        let bindings = format!(
            "{head}{}",
            tail.replacen(
                "maven-jar-plugin:3.5.0:jar",
                "maven-jar-plugin:3.5.0:jar,\n                \
                 org.apache.maven.plugins:maven-plugin-plugin:3.9.0:addPluginArtifactMetadata",
                1,
            )
        );
        let release = MavenRelease::read(
            &MavenFiles {
                default_bindings: Some(&bindings),
                ..files
            },
            fingerprint_3_9_16(),
        )
        .unwrap();
        let goals: Vec<String> = (release.mapping("maven-plugin").unwrap().unwrap().iter())
            .map(|mojo| {
                format!(
                    "{} {}:{}:{}",
                    mojo.phase, mojo.artifact_id, mojo.version, mojo.goal
                )
            })
            .collect();
        assert!(
            goals.contains(
                &"package maven-plugin-plugin:3.9.0:addPluginArtifactMetadata".to_string()
            ),
            "{goals:?}"
        );
        assert_eq!(release.mapping("bundle"), Some(None));
        // The jar packaging is unchanged.
        assert_eq!(default_version(&release, "maven-jar-plugin"), Some("3.5.0"));
    }

    /// Maven 3.10 reads `plugin-versions.properties` as Java does: `:`
    /// separates too, and the last line of a key wins. An escape is
    /// refused rather than misread.
    #[test]
    fn a_310_properties_file_reads_as_java_reads_it() {
        let properties = format!(
            "{}\nmaven-resources-plugin : 3.6.0\n",
            include_str!("../maven-releases/3.10.0/plugin-versions.properties")
        );
        let files = MavenFiles {
            build_properties: Some(include_str!("../maven-releases/3.10.0/build.properties")),
            super_pom: Some(include_str!("../maven-releases/3.10.0/pom-4.0.0.xml")),
            plugin_versions: Some(&properties),
            ..MavenFiles::default()
        };
        let fingerprint = MavenFingerprint {
            version: "3.10.0".to_string(),
            ..fingerprint_3_9_16()
        };
        let release = MavenRelease::read(&files, fingerprint.clone()).unwrap();
        assert_eq!(
            default_version(&release, "maven-resources-plugin"),
            Some("3.6.0")
        );
        let escaped = properties.replace("maven-jar-plugin=3.5.1", "maven-jar-plugin=3.5.\\\n1");
        let error = MavenRelease::read(
            &MavenFiles {
                plugin_versions: Some(&escaped),
                ..files
            },
            fingerprint,
        )
        .unwrap_err();
        assert!(error.to_string().contains("escape"), "{error}");
        // A form feed separates, a lone \r ends a line, and a value keeps
        // its trailing space, so 3.5.1 followed by a space is refused.
        let java =
            format!("{properties}maven-resources-plugin\x0c3.7.0\rmaven-jar-plugin=3.5.1 \r\n");
        let error = MavenRelease::read(
            &MavenFiles {
                plugin_versions: Some(&java),
                ..files
            },
            fingerprint_310(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("\"3.5.1 \""), "{error}");
        let java = java.replace("3.5.1 ", "3.5.1--vendor");
        let release = MavenRelease::read(
            &MavenFiles {
                plugin_versions: Some(&java),
                ..files
            },
            fingerprint_310(),
        )
        .unwrap();
        assert_eq!(
            default_version(&release, "maven-resources-plugin"),
            Some("3.7.0")
        );
        assert_eq!(
            default_version(&release, "maven-jar-plugin"),
            Some("3.5.1--vendor")
        );
    }

    fn fingerprint_310() -> MavenFingerprint {
        MavenFingerprint {
            version: "3.10.0".to_string(),
            ..fingerprint_3_9_16()
        }
    }
}
