//! What Maven adds to every model before it builds: the default lifecycle
//! bindings of each packaging, as maven-core 3.9's
//! `META-INF/plexus/default-bindings.xml` and the `clean` and `site`
//! lifecycles of its `components.xml` or maven-core 3.10's lifecycle
//! providers bind them, and the plugin parts of the super POM. Which goals
//! each line binds where is modelled here; the versions are the selected
//! release's ([`MavenRelease`]).

use std::collections::BTreeSet;

use super::{Plugin, PluginExecution};
use rv_maven_types::MavenMode;

use crate::activation::{Activation, ActivationProperty};
use crate::{ActivationContext, HostInput, MavenRelease, PomError, Repository};

/// A mojo a lifecycle binds to a phase by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LifecycleMojo<'a> {
    /// The phase the goal runs in.
    pub phase: &'a str,
    /// The plugin's `groupId`.
    pub group_id: &'a str,
    /// The plugin's `artifactId`.
    pub artifact_id: &'a str,
    /// The plugin version the binding names, `None` while raeva has not
    /// read the release's data.
    pub version: Option<&'a str>,
    /// The goal.
    pub goal: &'a str,
}

/// The packagings whose default lifecycle bindings Maven itself maps.
pub(crate) const MODELLED_PACKAGINGS: [&str; 7] =
    ["pom", "jar", "ejb", "maven-plugin", "war", "rar", "ear"];

/// The phase, plugin `artifactId` and goal of each mojo the `default`
/// lifecycle of `packaging` binds, in the order Maven visits them, or
/// `None` for a packaging only a build extension can map: how 3.10.0
/// binds, and 3.9.12, whose `default-bindings.xml` a 3.9 release with its
/// data replaces.
///
/// Maven reads each mapping's phases from a `HashMap`, so its bindings come
/// in that map's order, which this keeps: it decides which plugin comes
/// first and the order of a plugin's executions. The `jar` mapping, with
/// `package` bound to the packager, is shared by `ejb`, `war`, `rar` and
/// `maven-plugin`, which adds its descriptor goal in `process-classes`.
/// Maven 3.10 sizes the `ear` map for its five phases, which orders them
/// otherwise.
pub(crate) fn default_goals(
    packaging: &str,
    mode: MavenMode,
) -> Option<Vec<(&'static str, &'static str, &'static str)>> {
    let java = |packager, process_classes: Option<_>| {
        [
            (
                "process-test-resources",
                "maven-resources-plugin",
                "testResources",
            ),
            packager,
            ("compile", "maven-compiler-plugin", "compile"),
            ("test", "maven-surefire-plugin", "test"),
            ("install", "maven-install-plugin", "install"),
            ("process-resources", "maven-resources-plugin", "resources"),
        ]
        .into_iter()
        .chain(process_classes)
        .chain([
            ("test-compile", "maven-compiler-plugin", "testCompile"),
            ("deploy", "maven-deploy-plugin", "deploy"),
        ])
        .collect::<Vec<_>>()
    };
    Some(match packaging {
        "pom" => vec![
            ("install", "maven-install-plugin", "install"),
            ("deploy", "maven-deploy-plugin", "deploy"),
        ],
        "jar" => java(("package", "maven-jar-plugin", "jar"), None),
        "ejb" => java(("package", "maven-ejb-plugin", "ejb"), None),
        "maven-plugin" => java(
            ("package", "maven-jar-plugin", "jar"),
            Some(("process-classes", "maven-plugin-plugin", "descriptor")),
        ),
        "war" => java(("package", "maven-war-plugin", "war"), None),
        "rar" => java(("package", "maven-rar-plugin", "rar"), None),
        "ear" => {
            let generate = (
                "generate-resources",
                "maven-ear-plugin",
                "generate-application-xml",
            );
            let package = ("package", "maven-ear-plugin", "ear");
            let install = ("install", "maven-install-plugin", "install");
            let resources = ("process-resources", "maven-resources-plugin", "resources");
            let deploy = ("deploy", "maven-deploy-plugin", "deploy");
            match mode {
                MavenMode::Maven39 => vec![generate, package, install, resources, deploy],
                MavenMode::Maven310 => vec![generate, resources, package, install, deploy],
            }
        }
        _ => return None,
    })
}

fn mojo<'a>(
    release: &'a MavenRelease,
    (phase, artifact_id, goal): (&'static str, &'static str, &'static str),
) -> LifecycleMojo<'a> {
    LifecycleMojo {
        phase,
        group_id: super::DEFAULT_PLUGIN_GROUP,
        artifact_id,
        version: release.bound_version(artifact_id),
        goal,
    }
}

/// The mojos Maven binds by default for `packaging`, over its `clean`,
/// `default` and `site` lifecycles in that order and in the order it visits
/// each one's phases, or `None` for a packaging only a build extension can
/// map: the `default` lifecycle as a 3.9 release's `default-bindings.xml`
/// maps it, else as [`default_goals`] models it.
pub(crate) fn default_lifecycle_bindings<'a>(
    packaging: &str,
    release: &'a MavenRelease,
) -> Option<Vec<LifecycleMojo<'a>>> {
    let default: Vec<LifecycleMojo<'a>> = match release.mapping(packaging) {
        Some(mapping) => (mapping?.iter())
            .map(|mojo| LifecycleMojo {
                phase: &mojo.phase,
                group_id: &mojo.group_id,
                artifact_id: &mojo.artifact_id,
                version: Some(&mojo.version),
                goal: &mojo.goal,
            })
            .collect(),
        None => (default_goals(packaging, release.mode())?.into_iter())
            .map(|goal| mojo(release, goal))
            .collect(),
    };
    let (clean, site) = clean_and_site(release);
    Some(std::iter::once(clean).chain(default).chain(site).collect())
}

/// The `clean` and `site` lifecycles' default bindings.
fn clean_and_site(release: &MavenRelease) -> (LifecycleMojo<'_>, [LifecycleMojo<'_>; 2]) {
    (
        mojo(release, ("clean", "maven-clean-plugin", "clean")),
        [
            mojo(release, ("site", "maven-site-plugin", "site")),
            mojo(release, ("site-deploy", "maven-site-plugin", "deploy")),
        ],
    )
}

/// The plugins of [`default_lifecycle_bindings`], each with an execution
/// `default-<goal>` per goal, as maven-core's `DefaultLifecyclePluginAnalyzer`
/// builds them. A plugin bound twice keeps the first version.
pub(crate) fn lifecycle_plugins(packaging: &str, release: &MavenRelease) -> Option<Vec<Plugin>> {
    let bindings = default_lifecycle_bindings(packaging, release)?;
    Some(bound_plugins(bindings.iter().map(|mojo| {
        (
            mojo.phase,
            mojo.group_id,
            mojo.artifact_id,
            mojo.version,
            mojo.goal,
        )
    })))
}

/// The plugins a build extension's lifecycle mapping binds, in the
/// `clean`, `default` and `site` lifecycles, a lifecycle the mapping leaves
/// out with Maven's own bindings, as for [`lifecycle_plugins`]. A mapping
/// may leave a version out.
pub(crate) fn mapped_lifecycle_plugins(
    mapping: &super::LifecycleMapping,
    release: &MavenRelease,
) -> Vec<Plugin> {
    type Bound<'m> = (&'m str, &'m str, &'m str, Option<&'m str>, &'m str);
    fn defaults<'m>(mojos: &[LifecycleMojo<'m>]) -> Vec<Bound<'m>> {
        (mojos.iter())
            .map(|mojo| {
                (
                    mojo.phase,
                    mojo.group_id,
                    mojo.artifact_id,
                    mojo.version,
                    mojo.goal,
                )
            })
            .collect()
    }
    fn mapped(mojos: &[super::MappedMojo]) -> impl Iterator<Item = Bound<'_>> {
        mojos.iter().map(|mojo| {
            (
                mojo.phase.as_str(),
                mojo.group_id.as_str(),
                mojo.artifact_id.as_str(),
                mojo.version.as_deref(),
                mojo.goal.as_str(),
            )
        })
    }
    let (clean, site) = clean_and_site(release);
    let clean = match &mapping.clean {
        Some(mojos) => mapped(mojos).collect(),
        None => defaults(&[clean]),
    };
    let site = match &mapping.site {
        Some(mojos) => mapped(mojos).collect(),
        None => defaults(&site),
    };
    bound_plugins(
        (clean.into_iter())
            .chain(mapped(&mapping.default))
            .chain(site),
    )
}

fn bound_plugins<'a>(
    mojos: impl Iterator<Item = (&'a str, &'a str, &'a str, Option<&'a str>, &'a str)>,
) -> Vec<Plugin> {
    let mut plugins: Vec<Plugin> = Vec::new();
    for (phase, group_id, artifact_id, version, goal) in mojos {
        let position = (plugins.iter())
            .position(|plugin| plugin.group_id == group_id && plugin.artifact_id == artifact_id);
        let plugin = match position {
            Some(position) => {
                let plugin = &mut plugins[position];
                if plugin.version.is_none() {
                    plugin.version = version.map(str::to_string);
                }
                plugin
            }
            None => {
                plugins.push(Plugin::new(group_id, artifact_id, version));
                plugins.last_mut().expect("just pushed")
            }
        };
        let base = format!("default-{goal}");
        let mut id = base.clone();
        let mut index = 1;
        while plugin.executions.iter().any(|execution| execution.id == id) {
            id = format!("{base}-{index}");
            index += 1;
        }
        let execution = PluginExecution::new(&id, Some(phase), &[goal]);
        plugin.executions.push(execution);
    }
    plugins
}

/// The super POM's `<pluginManagement>`: Maven 3.10's has none.
pub(crate) fn super_pom_plugin_management(release: &MavenRelease) -> Vec<Plugin> {
    (release.managed_plugins().iter())
        .map(|(group_id, artifact_id, version)| Plugin::new(group_id, artifact_id, Some(version)))
        .collect()
}

/// The plugins of Maven 3.9's super POM `release-profile`, which
/// `performRelease=true` or `-P release-profile` activates, and the host
/// values its condition read.
pub(crate) fn super_pom_release_plugins(
    ctx: &ActivationContext,
) -> Result<(Vec<Plugin>, BTreeSet<HostInput>), PomError> {
    const ID: &str = "release-profile";
    let selected = |ids: &[String]| ids.iter().any(|id| id == ID);
    // Unset, the property is no input, so a lock made without it keeps
    // its inputs as before.
    if ctx.environment.maven_mode() != MavenMode::Maven39
        || selected(&ctx.inactive_profiles)
        || (!selected(&ctx.active_profiles) && ctx.property("performRelease").is_none())
    {
        return Ok(Default::default());
    }
    let (active, reads) = if selected(&ctx.active_profiles) {
        (true, BTreeSet::new())
    } else {
        let activation = Activation {
            property: Some(ActivationProperty {
                name: Some("performRelease".to_string()),
                value: Some("true".to_string()),
            }),
            ..Default::default()
        };
        activation.evaluate(ID, ctx)?
    };
    let plugins = [
        ("maven-source-plugin", "attach-sources", "jar-no-fork"),
        ("maven-javadoc-plugin", "attach-javadocs", "jar"),
    ]
    .into_iter()
    .filter(|_| active)
    .map(|(artifact_id, id, goal)| {
        let mut plugin = Plugin::new(super::DEFAULT_PLUGIN_GROUP, artifact_id, None);
        plugin
            .executions
            .push(PluginExecution::new(id, None, &[goal]));
        plugin
    })
    .chain(active.then(|| Plugin::new(super::DEFAULT_PLUGIN_GROUP, "maven-deploy-plugin", None)))
    .collect();
    Ok((plugins, reads))
}

/// The super POM's `<pluginRepositories>`: `central`, releases only, whose
/// URL Maven 3.10 reads from `maven.repo.central`.
pub(crate) fn super_pom_plugin_repository(mode: MavenMode) -> Repository {
    let url = match mode {
        MavenMode::Maven39 => "https://repo.maven.apache.org/maven2",
        MavenMode::Maven310 => "${maven.repo.central}",
    };
    let mut central = Repository::new(Some("central"), url);
    central.written_url_expression = false;
    central.snapshots_enabled = false;
    central.snapshots_enabled_text = Some("false".to_string());
    central
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bindings(packaging: &str) -> Vec<String> {
        release_bindings(packaging, &crate::maven_release::tests::maven_3_9_12())
    }

    fn bindings_of(packaging: &str, mode: MavenMode) -> Vec<String> {
        release_bindings(packaging, &MavenRelease::builtin(mode))
    }

    fn release_bindings(packaging: &str, release: &MavenRelease) -> Vec<String> {
        default_lifecycle_bindings(packaging, release)
            .unwrap()
            .iter()
            .map(|mojo| {
                format!(
                    "{} {}:{}:{}",
                    mojo.phase,
                    mojo.artifact_id,
                    mojo.version.unwrap(),
                    mojo.goal
                )
            })
            .collect()
    }

    /// The table matches maven-core 3.9.12's `default-bindings.xml` and the
    /// `clean` and `site` default phases of its `components.xml`.
    #[test]
    fn bindings_are_maven_3_9_12s() {
        assert_eq!(
            bindings("jar"),
            [
                "clean maven-clean-plugin:3.2.0:clean",
                "process-test-resources maven-resources-plugin:3.3.1:testResources",
                "package maven-jar-plugin:3.4.1:jar",
                "compile maven-compiler-plugin:3.13.0:compile",
                "test maven-surefire-plugin:3.2.5:test",
                "install maven-install-plugin:3.1.2:install",
                "process-resources maven-resources-plugin:3.3.1:resources",
                "test-compile maven-compiler-plugin:3.13.0:testCompile",
                "deploy maven-deploy-plugin:3.1.2:deploy",
                "site maven-site-plugin:3.12.1:site",
                "site-deploy maven-site-plugin:3.12.1:deploy",
            ]
        );
        assert_eq!(
            bindings("pom")[1..3],
            [
                "install maven-install-plugin:3.1.2:install",
                "deploy maven-deploy-plugin:3.1.2:deploy"
            ]
        );
        assert!(
            bindings("maven-plugin")
                .contains(&"process-classes maven-plugin-plugin:3.13.1:descriptor".to_string())
        );
        assert_eq!(bindings("ear").len(), 8);
        assert!(default_lifecycle_bindings("bundle", &MavenRelease::default()).is_none());
    }

    /// Each plugin and its executions as `help:effective-pom` of Maven
    /// 3.9.12 lists them for a POM that declares no plugin.
    #[test]
    fn plugins_come_in_maven_3_9_12s_order() {
        let summary = |packaging: &str| -> Vec<String> {
            (lifecycle_plugins(packaging, &MavenRelease::builtin(MavenMode::Maven39))
                .unwrap()
                .iter())
            .map(|plugin| {
                let ids: Vec<_> = plugin.executions.iter().map(|e| e.id.as_str()).collect();
                format!("{} {}", plugin.artifact_id, ids.join(","))
            })
            .collect()
        };
        assert_eq!(
            summary("jar"),
            [
                "maven-clean-plugin default-clean",
                "maven-resources-plugin default-testResources,default-resources",
                "maven-jar-plugin default-jar",
                "maven-compiler-plugin default-compile,default-testCompile",
                "maven-surefire-plugin default-test",
                "maven-install-plugin default-install",
                "maven-deploy-plugin default-deploy",
                "maven-site-plugin default-site,default-deploy",
            ]
        );
        assert_eq!(
            summary("maven-plugin")[6],
            "maven-plugin-plugin default-descriptor"
        );
        assert_eq!(
            summary("ear"),
            [
                "maven-clean-plugin default-clean",
                "maven-ear-plugin default-generate-application-xml,default-ear",
                "maven-install-plugin default-install",
                "maven-resources-plugin default-resources",
                "maven-deploy-plugin default-deploy",
                "maven-site-plugin default-site,default-deploy",
            ]
        );
        assert_eq!(
            summary("pom")[1..],
            [
                "maven-install-plugin default-install",
                "maven-deploy-plugin default-deploy",
                "maven-site-plugin default-site,default-deploy",
            ]
        );
    }

    /// Each plugin with its version and executions as `help:effective-pom`
    /// of Maven 3.10.0 lists them for a POM that declares no plugin, and
    /// its super POM manages none; 3.10.2 binds Surefire 3.6.1.
    #[test]
    fn plugins_come_in_maven_3_10_0s_order() {
        let summary = |packaging: &str| -> Vec<String> {
            (lifecycle_plugins(packaging, &MavenRelease::builtin(MavenMode::Maven310))
                .unwrap()
                .iter())
            .map(|plugin| {
                let ids: Vec<_> = plugin.executions.iter().map(|e| e.id.as_str()).collect();
                let version = plugin.version.as_deref().unwrap_or("-");
                format!("{} {version} {}", plugin.artifact_id, ids.join(","))
            })
            .collect()
        };
        assert_eq!(
            summary("jar"),
            [
                "maven-clean-plugin 3.5.0 default-clean",
                "maven-resources-plugin 3.5.0 default-testResources,default-resources",
                "maven-jar-plugin 3.5.1 default-jar",
                "maven-compiler-plugin 3.16.0 default-compile,default-testCompile",
                "maven-surefire-plugin 3.6.1 default-test",
                "maven-install-plugin 3.2.0 default-install",
                "maven-deploy-plugin 3.2.0 default-deploy",
                "maven-site-plugin 3.22.0 default-site,default-deploy",
            ]
        );
        assert_eq!(
            summary("ear"),
            [
                "maven-clean-plugin 3.5.0 default-clean",
                "maven-ear-plugin 3.4.0 default-generate-application-xml,default-ear",
                "maven-resources-plugin 3.5.0 default-resources",
                "maven-install-plugin 3.2.0 default-install",
                "maven-deploy-plugin 3.2.0 default-deploy",
                "maven-site-plugin 3.22.0 default-site,default-deploy",
            ]
        );
        assert!(
            bindings_of("maven-plugin", MavenMode::Maven310)
                .contains(&"process-classes maven-plugin-plugin:3.16.0:descriptor".to_string())
        );
        assert!(
            super_pom_plugin_management(&MavenRelease::builtin(MavenMode::Maven310)).is_empty()
        );
    }

    /// An extension's mapping binds its phases in Maven's HashMap order, and
    /// a later binding gives the version an earlier one left out, as
    /// `help:effective-pom` of Maven 3.9.12 and 3.10.0 shows.
    #[test]
    fn a_mapping_binds_in_hash_map_order() {
        let mappings = crate::parse_lifecycle_mappings(
            "<component-set><components><component>\
             <role>org.apache.maven.lifecycle.mapping.LifecycleMapping</role>\
             <role-hint>foo</role-hint><configuration><phases>\
             <compile>x:p1:1.0:compile</compile><package>x:p1:2.0:pkg</package>\
             <process-test-resources>x:p2:a</process-test-resources>\
             <install>x:p2:3.0:b</install><test>x:p3:1:t</test>\
             </phases></configuration></component></components></component-set>",
        )
        .unwrap();
        let plugins = mapped_lifecycle_plugins(&mappings[0].1, &MavenRelease::default());
        let versions: Vec<_> = (plugins.iter().filter(|plugin| plugin.group_id == "x"))
            .map(|plugin| (plugin.artifact_id.as_str(), plugin.version.as_deref()))
            .collect();
        assert_eq!(
            versions,
            [("p2", Some("3.0")), ("p1", Some("2.0")), ("p3", Some("1"))]
        );
    }
}
