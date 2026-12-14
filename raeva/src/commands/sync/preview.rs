//! First look at the current dependency graph, independent of any lock on disk.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use rv_lock::{LockPlatform, PackageSource};
use rv_store::Store;
use serde::Serialize;

use super::{Mode, discover_reactor_models, resolve, resolve_platforms};
use crate::commands::util::plural;
use crate::error::{CliError, Result};
use crate::output::{CommandOutput, Human, Report, command_line, inline_text};
use crate::session::Session;

pub(crate) async fn run(session: &Session, requested: &[rv_lock::Platform]) -> Result<Report> {
    let path = session.project_root().join("pom.xml");
    if !path.is_file() {
        return Err(CliError::ProjectFileMissing { path });
    }
    let config = session.config_async().await?;
    let platforms = resolve_platforms(requested, &[], &config.lock.jdks)?;
    let config = config.for_platforms(platforms.iter().map(|p| (p.os(), p.arch(), p.jdk())));
    config.settings_activation()?;
    let models = discover_reactor_models(&config, &platforms)?;
    let store = Arc::new(Store::open(&config.paths.store_dir)?);
    let client = Mode::plain(session.offline())
        .client(&config)
        .await?
        .with_progress(session.output().progress());
    session
        .output()
        .step("Resolving dependencies from pom.xml...");
    let result =
        resolve::resolve_written_lock(&config, store, client, &platforms, &models, None).await?;
    Ok(Report::data(Preview {
        targets: result.lock.platforms.iter().map(Target::from).collect(),
    }))
}

#[derive(Serialize)]
struct Preview {
    targets: Vec<Target>,
}

#[derive(Serialize)]
struct Target {
    platform: String,
    modules: usize,
    packages: usize,
    direct: usize,
    snapshots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transitive_example: Option<Example>,
    multiple_versions: Vec<Split>,
}

#[derive(Serialize)]
struct Example {
    module: String,
    dependency: String,
    brings_in: String,
}

#[derive(Serialize)]
struct Split {
    package: String,
    /// One module path per resolved version, to help locate the declarations.
    examples: BTreeMap<String, String>,
}

impl From<&LockPlatform> for Target {
    fn from(entry: &LockPlatform) -> Self {
        let mut uses = BTreeMap::<_, BTreeMap<_, _>>::new();
        let mut direct = BTreeSet::new();
        let mut snapshots = BTreeSet::new();
        for module in &entry.modules {
            for row in &module.packages {
                if !matches!(row.source(), PackageSource::Repository) {
                    continue;
                }
                let c = &row.coordinate;
                let key = (c.group_id(), c.artifact_id());
                uses.entry(key)
                    .or_default()
                    .entry(c.version())
                    .or_insert(module.path.as_str());
                if row.direct_scope.is_some() {
                    direct.insert(key);
                }
                if rv_maven_types::resolves_through_snapshot_metadata(c.version()) {
                    snapshots.insert(format!("{}:{}:{}", key.0, key.1, c.version()));
                }
            }
        }
        let transitive_example = entry.modules.iter().find_map(|module| {
            module.edges.iter().find_map(|edge| {
                let parent = module.packages.get(edge.from)?;
                let child = module.packages.get(edge.to)?;
                let c = &child.coordinate;
                (parent.direct_scope.is_some()
                    && matches!(parent.source(), PackageSource::Repository)
                    && matches!(child.source(), PackageSource::Repository)
                    && !direct.contains(&(c.group_id(), c.artifact_id())))
                .then(|| Example {
                    module: module.path.clone(),
                    dependency: parent.coordinate.to_string(),
                    brings_in: child.coordinate.to_string(),
                })
            })
        });
        Self {
            transitive_example,
            platform: entry.platform.to_string(),
            modules: entry.modules.len(),
            packages: uses.len(),
            direct: direct.len(),
            snapshots: snapshots.into_iter().collect(),
            multiple_versions: uses
                .into_iter()
                .filter(|(_, versions)| versions.len() > 1)
                .map(|((g, a), versions)| Split {
                    package: format!("{g}:{a}"),
                    examples: versions
                        .into_iter()
                        .map(|(v, p)| (v.to_owned(), p.to_owned()))
                        .collect(),
                })
                .collect(),
        }
    }
}

impl CommandOutput for Preview {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        let mut truncated = false;
        for t in &self.targets {
            human.heading(format!("Dependency preview · {}", t.platform))?;
            human.line(format!(
                "{} · {} · {} direct · {} only transitive",
                plural(t.modules, "module", "modules"),
                plural(t.packages, "external package", "external packages"),
                t.direct,
                t.packages - t.direct,
            ))?;
            if let Some(example) = &t.transitive_example {
                human.line(format!(
                    "  In {}, {} brings in {}",
                    inline_text(&example.module),
                    inline_text(&example.dependency),
                    inline_text(&example.brings_in),
                ))?;
            }
            truncated |= t.multiple_versions.len() > 5 || t.snapshots.len() > 3;
            if !t.multiple_versions.is_empty() {
                human.line(format!(
                    "Multiple versions of {}",
                    plural(t.multiple_versions.len(), "package", "packages")
                ))?;
                for split in t.multiple_versions.iter().take(5) {
                    truncated |= split.examples.len() > 3;
                    let examples: Vec<_> = split
                        .examples
                        .iter()
                        .take(3)
                        .map(|(v, m)| format!("{} in {}", inline_text(v), inline_text(m)))
                        .collect();
                    human.line(format!(
                        "  {}  {}",
                        inline_text(&split.package),
                        examples.join(", ")
                    ))?;
                }
            }
            if !t.snapshots.is_empty() {
                human.line(format!(
                    "{} can change without a POM edit",
                    plural(t.snapshots.len(), "SNAPSHOT", "SNAPSHOTs")
                ))?;
                for version in t.snapshots.iter().take(3) {
                    human.line(format!("  {}", inline_text(version)))?;
                }
            }
        }
        if truncated {
            human.line(format!(
                "Run '{}' to see every version and SNAPSHOT.",
                command_line("try --json")
            ))?;
        }
        human
            .line("Project dependencies from pom.xml. No plugins run or project files changed.")?;
        human.line(format!(
            "Run '{}' to lock dependencies or '{}' to include build plugins.",
            command_line("sync"),
            command_line("sync --build test")
        ))
    }
}
