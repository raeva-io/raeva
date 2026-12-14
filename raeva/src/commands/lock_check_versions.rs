//! Check the exact versions a lock uses. Only the target list can come from Cloud.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;

use clap::Args;
use serde::{Deserialize, Serialize};

use super::{cloud, inventory, path_to_forward_slashes, util};
use crate::error::{CliError, Result};
use crate::output::{CommandOutput, Human, Report, Table};
use crate::session::Session;

#[derive(Debug, Args)]
#[command(after_long_help = util::help_examples(&[
    ("lock check-versions org.slf4j:slf4j-api:2.0.16", "Check only the local lock"),
    ("lock check-versions --base main.lock --cloud", "Fail on newly affected modules using team targets"),
]))]
pub(crate) struct VersionArgs {
    /// Exact GROUP:ARTIFACT:VERSION targets. Unused packages pass.
    #[arg(
        value_name = "TARGET",
        required_unless_present = "cloud",
        conflicts_with = "cloud"
    )]
    targets: Vec<String>,
    /// Read the team's watchlist targets. The lock stays local.
    #[arg(long)]
    cloud: bool,
    /// Fail on new mismatches. Check project and build dependencies separately
    #[arg(long, value_name = "LOCK")]
    base: Option<PathBuf>,
    #[command(flatten)]
    connection: cloud::CloudTargetArgs,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Target {
    group: String,
    artifact: String,
    version: String,
}

impl Target {
    fn parse(input: &str) -> Result<Self> {
        let inventory::PackageQuery::Exact {
            group,
            artifact,
            version: Some(version),
        } = inventory::PackageQuery::parse(input)?
        else {
            return Err(CliError::Usage(
                "Give each target as GROUP:ARTIFACT:VERSION".into(),
            ));
        };
        Ok(Self {
            group: group.into(),
            artifact: artifact.into(),
            version: version.into(),
        })
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Site {
    module: String,
    platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jdk: Option<String>,
    classpath: &'static str,
}

type Uses = BTreeMap<Site, BTreeSet<String>>;
type TargetIndex<'a> = BTreeMap<(&'a str, &'a str), usize>;

fn index_targets(targets: &[Target]) -> Result<TargetIndex<'_>> {
    let mut index = BTreeMap::new();
    for (i, t) in targets.iter().enumerate() {
        if !inventory::is_maven_id(&t.group)
            || !inventory::is_maven_id(&t.artifact)
            || t.version.trim().is_empty()
            || rv_maven_types::validate_reactor_version(&t.version).is_err()
        {
            return Err(CliError::Usage(format!(
                "Invalid target #{} ({}). Use a Maven group, artifact and a visible version.",
                i + 1,
                crate::output::inline_text(&format!("{}:{}:{}", t.group, t.artifact, t.version))
            )));
        }
        if index
            .insert((t.group.as_str(), t.artifact.as_str()), i)
            .is_some()
        {
            return Err(CliError::Usage(format!(
                "Specify only one target for {}:{}",
                t.group, t.artifact
            )));
        }
    }
    Ok(index)
}

fn uses(
    lock: &rv_lock::Lockfile,
    index: &TargetIndex<'_>,
    path: &std::path::Path,
) -> Result<Vec<Uses>> {
    if lock.platforms.is_empty() || lock.platforms.iter().any(|p| p.modules.is_empty()) {
        return Err(CliError::Usage(format!(
            "{} has no modules to check",
            crate::output::inline_text(&path.to_string_lossy())
        )));
    }
    let mut result: Vec<_> = index.values().map(|_| Uses::new()).collect();
    for platform in &lock.platforms {
        let projection = inventory::platform(lock, platform, |key| {
            index.contains_key(&(key.group_id(), key.artifact_id()))
        });
        for module in projection.modules {
            for package in module.packages {
                let i = index[&(package.group.as_str(), package.artifact.as_str())];
                let site = Site {
                    module: module.path.clone(),
                    platform: projection.platform.clone(),
                    jdk: projection.jdk.clone(),
                    // A plugin on an old version must not mask a project regression.
                    classpath: match package.kind.as_str() {
                        "dependency" | "module" | "system" => "project",
                        _ => "build",
                    },
                };
                result[i].entry(site).or_default().insert(package.version);
            }
        }
    }
    Ok(result)
}

#[derive(Serialize)]
struct Mismatch {
    #[serde(flatten)]
    site: Site,
    versions: BTreeSet<String>,
    preexisting: bool,
}

#[derive(Serialize)]
struct Comparison {
    #[serde(flatten)]
    target: Target,
    uses: usize,
    mismatches: Vec<Mismatch>,
}

#[derive(Serialize)]
struct Checks {
    #[serde(skip_serializing_if = "Option::is_none")]
    base: Option<String>,
    targets: Vec<Comparison>,
    failed: usize,
}

pub(super) async fn run(args: &VersionArgs, session: &Session) -> Result<Report> {
    let targets = if args.cloud {
        let targets = cloud::version_targets(session, &args.connection).await?;
        if targets.is_empty() {
            return Err(CliError::Usage(
                "No team targets to check. Set a target version in the Cloud watchlist.".into(),
            ));
        }
        targets
    } else {
        if args.connection.org.is_some() || args.connection.url.is_some() {
            return Err(CliError::Usage("Use --cloud with --url or --org".into()));
        }
        args.targets
            .iter()
            .map(|value| Target::parse(value))
            .collect::<Result<_>>()?
    };
    let base = args.base.clone();
    session
        .blocking("lock check-versions", move |s| {
            let index = index_targets(&targets)?;
            let path = s.project_root().join("raeva.lock");
            let current = uses(&util::read_lockfile_at(&path)?, &index, &path)?;
            let before = base
                .as_ref()
                .map(|path| {
                    let (lock, _) = util::read_baseline(&s.project_root().join(path), s, false)?;
                    uses(&lock, &index, path)
                })
                .transpose()?;
            let mut checks = Checks {
                base: base.as_deref().map(path_to_forward_slashes),
                targets: Vec::new(),
                failed: 0,
            };
            for (i, (target, sites)) in targets.into_iter().zip(current).enumerate() {
                let uses = sites.len();
                let mut mismatches = Vec::new();
                for (site, mut versions) in sites {
                    versions.remove(&target.version);
                    if versions.is_empty() {
                        continue;
                    }
                    let preexisting = before
                        .as_ref()
                        .and_then(|old| old[i].get(&site))
                        .is_some_and(|old| old.iter().any(|v| v != &target.version));
                    mismatches.push(Mismatch {
                        site,
                        versions,
                        preexisting,
                    });
                }
                if mismatches.iter().any(|m| !m.preexisting) {
                    checks.failed += 1;
                }
                checks.targets.push(Comparison {
                    target,
                    uses,
                    mismatches,
                });
            }
            let count = checks.failed;
            let report = Report::data(checks).finding_exits_one();
            Ok(if count == 0 {
                report
            } else {
                report.failed(CliError::VersionTargetMissed { count })
            })
        })
        .await
}

impl CommandOutput for Checks {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        for check in &self.targets {
            let t = &check.target;
            human.heading(crate::output::inline_text(&format!(
                "{}:{} → {}",
                t.group, t.artifact, t.version
            )))?;
            if check.mismatches.is_empty() {
                human.line(if check.uses == 0 {
                    "Not used"
                } else {
                    "All uses on target"
                })?;
                continue;
            }
            let mut table = Table::new([
                "Module",
                "Platform",
                "Classpath",
                "Other versions",
                "Result",
            ]);
            for m in &check.mismatches {
                let mut platform = m.site.platform.clone();
                if let Some(jdk) = &m.site.jdk {
                    platform.push_str(&format!(" JDK {jdk}"));
                }
                let versions = m.versions.iter().cloned().collect::<Vec<_>>().join(", ");
                table.add_row([
                    m.site.module.as_str(),
                    &platform,
                    m.site.classpath,
                    &versions,
                    if m.preexisting { "Existing" } else { "Failed" },
                ]);
            }
            human.fitted_table(&table)?;
        }
        Ok(())
    }
}
