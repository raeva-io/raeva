//! Answer package queries from lockfiles alone, one lock at a time.

use std::io;
use std::path::PathBuf;

use clap::Args;
use serde::Serialize;

use super::inventory::{InventoryPlatform, PackageQuery, platform};
use super::util::read_lock_input;
use crate::commands::path_to_forward_slashes;
use crate::error::Result;
use crate::output::{CommandOutput, Human, Report, Table};
use crate::session::Session;

#[derive(Clone, Debug, Args)]
#[command(after_long_help = super::util::help_examples(&[
    ("lock find slf4j", "Find a group or artifact by name"),
    ("lock find org.slf4j:slf4j-api ../orders ../billing", "Compare uses across projects"),
    ("--json lock find org.slf4j:slf4j-api:2.0.16 old.lock", "Find an exact version"),
]))]
pub(crate) struct LockFindArgs {
    /// Part of a name, GROUP:ARTIFACT or GROUP:ARTIFACT:VERSION
    package: String,
    /// Lockfiles or directories containing raeva.lock, relative to the project root
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,
}

#[derive(Serialize)]
struct Found {
    query: String,
    locks: Vec<Matches>,
}

#[derive(Serialize)]
struct Matches {
    path: String,
    platforms: Vec<InventoryPlatform>,
}

pub(super) fn run(args: &LockFindArgs, session: &Session) -> Result<Report> {
    let query = PackageQuery::parse(&args.package)?;
    let root = session.project_root();
    let paths = if args.paths.is_empty() {
        vec![session.lock_config()?.lock_path.clone()]
    } else {
        args.paths.iter().map(|path| root.join(path)).collect()
    };
    let mut locks = Vec::with_capacity(paths.len());
    for mut path in paths {
        if path.is_dir() {
            path.push("raeva.lock");
        }
        let lock = read_lock_input(&path, path == root.join("raeva.lock"))?;
        let mut platforms = Vec::new();
        for entry in &lock.platforms {
            let mut selected = platform(&lock, entry, |coordinate| query.matches(coordinate));
            selected.modules.retain(|m| !m.packages.is_empty());
            if !selected.modules.is_empty() {
                platforms.push(selected);
            }
        }
        locks.push(Matches {
            path: path_to_forward_slashes(path.strip_prefix(root).unwrap_or(&path)),
            platforms,
        });
    }
    Ok(Report::data(Found {
        query: args.package.clone(),
        locks,
    }))
}

impl CommandOutput for Found {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        serde_json::to_value(self)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        for lock in &self.locks {
            human.heading(crate::output::inline_text(&lock.path))?;
            if lock.platforms.is_empty() {
                human.line(format!(
                    "No matches for {}",
                    crate::output::inline_text(&self.query)
                ))?;
                continue;
            }
            let mut table = Table::new(["Package", "Module", "Target", "Use"]);
            for entry in &lock.platforms {
                let target = match &entry.jdk {
                    Some(jdk) => format!("{} JDK {jdk}", entry.platform),
                    None => entry.platform.clone(),
                };
                for module in &entry.modules {
                    for p in &module.packages {
                        let mut name = format!("{}:{}:{}", p.group, p.artifact, p.version);
                        if p.type_ != "jar" || p.classifier.is_some() {
                            name.push_str(&format!(":{}", p.type_));
                        }
                        if let Some(c) = &p.classifier {
                            name.push_str(&format!(":{c}"));
                        }
                        let relation = if p.direct { "direct" } else { "transitive" };
                        let kind = match (&*p.kind, &p.scope) {
                            ("dependency", Some(scope)) => scope.clone(),
                            (kind, Some(scope)) => format!("{kind} {scope}"),
                            (kind, None) => kind.to_string(),
                        };
                        let usage = format!("{relation} {kind}");
                        table.add_row([&name, &module.path, &target, &usage]);
                    }
                }
            }
            human.fitted_table(&table)?;
        }
        Ok(())
    }
}
