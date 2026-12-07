//! `raeva store gc`: remove the stored files no project needs.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use clap::{Args, Subcommand};
use rv_store::gc::{Count, Gc, Root, Unused};
use serde_json::{Value, json};

use crate::commands::util::plural;
use crate::error::Result;
use crate::output::{CommandOutput, Human, Report, Warning, WarningCode};
use crate::session::Session;

/// How long a GC waits for the raeva commands using the store to finish.
const STORE_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Args)]
pub(crate) struct StoreArgs {
    #[command(subcommand)]
    pub command: StoreCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum StoreCommand {
    /// Remove the stored files that no project's raeva.lock or recent use needs
    #[command(long_about = GC_ABOUT)]
    Gc(GcArgs),
}

const GC_ABOUT: &str = "Remove the stored files that no project's raeva.lock or recent use needs.\n\n\
    A file stays while the raeva.lock of a project that used this store pins it, while a use \
    within --keep days recorded it, while it was written within --keep days, or while another \
    hard link holds it. Syncs, raeva mvn, export-m2, seed save and restore, lock verify and \
    recorded builds record a use; sbom, vuln and export-checksums do not. Nothing is removed \
    until the store has recorded uses for 30 days, or --keep days when longer. Other raeva \
    commands wait while it runs, apart from a dry run.";

#[derive(Debug, Clone, Args)]
pub(crate) struct GcArgs {
    /// List what would be removed, and change nothing
    #[arg(long)]
    pub dry_run: bool,
    /// Also keep the files a use recorded, or a download wrote, in the last DAYS days
    #[arg(long, value_name = "DAYS", default_value_t = 30,
          value_parser = clap::value_parser!(u32).range(0..=36_500))]
    pub keep: u32,
}

pub(crate) async fn run(args: &StoreArgs, session: &Session) -> Result<Report> {
    let StoreCommand::Gc(args) = args.command.clone();
    session
        .blocking("store gc", move |session| gc(&args, session))
        .await
}

fn gc(args: &GcArgs, session: &Session) -> Result<Report> {
    let config = session.lock_config()?;
    let store = config.paths.store_dir.clone();
    let output = session.output();
    let gc = if args.dry_run {
        Gc::inspect(&store)?
    } else {
        let wait = || {
            output.step(&format!(
                "Waiting for other raeva commands to finish with the store at {}...",
                store.display()
            ));
        };
        Gc::open(&store, STORE_WAIT, wait)?
    };
    let Some(gc) = gc else {
        return Ok(Report::data(GcReport {
            store,
            dry_run: args.dry_run,
            keep: args.keep,
            found: None,
        }));
    };
    let mut roots = Vec::new();
    for project in gc.projects()? {
        if std::fs::symlink_metadata(&project.dir)
            .is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
        {
            continue;
        }
        let lock = project.lock_path();
        // The reader refuses a lock that is not a regular file, such as a
        // FIFO, which would hold the store's lock while it blocks.
        let root = match crate::commands::util::read_lockfile_at(&lock) {
            Ok(lock) => Root::Pins(
                lock.store_pins()
                    .into_iter()
                    .map(|(_, blob)| blob)
                    .collect(),
            ),
            Err(err) => {
                output.warn(Warning::new(
                    WarningCode::GcLockUnreadable,
                    format!(
                        "could not read {} ({err}), so the files of its last recorded use stay",
                        lock.display()
                    ),
                ));
                Root::Recorded
            }
        };
        roots.push((project, root));
    }
    let keep = Duration::from_secs(u64::from(args.keep) * 86_400);
    let found = gc.collect(&roots, keep)?;
    Ok(Report::data(GcReport {
        store,
        dry_run: args.dry_run,
        keep: args.keep,
        found: Some(found),
    }))
}

struct GcReport {
    store: PathBuf,
    dry_run: bool,
    keep: u32,
    /// `None` when there is no store.
    found: Option<rv_store::gc::Report>,
}

impl CommandOutput for GcReport {
    fn to_json(&self) -> serde_json::Result<Value> {
        let found = self.found.clone().unwrap_or_default();
        let blobs = |blobs: &[Unused]| -> Vec<Value> {
            (blobs.iter())
                .map(|unused| {
                    json!({
                        "sha256": unused.blob.as_str(),
                        "bytes": unused.len,
                        "coordinates": unused.coords.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    })
                })
                .collect()
        };
        let count = |count: Count| json!({ "files": count.files, "bytes": count.bytes });
        let projects: Vec<Value> = (found.projects.iter())
            .map(|(project, kept)| {
                json!({
                    "path": project.dir.to_string_lossy(),
                    "lock": project.lock_name,
                    "files": kept.files,
                    "bytes": kept.bytes,
                })
            })
            .collect();
        Ok(json!({
            "store": self.store.to_string_lossy(),
            "dry_run": self.dry_run,
            "keep_days": self.keep,
            "recording_since": found.recording_since.map(rfc3339),
            // Before the first recorded use the start is not known yet.
            "removes_from": found.recording_since.and(found.waiting_until).map(rfc3339),
            "removed": blobs(&found.removed),
            "files": found.removed.len(),
            "bytes": total(&found.removed),
            "refused": blobs(&found.refused),
            "kept_by_hard_link": count(found.kept_by_link),
            "projects": projects,
            "recovered": found.recovered,
            "left_in_trash": found.left_in_trash,
        }))
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        let Some(found) = &self.found else {
            return human.note(format!("No store at {}", self.store.display()));
        };
        if found.recovered > 0 {
            human.note(format!(
                "Finished the removal an interrupted gc left: {} deleted from {}",
                plural(as_usize(found.recovered), "file", "files"),
                trash(&self.store).display()
            ))?;
        }
        if found.left_in_trash > 0 {
            human.note(format!(
                "{} removed could not be deleted yet and stay in {} until the next gc",
                plural(as_usize(found.left_in_trash), "file", "files"),
                trash(&self.store).display()
            ))?;
        }
        let days = self.keep.max(30);
        let starts = |until: SystemTime| {
            format!(
                "raeva store gc removes files from {} on, {days} days after this store began \
                 recording which projects use it",
                date(until)
            )
        };
        // A dry run lists what a run would remove once it may.
        let waits = found.waiting_until.filter(|_| self.dry_run);
        if let Some(until) = found.waiting_until
            && (waits.is_none() || found.recording_since.is_none())
        {
            return human.note(match found.recording_since {
                Some(_) => format!("Nothing removed: {}", starts(until)),
                None => format!(
                    "Nothing removed: this store has recorded no project's use yet, and raeva \
                     store gc removes files from {days} days after the first"
                ),
            });
        }
        let label = if self.dry_run {
            "Would remove"
        } else {
            "Removed"
        };
        if found.removed.is_empty() && found.refused.is_empty() {
            human.done(
                "Checked",
                format!("{}: nothing to remove", self.store.display()),
            )?;
        } else if !found.removed.is_empty() {
            for unused in &found.removed {
                human.line(blob_line(unused))?;
            }
            human.done(
                label,
                format!(
                    "{}, {}, from {}",
                    plural(found.removed.len(), "file", "files"),
                    size(total(&found.removed)),
                    self.store.display()
                ),
            )?;
        }
        if !found.refused.is_empty() {
            human.warning(format!(
                "Kept {} that could not be moved or checked, such as one another program has open; a \
                 later gc can remove them:",
                plural(found.refused.len(), "file", "files")
            ))?;
            for unused in &found.refused {
                human.note(format!("  {}", blob_line(unused)))?;
            }
        }
        if found.kept_by_link.files > 0 {
            human.note(format!(
                "Kept {}, {}, that another hard link holds",
                plural(as_usize(found.kept_by_link.files), "file", "files"),
                size(found.kept_by_link.bytes)
            ))?;
        }
        if !found.projects.is_empty() {
            human.note(format!(
                "Kept for {} (a file two projects pin counts for each):",
                plural(found.projects.len(), "project", "projects")
            ))?;
            for (project, kept) in &found.projects {
                human.note(format!(
                    "  {}  {}, {}",
                    project.lock_path().display(),
                    plural(as_usize(kept.files), "file", "files"),
                    size(kept.bytes)
                ))?;
            }
        }
        if let Some(until) = waits {
            human.note(format!(
                "{}, and a run before then removes nothing",
                starts(until)
            ))?;
        }
        Ok(())
    }
}

fn blob_line(unused: &Unused) -> String {
    let what = if unused.coords.is_empty() {
        format!("sha256:{} (no coordinate)", unused.blob.as_str())
    } else {
        (unused.coords.iter())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!("{what}  {}", size(unused.len))
}

fn total(blobs: &[Unused]) -> u64 {
    blobs.iter().map(|unused| unused.len).sum()
}

fn trash(store: &Path) -> PathBuf {
    store.join("gc-trash")
}

fn as_usize(count: u64) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// `bytes` in the largest binary unit that keeps it at least 1.
fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return plural(as_usize(bytes), "byte", "bytes");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn date(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time)
        .format("%Y-%m-%d")
        .to_string()
}

fn rfc3339(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn sizes_read_in_binary_units() {
        assert_eq!(size(1), "1 byte");
        assert_eq!(size(1023), "1023 bytes");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(5 * 1024 * 1024), "5.0 MiB");
    }
}
