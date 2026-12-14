mod build;
mod clean_copy;
mod disk;
mod download;
mod drift;
mod merge;
mod mode;
mod plugins;
pub(crate) mod preview;
mod put_back;
mod regenerate;
pub(crate) mod rerouted;
mod resolve;
mod trace;
pub(crate) use build::is_goal;
pub(crate) use drift::lock_needs_fresh_resolution;
use mode::Intent;
pub(crate) use mode::Mode;
pub(crate) use plugins::{
    PluginRepositories, ReadingSets, check_frozen as check_frozen_plugins,
    check_held as check_plugin_tables, check_resolved as check_resolved_plugins,
    check_traced as check_plugin_trace, follow_recorded_release, select_release,
};
pub(crate) use regenerate::keeps_pins;
pub(crate) use rerouted::wholly_rerouted;
pub(crate) use resolve::{
    WORKSPACE_STALL_TIMEOUT_ENV, count_stored, dependencies_drifted, platform_clients,
    platform_configs, resolution_trust, restore_contexts, unpinned_pom, validate_frozen_resolution,
};
pub(crate) use trace::{failed_goal, option_args, project_profiles, traced};
#[cfg(test)]
pub(crate) use {plugins::inputs_digest, trace::trace_key};
mod system_scope;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use clap::{ArgAction, Args};

use rv_config::Config;
use rv_lock::{AmbientInput, LockOrigins, Lockfile, LockfileGuard, Platform};
use rv_repo::{RepoClient, Repository, RestoreContext};
use rv_store::Store;
use rv_store::metadata_cache::SnapshotCheck;

use crate::commands::util::{count_dependencies, read_lockfile_at};
use crate::commands::{lock_diff as diff, read_lockfile};
use crate::error::{CliError, Result};
use crate::output::{CommandOutput, Human, Output, Report};
use crate::session::Session;

use self::diff::lock_diff;
use self::disk::check_disk_space;
use self::download::ensure_artifacts;
use self::drift::{lock_references_unconfigured_origin, lock_requires_snapshot_refresh};
use self::merge::merge_previous;
use self::put_back::PutBack;
use self::resolve::{ResolvedReactorLock, check_origin_aliases, resolve_reactor_lock};
pub(crate) use self::system_scope::warn_system_plugin_dependencies;
use self::system_scope::warn_system_scope_from_lock;
use crate::commands::lock_inputs::{
    ReactorModel, check_recorded_freshness, command_line_names, declared_repository_urls,
    discover_reactor_models, frozen_models_match, hides_host_directories, reads_hidden_env,
    recorded_ambient, resolution_config_hash,
};

#[derive(Debug, Args)]
#[command(
    after_long_help = crate::commands::util::help_examples(&[
        ("sync", "Resolve and lock dependencies"),
        ("sync --frozen", "CI mode: resolve again and fail on any difference"),
        ("sync --update", "Force fresh resolution"),
        (
            "sync --build test",
            "Also lock the plugins every lifecycle phase binds, for the Maven the launcher runs"
        ),
        (
            "sync -DskipTests --build package --record",
            "Also record what the plugins of that build download while they run"
        ),
        ("sync --offline", "Use cached data and file repositories"),
        ("sync --platforms linux-x86_64,macos-aarch64", ""),
    ])
)]
pub(crate) struct SyncArgs {
    #[arg(
        long,
        short = 'f',
        help = "Resolve again and fail if the result differs from raeva.lock, keeping the locked \
                SNAPSHOT builds (CI mode)"
    )]
    pub frozen: bool,
    #[arg(
        long,
        short = 'u',
        conflicts_with = "frozen",
        help = "Re-resolve all dependencies, taking newer SNAPSHOT builds, and update raeva.lock"
    )]
    pub update: bool,
    #[arg(
        long,
        value_name = "OS-ARCH",
        action = ArgAction::Append,
        value_delimiter = ',',
        value_parser = crate::commands::parse_platform,
        help = "Resolve these os-arch pairs instead of the ones raeva.lock records, keeping other recorded platforms that still match (e.g., linux-x86_64,macos-aarch64)"
    )]
    pub platforms: Vec<Platform>,
    #[arg(
        long,
        help = "Accept files that have no server-published checksum sidecar and that raeva.lock does not pin (SUPPLY-CHAIN RISK: a hostile or misconfigured mirror could serve unverified bytes; off by default)"
    )]
    pub allow_missing_checksums: bool,
    #[arg(
        long,
        value_name = "PHASE_OR_GOAL",
        num_args = 1..,
        conflicts_with = "frozen",
        help = "Also lock the build's plugins, for the Maven the project's launcher runs: write \
                [plugins] lock = true, which locks what every lifecycle phase binds, and that \
                Maven's release into raeva.toml, and add each plugin goal given to [plugins] goals \
                (e.g., --build test, or --build verify spotless:check)"
    )]
    pub build: Vec<String>,
    #[arg(
        long,
        requires = "build",
        help = "Also record the build --build names: run it once, online, in a clean copy of \
                the project, and pin what its plugins download while they run, writing \
                [plugins] record into raeva.toml (e.g., --build package --record)"
    )]
    pub record: bool,

    #[arg(
        long,
        conflicts_with_all = ["build", "record"],
        help = "Update the lock without launching Maven. Refuse projects that set [plugins] record"
    )]
    pub no_build: bool,
}

/// How many moved choices a sync over a lock it cannot read lists.
const MOVED_LISTED: usize = 10;

fn artifact_versions(entry: &rv_lock::LockPlatform) -> BTreeMap<(&str, &str), BTreeSet<&str>> {
    let mut versions: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for row in &entry.artifacts {
        let coordinate = &row.coordinate;
        versions
            .entry((coordinate.group_id(), coordinate.artifact_id()))
            .or_default()
            .insert(coordinate.version());
    }
    versions
}

/// The versions of each `group:artifact` that `new` pins where `old`, the
/// pins of a lock this raeva cannot read, pins others, on the platforms
/// both record, as `  group:artifact 1 -> 2`, with the platforms when not
/// every one moved, and at most [`MOVED_LISTED`] lines.
fn moved_choices(old: &Lockfile, new: &Lockfile) -> Vec<String> {
    let old_platforms: BTreeMap<_, _> = (old.platforms.iter())
        .map(|entry| (entry.platform.to_string(), entry))
        .collect();
    let mut moved: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    let mut compared = 0;
    for entry in &new.platforms {
        let platform = entry.platform.to_string();
        let Some(was) = old_platforms.get(&platform) else {
            continue;
        };
        compared += 1;
        let (before, after) = (artifact_versions(was), artifact_versions(entry));
        for ((group, artifact), now) in &after {
            let Some(then) = before.get(&(*group, *artifact)).filter(|then| *then != now) else {
                continue;
            };
            let join = |set: &BTreeSet<&str>| set.iter().copied().collect::<Vec<_>>().join(", ");
            let key = (format!("{group}:{artifact}"), join(then), join(now));
            moved.entry(key).or_default().insert(platform.clone());
        }
    }
    let count = moved.len();
    let mut lines: Vec<String> = (moved.into_iter().take(MOVED_LISTED))
        .map(
            |((name, then, now), platforms)| match platforms.len() < compared {
                true => format!(
                    "  {name} {then} -> {now} (on {})",
                    platforms.into_iter().collect::<Vec<_>>().join(", ")
                ),
                false => format!("  {name} {then} -> {now}"),
            },
        )
        .collect();
    if count > MOVED_LISTED {
        lines.push(format!("  and {} more", count - MOVED_LISTED));
    }
    lines
}

/// Refuse `raeva sync` run without `-C` in a directory that an enclosing
/// pom.xml lists as a module: it would write a second raeva.lock, which CI at
/// the reactor root never checks. So too below a project's root, in
/// `below`, the project it is part of, where there is no pom.xml to sync:
/// either is a usage error that names the root.
/// `typed` holds the sync's arguments as given, which the command it
/// suggests at the reactor root repeats; a `frozen` one suggests the sync
/// that creates the reactor's raeva.lock where it has none.
/// The usage error of a command run below the root of the Maven project in
/// `project`, where it has no pom.xml: `advice` says what to run there.
pub(crate) fn part_of_project(project: &Path, locked: bool, advice: &str) -> CliError {
    let at = project.display();
    CliError::Usage(match locked {
        false => format!(
            "this directory is part of the Maven project in {at}, which has no raeva.lock yet: \
             {advice}"
        ),
        true => format!(
            "this directory is part of the Maven project in {at}, whose raeva.lock covers it: \
             {advice}"
        ),
    })
}

/// raeva's own arguments `typed` as a command to paste that runs them in
/// `project`; without `--frozen` where `project` has no raeva.lock to check.
/// `None` where the arguments cannot be shown.
pub(crate) fn rerun_in(project: &Path, typed: &[String], locked: bool) -> Option<String> {
    use crate::output::shown::{Part, Reader, shown_args};
    let shown = shown_args(Reader::Raeva, typed, |part| match part {
        Part::Name("frozen") if !locked => None,
        Part::Name(name) => Some(name.to_string()),
        Part::Value(_, value) => Some(value.to_string()),
    })?;
    let mut words = vec![
        "raeva".to_string(),
        "-C".to_string(),
        crate::commands::util::path_word(project, crate::commands::util::Shell::HERE),
    ];
    words.extend((shown.iter()).map(|word| crate::commands::util::shell_word(word)));
    Some(words.join(" "))
}

pub(crate) fn refuse_module_directory(
    root: &Path,
    below: Option<&Path>,
    typed: Option<&[String]>,
    frozen: bool,
) -> Result<()> {
    let (reactor, module) = match below {
        Some(project) => (project.to_path_buf(), false),
        None => match enclosing_reactor(root) {
            Some(reactor) => (reactor, true),
            None => return Ok(()),
        },
    };
    let locked = reactor.join("raeva.lock").is_file();
    let command =
        (typed.and_then(|typed| rerun_in(&reactor, typed, locked))).unwrap_or_else(|| {
            format!(
                "raeva -C {} {}",
                crate::commands::util::path_word(&reactor, crate::commands::util::Shell::HERE),
                match frozen && locked {
                    true => "sync --frozen",
                    false => "sync",
                }
            )
        });
    let at = reactor.display();
    if !module {
        return Err(part_of_project(
            &reactor,
            locked,
            &match locked {
                false => format!("run '{command}' to create one"),
                true => format!("run '{command}'"),
            },
        ));
    }
    Err(CliError::Usage(match (frozen, locked) {
        (true, false) => format!(
            "this directory is a module of the Maven project in {at}, which has no raeva.lock \
             yet: run '{command}' to create one that covers every module"
        ),
        (true, true) => format!(
            "this directory is a module of the Maven project in {at}, whose raeva.lock covers \
             every module: run '{command}'"
        ),
        (false, false) => format!(
            "this directory is a module of the Maven project in {at}, which has no raeva.lock \
             yet: run '{command}' to create one that covers every module, or 'raeva -C . sync' \
             to lock this directory on its own"
        ),
        (false, true) => format!(
            "this directory is a module of the Maven project in {at}, whose raeva.lock covers \
             every module: run '{command}', or 'raeva -C . sync' to lock this directory on its \
             own"
        ),
    }))
}

/// The topmost directory whose pom.xml lists `root`'s pom.xml as a module,
/// directly or through the module POMs of the directories between them,
/// unless a raeva.lock or raeva.toml in `root` means it is locked on its own
/// on purpose.
pub(crate) fn enclosing_reactor(root: &Path) -> Option<PathBuf> {
    if ["raeva.lock", "raeva.toml"]
        .iter()
        .any(|name| root.join(name).exists())
        || !root.join("pom.xml").is_file()
    {
        return None;
    }
    let start = std::fs::canonicalize(root).ok()?;
    let member = start.join("pom.xml");
    // The POM files the literal top-level entries of `pom` name, with either
    // separator, as discovery reads them. A profile, even one active by
    // default, and a property may be switched off or overridden from outside
    // the POM, and a refusal must never be wrong; a miss only writes the
    // second lock.
    let entries = |pom: &Path| -> Vec<PathBuf> {
        // As discovery reads a POM: a regular file, of a bounded size.
        let read = || {
            pom.is_file()
                .then(|| rv_config::read_project_input(pom).ok())?
        };
        let (Some(dir), Some(bytes)) = (pom.parent(), read()) else {
            return Vec::new();
        };
        let Some(pom) = rv_maven_model::decode_pom(&bytes)
            .ok()
            .and_then(|text| rv_maven_model::Pom::parse(&text).ok())
        else {
            return Vec::new();
        };
        (pom.modules.iter())
            .map(|entry| entry.trim().replace('\\', "/"))
            .filter(|entry| !entry.contains("${"))
            .filter_map(|entry| std::fs::canonicalize(rv_fs::join_pom_entry(dir, &entry)).ok())
            .map(|path| {
                if path.is_dir() {
                    path.join("pom.xml")
                } else {
                    path
                }
            })
            .collect()
    };
    // An entry may skip a directory without a pom.xml, as `modules/io` does,
    // or name a module's POM file under another name, which may list
    // `member` in turn; only POM files in the directories above `member`
    // can.
    let reaches = |pom: PathBuf| {
        let mut seen = std::collections::HashSet::new();
        let mut pending = vec![pom];
        while let Some(pom) = pending.pop() {
            if !seen.insert(pom.clone()) {
                continue;
            }
            for listed in entries(&pom) {
                if listed == member {
                    return true;
                }
                if listed.parent().is_some_and(|dir| start.starts_with(dir)) {
                    pending.push(listed);
                }
            }
        }
        false
    };
    (start.ancestors().skip(1))
        .filter(|dir| reaches(dir.join("pom.xml")))
        .last()
        .map(rv_fs::plain_path)
}

pub(crate) async fn run(args: &SyncArgs, session: &Session) -> Result<Report> {
    // `[lock] maven` carries the Maven the launcher runs to the sync,
    // which reads raeva.toml again; a sync that does not complete puts
    // raeva.toml back, and raeva.lock with it.
    // Without a project, no Maven to lock its build for, and no advice
    // about one.
    let pom = session.project_root().join("pom.xml");
    if !args.build.is_empty() && !pom.is_file() {
        return Err(CliError::ProjectFileMissing { path: pom });
    }
    let (edited, selected) = match args.build.is_empty() {
        true => (None, None),
        false => {
            let (edited, selected) = build::apply(&args.build, args.record, session).await?;
            (edited, Some(selected))
        }
    };
    let home = selected.as_ref().map(|selected| selected.home.as_path());
    let (mut report, recorded, put_back) =
        Box::pin(synced_for_launcher(args, session, home, false)).await?;
    crate::restore::keep(
        (edited.and_then(build::Edited::keep))
            .into_iter()
            .chain(put_back.and_then(PutBack::keep)),
    );
    // The check `raeva mvn` makes of the lock is made here, and recorded for
    // it, unless the resolution that wrote the lock recorded itself as that
    // check: not where the recorded build wrote raeva.lock after it, nor
    // where the sync kept tables it did not resolve.
    if !args.build.is_empty() && !args.allow_missing_checksums && (args.record || !recorded) {
        let frozen = SyncArgs {
            frozen: true,
            update: false,
            platforms: Vec::new(),
            allow_missing_checksums: false,
            build: Vec::new(),
            record: false,
            no_build: false,
        };
        // The check says what it is once it has a wait to tell, or before
        // it asks again a repository that did not answer.
        let unanswered = rv_repo::Heard::all_written_off();
        let preface = match unanswered.is_empty() {
            true => "Checking raeva.lock as 'raeva mvn' does".to_string(),
            false => format!(
                "Checking raeva.lock as 'raeva mvn' does; {} did not answer in this run, and \
                 the check asks again",
                crate::commands::util::join_and(unanswered)
            ),
        };
        let begun = Instant::now();
        let output = session.output().quieted_with_preface(preface);
        let quiet = session.with_output(output.clone());
        let checked = Box::pin(run_for_launcher(&frozen, &quiet, home, true)).await;
        if output.prefaced() || checked.is_err() {
            report.check = Some(ClosingCheck {
                took: begun.elapsed(),
                refused: checked.is_err(),
            });
        }
        if let Err(error) = checked {
            let error = error.to_string();
            let mut lines = error.lines();
            let first = lines.next().unwrap_or_default();
            let first = match lines.next() {
                Some(_) => format!(
                    "{} ({} gives the rest)",
                    first.trim_end_matches(':'),
                    crate::output::command_line("sync --frozen")
                ),
                None => first.to_string(),
            };
            tracing::warn!(
                sec_code = "FROZEN_CHECK_FAILED",
                "raeva sync --frozen would refuse the raeva.lock this sync wrote: {first}"
            );
        }
    }
    Ok(Report::data(report))
}

/// [`run`] without `--build`, resolving the plugin tables for the Maven in
/// `launcher`, the home of the Maven that will run the build, when given.
/// With `reuse_check`, a `--frozen` check of a lock this home checked in
/// full before, for the same inputs, resolves nothing; see
/// [`SyncRun::checked_before`].
pub(crate) async fn run_for_launcher(
    args: &SyncArgs,
    session: &Session,
    launcher: Option<&Path>,
    reuse_check: bool,
) -> Result<Report> {
    let (report, _, put_back) =
        Box::pin(synced_for_launcher(args, session, launcher, reuse_check)).await?;
    crate::restore::forgive(put_back.and_then(PutBack::keep));
    Ok(Report::data(report))
}

/// Warn where `config` locks the plugins for another Maven release than
/// the Maven Wrapper that runs the build downloads, which `raeva mvn` then
/// refuses: a plain sync keeps the release `[lock] maven` names, and only
/// `--build` asks the launcher.
fn warn_wrapper_maven(config: &Config, session: &Session) {
    let root = &config.project_root;
    let mvn = config.plugin_launcher();
    let wrapper = rv_config::project_launcher(root, None).ok();
    let runs_wrapper = wrapper.as_ref().is_some_and(|wrapper| {
        wrapper.is_absolute()
            && rv_config::project_launcher(root, mvn).ok().as_ref() == Some(wrapper)
    });
    if config.plugins.is_none() || !runs_wrapper {
        return;
    }
    let Some((path, version)) = rv_config::wrapper_release(&config.mvn_dir()) else {
        return;
    };
    let locked = &config.lock.maven;
    // `raeva mvn` explains a release whose build raeva does not lock.
    let lockable = rv_maven_model::MavenRelease::of_version(&version)
        .is_some_and(|release| release.unlockable_build().is_none());
    if locked.release.version() == version || !lockable {
        return;
    }
    session.output().warn(crate::output::Warning::new(
        crate::output::WarningCode::WrapperMavenNotLocked,
        format!(
            "{} names Maven {version}, but this sync locked the plugins for Maven {}, as {} \
             selects, so 'raeva mvn' with {} will refuse raeva.lock (exit 7); run '{}' with \
             the phases the build runs, and commit raeva.toml and raeva.lock",
            crate::output::inline_text(
                &path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string()
            ),
            locked.release.version(),
            crate::output::inline_text(&locked.source.to_string()),
            rv_config::project_launcher_shown(root, mvn),
            crate::output::command_line("sync --build <phase>"),
        ),
    ));
}

/// [`run_for_launcher`], whether the raeva.lock it leaves is the one its
/// resolution wrote and recorded as its full check, and the raeva.lock it
/// found, which it owes until the caller keeps it.
async fn synced_for_launcher(
    args: &SyncArgs,
    session: &Session,
    launcher: Option<&Path>,
    reuse_check: bool,
) -> Result<(SyncReport, bool, Option<PutBack>)> {
    let mut config = session.config_async().await?;
    if args.no_build && config.plugin_trace().is_some() {
        return Err(CliError::Usage(
            "Cannot use --no-build with [plugins] record in raeva.toml. \
             Run 'raeva sync' on a runner trusted to execute this build."
                .to_string(),
        ));
    }
    crate::commands::mvn::sweep_left_runs(&config.paths.cache_dir);
    // The jars the release selection stores are in no lock yet: holding the
    // store from here keeps a `raeva store gc` from running before the
    // run's own store opens. A store not there yet has nothing GC removes,
    // and a check that fails first must not create it.
    let store = &config.paths.store_dir;
    let _held = store.is_dir().then(|| Store::open(store).ok());
    plugins::select_release(
        &mut config,
        args.frozen,
        Mode::sync(args, session.offline()),
        launcher,
    )
    .await?;
    if launcher.is_none() && !args.frozen {
        warn_wrapper_maven(&config, session);
    }
    // One timer for the whole run, so the JSON `duration_ms` and the
    // durations in text mode agree.
    let start = Instant::now();
    if config.plugin_launcher().is_some() || config.plugin_trace().is_some() {
        rv_config::project_launcher(&config.project_root, config.plugin_launcher())?;
    }
    if config.plugin_trace().is_some() && !args.frozen && !session.offline() {
        trace::check_forwarded(&config)?;
    }
    // raeva.lock goes back, with raeva.toml, when a `--build` sync or one
    // that records the build does not complete.
    let records = !args.frozen && config.plugin_trace().is_some();
    let mut put_back = (!args.build.is_empty() || records)
        .then(|| PutBack::new(&config, session.project_root(), session.output()));
    let mut outcome = run_inner(
        args,
        reuse_check,
        session,
        &config,
        start,
        put_back.as_ref(),
    )
    .await?;
    // A lock put back is not the one the SNAPSHOT check is of.
    let mut record = outcome.snapshot_check.take();
    if put_back.is_none()
        && let Some(record) = record.take()
    {
        record();
    }
    // The trace runs the project's build, so never to check a lock.
    if let Some(put_back) = put_back.as_mut().filter(|_| records) {
        if let Some(start) = outcome.trace.take() {
            // `--update` drops the trace before it runs it again, so its
            // changes are those from the lock it found.
            let found = (args.update.then(|| put_back.found()).flatten()).and_then(|bytes| {
                let lock = Lockfile::from_toml(&String::from_utf8_lossy(&bytes)).ok()?;
                Some((bytes, lock))
            });
            let before = lock_bytes(&config.lock_path);
            let traced = trace::trace(
                session,
                &config,
                start,
                args.update,
                &args.platforms,
                args.allow_missing_checksums,
                put_back,
            )
            .await?;
            if let Some(written) = &traced {
                record_traced(&config, before.as_deref(), written).await;
            }
            match (traced, found) {
                (None, _) => {}
                (Some(written), Some((bytes, _)))
                    if written.to_toml().is_ok_and(|text| text.as_bytes() == bytes) =>
                {
                    outcome.headline = Headline::UpToDate;
                    outcome.changes.clear();
                }
                // The trace's platform may be one the sync did not resolve.
                (Some(written), Some((_, found))) => {
                    let platforms: Vec<Platform> = (found.platforms.iter())
                        .chain(&written.platforms)
                        .map(|entry| entry.platform.clone())
                        .collect();
                    let verbose = session.output().is_verbose();
                    outcome.headline = Headline::Updated;
                    outcome.changes = lock_diff(&found, &written, &platforms, verbose);
                }
                (Some(_), None) => {
                    outcome.headline = match outcome.headline {
                        Headline::Wrote => Headline::Wrote,
                        _ => Headline::Updated,
                    };
                    outcome.changes.push("  plugin recording added".to_string());
                }
            }
        } else if !trace::traced_here(&config, &read_lockfile_at(&config.lock_path)?.platforms)? {
            session.output().note(&format!(
                "raeva.lock has no recording of the build [plugins] record names, which runs online \
                 only: run '{}' online",
                crate::output::command_line("sync")
            ));
        }
    }
    if let Some(record) = record {
        record();
    }
    let recorded = (outcome.full_check.take()).is_some_and(|full| {
        lock_bytes(&config.lock_path).is_some_and(|bytes| lock_digest(&bytes) == full)
    });
    let report = SyncReport {
        outcome,
        elapsed: start.elapsed(),
        check: None,
        suggest_build: !args.frozen && config.plugins.is_none(),
        build_summary: (!args.build.is_empty())
            .then(|| crate::commands::util::read_lockfile_at(&config.lock_path).ok())
            .flatten()
            .map(|lock| LockedFiles::of(&lock)),
        // The lock is for this command line's -P, -D and -s options too.
        build_check: (!args.build.is_empty()).then(|| {
            let mut words = vec!["mvn".to_string()];
            words.extend(
                (args.build.iter()).map(|target| crate::commands::util::shell_word(target)),
            );
            crate::output::ci_command_line(&words.join(" "))
        }),
    };
    Ok((report, recorded, put_back))
}

struct SyncOutcome {
    dep_count: usize,
    /// The platforms this run checked or resolved.
    platforms: Vec<Platform>,
    changes: Vec<String>,
    headline: Headline,
    /// What the trace after an online sync starts from.
    trace: Option<trace::Start>,
    /// Records the SNAPSHOT check of the resolution.
    snapshot_check: Option<Box<dyn FnOnce() + Send>>,
    /// The digest of the raeva.lock this run's resolution wrote and recorded
    /// as its full check ([`record_checked`]).
    full_check: Option<String>,
}

enum Headline {
    /// `--frozen` resolved again and raeva.lock already held the result, or
    /// a plain sync reused it as written.
    Checked,
    /// `--frozen --offline`: the lock is current and the store has its
    /// files, this many, unhashed.
    CheckedStored(usize),
    /// Resolved, and raeva.lock already held the result.
    UpToDate,
    /// Resolved, and there was no raeva.lock.
    Wrote,
    Updated,
}

struct SyncReport {
    outcome: SyncOutcome,
    elapsed: std::time::Duration,
    /// The check `sync --build` ends with, when it was announced or
    /// refused the lock.
    check: Option<ClosingCheck>,
    /// Say how to lock the build's plugins, which this lock does not.
    suggest_build: bool,
    /// The `raeva mvn` command that checks the lock of a `--build` sync.
    build_check: Option<String>,
    /// What the closing line of a `--build` sync counts.
    build_summary: Option<LockedFiles>,
}

/// The check `sync --build` ends with, as the sync's headline tells it.
struct ClosingCheck {
    took: std::time::Duration,
    /// Whether it refused the lock the sync wrote, as `raeva mvn` would.
    refused: bool,
}

impl CommandOutput for SyncReport {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        let millis =
            |time: std::time::Duration| u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
        let mut data = serde_json::json!({
            "resolved": self.outcome.dep_count,
            "platforms": (self.outcome.platforms.iter())
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            "duration_ms": millis(self.elapsed),
        });
        if let Some(check) = &self.check {
            data["check_duration_ms"] = millis(check.took).into();
        }
        Ok(data)
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        let count = self.outcome.dep_count;
        let seconds = self.elapsed.as_secs_f32();
        let done = match self.outcome.platforms.is_empty() {
            true => format!("no platform again in {seconds:.1}s"),
            false => format!(
                "{} for {} in {seconds:.1}s",
                crate::commands::util::plural(count, "dependency", "dependencies"),
                platform_list(&self.outcome.platforms)
            ),
        };
        let changes = &self.outcome.changes;
        let refused = self.check.as_ref().is_some_and(|check| check.refused);
        let then = match &self.check {
            Some(check) if check.refused => format!(
                ", but the check as 'raeva mvn' does refused it in {:.1}s",
                check.took.as_secs_f32()
            ),
            Some(check) => format!(
                ", then checked it as 'raeva mvn' does in {:.1}s",
                check.took.as_secs_f32()
            ),
            None => String::new(),
        };
        let headline = match self.outcome.headline {
            Headline::Checked => format!("Checked {done}; raeva.lock is up to date{then}"),
            Headline::CheckedStored(files) => format!(
                "Checked {done}; raeva.lock is up to date and its {} are in the store ('{}' \
                 hashes them){then}",
                crate::commands::util::plural(files, "pinned file", "pinned files"),
                crate::output::command_line("lock verify")
            ),
            Headline::UpToDate => format!("Resolved {done}; raeva.lock is up to date{then}"),
            Headline::Wrote => format!("Resolved {done} and wrote raeva.lock{then}"),
            Headline::Updated if changes.is_empty() => {
                format!("Resolved {done} and updated raeva.lock{then}")
            }
            Headline::Updated => format!("Resolved {done} and updated raeva.lock{then}:"),
        };
        match refused {
            true => human.warning(headline)?,
            false => human.success(headline)?,
        }
        for line in changes {
            human.note(line)?;
        }
        // Not above the warning that CI would refuse it.
        match (&self.build_check, &self.outcome.headline) {
            _ if refused => {}
            (Some(check), Headline::Wrote | Headline::Updated) => human.note(format!(
                "Commit raeva.toml and raeva.lock. CI checks them with '{check}'."
            ))?,
            (None, Headline::Wrote) => {
                human.note(format!(
                    "Commit raeva.lock. CI checks it with '{}'.",
                    crate::output::ci_command_line("sync --frozen")
                ))?;
            }
            _ => {}
        }
        if self.suggest_build {
            human.note(format!(
                "Dependencies locked. To lock the build's plugins too, so that '{}' builds \
                 offline, run {}.",
                crate::output::command_line("mvn test"),
                crate::output::command_line("sync --build test")
            ))?;
        }
        // Rendered last, after the closing check's requests.
        if let Some(locked) = self.build_summary.as_ref().filter(|_| !refused) {
            human.note(locked.summary())?;
        }
        Ok(())
    }
}

async fn run_inner(
    args: &SyncArgs,
    reuse_check: bool,
    session: &Session,
    config: &Config,
    start: Instant,
    put_back: Option<&PutBack>,
) -> Result<SyncOutcome> {
    let (offline, project_root, output) =
        (session.offline(), session.project_root(), session.output());
    let mode = Mode::sync(args, offline);
    tracing::info!(
        path = %project_root.display(),
        mode = match mode.intent() {
            Intent::Plain => "normal",
            Intent::Update => "update",
            Intent::Frozen => "frozen",
        },
        offline,
        "sync started"
    );

    let pom_path = config.project_root.join("pom.xml");
    let pom_exists = pom_path.is_file();

    // Held for the entire read-resolve-write sequence, and acquired before
    // the local --frozen checks so those checks read the same raeva.lock a
    // concurrent writer cannot rewrite. --frozen never writes raeva.lock;
    // the race is another process writing while this one keeps a pre-guard
    // snapshot. Local frozen checks still run before the store or metadata
    // cache open.
    let _lockfile_guard = lockfile_guard(config, project_root, output).await?;
    let _found = put_back.map(PutBack::find);
    let frozen = (args.frozen)
        .then(|| check_frozen_local(config, args, pom_exists, offline, true))
        .transpose()?;
    // raeva.lock as it is under the guard: a plain sync takes the recorded
    // platforms from it, so it keeps a platform a concurrent sync just added,
    // and starts from it.
    let mut on_disk = (!args.frozen).then(|| read_lockfile_at(&config.lock_path));
    // A lock reused as it is is still written when its text is not raeva's.
    let written = match &on_disk {
        Some(Ok(lock)) if !args.update => Some(crate::commands::util::check_written(
            lock,
            &config.lock_path,
        )),
        _ => None,
    };
    // The dependency resolution neither reads nor writes the plugin tables.
    let held = match on_disk.as_mut() {
        Some(Ok(lock)) => plugins::strip(lock),
        _ => None,
    };
    let unreadable = match &on_disk {
        Some(Err(CliError::LockfileTooNew {
            found, expected, ..
        })) => {
            return Err(CliError::LockfileTooNew {
                found: *found,
                expected: *expected,
                path: None,
            });
        }
        Some(Err(CliError::LockfileIncompatible { reason, .. })) => Some(
            regenerate::Unreadable::read(&config.lock_path, reason, args.update)?,
        ),
        _ => None,
    };
    let scoped;
    // Whether the run's client allows more than `platforms` need.
    let mut widened = false;
    let mut kept_jdks = None;
    let (platforms, config) = if let Some(checked) = frozen.as_ref() {
        // A changed model resolves every recorded platform, through the
        // repositories each one's settings allow.
        widened = offline || !checked.models_match;
        let grants: Vec<&Platform> = if widened {
            checked
                .lock
                .platforms
                .iter()
                .map(|entry| &entry.platform)
                .collect()
        } else {
            checked.platforms.iter().collect()
        };
        scoped = config.for_platforms(
            grants
                .iter()
                .map(|platform| (platform.os(), platform.arch(), platform.jdk())),
        );
        scoped.settings_activation()?;
        (checked.platforms.clone(), &scoped)
    } else {
        let mut requested = args.platforms.clone();
        let recorded = match (on_disk.as_ref(), unreadable.as_ref()) {
            (Some(Ok(lock)), _) => recorded_platforms(lock),
            // Nothing carries forward from a lock it cannot read, so the
            // platforms it records are resolved alongside `--platforms`.
            (_, Some(unreadable)) => {
                if !requested.is_empty() {
                    requested.extend(unreadable.platforms.iter().cloned());
                }
                unreadable.platforms.clone()
            }
            _ => Vec::new(),
        };
        let mut platforms = resolve_platforms(&requested, &recorded, &config.lock.jdks)?;
        // A change of `[lock] jdks` alone resolves only the JDKs added, as
        // `--platforms` resolves only the platforms it names.
        if let (true, false, Some(Ok(lock))) = (requested.is_empty(), args.update, on_disk.as_ref())
        {
            kept_jdks = crate::commands::lock_inputs::jdks_only_change(config, lock)?;
            if kept_jdks.is_some() {
                platforms.retain(|platform| !recorded.contains(platform));
            }
        }
        // The recorded platforms this run keeps without resolving them fail
        // as the ones it resolves do.
        (config.for_platforms(
            (platforms.iter().chain(&recorded))
                .map(|platform| (platform.os(), platform.arch(), platform.jdk())),
        ))
        .settings_activation()?;
        scoped = config.for_platforms(
            platforms
                .iter()
                .map(|platform| (platform.os(), platform.arch(), platform.jdk())),
        );
        (platforms, &scoped)
    };

    let store = Arc::new(Store::open(&config.paths.store_dir)?);
    check_disk_space(&config.paths.store_dir);
    let client = mode.client(config).await?.with_progress(output.progress());
    let mut run = SyncRun {
        args,
        mode,
        config,
        platforms,
        store,
        client,
        widened,
        kept_jdks,
        start,
        output,
        put_back,
    };

    if let Some(mut checked) = frozen {
        run.client = (run.client).with_lock_pins(checked.held.as_ref().unwrap_or(&checked.lock));
        let unverified = (checked.held.as_ref().unwrap_or(&checked.lock)).missing_checksum_files();
        let validated = checked.held.clone().unwrap_or_else(|| checked.lock.clone());
        let held = checked.held.take();
        let written = checked.written.take();
        let (models, platforms) = (checked.models.clone(), checked.platforms.clone());
        // A changed model resolves every section, its plugin tables too.
        let compared = match checked.models_match {
            true => platforms.clone(),
            false => recorded_platforms(&checked.lock),
        };
        // Taken before the check reads anything: what it then checked.
        // A check that accepts files without checksums is not the one
        // `raeva mvn` makes.
        let begun = (!args.allow_missing_checksums)
            .then(|| FullCheck::begin(config, &run.client))
            .flatten();
        let reused = match reuse_check {
            true => {
                run.checked_before(&checked, held.as_ref(), &validated, begun.as_ref())
                    .await
            }
            false => None,
        };
        let full = begun.filter(|_| reused.is_none());
        let outcome = match reused {
            Some(outcome) => outcome,
            None => {
                let rerouted = || {
                    rerouted::scan(
                        config,
                        &run.store,
                        &run.client,
                        &validated,
                        &models,
                        &platforms,
                    )
                };
                // The count the note gives is the one a failure gives.
                let announced = match run.mode.offline() {
                    true => None,
                    false => Some(rerouted().await),
                };
                // A repository that did not answer may hold up a check that
                // asks again as long, so the check says what it is first.
                if !run.mode.offline() && !rv_repo::Heard::all_written_off().is_empty() {
                    output.preface();
                }
                if let Some(announced) = &announced {
                    rerouted::announce(output, announced);
                }
                let check = async {
                    let mut outcome = run.frozen(checked, held.as_ref()).await?;
                    plugins::check_frozen(
                        config,
                        run.store.clone(),
                        run.client.clone(),
                        held.as_ref(),
                        &models,
                        &compared,
                        &platforms,
                    )
                    .await?;
                    // The check `raeva mvn` makes leaves the recording to it,
                    // which reads the section of its launcher's JDK.
                    if let Some(held) = held.as_ref().filter(|_| !reuse_check) {
                        plugins::check_traced(config, held, &platforms)?;
                    }
                    // The plugin tables' files are in the store too, as
                    // checked against their pins.
                    if let (Headline::CheckedStored(files), Some(held)) =
                        (&mut outcome.headline, &held)
                    {
                        *files = pinned_count(held, &platforms);
                    }
                    Ok(outcome)
                };
                match check.await {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        let env = crate::error::HintEnv::for_config(config);
                        let scan = async {
                            match announced {
                                Some(announced) => announced,
                                None => rerouted().await,
                            }
                        };
                        return Err(rerouted::explain(err, scan, &env).await);
                    }
                }
            }
        };
        written.map_or(Ok(()), crate::commands::util::not_written)?;
        record_checked(
            config,
            &run.client,
            &platforms,
            Checked::Read(&validated),
            full,
        );
        crate::commands::util::record_use(config, &run.store, &validated, []).await?;
        if !args.allow_missing_checksums {
            warn_locked_missing_checksums(&unverified, output);
        }
        return Ok(outcome);
    }

    // Taken before the resolution reads anything, for a resolution of
    // every table the lock it writes holds to count as its full check;
    // `--update` reads past the cache a check reads.
    let begun = (!args.allow_missing_checksums && !args.update)
        .then(|| FullCheck::resolving(config, &run.client))
        .flatten();
    if !pom_exists {
        return Err(CliError::ProjectFileMissing {
            path: pom_path.clone(),
        });
    }
    if !config.lock.jdks.is_empty() {
        let listed = config.lock.jdks.join(", ");
        match config.host().named_java_version() {
            None => tracing::warn!(
                sec_code = "JDK_NOT_LOCKED",
                "[lock] jdks ({listed}) cannot be checked, as the version of this JDK is \
                 unknown: {}; resolving the listed JDKs",
                unnamed_jdk(config)
            ),
            Some(host_jdk)
                if !(config.lock.jdks.iter())
                    .any(|jdk| rv_config::jdk_matches_target(jdk, host_jdk)) =>
            {
                tracing::warn!(
                    sec_code = "JDK_NOT_LOCKED",
                    jdk = %host_jdk,
                    "[lock] jdks ({listed}) does not include this JDK ({host_jdk}); resolving the listed JDKs"
                );
            }
            Some(_) => {}
        }
    }
    let models = discover_reactor_models(config, &run.platforms)?;

    check_origin_aliases(config, declared_repository_urls(config, &models))?;
    plugins::refuse_split_repository_id(config, &models)?;
    // Read once: an incompatible lockfile is replaced whole, so it neither
    // short-circuits this run nor carries platforms or metadata forward. Its
    // pins still hold.
    let previous_lock = match on_disk {
        Some(Ok(lock)) => Some(lock),
        Some(Err(CliError::LockfileMissing { .. } | CliError::LockfileIncompatible { .. }))
        | None => None,
        Some(Err(err)) => return Err(err),
    };
    // The plugin rows too, which a resolution of the plugin tables fetches.
    let pins = (held.as_ref().or(previous_lock.as_ref())).or_else(|| {
        unreadable
            .as_ref()
            .and_then(|unreadable| unreadable.pins.as_ref())
    });
    if let Some(lock) = pins {
        run.client = run.client.with_lock_pins(lock);
    }

    let rerouted = |lock| {
        rerouted::scan(
            config,
            &run.store,
            &run.client,
            lock,
            &models,
            &run.platforms,
        )
    };
    // The count the note gives is the one a failure gives.
    let announced = match (held.as_ref().or(previous_lock.as_ref()), offline) {
        (Some(lock), false) => Some(rerouted(lock).await),
        _ => None,
    };
    if let Some(announced) = &announced {
        rerouted::announce(output, announced);
    }
    let synced = async {
        let mut again = Again::Resolve;
        let reused = match previous_lock.as_ref() {
            Some(lock) if !args.update => {
                run.reuse(lock, held.as_ref(), &models, written, &mut again)
                    .await?
            }
            _ => None,
        };
        match reused {
            Some(outcome) => Ok(outcome),
            None => {
                run.resolve_and_write(
                    &models,
                    previous_lock.as_ref().map(|lock| (lock, again)),
                    held.as_ref(),
                    pins,
                    unreadable.as_ref(),
                    begun,
                )
                .await
            }
        }
    };
    let mut outcome = match (synced.await, held.as_ref().or(previous_lock.as_ref())) {
        (Ok(outcome), _) => outcome,
        (Err(err), None) => return Err(err),
        (Err(err), Some(lock)) => {
            let scan = async {
                match announced {
                    Some(announced) => announced,
                    None => rerouted(lock).await,
                }
            };
            let env = crate::error::HintEnv::for_config(config);
            return Err(rerouted::explain(err, scan, &env).await);
        }
    };
    // Under the guard: a lock another sync writes once it is released is
    // not this one's to put back.
    if config.plugin_trace().is_some() && !offline {
        outcome.trace = Some(trace::Start {
            again: args.record,
            build: args.build.clone(),
            models,
            written: lock_bytes(&config.lock_path),
            store: (*run.store).clone(),
        });
    }
    Ok(outcome)
}

/// What the closing line of a `raeva sync --build` and a `raeva mvn`
/// counts of a lock: the files it pins on every platform, each once, the
/// module extensions and Maven release jars among them, and how many of
/// them its plugin tables pin.
pub(crate) struct LockedFiles {
    files: usize,
    plugins: usize,
}

impl LockedFiles {
    pub(crate) fn of(lock: &Lockfile) -> Self {
        let mut files = lock.store_pins();
        let mut plugins = BTreeSet::new();
        for entry in &lock.platforms {
            if let Some(tables) = entry.plugin_files() {
                plugins.extend((tables.pinned_files()).map(|file| (file.key, file.pin)));
            }
        }
        let of_plugins = plugins.len();
        files.extend(plugins);
        Self {
            files: files.len(),
            plugins: of_plugins,
        }
    }

    /// The line, with the requests to repositories this run of raeva has
    /// sent until now, which leaves out what Maven or a plugin asks.
    pub(crate) fn summary(&self) -> String {
        let requests = usize::try_from(rv_repo::requests_sent()).unwrap_or(usize::MAX);
        format!(
            "raeva.lock pins {}, {} of them plugin files; {} made by raeva",
            crate::commands::util::plural(self.files, "file", "files"),
            self.plugins,
            crate::commands::util::plural(requests, "repository request", "repository requests"),
        )
    }
}

/// How many files `lock` pins on `platforms`, its plugin tables' included,
/// each once, as `raeva lock verify` hashes them.
/// How many of the files `lock` pins for `platforms` the store lacks, and
/// how many it pins.
pub(crate) fn lacking_files(
    store: &Store,
    lock: &Lockfile,
    platforms: &[Platform],
) -> (usize, usize) {
    let mut pins = std::collections::BTreeSet::new();
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        pins.extend((entry.pinned_files()).map(|file| file.pin));
        if let Some(plugins) = entry.plugin_files() {
            pins.extend((plugins.pinned_files()).map(|file| file.pin));
        }
    }
    let lacking = (pins.iter())
        .filter(|pin| !store.get_path(pin).is_file())
        .count();
    (lacking, pins.len())
}

fn pinned_count(lock: &Lockfile, platforms: &[Platform]) -> usize {
    let mut files = std::collections::BTreeSet::new();
    for entry in (lock.platforms.iter()).filter(|entry| platforms.contains(&entry.platform)) {
        files.extend((entry.pinned_files()).map(|file| (file.key, file.pin)));
        if let Some(plugins) = entry.plugin_files() {
            files.extend((plugins.pinned_files()).map(|file| (file.key, file.pin)));
        }
    }
    files.len()
}

/// Hold an exclusive advisory lock on the project-level lockfile guard,
/// which keeps two concurrent `raeva sync` runs with disjoint --platform
/// sets from racing on raeva.lock, where the last writer would win and drop
/// the other's platform entries. It lives in the cache directory, so only
/// runs that share it take turns.
///
/// The wait is on the blocking pool, so it does not pin a tokio worker, and
/// gives up after 60 s, as `rv-store`'s `StoreLock` does, so a wedged
/// holder surfaces as an error.
async fn lockfile_guard(
    config: &Config,
    project_root: &Path,
    output: &Output,
) -> Result<LockfileGuard> {
    LockfileGuard::acquire_async(
        &config.paths.cache_dir,
        project_root,
        std::time::Duration::from_secs(60),
        {
            let output = output.clone();
            move || output.step("Waiting for another raeva sync of this project to finish...")
        },
    )
    .await
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::TimedOut {
            CliError::LockfileBusy {
                project_root: project_root.to_path_buf(),
                source: err,
            }
        } else {
            CliError::io_at(&config.paths.cache_dir)(err)
        }
    })
}

/// How many files [`warn_locked_missing_checksums`] names.
const SHOWN_UNVERIFIED: usize = 5;

/// Warn that raeva.lock pins files a repository it records for them
/// published no checksum file for, which `--allow-missing-checksums`
/// accepted when they were locked.
fn warn_locked_missing_checksums(
    files: &BTreeMap<String, rv_maven_types::Sha256>,
    output: &Output,
) {
    if files.is_empty() {
        return;
    }
    let paths: Vec<&str> = files.keys().map(String::as_str).collect();
    let mut named = paths[..paths.len().min(SHOWN_UNVERIFIED)].join(", ");
    if paths.len() > SHOWN_UNVERIFIED {
        named.push_str(&format!(" and {} more", paths.len() - SHOWN_UNVERIFIED));
    }
    output.warn(
        crate::output::Warning::new(
            crate::output::WarningCode::ChecksumMissingLocked,
            format!(
                "raeva.lock marks {} as missing a checksum file at a repository it records \
                 (--allow-missing-checksums accepted them): {named}. The pins check the bytes; \
                 pass --allow-missing-checksums to accept them without this warning",
                crate::commands::util::plural(paths.len(), "file", "files")
            ),
        )
        .with_context(serde_json::json!({ "files": paths })),
    );
}

pub(crate) struct LockDownloadContext {
    pub config: Config,
    pub client: RepoClient,
    pub platforms: Vec<Platform>,
    pub trusted: Vec<Repository>,
}

impl LockDownloadContext {
    pub(crate) async fn new(
        config: &Config,
        lock: &Lockfile,
        platform: &Platform,
        output: &Output,
        mode: &Mode,
    ) -> Result<Self> {
        let config = config.for_platforms([(platform.os(), platform.arch(), platform.jdk())]);
        let client = (mode.restore_client(&config).await?)
            .with_progress(output.progress())
            .with_lock_pins(lock);
        Ok(Self::from_client(config, client, platform.clone()))
    }

    pub(crate) fn from_client(config: Config, client: RepoClient, platform: Platform) -> Self {
        let client = client.for_platform(&config);
        Self {
            config,
            client,
            platforms: vec![platform],
            trusted: Vec::new(),
        }
    }

    /// Admit what the local POMs declare, and resolve this context's
    /// transitive trust when `always` or when a file to restore needs it.
    /// Returns whether it resolved.
    pub(crate) async fn discover_trust(
        &mut self,
        store: Arc<Store>,
        lock: &Lockfile,
        always: bool,
    ) -> Result<bool> {
        if !self.config.project_root.join("pom.xml").is_file() {
            return Ok(false);
        }
        let models = discover_reactor_models(&self.config, &self.platforms)?;
        let selected = lock
            .select_platforms(&self.platforms)
            .expect("recorded platform");
        self.trust_model(&models);
        self.restore_trust(store, &selected, &models, always).await
    }

    /// Admit the repositories the project's POMs declare, for a repair to
    /// fall back to when every recorded origin is declared. A reactor that
    /// cannot be read adds none: the recorded origins need no model.
    pub(crate) fn trust_local_model(&mut self) {
        if self.config.project_root.join("pom.xml").is_file()
            && let Ok(models) = discover_reactor_models(&self.config, &self.platforms)
        {
            self.trust_model(&models);
        }
    }

    fn trust_model(&mut self, models: &[ReactorModel]) {
        self.trusted = self
            .client
            .policy()
            .admit(
                models.iter().flat_map(ReactorModel::vouched_repositories),
                rv_repo::Declaration::LocalPom,
            )
            .admitted;
    }

    /// Resolve only this context's platforms to establish transitive trust,
    /// when `always` or when a file to restore comes from a repository
    /// neither the configuration nor the local POMs declare. Returns
    /// whether it resolved.
    async fn restore_trust(
        &mut self,
        store: Arc<Store>,
        lock: &Lockfile,
        models: &[ReactorModel],
        always: bool,
    ) -> Result<bool> {
        let resolve = always
            || rv_repo::restore_needs_discovery(store.as_ref(), lock, &[self.as_restore()]).await?;
        if resolve {
            // The restore after it fetches what the lock pins: fetch that
            // beside the resolution.
            let (_prefetch, observer) =
                download::prefetch_pinned(&self.config, &self.client, &store, lock, models);
            self.trusted = resolve_reactor_lock(
                &self.config,
                store,
                self.client.clone(),
                &self.platforms,
                models,
                None,
                observer,
            )
            .await?
            .trusted_repositories;
        }
        Ok(resolve)
    }

    /// Whether every artifact row and support POM of `lock` names a
    /// repository this context's configuration, model or resolution declares.
    fn declares_rows(&self, lock: &Lockfile) -> bool {
        let origins = LockOrigins::for_root(&self.config.project_root);
        let selector = rv_repo::LockRepositorySelector::new(&self.config, &origins, &self.trusted);
        let declared = |repo_url: &str| selector.select(repo_url, None).declared().is_some();
        (lock.platforms.iter()).all(|platform| {
            platform
                .artifacts
                .iter()
                .all(|artifact| artifact.origins().all(declared))
                && platform
                    .support_poms
                    .values()
                    .all(|pin| declared(&pin.repo_url))
        })
    }

    pub(crate) fn as_restore(&self) -> RestoreContext<'_> {
        RestoreContext {
            config: &self.config,
            client: &self.client,
            platforms: &self.platforms,
            trusted_repositories: &self.trusted,
        }
    }
}

struct SyncRun<'a> {
    args: &'a SyncArgs,
    mode: Mode,
    config: &'a Config,
    platforms: Vec<Platform>,
    store: Arc<Store>,
    client: RepoClient,
    /// The client also allows the repositories of platforms not selected,
    /// so a restore builds its own.
    widened: bool,
    /// The `config_hash` of the previous lock, when the configuration
    /// differs from its own only in `[lock] jdks`: the sections of the JDKs
    /// that stay are kept, and those of the JDKs removed are dropped.
    kept_jdks: Option<String>,
    start: Instant,
    output: &'a Output,
    /// raeva.lock as the run found it, which it owes.
    put_back: Option<&'a PutBack>,
}

impl SyncRun<'_> {
    /// `--frozen` after [`check_frozen_local`]: resolve again and compare the
    /// result with the lock, without writing it, then download what it pins.
    /// Unchanged inputs replay the lock's version choices, so only an edit of
    /// the lock itself, or bytes that changed under a pin, can make them
    /// differ.
    async fn frozen(&self, checked: FrozenLocal, held: Option<&Lockfile>) -> Result<SyncOutcome> {
        let config = self.config;
        let FrozenLocal {
            lock,
            held: _,
            models,
            platforms,
            models_match,
            unselected,
            written: _,
        } = checked;
        let selected = lock
            .select_platforms(&platforms)
            .expect("recorded platform");
        if self.mode.offline() {
            // Offline the resolution reads only the store, the metadata cache
            // and local repositories, and nothing is downloaded, so then
            // check that the store has what an offline build needs.
            self.output.step("Resolving dependencies...");
            let (fresh, resolved) = validate_frozen_resolution(
                config,
                self.store.clone(),
                self.client.clone(),
                &lock,
                held,
                &models,
                models_match,
                self.output,
            )
            .await?;
            // The repositories a resolution trusts, a remote parent's
            // included: files they served count as stored.
            let mut trusted = (self.client.policy())
                .admit(
                    models.iter().flat_map(ReactorModel::declared_repositories),
                    rv_repo::Declaration::LocalPom,
                )
                .admitted;
            trusted.extend(resolved);
            // A file another platform's repository served for a row of these
            // counts as well, as the online check fetches it there.
            trusted.extend(
                rv_repo::RepositoryPolicy::screen(
                    config,
                    unselected
                        .iter()
                        .flat_map(ReactorModel::declared_repositories),
                    rv_repo::Declaration::LocalPom,
                )
                .admitted,
            );
            // A support POM counts under the repository the resolution read
            // it from, as online it is downloaded from there: the lock's may
            // be one only an imported BOM declares, which a mirror replaces.
            let counted = with_origins_of(&selected, &fresh, true);
            let (missing, files) = count_stored(
                config,
                self.store.clone(),
                &self.client,
                &counted,
                &platforms,
                &mut trusted,
                None,
            )
            .await?;
            if missing > 0 {
                return Err(CliError::lockfile_mismatch_with(
                    format!(
                        "raeva.lock is up to date, but the store lacks {missing} of the {} it pins",
                        crate::commands::util::plural(files, "file", "files")
                    ),
                    format!(
                        "Run '{}' with network access, or '{}', to download them",
                        crate::output::command_line("sync --frozen"),
                        crate::output::command_line("lock verify --download")
                    ),
                ));
            }
            return Ok(self.finish(&selected, Vec::new(), Headline::CheckedStored(files)));
        }
        self.output.step("Resolving dependencies...");
        let resolved = match resolve::recompute(
            config,
            self.store.clone(),
            self.client.clone(),
            &lock,
            held,
            &models,
            models_match,
            self.output,
        )
        .await
        {
            Ok(resolved) => resolved,
            // A pinned file gone from its repository, or replaced there,
            // fails the resolution among every repository searched; the
            // restore of the lock as written names it as such.
            Err(err) if models_match && !matches!(err, CliError::LockfileMismatch { .. }) => {
                self.announce_download(&selected).await;
                if let Err(download) = self.download_lock(&selected, &models, None, None).await {
                    return Err(resolve::with_first_finding(download, &err));
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let downloads = with_origins_of(&selected, &resolved.lock, false);
        self.announce_download(&downloads).await;
        self.download_lock(
            &downloads,
            &models,
            Some(&resolved),
            Some((&lock, &unselected)),
        )
        .await?;
        Ok(self.finish(&selected, Vec::new(), Headline::Checked))
    }

    /// A plain sync's reuse of `previous` as written, when its inputs are
    /// unchanged and no SNAPSHOT check is due. A lock a frozen check
    /// refuses is not reused, nor is one whose POMs were edited: `again`
    /// says what the sync then writes it from.
    async fn reuse(
        &self,
        previous: &Lockfile,
        held: Option<&Lockfile>,
        models: &[ReactorModel],
        written: Option<std::thread::JoinHandle<bool>>,
        again: &mut Again,
    ) -> Result<Option<SyncOutcome>> {
        let config = self.config;
        let ambient = recorded_ambient(previous);
        let config_hash = resolution_config_hash(config, &ambient)?;
        // The option names too, which a frozen check compares.
        if crate::commands::lock_inputs::reads_unnamed_jdk(config, &ambient)
            || previous.config_hash.as_deref() != Some(config_hash.as_str())
            || previous.maven != config.lock.maven.mode()
            || previous.resolution.command_line != command_line_names(config, &ambient)
            || previous.unread_property_name().is_some()
            || reads_hidden_env(config, &previous.resolution.ambient_inputs)
        {
            return Ok(None);
        }
        // The hash reads the project and home directories as markers, so a
        // copy keeps it while a value a POM compares names another
        // directory: the lock stands only where this home wrote or checked
        // it with the directories as they are here.
        if hides_host_directories(config, previous)?
            && !checked_here(config, &self.client, &self.platforms)
        {
            return Ok(None);
        }
        // A requested platform missing from the lockfile is a cache miss:
        // fall through to resolution instead of erroring.
        let Ok(selected) = previous.select_platforms(&self.platforms) else {
            return Ok(None);
        };
        // Online, a lock whose origins only a remote POM declares is
        // restored, establishing that trust while it restores; offline it
        // is resolved to check them. Newer SNAPSHOT builds are looked for
        // once their update policy expires. A changed system file drops the
        // platform that records it, selected or not.
        // A row whose checksums a resolution would not write is written
        // again, as a frozen check refuses it.
        let rows = (selected.platforms.iter()).flat_map(|entry| &entry.artifacts);
        let edited = !frozen_models_match(&selected, models);
        if previous.system_file_drift(&config.project_root).is_some()
            || !rows
                .clone()
                .all(rv_lock::LockArtifact::checksums_as_resolved)
            || lock_requires_snapshot_refresh(&selected, config, models, self.checked())
            || (self.mode.offline()
                && lock_references_unconfigured_origin(&selected, config, models))
        {
            return Ok(None);
        }
        // An edit that changes no dependency under the lock's choices, as a
        // frozen check tells it, moves none of them: the sync writes that
        // check's replay, which records the models as they are now. Any
        // other edit is resolved anew, and so is one in a run that leaves
        // platforms of the lock out: that check reads their models, whose
        // host reads the write would bind.
        if edited {
            if selected.platforms.len() == previous.platforms.len() {
                self.output.step("Resolving dependencies...");
                let (store, client) =
                    (self.store.clone(), self.mode.restoring(self.client.clone()));
                let replayed =
                    resolve::held_through_edit(config, store, client, previous, held, models).await;
                *again = replayed.map_or(Again::Announced, |held| Again::Held(Box::new(held)));
            }
            return Ok(None);
        }
        // A platform not selected is kept only with plugin tables that hold;
        // the resolution drops one without.
        let unselected =
            (previous.platforms.iter()).filter(|entry| !self.platforms.contains(&entry.platform));
        for entry in unselected {
            if !plugins::kept(config, held.unwrap_or(previous), &entry.platform)? {
                return Ok(None);
            }
        }
        // A sync that keeps a lock leaves one a frozen check passes: a lock
        // this build of raeva neither wrote nor checked in this home is
        // resolved as that check resolves it, and one it refuses is written
        // again from its own choices. raeva.lock records no repository for
        // a build extension's jars, so that resolution fetches one the
        // store lacks too. It reads the locked SNAPSHOT builds, as the
        // reuse without it keeps them.
        let found = held.unwrap_or(previous);
        let recorded = self.recorded();
        let resolved = if recorded
            && extension_jars_stored(config, &self.store, &selected, models).await?
        {
            None
        } else {
            // That check takes the whole lock: the platforms this run
            // leaves out stay as they are, and the repository ids are
            // theirs too. Where a model of theirs changed it resolves them
            // as well, which this run does only for its own.
            let left: Vec<Platform> = (previous.platforms.iter())
                .map(|entry| entry.platform.clone())
                .filter(|platform| !self.platforms.contains(platform))
                .collect();
            let others = match left.is_empty() {
                true => Vec::new(),
                false => {
                    // What their models read binds no graph of this run.
                    let apart = rv_maven_model::HostReads::default();
                    let config = config.recording_only_into(&apart).for_platforms(
                        (left.iter()).map(|left| (left.os(), left.arch(), left.jdk())),
                    );
                    config.settings_activation()?;
                    discover_reactor_models(&config, &left)?
                }
            };
            if !frozen_models_match(previous, &others) {
                *again = Again::Replay;
                return Ok(None);
            }
            self.output.step("Resolving dependencies...");
            let (store, client) = (self.store.clone(), self.mode.restoring(self.client.clone()));
            let resolved = resolve::recompute(
                config,
                store,
                client,
                previous,
                held,
                models,
                true,
                self.output,
            );
            match resolved.await {
                Ok(resolved) => Some((resolved, others)),
                Err(CliError::LockfileMismatch { .. }) => {
                    *again = Again::Replay;
                    return Ok(None);
                }
                // As the frozen check names a pinned file gone from its
                // repository, or replaced there.
                Err(err) if !self.mode.offline() => {
                    self.announce_download(&selected).await;
                    if let Err(download) = self.download_lock(&selected, models, None, None).await {
                        return Err(resolve::with_first_finding(download, &err));
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        };
        // Offline, the restore reads only the store and local repositories,
        // and fails on a file they lack.
        if !self.mode.offline() {
            self.announce_download(&selected).await;
        }
        let restored = match &resolved {
            Some((resolved, others)) => {
                let downloads = with_origins_of(&selected, &resolved.lock, false);
                let others = Some((previous, others.as_slice()));
                (self.download_lock(&downloads, models, Some(resolved), others)).await?
            }
            None => self.download_lock(&selected, models, None, None).await?,
        };
        if !restored {
            return Ok(None);
        }
        let written = written.is_some_and(|written| written.join().unwrap_or(false));
        let (store, client) = (self.store.clone(), self.client.clone());
        // The plugin tables of a lock this home neither wrote nor checked
        // stay only once the frozen check of them passes.
        let mut failed = recorded.then(Vec::new);
        let keep = match held.filter(|_| plugins::wanted(config)) {
            Some(held)
                if plugins::fresh(config, client.policy(), held, models, &self.platforms)? =>
            {
                if !recorded {
                    self.output.step("Checking plugins...");
                    let checking = self.mode.restoring(client.clone());
                    let platforms = &self.platforms;
                    failed = Some(
                        plugins::checked(config, store.clone(), checking, held, models, platforms)
                            .await,
                    );
                }
                failed.as_ref().is_some_and(Vec::is_empty)
            }
            _ => false,
        };
        let (mut lock, kept) = match (plugins::wanted(config), held) {
            (false, None) => (previous.clone(), written),
            (true, Some(held)) if keep => {
                plugins::fetch(config, store, client, held, models, &self.platforms, &[]).await?;
                (held.clone(), written)
            }
            // The Maven 3.9 checks of new plugin tables read what the
            // modules' resolution reads, which raeva.lock does not hold.
            (true, _) if config.lock.maven.mode() == rv_maven_types::MavenMode::Maven39 => {
                return Ok(None);
            }
            (true, held) => {
                let mut lock = found.clone();
                (self.attach_plugins(&mut lock, models, held, None, failed, None)).await?;
                (lock, false)
            }
            (false, Some(_)) => (previous.clone(), false),
        };
        // A file downloaded again drops the marker a checksum file now
        // verifies.
        lock.mark_missing_checksums(&self.client.admissions(), Some(found));
        if kept && lock == *found {
            if !recorded {
                record_checked(
                    config,
                    &self.client,
                    &self.platforms,
                    Checked::Read(found),
                    None,
                );
            }
            self.record_use(found).await?;
            return Ok(Some(self.finish(&selected, Vec::new(), Headline::Checked)));
        }
        let before = lock_bytes(&config.lock_path);
        self.write(&lock)?;
        record_checked(config, &self.client, &self.platforms, Checked::Kept, None);
        self.record_use(&lock).await?;
        // Plugin tables resolved again can come out as they were.
        if before.is_some() && lock_bytes(&config.lock_path) == before {
            return Ok(Some(self.finish(&selected, Vec::new(), Headline::UpToDate)));
        }
        let changes = lock_diff(found, &lock, &self.platforms, self.output.is_verbose());
        Ok(Some(self.finish(&selected, changes, Headline::Updated)))
    }

    /// `pins` holds the pins of `previous`, or of `unreadable`, which other
    /// bytes must not replace without `--update`. A lock whose tables were
    /// all resolved here, from `begun` on, is recorded as checked in full.
    async fn resolve_and_write(
        &self,
        models: &[ReactorModel],
        previous: Option<(&Lockfile, Again)>,
        held: Option<&Lockfile>,
        pins: Option<&Lockfile>,
        unreadable: Option<&regenerate::Unreadable>,
        begun: Option<FullCheck>,
    ) -> Result<SyncOutcome> {
        let config = self.config;
        let (store, client) = (self.store.clone(), self.client.clone());
        let (previous, again) = previous.unzip();
        let replayed = match (again, previous) {
            (Some(Again::Held(replayed)), _) => Some(*replayed),
            (Some(Again::Replay), Some(lock)) => {
                (self.output).step("Writing raeva.lock again from the versions it records...");
                let (store, client) = (store.clone(), client.clone());
                resolve::replay_of(config, store, client, lock, held, &self.platforms, models).await
            }
            (Some(Again::Announced), _) => None,
            _ => {
                self.output.step("Resolving dependencies...");
                None
            }
        };
        let resolved = match replayed {
            Some(replayed) => replayed,
            None => {
                resolve::resolve_written_lock(config, store, client, &self.platforms, models, None)
                    .await?
            }
        };
        if !self.args.update
            && let Some(pins) = pins
        {
            download::check_repinned(pins, &resolved.lock)?;
        }
        self.output.step("Downloading artifacts...");
        self.download_lock(&resolved.lock, models, Some(&resolved), None)
            .await?;
        let mut resolved = resolved;
        let fetched: std::collections::BTreeSet<_> =
            resolved.lock.pinned_files().into_keys().collect();
        let mut lock = std::mem::take(&mut resolved.lock);
        merge_previous(
            config,
            &mut lock,
            previous,
            held.or(previous),
            models,
            &resolved.reads,
            &resolved.trusted_repositories,
            self.kept_jdks.as_deref(),
        )?;
        self.download_merged(&lock, &fetched, models, &resolved)
            .await?;
        if self.kept_jdks.is_some() {
            self.download_kept(&lock).await?;
        }
        warn_system_scope_from_lock(&lock);
        let mut tables = plugins::Tables::Resolved;
        if plugins::wanted(config) {
            let carried = unreadable.and_then(|unreadable| unreadable.pins.as_ref());
            let failed = self.recorded().then(Vec::new);
            let reads = Some(&resolved.pom_reads);
            tables = (self.attach_plugins(&mut lock, models, held, carried, failed, reads)).await?;
        }
        // After the merge and the plugin tables, so a platform kept from the
        // previous lock and a plugin file take what this run learned of the
        // same file too.
        lock.mark_missing_checksums(&self.client.admissions(), pins);
        warn_system_plugin_dependencies(&config.project_root, &lock);
        let before = lock_bytes(&config.lock_path);
        self.write(&lock)?;
        let resolved_all = match tables {
            plugins::Tables::Resolved => true,
            // The check read `held`, which stands for the lock written only
            // where both are the bytes raeva.lock held before; compared in
            // memory, as raeva.lock may be written again meanwhile. That
            // check read the newest SNAPSHOT builds the policies allow, and
            // a frozen check reads the locked ones.
            plugins::Tables::CheckedHere => match held {
                Some(held)
                    if lock.to_toml().ok().is_some_and(|text| {
                        Some(text.as_bytes()) == before.as_deref()
                            && held.to_toml().ok() == Some(text)
                    }) =>
                {
                    let (store, client) =
                        (self.store.clone(), self.mode.restoring(self.client.clone()));
                    (plugins::checked(config, store, client, held, models, &self.platforms).await)
                        .is_empty()
                }
                _ => false,
            },
            plugins::Tables::Unchecked => false,
        };
        let full = begun.filter(|_| resolved_all);
        let full_check = record_checked(
            config,
            &self.client,
            &self.platforms,
            Checked::Wrote(&lock),
            full,
        )
        .filter(|_| self.stands_for_frozen_check(&lock, models));
        self.record_use(&lock).await?;
        let (client, project) = (self.client.clone(), project_key(config));
        let (checked, started) = (
            self.snapshot_checks(previous, &lock, models),
            self.mode.started(),
        );
        let others: Vec<_> = (self.platforms.iter())
            .map(ToString::to_string)
            .filter(|platform| !checked.contains(platform))
            .collect();
        let record = move || client.record_snapshot_check(&project, &checked, &others, started);
        let headline = match before {
            None => Headline::Wrote,
            Some(before) if lock_bytes(&config.lock_path).as_deref() == Some(&before[..]) => {
                Headline::UpToDate
            }
            Some(_) => Headline::Updated,
        };
        // A regenerated lock lists its changes against the one git has.
        let baseline = unreadable.and_then(|unreadable| unreadable.head.as_ref());
        let changes = match (&headline, held.or(previous).or(baseline)) {
            (Headline::Updated, Some(previous)) => {
                // A change of the JDKs alone also removes sections.
                let mut listed = self.platforms.clone();
                if self.kept_jdks.is_some() {
                    listed.extend(
                        previous
                            .platforms
                            .iter()
                            .map(|entry| entry.platform.clone()),
                    );
                }
                lock_diff(previous, &lock, &listed, self.output.is_verbose())
            }
            // A lock of an older schema reads only as its pins.
            (Headline::Updated, None) => (unreadable
                .and_then(|unreadable| unreadable.pins.as_ref()))
            .map_or_else(Vec::new, |pins| moved_choices(pins, &lock)),
            _ => Vec::new(),
        };

        let mut outcome = self.finish(&lock, changes, headline);
        outcome.snapshot_check = Some(Box::new(record));
        outcome.full_check = full_check;
        tracing::info!(
            artifacts = outcome.dep_count,
            elapsed_ms = self.start.elapsed().as_millis() as u64,
            "sync complete"
        );
        Ok(outcome)
    }

    /// Whether this run's resolution of `lock`, recorded as a full check,
    /// stands for the `--frozen` check `raeva sync --build` would end with:
    /// it resolved every platform the lock records, this machine's among
    /// them, and that check would refuse nothing its resolution passed over,
    /// a JDK `[lock] jdks` does not list or that does not tell its version,
    /// a recording `[plugins] record` names, a pin without a checksum. A
    /// repository on this file system makes every check a full one anyway.
    fn stands_for_frozen_check(&self, lock: &Lockfile, models: &[ReactorModel]) -> bool {
        let config = self.config;
        let host = Platform::current().map(|platform| platform.os_arch()).ok();
        (lock.platforms.iter()).all(|entry| self.platforms.contains(&entry.platform))
            && (self.platforms.iter()).any(|platform| Some(platform.os_arch()) == host)
            && unlisted_host_jdk(config).is_none()
            && crate::commands::lock_inputs::refuse_unnamed_jdk_reads(
                config,
                &recorded_ambient(lock),
            )
            .is_ok()
            && config.plugin_trace().is_none()
            && lock.missing_checksum_files().is_empty()
            && !reads_local_repository(config, models)
    }

    /// Give `lock` the plugin tables of its platforms.
    async fn attach_plugins(
        &self,
        lock: &mut Lockfile,
        models: &[ReactorModel],
        held: Option<&Lockfile>,
        carried: Option<&Lockfile>,
        failed: Option<Vec<Platform>>,
        pom_reads: Option<&resolve::ModulePomReads>,
    ) -> Result<plugins::Tables> {
        let (store, client) = (self.store.clone(), self.client.clone());
        let output = self.output;
        plugins::attach(
            self.config,
            store,
            client,
            lock,
            models,
            held,
            carried,
            failed,
            output,
            pom_reads,
        )
        .await
    }

    /// A `--frozen` check of `checked`, with its plugin tables `held`, that
    /// resolves nothing, for a lock this home checked in full as it reads,
    /// as `validated`, against the same inputs, with the same raeva, Maven
    /// release, options and routes ([`fully_checked`]).
    /// [`check_frozen_local`] passed, so the POMs and configuration are as
    /// the lock records; what a full check would still find is checked as a
    /// plain sync that keeps the lock checks it, and the files are restored
    /// as there. `--frozen` keeps the locked SNAPSHOT builds, so no SNAPSHOT
    /// check is due. `None`, with the reason logged, when the full check
    /// runs instead.
    async fn checked_before(
        &self,
        checked: &FrozenLocal,
        held: Option<&Lockfile>,
        validated: &Lockfile,
        begun: Option<&FullCheck>,
    ) -> Option<SyncOutcome> {
        let config = self.config;
        let (models, platforms) = (&checked.models, &checked.platforms);
        let miss = |why: &str| {
            tracing::info!("raeva.lock is checked in full: {why}");
            None
        };
        if self.checked_otherwise() {
            return miss("raeva.lock was changed since raeva checked it");
        }
        if !checked.models_match {
            return miss("the POMs changed since it was written");
        }
        if let Err(why) = fully_checked(config, &self.client, platforms, validated, begun) {
            return miss(why);
        }
        let Ok(selected) = checked.lock.select_platforms(platforms) else {
            return miss("it records other platforms");
        };
        let rows = (selected.platforms.iter()).flat_map(|entry| &entry.artifacts);
        if lock_needs_fresh_resolution(&selected, config, models)
            || !rows
                .clone()
                .all(rv_lock::LockArtifact::checksums_as_resolved)
        {
            return miss("a plain sync would resolve it again");
        }
        if !extension_jars_stored(config, &self.store, &selected, models)
            .await
            .is_ok_and(|stored| stored)
        {
            return miss("the store lacks a build extension's jars");
        }
        if reads_local_repository(config, models) {
            return miss("a repository is on this file system, where a listing can change");
        }
        if plugins::check_held(config, held, platforms).is_err()
            || !held.is_none_or(|held| {
                plugins::fresh(config, self.client.policy(), held, models, platforms)
                    .is_ok_and(|fresh| fresh)
            })
        {
            return miss("its plugin tables do not hold");
        }
        let plugin_reads: BTreeSet<AmbientInput> = (held.iter())
            .flat_map(|held| &held.platforms)
            .filter(|entry| platforms.contains(&entry.platform))
            .filter_map(|entry| entry.plugins.as_ref())
            .flat_map(|tables| tables.host_inputs.iter().cloned())
            .collect();
        if crate::commands::lock_inputs::reads_unnamed_jdk(config, &plugin_reads)
            || reads_hidden_env(config, &plugin_reads)
        {
            return miss("its plugins read a JDK or a variable this host does not tell");
        }
        if !matches!(
            self.download_lock(&selected, models, None, None).await,
            Ok(true)
        ) {
            return miss("its files could not be restored as it pins them");
        }
        if let Some(held) = held.filter(|_| plugins::wanted(config)) {
            let (store, client) = (self.store.clone(), self.client.clone());
            let fetched = plugins::fetch(config, store, client, held, models, platforms, &[]);
            if fetched.await.is_err() {
                return miss("its plugins' files could not be restored as it pins them");
            }
        }
        tracing::info!(
            "raeva.lock was checked here in full for these inputs; it is not resolved again"
        );
        // A file restored past a failing repository matched its pin, and
        // the earlier check stands: no check is made again for it.
        for mut warning in
            (self.output).discard_warnings(crate::output::WarningCode::RepositoryFallback)
        {
            warning.context["restored"] = true.into();
            self.output.warn(warning);
        }
        Some(self.finish(&selected, Vec::new(), Headline::Checked))
    }

    /// Whether this home last wrote or checked other bytes of raeva.lock
    /// for the same project and inputs.
    fn checked_otherwise(&self) -> bool {
        let Some(bytes) = lock_bytes(&self.config.lock_path) else {
            return false;
        };
        (self.client.checked_lock(&checked_key(self.config, &bytes)))
            .is_some_and(|(recorded, _)| recorded != lock_digest(&bytes))
    }

    /// Whether raeva.lock as it is now is one this home wrote, or checked,
    /// for every platform of this run.
    fn recorded(&self) -> bool {
        let Some(bytes) = lock_bytes(&self.config.lock_path) else {
            return false;
        };
        let sha256 = lock_digest(&bytes);
        (self.client.checked_lock(&checked_key(self.config, &bytes))).is_some_and(
            |(recorded, platforms)| {
                recorded == sha256
                    && (self.platforms.iter())
                        .all(|platform| platforms.lines().any(|line| line == platform.to_string()))
            },
        )
    }

    /// Write `lock`, after warning of each field that holds an allowlisted
    /// variable's value, plugin tables included.
    fn write(&self, lock: &Lockfile) -> Result<()> {
        lock.warn_on_env_values(self.config.host().env_values());
        let path = &self.config.lock_path;
        let prepared = lock.prepare()?;
        let write = || {
            prepared.write_atomic(path).map_err(|err| match err {
                rv_lock::LockError::Io { source, .. } => CliError::io_at(path)(source),
                other => other.into(),
            })
        };
        match self.put_back {
            Some(put_back) => put_back.write(prepared.as_bytes(), write),
            None => write(),
        }
    }

    /// Say that the locked artifacts are downloaded where the store lacks a
    /// file `lock` pins: a restore of what it holds fetches nothing.
    async fn announce_download(&self, lock: &Lockfile) {
        let lost = lock.lost_paths();
        let files = (lock.platforms.iter()).flat_map(rv_lock::LockPlatform::pinned_files);
        let restored = files.filter(|file| !lost.contains(&file.path()));
        for (_, sha256) in rv_lock::pinned_once(restored).into_keys() {
            if !self.store.exists_async(&sha256).await {
                self.output.step("Downloading the locked artifacts...");
                return;
            }
        }
    }

    /// Restore each platform with its own settings, declarations and policies.
    /// Without `resolved`, a platform whose rows name a repository only a
    /// remote POM declares is resolved first to establish that trust, and
    /// the result is false, with nothing restored, when a row or a file to
    /// restore still names a repository no declaration of its platform
    /// does: the lock must be resolved again.
    ///
    /// With `resolved`, `unselected` holds the recorded lock and the models
    /// of the platforms the run does not check, whose trust the restore
    /// takes too; see [`Self::trust_unselected`].
    async fn download_lock(
        &self,
        lock: &Lockfile,
        models: &[ReactorModel],
        resolved: Option<&ResolvedReactorLock>,
        unselected: Option<(&Lockfile, &[ReactorModel])>,
    ) -> Result<bool> {
        let mut contexts = Vec::new();
        for entry in &lock.platforms {
            let platform = &entry.platform;
            // One platform matches this sync's scope: keep the run's clients.
            // Another platform needs its own settings-scoped RepoClient.
            let mut context = if !self.widened
                && self.platforms.len() == 1
                && self.platforms[0] == *platform
            {
                LockDownloadContext::from_client(
                    self.config
                        .for_platforms([(platform.os(), platform.arch(), platform.jdk())]),
                    self.mode.restoring(self.client.clone()),
                    platform.clone(),
                )
            } else {
                LockDownloadContext::new(self.config, lock, platform, self.output, &self.mode)
                    .await?
            };
            if let Some(resolved) = resolved {
                // A platform's own client trusts what the run's resolution
                // admitted, as the run's client does.
                context.trusted = resolved.repositories_for(platform).to_vec();
                context.client.policy().grant_admitted(&context.trusted);
            } else {
                context.trust_model(std::slice::from_ref(model_for(models, platform)));
            }
            contexts.push(context);
        }
        if let (Some(_), Some(unselected)) = (resolved, unselected) {
            self.trust_unselected(&mut contexts, lock, unselected.1)
                .await?;
        }
        // Each context's lock, model, and whether its trust was resolved.
        let mut undiscovered = Vec::new();
        if resolved.is_none() {
            for context in &mut contexts {
                let selected = lock
                    .select_platforms(&context.platforms)
                    .expect("recorded platform");
                let model = std::slice::from_ref(model_for(models, &context.platforms[0]));
                let unconfigured =
                    lock_references_unconfigured_origin(&selected, self.config, model);
                let discovered = context
                    .restore_trust(self.store.clone(), &selected, model, unconfigured)
                    .await?;
                undiscovered.push((!discovered).then_some((selected.clone(), model)));
                if (unconfigured && !context.declares_rows(&selected))
                    || rv_repo::restore_needs_discovery(
                        self.store.as_ref(),
                        &selected,
                        &[context.as_restore()],
                    )
                    .await?
                {
                    return Ok(false);
                }
            }
        }
        let restored = {
            let restore: Vec<_> = contexts
                .iter()
                .map(LockDownloadContext::as_restore)
                .collect();
            ensure_artifacts(lock, self.store.as_ref(), &restore).await
        };
        // A file can have moved to a repository only a remote parent
        // declares, which Maven searches too: resolve the trust of each
        // platform still missing a file and retry. A resolution that fails
        // leaves the restore error to report.
        let Err(err) = restored else {
            return Ok(true);
        };
        let err = match unselected {
            Some((recorded, others)) if !others.is_empty() => {
                other_platform_origin(err, lock, recorded)
            }
            _ => err,
        };
        if self.mode.offline() {
            return Err(err);
        }
        let mut retry = false;
        for (context, pending) in contexts.iter_mut().zip(undiscovered) {
            let Some((selected, model)) = pending else {
                continue;
            };
            if !rv_repo::restore_complete(self.store.as_ref(), &selected, &context.as_restore())
                .await?
                && (context.restore_trust(self.store.clone(), &selected, model, true))
                    .await
                    .is_ok()
            {
                retry = true;
            }
        }
        if !retry {
            return Err(err);
        }
        let restore: Vec<_> = contexts
            .iter()
            .map(LockDownloadContext::as_restore)
            .collect();
        ensure_artifacts(lock, self.store.as_ref(), &restore).await?;
        Ok(true)
    }

    /// Let `contexts`, of a run that checks only some of the platforms
    /// `recorded` holds, also fetch the files `lock` pins from the
    /// repositories the POMs of the platforms it does not check declare,
    /// their `others` models: a row can take the POM another platform read
    /// from its repository. The pins decide the bytes, and nothing this run
    /// checks is resolved through these repositories: a context that takes
    /// one gets its own client. A file to restore whose repository only
    /// another platform's resolution trusts, as a remote parent's profile
    /// declares it, fails the restore; see [`other_platform_origin`].
    async fn trust_unselected(
        &self,
        contexts: &mut [LockDownloadContext],
        lock: &Lockfile,
        others: &[ReactorModel],
    ) -> Result<()> {
        if others.is_empty() {
            return Ok(());
        }
        let found = rv_repo::RepositoryPolicy::screen(
            self.config,
            others.iter().flat_map(ReactorModel::vouched_repositories),
            rv_repo::Declaration::LocalPom,
        )
        .admitted;
        for context in contexts.iter_mut() {
            let mut extra: Vec<Repository> = Vec::new();
            for repo in &found {
                if !context.trusted.contains(repo) && !extra.contains(repo) {
                    extra.push(repo.clone());
                }
            }
            if extra.is_empty() {
                continue;
            }
            let platform = &context.platforms[0];
            context.client =
                (LockDownloadContext::new(self.config, lock, platform, self.output, &self.mode))
                    .await?
                    .client;
            context.client.policy().grant_admitted(&context.trusted);
            context.client.policy().grant_admitted(&extra);
            context.trusted.extend(extra);
        }
        Ok(())
    }

    /// Download the files the merge of `lock` added to the platforms this
    /// run resolved, beside the `fetched` ones: a row can take the pin of
    /// the POM a platform it keeps read, which a later offline check needs.
    /// They come through the repositories the kept platforms' POMs declare
    /// too, as `--frozen` of the platforms fetches them.
    async fn download_merged(
        &self,
        lock: &Lockfile,
        fetched: &std::collections::BTreeSet<(
            rv_maven_types::ArtifactCoord,
            rv_maven_types::Sha256,
        )>,
        models: &[ReactorModel],
        resolved: &ResolvedReactorLock,
    ) -> Result<()> {
        let Ok(selected) = lock.select_platforms(&self.platforms) else {
            return Ok(());
        };
        if (selected.pinned_files().keys()).all(|key| fetched.contains(key)) {
            return Ok(());
        }
        let kept: Vec<Platform> = (lock.platforms.iter())
            .map(|entry| entry.platform.clone())
            .filter(|platform| !self.platforms.contains(platform))
            .collect();
        let others = if kept.is_empty() {
            Vec::new()
        } else {
            let config = self.config.for_platforms(
                (kept.iter()).map(|platform| (platform.os(), platform.arch(), platform.jdk())),
            );
            discover_reactor_models(&config, &kept)?
        };
        self.download_lock(&selected, models, Some(resolved), Some((lock, &others)))
            .await?;
        Ok(())
    }

    /// Restore the sections of `lock` a change of `[lock] jdks` alone kept
    /// without resolving them, as a sync that keeps a lock restores it: a
    /// plain sync leaves every section's files in the store, checked
    /// against their pins.
    async fn download_kept(&self, lock: &Lockfile) -> Result<()> {
        let kept: Vec<Platform> = (lock.platforms.iter())
            .map(|entry| entry.platform.clone())
            .filter(|platform| !self.platforms.contains(platform))
            .collect();
        if kept.is_empty() {
            return Ok(());
        }
        let config = (self.config).for_platforms(
            (kept.iter()).map(|platform| (platform.os(), platform.arch(), platform.jdk())),
        );
        let models = discover_reactor_models(&config, &kept)?;
        let selected = lock.select_platforms(&kept).expect("recorded platform");
        if !self.mode.offline() {
            self.announce_download(&selected).await;
        }
        if !self.download_lock(&selected, &models, None, None).await? {
            return Err(CliError::lockfile_mismatch_with(
                format!(
                    "the sections of raeva.lock for {} read files from a repository their POMs \
                     no longer declare, so they cannot be kept",
                    platform_list(&kept)
                ),
                format!("Run '{}'", crate::output::command_line("sync --update")),
            ));
        }
        Ok(())
    }

    /// When the SNAPSHOT builds of a platform were last checked.
    fn checked(&self) -> impl Fn(&Platform) -> Option<SnapshotCheck> {
        let project = project_key(self.config);
        move |platform| (self.client).snapshot_check(&project, &platform.to_string())
    }

    /// The platforms whose SNAPSHOT builds a resolution of this run checked:
    /// under `--update` every one, else those whose check was due in
    /// `previous` or in the `written` lock, or that `previous` lacks.
    /// Another one read the metadata cached by its last check, which stays
    /// its time.
    fn snapshot_checks(
        &self,
        previous: Option<&Lockfile>,
        written: &Lockfile,
        models: &[ReactorModel],
    ) -> Vec<String> {
        let checked = self.checked();
        let due = |lock: &Lockfile, platform: &Platform| match lock
            .select_platforms(std::slice::from_ref(platform))
        {
            Ok(selected) => {
                lock_requires_snapshot_refresh(&selected, self.config, models, &checked)
            }
            Err(_) => true,
        };
        (self.platforms.iter())
            .filter(|platform| {
                self.mode.intent() == Intent::Update
                    || previous.is_none_or(|lock| due(lock, platform))
                    || due(written, platform)
            })
            .map(ToString::to_string)
            .collect()
    }

    /// What every successful mode ends with.
    async fn record_use(&self, lock: &Lockfile) -> Result<()> {
        crate::commands::util::record_use(self.config, &self.store, lock, []).await
    }

    fn finish(&self, lock: &Lockfile, changes: Vec<String>, headline: Headline) -> SyncOutcome {
        SyncOutcome {
            dep_count: count_dependencies(
                (lock.platforms.iter()).filter(|entry| self.platforms.contains(&entry.platform)),
            ),
            platforms: self.platforms.clone(),
            changes,
            headline,
            trace: None,
            snapshot_check: None,
            full_check: None,
        }
    }
}

/// A lockfile that passed the checks of `--frozen` that need no store,
/// network or cache.
struct FrozenLocal {
    /// The lock without its plugin tables.
    lock: Lockfile,
    /// The lock as written, when it has plugin tables.
    held: Option<Lockfile>,
    models: Vec<ReactorModel>,
    platforms: Vec<Platform>,
    /// [`frozen_models_match`] of `lock` and `models`.
    models_match: bool,
    /// The models of the recorded platforms not checked.
    unselected: Vec<ReactorModel>,
    /// Whether raeva.lock holds the text raeva writes for it, which the
    /// run checks last.
    written: Option<std::thread::JoinHandle<bool>>,
}

/// The `[lock] jdks` entry that covers `host_jdk`: its feature release, as
/// `25` covers `25.0.1` and `1.8` covers `1.8.0_442`.
fn jdk_entry(host_jdk: &str) -> String {
    let host = host_jdk.trim();
    let mut parts = host.split(['.', '_', '-', '+']);
    let entry = match (parts.next(), parts.next()) {
        (Some("1"), Some(feature)) => format!("1.{feature}"),
        (Some(major), _) => major.to_string(),
        (None, _) => String::new(),
    };
    match rv_config::is_valid_jdk(&entry) && rv_config::jdk_matches_target(&entry, host) {
        true => entry,
        false => crate::output::inline_text(host).into_owned(),
    }
}

/// The checks `sync --frozen` makes before it reads a repository, for a
/// command that relies on one having passed.
pub(crate) fn check_frozen_inputs(config: &Config) -> Result<()> {
    let args = SyncArgs {
        frozen: true,
        update: false,
        platforms: Vec::new(),
        allow_missing_checksums: false,
        build: Vec::new(),
        record: false,
        no_build: false,
    };
    let pom_exists = config.project_root.join("pom.xml").is_file();
    check_frozen_local(config, &args, pom_exists, config.offline(), false).map(drop)
}

/// Discover the current models and check `config_hash` and the recorded
/// system files without resolving.
/// `warn` warns of the lock's system-scoped files.
fn check_frozen_local(
    config: &Config,
    args: &SyncArgs,
    pom_exists: bool,
    offline: bool,
    warn: bool,
) -> Result<FrozenLocal> {
    let mut lock = read_lockfile(config)?;
    let written = crate::commands::util::check_written(&lock, &config.lock_path);
    // `config_hash` does not cover the name of a property no target reads,
    // which a hand edit can add. A lock raeva derives for one platform, as a
    // trace exports, keeps the other platforms' names, so only the lock as
    // written is checked.
    if let Some(input) = lock.unread_property_name() {
        return Err(CliError::lockfile_mismatch(format!(
            "raeva.lock lists {} under [resolution] ambient_inputs, which no target's inputs \
             list as read; run '{}' to write it again",
            rv_maven_types::bounded(&input.to_string()),
            crate::output::command_line("sync")
        )));
    }
    let held = plugins::strip(&mut lock);
    if !pom_exists {
        return Err(CliError::ProjectFileMissing {
            path: config.project_root.join("pom.xml"),
        });
    }
    let recorded = recorded_platforms(&lock);
    let platforms = resolve_platforms(&args.platforms, &recorded, &config.lock.jdks)?;
    let missing = |os_arch: String| {
        let mut recorded: Vec<String> = (lock.platforms.iter())
            .map(|entry| entry.platform.os_arch())
            .collect();
        recorded.sort();
        recorded.dedup();
        CliError::PlatformMissing {
            platform: os_arch,
            recorded,
            frozen: true,
            offline,
        }
    };
    // A build on this machine needs its own section, as export-m2 does; a
    // gate that passed without one would pass a lock it cannot build from.
    // `--platforms` names the platforms to check instead.
    let host = Platform::current()?.os_arch();
    if args.platforms.is_empty() && !recorded.iter().any(|entry| entry.os_arch() == host) {
        return Err(missing(host));
    }
    let selected = lock.select_platforms(&platforms).map_err(|platform| {
        let os_arch = platform.os_arch();
        if lock
            .platforms
            .iter()
            .any(|entry| entry.platform.os_arch() == os_arch)
        {
            return crate::commands::lock_inputs::config_mismatch(config, &lock, &[]);
        }
        missing(os_arch)
    })?;
    if warn {
        warn_system_scope_from_lock(&selected);
        warn_system_plugin_dependencies(&config.project_root, held.as_ref().unwrap_or(&lock));
    }
    let config = &config.for_platforms(
        recorded
            .iter()
            .map(|platform| (platform.os(), platform.arch(), platform.jdk())),
    );
    config.settings_activation()?;
    let mut models = discover_reactor_models(config, &recorded)?;
    let models_match = frozen_models_match(&lock, &models);
    // A changed model resolves every recorded platform, as a plain --frozen
    // does: a platform not selected cannot be kept without resolving it.
    let mut unselected = Vec::new();
    if models_match {
        (models, unselected) =
            (models.into_iter()).partition(|model| platforms.contains(&model.platform));
    }
    check_origin_aliases(config, declared_repository_urls(config, &models))?;
    plugins::refuse_split_repository_id(config, &models)?;
    crate::commands::lock_inputs::refuse_unnamed_jdk_reads(config, &recorded_ambient(&lock))?;
    check_recorded_freshness(
        config,
        &lock,
        &models,
        models_match,
        true,
        "raeva.lock has no config_hash, so --frozen cannot check it against the configuration",
    )?;
    if let Some((reason, hint)) = unlisted_host_jdk(config) {
        return Err(CliError::lockfile_mismatch_with(reason, hint));
    }
    Ok(FrozenLocal {
        lock,
        held,
        models,
        platforms,
        models_match,
        unselected,
        written: Some(written),
    })
}

/// `err`, a restore of `lock`, a selection of `recorded`, that refused a
/// repository no configuration or declaration of its platforms names, as
/// [`CliError::OtherPlatformOrigin`] when a platform `lock` leaves out
/// records a file from it: only that platform's build declares it.
fn other_platform_origin(err: CliError, lock: &Lockfile, recorded: &Lockfile) -> CliError {
    let CliError::Download {
        failures,
        first: rv_repo::RepoError::UntrustedRepoUrl(repo),
        ..
    } = &err
    else {
        return err;
    };
    let platforms: Vec<String> = (recorded.platforms.iter())
        .filter(|entry| !(lock.platforms.iter()).any(|kept| kept.platform == entry.platform))
        .filter(|entry| {
            (entry.pinned_files()).any(|file| {
                (file.origins.iter()).any(|origin| rv_lock::redact_origin(origin) == *repo)
            })
        })
        .map(|entry| entry.platform.to_string())
        .collect();
    if platforms.is_empty() {
        return err;
    }
    let file = (failures.first())
        .and_then(|failure| failure.split_once(": "))
        .map_or_else(String::new, |(package, _)| package.to_string());
    CliError::OtherPlatformOrigin {
        file,
        repo: repo.clone(),
        platforms,
    }
}

/// Why `--frozen` refuses this JDK, and what to do, when raeva.toml sets
/// `[lock] jdks` and this JDK's version is unknown or matches none of them.
pub(crate) fn unlisted_host_jdk(config: &Config) -> Option<(String, String)> {
    if config.lock.jdks.is_empty() {
        return None;
    }
    let jdks = config.lock.jdks.join(", ");
    let Some(host_jdk) = config.host().named_java_version() else {
        return Some((
            format!(
                "raeva.lock covers the JDKs in [lock] jdks ({jdks}), and the version of this JDK \
                 is unknown: {}",
                unnamed_jdk(config)
            ),
            "Set JAVA_HOME to the JDK the build uses, or JAVA_VERSION to its version".to_string(),
        ));
    };
    (!(config.lock.jdks.iter()).any(|jdk| rv_config::jdk_matches_target(jdk, host_jdk))).then(
        || {
            (
                format!(
                    "raeva.lock covers the JDKs in [lock] jdks ({jdks}), not this JDK ({host_jdk})"
                ),
                format!(
                    "Run on a listed JDK, or add {} to [lock] jdks in raeva.toml and run '{}'",
                    jdk_entry(host_jdk),
                    crate::output::command_line("sync")
                ),
            )
        },
    )
}

/// Where raeva looked for the version of a JDK that names none.
fn unnamed_jdk(config: &Config) -> String {
    match config.host().value(&rv_maven_model::HostInput::JavaHome) {
        Some(home) => format!(
            "the JDK at {home} has no release file that names a version, and JAVA_VERSION is unset"
        ),
        None => "JAVA_HOME is unset, no java on PATH has a JDK release file beside it, and \
                 JAVA_VERSION is unset"
            .to_string(),
    }
}

/// Whether the store holds each build extension jar `lock` pins where a
/// resolution reads it. A restore of the same coordinates as a dependency,
/// of this project or another sharing the store, may have stored one from
/// a repository the extension does not resolve from, so a jar counts only
/// as a plugin repository's route served it: one the settings' profiles, the
/// module's POM (the super POM's included) or Maven's request declare, each
/// unless an earlier one has its id, as Maven orders them. Another module's
/// do not count, as Maven reads a module's extensions from its own. A
/// plugin repository only a remote parent declares is not among them, so
/// its jars resolve again.
async fn extension_jars_stored(
    config: &Config,
    store: &Store,
    lock: &Lockfile,
    models: &[ReactorModel],
) -> Result<bool> {
    // A lock module no model holds, as on a platform the run has no model
    // of, takes every module's.
    let every: Vec<Repository> = (models.iter())
        .flat_map(ReactorModel::declared_plugin_repositories)
        .collect();
    let origins = rv_lock::LockOrigins::for_root(&config.project_root);
    for entry in &lock.platforms {
        for module in entry
            .modules
            .iter()
            .filter(|module| !module.extensions.is_empty())
        {
            let own: Vec<Repository> = (models.iter())
                .filter(|model| model.platform == entry.platform)
                .flat_map(|model| model.declared_plugin_repositories_of(&module.path))
                .collect();
            let modules = if own.is_empty() { &every } else { &own };
            let declared = (config.profile_plugin_repositories().iter())
                .map(Repository::from)
                .chain(modules.iter().cloned())
                .chain(config.plugin_repositories().iter().map(Repository::from));
            let mut plugin_repositories: Vec<Repository> = Vec::new();
            for repo in declared {
                if repo.id.is_none()
                    || !(plugin_repositories.iter()).any(|known| known.id == repo.id)
                {
                    plugin_repositories.push(repo);
                }
            }
            let routes: Vec<_> = (plugin_repositories.iter())
                .map(|known| rv_repo::mirrored_route(config, known))
                .collect();
            let from_plugin_repository = |served: &[rv_store::ServedRoute]| {
                (served.iter()).any(|row| {
                    (routes.iter()).any(|route| rv_repo::same_route(&origins, row, route))
                })
            };
            let jars = (module.extensions.iter()).filter(|jar| {
                !rv_maven_types::resolves_through_snapshot_metadata(jar.gav.version())
            });
            for jar in jars {
                let (indexed, served) = store.indexed_and_served(&jar.coord(), &jar.sha256).await?;
                if !indexed || !from_plugin_repository(&served) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// `lock` with each artifact row's and support POM's repository taken from
/// `fresh`'s for the same platform and coordinate, where it has one, or the
/// support POMs' alone with `support_poms_only`. Pins, snapshot builds and
/// everything else stay `lock`'s.
fn with_origins_of(lock: &Lockfile, fresh: &Lockfile, support_poms_only: bool) -> Lockfile {
    let mut lock = lock.clone();
    for platform in &mut lock.platforms {
        let Some(found) = fresh
            .platforms
            .iter()
            .find(|entry| entry.platform == platform.platform)
        else {
            continue;
        };
        for artifact in (platform.artifacts.iter_mut()).filter(|_| !support_poms_only) {
            if let Some(row) = found
                .artifacts
                .iter()
                .find(|row| row.coordinate == artifact.coordinate)
            {
                artifact.repo_url.clone_from(&row.repo_url);
            }
        }
        for (coord, pin) in &mut platform.support_poms {
            if let Some(fresh_pin) = found.support_poms.get(coord) {
                pin.repo_url.clone_from(&fresh_pin.repo_url);
                pin.other_repo_urls.clone_from(&fresh_pin.other_repo_urls);
            }
        }
    }
    lock
}

/// `platforms` for a message, such as `linux-x86_64 and macos-aarch64`.
pub(crate) fn platform_list(platforms: &[Platform]) -> String {
    crate::commands::util::join_and(platforms.iter().map(ToString::to_string))
}

/// The bytes of the lock at `path`, up to one past raeva.lock's size limit,
/// so one over it reads as different from any lock this run writes.
fn lock_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    (std::fs::File::open(path).ok()?)
        .take(rv_lock::MAX_LOCKFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// What a sync that does not keep raeva.lock as written writes it from.
enum Again {
    /// A resolution offered every version the repositories list.
    Resolve,
    /// The same, which the check of an edited lock announced.
    Announced,
    /// A replay of the choices raeva.lock records ([`resolve::replay_of`]).
    Replay,
    /// The replay of an edited lock that its frozen check passes
    /// ([`resolve::held_through_edit`]).
    Held(Box<ResolvedReactorLock>),
}

/// What [`record_checked`] records raeva.lock as.
pub(crate) enum Checked<'a> {
    /// A lock a plain sync keeps as it reads, unchecked.
    Kept,
    /// A lock a check read as this.
    Read(&'a Lockfile),
    /// The lock a sync just wrote, or kept with CRLF line endings.
    Wrote(&'a Lockfile),
}

/// Record that raeva.lock passed a full check of `platforms`, which read
/// it as `checked`, or is what a sync just wrote for them, so a plain sync
/// keeps its plugin tables without checking them again. A file replaced
/// since the check is not recorded, and a check of other platforms of the
/// same bytes stands. A `full` check, one that resolved the lock again, or
/// the resolution that wrote it as `checked`, is recorded with its stamp
/// and the metadata cache's generation and second it ended in, which
/// [`fully_checked`] reads; the lock's digest then.
pub(crate) fn record_checked(
    config: &Config,
    client: &RepoClient,
    platforms: &[Platform],
    checked: Checked<'_>,
    full: Option<FullCheck>,
) -> Option<String> {
    let bytes = lock_bytes(&config.lock_path)?;
    let read = parse_lock(&bytes);
    let holds = match checked {
        Checked::Kept => true,
        Checked::Read(lock) => read.as_ref() == Some(lock),
        Checked::Wrote(lock) => holds_written(lock, &bytes),
    };
    if !holds {
        return None;
    }
    let hash = read.and_then(|lock| hash_of(config, &lock));
    let (project, sha256) = (key_for(config, hash.as_deref()), lock_digest(&bytes));
    // Recorded as of now, unless another process changed the metadata
    // cache while the check read it, the check went on from a repository
    // on an answer that a later check may not get ([`rv_repo::MoveOn`]), or
    // its models tested a file whose result raeva.lock does not record.
    let full = (full.filter(|full| {
        !matches!(checked, Checked::Kept)
            && full.lock.as_ref().is_none_or(|lock| *lock == sha256)
            && !crate::commands::lock_inputs::tests_unrecorded_files(config)
    }))
    .filter(|full| full.unrepeated == rv_repo::unrepeated_moves())
    .and_then(|full| {
        let stamp = check_stamp(client, &bytes, hash.as_deref()?, &full.inputs)?;
        let (generation, second) = client.cache_unchanged_by_others(&full.writes)?;
        Some(FullLine {
            stamp,
            second,
            generation,
        })
    });
    let fulls: Vec<String> = (full.iter())
        .flat_map(|full| platforms.iter().map(|platform| full.line(platform)))
        .collect();
    let mut covered: Vec<String> = platforms.iter().map(ToString::to_string).collect();
    if let Some((_, held)) = client
        .checked_lock(&project)
        .filter(|(at, _)| *at == sha256)
    {
        covered.extend(held.lines().map(str::to_string));
    }
    // This check replaces an earlier one of the same platforms and stamp.
    if let Some(full) = &full {
        let replaced = |line: &String| {
            (FullLine::parse(&full.stamp, line))
                .is_some_and(|(_, platform)| platforms.contains(&platform))
        };
        covered.retain(|line| !replaced(line));
    }
    // Each combination of options a build of the same lock runs with adds
    // its own; past the bound only this check's stay.
    let held = (covered.iter()).filter(|line| line.starts_with(FULL));
    if !fulls.is_empty() && held.count() + fulls.len() > MAX_FULL_CHECKS {
        covered.retain(|line| !line.starts_with(FULL));
    }
    let recorded = !fulls.is_empty();
    covered.extend(fulls);
    covered.sort();
    covered.dedup();
    let written = client.record_checked_lock(&project, &sha256, &covered.join("\n"));
    (recorded && written).then_some(sha256)
}

/// The prefix of a line of the checked record that [`record_checked`]
/// writes for a full check; a platform's own line never starts so.
const FULL: &str = "full ";

/// The most full checks of one raeva.lock a home keeps.
const MAX_FULL_CHECKS: usize = 64;

/// A full check of raeva.lock, or a sync's resolution of the raeva.lock
/// it writes, as it began: the lock's digest then, for a check of the lock
/// as it reads, the [`inputs_stamp`] of what it reads besides, the
/// metadata cache's write count and the moves from one repository to the
/// next that do not repeat so far, which [`record_checked`] compares with
/// the counts when it ended.
pub(crate) struct FullCheck {
    lock: Option<String>,
    inputs: String,
    writes: rv_store::metadata_cache::WriteCount,
    unrepeated: u64,
}

impl FullCheck {
    /// A full check of raeva.lock as it reads now, before the check reads
    /// the metadata cache. `None` when there is no record to keep of it.
    pub(crate) fn begin(config: &Config, client: &RepoClient) -> Option<Self> {
        let resolving = Self::resolving(config, client)?;
        let bytes = lock_bytes(&config.lock_path)?;
        Some(Self {
            lock: Some(lock_digest(&bytes)),
            ..resolving
        })
    }

    /// A resolution of the raeva.lock a sync then writes, before it reads
    /// the metadata cache.
    fn resolving(config: &Config, client: &RepoClient) -> Option<Self> {
        let writes = client.cache_writes()?;
        Some(Self {
            lock: None,
            inputs: inputs_stamp(config, client)?,
            writes,
            unrepeated: rv_repo::unrepeated_moves(),
        })
    }
}

/// A line of the checked record that [`record_checked`] writes for a full
/// check: its [`check_stamp`], and the second and the metadata cache's
/// generation the check ended in.
struct FullLine {
    stamp: String,
    second: i64,
    generation: rv_store::metadata_cache::CacheGeneration,
}

impl FullLine {
    /// The line, naming `platform` as raeva.lock does, `os-arch@jdk`: its
    /// display holds spaces, which end a field here.
    fn line(&self, platform: &Platform) -> String {
        let target = match platform.jdk() {
            Some(jdk) => format!("{}@{jdk}", platform.os_arch()),
            None => platform.os_arch(),
        };
        format!(
            "{FULL}{} {} {} {target}",
            self.stamp, self.second, self.generation
        )
    }

    /// The line of a full check of `platform` with the stamp `stamp` that
    /// `line` is, and the platform.
    fn parse(stamp: &str, line: &str) -> Option<(Self, Platform)> {
        let rest = line
            .strip_prefix(FULL)?
            .strip_prefix(stamp)?
            .strip_prefix(' ')?;
        let mut fields = rest.split(' ');
        let (second, generation, platform) = (fields.next()?, fields.next()?, fields.next()?);
        let full = Self {
            stamp: stamp.to_string(),
            second: second.parse().ok()?,
            generation: generation.parse().ok()?,
        };
        let platform = match platform.split_once('@') {
            Some((name, jdk)) if rv_config::is_valid_jdk(jdk) => {
                name.parse::<Platform>().ok()?.with_jdk(jdk)
            }
            Some(_) => return None,
            None => platform.parse().ok()?,
        };
        fields.next().is_none().then_some((full, platform))
    }
}

/// What a full check of the raeva.lock of `lock`'s bytes read: the lock,
/// the inputs [`checked_key`] covers and, as `inputs` stamps them, the rest.
/// It is a digest under the key beside the metadata cache, which CI caches
/// carry, so the record holds no secret. `None` when there is no key or the
/// inputs give no hash: no full check is kept.
fn check_stamp(client: &RepoClient, lock: &[u8], hash: &str, inputs: &str) -> Option<String> {
    let mut digest = client.keyed_digest()?;
    for field in [lock_digest(lock).as_str(), hash, inputs] {
        digest.update(&(field.len() as u64).to_le_bytes());
        digest.update(field.as_bytes());
    }
    Some(digest.finalize_hex())
}

/// What a full check of raeva.lock reads besides the lock and the inputs
/// [`checked_key`] covers: this raeva build, whether it ran offline, the
/// Maven release and its jars, the `-D`, `-P` and `-s` options, the
/// settings, configuration and `.mvn` option files, the mirrors,
/// credentials and proxies its requests take, and the JDK, as a digest
/// under the key beside the metadata cache. `None` when there is no key or
/// a file cannot be read.
fn inputs_stamp(config: &Config, client: &RepoClient) -> Option<String> {
    use secrecy::ExposeSecret as _;
    let mut digest = client.keyed_digest()?;
    let mut field = |bytes: &[u8]| {
        digest.update(&(bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    };
    let optional = |value: Option<&str>| match value {
        Some(value) => format!("+{value}"),
        None => "-".to_string(),
    };
    field(this_build()?.as_bytes());
    field(&[u8::from(client.is_offline())]);
    let release = &config.lock.maven.release;
    field(release.version().as_bytes());
    let read = release.fingerprint();
    field(optional(read.map(|read| read.maven_core_sha256.as_str())).as_bytes());
    field(optional(read.map(|read| read.maven_model_builder_sha256.as_str())).as_bytes());
    let line = config.command_line();
    for (option, values) in [
        ("-D", &line.defines),
        ("-P", &line.profiles),
        ("-s", &line.settings),
    ] {
        for value in values {
            field(option.as_bytes());
            field(value.as_bytes());
        }
    }
    let mvn = config.mvn_dir();
    let files = [
        config.settings_path.clone(),
        Some(config.user_config_path.clone()),
        Some(config.project_config_path.clone()),
        Some(mvn.join("maven.config")),
        Some(mvn.join("jvm.config")),
    ];
    for path in files.iter().flatten() {
        field(path.to_string_lossy().as_bytes());
        match rv_config::read_optional_project_input(path) {
            Ok(Some(bytes)) => field(&bytes),
            Ok(None) => field(b"-"),
            Err(_) => return None,
        }
    }
    for mirror in config.mirrors() {
        field(b"mirror");
        field(optional(mirror.id.as_deref()).as_bytes());
        field(mirror.url.as_bytes());
        field(mirror.mirror_of.join(",").as_bytes());
        field(optional(mirror.mirror_of_layouts.as_deref()).as_bytes());
        field(&[u8::from(mirror.blocked)]);
        field(optional(mirror.declared_url.as_deref()).as_bytes());
    }
    for auth in config.auth() {
        field(b"auth");
        field(optional(auth.id.as_deref()).as_bytes());
        field(optional(auth.username.as_deref()).as_bytes());
        let password = auth.password.as_ref().map(|secret| secret.expose_secret());
        field(optional(password).as_bytes());
        let token = auth.token.as_ref().map(|secret| secret.expose_secret());
        field(optional(token).as_bytes());
        field(&[u8::from(auth.password_dropped)]);
    }
    for proxy in config.proxies() {
        field(format!("{proxy:?}").as_bytes());
        let password = proxy.password.as_ref().map(|secret| secret.expose_secret());
        field(optional(password).as_bytes());
        let token = proxy.token.as_ref().map(|secret| secret.expose_secret());
        field(optional(token).as_bytes());
        let named = (proxy.token_env.as_deref()).and_then(|name| std::env::var(name).ok());
        field(optional(named.as_deref()).as_bytes());
    }
    // And the options the resolver reads from the JVM's command line.
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "NO_PROXY",
        "no_proxy",
        "MAVEN_OPTS",
        "MAVEN_DEBUG_OPTS",
        "MAVEN_ARGS",
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "_JAVA_OPTIONS",
        // The zone a `daily` row falls due in.
        "TZ",
    ] {
        let value = std::env::var(name).ok();
        field(optional(value.as_deref()).as_bytes());
    }
    let host = config.host();
    // The JVM properties those options give, argument files read.
    let environment = host.host_environment();
    let properties: BTreeSet<_> = environment.system_properties().iter().collect();
    for (name, value) in properties {
        field(name.as_bytes());
        field(value.as_bytes());
    }
    field(optional(host.java_home()).as_bytes());
    field(optional(host.named_java_version()).as_bytes());
    Some(digest.finalize_hex())
}

/// This build of raeva: its version and, since builds of one version
/// differ, the binary's own stamp. `None` when the binary cannot be read.
fn this_build() -> Option<&'static str> {
    static BUILD: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BUILD
        .get_or_init(|| {
            let file = std::fs::File::open(std::env::current_exe().ok()?).ok()?;
            let stamp = rv_store::file_stamp(&file, &file.metadata().ok()?)?;
            Some(format!("{} {stamp}", env!("CARGO_PKG_VERSION")))
        })
        .as_deref()
}

/// Whether a repository the configuration or the project's POMs name is a
/// directory, whose version listings a check reads as they are now.
fn reads_local_repository(config: &Config, models: &[ReactorModel]) -> bool {
    let local = |url: &str| {
        let url: String = (url.chars())
            .filter(|c| !c.is_whitespace() && !c.is_control())
            .collect();
        let url = url.as_str();
        url.get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("file:"))
            || rv_lock::is_project_relative_origin(url)
    };
    let configured = (config.repositories().iter())
        .chain(config.settings_repositories())
        .chain(config.plugin_repositories())
        .chain(config.profile_plugin_repositories())
        .map(|repo| repo.url.as_str())
        .chain(config.mirrors().iter().map(|mirror| mirror.url.as_str()));
    let declared = (models.iter()).flat_map(|model| {
        (model.declared_repositories()).chain(model.declared_plugin_repositories())
    });
    configured.clone().any(local) || declared.into_iter().any(|repo| local(&repo.url))
}

/// Whether this home checked raeva.lock in full as it reads, as
/// `checked`, for each of `platforms`, with the inputs, raeva, Maven
/// release, options and routes `now` holds the stamp of, and no metadata
/// cache row changed since; why not, otherwise.
fn fully_checked(
    config: &Config,
    client: &RepoClient,
    platforms: &[Platform],
    checked: &Lockfile,
    now: Option<&FullCheck>,
) -> std::result::Result<(), &'static str> {
    const UNCHECKED: &str = "this home has no full check of it as it reads for these inputs, \
                             this raeva, this Maven release, these options and these \
                             repositories";
    let bytes = lock_bytes(&config.lock_path).ok_or(UNCHECKED)?;
    let lock = lock_digest(&bytes);
    let now = (now.filter(|now| now.lock.as_ref() == Some(&lock))).ok_or(UNCHECKED)?;
    let read = parse_lock(&bytes)
        .filter(|read| read == checked)
        .ok_or(UNCHECKED)?;
    let hash = hash_of(config, &read);
    let stamp = check_stamp(
        client,
        &bytes,
        hash.as_deref().ok_or(UNCHECKED)?,
        &now.inputs,
    )
    .ok_or(UNCHECKED)?;
    let (_, covered) = (client.checked_lock(&key_for(config, hash.as_deref())))
        .filter(|(recorded, _)| *recorded == lock)
        .ok_or(UNCHECKED)?;
    for platform in platforms {
        let full = (covered.lines())
            .filter_map(|line| FullLine::parse(&stamp, line))
            .find_map(|(full, checked)| (checked == *platform).then_some(full))
            .ok_or(UNCHECKED)?;
        // A cached file written or fallen due since, a listing the
        // resolution reads among them, can change what the check says.
        if client.cache_changed_since(full.second, &full.generation) {
            return Err("the metadata cache changed since its last full check");
        }
    }
    Ok(())
}

/// Whether the home of `client` wrote or checked raeva.lock as it reads,
/// for each of `platforms`.
pub(crate) fn checked_here(config: &Config, client: &RepoClient, platforms: &[Platform]) -> bool {
    let Some(bytes) = lock_bytes(&config.lock_path) else {
        return false;
    };
    (client.checked_lock(&checked_key(config, &bytes))).is_some_and(|(recorded, covered)| {
        recorded == lock_digest(&bytes)
            && (platforms.iter())
                .all(|platform| covered.lines().any(|line| line == platform.to_string()))
    })
}

/// Carry the record of `before`, the raeva.lock a trace started from, to
/// `written`, the lock the trace wrote from it, while the file reads as it.
async fn record_traced(config: &Config, before: Option<&[u8]>, written: &Lockfile) {
    let (Some(before), Some(after)) = (before, lock_bytes(&config.lock_path)) else {
        return;
    };
    if !reads_as(&after, written) {
        return;
    }
    let Ok(client) = RepoClient::new(config).await else {
        return;
    };
    if let Some((_, platforms)) = (client.checked_lock(&checked_key(config, before)))
        .filter(|(at, _)| *at == lock_digest(before))
    {
        // The trace is not a full check of the lock it wrote.
        let platforms: Vec<&str> = (platforms.lines())
            .filter(|line| !line.starts_with(FULL))
            .collect();
        let project = checked_key(config, &after);
        client.record_checked_lock(&project, &lock_digest(&after), &platforms.join("\n"));
    }
}

/// Whether `bytes` are the text of `lock`, as a sync writes it or keeps it
/// with CRLF line endings.
fn holds_written(lock: &Lockfile, bytes: &[u8]) -> bool {
    lock.to_toml().is_ok_and(|text| {
        (text.as_bytes() == bytes)
            || std::str::from_utf8(bytes).is_ok_and(|kept| kept.replace("\r\n", "\n") == text)
    })
}

fn reads_as(bytes: &[u8], lock: &Lockfile) -> bool {
    parse_lock(bytes).as_ref() == Some(lock)
}

fn parse_lock(bytes: &[u8]) -> Option<Lockfile> {
    (std::str::from_utf8(bytes).ok()).and_then(|text| Lockfile::from_toml(text).ok())
}

fn lock_digest(bytes: &[u8]) -> String {
    rv_maven_types::Sha256::from_bytes(bytes).to_string()
}

/// The project a checked raeva.lock is recorded for: its canonical root,
/// and the lock hash of `lock`'s inputs with the host's directories as they
/// are, which the lock's own hash reads as markers.
fn checked_key(config: &Config, lock: &[u8]) -> String {
    key_for(config, checked_hash(config, lock).as_deref())
}

/// [`checked_key`] for the lock whose [`checked_hash`] is `hash`. It names
/// [`this_build`] too: another build may resolve the same lock otherwise,
/// so its record vouches for nothing here.
fn key_for(config: &Config, hash: Option<&str>) -> String {
    format!(
        "{}\n{}\n{}",
        project_key(config),
        hash.unwrap_or_default(),
        this_build().unwrap_or_default()
    )
}

/// The lock hash of `lock`'s inputs with the host's directories as they
/// are, which [`checked_key`] holds.
fn checked_hash(config: &Config, lock: &[u8]) -> Option<String> {
    hash_of(config, &parse_lock(lock)?)
}

/// [`checked_hash`] of the lock as read: of its inputs, and of this host's
/// values of what its plugin tables read from the host, as a profile's
/// `<file>` condition, which a plain sync reads to keep them.
fn hash_of(config: &Config, lock: &Lockfile) -> Option<String> {
    let hash = resolution_config_hash(&config.with_host_paths(), &recorded_ambient(lock)).ok()?;
    Some(match plugins::tables_host_values(config, lock) {
        Some(tables) => format!("{hash} {tables}"),
        None => hash,
    })
}

/// The project a SNAPSHOT check is recorded for: its canonical root.
fn project_key(config: &Config) -> String {
    let root = &config.project_root;
    (dunce::canonicalize(root).unwrap_or_else(|_| root.clone()))
        .to_string_lossy()
        .into_owned()
}

fn recorded_platforms(lock: &Lockfile) -> Vec<Platform> {
    (lock.platforms.iter())
        .map(|entry| entry.platform.clone())
        .collect()
}

fn model_for<'a>(models: &'a [ReactorModel], platform: &Platform) -> &'a ReactorModel {
    models
        .iter()
        .find(|model| model.platform == *platform)
        .expect("model discovered for every requested platform")
}

/// The platforms this run resolves: the ones `--platforms` names, else every
/// platform raeva.lock records, else, with no lock yet, the current platform.
/// A lock is never extended to the current platform unasked, so a machine on
/// another OS checks and rewrites the lock it was given.
fn resolve_platforms(
    requested: &[Platform],
    recorded: &[Platform],
    jdks: &[String],
) -> Result<Vec<Platform>> {
    let requested = if !requested.is_empty() {
        requested.to_vec()
    } else if !recorded.is_empty() {
        recorded.to_vec()
    } else {
        vec![Platform::current()?]
    };
    let mut base_platforms = Vec::new();
    for platform in requested {
        let base = platform.without_jdk();
        if !base_platforms.contains(&base) {
            base_platforms.push(base);
        }
    }
    if jdks.is_empty() {
        return Ok(base_platforms);
    }
    let mut platforms = Vec::with_capacity(base_platforms.len() * jdks.len());
    for base in base_platforms {
        for jdk in jdks {
            platforms.push(base.clone().with_jdk(jdk.clone()));
        }
    }
    Ok(platforms)
}
