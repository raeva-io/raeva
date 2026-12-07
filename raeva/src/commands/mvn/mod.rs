//! `raeva mvn`: check raeva.lock as `raeva sync --frozen` does, then run the
//! project's Maven offline on a local repository of the files it pins.

pub(crate) mod distribution;
mod offline;

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::Args;
use tokio::io::{AsyncRead, AsyncReadExt};

use rv_config::Config;

use crate::commands::sync::{self, SyncArgs};
use crate::error::{CliError, ExitStatus, Result};
use crate::output::{CommandOutput, Human, Report};
use crate::session::Session;

use self::distribution::SelectedDistribution;

#[derive(Debug, Args)]
#[command(
    override_usage = "raeva [OPTIONS] mvn [MAVEN_ARGS]...",
    after_long_help = concat!(
        "Every argument after mvn is Maven's, as mvn reads it. Its -D, -P and -s options are \
         read by raeva too: it checks raeva.lock with them, and Maven builds with them. They make \
         raeva.lock out of date (exit 7) only where they change what raeva resolves, the \
         dependency graphs, plugin tables or repositories, and a recorded build is not keyed by them \
         at all; what a plugin then misses fails the offline build, which names the --record \
         command to run. -f, -gs, -itr and -llr, and -D options that set the local \
         repository, are refused. raeva's own options, such as -q, --json and -C, go before mvn. raeva exits \
         with Maven's exit status once Maven started, and with its own before.\n\n",
        "Examples:\n  raeva mvn test\n  raeva mvn -Pci verify -DskipITs\n  \
         raeva -q mvn -B -ntp -DskipTests package"
    )
)]
pub(crate) struct MvnArgs {
    #[arg(
        value_name = "MAVEN_ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        help = "The phases, goals and options to run Maven with"
    )]
    pub args: Vec<String>,
}

/// Set while Maven runs in the foreground: Ctrl-C reaches it as well, and
/// raeva waits for it to exit rather than leaving it a local repository
/// raeva removes.
static FOREGROUND: AtomicBool = AtomicBool::new(false);

/// Whether a Maven `raeva mvn` started is still running.
pub(crate) fn maven_in_foreground() -> bool {
    FOREGROUND.load(Ordering::SeqCst)
}

struct Foreground;

impl Foreground {
    fn start() -> Self {
        FOREGROUND.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for Foreground {
    fn drop(&mut self) {
        FOREGROUND.store(false, Ordering::SeqCst);
    }
}

/// The `-D`, `-P` and `-s` options of `raeva mvn`: those among the Maven
/// arguments `tail`, which raeva resolves and checks with and Maven builds
/// with. Given to raeva itself, before `mvn`, they are refused, so that
/// each is written once, where Maven reads it.
pub(crate) fn maven_options(
    matches: &clap::ArgMatches,
    tail: &[std::ffi::OsString],
) -> Result<rv_config::maven_config::CommandLine> {
    let raeva = crate::dispatch::maven_options(matches)?;
    if !(raeva.defines.is_empty() && raeva.profiles.is_empty() && raeva.settings.is_empty()) {
        return Err(CliError::Usage(
            "raeva mvn reads -D, -P and -s among the Maven arguments, where Maven reads them; \
             write them after 'mvn', as in 'raeva mvn -DskipTests package'"
                .to_string(),
        ));
    }
    let mut line = build_arguments(&maven_words(tail, cfg!(windows))?)?.line;
    // Maven runs in the project directory, where it reads a relative `-s`
    // of MAVEN_ARGS or .mvn/maven.config from; one given here is refused
    // where raeva runs elsewhere.
    line.maven_dir = matches
        .get_one::<std::path::PathBuf>("project_root")
        .cloned();
    Ok(line)
}

/// The Maven arguments `tail` as text. On Windows, where the launcher is a
/// batch file, one with a line break is refused: `cmd.exe` would end the
/// command there, and Rust's quoting for it passes every other character on.
fn maven_words(tail: &[std::ffi::OsString], windows: bool) -> Result<Vec<String>> {
    (tail.iter())
        .enumerate()
        .map(|(index, arg)| {
            let word = arg.to_str().ok_or_else(|| {
                CliError::Usage(format!("Maven argument {} is not UTF-8", index + 1))
            })?;
            if windows && word.contains(['\r', '\n']) {
                return Err(CliError::Usage(format!(
                    "Maven argument {} holds a line break, which cmd.exe, through which \
                     mvnw.cmd and mvn.cmd run, cannot pass on",
                    index + 1
                )));
            }
            Ok(word.to_string())
        })
        .collect()
}

fn build_arguments(args: &[String]) -> Result<rv_config::maven_config::BuildArguments> {
    rv_config::maven_config::build_arguments(args).map_err(|why| {
        CliError::Usage(format!(
            "raeva mvn cannot run Maven with these arguments: {why}"
        ))
    })
}

/// The `raeva sync --build` command that locks the build of `read`, the
/// Maven arguments: [`sync_command`] with their phases and goals.
fn build_command(read: &rv_config::maven_config::BuildArguments) -> String {
    let mut words = vec![sync_command(read)];
    words.push("--build".to_string());
    let mut known: Vec<&str> = Vec::new();
    for target in &read.targets {
        if (sync::PHASES.contains(&target.as_str()) || sync::is_goal(target))
            && !known.contains(&target.as_str())
        {
            known.push(target);
        }
    }
    match known.is_empty() {
        true => words.push("<phase>".to_string()),
        false => {
            words.extend((known.iter()).map(|target| crate::commands::util::shell_word(target)))
        }
    }
    words.join(" ")
}

/// `raeva sync` with the `-P`, `-D` and `-s` options of `read`, the Maven
/// arguments, which the lock is for, a `-D` value shown as `VALUE`, as it
/// may be a secret.
fn sync_command(read: &rv_config::maven_config::BuildArguments) -> String {
    let mut words = vec!["sync".to_string()];
    words.extend(shown_options(&read.line));
    crate::output::command_line(&words.join(" "))
}

/// The `-P`, `-D` and `-s` options of `line` as a command to paste shows
/// them, a `-D` value as `VALUE`, as it may be a secret. Not an empty
/// `-P`, which would take the next word, nor a local repository, which
/// raeva mvn sets itself and refuses.
pub(crate) fn shown_options(line: &rv_config::maven_config::CommandLine) -> Vec<String> {
    let mut words = Vec::new();
    for ids in line.profiles.iter().filter(|ids| !ids.is_empty()) {
        words.push(crate::commands::util::shell_word(&format!("-P{ids}")));
    }
    for define in &line.defines {
        let (name, _) = rv_config::maven_config::define_property(define);
        if name == "maven.repo.local"
            || ["maven.repo.local.tail", "maven.repo.local.head"]
                .iter()
                .any(|chained| name.starts_with(chained))
        {
            continue;
        }
        // As `define_property` reads it: `=flag` is a name, set to true.
        let word = match define.find('=') {
            Some(equals) if equals > 0 => format!("-D{}=VALUE", &define[..equals]),
            _ => format!("-D{define}"),
        };
        words.push(crate::commands::util::shell_word(&word));
    }
    for settings in &line.settings {
        words.push(format!(
            "-s {}",
            crate::commands::util::shell_word(settings)
        ));
    }
    words
}

/// The sync that brings a stale raeva.lock up to date for the build that
/// runs, and whether it writes raeva.toml.
struct Resync {
    command: String,
    edits_config: bool,
}

impl Resync {
    /// `raeva sync` with the options of `read` where raeva.lock locks the
    /// plugins for the Maven release `launched`, which raeva.toml names,
    /// and raeva.toml lists every goal `read` runs: such a sync updates the
    /// plugin tables too. Otherwise the `raeva sync --build` command.
    fn of(config: &Config, read: &rv_config::maven_config::BuildArguments, launched: &str) -> Self {
        let selection = &config.lock.maven;
        let goals_listed = (config.plugins.as_ref()).is_some_and(|plugins| {
            (read.targets.iter())
                .filter(|target| sync::is_goal(target))
                .all(|goal| plugins.goals.contains(goal))
        });
        let plain = selection.exact
            && selection.release.version() == launched
            && goals_listed
            && lock_has_plugin_tables(&config.lock_path);
        match plain {
            true => Self {
                command: sync_command(read),
                edits_config: false,
            },
            false => Self::build(read),
        }
    }

    fn build(read: &rv_config::maven_config::BuildArguments) -> Self {
        Self {
            command: build_command(read),
            edits_config: true,
        }
    }

    /// The hint to run it, `place` saying where.
    fn hint(&self, place: &str) -> String {
        let files = match self.edits_config {
            true => "raeva.toml and raeva.lock",
            false => "raeva.lock",
        };
        format!("Run '{}'{place} and commit {files}", self.command)
    }
}

pub(crate) async fn run(args: &MvnArgs, session: &Session) -> Result<Report> {
    let read = build_arguments(&args.args)?;
    let rerun = build_command(&read);
    // raeva reads a relative -s from here, Maven from the project directory.
    let here = std::env::current_dir().and_then(std::fs::canonicalize).ok();
    if let Some(settings) = (read.line.settings.iter()).find(|path| Path::new(path).is_relative())
        && here != std::fs::canonicalize(session.project_root()).ok()
    {
        return Err(CliError::Usage(format!(
            "raeva mvn cannot run Maven with -s {}: it is a relative path, which raeva reads \
             from this directory and Maven from the project directory; give -s an absolute \
             path, or run raeva mvn in the project directory",
            crate::commands::util::shell_word(settings)
        )));
    }
    let config = session.config_async().await?;
    // Maven 3.9.12 and 3.10.0 expand `${...}` in -Dmaven.repo.local, also
    // written `$${...}` or `\${...}`.
    if config.paths.cache_dir.to_string_lossy().contains("${") {
        return Err(CliError::Launcher(format!(
            "raeva mvn cannot give Maven a local repository under {}: Maven reads the '${{' in \
             that path as the start of a property, with no way to write it as it is; set \
             RAEVA_HOME to a directory without '${{'",
            config.paths.cache_dir.display()
        )));
    }
    if (config.lock_path.metadata()).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
        return Err(CliError::WithHint {
            cause: Box::new(CliError::LockfileMissing {
                path: config.lock_path.clone(),
                // A plain sync would lock no plugins.
                sync_creates: false,
                reactor: None,
            }),
            hint: format!(
                "Run '{rerun}' to lock the dependencies and the plugins of the build, and commit \
                 raeva.toml and raeva.lock"
            ),
        });
    }
    if config.plugins.is_none() {
        return Err(CliError::lockfile_mismatch_with(
            "raeva.lock locks the dependencies but not the build's plugins ([plugins] lock is \
             not set in raeva.toml), so Maven cannot build offline from it",
            format!(
                "Run '{rerun}' to lock the plugins of the build, and commit raeva.toml and \
                 raeva.lock"
            ),
        ));
    }
    let quiet = session.with_output(session.output().quieted());
    let recorded = (crate::commands::util::read_lockfile_at(&config.lock_path).ok())
        .and_then(|lock| lock.maven_release);
    // A lock that is missing, invalid or records no Maven release gets the
    // check's own diagnostic before any launcher runs.
    if recorded.is_none() {
        check_lock(&quiet, None, &config.lock_path, || Resync::build(&read)).await?;
        // That check refuses a lock without the record, unless another
        // sync wrote one meanwhile, which no launcher was checked against.
        return Err(CliError::lockfile_mismatch_with(
            "raeva.lock changed while raeva mvn checked it",
            "Run the command again",
        ));
    }
    let launcher = distribution::project_launcher(&config)?;
    let selected = distribution::selected_distribution(&config, launcher).await?;
    let mut home = None;
    if let Some(recorded) = &recorded {
        let selection = &config.lock.maven;
        distribution::check_launcher_maven(&selected, recorded, selection, &rerun)?;
        // The check reads that Maven's own jars where raeva.toml or the
        // wrapper selects its release, or only its line; otherwise the
        // check refuses the lock as out of date, as sync --frozen does.
        let admits = match selection.exact {
            true => selection.release.version() == recorded.version,
            false => {
                rv_maven_types::MavenMode::of_release(&recorded.version) == Some(selection.mode())
            }
        };
        home = admits.then_some(selected.home.as_path());
        let resync = || Resync::of(&config, &read, &selected.version);
        check_lock(&quiet, home, &config.lock_path, resync).await?;
    }
    // The export checks the lock again, for the same Maven.
    let mut config = config;
    if let Some(home) = home {
        config.select_launcher_maven(rv_resolver::read_maven_home(home)?, home)?;
    }

    let cache = &config.paths.cache_dir;
    std::fs::create_dir_all(cache).map_err(CliError::io_at(cache))?;
    let work = rv_fs::RunDir::create(cache, "mvn-").map_err(CliError::io_at(cache))?;
    let m2 = work.path().join("repository");
    let export = crate::commands::export_m2::ExportM2Args {
        dry_run: false,
        overwrite: false,
        // Maven and its plugins write into their local repository, which a
        // link would write into the store.
        link: rv_export::LinkStrategy::Copy,
        m2_path: Some(m2.clone()),
        with_sources: false,
        with_javadocs: false,
        plan_json: false,
        // A new directory of this build's alone, which goes with it.
        private: true,
    };
    crate::commands::export_m2::run_with(&export, &quiet, config.clone(), false).await?;
    // The export lists a version of each range that loses mediation, so
    // Maven resolves it; the mechanism is export-m2's to explain, and only
    // what Maven then prints of it is this command's.
    let losing: Vec<String> = (session.output())
        .discard_warnings(crate::output::WarningCode::ExportLosingRangeVersions)
        .iter()
        .filter_map(|warning| warning.context["coordinates"].as_str().map(str::to_string))
        .flat_map(|list| list.split(", ").map(str::to_string).collect::<Vec<_>>())
        .collect();
    let ran = launch(session, &config, &selected, &work, &m2, &args.args).await;
    let excludes = work.excludes();
    if let Err(error) = work.close() {
        session.output().warn(crate::output::Warning::new(
            crate::output::WarningCode::MvnRepositoryLeft,
            format!(
                "could not remove the local repository of this run under {}: {error}",
                cache.display()
            ),
        ));
    }
    sweep_runs(cache, None, excludes);
    let (code, said) = ran?;
    let unused = (said.missing_poms.iter())
        .filter(|artifact| losing.contains(artifact))
        .count();
    if unused > 0 {
        session.output().note(&format!(
            "Maven's warnings that the POMs of {} are missing concern versions that version \
             ranges name and that lose mediation, which the build does not use",
            crate::commands::util::plural(unused, "version", "versions")
        ));
    }
    let lock = crate::commands::util::read_lockfile_at(&config.lock_path).ok();
    let pins = (lock.as_ref())
        .map(|lock| lock.pinned_paths().into_keys().collect())
        .unwrap_or_default();
    // The prefixes the plugin tables found in a group's metadata, whose
    // plugins raeva.lock locks.
    let prefixes: BTreeSet<String> = (lock.iter())
        .flat_map(|lock| &lock.platforms)
        .flat_map(|platform| &platform.plugins)
        .flat_map(|tables| &tables.prefixes)
        .map(|found| found.prefix.clone())
        .collect();
    // Only a failed build failed for want of something.
    let diagnosis = match code {
        0 => offline::Diagnosis::default(),
        _ => offline::Diagnosis::new(said, &pins, &prefixes),
    };
    // After a build that passed: a failed one ends with what it missed.
    let summary = (code == 0)
        .then(|| lock.as_ref().map(sync::LockedFiles::of))
        .flatten();
    Ok(Report::data(MvnReport {
        code,
        diagnosis,
        rerun,
        summary,
    })
    .exiting(code))
}

/// The prefixes of the directories runs of raeva keep in the cache
/// directory while they run.
pub(crate) const RUN_DIRS: [&str; 2] = ["mvn-", "plugin-trace-"];

/// Remove what runs that are gone left in the cache directory `cache`: a
/// run killed past its cleanup leaves its directory there. One a live run
/// or its Maven owns, or that cannot be removed now, stays for a later run.
/// Nothing is removed unless the run's lock `excludes` another
/// ([`rv_fs::RunDir::excludes`]).
pub(crate) fn sweep_runs(cache: &Path, own: Option<&rv_fs::RunDir>, excludes: bool) {
    if !excludes {
        tracing::debug!(
            "left the directories of runs that are gone: a lock here does not exclude another"
        );
        return;
    }
    let swept = rv_fs::sweep(cache, &RUN_DIRS, own);
    for dir in &swept.removed {
        tracing::debug!(dir = %dir.display(), "removed the directory of a run that is gone");
    }
    for (dir, error) in &swept.left {
        tracing::debug!(dir = %dir.display(), %error, "left the directory of a run that may be gone");
    }
}

/// [`sweep_runs`] where `cache` holds the directory of any run, as one a
/// stopped sync left when it was ended before its cleanup: a run of this
/// process tells whether a lock there excludes another.
pub(crate) fn sweep_left_runs(cache: &Path) {
    let left = (std::fs::read_dir(cache).into_iter().flatten().flatten()).any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        name.ends_with(".lock") && RUN_DIRS.iter().any(|prefix| name.starts_with(prefix))
    });
    if !left {
        return;
    }
    match rv_fs::RunDir::create(cache, "plugin-trace-") {
        Ok(probe) => {
            sweep_runs(cache, Some(&probe), probe.excludes());
            let _ = probe.close();
        }
        Err(error) => tracing::debug!(%error, "left the directories of runs that are gone"),
    }
}

/// Check raeva.lock as `raeva sync --frozen` does, for the Maven in `home`
/// when given. A refusal of a lock that is out of date for this build
/// gets one hint, the sync `resync` gives.
async fn check_lock(
    session: &Session,
    home: Option<&Path>,
    lock_path: &Path,
    resync: impl FnOnce() -> Resync,
) -> Result<()> {
    let frozen = SyncArgs {
        frozen: true,
        update: false,
        platforms: Vec::new(),
        allow_missing_checksums: false,
        build: Vec::new(),
        record: false,
    };
    // The check resolves nothing for a lock this home checked in full for
    // the same inputs, which only a change of them makes stale.
    let error = match sync::run_for_launcher(&frozen, session, home, true).await {
        Ok(_) => {
            // A file taken from the next repository passed the check, and
            // raeva.lock is not written, so the warning says what it cost.
            let output = session.output();
            for mut warning in
                output.discard_warnings(crate::output::WarningCode::RepositoryFallback)
            {
                if warning.context["restored"] != true {
                    warning.context["checked"] = true.into();
                }
                output.warn(warning);
            }
            return Ok(());
        }
        Err(error) => error,
    };
    if let Some(coord) = unpinned_pom(&error, lock_path) {
        return Err(CliError::lockfile_mismatch_with(
            format!(
                "raeva.lock is out of date: the build now reads {coord}, which raeva.lock does \
                 not pin, so the POMs or the -D and -P options changed since raeva.lock was \
                 written (raeva could not fetch that POM to say more)"
            ),
            resync().hint(" where raeva can download,"),
        ));
    }
    if sync::wholly_rerouted(&error) {
        return Err(error);
    }
    // The check reaches a repository only for what raeva does not hold, or
    // to check again where what it holds disagrees.
    if error.diagnose(&session.hint_env()).status == ExitStatus::Network {
        return Err(CliError::WithHint {
            cause: Box::new(error),
            hint: format!(
                "raeva could not finish the check from what it holds, nor reach a repository to \
                 finish it: run '{}' where raeva can reach the repositories, then '{}' again",
                crate::output::command_line("sync --frozen"),
                crate::output::command_line("mvn")
            ),
        });
    }
    // A lock of other inputs, goals, Maven release or recording, or whose
    // dependencies drifted, with no hint of its own. Not a lock that is not
    // raeva's text, a file with other bytes than it pins, nor a JDK
    // condition, whose own hints say what to do.
    let stale = match &error {
        CliError::LockfileMismatch {
            unlocked_build: true,
            ..
        } => true,
        CliError::LockfileMismatch { hint: None, .. } => sync::dependencies_drifted(&error),
        _ => false,
    };
    match error {
        CliError::LockfileMismatch {
            details,
            unlocked_build,
            ..
        } if stale => Err(CliError::LockfileMismatch {
            details,
            hint: Some(resync().hint("")),
            unlocked_build,
        }),
        error => Err(error),
    }
}

fn lock_has_plugin_tables(lock_path: &Path) -> bool {
    (crate::commands::util::read_lockfile_at(lock_path).ok())
        .is_some_and(|lock| (lock.platforms.iter()).any(|entry| entry.plugins.is_some()))
}

/// The POM raeva.lock does not pin whose fetch failed the lock check
/// `error`, which an up-to-date lock pins every one of: without the
/// network, that is how a changed POM shows.
fn unpinned_pom(error: &CliError, lock_path: &Path) -> Option<String> {
    let lock = crate::commands::util::read_lockfile_at(lock_path).ok()?;
    sync::unpinned_pom(error, &lock)
}

/// How long Maven's output is still read once Maven exited, for a process
/// a plugin left behind that holds it open.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Run Maven with `args` on the local repository `m2` in the run's
/// directory `work`, its output passed through as it comes, to stderr alone
/// under `--json`, where stdout is the envelope's; its exit status, and what
/// its output said it could not get offline.
async fn launch(
    session: &Session,
    config: &Config,
    selected: &SelectedDistribution,
    work: &rv_fs::RunDir,
    m2: &Path,
    args: &[String],
) -> Result<(u8, offline::Said)> {
    let json = session.output().is_json();
    let mut command = distribution::launcher_command(&selected.launcher.program);
    command.current_dir(&config.project_root).arg("-o");
    // The arguments' own -D, -P and -s reach Maven among them.
    for (option, value) in sync::project_profiles(config) {
        command.args(sync::option_args(option, &value));
    }
    if config.command_line().settings.is_empty()
        && let Some(settings) = config.settings_path.as_ref().filter(|path| path.is_file())
    {
        command.arg("-s").arg(settings);
    }
    // Maven colours its output only on a terminal, which the pipe it writes
    // to here is not.
    let terminal = match json {
        true => io::IsTerminal::is_terminal(&io::stderr()),
        false => io::IsTerminal::is_terminal(&io::stdout()),
    };
    let maven_args = std::env::var("MAVEN_ARGS").unwrap_or_default();
    if terminal && !chooses_color(args.iter().map(String::as_str), &maven_args) {
        command.arg("-Dstyle.color=always");
    }
    // After the Maven arguments' options, as Maven takes the last `-D` of a
    // name however it is spelled, and before a `--`, after which Maven
    // reads goals.
    let end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    command.args(&args[..end]);
    command.arg(format!("-Dmaven.repo.local={}", m2.display()));
    command.args(["-Dmaven.repo.local.tail=", "-Dmaven.repo.local.head="]);
    command.args(&args[end..]);
    command
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(windows)]
    let mut ctrl_c = tokio::signal::windows::ctrl_c().ok();
    let foreground = Foreground::start();
    // Maven holds the run's directory too, so a Maven left running by a
    // killed raeva keeps it from a sweep.
    let inherited = (work.inherit())
        .inspect_err(|error| tracing::debug!(%error, "Maven does not hold the run's directory"))
        .ok();
    let spawned = command.spawn();
    drop(inherited);
    let mut child = spawned.map_err(|error| {
        CliError::Message(format!(
            "could not run {}: {error}",
            selected.launcher.shown
        ))
    })?;
    session.output().note(&format!(
        "Running {} (Maven {}) offline on a local repository of the files raeva.lock pins",
        selected.launcher.shown, selected.version
    ));
    let said = std::sync::Arc::new(Mutex::new(offline::Said::default()));
    // Tasks of their own, so that a reader that stops taking raeva's output
    // does not keep raeva from passing SIGTERM on.
    let (stdout, stdout_written) = writer(maven_stdout(json));
    let (stderr, stderr_written) = writer(Box::new(io::stderr()));
    let relays = [
        tokio::spawn(relay(child.stdout.take(), stdout, said.clone())),
        tokio::spawn(relay(child.stderr.take(), stderr, said.clone())),
    ];
    #[cfg(unix)]
    let (status, interrupted) = (wait_passing_sigterm(&mut child, term.as_mut()).await, false);
    #[cfg(windows)]
    let (status, interrupted) = wait_noting_ctrl_c(&mut child, ctrl_c.as_mut()).await;
    let drained = tokio::time::Instant::now() + DRAIN;
    for written in [stdout_written, stderr_written] {
        let _ = tokio::time::timeout_at(drained, written).await;
    }
    for relay in relays {
        relay.abort();
    }
    drop(foreground);
    let status = status.map_err(|error| {
        CliError::Message(format!(
            "could not wait for {}: {error}",
            selected.launcher.shown
        ))
    })?;
    let said = std::mem::take(
        &mut *said
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = None;
    Ok((exit_code(status.code(), signal, interrupted), said))
}

fn maven_stdout(json: bool) -> Box<dyn Write + Send> {
    match json {
        true => Box::new(io::stderr()),
        false => Box::new(io::stdout()),
    }
}

/// Whether the build chooses whether or where Maven colours its output: by
/// `style.color` or `--color`, batch mode, a log file, in `args` or in
/// `maven_args`, the words `mvn` puts before them, or by `NO_COLOR`.
fn chooses_color<'a>(args: impl Iterator<Item = &'a str>, maven_args: &'a str) -> bool {
    arguments_choose_color(args, maven_args)
        || std::env::var_os("NO_COLOR").is_some()
        || std::env::var("MAVEN_OPTS").is_ok_and(|value| names_color(&value))
}

fn names_color(text: &str) -> bool {
    text.contains("style.color") || text.contains("--color")
}

/// [`chooses_color`] by the arguments and `MAVEN_ARGS` alone.
fn arguments_choose_color<'a>(args: impl Iterator<Item = &'a str>, maven_args: &'a str) -> bool {
    // `-lfile` and `--log-file=file` too.
    let chooses = |arg: &str| {
        names_color(arg)
            || ["-B", "--batch-mode"].contains(&arg)
            || arg.starts_with("-l")
            || arg.starts_with("--log-file")
    };
    let mut words = args.chain(maven_args.split([' ', '\t', '\n']));
    words.any(chooses)
}

/// Wait for `child`, passing each SIGTERM `term` receives on to it.
#[cfg(unix)]
async fn wait_passing_sigterm(
    child: &mut tokio::process::Child,
    term: Option<&mut tokio::signal::unix::Signal>,
) -> io::Result<std::process::ExitStatus> {
    let Some(term) = term else {
        return child.wait().await;
    };
    loop {
        tokio::select! {
            status = child.wait() => return status,
            _ = term.recv() => forward_terminate(child.id()),
        }
    }
}

/// Pass SIGTERM on to Maven, which raeva then waits for.
#[cfg(unix)]
fn forward_terminate(pid: Option<u32>) {
    use rustix::process::{Pid, Signal, kill_process};
    if let Some(pid) = pid
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(Pid::from_raw)
    {
        let _ = kill_process(pid, Signal::TERM);
    }
}

/// Wait for `child`, and whether raeva got a Ctrl-C meanwhile, which
/// Maven gets too.
#[cfg(windows)]
async fn wait_noting_ctrl_c(
    child: &mut tokio::process::Child,
    ctrl_c: Option<&mut tokio::signal::windows::CtrlC>,
) -> (io::Result<std::process::ExitStatus>, bool) {
    let Some(ctrl_c) = ctrl_c else {
        return (child.wait().await, false);
    };
    let mut interrupted = false;
    loop {
        tokio::select! {
            biased;
            Some(()) = ctrl_c.recv() => interrupted = true,
            status = child.wait() => return (status, interrupted),
        }
    }
}

/// The status raeva exits with for Maven's: its `code`, or on Unix 128 and
/// the `signal` that stopped it, as a shell reports it; 130 where raeva got
/// a Ctrl-C while Maven ran (Windows), whatever `cmd.exe` then reports for
/// a batch file it asked whether to end.
fn exit_code(code: Option<i32>, signal: Option<i32>, interrupted: bool) -> u8 {
    if interrupted {
        return 130;
    }
    if let Some(signal) = signal {
        return u8::try_from(128 + signal).unwrap_or(u8::MAX);
    }
    match code {
        Some(0) => 0,
        Some(code) => u8::try_from(code)
            .ok()
            .filter(|&code| code != 0)
            .unwrap_or(1),
        None => 1,
    }
}

/// The longest line [`relay`] reads for what the build missed.
const MAX_LINE: usize = 64 * 1024;

/// A thread that writes the chunks sent to it to `to`, and the signal that
/// it wrote them all. A thread, as a write to a pipe its reader stopped
/// taking from blocks until raeva exits, which a runtime worker must not.
fn writer(
    mut to: Box<dyn Write + Send>,
) -> (
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let (send, mut chunks) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (wrote, written) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut writable = true;
        while let Some(chunk) = chunks.blocking_recv() {
            writable = writable && write_patiently(&mut to, &chunk);
        }
        let _ = wrote.send(());
    });
    (send, written)
}

/// Write all of `bytes`, waiting out a non-blocking descriptor that is
/// full; false once the reader is gone.
fn write_patiently(to: &mut dyn Write, mut bytes: &[u8]) -> bool {
    let wait = || std::thread::sleep(std::time::Duration::from_millis(10));
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(0) => return false,
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => wait(),
            Err(_) => return false,
        }
    }
    loop {
        match to.flush() {
            Ok(()) => return true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => wait(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// Write what `from` gives to `to` as it comes, and give each line to
/// `said`. Once the reader of `to` is gone, as a closed pipe, the reading
/// goes on and what Maven writes is dropped, so Maven does not block on
/// it. A reader that stays but stops reading holds Maven up as it would
/// hold up a plain `mvn`, once the channel and the pipes are full.
async fn relay(
    from: Option<impl AsyncRead + Unpin>,
    to: tokio::sync::mpsc::Sender<Vec<u8>>,
    said: std::sync::Arc<Mutex<offline::Said>>,
) {
    let Some(mut from) = from else {
        return;
    };
    let mut chunk = [0u8; 8192];
    let mut line = Vec::new();
    let scan = |line: &[u8]| {
        if let Ok(mut said) = said.lock() {
            said.line(&String::from_utf8_lossy(line));
        }
    };
    loop {
        let read = match from.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        let _ = to.send(chunk[..read].to_vec()).await;
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                scan(&line);
                line.clear();
            } else if line.len() < MAX_LINE {
                line.push(byte);
            }
        }
    }
    scan(&line);
}

/// What `raeva mvn` says once Maven exited.
struct MvnReport {
    code: u8,
    diagnosis: offline::Diagnosis,
    /// The `raeva sync --build` command of this build.
    rerun: String,
    /// What the closing line counts of raeva.lock.
    summary: Option<sync::LockedFiles>,
}

impl MvnReport {
    /// The command that locks or records what the build missed, if one
    /// would.
    fn lock_command(&self) -> Option<String> {
        let diagnosis = &self.diagnosis;
        match diagnosis.unpinned.is_empty() && diagnosis.prefixes.is_empty() {
            _ if diagnosis.wants_recording() => Some(format!("{} --record", self.rerun)),
            false if !diagnosis.network => Some(self.rerun.clone()),
            _ => None,
        }
    }
}

impl CommandOutput for MvnReport {
    fn to_json(&self) -> serde_json::Result<serde_json::Value> {
        let diagnosis = &self.diagnosis;
        Ok(serde_json::json!({
            "maven_exit_code": self.code,
            "missing": diagnosis.unpinned,
            "missing_pinned": diagnosis.pinned,
            "failed_goal": diagnosis.goal,
            "plugins_without_version": diagnosis.unversioned,
            "plugin_prefixes_not_found": diagnosis.prefixes,
            "network_hosts": diagnosis.hosts,
            "network_needed": diagnosis.network,
            "lock_command": self.lock_command(),
        }))
    }

    fn render_human(&self, human: &mut Human<'_>) -> io::Result<()> {
        self.render_diagnosis(human)?;
        match &self.summary {
            Some(locked) => human.note(locked.summary()),
            None => Ok(()),
        }
    }
}

impl MvnReport {
    fn render_diagnosis(&self, human: &mut Human<'_>) -> io::Result<()> {
        let diagnosis = &self.diagnosis;
        if diagnosis.is_empty() {
            return Ok(());
        }
        let list = |items: &[String]| {
            const SHOWN: usize = 5;
            let mut shown = crate::commands::util::join_and(items.iter().take(SHOWN).cloned());
            if items.len() > SHOWN {
                shown.push_str(&format!(" and {} more", items.len() - SHOWN));
            }
            shown
        };
        let it = |items: &[String]| match items.len() {
            1 => "it",
            _ => "them",
        };
        let goal = diagnosis.goal.as_ref().map(|goal| match &diagnosis.module {
            Some(module) => format!("{goal} on project {module}"),
            None => goal.clone(),
        });
        if diagnosis.network {
            let reached = match diagnosis.hosts.is_empty() {
                true => "failed to connect to a host it did not name".to_string(),
                false => format!("tried to download from {}", list(&diagnosis.hosts)),
            };
            human.warning(format!(
                "The build needs network beyond Maven repositories: {} {reached}, which raeva \
                 does not lock, so it does not build offline from raeva.lock",
                goal.as_deref().unwrap_or("a plugin"),
            ))?;
        }
        if !diagnosis.unpinned.is_empty() {
            let unpinned = list(&diagnosis.unpinned);
            let pins = it(&diagnosis.unpinned);
            match (diagnosis.wants_recording(), &goal, self.lock_command()) {
                (true, Some(goal), Some(command)) => human.warning(format!(
                    "Maven did not find {unpinned} offline, which {goal} asked for while it ran: \
                     raeva.lock does not pin {pins}. To record what the build's plugins \
                     download while they run, run '{command}' online"
                ))?,
                (_, _, Some(command)) => human.warning(format!(
                    "Maven did not find {unpinned} offline: raeva.lock does not pin {pins}. To \
                     lock the plugins of this build, run '{command}'"
                ))?,
                (_, _, None) => human.warning(format!(
                    "Maven did not find {unpinned} offline: raeva.lock does not pin {pins}"
                ))?,
            }
        }
        if !diagnosis.pinned.is_empty() {
            human.warning(format!(
                "Maven did not find {} offline, though raeva.lock pins {}: Maven did not take \
                 {} from the local repository raeva made of the lock's files, which locking or \
                 recording the build again does not change",
                list(&diagnosis.pinned),
                it(&diagnosis.pinned),
                it(&diagnosis.pinned),
            ))?;
        }
        if !diagnosis.prefixes.is_empty() {
            let prefixes = (diagnosis.prefixes.iter()).map(|prefix| format!("'{prefix}'"));
            let found = format!(
                "Maven found no plugin for the goal prefix {} offline, as for {} of a plugin \
                 raeva.lock does not lock",
                crate::commands::util::join_and(prefixes),
                match diagnosis.prefixes.len() {
                    1 => "that goal",
                    _ => "those goals",
                },
            );
            human.warning(match self.lock_command() {
                Some(command) => {
                    format!("{found}. To lock the plugins of this build, run '{command}'")
                }
                None => found,
            })?;
        }
        if !diagnosis.unversioned.is_empty() {
            human.warning(format!(
                "Maven could not choose a version of {} offline: a POM names {} without a \
                 version, and raeva.lock holds no list of versions to choose from; give {} a \
                 version in the POM",
                list(&diagnosis.unversioned),
                match diagnosis.unversioned.len() {
                    1 => "that plugin",
                    _ => "those plugins",
                },
                it(&diagnosis.unversioned),
            ))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maven_s_status_maps_to_raeva_s() {
        assert_eq!(exit_code(Some(0), None, false), 0);
        assert_eq!(exit_code(Some(1), None, false), 1);
        assert_eq!(exit_code(Some(256), None, false), 1);
        assert_eq!(exit_code(None, Some(15), false), 143);
        // cmd.exe's status for a batch file a Ctrl-C ended, as
        // STATUS_CONTROL_C_EXIT, or 1 after its prompt read no answer.
        for code in [Some(1), Some(0xC000_013A_u32 as i32), Some(0), None] {
            assert_eq!(exit_code(code, None, true), 130, "{code:?}");
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn a_command_to_paste_leaves_out_an_empty_profile_and_the_local_repository() {
        let mut line = rv_config::maven_config::CommandLine::default();
        line.profiles = strings(&["", "ci"]);
        line.defines = strings(&[
            "maven.repo.local=/tmp/m2",
            "maven.repo.local =/tmp/m2",
            "maven.repo.local.tail=/x",
            "k=v",
            "=flag",
        ]);
        assert_eq!(shown_options(&line), ["-Pci", "-Dk=VALUE", "-D=flag"]);
    }

    #[test]
    fn no_run_sweeps_where_a_lock_does_not_exclude_another() {
        let cache = tempfile::tempdir().unwrap();
        let left = cache.path().join("mvn-left00");
        std::fs::create_dir(&left).unwrap();
        std::fs::write(cache.path().join("mvn-left00.lock"), "").unwrap();
        sweep_runs(cache.path(), None, false);
        assert!(left.is_dir());
        sweep_runs(cache.path(), None, true);
        assert!(!left.exists());
    }

    #[test]
    fn a_line_break_is_refused_only_where_cmd_exe_carries_the_arguments() {
        let tail: Vec<std::ffi::OsString> = ["test", "-Dnote=a\nb"].map(Into::into).to_vec();
        assert_eq!(maven_words(&tail, false).unwrap(), ["test", "-Dnote=a\nb"]);
        let Err(CliError::Usage(why)) = maven_words(&tail, true) else {
            panic!("a line break passed on Windows");
        };
        assert!(
            why.starts_with("Maven argument 2 holds a line break"),
            "{why}"
        );
        let spaced: Vec<std::ffi::OsString> = ["-Dx=a b%PATH%^&\"\\"].map(Into::into).to_vec();
        assert!(maven_words(&spaced, true).is_ok());
    }

    /// Maven 3.9.12 takes `-lfile` and `--log-file=file` as `-l`, and the
    /// `-B` of MAVEN_ARGS, which `mvn` puts before the arguments.
    #[test]
    fn a_log_file_or_batch_mode_in_any_spelling_chooses_the_colour() {
        for (args, maven_args) in [
            (&["--log-file=build.log", "test"][..], ""),
            (&["-lbuild.log", "test"], ""),
            (&["-l", "build.log", "test"], ""),
            (&["test"], "-ntp -B"),
            (&["test"], "--batch-mode"),
        ] {
            assert!(
                arguments_choose_color(args.iter().copied(), maven_args),
                "{args:?} {maven_args}"
            );
        }
        assert!(!arguments_choose_color(["-ntp", "test"].into_iter(), "-q"));
    }

    #[test]
    fn the_rerun_names_profiles_defines_and_targets_never_a_value() {
        let rerun = |args: &[&str]| build_command(&build_arguments(&strings(args)).unwrap());
        assert_eq!(
            rerun(&[
                "-s",
                "s.xml",
                "verify",
                "-Dtoken=a:b:c",
                "-P",
                "ci",
                "-DskipTests",
                "clean",
                "test",
                "spotless:check",
                "-q",
                "--",
                "-weird",
            ]),
            "raeva sync -Pci -Dtoken=VALUE -DskipTests -s s.xml --build verify clean test spotless:check"
        );
        assert_eq!(rerun(&[]), "raeva sync --build <phase>");
        assert_eq!(
            rerun(&["test", "--encrypt-password", "alpha:beta", "-B", "a:b"]),
            "raeva sync --build test a:b"
        );
    }
}
