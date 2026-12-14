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
    if line.settings.iter().any(String::is_empty) {
        return Err(CliError::Usage(
            "-s takes the path of a settings file, and was given an empty one".to_string(),
        ));
    }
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

/// `raeva mvn` with `args`, the Maven arguments given in the working
/// directory `here` after raeva's own `typed`, in the project directory
/// `root`, as a command to paste: a relative file `-s`, `-t`, `-gt` or `-l`
/// names is the one under `here`, and in `module`, the module directory
/// below `root` that `here` is in, the build is that module's, with `-pl`
/// naming it unless the arguments select projects, whose paths, read from
/// `here`, are then given from `root`. `Ok(None)` for arguments `mvn` joins
/// across and for those that encrypt a password, which no command to paste
/// repeats; the hint in place of a command where a path names no module
/// from `here`.
pub(crate) fn command_in(
    root: &Path,
    here: &Path,
    typed: &[String],
    args: &[String],
    module: Option<&str>,
) -> std::result::Result<Option<String>, String> {
    use crate::output::shown::{Part, Reader, shown_args};
    use rv_config::maven_config::MavenPart;
    let mut encrypts = false;
    rv_config::maven_config::shown_args(args, |part| {
        encrypts |= matches!(
            part,
            MavenPart::Name("emp" | "ep") | MavenPart::Value("emp" | "ep", _)
        );
        Some(String::new())
    });
    if encrypts {
        return Ok(None);
    }
    let shell_word = crate::commands::util::shell_word;
    let mut selects = false;
    let mut unresolved = None;
    let maven = shown_args(Reader::Maven, args, |part| match part {
        Part::Value("s" | "gs" | "t" | "gt" | "l" | "f", value) => Some(under(here, value)),
        Part::Value(name @ ("pl" | "rf"), value) => {
            selects = true;
            match module.map(|_| from_root(root, here, value)) {
                None => Some(value.to_string()),
                Some(Ok(projects)) => Some(projects),
                Some(Err(entry)) => {
                    unresolved.get_or_insert(format!(
                        "Maven reads the -{name} entry {} from {}, where it names no module, so \
                         raeva suggests no command: name the module by its path from there or \
                         as :artifactId",
                        shell_word(&entry),
                        here.display()
                    ));
                    Some(value.to_string())
                }
            }
        }
        Part::Value(_, value) => Some(value.to_string()),
        Part::Name(name) => Some(name.to_string()),
    });
    if let Some(hint) = unresolved {
        return Err(hint);
    }
    let Some(mut maven) = maven else {
        return Ok(None);
    };
    if let (Some(module), false) = (module, selects) {
        maven.splice(0..0, ["-pl".to_string(), module.to_string()]);
    }
    let mut words = vec![format!(
        "raeva -C {}",
        crate::commands::util::path_word(root, crate::commands::util::Shell::HERE)
    )];
    let Some(typed) = shown_args(Reader::Raeva, typed, |part| match part {
        Part::Value(_, value) => Some(value.to_string()),
        Part::Name(name) => Some(name.to_string()),
    }) else {
        return Ok(None);
    };
    words.extend(typed.iter().map(|word| shell_word(word)));
    words.push("mvn".to_string());
    words.extend(maven.iter().map(|word| shell_word(word)));
    Ok(Some(words.join(" ")))
}

/// `path`, given in the working directory `here`, as a path from anywhere:
/// as given where it starts with an expression, which Maven may expand to
/// an absolute path.
fn under(here: &Path, path: &str) -> String {
    match Path::new(path).is_relative() && !path.starts_with("${") {
        true => here.join(path).display().to_string(),
        false => path.to_string(),
    }
}

/// `projects`, a `-pl` or `-rf` value given in `here`, from the reactor
/// `root`: a path, after any `!`, `-` or `?`, as the directory or POM file
/// it names from `here`. The path of an entry that names none, unless `?`
/// makes it optional, is the error.
fn from_root(root: &Path, here: &Path, projects: &str) -> std::result::Result<String, String> {
    let root = dunce::canonicalize(root).map_err(|_| projects.to_string())?;
    let below = (dunce::canonicalize(here).ok())
        .and_then(|here| here.strip_prefix(&root).ok().map(Path::to_path_buf));
    let words = |path: &Path| -> Option<String> {
        let words: Option<Vec<&str>> = (path.components())
            .map(|part| part.as_os_str().to_str())
            .collect();
        Some(words?.join("/"))
    };
    (projects.split(','))
        .map(|entry| {
            let path = entry.trim_start_matches(['!', '-', '?']);
            if path.is_empty() || path.contains(':') {
                return Ok(entry.to_string());
            }
            let named = here.join(path);
            let found = (named.join("pom.xml").is_file() || named.is_file())
                .then(|| dunce::canonicalize(&named).ok())
                .flatten()
                .and_then(|found| found.strip_prefix(&root).ok().and_then(words));
            let shown = match (found, entry.contains('?'), &below) {
                (Some(found), _, _) => found,
                (None, true, Some(below)) => {
                    words(&below.join(path)).ok_or_else(|| path.to_string())?
                }
                (None, _, _) => return Err(path.to_string()),
            };
            Ok(format!("{}{shown}", &entry[..entry.len() - path.len()]))
        })
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(|entries| entries.join(","))
}

/// The hint on a missing raeva.lock that `rerun`, a `raeva sync --build`
/// command, creates.
pub(crate) fn locks_build(rerun: &str) -> String {
    format!(
        "Run '{rerun}' to lock the dependencies and the plugins of the build, and commit \
         raeva.toml and raeva.lock"
    )
}

/// [`build_command`] in the project directory `root`, for `args`, the Maven
/// arguments given in the working directory `here`.
pub(crate) fn build_command_in(root: &Path, here: &Path, args: &[String]) -> String {
    let root = crate::commands::util::path_word(root, crate::commands::util::Shell::HERE);
    let sync = format!("raeva -C {root} sync");
    match build_arguments(args) {
        Ok(mut read) => {
            for settings in &mut read.line.settings {
                *settings = under(here, settings);
            }
            build_after([vec![sync], shown_options(&read.line)].concat(), &read)
        }
        Err(_) => format!("{sync} --build <phase>"),
    }
}

/// The `raeva sync --build` command that locks the build of `read`, the
/// Maven arguments: [`sync_command`] with their phases and goals.
fn build_command(read: &rv_config::maven_config::BuildArguments) -> String {
    build_after(vec![sync_command(read)], read)
}

/// `words`, a `raeva sync` command, with `--build` and the phases and goals
/// of `read`.
fn build_after(mut words: Vec<String>, read: &rv_config::maven_config::BuildArguments) -> String {
    words.push("--build".to_string());
    let mut known: Vec<&str> = Vec::new();
    for target in &read.targets {
        if (rv_maven_model::is_lifecycle_phase(target) || sync::is_goal(target))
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
/// arguments, which the lock is for, as [`shown_options`] shows them.
fn sync_command(read: &rv_config::maven_config::BuildArguments) -> String {
    let mut words = vec!["sync".to_string()];
    words.extend(shown_options(&read.line));
    crate::output::command_line_as_written(&words.join(" "))
}

/// The `-P`, `-D` and `-s` options of `line` as a command to paste shows
/// them, a `-D` value as `<value>` unless it is `true` or `false`. Not an empty
/// `-P`, which would take the next word, nor a local repository, which
/// raeva mvn sets itself and refuses.
pub(crate) fn shown_options(line: &rv_config::maven_config::CommandLine) -> Vec<String> {
    (shown_named(line).into_iter())
        .map(|(_, word)| word)
        .collect()
}

/// [`shown_options`], each with the name of the `-D` it sets, if it is one.
pub(crate) fn shown_named(
    line: &rv_config::maven_config::CommandLine,
) -> Vec<(Option<String>, String)> {
    let mut words = Vec::new();
    use crate::output::shown::{Reader, shown_value};
    let shown = |name: &str, value: &str| {
        shown_value(Reader::Maven, name, value).unwrap_or_else(|| value.to_string())
    };
    for ids in line.profiles.iter().filter(|ids| !ids.is_empty()) {
        words.push((
            None,
            crate::commands::util::shell_word(&format!("-P{}", shown("P", ids))),
        ));
    }
    for define in &line.defines {
        let (name, _) = rv_config::maven_config::define_property(define);
        if rv_config::maven_config::sets_local_repository(name) {
            continue;
        }
        words.push((
            Some(define[..define.find('=').unwrap_or(define.len())].to_string()),
            crate::commands::util::shell_word(&format!("-D{}", shown("D", define))),
        ));
    }
    for settings in &line.settings {
        words.push((
            None,
            format!(
                "-s {}",
                crate::commands::util::shell_word(&shown("s", settings))
            ),
        ));
    }
    words
}

/// `args`, the Maven arguments of `raeva mvn`, as a command to paste shows
/// them, each `-D` value as [`shown_options`] shows it. `None` for
/// arguments `mvn` joins across.
pub(crate) fn shown_maven(args: &[String]) -> Option<Vec<String>> {
    use crate::output::shown::{Part, Reader, shown_args};
    let shown = shown_args(Reader::Maven, args, |part| match part {
        Part::Value(_, value) => Some(value.to_string()),
        Part::Name(name) => Some(name.to_string()),
    })?;
    Some(
        shown
            .iter()
            .map(|word| crate::commands::util::shell_word(word))
            .collect(),
    )
}

/// The names of the `-D` options of `line` whose value a command to paste
/// shows as [`crate::output::WITHHELD`].
pub(crate) fn withheld_names(line: &rv_config::maven_config::CommandLine) -> Vec<String> {
    let mut names = Vec::new();
    for define in
        (line.defines.iter()).filter(|define| !crate::output::shown::shown_as_given(define))
    {
        let name = define[..define.find('=').unwrap_or_default()].to_string();
        if !names.contains(&name) && !crate::output::shown::may_hold_secret(&name) {
            names.push(name);
        }
    }
    names
}

/// The sync that brings a stale raeva.lock up to date for the build that
/// runs, whether it writes raeva.toml, and whether the plugin tables read
/// a `-D` of the build.
struct Resync {
    command: String,
    edits_config: bool,
    reads_given_define: bool,
}

const MAVEN_CONFIG_HINT: &str =
    "A -D the build always needs can go in .mvn/maven.config, where Maven and raeva both read it";

impl Resync {
    /// `raeva sync` with the options of `read` where raeva.lock locks the
    /// plugins for the Maven release `launched`, which raeva.toml names,
    /// and raeva.toml lists every goal `read` runs: such a sync updates the
    /// plugin tables too. Otherwise the `raeva sync --build` command.
    fn of(config: &Config, read: &rv_config::maven_config::BuildArguments, launched: &str) -> Self {
        let selection = &config.lock.maven;
        let goals_listed = goals_listed(config, read);
        let lock = crate::commands::util::read_lockfile_at(&config.lock_path).ok();
        let tables: Vec<_> = (lock.iter())
            .flat_map(|lock| &lock.platforms)
            .filter_map(|entry| entry.plugins.as_ref())
            .collect();
        let read_names: BTreeSet<&str> = (tables.iter())
            .flat_map(|tables| &tables.host_inputs)
            .filter_map(rv_lock::AmbientInput::user_property_name)
            .map(|(name, _)| name)
            .collect();
        let reads_given_define = (read.line.defines.iter())
            .any(|define| read_names.contains(rv_config::maven_config::define_property(define).0));
        let plain = selection.exact
            && selection.release.version() == launched
            && goals_listed
            && !tables.is_empty();
        match plain {
            true => Self {
                command: sync_command(read),
                edits_config: false,
                reads_given_define,
            },
            false => Self {
                reads_given_define,
                ..Self::build(read)
            },
        }
    }

    /// For a raeva.lock this raeva cannot read, which a plain sync writes
    /// again with the plugin tables raeva.toml asks for: `raeva sync` with
    /// the options of `read` where raeva.toml names the exact Maven release
    /// and lists every goal `read` runs, otherwise the `raeva sync --build`
    /// command.
    fn regenerate(config: &Config, read: &rv_config::maven_config::BuildArguments) -> Self {
        match config.lock.maven.exact && goals_listed(config, read) {
            true => Self {
                command: sync_command(read),
                edits_config: false,
                reads_given_define: false,
            },
            false => Self::build(read),
        }
    }

    fn build(read: &rv_config::maven_config::BuildArguments) -> Self {
        Self {
            command: build_command(read),
            edits_config: true,
            reads_given_define: false,
        }
    }

    /// The files it writes, which a user commits.
    fn files(&self) -> &'static str {
        match self.edits_config {
            true => "raeva.toml and raeva.lock",
            false => "raeva.lock",
        }
    }

    /// The hint to run it, `place` saying where.
    fn hint(&self, place: &str) -> String {
        format!("Run '{}'{place} and commit {}", self.command, self.files())
    }
}

/// Whether raeva.toml lists every goal `read`, the Maven arguments, runs.
fn goals_listed(config: &Config, read: &rv_config::maven_config::BuildArguments) -> bool {
    (config.plugins.as_ref()).is_some_and(|plugins| {
        (read.targets.iter())
            .filter(|target| sync::is_goal(target))
            .all(|goal| plugins.goals.contains(goal))
    })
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
    if let Some(refusal) = config.launch_refusal() {
        return Err(CliError::Usage(format!(
            "raeva mvn cannot run Maven with {refusal}"
        )));
    }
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
        let missing = CliError::LockfileMissing {
            path: config.lock_path.clone(),
            // A plain sync would lock no plugins.
            sync_creates: false,
            project: None,
        };
        // A sync writes raeva.lock beside a pom.xml only; in a module
        // directory, dispatch names the reactor's instead.
        if !config.lock_path.with_file_name("pom.xml").is_file() {
            return Err(missing);
        }
        return Err(CliError::WithHint {
            cause: Box::new(missing),
            hint: locks_build(&rerun),
        });
    }
    if config.plugins.is_none() {
        // What locks nothing is reported as such, not as what it lacks.
        crate::commands::util::read_lockfile_at(&config.lock_path)?;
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
        let resync = |unreadable| match unreadable {
            true => Resync::regenerate(&config, &read),
            false => Resync::build(&read),
        };
        check_lock(&quiet, None, &config.lock_path, resync).await?;
        // That check refuses a lock without the record, unless another
        // sync wrote one meanwhile, which no launcher was checked against.
        return Err(CliError::lockfile_mismatch_with(
            "raeva.lock changed while raeva mvn checked it",
            "Run the command again",
        ));
    }
    let launcher = distribution::project_launcher(&config)?;
    let selected = distribution::selected_distribution(&config, launcher).await?;
    distribution::warn_of_global_settings(&selected, session.output());
    let mut home = None;
    let mut fetching = None;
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
        let resync = |_| Resync::of(&config, &read, &selected.version);
        fetching = announce_fetch(session, &config);
        check_lock(&quiet, home, &config.lock_path, resync).await?;
    }
    // The export checks the lock again, for the same Maven.
    let mut config = config;
    if let Some(home) = home {
        config.select_launcher_maven(rv_resolver::read_maven_home(home)?, home)?;
    }

    let target = launcher_target(&config, &selected)?;
    let section = build_section(&config, &selected)?;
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
        target,
        plan_json: false,
        // A new directory of this build's alone, which goes with it.
        private: true,
    };
    crate::commands::export_m2::run_with(&export, &quiet, config.clone(), false).await?;
    if let Some(begun) = fetching {
        session.output().notice(&format!(
            "Fetched them in {:.1}s",
            begun.elapsed().as_secs_f64()
        ));
    }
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
    if let Some(lock) = &lock {
        sync::warn_system_plugin_dependencies(&config.project_root, lock);
    }
    let pins = (section.as_ref())
        .map(|section| section.pinned_paths().into_keys().collect())
        .unwrap_or_default();
    // The prefixes the plugin tables found in a group's metadata, whose
    // plugins raeva.lock locks.
    let prefixes: BTreeSet<String> = (section.iter())
        .flat_map(|section| &section.platforms)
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
    let rat_checks_config = config.project_root.join("raeva.toml").is_file()
        && (diagnosis.goal.as_deref())
            .is_some_and(|goal| goal.starts_with("org.apache.rat:apache-rat-plugin:"));
    let global_settings = (code != 0)
        .then(|| distribution::global_settings_unread(&selected))
        .flatten();
    let jdk_advice = (code != 0)
        .then(|| {
            let (section, java) = (section.as_ref()?, selected.java.as_ref()?);
            let shown = crate::commands::util::shell_word(&selected.launcher.shown);
            distribution::launcher_jdk_advice(&config, section, java, &shown)
        })
        .flatten();
    Ok(Report::data(MvnReport {
        code,
        diagnosis,
        rerun,
        summary,
        rat_checks_config,
        jdk_advice,
        global_settings,
    })
    .exiting(code))
}

/// The section of raeva.lock the build of `selected` reads, where
/// raeva.lock has sections by JDK and the launcher names the JDK it runs
/// Maven on: Maven activates the profiles of that JDK, whichever JDK raeva
/// runs on. Otherwise the export's own choice, that of raeva's JDK.
///
/// # Errors
///
/// A lockfile mismatch where raeva.lock has no section for the launcher's
/// JDK, or, without sections by JDK, where a `<jdk>` activation the
/// dependency resolution read holds otherwise on that JDK.
fn launcher_target(
    config: &Config,
    selected: &SelectedDistribution,
) -> Result<crate::commands::export_m2::ExportTarget> {
    let lock = crate::commands::util::read_lockfile_at(&config.lock_path).ok();
    let mut jdks: Vec<&str> = (lock.iter().flat_map(|lock| &lock.platforms))
        .filter_map(|entry| entry.platform.jdk())
        .collect();
    jdks.sort();
    jdks.dedup();
    let Some(java) = selected.java.as_ref() else {
        return Ok(Default::default());
    };
    let raeva_java = config.host().java_version();
    if jdks.is_empty() {
        let flipped = (lock.as_ref())
            .and_then(|lock| distribution::launcher_flips_resolution(config, lock, java));
        let Some((spec, holds)) = flipped else {
            return Ok(Default::default());
        };
        return Err(CliError::lockfile_mismatch_with(
            format!(
                "Maven runs on JDK {} ('{} --version'), where the profile activation \
                 <jdk>{spec}</jdk> {}, while raeva locked the dependencies on JDK {raeva_java}, \
                 where it {}, so raeva.lock does not hold what that build resolves",
                java.version,
                crate::commands::util::shell_word(&selected.launcher.shown),
                if holds { "does not hold" } else { "holds" },
                if holds { "holds" } else { "does not" },
            ),
            format!(
                "List both JDKs in [lock] jdks in raeva.toml and run '{}', or have the launcher \
                 run Maven on the JDK raeva runs on",
                crate::output::command_line("sync")
            ),
        ));
    }
    let host = rv_lock::Platform::current()?.without_jdk();
    if let Some(jdk) = (jdks.iter()).find(|jdk| rv_config::jdk_matches_target(jdk, &java.version)) {
        return Ok(crate::commands::export_m2::ExportTarget::section(host, jdk));
    }
    Err(CliError::lockfile_mismatch_with(
        format!(
            "Maven runs on JDK {} ('{} --version'), while raeva runs on JDK {raeva_java}, and \
             raeva.lock has sections for the JDKs {} only, so no section holds what that build \
             resolves",
            java.version,
            crate::commands::util::shell_word(&selected.launcher.shown),
            crate::commands::util::join_and(jdks.iter().map(|jdk| jdk.to_string())),
        ),
        format!(
            "Add that JDK to [lock] jdks in raeva.toml and run '{}', or have the launcher run \
             Maven on a JDK raeva.lock has a section for",
            crate::output::command_line("sync")
        ),
    ))
}

/// The section of raeva.lock the build of `selected` reads, that of the JDK
/// the launcher names or else of the one raeva reads, which the export
/// writes, with what that section alone reads.
///
/// # Errors
///
/// A lockfile mismatch where the section holds no recording of the build
/// `[plugins] record` names.
fn build_section(
    config: &Config,
    selected: &SelectedDistribution,
) -> Result<Option<rv_lock::Lockfile>> {
    let Ok(lock) = crate::commands::util::read_lockfile_at(&config.lock_path) else {
        return Ok(None);
    };
    let jdk = (selected.java.as_ref()).map(|java| java.version.as_str());
    let jdk = jdk.or(config.host().named_java_version());
    let sections = lock.platforms.iter().map(|entry| &entry.platform);
    let Some(at) = crate::commands::util::host_section(sections, jdk)? else {
        return Ok(None);
    };
    let entry = &lock.platforms[at];
    if config.plugin_trace().is_some() && !sync::traced(config, entry) {
        let on = match entry.platform.jdk() {
            Some(jdk) => format!(" with Maven on JDK {jdk}"),
            None => String::new(),
        };
        return Err(CliError::lockfile_mismatch_with(
            format!(
                "raeva.lock has no recording for {} of the build [plugins] record and mvn in \
                 raeva.toml name, so Maven would miss offline what that build downloads while \
                 it runs",
                entry.platform
            ),
            format!(
                "Run '{}' online{on}, which records it, and commit raeva.lock",
                crate::output::command_line("sync")
            ),
        ));
    }
    Ok(Some(lock.sections(&[at])?))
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
/// gets one hint, the sync `resync` gives, which it is told whether the
/// lock is one this raeva cannot read.
async fn check_lock(
    session: &Session,
    home: Option<&Path>,
    lock_path: &Path,
    resync: impl FnOnce(bool) -> Resync,
) -> Result<()> {
    let frozen = SyncArgs {
        frozen: true,
        update: false,
        platforms: Vec::new(),
        allow_missing_checksums: false,
        build: Vec::new(),
        record: false,
        no_build: false,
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
            resync(false).hint(" where raeva can download,"),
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
    // The plugin tables' own first hint, before the sync's, which this
    // check names in place of theirs.
    let (error, first) = match error {
        CliError::WithHint { cause, hint: then } => match *cause {
            CliError::LockfileMismatch {
                details,
                hint,
                unlocked_build: true,
            } => (
                CliError::LockfileMismatch {
                    details,
                    hint: None,
                    unlocked_build: true,
                },
                hint,
            ),
            cause => (
                CliError::WithHint {
                    cause: Box::new(cause),
                    hint: then,
                },
                None,
            ),
        },
        error => (error, None),
    };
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
        } if stale => {
            let resync = resync(false);
            let error = |hint| CliError::LockfileMismatch {
                details,
                hint: Some(hint),
                unlocked_build,
            };
            Err(match (first, resync.reads_given_define) {
                (Some(first), _) => CliError::WithHint {
                    cause: Box::new(error(first)),
                    hint: resync.hint(""),
                },
                (None, true) => CliError::WithHint {
                    cause: Box::new(error(resync.hint(""))),
                    hint: MAVEN_CONFIG_HINT.to_string(),
                },
                (None, false) => error(resync.hint("")),
            })
        }
        CliError::LockfileIncompatible {
            reason,
            regenerate: Some(true),
            ..
        } => {
            let resync = resync(true);
            Err(CliError::LockfileUnreplaced {
                reason,
                hint: format!(
                    "Keep the old lock for rollback. Run '{}' to regenerate it, read 'git diff raeva.lock', commit {}, then \
                     run '{}' again",
                    resync.command,
                    resync.files(),
                    crate::output::command_line("mvn")
                ),
            })
        }
        error => Err(error),
    }
}

/// Say, before the check and the export fetch what raeva.lock pins for this
/// host, how many files they fetch, in CI too, where no progress shows and
/// nothing else is printed until Maven starts; the time it began, when
/// there are any.
fn announce_fetch(session: &Session, config: &Config) -> Option<std::time::Instant> {
    let lock = crate::commands::util::read_lockfile_at(&config.lock_path).ok()?;
    let store = rv_store::Store::open(&config.paths.store_dir).ok()?;
    let here = rv_lock::Platform::current().ok()?.os_arch();
    let platforms: Vec<rv_lock::Platform> = (lock.platforms.iter())
        .map(|entry| entry.platform.clone())
        .filter(|platform| platform.os_arch() == here)
        .collect();
    let (lacking, pinned) = sync::lacking_files(&store, &lock, &platforms);
    (lacking > 0).then(|| {
        session.output().notice(&format!(
            "Fetching {lacking} of the {pinned} files raeva.lock pins, which the store lacks..."
        ));
        std::time::Instant::now()
    })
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
    // A settings.xml profile may set these, which the user properties here
    // override: an empty list lets Maven download nothing offline, and an
    // unsplit local repository holds each file where raeva put it.
    command.args([
        "-Daether.offline.protocols=",
        "-Daether.offline.hosts=",
        "-Daether.offline.repositories=",
        "-Daether.enhancedLocalRepository.split=false",
        "-Daether.lrm.enhanced.split=false",
    ]);
    command.args(&args[end..]);
    command
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    let mut passed = {
        use tokio::signal::unix::{SignalKind, signal};
        let hangup = (!crate::hangup_ignored()).then(|| signal(SignalKind::hangup()).ok());
        (signal(SignalKind::terminate()).ok(), hangup.flatten())
    };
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
    let (status, interrupted) = (wait_passing_signals(&mut child, &mut passed).await, false);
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

/// Wait for `child`, passing on to it each SIGTERM and SIGHUP raeva
/// receives through `passed`.
#[cfg(unix)]
async fn wait_passing_signals(
    child: &mut tokio::process::Child,
    passed: &mut (
        Option<tokio::signal::unix::Signal>,
        Option<tokio::signal::unix::Signal>,
    ),
) -> io::Result<std::process::ExitStatus> {
    use rustix::process::Signal;
    async fn received(signal: &mut Option<tokio::signal::unix::Signal>) {
        let Some(signal) = signal else {
            return std::future::pending().await;
        };
        if signal.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
    }
    let (term, hangup) = passed;
    loop {
        tokio::select! {
            status = child.wait() => return status,
            () = received(term) => forward(child.id(), Signal::TERM),
            () = received(hangup) => forward(child.id(), Signal::HUP),
        }
    }
}

/// Pass `signal` on to Maven, which raeva then waits for.
#[cfg(unix)]
fn forward(pid: Option<u32>, signal: rustix::process::Signal) {
    use rustix::process::{Pid, kill_process};
    if let Some(pid) = pid
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(Pid::from_raw)
    {
        let _ = kill_process(pid, signal);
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
    /// Whether Apache RAT failed the build, as it fails on a file without a
    /// license header, which raeva.toml may be.
    rat_checks_config: bool,
    /// What to set where the launcher runs Maven on a JDK under which the
    /// plugin tables resolve otherwise, ahead of the command that locks them.
    jdk_advice: Option<String>,
    /// What the Maven home's global settings set that raeva does not read,
    /// after a failed build.
    global_settings: Option<String>,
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

    /// The advice to run `command`, which locks the plugins of this build.
    fn lock_advice(&self, command: &str) -> String {
        match &self.jdk_advice {
            Some(advice) => format!("{advice} and run '{command}'"),
            None => format!("To lock the plugins of this build, run '{command}'"),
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
        if let Some(unread) = &self.global_settings {
            human.warning(format!(
                "{unread}, which the build may have failed for: move what it needs to the \
                 settings.xml raeva reads, or pass the file with -s"
            ))?;
        }
        if self.rat_checks_config {
            human.note(
                "Apache RAT checks raeva.toml too: add the project's license header to the top \
                 of raeva.toml as # comments, or exclude raeva.toml in the RAT configuration",
            )?;
        }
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
                    "Maven did not find {unpinned} offline: raeva.lock does not pin {pins}. {}",
                    self.lock_advice(&command)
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
                Some(command) => format!("{found}. {}", self.lock_advice(&command)),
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

    #[cfg(unix)]
    #[test]
    fn a_command_at_the_root_keeps_the_module_and_shows_no_define_value() {
        let words = |text: &str| text.split(' ').map(str::to_string).collect::<Vec<_>>();
        let temp = tempfile::tempdir().unwrap();
        let tree = dunce::canonicalize(temp.path()).unwrap();
        for module in ["m/sub", "m/x"] {
            std::fs::create_dir_all(tree.join(module)).unwrap();
            std::fs::write(tree.join(module).join("pom.xml"), "<project/>").unwrap();
        }
        let (root, here) = (tree.as_path(), tree.join("m"));
        let shown = crate::commands::util::shell_word(&tree.display().to_string());
        let at = |args: &str| command_in(root, &here, &words("-q"), &words(args), Some("m"));
        assert_eq!(
            at("-pl sub,!-x,:y -rf ?z -Dk=v -D -Dt=true test"),
            Ok(Some(format!(
                "raeva -C {shown} -q mvn -pl 'm/sub,!-m/x,:y' -rf '?m/z' -Dk=<value> -D \
                 -Dt=true test"
            )))
        );
        // Read from the module, the module's own name is no module.
        let refused = at("-pl m test").unwrap_err();
        assert!(
            refused.starts_with(&format!(
                "Maven reads the -pl entry m from {}, where it names no module",
                here.display()
            )),
            "{refused}"
        );
        assert!(at("-pl sub,nope test").is_err());
        let root = Path::new("/r");
        let here = Path::new("/r/m");
        let at_root = |typed: &str, args: &str, module| {
            command_in(root, here, &words(typed), &words(args), module)
                .unwrap()
                .unwrap()
        };
        assert_eq!(
            at_root("-vDk=v", "-s s.xml -l /log test -- -s", Some("m/n")),
            "raeva -C /r -vDk=<value> mvn -pl m/n -s /r/m/s.xml -l /log test -- -s"
        );
        // Maven expands what the path starts with, which may be absolute.
        assert_eq!(
            at_root(
                "-q",
                "--settings=${user.home}/s.xml -s ${env.H}/s.xml -s c/${e}.xml test",
                None
            ),
            "raeva -C /r -q mvn '--settings=${user.home}/s.xml' -s '${env.H}/s.xml' -s \
             '/r/m/c/${e}.xml' test"
        );
        assert_eq!(
            at_root("--define k=v", "test", None),
            "raeva -C /r --define k=<value> mvn test"
        );
        assert_eq!(
            command_in(root, here, &[], &words("\"-Dk=v\""), None),
            Ok(None)
        );
        // Nothing to repeat of a command that encrypts a password.
        for args in [
            "--encrypt-password s validate",
            "--encrypt-password=s",
            "-ep s",
            "-emp s",
            "--encrypt-master-password=s",
        ] {
            assert_eq!(
                command_in(root, here, &[], &words(args), Some("m")),
                Ok(None),
                "{args}"
            );
        }
    }

    /// The command at the root, pasted into bash with `printf` in place of
    /// raeva, gives raeva the arguments it was given, whatever an option
    /// value it shows holds.
    #[cfg(unix)]
    #[test]
    fn a_command_at_the_root_pastes_as_the_arguments_given() {
        let root = Path::new("/r o'ot/$x");
        let here = Path::new("/r o'ot/$x/m");
        let mut args = strings(&["-Pit's", "-Dk=true"]);
        for value in [
            "",
            "two words",
            "$HOME",
            "back\\slash",
            "line\nbreak",
            "caf\u{e9}",
            "e\u{1b}[31mred",
            "\u{202e}rtl",
        ] {
            args.extend(strings(&["-b", value]));
        }
        args.push("test".to_string());
        let command = (command_in(root, here, &strings(&["-q"]), &args, Some("m")))
            .unwrap()
            .unwrap();
        let printf = command.replacen("raeva", "printf '%s\\0'", 1);
        let Ok(output) = std::process::Command::new("bash")
            .env("LC_ALL", "C")
            .args(["-c", &printf])
            .output()
        else {
            eprintln!("skipped: no bash");
            return;
        };
        let pasted: Vec<String> = (output.stdout.split(|byte| *byte == 0))
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect();
        let expected = [
            strings(&["-C", "/r o'ot/$x", "-q", "mvn", "-pl", "m"]),
            args,
            strings(&[""]),
        ]
        .concat();
        assert_eq!(pasted, expected, "{command}");
    }

    #[test]
    fn a_command_to_paste_leaves_out_an_empty_profile_and_the_local_repository() {
        let mut line = rv_config::maven_config::CommandLine::default();
        line.profiles = strings(&["", "ci"]);
        line.defines = strings(&[
            "maven.repo.local=/tmp/m2",
            "maven.repo.local =/tmp/m2",
            "maven.repo.local.tail=/x",
            "maven.repo.local.header=short",
            "k=v",
            "k=a1b2c3d4e5",
            "k=true",
            "=flag",
        ]);
        assert_eq!(
            shown_options(&line),
            [
                "-Pci",
                "-Dmaven.repo.local.header=<value>",
                "-Dk=<value>",
                "-Dk=<value>",
                "-Dk=true",
                "-D=flag"
            ]
        );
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
    fn the_rerun_names_profiles_defines_and_targets_never_a_secret_value() {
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
                "-Dtoolchain.skip=true",
                "clean",
                "test",
                "spotless:check",
                "-q",
                "--",
                "-weird",
            ]),
            "raeva sync -Pci -Dtoken=<value> -DskipTests -Dtoolchain.skip=true -s s.xml --build verify \
             clean test spotless:check"
        );
        assert_eq!(rerun(&[]), "raeva sync --build <phase>");
        assert_eq!(
            rerun(&["test", "--encrypt-password", "alpha:beta", "-B", "a:b"]),
            "raeva sync --build test a:b"
        );
    }
}
