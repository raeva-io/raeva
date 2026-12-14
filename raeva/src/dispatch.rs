use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgAction, ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use tracing_subscriber::filter::{FilterExt, LevelFilter, filter_fn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use rv_config::maven_config::CommandLine;

use crate::commands;
use crate::error::Result;
use crate::output::{Mode, Output, Report};
use crate::session::Session;

/// The help heading of the options every command takes, so a command's own
/// options come first.
const GLOBAL: &str = "Global Options";

#[derive(Debug, Parser)]
#[command(
    name = "raeva",
    bin_name = "raeva",
    version,
    about = "A lockfile companion for Maven. Start with 'raeva sync --build test' beside your pom.xml."
)]
pub(crate) struct Cli {
    #[arg(
        long,
        short = 'C',
        value_name = "PATH",
        default_value = ".",
        global = true,
        help_heading = GLOBAL,
        help = "The project directory, which holds the root pom.xml"
    )]
    pub project_root: PathBuf,
    #[arg(
        long,
        short = 'v',
        action = ArgAction::Count,
        global = true,
        help_heading = GLOBAL,
        help = "Show more output for debugging (repeatable; set RUST_LOG to override verbosity entirely)"
    )]
    pub verbose: u8,
    #[arg(
        long,
        short = 'q',
        global = true,
        help_heading = GLOBAL,
        help = "Show only essential output (no spinners or progress bars)"
    )]
    pub quiet: bool,
    #[arg(
        long,
        global = true,
        help_heading = GLOBAL,
        help = "Produce machine-readable JSON output (implies --quiet)"
    )]
    pub json: bool,
    #[arg(
        long,
        global = true,
        help_heading = GLOBAL,
        help = "Use cached data and file repositories only; commands that need the network fail"
    )]
    pub offline: bool,
    #[command(subcommand)]
    pub command: Commands,
}

// The `mvn` options every command takes. Each command level gets its own
// copy instead of a global argument, whose values clap keeps from one level
// only, and `maven_options` joins them in order. A `///` comment here would
// become the `about` of every command.
#[derive(Debug, Args)]
#[command(next_help_heading = GLOBAL, next_display_order = 100)]
struct MavenArgs {
    #[arg(
        long,
        short = 's',
        value_name = "FILE",
        value_parser = clap::builder::NonEmptyStringValueParser::new(),
        help = "Read this Maven settings file instead of ~/.m2/settings.xml, as mvn -s does"
    )]
    settings: Vec<String>,
    #[arg(
        long = "activate-profiles",
        short = 'P',
        value_name = "IDS",
        help = "Activate Maven profiles, or deactivate one written !id, as mvn -P does (repeatable)"
    )]
    profiles: Vec<String>,
    #[arg(
        long = "define",
        short = 'D',
        value_name = "NAME=VALUE",
        help = "Set a Maven user property, as mvn -D does (repeatable)"
    )]
    defines: Vec<String>,
}

/// `command` and its subcommands with [`MavenArgs`], but for `mvn`, after
/// which every argument is Maven's.
fn with_maven_args(command: clap::Command) -> clap::Command {
    match command.get_name() {
        "mvn" => command,
        _ => MavenArgs::augment_args(command).mut_subcommands(with_maven_args),
    }
}

/// The `-D`, `-P` and `-s` values of every command level, outermost first,
/// which is the order they were given in.
pub(crate) fn maven_options(matches: &ArgMatches) -> Result<CommandLine> {
    let mut options = MavenArgs {
        settings: Vec::new(),
        profiles: Vec::new(),
        defines: Vec::new(),
    };
    let mut level = Some(matches);
    while let Some(matches) = level {
        if let Ok(args) = MavenArgs::from_arg_matches(matches) {
            options.settings.extend(args.settings);
            options.profiles.extend(args.profiles);
            options.defines.extend(args.defines);
        }
        level = (matches.subcommand())
            .filter(|(name, _)| *name != "mvn")
            .map(|(_, matches)| matches);
    }
    CommandLine::new(options.defines, options.profiles, options.settings)
        .map_err(|err| crate::error::CliError::Usage(format!("invalid -D, -P or -s option: {err}")))
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Preview dependencies and version differences without writing project files
    ///
    /// Resolves the POMs for this machine and any configured JDKs. Uses the
    /// normal repositories and cache. Ignores existing lock pins and skips
    /// build plugins. Does not run Maven or upload a report.
    Try {
        /// Preview these OS and architecture pairs (e.g. linux-x86_64,macos-aarch64)
        #[arg(long, value_name = "OS-ARCH", value_delimiter = ',', value_parser = commands::parse_platform)]
        platforms: Vec<rv_lock::Platform>,
    },
    /// Resolve dependencies, download artifacts, and update raeva.lock
    Sync(commands::SyncArgs),
    /// Export lockfile artifacts to the Maven local repository
    ExportM2(commands::ExportM2Args),
    /// Show the dependency tree from raeva.lock
    Tree(commands::TreeArgs),
    /// Explain why raeva.lock includes a dependency
    Why(commands::WhyArgs),
    /// Check the project setup, the store and repository access
    Doctor(commands::DoctorArgs),
    /// Inspect, compare or verify raeva.lock
    Lock(commands::LockArgs),
    /// Read projects and package usage from raeva Cloud's dependency inventory
    Cloud(commands::cloud::CloudArgs),
    /// Check raeva.lock, then run the project's Maven offline from it
    Mvn(commands::MvnArgs),
    /// Export the locked checksums to .mvn/checksums/ for Maven's Trusted Checksums
    ExportChecksums(commands::ExportChecksumsArgs),
    /// Scan locked dependencies for known vulnerabilities
    Vuln(Box<commands::VulnArgs>),
    /// Generate a software bill of materials from raeva.lock
    Sbom(commands::SbomArgs),
    /// Save the locked files for a CI cache, or restore them checked against their pins
    Seed(commands::SeedArgs),
    /// Manage the store of downloaded files that projects share
    Store(commands::StoreArgs),
}

pub(crate) fn command() -> clap::Command {
    with_maven_args(Cli::command())
        .long_about([LONG_ABOUT, crate::DOCS, "offline-builds.md"].concat())
}

const LONG_ABOUT: &str = "Raeva reads your existing pom.xml and writes raeva.lock, which pins every artifact, POM, \
         parent and BOM by SHA-256. Maven still runs the build.\n\n\
         Quick start:\n  \
         raeva try                Preview your dependency graph without writing project files\n  \
         raeva sync --build test  Lock the dependencies and the plugins every lifecycle phase binds\n  \
         raeva mvn test           Check raeva.lock, then run Maven offline from it\n  \
         raeva sync               Resolve dependencies and write raeva.lock, without --build\n  \
         raeva sync --frozen      Fail when raeva.lock is out of date, as in CI\n  \
         raeva doctor             Check the platforms, the CI check and the plugins\n\n\
         What plugins download while they run, such as a formatter's own jars, needs a \
         recording: raeva runs the build once, online, and pins what it downloaded:\n  \
         raeva sync -DskipTests --build package --record\n  \
         raeva mvn -DskipTests package\n\n\
         Without plugin locking, raeva export-m2 exports the locked dependencies to a \
         repository of their own for an offline Maven build: ";

/// Maven's reactor selection reaches clap as an unknown `-p` or `-a`, so
/// the error gets a tip that says why raeva takes none.
fn with_reactor_selection_tip(mut err: clap::Error) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    const SELECTIONS: [&str; 6] = [
        "-pl",
        "--projects",
        "-am",
        "--also-make",
        "-amd",
        "--also-make-dependents",
    ];
    let selects = std::env::args_os().skip(1).any(|arg| {
        let arg = arg.to_string_lossy();
        let name = arg.split_once('=').map_or(&*arg, |(name, _)| name);
        SELECTIONS.contains(&name)
    });
    if err.kind() != ErrorKind::UnknownArgument || !selects {
        return err;
    }
    let mut tips = match err.get(ContextKind::Suggested) {
        Some(ContextValue::StyledStrs(tips)) => tips.clone(),
        _ => Vec::new(),
    };
    tips.push(
        "raeva locks the whole reactor and takes no -pl, -am or -amd; tree, why, vuln, sbom \
         and lock verify take --module to report on one module"
            .into(),
    );
    err.insert(ContextKind::Suggested, ContextValue::StyledStrs(tips));
    err
}

/// Maven's options after `sync --build` reach clap, which refuses them
/// before `--build` reads them, so the error of a command line `args` that
/// refuses such an option, or `--build` left without a value, gets a tip
/// that says where they go.
fn with_build_tip(mut err: clap::Error, args: &[OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let args: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
    let Some(build) = args
        .iter()
        .position(|arg| *arg == "--build" || arg.starts_with("--build="))
    else {
        return err;
    };
    let refused = match (err.kind(), err.get(ContextKind::InvalidArg)) {
        // The argument clap refused is one after --build, not one before
        // it; for a cluster such as `-fae` clap names one letter of it.
        (ErrorKind::UnknownArgument, Some(ContextValue::String(refused))) => {
            let names = |arg: &std::borrow::Cow<'_, str>| {
                // A cluster of flags, not -D, -P or -s, which take a value.
                let cluster = arg.strip_prefix('-').filter(|rest| {
                    !rest.starts_with(['-', 'D', 'P', 's'])
                        && rest.bytes().all(|b| b.is_ascii_alphabetic())
                });
                arg.starts_with(refused.as_str())
                    || (refused.len() == 2
                        && refused.starts_with('-')
                        && cluster.is_some_and(|rest| rest.contains(&refused[1..])))
            };
            !args[..build].iter().any(names) && args[build + 1..].iter().any(names)
        }
        (ErrorKind::InvalidValue, Some(ContextValue::String(arg))) => arg.starts_with("--build"),
        _ => false,
    };
    if !args[..build].iter().any(|arg| *arg == "sync") || !refused {
        return err;
    }
    let mut tips = match err.get(ContextKind::Suggested) {
        Some(ContextValue::StyledStrs(tips)) => tips.clone(),
        _ => Vec::new(),
    };
    tips.push(
        "--build takes phases and plugin goals only: give -P, -D and -s to raeva itself, as in \
         'raeva sync -Pci --build test', and Maven's other options to 'raeva mvn'"
            .into(),
    );
    err.insert(ContextKind::Suggested, ContextValue::StyledStrs(tips));
    err
}

/// The command line split at `mvn`: what clap reads, then what goes to
/// Maven, every argument after `mvn` but a lone `-h` or `--help`, which
/// asks for raeva's help.
fn split_at_mvn(command: &mut clap::Command, args: &mut Vec<OsString>) -> Option<Vec<OsString>> {
    if !args.iter().skip(1).any(|arg| arg == "mvn") {
        return None;
    }
    command.build();
    let takes_value = |found: &dyn Fn(&clap::Arg) -> bool| {
        (command.get_arguments())
            .find(|arg| found(arg))
            .is_some_and(|arg| arg.get_action().takes_values())
    };
    // How many tokens `token` takes: an option and its value apart, or one
    // that holds it, as `--name=value`, `-Cdir` or the clustered `-qC dir`.
    let width = |token: &str| -> usize {
        if let Some(long) = token.strip_prefix("--") {
            let takes = takes_value(&|arg| arg.get_long() == Some(long));
            return match takes && !long.contains('=') {
                true => 2,
                false => 1,
            };
        }
        let mut shorts = token.chars().skip(1);
        while let Some(short) = shorts.next() {
            if takes_value(&|arg| arg.get_short() == Some(short)) {
                return 1 + usize::from(shorts.next().is_none());
            }
        }
        1
    };
    let mut index = 1;
    while let Some(arg) = args.get(index) {
        let Some(token) = arg.to_str() else { break };
        if token == "--" {
            break;
        }
        if token.starts_with('-') && token.len() > 1 {
            index += width(token);
            continue;
        }
        if token != "mvn" {
            break;
        }
        let mut tail = args.split_off(index + 1);
        if tail.len() == 1 && (tail[0] == "-h" || tail[0] == "--help") {
            args.append(&mut tail);
        }
        return Some(tail);
    }
    None
}

/// Exit with clap's `err`, which quotes what was typed before any command
/// runs: an argument may be the raeva Cloud token or a URL with a password.
/// Help and version, which quote nothing typed, print as they are.
fn exit_masked(err: clap::Error, args: &[OsString]) -> ! {
    use clap::error::ErrorKind;
    if !err.use_stderr() || err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        err.exit()
    }
    commands::cloud::token_from_env();
    let text = shown_clap_text(&err.render().to_string(), args);
    use std::io::Write;
    let _ = std::io::stderr().write_all(crate::output::secrets::redact_secrets(&text).as_bytes());
    std::process::exit(err.exit_code());
}

/// `text`, clap's message for `args`, with no argument in it that a
/// command to paste would not show, or else a message that shows none.
fn shown_clap_text(text: &str, args: &[OsString]) -> String {
    let args: Vec<String> = (args.iter().skip(1))
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    crate::output::shown::shown_clap_text(text, &args).unwrap_or_else(|| {
        "error: raeva cannot run with these arguments, which this message does not quote as \
         one may hold a secret; see 'raeva --help'\n"
            .to_string()
    })
}

/// clap's `err` for `args`, raeva's own arguments: with `--json` among
/// them, a failure with exit 2 whose envelope has clap's message and tips,
/// else clap's text on stderr, as [`exit_masked`] prints it.
fn refused(err: clap::Error, args: &[OsString]) -> (Result<Report>, Output, Option<Session>) {
    use clap::error::ErrorKind;
    let json = (args.iter().skip(1))
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    if !json
        || !err.use_stderr()
        || err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    {
        exit_masked(err, args)
    }
    commands::cloud::token_from_env();
    let text = shown_clap_text(&err.render().to_string(), args);
    let parts: Vec<&str> = (text.split("\n\n").map(str::trim))
        .filter(|part| {
            !(part.is_empty()
                || part.starts_with("Usage:")
                || part.starts_with("For more information"))
        })
        .collect();
    let message = parts.join("\n");
    let message = message.strip_prefix("error: ").unwrap_or(&message);
    (
        Err(crate::error::CliError::Usage(message.to_string())),
        Output::new(Mode::Json, String::new(), false),
        None,
    )
}

pub(crate) fn raeva() -> impl Future<Output = (Result<Report>, Output, Option<Session>)> {
    let mut args = std::env::args_os().collect();
    let mut cli = command();
    let maven_tail = split_at_mvn(&mut cli, &mut args);
    let matches = match cli.try_get_matches_from(&args) {
        Err(err) if !err.use_stderr() => err.exit(),
        parsed => parsed,
    };
    dispatch(args, maven_tail, matches)
}

async fn dispatch(
    args: Vec<OsString>,
    maven_tail: Option<Vec<OsString>>,
    matches: std::result::Result<ArgMatches, clap::Error>,
) -> (Result<Report>, Output, Option<Session>) {
    // raeva's own arguments, before any `mvn`, for a command to paste.
    let typed: Option<Vec<String>> = (args.iter().skip(1))
        .take(
            args.len()
                .saturating_sub(1 + usize::from(maven_tail.is_some())),
        )
        .map(|arg| arg.to_str().map(str::to_string))
        .collect();
    let mut matches = match matches {
        Ok(matches) => matches,
        Err(err) => {
            return refused(
                with_build_tip(with_reactor_selection_tip(err), &args),
                &args,
            );
        }
    };
    if let Err(err) = commands::vuln::refuse_scan_options(&matches) {
        let mut command = command();
        command.build();
        return refused(
            err.format(command.find_subcommand_mut("vuln").expect("vuln")),
            &args,
        );
    }
    // A command to paste repeats `typed` only where raeva's own reading of
    // it finds the -D values clap found.
    let typed = typed.filter(|typed| {
        maven_options(&matches)
            .is_ok_and(|line| crate::output::shown::raeva_defines(typed) == line.defines)
    });
    let maven_options = match &maven_tail {
        Some(tail) => commands::mvn::maven_options(&matches, tail),
        None => maven_options(&matches),
    };
    let default_root =
        matches.value_source("project_root") == Some(clap::parser::ValueSource::DefaultValue);
    if !default_root
        && !rv_config::project_dir_unshown()
        && let Some(dir) = matches.get_one::<PathBuf>("project_root")
    {
        crate::output::show_project_dir(dir);
    }
    let subcommand = matches
        .subcommand()
        .map(|(name, args)| match args.subcommand_name() {
            Some(nested) => format!("{name} {nested}"),
            None => name.to_string(),
        })
        .unwrap_or_default();
    let mut cli = match Cli::from_arg_matches_mut(&mut matches) {
        Ok(cli) => cli,
        Err(err) => return refused(err.format(&mut command()), &args),
    };
    if let (Commands::Mvn(args), Some(tail)) = (&mut cli.command, maven_tail) {
        args.args = (tail.into_iter())
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
    }
    if let Ok(line) = &maven_options {
        let mut given = crate::output::Given {
            options: commands::mvn::shown_named(line),
            withheld: commands::mvn::withheld_names(line),
            command: subcommand.clone(),
            ..Default::default()
        };
        if let Commands::Try { platforms } | Commands::Sync(commands::SyncArgs { platforms, .. }) =
            &cli.command
            && !platforms.is_empty()
        {
            let pairs: Vec<_> = platforms.iter().map(rv_lock::Platform::os_arch).collect();
            given.platforms = Some(format!("--platforms {}", pairs.join(",")));
        }
        match &cli.command {
            Commands::Mvn(args) => given.maven = commands::mvn::shown_maven(&args.args),
            Commands::Sync(args) if args.no_build => given.build.push("--no-build".to_string()),
            Commands::Sync(args) if !args.build.is_empty() => {
                given.build.push("--build".to_string());
                given.build.extend((args.build.iter()).map(|target| {
                    commands::util::shell_word(&crate::output::shown::shown_argument(target))
                }));
                if args.record {
                    given.build.push("--record".to_string());
                }
            }
            _ => {}
        }
        crate::output::show_given(given);
    }
    let output = Output::new(
        if cli.json {
            Mode::Json
        } else {
            Mode::Human { quiet: cli.quiet }
        },
        subcommand,
        cli.verbose > 0,
    );
    init_tracing(cli.verbose, &output);
    {
        let output = output.clone();
        rv_store::on_gc_wait(move |store| {
            output.step(&format!(
                "Waiting for 'raeva store gc' to finish with the store at {}...",
                store.display()
            ));
        });
    }

    let session = match maven_options.and_then(|maven_options| {
        Session::with_options(
            &cli.project_root,
            cli.offline,
            maven_options,
            output.clone(),
        )
    }) {
        Ok(session) => session,
        Err(err) => return (Err(err), output, None),
    };
    if default_root
        && matches!(cli.command, Commands::Try { .. })
        && let Some((root, _)) = enclosing_project(session.project_root())
    {
        let command = crate::output::command_line_at(&root, "try");
        let err = crate::error::CliError::Usage(format!(
            "run '{command}' to preview the whole Maven project"
        ));
        return (Err(err), output, Some(session));
    }
    if default_root && let Commands::Sync(args) = &cli.command {
        let root = session.project_root();
        let below = (!root.join("pom.xml").is_file())
            .then(|| enclosing_project(root))
            .flatten()
            .map(|(project, _)| project);
        let refused = commands::sync::refuse_module_directory(
            root,
            below.as_deref(),
            typed.as_deref(),
            args.frozen,
        );
        if let Err(err) = refused {
            return (Err(err), output, Some(session));
        }
    }
    if default_root && let Commands::Doctor(args) = &mut cli.command {
        args.module_of = commands::sync::enclosing_reactor(session.project_root());
    }
    let mvn = match &cli.command {
        Commands::Mvn(args) => Some(args.args.clone()),
        _ => None,
    };
    // Keep the largest command future out of the runtime's block_on stack.
    // In debug builds a plugin sync otherwise overflows 8 MiB on Windows.
    let mut result = Box::pin(run_command(cli.command, &session)).await;
    let failure = match &mut result {
        Err(err) => Some(err),
        Ok(report) => report.failure_mut(),
    };
    if let Some(err) = failure
        && default_root
    {
        name_the_reactor(
            err,
            session.project_root(),
            mvn.as_deref(),
            typed.as_deref(),
        );
    }
    (result, output, Some(session))
}

/// The project's own raeva.lock is missing; the dependencies of a module
/// directory, or of a directory below one, are in the enclosing reactor's,
/// and those of a directory below a project root in that project's. `mvn`
/// holds the Maven arguments of `raeva mvn`, whose hint then names the build
/// there in place of the sync --build a module directory refuses, and
/// `typed` raeva's own arguments.
fn name_the_reactor(
    err: &mut crate::error::CliError,
    root: &std::path::Path,
    mvn: Option<&[String]>,
    typed: Option<&[String]>,
) {
    use crate::error::{CliError, EnclosingProject};
    let working = std::env::current_dir()
        .ok()
        .map(|dir| rv_fs::plain_path(&dir));
    let canonical = resolved(root);
    let found = || {
        let (root, module) = enclosing_project(root)?;
        let locked = root.join("raeva.lock").is_file();
        let hint = match (mvn, locked, working.as_deref()) {
            (Some(args), true, Some(here)) => Some(
                match commands::mvn::command_in(
                    &root,
                    here,
                    typed.unwrap_or_default(),
                    args,
                    module.as_deref(),
                ) {
                    Ok(Some(command)) => format!("Run '{command}'"),
                    Err(hint) => hint,
                    Ok(None) => format!(
                        "Run this command again with -C {} before 'mvn'{}",
                        commands::util::path_word(&root, crate::commands::util::Shell::HERE),
                        match &module {
                            Some(module) =>
                                format!(" and -pl {} after it", commands::util::shell_word(module)),
                            None => String::new(),
                        }
                    ),
                },
            ),
            (Some(args), false, Some(here)) => Some(commands::mvn::locks_build(
                &commands::mvn::build_command_in(&root, here, args),
            )),
            (Some(_), _, None) | (None, true, _) => None,
            (None, false, _) => Some(crate::error::sync_creates_lock(&format!(
                "raeva -C {} sync",
                commands::util::path_word(&root, crate::commands::util::Shell::HERE)
            ))),
        };
        let project = EnclosingProject {
            root,
            module: module.is_some(),
            locked,
            rerun: mvn.is_some() && hint.is_some(),
        };
        Some((project, hint))
    };
    // Below the project's root, where there is no pom.xml, a command that
    // reads the lock is refused as a sync there is.
    let below = || {
        if root.join("pom.xml").is_file() {
            return None;
        }
        let (project, module) = enclosing_project(root)?;
        let locked = project.join("raeva.lock").is_file();
        let at = commands::util::path_word(&project, crate::commands::util::Shell::HERE);
        let again = || format!("run this command again with -C {at}");
        let advice = match (mvn, working.as_deref()) {
            (Some(args), Some(here)) if locked => {
                let typed = typed.unwrap_or_default();
                match commands::mvn::command_in(&project, here, typed, args, module.as_deref()) {
                    Ok(Some(command)) => format!("run '{command}'"),
                    Ok(None) => format!(
                        "{} before 'mvn'{}",
                        again(),
                        match &module {
                            Some(module) =>
                                format!(" and -pl {} after it", commands::util::shell_word(module)),
                            None => String::new(),
                        }
                    ),
                    Err(hint) => hint,
                }
            }
            (Some(args), Some(here)) => format!(
                "run '{}' to create one",
                commands::mvn::build_command_in(&project, here, args)
            ),
            _ if locked => {
                match typed.and_then(|typed| commands::sync::rerun_in(&project, typed, true)) {
                    Some(command) => format!("run '{command}'"),
                    None => again(),
                }
            }
            _ => format!("run 'raeva -C {at} sync' to create one"),
        };
        Some(commands::sync::part_of_project(&project, locked, &advice))
    };
    match err {
        CliError::VulnerabilityScan(cause) => {
            name_the_reactor(cause, root, mvn, typed);
            if matches!(**cause, CliError::Usage(_)) {
                *err = std::mem::replace(&mut **cause, CliError::Internal(String::new()));
            }
        }
        CliError::LockfileMissing {
            path,
            sync_creates,
            project,
        } if *sync_creates
            || (path.ends_with("raeva.lock") && path.parent().and_then(resolved) == canonical) =>
        {
            if let Some(refusal) = below() {
                *err = refusal;
                return;
            }
            let (found, hint) = found().unzip();
            *project = found;
            if let Some(hint) = hint.flatten() {
                let cause = std::mem::replace(err, CliError::Internal(String::new()));
                *err = CliError::WithHint {
                    cause: Box::new(cause),
                    hint,
                };
            }
        }
        CliError::WithHint { cause, .. }
            if mvn.is_some() && matches!(**cause, CliError::LockfileMissing { .. }) =>
        {
            if let Some(refusal) = below() {
                *err = refusal;
                return;
            }
            let CliError::WithHint { cause, hint: shown } = err else {
                return;
            };
            if let (Some(_), CliError::LockfileMissing { project, .. }) = (mvn, &mut **cause)
                && let Some((found, Some(hint))) = found()
            {
                *shown = hint;
                *project = Some(found);
            }
        }
        _ => {}
    }
}

/// `path` resolved, in the spelling [`commands::sync::enclosing_reactor`]
/// returns: a path longer than Windows' `MAX_PATH` resolves to a verbatim
/// `\\?\` one, which compares with the plain spelling of the same
/// directory as another path.
fn resolved(path: &std::path::Path) -> Option<std::path::PathBuf> {
    std::fs::canonicalize(path)
        .ok()
        .map(|path| rv_fs::plain_path(&path))
}

/// The root of the project `root` is part of but not the root of, and the
/// module path from that root where `root` is in one of its modules: the
/// reactor that lists the nearest pom.xml as a module, or the project whose
/// `src` holds `root`.
fn enclosing_project(root: &std::path::Path) -> Option<(std::path::PathBuf, Option<String>)> {
    let here = resolved(root)?;
    let nearest = (here.ancestors()).find(|dir| dir.join("pom.xml").is_file())?;
    let (project, module) = match commands::sync::enclosing_reactor(nearest) {
        Some(reactor) => (reactor, true),
        None if here.starts_with(nearest.join("src")) => (nearest.to_path_buf(), false),
        None => return None,
    };
    if !part_of(&here, &project, nearest) {
        return None;
    }
    let module = match module {
        true => {
            let below = nearest.strip_prefix(&project).ok()?.components();
            let words: Option<Vec<&str>> = below.map(|part| part.as_os_str().to_str()).collect();
            Some(words?.join("/"))
        }
        false => None,
    };
    Some((rv_fs::plain_path(&project), module))
}

/// Whether `here` is part of the project in `root`, whose `nearest`
/// pom.xml is the one closest to `here`: both POMs read as POMs, and `root`
/// is neither the home directory nor above it, nor above the checkout
/// `here` is in.
fn part_of(here: &std::path::Path, root: &std::path::Path, nearest: &std::path::Path) -> bool {
    let reads = |dir: &std::path::Path| {
        (rv_config::read_project_input(&dir.join("pom.xml")).ok()).is_some_and(|bytes| {
            (rv_maven_model::decode_pom(&bytes).ok())
                .is_some_and(|text| rv_maven_model::Pom::parse(&text).is_ok())
        })
    };
    let home = std::env::home_dir().and_then(|home| resolved(&home));
    let checkout = (here.ancestors()).find(|dir| {
        [".git", ".hg", ".svn"]
            .iter()
            .any(|name| dir.join(name).exists())
    });
    reads(root)
        && reads(nearest)
        && !home.is_some_and(|home| home.starts_with(root))
        && checkout.is_none_or(|checkout| root.starts_with(checkout))
}

async fn run_command(command: Commands, session: &Session) -> Result<Report> {
    match command {
        Commands::Cloud(args) => commands::cloud::run(&args, session).await,
        Commands::Try { platforms } => commands::sync::preview::run(session, &platforms).await,
        Commands::Sync(args) => commands::sync::run(&args, session).await,
        Commands::ExportM2(args) => commands::export_m2::run(&args, session).await,
        Commands::Tree(args) => blocking(session, "tree", args, commands::tree::run).await,
        Commands::Why(args) => blocking(session, "why", args, commands::why::run).await,
        Commands::Doctor(args) => commands::doctor::run(&args, session).await,
        Commands::Lock(args) => commands::lock_verify::run(&args, session).await,
        Commands::Mvn(args) => commands::mvn::run(&args, session).await,
        Commands::ExportChecksums(args) => {
            blocking(
                session,
                "export-checksums",
                args,
                commands::export_checksums::run,
            )
            .await
        }
        Commands::Vuln(args) => commands::vuln::run(&args, session).await,
        Commands::Sbom(args) => blocking(session, "sbom", args, commands::sbom::run).await,
        Commands::Seed(args) => commands::seed::run(&args, session).await,
        Commands::Store(args) => commands::store_gc::run(&args, session).await,
    }
}

/// Run a command that reads files only on a blocking worker, so its std::fs
/// reads don't park the runtime's IO thread.
async fn blocking<A: Send + 'static>(
    session: &Session,
    what: &str,
    args: A,
    run: fn(&A, &Session) -> Result<Report>,
) -> Result<Report> {
    session
        .blocking(what, move |session| run(&args, session))
        .await
}

fn init_tracing(verbosity: u8, output: &Output) {
    let json_mode = output.is_json();
    // In JSON mode without an explicit verbose flag, suppress tracing output
    // entirely so structured `warn!`/`info!` lines from library crates never
    // bleed onto stderr next to the single JSON envelope on stdout. Verbose
    // still wins so operators can debug `--json -v` runs. An explicit
    // `RUST_LOG` also wins, preserving the existing escape hatch.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        let level = match (json_mode, verbosity) {
            (true, 0) => "off",
            // The platform verifier logs each rejected certificate at error
            // level; the command's own error already names the TLS cause.
            (_, 0) => "warn,rustls_platform_verifier=off",
            (_, 1) => "info",
            // Libraries log the hosts and URLs they connect to, which a
            // mirror's URL may take a secret into, unmasked; raeva's own
            // crates mask them. The libraries stay at info.
            (_, 2) => "info,raeva=debug,rv_=debug",
            _ => "info,raeva=trace,rv_=trace",
        };
        EnvFilter::new(level)
    });

    // The log goes to stderr, keeping stdout for command results. Warnings
    // with a `sec_code` are printed in the summary at exit; printing them
    // here as well would show each twice.
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(output.color())
        .with_writer(output.stderr_writer())
        .with_filter(filter.and(filter_fn(|meta| meta.fields().field("sec_code").is_none())));

    // Carries its own WARN filter so `sec_code` events still reach the
    // JSON envelope when the fmt layer is set to `off` in `--json` mode.
    let warn_layer = output.warning_layer().with_filter(LevelFilter::WARN);

    let _ = tracing_subscriber::registry()
        .with(fmt_layer)
        .with(warn_layer)
        .try_init();
}
