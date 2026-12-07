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
    about = "A lockfile companion for Maven projects"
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
         raeva sync --build test  Lock the dependencies and the plugins every lifecycle phase binds\n  \
         raeva mvn test           Check raeva.lock, then run Maven offline from it\n  \
         raeva sync               Resolve dependencies and write raeva.lock, without --build\n  \
         raeva sync --frozen      Fail when raeva.lock is out of date, as in CI\n  \
         raeva doctor             Check the platforms, the CI check and the plugins\n\n\
         What plugins download while they run, such as a formatter's own jars, needs a \
         recording: raeva runs the build once, online, and pins what it downloaded:\n  \
         raeva sync -DskipTests --build package --record\n  \
         raeva mvn -DskipTests package\n\n\
         Without plugin locking, export the locked dependencies to a repository of their own \
         and fill another with Maven's plugins:\n  \
         offline=\"$(mktemp -d \"${TMPDIR:-/tmp}/raeva-offline.XXXXXX\")\"\n  \
         raeva export-m2 --m2-path \"$offline/deps\"\n  \
         mvn \"-Dmaven.repo.local=$offline/plugins\" -DskipTests package\n  \
         mvn -o \"-Dmaven.repo.local=$offline/deps\" \
         \"-Dmaven.repo.local.tail=$offline/plugins\" -DskipTests package\n\n\
         Run them at the project root. Keep the repositories outside the checkout, which build \
         checks may scan, and use them for this checkout alone. PowerShell and CI: ";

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
fn with_build_tip(mut err: clap::Error, args: &[std::ffi::OsString]) -> clap::Error {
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
fn split_at_mvn(
    args: Vec<std::ffi::OsString>,
) -> (Vec<std::ffi::OsString>, Option<Vec<std::ffi::OsString>>) {
    let mut command = command();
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
        let shorts: Vec<char> = token.chars().skip(1).collect();
        for (at, &short) in shorts.iter().enumerate() {
            if takes_value(&|arg| arg.get_short() == Some(short)) {
                return match at + 1 == shorts.len() {
                    true => 2,
                    false => 1,
                };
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
        let mut tail = args[index + 1..].to_vec();
        let mut head = args[..=index].to_vec();
        if tail.len() == 1 && ["-h", "--help"].iter().any(|help| tail[0] == *help) {
            head.append(&mut tail);
        }
        return (head, Some(tail));
    }
    (args, None)
}

/// Exit with clap's `err`, which quotes what was typed before any command
/// runs: an argument may be the raeva Cloud token or a URL with a password.
/// Help and version, which quote nothing typed, print as they are.
fn exit_masked(err: clap::Error) -> ! {
    use clap::error::ErrorKind;
    if !err.use_stderr() || err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        err.exit()
    }
    commands::lock_push::token_from_env();
    let text = err.render().to_string();
    if let std::borrow::Cow::Owned(masked) = crate::output::secrets::redact_secrets(&text) {
        use std::io::Write;
        let _ = std::io::stderr().write_all(masked.as_bytes());
        std::process::exit(err.exit_code());
    }
    err.exit()
}

pub(crate) async fn raeva() -> (Result<Report>, Output, Option<Session>) {
    let (args, maven_tail) = split_at_mvn(std::env::args_os().collect());
    let mut matches = command()
        .try_get_matches_from(&args)
        .unwrap_or_else(|err| exit_masked(with_build_tip(with_reactor_selection_tip(err), &args)));
    if let Err(err) = commands::vuln::refuse_scan_options(&matches) {
        let mut command = command();
        command.build();
        exit_masked(err.format(command.find_subcommand_mut("vuln").expect("vuln")));
    }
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
    let mut cli = Cli::from_arg_matches_mut(&mut matches)
        .unwrap_or_else(|err| exit_masked(err.format(&mut command())));
    if let (Commands::Mvn(args), Some(tail)) = (&mut cli.command, maven_tail) {
        args.args = (tail.into_iter())
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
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
    if default_root && matches!(cli.command, Commands::Sync(_)) {
        let refused = commands::sync::refuse_module_directory(session.project_root());
        if let Err(err) = refused {
            return (Err(err), output, Some(session));
        }
    }
    let mut result = run_command(cli.command, &session).await;
    let failure = match &mut result {
        Err(err) => Some(err),
        Ok(report) => report.failure_mut(),
    };
    if let Some(err) = failure
        && default_root
    {
        name_the_reactor(err, session.project_root());
    }
    (result, output, Some(session))
}

/// The project's own raeva.lock is missing; a module directory's
/// dependencies are in the enclosing reactor's.
fn name_the_reactor(err: &mut crate::error::CliError, root: &std::path::Path) {
    use crate::error::CliError;
    match err {
        CliError::VulnerabilityScan(cause) => name_the_reactor(cause, root),
        CliError::LockfileMissing {
            sync_creates: true,
            reactor,
            ..
        } => *reactor = commands::sync::enclosing_reactor(root),
        _ => {}
    }
}

async fn run_command(command: Commands, session: &Session) -> Result<Report> {
    match command {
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
