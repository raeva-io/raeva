//! Everything raeva prints. One [`Output`] per run, made from the global flags
//! and carried by the [`crate::session::Session`], holds the output mode,
//! the colour decision, the run's warnings and its progress bars. Commands
//! return a [`Report`], and [`Output::finish`] prints it, the warnings and
//! the error, if any, in the run's mode.

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;

use indicatif::MultiProgress;

use crate::commands::util::Shell;
use crate::error::{CliError, Diagnostic, ExitStatus, HintEnv};

mod escape;
mod human;
mod progress;
mod report;
pub(crate) mod secrets;
pub(crate) mod shown;
mod table;
mod warnings;

pub(crate) use escape::{inline_text, is_bidi_control, json_document, terminal_text};
#[cfg(test)]
pub(crate) use human::testing;
pub(crate) use human::{Human, Style};
pub(crate) use progress::ProgressReporter;
pub(crate) use report::{CommandOutput, Report};
pub(crate) use secrets::redact_secrets_in_json;
pub(crate) use table::{Table, stdout_width};
pub(crate) use warnings::{Warning, WarningCode, WarningCollector, WarningCollectorLayer};

use report::Body;

/// The `-C` this run was given, as written.
static PROJECT_DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Repeats `dir`, the `-C` this run was given, in the commands it prints.
pub(crate) fn show_project_dir(dir: &std::path::Path) {
    let _ = PROJECT_DIR.set(dir.to_path_buf());
}

/// `command`, to run in the project directory, as one to paste where this
/// run was given `-C`: run there, and back here after.
pub(crate) fn in_project_dir(command: &str) -> String {
    let Some(dir) = PROJECT_DIR.get() else {
        return command.to_string();
    };
    let dir = crate::commands::util::path_word(dir, Shell::HERE);
    match Shell::HERE {
        // cmd and PowerShell 7 both read this, and Windows PowerShell
        // refuses the `&&`.
        Shell::Windows => format!("pushd {dir} && {command} && popd"),
        Shell::Posix => format!("(cd {dir} && {command})"),
    }
}

pub(crate) use rv_config::maven_config::WITHHELD;

/// What this run was given that selects what raeva resolves, which the
/// commands it prints repeat, so that pasted they act on the same inputs.
#[derive(Debug, Default)]
pub(crate) struct Given {
    /// Its `-P`, `-D` and `-s` options as a command to paste shows them,
    /// each with the name of the `-D` it sets, if it is one.
    pub(crate) options: Vec<(Option<String>, String)>,
    /// The names of the `-D` options whose value those commands show as
    /// [`WITHHELD`].
    pub(crate) withheld: Vec<String>,
    /// The Maven arguments of `raeva mvn`, shown so, which a bare
    /// `raeva mvn` it prints repeats.
    pub(crate) maven: Option<Vec<String>>,
    /// The `--platforms` option of `raeva sync` or `raeva try`.
    pub(crate) platforms: Option<String>,
    /// The `--no-build` switch or `--build` with its goals and optional `--record`.
    pub(crate) build: Vec<String>,
    /// The command's name, as `sync` or `mvn`.
    pub(crate) command: String,
}

impl Given {
    /// `args`, a raeva command line, with what this run was given that its
    /// command reads: the `-P`, `-D` and `-s` options after the command's
    /// name, but a `-D` that `args` sets itself, and for `raeva sync` the
    /// `--platforms`, unless `args` has its own, and the `--build` last,
    /// unless `args` has its own or checks with `--frozen`. A bare
    /// `raeva mvn` repeats the Maven arguments of this `raeva mvn`.
    fn repeated_in(&self, args: &str) -> String {
        let words: Vec<&str> = args.split(' ').collect();
        let mut at = (words.iter())
            .position(|word| !word.starts_with('-'))
            .unwrap_or(words.len());
        let name = words.get(at).copied().unwrap_or_default();
        at = (at + 1).min(words.len());
        if ["lock", "seed", "store", "vuln"].contains(&name)
            && words.get(at).is_some_and(|word| !word.starts_with('-'))
        {
            at += 1;
        }
        let rest = &words[at..];
        let has = |prefix: &str| rest.iter().any(|word| word.starts_with(prefix));
        let mut repeated: Vec<&str> = Vec::new();
        match &self.maven {
            Some(maven) if name == "mvn" && rest.is_empty() => {
                repeated.extend(maven.iter().map(String::as_str));
            }
            _ => repeated.extend((self.options.iter()).filter_map(|(define, word)| {
                let own = define.as_ref().is_some_and(|define| {
                    has(&format!("-D{define}=")) || rest.contains(&format!("-D{define}").as_str())
                });
                (!own).then_some(word.as_str())
            })),
        }
        let mut last: &[String] = &[];
        if matches!(name, "sync" | "try")
            && let Some(platforms) = &self.platforms
            && !has("--platforms")
        {
            repeated.push(platforms);
        }
        if name == "sync"
            && !(has("--build") || has("--no-build") || has("--frozen") || rest.contains(&"-f"))
        {
            last = &self.build;
        }
        (words[..at].iter().chain(&repeated).chain(rest))
            .copied()
            .chain(last.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

static GIVEN: std::sync::OnceLock<Given> = std::sync::OnceLock::new();

/// The `-D` names [`withheld_note`] found in what the run printed.
static SHOWN_WITHHELD: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The `-D` names whose [`WITHHELD`] value a command the run printed says
/// in its own words what to write for ([`command_setting`]).
static EXPLAINED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Whether the run printed [`WITHHELD`] for an argument that is no `-D`
/// of [`Given::withheld`] or [`EXPLAINED`].
static SHOWN_OTHER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The words written for PowerShell alone ([`written_for_powershell`]), and
/// whether the run printed each.
static FOR_POWERSHELL: std::sync::Mutex<Vec<(String, bool)>> = std::sync::Mutex::new(Vec::new());

/// Notes `word`, a word of a command to paste written for PowerShell, as
/// cmd would read it otherwise: [`powershell_note`] says so where it is
/// printed.
pub(crate) fn written_for_powershell(word: &str) {
    let mut words = FOR_POWERSHELL.lock().unwrap_or_else(|e| e.into_inner());
    if !words.iter().any(|(known, _)| known == word) {
        words.push((word.to_string(), false));
    }
}

/// The sentence that goes with `text`, which the run prints, when a command
/// in it has a word written for PowerShell alone.
fn powershell_note(text: &str) -> Option<String> {
    let words = FOR_POWERSHELL.lock().unwrap_or_else(|e| e.into_inner());
    let shown: Vec<&str> = (words.iter())
        .map(|(word, _)| word.as_str())
        .filter(|word| text.contains(word))
        .collect();
    powershell_sentence(&shown)
}

fn powershell_sentence(words: &[&str]) -> Option<String> {
    let has = match words.len() {
        0 => return None,
        1 => "it has",
        _ => "they have",
    };
    let them = crate::commands::util::join_and(words.iter().map(|word| word.to_string()));
    Some(format!(
        "A command with {them} is written for PowerShell: {has} a character that cmd reads \
         otherwise, so raeva cannot write it for both shells"
    ))
}

/// Repeats `given` in the commands this run prints.
pub(crate) fn show_given(given: Given) {
    let _ = GIVEN.set(given);
}

/// Whether `text` shows the value of the `-D` option `name` as
/// [`WITHHELD`], quoted or not.
fn shows_withheld(text: &str, name: &str) -> bool {
    withheld_forms(name)
        .iter()
        .any(|shown| text.contains(shown.as_str()))
}

fn withheld_forms(name: &str) -> [String; 3] {
    [
        format!("{name}={WITHHELD}"),
        format!("{name}'={WITHHELD}"),
        format!("{name}\"={WITHHELD}"),
    ]
}

/// Whether `text` shows [`WITHHELD`] for an argument other than the `-D`
/// options of `withheld`.
fn withholds_other(text: &str, withheld: &[String]) -> bool {
    let rest = (withheld.iter().flat_map(|name| withheld_forms(name)))
        .fold(text.to_string(), |rest, form| rest.replace(&form, ""));
    rest.contains(WITHHELD)
}

/// The `-D` options this run withholds the value of.
fn given_withheld() -> &'static [String] {
    GIVEN.get().map_or(&[], |given| &given.withheld)
}

/// The `-D` options whose [`WITHHELD`] value a note or the command's own
/// words say what to write for: [`given_withheld`] and [`EXPLAINED`].
fn said_of() -> Vec<String> {
    let explained = EXPLAINED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    [given_withheld(), &explained].concat()
}

/// The `-D` options of `withheld` whose value `text` shows as [`WITHHELD`].
fn withheld_in<'a>(text: &str, withheld: &'a [String]) -> Vec<&'a str> {
    (withheld.iter())
        .filter(|name| shows_withheld(text, name))
        .map(String::as_str)
        .collect()
}

/// The sentence that goes with a command that shows a `-D` value of this
/// run, of those `names`, as [`WITHHELD`], and with one that shows an
/// `other` argument so.
fn withheld_note(names: &[&str], other: bool) -> Option<String> {
    let options: Vec<String> = names.iter().map(|name| format!("-D{name}")).collect();
    let values = match options.len() {
        0 if !other => return None,
        0 => {
            return Some(format!(
                "Write what this run gave in place of {WITHHELD}: raeva prints no argument that \
                 may hold a secret"
            ));
        }
        1 => "the value",
        _ => "the values",
    };
    let options = crate::commands::util::join_and(options);
    Some(match other {
        false => format!(
            "Write {values} this run gave {options} in place of {WITHHELD}: raeva prints a -D \
             value only when it is true or false, as any other may be a secret"
        ),
        true => format!(
            "Write {values} this run gave {options}, and what it gave for each other \
             {WITHHELD}, in its place: raeva prints a -D value only when it is true or false, \
             and no other argument that may hold a secret"
        ),
    })
}

/// Notes the `-D` values of this run that `text`, which the run prints,
/// shows as [`WITHHELD`].
fn saw(text: &str) {
    for (word, shown) in FOR_POWERSHELL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter_mut()
    {
        *shown |= text.contains(word.as_str());
    }
    if withholds_other(text, &said_of()) {
        SHOWN_OTHER.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let found = withheld_in(text, given_withheld());
    if found.is_empty() {
        return;
    }
    let mut shown = SHOWN_WITHHELD.lock().unwrap_or_else(|e| e.into_inner());
    for name in found {
        if !shown.iter().any(|known| known == name) {
            shown.push(name.to_string());
        }
    }
}

/// `raeva {args}`, a command printed for the user to run next, with the
/// `-C` this run was given and what else it was given that selects what
/// raeva resolves ([`Given`]), so that pasted into the same shell it acts on
/// the same project and inputs.
pub(crate) fn command_line(args: &str) -> String {
    command_line_quoted(args, Shell::HERE)
}

/// Retrying a preview should still leave the checkout alone.
pub(crate) fn online_retry() -> String {
    command_line(if GIVEN.get().is_some_and(|given| given.command == "try") {
        "try"
    } else {
        "sync"
    })
}

/// [`command_line`] with the `-C` path quoted for `shell`, as the rest of
/// `args` is.
pub(crate) fn command_line_quoted(args: &str, shell: Shell) -> String {
    let args = match GIVEN.get() {
        Some(given) => given.repeated_in(args),
        None => args.to_string(),
    };
    raeva_in(PROJECT_DIR.get().map(|dir| dir.as_path()), &args, shell)
}

/// [`command_line`] for the project in `dir`, in place of this run's.
pub(crate) fn command_line_at(dir: &std::path::Path, args: &str) -> String {
    let args = match GIVEN.get() {
        Some(given) => given.repeated_in(args),
        None => args.to_string(),
    };
    raeva_in(Some(dir), &args, Shell::HERE)
}

/// `raeva {args}` as CI runs it, in the project directory: [`command_line`]
/// without the `-C` of this run.
pub(crate) fn ci_command_line(args: &str) -> String {
    match GIVEN.get() {
        Some(given) => format!("raeva {}", given.repeated_in(args)),
        None => format!("raeva {args}"),
    }
}

/// This run's `raeva sync --frozen` or `raeva mvn`, as [`command_line`]
/// prints it, with a `-D` of each of `names` set to [`WITHHELD`], whose
/// value the caller says in words what to write for. `None` where the
/// command cannot be printed, as `raeva mvn` arguments with a quote.
pub(crate) fn command_setting(names: &[&str]) -> Option<String> {
    let given = GIVEN.get()?;
    let defines: Vec<String> = (names.iter())
        .map(|name| crate::commands::util::shell_word(&format!("-D{name}={WITHHELD}")))
        .collect();
    let command = match (given.command.as_str(), &given.maven) {
        ("mvn", Some(maven)) => command_line_as_written(
            &[&["mvn".to_string()][..], &defines, maven]
                .concat()
                .join(" "),
        ),
        ("sync", _) => command_line(&format!("sync --frozen {}", defines.join(" "))),
        _ => return None,
    };
    (EXPLAINED.lock().unwrap_or_else(|e| e.into_inner()))
        .extend(names.iter().map(|name| name.to_string()));
    Some(command)
}

/// [`command_line`] for `args` that name the options this run was given
/// themselves: with its `-C` only.
pub(crate) fn command_line_as_written(args: &str) -> String {
    raeva_in(
        PROJECT_DIR.get().map(|dir| dir.as_path()),
        args,
        Shell::HERE,
    )
}

fn raeva_in(dir: Option<&std::path::Path>, args: &str, shell: Shell) -> String {
    let Some(dir) = dir else {
        return format!("raeva {args}");
    };
    // zsh expands a word that starts with `=` to a command's path, and
    // PowerShell reads one that starts with `@` as splatting.
    let text = dir.to_string_lossy();
    let word = match text.starts_with(['=', '@']) {
        true => crate::commands::util::quote_word(&format!("./{text}"), shell),
        false => crate::commands::util::path_word(dir, shell),
    };
    format!("raeva -C {word} {args}")
}

/// How a run prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Text. `quiet` drops progress, notes and the summary lines.
    Human { quiet: bool },
    /// One JSON envelope on stdout and nothing on stderr, unless `-v` or
    /// `RUST_LOG` asks for a log. A document report, such as an SBOM, is
    /// all of stdout instead, and its warnings and error go to stderr.
    Json,
}

#[derive(Clone)]
pub(crate) struct Output(Arc<Inner>);

struct Inner {
    mode: Mode,
    command: String,
    /// `-v` was given.
    verbose: bool,
    /// Whether the run this output is of is quiet, also for a step of it
    /// that [`Output::quieted`] made quiet.
    run_quiet: bool,
    style: Style,
    warnings: Arc<WarningCollector>,
    bars: MultiProgress,
    activity: progress::Activity,
    /// What a step says before its first notice, and whether it has.
    preface: std::sync::Mutex<Option<String>>,
    prefaced: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Output")
            .field("mode", &self.0.mode)
            .field("color", &self.0.style.color)
            .finish_non_exhaustive()
    }
}

impl Output {
    pub(crate) fn new(mode: Mode, command: String, verbose: bool) -> Self {
        Self::with_color(
            mode,
            command,
            verbose,
            supports_color(io::stderr().is_terminal(), console::Term::stderr),
        )
    }

    fn with_color(mode: Mode, command: String, verbose: bool, color: bool) -> Self {
        Self(Arc::new(Inner {
            mode,
            command,
            verbose,
            run_quiet: matches!(mode, Mode::Human { quiet: true } | Mode::Json),
            style: Style { color },
            warnings: Arc::default(),
            bars: MultiProgress::new(),
            activity: progress::Activity::default(),
            preface: std::sync::Mutex::default(),
            prefaced: std::sync::atomic::AtomicBool::default(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn json_for_tests() -> Self {
        Self::with_color(Mode::Json, "sync".to_string(), false, false)
    }

    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::with_color(
            Mode::Human { quiet: true },
            "sync".to_string(),
            false,
            false,
        )
    }

    /// This output without notes, progress or summary lines, for a step
    /// inside the run: its warnings stay this run's.
    pub(crate) fn quieted(&self) -> Self {
        let mode = match self.0.mode {
            Mode::Human { .. } => Mode::Human { quiet: true },
            Mode::Json => Mode::Json,
        };
        Self(Arc::new(Inner {
            mode,
            command: self.0.command.clone(),
            verbose: self.0.verbose,
            run_quiet: self.0.run_quiet,
            style: self.0.style,
            warnings: Arc::clone(&self.0.warnings),
            bars: self.0.bars.clone(),
            activity: progress::Activity::default(),
            preface: std::sync::Mutex::default(),
            prefaced: std::sync::atomic::AtomicBool::default(),
        }))
    }

    /// [`Self::quieted`], for a step that says what it is, in `preface`,
    /// only once it has a notice to give or [`Self::preface`] is called:
    /// one that is quick says nothing.
    pub(crate) fn quieted_with_preface(&self, preface: String) -> Self {
        let output = self.quieted();
        *output.0.preface.lock().unwrap_or_else(|e| e.into_inner()) = Some(preface);
        output
    }

    /// Give the preface of [`Self::quieted_with_preface`] now, if it was
    /// not given yet.
    pub(crate) fn preface(&self) {
        // Held while it prints, so that no other notice comes first.
        let mut pending = self.0.preface.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(preface) = pending.take() {
            self.0
                .prefaced
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if !self.0.run_quiet {
                self.eprint(terminal_text(&preface));
            }
        }
    }

    /// Whether the preface of [`Self::quieted_with_preface`] was given,
    /// shown or not.
    pub(crate) fn prefaced(&self) -> bool {
        self.0.prefaced.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn is_json(&self) -> bool {
        self.0.mode == Mode::Json
    }

    /// No notes, progress or summary lines: `--quiet`, or `--json`.
    pub(crate) fn is_quiet(&self) -> bool {
        match self.0.mode {
            Mode::Human { quiet } => quiet,
            Mode::Json => true,
        }
    }

    /// `-v` was given.
    pub(crate) fn is_verbose(&self) -> bool {
        self.0.verbose
    }

    pub(crate) fn color(&self) -> bool {
        self.0.style.color
    }

    pub(crate) fn style(&self) -> Style {
        self.0.style
    }

    fn bars(&self) -> &MultiProgress {
        &self.0.bars
    }

    /// Whether the progress line shows: on a terminal, and not quiet.
    pub(crate) fn shows_progress(&self) -> bool {
        !self.is_quiet() && io::stderr().is_terminal()
    }

    /// Record a warning for the summary at exit, or the envelope.
    /// `HTTP_REPO_BLOCKED` for a repository that a dependency's POM
    /// declares is kept only at `-v`: most dependency trees have one, Maven
    /// refuses it as well, and a dependency that only such a repository has
    /// fails with an error that names it.
    pub(crate) fn warn(&self, warning: Warning) {
        if warning.code == WarningCode::HttpRepoBlocked
            && warning.context["project"] != true
            && !self.0.verbose
        {
            return;
        }
        self.0.warnings.push(warning);
    }

    /// The warnings of `codes` the run has collected so far.
    pub(crate) fn warnings_of(&self, codes: &[WarningCode]) -> Vec<Warning> {
        self.0.warnings.of(codes)
    }

    /// A warning of what is about to happen, such as a build raeva starts:
    /// on stderr now, or in the envelope.
    pub(crate) fn warn_now(&self, warning: Warning) {
        match self.0.mode {
            Mode::Json => self.warn(warning),
            Mode::Human { .. } => {
                for line in warnings::summarize(&[warning], "") {
                    self.eprint(self.style().warning(&line));
                }
            }
        }
    }

    /// Drops the warnings of `code` the run has collected so far.
    pub(crate) fn discard_warnings(&self, code: WarningCode) -> Vec<Warning> {
        self.0.warnings.discard(code)
    }

    #[cfg(test)]
    pub(crate) fn take_warnings(&self) -> Vec<Warning> {
        self.0.warnings.take()
    }

    /// The step a run is at, such as `Resolving dependencies...`: the
    /// progress line on a terminal, and a line on stderr otherwise.
    pub(crate) fn step(&self, text: &str) {
        let text = secrets::redact_secrets(text);
        let text = terminal_text(&text);
        if self.shows_progress() {
            self.0.activity.step(self, &text);
        } else {
            self.note_styled(text.into_owned());
        }
    }

    pub(crate) fn note(&self, text: &str) {
        self.note_styled(terminal_text(text).into_owned());
    }

    /// A note that a quieted step shows too, for a wait the run would not
    /// explain otherwise.
    pub(crate) fn notice(&self, text: &str) {
        self.preface();
        if !self.0.run_quiet {
            self.eprint(terminal_text(text));
        }
    }

    pub(crate) fn progress(&self) -> Arc<ProgressReporter> {
        Arc::new(ProgressReporter::new(self))
    }

    fn note_styled(&self, line: String) {
        if !self.is_quiet() {
            self.eprint(line);
        }
    }

    fn eprint(&self, line: impl std::fmt::Display) {
        let line = line.to_string();
        saw(&line);
        let line = secrets::redact_secrets(&line);
        // eprintln! panics when stderr is full or closed; the line is lost
        // either way.
        self.bars()
            .suspend(|| drop(writeln!(io::stderr().lock(), "{line}")));
    }

    pub(crate) fn stderr_writer(
        &self,
    ) -> impl Fn() -> Redacting<StderrWriter> + Send + Sync + 'static {
        let bars = self.bars().clone();
        move || Redacting(StderrWriter { bars: bars.clone() })
    }

    pub(crate) fn warning_layer(&self) -> WarningCollectorLayer {
        let output = self.clone();
        WarningCollectorLayer::new(move |warning| output.warn(warning))
    }

    /// Print the outcome of a run and return its exit code: the report, the
    /// warnings, and the error the run ended with, if any.
    pub(crate) fn finish(
        &self,
        outcome: crate::error::Result<Report>,
        hints: &HintEnv,
    ) -> ExitCode {
        self.0.activity.clear(self);
        let report = outcome.unwrap_or_else(Report::error);
        let exit = report.exit;
        let findings_exit_one = report.findings_exit_one;
        let mut failure = report.failure.map(|error| error.diagnose(hints));
        if let Some(failure) = &mut failure {
            let text = format!("{}\n{}", failure.message, failure.hints.join("\n"));
            let withheld = given_withheld();
            let note = withheld_note(
                &withheld_in(&text, withheld),
                withholds_other(&text, &said_of()),
            );
            failure.hints.extend(note);
        }
        if let Some(failure) = &mut failure {
            let text = format!("{}\n{}", failure.message, failure.hints.join("\n"));
            failure.hints.extend(powershell_note(&text));
        }
        // `raeva vuln` and `raeva vuln triage` exit 1 for findings alone.
        let vuln = self.0.command.split(' ').next() == Some("vuln");
        if let Some(failure) = &mut failure
            && vuln
            && failure.code != "VULNERABILITIES_FOUND"
        {
            failure.status = failure.status.of_failed_scan();
        }
        // The error says that raeva stopped where the warning says it went
        // on with the stand-in JDK.
        if failure
            .as_ref()
            .is_some_and(|failure| failure.code == "JDK_VERSION_UNNAMED")
        {
            self.discard_warnings(warnings::WarningCode::JavaVersionDefaulted);
        }
        let written = match report.body {
            Body::Document(text) => self.print_document(&text, failure.as_ref()),
            body if self.is_json() => match payload(body) {
                Ok(data) => self.print_envelope(data, failure.as_ref()),
                Err(error) => {
                    failure = Some(error.diagnose(hints));
                    self.print_envelope(None, failure.as_ref())
                }
            },
            body => self.print_human(body, failure.as_ref()),
        };
        let status = failure.map_or(ExitStatus::Success, |failure| failure.status);
        if let (ExitStatus::Success, Some(code)) = (status, exit) {
            return ExitCode::from(code);
        }
        match written {
            Ok(()) => status.into(),
            // A reader such as `head` that stops early is not a failure.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => status.into(),
            Err(error) => {
                self.print_error(&format!("cannot write the output: {error}"));
                if status == ExitStatus::Success {
                    match vuln || findings_exit_one {
                        true => ExitStatus::Failure.of_failed_scan().into(),
                        false => ExitStatus::Failure.into(),
                    }
                } else {
                    status.into()
                }
            }
        }
    }

    fn print_envelope(
        &self,
        data: Option<serde_json::Map<String, serde_json::Value>>,
        failure: Option<&Diagnostic>,
    ) -> io::Result<()> {
        self.write_envelope(&mut io::stdout().lock(), data, failure)
    }

    fn write_envelope(
        &self,
        out: &mut impl Write,
        data: Option<serde_json::Map<String, serde_json::Value>>,
        failure: Option<&Diagnostic>,
    ) -> io::Result<()> {
        let warnings = self.0.warnings.take();
        let envelope = report::envelope(data, failure, &warnings);
        writeln!(out, "{}", json_document(envelope.to_string()))?;
        out.flush()
    }

    fn print_document(&self, text: &str, failure: Option<&Diagnostic>) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        let written =
            writeln!(stdout, "{}", json_document(text.to_string())).and_then(|()| stdout.flush());
        drop(stdout);
        self.print_warnings_and_error(failure, true);
        written
    }

    fn print_human(&self, body: Body, failure: Option<&Diagnostic>) -> io::Result<()> {
        let written = match body {
            Body::Data(output) => {
                // Recorded whole before it is redacted, as a value may span
                // two writes, and replayed in the order it was written.
                let recorded = std::cell::RefCell::new(Vec::new());
                let (mut stdout, mut stderr) = (
                    Recorder {
                        writes: &recorded,
                        stderr: false,
                    },
                    Recorder {
                        writes: &recorded,
                        stderr: true,
                    },
                );
                let mut human = Human::new(
                    &mut stdout,
                    &mut stderr,
                    self.style(),
                    self.is_quiet(),
                    stdout_width(),
                );
                human.stdout_color =
                    supports_color(io::stdout().is_terminal(), console::Term::stdout);
                let rendered = output.render_human(&mut human);
                let mut out = io::stdout().lock();
                let mut written = rendered;
                for (stderr, bytes) in recorded.into_inner() {
                    let text =
                        secrets::redact_secrets(&String::from_utf8_lossy(&bytes)).into_owned();
                    saw(&text);
                    if stderr {
                        // A full stderr does not fail the command.
                        drop(out.flush());
                        drop(io::stderr().lock().write_all(text.as_bytes()));
                    } else if written.is_ok() {
                        written = out.write_all(text.as_bytes());
                    }
                }
                written.and_then(|()| out.flush())
            }
            _ => Ok(()),
        };
        // The warnings and the error go to stderr also when stdout was
        // closed early, as `raeva vuln | head` closes it.
        self.print_warnings_and_error(failure, false);
        written
    }

    /// After a `document`, such as an SBOM on stdout, the warnings are not in
    /// a JSON envelope, so the line that says how to list them names one
    /// that has it.
    fn print_warnings_and_error(&self, failure: Option<&Diagnostic>, document: bool) {
        let list_all = list_all(&self.0.command, document);
        let mut warnings = self.0.warnings.take();
        if self.is_quiet() {
            warnings.retain(|warning| warning.code != warnings::WarningCode::DuplicateDependency);
        }
        for line in warnings::summarize(&warnings, &list_all) {
            self.eprint(self.style().warning(&line));
        }
        // Said once: in the error's suggestions where they show the value.
        let shown = std::mem::take(&mut *SHOWN_WITHHELD.lock().unwrap_or_else(|e| e.into_inner()));
        let noted = (failure.iter())
            .map(|failure| format!("{}\n{}", failure.message, failure.hints.join("\n")))
            .collect::<String>();
        let unnoted: Vec<&str> = (shown.iter())
            .map(String::as_str)
            .filter(|name| !shows_withheld(&noted, name))
            .collect();
        let other = SHOWN_OTHER.swap(false, std::sync::atomic::Ordering::Relaxed)
            && !withholds_other(&noted, &said_of());
        if let Some(note) = withheld_note(&unnoted, other) {
            self.eprint(note);
        }
        let printed: Vec<String> = (FOR_POWERSHELL.lock().unwrap_or_else(|e| e.into_inner()))
            .iter()
            .filter(|(word, shown)| *shown && !noted.contains(word.as_str()))
            .map(|(word, _)| word.clone())
            .collect();
        let printed: Vec<&str> = printed.iter().map(String::as_str).collect();
        if let Some(note) = powershell_sentence(&printed) {
            self.eprint(note);
        }
        if let Some(failure) = failure {
            self.print_error(&failure.human());
        }
    }

    fn print_error(&self, message: &str) {
        self.eprint(format!(
            "{} {}",
            self.style().error_prefix(),
            terminal_text(message)
        ));
    }
}

fn payload(body: Body) -> crate::error::Result<Option<serde_json::Map<String, serde_json::Value>>> {
    match body {
        Body::Data(output) => match output.to_json()? {
            serde_json::Value::Object(map) => Ok(Some(map)),
            _ => Err(CliError::Internal(
                "a command's JSON payload is not an object".to_string(),
            )),
        },
        Body::Document(_) | Body::Empty => Ok(None),
    }
}

/// A writer that hides the value of each secret the configuration took
/// ([`secrets::redact_secrets`]) from what goes through it. Each write is
/// redacted whole, as the log writes each line in one.
pub(crate) struct Redacting<W>(pub(crate) W);

impl<W: io::Write> io::Write for Redacting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let text = String::from_utf8_lossy(buf);
        self.0.write_all(secrets::redact_secrets(&text).as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// What a human report writes to stdout or, with `stderr`, to stderr, in
/// order, each run of writes to one stream kept together.
struct Recorder<'a> {
    writes: &'a std::cell::RefCell<Vec<(bool, Vec<u8>)>>,
    stderr: bool,
}

impl io::Write for Recorder<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut writes = self.writes.borrow_mut();
        match writes.last_mut() {
            Some((stderr, bytes)) if *stderr == self.stderr => bytes.extend_from_slice(buf),
            _ => writes.push((self.stderr, buf.to_vec())),
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Stderr for the log, with the progress bars moved out of the way.
pub(crate) struct StderrWriter {
    bars: MultiProgress,
}

impl io::Write for StderrWriter {
    // The fmt layer formats each event into one buffer and writes it with
    // one `write_all`, so a log line is never split around a redraw.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bars.suspend(|| io::stderr().write(buf))
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.bars.suspend(|| io::stderr().write_all(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// True when a stream should receive ANSI colour escapes: it is a terminal
/// and `NO_COLOR` is unset.
fn supports_color(terminal: bool, term: fn() -> console::Term) -> bool {
    // A Windows console prints escapes as text until its escape sequence
    // support is turned on, which `colors_supported` does.
    std::env::var_os("NO_COLOR").is_none()
        && terminal
        && (!cfg!(windows) || term().features().colors_supported())
}

/// The command that lists every warning of `command` in a JSON envelope.
fn list_all(command: &str, document: bool) -> String {
    let json = |args: &str| command_line(&format!("--json {args}"));
    match (document, command) {
        (false, _) => format!("'{}' lists them", json(command)),
        (true, "sbom") => format!("'{}' lists them", json("sbom -o FILE")),
        // A plan writes nothing, and so does the dry run that lists them.
        (true, "export-m2") => format!("'{}' lists them", json("export-m2 --dry-run")),
        (true, _) => format!("'{}' without --format lists them", json(command)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    /// A secret no other test registers, as the registry is global.
    const SECRET: &str = "zqOUTPUTzq";

    #[test]
    fn the_json_envelope_hides_a_registered_secret() {
        super::secrets::register_secret(SECRET);
        let mut data = serde_json::Map::new();
        data.insert("url".into(), format!("http://h/{SECRET}/a.pom").into());
        let mut out = Vec::new();
        (super::Output::for_tests())
            .write_envelope(&mut out, Some(data), None)
            .expect("written");
        let out = String::from_utf8(out).expect("UTF-8");
        // Other tests register short secrets too, so only this one's
        // absence is certain.
        let envelope: serde_json::Value = serde_json::from_str(&out).expect("JSON");
        let url = envelope["data"]["url"].as_str().expect("url");
        assert!(!out.contains(SECRET) && url.contains("/***/"), "{out}");
    }

    #[test]
    fn the_log_hides_a_registered_secret() {
        #[derive(Clone, Default)]
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("buffer").write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        super::secrets::register_secret(SECRET);
        let log = Shared::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || super::Redacting(writer.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(url = %format!("http://h/{SECRET}/"), "rejected {SECRET}");
        });
        let log = String::from_utf8(log.0.lock().expect("buffer").clone()).expect("UTF-8");
        assert!(!log.contains(SECRET) && log.contains("/***/"), "{log}");
    }

    #[test]
    fn the_warning_list_after_a_document_writes_nothing() {
        assert_eq!(
            super::list_all("export-m2", true),
            "'raeva --json export-m2 --dry-run' lists them"
        );
        assert_eq!(
            super::list_all("vuln", true),
            "'raeva --json vuln' without --format lists them"
        );
    }

    #[test]
    fn a_printed_command_repeats_what_selects_the_resolution() {
        let given = super::Given {
            options: vec![
                (None, "-Pci".to_string()),
                (Some("env".to_string()), "-Denv=<value>".to_string()),
                (None, "-s s.xml".to_string()),
            ],
            withheld: vec!["env".to_string()],
            maven: None,
            platforms: Some("--platforms linux-x86_64".to_string()),
            build: vec!["--build".to_string(), "test".to_string()],
            command: "sync".to_string(),
        };
        let shown = |args: &str| given.repeated_in(args);
        assert_eq!(
            shown("sync"),
            "sync -Pci -Denv=<value> -s s.xml --platforms linux-x86_64 --build test"
        );
        assert_eq!(
            shown("sync --frozen"),
            "sync -Pci -Denv=<value> -s s.xml --platforms linux-x86_64 --frozen"
        );
        assert_eq!(
            shown("sync --platforms macos-aarch64 --update"),
            "sync -Pci -Denv=<value> -s s.xml --platforms macos-aarch64 --update --build test"
        );
        assert_eq!(
            shown("sync -Denv=<value> --build package"),
            "sync -Pci -s s.xml --platforms linux-x86_64 -Denv=<value> --build package"
        );
        assert_eq!(
            shown("lock verify --download"),
            "lock verify -Pci -Denv=<value> -s s.xml --download"
        );
        assert_eq!(
            shown("--json export-m2 --dry-run"),
            "--json export-m2 -Pci -Denv=<value> -s s.xml --dry-run"
        );
        assert_eq!(shown("mvn test"), "mvn -Pci -Denv=<value> -s s.xml test");
        let mvn = super::Given {
            maven: Some(vec!["-Pci".to_string(), "verify".to_string()]),
            ..given
        };
        assert_eq!(mvn.repeated_in("mvn"), "mvn -Pci verify");
        assert_eq!(
            mvn.repeated_in("mvn test"),
            "mvn -Pci -Denv=<value> -s s.xml test"
        );
    }

    #[test]
    fn a_withheld_value_comes_with_what_to_write_in_its_place() {
        let withheld = ["env".to_string(), "my k".to_string(), "unshown".to_string()];
        let text = "Run 'raeva sync -Denv=<value> '-Dmy k'=<value> -Denvy=true'";
        let names = super::withheld_in(text, &withheld);
        assert_eq!(names, ["env", "my k"]);
        let windows = "Run 'raeva sync \"-Dmy k\"=<value>'";
        assert_eq!(super::withheld_in(windows, &withheld), ["my k"]);
        assert_eq!(
            super::withheld_note(&names, false).as_deref(),
            Some(
                "Write the values this run gave -Denv and -Dmy k in place of <value>: raeva \
                 prints a -D value only when it is true or false, as any other may be a secret"
            )
        );
        assert_eq!(super::withheld_note(&[], false), None);
        assert!(!super::withholds_other(text, &withheld));
        let other = "Run 'raeva -Denv=<value> mvn -emp <value>'";
        assert!(super::withholds_other(other, &withheld));
        assert_eq!(
            super::withheld_note(&super::withheld_in(other, &withheld), true).as_deref(),
            Some(
                "Write the value this run gave -Denv, and what it gave for each other <value>, \
                 in its place: raeva prints a -D value only when it is true or false, and no \
                 other argument that may hold a secret"
            )
        );
        assert_eq!(
            super::withheld_note(&[], true).as_deref(),
            Some(
                "Write what this run gave in place of <value>: raeva prints no argument that may \
                 hold a secret"
            )
        );
    }

    #[test]
    fn a_printed_command_quotes_the_project_directory_for_the_shell() {
        use super::Shell::{Posix, Windows};
        let raeva =
            |dir: &str, shell| super::raeva_in(Some(std::path::Path::new(dir)), "sync", shell);
        assert_eq!(super::raeva_in(None, "sync", Posix), "raeva sync");
        for shell in [Posix, Windows] {
            assert_eq!(raeva("../p1", shell), "raeva -C ../p1 sync");
            assert_eq!(raeva("-p1", shell), "raeva -C ./-p1 sync");
            assert_eq!(raeva("=p1", shell), "raeva -C ./=p1 sync");
            assert_eq!(raeva("@p1", shell), "raeva -C ./@p1 sync");
        }
        assert_eq!(raeva("../my p1", Posix), "raeva -C '../my p1' sync");
        assert_eq!(raeva("../my p1", Windows), "raeva -C \"../my p1\" sync");
        assert_eq!(raeva("-my p1", Posix), "raeva -C './-my p1' sync");
        assert_eq!(raeva("-my p1", Windows), "raeva -C \"./-my p1\" sync");
        assert_eq!(raeva(r"..\p1", Posix), r"raeva -C '..\p1' sync");
        assert_eq!(raeva(r"..\p1", Windows), r"raeva -C ..\p1 sync");
        assert_eq!(raeva("it's", Posix), r"raeva -C 'it'\''s' sync");
        assert_eq!(raeva("it's", Windows), "raeva -C \"it's\" sync");
    }

    #[test]
    fn a_word_for_powershell_alone_is_named_where_it_is_printed() {
        super::written_for_powershell("'C:\\a$b\\p'");
        let hint = "Run 'raeva -C 'C:\\a$b\\p' sync'";
        assert_eq!(
            super::powershell_note(hint).as_deref(),
            Some(
                "A command with 'C:\\a$b\\p' is written for PowerShell: it has a character \
                 that cmd reads otherwise, so raeva cannot write it for both shells"
            )
        );
        assert_eq!(
            super::powershell_note("Run 'raeva -C \"C:\\a b\\p\" sync'"),
            None
        );
    }
}
