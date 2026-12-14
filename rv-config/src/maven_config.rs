//! `.mvn/maven.config` read the way Maven 3.9.11's `MavenCli` reads it.
//!
//! Every non-empty line that does not start with `#` is one command-line
//! argument, kept as written. `CLIManager.parse` then joins arguments split
//! inside double quotes (`CleanArgument.cleanArgs`) and hands them to
//! commons-cli's `GnuParser` with Maven's option table. Only `-D`, `-P` and
//! `-s` matter to `raeva`; every other Maven option is accepted and ignored,
//! and anything Maven would reject is an error.
//!
//! The same options given to `raeva` itself, [`CommandLine`], join the file's
//! as `MavenCli.cliMerge` joins the command line with it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use rv_maven_model::{ModelEnvironment, PropertyMap};
pub use rv_maven_model::{ModelLookup, PropertySource};
use rv_maven_types::{MavenMode, bounded};
use thiserror::Error;

/// An authored expression and the public context needed to replay its input reads.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyLookup {
    /// The expression before interpolation.
    pub expression: String,
    /// Properties declared in the POM, without external input values.
    pub properties: BTreeMap<String, String>,
    /// A file condition instead of a property activation lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileLookup>,
    /// The public packaging default supplied by the model during interpolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_packaging: Option<String>,
    /// User or system placement of command-line properties in the model request.
    pub source: PropertySource,
    /// The operation replayed after interpolation.
    pub mode: LookupMode,
    /// Public model fields when replay uses ordinary model interpolation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<Box<ModelLookup>>,
}

/// The read performed by a public expression recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookupMode {
    /// Interpolate a property activation name, then look up that property.
    Property,
    /// Interpolate a file path, then test its existence.
    File,
    /// Interpolate activation text without another lookup of its result.
    Interpolation,
    /// Interpolate ordinary model text with model fields and model precedence.
    Model,
}

/// Public context for a private file activation path.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileLookup {
    /// The local POM directory relative to the project root, absent for repository POMs.
    pub base_dir: Option<String>,
}

impl PropertyLookup {
    /// Encode the public expression for an ambient input record.
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("property lookup serializes")
    }

    /// Parse a public expression from an ambient input record.
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }
}

/// The `-D`, `-P` and `-s` options given to `raeva`, which Maven reads as the
/// same options given to `mvn`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommandLine {
    /// Each `-D` value, `name=value` or `name`, in order.
    pub defines: Vec<String>,
    /// Each `-P` value, a comma-separated list of ids, in order.
    pub profiles: Vec<String>,
    /// Each `-s` value, in order, as written.
    pub settings: Vec<String>,
    /// The directory `mvn` runs in, from which it reads a relative `-s`;
    /// `None` for the one raeva runs in.
    pub maven_dir: Option<PathBuf>,
}

impl CommandLine {
    /// The options as `mvn` reads them, each value with the quotes around it
    /// stripped as commons-cli strips them.
    ///
    /// # Errors
    ///
    /// [`MavenConfigError::QuotedValue`] for a value Maven reads one way
    /// written `-Dvalue` and another written `-D value`: `CleanArgument`
    /// leaves an argument that starts with the option as it is, but joins
    /// and unquotes one that starts with `"`.
    pub fn new(
        defines: Vec<String>,
        profiles: Vec<String>,
        settings: Vec<String>,
    ) -> Result<Self, MavenConfigError> {
        let clean = |values: Vec<String>| {
            (values.into_iter())
                .map(|value| {
                    let attached = strip_quotes(&value);
                    let separate = clean_args(&[value.as_str()]).ok();
                    match separate.as_deref() {
                        Some([separate]) if strip_quotes(separate) == attached => {
                            Ok(attached.to_string())
                        }
                        _ => Err(MavenConfigError::QuotedValue(value)),
                    }
                })
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            defines: clean(defines)?,
            profiles: clean(profiles)?,
            settings: clean(settings)?,
            maven_dir: None,
        })
    }
}

/// The user property that sets `mvn`'s local repository.
pub const LOCAL_REPOSITORY_PROPERTY: &str = "maven.repo.local";

/// Whether a `-D` of `name` sets the local repository, which `raeva mvn`
/// sets itself: the repository, or the ones Maven chains before or after it.
pub fn sets_local_repository(name: &str) -> bool {
    [
        LOCAL_REPOSITORY_PROPERTY,
        "maven.repo.local.tail",
        "maven.repo.local.head",
    ]
    .contains(&name)
}

/// What a `-D` of `name` does that `raeva mvn` refuses, as words after the
/// option: Maven downloading in its offline build, looking for files in the
/// local repository raeva makes elsewhere than where raeva put them,
/// building another project, or loading files into Maven itself, none of
/// which raeva.lock pins. Maven 3.10's resolver reads `aether.lrm.*`
/// before the older names.
pub fn launch_redirect(name: &str) -> Option<&'static str> {
    const LAYOUT: [&str; 3] = [
        "aether.enhancedLocalRepository.",
        "aether.lrm.",
        "aether.chainedLocalRepository.",
    ];
    if name.starts_with("aether.offline.") {
        Some("lets Maven download files raeva.lock does not pin in its offline build; remove it")
    } else if LAYOUT.iter().any(|prefix| name.starts_with(prefix)) {
        Some(
            "changes where Maven looks in its local repository, which raeva mvn makes of the \
             files raeva.lock pins; remove it",
        )
    } else if ["user.dir", "maven.multiModuleProjectDirectory"].contains(&name) {
        Some(
            "makes Maven build another directory than the project raeva.lock is checked for; \
             run raeva with -C <the project directory> instead",
        )
    } else if name == "maven.ext.class.path" {
        Some(
            "loads files raeva.lock does not pin into Maven itself; declare the extension in \
             .mvn/extensions.xml, whose files a sync locks",
        )
    } else if ["maven.home", "maven.conf"].contains(&name) {
        Some(
            "points Maven at files of another installation, which raeva.lock does not pin; remove \
             it",
        )
    } else {
        None
    }
}

/// The first `-D` of `.mvn/maven.config`, `content`, that
/// [`launch_redirect`] refuses, with what it does.
pub(crate) fn written_redirect(content: Option<&str>) -> Option<(String, &'static str)> {
    let written = written_values(content?).ok()?;
    (written.defines.iter()).find_map(|define| {
        let (name, _) = define_property(define);
        Some((name.to_string(), launch_redirect(name)?))
    })
}

/// Test hook: when set, the shell raeva runs as `mvn`'s `/bin/sh`. Only
/// builds with the `testing` feature read it.
#[cfg(any(test, feature = "testing"))]
pub const LAUNCHER_SHELL_TEST_ENV: &str = "RAEVA_TEST_SH";

/// `.mvn/jvm.config`, `text`, as the launcher passes it to the JVM, for a
/// project in `root`, the launcher's project directory, or why raeva cannot
/// tell. `mvn` joins its lines with `tr` and passes them through `echo`,
/// which some shells, as macOS's and dash, expand backslash escapes in;
/// Maven 3.10's then replaces each `${MAVEN_PROJECTBASEDIR}`, then each
/// `$MAVEN_PROJECTBASEDIR`, with `sed`, where `&` in `root` is the text
/// replaced. `mvn.cmd` reads the file with delayed expansion, which drops
/// each `!` and `^`, in the console's code page; Maven 3.10's replaces the
/// placeholders ignoring case.
pub(crate) fn launcher_jvm_config(
    text: &str,
    root: Option<&str>,
    mode: MavenMode,
) -> Result<String, String> {
    if cfg!(windows) {
        return windows_jvm_config(text, root, mode);
    }
    if text.contains('\\') && !sh_echo_keeps(&text.replace(['\r', '\n'], " ")) {
        return Err(
            "has a backslash, which the echo of mvn's /bin/sh expands, and raeva does \
                    not; write the file without one"
                .to_string(),
        );
    }
    match root {
        Some(root) if mode == MavenMode::Maven310 => sed_project_basedir(text, root),
        _ => Ok(text.to_string()),
    }
}

const PROJECT_BASEDIR: [&str; 2] = ["${MAVEN_PROJECTBASEDIR}", "$MAVEN_PROJECTBASEDIR"];

fn sed_project_basedir(text: &str, root: &str) -> Result<String, String> {
    if !PROJECT_BASEDIR
        .iter()
        .any(|placeholder| text.contains(placeholder))
    {
        return Ok(text.to_string());
    }
    if root.contains(['\\', '|', '\n']) {
        return Err(format!(
            "takes $MAVEN_PROJECTBASEDIR, which Maven 3.10's mvn writes in with sed, and the \
             project directory '{root}' has a \\, | or line break, which sed reads as its own \
             syntax"
        ));
    }
    Ok(PROJECT_BASEDIR
        .iter()
        .fold(text.to_string(), |text, placeholder| {
            text.replace(placeholder, &root.replace('&', placeholder))
        }))
}

fn windows_jvm_config(text: &str, root: Option<&str>, mode: MavenMode) -> Result<String, String> {
    if root.is_some_and(|root| root.contains('!')) {
        return Err(
            "is in a project directory with a !, which mvn.cmd drops from its path, so it does \
             not read the file"
                .to_string(),
        );
    }
    if text.contains(['!', '^']) {
        return Err("has a ! or ^, which mvn.cmd drops as it reads the file".to_string());
    }
    if !text.is_ascii() {
        return Err(
            "has text that is not ASCII, which mvn.cmd reads in the console's code page and \
             raeva reads as UTF-8"
                .to_string(),
        );
    }
    if text.contains('"') && text.contains("user.home") {
        return Err(
            "quotes text beside user.home, which java's own command line parsing reads and \
             raeva does not"
                .to_string(),
        );
    }
    let Some(root) = root.filter(|_| mode == MavenMode::Maven310) else {
        return Ok(text.to_string());
    };
    let mut text = text.to_string();
    for placeholder in PROJECT_BASEDIR {
        let folded = text.to_ascii_lowercase();
        let placeholder = placeholder.to_ascii_lowercase();
        if !folded.contains(&placeholder) {
            continue;
        }
        if root.contains('^') {
            return Err(format!(
                "takes $MAVEN_PROJECTBASEDIR, which Maven 3.10's mvn.cmd writes in dropping the \
                 ^ of the project directory '{root}'"
            ));
        }
        let mut replaced = String::new();
        let mut last = 0;
        for (at, _) in folded.match_indices(&placeholder) {
            replaced.push_str(&text[last..at]);
            replaced.push_str(root);
            last = at + placeholder.len();
        }
        replaced.push_str(&text[last..]);
        text = replaced;
    }
    Ok(text)
}

/// Whether `/bin/sh`'s `echo` prints `text` as it is.
fn sh_echo_keeps(text: &str) -> bool {
    #[cfg(any(test, feature = "testing"))]
    let shell = std::env::var_os(LAUNCHER_SHELL_TEST_ENV).unwrap_or_else(|| "/bin/sh".into());
    #[cfg(not(any(test, feature = "testing")))]
    let shell = "/bin/sh";
    std::process::Command::new(shell)
        .args(["-c", "echo \"$1\"", "sh", text])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|output| {
            output.status.success() && output.stdout == format!("{text}\n").as_bytes()
        })
}

/// The property a `-D` value sets, as `MavenCli` reads it: the name before
/// the first `=`, trimmed as Java's `String.trim` trims, of every character
/// up to U+0020 and no other, and the rest, or `true` without a value.
pub fn define_property(define: &str) -> (&str, &str) {
    match define.find('=') {
        Some(equals) if equals > 0 => (java_trim(&define[..equals]), &define[equals + 1..]),
        _ => (java_trim(define), "true"),
    }
}

fn java_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

/// The `-D` and `-P` options of one `.mvn/maven.config` merged with a
/// [`CommandLine`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MavenConfigOptions {
    /// User properties, with values interpolated as `MavenCli` does.
    pub properties: HashMap<String, String>,
    /// The user properties written with a `${...}`, whose value can hold
    /// one of the host's.
    pub expanded_properties: BTreeSet<String>,
    /// The user properties whose value takes a system property that differs
    /// by platform or JDK ([`rv_maven_model::PLATFORM_PROPERTIES`]), with
    /// that property as written, for each locked platform to expand.
    pub platform_values: HashMap<String, String>,
    /// The secret-named ([`crate::secret_named`]) user properties and
    /// `env.NAME` each user property took a value from, by property name.
    pub secret_inputs: HashMap<String, Vec<String>>,
    /// The profile ids `-P` selects.
    pub active_profiles: Vec<String>,
    /// The profile ids `-P` deselects with `!` or `-`.
    pub inactive_profiles: Vec<String>,
}

/// What raeva prints in place of an argument that may hold a secret. Every
/// shell refuses it unquoted, so a command that shows it cannot run until
/// the value is written in.
pub const WITHHELD: &str = "<value>";

/// `token`, a `-` argument that names no option, as raeva prints it: a
/// long name of letters, digits, dots, underscores and dashes, or a short
/// one of one letter, as given, and what follows its `=` or a space as
/// [`WITHHELD`]. Anything else is [`WITHHELD`]: a longer short one may
/// hold a value joined to an option, as `-empSECRET`.
pub fn shown_unknown(token: &str) -> String {
    let (name, rest) = match token.find(|c: char| c == '=' || c.is_whitespace()) {
        Some(at) => token.split_at(at),
        None => (token, ""),
    };
    let long = (name.strip_prefix("--")).is_some_and(|long| {
        !long.is_empty()
            && long
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    });
    let short =
        name.len() == 2 && name.starts_with('-') && name.as_bytes()[1].is_ascii_alphanumeric();
    match (long || short, rest.chars().next()) {
        (true, None) => token.to_string(),
        (true, Some(separator)) => format!("{name}{separator}{WITHHELD}"),
        (false, _) => WITHHELD.to_string(),
    }
}

/// `entry`, an argument of maven.config that is no option, as raeva prints
/// it: the space before it as written, and the rest as [`shown_unknown`]
/// where it starts with `-`, or else [`WITHHELD`].
fn shown_entry(entry: &str) -> String {
    let rest = entry.trim_start();
    let shown = match rest.starts_with('-') {
        true => shown_unknown(rest),
        false => WITHHELD.to_string(),
    };
    format!("{}{}", &entry[..entry.len() - rest.len()], bounded(&shown))
}

fn entry_list(entries: &[String]) -> String {
    const SHOWN: usize = 16;
    let shown: Vec<String> = entries.iter().map(|entry| shown_entry(entry)).collect();
    let mut list = shown
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if entries.len() > SHOWN {
        list.push_str(&format!(", ... ({} entries)", entries.len()));
    }
    list.push(']');
    if shown.iter().any(|shown| shown.contains(WITHHELD)) {
        list.push_str(
            "; raeva prints none that may hold a secret: Maven reads a line as an entry where \
             it does not start with -, a space before it included, or follows --",
        );
    }
    list
}

fn option_text(token: &str) -> String {
    match bounded(&shown_unknown(token)).to_string() {
        shown if shown == WITHHELD => {
            format!("{WITHHELD}, which raeva does not print as it may hold a secret")
        }
        shown => shown,
    }
}

/// An entry Maven refuses with "Unable to parse maven.config file options".
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MavenConfigError {
    /// Number of options in a file that exceeds the limit.
    #[error(
        "it holds {0} options, more than the {MAX_OPTIONS} raeva reads; remove those the build \
         does not need"
    )]
    TooManyOptions(usize),
    /// Arguments that are not options or option values, such as a line
    /// that does not start with `-` (leading whitespace counts) or anything
    /// after `--`. Holds each one as written.
    #[error("Unrecognized maven.config file entries: [{}", entry_list(.0))]
    UnrecognizedEntries(Vec<String>),
    /// A `-` argument that names no Maven 3.9.11 option. Holds the token.
    #[error("Unrecognized option: {}", option_text(.0))]
    UnrecognizedOption(String),
    /// An option that takes a value, such as `-D` or `-P`, is last or is
    /// followed by another option. Holds the option's name without dashes.
    #[error("Missing argument for option: {0}")]
    MissingArgument(String),
    /// `-llr` (`--legacy-local-repository`), which Maven 3.9.1 and later
    /// refuse.
    #[error("Option '-llr' is not supported starting with Maven 3.9.1")]
    UnsupportedOption,
    /// `-f` (`--file`), with which Maven builds another POM than the
    /// project's `pom.xml` that raeva locks.
    #[error(
        "-f (--file) makes mvn build another POM, and raeva locks the project's pom.xml; \
         remove it"
    )]
    ProjectFile,
    /// `-gs` (`--global-settings`), whose file Maven reads below the user
    /// settings, and raeva does not.
    #[error(
        "-gs (--global-settings) makes mvn read a global settings file, which raeva does not \
         read; remove it, and pass the file with -s if the build needs it"
    )]
    GlobalSettings,
    /// An argument that is a lone `"`, which Maven's quote joining cannot
    /// close.
    #[error("unterminated quote in argument")]
    BrokenQuote,
    /// A `raeva` option value that starts with `"` and that Maven reads
    /// differently attached to its option and apart from it. Holds the
    /// value.
    #[error(
        "mvn reads the quotes of a quoted option value differently attached to the option and \
         apart from it; drop them"
    )]
    QuotedValue(String),
    /// A `-D` value with no property name, such as `-D=`, which Maven
    /// refuses with "key can't be empty". Holds the value.
    #[error("a -D option has no property name: write -Dname or -Dname=value")]
    EmptyPropertyName(String),
    /// A `-P` value that takes a JVM system property or a variable raeva
    /// does not read from the host, so the profile it names is unknown.
    /// Holds the name and how to fix it.
    #[error(
        "a -P value takes ${{{0}}}, which raeva does not read from the host, so it cannot \
         tell which profile Maven selects; write the profile id, or {1}"
    )]
    UnreadHostProperty(String, String),
    /// A `${...}` in a `-D` or `-P` value could not be interpolated. Holds
    /// the interpolation error's message.
    #[error("invalid property value: {0}")]
    Interpolation(String),
    /// An option the locked Maven release reads unlike those raeva follows.
    #[error("{0}")]
    Unfollowed(String),
}

/// `(short, long, takes a value, value optional)` for every option in
/// Maven 3.9.11's `CLIManager`, and the four update options 3.10.0 adds,
/// which raeva ignores as it ignores `-U`.
const OPTIONS: &[(Option<&str>, Option<&str>, bool, bool)] = &[
    (Some("h"), Some("help"), false, false),
    (Some("f"), Some("file"), true, false),
    (Some("D"), Some("define"), true, false),
    (Some("o"), Some("offline"), false, false),
    (Some("v"), Some("version"), false, false),
    (Some("q"), Some("quiet"), false, false),
    (Some("X"), Some("debug"), false, false),
    (Some("e"), Some("errors"), false, false),
    (Some("N"), Some("non-recursive"), false, false),
    (Some("U"), Some("update-snapshots"), false, false),
    (Some("P"), Some("activate-profiles"), true, false),
    (Some("B"), Some("batch-mode"), false, false),
    (Some("nsu"), Some("no-snapshot-updates"), false, false),
    (Some("C"), Some("strict-checksums"), false, false),
    (Some("c"), Some("lax-checksums"), false, false),
    (Some("s"), Some("settings"), true, false),
    (Some("gs"), Some("global-settings"), true, false),
    (Some("t"), Some("toolchains"), true, false),
    (Some("gt"), Some("global-toolchains"), true, false),
    (Some("ff"), Some("fail-fast"), false, false),
    (Some("fae"), Some("fail-at-end"), false, false),
    (Some("fn"), Some("fail-never"), false, false),
    (Some("rf"), Some("resume-from"), true, false),
    (Some("pl"), Some("projects"), true, false),
    (Some("am"), Some("also-make"), false, false),
    (Some("amd"), Some("also-make-dependents"), false, false),
    (Some("l"), Some("log-file"), true, false),
    (Some("V"), Some("show-version"), false, false),
    (Some("emp"), Some("encrypt-master-password"), true, true),
    (Some("ep"), Some("encrypt-password"), true, true),
    (Some("T"), Some("threads"), true, false),
    (Some("b"), Some("builder"), true, false),
    (Some("ntp"), Some("no-transfer-progress"), false, false),
    (
        Some("itr"),
        Some("ignore-transitive-repositories"),
        false,
        false,
    ),
    (Some("npr"), Some("no-plugin-registry"), false, false),
    (Some("cpu"), Some("check-plugin-updates"), false, false),
    (Some("up"), Some("update-plugins"), false, false),
    (Some("npu"), Some("no-plugin-updates"), false, false),
    (Some("llr"), Some("legacy-local-repository"), false, false),
    (None, Some("raw-streams"), false, false),
    (None, Some("color"), true, true),
    (Some("UA"), Some("update-artifacts"), false, false),
    (Some("UM"), Some("update-metadata"), false, false),
    (None, Some("artifacts-update-policy"), true, false),
    (None, Some("metadata-update-policy"), true, false),
];

#[derive(Clone, Copy)]
struct CliOption {
    name: &'static str,
    takes_value: bool,
    value_optional: bool,
}

/// commons-cli `Options.getOption`: one leading `--` or `-` is dropped, then
/// the short names are tried before the long ones.
fn option(token: &str) -> Option<CliOption> {
    let name = token
        .strip_prefix("--")
        .or_else(|| token.strip_prefix('-'))
        .unwrap_or(token);
    let found = OPTIONS
        .iter()
        .find(|(short, _, _, _)| *short == Some(name))
        .or_else(|| OPTIONS.iter().find(|(_, long, _, _)| *long == Some(name)))?;
    let (short, long, takes_value, value_optional) = *found;
    Some(CliOption {
        name: short.or(long).unwrap_or_default(),
        takes_value,
        value_optional,
    })
}

/// The options of `MAVEN_ARGS` raeva cannot read as `mvn` does: those
/// that choose the global settings, the toolchains, the POM or the
/// repositories searched, and one Maven refuses.
const MAVEN_ARGS_REFUSED: &[&str] = &["gs", "t", "gt", "f", "itr", "llr"];

/// The reactor selection: options that pick which modules a build runs,
/// not what they resolve. raeva locks the whole reactor, so it reads them
/// and ignores them.
pub const REACTOR_SELECTION: [&str; 5] = ["-pl", "-am", "-amd", "-rf", "-N"];

/// The reactor selection option `option` is, if it is one.
fn reactor_selection(option: CliOption) -> Option<&'static str> {
    REACTOR_SELECTION
        .into_iter()
        .find(|selection| selection[1..] == *option.name)
}

/// What raeva takes from `MAVEN_ARGS`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MavenArgs {
    /// Its `-D`, `-P` and `-s` values.
    pub(crate) line: CommandLine,
    /// Its reactor selection options, each once.
    pub(crate) selection: Vec<&'static str>,
    /// Whether it holds `-o` (`--offline`).
    pub(crate) offline: bool,
}

/// One argument of `mvn`'s command line as `CLIManager.parse` reads it.
enum Word {
    /// An option, as written, with its value, its quotes stripped.
    Option {
        token: String,
        option: CliOption,
        value: Option<String>,
    },
    /// A `-` argument that names no option.
    Unknown(String),
    /// An argument that is no option, such as a goal, or one after `--`.
    Argument(String),
    /// The `--` that ends the options, and the argument it was split from,
    /// as `-B--`, where it is not an argument of its own.
    End { glued: Option<String> },
}

/// `args` as `CLIManager.parse` reads them: `CleanArgument.cleanArgs`, then
/// `GnuParser`'s flattening, each option taking the next argument as its
/// value unless that is an option, with the quotes around the value
/// stripped as commons-cli strips them. Also whether a quote is still open
/// at the end, which joins the arguments after `args`.
fn read_args(args: &[&str]) -> Result<(Vec<Word>, bool), MavenConfigError> {
    let (cleaned, open) = clean_args_open(args)?;
    let words = read_cleaned(&cleaned).into_iter();
    Ok((words.map(|(word, _)| word).collect(), open))
}

/// Where a [`Word`] is in the cleaned arguments: the index of the argument
/// it is, or is the end of, and of its value's, which is the same index
/// where the value is joined to the option.
#[derive(Clone, Copy)]
struct Place {
    at: usize,
    value_at: Option<usize>,
}

/// [`read_args`] of arguments `CleanArgument.cleanArgs` returned, each
/// word with its [`Place`].
fn read_cleaned(cleaned: &[String]) -> Vec<(Word, Place)> {
    let mut words = Vec::new();
    let mut tokens = flatten(cleaned).into_iter().peekable();
    while let Some((token, at, glued)) = tokens.next() {
        let place = Place { at, value_at: None };
        if token == "--" {
            let glued = glued.then(|| cleaned[at].clone());
            words.push((Word::End { glued }, place));
            let rest = tokens.by_ref().filter(|(token, _, _)| token != "--");
            words.extend(
                rest.map(|(token, at, _)| (Word::Argument(token), Place { at, value_at: None })),
            );
            break;
        }
        if token == "-" || !token.starts_with('-') {
            words.push((Word::Argument(token), place));
            continue;
        }
        let Some(option) = option(&token) else {
            words.push((Word::Unknown(token), place));
            continue;
        };
        let value = match tokens.peek() {
            Some((next, _, _))
                if option.takes_value
                    && !(next.starts_with('-') && self::option(next).is_some()) =>
            {
                tokens.next()
            }
            _ => None,
        };
        let value_at = value.as_ref().map(|(_, at, _)| *at);
        words.push((
            Word::Option {
                token,
                option,
                value: value.map(|(next, _, _)| strip_quotes(&next).to_string()),
            },
            Place { at, value_at },
        ));
    }
    words
}

/// The `-D`, `-P` and `-s` values of `MAVEN_ARGS`, which `mvn` splits at
/// white space, without removing quotes, and puts before the command
/// line's arguments, read as [`read_args`] reads them, or why raeva cannot
/// read it as `mvn` does, as a message that starts with "it": a file
/// pattern, which `sh` expands against the working directory, or on
/// Windows a character `mvn.cmd` or the java launcher reads, as a quote, a
/// delayed expansion `!` or a `cmd` operator; a quote left open, which
/// joins `mvn`'s own arguments; a `--`, after which `mvn` reads its own
/// arguments as goals; or an option that is not Maven's or that
/// [`MAVEN_ARGS_REFUSED`] holds. Names the option, never a value. Also its
/// [`REACTOR_SELECTION`] options and whether it holds `-o`.
pub(crate) fn maven_args(args: &str) -> Result<MavenArgs, String> {
    let unread = |why: String| {
        format!(
            "it {why}, which raeva cannot read as mvn does; pass the option to both raeva and \
             mvn, or put it in .mvn/maven.config"
        )
    };
    let (refused, reader) = match cfg!(windows) {
        true => ("\"*?[!&|<>^%\r\n", "mvn.cmd"),
        false => ("*?[", "the shell mvn runs in"),
    };
    if let Some(found) = args.chars().find(|c| refused.contains(*c)) {
        return Err(unread(format!("holds {found:?}, which {reader} expands")));
    }
    let words: Vec<&str> = (args.split([' ', '\t', '\n']))
        .filter(|word| !word.is_empty())
        .collect();
    let lone = |_| unread("holds a lone '\"'".to_string());
    // An option's value too: `mvn` then reads the arguments after it as
    // they are written, so raeva's `-Dmaven.repo.local=...` is no option.
    if clean_args(&words)
        .map_err(lone)?
        .iter()
        .any(|word| word == "--")
    {
        return Err(ends_options("--"));
    }
    let (words, open) = read_args(&words).map_err(lone)?;
    if open {
        return Err(unread(
            "holds a quote it does not close, which joins mvn's own arguments".into(),
        ));
    }
    let mut read = MavenArgs::default();
    for word in words {
        let (token, found, value) = match word {
            Word::Argument(_) => continue,
            Word::End { glued } => return Err(ends_options(glued.as_deref().unwrap_or("--"))),
            Word::Unknown(token) => {
                return Err(unread(format!(
                    "holds {}, which Maven 3.9 does not know",
                    unknown_named(&token)
                )));
            }
            Word::Option {
                token,
                option,
                value,
            } => (token, option, value),
        };
        let named = bounded(token.split('=').next().unwrap_or_default());
        if MAVEN_ARGS_REFUSED.contains(&found.name) {
            return Err(unread(format!("holds {named}")));
        }
        match (found.name, value) {
            ("D", Some(value)) => read.line.defines.push(value),
            ("P", Some(value)) => read.line.profiles.push(value),
            ("s", Some(value)) => read.line.settings.push(value),
            (_, None) if found.takes_value && !found.value_optional => {
                return Err(unread(format!("holds {named} without its value")));
            }
            _ => {}
        }
        read.offline |= found.name == "o";
        if let Some(selection) = reactor_selection(found)
            && !read.selection.contains(&selection)
        {
            read.selection.push(selection);
        }
    }
    Ok(read)
}

/// Why `MAVEN_ARGS` cannot hold `word`, a `--` or an argument that ends in
/// one, as `-B--`.
fn ends_options(word: &str) -> String {
    let split = match word {
        "--" => "",
        _ => ", which mvn splits into an option and a --",
    };
    format!(
        "it holds {}{split}; mvn puts MAVEN_ARGS before its own arguments and reads every \
         argument after a -- as a goal, so it would not read the options raeva mvn gives it, \
         as the local repository of the files raeva.lock pins; remove the -- from MAVEN_ARGS",
        bounded(word)
    )
}

/// How a message names `token`, a `-` argument that names no option,
/// without the text joined to an option, which may be a value: the longest
/// option it starts with, as `-gs` of `-gsSECRET` (Maven 3.9.12 also reads
/// `--gs`), else its dashes and first letter.
fn unknown_named(token: &str) -> String {
    let (dashes, body) = match token.strip_prefix("--") {
        Some(body) => ("--", body),
        None => ("-", token.strip_prefix('-').unwrap_or(token)),
    };
    let names = (OPTIONS.iter()).flat_map(|(short, long, _, _)| [*short, *long]);
    let joined = (names.flatten())
        .filter(|name| body.starts_with(name))
        .max_by_key(|name| name.len());
    match joined {
        Some(name) => format!("{dashes}{name} with text joined to it"),
        None => format!(
            "an argument that starts with {dashes}{}",
            body.chars().next().map(String::from).unwrap_or_default()
        ),
    }
}

/// What raeva reads of the arguments `raeva mvn` runs `mvn` with.
#[derive(Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildArguments {
    /// The `-D`, `-P` and `-s` values, which raeva resolves and checks
    /// with as Maven builds with them.
    pub line: CommandLine,
    /// The phases and goals, in order.
    pub targets: Vec<String>,
}

/// `args` as `mvn` reads them: their `-D`, `-P` and `-s`
/// values and their phases and goals. Every other Maven option only
/// changes how Maven runs, not which files it reads, and stays Maven's.
///
/// # Errors
///
/// Why raeva cannot run Maven with them on the local repository of the
/// files raeva.lock pins, naming the option, never a value: a POM (`-f`)
/// or global settings (`-gs`) other than the check reads, a local
/// repository, an option Maven does not know, one without its value, a
/// quote Maven would close with the arguments raeva adds, or an end of the
/// options that is not the first `--` argument, before which raeva adds
/// its own.
pub fn build_arguments(args: &[String]) -> Result<BuildArguments, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // raeva adds its options before the first `--` argument: Maven must
    // read the arguments before it as options that end there. Maven 3.9.12
    // and 3.10.0 split `-B--` into `-B --`, take the `--` after `-D` or
    // `--color` as its value, and join a quote across it.
    let end = (args.iter()).position(|arg| *arg == "--");
    let before = &args[..end.unwrap_or(args.len())];
    if let Ok((words, open)) = read_args(before) {
        if open && end.is_some() {
            // Maven closes a quote only in an argument that starts with one.
            let opened = (before.iter())
                .rposition(|arg| arg.starts_with('"'))
                .unwrap_or(0);
            return Err(format!(
                "argument {} opens a quote that Maven ends only at a later argument starting \
                 with a quote, or never, so it would read the options raeva adds before '--' \
                 inside the quote; close the quote before '--'",
                opened + 1
            ));
        }
        for word in &words {
            if let Word::End {
                glued: Some(glued), ..
            } = word
            {
                return Err(format!(
                    "{} ends in '--', which Maven splits off and reads as the end of its \
                     options, so it would read the options raeva adds after it as goals; write \
                     -- as an argument of its own",
                    bounded(glued)
                ));
            }
        }
        if let (
            Some(_),
            Some(Word::Option {
                token,
                option,
                value: None,
            }),
        ) = (end, words.last())
            && option.takes_value
        {
            return Err(format!(
                "{} has no value before '--', so Maven would take the '--' as its value and \
                 read what follows as options; give {} its value, or remove it",
                bounded(token),
                bounded(token)
            ));
        }
    }
    // Maven strips the quotes of `"--"` and reads what follows as goals,
    // the local repository raeva adds after the options among them.
    if (args.iter()).any(|arg| *arg != "--" && arg.trim_matches('"') == "--") {
        return Err(
            "an argument is a quoted '--', after which Maven reads the options raeva \
                    adds as goals; write -- without quotes"
                .to_string(),
        );
    }
    let (words, open) = read_args(&args).map_err(|_| "an argument is a lone '\"'".to_string())?;
    if open {
        return Err(
            "an argument opens a quote that no later one closes, which Maven would \
                    close with the arguments raeva adds after them"
                .to_string(),
        );
    }
    let mut read = BuildArguments::default();
    for word in words {
        let (token, found, value) = match word {
            Word::Argument(target) => {
                read.targets.push(target);
                continue;
            }
            Word::End { .. } => continue,
            Word::Unknown(token) => {
                return Err(format!(
                    "{} is not an option of Maven 3.9 or 3.10; raeva's own options go before \
                     'mvn', as in 'raeva --json mvn test'",
                    unknown_named(&token)
                ));
            }
            Word::Option {
                token,
                option,
                value,
            } => (token, option, value),
        };
        let named = bounded(token.split('=').next().unwrap_or_default());
        match (found.name, value) {
            ("f", _) => {
                return Err(format!(
                    "{named} builds another POM than raeva.lock is checked for; run raeva with \
                     -C <the project directory> instead"
                ));
            }
            ("gs", _) => {
                return Err(format!(
                    "{named} reads a global settings file, which raeva does not read; pass the \
                     file with -s if the build needs it"
                ));
            }
            ("itr", _) => {
                return Err(format!(
                    "{named} changes the repositories Maven resolves from, which raeva reads \
                     from .mvn/maven.config; put it there"
                ));
            }
            ("llr", _) => {
                return Err(format!(
                    "{named} reads the local repository as Maven 2 wrote it, unlike the one \
                     raeva mvn makes of the files raeva.lock pins"
                ));
            }
            ("D", Some(value)) => {
                let (name, _) = define_property(&value);
                if sets_local_repository(name) {
                    return Err(format!(
                        "-D{} sets the local repository, which raeva mvn sets itself, to a \
                         repository of the files raeva.lock pins; remove it",
                        bounded(name)
                    ));
                }
                if let Some(redirect) = launch_redirect(name) {
                    return Err(format!("-D{} {redirect}", bounded(name)));
                }
                read.line.defines.push(value);
            }
            ("P", Some(value)) => read.line.profiles.push(value),
            ("s", Some(value)) => read.line.settings.push(value),
            (_, None) if found.takes_value && !found.value_optional => {
                return Err(format!("{named} has no value"));
            }
            _ => {}
        }
    }
    Ok(read)
}

/// A part of `mvn`'s arguments as `mvn` reads them, which [`shown_args`]
/// shows.
#[derive(Debug, PartialEq, Eq)]
pub enum MavenPart<'a> {
    /// An option, an argument of its own, by its short name where it has
    /// one.
    Name(&'static str),
    /// The value of the option of that name, joined to it or the argument
    /// after it.
    Value(&'static str, &'a str),
    /// A phase or goal, or an argument after `--`.
    Argument(&'a str),
    /// A `-` argument that names no option.
    Unknown(&'a str),
}

/// `args`, `mvn`'s arguments, each part of them as [`build_arguments`]
/// reads it shown as `show` shows it, the text before a value joined to
/// its option as given: `-D` of `-Dk=v` and `--define=` of `--define=k=v`.
/// `None` where an argument holds a quote, which `mvn` joins across
/// arguments.
pub fn shown_args(
    args: &[String],
    mut show: impl FnMut(MavenPart<'_>) -> Option<String>,
) -> Option<Vec<String>> {
    if args.iter().any(|arg| arg.contains('"')) {
        return None;
    }
    let mut shown: Vec<Option<String>> = args.iter().cloned().map(Some).collect();
    // The text of an argument before the part of it that is `tail`.
    let head = |at: usize, tail: &str| args[at][..args[at].len() - tail.len()].to_string();
    for (word, Place { at, value_at }) in read_cleaned(args) {
        match &word {
            Word::Option { option, value, .. } => {
                if value_at != Some(at) {
                    shown[at] = show(MavenPart::Name(option.name)).map(|_| args[at].clone());
                }
                if let (Some(value), Some(value_at)) = (value, value_at) {
                    let text = show(MavenPart::Value(option.name, value));
                    shown[value_at] = match value_at == at {
                        true => text.map(|text| head(at, value) + &text),
                        false => text,
                    };
                }
            }
            Word::Argument(token) => {
                let text = show(MavenPart::Argument(token));
                shown[at] = match args[at] == *token {
                    true => text,
                    false => text.map(|text| head(at, token) + &text),
                };
            }
            Word::Unknown(token) => shown[at] = show(MavenPart::Unknown(token)),
            Word::End { .. } => {}
        }
    }
    Some(shown.into_iter().flatten().collect())
}

/// Java's line terminators: `\n`, `\r\n` or a lone `\r`.
fn java_lines(content: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(content);
    std::iter::from_fn(move || {
        let text = rest?;
        match text.find(['\n', '\r']) {
            Some(end) => {
                let skip = if text[end..].starts_with("\r\n") {
                    2
                } else {
                    1
                };
                rest = Some(&text[end + skip..]).filter(|tail| !tail.is_empty());
                Some(&text[..end])
            }
            None => {
                rest = None;
                Some(text)
            }
        }
    })
}

/// `CleanArgument.cleanArgs`: an argument starting with `"` opens a buffer
/// that following arguments join, separated by a space, until an argument
/// that both starts and ends with `"`, or another opening `"`, closes it.
fn clean_args(args: &[&str]) -> Result<Vec<String>, MavenConfigError> {
    clean_args_open(args).map(|(cleaned, _)| cleaned)
}

/// [`clean_args`], and whether the last buffer is still open.
fn clean_args_open(args: &[&str]) -> Result<(Vec<String>, bool), MavenConfigError> {
    let mut cleaned = Vec::new();
    let mut current: Option<String> = None;
    for arg in args {
        let mut added_to_buffer = false;
        if let Some(rest) = arg.strip_prefix('"') {
            if let Some(open) = current.take() {
                cleaned.push(open);
            }
            current = Some(rest.to_string());
            added_to_buffer = true;
        }
        if added_to_buffer && arg.ends_with('"') {
            let mut buffer = current.take().unwrap_or_default();
            // Maven shortens the buffer by one, which throws for a lone `"`.
            if buffer.pop().is_none() {
                return Err(MavenConfigError::BrokenQuote);
            }
            cleaned.push(buffer);
            continue;
        }
        if !added_to_buffer {
            match current.as_mut() {
                Some(buffer) => {
                    buffer.push(' ');
                    buffer.push_str(arg);
                }
                None => cleaned.push((*arg).to_string()),
            }
        }
    }
    let open = current.is_some();
    if let Some(open) = current {
        cleaned.push(open);
    }
    Ok((cleaned, open))
}

/// `GnuParser.flatten`: `--opt=value` and `-Xvalue` become an option token
/// followed by a value token. Each token comes with the index of its
/// argument, and whether it was split from the end of it.
fn flatten(args: &[String]) -> Vec<(String, usize, bool)> {
    let mut tokens = Vec::with_capacity(args.len());
    let mut args = args.iter().enumerate();
    while let Some((at, arg)) = args.next() {
        if arg == "--" {
            tokens.push((arg.clone(), at, false));
            tokens.extend(args.by_ref().map(|(at, arg)| (arg.clone(), at, false)));
            break;
        }
        if arg == "-" || !arg.starts_with('-') || option(arg).is_some() {
            tokens.push((arg.clone(), at, false));
            continue;
        }
        let name = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or(arg);
        let split = match name.find('=') {
            Some(equals) if option(&name[..equals]).is_some() => arg.find('=').map(|at| (at, 1)),
            _ if arg.is_char_boundary(2) && option(&arg[..2]).is_some() => Some((2, 0)),
            _ => None,
        };
        match split {
            Some((end, skip)) => {
                tokens.push((arg[..end].to_string(), at, false));
                tokens.push((arg[end + skip..].to_string(), at, true));
            }
            None => tokens.push((arg.clone(), at, false)),
        }
    }
    tokens
}

/// commons-cli's `Util.stripLeadingAndTrailingQuotes`.
fn strip_quotes(value: &str) -> &str {
    match value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
    {
        Some(inner) if !inner.contains('"') => inner,
        _ => value,
    }
}

#[cfg(test)]
pub(crate) fn parse(content: &str) -> Result<MavenConfigOptions, MavenConfigError> {
    parse_for(
        Some(content),
        &CommandLine::default(),
        &ModelEnvironment::default(),
        Path::new("/project"),
    )
}

/// The directory names `MavenCli` expands in option values ahead of the
/// system properties and the `-D` values. `session.topDirectory` is the
/// canonical directory `mvn` runs in, the project's, and
/// `session.rootDirectory` the nearest one from there up that holds `.mvn`,
/// which `MavenCli` finds on the canonical path; without one it reads ahead
/// of a `-D` of its name as undefined, [`ROOTLESS`].
/// `maven.multiModuleProjectDirectory` is the launcher's, as `mvn` passes
/// it, which may be above the project, below a `-D` of its name.
fn insert_root(map: &mut PropertyMap, project_root: &Path, environment: &ModelEnvironment) {
    let top = environment.reactor_root().unwrap_or(project_root);
    map.insert("session.topDirectory", top.to_string_lossy().as_ref());
    match environment.root_directory() {
        Some(root) => map.insert("session.rootDirectory", root.to_string_lossy().as_ref()),
        None => map.insert("session.rootDirectory", ROOTLESS),
    }
    if map.get("maven.multiModuleProjectDirectory").is_none() {
        let root = project_root.to_string_lossy();
        let launcher = environment.launcher_root().unwrap_or(&root);
        map.insert("maven.multiModuleProjectDirectory", launcher);
    }
}

/// The system properties `MavenCli` expands option values with on the
/// platform being locked: those the JVM and `mvn` set that raeva answers
/// ([`rv_maven_model::answered_host_properties`]), and the other
/// `.mvn/jvm.config` values but those of JVM-owned names, which some JDKs
/// keep their own of. One raeva does not read stays as written.
fn host_system_properties(environment: &ModelEnvironment) -> Vec<(String, String)> {
    // Interpolation asks the environment for `java.version`, which warns of
    // a stand-in JDK once a value reads it.
    let mut answered = rv_maven_model::answered_host_properties(environment);
    answered.retain(|(name, _)| *name != "java.version");
    let mut properties: Vec<(String, String)> = (environment.system_properties().iter())
        .filter(|(name, _)| !answered.iter().any(|(known, _)| known == name))
        .filter(|(name, _)| !rv_maven_model::jvm_owned(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    properties.extend(
        answered
            .into_iter()
            .map(|(name, value)| (name.to_string(), value)),
    );
    properties
}

/// Refuse the `-D` value `value` of `name`, as `MavenCli` expanded it, when
/// it still takes a name a JVM option may set in a way raeva does not
/// read: `MavenCli` expands it before a POM's properties could fill it.
fn refuse_unread_option(
    name: &str,
    value: &str,
    environment: &ModelEnvironment,
) -> Result<(), MavenConfigError> {
    let unread = (value.split("${").skip(1))
        .filter_map(|rest| rest.split_once('}'))
        .map(|(read, _)| read)
        .find(|read| environment.unread_system_property(read));
    let Some(read) = unread else {
        return Ok(());
    };
    let why = crate::unread_jvm_option(read).unwrap_or_default();
    Err(MavenConfigError::Interpolation(format!(
        "-D{} takes ${{{}}}, which mvn's JVM may take from its options, where {why}, which \
         raeva cannot read exactly; write that option plainly, or define {} on the command \
         line of both raeva and mvn",
        bounded(name),
        bounded(read),
        bounded(read)
    )))
}

/// The value [`insert_root`] gives `session.rootDirectory` where no
/// directory holds `.mvn`.
const ROOTLESS: &str = "\0rootless\0";

/// `MavenCli` fails the build on `${session.rootDirectory}` where no
/// directory holds `.mvn`.
fn refuse_rootless(value: &str) -> Result<(), MavenConfigError> {
    match value.contains(ROOTLESS) {
        true => Err(MavenConfigError::Interpolation(
            "${session.rootDirectory} names the nearest directory from the project up that \
             holds a .mvn directory, and there is none, which fails Maven's build too; create \
             .mvn in the project's root directory"
                .to_string(),
        )),
        false => Ok(()),
    }
}

/// Parse `.mvn/maven.config`, `None` when there is none, merged with
/// `command_line` for a build in `environment`, the platform being locked.
/// The command line's `-D` values come after the file's, so they win, and
/// its `-P` values come first. `${...}` in `-D`, `-P` and `-s` values
/// resolves against the platform's system properties as `MavenCli` resolves
/// it against its own (`host_system_properties`), a `-P` value that takes
/// one raeva does not read failing, `${session.rootDirectory}` and
/// `${session.topDirectory}` against `project_root`, and
/// `${maven.multiModuleProjectDirectory}` against the launcher's directory.
pub fn parse_for(
    content: Option<&str>,
    command_line: &CommandLine,
    environment: &ModelEnvironment,
    project_root: &Path,
) -> Result<MavenConfigOptions, MavenConfigError> {
    let written = match content {
        Some(content) => written_values(content)?,
        None => Written::default(),
    };
    let defines = written.defines.iter().chain(&command_line.defines);
    let profiles = command_line.profiles.iter().chain(&written.profiles);
    let release = environment.maven_release();
    let interpolated = rv_maven_model::MavenChange::CommandLineInterpolated;
    let utf8 = rv_maven_model::MavenChange::MavenConfigUtf8;
    if !release.has(utf8) && content.is_some_and(|content| !content.is_ascii()) {
        let construct = "text that is not ASCII in .mvn/maven.config";
        return Err(MavenConfigError::Unfollowed(
            release.unfollowed(construct, utf8),
        ));
    }
    if !release.has(interpolated) {
        // The value `mvn` keeps of each: a name's last `-D`, every `-P`, the
        // first `-s`. A `-D` value is not shown, as it may be a secret.
        let mut kept = BTreeMap::new();
        for define in defines.clone() {
            let (name, value) = define_property(define);
            kept.insert(name, value);
        }
        let define = (kept.into_iter()).find(|(_, value)| value.contains("${"));
        let settings = (command_line.settings.first()).or(written.settings.as_ref());
        let construct = match define {
            Some((name, _)) => Some(format!("the value of -D{}", bounded(name))),
            None => (profiles.clone().chain(settings))
                .find(|value| value.contains("${"))
                .map(|value| format!("the option value {}", bounded(value))),
        };
        if let Some(construct) = construct {
            return Err(MavenConfigError::Unfollowed(
                release.unfollowed(&construct, interpolated),
            ));
        }
    }
    let mut options = MavenConfigOptions::default();
    let system_properties = host_system_properties(environment);
    let mut raw = PropertyMap::new();
    for (name, value) in &system_properties {
        raw.insert(name, value);
    }
    let mut names = Vec::new();
    let mut named = HashSet::new();
    for define in defines {
        let (name, value) = define_property(define);
        if name.is_empty() {
            return Err(MavenConfigError::EmptyPropertyName(define.clone()));
        }
        if named.insert(name) {
            names.push(name.to_string());
        }
        raw.insert(name, value);
    }
    // `MavenCli.populateProperties` expands each value against the `-D`
    // values as written and the system properties.
    let mut lookup = raw.clone();
    insert_root(&mut lookup, project_root, environment);
    let mut session = PropertyMap::new();
    for (name, value) in &system_properties {
        session.insert(name, value);
    }
    // Values matter only when a model reads their names. The configuration
    // hash covers those effective values without recording eager host reads.
    let property_environment = environment.detached();
    let marker = |name: &str| format!("\u{1}{name}\u{1}");
    let mut platform_free = lookup.clone();
    for name in rv_maven_model::PLATFORM_PROPERTIES {
        if !named.contains(name) {
            platform_free.insert(name, marker(name));
        }
    }
    for name in names {
        let value = raw.get(&name).cloned().unwrap_or_default();
        if value.contains("${") {
            options.expanded_properties.insert(name.clone());
            let (_, read) = lookup.interpolate_str_exact_names(&value, &property_environment);
            let reference = |read: &String| format!("${{{read}}}");
            let secrets: Vec<String> = (read.into_iter())
                .filter(|read| *read != name && crate::secret_named(read))
                .filter(|read| {
                    (lookup.interpolate_str_exact(&reference(read), &property_environment))
                        .is_ok_and(|value| {
                            crate::redact::register_named_secret(&value);
                            value != reference(read)
                        })
                })
                .collect();
            if !secrets.is_empty() {
                options.secret_inputs.insert(name.clone(), secrets);
            }
        }
        let expanded = lookup
            .interpolate_str_exact(&value, &property_environment)
            .map_err(|error| MavenConfigError::Interpolation(error.to_string()))?;
        if value.contains("${")
            && let Ok(free) = platform_free.interpolate_str_exact(&value, &property_environment)
            && free != expanded
        {
            let free = (rv_maven_model::PLATFORM_PROPERTIES.into_iter())
                .fold(free, |free, read| {
                    free.replace(&marker(read), &format!("${{{read}}}"))
                });
            options.platform_values.insert(name.clone(), free);
        }
        let value = expanded;
        refuse_rootless(&value)?;
        refuse_unread_option(&name, &value, environment)?;
        session.insert(name.as_str(), value.as_str());
        options.properties.insert(name, value);
    }
    insert_root(&mut session, project_root, environment);

    // `MavenCli.properties` then expands every other option value against
    // the system properties, which by then hold the `-D` values too.
    let (mut active, mut inactive) = (HashSet::new(), HashSet::new());
    for value in profiles {
        let value = session
            .interpolate_str_exact(value, environment)
            .map_err(|error| MavenConfigError::Interpolation(error.to_string()))?;
        if let Some(name) = rv_maven_model::unread_host_reference(&value, environment) {
            let fix = rv_maven_model::unread_property_fix(&name, environment);
            return Err(MavenConfigError::UnreadHostProperty(name, fix));
        }
        refuse_rootless(&value)?;
        for (off, profile) in profile_actions(&value, release) {
            let (destination, seen) = match off {
                true => (&mut options.inactive_profiles, &mut inactive),
                false => (&mut options.active_profiles, &mut active),
            };
            if seen.insert(profile.to_string()) {
                destination.push(profile.to_string());
            }
        }
    }
    Ok(options)
}

/// The `-D` and `-P` options `mvn` reads from `.mvn/maven.config`'s
/// `content` and from `command_line`, as written: the file's `-D` values
/// first, so a later one of the command line wins, and its `-P` values
/// last. A file that does not parse adds none.
pub fn with_maven_config(content: Option<&str>, command_line: &CommandLine) -> CommandLine {
    let written = content
        .and_then(|content| written_values(content).ok())
        .unwrap_or_default();
    CommandLine {
        defines: (written.defines.into_iter())
            .chain(command_line.defines.iter().cloned())
            .collect(),
        profiles: (command_line.profiles.iter().cloned())
            .chain(written.profiles)
            .collect(),
        settings: (command_line.settings.iter().cloned())
            .chain(written.settings)
            .collect(),
        maven_dir: command_line.maven_dir.clone(),
    }
}

/// Each profile id a `-P` value names, and whether it deselects it, as
/// `release`'s MavenCli reads the value: StringTokenizer skips empty
/// tokens, then String.trim, then the action's prefix, then, from 3.10.2,
/// one `?`, skipping an id left empty.
pub fn profile_actions<'a>(
    value: &'a str,
    release: &rv_maven_model::MavenRelease,
) -> impl Iterator<Item = (bool, &'a str)> {
    let optional = release.has(rv_maven_model::MavenChange::OptionalProfileIds);
    (value.split(',').filter(|action| !action.is_empty())).filter_map(move |action| {
        let action = java_trim(action);
        let (inactive, id) = match action.strip_prefix(['-', '!']) {
            Some(id) => (true, id),
            None => (false, action.strip_prefix('+').unwrap_or(action)),
        };
        match optional {
            true => Some((inactive, id.strip_prefix('?').unwrap_or(id)))
                .filter(|(_, id)| !id.is_empty()),
            false => Some((inactive, id)),
        }
    })
}

/// One `-P` action as `release`'s Maven reads it back: `!id` deselects,
/// an `id` that starts with `!`, `-` or `+` takes the `+` it needs to be
/// selected, and from 3.10.2 one that starts with `?` takes the `?` that
/// `mvn` takes off.
pub fn profile_action(inactive: bool, id: &str, release: &rv_maven_model::MavenRelease) -> String {
    let prefix = match inactive {
        true => "!",
        false if id.starts_with(['!', '-', '+']) => "+",
        false => "",
    };
    let optional =
        release.has(rv_maven_model::MavenChange::OptionalProfileIds) && id.starts_with('?');
    format!("{prefix}{}{id}", if optional { "?" } else { "" })
}

/// The first `-s` file of `command_line`, else of `.mvn/maven.config`
/// `content`, `None` when neither names one, as commons-cli's
/// `getOptionValue` answers it from `MavenCli`'s merge, which puts the
/// command line first. It is expanded against the `-D` values of both
/// and the system properties, with `${session.rootDirectory}` and
/// `${session.topDirectory}` as `project_root` and
/// `maven.multiModuleProjectDirectory` as the launcher's directory. A
/// relative path is taken from the directory `mvn` runs in, as Maven
/// takes it: [`CommandLine::maven_dir`], else the working directory.
///
/// # Errors
///
/// As [`parse_for`], which it runs whether or not there is a `-s`.
pub fn settings_file(
    content: Option<&str>,
    command_line: &CommandLine,
    environment: &ModelEnvironment,
    project_root: &Path,
    user_home: Option<&Path>,
) -> Result<Option<PathBuf>, MavenConfigError> {
    let options = parse_for(content, command_line, &environment.detached(), project_root)?;
    let written = content.map(written_values).transpose()?;
    let Some(value) =
        (command_line.settings.first()).or_else(|| written.as_ref()?.settings.as_ref())
    else {
        return Ok(None);
    };
    let mut session = PropertyMap::new();
    for (name, value) in &host_system_properties(environment) {
        session.insert(name, value);
    }
    if let Some(home) = user_home.and_then(Path::to_str) {
        session.insert("user.home", home);
    }
    for (name, value) in &options.properties {
        session.insert(name, value);
    }
    insert_root(&mut session, project_root, environment);
    let value = session
        .interpolate_str_exact(value, environment)
        .map_err(|error| MavenConfigError::Interpolation(error.to_string()))?;
    refuse_rootless(&value)?;
    let value = match &command_line.maven_dir {
        Some(dir) if Path::new(&value).is_relative() => dir.join(value),
        _ => PathBuf::from(value),
    };
    let path = std::path::absolute(&value).unwrap_or(value);
    Ok(Some(
        (path.components())
            .filter(|component| *component != Component::CurDir)
            .collect(),
    ))
}

/// The options `.mvn/maven.config` names that raeva does not read from it:
/// the [`REACTOR_SELECTION`], since raeva locks the whole reactor.
///
/// # Errors
///
/// When Maven refuses the file's syntax, before any value is expanded, and
/// for `-gs`, a global settings file, which raeva does not read.
pub fn ignored_options(content: &str) -> Result<Vec<&'static str>, MavenConfigError> {
    let written = written_values(content)?;
    if written.global_settings {
        return Err(MavenConfigError::GlobalSettings);
    }
    Ok(written.selection)
}

/// Whether `.mvn/maven.config` holds `-o` (`--offline`).
pub(crate) fn sets_offline(content: Option<&str>) -> bool {
    content.is_some_and(|content| written_values(content).is_ok_and(|written| written.offline))
}

/// Whether `.mvn/maven.config` holds `-q` (`--quiet`).
pub(crate) fn sets_quiet(content: Option<&str>) -> bool {
    content.is_some_and(|content| written_values(content).is_ok_and(|written| written.quiet))
}

/// Whether `.mvn/maven.config` holds `-itr`
/// (`--ignore-transitive-repositories`).
pub(crate) fn ignores_transitive_repositories(content: Option<&str>) -> bool {
    content.is_some_and(|content| {
        written_values(content).is_ok_and(|written| written.ignore_transitive_repositories)
    })
}

/// Whether a `-P` value of `.mvn/maven.config` or `command_line` holds a
/// `${...}`, so the profiles it selects can differ by platform.
pub(crate) fn selects_profiles_by_expression(
    content: Option<&str>,
    command_line: &CommandLine,
) -> bool {
    let written = content.map_or_else(|| Ok(Written::default()), written_values);
    written.is_ok_and(|written| {
        (written.profiles.iter())
            .chain(&command_line.profiles)
            .any(|p| p.contains("${"))
    })
}

/// The option values of a `.mvn/maven.config` that `raeva` reads, as
/// written.
#[derive(Default)]
struct Written {
    defines: Vec<String>,
    profiles: Vec<String>,
    /// The first `-s` value.
    settings: Option<String>,
    global_settings: bool,
    /// `-q` (`--quiet`).
    quiet: bool,
    offline: bool,
    ignore_transitive_repositories: bool,
    /// The [`REACTOR_SELECTION`] options, each once.
    selection: Vec<&'static str>,
}

/// The most options `.mvn/maven.config` may hold: a project's has a few,
/// and each costs every command that reads the file.
const MAX_OPTIONS: usize = 10_000;

fn written_values(content: &str) -> Result<Written, MavenConfigError> {
    let lines: Vec<&str> = java_lines(content)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let (words, _) = read_args(&lines)?;
    if words.len() > MAX_OPTIONS {
        return Err(MavenConfigError::TooManyOptions(words.len()));
    }
    let mut written = Written::default();
    let mut entries = Vec::new();
    for word in words {
        let (option, value) = match word {
            Word::Argument(entry) => {
                entries.push(entry);
                continue;
            }
            // Maven reads the file apart from the command line, which its
            // `--` does not reach.
            Word::End { .. } => continue,
            // Maven's own message, for the project's file.
            Word::Unknown(token) => return Err(MavenConfigError::UnrecognizedOption(token)),
            Word::Option { option, value, .. } => (option, value),
        };
        match option.name {
            "llr" => return Err(MavenConfigError::UnsupportedOption),
            "f" => return Err(MavenConfigError::ProjectFile),
            _ => {}
        }
        written.offline |= option.name == "o";
        written.quiet |= option.name == "q";
        written.ignore_transitive_repositories |= option.name == "itr";
        if let Some(selection) = reactor_selection(option)
            && !written.selection.contains(&selection)
        {
            written.selection.push(selection);
        }
        if !option.takes_value {
            continue;
        }
        match (option.name, value) {
            ("D", Some(value)) => written.defines.push(value),
            ("P", Some(value)) => written.profiles.push(value),
            ("s", Some(value)) => {
                written.settings.get_or_insert(value);
            }
            ("gs", Some(_)) => written.global_settings = true,
            (_, Some(_)) => {}
            (name, None) if !option.value_optional => {
                return Err(MavenConfigError::MissingArgument(name.to_string()));
            }
            (_, None) => {}
        }
    }
    if !entries.is_empty() {
        return Err(MavenConfigError::UnrecognizedEntries(entries));
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file of more options than raeva reads is refused, by their number;
    /// one of as many as it reads is read, in time that grows with it.
    #[test]
    fn a_maven_config_of_too_many_options_is_refused() {
        let defines = |count: usize| -> String {
            (0..count)
                .map(|n| format!("-Dk{n}=v{n}\n-Pp{n}\n"))
                .collect()
        };
        let error = (written_values(&defines(MAX_OPTIONS / 2 + 1)).err()).expect("refused");
        assert_eq!(
            error.to_string(),
            format!(
                "it holds {} options, more than the {MAX_OPTIONS} raeva reads; remove those the \
                 build does not need",
                MAX_OPTIONS + 2
            )
        );
        let content = defines(MAX_OPTIONS / 2);
        let environment = ModelEnvironment::default();
        let started = std::time::Instant::now();
        let options = parse_for(
            Some(&content),
            &CommandLine::default(),
            &environment,
            Path::new("/p"),
        )
        .unwrap();
        assert_eq!(options.properties.len(), MAX_OPTIONS / 2);
        assert_eq!(options.active_profiles.len(), MAX_OPTIONS / 2);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// `MAVEN_ARGS` reads its `-s` in each spelling `mvn` takes, and
    /// refuses `-gs`, while its other options pass and its `-D` and `-P`
    /// are read.
    #[test]
    fn maven_args_reads_a_settings_file() {
        for args in [
            "-s /b/settings.xml",
            "-B -s/b/settings.xml",
            "--settings=/b/settings.xml",
            "--settings /b/settings.xml",
            "-s \"/b/settings.xml\"",
        ] {
            // `mvn.cmd` reads a quote, so on Windows it refuses.
            if cfg!(windows) && args.contains('"') {
                assert_windows_refuses(args);
                continue;
            }
            assert_eq!(
                maven_args(args).unwrap().line.settings,
                ["/b/settings.xml"],
                "{args}"
            );
        }
        for args in ["-gs /b/settings.xml", "--global-settings /b/settings.xml"] {
            let error = maven_args(args).unwrap_err();
            assert!(error.starts_with("it holds -"), "{args}: {error}");
        }
        let read = maven_args("-B -V --show-version -nsu -ntp -T 1C -Duser.home=/a -Pci").unwrap();
        assert_eq!(
            (read.line.defines, read.line.profiles),
            (vec!["user.home=/a".into()], vec!["ci".into()])
        );
    }

    /// The reactor selection of `MAVEN_ARGS` is read with its values, in
    /// each spelling Maven takes, and named once each; the options that
    /// pick other files still refuse.
    #[test]
    fn maven_args_reads_a_reactor_selection() {
        for (args, selection) in [
            ("-pl core -am", &["-pl", "-am"][..]),
            ("--projects core --also-make", &["-pl", "-am"]),
            ("-pl=core -Dx=1", &["-pl"]),
            ("--projects=a,b -amd -pl c", &["-pl", "-amd"]),
            ("-rf :core -N", &["-rf", "-N"]),
            ("--resume-from core --non-recursive", &["-rf", "-N"]),
        ] {
            let read = maven_args(args).unwrap();
            assert_eq!(read.selection, selection, "{args}");
        }
        let read = maven_args("-pl core -Pci").unwrap();
        assert_eq!(read.line.profiles, ["ci"]);
        assert!(read.line.defines.is_empty());
        for (args, named) in [
            ("-pl core -f other.xml", "-f"),
            ("-t tc.xml -am", "-t"),
            ("-gt tc.xml", "-gt"),
            ("-itr", "-itr"),
            ("-llr", "-llr"),
            ("-pl", "-pl"),
            ("-plcore", "-pl with text joined to it"),
        ] {
            let error = maven_args(args).unwrap_err();
            assert!(
                error.starts_with(&format!("it holds {named}")),
                "{args}: {error}"
            );
        }
    }

    /// On Windows `MAVEN_ARGS` with a `"`, which `mvn.cmd` reads, refuses.
    fn assert_windows_refuses(args: &str) {
        let error = maven_args(args).unwrap_err();
        assert!(error.contains("mvn.cmd"), "{args}: {error}");
    }

    /// `MAVEN_ARGS` takes Maven's quote cleaning after `sh` splits it,
    /// as `.mvn/maven.config` does: a word that starts and ends with `"`
    /// loses them, and a value apart from its option loses the quotes
    /// around it, while a quote inside a word stays. A quote left open
    /// joins `mvn`'s own arguments, so it refuses. On Windows a `"` refuses.
    #[test]
    fn maven_args_cleans_quotes_as_maven_does() {
        for (args, defines, profiles) in [
            ("-P \"b\"", &[][..], &["b"][..]),
            ("\"-Pb\"", &[], &["b"]),
            ("-P\"b\"", &[], &["b"]),
            ("--activate-profiles=\"b\"", &[], &["b"]),
            ("-D \"x=1\"", &["x=1"], &[]),
            ("-D\"x=1\"", &["x=1"], &[]),
            ("\"-Dx=1\"", &["x=1"], &[]),
            ("-Dx=\"a\"", &["x=\"a\""], &[]),
        ] {
            if cfg!(windows) {
                assert_windows_refuses(args);
                continue;
            }
            let read = maven_args(args).unwrap();
            assert_eq!(read.line.defines, defines, "{args}");
            assert_eq!(read.line.profiles, profiles, "{args}");
        }
        #[cfg(unix)]
        {
            // `sh` keeps quotes and `!`, and splits at a line break.
            let read = maven_args("-Dq=\"a\"\n-P!e,'f' -D\\x=\\").unwrap();
            assert_eq!(read.line.defines, ["q=\"a\"", "\\x=\\"]);
            assert_eq!(read.line.profiles, ["!e,'f'"]);
        }
        // Maven closes a quote only in the word that opens it, so
        // `"-Dx=a b"` joins the goals after it, and the build has none.
        for args in ["\"-Pb", "\"-Dx=a b\"", "\""] {
            assert!(maven_args(args).is_err(), "{args}");
        }
    }

    /// Each action reads back as the one it writes, in Maven 3.9 and in
    /// 3.10.2, and selecting `!c` is written apart from deselecting `c`.
    #[test]
    fn a_profile_action_reads_back_as_written() {
        for version in ["3.9.16", "3.10.0", "3.10.2"] {
            let release = rv_maven_model::MavenRelease::of_version(version).unwrap();
            for action in [
                (false, "c"),
                (true, "c"),
                (false, "!c"),
                (false, "-c"),
                (false, "+c"),
                (true, "!c"),
                (false, "?c"),
                (true, "?c"),
                (false, "??c"),
            ] {
                let written = profile_action(action.0, action.1, &release);
                let read: Vec<_> = profile_actions(&written, &release).collect();
                assert_eq!(read, [action], "{version} {written}");
            }
            assert_eq!(profile_action(false, "c", &release), "c");
            assert_eq!(profile_action(true, "c", &release), "!c");
        }
    }

    /// Maven 3.10.2 reads `?id` as `id`, after the `!`, `-` or `+`, and
    /// skips an id it leaves empty; 3.9 and 3.10.0 keep the `?` in the id.
    /// Maven 3.10.2 activates `extras` for `-P ?extras` and deactivates it
    /// for `-P !?extras`; 3.9.16 warns that `?extras` does not exist.
    #[test]
    fn maven_310_2_takes_the_question_mark_off_a_profile_id() {
        let read = |version: &str, value: &'static str| -> Vec<(bool, &'static str)> {
            let release = rv_maven_model::MavenRelease::of_version(version).unwrap();
            profile_actions(value, &release).collect()
        };
        let value = "?a, !?b,-?c,+?d,??e,?!f,?, !?,?+g";
        assert_eq!(
            read("3.10.2", value),
            [
                (false, "a"),
                (true, "b"),
                (true, "c"),
                (false, "d"),
                (false, "?e"),
                (false, "!f"),
                (false, "+g")
            ]
        );
        for version in ["3.9.16", "3.10.0"] {
            assert_eq!(
                read(version, value),
                [
                    (false, "?a"),
                    (true, "?b"),
                    (true, "?c"),
                    (false, "?d"),
                    (false, "??e"),
                    (false, "?!f"),
                    (false, "?"),
                    (true, "?"),
                    (false, "?+g")
                ],
                "{version}"
            );
        }
    }

    /// Maven 3.10's `mvn` writes the project directory in with `sed`,
    /// where `&` is the text it replaces; a `\`, `|` or line break there
    /// refuses. Maven 3.9's writes nothing in.
    #[test]
    fn maven_310_writes_the_project_directory_in_as_sed_does() {
        let sed = |text: &str, root: &str| sed_project_basedir(text, root);
        assert_eq!(
            sed("-Duser.home=$MAVEN_PROJECTBASEDIR/hh", "/p/a&b"),
            Ok("-Duser.home=/p/a$MAVEN_PROJECTBASEDIRb/hh".to_string())
        );
        assert_eq!(
            sed(
                "-Da=${MAVEN_PROJECTBASEDIR} -Db=$MAVEN_PROJECTBASEDIR",
                "/r&"
            ),
            Ok("-Da=/r${MAVEN_PROJECTBASEDIR} -Db=/r$MAVEN_PROJECTBASEDIR".to_string())
        );
        assert_eq!(sed("-Da=$MAVEN_PROJECTBASEDIR", "/r"), Ok("-Da=/r".into()));
        for root in ["/a\\b", "/a|b", "/a\nb"] {
            assert!(sed("-Da=$MAVEN_PROJECTBASEDIR", root).is_err(), "{root:?}");
        }
        assert_eq!(sed("-Da=1", "/a|b"), Ok("-Da=1".into()));
        if !cfg!(windows) {
            assert_eq!(
                launcher_jvm_config(
                    "-Da=$MAVEN_PROJECTBASEDIR",
                    Some("/p&q"),
                    MavenMode::Maven39
                ),
                Ok("-Da=$MAVEN_PROJECTBASEDIR".into())
            );
        }
    }

    /// `mvn.cmd` drops each `!` and `^` of the file and the
    /// `!` of its directory, reads it in the console's code page, and
    /// leaves quotes to java; Maven 3.10's writes the project directory in
    /// ignoring case, dropping its `^`, as measured on Windows 11.
    #[test]
    fn mvn_cmd_reads_jvm_config_through_cmd() {
        let windows =
            |text: &str, root: &str| windows_jvm_config(text, Some(root), MavenMode::Maven310);
        for (text, root) in [
            ("-Duser.home=C:\\h!x", "C:\\p"),
            ("-Dfoo=a!b -Duser.home=C:\\h", "C:\\p"),
            ("-Duser.home=C:\\h^x", "C:\\p"),
            ("-Duser.home=C:\\h\u{e9}", "C:\\p"),
            ("-Duser.home=\"C:\\a b\"", "C:\\p"),
            ("-Da=1", "C:\\p!q"),
            ("-Duser.home=$MAVEN_PROJECTBASEDIR\\hh", "C:\\ca^ret"),
        ] {
            assert!(windows(text, root).is_err(), "{text} in {root}");
        }
        assert_eq!(
            windows(
                "-Da=$maven_projectbasedir\\h -Db=${MAVEN_PROJECTBASEDIR}",
                "C:\\p"
            ),
            Ok("-Da=C:\\p\\h -Db=C:\\p".into())
        );
        assert_eq!(
            windows_jvm_config(
                "-Da=$MAVEN_PROJECTBASEDIR -Dq=\"x\"",
                Some("C:\\p"),
                MavenMode::Maven39
            ),
            Ok("-Da=$MAVEN_PROJECTBASEDIR -Dq=\"x\"".into())
        );
    }

    /// `mvn` passes the file through its `/bin/sh`'s `echo`, which
    /// expands backslash escapes in some shells; raeva asks the shell, here
    /// a bash that expands them as macOS's `/bin/sh` and dash do.
    #[cfg(unix)]
    #[test]
    fn a_backslash_the_launcher_echo_expands_refuses() {
        if !Path::new("/bin/bash").is_file() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let shell = dir.path().join("sh");
        std::fs::write(&shell, "#!/bin/bash\nexec /bin/bash -O xpg_echo \"$@\"\n").unwrap();
        let mut permissions = std::fs::metadata(&shell).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&shell, permissions).unwrap();
        temp_env::with_var(LAUNCHER_SHELL_TEST_ENV, Some(&shell), || {
            let config = |text: &str| launcher_jvm_config(text, None, MavenMode::Maven39);
            assert!(config("-Dfoo=a\\cb -Duser.home=/b").is_err());
            assert!(config("-Duser.home=/b\\\\x").is_err());
            assert_eq!(
                config("-Dpattern=\\d+ -Duser.home=/b"),
                Ok("-Dpattern=\\d+ -Duser.home=/b".into())
            );
            assert_eq!(config("-Duser.home=/b"), Ok("-Duser.home=/b".into()));
        });
        temp_env::with_var(LAUNCHER_SHELL_TEST_ENV, Some("/nonexistent/sh"), || {
            assert!(launcher_jvm_config("-Da=\\d", None, MavenMode::Maven39).is_err());
        });
    }

    /// A lookup record encodes as it did before a model field joined it
    /// unset, so the names a lock lists keep their spelling.
    #[test]
    fn a_lookup_record_without_new_model_fields_encodes_unchanged() {
        let record = r#"{"expression":"${${selector}}","properties":{},"default_packaging":"jar","source":"user","mode":"model","model":{"group_id":"g","artifact_id":"app","version":"1","packaging":"jar","parent":null,"build":{"directory":null,"finalName":null,"defaultGoal":null,"outputDirectory":null,"testOutputDirectory":null,"sourceDirectory":null,"testSourceDirectory":null,"scriptSourceDirectory":null},"base_dir":""}}"#;
        assert_eq!(PropertyLookup::parse(record).unwrap().encode(), record);
    }

    #[test]
    fn eager_user_property_expansion_does_not_record_host_inputs() {
        let host = rv_maven_model::HostSnapshot::for_testing(&[]);
        let environment = host.host_environment();
        let options = parse_for(
            Some("-Dbuild.jdk=${java.version}\n"),
            &CommandLine::default(),
            &environment,
            Path::new("/project"),
        )
        .unwrap();
        assert_eq!(options.properties["build.jdk"], host.java_version());
        assert!(host.consulted().is_empty());
        settings_file(
            Some("-P${java.version}\n"),
            &CommandLine::default(),
            &environment,
            Path::new("."),
            None,
        )
        .unwrap();
        assert!(
            host.consulted().is_empty(),
            "validation must not add host reads"
        );
        parse_for(
            Some("-P${java.version}\n"),
            &CommandLine::default(),
            &environment,
            Path::new("/project"),
        )
        .unwrap();
        assert!(
            host.consulted()
                .contains(&rv_maven_model::HostInput::JavaVersion)
        );
    }

    fn properties(content: &str) -> HashMap<String, String> {
        parse(content).expect("parses").properties
    }

    fn property(content: &str, name: &str) -> Option<String> {
        properties(content).get(name).cloned()
    }

    /// Each case was run through Maven 3.9.11 and the value read back from
    /// `help:effective-pom`.
    #[test]
    fn properties_follow_maven() {
        assert_eq!(property("-Da=1 -Db=2\n", "a").as_deref(), Some("1 -Db=2"));
        assert_eq!(property("-Da=1 -Db=2\n", "b"), None);
        assert_eq!(property("-D\nd=4\n", "d").as_deref(), Some("4"));
        assert_eq!(property("# -De=5\n", "e"), None);
        assert_eq!(
            property("-Df=\" quoted \"\n", "f").as_deref(),
            Some("\" quoted \"")
        );
        assert_eq!(property("-D\n\"g=5\"\n", "g").as_deref(), Some("5"));
        assert_eq!(property("-Dh\n", "h").as_deref(), Some("true"));
        assert_eq!(property("--define=i=6\n", "i").as_deref(), Some("6"));
        assert_eq!(property("--define\nj=7\n", "j").as_deref(), Some("7"));
        assert_eq!(property("-D k=8\n", "k").as_deref(), Some("8"));
        assert_eq!(property("-Dq=1   \n", "q").as_deref(), Some("1   "));
        assert_eq!(property("-Dn=a=b\n", "n").as_deref(), Some("a=b"));
        assert_eq!(property("-Do=1\n-Do=2\n", "o").as_deref(), Some("2"));
        assert_eq!(property("-Dr=\"x\"y\"\n", "r").as_deref(), Some("\"x\"y\""));
        assert_eq!(
            property("-D\n\"s=1\" \"t=2\"\n", "s").as_deref(),
            Some("1\" \"t=2")
        );
        assert_eq!(property("-D\n\"u=1\n", "u").as_deref(), Some("1"));
        assert_eq!(property("-D\nv=1\"\n", "v").as_deref(), Some("1\""));
        assert_eq!(property("-D\"u=1\"\n", "u").as_deref(), Some("1"));
        assert_eq!(
            property("-D\n\"u=1\n-D\nv=1\"\n", "u").as_deref(),
            Some("1 -D v=1\"")
        );
        assert_eq!(property("-Dx=${u}\n-Du=5\n", "x").as_deref(), Some("5"));
        assert_eq!(property("-Dz=1\r\n", "z").as_deref(), Some("1"));
        assert_eq!(property("-T\n4\n-Dy=1\n", "y").as_deref(), Some("1"));
    }

    #[test]
    fn maven_rejects_these_entries() {
        assert_eq!(
            parse("  -Dl=9\n"),
            Err(MavenConfigError::UnrecognizedEntries(vec![
                "  -Dl=9".to_string()
            ]))
        );
        assert_eq!(
            parse("garbage\n"),
            Err(MavenConfigError::UnrecognizedEntries(vec![
                "garbage".to_string()
            ]))
        );
        assert_eq!(
            parse("-P\n-Dx=1\n"),
            Err(MavenConfigError::MissingArgument("P".to_string()))
        );
        assert_eq!(
            parse("-D\n\"u=1\n--define\n\"w=1\"\n"),
            Err(MavenConfigError::UnrecognizedEntries(vec![
                "w=1".to_string()
            ]))
        );
        // Maven: "key can't be empty"; `-D=x` is `-D x`.
        for (content, value) in [("-D=\n", ""), ("-D\n =x\n", " =x")] {
            assert_eq!(
                parse(content),
                Err(MavenConfigError::EmptyPropertyName(value.to_string()))
            );
        }
        assert_eq!(property("-D=x\n", "x").as_deref(), Some("true"));
        assert_eq!(parse("-llr\n"), Err(MavenConfigError::UnsupportedOption));
        for content in [
            "-itr\n",
            "--ignore-transitive-repositories\n",
            "-UA\n-UM\n--artifacts-update-policy\nnever\n--metadata-update-policy=daily\n",
        ] {
            assert!(parse(content).is_ok(), "{content:?}");
        }
        assert!(ignores_transitive_repositories(Some("-B\n-itr\n")));
        assert!(!ignores_transitive_repositories(Some("-B\n")));
        for content in ["-D\n\"\"\n", "--define= =x\n"] {
            assert!(
                matches!(parse(content), Err(MavenConfigError::EmptyPropertyName(_))),
                "{content:?}"
            );
        }
        assert!(matches!(
            parse("--no-such-option\n"),
            Err(MavenConfigError::UnrecognizedOption(_))
        ));
    }

    /// Maven prints each refused entry as written; raeva prints the name of
    /// an option it does not know and no text that may be a secret.
    #[test]
    fn a_refused_entry_is_printed_by_its_shape() {
        for (content, printed) in [
            (
                "  -Drevision=1\n",
                "Unrecognized maven.config file entries: [  <value>]; ",
            ),
            (
                "-emp s3cret\n",
                "Unrecognized maven.config file entries: [<value>]; ",
            ),
            (
                "garbage\n",
                "Unrecognized maven.config file entries: [<value>]; ",
            ),
            ("  -X\n", "Unrecognized maven.config file entries: [  -X]"),
            (
                "--activate-profiles e\n",
                "Unrecognized option: --activate-profiles <value>",
            ),
            ("--foo=s3cret\n", "Unrecognized option: --foo=<value>"),
            (
                "--no-such-option\n",
                "Unrecognized option: --no-such-option",
            ),
            (
                "-Zs3cret\n",
                "Unrecognized option: <value>, which raeva does not print",
            ),
        ] {
            let message = parse(content).unwrap_err().to_string();
            assert!(message.starts_with(printed), "{content:?}: {message}");
            assert!(!message.contains("s3cret"), "{content:?}: {message}");
        }
        assert_eq!(
            parse("  -X\n").unwrap_err().to_string(),
            "Unrecognized maven.config file entries: [  -X]"
        );
    }

    #[test]
    fn rejected_entries_are_bounded_in_the_message() {
        let mut content = format!(" --a\u{1b}[2J\n --{}\n", "x".repeat(500));
        for n in 0..40 {
            content.push_str(&format!(" --entry{n}\n"));
        }
        let message = parse(&content).expect_err("refused").to_string();
        assert!(!message.contains('\u{1b}'), "{message}");
        assert!(message.contains("[ <value>,  --x"), "{message}");
        assert!(message.contains("x... (502 bytes)"), "{message}");
        assert!(
            message.contains(" --entry13, ... (42 entries)]"),
            "{message}"
        );
        assert!(!message.contains("entry14"), "{message}");

        let option = format!("--{}\u{202e}\n", "o".repeat(300));
        let message = parse(&option).expect_err("refused").to_string();
        assert!(message.len() < 200, "{message}");
        assert!(!message.contains('\u{202e}'), "{message}");
    }

    #[test]
    fn profiles_follow_maven() {
        let options =
            parse("-Pp1,+p2\n-P p3\n--activate-profiles=p4\n-P\n!p5\n-P-p6,,p7\n").expect("parses");
        assert_eq!(options.active_profiles, ["p1", "p2", "p3", "p4", "p7"]);
        assert_eq!(options.inactive_profiles, ["p5", "p6"]);
    }

    #[test]
    fn other_maven_options_are_ignored() {
        let options =
            parse("-B\n--no-transfer-progress\n-T 1C\n-s\nsettings.xml\n-Dk=v\n").expect("parses");
        assert_eq!(options.properties.get("k").map(String::as_str), Some("v"));
    }

    /// Maven 3.9.0 and 3.9.1 expand no option value, which raeva does not
    /// follow, so it refuses one with `${...}` for them; measured with Maven
    /// 3.9.1 and 3.9.2 on `test-fixtures/maven-parity/maven-config` and
    /// `command-line`.
    #[test]
    fn an_option_to_expand_is_refused_before_maven_3_9_2() {
        let parsed = |content: &str, version: &str| {
            let release = rv_maven_model::MavenRelease::of_version(version).unwrap();
            let environment = ModelEnvironment::default().with_maven_release(release);
            parse_for(
                Some(content),
                &CommandLine::default(),
                &environment,
                Path::new("/project"),
            )
        };
        for content in [
            "-Dk=${user.home}\n",
            "-P${k}\n-Dk=x\n",
            "-s\n${k}/settings.xml\n",
        ] {
            let Err(MavenConfigError::Unfollowed(message)) = parsed(content, "3.9.1") else {
                panic!("{content:?} is refused for 3.9.1");
            };
            assert!(
                message.starts_with("Maven 3.9.1 reads the ")
                    && !message.contains("user.home")
                    && message.contains("unlike Maven 3.9.2 and later"),
                "{message}"
            );
            assert!(parsed(content, "3.9.2").is_ok(), "{content:?}");
        }
        assert!(parsed("-Dk=v\n-Pp\n", "3.9.0").is_ok());
        let Err(MavenConfigError::Unfollowed(message)) = parsed("-Dk=\u{e9}\n", "3.9.11") else {
            panic!("non-ASCII maven.config is refused for 3.9.11");
        };
        assert!(
            message.contains("not ASCII") && message.contains("Maven 3.9.12 and later"),
            "{message}"
        );
        assert!(parsed("-Dk=\u{e9}\n", "3.9.12").is_ok());
        // A value `mvn` does not keep is not read.
        assert!(parsed("-Dk=${bad}\n-Dk=good\n-s\nsettings.xml\n", "3.9.1").is_ok());
    }

    /// `MavenCli` expands `-D` values against the JVM's system properties
    /// and then every other option value, `-P` included, against the system
    /// properties holding the `-D` values too.
    #[test]
    fn values_expand_against_the_platform_and_defines() {
        let system = ModelEnvironment::builder()
            .platform("linux", "aarch64")
            .build();
        let options = parse_for(
            Some("-DnativeArch=${os.arch}\n-Dchosen=extra\n-P${chosen},arch-${os.arch}\n"),
            &CommandLine::default(),
            &system,
            Path::new("/project"),
        )
        .expect("parses");
        assert_eq!(
            options.properties.get("nativeArch").map(String::as_str),
            Some("aarch64")
        );
        assert_eq!(options.active_profiles, ["extra", "arch-aarch64"]);
        let options = parse_for(
            Some("-P${undefined}\n"),
            &CommandLine::default(),
            &system,
            Path::new("/project"),
        )
        .expect("parses");
        assert_eq!(options.active_profiles, ["${undefined}"]);
    }

    /// Maven 3.9.12 merges the command line with `.mvn/maven.config`: the
    /// command line's `-P` values first and its `-D` values last, so they
    /// win, and the first `-s` is the one read.
    #[test]
    fn the_command_line_merges_as_maven_merges_it() {
        let command_line = CommandLine::new(
            vec!["v=cli".into(), "\"q=quoted\"".into(), "flag".into()],
            vec!["!pb".into()],
            Vec::new(),
        )
        .expect("valid");
        let options = parse_for(
            Some("-Dv=file\n-Dw=${v}\n-Ppb,pc\n-s\nfirst.xml\n-s\nsecond.xml\n"),
            &command_line,
            &ModelEnvironment::default(),
            Path::new("/project"),
        )
        .expect("parses");
        let property = |name: &str| options.properties.get(name).map(String::as_str);
        assert_eq!(property("v"), Some("cli"));
        assert_eq!(property("w"), Some("cli"));
        assert_eq!(property("q"), Some("quoted"));
        assert_eq!(property("flag"), Some("true"));
        assert_eq!(options.active_profiles, ["pb", "pc"]);
        assert_eq!(options.inactive_profiles, ["pb"]);
        // `-D"a=${a}` defines `"a`, `-D "a=${a}"` defines `a`.
        for value in ["\"a=${a}", "\"a=\"hello\"\"", "\""] {
            assert_eq!(
                CommandLine::new(vec![value.into()], Vec::new(), Vec::new()),
                Err(MavenConfigError::QuotedValue(value.into()))
            );
        }
    }

    /// `-Dmaven.repo.local` stays a user property.
    #[test]
    fn the_local_repository_stays_a_user_property() {
        let command_line = CommandLine::new(
            vec![
                "maven.repo.local=/m2".into(),
                " maven.repo.local =/other".into(),
                "maven.repo.local.tail=/tail".into(),
            ],
            Vec::new(),
            Vec::new(),
        )
        .expect("valid");
        let options = parse_for(
            None,
            &command_line,
            &ModelEnvironment::default(),
            Path::new("/project"),
        )
        .expect("parses");
        assert_eq!(
            options
                .properties
                .get(LOCAL_REPOSITORY_PROPERTY)
                .map(String::as_str),
            Some("/other")
        );
    }

    /// The command line's first `-s` wins, else the file's first, and
    /// either expands with the `-D` values of both, the command line's
    /// winning, and the project directory, as Maven 3.9.12 and 3.10.0 read
    /// them.
    #[test]
    fn the_settings_file_is_the_first_expanded() {
        let root = Path::new("/project");
        let file = |content: &str, command_line: &CommandLine| {
            settings_file(
                Some(content),
                command_line,
                &ModelEnvironment::default(),
                root,
                None,
            )
        };
        let content = "-Ddir=ci\n--settings=${maven.multiModuleProjectDirectory}/.mvn/${dir}.xml\n\
                       -s\nsecond.xml\n-gs\ng.xml\n";
        let in_root = file(content, &CommandLine::default()).unwrap().unwrap();
        assert!(in_root.ends_with(".mvn/ci.xml"), "{in_root:?}");
        let given = CommandLine::new(
            vec!["dir=cd".into()],
            Vec::new(),
            vec!["/ci/${dir}.xml".into(), "/other.xml".into()],
        )
        .unwrap();
        // On Windows `/ci` is on the current directory's drive.
        let absolute = |path: &str| Ok(Some(std::path::absolute(path).expect("absolute")));
        assert_eq!(file(content, &given), absolute("/ci/cd.xml"));
        let undefined = CommandLine::new(Vec::new(), Vec::new(), vec!["/ci/${dir}.xml".into()]);
        assert_eq!(file(content, &undefined.unwrap()), absolute("/ci/ci.xml"));
        assert_eq!(
            file("-s\nfirst.xml\n-s\nsecond.xml\n", &CommandLine::default()),
            Ok(Some(
                std::env::current_dir().expect("cwd").join("first.xml")
            ))
        );
        let relative = CommandLine::new(Vec::new(), Vec::new(), vec!["here.xml".into()]).unwrap();
        assert_eq!(
            file("", &relative),
            Ok(Some(std::env::current_dir().expect("cwd").join("here.xml")))
        );
        assert_eq!(file("-Dx=1\n", &CommandLine::default()), Ok(None));
        assert_eq!(
            ignored_options(content),
            Err(MavenConfigError::GlobalSettings)
        );
        assert_eq!(ignored_options("-s\nx.xml\n"), Ok(vec![]));
        assert_eq!(ignored_options("-Dx=1\n"), Ok(vec![]));
        assert_eq!(
            ignored_options("--projects=app\n-amd\n--also-make\n-pl\nlib\n-s\nx.xml\n"),
            Ok(vec!["-pl", "-amd", "-am"])
        );
        assert_eq!(
            ignored_options("--resume-from\napp\n-N\n"),
            Ok(vec!["-rf", "-N"])
        );
        assert_eq!(
            parse("-s\n").err(),
            Some(MavenConfigError::MissingArgument("s".into()))
        );
    }

    /// Maven 3.9.12 expands these three names to the project directory in
    /// `-s` and `-D` values, ahead of a `-D` of the same name (trino reads
    /// its settings from `${session.rootDirectory}/.mvn/settings.xml`).
    /// `session.rootDirectory` needs a `.mvn` there or above, and fails the
    /// build without one.
    #[test]
    fn the_project_directory_names_expand_in_values() {
        let dir = tempfile::tempdir().unwrap();
        let root = &dir.path().join("project");
        std::fs::create_dir_all(root).unwrap();
        let rootless = rv_maven_model::HostSnapshot::capture(&[])
            .with_reactor_root(root)
            .host_environment();
        assert_eq!(
            parse_for(
                Some("-Dx=${session.rootDirectory}"),
                &CommandLine::default(),
                &rootless,
                root
            )
            .map(|_| ()),
            Err(MavenConfigError::Interpolation(
                "${session.rootDirectory} names the nearest directory from the project up that \
                 holds a .mvn directory, and there is none, which fails Maven's build too; \
                 create .mvn in the project's root directory"
                    .to_string()
            ))
        );
        let defined = CommandLine {
            defines: vec!["session.rootDirectory=/fake".to_string()],
            ..CommandLine::default()
        };
        assert!(
            parse_for(
                Some("-Dx=${session.rootDirectory}"),
                &defined,
                &rootless,
                root
            )
            .is_err()
        );
        assert!(parse_for(None, &defined, &rootless, root).is_ok());
        std::fs::create_dir(root.join(".mvn")).unwrap();
        let environment = &rv_maven_model::HostSnapshot::capture(&[])
            .with_reactor_root(root)
            .host_environment();
        let at = |path: &str| format!("{}{path}", root.display());
        for name in [
            "session.rootDirectory",
            "session.topDirectory",
            "maven.multiModuleProjectDirectory",
        ] {
            let content = format!(
                "-s\n${{{name}}}/.mvn/s.xml\n-Dx=${{{name}}}/x\n-D{name}=/no\n-Pp${{{name}}}\n"
            );
            // A `-D` of the launcher's name sets it as any system property;
            // `MavenCli` gives only the session ones precedence.
            let value = match name {
                "maven.multiModuleProjectDirectory" => "/no".to_string(),
                _ => at(""),
            };
            assert_eq!(
                settings_file(
                    Some(&content),
                    &CommandLine::default(),
                    environment,
                    root,
                    None
                ),
                Ok(Some(
                    std::path::absolute(format!("{value}/.mvn/s.xml")).expect("absolute")
                )),
                "{name}"
            );
            let command_line = CommandLine {
                settings: vec![format!("${{{name}}}/.mvn/s.xml")],
                ..CommandLine::default()
            };
            assert_eq!(
                settings_file(None, &command_line, environment, root, None),
                Ok(Some(PathBuf::from(at("/.mvn/s.xml")))),
                "{name}"
            );
            let options = parse_for(Some(&content), &CommandLine::default(), environment, root)
                .expect("parses");
            assert_eq!(options.properties["x"], format!("{value}/x"), "{name}");
            assert_eq!(options.properties[name], "/no", "{name}");
            assert_eq!(options.active_profiles, [format!("p{value}")], "{name}");
            assert!(options.expanded_properties.contains("x"));
        }
    }

    /// Maven 3.9.12 builds `sub/pom.xml` for `-f sub/pom.xml` in
    /// `.mvn/maven.config`; raeva would lock another project, so it refuses.
    #[test]
    fn a_project_file_is_refused() {
        for content in ["-f\nsub/pom.xml\n", "--file=sub\n", "-fsub\n"] {
            assert_eq!(
                parse(content),
                Err(MavenConfigError::ProjectFile),
                "{content:?}"
            );
        }
        assert!(parse("-fae\n-ff\n-fn\n").is_ok());
    }

    #[test]
    fn option_values_change_in_place_and_nothing_else_does() {
        let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let upper = |part: MavenPart<'_>| {
            Some(match part {
                MavenPart::Value(name, value) => format!("{name}:{}", value.to_uppercase()),
                MavenPart::Argument(word) => format!("a:{word}"),
                MavenPart::Unknown(word) => format!("u:{word}"),
                MavenPart::Name(name) => name.to_string(),
            })
        };
        assert_eq!(
            shown_args(
                &args(&[
                    "-s",
                    "a.xml",
                    "-sb.xml",
                    "--settings=c.xml",
                    "--toolchains",
                    "t",
                    "-B",
                    "-Dk=v",
                    "-D",
                    "x",
                    "-pl",
                    ":m",
                    "--color",
                    "-Dc=d",
                    "--x=y",
                    "test",
                    "--",
                    "-s",
                    "goal"
                ]),
                upper
            ),
            Some(args(&[
                "-s",
                "s:A.XML",
                "-ss:B.XML",
                "--settings=s:C.XML",
                "--toolchains",
                "t:T",
                "-B",
                "-DD:K=V",
                "-D",
                "D:X",
                "-pl",
                "pl::M",
                "--color",
                "-DD:C=D",
                "u:--x=y",
                "a:test",
                "--",
                "a:-s",
                "a:goal"
            ]))
        );
        // An option's value is not an option, one without a value takes
        // none, and text joined to it is an argument.
        assert_eq!(
            shown_args(&args(&["-s", "-B", "-Bx", "-l", "-empx"]), upper),
            Some(args(&["-s", "-B", "-Ba:x", "-l", "-ea:mpx"]))
        );
        // A part shown as nothing is left out.
        assert_eq!(
            shown_args(&args(&["-emp", "p", "-q", "test"]), |part| match part {
                MavenPart::Name("emp") | MavenPart::Value("emp", _) => None,
                MavenPart::Name(name) => Some(name.to_string()),
                MavenPart::Value(_, value) | MavenPart::Argument(value) => Some(value.to_string()),
                MavenPart::Unknown(word) => Some(word.to_string()),
            }),
            Some(args(&["-q", "test"]))
        );
        // Maven joins quoted arguments.
        assert_eq!(shown_args(&args(&["-s", "\"a b\""]), upper), None);
    }

    /// The `-D` values [`shown_args`] shows are those `mvn` reads, wherever
    /// they are.
    #[test]
    fn shown_args_see_the_defines_mvn_reads() {
        let lists: &[&[&str]] = &[
            &["--color", "-Da=1", "test"],
            &["--color", "always", "-D", "b=2"],
            &["-emp", "-Dc=3"],
            &["-ep", "x", "-Dd=4", "--define=e=5", "--define", "f=6"],
            &["-T", "-Dg=7", "-l", "-D", "h=8"],
            &["-Bx", "-Di", "-qDj=9", "test", "--", "-Dk=10"],
            &["--encrypt-password=-Dl=11", "-s", "-Dm=12"],
        ];
        for list in lists {
            let args: Vec<String> = list.iter().map(|arg| arg.to_string()).collect();
            let mut seen = Vec::new();
            shown_args(&args, |part| {
                if let MavenPart::Value("D", value) = part {
                    seen.push(value.to_string());
                }
                Some(String::new())
            });
            let read = read_args(list).unwrap().0;
            let defines: Vec<String> = (read.into_iter())
                .filter_map(|word| match word {
                    Word::Option {
                        option,
                        value: Some(value),
                        ..
                    } if option.name == "D" => Some(value),
                    _ => None,
                })
                .collect();
            assert_eq!(seen, defines, "{list:?}");
        }
    }

    #[test]
    fn build_arguments_are_read_as_mvn_reads_them() {
        let strings = |args: &[&str]| args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        let read = build_arguments(&strings(&["-DskipTests", "-B", "-ntp", "package"])).unwrap();
        assert_eq!(read.line.defines, ["skipTests"]);
        assert_eq!(read.targets, ["package"]);
        let read = build_arguments(&strings(&[
            "-D",
            "x=y",
            "-Pci,!slow",
            "-s",
            "s.xml",
            "-T",
            "4",
            "-pl",
            "a,b",
            "-am",
            "-show-version",
            "-l",
            "log.txt",
            "clean",
            "verify",
            "--",
            "-weird",
        ]))
        .unwrap();
        assert_eq!(read.line.defines, ["x=y"]);
        assert_eq!(read.line.profiles, ["ci,!slow"]);
        assert_eq!(read.line.settings, ["s.xml"]);
        assert_eq!(read.targets, ["clean", "verify", "-weird"]);
        for refused in [
            &["-f", "x/pom.xml", "test"][..],
            &["-fx/pom.xml", "test"],
            &["--file=x", "test"],
            &["-gs", "g.xml", "test"],
            &["-itr", "test"],
            &["\"--\"", "test"],
            &["test", "--legacy-local-repository"],
            &["test", "-Dmaven.repo.local=/x"],
            &["test", "--define=maven.repo.local.tail="],
            &["--json", "test"],
            &["test", "\"-ep", "alpha:beta"],
            &["test", "-D"],
        ] {
            let error = build_arguments(&strings(refused)).unwrap_err();
            assert!(!error.contains("alpha") && !error.contains("/x"), "{error}");
        }
    }

    /// Maven 3.9.12 refuses `-gsSECRET` as an unknown option; the refusal
    /// names the option it starts with, never the text joined to it, which
    /// may be a value, also in `MAVEN_ARGS`.
    #[test]
    fn an_unknown_option_is_named_without_the_text_joined_to_it() {
        for (token, named) in [
            ("-gsSECRET", "-gs with text joined to it"),
            ("-ntpSECRET", "-ntp with text joined to it"),
            ("--colorSECRET", "--color with text joined to it"),
            ("-ZSECRET=SECRET", "an argument that starts with -Z"),
            ("--gsSECRET", "--gs with text joined to it"),
            ("--zzSECRET=SECRET", "an argument that starts with --z"),
        ] {
            let error = build_arguments(&[token.to_string(), "test".to_string()]).unwrap_err();
            assert!(error.starts_with(named), "{token}: {error}");
            let error = maven_args(token).unwrap_err();
            assert!(error.contains(named), "{token}: {error}");
            assert!(!error.contains("SECRET"), "{token}: {error}");
        }
    }
}
