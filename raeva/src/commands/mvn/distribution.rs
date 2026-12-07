//! The Maven a project's build runs with: the launcher `raeva mvn` and
//! `raeva sync --build` choose, and the distribution it starts.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rv_config::Config;
use rv_maven_types::{MavenFingerprint, MavenMode};

use crate::error::{CliError, Result};

/// How long `mvn --version` may take: a wrapper downloads its distribution
/// on its first run.
const VERSION_TIMEOUT: Duration = Duration::from_secs(300);

/// The most of each of `--version`'s outputs raeva reads.
const VERSION_OUTPUT: u64 = 1024 * 1024;

/// The launcher of the project's build, as [`rv_config::project_launcher`]
/// finds it for the recorded build too. On Windows the wrapper and `mvn` run
/// as their `.cmd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Launcher {
    /// What runs: a file in the project, or a command name.
    pub(crate) program: PathBuf,
    /// How messages name it, as raeva.toml or the project spells it.
    pub(crate) shown: String,
    /// What chose it.
    pub(crate) chosen_by: &'static str,
}

const WRAPPER: &str = "the Maven Wrapper in the project";

/// [`Launcher`] for `config`'s project.
///
/// # Errors
///
/// A `[plugins] mvn` that names no file in the project.
pub(crate) fn project_launcher(config: &Config) -> Result<Launcher> {
    let root = &config.project_root;
    let mvn = config.plugin_launcher();
    let program = rv_config::project_launcher(root, mvn)?;
    let chosen_by = match (mvn, program.is_absolute()) {
        (Some(_), _) => "[plugins] mvn in raeva.toml",
        (None, true) => WRAPPER,
        (None, false) => "mvn on PATH, as the project has no Maven Wrapper",
    };
    Ok(Launcher {
        program,
        shown: rv_config::project_launcher_shown(root, mvn),
        chosen_by,
    })
}

/// A command that runs `program`, a launcher: a Unix script without the
/// execute bit, as a `mvnw` checked in with mode 644 is, through `sh`, as
/// its users run it.
pub(crate) fn launcher_command(program: &Path) -> tokio::process::Command {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A bare name is a command on PATH, never a file here.
        if program.components().count() > 1
            && std::fs::metadata(program)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 == 0)
        {
            let mut command = tokio::process::Command::new("/bin/sh");
            command.arg(program);
            return command;
        }
    }
    tokio::process::Command::new(program)
}

/// The Maven distribution a launcher starts, as its `--version` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectedDistribution {
    pub(crate) launcher: Launcher,
    /// The exact version, such as `3.9.16`.
    pub(crate) version: String,
    /// The `Maven home:` directory.
    pub(crate) home: PathBuf,
}

/// The distribution `launcher` starts, from `<launcher> --version` run in
/// the project directory, which runs no build.
///
/// # Errors
///
/// A launcher that cannot start, fails, takes too long, or prints no
/// Maven version and home.
pub(crate) async fn selected_distribution(
    config: &Config,
    launcher: Launcher,
) -> Result<SelectedDistribution> {
    let failed = |why: String| {
        CliError::Launcher(format!(
            "cannot tell which Maven {} ({}) runs: {why}",
            launcher.shown, launcher.chosen_by
        ))
    };
    // A log file of its own, which Maven 3.9.12 and 3.10.0 write the report
    // to instead of stdout, in place of one `.mvn/maven.config` names.
    let log = tempfile::Builder::new()
        .prefix("raeva-version-")
        .tempdir()
        .map_err(|error| failed(format!("raeva could not make a directory for it: {error}")))?;
    let log_file = log.path().join("version.log");
    let mut command = launcher_command(&launcher.program);
    command
        .arg("--version")
        .arg("-l")
        .arg(&log_file)
        // Its `-q` would leave out the lines raeva reads.
        .env_remove("MAVEN_ARGS")
        .current_dir(&config.project_root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = match tokio::time::timeout(VERSION_TIMEOUT, capped_output(command)).await {
        Err(_) => {
            return Err(failed(format!(
                "'--version' did not finish within {} seconds",
                VERSION_TIMEOUT.as_secs()
            )));
        }
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            // The project's own file, where [plugins] mvn would accept its path.
            let own = (launcher.program.components().count() == 1)
                .then(|| format!("./{}", launcher.program.display()))
                .filter(|own| rv_config::accepts_launcher(&config.project_root, own));
            return Err(failed(match own {
                Some(own) => format!(
                    "it is not found on PATH, where a bare name is looked up; write '{own}' in \
                     [plugins] mvn of raeva.toml for the project's own file"
                ),
                None => "it is not found; install Maven, add the Maven Wrapper to the project, \
                          or name the launcher in [plugins] mvn of raeva.toml, beside lock = true"
                    .to_string(),
            }));
        }
        Ok(Err(error)) => return Err(failed(format!("it could not run: {error}"))),
        Ok(Ok(mut output)) => {
            // A regular file only: a pipe left there would block the open.
            let regular = (log_file.symlink_metadata()).is_ok_and(|meta| meta.is_file());
            let logged = (regular
                .then(|| std::fs::File::open(&log_file).ok())
                .flatten())
            .map(|file| {
                let mut bytes = Vec::new();
                let _ = std::io::Read::read_to_end(
                    &mut std::io::Read::take(file, VERSION_OUTPUT),
                    &mut bytes,
                );
                bytes
            });
            if let Some(mut logged) = logged.filter(|logged| !logged.is_empty()) {
                logged.push(b'\n');
                logged.append(&mut output.stdout);
                output.stdout = logged;
            }
            output
        }
    };
    drop(log);
    if !output.status.success() {
        let wrapper = match launcher.chosen_by {
            WRAPPER => {
                "; the Maven Wrapper downloads its Maven on its first run, which needs the network"
            }
            _ => "",
        };
        let printed = printed(
            &launcher.shown,
            &output.stdout,
            &output.stderr,
            &secret_variables(),
        );
        return Err(failed(match printed {
            None => format!(
                "'--version' exited with {}; run '{} --version' in the project to see \
                 why{wrapper}",
                output.status, launcher.shown
            ),
            Some(printed) => format!(
                "'--version' exited with {}{wrapper}. {printed}",
                output.status
            ),
        }));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let (version, home) = parse_version_output(&text).ok_or_else(|| {
        let bare = (without_escapes(&text).split_whitespace().next()).is_some_and(|word| {
            word.starts_with(|c: char| c.is_ascii_digit())
                && word.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        });
        failed(match (bare, config.maven_config_quiet()) {
            (true, true) => "'--version' printed only a version, as Maven does under the -q or \
                             --quiet of .mvn/maven.config; without it Maven prints the 'Maven \
                             home:' line raeva reads"
                .to_string(),
            (true, false) => "'--version' printed only a version, as Maven does under -q or \
                              --quiet, such as from a mavenrc file or the launcher itself; \
                              without it Maven prints the 'Maven home:' line raeva reads"
                .to_string(),
            (false, _) => {
                "'--version' printed no 'Apache Maven' version and 'Maven home:' line".to_string()
            }
        })
    })?;
    Ok(SelectedDistribution {
        launcher,
        version,
        home: config.project_root.join(home),
    })
}

/// The status of `command` and at most [`VERSION_OUTPUT`] bytes of each of
/// its outputs; past that raeva stops reading one, which ends a launcher
/// that goes on writing to it.
async fn capped_output(
    mut command: tokio::process::Command,
) -> std::io::Result<std::process::Output> {
    use tokio::io::AsyncReadExt;
    async fn read(from: Option<impl tokio::io::AsyncRead + Unpin>) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(from) = from {
            let _ = from.take(VERSION_OUTPUT).read_to_end(&mut bytes).await;
        }
        bytes
    }
    let mut child = command.spawn()?;
    let (stdout, stderr) = tokio::join!(read(child.stdout.take()), read(child.stderr.take()));
    Ok(std::process::Output {
        status: child.wait().await?,
        stdout,
        stderr,
    })
}

/// The version and home `mvn --version` prints, colour codes and a
/// Windows line end removed.
fn parse_version_output(text: &str) -> Option<(String, PathBuf)> {
    let plain = without_escapes(text);
    let mut version = None;
    let mut home = None;
    for line in plain.lines() {
        let line = line.trim_end_matches('\r');
        // mvnd names itself on an `Apache Maven Daemon` line first.
        if let Some(rest) = line.strip_prefix("Apache Maven ")
            && let Some(word) = rest.split_whitespace().next()
            && word.starts_with(|c: char| c.is_ascii_digit())
        {
            version.get_or_insert_with(|| word.to_string());
        } else if let Some(rest) = line.strip_prefix("Maven home: ") {
            home.get_or_insert_with(|| PathBuf::from(rest.trim()));
        }
    }
    let version = version.filter(|version| {
        !version.is_empty()
            && (version.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    })?;
    Some((version, home.filter(|home| !home.as_os_str().is_empty())?))
}

/// At most this many of a failed launcher's last lines are shown.
const PRINTED_LINES: usize = 20;
/// And at most this many bytes of them.
const PRINTED_BYTES: usize = 4096;

/// The values of the variables through which the Maven Wrapper takes the
/// credentials of its download.
fn secret_variables() -> Vec<String> {
    ["MVNW_USERNAME", "MVNW_PASSWORD"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .filter(|value| !value.is_empty())
        .collect()
}

/// What the launcher `who` printed when it failed, its stdout and then its stderr,
/// where its own failure usually is: the last [`PRINTED_LINES`] lines and
/// [`PRINTED_BYTES`] bytes, without escape sequences, a URL's credentials
/// or the values of `secrets`, each line marked as the launcher's. None
/// where it printed nothing.
fn printed(who: &str, stdout: &[u8], stderr: &[u8], secrets: &[String]) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    for stream in [stdout, stderr] {
        let text = without_escapes(&String::from_utf8_lossy(stream));
        let mut text = rv_config::redact_urls_in(&text).into_owned();
        for secret in secrets {
            text = text.replace(secret.as_str(), "***");
        }
        let text = crate::output::secrets::redact_secrets(&text).into_owned();
        lines.extend(
            (text.lines())
                .map(|line| line.trim_end().replace(|c: char| c.is_control(), " "))
                .filter(|line| !line.trim().is_empty()),
        );
    }
    let total = lines.len();
    let mut shown: Vec<String> = Vec::new();
    let mut bytes = 0;
    for line in lines.iter().rev().take(PRINTED_LINES) {
        let room = PRINTED_BYTES - bytes;
        if line.len() > room {
            if shown.is_empty() {
                let mut start = line.len() - room;
                while !line.is_char_boundary(start) {
                    start += 1;
                }
                shown.push(format!("...{}", &line[start..]));
            }
            break;
        }
        bytes += line.len();
        shown.push(line.clone());
    }
    shown.reverse();
    let heading = match (shown.len(), total) {
        (0, _) => return None,
        (n, total) if n == total => format!("{who} printed:"),
        (n, total) => format!("The last {n} of the {total} lines {who} printed:"),
    };
    let body: String = shown.iter().map(|line| format!("\n  | {line}")).collect();
    Some(format!("{heading}{body}"))
}

/// `text` without ANSI escape sequences, which `-Dstyle.color=always` in
/// `MAVEN_OPTS` adds, nor those that pick a character set, as the `ESC ( B`
/// of `tput sgr0`.
fn without_escapes(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            plain.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            // Intermediate bytes, then the final one.
            Some(' '..='/') => {
                for c in chars.by_ref() {
                    if !(' '..='/').contains(&c) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    plain
}

/// The `[lock] maven` value `raeva sync --build` writes for `distribution`:
/// the exact release its home's jars are of, which every later sync
/// resolves as without running a launcher.
///
/// # Errors
///
/// A configuration error for a Maven raeva does not lock builds for, such
/// as 3.8 or 4.0, a home it cannot read, and a home whose jars are of
/// another release than `--version` reports.
pub(crate) fn lock_maven_value(distribution: &SelectedDistribution) -> Result<String> {
    let launcher = &distribution.launcher;
    let refused = |why: String| {
        CliError::Config(rv_config::ConfigError::Invalid {
            origin: rv_config::ConfigOrigin::ProjectConfig(PathBuf::from("raeva.toml")),
            message: format!(
                "{} ({}) runs Maven {} from {}, {why}",
                launcher.shown,
                launcher.chosen_by,
                distribution.version,
                distribution.home.display()
            ),
        })
    };
    if MavenMode::of_exact_release(&distribution.version).is_none() {
        return Err(refused(format!(
            "which raeva cannot lock the build for: it locks the builds of Maven 3.9.x and 3.10.x \
             releases; to lock this build, have {} run one of them (for the Maven Wrapper, the \
             version distributionUrl names in .mvn/wrapper/maven-wrapper.properties) and run this \
             again",
            launcher.shown
        )));
    }
    let unlockable = rv_maven_model::MavenRelease::of_version(&distribution.version)
        .and_then(|release| release.unlockable_build());
    if let Some(why) = unlockable {
        return Err(refused(format!(
            "which raeva cannot lock the build for: {why}; have {} run 3.9.1 or later and run \
             this again",
            launcher.shown
        )));
    }
    match rv_config::maven_home_jars(&distribution.home) {
        Ok((version, _, _)) if version == distribution.version => Ok(version),
        Ok((version, _, _)) => Err(refused(format!(
            "but that home holds the jars of Maven {version}, so raeva cannot tell which Maven \
             builds"
        ))),
        Err(error) => {
            let reason = match error {
                rv_config::LauncherMavenError::Unreadable { reason, .. } => reason,
                other => other.to_string(),
            };
            Err(refused(format!(
                "which raeva cannot lock the build for: {reason}; it locks the builds of Maven \
                 3.9.x and 3.10.x releases"
            )))
        }
    }
}

/// Refuse to run `distribution` on a lock whose plugin tables were resolved
/// for `recorded`, raeva.lock's `[maven_release]`, unless its home holds
/// that release's jars. `selection` is what raeva.toml or the wrapper
/// selects, and `rerun` the command that locks the build again.
///
/// # Errors
///
/// [`CliError::LockfileMismatch`] naming both Maven releases and where each
/// came from, and an error for a home raeva cannot read or whose jars are
/// of another release than `--version` reports.
pub(crate) fn check_launcher_maven(
    distribution: &SelectedDistribution,
    recorded: &MavenFingerprint,
    selection: &rv_config::MavenSelection,
    rerun: &str,
) -> Result<()> {
    use rv_config::LauncherMavenError as E;

    let launcher = &distribution.launcher;
    let runs = format!(
        "{} ({}) runs Maven {} from {}",
        launcher.shown,
        launcher.chosen_by,
        distribution.version,
        distribution.home.display()
    );
    let selects = selected_clause(selection, recorded);
    let other_release = || {
        CliError::lockfile_mismatch_with(
            format!(
                "{runs}, but raeva.lock's plugin tables were resolved for Maven {} (its \
                 [maven_release]){selects}",
                recorded.version
            ),
            rerun_hint(launcher, recorded, rerun),
        )
    };
    let disagrees = |found: &str| {
        CliError::Launcher(format!(
            "cannot tell which Maven {} ({}) runs: '--version' reports Maven {}, but its home {} \
             holds the jars of Maven {found}",
            launcher.shown,
            launcher.chosen_by,
            distribution.version,
            distribution.home.display()
        ))
    };
    match rv_config::verify_launcher_matches_lock(&distribution.home, Some(recorded)) {
        Ok(found) if found.version != distribution.version => Err(disagrees(&found.version)),
        Ok(_) => Ok(()),
        Err(E::Differs { found, .. }) if found.version != distribution.version => {
            Err(disagrees(&found.version))
        }
        Err(E::Differs { found, .. }) if found.version != recorded.version => Err(other_release()),
        Err(E::Differs { found, .. }) => Err(CliError::lockfile_mismatch_with(
            format!(
                "{runs}, whose jars are not those raeva.lock's plugin tables were resolved for: \
                 maven-core {} and maven-model-builder {} there, {} and {} in its \
                 [maven_release]{selects}",
                short(&found.maven_core_sha256),
                short(&found.maven_model_builder_sha256),
                short(&recorded.maven_core_sha256),
                short(&recorded.maven_model_builder_sha256),
            ),
            rerun_hint(launcher, recorded, rerun),
        )),
        // A home raeva cannot read, such as one of Maven 3.8, is another
        // Maven where `--version` names another release.
        Err(_) if distribution.version != recorded.version => Err(other_release()),
        Err(error) => Err(CliError::Launcher(format!(
            "cannot check the Maven {} ({}) runs against raeva.lock: {error}",
            launcher.shown, launcher.chosen_by
        ))),
    }
}

/// What `selection` selects, beside the release raeva.lock records.
fn selected_clause(selection: &rv_config::MavenSelection, recorded: &MavenFingerprint) -> String {
    let (selected, same) = match selection.exact {
        true => (
            selection.release.version().to_string(),
            selection.release.version() == recorded.version,
        ),
        false => (
            selection.mode().as_str().to_string(),
            rv_maven_types::MavenMode::of_release(&recorded.version) == Some(selection.mode()),
        ),
    };
    match (same, selection.exact) {
        (true, true) => format!(", as {} selects", selection.source),
        (true, false) => format!(
            ", a release of the Maven {selected} line {} selects",
            selection.source
        ),
        (false, _) => format!(", and {} selects Maven {selected}", selection.source),
    }
}

fn short(sha256: &str) -> String {
    format!("sha256 {}", sha256.get(..12).unwrap_or(sha256))
}

fn rerun_hint(launcher: &Launcher, recorded: &MavenFingerprint, rerun: &str) -> String {
    format!(
        "Run '{rerun}' to lock the build for the Maven {} runs, and commit raeva.toml and \
         raeva.lock; or run the build with Maven {}",
        launcher.shown, recorded.version
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_launcher_s_output_is_shown_bounded_and_without_credentials() {
        let shown = |stdout: &str, stderr: &str| {
            printed(
                "./mvnw",
                stdout.as_bytes(),
                stderr.as_bytes(),
                &["s3cret".to_string()],
            )
        };
        assert_eq!(shown("", "\n  \n"), None);
        assert_eq!(
            shown(
                "\u{1b}[1mDownloading\u{1b}[m\n",
                "Error: https://user:pw@repo.example/maven.zip: 429\npass s3cret\n"
            )
            .unwrap(),
            "./mvnw printed:\n  | Downloading\n  | Error: https://repo.example/maven.zip: 429\n  | pass ***"
        );
        let many: String = (1..=50).map(|n| format!("line {n}\n")).collect();
        let last = shown(&many, "").unwrap();
        assert!(
            last.starts_with("The last 20 of the 50 lines ./mvnw printed:\n  | line 31\n"),
            "{last}"
        );
        assert!(last.ends_with("  | line 50"), "{last}");
        let long = format!("{}end\n", "x".repeat(10_000));
        let cut = shown(&long, "").unwrap();
        assert!(
            cut.len() < PRINTED_BYTES + 100 && cut.ends_with("xend"),
            "{cut}"
        );
    }

    #[test]
    fn reads_the_version_and_home_maven_prints() {
        let text = "\u{1b}[1mApache Maven 3.9.16 (abc)\u{1b}[m\r\nMaven home: /opt/apache maven\r\n\
                    Java version: 21, vendor: x\n";
        assert_eq!(
            parse_version_output(text),
            Some(("3.9.16".to_string(), PathBuf::from("/opt/apache maven")))
        );
        assert_eq!(parse_version_output("Apache Maven 3.9.16\n"), None);
        assert_eq!(
            parse_version_output(
                "Apache Maven Daemon (mvnd) 1.0.2 linux-amd64 native client\n\
                 Terminal: x\nApache Maven 3.9.9 (y)\nMaven home: /m\n"
            ),
            Some(("3.9.9".to_string(), PathBuf::from("/m")))
        );
        assert_eq!(
            parse_version_output("Apache Maven 3;rm\nMaven home: /m\n"),
            None
        );
    }

    /// `tput sgr0` prints `ESC ( B` before `ESC [ m`.
    #[test]
    fn reads_the_version_after_an_escape_that_picks_a_character_set() {
        assert_eq!(
            parse_version_output("\u{1b}(B\u{1b}[mApache Maven 3.9.16\nMaven home: /m\n"),
            Some(("3.9.16".to_string(), PathBuf::from("/m")))
        );
    }
}
