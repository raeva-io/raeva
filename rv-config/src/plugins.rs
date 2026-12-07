//! The `[plugins]` table of the project's `raeva.toml`: whether
//! `raeva.lock` locks the build's plugins, the goals they are for, and the
//! build `raeva sync` records.

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::{ConfigError, ConfigOrigin};

/// The `[plugins]` settings of a project whose `raeva.toml` sets `lock =
/// true`, all from that file: they decide what `raeva.lock` holds, so every
/// machine reads the same.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginsConfig {
    /// Goals the build is run with, such as `spotless:check`, whose plugins
    /// the tables add to those the POMs bind.
    pub goals: Vec<String>,
    /// The build `raeva sync` records: runs once, online, to pin what
    /// plugins fetch while they run.
    pub record: Option<PluginTrace>,
    /// The launcher of `raeva mvn`, `raeva sync --build` and the recorded
    /// build, as written.
    pub mvn: Option<String>,
}

/// The build `[plugins] record` names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginTrace {
    /// Its phases and goals, in order, at least one. Its `-D` and `-P`
    /// options are those of the command line.
    pub args: Vec<String>,
}

impl crate::Config {
    /// The build `[plugins] record` names, when the plugins are locked.
    pub fn plugin_trace(&self) -> Option<&PluginTrace> {
        self.plugins.as_ref()?.record.as_ref()
    }

    /// `[plugins] mvn`, the launcher [`project_launcher`] takes.
    pub fn plugin_launcher(&self) -> Option<&str> {
        self.plugins.as_ref()?.mvn.as_deref()
    }
}

/// `[plugins]` as written in `raeva.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct PluginsConfigToml {
    pub lock: Option<bool>,
    pub goals: Option<Vec<String>>,
    pub record: Option<Vec<String>>,
    pub mvn: Option<String>,
}

const MAX_ENTRIES: usize = 64;
const MAX_ENTRY_LEN: usize = 1024;

/// The launcher of a build of the project at `project_root`: `mvn`, as
/// `[plugins] mvn` names it, else the Maven Wrapper `./mvnw` when the
/// project has one, else `mvn` on `PATH`. A command name is left to `PATH`;
/// a path names a file inside the project. The name was checked as written
/// when the configuration loaded; a file is also refused when a link leads
/// it out of the project.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for a path that resolves outside the project or
/// to no file.
pub fn project_launcher(project_root: &Path, mvn: Option<&str>) -> Result<PathBuf, ConfigError> {
    launcher_on(project_root, mvn, cfg!(windows))
}

/// Whether `[plugins] mvn = "<mvn>"` would load and name a launcher of the
/// project at `project_root`: the name as written, and a path's file
/// inside the project.
#[must_use]
pub fn accepts_launcher(project_root: &Path, mvn: &str) -> bool {
    launcher_problem(mvn).is_none() && project_launcher(project_root, Some(mvn)).is_ok()
}

/// [`project_launcher`] as raeva.toml spells it, or `./mvnw` or `mvn`.
#[must_use]
pub fn project_launcher_name(project_root: &Path, mvn: Option<&str>) -> String {
    launcher_name_on(project_root, mvn, cfg!(windows))
}

/// [`project_launcher`] as a user runs it in the project directory: as
/// [`project_launcher_name`] has it, and on Windows as `.\mvnw.cmd` or
/// `mvn.cmd`, which `cmd` and PowerShell both run.
#[must_use]
pub fn project_launcher_shown(project_root: &Path, mvn: Option<&str>) -> String {
    shown_on(project_root, mvn, cfg!(windows))
}

fn shown_on(project_root: &Path, mvn: Option<&str>, windows: bool) -> String {
    let name = launcher_name_on(project_root, mvn, windows);
    match windows {
        true => with_cmd(name).replace('/', "\\"),
        false => name,
    }
}

/// `mvn` with `.cmd` added where it has no extension.
fn with_cmd(mut mvn: String) -> String {
    if Path::new(&mvn).extension().is_none() {
        mvn.push_str(".cmd");
    }
    mvn
}

fn launcher_name_on(project_root: &Path, mvn: Option<&str>, windows: bool) -> String {
    let wrapper = project_root.join(if windows { "mvnw.cmd" } else { "mvnw" });
    match mvn {
        Some(mvn) => mvn.to_string(),
        None if wrapper.is_file() => "./mvnw".to_string(),
        None => "mvn".to_string(),
    }
}

/// Windows appends `.exe` to a launcher without an extension and runs a
/// batch file only by its own, so there the launcher is the `.cmd` that
/// Maven and its wrapper ship beside the script.
fn launcher_on(
    project_root: &Path,
    mvn: Option<&str>,
    windows: bool,
) -> Result<PathBuf, ConfigError> {
    let mut mvn = launcher_name_on(project_root, mvn, windows);
    if windows {
        mvn = with_cmd(mvn);
    }
    let mvn = mvn.as_str();
    if !is_project_path(mvn) {
        return Ok(PathBuf::from(mvn));
    }
    let invalid = |message: String| ConfigError::Invalid {
        origin: ConfigOrigin::ProjectConfig(project_root.join("raeva.toml")),
        message,
    };
    let path = project_root.join(mvn);
    let inside = canonical(project_root)
        .and_then(|root| Ok((canonical(&path)?, root)))
        .map(|(file, root)| file.starts_with(root).then_some(file));
    match inside {
        Ok(Some(file)) if file.is_file() => Ok(file),
        Ok(Some(_)) => Err(invalid(format!("plugins.mvn {mvn:?} is not a file"))),
        Ok(None) => Err(invalid(format!(
            "plugins.mvn {mvn:?} leads out of the project directory"
        ))),
        Err(error) => Err(invalid(format!("plugins.mvn {mvn:?}: {error}"))),
    }
}

fn canonical(path: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(path).map(|path| rv_fs::plain_path(&path))
}

/// Whether `mvn` names a file by its path rather than a command on `PATH`.
fn is_project_path(mvn: &str) -> bool {
    mvn.contains(['/', '\\'])
}

/// Why `mvn` is not a launcher a project may name: a command name of ASCII
/// letters, digits, `.`, `_`, `+` and `-`, or a relative path that stays
/// inside the project.
fn launcher_problem(mvn: &str) -> Option<&'static str> {
    if !is_project_path(mvn) {
        let name = !mvn.is_empty()
            && mvn.len() <= MAX_ENTRY_LEN
            && mvn != "."
            && mvn != ".."
            && (mvn.bytes())
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
        return (!name).then_some(
            "must be a command name of ASCII letters, digits, '.', '_', '+' and '-', or a \
             relative path inside the project such as \"./mvnw\"",
        );
    }
    if mvn.contains('\\') {
        return Some("separates its path with '/'");
    }
    if mvn.len() > MAX_ENTRY_LEN || mvn.chars().any(char::is_control) {
        return Some("must be a short path without control characters");
    }
    let mut depth = 0usize;
    for component in Path::new(mvn).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir if depth > 0 => depth -= 1,
            Component::ParentDir => return Some("leads out of the project directory"),
            Component::RootDir | Component::Prefix(_) => {
                return Some("must be relative to the project directory");
            }
        }
    }
    (depth == 0).then_some("must name a file")
}

/// The `[plugins]` settings of `project`. `user`, from `config.toml`, may
/// not hold any: they are lock inputs.
pub(crate) fn merge_plugins(
    project: Option<PluginsConfigToml>,
    user: Option<PluginsConfigToml>,
    origins: &(ConfigOrigin, ConfigOrigin),
) -> Result<Option<PluginsConfig>, ConfigError> {
    if user.is_some() {
        return Err(ConfigError::Invalid {
            origin: origins.1.clone(),
            message: "[plugins] belongs in the project's raeva.toml, since it decides what \
                      raeva.lock holds"
                .to_string(),
        });
    }
    let Some(project) = project else {
        return Ok(None);
    };
    let invalid = |message: String| ConfigError::Invalid {
        origin: origins.0.clone(),
        message,
    };
    let lock = project.lock.unwrap_or(false);
    for (key, set) in [
        ("goals", project.goals.is_some()),
        ("record", project.record.is_some()),
        ("mvn", project.mvn.is_some()),
    ] {
        if set && !lock {
            return Err(invalid(format!("plugins.{key} needs plugins.lock = true")));
        }
    }
    if !lock {
        return Ok(None);
    }
    let goals = project.goals.unwrap_or_default();
    check_entries("goals", &goals, |goal| {
        goal.chars().any(|c| c.is_whitespace() || c.is_control())
    })
    .map_err(invalid)?;
    let trace = match project.record {
        Some(targets) if targets.is_empty() => {
            return Err(invalid("plugins.record names no phase or goal".to_string()));
        }
        Some(targets) => {
            check_entries("record", &targets, |target| {
                target
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '"')
            })
            .map_err(invalid)?;
            if let Some(index) = targets.iter().position(|target| target.starts_with('-')) {
                return Err(invalid(format!(
                    "plugins.record entry {} is an option; it names the phases and goals of the \
                     recorded build, which takes its -D and -P options from the command line, \
                     as in 'raeva sync -DskipTests --build package --record'",
                    index + 1
                )));
            }
            Some(PluginTrace { args: targets })
        }
        None => None,
    };
    if let Some(problem) = project.mvn.as_deref().and_then(launcher_problem) {
        return Err(invalid(format!("plugins.mvn {problem}")));
    }
    Ok(Some(PluginsConfig {
        goals,
        record: trace,
        mvn: project.mvn,
    }))
}

/// Refuse more than [`MAX_ENTRIES`] entries, and an entry that is empty,
/// longer than [`MAX_ENTRY_LEN`] or `bad`. The message names the entry by
/// its place, never its text, which may hold a secret.
fn check_entries(key: &str, entries: &[String], bad: impl Fn(&str) -> bool) -> Result<(), String> {
    if entries.len() > MAX_ENTRIES {
        return Err(format!("plugins.{key} has more than {MAX_ENTRIES} entries"));
    }
    match (entries.iter())
        .position(|entry| entry.is_empty() || entry.len() > MAX_ENTRY_LEN || bad(entry))
    {
        Some(index) => Err(format!(
            "plugins.{key} entry {} is empty, longer than {MAX_ENTRY_LEN} bytes or holds a \
             character it may not",
            index + 1
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origins() -> (ConfigOrigin, ConfigOrigin) {
        (
            ConfigOrigin::ProjectConfig(PathBuf::from("/p/raeva.toml")),
            ConfigOrigin::UserConfig(PathBuf::from("/home/u/.config/raeva/config.toml")),
        )
    }

    fn parse(text: &str) -> Result<Option<PluginsConfig>, String> {
        #[derive(Deserialize)]
        struct File {
            plugins: Option<PluginsConfigToml>,
        }
        let file: File = toml::from_str(text).map_err(|error| error.to_string())?;
        merge_plugins(file.plugins, None, &origins()).map_err(|error| error.to_string())
    }

    #[test]
    fn reads_the_plugins_table() {
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(parse("[plugins]\n").unwrap(), None);
        assert_eq!(parse("[plugins]\nlock = false\n").unwrap(), None);
        assert_eq!(
            parse("[plugins]\nlock = true\n").unwrap(),
            Some(PluginsConfig::default())
        );
        let config = parse(
            "[plugins]\nlock = true\ngoals = ['spotless:check']\nrecord = ['clean', \
             'verify']\nmvn = './mvnw'\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.goals, ["spotless:check"]);
        assert_eq!(config.mvn.as_deref(), Some("./mvnw"));
        assert_eq!(config.record.unwrap().args, ["clean", "verify"]);
    }

    #[test]
    fn refuses_what_a_project_may_not_set() {
        for (text, expected) in [
            (
                "[plugins]\nrecord = ['verify']\n",
                "plugins.record needs plugins.lock = true",
            ),
            (
                "[plugins]\nlock = false\ngoals = ['a:b']\n",
                "plugins.goals needs",
            ),
            (
                "[plugins]\nlock = true\ngoals = ['a b']\n",
                "plugins.goals entry 1",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify', \"a\\nb\"]\n",
                "plugins.record entry 2",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify']\nmvn = '/usr/bin/mvn'\n",
                "relative to the project",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify']\nmvn = '../mvnw'\n",
                "leads out of the project",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify']\nmvn = 'bin/../../mvnw'\n",
                "leads out of the project",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify']\nmvn = 'bin/..'\n",
                "must name a file",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify']\nmvn = 'mvn; rm'\n",
                "must be a command name",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify']\nmvn = '.\\\\mvnw.cmd'\n",
                "with '/'",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['verify', '-DskipTests']\n",
                "plugins.record entry 2 is an option",
            ),
            (
                "[plugins]\nlock = true\nrecord = ['validate', '\"-Dx=1']\n",
                "plugins.record entry 2",
            ),
            (
                "[plugins]\nlock = true\nrecord = []\n",
                "names no phase or goal",
            ),
            ("[plugins]\nlock = true\nextra = 1\n", "unknown field"),
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.contains(expected), "{text}: {error}");
        }
        assert!(
            parse("[plugins]\nlock = true\nrecord = ['verify']\nmvn = 'sub/../mvnw'\n").is_ok()
        );
        assert!(parse("[plugins]\nlock = true\nrecord = ['verify']\nmvn = 'mvnd'\n").is_ok());
        // `raeva mvn` and `raeva sync --build` run it without a recording.
        let plugins = parse("[plugins]\nlock = true\nmvn = './build/mvn'\n").unwrap();
        assert_eq!(plugins.unwrap().mvn.as_deref(), Some("./build/mvn"));
        assert!(parse("[plugins]\nlock = true\nmvn = '../mvnw'\n").is_err());
    }

    #[test]
    fn the_user_config_holds_no_plugin_settings() {
        let error =
            merge_plugins(None, Some(PluginsConfigToml::default()), &origins()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("belongs in the project's raeva.toml"),
            "{error}"
        );
    }

    /// A launcher inside the project runs from there; a directory or a link
    /// that leads out of it is refused, and a command name is left to `PATH`.
    #[test]
    fn a_project_launcher_stays_in_the_project() {
        let root = tempfile::TempDir::new().unwrap();
        let root = canonical(root.path()).unwrap();
        let project = root.join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("mvnw"), "").unwrap();
        std::fs::write(root.join("outside"), "").unwrap();
        let unix = |mvn: Option<&str>| launcher_on(&project, mvn, false);
        assert_eq!(unix(None).unwrap(), project.join("mvnw"));
        assert_eq!(
            launcher_on(&root, None, false).unwrap(),
            PathBuf::from("mvn")
        );
        assert_eq!(unix(Some("./mvnw")).unwrap(), project.join("mvnw"));
        assert!(unix(Some("./missing")).is_err());
        std::fs::create_dir(project.join(".mvn")).unwrap();
        let error = unix(Some("./.mvn")).unwrap_err();
        assert!(error.to_string().contains("is not a file"), "{error}");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("outside"), project.join("link")).unwrap();
            let error = unix(Some("./link")).unwrap_err();
            assert!(
                error.to_string().contains("leads out of the project"),
                "{error}"
            );
        }
    }

    /// On Windows the default and a wrapper script name their `.cmd`.
    #[test]
    fn a_windows_launcher_is_the_batch_file() {
        let project = tempfile::TempDir::new().unwrap();
        let project = canonical(project.path()).unwrap();
        std::fs::write(project.join("mvnw.cmd"), "").unwrap();
        let windows = |mvn: Option<&str>| launcher_on(&project, mvn, true);
        assert_eq!(windows(None).unwrap(), project.join("mvnw.cmd"));
        assert_eq!(
            launcher_on(project.parent().unwrap(), None, true).unwrap(),
            PathBuf::from("mvn.cmd")
        );
        assert_eq!(windows(Some("./mvnw")).unwrap(), project.join("mvnw.cmd"));
        assert_eq!(
            windows(Some("./mvnw.cmd")).unwrap(),
            project.join("mvnw.cmd")
        );
        assert_eq!(windows(Some("mvn.bat")).unwrap(), PathBuf::from("mvn.bat"));
    }

    /// Messages show the launcher as a user runs it on the platform: on
    /// Windows the `.cmd` with backslashes, which `cmd` runs too.
    #[test]
    fn a_launcher_is_shown_as_the_platform_runs_it() {
        let project = tempfile::TempDir::new().unwrap();
        let project = canonical(project.path()).unwrap();
        std::fs::write(project.join("mvnw.cmd"), "").unwrap();
        std::fs::write(project.join("mvnw"), "").unwrap();
        let shown = |mvn: Option<&str>, windows: bool| shown_on(&project, mvn, windows);
        assert_eq!(shown(None, true), ".\\mvnw.cmd");
        assert_eq!(shown(None, false), "./mvnw");
        assert_eq!(shown(Some("./build/mvnw"), true), ".\\build\\mvnw.cmd");
        assert_eq!(shown(Some("mvn"), true), "mvn.cmd");
        assert_eq!(shown(Some("mvn.bat"), true), "mvn.bat");
        assert_eq!(shown_on(project.parent().unwrap(), None, true), "mvn.cmd");
    }
}
