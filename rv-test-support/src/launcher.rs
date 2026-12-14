//! Maven launchers for tests that run on every platform: a `#!/bin/sh`
//! script on Unix and a `.cmd` batch file on Windows, each a line that
//! hands its own path and its arguments to the `fake-mvn` binary of this
//! crate, which does what the launcher's `fake-maven` line says. On
//! Windows the arguments take the way a real `mvnw.cmd` or `mvn.cmd` gives
//! them: Rust's quoting for `cmd.exe`, the batch file's `%*`, and the C
//! runtime's parsing.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MARK: &str = "fake-maven ";

/// What a launcher does, kept on its `fake-maven` line.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    /// The stem of the files the run writes beside the launcher:
    /// `<name>.args` (its arguments, one a line), `<name>.repo` (the
    /// `-Dmaven.repo.local` it was given), `<name>.files` (that
    /// repository's files, as `find . -type f | sort` prints them) and
    /// `<name>.version` (a line for each `--version`). With a name the run
    /// prints `maven output` and `maven error output`, writes `<name>.term`
    /// when SIGTERM ends it under `HANG`, or `<name>.hup` when SIGHUP does,
    /// and exits with `FAKE_STATUS`.
    pub name: Option<String>,
    /// The Maven version `--version` reports, from the home
    /// `maven <version>` beside the launcher; it needs a name.
    pub version: Option<String>,
    /// The `java.version` `--version` reports Maven runs on, from the home
    /// `jdk <version>` beside the launcher.
    pub java: Option<String>,
    /// What every run prints and exits with, in place of all the rest.
    pub reply: Option<Reply>,
    /// What each run does after that, in order.
    pub steps: Vec<Step>,
}

/// A step of a launcher's run. A text is written with `${NAME}` replaced
/// by the environment variable `NAME`, empty where it is not set, and
/// `${*}` by the arguments joined with spaces, as `sh` does with `"$*"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Step {
    /// Writes a file of the local repository, by its path there.
    Place(String, Vec<u8>),
    /// Copies a file beside the launcher into the local repository, as
    /// it is when the launcher runs.
    Copy(String, String),
    /// Adds the text to a file beside the launcher.
    Append(String, String),
    /// Writes the text as a file beside the launcher.
    Write(String, String),
    Stdout(String),
    Stderr(String),
    /// Ends the run with this status.
    Exit(i32),
    /// Waits this many milliseconds.
    Sleep(u64),
    /// The steps, where a file beside the launcher exists.
    IfFile(String, Vec<Step>),
    /// The steps, where the environment variable holds the text.
    IfEnvHolds(String, String, Vec<Step>),
    /// Tries an exclusive lock on the file at the absolute path, and writes
    /// as the file beside the launcher `taken`, `held` when another holds
    /// it, or `could not open: <error kind>` or `could not lock: <error
    /// kind>`.
    TryLock(String, String),
    /// Moves the file beside the launcher to the second name beside it and
    /// leaves a symbolic link to it in its place (Unix only).
    Link(String, String),
}

/// A fixed answer of a launcher.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reply {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

impl Config {
    /// The configuration on the `fake-maven` line of `launcher`.
    pub fn read(launcher: &Path) -> Self {
        let text = fs::read_to_string(launcher)
            .unwrap_or_else(|err| panic!("read {}: {err}", launcher.display()));
        let line = text
            .lines()
            .find_map(|line| Some(&line[line.find(MARK)? + MARK.len()..]))
            .unwrap_or_else(|| panic!("{} has no {MARK}line", launcher.display()));
        serde_json::from_str(line).unwrap()
    }
}

/// A launcher to write with [`FakeMaven::write`].
#[derive(Debug, Default, Clone)]
pub struct FakeMaven(Config);

impl FakeMaven {
    pub fn new() -> Self {
        Self::default()
    }

    /// A launcher of Maven `version` that records its runs under `name`.
    pub fn maven(name: &str, version: &str) -> Self {
        Self(Config {
            name: Some(name.to_string()),
            version: Some(version.to_string()),
            ..Config::default()
        })
    }

    /// The launcher, running Maven on the JDK of `java.version` `version`.
    #[must_use]
    pub fn on_java(mut self, version: &str) -> Self {
        self.0.java = Some(version.to_string());
        self
    }

    /// A launcher that prints `stdout` and `stderr` and exits with `status`.
    pub fn reply(stdout: &str, stderr: &str, status: i32) -> Self {
        Self(Config {
            reply: Some(Reply {
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
                status,
            }),
            ..Config::default()
        })
    }

    /// Adds `step` after the steps the launcher has.
    #[must_use]
    pub fn then(mut self, step: Step) -> Self {
        self.0.steps.push(step);
        self
    }

    /// Puts `step` before the steps the launcher has.
    #[must_use]
    pub fn first(mut self, step: Step) -> Self {
        self.0.steps.insert(0, step);
        self
    }

    /// Writes the launcher `path` names, as `path` itself on Unix and as
    /// `path` with `.cmd` added on Windows, and returns where it is.
    pub fn write(&self, path: &Path) -> PathBuf {
        assert!(
            path.extension().is_none_or(|extension| extension != "cmd"),
            "{} is a launcher's file; write takes its name and adds .cmd on Windows",
            path.display()
        );
        let path = launcher_path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let config = serde_json::to_string(&self.0).unwrap();
        fs::write(&path, script(&helper(), &config)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }
}

/// The file a launcher written at `path` is: `path` on Unix, and `path`
/// with `.cmd` added on Windows.
pub fn launcher_path(path: &Path) -> PathBuf {
    match cfg!(windows) {
        true => {
            let mut path = path.as_os_str().to_owned();
            path.push(".cmd");
            PathBuf::from(path)
        }
        false => path.to_path_buf(),
    }
}

#[cfg(unix)]
fn script(helper: &Path, config: &str) -> String {
    let helper = helper.display().to_string().replace('\'', r"'\''");
    format!("#!/bin/sh\nexec '{helper}' \"$0\" \"$@\"\n# {MARK}{config}\n")
}

/// `%*` passes the arguments on as `cmd.exe` was given them, as `mvn.cmd`
/// does; the batch file ends before its last line.
#[cfg(windows)]
fn script(helper: &Path, config: &str) -> String {
    format!(
        "@\"{}\" \"%~f0\" %*\r\n@exit /b %ERRORLEVEL%\r\n:: {MARK}{config}\r\n",
        helper.display()
    )
}

/// Cargo installs the ordinary helper at the profile root. Integration
/// tests live under `deps` or, on newer Cargo, `build/<package>/<hash>/out`.
pub fn helper() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let dir = if dir.ends_with("deps") {
        dir.parent().unwrap()
    } else if dir.ends_with("out") && dir.ancestors().nth(3).is_some_and(|p| p.ends_with("build")) {
        dir.ancestors().nth(4).unwrap()
    } else {
        dir
    };
    let helper = dir.join(format!("fake-mvn{}", std::env::consts::EXE_SUFFIX));
    assert!(
        helper.is_file(),
        "{} is missing: build the workspace's tests, as `cargo test --workspace` does",
        helper.display()
    );
    helper
}
