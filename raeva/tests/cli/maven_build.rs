//! `raeva sync --build` writes what locking a Maven build's plugins takes
//! into raeva.toml, for the Maven the project's launcher runs, and `raeva
//! mvn` checks raeva.lock and runs that Maven offline on a local repository
//! of the files it pins.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rv_test_support::http::{Response, StubServer};
use rv_test_support::launcher::{FakeMaven, Step, launcher_path};
use tempfile::TempDir;

use crate::common::{assert_status, assert_success, raeva_command, sha256_hex, stderr};
use crate::maven_releases::write_maven_home;
use crate::plugin_lock::{JAR, plugin_project, repository, serve, trace_leftovers};

const HINT: &str = "Dependencies locked. To lock the build's plugins too, so that 'raeva mvn test' builds \
     offline, run raeva sync --build test.";

/// A Maven launcher at `path` (with `.cmd` on Windows) that reports Maven
/// `version` for `--version`, with its home `maven <version>` beside it,
/// and otherwise does what [`FakeMaven::maven`] says, under `name`. The
/// home's jars hold the data of the checked-in release of `version`'s line
/// (3.9.16 for 3.9.x, 3.10.0 for 3.10.x) unless `version` is checked in.
pub(crate) fn fake_launcher(path: &Path, version: &str, name: &str) -> PathBuf {
    let data = match version {
        "3.9.12" | "3.9.16" | "3.10.0" => version,
        _ if version.starts_with("3.10.") => "3.10.0",
        _ => "3.9.16",
    };
    let home = path.parent().unwrap().join(format!("maven {version}"));
    if !home.exists() {
        write_maven_home(&home, version, data, b"");
    }
    FakeMaven::maven(name, version).write(path)
}

/// The project's `./mvnw` as the platform runs it, `mvnw.cmd` on Windows.
fn mvnw(root: &Path) -> PathBuf {
    launcher_path(&root.join("mvnw"))
}

/// `launcher`, `./mvnw` or `mvn`, as raeva names it on this platform.
fn shown(launcher: &str) -> String {
    match cfg!(windows) {
        true => format!("{}.cmd", launcher.replace('/', "\\")),
        false => launcher.to_string(),
    }
}

/// `raeva` with `args`, where `bin` comes first on `PATH`.
fn raeva_in(root: &Path, home: &Path, bin: Option<&Path>, args: &[&str]) -> Output {
    raeva_with(root, home, bin, args, |_| {})
}

fn raeva_with(
    root: &Path,
    home: &Path,
    bin: Option<&Path>,
    args: &[&str],
    env: impl FnOnce(&mut Command),
) -> Output {
    let mut command = raeva_command(root, home);
    if let Some(bin) = bin {
        command.env("PATH", crate::common::test_path(&[bin]));
    }
    env(&mut command);
    command.args(args).output().expect("run raeva")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Every file under `dir` with its bytes.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// The plugin project with a `./mvnw` that runs Maven 3.9.12.
fn wrapped_project() -> (rv_test_support::http::StubServer, TempDir, TempDir) {
    let server = repository();
    let url = format!("http://{}/", server.addr());
    let (project, home) = plugin_project(&url);
    fake_launcher(&project.path().join("mvnw"), "3.9.12", "mvnw");
    (server, project, home)
}

#[test]
fn sync_build_creates_raeva_toml_and_a_second_run_changes_nothing() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&sync, "sync --build test");
    assert!(!stderr(&sync).contains(HINT), "{}", stderr(&sync));
    assert!(
        stderr(&sync).contains("so [lock] maven in raeva.toml becomes \"3.9.12\"\n"),
        "{}",
        stderr(&sync)
    );
    assert!(
        stderr(&sync)
            .contains("Commit raeva.toml and raeva.lock. CI checks them with 'raeva mvn test'.")
            && !stderr(&sync).contains("Commit raeva.lock."),
        "{}",
        stderr(&sync)
    );
    // It ends with what raeva.lock pins and what raeva asked for it.
    let last = stderr(&sync).lines().last().unwrap_or_default().to_string();
    assert!(
        last.starts_with("raeva.lock pins ")
            && last.contains(" of them plugin files; ")
            && last.ends_with(" repository requests made by raeva")
            && !last.contains("; 0 repository"),
        "{last}"
    );
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert_eq!(
        toml,
        "[plugins]\nlock = true\n\n[lock]\nmaven = \"3.9.12\"\n"
    );
    let lock = fs::read(root.join("raeva.lock")).unwrap();
    assert!(String::from_utf8_lossy(&lock).contains("t:demo-maven-plugin:1"));
    assert!(!root.join("mvnw.args").exists(), "--build ran a build");

    let again = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&again, "second sync --build test");
    assert!(
        stderr(&again).contains("raeva.lock is up to date"),
        "{}",
        stderr(&again)
    );
    assert_eq!(fs::read_to_string(root.join("raeva.toml")).unwrap(), toml);
    assert_eq!(fs::read(root.join("raeva.lock")).unwrap(), lock);
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--frozen"]),
        "frozen sync",
    );
}

#[test]
fn sync_build_keeps_the_comments_and_settings_of_raeva_toml() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let written = "# Locked on purpose.\ninactive_profiles = [\"slow\"]\n\n[plugins] # the build\n\
                   # not yet\nlock = false # off\n";
    fs::write(root.join("raeva.toml"), written).unwrap();
    let goal = "t:demo-maven-plugin:1:run";
    let sync = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "--build", "verify", goal],
    );
    assert_success(&sync, "sync --build verify with a goal");
    assert_eq!(
        fs::read_to_string(root.join("raeva.toml")).unwrap(),
        format!(
            "# Locked on purpose.\ninactive_profiles = [\"slow\"]\n\n[plugins] # the build\n\
             # not yet\nlock = true # off\n\
             goals = [\"{goal}\"]\n\n[lock]\nmaven = \"3.9.12\"\n"
        )
    );
    let toml = fs::read(root.join("raeva.toml")).unwrap();
    let again = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "--build", goal, "verify"],
    );
    assert_success(&again, "second sync --build");
    assert_eq!(fs::read(root.join("raeva.toml")).unwrap(), toml);
}

/// raeva.toml keeps its permissions, and a link to it is not replaced.
#[cfg(unix)]
#[test]
fn sync_build_keeps_raeva_toml_s_mode_and_does_not_replace_a_link() {
    use std::os::unix::fs::PermissionsExt;

    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let config = root.join("raeva.toml");
    fs::write(&config, "# mine\n").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let mode = fs::metadata(&config).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let shared = root.join("shared.toml");
    fs::rename(&config, &shared).unwrap();
    std::os::unix::fs::symlink(&shared, &config).unwrap();
    fs::write(&shared, "# mine\n").unwrap();
    let linked = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&linked, 3, "sync --build through a link");
    assert!(
        fs::symlink_metadata(&config)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&shared).unwrap(), "# mine\n");

    fs::remove_file(&config).unwrap();
    fs::hard_link(&shared, &config).unwrap();
    let linked = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&linked, 3, "sync --build of a hard-linked raeva.toml");
    assert_eq!(fs::read_to_string(&shared).unwrap(), "# mine\n");
}

#[test]
fn sync_build_refuses_options_and_unknown_phases_and_frozen() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    for (args, code) in [
        (&["sync", "--build=-Dsecret=x"][..], 2),
        (&["sync", "--build", "tset"][..], 2),
        (&["sync", "--frozen", "--build", "test"][..], 2),
    ] {
        let output = raeva_in(root, home.path(), None, args);
        assert_status(&output, code, &args.join(" "));
        assert!(!stderr(&output).contains("secret=x"), "{}", stderr(&output));
    }
    let typo = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "--build", "test", "tset"],
    );
    assert!(
        stderr(&typo).contains("--build value 2, tset, is neither a Maven lifecycle phase"),
        "{}",
        stderr(&typo)
    );
    // What is not a short word is named by place only: it may hold a secret.
    let url = format!("https://user:{}@example.invalid/repo", "p".repeat(150));
    let output = raeva_in(root, home.path(), None, &["sync", "--build", "test", &url]);
    assert!(
        stderr(&output).contains("--build value 2 is neither")
            && !stderr(&output).contains("user:"),
        "{}",
        stderr(&output)
    );
    // Maven's options reach clap, which refuses them before --build sees
    // them, and its error says where they go.
    for args in [
        &["sync", "--build", "test", "-B"][..],
        &["sync", "--build", "test", "-ntp"],
        &["sync", "--build", "-DskipTests", "test"],
        &["sync", "--build", "test", "-fae"],
    ] {
        let output = raeva_in(root, home.path(), None, args);
        assert_status(&output, 2, &args.join(" "));
        assert!(
            stderr(&output).contains(
                "--build takes phases and plugin goals only: give -P, -D and -s to raeva \
                 itself, as in 'raeva sync -Pci --build test', and Maven's other options to \
                 'raeva mvn'"
            ),
            "{}: {}",
            args.join(" "),
            stderr(&output)
        );
    }
    // Not for a command without --build, nor a misspelt raeva option.
    for args in [
        &["doctor", "--build", "test"][..],
        &["sync", "--buid", "abc", "--build", "test"],
        &["sync", "-x", "--build", "test", "-Dmode=x"],
        &["sync", "-B", "--build", "test", "-B"],
    ] {
        let output = raeva_in(root, home.path(), None, args);
        assert_status(&output, 2, &args.join(" "));
        assert!(
            !stderr(&output).contains("--build takes phases"),
            "{}: {}",
            args.join(" "),
            stderr(&output)
        );
    }
    assert!(!root.join("raeva.toml").exists());
}

/// An argument clap refuses is quoted in its error without the password
/// of a URL.
#[test]
fn an_argument_clap_refuses_shows_no_url_password() {
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let url = "https://ci:hunter2-pass@repo.example.invalid/maven2/";
    for json in [false, true] {
        let mut args = vec!["sync", "--build=test", url];
        if json {
            args.insert(0, "--json");
        }
        let output = raeva_in(project.path(), home.path(), None, &args);
        assert_status(&output, 2, &args.join(" "));
        let all = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            all.contains("repo.example.invalid") && !all.contains("hunter2-pass"),
            "{all}"
        );
    }
}

/// A failed sync puts raeva.toml back as it was.
#[test]
fn a_failed_sync_build_leaves_raeva_toml_as_it_was() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    fs::write(root.join("pom.xml"), "<project>").unwrap();
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&sync, 3, "sync --build of a broken POM");
    assert!(
        root.join("mvnw.version").exists(),
        "it failed before the edit"
    );
    assert!(!root.join("raeva.toml").exists());
    let written = "# mine\nactive_profiles = [\"ci\"]\n";
    fs::write(root.join("raeva.toml"), written).unwrap();
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&sync, 3, "sync --build of a broken POM with raeva.toml");
    assert_eq!(
        fs::read_to_string(root.join("raeva.toml")).unwrap(),
        written
    );
}

/// A sync stopped by SIGTERM while it builds a costly model after editing
/// raeva.toml puts raeva.toml back before it exits.
#[cfg(unix)]
#[test]
fn a_sync_build_stopped_while_busy_puts_raeva_toml_back() {
    use std::time::{Duration, Instant};
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let costly = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId><artifactId>a</artifactId>\
         <version>1{1}</version><properties><e></e><s>{0}</s></properties></project>",
        "${e}".repeat(100_000),
        "${s}".repeat(100_000)
    );
    fs::write(root.join("pom.xml"), costly).unwrap();
    let mut child = raeva_command(root, home.path())
        .args(["sync", "--build", "test"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !root.join("raeva.toml").exists() {
        if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            panic!("the sync edited no raeva.toml");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_secs(1));
    let kill = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("sync went on after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    assert_status(&output, 143, "sync --build stopped by SIGTERM");
    assert!(!root.join("raeva.toml").exists(), "{}", stderr(&output));
}

/// Runs `raeva sync --build test --record`, with and without `--update`,
/// through `end`, which ends it before it completes, in a project without
/// raeva.toml and in one whose raeva.toml does not lock the plugins, each
/// without and with a raeva.lock; the build runs `steps`. raeva.toml and
/// raeva.lock are then as the sync found them, `raeva sync --frozen` exits
/// as it did before, and no directory of the recorded build is left.
/// `end` gets the project, the home, the arguments and the case's number.
fn unfinished_records(steps: &[Step], end: impl Fn(&Path, &Path, &[&str], usize)) {
    let server = repository();
    let url = format!("http://{}/", server.addr());
    let projects = [(false, false), (true, false), (false, true), (true, true)];
    let cases = (projects.iter()).flat_map(|&project| [(project, false), (project, true)]);
    let mut wrong = Vec::new();
    for (case, ((toml, lock), update)) in cases.enumerate() {
        let (project, home) = plugin_project(&url);
        let (root, home) = (project.path(), home.path());
        fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
        let launcher =
            (steps.iter().cloned()).fold(FakeMaven::maven("mvnw", "3.9.12"), FakeMaven::then);
        launcher.write(&root.join("mvnw"));
        if toml {
            fs::write(
                root.join("raeva.toml"),
                "# mine\nactive_profiles = [\"ci\"]\n",
            )
            .unwrap();
        }
        if lock {
            assert_success(&raeva_in(root, home, None, &["sync"]), "plain sync");
        }
        let files = || ["raeva.toml", "raeva.lock"].map(|name| fs::read(root.join(name)).ok());
        let frozen = || {
            raeva_in(root, home, None, &["sync", "--frozen"])
                .status
                .code()
        };
        let (found, checked) = (files(), frozen());
        let mut args = vec!["sync", "--build", "test", "--record"];
        if update {
            args.push("--update");
        }
        let named = format!("case {case}: raeva.toml {toml}, raeva.lock {lock}, --update {update}");
        end(root, home, &args, case);
        let shown = |files: [Option<Vec<u8>>; 2]| {
            files.map(|file| {
                file.map_or("none".to_string(), |bytes| format!("{} bytes", bytes.len()))
            })
        };
        let now = files();
        if now != found {
            wrong.push(format!(
                "{named}: files {:?}, found {:?}",
                shown(now),
                shown(found)
            ));
        }
        let status = frozen();
        if status != checked {
            wrong.push(format!(
                "{named}: sync --frozen exits {status:?}, before {checked:?}"
            ));
        }
        let left = trace_leftovers(home);
        if !left.is_empty() {
            wrong.push(format!("{named}: left {left:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `command` stopped once `marker` exists, by SIGTERM in an even `case`
/// and SIGINT in an odd one, and the status it then exits with.
#[cfg(unix)]
fn stopped_at(mut command: Command, marker: &Path, case: usize) {
    use std::time::{Duration, Instant};
    let mut child = (command.stdout(std::process::Stdio::piped()))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !marker.exists() {
        if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "case {case}: never reached {}: {}",
                marker.display(),
                stderr(&output)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (signal, code) = match case % 2 {
        0 => ("-TERM", 143),
        _ => ("-INT", 130),
    };
    let kill = Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("case {case}: the sync went on after {signal}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert_status(
        &output,
        code,
        &format!("case {case}: sync stopped by {signal}"),
    );
}

/// A recorded build that fails leaves raeva.toml and raeva.lock as the
/// sync found them.
#[test]
fn a_failed_record_leaves_raeva_toml_and_raeva_lock_as_they_were() {
    unfinished_records(&[Step::Exit(1)], |root, home, args, case| {
        let failed = raeva_in(root, home, None, args);
        assert_status(&failed, 1, &format!("case {case}: a failed record"));
    });
}

/// A `sync --build` without `--record` whose raeva.toml names a recording
/// that fails leaves raeva.toml and raeva.lock as it found them, and says
/// to run that command again.
#[test]
fn a_failed_recording_of_raeva_toml_leaves_both_files_as_they_were() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let home = home.path();
    FakeMaven::maven("mvnw", "3.9.12")
        .then(Step::Exit(1))
        .write(&root.join("mvnw"));
    let toml = "[plugins]\nlock = true\nrecord = ['test']\n";
    fs::write(root.join("raeva.toml"), toml).unwrap();
    let frozen = || {
        raeva_in(root, home, None, &["sync", "--frozen"])
            .status
            .code()
    };
    let checked = frozen();
    let failed = raeva_in(root, home, None, &["sync", "--build", "test"]);
    assert_status(&failed, 1, "a failed recording");
    assert!(
        stderr(&failed).contains("so raeva.lock is as it was before this sync")
            && stderr(&failed).contains("then run 'raeva sync --build test' again"),
        "{}",
        stderr(&failed)
    );
    assert_eq!(fs::read_to_string(root.join("raeva.toml")).unwrap(), toml);
    assert!(!root.join("raeva.lock").exists());
    assert_eq!(frozen(), checked);
}

/// The command a failed recording of a `sync --build` names to run again
/// repeats the options the run was given, its goals among them: the
/// put-back undoes the run's edit of raeva.toml, which only `--build`
/// makes again.
#[test]
fn a_failed_build_recording_names_the_sync_with_its_options() {
    let host = rv_lock::Platform::current().unwrap().os_arch();
    let recording = "[plugins]\nlock = true\nrecord = ['test']\n";
    let cases = [
        (
            None,
            vec![
                "sync",
                "--build",
                "verify",
                "--record",
                "--update",
                "--platforms",
                &host,
            ],
            format!(
                "then run 'raeva sync --update --platforms {host} --build verify --record' again"
            ),
        ),
        (
            Some(recording),
            vec!["sync", "--build", "test", "--update"],
            "then run 'raeva sync --update --build test' again".to_string(),
        ),
        (
            Some(recording),
            vec!["sync", "--build", "test", "--allow-missing-checksums"],
            "then run 'raeva sync --allow-missing-checksums --build test' again".to_string(),
        ),
        // `SETTINGS` stands for a copy of the home's settings.xml in the
        // project. No `-D` value is repeated, however it was spelled: one
        // may be a URL with a token in it.
        (
            None,
            vec![
                "sync",
                "-Pci",
                "-Dapi.token=zqHIDDENzq",
                "-Dskip.it=true",
                "-D",
                "download.url=https://repo.example.invalid/archive?token=zqTOKENzq",
                "--define",
                "flavor=zqVALUEzq",
                "-Dbare",
                "-s",
                "SETTINGS",
                "--build",
                "verify",
                "--record",
            ],
            "then run 'raeva sync -Pci -s SETTINGS --build verify --record'\nwith your -D \
             options again: -Dapi.token, -Dskip.it, -Ddownload.url, -Dflavor, -Dbare"
                .to_string(),
        ),
    ];
    for (toml, args, again) in cases {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        FakeMaven::maven("mvnw", "3.9.12")
            .then(Step::Exit(1))
            .write(&root.join("mvnw"));
        if let Some(toml) = toml {
            fs::write(root.join("raeva.toml"), toml).unwrap();
        }
        let settings = root.join("ci-settings.xml");
        fs::copy(home.path().join(".m2/settings.xml"), &settings).unwrap();
        let settings = settings.display().to_string();
        let args: Vec<&str> = (args.iter())
            .map(|arg| {
                if *arg == "SETTINGS" {
                    settings.as_str()
                } else {
                    arg
                }
            })
            .collect();
        let again = again.replace("SETTINGS", &crate::common::shell_word(&settings));
        let failed = raeva_in(root, home.path(), None, &args);
        assert_status(&failed, 1, &format!("{args:?}"));
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&failed.stdout),
            stderr(&failed)
        );
        let shown: Vec<String> = crate::common::markers_in(&said).collect();
        assert!(
            said.contains(&again) && shown.is_empty() && !said.contains("=true"),
            "{args:?}: {said}"
        );
    }
}

/// A raeva.toml that the build replaced by a link to the edited file is
/// no longer the file the sync wrote: a failed record leaves the link and
/// the file it names as they are.
#[cfg(unix)]
#[test]
fn a_failed_record_leaves_a_link_that_replaced_raeva_toml() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    FakeMaven::maven("mvnw", "3.9.12")
        .then(Step::Link(
            "raeva.toml".to_string(),
            "moved.toml".to_string(),
        ))
        .then(Step::Exit(1))
        .write(&root.join("mvnw"));
    let args = ["sync", "--build", "test", "--record"];
    let failed = raeva_in(root, home.path(), None, &args);
    assert_status(&failed, 1, "a failed record");
    let link = root.join("raeva.toml").symlink_metadata();
    assert!(
        link.is_ok_and(|meta| meta.file_type().is_symlink()),
        "{}",
        stderr(&failed)
    );
    let moved = fs::read_to_string(root.join("moved.toml")).unwrap();
    assert!(moved.contains("lock = true"), "{moved}");
}

/// A record stopped while its build runs leaves raeva.toml and raeva.lock
/// as the sync found them.
#[cfg(unix)]
#[test]
fn a_record_stopped_during_the_build_leaves_raeva_toml_and_raeva_lock_as_they_were() {
    let steps = [
        Step::Write("started".to_string(), String::new()),
        Step::Sleep(30_000),
    ];
    unfinished_records(&steps, |root, home, args, case| {
        let mut command = raeva_command(root, home);
        command.args(args);
        stopped_at(command, &root.join("started"), case);
    });
}

/// A record stopped after the sync wrote raeva.lock, before the build
/// starts, leaves raeva.toml and raeva.lock as the sync found them: `git`,
/// which lists the files of the build's clean copy, waits there.
#[cfg(unix)]
#[test]
fn a_record_stopped_before_the_build_leaves_raeva_toml_and_raeva_lock_as_they_were() {
    use std::os::unix::fs::PermissionsExt;
    let bin = TempDir::new().unwrap();
    let git = bin.path().join("git");
    fs::write(
        &git,
        "#!/bin/sh\n: > \"$(dirname \"$0\")/ran\"\nexec sleep 30\n",
    )
    .unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    unfinished_records(&[], |root, home, args, case| {
        let ran = bin.path().join("ran");
        let _ = fs::remove_file(&ran);
        let mut command = raeva_command(root, home);
        command
            .env("PATH", crate::common::test_path(&[bin.path()]))
            .args(args);
        stopped_at(command, &ran, case);
    });
}

/// `raeva sync --build test --record`, in a project whose raeva.toml holds
/// a comment, with its stderr in `log`, or a pipe without one, once its
/// build has started, with raeva.toml and raeva.lock as the sync found
/// them.
#[cfg(unix)]
fn record_started(
    root: &Path,
    home: &Path,
    log: Option<&Path>,
) -> (std::process::Child, [Option<Vec<u8>>; 2]) {
    use std::time::{Duration, Instant};
    FakeMaven::maven("mvnw", "3.9.12")
        .then(Step::Write("started".to_string(), String::new()))
        .then(Step::Sleep(300))
        .write(&root.join("mvnw"));
    fs::write(root.join("raeva.toml"), "# mine\n").unwrap();
    assert_success(&raeva_in(root, home, None, &["sync"]), "plain sync");
    let found = ["raeva.toml", "raeva.lock"].map(|name| fs::read(root.join(name)).ok());
    let mut child = raeva_command(root, home)
        .args(["sync", "--build", "test", "--record"])
        .stdout(std::process::Stdio::null())
        .stderr(match log {
            Some(log) => fs::File::create(log).unwrap().into(),
            None => std::process::Stdio::piped(),
        })
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !root.join("started").exists() {
        if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            panic!(
                "the build never started: {}",
                log.map(read_log).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    (child, found)
}

#[cfg(unix)]
fn read_log(log: &Path) -> String {
    fs::read_to_string(log).unwrap_or_default()
}

/// Wait until `until` holds, while `child` runs.
#[cfg(unix)]
fn wait_for(child: &mut std::process::Child, log: &Path, what: &str, until: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !until() {
        if std::time::Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            panic!("{what} never happened: {}", read_log(log));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Send SIGTERM in an even `case` and SIGINT in an odd one, and return the
/// status a stop exits with.
#[cfg(unix)]
fn stop(child: &std::process::Child, case: usize) -> i32 {
    let (signal, code) = match case % 2 {
        0 => ("-TERM", 143),
        _ => ("-INT", 130),
    };
    let kill = Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    code
}

/// The status `child` exits with, within 30 seconds.
#[cfg(unix)]
fn exited(child: &mut std::process::Child, case: usize) -> Option<i32> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("case {case}: the sync went on after its stop");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    child.wait().unwrap().code()
}

/// A record stopped once it has kept the recording, by SIGTERM or SIGINT,
/// exits 0 and says nothing of a stop, with raeva.toml and raeva.lock
/// holding the recording: it finishes, with its summary, when the closing
/// check gets the guard of raeva.lock, which the test holds, soon after,
/// and exits a second after the stop while the test holds it on.
#[cfg(unix)]
#[test]
fn a_record_stopped_after_it_kept_the_recording_exits_0() {
    let mut wrong = Vec::new();
    for case in 0..4 {
        let (_server, project, home) = wrapped_project();
        let (root, home) = (project.path(), home.path());
        let log = root.join("stderr.log");
        let (mut child, found) = record_started(root, home, Some(&log));
        let started = fs::read(root.join("raeva.lock")).unwrap();
        let guard = || {
            let wait = std::time::Duration::from_secs(30);
            rv_lock::LockfileGuard::acquire(&home.join("cache"), root, wait, || {}).unwrap()
        };
        // The closing check removes a directory a stopped run left before
        // it waits for the guard; the sync has kept its result by then. One
        // left while the recording waits for the guard, after the build's
        // own sweep, is there for it.
        let waited = guard();
        wait_for(&mut child, &log, "the wait for the guard", || {
            read_log(&log).contains("Waiting for another raeva sync of this project to finish")
        });
        let left = home.join("cache").join("plugin-trace-left00");
        fs::create_dir_all(&left).unwrap();
        fs::write(home.join("cache").join("plugin-trace-left00.lock"), "").unwrap();
        drop(waited);
        // The recording is written under the guard, which the test can
        // take only after that.
        wait_for(&mut child, &log, "the recording", || {
            fs::read(root.join("raeva.lock")).unwrap() != started
        });
        let held = guard();
        wait_for(&mut child, &log, "the closing check", || !left.exists());
        stop(&child, case);
        if case < 2 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            // Still waiting for the guard, not finished before the stop.
            if child.try_wait().unwrap().is_some() {
                wrong.push(format!("case {case}: ended before the guard was let go"));
            }
            drop(held);
            let status = exited(&mut child, case);
            if status != Some(0) {
                wrong.push(format!("case {case}: exits {status:?}"));
            }
        } else {
            let status = exited(&mut child, case);
            drop(held);
            if status != Some(0) {
                wrong.push(format!("case {case}: exits {status:?} with the guard held"));
            }
        }
        let said = read_log(&log);
        if said.contains("Interrupted.") || said.contains("Terminated.") {
            wrong.push(format!("case {case}: said {said}"));
        }
        // Held on, the guard keeps the closing check from finishing.
        match (case < 2, said.contains("Commit raeva.toml and raeva.lock.")) {
            (true, false) => wrong.push(format!("case {case}: did not finish: {said}")),
            (false, true) => wrong.push(format!("case {case}: finished: {said}")),
            _ => {}
        }
        let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
        let lock = fs::read(root.join("raeva.lock")).ok();
        if !toml.contains("record = [\"test\"]") || lock == found[1] || lock.is_none() {
            wrong.push(format!(
                "case {case}: raeva.toml {toml:?}, raeva.lock as found"
            ));
        }
        let frozen = raeva_in(root, home, None, &["sync", "--frozen"]);
        if frozen.status.code() != Some(0) {
            wrong.push(format!("case {case}: {}", stderr(&frozen)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A record stopped a moment before it keeps the recording, while it waits
/// for the guard of raeva.lock to write it, puts raeva.toml and raeva.lock
/// back and exits 143 on SIGTERM and 130 on SIGINT.
#[cfg(unix)]
#[test]
fn a_record_stopped_before_it_kept_the_recording_puts_both_files_back() {
    let mut wrong = Vec::new();
    for case in 0..2 {
        let (_server, project, home) = wrapped_project();
        let (root, home) = (project.path(), home.path());
        let log = root.join("stderr.log");
        let (mut child, found) = record_started(root, home, Some(&log));
        let held = rv_lock::LockfileGuard::acquire(
            &home.join("cache"),
            root,
            std::time::Duration::from_secs(5),
            || {},
        )
        .unwrap();
        wait_for(&mut child, &log, "the wait for the guard", || {
            read_log(&log).contains("Waiting for another raeva sync of this project to finish")
        });
        let code = stop(&child, case);
        // The put-back waits for the guard too.
        wait_for(&mut child, &log, "the stop", || {
            let said = read_log(&log);
            said.contains("Interrupted.") || said.contains("Terminated.")
        });
        drop(held);
        let status = exited(&mut child, case);
        if status != Some(code) {
            wrong.push(format!("case {case}: exits {status:?}: {}", read_log(&log)));
        }
        let now = ["raeva.toml", "raeva.lock"].map(|name| fs::read(root.join(name)).ok());
        if now != found {
            wrong.push(format!("case {case}: the files are not as found"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A record stopped before it keeps the recording, whose stderr closes once
/// it says so, still puts both files back and exits 143 or 130, when the
/// put-back waits long enough for the watcher to take it over.
#[cfg(unix)]
#[test]
fn a_record_stopped_with_its_stderr_closed_still_exits() {
    use std::io::BufRead;
    let mut wrong = Vec::new();
    for case in 0..2 {
        let (_server, project, home) = wrapped_project();
        let (root, home) = (project.path(), home.path());
        let (mut child, found) = record_started(root, home, None);
        let held = rv_lock::LockfileGuard::acquire(
            &home.join("cache"),
            root,
            std::time::Duration::from_secs(5),
            || {},
        )
        .unwrap();
        let mut lines = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        let mut said = String::new();
        let mut code = None;
        for line in lines.by_ref() {
            let Ok(line) = line else { break };
            said.push_str(&line);
            said.push('\n');
            if line.contains("Waiting for another raeva sync of this project to finish") {
                code = Some(stop(&child, case));
            }
            if line.contains("Interrupted.") || line.contains("Terminated.") {
                break;
            }
        }
        drop(lines);
        let Some(code) = code else {
            let _ = child.kill();
            panic!("case {case}: never waited for the guard: {said}");
        };
        // Past the watcher's second, while the put-back waits.
        std::thread::sleep(std::time::Duration::from_secs(2));
        drop(held);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status.code();
            }
            if std::time::Instant::now() > deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        if status != Some(code) {
            wrong.push(format!("case {case}: exits {status:?}, not {code}"));
        }
        let now = ["raeva.toml", "raeva.lock"].map(|name| fs::read(root.join(name)).ok());
        if now != found {
            wrong.push(format!("case {case}: the files are not as found"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_dependency_only_sync_says_how_to_lock_the_build() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let plain = raeva_in(root, home.path(), None, &["sync"]);
    assert_success(&plain, "sync");
    assert_eq!(
        stderr(&plain).matches(HINT).count(),
        1,
        "{}",
        stderr(&plain)
    );
    for args in [
        &["-q", "sync"][..],
        &["--json", "sync"],
        &["sync", "--frozen"],
    ] {
        let output = raeva_in(root, home.path(), None, args);
        assert_success(&output, &args.join(" "));
        assert!(
            !stderr(&output).contains("raeva sync --build"),
            "{}",
            stderr(&output)
        );
        assert!(
            !stdout(&output).contains("raeva sync --build"),
            "{}",
            stdout(&output)
        );
    }
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let locked = raeva_in(root, home.path(), None, &["sync"]);
    assert_success(&locked, "sync with plugins");
    assert!(
        !stderr(&locked).contains("raeva sync --build"),
        "{}",
        stderr(&locked)
    );
}

#[test]
fn mvn_runs_the_wrapper_offline_on_a_copy_of_the_locked_files() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(
            root,
            home.path(),
            None,
            &["sync", "-Pextra", "--build", "test"],
        ),
        "sync --build",
    );
    let store = home.path().join("store/blobs");
    let stored = tree(&store);
    let mvn = raeva_with(
        root,
        home.path(),
        None,
        &["mvn", "-B", "test", "-Pextra"],
        |command| {
            command.env("SCRIBBLE", "1");
        },
    );
    assert_success(&mvn, "raeva mvn test");
    assert!(stdout(&mvn).contains("maven output"), "{}", stdout(&mvn));
    // A store that holds what the lock pins needs no request; only
    // warnings come after the line.
    assert!(
        stderr(&mvn)
            .lines()
            .any(|line| line.starts_with("raeva.lock pins ")
                && line.ends_with(" of them plugin files; 0 repository requests made by raeva")),
        "{}",
        stderr(&mvn)
    );
    assert!(
        stderr(&mvn).contains("maven error output"),
        "{}",
        stderr(&mvn)
    );

    let repo = PathBuf::from(fs::read_to_string(root.join("mvnw.repo")).unwrap().trim());
    assert!(!repo.starts_with(root), "{}", repo.display());
    assert!(
        !repo.parent().unwrap().exists(),
        "the run's repository is left behind"
    );
    let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let settings = home.path().join(".m2").join("settings.xml");
    assert_eq!(Path::new(args[2]), settings, "{args:?}");
    assert_eq!(
        Path::new(args[6].strip_prefix("-Dmaven.repo.local=").unwrap()),
        repo,
        "{args:?}"
    );
    assert_eq!(
        [&args[..2], &args[3..6], &args[7..]].concat(),
        [
            "-o",
            "-s",
            "-B",
            "test",
            "-Pextra",
            "-Dmaven.repo.local.tail=",
            "-Dmaven.repo.local.head=",
        ]
    );
    let export = TempDir::new().unwrap();
    let m2 = export.path().join("m2");
    assert_success(
        &raeva_in(
            root,
            home.path(),
            None,
            &[
                "-Pextra",
                "export-m2",
                "--m2-path",
                &m2.display().to_string(),
            ],
        ),
        "export-m2",
    );
    let mut exported: Vec<String> = tree(&m2)
        .keys()
        .map(|path| {
            let parts: Vec<_> = path.strip_prefix(&m2).unwrap().iter().collect();
            format!("./{}", parts.join("/".as_ref()).display())
        })
        .collect();
    exported.sort();
    let files = fs::read_to_string(root.join("mvnw.files")).unwrap();
    assert_eq!(files.lines().collect::<Vec<_>>(), exported);
    assert!(exported.iter().any(|file| file.ends_with(".jar")));
    assert_eq!(tree(&store), stored, "the store changed");
}

#[test]
fn mvn_exits_with_maven_s_status_in_a_path_with_spaces() {
    let server = repository();
    let url = format!("http://{}/", server.addr());
    let (outer, home) = plugin_project(&url);
    let root = outer.path().join("with space");
    fs::create_dir(&root).unwrap();
    for name in ["pom.xml", ".mvn"] {
        fs::rename(outer.path().join(name), root.join(name)).unwrap();
    }
    let raeva_home = home.path().join("raeva home");
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    let spaced = |command: &mut Command| {
        command.env("RAEVA_HOME", &raeva_home);
    };
    assert_success(
        &raeva_with(
            &root,
            home.path(),
            None,
            &["sync", "--build", "test"],
            spaced,
        ),
        "sync --build",
    );
    let mvn = raeva_with(&root, home.path(), None, &["mvn", "test"], |command| {
        spaced(command);
        command.env("FAKE_STATUS", "3");
    });
    assert_status(&mvn, 3, "raeva mvn with a failing Maven");
    assert!(!stderr(&mvn).contains("error:"), "{}", stderr(&mvn));
    let repo = PathBuf::from(fs::read_to_string(root.join("mvnw.repo")).unwrap().trim());
    assert!(repo.starts_with(&raeva_home), "{}", repo.display());
    assert!(!repo.parent().unwrap().exists());
    let files = fs::read_to_string(root.join("mvnw.files")).unwrap();
    assert!(files.contains(".jar"), "{files}");
}

/// The Maven arguments reach the launcher as they were given, also those
/// `cmd.exe`, through which `mvnw.cmd` runs on Windows, reads specially;
/// only a line break, where `cmd.exe` would end the command, is refused
/// there before raeva checks anything.
#[test]
fn mvn_passes_each_maven_argument_on_unchanged() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let given = [
        "-Dspaced=a b",
        "-Dpercent=100%",
        "-Dvariable=%PATH%",
        "-Dcaret=^x^^",
        "-Damp=a&b|c<d>e",
        "-Dquote=say \"hi\"",
        "-Dodd=\"",
        "-Dtrailing=dir\\",
        "-Dspaced.trailing=a dir\\",
        "-Dparens=(x) !y! ;z, =w",
    ];
    let mvn = raeva_in(
        root,
        home.path(),
        None,
        &[&["mvn"][..], &given, &["test"]].concat(),
    );
    assert_success(&mvn, "raeva mvn with arguments cmd.exe reads specially");
    let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let start = args.iter().position(|arg| *arg == given[0]).unwrap();
    assert_eq!(args[start..start + given.len()], given, "{args:?}");
    assert_eq!(args[start + given.len()], "test", "{args:?}");
    fs::remove_file(root.join("mvnw.args")).unwrap();

    let broken = raeva_in(root, home.path(), None, &["mvn", "-Dnote=a\nb", "test"]);
    if cfg!(windows) {
        assert_status(&broken, 2, "raeva mvn with a line break");
        assert!(
            stderr(&broken).contains("Maven argument 1 holds a line break, which cmd.exe"),
            "{}",
            stderr(&broken)
        );
        assert!(!root.join("mvnw.args").exists(), "Maven ran");
    } else {
        assert_success(&broken, "raeva mvn with a line break");
        let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
        assert!(args.contains("\n-Dnote=a\nb\ntest\n"), "{args}");
    }
}

#[test]
fn mvn_refuses_a_lock_without_plugins_or_out_of_date_before_maven_starts() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(&raeva_in(root, home.path(), None, &["sync"]), "sync");
    let unlocked = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "verify", "-Dtoken=hidden"],
    );
    assert_status(&unlocked, 7, "raeva mvn without plugin tables");
    assert!(
        stderr(&unlocked).contains("raeva sync -Dtoken=VALUE --build verify"),
        "{}",
        stderr(&unlocked)
    );
    assert!(
        !stderr(&unlocked).contains("hidden"),
        "{}",
        stderr(&unlocked)
    );

    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
    fs::write(
        root.join("pom.xml"),
        pom.replace(
            "<version>1</version><executions>",
            "<version>1</version><dependencies><dependency><groupId>t</groupId>\
             <artifactId>added</artifactId><version>1</version></dependency></dependencies>\
             <executions>",
        ),
    )
    .unwrap();
    let stale = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&stale, 7, "raeva mvn on a stale lock");
    assert_eq!(
        suggestions(&stderr(&stale)),
        ["Run 'raeva sync' and commit raeva.lock"],
        "{}",
        stderr(&stale)
    );
    fs::remove_file(root.join("raeva.lock")).unwrap();
    let missing = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&missing, 3, "raeva mvn without raeva.lock");
    assert!(
        stderr(&missing).contains("raeva sync --build test"),
        "{}",
        stderr(&missing)
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// `raeva mvn` tells a project without raeva.lock, with or without
/// raeva.toml, from one whose lock has no plugin tables, and so do the
/// checks CI runs.
#[test]
fn mvn_tells_a_missing_lock_from_one_without_plugins() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let raeva = |args: &[&str]| raeva_in(root, home.path(), None, args);
    let missing = |what: &str| {
        let output = raeva(&["mvn", "help:help"]);
        assert_status(&output, 3, what);
        let text = stderr(&output);
        assert!(
            text.contains("lockfile not found: ")
                && text.contains(
                    "Run 'raeva sync --build help:help' to lock the dependencies and the \
                     plugins of the build, and commit raeva.toml and raeva.lock"
                ),
            "{what}: {text}"
        );
        assert!(
            !text.contains("locks the dependencies but not"),
            "{what}: {text}"
        );
        assert!(
            !text.contains("Run 'raeva sync' to create"),
            "{what}: {text}"
        );
    };
    missing("no raeva.toml or raeva.lock");
    fs::write(root.join("raeva.toml"), "# mine\n").unwrap();
    missing("raeva.toml without raeva.lock");
    fs::write(root.join("raeva.toml"), "[plugins]\nlock = true\n").unwrap();
    missing("raeva.toml with [plugins] lock without raeva.lock");
    assert!(!root.join("mvnw.version").exists(), "the launcher ran");

    let frozen = raeva(&["sync", "--frozen"]);
    assert_status(&frozen, 3, "sync --frozen without raeva.lock");
    assert!(
        stderr(&frozen).contains("lockfile not found: "),
        "{}",
        stderr(&frozen)
    );

    fs::write(root.join("raeva.toml"), "# mine\n").unwrap();
    assert_success(&raeva(&["sync"]), "sync");
    let unlocked = raeva(&["mvn", "help:help"]);
    assert_status(&unlocked, 7, "a lock without plugin tables");
    assert!(
        stderr(&unlocked).contains(
            "raeva.lock locks the dependencies but not the build's plugins ([plugins] lock is \
             not set in raeva.toml)"
        ),
        "{}",
        stderr(&unlocked)
    );
}

/// With the repository gone, the locked build still runs from the store,
/// and a POM change still stops before Maven starts, as the lock does not
/// pin what the changed POM reads.
#[test]
fn mvn_without_the_network_runs_the_lock_and_refuses_a_changed_pom() {
    let (server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let _closed = server.close();
    assert_success(
        &raeva_in(root, home.path(), None, &["mvn", "test"]),
        "raeva mvn without the repository",
    );
    fs::remove_file(root.join("mvnw.args")).unwrap();
    let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
    fs::write(
        root.join("pom.xml"),
        pom.replace(
            "<version>1</version><executions>",
            "<version>1</version><dependencies><dependency><groupId>t</groupId>\
             <artifactId>added</artifactId><version>1</version></dependency></dependencies>\
             <executions>",
        ),
    )
    .unwrap();
    let stale = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(
        &stale,
        7,
        "raeva mvn on a stale lock without the repository",
    );
    let text = stderr(&stale);
    assert!(
        text.contains(
            "t:added:1, which raeva.lock does not pin, so the POMs or the -D and -P options \
             changed since raeva.lock was written (raeva could not fetch that POM to say more)"
        ),
        "{text}"
    );
    assert_eq!(
        suggestions(&text),
        ["Run 'raeva sync' where raeva can download, and commit raeva.lock"],
        "{text}"
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// The hint for a lock that is stale under the arguments' -P and -D names
/// them, and the sync it names brings the lock up to date for them.
#[test]
fn mvn_names_the_profiles_and_properties_it_was_given_in_its_hint() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    replace_in(
        &root.join("pom.xml"),
        "<packaging>pom</packaging>",
        "<packaging>pom</packaging><profiles><profile><id>extra</id><dependencies>\
         <dependency><groupId>t</groupId><artifactId>added</artifactId><version>1</version>\
         </dependency></dependencies></profile></profiles>",
    );
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let stale = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "-Pextra", "-Dsecret=v", "test"],
    );
    assert_status(&stale, 7, "raeva mvn -Pextra");
    let said = stderr(&stale);
    assert_eq!(
        suggestions(&said),
        ["Run 'raeva sync -Pextra -Dsecret=VALUE' and commit raeva.lock"],
        "{said}"
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "-Pextra", "-Dsecret=v"]),
        "the sync the hint names",
    );
    assert_success(
        &raeva_in(
            root,
            home.path(),
            None,
            &["mvn", "-Pextra", "-Dsecret=v", "test"],
        ),
        "raeva mvn -Pextra after it",
    );
    // The check the closing line names is for the same options.
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build test without the profile",
    );
    let build = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "-Pextra", "--build", "test"],
    );
    assert_success(&build, "sync -Pextra --build test");
    assert!(
        stderr(&build).contains(
            "Commit raeva.toml and raeva.lock. CI checks them with 'raeva mvn -Pextra test'."
        ),
        "{}",
        stderr(&build)
    );
}

/// `raeva mvn` with a store that lacks the files raeva.lock pins, while
/// the repository answers 503 or refuses the connection, says the store
/// lacks something and names `raeva sync --frozen`, before Maven starts.
#[test]
fn mvn_without_the_network_names_raeva_sync_for_a_file_the_store_lacks() {
    let busy = Arc::new(AtomicBool::new(false));
    let server = StubServer::start({
        let busy = Arc::clone(&busy);
        move |request| match busy.load(Ordering::SeqCst) {
            true => Response::new(503, ""),
            false => serve(request, None, |_| (JAR, true), |_| false),
        }
    });
    let (project, home) = plugin_project(&format!("http://{}/", server.addr()));
    let root = project.path();
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    busy.store(true, Ordering::SeqCst);
    let mut server = Some(server);
    let mut _closed = None;
    for down in ["503", "refused"] {
        if down == "refused" {
            _closed = server.take().map(StubServer::close);
        }
        let cold = TempDir::new().unwrap();
        fs::create_dir_all(cold.path().join(".m2")).unwrap();
        fs::copy(
            home.path().join(".m2/settings.xml"),
            cold.path().join(".m2/settings.xml"),
        )
        .unwrap();
        let output = raeva_with(root, cold.path(), None, &["mvn", "test"], |command| {
            command.env("RAEVA_RETRIES", "0");
        });
        assert_status(&output, 4, down);
        let text = stderr(&output);
        let first = (text.lines())
            .skip_while(|line| line.trim() != "Suggestions:")
            .nth(1);
        assert!(
            first.is_some_and(|hint| {
                hint.contains("raeva could not finish the check from what it holds")
                    && hint.contains("run 'raeva sync --frozen' where raeva can reach")
            }),
            "{down}: {text}"
        );
        assert!(!root.join("mvnw.args").exists(), "{down}: Maven ran");
    }
}

/// The wrapper runs Maven 3.10.0 and `mvn` on PATH 3.9.12, and raeva.toml
/// names no Maven, which would resolve as 3.9: the first `sync --build`
/// locks the build for the wrapper's Maven, and `raeva mvn` refuses the
/// other line before Maven starts.
#[test]
fn sync_build_locks_the_launcher_s_line_and_mvn_refuses_another_line() {
    let server = repository();
    let url = format!("http://{}/", server.addr());
    let (project, home) = plugin_project(&url);
    let root = project.path();
    let bin = TempDir::new().unwrap();
    fake_launcher(&bin.path().join("mvn"), "3.9.12", "path-mvn");
    fake_launcher(&root.join("mvnw"), "3.10.0", "mvnw");
    let sync = raeva_in(
        root,
        home.path(),
        Some(bin.path()),
        &["sync", "--build", "test"],
    );
    assert_success(&sync, "sync --build with the wrapper");
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert!(toml.contains("maven = \"3.10.0\""), "{toml}");
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    assert!(
        lock.contains("[maven_release]\nversion = \"3.10.0\"\n"),
        "{lock}"
    );
    assert_success(
        &raeva_in(root, home.path(), Some(bin.path()), &["mvn", "test"]),
        "raeva mvn with the wrapper",
    );
    assert!(root.join("mvnw.args").exists());

    fs::remove_file(mvnw(root)).unwrap();
    let other = raeva_in(root, home.path(), Some(bin.path()), &["mvn", "test"]);
    assert_status(&other, 7, "raeva mvn with mvn on PATH");
    let text = stderr(&other);
    for part in [
        format!(
            "{} (mvn on PATH, as the project has no Maven Wrapper) runs Maven 3.9.12 from ",
            shown("mvn")
        ),
        "but raeva.lock's plugin tables were resolved for Maven 3.10.0 (its [maven_release]), \
         as [lock] maven in "
            .to_string(),
        format!(
            "Run 'raeva sync --build test' to lock the build for the Maven {} runs",
            shown("mvn")
        ),
        "or run the build with Maven 3.10.0".to_string(),
    ] {
        assert!(text.contains(&part), "{part}: {text}");
    }
    assert!(
        !bin.path().join("path-mvn.args").exists(),
        "mvn on PATH ran"
    );
    assert_eq!(fs::read_to_string(root.join("raeva.lock")).unwrap(), lock);
}

/// The lock records the Maven the launcher's home holds, its version and
/// the SHA-256 of its jars; `raeva mvn` runs that Maven and refuses, before
/// Maven starts, another patch release of the same line and the same
/// release with other jars.
#[test]
fn mvn_refuses_another_patch_release_or_other_jars_before_maven_starts() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let jar = |name: &str| sha256_hex(&fs::read(root.join("maven 3.9.12/lib").join(name)).unwrap());
    let record = format!(
        "[maven_release]\nversion = \"3.9.12\"\nmaven_core_sha256 = \"{}\"\n\
         maven_model_builder_sha256 = \"{}\"\n",
        jar("maven-core-3.9.12.jar"),
        jar("maven-model-builder-3.9.12.jar")
    );
    assert!(lock.contains(&record), "{lock}");
    assert_success(
        &raeva_in(root, home.path(), None, &["mvn", "test"]),
        "raeva mvn with the recorded Maven",
    );
    fs::remove_file(root.join("mvnw.args")).unwrap();

    fake_launcher(&root.join("mvnw"), "3.9.16", "mvnw");
    let patch = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&patch, 7, "raeva mvn with Maven 3.9.16");
    let text = stderr(&patch);
    for part in [
        format!(
            "{} (the Maven Wrapper in the project) runs Maven 3.9.16 from ",
            shown("./mvnw")
        ),
        "but raeva.lock's plugin tables were resolved for Maven 3.9.12 (its [maven_release]), \
         as [lock] maven in "
            .to_string(),
        "raeva sync --build test".to_string(),
    ] {
        assert!(text.contains(&part), "{part}: {text}");
    }
    assert!(!root.join("mvnw.args").exists(), "Maven 3.9.16 ran");

    let other = root.join("maven 3.9.12");
    fs::remove_dir_all(&other).unwrap();
    write_maven_home(&other, "3.9.12", "3.9.12", b"patched");
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    let patched = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&patched, 7, "raeva mvn with other jars of Maven 3.9.12");
    let text = stderr(&patched);
    assert!(
        text.contains(
            "runs Maven 3.9.12 from {}, whose jars are not those raeva.lock's plugin tables \
             were resolved for"
                // Maven names its home from where raeva runs the launcher:
                // the project directory resolved through links.
                .replace(
                    "{}",
                    &dunce::canonicalize(&other).unwrap().display().to_string()
                )
                .as_str()
        ),
        "{text}"
    );
    assert!(!root.join("mvnw.args").exists(), "the other jars ran");
    assert_eq!(fs::read_to_string(root.join("raeva.lock")).unwrap(), lock);

    // sync --build locks the build for the jars that run, not the ones
    // the store still holds for 3.9.12.
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build with the other jars",
    );
    let relocked = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let patched_core = sha256_hex(&fs::read(other.join("lib/maven-core-3.9.12.jar")).unwrap());
    assert!(
        relocked.contains(&format!("maven_core_sha256 = \"{patched_core}\"")),
        "{relocked}"
    );
    assert_success(
        &raeva_in(root, home.path(), None, &["mvn", "test"]),
        "raeva mvn with the jars sync --build locked",
    );
    assert!(root.join("mvnw.args").exists());

    // A launcher whose --version names another release than its jars.
    fs::remove_file(root.join("mvnw.args")).unwrap();
    let liar = root.join("maven 3.9.16");
    fs::remove_dir_all(&liar).unwrap();
    write_maven_home(&liar, "3.9.12", "3.9.12", b"patched");
    fake_launcher(&root.join("mvnw"), "3.9.16", "mvnw");
    let disagrees = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&disagrees, 3, "raeva mvn with a launcher that disagrees");
    let text = stderr(&disagrees);
    assert!(
        text.contains(&format!(
            "'--version' reports Maven 3.9.16, but its home {} holds the jars of Maven 3.9.12",
            dunce::canonicalize(&liar).unwrap().display()
        )),
        "{text}"
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// A lock made with a Maven 3.9.16 whose jars are not those of the
/// release, as one built from source is, is refused by a frozen check in a
/// home whose store lacks those jars: the refusal says that this run reads
/// the data raeva carries, and what helps. `raeva mvn` with that Maven
/// passes and stores its jars, after which the frozen check passes too;
/// elsewhere `raeva sync` locks the plugins again for the released jars.
#[test]
fn a_frozen_check_without_the_jars_of_the_maven_the_lock_was_made_with_says_what_helps() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    write_maven_home(
        &root.join("maven 3.9.16"),
        "3.9.16",
        "3.9.16",
        b"built from source",
    );
    fake_launcher(&root.join("mvnw"), "3.9.16", "mvnw");
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let other_home = || {
        let other = TempDir::new().unwrap();
        fs::create_dir_all(other.path().join(".m2")).unwrap();
        let settings = home.path().join(".m2/settings.xml");
        fs::copy(settings, other.path().join(".m2/settings.xml")).unwrap();
        other
    };

    let elsewhere = other_home();
    let frozen = raeva_in(root, elsewhere.path(), None, &["sync", "--frozen"]);
    assert_status(&frozen, 7, "sync --frozen without the jars");
    let text = stderr(&frozen);
    for part in [
        "raeva.lock's plugin tables were made with a Maven 3.9.16 whose own jars differ from \
         the ones this run reads: this run has the data raeva carries of the released 3.9.16 \
         jars, as this raeva home's store lacks the jars raeva.lock records",
        "Run the check through 'raeva mvn' with the Maven raeva.lock was made with, which also \
         puts its jars in this home's store, or make raeva.lock again for the released jars \
         with 'raeva sync' and commit it",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_success(
        &raeva_in(root, elsewhere.path(), None, &["mvn", "test"]),
        "raeva mvn with the Maven the lock was made with",
    );
    assert_success(
        &raeva_in(root, elsewhere.path(), None, &["sync", "--frozen"]),
        "sync --frozen once raeva mvn stored the jars",
    );
    assert_eq!(fs::read_to_string(root.join("raeva.lock")).unwrap(), lock);

    let another = other_home();
    assert_success(
        &raeva_in(root, another.path(), None, &["sync"]),
        "sync for the released jars",
    );
    assert_ne!(fs::read_to_string(root.join("raeva.lock")).unwrap(), lock);
    assert_success(
        &raeva_in(root, another.path(), None, &["sync", "--frozen"]),
        "sync --frozen after the lock was made again",
    );
}

/// A `[lock] maven` that names another release than raeva.lock records
/// makes the lock out of date, as for sync --frozen, though the launcher
/// runs the recorded one; and a missing lock is reported before any
/// launcher runs.
#[test]
fn mvn_refuses_a_lock_raeva_toml_no_longer_selects() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    fs::write(
        root.join("raeva.toml"),
        toml.replace("maven = \"3.9.12\"", "maven = \"3.9.16\""),
    )
    .unwrap();
    let stale = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&stale, 7, "raeva mvn with another [lock] maven");
    let text = stderr(&stale);
    assert!(text.contains("resolved for Maven 3.9.12"), "{text}");
    assert!(text.contains("raeva sync --build test"), "{text}");
    assert!(!root.join("mvnw.args").exists(), "Maven ran");

    fs::remove_file(root.join("raeva.lock")).unwrap();
    let probes = fs::read_to_string(root.join("mvnw.version")).unwrap();
    let missing = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&missing, 3, "raeva mvn without raeva.lock");
    assert!(
        stderr(&missing).contains("raeva sync --build test"),
        "{}",
        stderr(&missing)
    );
    assert_eq!(
        fs::read_to_string(root.join("mvnw.version")).unwrap(),
        probes,
        "the launcher ran for a missing lock"
    );
}

/// When the launcher runs another Maven, sync --build says what `[lock]
/// maven` was before it changed: the release raeva.toml named, or what
/// selected the release raeva used where raeva.toml named none.
#[test]
fn sync_build_says_what_lock_maven_was() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    fake_launcher(&root.join("mvnw"), "3.9.16", "mvnw");
    let bumped = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&bumped, "sync --build after the launcher's bump");
    assert!(
        stderr(&bumped).contains(
            "runs Maven 3.9.16, so [lock] maven in raeva.toml becomes \"3.9.16\" (it was \
             \"3.9.12\")\n"
        ),
        "{}",
        stderr(&bumped)
    );

    // A line is what raeva.toml said, whichever release raeva used for it.
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    fs::write(
        root.join("raeva.toml"),
        toml.replace("maven = \"3.9.16\"", "maven = \"3.9\""),
    )
    .unwrap();
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    let line = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&line, "sync --build from a line");
    assert!(
        stderr(&line).contains("becomes \"3.9.12\" (it was \"3.9\")\n"),
        "{}",
        stderr(&line)
    );
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert!(toml.contains("maven = \"3.9.12\""), "{toml}");

    fake_launcher(&root.join("mvnw"), "3.9.16", "mvnw");
    fs::remove_file(root.join("raeva.toml")).unwrap();
    fs::create_dir_all(root.join(".mvn/wrapper")).unwrap();
    fs::write(
        root.join(".mvn/wrapper/maven-wrapper.properties"),
        "distributionUrl=https://repo.example/org/apache/maven/apache-maven/3.9.12/\
         apache-maven-3.9.12-bin.zip\n",
    )
    .unwrap();
    let wrapped = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&wrapped, "sync --build with a wrapper of another release");
    assert!(
        stderr(&wrapped).contains("becomes \"3.9.16\" (it was not set, so raeva used 3.9.12, as ")
            && stderr(&wrapped).contains("maven-wrapper.properties (Maven \"3.9.12\") selects)"),
        "{}",
        stderr(&wrapped)
    );
}

/// A `[plugins]` table that names a trace but not `lock = true`, which no
/// other command loads, is what sync --build completes; a sync --build that
/// fails leaves it as it was.
#[test]
fn sync_build_completes_a_plugins_table_without_lock() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let written = "# trace the tests\n[plugins]\nrecord = [\"test\"]\n";
    fs::write(root.join("raeva.toml"), written).unwrap();
    assert_status(
        &raeva_in(root, home.path(), None, &["sync"]),
        3,
        "plain sync without lock",
    );

    // A `lock` that is not a boolean stays the loader's to refuse.
    let wrong = "[plugins]\nlock = \"no\"\nrecord = [\"test\"]\n";
    fs::write(root.join("raeva.toml"), wrong).unwrap();
    let refused = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&refused, 3, "sync --build with a string lock");
    assert_eq!(fs::read_to_string(root.join("raeva.toml")).unwrap(), wrong);
    fs::write(root.join("raeva.toml"), written).unwrap();

    let launcher = mvnw(root);
    let working = fs::read(&launcher).unwrap();
    FakeMaven::reply("", "", 1).write(&root.join("mvnw"));
    let failed = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&failed, 3, "sync --build with a failing wrapper");
    assert_eq!(
        fs::read_to_string(root.join("raeva.toml")).unwrap(),
        written
    );

    fs::write(&launcher, working).unwrap();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert_eq!(
        toml,
        "# trace the tests\n[plugins]\nrecord = [\"test\"]\nlock = true\n\n[lock]\nmaven = \"3.9.12\"\n"
    );
}

/// The check raeva mvn runs takes a file from the next repository when the
/// first is unreachable, as without the network; a check that passes says
/// so once, and that it is made again on each run, as such a check is not
/// recorded, rather than give the advice for a lock it wrote.
#[test]
fn mvn_warns_of_a_fallback_its_check_passed_with() {
    let server = repository();
    let refusing = rv_test_support::net::RefusingPort::bind();
    let url = format!("http://{}/", server.addr());
    let (project, home) = plugin_project(&url);
    let root = project.path();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>stub</id><url>{url}</url>\
             <mirrorOf>central</mirrorOf></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
    let corp = format!("<id>corp</id><url>http://{}/</url>", refusing.addr());
    fs::write(
        root.join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
             <artifactId>app</artifactId><version>1</version><packaging>pom</packaging>\
             <repositories><repository>{corp}</repository></repositories>\
             <pluginRepositories><pluginRepository>{corp}</pluginRepository>\
             </pluginRepositories><build><plugins><plugin><groupId>t</groupId>\
             <artifactId>demo-maven-plugin</artifactId><version>1</version><executions>\
             <execution><phase>validate</phase><goals><goal>run</goal></goals></execution>\
             </executions></plugin></plugins></build></project>"
        ),
    )
    .unwrap();
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&sync, "sync --build");
    let fallback = "Repository `corp` failed";
    assert!(stderr(&sync).contains(fallback), "{}", stderr(&sync));

    let mvn = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_success(&mvn, "raeva mvn");
    assert!(root.join("mvnw.args").exists(), "Maven did not run");
    let warned: Vec<_> = (stderr(&mvn).lines())
        .filter(|line| line.contains(fallback))
        .map(str::to_string)
        .collect();
    assert_eq!(warned.len(), 1, "{}", stderr(&mvn));
    assert!(
        warned[0].contains("made again on each run") && !warned[0].contains("committing"),
        "{}",
        stderr(&mvn)
    );
}

/// Replace `from` with `to` in the file at `path`, which holds it.
fn replace_in(path: &Path, from: &str, to: &str) {
    let text = fs::read_to_string(path).unwrap();
    assert!(text.contains(from), "{from} in {text}");
    fs::write(path, text.replacen(from, to, 1)).unwrap();
}

/// A refusal of raeva.lock, the edit to a project the sync `synced` locked
/// that gives it, and the one sync `raeva mvn` advises for it, `None`
/// where the refusal says what to do itself.
struct Refusal {
    kind: &'static str,
    synced: &'static [&'static str],
    edit: fn(&Path),
    hint: Option<&'static str>,
}

/// The suggestions of the error `said` reports.
fn suggestions(said: &str) -> Vec<&str> {
    (said.lines())
        .skip_while(|line| line.trim() != "Suggestions:")
        .skip(1)
        .map_while(|line| line.trim().strip_prefix("- "))
        .collect()
}

const PLAIN_SYNC: Option<&str> = Some("Run 'raeva sync' and commit raeva.lock");
const BUILD_SYNC: Option<&str> =
    Some("Run 'raeva sync --build test' and commit raeva.toml and raeva.lock");

/// `raeva mvn` gives one hint for a stale lock: a plain sync where the lock
/// locks the plugins for the Maven that runs, `raeva sync --build` where it
/// does not, and none of its own where the refusal says what to do itself.
#[test]
fn mvn_advises_one_sync_for_a_stale_lock() {
    let refusals = [
        Refusal {
            kind: "no plugin tables",
            synced: &["sync"],
            edit: |root| fs::write(root.join("raeva.toml"), "[plugins]\nlock = true\n").unwrap(),
            hint: BUILD_SYNC,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "a plugin's dependencies changed",
            edit: |root| {
                replace_in(
                    &root.join("pom.xml"),
                    "<version>1</version><executions>",
                    "<version>1</version><dependencies><dependency><groupId>t</groupId>\
                     <artifactId>added</artifactId><version>1</version></dependency>\
                     </dependencies><executions>",
                )
            },
            hint: PLAIN_SYNC,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "another [lock] maven",
            edit: |root| replace_in(&root.join("raeva.toml"), "\"3.9.12\"", "\"3.9.16\""),
            hint: BUILD_SYNC,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "other core extensions",
            edit: |root| fs::write(root.join(".mvn/extensions.xml"), "<extensions/>").unwrap(),
            hint: PLAIN_SYNC,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "other [plugins] goals",
            edit: |root| {
                replace_in(
                    &root.join("raeva.toml"),
                    "lock = true\n",
                    "lock = true\ngoals = [\"verify\"]\n",
                )
            },
            hint: PLAIN_SYNC,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "a dependency added",
            edit: |root| {
                replace_in(
                    &root.join("pom.xml"),
                    "<packaging>pom</packaging>",
                    "<packaging>pom</packaging><dependencies><dependency><groupId>t</groupId>\
                     <artifactId>added</artifactId><version>1</version></dependency>\
                     </dependencies>",
                )
            },
            hint: PLAIN_SYNC,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "a comment appended to raeva.lock",
            edit: |root| {
                let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
                fs::write(root.join("raeva.lock"), format!("{lock}# reviewed\n")).unwrap();
            },
            hint: None,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "a pom_sha256 that differs",
            edit: |root| {
                let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
                let at = lock.find("pom_sha256 = \"").expect(&lock) + "pom_sha256 = \"".len();
                let digit = if &lock[at..=at] == "0" { "1" } else { "0" };
                let edited = format!("{}{digit}{}", &lock[..at], &lock[at + 1..]);
                fs::write(root.join("raeva.lock"), edited).unwrap();
            },
            hint: None,
        },
        Refusal {
            synced: &["sync", "--build", "test"],
            kind: "plugin repository ids that differ",
            edit: |root| {
                let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
                let tables = lock.find("\n[platforms.plugins]\n").expect(&lock);
                let id =
                    tables + lock[tables..].find("\\tcentral").expect(&lock) + "\\tcentral".len();
                let edited = format!("{}-edited{}", &lock[..id], &lock[id..]);
                fs::write(root.join("raeva.lock"), edited).unwrap();
            },
            hint: None,
        },
    ];
    for refusal in refusals {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        let synced = raeva_in(root, home.path(), None, refusal.synced);
        assert_success(&synced, &refusal.synced.join(" "));
        (refusal.edit)(root);
        let mvn = raeva_in(root, home.path(), None, &["mvn", "test"]);
        let said = stderr(&mvn);
        assert_eq!(mvn.status.code(), Some(7), "{}: {said}", refusal.kind);
        match refusal.hint {
            Some(hint) => assert_eq!(suggestions(&said), [hint], "{}: {said}", refusal.kind),
            None => assert!(
                !said.contains("raeva sync --build test")
                    && !said.contains("Run 'raeva sync' and commit"),
                "{}: {said}",
                refusal.kind
            ),
        }
        assert!(!root.join("mvnw.args").exists(), "Maven ran");
    }
}

/// `.mvn/extensions.xml` is not in raeva.lock's configuration hash, and
/// raeva mvn's check still refuses a lock that loads other extensions,
/// before Maven starts.
#[test]
fn mvn_refuses_a_lock_of_other_core_extensions() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    for extensions in [
        "<extensions><extension><groupId>t</groupId><artifactId>ext</artifactId>\
         <version>3</version></extension></extensions>",
        "<extensions/>",
    ] {
        fs::write(root.join(".mvn/extensions.xml"), extensions).unwrap();
        let mvn = raeva_in(root, home.path(), None, &["mvn", "test"]);
        assert_status(&mvn, 7, extensions);
        // The lock's plugin tables are for this Maven, so a plain sync updates them.
        assert_eq!(
            suggestions(&stderr(&mvn)),
            ["Run 'raeva sync' and commit raeva.lock"],
            "{}",
            stderr(&mvn)
        );
        assert!(!root.join("mvnw.args").exists(), "Maven ran");
    }
}

/// A `[lock] maven` that names only the line admits the release raeva.lock
/// records, and the refusal of another says so.
#[test]
fn mvn_names_the_line_raeva_toml_selects() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    fs::write(
        root.join("raeva.toml"),
        toml.replace("maven = \"3.9.12\"", "maven = \"3.9\""),
    )
    .unwrap();
    fake_launcher(&root.join("mvnw"), "3.9.16", "mvnw");
    let other = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_status(&other, 7, "raeva mvn with another release of the line");
    let text = stderr(&other);
    assert!(
        text.contains("resolved for Maven 3.9.12 (its [maven_release]), a release of the Maven 3.9 line [lock] maven in"),
        "{text}"
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// A wrapper whose distribution raeva does not recognize does not stop
/// sync --build, which asks the wrapper which Maven it runs.
#[test]
fn sync_build_asks_a_wrapper_raeva_cannot_read() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    fs::create_dir_all(root.join(".mvn/wrapper")).unwrap();
    fs::write(
        root.join(".mvn/wrapper/maven-wrapper.properties"),
        "distributionUrl=https://repo.example/company-maven.zip\n",
    )
    .unwrap();
    assert_status(
        &raeva_in(root, home.path(), None, &["sync"]),
        3,
        "plain sync with the wrapper",
    );
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build with the wrapper",
    );
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert!(toml.contains("maven = \"3.9.12\""), "{toml}");
}

/// A Maven raeva does not lock builds for is refused before raeva.toml is
/// written, with what changes that.
#[test]
fn sync_build_refuses_a_maven_older_than_3_9() {
    let server = repository();
    let url = format!("http://{}/", server.addr());
    let (project, home) = plugin_project(&url);
    let root = project.path();
    fake_launcher(&root.join("mvnw"), "3.8.8", "mvnw");
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&sync, 3, "sync --build with Maven 3.8.8");
    let text = stderr(&sync);
    assert!(text.contains("runs Maven 3.8.8 from "), "{text}");
    assert!(
        text.contains("it locks the builds of Maven 3.9.x and 3.10.x releases"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "have {} run one of them (for the Maven Wrapper, the version distributionUrl names",
            shown("./mvnw")
        )),
        "{text}"
    );
    assert!(!root.join("raeva.toml").exists());
    assert!(!root.join("raeva.lock").exists());

    // Nor does it lock the build of Maven 3.9.0.
    fake_launcher(&root.join("mvnw"), "3.9.0", "mvnw");
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&sync, 3, "sync --build with Maven 3.9.0");
    let text = stderr(&sync);
    assert!(
        text.contains("Maven 3.9.1 is the first release whose build raeva locks"),
        "{text}"
    );
    assert!(!root.join("raeva.toml").exists());
}

/// Two locks that differ only in the Maven release their plugin tables
/// follow: `lock diff` shows it, and no `--check` rule fires, as the
/// release's jars are no pinned file.
#[test]
fn lock_diff_shows_a_changed_maven_release_and_no_check_rule_fires() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let dir = TempDir::new().unwrap();
    let (old, new) = (dir.path().join("old.lock"), dir.path().join("new.lock"));
    fs::write(&old, &lock).unwrap();
    let diff = |text: String| {
        fs::write(&new, text).unwrap();
        let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
        let shown = raeva_in(root, home.path(), None, &["lock", "diff", old, new]);
        assert_success(&shown, "lock diff");
        let checked = raeva_in(
            root,
            home.path(),
            None,
            &["--json", "lock", "diff", "--check", old, new],
        );
        assert_success(&checked, "lock diff --check");
        let json: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
        assert_eq!(json["data"]["changed"], true, "{json}");
        assert_eq!(json["data"]["check"]["violations"], serde_json::json!([]));
        (stdout(&shown), json["data"]["maven_release"].clone())
    };

    let (text, change) = diff(lock.replace(
        "[maven_release]\nversion = \"3.9.12\"",
        "[maven_release]\nversion = \"3.9.16\"",
    ));
    assert!(
        text.contains("  Maven release: 3.9.12 -> 3.9.16\n"),
        "{text}"
    );
    assert!(!text.contains("no dependency changes"), "{text}");
    assert_eq!(change["old"]["version"], "3.9.12", "{change}");
    assert_eq!(change["new"]["version"], "3.9.16", "{change}");

    let core = lock
        .split("maven_core_sha256 = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (text, change) = diff(lock.replace(&core, &"0".repeat(64)));
    assert!(
        text.contains(&format!(
            "  Maven release 3.9.12: other jars, maven-core sha256 {} -> 000000000000",
            &core[..12]
        )),
        "{text}"
    );
    assert_eq!(change["new"]["maven_core_sha256"], "0".repeat(64));
}

/// A wrapper whose `--version` fails, as offline before it has downloaded
/// its Maven, stops `raeva mvn` before Maven starts, with the last lines it
/// printed, without a URL's credentials or the Wrapper's password; one
/// that printed nothing gets the advice to run it by hand. So does `mvn`
/// on PATH.
#[test]
fn mvn_shows_what_a_failed_version_of_the_launcher_printed() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let wrapper = shown("./mvnw");
    let exited = format!(
        "'--version' exited with exit {}: 1",
        if cfg!(windows) { "code" } else { "status" }
    );
    let network = "the Maven Wrapper downloads its Maven on its first run, which needs the network";
    let failing = |out: &str, err: &str| {
        FakeMaven::reply(out, err, 1).write(&root.join("mvnw"));
        let failed = raeva_with(root, home.path(), None, &["mvn", "test"], |command| {
            command.env("MVNW_PASSWORD", "wrapper-pass");
        });
        assert_status(&failed, 3, "raeva mvn with a failing wrapper");
        stderr(&failed)
    };

    let text = failing(
        "Downloading https://user:hidden@repo.example/maven.zip\n",
        "fetch failed: HTTP 429 for user wrapper-pass\n",
    );
    assert!(
        text.contains(&format!(
            "cannot tell which Maven {wrapper} (the Maven Wrapper in the project) runs: \
             {exited}; {network}. {wrapper} printed:\n  | Downloading \
             https://repo.example/maven.zip\n  | fetch failed: HTTP 429 for user ***\n"
        )),
        "{text}"
    );
    assert!(
        !text.contains("hidden") && !text.contains("wrapper-pass"),
        "{text}"
    );
    assert!(!text.contains("--version' in the project"), "{text}");

    let long: String = (1..=100)
        .map(|n| format!("{n:03} {}\n", "x".repeat(500)))
        .collect();
    let text = failing("", &long);
    assert!(
        text.contains(&format!(
            "The last 8 of the 100 lines {wrapper} printed:\n  | 093 "
        )),
        "{text}"
    );
    assert!(
        text.contains("  | 100 x") && !text.contains("092 x"),
        "{text}"
    );

    let text = failing("", "");
    assert!(
        text.contains(&format!(
            "cannot tell which Maven {wrapper} (the Maven Wrapper in the project) runs: \
             {exited}; run '{wrapper} --version' in the project to see why; {network}"
        )),
        "{text}"
    );
    let relock = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&relock, 3, "sync --build with a failing wrapper");
    assert!(
        stderr(&relock).contains(&format!("cannot tell which Maven {wrapper}")),
        "{}",
        stderr(&relock)
    );

    // `mvn` on PATH.
    fs::remove_file(mvnw(root)).unwrap();
    let bin = TempDir::new().unwrap();
    FakeMaven::reply("", "Error: JAVA_HOME is not defined correctly.\n", 1)
        .write(&bin.path().join("mvn"));
    let path = raeva_in(root, home.path(), Some(bin.path()), &["mvn", "test"]);
    assert_status(&path, 3, "raeva mvn with a failing mvn");
    let mvn = shown("mvn");
    assert!(
        stderr(&path).contains(&format!(
            "cannot tell which Maven {mvn} (mvn on PATH, as the project has no Maven Wrapper) \
             runs: {exited}. {mvn} printed:\n  | Error: JAVA_HOME is not defined correctly."
        )),
        "{}",
        stderr(&path)
    );
}

/// Under -q, as from `.mvn/maven.config`, `--version` prints the version
/// alone, and raeva says so rather than that no version was printed.
#[test]
fn sync_build_names_a_quiet_version_output() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    FakeMaven::reply("3.9.12\n", "", 0).write(&root.join("mvnw"));
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&sync, 3, "sync --build with a quiet launcher");
    assert!(
        stderr(&sync).contains("printed only a version, as Maven does under -q or --quiet"),
        "{}",
        stderr(&sync)
    );
    fs::create_dir_all(root.join(".mvn")).unwrap();
    fs::write(root.join(".mvn/maven.config"), "-q\n").unwrap();
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_status(&sync, 3, "sync --build with -q in .mvn/maven.config");
    assert!(
        stderr(&sync).contains("as Maven does under the -q or --quiet of .mvn/maven.config"),
        "{}",
        stderr(&sync)
    );
}

/// Under `--json` Maven's output goes to stderr, and stdout holds the
/// envelope with Maven's exit status.
#[test]
fn mvn_json_keeps_stdout_for_the_envelope() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let mvn = raeva_with(
        root,
        home.path(),
        None,
        &["--json", "mvn", "test"],
        |command| {
            command.env("FAKE_STATUS", "1");
        },
    );
    assert_status(&mvn, 1, "raeva --json mvn");
    let envelope: serde_json::Value = serde_json::from_slice(&mvn.stdout).unwrap();
    assert_eq!(envelope["data"]["maven_exit_code"], 1, "{envelope}");
    assert!(stderr(&mvn).contains("maven output"), "{}", stderr(&mvn));
    let own = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "test", "-Dmaven.repo.local=/x"],
    );
    assert_status(&own, 2, "raeva mvn with a local repository");
    assert!(!stderr(&own).contains("/x"), "{}", stderr(&own));
}

/// SIGTERM reaches Maven through raeva, which waits for it and then removes
/// the run's repository.
#[cfg(unix)]
#[test]
fn mvn_passes_sigterm_on_and_removes_the_repository() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let mut child = raeva_command(root, home.path())
        .args(["mvn", "test"])
        .env("HANG", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let files = root.join("mvnw.files");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !files.exists() {
        assert!(std::time::Instant::now() < deadline, "Maven did not start");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("raeva did not exit after SIGTERM");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(143));
    assert!(root.join("mvnw.term").exists(), "Maven got no SIGTERM");
    let repo = PathBuf::from(fs::read_to_string(root.join("mvnw.repo")).unwrap().trim());
    assert!(
        !repo.parent().unwrap().exists(),
        "the run's repository is left behind"
    );
}

/// A run's directory that a killed raeva left, which no process owns any
/// more, goes with the next run, unread; one a live process owns stays.
#[test]
fn mvn_removes_the_directory_a_run_that_is_gone_left() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let cache = home.path().join("cache");
    let left = cache.join("mvn-left00");
    fs::create_dir_all(left.join("repository/t")).unwrap();
    fs::write(left.join("repository/t/a.jar"), "left").unwrap();
    fs::write(cache.join("mvn-left00.lock"), "").unwrap();
    // Reading it would wait for a writer.
    #[cfg(unix)]
    assert!(
        Command::new("mkfifo")
            .arg(left.join("repository/fifo"))
            .status()
            .unwrap()
            .success()
    );
    let held = cache.join("mvn-held00");
    fs::create_dir_all(&held).unwrap();
    let owner = fs::File::create(cache.join("mvn-held00.lock")).unwrap();
    owner.try_lock().unwrap();

    assert_success(
        &raeva_in(root, home.path(), None, &["mvn", "test"]),
        "raeva mvn",
    );
    assert!(fs::symlink_metadata(&left).is_err(), "the leftover stays");
    assert!(!cache.join("mvn-left00.lock").exists());
    assert!(held.is_dir(), "a held directory is gone");
    drop(owner);
}

/// The directory of a recorded build that a stopped sync left, which no
/// process owns any more, goes with the next sync, frozen or not; one a
/// live process owns stays.
#[test]
fn sync_removes_the_directory_a_stopped_record_left() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let cache = home.path().join("cache");
    let held = cache.join("plugin-trace-held00");
    fs::create_dir_all(&held).unwrap();
    let owner = fs::File::create(cache.join("plugin-trace-held00.lock")).unwrap();
    owner.try_lock().unwrap();
    for args in [&["sync", "--frozen"][..], &["sync"]] {
        let left = cache.join("plugin-trace-left00");
        fs::create_dir_all(left.join("src/target")).unwrap();
        fs::write(left.join("src/target/a.class"), "left").unwrap();
        fs::write(cache.join("plugin-trace-left00.lock"), "").unwrap();
        assert_success(&raeva_in(root, home.path(), None, args), &args.join(" "));
        assert!(fs::symlink_metadata(&left).is_err(), "{args:?} left it");
        assert!(!cache.join("plugin-trace-left00.lock").exists(), "{args:?}");
        assert!(held.is_dir(), "{args:?} removed a held directory");
    }
    let names = || -> Vec<String> {
        (fs::read_dir(&cache).unwrap().flatten())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("plugin-trace-"))
            .collect()
    };
    assert_eq!(names().len(), 2, "{:?}", names());
    drop(owner);
}

/// A run beside another one leaves the other's directory, both while that
/// run's Maven runs and after a killed raeva left its Maven running, until
/// that Maven exits.
#[cfg(unix)]
#[test]
fn mvn_leaves_the_directory_of_a_running_maven() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build",
    );
    let files = root.join("mvnw.files");
    let hanging = || {
        let _ = fs::remove_file(&files);
        let child = raeva_command(root, home.path())
            .args(["mvn", "test"])
            .env("HANG", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !files.exists() {
            assert!(std::time::Instant::now() < deadline, "Maven did not start");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let repo = PathBuf::from(fs::read_to_string(root.join("mvnw.repo")).unwrap().trim());
        (child, repo.parent().unwrap().to_path_buf())
    };
    let signal = |child: &mut std::process::Child, signal: &str| {
        let sent = Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        child.wait().unwrap()
    };
    let beside = |what: &str| {
        assert_success(&raeva_in(root, home.path(), None, &["mvn", "test"]), what);
    };

    /// A hanging Maven, stopped by the run's random name, which no other
    /// process's arguments hold.
    struct Hanging(String);
    impl Hanging {
        fn stop(&self) -> bool {
            (Command::new("pkill")
                .args(["-KILL", "-f", &self.0])
                .status())
            .is_ok_and(|status| status.success())
        }
    }
    impl Drop for Hanging {
        fn drop(&mut self) {
            self.stop();
        }
    }
    let (mut running, dir) = hanging();
    let _running = Hanging(dir.file_name().unwrap().to_str().unwrap().to_string());
    beside("raeva mvn beside another");
    assert!(
        dir.join("repository").is_dir(),
        "a running build's directory is gone"
    );
    assert_eq!(signal(&mut running, "-TERM").code(), Some(143));
    assert!(
        fs::symlink_metadata(&dir).is_err(),
        "the run left its directory"
    );

    // Killed past its cleanup: its Maven goes on, holding the directory.
    let (mut killed, orphaned) = hanging();
    signal(&mut killed, "-KILL");
    let orphan = Hanging(orphaned.file_name().unwrap().to_str().unwrap().to_string());
    beside("raeva mvn beside an orphaned Maven");
    assert!(
        orphaned.join("repository").is_dir(),
        "a running Maven's directory is gone"
    );
    assert!(orphan.stop(), "no orphaned Maven");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        beside("raeva mvn after the orphaned Maven");
        if fs::symlink_metadata(&orphaned).is_err() {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the leftover stays");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert!(!orphaned.with_extension("lock").exists());
}

/// Maven's exit status comes back although the reader of raeva's stderr
/// is gone, past more output than the channel and the pipes between hold.
/// (A reader that stays but stops reading holds Maven up, as it holds up a
/// plain `mvn`.)
#[test]
fn mvn_exits_when_the_reader_of_its_output_is_gone() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    lock_build(root, home.path());
    let mut child = raeva_command(root, home.path())
        .args(["mvn", "test"])
        .env("FLOOD", "4000000")
        .env("FAKE_STATUS", "42")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("raeva did not exit once the reader of its stderr was gone");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(42));
    assert!(root.join("mvnw.args").exists(), "Maven did not run");
}

/// opengrok's shape: a profile that `-DskipTests` activates. The `-D` given
/// to `raeva mvn` is read by its check as by Maven, once: the lock written
/// with it is up to date, and without it the check names the option.
#[test]
fn mvn_reads_a_define_among_the_maven_arguments_as_maven_does() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
    fs::write(
        root.join("pom.xml"),
        pom.replace(
            "</project>",
            "<profiles><profile><id>skipTestsRun</id><activation><property>\
             <name>skipTests</name></property></activation><dependencies><dependency>\
             <groupId>t</groupId><artifactId>added</artifactId><version>1</version>\
             </dependency></dependencies></profile></profiles></project>",
        ),
    )
    .unwrap();
    assert_success(
        &raeva_in(
            root,
            home.path(),
            None,
            &["sync", "-DskipTests", "--build", "package"],
        ),
        "sync -DskipTests --build package",
    );
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    assert!(lock.contains("\"added\""), "the profile was not active");

    let mvn = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "-DskipTests", "-B", "-ntp", "package"],
    );
    assert_success(&mvn, "raeva mvn -DskipTests -B -ntp package");
    let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
    let given: Vec<&str> = args
        .lines()
        .filter(|arg| arg.contains("skipTests"))
        .collect();
    assert_eq!(given, ["-DskipTests"]);
    fs::remove_file(root.join("mvnw.args")).unwrap();

    let without = raeva_in(root, home.path(), None, &["mvn", "-B", "-ntp", "package"]);
    assert_status(&without, 7, "raeva mvn without -DskipTests");
    assert!(
        stderr(&without).contains("skipTests"),
        "{}",
        stderr(&without)
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");

    let before = raeva_in(
        root,
        home.path(),
        None,
        &["-DskipTests", "mvn", "-B", "package"],
    );
    assert_status(&before, 2, "-D given to raeva before mvn");
    assert!(
        stderr(&before).contains("write them after 'mvn'"),
        "{}",
        stderr(&before)
    );
}

/// A `mvnw` checked in without the execute bit runs through `sh`, as its
/// users run it, for the version probe and the build.
#[cfg(unix)]
#[test]
fn a_wrapper_without_the_execute_bit_runs_through_sh() {
    use std::os::unix::fs::PermissionsExt;

    let (_server, project, home) = wrapped_project();
    let root = project.path();
    fs::set_permissions(root.join("mvnw"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
        "sync --build with a mvnw of mode 644",
    );
    assert_success(
        &raeva_in(root, home.path(), None, &["mvn", "test"]),
        "raeva mvn with a mvnw of mode 644",
    );
    assert!(root.join("mvnw.args").exists(), "Maven did not run");
}

/// What a plugin that downloads `t:tool:1` while it runs prints offline
/// without it, in `dir`.
fn tool_failure(dir: &Path) -> PathBuf {
    let path = dir.join("tool-failure.txt");
    fs::write(
        &path,
        "[ERROR] Failed to execute goal t:demo-maven-plugin:1:run (default) on project app: \
         Execution default of goal t:demo-maven-plugin:1:run failed: The following artifacts \
         could not be resolved: t:tool:jar:1 (absent): Cannot access stub (http://stub/) in \
         offline mode and the artifact t:tool:jar:1 has not been downloaded from it before. -> \
         [Help 1]\n",
    )
    .unwrap();
    path
}

/// `raeva sync --build ... --record` writes `[plugins] record` with the
/// phases and goals in order, runs the build once in a clean copy of the
/// git checkout and pins what its plugin downloaded, keyed by the phases
/// and goals, not the options. `raeva mvn` builds offline with them and
/// without. A failed offline build names the `--record` command with the
/// options it ran with. A repeat `--record` runs the build again, a plain
/// sync does not.
#[test]
fn record_runs_the_named_build_once_in_a_clean_copy_and_mvn_replays_it() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "core.autocrlf=false",
            ])
            .args(args)
            .current_dir(root)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    fs::write(root.join(".gitignore"), "target/\n").unwrap();
    fs::write(root.join("notes.txt"), "old\n").unwrap();
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);
    // The work tree's own state: a changed tracked file, an untracked one.
    fs::write(root.join("notes.txt"), "new\n").unwrap();
    fs::write(root.join("extra.txt"), "untracked\n").unwrap();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/left"), "an earlier build's output").unwrap();
    let log = home.path().join("log");
    let failure = tool_failure(home.path());
    let run = |args: &[&str]| {
        raeva_with(root, home.path(), None, args, |command| {
            command.env("LOG", &log).env("TOOL", &failure);
        })
    };
    let runs = || {
        (fs::read_to_string(&log).unwrap_or_default().lines())
            .map(str::to_string)
            .collect::<Vec<_>>()
    };

    // Unrecorded, the offline build misses the tool, and raeva names the
    // goal and the command that records it with these options.
    assert_success(&run(&["sync", "--build", "package"]), "static lock");
    let missed = run(&["mvn", "-DskipTests", "package"]);
    assert_status(&missed, 1, "mvn package without the recording");
    assert!(
        stderr(&missed).contains(
            "Maven did not find t:tool:jar:1 offline, which t:demo-maven-plugin:1:run on \
             project app asked for while it ran: raeva.lock does not pin it. To record what the \
             build's plugins download while they run, run 'raeva sync -DskipTests --build \
             package --record' online"
        ),
        "{}",
        stderr(&missed)
    );
    fs::remove_file(&log).unwrap();

    let recorded = run(&[
        "sync",
        "-DskipTests",
        "--build",
        "clean",
        "package",
        "--record",
    ]);
    assert_success(&recorded, "sync --record");
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert!(toml.contains("record = [\"clean\", \"package\"]"), "{toml}");
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    assert!(lock.contains("role = \"record\""), "{lock}");
    assert!(lock.contains("t:tool:1"), "{lock}");
    let document: toml::Value = toml::from_str(&lock).unwrap();
    crate::schemas::assert_schema_valid(
        &crate::schemas::validator(crate::schemas::RAEVA_LOCK_SCHEMA),
        &serde_json::to_value(document).unwrap(),
    );
    let ran = runs();
    assert_eq!(ran.len(), 1, "{ran:?}");
    let (dir, args) = ran[0].split_once(' ').unwrap();
    let checkout = fs::canonicalize(root).unwrap();
    assert!(
        !Path::new(dir).starts_with(root) && !Path::new(dir).starts_with(&checkout),
        "the recorded build ran in the checkout: {dir}"
    );
    assert!(Path::new(dir).ends_with("src"), "{dir}");
    assert!(
        args.contains("-DskipTests") && args.contains(" clean package -D"),
        "{args}"
    );

    // A fresh clone with raeva.toml and raeva.lock builds offline.
    let clone = TempDir::new().unwrap();
    let cloned = clone.path().join("app");
    let status = Command::new("git")
        .args(["-c", "core.autocrlf=false", "clone", "-q"])
        .arg(root)
        .arg(&cloned)
        .status()
        .unwrap();
    assert!(status.success());
    for file in ["raeva.toml", "raeva.lock"] {
        fs::copy(root.join(file), cloned.join(file)).unwrap();
    }
    let replay = raeva_with(
        &cloned,
        home.path(),
        None,
        &["mvn", "-DskipTests", "package"],
        |command| {
            command.env("TOOL", &failure);
        },
    );
    assert_success(&replay, "mvn -DskipTests package in a fresh clone");

    let without = raeva_with(root, home.path(), None, &["mvn", "package"], |command| {
        command.env("TOOL", &failure);
    });
    assert_success(&without, "mvn without the recorded -D");

    assert_success(&run(&["sync", "-DskipTests"]), "plain sync");
    assert_eq!(runs().len(), 1, "a current recording ran again");
    assert_success(
        &run(&[
            "sync",
            "-DskipTests",
            "--build",
            "clean",
            "package",
            "--record",
        ]),
        "sync --record again",
    );
    assert_eq!(runs().len(), 2, "--record did not run the build again");
}

/// `--record` needs `--build` and the network, and `[plugins] record`
/// names phases and goals, never an option.
#[test]
fn record_refuses_what_it_cannot_run() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let alone = raeva_in(root, home.path(), None, &["sync", "--record"]);
    assert_status(&alone, 2, "--record without --build");
    let offline = raeva_in(
        root,
        home.path(),
        None,
        &["--offline", "sync", "--build", "test", "--record"],
    );
    assert_status(&offline, 2, "--record offline");
    fs::write(
        root.join("raeva.toml"),
        "[plugins]\nlock = true\nrecord = ['-DskipTests', 'package']\n",
    )
    .unwrap();
    let option = raeva_in(root, home.path(), None, &["sync"]);
    assert_status(&option, 3, "an option in [plugins] record");
    assert!(
        stderr(&option).contains("plugins.record entry 1 is an option"),
        "{}",
        stderr(&option)
    );
}

/// A goal whose prefix names no plugin the lock holds, as one declared for
/// its configuration alone, gets the command that locks the goal.
#[test]
fn mvn_names_the_command_that_locks_a_goal_no_locked_plugin_has() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "package"]),
        "sync --build package",
    );
    let output = home.path().join("output.txt");
    fs::write(
        &output,
        "[ERROR] No plugin found for prefix 'antrun' in the current project and in the plugin \
         groups [org.apache.maven.plugins, org.codehaus.mojo] available from the repositories \
         [local (/m2)] -> [Help 1]\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        raeva_with(root, home.path(), None, args, |command| {
            command.env("TOOL", &output);
        })
    };
    let json = run(&["--json", "mvn", "antrun:run"]);
    assert_status(&json, 1, "a prefix no locked plugin has");
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(
        envelope["data"]["plugin_prefixes_not_found"],
        serde_json::json!(["antrun"])
    );
    assert_eq!(envelope["data"]["missing"], serde_json::json!([]));
    assert_eq!(
        envelope["data"]["lock_command"],
        "raeva sync --build antrun:run"
    );
    let said = stderr(&run(&["mvn", "antrun:run"]));
    assert!(
        said.contains("goal prefix 'antrun'")
            && said.contains("run 'raeva sync --build antrun:run'"),
        "{said}"
    );
}

/// A miss raeva.lock pins, or a download outside Maven's repositories, gets
/// no advice to record the build.
#[test]
fn mvn_suggests_recording_only_where_a_recording_would_help() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "package"]),
        "sync --build package",
    );
    let output = home.path().join("output.txt");
    let mvn = |text: &str| {
        fs::write(&output, text).unwrap();
        raeva_with(
            root,
            home.path(),
            None,
            &["--json", "mvn", "package"],
            |command| {
                command.env("TOOL", &output);
            },
        )
    };
    let pinned = mvn(
        "[ERROR] Failed to execute goal t:demo-maven-plugin:1:run (default) on project app: \
         Cannot access stub in offline mode and the artifact t:demo-maven-plugin:jar:1 has not \
         been downloaded from it before.\n",
    );
    assert_status(&pinned, 1, "a pinned miss");
    let envelope: serde_json::Value = serde_json::from_slice(&pinned.stdout).unwrap();
    let data = &envelope["data"];
    assert_eq!(
        data["missing_pinned"],
        serde_json::json!(["t:demo-maven-plugin:jar:1"])
    );
    assert_eq!(data["missing"], serde_json::json!([]));
    assert_eq!(data["lock_command"], serde_json::Value::Null);

    let node = mvn(
        "[ERROR] Failed to execute goal com.github.eirslett:frontend-maven-plugin:1.12.1:install-node-and-npm \
         (install node and npm) on project app: Could not download Node.js: Could not download \
         https://nodejs.org/dist/v16.14.0/node-v16.14.0-linux-x64.tar.gz: nodejs.org -> [Help 1]\n",
    );
    assert_status(&node, 1, "a download outside Maven's repositories");
    let envelope: serde_json::Value = serde_json::from_slice(&node.stdout).unwrap();
    assert_eq!(
        envelope["data"]["network_hosts"],
        serde_json::json!(["nodejs.org"])
    );
    assert_eq!(envelope["data"]["lock_command"], serde_json::Value::Null);
    let human = raeva_with(root, home.path(), None, &["mvn", "package"], |command| {
        command.env("TOOL", &output);
    });
    let said = stderr(&human);
    assert!(
        said.contains(
            "The build needs network beyond Maven repositories: \
             com.github.eirslett:frontend-maven-plugin:1.12.1:install-node-and-npm on project app \
             tried to download from nodejs.org"
        ) && !said.contains("--record"),
        "{said}"
    );

    // pip on macOS, as opengrok's build printed it, names no host.
    fs::write(
        &output,
        "WARNING: Retrying (Retry(total=0, connect=None, read=None, redirect=None, status=None)) \
         after connection broken by 'NewConnectionError('<pip._vendor.urllib3.connection.\
         HTTPSConnection object at 0x1074268b0>: Failed to establish a new connection: [Errno 1] \
         Operation not permitted')': /simple/certifi/\n\
         ERROR: No matching distribution found for certifi\n\
         [ERROR] Failed to execute goal org.codehaus.mojo:exec-maven-plugin:3.1.0:exec (Upgrade pip \
         and install/upgrade other packages) on project tools: Command execution failed. Process exited with an error: 1 (Exit value: 1) \
         -> [Help 1]\n",
    )
    .unwrap();
    let pip = raeva_with(root, home.path(), None, &["mvn", "package"], |command| {
        command.env("TOOL", &output);
    });
    let said = stderr(&pip);
    let json = raeva_with(
        root,
        home.path(),
        None,
        &["--json", "mvn", "package"],
        |command| {
            command.env("TOOL", &output);
        },
    );
    let data = &serde_json::from_slice::<serde_json::Value>(&json.stdout).unwrap()["data"];
    assert_eq!(
        (
            &data["network_needed"],
            &data["network_hosts"],
            &data["lock_command"]
        ),
        (
            &serde_json::json!(true),
            &serde_json::json!([]),
            &serde_json::Value::Null
        ),
        "{data}"
    );
    assert!(
        said.contains(
            "The build needs network beyond Maven repositories: \
             org.codehaus.mojo:exec-maven-plugin:3.1.0:exec on project tools failed to connect \
             to a host it did not name"
        ) && !said.contains("--record"),
        "{said}"
    );
}

/// A wrapper without the execute bit runs through `sh` for the recorded
/// build too.
#[cfg(unix)]
#[test]
fn a_recorded_build_runs_a_wrapper_without_the_execute_bit() {
    use std::os::unix::fs::PermissionsExt;

    let (_server, project, home) = wrapped_project();
    let root = project.path();
    fs::set_permissions(root.join("mvnw"), fs::Permissions::from_mode(0o644)).unwrap();
    let failure = tool_failure(home.path());
    let run = |args: &[&str]| {
        raeva_with(root, home.path(), None, args, |command| {
            command.env("TOOL", &failure);
        })
    };
    assert_success(&run(&["sync", "--build", "package", "--record"]), "record");
    assert_success(&run(&["mvn", "package"]), "replay");
}

/// Where the sync gave a repository a fetched POM's trust, raeva warns
/// before the recorded build starts that the build follows Maven's rules,
/// naming the repository, and not where it did not.
#[test]
fn a_recorded_build_after_a_lowered_trust_is_warned_of_before_it_starts() {
    for lowered in [true, false] {
        const PARENT: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
            <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>\
            <properties><parent.host>parent.invalid</parent.host></properties></project>";
        let server = StubServer::start(|request| match request.path.as_str() {
            "/t/parent/1/parent-1.pom" => Response::new(200, PARENT),
            "/t/parent/1/parent-1.pom.sha256" => Response::new(200, sha256_hex(PARENT.as_bytes())),
            _ => serve(request, None, |_| (JAR, true), |_| false),
        });
        let (project, home) = plugin_project(&format!("http://{}/", server.addr()));
        let root = project.path();
        fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
        let host = match lowered {
            true => "${parent.host}",
            false => "own.invalid",
        };
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        let pom = pom
            .replacen(
                "<groupId>t</groupId>",
                "<parent><groupId>t</groupId><artifactId>parent</artifactId>\
                 <version>1</version><relativePath/></parent><groupId>t</groupId>",
                1,
            )
            .replace(
                "<packaging>pom</packaging>",
                &format!(
                    "<packaging>pom</packaging><repositories><repository><id>own</id>\
                     <url>http://{host}/m/</url></repository></repositories>"
                ),
            );
        fs::write(root.join("pom.xml"), pom).unwrap();
        let failure = tool_failure(home.path());
        let output = raeva_with(
            root,
            home.path(),
            None,
            &["sync", "--build", "package", "--record"],
            |command| {
                command.env("TOOL", &failure);
            },
        );
        assert_success(&output, "record");
        let stderr = stderr(&output);
        let started = stderr
            .find("Recording the plugins of the build: running")
            .unwrap_or_else(|| panic!("{stderr}"));
        let warned = stderr.find(
            "warning: RECORDED_BUILD_FOLLOWS_MAVEN: the recorded build is a Maven build: it runs \
             the plugins of this project and its parent POMs online with your settings, and \
             Maven may send a credential raeva withheld (repositories=own)",
        );
        assert_eq!(warned.is_some(), lowered, "{stderr}");
        if let Some(warned) = warned {
            assert!(warned < started, "{stderr}");
        }
        fs::remove_file(root.join("raeva.lock")).unwrap();
        let json = raeva_with(
            root,
            home.path(),
            None,
            &["--json", "sync", "--build", "package", "--record"],
            |command| {
                command.env("TOOL", &failure);
            },
        );
        assert_success(&json, "record --json");
        let envelope = crate::common::envelope(&json);
        let warnings: Vec<_> = (envelope["data"]["warnings"].as_array().unwrap().iter())
            .filter(|warning| warning["code"] == "RECORDED_BUILD_FOLLOWS_MAVEN")
            .collect();
        match lowered {
            true => assert_eq!(
                warnings,
                [&serde_json::json!({
                    "code": "RECORDED_BUILD_FOLLOWS_MAVEN",
                    "message": "the recorded build is a Maven build: it runs the plugins of \
                                this project and its parent POMs online with your settings, \
                                and Maven may send a credential raeva withheld",
                    "context": { "repositories": "own" },
                })],
                "{envelope}"
            ),
            false => assert!(warnings.is_empty(), "{envelope}"),
        }
    }
}

/// The five shapes of the release gate's recording runs: what `raeva sync
/// --record` was given and what `raeva mvn` then gets. A `-D` no model
/// reads keys neither the lock nor the recording, so each replays; one a
/// POM reads makes the lock out of date, naming it. So does a `-P` of a
/// profile that adds a dependency, while one that sets only a property
/// nothing resolved reads replays.
#[test]
fn the_recorded_build_and_mvn_agree_on_the_options_given_once() {
    for (variant, sync, mvn, code) in [
        (
            "A",
            &["--build", "test"][..],
            &["-B", "-ntp", "test"][..],
            0,
        ),
        (
            "B",
            &["-DskipTests", "--build", "package"],
            &["-DskipTests", "-B", "-ntp", "package"],
            0,
        ),
        (
            "C",
            &["--build", "package"],
            &["-B", "-ntp", "-DskipTests", "package"],
            0,
        ),
        (
            "D",
            &["-DskipTests", "--build", "package"],
            &["-B", "-DskipTests", "-ntp", "package"],
            0,
        ),
        ("E", &["--build", "package"], &["-B", "-ntp", "package"], 0),
        (
            "F",
            &["--build", "package"],
            &["-B", "-Dext.version=9", "package"],
            7,
        ),
        (
            "G",
            &["--build", "package"],
            &["-B", "-Pfast", "package"],
            0,
        ),
        (
            "H",
            &["--build", "package"],
            &["-B", "-Pextra", "package"],
            7,
        ),
    ] {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        // A profile that sets only a property nothing resolved reads, and
        // one that adds a dependency.
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        fs::write(
            root.join("pom.xml"),
            pom.replace(
                "</project>",
                "<profiles><profile><id>fast</id><properties><skipTests>true</skipTests>\
                 </properties></profile><profile><id>extra</id><dependencies><dependency>\
                 <groupId>t</groupId><artifactId>added</artifactId><version>1</version>\
                 </dependency></dependencies></profile></profiles></project>",
            ),
        )
        .unwrap();
        let failure = tool_failure(home.path());
        let run = |args: Vec<&str>| {
            raeva_with(root, home.path(), None, &args, |command| {
                command.env("TOOL", &failure);
            })
        };
        let recorded = run([&["sync"][..], sync, &["--record"]].concat());
        assert_success(&recorded, &format!("{variant}: sync --record"));
        let replayed = run([&["mvn"][..], mvn].concat());
        assert_status(&replayed, code, &format!("{variant}: mvn"));
        if code == 7 {
            let named = match variant {
                "F" => "-Dext.version",
                _ => "Maven profile extra is active here",
            };
            assert!(
                stderr(&replayed).contains(named),
                "{variant}: {}",
                stderr(&replayed)
            );
        }
        // Again, as the gate's run D does with the Maven home it kept.
        assert_status(
            &run([&["mvn"][..], mvn].concat()),
            code,
            &format!("{variant}: mvn again"),
        );
    }
}

/// A `-D` in `.mvn/maven.config` or `MAVEN_ARGS`, which Maven reads as one
/// of its command line, is read so by the lock and by `raeva mvn` too.
#[test]
fn mvn_reads_a_define_of_maven_config_and_maven_args_as_one_of_the_command_line() {
    for channel in ["maven.config", "MAVEN_ARGS"] {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        fs::write(
            root.join("pom.xml"),
            pom.replace(
                "</project>",
                "<profiles><profile><id>skipTestsRun</id><activation><property>\
                 <name>skipTests</name></property></activation><dependencies><dependency>\
                 <groupId>t</groupId><artifactId>added</artifactId><version>1</version>\
                 </dependency></dependencies></profile></profiles></project>",
            ),
        )
        .unwrap();
        let config = root.join(".mvn/maven.config");
        let written = fs::read_to_string(&config).unwrap_or_default();
        let run = |args: &[&str], with: bool| {
            raeva_with(root, home.path(), None, args, |command| {
                if with && channel == "MAVEN_ARGS" {
                    command.env("MAVEN_ARGS", "-DskipTests");
                }
            })
        };
        if channel == "maven.config" {
            fs::write(&config, format!("{written}-DskipTests\n")).unwrap();
        }
        assert_success(&run(&["sync", "--build", "package"], true), channel);
        let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
        assert!(
            lock.contains("\"added\""),
            "{channel}: the profile was not active"
        );
        assert_success(&run(&["mvn", "-B", "package"], true), channel);
        let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
        assert!(
            !args.contains("skipTests"),
            "{channel}: raeva passed it again: {args}"
        );
        if channel == "maven.config" {
            fs::write(&config, &written).unwrap();
        }
        let without = run(&["mvn", "-B", "package"], false);
        assert_status(&without, 7, &format!("{channel} without -DskipTests"));
        assert!(
            stderr(&without).contains("skipTests"),
            "{}",
            stderr(&without)
        );
    }
}

/// raeva's own options before `mvn` may be clustered, as `-qC <dir>`; a
/// relative `-s` after `mvn` names a file of the project directory only
/// where raeva runs there.
#[test]
fn mvn_reads_clustered_raeva_options_and_refuses_a_settings_path_maven_reads_elsewhere() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    assert_success(
        &raeva_in(root, home.path(), None, &["sync", "--build", "package"]),
        "sync --build package",
    );
    let elsewhere = TempDir::new().unwrap();
    let dir = root.to_str().unwrap();
    // raeva_command's environment, run from elsewhere without its -C.
    let from_elsewhere = |args: &[&str]| {
        let base = raeva_command(root, home.path());
        let mut command = Command::new(base.get_program());
        for (name, value) in base.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command
            .current_dir(elsewhere.path())
            .args(args)
            .output()
            .unwrap()
    };
    let clustered = from_elsewhere(&["-qC", dir, "mvn", "-B", "package"]);
    assert_success(&clustered, "raeva -qC <dir> mvn -B package");
    let relative = from_elsewhere(&["-C", dir, "mvn", "-s", "ci.xml", "package"]);
    assert_status(&relative, 2, "a relative -s outside the project directory");
    assert!(
        stderr(&relative).contains("-s ci.xml: it is a relative path"),
        "{}",
        stderr(&relative)
    );
}

/// A command raeva prints for the user to run next carries the `-C` the
/// run was given, as written, so that pasted into the same shell it acts
/// on the same project, also from inside another Maven project; without
/// `-C` it names none.
#[test]
fn printed_commands_carry_the_project_directory_given_with_dash_c() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let work = TempDir::new().unwrap();
    // Another Maven project, which the shell is in.
    let other = work.path().join("other");
    fs::create_dir(&other).unwrap();
    crate::common::write_empty_pom(&other.join("pom.xml"));
    // Both temporary directories are in the same one.
    let p1 = format!("../../{}", root.file_name().unwrap().to_str().unwrap());
    let typed = |dir: &Path, args: &[&str]| {
        crate::common::raeva_typed(home.path())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };

    let synced = typed(&other, &["-C", &p1, "sync"]);
    assert_success(&synced, "sync");
    assert!(
        stderr(&synced).contains(&format!(
            "Dependencies locked. To lock the build's plugins too, so that 'raeva -C {p1} mvn \
             test' builds offline, run raeva -C {p1} sync --build test."
        )),
        "{}",
        stderr(&synced)
    );
    let unlocked = typed(&other, &["-C", &p1, "mvn", "test"]);
    assert_status(&unlocked, 7, "a lock without plugin tables");
    assert_eq!(
        suggestions(&stderr(&unlocked)),
        [format!(
            "Run 'raeva -C {p1} sync --build test' to lock the plugins of the build, and commit \
             raeva.toml and raeva.lock"
        )],
        "{}",
        stderr(&unlocked)
    );
    let json = typed(&other, &["--json", "-C", &p1, "mvn", "test"]);
    let envelope = crate::common::envelope(&json);
    assert_eq!(
        envelope["hints"][0],
        format!(
            "Run 'raeva -C {p1} sync --build test' to lock the plugins of the build, and commit \
             raeva.toml and raeva.lock"
        ),
        "{envelope}"
    );
    // Without -C, as before.
    let here = typed(root, &["mvn", "test"]);
    assert_status(&here, 7, "a lock without plugin tables");
    assert_eq!(
        suggestions(&stderr(&here)),
        [
            "Run 'raeva sync --build test' to lock the plugins of the build, and commit raeva.toml \
          and raeva.lock"
        ],
        "{}",
        stderr(&here)
    );

    // A path that holds a space, or starts with a dash, as a shell reads it.
    for (name, given, shown) in [
        ("my p1", "../my p1", "'../my p1'"),
        ("-p1", "../-p1", "../-p1"),
    ] {
        let dir = work.path().join(name);
        fs::create_dir(&dir).unwrap();
        crate::common::write_empty_pom(&dir.join("pom.xml"));
        let missing = typed(&other, &["-C", given, "mvn", "test"]);
        assert_status(
            &missing,
            3,
            &format!("raeva mvn in {name} without raeva.lock"),
        );
        assert_eq!(
            suggestions(&stderr(&missing)),
            [format!(
                "Run 'raeva -C {shown} sync --build test' to lock the dependencies and the \
                 plugins of the build, and commit raeva.toml and raeva.lock"
            )],
            "{}",
            stderr(&missing)
        );
    }
    let dashed = typed(work.path(), &["--project-root=-p1", "mvn", "test"]);
    assert_status(&dashed, 3, "raeva mvn in -p1 without raeva.lock");
    assert_eq!(
        suggestions(&stderr(&dashed)),
        [
            "Run 'raeva -C ./-p1 sync --build test' to lock the dependencies and the plugins of the \
          build, and commit raeva.toml and raeva.lock"
        ],
        "{}",
        stderr(&dashed)
    );
}

/// `--record` refuses a sync that `-o` in `.mvn/maven.config` or in
/// `MAVEN_ARGS` makes offline, as Maven 3.9.12 reads both, which would not
/// run the build, before it writes raeva.toml or raeva.lock.
#[test]
fn record_refuses_an_offline_sync_before_it_writes_anything() {
    for channel in [".mvn/maven.config", "MAVEN_ARGS"] {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        let config = root.join(".mvn/maven.config");
        if channel == ".mvn/maven.config" {
            let written = fs::read_to_string(&config).unwrap_or_default();
            fs::write(&config, format!("{written}-o\n")).unwrap();
        }
        let offline = raeva_with(
            root,
            home.path(),
            None,
            &["sync", "--build", "package", "--record"],
            |command| {
                if channel == "MAVEN_ARGS" {
                    command.env("MAVEN_ARGS", "-B -o");
                }
            },
        );
        assert_status(&offline, 2, &format!("--record with -o in {channel}"));
        let said = stderr(&offline);
        assert!(
            said.contains("runs the build online") && said.contains(channel),
            "{channel}: {said}"
        );
        for written in ["raeva.toml", "raeva.lock"] {
            assert!(!root.join(written).exists(), "{channel}: {written} written");
        }
    }
}

/// `--build` sets `[plugins] lock = true` where raeva.toml names a
/// recording without it, so the offline check of `--record` waits for the
/// configuration that edit makes loadable.
#[test]
fn record_takes_a_raeva_toml_that_names_a_recording_without_lock() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    fs::write(root.join("raeva.toml"), "[plugins]\nrecord = ['test']\n").unwrap();
    let record = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "--build", "test", "--record"],
    );
    assert_success(&record, "--record with [plugins] record and no lock");
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    assert!(toml.contains("lock = true"), "{toml}");
}

/// `mvn` puts `MAVEN_ARGS` before its arguments and reads every argument
/// after a `--` as a goal: with `MAVEN_ARGS='-B --'` Maven 3.9.12 and
/// 3.10.0 read the `-D` options after it as goals. raeva's own `-o` and
/// local repository would be among them, so `raeva mvn` refuses a `--` in
/// `MAVEN_ARGS` in every spelling Maven reads, as the loads of every
/// command refuse what they cannot read of it (exit 3).
#[test]
fn mvn_refuses_maven_args_that_end_maven_s_options() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    lock_build(root, home.path());
    let mut spellings = vec!["-Dmaven.repo.local=elsewhere --", "-B--", "-D --"];
    if cfg!(unix) {
        spellings.push("-B \"--\"");
    }
    for args in spellings {
        let mvn = raeva_with(root, home.path(), None, &["mvn", "test"], |command| {
            command.env("MAVEN_ARGS", args);
        });
        assert_status(&mvn, 3, args);
        let said = stderr(&mvn);
        assert!(
            said.contains("MAVEN_ARGS") && said.contains("remove the -- from MAVEN_ARGS"),
            "{args}: {said}"
        );
        assert!(!root.join("mvnw.args").exists(), "{args}: Maven ran");
    }
}

/// raeva adds its options before the first `--` argument, so Maven must
/// read that `--` as the end of its options. Maven 3.9.12 and 3.10.0 split
/// `-B--` into `-B --`, take the `--` after `-D` or `--color` as its value
/// (`--color -- -Pextra` fails there on -Pextra), and join a quote opened
/// before `--` across it: each is refused, naming the argument, before
/// Maven starts.
#[test]
fn mvn_refuses_an_end_of_maven_s_options_that_is_not_its_first_double_dash() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    lock_build(root, home.path());
    for (args, says) in [
        (&["-B--", "test"][..], "-B-- ends in '--'"),
        (&["-D", "--", "test"], "-D has no value before '--'"),
        (
            &["--color", "--", "-Pextra", "test"],
            "--color has no value before '--'",
        ),
        // Maven ends the quote at `"b"`, after raeva's options: 3.9.12 and
        // 3.10.0 leave `flag` unset for `"-Dx=a -Dflag=on -- "validate"`.
        (
            &["\"-Dx=a", "--", "\"b\"", "test"],
            "argument 1 opens a quote that Maven ends only",
        ),
        (
            &["-B", "\"-Dx=a", "--", "\"b\"", "test"],
            "argument 2 opens a quote that Maven ends only",
        ),
    ] {
        let mvn = raeva_in(root, home.path(), None, &[&["mvn"][..], args].concat());
        assert_status(&mvn, 2, &format!("{args:?}"));
        let said = stderr(&mvn);
        assert!(said.contains(says), "{args:?}: {said}");
        assert!(!said.contains("not an option"), "{args:?}: {said}");
        assert!(!root.join("mvnw.args").exists(), "{args:?}: Maven ran");
    }
    let ended = raeva_in(root, home.path(), None, &["mvn", "-B", "--", "test"]);
    assert_success(&ended, "raeva mvn -B -- test");
    let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let repository = args
        .iter()
        .position(|arg| arg.starts_with("-Dmaven.repo.local="));
    let end = args.iter().position(|arg| *arg == "--");
    assert!(repository.is_some() && repository < end, "{args:?}");
    assert_eq!(args.last(), Some(&"test"), "{args:?}");
}

/// Java's `String.trim`, with which Maven reads a `-D` name, removes every
/// character up to U+0020 and no other: Maven 3.9.12 and 3.10.0 activate a
/// profile on `flag` for `-D<U+0001>flag` and not for `-D<U+00A0>flag`.
/// raeva's check reads the name so too.
#[test]
fn mvn_reads_a_define_name_trimmed_as_java_trims_it() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
    fs::write(
        root.join("pom.xml"),
        pom.replace(
            "</project>",
            "<profiles><profile><id>skipTestsRun</id><activation><property>\
             <name>skipTests</name></property></activation><dependencies><dependency>\
             <groupId>t</groupId><artifactId>added</artifactId><version>1</version>\
             </dependency></dependencies></profile></profiles></project>",
        ),
    )
    .unwrap();
    lock_build(root, home.path());
    let control = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "-D\u{1}skipTests", "test"],
    );
    assert_status(&control, 7, "a -D name after a control character");
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
    let space = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "-D\u{a0}skipTests", "test"],
    );
    assert_success(&space, "a -D name after a no-break space");
    let local = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "-D\u{1}maven.repo.local=elsewhere", "test"],
    );
    assert_status(&local, 2, "a local repository after a control character");
    assert!(
        stderr(&local).contains("sets the local repository"),
        "{}",
        stderr(&local)
    );
}

/// The sync a hint names keeps a `-D` that Java's trim, unlike Rust's,
/// leaves another name than the local repository's.
#[test]
fn mvn_names_in_its_hint_a_define_java_does_not_read_as_the_local_repository() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let output = raeva_in(
        root,
        home.path(),
        None,
        &["mvn", "-D\u{a0}maven.repo.local=x", "test"],
    );
    let said = stderr(&output);
    assert!(said.contains("maven.repo.local=VALUE"), "{said}");
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// Maven 3.9.12 and 3.10.0 read a relative `-s` of `MAVEN_ARGS` or
/// `.mvn/maven.config` from the directory they run in, which for `raeva
/// mvn` is the project's; raeva, run from another directory with `-C`,
/// reads it there too, whether or not that other directory holds a file
/// of the name.
#[test]
fn mvn_reads_a_relative_settings_path_of_maven_args_or_maven_config_in_the_project() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    lock_build(root, home.path());
    fs::copy(home.path().join(".m2/settings.xml"), root.join("ci.xml")).unwrap();
    let config = root.join(".mvn/maven.config");
    let written = fs::read_to_string(&config).unwrap();
    let elsewhere = TempDir::new().unwrap();
    for (channel, other) in [
        ("MAVEN_ARGS", false),
        ("MAVEN_ARGS", true),
        ("maven.config", false),
        ("maven.config", true),
    ] {
        let case = format!("{channel}, a ci.xml elsewhere: {other}");
        match other {
            true => fs::write(elsewhere.path().join("ci.xml"), "<settings><broken").unwrap(),
            false => drop(fs::remove_file(elsewhere.path().join("ci.xml"))),
        }
        if channel == "maven.config" {
            fs::write(&config, format!("{written}-s\nci.xml\n")).unwrap();
        }
        let mvn = raeva_with(root, home.path(), None, &["mvn", "test"], |command| {
            command.current_dir(elsewhere.path());
            if channel == "MAVEN_ARGS" {
                command.env("MAVEN_ARGS", "-s ci.xml");
            }
        });
        assert_success(&mvn, &case);
        let args = fs::read_to_string(root.join("mvnw.args")).unwrap();
        fs::remove_file(root.join("mvnw.args")).unwrap();
        if channel == "maven.config" {
            let given = (args.lines())
                .skip_while(|arg| *arg != "-s")
                .nth(1)
                .map(|path| fs::canonicalize(path).unwrap());
            assert_eq!(given, fs::canonicalize(root.join("ci.xml")).ok(), "{case}");
        }
    }
}

/// The first repository refuses every file (401) and the second serves
/// them. The sync that met the refusals warns `AUTH_FALLBACK` once; the
/// frozen check and `raeva mvn` read the refusals raeva kept, which they
/// were not answered, and do not warn of them.
#[test]
fn a_kept_refusal_warns_only_in_the_sync_that_met_it() {
    let refusing = StubServer::start(|_| Response::new(401, ""));
    let second = repository();
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let root = project.path();
    let declared = |kind: &str| -> String {
        [(&refusing, "refusing"), (&second, "second")]
            .iter()
            .map(|(server, id)| {
                format!(
                    "<{kind}><id>{id}</id><url>http://{}/</url></{kind}>",
                    server.addr()
                )
            })
            .collect()
    };
    fs::write(
        root.join("pom.xml"),
        crate::common::pom(
            "app",
            &format!(
                "<repositories>{}</repositories><pluginRepositories>{}</pluginRepositories>\
                 <dependencies><dependency><groupId>t</groupId><artifactId>lib</artifactId>\
                 <version>1</version></dependency></dependencies>",
                declared("repository"),
                declared("pluginRepository"),
            ),
        ),
    )
    .unwrap();
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    let warned = |output: &Output| {
        let text = stderr(output);
        text.matches("AUTH_FALLBACK").count() + text.matches("LISTING_REPO_SKIPPED").count()
    };
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&sync, "sync --build test");
    assert_eq!(warned(&sync), 1, "{}", stderr(&sync));
    let frozen = raeva_in(root, home.path(), None, &["sync", "--frozen"]);
    assert_success(&frozen, "sync --frozen");
    assert_eq!(warned(&frozen), 0, "{}", stderr(&frozen));
    let mvn = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_success(&mvn, "raeva mvn test");
    assert_eq!(warned(&mvn), 0, "{}", stderr(&mvn));
}

/// How the first of two repositories answers every request, until it
/// answers 404.
#[derive(Clone)]
enum FirstAnswer {
    Status(u16),
    /// No connection: nothing listens at the address.
    Unreachable,
    /// A `Content-Length` past any limit raeva takes.
    Oversized,
    /// A redirect to the second repository, another origin of a plain HTTP
    /// one, which the client refuses.
    Redirect,
}

/// A repository at a loopback address that answers as `answer` says while
/// the flag returned is unset, and 404 after; `second` is the address of
/// the repository a redirect names.
fn first_repository(
    answer: FirstAnswer,
    second: std::net::SocketAddr,
) -> (std::net::SocketAddr, Arc<AtomicBool>) {
    use std::io::Write as _;
    // Unreachable, the port refuses connections, and no other server takes
    // it, until the flag says the repository answers there.
    let listener = match answer {
        FirstAnswer::Unreachable => Err(rv_test_support::net::ClosedPort::bind()),
        _ => Ok(std::net::TcpListener::bind("127.0.0.1:0").unwrap()),
    };
    let addr = match &listener {
        Ok(listener) => listener.local_addr().unwrap(),
        Err(closed) => closed.addr(),
    };
    let absent = Arc::new(AtomicBool::new(false));
    let flag = absent.clone();
    std::thread::spawn(move || {
        let listener = listener.unwrap_or_else(|closed| {
            while !flag.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            closed.listen()
        });
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let head = rv_test_support::http::read_request_head_blocking(&mut stream);
            let head = String::from_utf8_lossy(head.as_deref().unwrap_or_default()).into_owned();
            let path = head.split(' ').nth(1).unwrap_or("/").to_string();
            let empty = |status: &str| {
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            };
            let reply = match (flag.load(Ordering::SeqCst), &answer) {
                (true, _) => empty("404 Not Found"),
                (false, FirstAnswer::Status(code)) => empty(&format!("{code} Failed")),
                (false, FirstAnswer::Unreachable) => unreachable!("nothing listens"),
                (false, FirstAnswer::Oversized) => {
                    "HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\nConnection: close\r\n\r\n"
                        .to_string()
                }
                (false, FirstAnswer::Redirect) => format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{second}{path}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            };
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    (addr, absent)
}

/// A project with a fake Maven wrapper that depends on `t:lib:1` from the
/// repository at `first`, then the one at `second`, which alone serves its
/// plugins, so a resolution asks `first` for one file; and its home.
fn project_past(first: &str, second: std::net::SocketAddr) -> (TempDir, TempDir) {
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        crate::common::pom(
            "app",
            &format!(
                "<repositories><repository><id>first</id><url>{first}/</url></repository>\
                 <repository><id>second</id><url>http://{second}/</url></repository>\
                 </repositories><pluginRepositories><pluginRepository><id>second</id>\
                 <url>http://{second}/</url></pluginRepository></pluginRepositories>\
                 <dependencies><dependency><groupId>t</groupId><artifactId>lib</artifactId>\
                 <version>1</version></dependency></dependencies>"
            ),
        ),
    )
    .unwrap();
    fake_launcher(&project.path().join("mvnw"), "3.9.12", "mvnw");
    (project, TempDir::new().unwrap())
}

/// The first repository answers as `answer` says and the second serves. A
/// check that went on from the first, on an answer the metadata cache does
/// not keep, is not recorded, nor under `--quiet` and `--json` when `quiet`
/// says so: `raeva mvn` checks in full until the first repository answers
/// 404, which the cache keeps, and then takes that check.
fn assert_no_record_past(answer: FirstAnswer, quiet: bool) {
    let reason = match &answer {
        FirstAnswer::Status(code) => format!("HTTP {code}"),
        FirstAnswer::Unreachable => "connection refused".to_string(),
        FirstAnswer::Oversized => "answer too large".to_string(),
        FirstAnswer::Redirect => "cross-origin redirect rejected".to_string(),
    };
    let second = repository();
    let (first, absent) = first_repository(answer, second.addr());
    let (project, home) = project_past(&format!("http://{first}"), second.addr());
    let root = project.path();
    let run = |args: &[&str]| raeva_in(root, home.path(), None, args);
    let sync = run(&["sync", "--build", "test"]);
    assert_success(&sync, "sync --build test");
    assert_eq!(fallbacks(&sync, &reason), 1, "{}", stderr(&sync));
    // Only a repository that did not answer costs a wait to say.
    for said in ["Checking raeva.lock as", "Waiting for `first` took"] {
        assert!(!stderr(&sync).contains(said), "{}", stderr(&sync));
    }
    let modes: &[Option<&str>] = match quiet {
        true => &[None, Some("--quiet"), Some("--json")],
        false => &[None],
    };
    for &mode in modes {
        if let Some(mode) = mode {
            assert_success(&run(&[mode, "mvn", "test"]), &format!("raeva {mode} mvn"));
        }
        let mvn = run(&["-v", "mvn", "test"]);
        assert_success(&mvn, &format!("raeva mvn past the failure after {mode:?}"));
        assert!(!reused(&mvn), "{}", stderr(&mvn));
        assert_checked_past(&mvn, &reason);
    }
    absent.store(true, Ordering::SeqCst);
    let checked = run(&["-v", "mvn", "test"]);
    assert_success(
        &checked,
        "raeva mvn with the first repository answering 404",
    );
    assert!(!reused(&checked), "{}", stderr(&checked));
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn after that check");
    assert!(reused(&mvn), "{}", stderr(&mvn));
}

/// `raeva mvn` warns once that its check went past the first repository,
/// for `reason`, and that it does so on each run.
fn assert_checked_past(mvn: &Output, reason: &str) {
    assert_eq!(fallbacks(mvn, reason), 1, "{}", stderr(mvn));
    assert!(
        stderr(mvn).contains("is made again on each run while `first` fails"),
        "{}",
        stderr(mvn)
    );
}

/// How many lines of `output` warn `REPOSITORY_FALLBACK`, each of which
/// must name the first repository and `reason`.
fn fallbacks(output: &Output, reason: &str) -> usize {
    let said = stderr(output);
    let lines: Vec<&str> = (said.lines())
        .filter(|line| line.contains("REPOSITORY_FALLBACK"))
        .collect();
    for line in &lines {
        assert!(
            line.contains("Repository `first` failed for") && line.contains(&format!("({reason}")),
            "{said}"
        );
    }
    lines.len()
}

#[test]
fn mvn_takes_no_record_of_a_check_past_a_status_but_401_403_and_404() {
    assert_no_record_past(FirstAnswer::Status(500), true);
    for status in [400, 410] {
        assert_no_record_past(FirstAnswer::Status(status), false);
    }
}

#[test]
fn mvn_takes_no_record_of_a_check_past_an_unreachable_repository() {
    assert_no_record_past(FirstAnswer::Unreachable, false);
}

#[test]
fn mvn_takes_no_record_of_a_check_past_an_oversized_answer() {
    assert_no_record_past(FirstAnswer::Oversized, false);
}

#[test]
fn mvn_takes_no_record_of_a_check_past_a_refused_redirect() {
    assert_no_record_past(FirstAnswer::Redirect, false);
}

/// A repository whose connections time out is passed over as one that
/// fails, and a check that passed it over is not recorded either. Its port
/// never answers the TLS handshake, which the connection timeout bounds.
/// Each pass retries it and says when it sends it no more requests, the
/// quieted check of `raeva mvn` too.
#[test]
fn mvn_takes_no_record_of_a_check_past_a_silent_repository() {
    let mute = rv_test_support::net::MutePort::bind();
    check_past_a_silent_repository(&format!("https://{}", mute.addr()), 1);
}

/// [`mvn_takes_no_record_of_a_check_past_a_silent_repository`] past a port
/// that drops each connection attempt, as a host behind a firewall does:
/// the connection itself times out, not a handshake.
#[cfg(target_os = "linux")]
#[test]
fn mvn_takes_no_record_of_a_check_past_a_port_that_drops_connections() {
    let silent = rv_test_support::net::SilentPort::bind();
    check_past_a_silent_repository(&format!("http://{}", silent.addr()), 0);
}

/// The runs of [`mvn_takes_no_record_of_a_check_past_a_silent_repository`]
/// past the repository at `first`, with `retries`.
fn check_past_a_silent_repository(first: &str, retries: usize) {
    let second = repository();
    let (project, home) = project_past(first, second.addr());
    let attempts = match retries {
        0 => "1 attempt".to_string(),
        n => format!("{} attempts", n + 1),
    };
    let repository = format!("repository `first` at {first}");
    let told = format!(
        "No connection to {repository} in {attempts} (connection timed out); going on without it"
    );
    let run = |args: &[&str]| {
        raeva_with(project.path(), home.path(), None, args, |command| {
            command
                .env(rv_repo::CONNECT_TIMEOUT_TEST_ENV, "100")
                .env("RAEVA_RETRIES", retries.to_string());
        })
    };
    // One line for each attempt at the host in each pass, and each
    // request's own only at `-v`; the warning says what the wait cost and
    // how to avoid it.
    let retried = |output: &Output, verbose: bool, passes: usize| {
        let said = stderr(output);
        assert!(said.contains(&told), "{said}");
        let again = format!(
            "No answer from {repository} (connection timed out); trying again, attempt 2 of {}",
            retries + 1
        );
        assert_eq!(
            said.matches(&again).count(),
            passes * usize::from(retries > 0),
            "{said}"
        );
        assert_eq!(
            said.contains("Retrying in"),
            verbose && retries > 0,
            "{said}"
        );
        let warning = (said.lines())
            .find(|line| line.contains("REPOSITORY_FALLBACK"))
            .unwrap_or_else(|| panic!("{said}"));
        let waited = (warning.split("Waiting for `first` took ").nth(1))
            .and_then(|rest| rest.split(' ').next())
            .and_then(|seconds| seconds.parse::<f64>().ok())
            .unwrap_or_else(|| panic!("{warning}"));
        assert!(waited > 0.0, "{warning}");
        assert!(
            warning.contains("take it out of the POM, settings.xml or raeva.toml that declares it"),
            "{warning}"
        );
        assert_eq!(
            warning.contains("RAEVA_RETRIES=0"),
            retries > 0,
            "{warning}"
        );
    };
    let sync = run(&["sync", "--build", "test"]);
    assert_success(&sync, "sync --build test");
    assert_eq!(
        fallbacks(&sync, "connection timed out"),
        1,
        "{}",
        stderr(&sync)
    );
    retried(&sync, false, 2);
    // The check the sync ends with asks the repository again, and says so
    // first; its write-off is a second one.
    let said = stderr(&sync);
    let announced = format!(
        "Checking raeva.lock as 'raeva mvn' does; {repository} did not answer in this run, \
         and the check asks again"
    );
    assert_eq!(said.matches(&announced).count(), 1, "{said}");
    let more = match retries {
        0 => "1 more attempt".to_string(),
        n => format!("{} more attempts", n + 1),
    };
    let again = format!("No connection to {repository} in {more} (connection timed out)");
    let (announced_at, again_at) = (said.find(&announced), said.find(&again));
    assert!(again_at.is_some() && announced_at < again_at, "{said}");
    assert!(
        said.contains(", then checked it as 'raeva mvn' does in "),
        "{said}"
    );
    // Run again in that home, the sync takes the lock it checked without
    // asking anything, and the check, recorded for none, asks the
    // repository: it says what it is before its first line about that.
    let rerun = run(&["sync", "--build", "test"]);
    assert_success(&rerun, "sync --build test, again");
    let said = stderr(&rerun);
    let (check, down) = (
        said.find("Checking raeva.lock as 'raeva mvn' does\n"),
        said.find(&told),
    );
    assert!(check.is_some() && check < down, "{said}");
    assert!(
        said.contains(", then checked it as 'raeva mvn' does in "),
        "{said}"
    );
    // A lock written afresh in a fresh home is checked as `raeva mvn` would,
    // and the JSON gives that check's time.
    fs::remove_file(project.path().join("raeva.lock")).unwrap();
    let fresh = TempDir::new().unwrap();
    let json = raeva_with(
        project.path(),
        fresh.path(),
        None,
        &["--json", "sync", "--build", "test"],
        |command| {
            command
                .env(rv_repo::CONNECT_TIMEOUT_TEST_ENV, "100")
                .env("RAEVA_RETRIES", retries.to_string());
        },
    );
    assert_success(&json, "--json sync --build test");
    assert!(
        !stderr(&json).contains("Checking raeva.lock"),
        "{}",
        stderr(&json)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let warning = (envelope["data"]["warnings"].as_array().unwrap().iter())
        .find(|warning| warning["code"] == "REPOSITORY_FALLBACK")
        .unwrap_or_else(|| panic!("{envelope}"));
    assert_eq!(warning["context"]["skipped"], "first", "{warning}");
    assert!(
        warning["context"]["waited_seconds"]
            .as_f64()
            .unwrap_or_default()
            > 0.0,
        "{warning}"
    );
    assert!(
        envelope["data"]["check_duration_ms"].as_u64().is_some(),
        "{envelope}"
    );
    let quiet = run(&["--quiet", "mvn", "test"]);
    assert_success(&quiet, "raeva --quiet mvn");
    assert!(
        !stderr(&quiet).contains("No connection"),
        "{}",
        stderr(&quiet)
    );
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn past the silent repository");
    assert!(!reused(&mvn), "{}", stderr(&mvn));
    assert_checked_past(&mvn, "connection timed out");
    retried(&mvn, true, 1);
    assert!(
        !stderr(&mvn).contains("Checking raeva.lock as"),
        "{}",
        stderr(&mvn)
    );
}

/// A token in the URL path of a repository that does not answer stays out
/// of what each command prints at default verbosity: the lines and the
/// warning name the repository by its id and its host only.
#[test]
fn a_token_in_the_path_of_a_silent_repository_is_not_shown() {
    const TOKEN: &str = "tok-5e3c7a91d2f0";
    let mute = rv_test_support::net::MutePort::bind();
    let host = format!("https://{}", mute.addr());
    let second = repository();
    let (project, _) = project_past(&format!("{host}/{TOKEN}/maven2"), second.addr());
    let commands: [&[&str]; 4] = [
        &["sync"],
        &["sync", "--frozen"],
        &["sync", "--build", "test"],
        &["mvn", "test"],
    ];
    // Each in a fresh home, so each asks the repository; the lock the first
    // writes stays.
    for args in commands {
        let home = TempDir::new().unwrap();
        let output = raeva_with(project.path(), home.path(), None, args, |command| {
            command
                .env(rv_repo::CONNECT_TIMEOUT_TEST_ENV, "100")
                .env("RAEVA_RETRIES", "1");
        });
        assert_success(&output, &args.join(" "));
        let (out, err) = (String::from_utf8_lossy(&output.stdout), stderr(&output));
        assert!(
            !out.contains(TOKEN) && !err.contains(TOKEN),
            "{args:?}\n{out}\n{err}"
        );
        for told in [
            format!("No answer from repository `first` at {host} (connection timed out)"),
            format!("No connection to repository `first` at {host} in 2 attempts"),
            "Waiting for `first` took ".to_string(),
        ] {
            assert!(err.contains(&told), "{args:?}: {told}\n{err}");
        }
    }
}

/// Two repositories on one host that does not answer wait for it once: the
/// lines are the host's, and each repository's warning gives that one wait
/// as shared with the other, the JSON too, so nothing adds it up twice.
#[test]
fn repositories_on_one_silent_host_share_one_wait() {
    let mute = rv_test_support::net::MutePort::bind();
    let host = format!("https://{}", mute.addr());
    let second = repository();
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        crate::common::pom(
            "app",
            &format!(
                "<repositories><repository><id>dead-a</id><url>{host}/a/</url></repository>\
                 <repository><id>dead-b</id><url>{host}/b/</url></repository>\
                 <repository><id>second</id><url>http://{}/</url></repository>\
                 </repositories><dependencies><dependency><groupId>t</groupId>\
                 <artifactId>lib</artifactId><version>1</version></dependency></dependencies>",
                second.addr()
            ),
        ),
    )
    .unwrap();
    let run = |json: bool| {
        let home = TempDir::new().unwrap();
        let args: &[&str] = match json {
            true => &["--json", "sync"],
            false => &["sync"],
        };
        let output = raeva_with(project.path(), home.path(), None, args, |command| {
            command
                .env(rv_repo::CONNECT_TIMEOUT_TEST_ENV, "100")
                .env("RAEVA_RETRIES", "0");
        });
        assert_success(&output, &format!("{args:?}"));
        fs::remove_file(project.path().join("raeva.lock")).unwrap();
        output
    };
    let sync = run(false);
    let said = stderr(&sync);
    assert_eq!(said.matches("No connection to ").count(), 1, "{said}");
    // `dead-b` is first asked once `dead-a` was written off.
    assert!(
        said.contains(&format!(
            "No connection to repository `dead-a` at {host} in 1 attempt (connection timed out)"
        )),
        "{said}"
    );
    let shared = |of: &str, with: &str| {
        let warning = (said.lines())
            .find(|line| line.contains(&format!("Repository `{of}` failed")))
            .unwrap_or_else(|| panic!("{said}"));
        let note = format!(" Waiting for its host {host} took ");
        assert!(warning.contains(&note), "{warning}");
        assert!(
            warning.contains(&format!(" s of this run, one wait shared with `{with}`: ")),
            "{warning}"
        );
    };
    shared("dead-a", "dead-b");
    shared("dead-b", "dead-a");
    let json = run(true);
    let envelope: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let waits: Vec<(serde_json::Value, serde_json::Value)> =
        (envelope["data"]["warnings"].as_array().unwrap().iter())
            .filter(|warning| warning["code"] == "REPOSITORY_FALLBACK")
            .map(|warning| {
                let context = &warning["context"];
                (
                    context["waited_host"].clone(),
                    context["waited_seconds"].clone(),
                )
            })
            .collect();
    assert_eq!(waits.len(), 2, "{envelope}");
    assert_eq!(waits[0], waits[1], "{envelope}");
    assert_eq!(waits[0].0, host.as_str(), "{envelope}");
    // One wait within the run, not one per repository.
    let (waited, run) = (
        waits[0].1.as_f64().unwrap_or_default(),
        envelope["data"]["duration_ms"].as_f64().unwrap_or_default() / 1000.0,
    );
    assert!(waited > 0.0 && waited <= run.max(0.1), "{envelope}");
}

/// A check that takes the record of an earlier full check, and restores a
/// file that left the store past a repository that now fails, says that the
/// earlier check stands, not that it checks again on each run.
#[test]
fn a_restore_under_a_standing_check_says_the_check_stands() {
    let gone = Arc::new(AtomicBool::new(false));
    let failing = gone.clone();
    let first = StubServer::start(move |request| match failing.load(Ordering::SeqCst) {
        true => Response::new(410, ""),
        false => serve(request, None, |_| (JAR, true), |_| false),
    });
    let second = repository();
    let (project, home) = project_past(&format!("http://{}", first.addr()), second.addr());
    let run = |args: &[&str]| raeva_in(project.path(), home.path(), None, args);
    assert_success(&run(&["sync", "--build", "test"]), "sync --build test");
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn");
    assert!(reused(&mvn), "{}", stderr(&mvn));

    gone.store(true, Ordering::SeqCst);
    let jar = sha256_hex(JAR);
    let mut dirs = vec![home.path().to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for path in fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
        {
            if path.is_dir() {
                dirs.push(path);
            } else if path.file_name().is_some_and(|name| name == jar.as_str()) {
                fs::remove_file(&path).unwrap();
            }
        }
    }
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn restoring past a 410");
    assert!(reused(&mvn), "{}", stderr(&mvn));
    assert_eq!(fallbacks(&mvn, "HTTP 410"), 1, "{}", stderr(&mvn));
    assert!(
        stderr(&mvn).contains("the full check of raeva.lock made here before stands")
            && !stderr(&mvn).contains("made again on each run"),
        "{}",
        stderr(&mvn)
    );
}

/// A 401 straight from the first repository is kept, so the check past it
/// is recorded as the sync makes it.
#[test]
fn mvn_takes_the_record_of_a_check_past_a_kept_refusal() {
    let second = repository();
    let (first, _) = first_repository(FirstAnswer::Status(401), second.addr());
    let (project, home) = project_past(&format!("http://{first}"), second.addr());
    let root = project.path();
    let run = |args: &[&str]| raeva_in(root, home.path(), None, args);
    assert_success(&run(&["sync", "--build", "test"]), "sync --build test");
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn past a kept 401");
    assert!(reused(&mvn), "{}", stderr(&mvn));
}

/// Each command that reads raeva.lock against the store records the use,
/// with the files the lock pins, so `raeva store gc` keeps them: the sync
/// that writes the lock, a plain sync that keeps it, a frozen check and a
/// build.
#[test]
fn each_command_on_the_lock_records_its_use() {
    let server = repository();
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let root = project.path();
    fs::write(
        root.join("pom.xml"),
        crate::common::pom(
            "app",
            &format!(
                "<repositories><repository><id>repo</id><url>http://{}/</url></repository>\
                 </repositories><pluginRepositories><pluginRepository><id>repo</id>\
                 <url>http://{}/</url></pluginRepository></pluginRepositories>\
                 <dependencies><dependency><groupId>t</groupId><artifactId>lib</artifactId>\
                 <version>1</version></dependency></dependencies>",
                server.addr(),
                server.addr()
            ),
        ),
    )
    .unwrap();
    fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
    let index = home.path().join("store").join("index.sqlite");
    let uses = || -> Vec<(Vec<u8>, String, i64)> {
        let conn = rusqlite::Connection::open(&index).unwrap();
        let mut rows = conn
            .prepare("SELECT project_dir, lock_name, used_at FROM lock_uses")
            .unwrap();
        (rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let age = || {
        let conn = rusqlite::Connection::open(&index).unwrap();
        conn.execute("UPDATE lock_uses SET used_at = 1", [])
            .unwrap();
    };
    let sync = raeva_in(root, home.path(), None, &["sync", "--build", "test"]);
    assert_success(&sync, "sync --build test");
    let project_dir = dunce::canonicalize(root).unwrap();
    let recorded = uses();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    #[cfg(unix)]
    let kept = std::os::unix::ffi::OsStrExt::as_bytes(project_dir.as_os_str()).to_vec();
    #[cfg(windows)]
    let kept: Vec<u8> = std::os::windows::ffi::OsStrExt::encode_wide(project_dir.as_os_str())
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(recorded[0].0, kept);
    assert_eq!(recorded[0].1, "raeva.lock");

    let lock = rv_lock::Lockfile::read(&root.join("raeva.lock")).unwrap();
    let pinned: std::collections::BTreeSet<String> = (lock.store_pins().into_iter())
        .map(|(_, pin)| pin.to_string())
        .collect();
    assert!(pinned.len() > 2, "{pinned:?}");
    let held = {
        let conn = rusqlite::Connection::open(&index).unwrap();
        let mut rows = conn
            .prepare("SELECT blob_id FROM pin_sets JOIN lock_uses USING (pin_set)")
            .unwrap();
        (rows.query_map([], |row| row.get::<_, String>(0)))
            .unwrap()
            .map(Result::unwrap)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(held, pinned);

    for args in [&["sync"][..], &["sync", "--frozen"], &["mvn", "test"]] {
        age();
        let output = raeva_in(root, home.path(), None, args);
        assert_success(&output, &args.join(" "));
        let recorded = uses();
        assert_eq!(recorded.len(), 1, "{args:?}: {recorded:?}");
        assert!(recorded[0].2 > 1, "{args:?} recorded no use");
    }
}

/// What `raeva -v mvn` said of its check of raeva.lock: true where it took
/// this home's full check of the same lock and inputs, false where it ran
/// the full check. A run that says neither fails the test.
fn reused(output: &Output) -> bool {
    let said = stderr(output);
    let reused = said.contains("raeva.lock was checked here in full for these inputs");
    assert_ne!(
        reused,
        said.contains("raeva.lock is checked in full: "),
        "{said}"
    );
    reused
}

/// The plugin project with a module dependency, `t:lib:1`, too.
fn dependency_project() -> (StubServer, TempDir, TempDir) {
    let (server, project, home) = wrapped_project();
    let pom = project.path().join("pom.xml");
    let text = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        text.replace(
            "<packaging>pom</packaging>",
            "<packaging>pom</packaging><dependencies><dependency><groupId>t</groupId>\
             <artifactId>lib</artifactId><version>1</version></dependency></dependencies>",
        ),
    )
    .unwrap();
    (server, project, home)
}

/// `raeva sync --build test` in `root`.
fn lock_build(root: &Path, home: &Path) {
    assert_success(
        &raeva_in(root, home, None, &["sync", "--build", "test"]),
        "sync --build",
    );
}

/// [`dependency_project`] locked by `raeva sync --build`, which checks the
/// lock it wrote in full, with a `raeva mvn` that took the record of that
/// check.
fn checked_project() -> (StubServer, TempDir, TempDir) {
    let (server, project, home) = dependency_project();
    let root = project.path();
    lock_build(root, home.path());
    let first = raeva_in(root, home.path(), None, &["-v", "mvn", "test"]);
    assert_success(&first, "first raeva mvn");
    assert!(reused(&first), "{}", stderr(&first));
    fs::remove_file(root.join("mvnw.args")).unwrap();
    (server, project, home)
}

/// `settings` with a server entry for the stub's id, with `password`.
fn with_credential(settings: &str, password: &str) -> String {
    settings.replace(
        "</settings>",
        &format!(
            "<servers><server><id>stub</id><username>u</username>\
             <password>{password}</password></server></servers></settings>"
        ),
    )
}

/// `raeva mvn` resolves nothing for a lock this home checked in full as it
/// reads, against the same inputs; `sync --frozen` resolves every time,
/// and its check counts for `raeva mvn` unless it accepted files without
/// checksums.
#[test]
fn mvn_resolves_nothing_for_a_lock_this_home_checked_and_sync_frozen_does() {
    let (_server, project, home) = dependency_project();
    let root = project.path();
    let run = |args: &[&str]| raeva_in(root, home.path(), None, args);
    lock_build(root, home.path());
    // Settings no full check read.
    let settings = home.path().join(".m2/settings.xml");
    let original = fs::read_to_string(&settings).unwrap();
    fs::write(&settings, with_credential(&original, "p1")).unwrap();
    let lenient = run(&["sync", "--frozen", "--allow-missing-checksums"]);
    assert_success(&lenient, "sync --frozen --allow-missing-checksums");
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn after a lenient check");
    assert!(!reused(&mvn), "{}", stderr(&mvn));

    fs::write(&settings, with_credential(&original, "p2")).unwrap();
    for _ in 0..2 {
        let frozen = run(&["-v", "sync", "--frozen"]);
        assert_success(&frozen, "sync --frozen");
        let said = stderr(&frozen);
        assert!(said.contains("Resolving dependencies..."), "{said}");
        assert!(!said.contains("raeva.lock was checked here"), "{said}");
    }
    for _ in 0..2 {
        let mvn = run(&["-v", "mvn", "test"]);
        assert_success(&mvn, "raeva mvn after sync --frozen");
        assert!(reused(&mvn), "{}", stderr(&mvn));
        assert!(root.join("mvnw.args").exists(), "Maven did not run");
        fs::remove_file(root.join("mvnw.args")).unwrap();
    }

    // A row another run wrote since, as a listing a resolution reads.
    let cache = rusqlite::Connection::open(home.path().join("metadata.db")).unwrap();
    let written = cache
        .execute(
            "UPDATE pom_cache SET fetched_at = CAST(strftime('%s', 'now') AS INTEGER) + 5",
            [],
        )
        .unwrap();
    assert!(written > 0);
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn after the cache changed");
    assert!(!reused(&mvn), "{}", stderr(&mvn));
    assert!(
        stderr(&mvn).contains("the metadata cache changed since its last full check"),
        "{}",
        stderr(&mvn)
    );
}

/// A repository in a directory is read as it is now, so `raeva mvn` checks
/// a project that declares one in full every time.
#[test]
fn mvn_checks_in_full_a_project_with_a_repository_on_this_file_system() {
    let (_server, project, home) = dependency_project();
    let root = project.path();
    let pom = root.join("pom.xml");
    let text = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        text.replace(
            "<packaging>pom</packaging>",
            "<packaging>pom</packaging><repositories><repository><id>here</id>\
             <url>file:///${project.basedir}/repo</url></repository></repositories>",
        ),
    )
    .unwrap();
    let run = |args: &[&str]| raeva_in(root, home.path(), None, args);
    lock_build(root, home.path());
    for _ in 0..2 {
        let mvn = run(&["-v", "mvn", "test"]);
        assert_success(&mvn, "raeva mvn");
        assert!(!reused(&mvn), "{}", stderr(&mvn));
    }
    assert!(stderr(&run(&["-v", "mvn", "test"])).contains("a repository is on this file system"));
}

/// What the stub repository serves as the POM of `t:lib:<version>`.
fn lib_pom(version: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
         <artifactId>lib</artifactId><version>{version}</version>\
         <packaging>maven-plugin</packaging></project>"
    )
}

/// A raeva.lock edited after its full check, to pin `t:lib:2`, which the
/// POM does not ask for, with its inputs as they were, is checked in full
/// and refused before Maven starts, though this home recorded it as kept,
/// as a plain sync does without resolving it again.
#[test]
fn mvn_refuses_a_lock_edited_since_its_check_that_a_plain_sync_kept() {
    let (_server, project, home) = checked_project();
    let root = project.path();
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let (one, two) = (
        sha256_hex(lib_pom("1").as_bytes()),
        sha256_hex(lib_pom("2").as_bytes()),
    );
    let row = lock.find("artifact = \"lib\"\nversion = \"1\"").unwrap();
    let edited = format!(
        "{}{}",
        &lock[..row],
        lock[row..].replacen("version = \"1\"", "version = \"2\"", 1)
    )
    .replacen(&one, &two, 1)
    .replacen("t:lib:1\\t", "t:lib:2\\t", 1);
    assert_eq!(
        edited.matches("\"2\"").count(),
        lock.matches("\"2\"").count() + 1
    );
    fs::write(root.join("raeva.lock"), &edited).unwrap();
    // The record a plain sync that keeps the lock leaves: its bytes, for
    // the platform, from no full check.
    let cache = rusqlite::Connection::open(home.path().join("metadata.db")).unwrap();
    let (project_key, platforms): (String, String) = cache
        .query_row("SELECT project, platforms FROM checked_locks", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert!(
        platforms.lines().any(|line| line.starts_with("full ")),
        "{platforms}"
    );
    let kept: Vec<&str> = (platforms.lines())
        .filter(|line| !line.starts_with("full "))
        .collect();
    cache
        .execute(
            "UPDATE checked_locks SET sha256 = ?1, platforms = ?2 WHERE project = ?3",
            [
                &sha256_hex(edited.as_bytes()),
                &kept.join("\n"),
                &project_key,
            ],
        )
        .unwrap();

    let mvn = raeva_in(root, home.path(), None, &["-v", "mvn", "test"]);
    assert_status(&mvn, 7, "raeva mvn on an edited lock");
    assert!(!reused(&mvn), "{}", stderr(&mvn));
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
    let frozen = raeva_in(root, home.path(), None, &["sync", "--frozen"]);
    assert_status(&frozen, 7, "sync --frozen on the edited lock");
    assert_eq!(fs::read_to_string(root.join("raeva.lock")).unwrap(), edited);
}

/// A `-D`, `-P` or `-s` option, a mirror or a credential a full check of
/// the lock did not run with takes the full check once, which then counts
/// for that combination.
#[test]
fn mvn_checks_in_full_once_for_other_options_mirrors_or_credentials() {
    let (server, project, home) = checked_project();
    let root = project.path();
    let settings = home.path().join(".m2/settings.xml");
    let original = fs::read_to_string(&settings).unwrap();
    let url = format!("http://{}/", server.addr());
    let other = repository();
    let other_url = format!("http://{}/", other.addr());
    let server_entry = |password: &str| with_credential(&original, password);
    let copy = root.join("settings copy.xml");
    fs::write(&copy, &original).unwrap();
    let copy = copy.display().to_string();
    let changes: [(&str, Option<String>, Vec<&str>); 8] = [
        ("a -D", None, vec!["-Dnote=1"]),
        ("a -D value", None, vec!["-Dnote=2"]),
        ("a -P", None, vec!["-Pnone"]),
        ("a -s", None, vec!["-s", &copy]),
        ("a credential", Some(server_entry("p1")), vec![]),
        ("a password", Some(server_entry("p2")), vec![]),
        (
            "a mirror URL",
            Some(original.replace(&url, &other_url)),
            vec![],
        ),
        (
            "a mirror id",
            Some(original.replace("<id>stub</id>", "<id>other</id>")),
            vec![],
        ),
    ];
    for (change, written, options) in changes {
        if let Some(text) = written {
            fs::write(&settings, text).unwrap();
        }
        let args = [&["-v", "mvn"][..], &options, &["test"]].concat();
        let full = raeva_in(root, home.path(), None, &args);
        assert_success(&full, &format!("raeva mvn after {change}"));
        assert!(!reused(&full), "{change}: {}", stderr(&full));
        let again = raeva_in(root, home.path(), None, &args);
        assert_success(&again, &format!("raeva mvn again after {change}"));
        assert!(reused(&again), "{change}: {}", stderr(&again));
    }
}

/// A lock that a change of the POM, of the inputs the build reads, given
/// as `-D` or in `.mvn/maven.config`, or of the Maven that runs makes
/// stale is refused before Maven starts, after `raeva mvn` took its record.
#[test]
fn mvn_refuses_a_lock_a_change_made_stale_after_it_took_the_record() {
    let (_server, project, home) = checked_project();
    let root = project.path();
    let refused = |args: &[&str], what: &str| {
        let mvn = raeva_in(root, home.path(), None, args);
        assert_status(&mvn, 7, what);
        assert!(
            !stderr(&mvn).contains("raeva.lock was checked here"),
            "{what}: {}",
            stderr(&mvn)
        );
        assert!(!root.join("mvnw.args").exists(), "{what}: Maven ran");
    };

    refused(
        &["-v", "mvn", "-Dext.version=3", "test"],
        "a -D the build reads",
    );

    let config = root.join(".mvn/maven.config");
    fs::write(&config, "-Dext.version=3\n").unwrap();
    refused(&["-v", "mvn", "test"], "a changed .mvn/maven.config");
    fs::write(&config, "-Dext.version=2\n").unwrap();

    let pom_path = root.join("pom.xml");
    let pom = fs::read_to_string(&pom_path).unwrap();
    fs::write(
        &pom_path,
        pom.replace(
            "<version>1</version></dependency>",
            "<version>3</version></dependency>",
        ),
    )
    .unwrap();
    refused(&["-v", "mvn", "test"], "a changed POM");
    fs::write(&pom_path, &pom).unwrap();

    let maven = root.join("maven 3.9.12");
    fs::remove_dir_all(&maven).unwrap();
    write_maven_home(&maven, "3.9.12", "3.9.12", b"patched");
    refused(&["-v", "mvn", "test"], "other jars of Maven 3.9.12");
}

/// A `raeva mvn` started right after the sync that wrote raeva.lock, or
/// right after another `raeva mvn`, takes the record of the full check
/// before it, however soon it starts.
#[test]
fn mvn_takes_the_record_of_the_check_just_before_it() {
    for _ in 0..5 {
        let (_server, project, home) = dependency_project();
        let root = project.path();
        let run = |args: &[&str]| raeva_in(root, home.path(), None, args);
        assert_success(&run(&["sync", "--build", "test"]), "sync --build");
        for again in ["first", "second", "third"] {
            let mvn = run(&["-v", "mvn", "test"]);
            assert_success(&mvn, &format!("{again} raeva mvn"));
            assert!(reused(&mvn), "{again}: {}", stderr(&mvn));
        }
        // A `raeva mvn` that checked in full, for an option no check had.
        let checked = run(&["-v", "mvn", "-Dnote=1", "test"]);
        assert_success(&checked, "raeva mvn -Dnote=1");
        assert!(!reused(&checked), "{}", stderr(&checked));
        let mvn = run(&["-v", "mvn", "-Dnote=1", "test"]);
        assert_success(&mvn, "raeva mvn -Dnote=1 again");
        assert!(reused(&mvn), "{}", stderr(&mvn));
    }
}

/// A plain `raeva sync` that resolved raeva.lock and every plugin table in
/// it is a full check of the lock it wrote, which `raeva mvn` takes.
#[test]
fn mvn_takes_the_record_of_the_sync_that_resolved_the_lock() {
    let (_server, project, home) = checked_project();
    let root = project.path();
    // Settings no full check read.
    let settings = home.path().join(".m2/settings.xml");
    let original = fs::read_to_string(&settings).unwrap();
    fs::write(&settings, with_credential(&original, "p1")).unwrap();
    let run = |args: &[&str]| raeva_in(root, home.path(), None, args);
    // Other goals, for which the plugin tables are resolved again.
    let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
    let goals = toml.replace("lock = true\n", "lock = true\ngoals = [\"clean\"]\n");
    assert_ne!(goals, toml);
    fs::write(root.join("raeva.toml"), goals).unwrap();
    assert_success(&run(&["sync"]), "sync");
    let mvn = run(&["-v", "mvn", "test"]);
    assert_success(&mvn, "raeva mvn after sync");
    assert!(reused(&mvn), "{}", stderr(&mvn));
}

/// `raeva sync --build --record` ends with the frozen check of the lock its
/// recorded build rewrote, which `raeva mvn` with the same options takes.
#[test]
fn mvn_takes_the_record_of_the_check_sync_build_record_ends_with() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let failure = tool_failure(home.path());
    let run = |args: &[&str]| {
        raeva_with(root, home.path(), None, args, |command| {
            command.env("TOOL", &failure);
        })
    };
    let recorded = run(&["sync", "-DskipTests", "--build", "package", "--record"]);
    assert_success(&recorded, "sync --build --record");
    assert!(
        !stderr(&recorded).contains("FROZEN_CHECK_FAILED"),
        "{}",
        stderr(&recorded)
    );
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    assert!(lock.contains("role = \"record\""), "{lock}");
    assert!(lock.contains("t:tool:1"), "{lock}");
    let mvn = run(&["-v", "mvn", "-DskipTests", "package"]);
    assert_success(&mvn, "raeva mvn after sync --build --record");
    assert!(reused(&mvn), "{}", stderr(&mvn));
}

/// In a home that never checked the project, a sync that resolves
/// raeva.lock to the bytes it holds, as a SNAPSHOT due for a check makes
/// it, is the check `raeva mvn` makes, and is recorded: `sync --build` ends
/// with no check of its own, and a plain sync records it as well. Once a
/// new SNAPSHOT build changes the lock, the plugin tables kept from the old
/// one were checked for that lock only, and neither sync records.
#[test]
fn a_new_home_records_the_resolution_of_an_unchanged_lock() {
    let build = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let deployed = build.clone();
    let dir = "/t/s/1.0-SNAPSHOT";
    let server = StubServer::start(move |request| {
        if request.path.starts_with(dir) {
            let n = deployed.load(Ordering::SeqCst);
            let snapshot = format!("1.0-20260101.12000{n}-{n}");
            let metadata = format!(
                "<metadata><groupId>t</groupId><artifactId>s</artifactId>\
                 <version>1.0-SNAPSHOT</version><versioning><snapshot>\
                 <timestamp>20260101.12000{n}</timestamp><buildNumber>{n}</buildNumber>\
                 </snapshot><lastUpdated>2026010112000{n}</lastUpdated><snapshotVersions>\
                 <snapshotVersion><extension>jar</extension><value>{snapshot}</value>\
                 </snapshotVersion><snapshotVersion><extension>pom</extension>\
                 <value>{snapshot}</value></snapshotVersion></snapshotVersions></versioning>\
                 </metadata>"
            );
            return crate::common::with_sha256(
                &request.path,
                [
                    (format!("{dir}/maven-metadata.xml"), metadata),
                    (
                        format!("{dir}/s-{snapshot}.pom"),
                        "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
                         <artifactId>s</artifactId><version>1.0-SNAPSHOT</version></project>"
                            .to_string(),
                    ),
                    (
                        format!("{dir}/s-{snapshot}.jar"),
                        "snapshot jar".to_string(),
                    ),
                ],
            );
        }
        // A plain sync reads the Maven release's data from its jars.
        let path = request.path.trim_start_matches('/');
        let file = path.strip_suffix(".sha256").unwrap_or(path);
        match crate::maven_releases::maven_release_jar(file) {
            Some(jar) if file == path => Response::new(200, jar),
            Some(jar) => Response::new(200, sha256_hex(&jar)),
            None => serve(request, None, |_| (JAR, true), |_| false),
        }
    });
    let syncs = [&["-v", "sync", "--build", "test"][..], &["-v", "sync"]];
    for (args, moved) in syncs
        .into_iter()
        .flat_map(|args| [(args, false), (args, true)])
    {
        build.store(1, Ordering::SeqCst);
        let (project, home) = plugin_project(&format!("http://{}/", server.addr()));
        let root = project.path();
        fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
        replace_in(
            &root.join("pom.xml"),
            "<packaging>pom</packaging>",
            "<packaging>pom</packaging><repositories><repository><id>snapshots</id>\
             <url>http://snapshots.invalid/</url><snapshots><enabled>true</enabled>\
             </snapshots></repository></repositories><dependencies><dependency>\
             <groupId>t</groupId><artifactId>s</artifactId><version>1.0-SNAPSHOT</version>\
             </dependency></dependencies>",
        );
        assert_success(
            &raeva_in(root, home.path(), None, &["sync", "--build", "test"]),
            "sync --build test",
        );
        let lock = fs::read(root.join("raeva.lock")).unwrap();
        let new = TempDir::new().unwrap();
        fs::create_dir_all(new.path().join(".m2")).unwrap();
        fs::copy(
            home.path().join(".m2/settings.xml"),
            new.path().join(".m2/settings.xml"),
        )
        .unwrap();
        if moved {
            build.store(2, Ordering::SeqCst);
        }
        let synced = raeva_in(root, new.path(), None, args);
        assert_success(&synced, &args.join(" "));
        let said = stderr(&synced);
        assert!(said.contains("Resolved"), "{said}");
        let closing_check = said.contains("mode=\"frozen\"");
        assert_eq!(closing_check, moved && args.contains(&"--build"), "{said}");
        assert_eq!(fs::read(root.join("raeva.lock")).unwrap() != lock, moved);
        let mvn = raeva_in(root, new.path(), None, &["-v", "mvn", "test"]);
        assert_success(&mvn, "raeva mvn");
        // The closing check of `sync --build` records the changed lock.
        let recorded = !moved || args.contains(&"--build");
        assert_eq!(reused(&mvn), recorded, "{args:?} {moved}: {}", stderr(&mvn));
    }
}

/// A `raeva sync --build` that resolved only another machine's platform
/// still ends with the check, which refuses a lock without this machine's.
#[test]
fn sync_build_of_another_platform_warns_that_the_check_refuses_it() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let host = std::env::consts::OS;
    let other = match host {
        "windows" => "linux-x86_64",
        _ => "windows-x86_64",
    };
    let synced = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "--build", "test", "--platforms", other],
    );
    assert_success(&synced, "sync --build --platforms");
    let said = stderr(&synced);
    assert!(
        said.contains("warning: FROZEN_CHECK_FAILED: raeva sync --frozen would refuse"),
        "{said}"
    );
}

/// A lock the check `raeva sync --build` ends with refuses, here as the
/// recorded build changed the POM, is a warning with the check's first
/// line, in `--json` too, and the sync's exit status stays.
#[test]
fn sync_build_warns_when_its_end_check_refuses_the_lock() {
    for json in [false, true] {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        let moved = pom.replace(
            "</project>",
            "<dependencies><dependency><groupId>t</groupId><artifactId>added</artifactId>\
             <version>1</version></dependency></dependencies></project>",
        );
        assert_ne!(moved, pom);
        FakeMaven::maven("mvnw", "3.9.12")
            .then(rv_test_support::launcher::Step::Write(
                root.join("pom.xml").display().to_string(),
                moved,
            ))
            .write(&root.join("mvnw"));
        let mut args = vec!["sync", "--build", "package", "--record"];
        if json {
            args.insert(0, "--json");
        }
        let synced = raeva_in(root, home.path(), None, &args);
        assert_success(&synced, &format!("sync --build --record, json {json}"));
        let said = "raeva sync --frozen would refuse the raeva.lock this sync wrote: ";
        let warned: Vec<String> = match json {
            true => {
                let envelope: serde_json::Value = serde_json::from_slice(&synced.stdout).unwrap();
                (envelope["data"]["warnings"]
                    .as_array()
                    .into_iter()
                    .flatten())
                .filter(|warning| warning["code"] == "FROZEN_CHECK_FAILED")
                .map(|warning| warning["message"].as_str().unwrap_or_default().to_string())
                .collect()
            }
            false => (stderr(&synced).lines())
                .filter_map(|line| line.strip_prefix("warning: FROZEN_CHECK_FAILED: "))
                .map(str::to_string)
                .collect(),
        };
        assert_eq!(warned.len(), 1, "json {json}: {}", stderr(&synced));
        assert!(
            warned[0].starts_with(said) && warned[0].contains("raeva.lock is out of date"),
            "json {json}: {}",
            warned[0]
        );
        assert!(
            !warned[0].contains('\n')
                && warned[0].ends_with("change (raeva sync --frozen gives the rest)"),
            "{}",
            warned[0]
        );
        // The headline says the check refused the lock, with its time, and
        // asks no one to commit it.
        match json {
            true => {
                let envelope: serde_json::Value = serde_json::from_slice(&synced.stdout).unwrap();
                assert!(
                    envelope["data"]["check_duration_ms"].as_u64().is_some(),
                    "{envelope}"
                );
            }
            false => {
                let said = stderr(&synced);
                let headline = (said.lines())
                    .find(|line| line.starts_with("Resolved "))
                    .unwrap_or_else(|| panic!("{said}"));
                assert!(
                    headline.contains(
                        " and wrote raeva.lock, but the check as 'raeva mvn' does refused it in "
                    ),
                    "{said}"
                );
                assert!(!said.contains("Commit raeva.lock"), "{said}");
            }
        }
    }
}

/// A raeva.lock edited by hand since its check, with the POMs as they
/// were, is refused before Maven starts, and `raeva mvn` says the lock
/// changed, not the POMs, with no advice to lock plugins it locks.
#[test]
fn mvn_says_raeva_lock_changed_for_a_lock_edited_since_its_check() {
    let (_server, project, home) = checked_project();
    let root = project.path();
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let ids = lock.find("\n[metadata]\n").expect(&lock);
    let id = ids + lock[ids..].find("\\tcentral\"").expect(&lock) + "\\tcentral".len();
    let edited = format!("{}-edited{}", &lock[..id], &lock[id..]);
    fs::write(root.join("raeva.lock"), &edited).unwrap();
    let mvn = raeva_in(root, home.path(), None, &["-v", "mvn", "test"]);
    assert_status(&mvn, 7, "raeva mvn on an edited lock");
    let said = stderr(&mvn);
    assert!(
        said.contains(
            "raeva.lock is checked in full: raeva.lock was changed since raeva checked it"
        ),
        "{said}"
    );
    assert!(
        !said.contains("To lock the plugins of this build"),
        "{said}"
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// Another JDK, raeva binary, `MAVEN_OPTS` or proxy than the full check's
/// takes the full check once, which then counts for it.
#[test]
fn mvn_checks_in_full_once_for_another_jdk_raeva_maven_opts_or_proxy() {
    let (_server, project, home) = checked_project();
    let (root, home) = (project.path(), home.path());
    let jdk = |version: &str| {
        let jdk = home.join(format!("jdk-{version}"));
        fs::create_dir_all(&jdk).unwrap();
        fs::write(jdk.join("release"), format!("JAVA_VERSION=\"{version}\"\n")).unwrap();
        jdk
    };
    let (jdk_a, jdk_b) = (jdk("21.0.9"), jdk("17.0.2"));
    let copied = home.join(format!("raeva copy{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_raeva"), &copied).unwrap();
    let options = raeva_command(root, home)
        .get_envs()
        .find(|(name, _)| *name == "MAVEN_OPTS")
        .and_then(|(_, value)| value)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let settings = home.join(".m2/settings.xml");
    let original = fs::read_to_string(&settings).unwrap();
    let proxied = original.replace(
        "</settings>",
        "<proxies><proxy><id>p</id><active>true</active><protocol>http</protocol>\
         <host>127.0.0.1</host><port>9</port><nonProxyHosts>127.0.0.1|localhost</nonProxyHosts>\
         </proxy></proxies></settings>",
    );
    let cases = [
        ("a JDK", Some(("JAVA_HOME", jdk_a.display().to_string()))),
        (
            "another JDK",
            Some(("JAVA_HOME", jdk_b.display().to_string())),
        ),
        (
            "MAVEN_OPTS",
            Some(("MAVEN_OPTS", format!("{options} -Dnote=1"))),
        ),
        ("a proxy", None),
        ("a copy of raeva", None),
    ];
    for (change, env) in cases {
        if change == "a proxy" {
            fs::write(&settings, &proxied).unwrap();
        }
        for (run, take) in [("first", false), ("second", true)] {
            let base = raeva_command(root, home);
            let mut command = Command::new(match change {
                "a copy of raeva" => copied.as_os_str(),
                _ => base.get_program(),
            });
            for (name, value) in base.get_envs() {
                match value {
                    Some(value) => command.env(name, value),
                    None => command.env_remove(name),
                };
            }
            if let Some((name, value)) = &env {
                command.env(name, value);
            }
            let mvn = (command.args(base.get_args()).args(["-v", "mvn", "test"]))
                .output()
                .unwrap();
            assert_success(&mvn, &format!("{run} raeva mvn with {change}"));
            assert_eq!(reused(&mvn), take, "{run} with {change}: {}", stderr(&mvn));
        }
    }
}

/// `[plugins] mvn` names the launcher of `raeva mvn` and `raeva sync
/// --build` with `lock = true` alone, as of a recorded build.
#[test]
fn mvn_runs_the_launcher_plugins_names_without_a_recording() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    fake_launcher(&root.join("build/mvn"), "3.9.12", "built");
    fs::write(
        root.join("raeva.toml"),
        "[plugins]\nlock = true\nmvn = './build/mvn'\n",
    )
    .unwrap();
    lock_build(root, home.path());
    fs::remove_file(root.join("build/built.version")).unwrap();
    let mvn = raeva_in(root, home.path(), None, &["mvn", "test"]);
    assert_success(&mvn, "raeva mvn with [plugins] mvn");
    assert!(root.join("build/built.args").exists(), "{}", stderr(&mvn));
    assert!(root.join("build/built.version").exists(), "not probed");
    for wrapper in ["mvnw.args", "mvnw.version"] {
        assert!(!root.join(wrapper).exists(), "the wrapper ran: {wrapper}");
    }
}

/// Maven 3.9.12 and 3.10.0 write `--version`'s report to the log file
/// `--log-file` in `.mvn/maven.config` names, replacing it, unless the
/// command line gives one of its own: raeva's probe reads the version
/// from its own and leaves the project's log file as it was.
#[test]
fn the_version_probe_reads_its_own_log_file_and_leaves_the_project_s() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let config = root.join(".mvn/maven.config");
    let written = fs::read_to_string(&config).unwrap_or_default();
    fs::write(&config, format!("{written}--log-file=build.log\n")).unwrap();
    fs::write(root.join("build.log"), "the last build\n").unwrap();
    lock_build(root, home.path());
    assert_eq!(
        fs::read_to_string(root.join("build.log")).unwrap(),
        "the last build\n"
    );
}

/// A save of raeva.toml made while `raeva sync --build` waits for the
/// launcher's `--version`, which a wrapper's first download makes slow,
/// is kept, and the sync says to run it again.
#[test]
fn sync_build_keeps_a_save_of_raeva_toml_made_during_the_version_probe() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let sync = raeva_with(
        root,
        home.path(),
        None,
        &["sync", "--build", "test"],
        |command| {
            command.env("VERSION_WRITES", "raeva.toml=# mine\n");
        },
    );
    assert_status(&sync, 3, "a save during the probe");
    assert!(
        stderr(&sync).contains("changed while raeva sync --build ran"),
        "{}",
        stderr(&sync)
    );
    assert_eq!(
        fs::read_to_string(root.join("raeva.toml")).unwrap(),
        "# mine\n"
    );
}

/// raeva reads at most a megabyte of each output of `--version`: a
/// launcher that never stops writing fails the probe, and raeva says so.
/// (Unbounded, raeva held it all, about 2 GB a second, until the probe's
/// timeout.)
#[cfg(unix)]
#[test]
fn the_version_probe_stops_reading_a_launcher_that_never_stops_writing() {
    use std::os::unix::fs::PermissionsExt;
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let mvnw = root.join("mvnw");
    fs::write(&mvnw, "#!/bin/sh\nexec yes Apache Maven\n").unwrap();
    fs::set_permissions(&mvnw, fs::Permissions::from_mode(0o755)).unwrap();
    let said = home.path().join("said");
    let mut child = raeva_command(root, home.path())
        .args(["sync", "--build", "test"])
        .stdout(std::process::Stdio::null())
        .stderr(fs::File::create(&said).unwrap())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("raeva went on reading the launcher's --version");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let said = fs::read_to_string(&said).unwrap();
    assert_eq!(status.code(), Some(3), "{said}");
    assert!(said.contains("'--version' exited"), "{said}");
}

/// raeva.lock records no `<file>` condition outside the project, so a
/// check whose models tested one stands for no later check: `raeva mvn`
/// resolves again, after `raeva sync --build` and after `raeva sync
/// --frozen`, and sees the profile the file's arrival activates.
#[test]
fn mvn_resolves_again_where_a_file_outside_the_project_decided_a_profile() {
    for frozen in [false, true] {
        let (_server, project, home) = wrapped_project();
        let root = project.path();
        let outside = TempDir::new().unwrap();
        let marker = outside.path().join("marker");
        let condition = marker.display();
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        fs::write(
            root.join("pom.xml"),
            pom.replace(
                "</project>",
                &format!(
                    "<profiles><profile><id>marked</id><activation><file><exists>{condition}\
                     </exists></file></activation><dependencies><dependency><groupId>t\
                     </groupId><artifactId>added</artifactId><version>1</version></dependency>\
                     </dependencies></profile></profiles></project>"
                ),
            ),
        )
        .unwrap();
        lock_build(root, home.path());
        if frozen {
            assert_success(
                &raeva_in(root, home.path(), None, &["sync", "--frozen"]),
                "sync --frozen",
            );
        }
        let case = format!("after sync --frozen: {frozen}");
        for _ in 0..2 {
            let mvn = raeva_in(root, home.path(), None, &["-v", "mvn", "test"]);
            assert_success(&mvn, &case);
            assert!(!reused(&mvn), "{case}: {}", stderr(&mvn));
        }
        fs::write(&marker, "").unwrap();
        fs::remove_file(root.join("mvnw.args")).unwrap();
        let marked = raeva_in(root, home.path(), None, &["mvn", "test"]);
        assert_status(&marked, 7, &format!("{case}, once the file exists"));
        assert!(!root.join("mvnw.args").exists(), "{case}: Maven ran");
    }
}

/// Maven 3.9.12 and 3.10.0 expand `${...}` in `-Dmaven.repo.local`, and
/// `$${...}` and `\${...}` too, so `raeva mvn` refuses a RAEVA_HOME that
/// holds `${` before Maven starts, rather than let it read another
/// repository.
#[test]
fn mvn_refuses_a_raeva_home_maven_would_read_as_a_property() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    lock_build(root, home.path());
    let odd = home.path().join("${user.dir}");
    fs::create_dir_all(&odd).unwrap();
    let mvn = raeva_with(root, home.path(), None, &["mvn", "test"], |command| {
        command.env("RAEVA_HOME", &odd);
    });
    assert_status(&mvn, 3, "a RAEVA_HOME with ${");
    assert!(
        stderr(&mvn).contains("set RAEVA_HOME to a directory without '${'"),
        "{}",
        stderr(&mvn)
    );
    assert!(!root.join("mvnw.args").exists(), "Maven ran");
}

/// [`mvn_resolves_again_where_a_file_outside_the_project_decided_a_profile`]
/// for a plugin's POM, whose profile a file outside the project activates,
/// and for a project `<file>` condition whose path a `-D` gives.
#[test]
fn mvn_resolves_again_where_a_plugin_s_or_a_given_outside_file_decided_a_profile() {
    for plugin in [true, false] {
        let outside = TempDir::new().unwrap();
        let marker = outside.path().join("marker");
        let profile = |condition: &str| {
            format!(
                "<profiles><profile><id>marked</id><activation><file><exists>{condition}\
                 </exists></file></activation><dependencies><dependency><groupId>t</groupId>\
                 <artifactId>added</artifactId><version>1</version></dependency>\
                 </dependencies></profile></profiles>"
            )
        };
        let plugin_pom = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
             <artifactId>demo-maven-plugin</artifactId><version>1</version>\
             <packaging>maven-plugin</packaging>{}</project>",
            profile(&marker.display().to_string())
        );
        let sidecar = sha256_hex(plugin_pom.as_bytes());
        let server = StubServer::start(move |request| {
            if plugin && request.path.ends_with("/demo-maven-plugin-1.pom") {
                return Response::new(200, plugin_pom.clone());
            }
            if plugin && request.path.ends_with("/demo-maven-plugin-1.pom.sha256") {
                return Response::new(200, sidecar.clone());
            }
            serve(request, None, |_| (JAR, true), |_| false)
        });
        let (project, home) = plugin_project(&format!("http://{}/", server.addr()));
        let root = project.path();
        fake_launcher(&root.join("mvnw"), "3.9.12", "mvnw");
        let mut given = vec![];
        if !plugin {
            let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
            let pom = pom.replace("</project>", &format!("{}</project>", profile("${marker}")));
            fs::write(root.join("pom.xml"), pom).unwrap();
            given.push(format!("-Dmarker={}", marker.display()));
        }
        let given: Vec<&str> = given.iter().map(String::as_str).collect();
        let case = format!("plugin: {plugin}");
        let sync = raeva_in(
            root,
            home.path(),
            None,
            &[&given[..], &["sync", "--build", "test"]].concat(),
        );
        assert_success(&sync, &case);
        let mvn = |verbose: &[&str]| {
            raeva_in(
                root,
                home.path(),
                None,
                &[verbose, &["mvn"], &given[..], &["test"]].concat(),
            )
        };
        for _ in 0..2 {
            let again = mvn(&["-v"]);
            assert_success(&again, &case);
            assert!(!reused(&again), "{case}: {}", stderr(&again));
        }
        fs::write(&marker, "").unwrap();
        fs::remove_file(root.join("mvnw.args")).unwrap();
        let marked = mvn(&[]);
        assert_status(&marked, 7, &format!("{case}, once the file exists"));
        assert!(!root.join("mvnw.args").exists(), "{case}: Maven ran");
    }
}

/// The probe reads its log file only where it is a regular file: a pipe
/// left there would hold raeva's open for good.
#[cfg(unix)]
#[test]
fn the_version_probe_does_not_open_a_pipe_left_as_its_log_file() {
    use std::os::unix::fs::PermissionsExt;
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let mvnw = root.join("mvnw");
    fs::write(
        &mvnw,
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -l ] && mkfifo \"$2\"; shift; done\n",
    )
    .unwrap();
    fs::set_permissions(&mvnw, fs::Permissions::from_mode(0o755)).unwrap();
    let mut child = raeva_command(root, home.path())
        .args(["sync", "--build", "test"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("raeva waited on the pipe left as the probe's log file");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(3));
}

/// An edit that takes raeva.toml past the size raeva reads is put back
/// when `--record` is then refused as offline.
#[test]
fn record_puts_back_a_raeva_toml_its_edit_took_past_the_size_raeva_reads() {
    let (_server, project, home) = wrapped_project();
    let root = project.path();
    let config = root.join(".mvn/maven.config");
    let written = fs::read_to_string(&config).unwrap_or_default();
    fs::write(&config, format!("{written}-o\n")).unwrap();
    let mut toml = "[plugins]\nrecord = ['test']\n#".to_string();
    toml.push_str(&"x".repeat(5 * 1024 * 1024 - toml.len() - 1));
    toml.push('\n');
    fs::write(root.join("raeva.toml"), &toml).unwrap();
    let record = raeva_in(
        root,
        home.path(),
        None,
        &["sync", "--build", "test", "--record"],
    );
    assert!(!record.status.success());
    assert!(
        fs::read_to_string(root.join("raeva.toml")).unwrap() == toml,
        "raeva.toml was left edited: {}",
        stderr(&record)
    );
    assert!(!root.join("raeva.lock").exists());
}
