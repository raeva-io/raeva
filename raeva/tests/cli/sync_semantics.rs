//! What `raeva sync`, `--frozen` and the commands that check freshness
//! compare against raeva.lock: the platforms it records, the reactor's own
//! versions, the `-D` and `-P` options, SNAPSHOT builds and the store.

use std::fs;

use serde_json::Value;

use crate::common::{assert_status, assert_success, envelope, run_raeva};
use crate::offline_project::Project;

fn host() -> String {
    rv_lock::Platform::current().expect("platform").to_string()
}

/// Pick the other Maven OS family. Both Linux and macOS match Unix.
fn other() -> &'static str {
    if cfg!(windows) {
        "linux-x86_64"
    } else {
        "windows-x86_64"
    }
}

fn locked_platforms(project: &Project) -> Vec<String> {
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).expect("read lock");
    (lock.platforms.iter())
        .map(|entry| entry.platform.to_string())
        .collect()
}

fn text(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_lock_is_checked_and_rewritten_for_exactly_its_recorded_platforms() {
    let (host, other) = (host(), other());
    let project = Project::synced();
    assert_eq!(locked_platforms(&project), [host.as_str()], "no lock yet");

    let lock_path = project.root().join("raeva.lock");
    fs::remove_file(&lock_path).unwrap();
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", other]),
        "lock another platform",
    );
    let written = fs::read(&lock_path).unwrap();
    for args in [
        &["sync", "--offline"][..],
        &["sync"],
        &["sync", "--frozen", "--platforms", other],
        &["sync", "--frozen", "--offline", "--platforms", other],
    ] {
        let output = project.raeva(args);
        assert_success(&output, &format!("{args:?}"));
        assert!(
            text(&output).contains(&format!("for {other} in ")),
            "{args:?} names the checked platform: {}",
            text(&output)
        );
        assert_eq!(fs::read(&lock_path).unwrap(), written, "{args:?}");
    }
    let frozen = envelope(&project.raeva(&[
        "--json",
        "sync",
        "--frozen",
        "--offline",
        "--platforms",
        other,
    ]));
    assert_eq!(frozen["data"]["platforms"], serde_json::json!([other]));

    // The gate refuses a lock this machine cannot build from unless
    // `--platforms` names what to check.
    for args in [
        &["sync", "--frozen"][..],
        &["sync", "--frozen", "--offline"],
    ] {
        let mut json = vec!["--json"];
        json.extend(args);
        let output = project.raeva(&json);
        assert_status(&output, 3, &format!("{args:?} without a host section"));
        let failed = envelope(&output);
        assert_eq!(failed["code"], "PLATFORM_MISSING", "{failed}");
        let hints = failed["hints"].to_string();
        assert!(
            hints.contains(&format!("raeva sync --platforms {host}")),
            "{failed}"
        );
        // An offline run is offered an offline check.
        let offline = if args.contains(&"--offline") {
            " --offline"
        } else {
            ""
        };
        assert!(
            hints.contains(&format!("raeva sync --frozen{offline} --platforms {other}")),
            "{failed}"
        );
        assert_eq!(fs::read(&lock_path).unwrap(), written, "{args:?}");
    }

    let checksums = project.raeva(&["export-checksums", "--offline"]);
    assert_success(&checksums, "export-checksums uses the recorded platform");
    assert!(
        text(&checksums).contains(&format!(
            "raeva.lock matches the POMs and configuration for {other}"
        )),
        "{}",
        text(&checksums)
    );

    // An export feeds a Maven build on this machine: it needs this
    // platform's own section, and never takes another's.
    let export = project.raeva(&["--json", "export-m2", "--offline", "--dry-run"]);
    assert_status(&export, 3, "export-m2 without a host section");
    let export = envelope(&export);
    assert_eq!(export["code"], "PLATFORM_MISSING", "{export}");
    let hints = export["hints"].to_string();
    assert!(
        hints.contains(&format!("raeva sync --platforms {host}")),
        "{hints}"
    );
    // The refusal names each platform asked for once, as one option.
    let twice = format!("{host},{host}");
    let asked = project.raeva(&["export-m2", "--offline", "--dry-run", "--platforms", &twice]);
    assert_status(&asked, 2, "export-m2 --platforms with the host twice");
    assert!(
        text(&asked).contains(&format!(
            "no section of raeva.lock matches --platforms {host}; it records {other}"
        )),
        "{}",
        text(&asked)
    );
    let either = format!("{host},{other}");
    let asked = project.raeva(&[
        "export-m2",
        "--offline",
        "--dry-run",
        "--platforms",
        &either,
        "--jdk",
        "8",
    ]);
    assert_status(&asked, 2, "export-m2 --platforms with two and --jdk");
    assert!(
        text(&asked).contains(&format!(
            "no section of raeva.lock matches --platforms {host},{other} and --jdk 8"
        )),
        "{}",
        text(&asked)
    );

    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", &host]),
        "add the host section",
    );
    let mut both = vec![host.clone(), other.to_string()];
    both.sort();
    let mut locked = locked_platforms(&project);
    locked.sort();
    assert_eq!(locked, both, "--platforms keeps the recorded platform");
    assert_success(
        &project.raeva(&["export-m2", "--offline", "--dry-run"]),
        "export-m2 with a host section",
    );
}

#[test]
fn lock_jdks_cross_the_recorded_platforms() {
    let other = other();
    let project = Project::synced();
    fs::write(
        project.root().join("raeva.toml"),
        "[lock]\njdks = [\"17\", \"21\"]\n",
    )
    .unwrap();
    let lock_path = project.root().join("raeva.lock");
    fs::remove_file(&lock_path).unwrap();
    let env = [("JAVA_VERSION", "21")];
    assert_success(
        &project.raeva_with(&env, &["sync", "--offline", "--platforms", other]),
        "lock another platform for two JDKs",
    );
    let expected = [format!("{other} (JDK 17)"), format!("{other} (JDK 21)")];
    assert_eq!(locked_platforms(&project), expected);
    for args in [
        &["sync", "--offline"][..],
        &["sync", "--frozen", "--offline", "--platforms", other],
    ] {
        let output = project.raeva_with(&env, args);
        assert_success(&output, &format!("{args:?}"));
        assert!(
            text(&output).contains(&format!("for {} and {} in ", expected[0], expected[1])),
            "{}",
            text(&output)
        );
        assert_eq!(locked_platforms(&project), expected, "{args:?}");
    }
}

#[test]
fn offline_frozen_counts_the_pinned_files_the_store_lacks() {
    let project = Project::synced();
    let checked = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_success(&checked, "offline frozen with a full store");
    assert!(
        text(&checked).contains(
            "raeva.lock is up to date and its 2 pinned files are in the store \
             ('raeva lock verify' hashes them)"
        ),
        "{}",
        text(&checked)
    );

    // The check resolves again, and offline it reads the project's file
    // repository, which fills an empty store; without the repository the
    // resolution names what it cannot read.
    let empty = tempfile::TempDir::new().expect("empty home");
    let env = [("RAEVA_HOME", empty.path().to_str().expect("utf-8 path"))];
    let output = project.raeva_with(&env, &["--json", "sync", "--frozen", "--offline"]);
    assert_success(&output, "offline frozen with an empty store");
    let repository = project.root().join("repository");
    let moved = project.root().with_file_name("repository");
    fs::rename(&repository, &moved).unwrap();
    let emptier = tempfile::TempDir::new().expect("another empty home");
    let env = [("RAEVA_HOME", emptier.path().to_str().expect("utf-8 path"))];
    let output = project.raeva_with(&env, &["--json", "sync", "--frozen", "--offline"]);
    assert_status(
        &output,
        5,
        "offline frozen without the store or the repository",
    );
    let failed = envelope(&output);
    assert_eq!(failed["code"], "OFFLINE_NOT_CACHED", "{failed}");
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("org/test/lib/1.0/lib-1.0.pom not available in local cache"),
        "{failed}"
    );
    fs::rename(&moved, &repository).unwrap();

    // A stale lock reports the drift, not the store.
    let pom = project.root().join("pom.xml");
    let original = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        original.replace(
            "<version>1.0</version>",
            "<version>1.0</version><scope>test</scope>",
        ),
    )
    .unwrap();
    let stale = project.raeva_with(&env, &["--json", "sync", "--frozen", "--offline"]);
    assert_status(&stale, 7, "offline frozen with a stale lock");
    let stale = envelope(&stale);
    assert!(
        !stale["error"].as_str().unwrap().contains("the store lacks"),
        "{stale}"
    );
}

/// Offline, a plain sync that keeps the lock restores it from the store and
/// the local repositories, so an empty home can build offline after it.
#[test]
fn an_offline_sync_that_keeps_the_lock_fills_the_store_from_local_repositories() {
    let project = Project::synced();
    let empty = tempfile::TempDir::new().expect("empty home");
    let env = [("RAEVA_HOME", empty.path().to_str().expect("utf-8 path"))];
    let lock = fs::read(project.root().join("raeva.lock")).unwrap();
    assert_success(
        &project.raeva_with(&env, &["sync", "--offline"]),
        "plain offline sync into an empty home",
    );
    assert_eq!(fs::read(project.root().join("raeva.lock")).unwrap(), lock);
    assert_success(
        &project.raeva_with(&env, &["sync", "--frozen", "--offline"]),
        "the store holds every pinned file",
    );
}

const REACTOR_ROOT: &str = r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.test</groupId><artifactId>root</artifactId><version>2.0</version>
  <packaging>pom</packaging>
  <modules><module>bom</module><module>a</module><module>b</module></modules>
</project>
"#;

const REACTOR_BOM: &str = r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>2.0</version></parent>
  <artifactId>bom</artifactId>
  <repositories>
    <repository><id>project-local</id><url>file://${project.basedir}/../repository/</url></repository>
  </repositories><packaging>pom</packaging>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.test</groupId><artifactId>a</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>
  </dependencies></dependencyManagement>
</project>
"#;

const REACTOR_A: &str = r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>2.0</version></parent>
  <artifactId>a</artifactId>
  <repositories>
    <repository><id>project-local</id><url>file://${project.basedir}/../repository/</url></repository>
  </repositories>
  <dependencies><dependency>
    <groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version>
  </dependency></dependencies>
</project>
"#;

const REACTOR_B: &str = r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>2.0</version></parent>
  <artifactId>b</artifactId>
  <repositories>
    <repository><id>project-local</id><url>file://${project.basedir}/../repository/</url></repository>
  </repositories>
  <dependencyManagement><dependencies><dependency>
    <groupId>org.test</groupId><artifactId>bom</artifactId><version>${project.version}</version>
    <type>pom</type><scope>import</scope>
  </dependency></dependencies></dependencyManagement>
  <dependencies><dependency>
    <groupId>org.test</groupId><artifactId>a</artifactId>
  </dependency></dependencies>
</project>
"#;

fn reactor(extra_a_dependency: &str, extra_files: &[(String, String)]) -> Project {
    let a = REACTOR_A.replace(
        "</dependencies>",
        &format!("{extra_a_dependency}</dependencies>"),
    );
    let mut files = vec![
        ("pom.xml", REACTOR_ROOT),
        ("bom/pom.xml", REACTOR_BOM),
        ("a/pom.xml", a.as_str()),
        ("b/pom.xml", REACTOR_B),
    ];
    files.extend(
        extra_files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str())),
    );
    Project::synced_with(&files)
}

/// `org.test:ext` at each of `versions`, published in the project's
/// repository.
fn ext_releases(versions: &[&str]) -> Vec<(String, String)> {
    let mut files = Vec::new();
    for version in versions {
        let dir = format!("repository/org/test/ext/{version}");
        let pom = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>ext</artifactId><version>{version}</version></project>"
        );
        let jar = format!("ext {version} jar");
        for (name, text) in [
            (format!("ext-{version}.pom"), pom),
            (format!("ext-{version}.jar"), jar),
        ] {
            files.push((
                format!("{dir}/{name}.sha256"),
                crate::common::sha256_hex(text.as_bytes()),
            ));
            files.push((format!("{dir}/{name}"), text));
        }
    }
    files
}

/// What `mvn versions:set -DnewVersion=2.1` changes: the root's version and
/// every child's parent version.
fn set_reactor_version(project: &Project) {
    for path in ["pom.xml", "bom/pom.xml", "a/pom.xml", "b/pom.xml"] {
        let path = project.root().join(path);
        let text = fs::read_to_string(&path).unwrap();
        let bumped = text.replace(
            "<artifactId>root</artifactId><version>2.0</version>",
            "<artifactId>root</artifactId><version>2.1</version>",
        );
        assert_ne!(text, bumped, "{}", path.display());
        fs::write(path, bumped).unwrap();
    }
}

fn module_gavs(project: &Project) -> Vec<String> {
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).expect("read lock");
    (lock.platforms[0].modules.iter())
        .map(|module| module.gav.to_string())
        .collect()
}

#[test]
fn frozen_accepts_a_bump_of_the_reactors_own_versions() {
    let project = reactor("", &[]);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read(&lock_path).unwrap();
    assert!(
        String::from_utf8_lossy(&written).contains("org.test:a:2.0"),
        "b depends on a through the reactor BOM"
    );
    set_reactor_version(&project);

    for args in [
        &["sync", "--frozen"][..],
        &["sync", "--frozen", "--offline"],
        &["export-m2", "--offline", "--dry-run"],
        &["export-checksums", "--offline"],
    ] {
        let output = project.raeva(args);
        assert_success(&output, &format!("{args:?}"));
        assert_eq!(fs::read(&lock_path).unwrap(), written, "{args:?}");
    }

    // Reports name the modules as the POMs do now.
    let sbom = project.raeva(&["sbom", "--offline"]);
    assert_success(&sbom, "sbom after the bump");
    let sbom: Value = serde_json::from_slice(&sbom.stdout).expect("CycloneDX JSON");
    assert_eq!(sbom["metadata"]["component"]["version"], "2.1", "{sbom}");
    let sbom = sbom.to_string();
    assert!(
        sbom.contains("pkg:maven/org.test/a@2.1") && !sbom.contains("@2.0"),
        "{sbom}"
    );
    // vuln names modules by path and queries only external coordinates,
    // so its freshness check is what the bump could break.
    let (osv_url, _osv) = crate::common::spawn_osv(200, r#"{"results":[{"vulns":[]}]}"#);
    let vuln = project.raeva_with(&[("RAEVA_OSV_BASE_URL", &osv_url)], &["vuln"]);
    assert_success(&vuln, "vuln after the bump");
    assert_eq!(fs::read(&lock_path).unwrap(), written, "vuln");

    let synced = project.raeva(&["sync", "--offline"]);
    assert_success(&synced, "plain sync records the bump");
    assert_eq!(
        module_gavs(&project),
        [
            "org.test:a:2.1",
            "org.test:b:2.1",
            "org.test:bom:2.1",
            "org.test:root:2.1"
        ]
    );
    let locked = fs::read_to_string(&lock_path).unwrap();
    assert!(!locked.contains(":2.0"), "{locked}");
    assert!(locked.contains("org.test:lib:1.0"), "{locked}");
}

#[test]
fn frozen_fails_when_the_reactor_version_reaches_an_external_coordinate() {
    let project = reactor(
        "<dependency><groupId>org.test</groupId><artifactId>ext</artifactId>\
         <version>${project.version}</version></dependency>",
        &ext_releases(&["2.0", "2.1"]),
    );
    set_reactor_version(&project);
    let output = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
    assert_status(&output, 7, "an external coordinate follows the bump");
    let failed = envelope(&output);
    assert_eq!(failed["code"], "LOCKFILE_MISMATCH", "{failed}");
    assert!(
        failed["error"].as_str().unwrap().contains("ext"),
        "{failed}"
    );
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=torutofu",
            "-c",
            "user.email=285838596+torutofu@users.noreply.github.com",
        ])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?}");
}

#[test]
fn a_conflicted_lock_is_regenerated_for_its_platforms_against_git_head() {
    let (host, other) = (host(), other());
    let project = Project::synced();
    let root = project.root();
    let lock_path = root.join("raeva.lock");
    fs::remove_file(&lock_path).unwrap();
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", other]),
        "lock another platform",
    );
    git(&root, &["init", "-q"]);
    git(&root, &["add", "pom.xml", "raeva.lock"]);
    git(&root, &["commit", "-q", "-m", "lock"]);

    // Their side adds this machine's platform and a pin no resolution gives.
    let ours = fs::read_to_string(&lock_path).unwrap();
    let theirs = ours
        .replace(&format!("\"{other}\""), &format!("\"{host}\""))
        .replace("org.test:lib:1.0", "org.test:lib:9.9");
    fs::write(
        &lock_path,
        format!("<<<<<<< HEAD\n{ours}=======\n{theirs}>>>>>>> theirs\n"),
    )
    .unwrap();
    let pom = root.join("pom.xml");
    let original = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        original.replace(
            "<version>1.0</version>",
            "<version>1.0</version><scope>test</scope>",
        ),
    )
    .unwrap();

    let output = project.raeva(&["sync", "--offline"]);
    assert_success(&output, "regenerate the conflicted lock");
    let mut both = [host.clone(), other.to_string()];
    both.sort();
    let shown = text(&output);
    assert!(
        shown.contains(&format!(
            "keeping its platforms {} and {}",
            both[0], both[1]
        )) && shown.contains("the changes listed are against raeva.lock at git HEAD")
            && shown.contains("scope compile -> test"),
        "{shown}"
    );
    let mut locked = locked_platforms(&project);
    locked.sort();
    assert_eq!(locked, both);
    let regenerated = fs::read(&lock_path).unwrap();
    assert!(!String::from_utf8_lossy(&regenerated).contains("9.9"));

    // The same lock as a sync from nothing: no pin came from the conflict.
    fs::remove_file(&lock_path).unwrap();
    let list = both.join(",");
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", &list]),
        "sync from nothing",
    );
    assert_eq!(fs::read(&lock_path).unwrap(), regenerated);

    // A text with no pins to read and no lock at HEAD starts again only
    // once it is deleted or under --update. It has no conflict to resolve.
    fs::remove_dir_all(root.join(".git")).unwrap();
    fs::write(&lock_path, "not a lock\n").unwrap();
    let output = project.raeva(&["sync", "--offline"]);
    assert_status(&output, 3, "regenerate without git");
    assert!(
        text(&output).contains("a sync cannot keep its pins, since its rows do not read")
            && text(&output).contains(
                "Run 'raeva sync --update' to lock the bytes the repositories serve now, or \
                 delete raeva.lock to start again without its pins"
            )
            && !text(&output).contains("conflict")
            && text(&output).matches("line 1, column").count() == 1,
        "{}",
        text(&output)
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), "not a lock\n");
    let output = project.raeva(&["sync", "--offline", "--update"]);
    assert_success(&output, "regenerate under --update");
    assert!(
        text(&output).contains(
            "it names no platform this raeva supports; keeping none of its pins, as --update \
             asks; git has no readable raeva.lock at HEAD"
        ),
        "{}",
        text(&output)
    );
    assert_eq!(locked_platforms(&project), [host]);
}

/// A 0.7 lock at HEAD can supply the comparison while its original
/// checksums still constrain regeneration. An invalid HEAD cannot.
#[test]
fn a_lock_of_an_older_raeva_at_git_head_is_written_anew() {
    let project = Project::synced();
    let root = project.root();
    let lock_path = root.join("raeva.lock");
    let current = fs::read_to_string(&lock_path).unwrap();
    let schema = format!("schema_version = {}\n", rv_lock::LOCKFILE_SCHEMA_VERSION);
    assert!(current.contains(&schema), "{current}");
    let older = current.replace(
        &schema,
        &format!(
            "schema_version = {}\n",
            rv_lock::LOCKFILE_SCHEMA_VERSION - 1
        ),
    );
    fs::write(&lock_path, &older).unwrap();
    git(&root, &["init", "-q"]);
    git(&root, &["add", "pom.xml", "raeva.lock"]);
    git(&root, &["commit", "-q", "-m", "lock"]);

    let output = project.raeva(&["sync", "--offline"]);
    assert_success(&output, "sync over the older lock");
    let shown = text(&output);
    let (older_schema, schema) = (
        rv_lock::LOCKFILE_SCHEMA_VERSION - 1,
        rv_lock::LOCKFILE_SCHEMA_VERSION,
    );
    let host = rv_lock::Lockfile::from_toml(&current).unwrap().platforms[0]
        .platform
        .to_string();
    assert!(
        shown.contains(&format!(
            "warning: LOCKFILE_REGENERATED: raeva.lock was written by raeva 0.7.0 (schema \
             {older_schema}), and this sync writes it again as schema {schema}, keeping its \
             platforms {host} and the checksums it pins; the changes listed are against \
             raeva.lock at git HEAD\n"
        )) && !shown.contains("git has no readable raeva.lock at HEAD"),
        "{shown}"
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), current);

    // The checksums it pins hold: a file of other bytes is refused.
    let sha256 = (older.lines())
        .find_map(|line| line.strip_prefix("digest = \"")?.strip_suffix('"'))
        .filter(|digest| digest.len() == 64)
        .unwrap();
    let other = older.replace(sha256, &"0".repeat(64));
    fs::write(&lock_path, &other).unwrap();
    git(&root, &["commit", "-q", "-am", "other bytes"]);
    let output = project.raeva(&["sync", "--offline"]);
    assert_status(&output, 7, "sync over other bytes than the older lock pins");
    assert!(
        text(&output).contains("(the raeva.lock pin)"),
        "{}",
        text(&output)
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), other);
    fs::write(&lock_path, &older).unwrap();

    fs::write(&lock_path, "not a lock\n").unwrap();
    git(&root, &["add", "raeva.lock"]);
    git(&root, &["commit", "-q", "-m", "break"]);
    fs::write(&lock_path, &older).unwrap();
    let output = project.raeva(&["sync", "--offline"]);
    assert_success(&output, "sync over a lock git HEAD holds no lock of");
    let shown = text(&output);
    assert!(
        shown.contains(
            "raeva.lock at git HEAD cannot be read to list the changes against, so the changes \
             listed are against the pins kept: "
        ),
        "{shown}"
    );

    let targets = (current.lines())
        .find(|line| line.starts_with("targets = ["))
        .unwrap();
    let tabbed = current.replacen(
        targets,
        &format!("{}, \"bad\\tlabel\"]", targets.trim_end_matches(']')),
        1,
    );
    fs::write(&lock_path, tabbed).unwrap();
    git(&root, &["add", "raeva.lock"]);
    git(&root, &["commit", "-q", "-m", "tab"]);
    fs::write(&lock_path, &older).unwrap();
    let output = project.raeva(&["sync", "--offline"]);
    assert_success(&output, "sync over a HEAD lock naming a target with a tab");
    let shown = text(&output);
    assert!(
        shown.contains("bad\\tlabel") && !shown.contains("bad\tlabel"),
        "{shown}"
    );
}

/// A symlinked raeva.lock is read through the link, and a sync that would
/// rewrite it refuses and leaves both the link and the file it names.
#[cfg(unix)]
#[test]
fn a_sync_does_not_write_through_a_symlinked_lock() {
    let project = Project::synced();
    let root = project.root();
    let (lock_path, shared) = (root.join("raeva.lock"), root.join("shared.lock"));
    fs::rename(&lock_path, &shared).unwrap();
    std::os::unix::fs::symlink("shared.lock", &lock_path).unwrap();
    let locked = fs::read(&shared).unwrap();
    assert_success(
        &project.raeva(&["sync", "--offline"]),
        "reuse the linked lock",
    );
    assert_success(
        &project.raeva(&["sync", "--frozen", "--offline"]),
        "frozen through the link",
    );
    let pom = root.join("pom.xml");
    let original = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        original.replace(
            "<version>1.0</version>",
            "<version>1.0</version><scope>test</scope>",
        ),
    )
    .unwrap();
    let output = project.raeva(&["sync", "--offline"]);
    assert_status(&output, 1, "rewrite the linked lock");
    assert!(
        text(&output).contains("it is a symbolic link, which raeva does not write through"),
        "{}",
        text(&output)
    );
    assert!(fs::symlink_metadata(&lock_path).unwrap().is_symlink());
    assert_eq!(fs::read(&shared).unwrap(), locked);
}

#[test]
fn frozen_on_another_machine_names_the_options_added_and_removed() {
    let project = Project::synced();
    let pom = fs::read_to_string(project.root().join("pom.xml")).unwrap().replace("</project>", "<profiles><profile><id>flag</id><activation><property><name>lib.flag</name></property></activation><dependencies><dependency><groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></profile></profiles></project>");
    fs::write(project.root().join("pom.xml"), pom).unwrap();
    assert_success(
        &project.raeva(&["sync", "--offline", "-Dlib.flag=secret-value", "-Pci,!dev"]),
        "sync with options",
    );
    let locked = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    assert!(
        locked.contains("command_line = [\"-Dlib.flag\"]") && !locked.contains("secret-value"),
        "{locked}"
    );

    // Diagnostics use only the names recorded in the lock.
    let elsewhere = tempfile::TempDir::new().expect("other home");
    let env = [("RAEVA_HOME", elsewhere.path().to_str().expect("utf-8 path"))];
    let frozen = |options: &[&str]| {
        let mut args = vec!["--json", "sync", "--frozen"];
        args.extend_from_slice(options);
        project.raeva_with(&env, &args)
    };
    for (options, expected) in [
        (
            &[][..],
            "raeva.lock was written with -Dlib.flag, which is not set here",
        ),
        (
            &["-Dlib.flag=other", "-Pci,!dev", "-DskipTests"],
            "the configuration changed since raeva.lock was written",
        ),
    ] {
        let output = frozen(options);
        assert_status(&output, 7, &format!("{options:?}"));
        let error = envelope(&output)["error"].as_str().unwrap().to_string();
        assert!(error.contains(expected), "{options:?}: {error}");
    }
    // The names match, so only the hash can tell the value changed.
    let output = frozen(&["-Dlib.flag=other", "-Pci,!dev"]);
    assert_status(&output, 7, "another value");
    assert!(
        !envelope(&output)["error"]
            .as_str()
            .unwrap()
            .contains("set here"),
        "{}",
        text(&output)
    );
    assert_success(
        &frozen(&["-Dlib.flag=secret-value", "-Pci,!dev"]),
        "the same options",
    );
}

/// `raeva sync` without `-C` in a module directory refuses to write a second
/// raeva.lock, naming the reactor root; `-C .` or a raeva.toml there locks the
/// module on its own.
#[test]
fn sync_in_a_module_directory_names_the_reactor() {
    let temp = tempfile::TempDir::new().expect("root");
    // A space and an apostrophe, which the suggested -C path quotes.
    let root = temp.path().join("it's a project");
    fs::create_dir_all(&root).expect("mkdir root");
    let home = tempfile::TempDir::new().expect("home");
    let pom = |artifact: &str, rest: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
             <artifactId>{artifact}</artifactId><version>1</version>\
             <packaging>pom</packaging>{rest}</project>"
        )
    };
    // `modules/` has no pom.xml: the root lists `modules/io` itself, with
    // the separator reactor discovery accepts on every host.
    let module = root.as_path().join("modules/io");
    fs::create_dir_all(&module).expect("mkdir");
    fs::write(
        root.as_path().join("pom.xml"),
        pom("root", "<modules><module> modules\\io </module></modules>"),
    )
    .expect("root pom");
    fs::write(module.join("pom.xml"), pom("io", "")).expect("module pom");
    let raeva = |args: &[&str]| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_raeva"));
        command
            .env("RAEVA_HOME", home.path())
            .env("HOME", home.path());
        crate::common::isolate_maven_user_home(&mut command, home.path(), "");
        (command.current_dir(&module).args(args).output()).expect("run raeva")
    };
    let sync = |args: &[&str]| raeva(&[args, &["sync", "--offline"]].concat());
    let refused = sync(&[]);
    assert_status(&refused, 2, "sync in a module");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    let root_path = dunce::canonicalize(&root).expect("canonical root");
    let quoted = crate::common::shell_word(&root_path.display().to_string());
    let preview = raeva(&["try", "--platforms", "linux-x86_64", "--offline"]);
    assert_status(&preview, 2, "preview from a module");
    assert!(
        text(&preview).contains(&format!("raeva -C {quoted} try --platforms linux-x86_64")),
        "{}",
        text(&preview)
    );
    let here = raeva(&["-C", ".", "try", "--offline"]);
    assert_success(&here, "explicit module preview");
    assert!(text(&here).contains("raeva -C . sync"), "{}", text(&here));
    assert!(
        stderr.contains(&format!("raeva -C {quoted} sync")),
        "{stderr}"
    );
    assert!(!module.join("raeva.lock").exists());
    // A command that reads the lock points at the reactor's, not at sync,
    // also from below the module, where no pom.xml is; while the reactor
    // has no raeva.lock, at the sync that creates it there.
    let below = module.join("src/main");
    fs::create_dir_all(&below).expect("mkdir src/main");
    // The reactor root's own src/, which is part of the reactor root alone.
    let root_src = root.join("src");
    fs::create_dir_all(&root_src).expect("mkdir src");
    let run = |dir: &std::path::Path, args: &[&str]| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_raeva"));
        command
            .env("RAEVA_HOME", home.path())
            .env("HOME", home.path());
        crate::common::isolate_maven_user_home(&mut command, home.path(), "");
        (command.current_dir(dir).args(args).output()).expect("run raeva")
    };
    // A suggested command as pasted into `sh` in `dir`.
    #[cfg(unix)]
    let paste = |dir: &std::path::Path, line: &str| {
        let bin = std::path::Path::new(env!("CARGO_BIN_EXE_raeva")).parent();
        let mut command = std::process::Command::new("sh");
        command
            .env("RAEVA_HOME", home.path())
            .env("HOME", home.path())
            .env("PATH", crate::common::test_path(&[bin.expect("bin")]));
        crate::common::isolate_maven_user_home(&mut command, home.path(), "");
        (command.current_dir(dir).arg("-c").arg(line).output()).expect("run sh")
    };
    let part_of = format!(
        "lockfile not found: raeva.lock (this directory is part of the Maven project in {}",
        root_path.display()
    );
    let unlocked = [
        (
            &["mvn", "package"][..],
            format!(
                "Run 'raeva -C {quoted} sync --build package' to lock the dependencies and the \
                 plugins of the build, and commit raeva.toml and raeva.lock"
            ),
        ),
        (
            &["tree"],
            format!(
                "Run 'raeva -C {quoted} sync' to create it and commit raeva.lock; CI checks it \
                 with 'raeva sync --frozen'"
            ),
        ),
        (
            &["vuln"],
            format!(
                "Run 'raeva -C {quoted} sync' to create it and commit raeva.lock; CI checks it \
                 with 'raeva sync --frozen'"
            ),
        ),
    ];
    // Below a module or the root, where no pom.xml is, each is a usage
    // error, as a sync there is.
    for dir in [&below, &root_src] {
        for (args, _) in &unlocked {
            let output = run(dir, args);
            assert_status(&output, 2, &format!("{args:?} in {}", dir.display()));
            let rerun = match args[0] {
                "mvn" => format!("raeva -C {quoted} sync --build package"),
                _ => format!("raeva -C {quoted} sync"),
            };
            assert_eq!(
                String::from_utf8_lossy(&output.stderr).lines().next(),
                Some(
                    format!(
                        "error: this directory is part of the Maven project in {}, which has no \
                         raeva.lock yet: run '{rerun}' to create one",
                        root_path.display()
                    )
                    .as_str()
                ),
                "{args:?} in {}",
                dir.display()
            );
        }
    }
    for dir in [&module] {
        for (args, hint) in &unlocked {
            let output = run(dir, args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_status(&output, 3, &format!("{args:?} in {}", dir.display()));
            assert!(
                stderr.starts_with(&format!("error: {part_of}, which has no raeva.lock yet)\n"))
                    && stderr.contains(hint.as_str())
                    && !stderr.contains("Run 'raeva sync"),
                "{args:?}: {stderr}"
            );
        }
    }
    // A frozen check in a module is the sync that creates the reactor's
    // lock while it has none, and that runs as pasted.
    let frozen = run(&module, &["sync", "--frozen", "--offline"]);
    assert_status(
        &frozen,
        2,
        "sync --frozen in a module of an unlocked reactor",
    );
    let stderr = String::from_utf8_lossy(&frozen.stderr);
    let create = format!("raeva -C {quoted} sync --offline");
    assert!(
        stderr.contains(&format!(
            "which has no raeva.lock yet: run '{create}' to create one that covers every module\n"
        )),
        "{stderr}"
    );
    // So is one with -f, alone or among other short options, which the
    // sync it suggests drops as it does --frozen.
    for (flags, kept) in [("-f", ""), ("-qf", " -q"), ("-fv", " -v")] {
        let frozen = run(&module, &["sync", flags, "--offline"]);
        assert_status(&frozen, 2, flags);
        let stderr = String::from_utf8_lossy(&frozen.stderr);
        assert!(
            stderr.contains(&format!(
                "which has no raeva.lock yet: run 'raeva -C {quoted} sync{kept} --offline' to \
                 create one that covers every module\n"
            )),
            "{flags}: {stderr}"
        );
    }
    #[cfg(unix)]
    {
        assert_success(&paste(&module, &create), &create);
        fs::remove_file(root.join("raeva.lock")).expect("remove the lock just created");
    }
    // A plain sync there says the reactor has none too.
    let plain = run(&module, &["sync", "--offline"]);
    assert_status(&plain, 2, "sync in a module of an unlocked reactor");
    let stderr = String::from_utf8_lossy(&plain.stderr);
    assert!(
        stderr.contains(&format!(
            "which has no raeva.lock yet: run '{create}' to create one that covers every \
             module, or 'raeva -C . sync' to lock this directory on its own\n"
        )),
        "{stderr}"
    );
    // Where it has one, at the reactor's.
    assert_success(
        &run(&root, &["sync", "--offline"]),
        "sync at the reactor root",
    );
    // doctor in the module checks the reactor's, not a lock of its own.
    let doctor = run(&module, &["--json", "--offline", "doctor"]);
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("doctor JSON");
    let plugins = (envelope["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter())
    .find(|check| check["check"] == "plugins")
    .unwrap_or_else(|| panic!("no plugins row: {stdout}"));
    assert_eq!(
        plugins["details"],
        format!(
            "this directory is a module of the Maven project in {}, whose raeva.lock covers \
             every module: run 'raeva -C {quoted} doctor'",
            root_path.display()
        ),
        "{stdout}"
    );
    for dir in [&module, &below, &root_src] {
        // A quote, which `mvn` joins arguments across, keeps the hint
        // there, in words.
        for args in [
            &["mvn", "package"][..],
            &["mvn", "-Pa\"b", "package"],
            &["tree"],
            &["sync", "--frozen"],
        ] {
            let output = run(dir, args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if args == ["sync", "--frozen"] {
                // The same check, at the root, and the same usage error
                // in the module and below it.
                assert_status(&output, 2, &format!("sync --frozen in {}", dir.display()));
                let check = format!("raeva -C {quoted} sync --frozen");
                let covers = match dir == &module {
                    true => "every module",
                    false => "it",
                };
                assert!(
                    stderr.contains(&format!(
                        "whose raeva.lock covers {covers}: run '{check}'\n"
                    )),
                    "{stderr}"
                );
                #[cfg(unix)]
                assert_success(&paste(dir, &check), &check);
                continue;
            }
            if dir != &module {
                let pl = match dir == &root_src {
                    true => "",
                    false => " -pl modules/io",
                };
                assert_status(&output, 2, &format!("{args:?} in {}", dir.display()));
                let advice = match args {
                    ["mvn", "package"] => format!("run 'raeva -C {quoted} mvn{pl} package'"),
                    ["mvn", ..] => format!(
                        "run this command again with -C {quoted} before 'mvn'{}",
                        match pl {
                            "" => "",
                            _ => " and -pl modules/io after it",
                        }
                    ),
                    _ => format!("run 'raeva -C {quoted} {}'", args.join(" ")),
                };
                assert_eq!(
                    stderr.lines().next(),
                    Some(
                        format!(
                            "error: this directory is part of the Maven project in {}, whose \
                             raeva.lock covers it: {advice}",
                            root_path.display()
                        )
                        .as_str()
                    ),
                    "{args:?} in {}",
                    dir.display()
                );
                continue;
            }
            assert_status(&output, 3, &format!("{args:?} in {}", dir.display()));
            // raeva mvn's hint gives the command, the module's build.
            let add = match args[0] {
                "mvn" => String::new(),
                _ => format!(": add -C {quoted}"),
            };
            let note = match dir == &root_src {
                true => format!("{part_of}{add})"),
                false => format!("{part_of}, whose raeva.lock covers every module{add})"),
            };
            assert!(
                stderr.starts_with(&format!("error: {note}")) && !stderr.contains("sync --build"),
                "{args:?}: {stderr}"
            );
            let module = match dir == &root_src {
                true => "",
                false => " -pl modules/io",
            };
            if args == ["mvn", "package"] {
                assert!(
                    stderr.contains(&format!("Run 'raeva -C {quoted} mvn{module} package'")),
                    "{stderr}"
                );
            } else if args[0] == "mvn" {
                let module = match module {
                    "" => "",
                    _ => " and -pl modules/io after it",
                };
                assert!(
                    stderr.contains(&format!(
                        "Run this command again with -C {quoted} before 'mvn'{module}"
                    )),
                    "{stderr}"
                );
            }
        }
    }
    // A -pl read in the module that names no module from there is no path
    // from the root either: the hint says so and gives no command.
    let output = run(&module, &["mvn", "-pl", "modules/io", "package"]);
    assert_status(&output, 3, "mvn -pl of no module from the module");
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The working directory can use a Windows short name such as RUNNER~1.
    let shown = stderr
        .split_once("Maven reads the -pl entry modules/io from ")
        .and_then(|(_, rest)| {
            rest.split_once(", where it names no module, so raeva suggests no command")
        })
        .unwrap_or_else(|| panic!("{stderr}"))
        .0;
    assert_eq!(
        dunce::canonicalize(shown).unwrap(),
        dunce::canonicalize(&module).unwrap(),
        "{stderr}"
    );
    assert!(!stderr.contains("modules/io/modules/io"), "{stderr}");
    fs::remove_file(root.join("raeva.lock")).expect("remove the reactor's lock");
    // The suggestion keeps the -C, without which sync here is refused.
    let tree = raeva(&["-C", ".", "tree"]);
    let stderr = String::from_utf8_lossy(&tree.stderr);
    assert!(
        stderr.contains("Run 'raeva -C . sync' to create it"),
        "{stderr}"
    );
    assert_success(&sync(&["-C", "."]), "-C .");
    assert!(module.join("raeva.lock").exists());
    fs::remove_file(module.join("raeva.lock")).expect("remove lock");
    // A profile, even one active by default, and a property may be switched
    // off or overridden from outside the POM, so they do not refuse.
    for modules in [
        "<profiles><profile><id>all</id><activation><activeByDefault>true\
         </activeByDefault></activation><modules><module>modules/io</module></modules>\
         </profile></profiles>",
        "<modules><module>${dir}/io</module></modules><properties><dir>modules</dir>\
         </properties>",
    ] {
        fs::write(root.as_path().join("pom.xml"), pom("root", modules)).expect("root pom");
        assert_success(&sync(&[]), modules);
        fs::remove_file(module.join("raeva.lock")).expect("remove lock");
    }
    let literal = pom("root", "<modules><module>modules/io</module></modules>");
    fs::write(root.as_path().join("pom.xml"), literal).expect("root pom");
    assert_status(&sync(&[]), 2, "literal entry again");
    fs::write(module.join("raeva.toml"), "").expect("raeva.toml");
    assert_success(&sync(&[]), "raeva.toml");
}

/// From below a project's root, as in its `src/main/java`, a sync and each
/// command that reads the lock is a usage error that names the root and the
/// command to run there with `-C`: the same command where the root holds
/// raeva.lock, the sync that creates one where it does not. Outside any
/// project the message stays bare.
#[test]
fn a_command_below_a_project_root_names_the_root() {
    let project = Project::synced();
    let root = dunce::canonicalize(project.root()).expect("canonical root");
    let below = root.join("src/main/java");
    fs::create_dir_all(&below).expect("mkdir src/main/java");
    let word = crate::common::shell_word(&root.display().to_string());
    let run = |dir: &std::path::Path, args: &[&str]| {
        let mut command = crate::common::raeva_typed(project.home());
        (command.current_dir(dir).args(args).output()).expect("run raeva")
    };
    let commands: [&[&str]; 7] = [
        &["sync", "--frozen"],
        &["mvn", "test"],
        &["tree"],
        &["why", "org.test:lib"],
        &["export-m2", "--dry-run"],
        &["lock", "verify"],
        &["vuln"],
    ];
    for locked in [true, false] {
        if !locked {
            fs::remove_file(root.join("raeva.lock")).expect("remove the lock");
        }
        for args in commands {
            let output = run(&below, args);
            assert_status(
                &output,
                2,
                &format!("{args:?} below the root, locked {locked}"),
            );
            let rerun = match (args[0], locked) {
                ("mvn", true) => format!("raeva -C {word} mvn test"),
                ("mvn", false) => format!("raeva -C {word} sync --build test"),
                (_, true) => format!("raeva -C {word} {}", args.join(" ")),
                (_, false) => format!("raeva -C {word} sync"),
            };
            let said = match locked {
                true => format!("whose raeva.lock covers it: run '{rerun}'"),
                false => format!("which has no raeva.lock yet: run '{rerun}' to create one"),
            };
            assert_eq!(
                String::from_utf8_lossy(&output.stderr).lines().next(),
                Some(
                    format!(
                        "error: this directory is part of the Maven project in {}, {}",
                        root.display(),
                        said
                    )
                    .as_str()
                ),
                "{args:?}, locked {locked}"
            );
        }
    }
    let elsewhere = tempfile::TempDir::new().expect("elsewhere");
    let output = run(elsewhere.path(), &["mvn", "test"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_status(&output, 3, "raeva mvn outside any project");
    assert!(
        stderr.contains("error: lockfile not found: raeva.lock\n") && !stderr.contains("part of"),
        "{stderr}"
    );
}

/// A pom.xml above a directory names its project only where the directory
/// is part of it: below a module, or below the root's `src`. Never one in
/// the home directory or above it, above the checkout, or one raeva cannot
/// read; there the message stays as raeva 0.7.0 printed it.
#[test]
fn a_command_names_no_project_the_directory_is_not_part_of() {
    let base = tempfile::TempDir::new().expect("base");
    let base = dunce::canonicalize(base.path()).expect("canonical base");
    let elsewhere = tempfile::TempDir::new().expect("home");
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
               <artifactId>a</artifactId><version>1</version></project>";
    let project = |dir: &str| {
        fs::create_dir_all(base.join(dir)).expect("mkdir");
        fs::write(base.join(dir).join("pom.xml"), pom).expect("pom.xml");
    };
    let run = |home: &std::path::Path, dir: &std::path::Path, args: &[&str]| {
        fs::create_dir_all(dir).expect("mkdir");
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_raeva"));
        command
            .env("RAEVA_HOME", elsewhere.path().join("raeva"))
            .env("HOME", home)
            .env("USERPROFILE", home);
        crate::common::isolate_maven_user_home(&mut command, home, "");
        (command.current_dir(dir).args(args).output()).expect("run raeva")
    };
    // The home directory holds a POM, and the directory is not its `src`.
    project("h2");
    // A stray POM two levels up.
    project("stray");
    // The home directory's own `src`.
    project("hsrc");
    // A checkout below a project's `src`: a worktree, whose .git is a file.
    project("outer");
    fs::create_dir_all(base.join("outer/src/x")).expect("mkdir");
    fs::write(base.join("outer/src/x/.git"), "gitdir: elsewhere\n").expect(".git");
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut cases = vec![
        (base.join("h2"), base.join("h2/work/notes")),
        (elsewhere.path().to_path_buf(), base.join("stray/a/notes")),
        (base.join("hsrc"), base.join("hsrc/src/main")),
        (elsewhere.path().to_path_buf(), base.join("outer/src/x/y")),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        project("unreadable");
        let file = base.join("unreadable/pom.xml");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).expect("chmod");
        // Root reads it anyway.
        if fs::read(&file).is_err() {
            cases.push((elsewhere.path().to_path_buf(), base.join("unreadable/src")));
        }
    }
    for (home, dir) in &cases {
        for args in [&["mvn", "test"][..], &["tree"], &["sync", "--frozen"]] {
            let output = run(home, dir, args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_status(&output, 3, &format!("{args:?} in {}", dir.display()));
            assert!(
                stderr.starts_with("error: lockfile not found: raeva.lock\n")
                    && !stderr.contains("-C"),
                "{args:?} in {}: {stderr}",
                dir.display()
            );
        }
    }
    // A checkout whose root holds the POM: its `src` is part of it.
    project("checkout");
    fs::create_dir_all(base.join("checkout/.git")).expect(".git");
    let output = run(elsewhere.path(), &base.join("checkout/src/main"), &["tree"]);
    assert_status(&output, 2, "tree below the checkout's root");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with(&format!(
            "error: this directory is part of the Maven project in {}, which has no raeva.lock \
             yet: run 'raeva -C ",
            base.join("checkout").display()
        )),
        "{stderr}"
    );
}

/// The refusal follows a module entry that names an aggregator's POM file
/// under another name: the root lists `mid/agg.xml`, which lists the module.
/// A pom.xml beside a module file the root lists is no module, and locks on
/// its own.
#[test]
fn sync_in_a_module_directory_follows_a_named_module_file() {
    let temp = tempfile::TempDir::new().expect("root");
    let root = dunce::canonicalize(temp.path()).expect("canonical root");
    let home = tempfile::TempDir::new().expect("home");
    let pom = |artifact: &str, rest: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
             <artifactId>{artifact}</artifactId><version>1</version>\
             <packaging>pom</packaging>{rest}</project>"
        )
    };
    let leaf = root.join("mid/leaf");
    fs::create_dir_all(&leaf).expect("mkdir");
    fs::write(leaf.join("pom.xml"), pom("leaf", "")).expect("leaf pom");
    fs::write(
        root.join("mid/agg.xml"),
        pom("mid", "<modules><module>leaf</module></modules>"),
    )
    .expect("aggregator");
    let raeva = |dir: &std::path::Path| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_raeva"));
        command
            .env("RAEVA_HOME", home.path())
            .env("HOME", home.path());
        crate::common::isolate_maven_user_home(&mut command, home.path(), "");
        let command = command.current_dir(dir).args(["sync", "--offline"]);
        command.output().expect("run raeva")
    };
    let root_pom = |modules: &str| {
        fs::write(
            root.join("pom.xml"),
            pom("root", &format!("<modules>{modules}</modules>")),
        )
        .expect("root pom")
    };
    root_pom("<module>mid/agg.xml</module>");
    let refused = raeva(&leaf);
    assert_status(&refused, 2, "sync in a module of a named aggregator");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("is a module of the Maven project in"),
        "{stderr}"
    );
    assert!(!leaf.join("raeva.lock").exists());
    fs::write(leaf.join("custom.xml"), pom("custom", "")).expect("custom pom");
    root_pom("<module>mid/leaf/custom.xml</module>");
    assert_success(&raeva(&leaf), "a pom.xml beside a listed module file");
    assert!(leaf.join("raeva.lock").exists());
}

/// A project depending on `libs` libraries that a stub central serves with
/// `.sha256` sidecars. The server stops when dropped.
fn stub_libraries(libs: usize) -> (rv_test_support::http::StubServer, tempfile::TempDir) {
    let mut files = std::collections::HashMap::from([(
        "/org/example/parent/1/parent-1.pom".to_string(),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
         <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>\
         </project>"
            .to_string(),
    )]);
    let mut dependencies = String::new();
    for lib in (0..libs).map(|n| format!("lib{n}")) {
        files.insert(
            format!("/org/example/{lib}/1/{lib}-1.pom"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.example\
                 </groupId><artifactId>parent</artifactId><version>1</version></parent>\
                 <artifactId>{lib}</artifactId></project>"
            ),
        );
        files.insert(
            format!("/org/example/{lib}/1/{lib}-1.jar"),
            format!("{lib} jar"),
        );
        dependencies.push_str(&format!(
            "<dependency><groupId>org.example</groupId><artifactId>{lib}</artifactId>\
             <version>1</version></dependency>"
        ));
    }
    let server = crate::common::sha256_repository(files);
    let project = tempfile::TempDir::new().unwrap();
    crate::common::write_repo_toml(
        project.path(),
        "central",
        &format!("http://{}/", server.addr()),
    );
    fs::write(
        project.path().join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version><dependencies>{dependencies}\
             </dependencies></project>"
        ),
    )
    .unwrap();
    (server, project)
}

/// Overwrites `len` bytes of the database file at `path` from `offset`, or
/// to its end for `None`.
fn damage(path: &std::path::Path, offset: u64, len: Option<u64>) {
    use std::io::{Seek, SeekFrom, Write};
    // A run can exit with its writes still in the WAL, as durable there;
    // move them into the file the damage is for.
    let busy: i64 = rusqlite::Connection::open(path)
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0, "{}", path.display());
    let mut file = fs::File::options().write(true).open(path).unwrap();
    let size = file.metadata().unwrap().len();
    assert!(size > offset, "{}: {size}", path.display());
    file.seek(SeekFrom::Start(offset)).unwrap();
    let len = len.unwrap_or(size - offset);
    file.write_all(&vec![0x5a; len as usize]).unwrap();
}

/// A store index or metadata cache damaged past its schema page, as a CI
/// cache restore can bring back on every run, passes the check at open; the
/// first query that reads the damage recreates it, so this run and the next
/// succeed and the lock keeps its bytes.
#[test]
fn a_database_damaged_past_its_schema_page_is_recreated_mid_run() {
    let (_server, project) = stub_libraries(1);
    let lock_path = project.path().join("raeva.lock");
    for database in ["store/index.sqlite", "metadata.db"] {
        for args in [&["sync", "--frozen"][..], &["sync"]] {
            let home = tempfile::TempDir::new().unwrap();
            let run = || crate::common::run_raeva(project.path(), home.path(), args);
            let _ = fs::remove_file(&lock_path);
            assert_success(
                &crate::common::run_raeva(project.path(), home.path(), &["sync"]),
                "cold sync",
            );
            let locked = fs::read(&lock_path).unwrap();
            damage(&home.path().join(database), 4096, None);
            let first = run();
            let what = format!("{database} {args:?}");
            assert_success(&first, &what);
            assert!(
                text(&first).contains("DATABASE_RECREATED"),
                "{what}: {}",
                text(&first)
            );
            let second = run();
            assert_success(&second, &what);
            assert!(!text(&second).contains("DATABASE_RECREATED"), "{what}");
            assert_eq!(fs::read(&lock_path).unwrap(), locked, "{what}");
        }
    }
}

/// A store index or metadata cache that a newer raeva stamped with a later
/// generation fails the run with an error that names the file, and the
/// file keeps its bytes. The hint says to run the newer raeva, and to
/// delete only the metadata cache, which is not the store's index.
#[test]
fn a_database_a_newer_raeva_wrote_is_named_and_kept() {
    let (_server, project) = stub_libraries(1);
    for database in ["store/index.sqlite", "metadata.db"] {
        let home = tempfile::TempDir::new().unwrap();
        let sync = |args: &[&str]| crate::common::run_raeva(project.path(), home.path(), args);
        let _ = fs::remove_file(project.path().join("raeva.lock"));
        assert_success(&sync(&["sync"]), "cold sync");
        let path = database
            .split('/')
            .fold(home.path().to_path_buf(), |path, part| path.join(part));
        rusqlite::Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 99)
            .unwrap();
        let bytes = fs::read(&path).unwrap();
        for args in [&["sync", "--update"][..], &["--json", "sync", "--update"]] {
            let output = sync(args);
            let what = format!("{database} {args:?}");
            assert!(!output.status.success(), "{what}");
            // The JSON document escapes the backslashes of a Windows path.
            let text = if args.contains(&"--json") {
                let failed = envelope(&output);
                let hints = failed["hints"].as_array().expect("hints");
                (std::iter::once(&failed["error"]).chain(hints))
                    .map(|line| line.as_str().expect("a string"))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                text(&output)
            };
            let name = fs::canonicalize(&path).unwrap_or(path.clone());
            assert!(
                text.contains("written by a newer raeva")
                    && (text.contains(&path.display().to_string())
                        || text.contains(&name.display().to_string())),
                "{what}: {text}"
            );
            assert!(text.contains("Run the newer raeva"), "{what}: {text}");
            let deletes = "and its -wal and -shm files while no raeva runs: it is a cache";
            assert_eq!(
                text.contains("delete"),
                database == "metadata.db" && text.contains(deletes),
                "{what}: {text}"
            );
        }
        assert_eq!(fs::read(&path).unwrap(), bytes, "{database}");
    }
}

/// A store index or metadata cache of an earlier generation, with a table
/// of a name this raeva uses in an older shape, is started anew: a dry-run
/// GC finds nothing recorded and leaves the file as it is, and the next run
/// recreates it, keeps the stored files and goes on. An offline check needs
/// the POMs the old cache held, so it fails until one run online.
#[test]
fn a_database_of_an_earlier_generation_is_started_anew() {
    fn files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => files(&path, found),
                false => found.push(path),
            }
        }
    }
    let (server, project) = stub_libraries(1);
    let lock_path = project.path().join("raeva.lock");
    let jars = || {
        (server.requests().iter())
            .filter(|request| request.path.ends_with(".jar"))
            .count()
    };
    // 0.6.1 wrote generation 2 of the index; 0.7.0 before the cache tables
    // lost their suffixes wrote generation 3 of the cache.
    for (database, older) in [
        (
            "store/index.sqlite",
            "CREATE TABLE served_files (group_id TEXT, older_column TEXT);
             PRAGMA user_version = 2;",
        ),
        (
            "metadata.db",
            "DROP TABLE snapshot_checks;
             CREATE TABLE snapshot_checks (project TEXT PRIMARY KEY, older_column INTEGER);
             PRAGMA user_version = 3;",
        ),
    ] {
        let home = tempfile::TempDir::new().unwrap();
        let run = |args: &[&str]| crate::common::run_raeva(project.path(), home.path(), args);
        let _ = fs::remove_file(&lock_path);
        assert_success(&run(&["sync"]), "cold sync");
        let locked = fs::read(&lock_path).unwrap();
        // A file written again would take a new modification time.
        let blobs = || {
            let mut found = Vec::new();
            files(&home.path().join("store/blobs"), &mut found);
            found.sort();
            (found.into_iter())
                .map(|path| {
                    let modified = fs::metadata(&path).unwrap().modified().unwrap();
                    (path, modified)
                })
                .collect::<Vec<_>>()
        };
        let stored = blobs();
        assert!(!stored.is_empty());
        let path = database
            .split('/')
            .fold(home.path().to_path_buf(), |path, part| path.join(part));
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(older).unwrap();
        drop(conn);
        let bytes = fs::read(&path).unwrap();

        let dry_run = run(&["store", "gc", "--dry-run"]);
        assert_success(&dry_run, &format!("{database} gc --dry-run"));
        assert_eq!(
            text(&dry_run).contains("this store has recorded no project's use yet"),
            database == "store/index.sqlite",
            "{database}: {}",
            text(&dry_run)
        );
        assert_eq!(fs::read(&path).unwrap(), bytes, "{database}");

        if database == "metadata.db" {
            let offline = run(&["--offline", "sync", "--frozen"]);
            assert_status(&offline, 5, "offline frozen sync on a new cache");
            let said = text(&offline);
            let recreated = "DATABASE_RECREATED: deleted a damaged or older database";
            assert!(said.contains(recreated), "{said}");
            assert!(said.contains("written by an older raeva"), "{said}");
            assert!(
                said.contains("run 'raeva sync' without --offline"),
                "{said}"
            );
        }
        let downloaded = jars();
        let first = run(&["sync", "--frozen"]);
        let what = format!("{database} sync --frozen");
        assert_success(&first, &what);
        assert_eq!(
            text(&first).contains("written by an older raeva"),
            database != "metadata.db",
            "{what}: {}",
            text(&first)
        );
        for args in [
            &["sync", "--frozen"][..],
            &["--offline", "sync", "--frozen"],
        ] {
            let again = run(args);
            assert_success(&again, &format!("{database} {args:?}"));
            assert!(!text(&again).contains("DATABASE_RECREATED"), "{what}");
        }
        assert_success(&run(&["store", "gc", "--dry-run"]), "gc --dry-run");
        assert_eq!(fs::read(&lock_path).unwrap(), locked, "{what}");
        assert_eq!(blobs(), stored, "{what}");
        // Which repository served a stored file is known again only from
        // the repository's answer.
        let asked = usize::from(database == "store/index.sqlite");
        assert_eq!(jars(), downloaded + asked, "{what}");
        let kept: i64 = rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE sql LIKE '%older_column%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, 0, "{what}");
    }
}

/// Rows written before a query read the damage go with the recreated
/// database: the index rows of the files a restore found, which an offline
/// run needs, and the POMs it seeded into the metadata cache.
#[test]
fn a_database_recreated_mid_restore_keeps_what_the_restore_wrote_before() {
    let (_server, project) = stub_libraries(60);
    let parent = "org/example/parent/1/parent-1.pom";
    for (database, table) in [
        ("store/index.sqlite", "served_files_v2"),
        ("metadata.db", "pom_cache"),
    ] {
        let home = tempfile::TempDir::new().unwrap();
        let sync = |args: &[&str]| crate::common::run_raeva(project.path(), home.path(), args);
        let _ = fs::remove_file(project.path().join("raeva.lock"));
        assert_success(&sync(&["sync"]), "cold sync");
        let path = home.path().join(database);
        let leaves: Vec<i64> = rusqlite::Connection::open(&path)
            .unwrap()
            .prepare(&format!(
                "SELECT pageno FROM dbstat WHERE name = '{table}' AND pagetype = 'leaf' \
                 ORDER BY pageno"
            ))
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(leaves.len() > 1, "{database}: {leaves:?}");
        damage(
            &path,
            (leaves[leaves.len() - 1] as u64 - 1) * 4096,
            Some(4096),
        );
        let first = sync(&["sync", "--frozen"]);
        assert_success(&first, database);
        assert!(
            text(&first).contains("DATABASE_RECREATED"),
            "{}",
            text(&first)
        );
        assert_success(&sync(&["sync", "--frozen", "--offline"]), database);
        let cached: bool = rusqlite::Connection::open(home.path().join("metadata.db"))
            .unwrap()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM pom_cache WHERE path = ?1)",
                [parent],
                |row| row.get(0),
            )
            .unwrap();
        assert!(cached, "{database}: {parent}");
    }
}

/// Two runs that start together on a damaged store index or metadata cache
/// both succeed: the first to find the damage recreates the file once the
/// other has closed it too, and the other opens the new one.
#[test]
fn runs_started_together_on_a_damaged_database_both_succeed() {
    let (_server, project) = stub_libraries(20);
    let twin = tempfile::TempDir::new().unwrap();
    let lock_path = project.path().join("raeva.lock");
    for database in ["store/index.sqlite", "metadata.db"] {
        for args in [&["sync", "--frozen"][..], &["sync"]] {
            let home = tempfile::TempDir::new().unwrap();
            let _ = fs::remove_file(&lock_path);
            assert_success(
                &crate::common::run_raeva(project.path(), home.path(), &["sync"]),
                "cold sync",
            );
            let locked = fs::read(&lock_path).unwrap();
            for file in ["pom.xml", "raeva.toml", "raeva.lock"] {
                fs::copy(project.path().join(file), twin.path().join(file)).unwrap();
            }
            damage(&home.path().join(database), 4096, None);
            let runs: Vec<_> = [project.path(), twin.path()]
                .map(|root| {
                    crate::common::raeva_command(root, home.path())
                        .args(args)
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .unwrap()
                })
                .into_iter()
                .collect();
            let what = format!("{database} {args:?}");
            for run in runs {
                assert_success(&run.wait_with_output().unwrap(), &what);
            }
            assert_eq!(fs::read(&lock_path).unwrap(), locked, "{what}");
            assert_eq!(
                fs::read(twin.path().join("raeva.lock")).unwrap(),
                locked,
                "{what}"
            );
        }
    }
}

/// A cached POM whose bytes changed after they were written is fetched
/// again, so a sync without a lock writes the one the repository's POMs
/// give, not one the changed bytes give.
#[test]
fn a_cached_pom_that_no_longer_matches_its_digest_is_fetched_again() {
    let (_server, project) = stub_libraries(1);
    let home = tempfile::TempDir::new().unwrap();
    let lock_path = project.path().join("raeva.lock");
    let sync = || crate::common::run_raeva(project.path(), home.path(), &["sync"]);
    let _ = fs::remove_file(&lock_path);
    assert_success(&sync(), "cold sync");
    let locked = fs::read(&lock_path).unwrap();
    fs::remove_file(&lock_path).unwrap();
    let edited = rusqlite::Connection::open(home.path().join("metadata.db"))
        .unwrap()
        .execute(
            "UPDATE pom_cache SET content = ?1 WHERE path = 'org/example/parent/1/parent-1.pom'",
            [
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
              <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>\
              <!-- edited --></project>"
                    .as_bytes(),
            ],
        )
        .unwrap();
    assert_eq!(edited, 1);
    let run = sync();
    assert_success(&run, "sync");
    assert!(text(&run).contains("CACHE_ENTRY_DAMAGED"), "{}", text(&run));
    assert_eq!(fs::read(&lock_path).unwrap(), locked);
}

/// A project whose `org.test:app` depends on `org.test:lib:1.0` and, through
/// a range, on `org.test:ext`, published at 1.0.
fn ranged_project() -> Project {
    let mut files = vec![("pom.xml".to_string(), RANGED_ROOT.to_string())];
    files.extend(ext_releases(&["1.0"]));
    files.push(ext_listing(&["1.0"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::synced_with(&files)
}

/// The version listing of `org.test:ext` in the project's repository.
fn ext_listing(versions: &[&str]) -> (String, String) {
    let versions: String = (versions.iter())
        .map(|version| format!("<version>{version}</version>"))
        .collect();
    (
        "repository/org/test/ext/maven-metadata.xml".to_string(),
        format!(
            "<metadata><groupId>org.test</groupId><artifactId>ext</artifactId>\
             <versioning><versions>{versions}</versions></versioning></metadata>"
        ),
    )
}

fn is_lib(coordinate: &rv_maven_types::ArtifactCoord) -> bool {
    coordinate.gav.artifact.as_str() == "lib"
}

const RANGED_ROOT: &str = r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.test</groupId><artifactId>app</artifactId><version>1</version>
  <repositories>
    <repository><id>project-local</id><url>file://${project.basedir}/repository/</url></repository>
  </repositories>
  <dependencies>
    <dependency><groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>
    <dependency><groupId>org.test</groupId><artifactId>ext</artifactId><version>[1.0,2)</version></dependency>
  </dependencies>
</project>
"#;

/// `--frozen` resolves again also when the POMs match raeva.lock, so a lock
/// edited by hand fails, its graph digests recomputed as raeva writes them,
/// while no version published inside a range since the lock was written
/// moves the range: the check offers a range only the versions the lock
/// records. The one exception is a range it records no version of, which
/// is offered every version listed: in a module, a range that adds nothing
/// to the graph, has a reactor module's version in it and lists no version
/// with a POM; in a build extension's realm, a range that took no jar
/// there. A version published later in it changes nothing the check
/// accepts ([`frozen_offers_a_range_the_reactor_is_in_each_version_listed`]).
#[test]
fn frozen_resolves_again_and_refuses_a_lock_edited_alone() {
    use rv_lock::{LockEdge, LockPlatform, Lockfile, Scope};
    use rv_maven_types::ArtifactCoord;

    let project = ranged_project();
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    for (path, text) in ext_releases(&["1.1"])
        .into_iter()
        .chain([ext_listing(&["1.0", "1.1"])])
    {
        let path = project.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let frozen = [
        &["sync", "--frozen"][..],
        &["sync", "--frozen", "--offline"],
    ];
    for args in frozen {
        assert_success(&project.raeva(args), &format!("{args:?} keeps ext 1.0"));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{args:?}");
    }

    let lock = Lockfile::read(&lock_path).unwrap();
    type Edit = fn(&mut LockPlatform);
    let edits: [(&str, Edit); 4] = [
        ("a dropped dependency", |platform| {
            platform.artifacts.retain(|row| !is_lib(&row.coordinate));
            (platform.modules[0].packages).retain(|package| !is_lib(&package.coordinate));
        }),
        ("another version", |platform| {
            let rows = (platform.artifacts.iter_mut()).map(|row| &mut row.coordinate);
            let packages = (platform.modules[0].packages.iter_mut()).map(|row| &mut row.coordinate);
            for coordinate in rows.chain(packages).filter(|coordinate| is_lib(coordinate)) {
                *coordinate = ArtifactCoord::new("org.test", "lib", "1.1", "jar", None);
            }
        }),
        ("another scope", |platform| {
            for package in &mut platform.modules[0].packages {
                if is_lib(&package.coordinate) {
                    package.scope = Scope::Test;
                    package.direct_scope = package.direct_scope.map(|_| Scope::Test);
                }
            }
        }),
        ("an added edge", |platform| {
            (platform.modules[0].edges).push(LockEdge::new(0, 1, rv_lock::Scope::Compile, false));
        }),
    ];
    for (edit, change) in edits {
        let mut edited = lock.clone();
        change(&mut edited.platforms[0]);
        edited.write_atomic(&lock_path).unwrap();
        let text = fs::read_to_string(&lock_path).unwrap();
        assert_ne!(text, written, "{edit}");
        for args in frozen {
            let output = project.raeva(&[&["--json"][..], args].concat());
            assert_status(&output, 7, &format!("{edit}: {args:?}"));
            assert_eq!(
                envelope(&output)["code"],
                "LOCKFILE_MISMATCH",
                "{edit}: {args:?}"
            );
            assert_eq!(
                fs::read_to_string(&lock_path).unwrap(),
                text,
                "{edit}: {args:?}"
            );
        }
    }
}

/// The project of `files`, synced offline with `central` an empty
/// repository, so a POM no repository serves is missing.
fn synced_with_an_empty_central(files: &[(&str, &str)]) -> Project {
    let project = Project::with(files);
    let empty = project.root().join("empty");
    fs::create_dir_all(&empty).unwrap();
    fs::write(
        project.root().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"central\"\nurl = \"{}\"\n",
            url::Url::from_directory_path(&empty).unwrap()
        ),
    )
    .unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "offline sync");
    project
}

/// `org.test:<artifact>:<version>` with `body` inside its `<project>`, and
/// a jar unless `body` sets the packaging, published with SHA-256 files.
fn release(artifact: &str, version: &str, body: &str) -> Vec<(String, String)> {
    let dir = format!("repository/org/test/{artifact}/{version}");
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion>{body}<groupId>org.test</groupId>\
         <artifactId>{artifact}</artifactId><version>{version}</version></project>"
    );
    let mut files = vec![(format!("{artifact}-{version}.pom"), pom)];
    if !body.contains("<packaging>") {
        files.push((
            format!("{artifact}-{version}.jar"),
            format!("{artifact} {version}"),
        ));
    }
    let mut published = Vec::new();
    for (name, text) in files {
        published.push((
            format!("{dir}/{name}.sha256"),
            crate::common::sha256_hex(text.as_bytes()),
        ));
        published.push((format!("{dir}/{name}"), text));
    }
    published
}

/// The version listing of `org.test:<artifact>`.
fn listing(artifact: &str, versions: &[&str]) -> (String, String) {
    let versions: String = (versions.iter())
        .map(|version| format!("<version>{version}</version>"))
        .collect();
    (
        format!("repository/org/test/{artifact}/maven-metadata.xml"),
        format!(
            "<metadata><groupId>org.test</groupId><artifactId>{artifact}</artifactId>\
             <versioning><versions>{versions}</versions></versioning></metadata>"
        ),
    )
}

fn dependency(artifact: &str, version: &str) -> String {
    format!(
        "<dependency><groupId>org.test</groupId><artifactId>{artifact}</artifactId>\
         <version>{version}</version></dependency>"
    )
}

/// A losing range is listed under each id of a repository that listed it
/// where no list names a version in it: `m2` reads only `repo-a`, where the
/// range of the losing `c:2` on `lib` found `2.0`, which has no POM there to
/// pin, and `m1` locks `lib:2.1`
/// from `repo-b` under `x-id`, which `m2` does not read. `m3` reads both and
/// records the range for each. `mvn -o` reads `m2`'s range in `repo-a`'s
/// list only, so the export lists `2.0` there and nowhere else.
#[test]
fn export_lists_a_losing_range_under_the_repository_that_listed_it() {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let repos = |ids: &[(&str, &str)]| {
        let repos: String = (ids.iter())
            .map(|(id, dir)| {
                format!("<repository><id>{id}</id><url>file://${{project.basedir}}/../{dir}/</url></repository>")
            })
            .collect();
        format!("<repositories>{repos}</repositories>")
    };
    let module = |name: &str, body: String| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion>\
             <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>1</version></parent>\
             <artifactId>{name}</artifactId>{body}</project>"
        )
    };
    let in_repo = |repo: &str, files: Vec<(String, String)>| -> Vec<(String, String)> {
        (files.into_iter())
            .map(|(path, text)| (path.replacen("repository/", &format!("{repo}/"), 1), text))
            .collect()
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>m1</module><module>m2</module><module>m3</module></modules></project>"
                .to_string(),
        ),
        (
            "m1/pom.xml".to_string(),
            module(
                "m1",
                repos(&[("x-id", "repo-b"), ("repo-a", "repo-a")])
                    + &deps(&[dependency("lib", "2.1"), dependency("c", "2")]),
            ),
        ),
        (
            "m2/pom.xml".to_string(),
            module(
                "m2",
                repos(&[("repo-a", "repo-a")])
                    + &deps(&[dependency("x", "1"), dependency("y", "1")]),
            ),
        ),
        (
            "m3/pom.xml".to_string(),
            module(
                "m3",
                repos(&[("repo-b", "repo-b"), ("repo-a", "repo-a")])
                    + &deps(&[dependency("x", "1"), dependency("y", "1")]),
            ),
        ),
    ];
    let mut repo_a = release("x", "1", &deps(&[dependency("c", "2")]));
    repo_a.extend(release("y", "1", &deps(&[dependency("w", "1")])));
    repo_a.extend(release("w", "1", &deps(&[dependency("c", "[1]")])));
    repo_a.extend(release("c", "1", ""));
    repo_a.extend(release("c", "2", &deps(&[dependency("lib", "[2,3)")])));
    repo_a
        .extend((release("lib", "2.0", "").into_iter()).filter(|(path, _)| !path.contains(".pom")));
    repo_a.push(listing("lib", &["2.0"]));
    files.extend(in_repo("repo-a", repo_a));
    let mut repo_b = release("lib", "2.1", "");
    repo_b.push(listing("lib", &["2.1"]));
    files.extend(in_repo("repo-b", repo_b));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let evicted = |path: &str| {
        let module = (lock.platforms[0].modules.iter())
            .find(|module| module.path == path)
            .unwrap();
        (module.evicted_ranges.iter())
            .map(|r| {
                format!(
                    "{}:{} {} {}",
                    r.artifact,
                    r.range,
                    r.versions.join(" "),
                    r.origin
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(evicted("m2/pom.xml"), ["lib:[2,3) 2.0 ./repo-a/"]);
    assert_eq!(
        evicted("m3/pom.xml"),
        ["lib:[2,3) 2.0 ./repo-a/", "lib:[2,3) 2.1 ./repo-b/"]
    );

    let output = project.raeva(&[
        "--json",
        "export-m2",
        "--m2-path",
        project.m2().to_str().unwrap(),
    ]);
    assert_success(&output, "export-m2");
    let warnings = envelope(&output)["data"]["warnings"].clone();
    let warning = (warnings.as_array().unwrap().iter())
        .find(|warning| warning["code"] == "EXPORT_LOSING_RANGE_VERSIONS")
        .unwrap_or_else(|| panic!("{warnings}"));
    assert_eq!(warning["context"]["coordinates"], "org.test:lib:2.0");
    let versions = |id: &str| {
        let text = fs::read_to_string(
            project
                .m2()
                .join(format!("org/test/lib/maven-metadata-{id}.xml")),
        )
        .unwrap();
        (text.split("<version>").skip(1))
            .map(|rest| rest.split('<').next().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(versions("repo-a"), ["2.0"]);
    assert_eq!(versions("repo-b"), ["2.1"]);
    assert_eq!(versions("x-id"), ["2.1"]);
    assert!(versions("local").is_empty());
}

/// A reactor module with the range's `group:artifact` stands in for its
/// lists only when its version is in the range: `mvn -o` still reads the
/// lists of a range the reactor's `lib:1.0` is not in.
#[test]
fn a_losing_range_the_reactor_has_no_version_in_is_recorded() {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let module = |name: &str, body: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion>\
             <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>1</version></parent>\
             <artifactId>{name}</artifactId>{body}</project>"
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>lib</module><module>app</module></modules></project>"
                .to_string(),
        ),
        (
            "lib/pom.xml".to_string(),
            module("lib", "<version>1.0</version>"),
        ),
        (
            "app/pom.xml".to_string(),
            module(
                "app",
                &format!(
                    "<repositories><repository><id>repo</id>\
                     <url>file://${{project.basedir}}/../repository/</url></repository></repositories>{}",
                    deps(&[dependency("x", "1"), dependency("y", "1")])
                ),
            ),
        ),
    ];
    files.extend(release("x", "1", &deps(&[dependency("c", "2")])));
    files.extend(release("y", "1", &deps(&[dependency("w", "1")])));
    files.extend(release("w", "1", &deps(&[dependency("c", "[1]")])));
    files.extend(release("c", "1", ""));
    files.extend(release("c", "2", &deps(&[dependency("lib", "[2,3)")])));
    files.extend(release("lib", "2.0", ""));
    files.push(listing("lib", &["2.0"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let app = (lock.platforms[0].modules.iter())
        .find(|module| module.path == "app/pom.xml")
        .unwrap();
    let evicted: Vec<_> = (app.evicted_ranges.iter())
        .map(|r| {
            format!(
                "{}:{} {} {}",
                r.artifact,
                r.range,
                r.origin,
                r.versions.join(" ")
            )
        })
        .collect();
    assert_eq!(evicted, ["lib:[2,3) ./repository/ 2.0"]);
}

/// The files of a project whose `x:1` declares `c:2`, which loses to the
/// nearer `c:1` and declares `range` on `z`, which lists `1.0` and `2.0`.
fn nearer_loser_files(mode: &str, range: &str) -> Vec<(String, String)> {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories>{}</project>",
        deps(&[dependency("c", "1"), dependency("x", "1")])
    );
    let mut files = vec![
        ("pom.xml".to_string(), root),
        (
            "raeva.toml".to_string(),
            format!("[lock]\nmaven = \"{mode}\"\n"),
        ),
    ];
    files.extend(release("x", "1", &deps(&[dependency("c", "2")])));
    files.extend(release("c", "1", ""));
    files.extend(release("c", "2", &deps(&[dependency("z", range)])));
    files.extend(release("z", "1.0", ""));
    files.extend(release("z", "2.0", ""));
    files.push(listing("z", &["1.0", "2.0"]));
    files
}

/// Maven 3.9 reads the whole tree before it mediates, so it lists the range
/// below a version that loses to a nearer one, and `mvn -o` reads that list
/// again. Maven 3.10 does not read below a loser.
#[test]
fn a_range_below_a_nearer_loser_is_recorded_as_maven_39_lists_it() {
    for (mode, expected) in [("3.9", &["z [1.0,3.0) 1.0 2.0"][..]), ("3.10", &[])] {
        let files = nearer_loser_files(mode, "[1.0,3.0)");
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let evicted: Vec<_> = (lock.platforms[0].modules[0].evicted_ranges.iter())
            .map(|r| format!("{} {} {}", r.artifact, r.range, r.versions.join(" ")))
            .collect();
        assert_eq!(evicted, expected, "{mode}");
    }
}

/// Maven 3.9 fails on "No versions available" for a range below a version
/// that loses to a nearer one when no list names a version in it, and Maven
/// 3.10, which does not read below the loser, builds, as Maven 3.9 does with
/// its breadth-first collector.
#[test]
fn a_range_below_a_nearer_loser_with_no_version_fails_as_in_maven_39() {
    let files = nearer_loser_files("3.9", "[5.0,6.0)");
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let output = project.raeva(&["sync", "--offline"]);
    assert_status(&output, 5, "3.9 sync");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("org.test:z matching [5.0,6.0)")
            && stderr.contains("org.test:x:1 -> org.test:c:2"),
        "{stderr}"
    );
    assert!(!project.root().join("raeva.lock").exists());

    let files = nearer_loser_files("3.10", "[5.0,6.0)");
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::synced_with(&files);

    // Maven 3.9's breadth-first collector does not read below the loser.
    let mut files = nearer_loser_files("3.9", "[5.0,6.0)");
    files.push((
        ".mvn/maven.config".to_string(),
        "-Daether.dependencyCollector.impl=bf\n".to_string(),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::synced_with(&files);

    let mut files = nearer_loser_files("3.9", "[5.0,6.0)");
    files.push((
        ".mvn/jvm.config".to_string(),
        "-Daether.dependencyCollector.impl=bf\n".to_string(),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::synced_with(&files);
}

/// Both Maven lines read the POM of the `c:2` that loses to the nearer
/// `c:1`, and Maven 3.9 those of `z:1.0` and `w:1` below it, so `mvn -o`
/// on the export warns of each one it does not find. Of a range there,
/// Maven 3.9 reads the POM of each version listed and what is below it,
/// which raeva.lock pins, so the export writes them too.
#[test]
fn the_poms_maven_reads_of_a_losing_dependency_are_exported() {
    for (mode, z, exports_z) in [
        ("3.9", "1.0", true),
        ("3.10", "1.0", false),
        ("3.9", "[1.0,3.0)", true),
    ] {
        let mut files = nearer_loser_files(mode, z);
        files.retain(|(path, _)| !path.contains("/z/1.0/"));
        files.extend(release(
            "z",
            "1.0",
            &format!("<dependencies>{}</dependencies>", dependency("w", "1")),
        ));
        files.extend(release("w", "1", ""));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let m2 = tempfile::tempdir().expect("m2");
        let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
        assert_status(&output, 0, mode);
        let exported = |pom: &str| m2.path().join(format!("org/test/{pom}.pom")).exists();
        assert!(exported("c/2/c-2"), "{mode} {z}");
        assert_eq!(exported("z/1.0/z-1.0"), exports_z, "{mode} {z}");
        assert_eq!(exported("w/1/w-1"), exports_z, "{mode} {z}");
        assert_eq!(exported("z/2.0/z-2.0"), z.starts_with('['), "{mode} {z}");
    }
}

/// `a:1` wins `a:[1,2]` for the `a:[1,1]` below `d`, and the `a:2` below
/// `f`, which excludes `n`, loses. The export lists `a:2` with its POM, so
/// `mvn -o` reads the range's `a:2` too, and the `n:1` below it.
#[test]
fn a_range_version_the_export_lists_is_read_offline_with_what_is_below_it() {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories>{}</project>",
        deps(&[
            dependency("a", "[1,2]"),
            dependency("d", "1"),
            dependency("e", "1"),
        ])
    );
    let excluding = dependency("a", "2").replace(
        "</version>",
        "</version><exclusions><exclusion><groupId>org.test</groupId>\
         <artifactId>n</artifactId></exclusion></exclusions>",
    );
    let mut files = vec![
        ("pom.xml".to_string(), root),
        (
            "raeva.toml".to_string(),
            "[lock]\nmaven = \"3.9\"\n".to_string(),
        ),
    ];
    files.extend(release("a", "1", ""));
    files.extend(release("a", "2", &deps(&[dependency("n", "1")])));
    files.push(listing("a", &["1", "2"]));
    files.extend(release("n", "1", ""));
    files.extend(release("d", "1", &deps(&[dependency("a", "[1,1]")])));
    files.extend(release("e", "1", &deps(&[dependency("f", "1")])));
    files.extend(release("f", "1", &deps(&[excluding])));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let m2 = tempfile::tempdir().expect("m2");
    let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
    assert_status(&output, 0, "export");
    assert!(m2.path().join("org/test/a/2/a-2.pom").exists());
    assert!(m2.path().join("org/test/n/1/n-1.pom").exists());
}

/// Breadth first, the `x:1` below `d` takes the descriptor the system
/// `x:1` below `s` asked for, so Maven reads no POM for it, and it loses to
/// `x:2`: no row holds it, and a frozen check replays the lock.
#[test]
fn a_loser_that_takes_a_system_declarations_descriptor_is_no_row() {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories>{}</project>",
        deps(&[
            dependency("s", "1"),
            dependency("d", "1"),
            dependency("x", "2")
        ])
    );
    let mut files = vec![
        ("pom.xml".to_string(), root),
        (
            "raeva.toml".to_string(),
            "[lock]\nmaven = \"3.10\"\n".to_string(),
        ),
    ];
    let system = dependency("x", "1").replace(
        "</version>",
        "</version><scope>system</scope><systemPath>${java.home}/nowhere/x.jar</systemPath>",
    );
    files.extend(release("s", "1", &deps(&[system])));
    files.extend(release("d", "1", &deps(&[dependency("x", "1")])));
    files.extend(release("x", "1", ""));
    files.extend(release("x", "2", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let rows: Vec<String> = (lock.platforms[0].artifacts.iter())
        .map(|artifact| artifact.coord().gav.to_string())
        .collect();
    assert!(!rows.iter().any(|row| row == "org.test:x:1"), "{rows:?}");
    let frozen = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_success(&frozen, "frozen");
}

/// A loser whose version equals the winner's but is spelled apart from it
/// is another POM, which Maven 3.9.12 and 3.10.0 read with either collector:
/// `target:1.0` below `lib` loses to the nearer `target:1.0.0`, and
/// `target:alpha` to `target:0`, also when `lib` asks for `[1.0,1.0]` or a
/// union of such ranges, which takes its bound without reading metadata. Only depth first do they
/// read `leaf:1.0` below the loser.
#[test]
fn a_loser_spelled_apart_from_an_equal_winner_pins_its_pom() {
    let cases = [
        ("1.0", "1.0", "1.0.0", "3.9"),
        ("1.0", "1.0", "1.0.0", "3.10.0"),
        ("alpha", "alpha", "0", "3.9"),
        ("alpha", "alpha", "0", "3.10.0"),
        ("1.0", "[1.0,1.0]", "1.0.0", "3.9"),
        ("1.0", "[1.0]", "1.0.0", "3.10.0"),
        ("alpha", "[alpha,alpha]", "0", "3.9"),
        ("1.0", "[1.0,1.0],[1.0.0,1.0.0]", "1.0.0", "3.9"),
        ("1.0", "[1.0][1.0]", "1.0.0", "3.10.0"),
    ];
    for (loser, requested, winner, mode) in cases {
        for (collector, depth_first) in [
            (None, mode == "3.9"),
            (Some(if mode == "3.9" { "bf" } else { "df" }), mode != "3.9"),
        ] {
            let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
            let root = format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>app</artifactId><version>1</version><repositories><repository>\
                 <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
                 </repository></repositories>{}</project>",
                deps(&[dependency("lib", "1"), dependency("target", winner)])
            );
            let mut files = vec![
                ("pom.xml".to_string(), root),
                (
                    "raeva.toml".to_string(),
                    format!("[lock]\nmaven = \"{mode}\"\n"),
                ),
            ];
            if let Some(collector) = collector {
                files.push((
                    ".mvn/maven.config".to_string(),
                    format!("-Daether.dependencyCollector.impl={collector}\n"),
                ));
            }
            files.extend(release(
                "lib",
                "1",
                &deps(&[dependency("target", requested)]),
            ));
            files.extend(release(
                "target",
                loser,
                &deps(&[dependency("leaf", "1.0")]),
            ));
            files.extend(release("target", winner, ""));
            files.extend(release("leaf", "1.0", ""));
            let files: Vec<_> = (files.iter())
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect();
            let project = Project::synced_with(&files);
            let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
            let support = &lock.platforms[0].modules[0].support_poms;
            let case = format!("{requested} {mode} {collector:?}: {support:?}");
            let pinned = |pom: &str| support.iter().any(|pinned| *pinned == pom);
            assert!(pinned(&format!("org.test:target:{loser}")), "{case}");
            assert_eq!(pinned("org.test:leaf:1.0"), depth_first, "{case}");
            let m2 = tempfile::tempdir().expect("m2");
            let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
            assert_status(&output, 0, &case);
            let pom = format!("org/test/target/{loser}/target-{loser}.pom");
            assert!(m2.path().join(pom).exists(), "{case}");
        }
    }
}

/// A module `1.0SNAPSHOT` that asks for `[1.0SNAPSHOT]` of itself takes
/// the build `1.020240101.010101-1` metadata names, which Maven 3.9.12
/// reads as a release, with the module's model: the build POM's `leaf` is
/// no dependency, and its parent no POM the lock pins, so the build's
/// component in the SBOM has no licenses. The lock records the
/// `1.0SNAPSHOT` at that build.
#[test]
fn a_module_spelled_snapshot_without_a_hyphen_keeps_its_model() {
    let parent = "<parent><groupId>org.test</groupId><artifactId>corp</artifactId>\
                  <version>1</version></parent>";
    let corp = release(
        "corp",
        "1",
        "<packaging>pom</packaging><licenses><license><name>MIT</name></license></licenses>",
    );
    let project = no_hyphen_module(parent, "", corp);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let packages: Vec<String> = (lock.platforms[0].modules[0].packages.iter())
        .map(|package| package.coordinate.to_string())
        .collect();
    assert_eq!(packages, ["org.test:no-hyphen:1.0SNAPSHOT:jar"]);
    assert_eq!(
        lock.platforms[0].artifacts[0].file_version(),
        NO_HYPHEN_BUILD
    );
    assert_status(
        &project.raeva(&["sync", "--offline", "--frozen"]),
        0,
        "frozen",
    );
    let output = project.raeva(&["sbom", "--offline"]);
    assert_status(&output, 0, "sbom");
    let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
    let build = (bom["components"].as_array().unwrap().iter())
        .find(|component| component["version"].as_str() == Some("1.0SNAPSHOT"))
        .unwrap();
    assert!(build.get("licenses").is_none(), "{build}");
}

/// Beside its own hyphenless build, the module asks for `other` at the
/// same version, a release whose POM names `real-leaf`. Maven 3.9.12 reads
/// that POM; `other`'s `1.0SNAPSHOT`, whose POM names `wrong-leaf`, is no
/// build of the module.
#[test]
fn another_artifact_at_a_modules_hyphenless_build_keeps_its_own_model() {
    let build = NO_HYPHEN_BUILD;
    let mut more = release(
        "other",
        build,
        &format!(
            "<dependencies>{}</dependencies>",
            dependency("real-leaf", "1")
        ),
    );
    more.extend(release(
        "other",
        "1.0SNAPSHOT",
        &format!(
            "<dependencies>{}</dependencies>",
            dependency("wrong-leaf", "1")
        ),
    ));
    more.extend(release("real-leaf", "1", ""));
    more.extend(release("wrong-leaf", "1", ""));
    let project = no_hyphen_module("", &dependency("other", build), more);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let packages: Vec<String> = (lock.platforms[0].modules[0].packages.iter())
        .map(|package| package.coordinate.to_string())
        .collect();
    assert_eq!(
        packages,
        [
            "org.test:no-hyphen:1.0SNAPSHOT:jar".to_string(),
            format!("org.test:other:{build}:jar"),
            "org.test:real-leaf:1:jar".to_string(),
        ]
    );
}

const NO_HYPHEN_BUILD: &str = "1.020240101.010101-1";

/// The module `org.test:no-hyphen:1.0SNAPSHOT`, which asks for
/// `[1.0SNAPSHOT]` of itself and `dependencies`, synced against a
/// repository with its build `1.020240101.010101-1`, whose POM names `leaf`
/// and holds `build_body`, and `more`.
fn no_hyphen_module(build_body: &str, dependencies: &str, more: Vec<(String, String)>) -> Project {
    let repository = "repository/org.test/no-hyphen".replace('.', "/");
    let build = NO_HYPHEN_BUILD;
    let build_pom = format!(
        "<project><modelVersion>4.0.0</modelVersion>{build_body}<groupId>org.test</groupId>\
         <artifactId>no-hyphen</artifactId><version>1.0SNAPSHOT</version>\
         <dependencies>{}</dependencies></project>",
        dependency("leaf", "1")
    );
    let jar = "no-hyphen build".to_string();
    let mut files = vec![
        (
            "pom.xml".to_string(),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>no-hyphen</artifactId><version>1.0SNAPSHOT</version>\
                 <repositories><repository><id>project-local</id>\
                 <url>file://${{project.basedir}}/repository/</url>\
                 <snapshots><enabled>true</enabled></snapshots></repository></repositories>\
                 <dependencies>{}</dependencies></project>",
                dependency("no-hyphen", "[1.0SNAPSHOT]") + dependencies
            ),
        ),
        (
            "raeva.toml".to_string(),
            "[lock]\nmaven = \"3.9\"\n".to_string(),
        ),
        (
            format!("{repository}/1.0SNAPSHOT/maven-metadata.xml"),
            "<metadata><groupId>org.test</groupId><artifactId>no-hyphen</artifactId>\
             <version>1.0SNAPSHOT</version><versioning><snapshot>\
             <timestamp>20240101.010101</timestamp><buildNumber>1</buildNumber></snapshot>\
             <lastUpdated>20240101010101</lastUpdated></versioning></metadata>"
                .to_string(),
        ),
    ];
    for (name, text) in [
        (format!("no-hyphen-{build}.pom"), build_pom),
        (format!("no-hyphen-{build}.jar"), jar),
    ] {
        files.push((
            format!("{repository}/{build}/{name}.sha256"),
            crate::common::sha256_hex(text.as_bytes()),
        ));
        files.push((format!("{repository}/{build}/{name}"), text));
    }
    files.extend(release("leaf", "1", ""));
    files.extend(more);
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::synced_with(&files)
}

/// A reactor module that only another target's profile builds leaves the
/// SBOM of a module that takes the repository's artifact of those
/// coordinates on its own target: `app`, on Linux, depends on `lib:1`,
/// which only the Windows reactor builds. The SBOM of both targets lists
/// the module and the file, each with its own POM's license.
#[test]
fn a_module_another_target_builds_leaves_the_sbom_whole() {
    let profile = |id: &str, family: &str, module: &str| {
        format!(
            "<profile><id>{id}</id><activation><os><family>{family}</family></os></activation>\
             <modules><module>{module}</module></modules></profile>"
        )
    };
    let module = |artifact: &str, body: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>{artifact}</artifactId><version>1</version>\
             <repositories><repository><id>project-local</id>\
             <url>file://${{project.basedir}}/../repository/</url></repository>\
             </repositories>{body}</project>"
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <profiles>{}{}</profiles></project>",
                profile("linux", "!windows", "app"),
                profile("windows", "windows", "lib")
            ),
        ),
        (
            "app/pom.xml".to_string(),
            module(
                "app",
                &format!("<dependencies>{}</dependencies>", dependency("lib", "1")),
            ),
        ),
        (
            "lib/pom.xml".to_string(),
            module("lib", &license("Apache-2.0")),
        ),
    ];
    let license = license("MIT");
    files.extend(release("lib", "1", &license));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_status(
        &project.raeva(&[
            "sync",
            "--offline",
            "--platforms",
            "linux-x86_64,windows-x86_64",
        ]),
        0,
        "sync",
    );
    let output = project.raeva(&["sbom", "--offline", "--module", "app/pom.xml"]);
    assert_status(&output, 0, "app sbom");
    let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
    let lib = (bom["components"].as_array().unwrap().iter())
        .find(|component| component["name"].as_str() == Some("lib"))
        .unwrap();
    assert_eq!(lib["bom-ref"], lib["purl"], "{lib}");
    assert_eq!(
        lib["hashes"][0]["content"].as_str(),
        Some(crate::common::sha256_hex(b"lib 1").as_str()),
        "{lib}"
    );
    let output = project.raeva(&["sbom", "--offline"]);
    assert_status(&output, 0, "whole sbom");
    let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
    let libs: Vec<(String, String)> = (bom["components"].as_array().unwrap().iter())
        .filter(|component| component["name"].as_str() == Some("lib"))
        .map(|component| {
            let reference = component["bom-ref"].as_str().unwrap();
            let purl = component["purl"].as_str().unwrap();
            let suffix = reference.strip_prefix(purl).unwrap().to_string();
            (suffix, component["licenses"].to_string())
        })
        .collect();
    assert_eq!(libs.len(), 2, "{libs:?}");
    assert!(
        libs[0].0.is_empty() && libs[0].1.contains("Apache-2.0"),
        "{libs:?}"
    );
    assert!(
        libs[1].0 == "#file" && libs[1].1.contains("MIT"),
        "{libs:?}"
    );
}

fn license(name: &str) -> String {
    format!("<licenses><license><name>{name}</name></license></licenses>")
}

/// A SNAPSHOT module that asks for `[1-SNAPSHOT]` of itself takes the newest
/// build any repository has, as Maven 3.9.12 and 3.10.0 do: `repo-b`'s, though
/// `repo-a` comes first. Its model is the module's, so the repository POM's
/// `y` is no dependency. Module `p` asks for its own POM, which the module
/// serves though no repository has snapshots enabled.
#[test]
fn a_snapshot_module_takes_its_newest_build_from_a_repository() {
    let build = |repo: &str, stamp: &str, number: u32| -> Vec<(String, String)> {
        let dir = format!("{repo}/org/test/selfs/1-SNAPSHOT");
        let value = format!("1-{stamp}-{number}");
        let updated = stamp.replace('.', "");
        let pom = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>selfs</artifactId><version>1-SNAPSHOT</version>\
             <dependencies>{}</dependencies></project>",
            dependency("y", "1")
        );
        let metadata = format!(
            "<metadata modelVersion=\"1.1.0\"><groupId>org.test</groupId>\
             <artifactId>selfs</artifactId><version>1-SNAPSHOT</version><versioning>\
             <snapshot><timestamp>{stamp}</timestamp><buildNumber>{number}</buildNumber>\
             </snapshot><lastUpdated>{updated}</lastUpdated><snapshotVersions>\
             <snapshotVersion><extension>jar</extension><value>{value}</value>\
             <updated>{updated}</updated></snapshotVersion><snapshotVersion>\
             <extension>pom</extension><value>{value}</value><updated>{updated}</updated>\
             </snapshotVersion></snapshotVersions></versioning></metadata>"
        );
        let mut files = Vec::new();
        for (name, text) in [
            (format!("selfs-{value}.pom"), pom),
            (format!("selfs-{value}.jar"), format!("selfs {value}")),
        ] {
            files.push((
                format!("{dir}/{name}.sha256"),
                crate::common::sha256_hex(text.as_bytes()),
            ));
            files.push((format!("{dir}/{name}"), text));
        }
        files.push((format!("{dir}/maven-metadata.xml"), metadata));
        files
    };
    for mode in ["3.9", "3.10"] {
        let repositories: String = (["repo-a", "repo-b"].iter())
            .map(|id| {
                format!(
                    "<repository><id>{id}</id><url>file://${{project.basedir}}/../{id}/</url>\
                     <snapshots><enabled>true</enabled></snapshots></repository>"
                )
            })
            .collect();
        let mut files = vec![
            (
                "pom.xml".to_string(),
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>s</module><module>p</module></modules></project>"
                    .to_string(),
            ),
            (
                "s/pom.xml".to_string(),
                format!(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                     <artifactId>selfs</artifactId><version>1-SNAPSHOT</version>\
                     <repositories>{repositories}</repositories>\
                     <dependencies>{}</dependencies></project>",
                    dependency("selfs", "[1-SNAPSHOT]")
                ),
            ),
            (
                "p/pom.xml".to_string(),
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                     <artifactId>selfp</artifactId><version>1-SNAPSHOT</version>\
                     <repositories><repository><id>repo-a</id>\
                     <url>file://${project.basedir}/../repo-a/</url>\
                     <snapshots><enabled>false</enabled></snapshots></repository></repositories>\
                     <dependencies><dependency><groupId>org.test</groupId>\
                     <artifactId>selfp</artifactId><version>[1-SNAPSHOT]</version>\
                     <type>pom</type></dependency></dependencies></project>"
                    .to_string(),
            ),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{mode}\"\n"),
            ),
        ];
        files.extend(build("repo-a", "20260101.000000", 1));
        files.extend(build("repo-b", "20260102.000000", 2));
        for repo in ["repo-a", "repo-b"] {
            files.extend(
                (release("y", "1", "").into_iter())
                    .map(|(path, text)| (path.replacen("repository", repo, 1), text)),
            );
        }
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let platform = &lock.platforms[0];
        let packages: Vec<String> = (platform.modules.iter())
            .filter(|module| module.path == "s/pom.xml")
            .flat_map(|module| &module.packages)
            .map(|package| package.coordinate.to_string())
            .collect();
        assert_eq!(packages, ["org.test:selfs:1-SNAPSHOT:jar"], "{mode}");
        let own_pom = (platform.modules.iter())
            .find(|module| module.path == "p/pom.xml")
            .map(|module| &module.packages[0]);
        assert_eq!(
            own_pom.and_then(|package| package.workspace_module.as_deref()),
            Some("p/pom.xml"),
            "{mode}"
        );
        let row = (platform.artifacts.iter())
            .find(|row| row.coordinate.gav.artifact.as_str() == "selfs")
            .unwrap();
        assert_eq!(
            row.snapshot.as_ref().map(ToString::to_string).as_deref(),
            Some("20260102.000000-2"),
            "{mode} {row:?}"
        );
        assert!(row.repo_url.ends_with("/repo-b/"), "{mode} {row:?}");
        let m2 = tempfile::tempdir().expect("m2");
        let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
        assert_status(&output, 0, mode);
        let dir = m2.path().join("org/test/selfs/1-SNAPSHOT");
        let jars: Vec<String> = (fs::read_dir(&dir).unwrap())
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "jar"))
            .map(|path| fs::read_to_string(path).unwrap())
            .collect();
        assert!(!jars.is_empty(), "{mode}");
        assert!(
            jars.iter().all(|jar| jar == "selfs 1-20260102.000000-2"),
            "{mode} {jars:?}"
        );
        assert_status(&project.raeva(&["sync", "--offline", "--frozen"]), 0, mode);
    }
}

/// A module has built nothing when Maven resolves its own dependencies.
/// `selfe:1` asking for `selfe:[1,1]` takes the repository's jar, with the
/// module's own model, so not the `y:1` only the repository POM names,
/// while `app` takes the module. `selfs:2` asking for `selfs:[1,3)` takes
/// `1`, the one version the repository lists, over itself. Maven 3.9.12 and
/// 3.10.0 resolve these so.
#[test]
fn a_module_takes_its_own_jar_from_the_repository() {
    for mode in ["3.9", "3.10"] {
        let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
        let module = |artifact: &str, version: &str, list: &[String]| {
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>{artifact}</artifactId><version>{version}</version>\
                 <repositories><repository><id>project-local</id>\
                 <url>file://${{project.basedir}}/../repository/</url></repository>\
                 </repositories>{}</project>",
                deps(list)
            )
        };
        let mut files = vec![
            (
                "pom.xml".to_string(),
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>a</module><module>app</module><module>b</module></modules>\
                 </project>"
                    .to_string(),
            ),
            (
                "a/pom.xml".to_string(),
                module("selfe", "1", &[dependency("selfe", "[1,1]")]),
            ),
            (
                "app/pom.xml".to_string(),
                module("app", "1", &[dependency("selfe", "1")]),
            ),
            (
                "b/pom.xml".to_string(),
                module("selfs", "2", &[dependency("selfs", "[1,3)")]),
            ),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{mode}\"\n"),
            ),
        ];
        files.extend(release("selfe", "1", &deps(&[dependency("y", "1")])));
        files.extend(release("y", "1", ""));
        files.extend(release("selfs", "1", ""));
        files.extend(release("selfs", "2", ""));
        files.push(listing("selfs", &["1"]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let packages = |path: &str| -> Vec<(String, Option<String>)> {
            let module = (lock.platforms[0].modules.iter())
                .find(|module| module.path == path)
                .unwrap();
            (module.packages.iter())
                .map(|package| {
                    (
                        package.coordinate.to_string(),
                        package.workspace_module.clone(),
                    )
                })
                .collect()
        };
        assert_eq!(
            packages("a/pom.xml"),
            [("org.test:selfe:1:jar".to_string(), None)],
            "{mode}"
        );
        assert_eq!(
            packages("app/pom.xml"),
            [(
                "org.test:selfe:1:jar".to_string(),
                Some("a/pom.xml".to_string())
            )],
            "{mode}"
        );
        assert_eq!(
            packages("b/pom.xml"),
            [("org.test:selfs:1:jar".to_string(), None)],
            "{mode}"
        );
        let m2 = tempfile::tempdir().expect("m2");
        let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
        assert_status(&output, 0, mode);
        for (jar, bytes) in [
            ("selfe/1/selfe-1.jar", "selfe 1"),
            ("selfs/1/selfs-1.jar", "selfs 1"),
        ] {
            let path = m2.path().join("org/test").join(jar);
            assert_eq!(fs::read_to_string(path).unwrap(), bytes, "{mode}");
        }
        assert_status(&project.raeva(&["sync", "--offline", "--frozen"]), 0, mode);
        // The module and the repository's jar of its coordinates share a
        // purl and are two components: the jar keeps its hash under a
        // bom-ref of its own, and the module depends on it.
        let jar = crate::common::sha256_hex(b"selfe 1");
        for args in [
            &["sbom", "--offline"][..],
            &["sbom", "--offline", "--module", "a/pom.xml"],
        ] {
            let output = project.raeva(args);
            assert_status(&output, 0, &format!("{mode} {args:?}"));
            assert_eq!(project.raeva(args).stdout, output.stdout, "{mode} {args:?}");
            let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
            let entries = (bom["components"].as_array().unwrap().iter())
                .chain([&bom["metadata"]["component"]])
                .filter(|component| {
                    (component["purl"].as_str()).is_some_and(|purl| purl.contains("/selfe@1"))
                });
            let mut refs: Vec<(&str, Option<&str>)> = entries
                .map(|component| {
                    let hash = component["hashes"][0]["content"].as_str();
                    (component["bom-ref"].as_str().unwrap(), hash)
                })
                .collect();
            refs.sort();
            assert_eq!(refs.len(), 2, "{mode} {args:?} {refs:?}");
            let (module, file) = (refs[0].0, refs[1].0);
            assert_eq!(refs[0].1, None, "{mode} {args:?} {refs:?}");
            assert_eq!(refs[1].1, Some(jar.as_str()), "{mode} {args:?} {refs:?}");
            assert_ne!(module, file);
            let depends = (bom["dependencies"].as_array().unwrap().iter())
                .find(|entry| entry["ref"].as_str() == Some(module))
                .unwrap();
            assert!(
                (depends["dependsOn"].as_array().unwrap().iter())
                    .any(|target| target.as_str() == Some(file)),
                "{mode} {args:?} {depends}"
            );
        }
    }
}

/// A module that takes its own jar from a repository has two components of
/// its coordinates, each with the licenses of its own model: the module's
/// from its POM, the jar's from the repository's POM the lock pins. Maven
/// builds the jar with the module's model, so the lock holds no parent of
/// that POM, and a parent it does not pin for another use leaves the jar
/// without licenses.
#[test]
fn a_module_and_its_own_repository_jar_keep_their_own_licenses() {
    let licensed =
        |name: &str| format!("<licenses><license><name>{name}</name></license></licenses>");
    let parent = "<parent><groupId>org.test</groupId><artifactId>corp</artifactId>\
                  <version>1</version></parent>";
    let license = |id: &str| serde_json::json!([{"license": {"id": id}}]);
    for (body, expected) in [
        (licensed("MIT"), license("MIT")),
        (parent.to_string(), Value::Null),
    ] {
        let mut files = vec![
            (
                "pom.xml".to_string(),
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>lib</module></modules></project>"
                    .to_string(),
            ),
            (
                "lib/pom.xml".to_string(),
                format!(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                     <artifactId>lib</artifactId><version>2</version>{}\
                     <repositories><repository><id>project-local</id>\
                     <url>file://${{project.basedir}}/../repository/</url></repository>\
                     </repositories><dependencies>{}</dependencies></project>",
                    licensed("Apache-2.0"),
                    dependency("lib", "[2,2]")
                ),
            ),
        ];
        files.extend(release("lib", "2", &body));
        files.extend(release(
            "corp",
            "1",
            &format!("<packaging>pom</packaging>{}", licensed("MIT")),
        ));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        for args in [
            &["sbom", "--offline"][..],
            &["sbom", "--offline", "--module", "lib/pom.xml"],
        ] {
            let output = project.raeva(args);
            assert_status(&output, 0, &format!("{args:?}"));
            let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
            let mut licenses: Vec<(String, Value)> = (bom["components"].as_array().unwrap())
                .iter()
                .chain([&bom["metadata"]["component"]])
                .filter(|component| {
                    (component["purl"].as_str()).is_some_and(|purl| purl.contains("/lib@2"))
                })
                .map(|component| {
                    let reference = component["bom-ref"].as_str().unwrap().to_string();
                    (reference, component["licenses"].clone())
                })
                .collect();
            licenses.sort_by(|a, b| a.0.cmp(&b.0));
            assert_eq!(licenses.len(), 2, "{args:?} {licenses:?}");
            assert!(!licenses[0].0.ends_with("#file"), "{args:?} {licenses:?}");
            assert_eq!(
                licenses[0].1,
                license("Apache-2.0"),
                "{args:?} {licenses:?}"
            );
            assert!(licenses[1].0.ends_with("#file"), "{args:?} {licenses:?}");
            assert_eq!(licenses[1].1, expected, "{args:?} {licenses:?}");
        }
    }
}

/// A module that takes its own jar from a repository keeps a lock that
/// is current without resolving it again, as the lock of any other
/// repository file, and a VEX statement about that jar in the module's
/// graph is about the jar alone.
#[test]
fn a_module_that_takes_its_own_jar_keeps_its_lock_and_vex() {
    let mut files = vec![(
        "pom.xml".to_string(),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>lib</artifactId><version>2</version>\
             <repositories><repository><id>project-local</id>\
             <url>file://${{project.basedir}}/repository/</url></repository>\
             </repositories><dependencies>{}</dependencies></project>",
            dependency("lib", "[2,2]")
        ),
    )];
    files.extend(release("lib", "2", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let sync = project.raeva(&["sync", "--offline"]);
    assert_status(&sync, 0, "sync again");
    let said = String::from_utf8_lossy(&sync.stderr);
    assert!(!said.contains("Resolving dependencies"), "{said}");
    // A statement about the module's own coordinates in its graph is about
    // the repository's jar, not the module.
    let purl = "pkg:maven/org.test/lib@2";
    let vex = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "urn:uuid:fixture",
        "author": "Fixture",
        "timestamp": "2026-10-01T00:00:00Z",
        "version": 1,
        "statements": [{
            "vulnerability": {"name": "CVE-2024-0001"},
            "products": [{"@id": purl, "subcomponents": [{"@id": purl}]}],
            "status": "affected",
            "action_statement": "upgrade",
        }],
    });
    let path = project.root().join("vex.json");
    fs::write(&path, vex.to_string()).unwrap();
    let output = project.raeva(&["sbom", "--offline", "--vex", path.to_str().unwrap()]);
    assert_status(&output, 0, "sbom --vex");
    let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        bom["vulnerabilities"][0]["affects"],
        serde_json::json!([{"ref": format!("{purl}#file")}]),
        "{}",
        bom["vulnerabilities"]
    );
}

/// A system file of a module's coordinates has no POM, so its component
/// has no licenses, though the module's component has the module's.
#[test]
fn a_system_file_of_a_modules_coordinates_has_no_licenses() {
    let module = |artifact: &str, body: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>{artifact}</artifactId><version>2</version>{body}</project>"
        )
    };
    let project = Project::synced_with(&[
        (
            "pom.xml",
            &module(
                "root",
                "<packaging>pom</packaging><modules><module>lib</module>\
                 <module>app</module></modules>",
            ),
        ),
        (
            "lib/pom.xml",
            &module(
                "lib",
                "<licenses><license><name>Apache-2.0</name></license></licenses>",
            ),
        ),
        (
            "app/pom.xml",
            &module(
                "app",
                "<dependencies><dependency><groupId>org.test</groupId>\
                 <artifactId>lib</artifactId><version>2</version><scope>system</scope>\
                 <systemPath>${project.basedir}/vendor/lib.jar</systemPath></dependency>\
                 </dependencies>",
            ),
        ),
        ("app/vendor/lib.jar", "vendored"),
    ]);
    let output = project.raeva(&["sbom", "--offline"]);
    assert_status(&output, 0, "sbom");
    let bom: Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut licenses: Vec<(String, Value)> = (bom["components"].as_array().unwrap().iter())
        .filter(|component| {
            (component["purl"].as_str()).is_some_and(|purl| purl.contains("/lib@2"))
        })
        .map(|component| {
            let reference = component["bom-ref"].as_str().unwrap().to_string();
            (reference, component["licenses"].clone())
        })
        .collect();
    licenses.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        licenses,
        [
            (
                "pkg:maven/org.test/lib@2".to_string(),
                serde_json::json!([{"license": {"id": "Apache-2.0"}}])
            ),
            ("pkg:maven/org.test/lib@2#file".to_string(), Value::Null),
        ],
    );
}

/// In Maven 3.10.0 `[alpha,alpha]` takes `target:alpha` without reading a
/// listing and keeps it over the nearer `target:0`, whose POM is pinned as
/// the loser's. Only depth first is `leaf:1.0` below the winner kept.
#[test]
fn a_singleton_range_that_beats_a_nearer_equal_version_pins_the_nearer_pom() {
    for (collector, depth_first) in [(None, false), (Some("df"), true)] {
        let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
        let root = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>app</artifactId><version>1</version><repositories><repository>\
             <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
             </repository></repositories>{}</project>",
            deps(&[dependency("lib", "1"), dependency("target", "0")])
        );
        let mut files = vec![
            ("pom.xml".to_string(), root),
            (
                "raeva.toml".to_string(),
                "[lock]\nmaven = \"3.10.0\"\n".to_string(),
            ),
        ];
        if let Some(collector) = collector {
            files.push((
                ".mvn/maven.config".to_string(),
                format!("-Daether.dependencyCollector.impl={collector}\n"),
            ));
        }
        let range = dependency("target", "[alpha,alpha]");
        files.extend(release("lib", "1", &deps(&[range])));
        files.extend(release(
            "target",
            "alpha",
            &deps(&[dependency("leaf", "1.0")]),
        ));
        files.extend(release("target", "0", ""));
        files.extend(release("leaf", "1.0", ""));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let module = &lock.platforms[0].modules[0];
        let case = format!("{collector:?}: {:?}", module.support_poms);
        let locked = |gav: &str| {
            (module.packages.iter()).any(|package| package.coordinate.gav.to_string() == gav)
        };
        assert!(locked("org.test:target:alpha"), "{case}");
        assert!(!locked("org.test:target:0"), "{case}");
        assert_eq!(locked("org.test:leaf:1.0"), depth_first, "{case}");
        assert_eq!(module.support_poms, ["org.test:target:0"], "{case}");
    }
}

/// Depth first, Maven 3.9 reads `b:1` below `a:1` first, a version of the
/// range that loses, and `a:2` takes the children read there. Offline only
/// `a:2` is listed, and its `b:1` reads the POM of `lose:1`, which loses to
/// the nearer `lose:2`.
#[test]
fn a_loser_in_children_first_read_below_a_losing_range_version_is_exported() {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories>{}</project>",
        deps(&[dependency("a", "[1,2]"), dependency("lose", "2")])
    );
    let mut files = vec![
        ("pom.xml".to_string(), root),
        (
            "raeva.toml".to_string(),
            "[lock]\nmaven = \"3.9\"\n".to_string(),
        ),
    ];
    files.extend(release("a", "1", &deps(&[dependency("b", "1")])));
    files.extend(release("a", "2", &deps(&[dependency("b", "1")])));
    files.push(listing("a", &["1", "2"]));
    files.extend(release("b", "1", &deps(&[dependency("lose", "1")])));
    files.extend(release("lose", "1", ""));
    files.extend(release("lose", "2", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let m2 = tempfile::tempdir().expect("m2");
    let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
    assert_status(&output, 0, "export");
    assert!(m2.path().join("org/test/lose/1/lose-1.pom").exists());
}

/// Maven 3.9.12 and 3.10.0 fail on a descriptor they cannot read, whether
/// or not its node wins: the `c:2` below `x`, which loses to the nearer
/// `c:1`, names a parent no repository has.
#[test]
fn a_losing_dependency_whose_parent_is_missing_fails() {
    for mode in ["3.9", "3.10"] {
        let mut files = nearer_loser_files(mode, "[1.0,3.0)");
        let c2 = "repository/org/test/c/2/c-2.pom";
        let pom = "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
                   <artifactId>nope</artifactId><version>1</version></parent>\
                   <artifactId>c</artifactId><version>2</version></project>";
        for (path, text) in files.iter_mut() {
            if path == c2 {
                *text = pom.to_string();
            } else if path == &format!("{c2}.sha256") {
                *text = crate::common::sha256_hex(pom.as_bytes());
            }
        }
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::with(&files);
        let output = project.raeva(&["sync", "--offline"]);
        assert_status(&output, 5, mode);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("org.test:nope:1") && stderr.contains("through org.test:x:1\n"),
            "{mode}: {stderr}"
        );
    }
}

/// An unchanged lock passes `--frozen` when a range it chose has a newer
/// release and so do ranges whose versions Maven read without choosing
/// one: `p`'s range on `a` lost to the nearer `a:1` and read `a:2` and its
/// parent, and `c:2`, which `w`'s `[1]` evicts, declares a range on `lib`
/// that the graph has no version of. The lock records those ranges, and
/// the replay offers them the versions they listed when it was written.
#[test]
fn frozen_replays_a_losing_range_at_the_versions_it_saw() {
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let root = format!(
        r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.test</groupId><artifactId>app</artifactId><version>1</version>
  <repositories>
    <repository><id>project-local</id><url>file://${{project.basedir}}/repository/</url></repository>
  </repositories>
  {}
</project>
"#,
        deps(&[
            dependency("a", "1"),
            dependency("p", "1"),
            dependency("x", "1"),
            dependency("y", "1"),
            dependency("ext", "[1.0,2)"),
        ])
    );
    let parent = |artifact: &str| {
        format!(
            "<parent><groupId>org.test</groupId><artifactId>{artifact}</artifactId>\
             <version>1</version></parent>"
        )
    };
    for mode in ["3.9", "3.10"] {
        let mut files = vec![
            ("pom.xml".to_string(), root.clone()),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{mode}\"\n"),
            ),
        ];
        files.extend(ext_releases(&["1.0"]));
        files.push(ext_listing(&["1.0"]));
        files.extend(release("a", "1", ""));
        files.extend(release("a", "2", &parent("parent")));
        files.extend(release("parent", "1", "<packaging>pom</packaging>"));
        files.push(listing("a", &["1", "2"]));
        files.extend(release("p", "1", &deps(&[dependency("a", "[1,3)")])));
        files.extend(release("x", "1", &deps(&[dependency("c", "2")])));
        files.extend(release("y", "1", &deps(&[dependency("w", "1")])));
        files.extend(release("w", "1", &deps(&[dependency("c", "[1]")])));
        files.extend(release("c", "1", ""));
        files.extend(release("c", "2", &deps(&[dependency("lib", "[2,3)")])));
        files.extend(release("lib", "2.0", ""));
        files.push(listing("lib", &["1.0", "2.0"]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
        let evicted: Vec<_> = (lock.platforms[0].modules[0].evicted_ranges.iter())
            .map(|range| {
                format!(
                    "{}:{} {} {}",
                    range.group,
                    range.artifact,
                    range.range,
                    range.versions.join(" ")
                )
            })
            .collect();
        assert_eq!(
            evicted,
            ["org.test:a [1,3) 1 2", "org.test:lib [2,3) 2.0"],
            "{mode}"
        );
        assert!(written.contains("org.test:c:1\\t"), "{mode}: {written}");
        let document: toml::Value = toml::from_str(&written).unwrap();
        crate::schemas::assert_schema_valid(
            &crate::schemas::validator(crate::schemas::RAEVA_LOCK_SCHEMA),
            &serde_json::to_value(document).unwrap(),
        );

        // Newer releases: `ext` moves its range unless replayed, and `a:2.5`
        // and `lib:2.1` name a parent no repository has.
        let mut newer = ext_releases(&["1.1"]);
        newer.push(ext_listing(&["1.0", "1.1"]));
        newer.extend(release("a", "2.5", &parent("gone")));
        newer.push(listing("a", &["1", "2", "2.5"]));
        newer.extend(release("lib", "2.1", &parent("gone")));
        newer.push(listing("lib", &["1.0", "2.0", "2.1"]));
        for (path, text) in newer {
            let path = project.root().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--frozen", "--offline"],
        ] {
            let output = project.raeva(args);
            assert_success(&output, &format!("{mode} {args:?} keeps the lock"));
            assert_eq!(
                fs::read_to_string(&lock_path).unwrap(),
                written,
                "{mode} {args:?}"
            );
        }
    }
}

/// The files of a project whose root takes `w [1,3)`, which lists `w:1`
/// and `w:2`, with `extra` dependencies before it, and of the releases
/// `w:1` and `w:2` with `w1` and `w2` in their POMs.
fn lower_version_files(mode: &str, extra: &[String], w1: &str, w2: &str) -> Vec<(String, String)> {
    let mut deps: Vec<String> = extra.to_vec();
    deps.push(dependency("w", "[1,3)"));
    let mut files = vec![
        ("pom.xml".to_string(), range_root(&deps)),
        (
            "raeva.toml".to_string(),
            format!("[lock]\nmaven = \"{mode}\"\n"),
        ),
    ];
    files.extend(release("w", "1", w1));
    files.extend(release("w", "2", w2));
    files.push(listing("w", &["1", "2"]));
    files
}

/// The root POM of a project that reads `repository/` and declares `deps`.
fn range_root(deps: &[String]) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories><dependencies>{}</dependencies></project>",
        deps.concat()
    )
}

fn publish_files(project: &Project, files: Vec<(String, String)>) {
    for (path, text) in files {
        let path = project.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

fn parent_of(artifact: &str, version: &str) -> String {
    format!(
        "<parent><groupId>org.test</groupId><artifactId>{artifact}</artifactId>\
         <version>{version}</version></parent>"
    )
}

fn dependencies(list: &[String]) -> String {
    format!("<dependencies>{}</dependencies>", list.concat())
}

const POM_PACKAGING: &str = "<packaging>pom</packaging>";

/// `org.test:<artifact>:<base>-SNAPSHOT` deployed as the build `stamp`,
/// `<timestamp>-<build number>`, a jar with `body` in its POM, and the
/// snapshot listing of that version naming the build.
fn snapshot_build(artifact: &str, base: &str, stamp: &str, body: &str) -> Vec<(String, String)> {
    let version = format!("{base}-SNAPSHOT");
    let file = format!("{base}-{stamp}");
    let dir = format!("repository/org/test/{artifact}/{version}");
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion>{body}<groupId>org.test</groupId>\
         <artifactId>{artifact}</artifactId><version>{version}</version></project>"
    );
    let (timestamp, build) = stamp.rsplit_once('-').unwrap();
    let entries: String = ["pom", "jar"]
        .map(|extension| {
            format!(
                "<snapshotVersion><extension>{extension}</extension><value>{file}</value>\
                 </snapshotVersion>"
            )
        })
        .concat();
    let metadata = format!(
        "<metadata><groupId>org.test</groupId><artifactId>{artifact}</artifactId>\
         <version>{version}</version><versioning><snapshot><timestamp>{timestamp}</timestamp>\
         <buildNumber>{build}</buildNumber></snapshot><snapshotVersions>{entries}\
         </snapshotVersions></versioning></metadata>"
    );
    let mut files = vec![(format!("{dir}/maven-metadata.xml"), metadata)];
    for (name, text) in [
        (format!("{artifact}-{file}.pom"), pom),
        (
            format!("{artifact}-{file}.jar"),
            format!("{artifact} {file}"),
        ),
    ] {
        let sum = crate::common::sha256_hex(text.as_bytes());
        files.push((format!("{dir}/{name}.sha256"), sum));
        files.push((format!("{dir}/{name}"), text));
    }
    files
}

/// The build of `w:1.5-SNAPSHOT` the range of [`range_shape`]'s `snapshot`
/// shape reads.
const SNAPSHOT_STAMP: &str = "20240101.120000-1";

/// Each shape of what a version a range reads below the one it takes brings
/// into the resolution. The root takes `w [1,3)`, which lists `w:1` and
/// `w:2` and takes `w:2`; the shape puts its ingredient under `w:1`.
const RANGE_SHAPES: &[&str] = &[
    // No ingredient.
    "plain",
    // A parent of `w:1`.
    "parent",
    // A BOM `w:1` imports.
    "bom",
    // A range in `w:1` that loses to the root's nearer one.
    "nearer",
    // A range in `w:1` whose listing `w:2`'s exact version is in.
    "listed",
    // A range only `w:1` declares, whose lower version has a parent.
    "nested-range-only",
    // An exact dependency of `w:1` that has a parent.
    "exact-child-parent",
    // A parent range of `w:1`.
    "parent-range",
    // `w:1.5-SNAPSHOT` in the place of `w:1`, with a parent.
    "snapshot",
    // A range below a nearer `w:2` that takes the version `w:2` has.
    "agreeing",
];

/// Files of a project or repository, by path below the project's root.
type Files = Vec<(String, String)>;

/// The files of `shape` of [`RANGE_SHAPES`] in Maven `mode`, and the
/// releases published after its lock inside the ranges it reads: `w:2.5`
/// above the version `w [1,3)` takes, `w:1.5` below it with a parent of its
/// own, and one in each range below `w:1`.
fn range_shape(shape: &str, mode: &str) -> (Files, Files) {
    let mut extra = Vec::new();
    let mut root = Vec::new();
    let mut newer = Vec::new();
    let (mut w1, mut w2) = (String::new(), String::new());
    let mut versions = vec!["1", "2"];
    match shape {
        "plain" => {}
        "parent" => {
            extra.extend(release("wp", "1", POM_PACKAGING));
            w1 = parent_of("wp", "1");
        }
        "bom" => {
            let managed = dependencies(&[dependency("lib", "1")]);
            let body =
                format!("{POM_PACKAGING}<dependencyManagement>{managed}</dependencyManagement>");
            extra.extend(release("bom", "1", &body));
            let import = "<dependency><groupId>org.test</groupId><artifactId>bom</artifactId>\
                          <version>1</version><type>pom</type><scope>import</scope></dependency>";
            w1 = format!(
                "<dependencyManagement><dependencies>{import}</dependencies></dependencyManagement>"
            );
        }
        "nearer" => {
            for version in ["1", "2", "3"] {
                extra.extend(release("lib", version, ""));
            }
            extra.push(listing("lib", &["1", "2", "3"]));
            root.push(dependency("lib", "[1,2]"));
            w1 = dependencies(&[dependency("lib", "[2,3]")]);
            newer.extend(release("lib", "2.5", ""));
            newer.push(listing("lib", &["1", "2", "2.5", "3"]));
        }
        "listed" => {
            for version in ["1", "1.5"] {
                extra.extend(release("x", version, ""));
            }
            extra.push(listing("x", &["1", "1.5"]));
            w1 = dependencies(&[dependency("x", "[1,2)")]);
            w2 = dependencies(&[dependency("x", "1.5")]);
            newer.extend(release("x", "1.7", ""));
            newer.push(listing("x", &["1", "1.5", "1.7"]));
        }
        "nested-range-only" => {
            extra.extend(release("vp", "1", POM_PACKAGING));
            extra.extend(release("v", "1", &parent_of("vp", "1")));
            extra.extend(release("v", "1.5", ""));
            extra.push(listing("v", &["1", "1.5"]));
            w1 = dependencies(&[dependency("v", "[1,2)")]);
            newer.extend(release("v", "1.7", ""));
            newer.push(listing("v", &["1", "1.5", "1.7"]));
        }
        "exact-child-parent" => {
            extra.extend(release("zp", "1", POM_PACKAGING));
            extra.extend(release("z", "1", &parent_of("zp", "1")));
            w1 = dependencies(&[dependency("z", "1")]);
        }
        "parent-range" => {
            for version in ["1", "1.5"] {
                extra.extend(release("wp", version, POM_PACKAGING));
            }
            extra.push(listing("wp", &["1", "1.5"]));
            w1 = parent_of("wp", "[1,2)");
            newer.extend(release("wp", "1.7", POM_PACKAGING));
            newer.push(listing("wp", &["1", "1.5", "1.7"]));
        }
        "snapshot" => {
            extra.extend(release("wp", "1", POM_PACKAGING));
            let body = parent_of("wp", "1");
            extra.extend(snapshot_build("w", "1.5", SNAPSHOT_STAMP, &body));
            versions = vec!["1.5-SNAPSHOT", "2"];
        }
        "agreeing" => {
            extra.extend(release("wp", "1", POM_PACKAGING));
            w1 = parent_of("wp", "1");
            root.push(dependency("w", "2"));
            root.push(dependency("mid", "1"));
            extra.extend(release(
                "mid",
                "1",
                &dependencies(&[dependency("w", "[1,3)")]),
            ));
        }
        _ => panic!("no shape {shape}"),
    }
    if shape != "agreeing" {
        root.push(dependency("w", "[1,3)"));
    }
    let mut files = vec![
        ("pom.xml".to_string(), range_root(&root)),
        (
            "raeva.toml".to_string(),
            format!("[lock]\nmaven = \"{mode}\"\n"),
        ),
    ];
    files.extend(extra);
    if shape != "snapshot" {
        files.extend(release("w", "1", &w1));
    }
    files.extend(release("w", "2", &w2));
    files.push(listing("w", &versions));
    newer.extend(release("w", "2.5", ""));
    newer.extend(release("w", "1.5", &parent_of("wp2", "1")));
    newer.extend(release("wp2", "1", POM_PACKAGING));
    versions.splice(1..1, ["1.5"]);
    versions.push("2.5");
    newer.push(listing("w", &versions));
    (files, newer)
}

/// raeva.lock keeps nothing a range read only below the version it took:
/// no POM, range or parent range of any shape of [`RANGE_SHAPES`]. So
/// `--frozen` on an unchanged lock replays each in one resolution, in both
/// Maven modes, and a release published since in any range the sync read,
/// above or below the version it took, moves nothing, with the store the
/// lock was written from and from an empty one, online and offline.
/// `sync --update` takes the release.
#[test]
fn frozen_replays_the_version_a_range_took_and_nothing_below_it() {
    for shape in RANGE_SHAPES {
        for mode in ["3.9", "3.10"] {
            let case = format!("{shape} {mode}");
            let (files, newer) = range_shape(shape, mode);
            let files: Vec<_> = (files.iter())
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect();
            let project = Project::synced_with(&files);
            let lock_path = project.root().join("raeva.lock");
            let written = fs::read_to_string(&lock_path).unwrap();
            let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
            let platform = &lock.platforms[0];
            let module = &platform.modules[0];
            assert!(platform.support_poms.is_empty(), "{case}: {written}");
            assert!(module.evicted_ranges.is_empty(), "{case}: {written}");
            assert!(module.parent_ranges.is_empty(), "{case}: {written}");
            let mut taken: Vec<_> = (module.range_versions.iter())
                .map(|read| format!("{}:{}", read.artifact, read.version))
                .collect();
            taken.sort();
            let expected: &[&str] = match *shape {
                "nearer" => &["lib:2", "w:2"],
                _ => &["w:2"],
            };
            assert_eq!(taken, expected, "{case}: {written}");
            let output = project.raeva_with(PASSES_LOGGED, &["sync", "--frozen", "--offline"]);
            assert_success(&output, &format!("{case} unchanged lock"));
            assert_eq!(resolution_passes(&output), 1, "{case} unchanged lock");

            publish_files(&project, newer);
            let empty = tempfile::TempDir::new().unwrap();
            let homes = [project.home(), empty.path()];
            for (home, args) in homes.into_iter().flat_map(|home| {
                [
                    (home, &["sync", "--frozen", "--offline"][..]),
                    (home, &["sync", "--frozen"]),
                ]
            }) {
                let output = crate::common::raeva_command(&project.root(), home)
                    .envs(PASSES_LOGGED.iter().copied())
                    .args(args)
                    .output()
                    .unwrap();
                let run = format!("{case} {args:?} in {}", home.display());
                assert_success(&output, &run);
                assert_eq!(resolution_passes(&output), 1, "{run}");
                assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{run}");
            }
            assert_success(&project.raeva(&["sync", "--update", "--offline"]), &case);
            let updated = fs::read_to_string(&lock_path).unwrap();
            let moved = match *shape {
                // `w:2` stays nearest; the range lists the release.
                "agreeing" => "org.test:w\\t[1,3)\\t./repository/\\t1 1.5 2 2.5",
                _ => "org.test:w:2.5\\t",
            };
            assert!(updated.contains(moved), "{case}: {updated}");
        }
    }
}

/// Maven reads every version a range lists, and its children, up to the
/// one it takes, and raeva.lock keeps nothing `w:1`, which `w [1,3)`
/// passed over, adds: not its parent `wp:1`, nor the range `[2,3]` on
/// `lib` that loses to the root's nearer `[1,2]`, nor the range `[1,2)` on
/// `x`, which `w:2` pins at its highest. An unchanged lock passes
/// `--frozen` once a release lands in each range: `w:2.5` above the
/// version `w` took, `w:1.5` below it with its own parent, `lib:2.5` and
/// `x:1.7` in `w:1`'s ranges.
#[test]
fn a_lock_keeps_nothing_of_a_version_a_range_read_below_the_one_it_took() {
    let w1 = format!(
        "{}{}",
        parent_of("wp", "1"),
        dependencies(&[dependency("lib", "[2,3]"), dependency("x", "[1,2)")])
    );
    let w2 = dependencies(&[dependency("x", "1.5")]);
    for mode in ["3.9", "3.10"] {
        let mut files = lower_version_files(mode, &[dependency("lib", "[1,2]")], &w1, &w2);
        files.extend(release("wp", "1", POM_PACKAGING));
        for version in ["1", "2", "3"] {
            files.extend(release("lib", version, ""));
        }
        files.push(listing("lib", &["1", "2", "3"]));
        for version in ["1", "1.5"] {
            files.extend(release("x", version, ""));
        }
        files.push(listing("x", &["1", "1.5"]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
        let module = &lock.platforms[0].modules[0];
        assert!(
            !(module.packages.iter())
                .any(|package| package.coordinate.gav.to_string() == "org.test:w:1"),
            "{mode}: {written}"
        );
        assert!(module.support_poms.is_empty(), "{mode}: {written}");
        assert!(module.evicted_ranges.is_empty(), "{mode}: {written}");
        assert!(
            !written.contains("org.test:x\\t1.5\\t"),
            "{mode}: {written}"
        );
        let output = project.raeva_with(PASSES_LOGGED, &["sync", "--frozen", "--offline"]);
        assert_success(&output, &format!("{mode} unchanged lock"));
        assert_eq!(resolution_passes(&output), 1, "{mode} unchanged lock");

        let mut newer = release("w", "2.5", "");
        newer.extend(release("w", "1.5", &parent_of("wp2", "1")));
        newer.extend(release("wp2", "1", POM_PACKAGING));
        newer.push(listing("w", &["1", "1.5", "2", "2.5"]));
        newer.extend(release("lib", "2.5", ""));
        newer.push(listing("lib", &["1", "2", "2.5", "3"]));
        newer.extend(release("x", "1.7", ""));
        newer.push(listing("x", &["1", "1.5", "1.7"]));
        publish_files(&project, newer);
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--frozen", "--offline"],
        ] {
            let output = project.raeva_with(PASSES_LOGGED, args);
            assert_success(&output, &format!("{mode} {args:?} keeps the lock"));
            assert_eq!(resolution_passes(&output), 1, "{mode} {args:?}");
            assert_eq!(
                fs::read_to_string(&lock_path).unwrap(),
                written,
                "{mode} {args:?}"
            );
        }
    }
}

/// What [`lower_version_decides`] expects of one project in one Maven mode.
struct Decided<'a> {
    mode: &'a str,
    /// The `artifact:version` of each package.
    packages: &'a [&'a str],
    /// The support POMs not marked lost.
    pinned: &'a [&'a str],
    /// The support POMs marked lost.
    lost: &'a [&'a str],
    /// The versions of `w` the export lists.
    listed: &'a [&'a str],
}

/// Sync the project of `root` dependencies and `published` files in each
/// mode of `cases`, and check what the lock holds, that a frozen check
/// passes in this home and an empty one, and that each home's export lists
/// `w` as the replay reads it, with every POM pinned and not marked lost.
fn lower_version_decides(root: &[String], published: &[(String, String)], cases: &[Decided<'_>]) {
    for case in cases {
        let mode = case.mode;
        let mut files = vec![
            ("pom.xml".to_string(), range_root(root)),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{mode}\"\n"),
            ),
        ];
        files.extend(published.iter().cloned());
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
        let platform = &lock.platforms[0];
        let mut packages: Vec<_> = (platform.modules[0].packages.iter())
            .map(|package| {
                let gav = &package.coordinate.gav;
                format!("{}:{}", gav.artifact, gav.version())
            })
            .collect();
        packages.sort();
        assert_eq!(packages, case.packages, "{mode}: {written}");
        let pins = |lost: bool| -> Vec<&str> {
            (platform.support_poms.iter())
                .filter(|(_, pin)| pin.lost == lost)
                .map(|(coordinate, _)| coordinate.trim_start_matches("org.test:"))
                .collect()
        };
        assert_eq!(pins(false), case.pinned, "{mode}: {written}");
        assert_eq!(pins(true), case.lost, "{mode}: {written}");
        let empty = tempfile::TempDir::new().unwrap();
        for home in [project.home(), empty.path()] {
            let run = |args: &[&str]| {
                crate::common::raeva_command(&project.root(), home)
                    .args(args)
                    .output()
                    .unwrap()
            };
            let run_case = format!("{mode}, home {}", home.display());
            assert_success(&run(&["sync", "--frozen", "--offline"]), &run_case);
            assert_eq!(
                fs::read_to_string(&lock_path).unwrap(),
                written,
                "{run_case}"
            );
            let m2 = home.join("m2");
            assert_success(
                &run(&["export-m2", "--offline", "--m2-path", m2.to_str().unwrap()]),
                &format!("{run_case}: export"),
            );
            assert_eq!(
                export_listings(&m2, "w")["project-local"],
                case.listed,
                "{run_case}"
            );
            for coordinate in case.pinned {
                let (artifact, version) = coordinate.split_once(':').unwrap();
                let pom = format!("org/test/{artifact}/{version}/{artifact}-{version}.pom");
                assert!(m2.join(&pom).exists(), "{run_case}: {pom}");
            }
        }
    }
}

/// A version a range read below the one it took decides what the build
/// takes where it relocates: `w [1,3)` lists `w:1`, relocated to
/// `other:1`, and `w:2`, and the root asks `other:2` after it. Maven
/// 3.9.16 stops at the relocation and takes `other:2` alone; Maven 3.10.2
/// takes `w:2` alone, as `other:1` wins `other` and leaves with `w:1`.
/// raeva.lock pins the relocation, not marked lost, a frozen check reads
/// it, and the export lists `w:1` with its POM, so `mvn -o` meets it too.
#[test]
fn a_relocation_a_range_read_below_the_version_it_took_stays_pinned() {
    let relocated = "<distributionManagement><relocation><artifactId>other</artifactId>\
                     </relocation></distributionManagement>";
    let mut published = release("w", "1", relocated);
    published.extend(release("w", "2", ""));
    published.push(listing("w", &["1", "2"]));
    published.extend(release("other", "1", ""));
    published.extend(release("other", "2", ""));
    lower_version_decides(
        &[dependency("w", "[1,3)"), dependency("other", "2")],
        &published,
        &[
            Decided {
                mode: "3.9",
                packages: &["other:2"],
                pinned: &["w:1"],
                lost: &["other:1"],
                listed: &["1"],
            },
            Decided {
                mode: "3.10",
                packages: &["w:2"],
                pinned: &["w:1"],
                lost: &["other:1", "other:2"],
                listed: &["1", "2"],
            },
        ],
    );
}

/// Maven 3.10.2 does not read the dependencies of a node it expects to
/// lose: `w:1`, which `w [1,3)` reads below `w:2`, brings `z:1` nearer than
/// the `z:2` below `x:1` and `y:1`, so `z:2` wins without its `q:1`. Maven
/// 3.9.16 takes `q:1`. Where a version a range passed over decides the
/// graph like this, raeva.lock pins what the module read, nothing marked
/// lost, the replay reads `w:1` again, and the export lists it.
#[test]
fn a_lower_version_that_decides_the_graph_stays_pinned() {
    let mut published = release("w", "1", &dependencies(&[dependency("z", "1")]));
    published.extend(release("w", "2", ""));
    published.push(listing("w", &["1", "2"]));
    published.extend(release("z", "1", ""));
    published.extend(release("z", "2", &dependencies(&[dependency("q", "1")])));
    published.extend(release("q", "1", ""));
    published.extend(release("x", "1", &dependencies(&[dependency("y", "1")])));
    published.extend(release("y", "1", &dependencies(&[dependency("z", "2")])));
    lower_version_decides(
        &[dependency("w", "[1,3)"), dependency("x", "1")],
        &published,
        &[
            Decided {
                mode: "3.9",
                packages: &["q:1", "w:2", "x:1", "y:1", "z:2"],
                pinned: &[],
                lost: &[],
                listed: &["2"],
            },
            Decided {
                mode: "3.10",
                packages: &["w:2", "x:1", "y:1", "z:2"],
                pinned: &["w:1", "z:1"],
                lost: &[],
                listed: &["1", "2"],
            },
            Decided {
                mode: "3.10.3",
                packages: &["q:1", "w:2", "x:1", "y:1", "z:2"],
                pinned: &[],
                lost: &[],
                listed: &["2"],
            },
        ],
    );
}

/// In Maven 3.10, where `w:1`, which `w [1,3)` passed over, decides
/// `app`'s graph, raeva.lock records every version the repository lists
/// below `w:2`, `1.5` with no POM to pin among them, and every version it
/// lists in `app`'s range over the reactor module `sub`, which stands in
/// for them. The repository serves no POM for those, and the lock reads.
#[test]
fn a_sync_that_pins_a_modules_reads_records_listed_versions_without_a_pom() {
    let mut files = plain_reactor(&[
        ("sub", String::new()),
        (
            "app",
            [
                dependency("w", "[1,3)"),
                dependency("x", "1"),
                dependency("sub", "[1,3)"),
            ]
            .concat(),
        ),
    ]);
    files[1].1 = "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                  <artifactId>sub</artifactId><version>2</version></project>"
        .to_string();
    files.extend(release("w", "1", &dependencies(&[dependency("z", "1")])));
    files.extend(release("w", "2", ""));
    files.push(("repository/org/test/w/1.5/w-1.5.jar".into(), "w 1.5".into()));
    files.push(listing("w", &["1", "1.5", "2"]));
    files.extend(release("z", "1", ""));
    files.extend(release("z", "2", &dependencies(&[dependency("q", "1")])));
    files.extend(release("q", "1", ""));
    files.extend(release("x", "1", &dependencies(&[dependency("y", "1")])));
    files.extend(release("y", "1", &dependencies(&[dependency("z", "2")])));
    for version in ["1", "1.5"] {
        let jar = format!("repository/org/test/sub/{version}/sub-{version}.jar");
        files.push((jar, format!("sub {version}")));
    }
    files.push(listing("sub", &["1", "1.5"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let empty = project.root().join("empty");
    fs::create_dir_all(&empty).unwrap();
    fs::write(
        project.root().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"central\"\nurl = \"{}\"\n\n[lock]\nmaven = \"3.10\"\n",
            url::Url::from_directory_path(&empty).unwrap()
        ),
    )
    .unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "offline sync");
    let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    assert!(written.contains("org.test:sub\\t1.5\\t"), "{written}");
    assert!(written.contains("org.test:w\\t1.5\\t"), "{written}");
    assert!(!written.contains("org.test:w:1.5"), "{written}");
    assert!(!written.contains("org.test:sub:1.5"), "{written}");
    let frozen = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_success(&frozen, "a frozen check of the lock sync wrote");
}

/// A node that lost mediation to the version a range of its module took
/// above it stays pinned, marked lost, and a sync keeps the lock that holds
/// it: the next sync in the same home resolves nothing and sends no
/// request.
#[test]
fn a_sync_keeps_a_lock_with_a_lost_version_below_the_one_a_range_took() {
    for mode in ["3.9", "3.10"] {
        let mut files = release("x", "1", &dependencies(&[dependency("w", "1")]));
        files.extend(release("w", "1", ""));
        files.extend(release("w", "2", ""));
        files.push(listing("w", &["1", "2"]));
        let files = files.into_iter().filter_map(|(path, text)| {
            let path = path.strip_prefix("repository")?;
            (!path.ends_with(".sha256")).then(|| (path.to_string(), text))
        });
        let server = crate::common::sha256_repository(files);
        let (project, home) = crate::common::temp_project();
        let root = project.path();
        let deps = dependencies(&[dependency("x", "1"), dependency("w", "[1,3)")]);
        fs::write(root.join("pom.xml"), crate::common::pom("app", &deps)).unwrap();
        crate::common::write_repo_toml(root, "central", &format!("http://{}/", server.addr()));
        let toml = fs::read_to_string(root.join("raeva.toml")).unwrap();
        let toml = format!("{toml}\n[lock]\nmaven = \"{mode}\"\n");
        fs::write(root.join("raeva.toml"), toml).unwrap();
        assert_success(&run_raeva(root, home.path(), &["sync"]), mode);
        let lock_path = root.join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
        let platform = &lock.platforms[0];
        assert!(
            platform.support_poms["org.test:w:1"].lost,
            "{mode}: {written}"
        );
        let took: Vec<_> = (platform.modules[0].range_versions.iter())
            .map(|read| format!("{}:{}", read.artifact, read.version))
            .collect();
        assert_eq!(took, ["w:2"], "{mode}");

        let sent = server.requests().len();
        let again = run_raeva(root, home.path(), &["sync"]);
        assert_success(&again, mode);
        let said = text(&again);
        assert!(said.contains("Checked 2 dependencies"), "{mode}: {said}");
        assert!(!said.contains("Resolv"), "{mode}: {said}");
        assert_eq!(server.requests().len(), sent, "{mode}");
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{mode}");
    }
}

/// The log filter under which raeva logs each start of a module's
/// resolution, and nothing else below a warning.
const PASSES_LOGGED: &[(&str, &str)] = &[("RUST_LOG", "warn,rv_resolver::workspace=debug")];

/// How many times a run under [`PASSES_LOGGED`] of a one-module project
/// resolved its module: a frozen check that replays the lock resolves once.
fn resolution_passes(output: &std::process::Output) -> usize {
    (String::from_utf8_lossy(&output.stderr).lines())
        .filter(|line| line.contains("starting workspace module resolution"))
        .count()
}

/// A node that lost mediation decides nothing whatever its POM reads now,
/// short of a relocation into the graph. `x:1` brings `lib:1.0`, whose
/// parent is `lp:1`, and `lib:2.0` wins. A frozen check passes in this home
/// and in an empty one when `lp:1` is deleted or served with other bytes,
/// and when `lib-1.0.pom` is republished with a dependency no repository
/// has a POM for, as a POM raeva.lock marks lost that does not read cleanly
/// or as pinned is read as missing, or with a relocation to an artifact the
/// build does not take. Each home exports the offline repository, with
/// `lib:1.0`'s POM only where the home holds the pinned bytes and parent.
#[test]
fn a_lost_node_whose_poms_changed_passes_a_warm_and_an_empty_home() {
    let lib10 = |body: &str| release("lib", "1.0", &format!("{}{body}", parent_of("lp", "1")));
    let changes = [
        (
            "parent deleted",
            Vec::new(),
            Some("repository/org/test/lp/1"),
        ),
        (
            "parent bytes",
            release(
                "lp",
                "1",
                &format!("{POM_PACKAGING}<description>other</description>"),
            ),
            None,
        ),
        (
            "relocation",
            lib10(
                "<distributionManagement><relocation><artifactId>other</artifactId>\
                 <version>1</version></relocation></distributionManagement>",
            ),
            None,
        ),
        (
            "dependency without a POM",
            lib10(&dependencies(&[
                dependency("old", "1"),
                dependency("nopom", "1"),
            ])),
            None,
        ),
    ];
    for (case, republished, deleted) in changes {
        let mut files = vec![(
            "pom.xml".to_string(),
            range_root(&[dependency("x", "1"), dependency("lib", "2.0")]),
        )];
        files.extend(release(
            "x",
            "1",
            &dependencies(&[dependency("lib", "1.0")]),
        ));
        files.extend(release("lp", "1", POM_PACKAGING));
        files.extend(lib10(&dependencies(&[dependency("old", "1")])));
        for (artifact, version) in [("old", "1"), ("lib", "2.0"), ("other", "1")] {
            files.extend(release(artifact, version, ""));
        }
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = synced_with_an_empty_central(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
        assert!(
            lock.platforms[0].support_poms["org.test:lib:1.0"].lost,
            "{written}"
        );
        if let Some(dir) = deleted {
            fs::remove_dir_all(project.root().join(dir)).unwrap();
        }
        publish_files(&project, republished);
        let empty = tempfile::TempDir::new().unwrap();
        for home in [project.home(), empty.path()] {
            let run = |args: &[&str]| {
                crate::common::raeva_command(&project.root(), home)
                    .args(args)
                    .output()
                    .unwrap()
            };
            let run_case = format!("{case}, home {}", home.display());
            assert_success(&run(&["sync", "--frozen"]), &run_case);
            assert_eq!(
                fs::read_to_string(&lock_path).unwrap(),
                written,
                "{run_case}"
            );
            let m2 = home.join("m2");
            assert_success(
                &run(&["export-m2", "--m2-path", m2.to_str().unwrap()]),
                &format!("{run_case}: export"),
            );
            assert!(
                m2.join("org/test/lib/2.0/lib-2.0.jar").exists(),
                "{run_case}"
            );
            assert!(!m2.join("org/test/other").exists(), "{run_case}");
            let pom = m2.join("org/test/lib/1.0/lib-1.0.pom");
            if pom.exists() {
                let parent = m2.join("org/test/lp/1/lp-1.pom");
                assert!(parent.exists(), "{run_case}: a lost POM without its parent");
                assert_eq!(
                    crate::common::sha256_hex(&fs::read(&pom).unwrap()),
                    lock.platforms[0].support_poms["org.test:lib:1.0"]
                        .sha256
                        .to_string(),
                    "{run_case}"
                );
            }
        }
    }
}

/// A relocation joins a node that lost mediation to the target's conflict
/// group, so it can decide what wins. `lib:1.0` loses to `lib:2.0`; once
/// `lib-1.0.pom` relocates to `other:1`, Maven drops the `other:2` the
/// project declares, and a frozen check names the change in this home and
/// in an empty one.
#[test]
fn a_lost_node_relocated_since_into_the_graph_fails_a_frozen_check() {
    let mut files = vec![(
        "pom.xml".to_string(),
        range_root(&[
            dependency("x", "1"),
            dependency("lib", "2.0"),
            dependency("other", "2"),
        ]),
    )];
    files.extend(release(
        "x",
        "1",
        &dependencies(&[dependency("lib", "1.0")]),
    ));
    for (artifact, version) in [
        ("lib", "1.0"),
        ("lib", "2.0"),
        ("other", "1"),
        ("other", "2"),
    ] {
        files.extend(release(artifact, version, ""));
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    publish_files(
        &project,
        release(
            "lib",
            "1.0",
            "<distributionManagement><relocation><artifactId>other</artifactId>\
             <version>1</version></relocation></distributionManagement>",
        ),
    );
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        let output = crate::common::raeva_command(&project.root(), home)
            .args(["sync", "--frozen"])
            .output()
            .unwrap();
        let run_case = format!("home {}", home.display());
        assert_status(&output, 7, &run_case);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("other  2 (removed)"),
            "{run_case}: {stderr}"
        );
    }
}

/// A version a range read below the one it took decides nothing, and
/// raeva.lock does not pin it: once the repository deletes `w:1` and lists
/// only `2`, a frozen check passes in this home and in an empty one, and
/// each home exports the offline repository without `w:1`.
#[test]
fn a_losing_version_deleted_since_passes_a_warm_and_an_empty_home() {
    let mut files = vec![(
        "pom.xml".to_string(),
        range_root(&[dependency("w", "[1,3)")]),
    )];
    files.extend(release("w", "1", ""));
    files.extend(release("w", "2", ""));
    files.push(listing("w", &["1", "2"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    assert!(lock.platforms[0].support_poms.is_empty(), "{written}");
    fs::remove_dir_all(project.root().join("repository/org/test/w/1")).unwrap();
    publish_files(&project, vec![listing("w", &["2"])]);
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        let run = |args: &[&str]| {
            crate::common::raeva_command(&project.root(), home)
                .args(args)
                .output()
                .unwrap()
        };
        let case = format!("w:1 deleted, home {}", home.display());
        assert_success(&run(&["sync", "--frozen"]), &case);
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
        let m2 = home.join("m2");
        assert_success(
            &run(&["export-m2", "--m2-path", m2.to_str().unwrap()]),
            &format!("{case}: export"),
        );
        assert!(m2.join("org/test/w/2/w-2.jar").exists(), "{case}");
        assert!(!m2.join("org/test/w/1/w-1.pom").exists(), "{case}");
    }
}

/// A SNAPSHOT a range read below the version it took decides nothing and
/// its builds come and go, so raeva.lock pins none of it: `--frozen` passes
/// in this home and an empty one while a newer build is deployed beside it,
/// once the repository serves other bytes for the build it read, and once
/// that build is gone. `sync --update` pins none either.
#[test]
fn frozen_pins_no_build_of_a_snapshot_a_range_read() {
    let newer = "20240202.020202-2";
    for mode in ["3.9", "3.10"] {
        let (files, _) = range_shape("snapshot", mode);
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        assert!(
            !written.contains("org.test:w:1.5-SNAPSHOT"),
            "{mode}: {written}"
        );
        let mut deployed = snapshot_build("w", "1.5", newer, &parent_of("wp3", "1"));
        deployed.extend(release("wp3", "1", POM_PACKAGING));
        publish_files(&project, deployed);
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--frozen", "--offline"],
        ] {
            let output = project.raeva_with(PASSES_LOGGED, args);
            assert_success(&output, &format!("{mode} {args:?} beside a newer build"));
            assert_eq!(resolution_passes(&output), 1, "{mode} {args:?}");
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{mode}");
        }

        let read = project.root().join(format!(
            "repository/org/test/w/1.5-SNAPSHOT/w-1.5-{SNAPSHOT_STAMP}.pom"
        ));
        let bytes = fs::read_to_string(&read).unwrap();
        let other = bytes.replace("</project>", "<name>other</name></project>");
        let sidecar = read.with_extension("pom.sha256");
        for (what, file, sum) in [
            (
                "other bytes",
                Some(other.as_str()),
                crate::common::sha256_hex(other.as_bytes()),
            ),
            ("no file", None, String::new()),
        ] {
            match file {
                Some(text) => {
                    fs::write(&read, text).unwrap();
                    fs::write(&sidecar, &sum).unwrap();
                }
                None => {
                    fs::remove_file(&read).unwrap();
                    fs::remove_file(&sidecar).unwrap();
                }
            }
            let empty = tempfile::TempDir::new().unwrap();
            for home in [project.home(), empty.path()] {
                let output = crate::common::raeva_command(&project.root(), home)
                    .args(["sync", "--frozen"])
                    .output()
                    .unwrap();
                assert_success(&output, &format!("{mode} {what} in {}", home.display()));
                assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{mode}");
            }
        }

        assert_success(&project.raeva(&["sync", "--update", "--offline"]), mode);
        let lock = fs::read_to_string(&lock_path).unwrap();
        assert!(!lock.contains("org.test:w:1.5-SNAPSHOT"), "{mode}: {lock}");
    }
}

/// The POM of a version a range read below the one it took, and its
/// parent, decide nothing: served with other bytes, a frozen check from an
/// empty home passes and reads no version published since. A dependency
/// added to the POM fails the check, which names it.
#[test]
fn frozen_reads_past_a_losing_pom_and_names_a_dependency_added() {
    let (files, newer) = range_shape("parent", "3.9");
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    publish_files(&project, newer);
    let repository = project.root().join("repository/org/test");
    for (changed, path) in [
        ("org.test:w:1", repository.join("w/1/w-1.pom")),
        ("org.test:wp:1", repository.join("wp/1/wp-1.pom")),
    ] {
        let bytes = fs::read_to_string(&path).unwrap();
        let other = bytes.replace("</project>", "<name>other</name></project>");
        fs::write(&path, &other).unwrap();
        fs::write(
            path.with_extension("pom.sha256"),
            crate::common::sha256_hex(other.as_bytes()),
        )
        .unwrap();
        let empty = tempfile::TempDir::new().unwrap();
        let output = crate::common::raeva_command(&project.root(), empty.path())
            .args(["sync", "--frozen"])
            .output()
            .unwrap();
        assert_success(&output, changed);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("org.test:w:2.5"), "{changed}: {stderr}");
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            written,
            "{changed}"
        );
        fs::write(&path, &bytes).unwrap();
        fs::write(
            path.with_extension("pom.sha256"),
            crate::common::sha256_hex(bytes.as_bytes()),
        )
        .unwrap();
    }

    let pom = project.root().join("pom.xml");
    let root = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        root.replace(
            "<dependencies>",
            &format!("<dependencies>{}", dependency("lib", "1.0")),
        ),
    )
    .unwrap();
    let output = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_status(&output, 7, "a dependency added");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("lib  1.0 (added)"), "{stderr}");
    assert!(!stderr.contains("support POM removed"), "{stderr}");
}

/// Once no repository lists the version raeva.lock records for a range,
/// `--frozen` still holds it: the check reads no listing, and the
/// version's files are still there. The release listed in its place, whose
/// parent no repository serves, is never read. A use the lock records no
/// choice for, a range whose bounds an edit moved past the recorded
/// version or a new `RELEASE`, exits 7 naming the use.
#[test]
fn frozen_holds_the_locked_version_no_repository_lists() {
    let mut files = vec![(
        "pom.xml".to_string(),
        range_root(&[dependency("w", "[2,3)")]),
    )];
    files.extend(release("w", "2", ""));
    files.push(listing("w", &["2"]));
    files.extend(release("v", "1", ""));
    files.push(listing("v", &["1"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let mut newer = release("w", "2.5", &parent_of("gone", "1"));
    newer.push(listing("w", &["2.5"]));
    publish_files(&project, newer);
    for args in [
        &["sync", "--frozen", "--offline"][..],
        &["sync", "--frozen"],
    ] {
        assert_success(
            &project.raeva(args),
            &format!("2 no longer listed: {args:?}"),
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{args:?}");
    }
    let pom_path = project.root().join("pom.xml");
    for (edit, named) in [
        (
            range_root(&[dependency("w", "[2.5,3)")]),
            "raeva.lock records no version of org.test:w for the range [2.5,3)",
        ),
        (
            range_root(&[dependency("w", "[2,3)"), dependency("v", "RELEASE")]),
            "raeva.lock records no version of org.test:v for the version RELEASE",
        ),
    ] {
        fs::write(&pom_path, edit).unwrap();
        let output = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
        assert_status(&output, 7, named);
        let failed = envelope(&output);
        assert_eq!(failed["code"], "LOCKFILE_MISMATCH", "{failed}");
        let error = failed["error"].as_str().unwrap();
        assert!(error.contains(named), "{failed}");
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
    }
    // No listed version is in the range either, so sync --update would
    // fail as the check does: the hint names what to fix first.
    fs::write(&pom_path, range_root(&[dependency("w", "[3,4)")])).unwrap();
    let output = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
    assert_status(&output, 7, "[3,4)");
    let failed = envelope(&output);
    let hints = failed["hints"].to_string();
    assert!(
        hints.contains("Fix what the resolution offered every listed version fails on")
            && !hints.contains("to choose among the versions listed now"),
        "{failed}"
    );
}

/// As for a dependency's range, `--frozen` holds the version of a parent
/// range no repository lists now.
#[test]
fn frozen_holds_the_locked_version_of_a_parent_range_no_repository_lists() {
    let mut files = vec![("pom.xml".to_string(), range_root(&[dependency("w", "1")]))];
    files.extend(release("w", "1", &parent_of("wp", "[1,3)")));
    files.extend(release("wp", "1", POM_PACKAGING));
    files.push(listing("wp", &["1"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let mut newer = release(
        "wp",
        "2.5",
        &format!("{POM_PACKAGING}{}", parent_of("gone", "1")),
    );
    newer.push(listing("wp", &["2.5"]));
    publish_files(&project, newer);
    let output = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_success(&output, "1 no longer listed");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

/// The version no repository lists is held however deep the range sits:
/// a range a BOM manages, and two ranges at once.
#[test]
fn frozen_holds_the_locked_version_of_a_range_below_a_bom_or_beside_another() {
    let gone = parent_of("gone", "1");
    let import = |version: &str| {
        format!(
            "<dependencyManagement><dependencies><dependency><groupId>org.test</groupId>\
             <artifactId>bom</artifactId><version>{version}</version><type>pom</type>\
             <scope>import</scope></dependency></dependencies></dependencyManagement>"
        )
    };
    let root = |body: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>app</artifactId><version>1</version><repositories><repository>\
             <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
             </repository></repositories>{body}</project>"
        )
    };
    let managed = "<dependencyManagement><dependencies><dependency><groupId>org.test</groupId>\
                   <artifactId>w</artifactId><version>[2,3)</version></dependency>\
                   </dependencies></dependencyManagement>";
    let unversioned = "<dependencies><dependency><groupId>org.test</groupId>\
                       <artifactId>w</artifactId></dependency></dependencies>";
    type Files = Vec<(String, String)>;
    let cases: [(&str, String, Files, Files); 2] = [
        (
            "a range a BOM manages",
            root(&format!("{}{unversioned}", import("1"))),
            [
                release("bom", "1", &format!("{POM_PACKAGING}{managed}")),
                release("w", "2", ""),
            ]
            .concat()
            .into_iter()
            .chain([listing("w", &["2"])])
            .collect(),
            release("w", "2.5", &gone)
                .into_iter()
                .chain([listing("w", &["2.5"])])
                .collect(),
        ),
        (
            "two ranges",
            range_root(&[dependency("w", "[2,3)"), dependency("v", "[2,3)")]),
            [release("w", "2", ""), release("v", "2", "")]
                .concat()
                .into_iter()
                .chain([listing("w", &["2"]), listing("v", &["2"])])
                .collect(),
            [release("w", "2.5", &gone), release("v", "2.5", &gone)]
                .concat()
                .into_iter()
                .chain([listing("w", &["2.5"]), listing("v", &["2.5"])])
                .collect(),
        ),
    ];
    for (case, pom, published, newer) in cases {
        let mut files = vec![("pom.xml".to_string(), pom)];
        files.extend(published);
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = synced_with_an_empty_central(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        publish_files(&project, newer);
        let output = project.raeva(&["sync", "--frozen", "--offline"]);
        assert_success(&output, case);
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
    }
}

/// A range a reactor module's version is in records no version of the
/// repositories' lists, so where only a version that lost reads it, `w:1`
/// here, which `w [1,3)` passed over, and no repository serves a POM for
/// the version it listed, raeva.lock records no version in it. A frozen
/// check offers it the reactor's version and reads no listing:
/// `sub:2.5`, published since without a POM, and `sub:2.6`, published with
/// one, are never read.
#[test]
fn frozen_offers_a_range_the_reactor_is_in_only_the_reactors_version() {
    let without_pom = |version: &str| {
        let jar = format!("repository/org/test/sub/{version}/sub-{version}.jar");
        let sum = format!("{jar}.sha256");
        vec![
            (jar, "sub".to_string()),
            (sum, crate::common::sha256_hex(b"sub")),
        ]
    };
    let app = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/../repository/</url>\
         </repository></repositories>{}</project>",
        dependencies(&[dependency("w", "[1,3)")])
    );
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>sub</module><module>app</module></modules></project>"
                .to_string(),
        ),
        (
            "sub/pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>sub</artifactId><version>2</version></project>"
                .to_string(),
        ),
        ("app/pom.xml".to_string(), app),
    ];
    files.extend(release(
        "w",
        "1",
        &dependencies(&[dependency("sub", "[2,3)")]),
    ));
    files.extend(release("w", "2", ""));
    files.push(listing("w", &["1", "2"]));
    files.extend(without_pom("2.1"));
    files.push(listing("sub", &["2.1"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert!(!written.contains("org.test:sub:2.1"), "{written}");
    assert!(!written.contains("org.test:sub\\t"), "{written}");

    let mut newer = without_pom("2.5");
    newer.push(listing("sub", &["2.1", "2.5"]));
    publish_files(&project, newer);
    let frozen = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
    assert_success(&frozen, "2.5 without a POM");
    let read = String::from_utf8_lossy(&frozen.stdout);
    assert!(!read.contains("org.test:sub:2.5"), "{read}");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);

    let mut newer = release("sub", "2.6", "");
    newer.push(listing("sub", &["2.1", "2.5", "2.6"]));
    publish_files(&project, newer);
    let frozen = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
    assert_success(&frozen, "2.6 with a POM");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

/// The parent of the version a range took that two repositories serve is
/// pinned once with both as origins, whichever a module searches first:
/// `m1` reads `wp:1` from `repository/` and `m2` from `repob/`. Nothing of
/// `w:1`, which the range read below `w:2`, is pinned. The lock passes
/// `--frozen`, online and offline and from an empty store, in one
/// resolution of each module.
#[test]
fn frozen_replays_a_parent_two_repositories_served_below_a_range() {
    let module = |name: &str, ids: [&str; 2]| {
        let repos: String = (ids.iter())
            .map(|id| {
                let dir = match *id {
                    "a" => "repository",
                    _ => "repob",
                };
                format!(
                    "<repository><id>{id}</id><url>file://${{project.basedir}}/../{dir}/</url>\
                     </repository>"
                )
            })
            .collect();
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>{name}</artifactId><version>1</version><repositories>{repos}\
             </repositories>{}</project>",
            dependencies(&[dependency("w", "[1,3)")])
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>m1</module><module>m2</module></modules></project>"
                .to_string(),
        ),
        ("m1/pom.xml".to_string(), module("m1", ["a", "b"])),
        ("m2/pom.xml".to_string(), module("m2", ["b", "a"])),
    ];
    let mut served = release("w", "1", &parent_of("wp", "1"));
    served.extend(release("wp", "1", POM_PACKAGING));
    served.extend(release("w", "2", &parent_of("wp", "1")));
    served.push(listing("w", &["1", "2"]));
    let second: Vec<_> = (served.iter())
        .map(|(path, text)| (path.replacen("repository/", "repob/", 1), text.clone()))
        .collect();
    files.extend(served);
    files.extend(second);
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    let platform = &lock.platforms[0];
    assert!(
        !platform.support_poms.contains_key("org.test:w:1"),
        "{written}"
    );
    let pin = &platform.support_poms["org.test:wp:1"];
    let mut origins = vec![pin.repo_url.clone()];
    origins.extend(pin.other_repo_urls.iter().cloned());
    origins.sort();
    assert_eq!(origins, ["./repob/", "./repository/"], "{written}");
    let modules = platform.modules.len();
    let empty = tempfile::TempDir::new().unwrap();
    for (home, args) in [project.home(), empty.path()].into_iter().flat_map(|home| {
        [
            (home, &["sync", "--frozen", "--offline"][..]),
            (home, &["sync", "--frozen"]),
        ]
    }) {
        let output = crate::common::raeva_command(&project.root(), home)
            .envs(PASSES_LOGGED.iter().copied())
            .args(args)
            .output()
            .unwrap();
        let run = format!("{args:?} in {}", home.display());
        assert_success(&output, &run);
        assert_eq!(resolution_passes(&output), modules, "{run}");
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{run}");
    }
}

/// No `[lock] jdks` section pins the POMs its resolution read below the
/// version a range took, and `--frozen` replays every section in one
/// resolution, also once releases land in the ranges.
#[test]
fn frozen_replays_the_pins_of_every_jdk_section_in_one_pass() {
    let (files, newer) = range_shape("parent", "3.9");
    let files: Vec<_> = (files.into_iter())
        .map(|(path, text)| match path.as_str() {
            "raeva.toml" => (path, format!("{text}jdks = [\"17\", \"21\"]\n")),
            _ => (path, text),
        })
        .collect();
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    assert_eq!(lock.platforms.len(), 2, "{written}");
    for platform in &lock.platforms {
        assert!(platform.support_poms.is_empty(), "{written}");
        assert_eq!(platform.modules[0].range_versions.len(), 1, "{written}");
    }
    publish_files(&project, newer);
    // The check runs on one of the JDKs the lock covers.
    let env = [PASSES_LOGGED, &[("JAVA_VERSION", "17")]].concat();
    for args in [
        &["sync", "--frozen", "--offline"][..],
        &["sync", "--frozen"],
    ] {
        let output = project.raeva_with(&env, args);
        assert_success(&output, &format!("{args:?}"));
        assert_eq!(resolution_passes(&output), 2, "{args:?}");
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{args:?}");
    }
}

/// A lock of schema 11, as raeva 0.7.0 wrote it without the POMs of the
/// versions a range read below the one it took, is refused by `--frozen`,
/// which names the raeva that wrote it, and written anew by a plain sync,
/// which the next `--frozen` passes in one resolution.
#[test]
fn a_lock_of_raeva_0_7_0_is_refused_by_frozen_and_rewritten_by_sync() {
    let (files, _) = range_shape("parent", "3.9");
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let mut old = rv_lock::Lockfile::read(&lock_path).unwrap();
    old.platforms[0].support_poms.remove("org.test:w:1");
    old.platforms[0].modules[0]
        .support_poms
        .retain(|pom| pom != "org.test:w:1");
    old.write_atomic(&lock_path).unwrap();
    let current = format!("schema_version = {}\n", rv_lock::LOCKFILE_SCHEMA_VERSION);
    let old = fs::read_to_string(&lock_path)
        .unwrap()
        .replace(&current, "schema_version = 11\n");
    fs::write(&lock_path, &old).unwrap();
    for args in [
        &["sync", "--frozen"][..],
        &["sync", "--frozen", "--offline"],
    ] {
        let output = project.raeva(args);
        assert_status(&output, 3, &format!("{args:?}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "unsupported lockfile schema version 11, written by raeva 0.7.0; this raeva \
                 reads schema {} only",
                rv_lock::LOCKFILE_SCHEMA_VERSION
            )) && stderr.contains(
                "'raeva sync' to regenerate it, read 'git diff raeva.lock' and commit it"
            ),
            "{args:?}: {stderr}"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), old, "{args:?}");
    }
    assert_success(&project.raeva(&["sync", "--offline"]), "plain sync");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
    let output = project.raeva_with(PASSES_LOGGED, &["sync", "--frozen", "--offline"]);
    assert_success(&output, "frozen after the rewrite");
    assert_eq!(resolution_passes(&output), 1);
}

/// Module `a` reads `foo:1.0` from `repo1`, which serves its jar without a
/// POM, and `b` takes `foo:2.0` over `x:1`'s `foo:1.0`, whose POM `repo2`
/// serves: one lock records the row without a POM and pins that POM as a
/// support POM. A plain sync keeps such a lock of raeva 0.7.0, and one in
/// merge conflict markers whose sides are the same.
#[test]
fn a_row_without_a_pom_beside_its_support_pom_keeps_its_pins() {
    let module = |name: &str, repository: &str, dependencies: String| {
        (
            format!("{name}/pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>{name}</artifactId><version>1</version><repositories><repository>\
                 <id>{repository}</id><url>file://${{project.basedir}}/../{repository}/</url>\
                 </repository></repositories><dependencies>{dependencies}</dependencies>\
                 </project>"
            ),
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>a</module><module>b</module></modules></project>"
                .to_string(),
        ),
        module("a", "repo1", dependency("foo", "1.0")),
        module(
            "b",
            "repo2",
            dependency("foo", "2.0") + &dependency("x", "1"),
        ),
    ];
    for (path, text) in [
        release("foo", "1.0", ""),
        release("foo", "2.0", ""),
        release(
            "x",
            "1",
            &format!("<dependencies>{}</dependencies>", dependency("foo", "1.0")),
        ),
    ]
    .concat()
    {
        files.push((path.replacen("repository/", "repo2/", 1), text));
    }
    for (path, text) in release("foo", "1.0", "") {
        if !path.contains(".pom") {
            files.push((path.replacen("repository/", "repo1/", 1), text));
        }
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    // Central answers that it lacks foo-1.0.pom.
    let empty = project.root().join("empty");
    fs::create_dir_all(&empty).unwrap();
    fs::write(
        project.root().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"central\"\nurl = \"{}\"\n",
            url::Url::from_directory_path(&empty).unwrap()
        ),
    )
    .unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    let platform = &lock.platforms[0];
    assert!(
        platform.support_poms.contains_key("org.test:foo:1.0")
            && (platform.artifacts.iter())
                .any(|row| row.coordinate.to_string() == "org.test:foo:1.0:jar"
                    && row.pom_sha256.is_none()),
        "{written}"
    );
    let current = format!("schema_version = {}\n", rv_lock::LOCKFILE_SCHEMA_VERSION);
    for (shape, text) in [
        (
            "raeva 0.7.0",
            written.replace(&current, "schema_version = 11\n"),
        ),
        (
            "the same sides",
            format!("<<<<<<< ours\n{written}=======\n{written}>>>>>>> theirs\n"),
        ),
    ] {
        fs::write(&lock_path, &text).unwrap();
        assert_success(&project.raeva(&["sync", "--offline"]), shape);
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{shape}");
    }
}

/// A reactor of `modules`, each `(name, dependencies)`, that read
/// `repository/` under the id `project-local`.
fn plain_reactor(modules: &[(&str, String)]) -> Vec<(String, String)> {
    let names: String = (modules.iter())
        .map(|(name, _)| format!("<module>{name}</module>"))
        .collect();
    let mut files = vec![(
        "pom.xml".to_string(),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules>{names}</modules></project>"
        ),
    )];
    for (name, dependencies) in modules {
        files.push((
            format!("{name}/pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version></parent>\
                 <artifactId>{name}</artifactId><repositories><repository>\
                 <id>project-local</id><url>file://${{project.basedir}}/../repository/</url>\
                 </repository></repositories><dependencies>{dependencies}</dependencies>\
                 </project>"
            ),
        ));
    }
    files
}

/// Maven 3.9.12 takes `RELEASE` from the `<release>` of the metadata, 1.0
/// here though 2.0 is listed, and `b` declares 2.0. raeva.lock records the
/// marker `a` read, and export-m2 writes it rather than the greatest
/// version it lists, which `mvn -o` would take for `a`. It lists no 2.0,
/// which `b` pins exactly.
#[test]
fn export_writes_the_release_marker_the_resolution_read() {
    let mut files = plain_reactor(&[
        ("a", dependency("lib", "RELEASE")),
        ("b", dependency("lib", "2.0")),
    ]);
    files.extend(release("lib", "2.0", ""));
    files.push((
        "repository/org/test/lib/maven-metadata.xml".to_string(),
        "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId><versioning>\
         <latest>1.0</latest><release>1.0</release><versions><version>1.0</version>\
         <version>2.0</version></versions><lastUpdated>20240101000000</lastUpdated>\
         </versioning></metadata>"
            .to_string(),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let read: Vec<String> = (lock.platforms[0].modules.iter())
        .flat_map(|module| {
            (module.metadata_versions.iter()).map(|read| {
                let kind = read.kind.as_str();
                format!(
                    "{} {}:{} {kind} {}",
                    module.path, read.group, read.artifact, read.version
                )
            })
        })
        .collect();
    assert_eq!(read, ["a/pom.xml org.test:lib release 1.0"]);

    let output = project.raeva(&["export-m2", "--m2-path", project.m2().to_str().unwrap()]);
    assert_success(&output, "export-m2");
    let list = project
        .m2()
        .join("org/test/lib/maven-metadata-project-local.xml");
    let list = fs::read_to_string(list).unwrap();
    assert!(list.contains("<release>1.0</release>"), "{list}");
    assert!(!list.contains("<latest>"), "{list}");
    assert!(!list.contains("<version>2.0</version>"), "{list}");
}

/// Each OS family's profile pins its own exact version of `pick`, so the
/// sections of the two platforms list other versions of it, but no range
/// or marker reads those lists: a plan of both, and an export of both,
/// write them merged.
#[test]
fn export_of_sections_that_pin_other_exact_versions_is_written() {
    let (host_family, other_family) = families();
    let profile = |family: &str, version: &str| {
        format!(
            "<profile><id>{family}</id><activation><os><family>{family}</family></os>\
             </activation>{}</profile>",
            dependencies(&[dependency("pick", version)])
        )
    };
    let mut files = vec![(
        "pom.xml".to_string(),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><repositories><repository>\
             <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
             </repository></repositories><profiles>{}{}</profiles></project>",
            profile(host_family, "1"),
            profile(other_family, "2")
        ),
    )];
    files.extend(release("pick", "1", ""));
    files.extend(release("pick", "2", ""));
    files.push(listing("pick", &["1", "2"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let platforms = format!("{},{}", host(), other());
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", &platforms]),
        "sync of both platforms",
    );
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let mut picked: Vec<String> = (lock.platforms.iter())
        .flat_map(|entry| &entry.artifacts)
        .filter(|row| row.coordinate.artifact_id() == "pick")
        .map(|row| row.coordinate.version().to_string())
        .collect();
    picked.sort();
    assert_eq!(picked, ["1", "2"]);
    let plan = project.raeva(&["export-m2", "--offline", "--plan-json"]);
    assert_success(&plan, "a plan of both sections");
    let m2 = project.m2();
    let export = [
        "export-m2",
        "--offline",
        "--platform",
        &platforms,
        "--m2-path",
        m2.to_str().unwrap(),
    ];
    assert_success(&project.raeva(&export), "an export of both sections");
    for version in ["1", "2"] {
        assert!(
            m2.join(format!("org/test/pick/{version}/pick-{version}.jar"))
                .is_file()
        );
    }
}

/// The OS families of this machine's profile and of the other platform's.
fn families() -> (&'static str, &'static str) {
    match cfg!(windows) {
        true => ("windows", "unix"),
        false => ("unix", "windows"),
    }
}

/// `release` published in the repository directory `dir` of the project.
fn release_in(dir: &str, artifact: &str, version: &str) -> Vec<(String, String)> {
    let mut files = release(artifact, version, "");
    let (path, text) = listing(artifact, &[version]);
    files.push((path, text));
    (files.into_iter())
        .map(|(path, text)| (path.replacen("repository/", &format!("{dir}/"), 1), text))
        .collect()
}

/// An export of several sections compares every version list they write,
/// an empty one too: this machine's section lists nothing under `repo-b`,
/// where the other platform's, locked once `pick` `2.0` was there, lists
/// it, and Maven would read that list in this machine's build.
#[test]
fn an_export_of_sections_refuses_a_list_one_of_them_writes_empty() {
    let repositories = "<repositories><repository><id>repo-a</id>\
         <url>file://${project.basedir}/dir-a/</url></repository><repository><id>repo-b</id>\
         <url>file://${project.basedir}/dir-b/</url></repository></repositories>";
    let mut files = vec![(
        "pom.xml".to_string(),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version>{repositories}{}</project>",
            dependencies(&[dependency("pick", "[1.0,3.0)")])
        ),
    )];
    files.extend(release_in("dir-a", "pick", "1.0"));
    files.push(("dir-b/.keep".to_string(), String::new()));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let sync = |platform: &str| project.raeva(&["sync", "--offline", "--platforms", platform]);
    assert_success(&sync(&host()), "sync of this machine");
    publish_files(&project, release_in("dir-b", "pick", "2.0"));
    assert_success(&sync(other()), "sync of the other platform");
    let platforms = format!("{},{}", host(), other());
    let m2 = project.m2();
    let export = project.raeva(&[
        "export-m2",
        "--offline",
        "--platforms",
        &platforms,
        "--m2-path",
        m2.to_str().unwrap(),
    ]);
    assert_status(&export, 2, "an export of both sections");
    let said = text(&export);
    assert!(said.contains("an export writes that file once"), "{said}");
}

/// `export-m2 --platforms` refuses a platform the lock has no section of,
/// naming it, though it records another one asked for.
#[test]
fn an_export_refuses_a_platform_the_lock_has_no_section_of() {
    let project = Project::synced();
    let platforms = format!("{},{}", host(), other());
    let m2 = project.m2();
    let export = project.raeva(&[
        "export-m2",
        "--offline",
        "--platforms",
        &platforms,
        "--m2-path",
        m2.to_str().unwrap(),
    ]);
    assert_status(&export, 2, "an export of a platform the lock lacks");
    let said = text(&export);
    assert!(
        said.contains(&format!(
            "no section of raeva.lock matches --platforms {}; it records {}",
            other(),
            host()
        )),
        "{said}"
    );
}

/// The export of one section labels a file only with the ids of the
/// repositories that section read it from: the other platform declares
/// `repo-b` at the directory where this machine's `m1` reads `repo-a`, so
/// `m2`, which reads `repo-b` elsewhere here, must not take `pick` `2.0`.
#[test]
fn an_export_of_one_section_labels_files_with_its_own_repository_ids() {
    let (here, there) = families();
    let profile = |family: &str, id: &str, dir: &str| {
        format!(
            "<profile><id>{family}</id><activation><os><family>{family}</family></os>\
             </activation><repositories><repository><id>{id}</id>\
             <url>file://${{project.basedir}}/../{dir}/</url></repository></repositories>\
             </profile>"
        )
    };
    let module = |name: &str, here_id: &str, here_dir: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>{name}</artifactId><version>1</version>{}<profiles>{}{}</profiles>\
             </project>",
            dependencies(&[dependency("pick", "[1.0,3.0)")]),
            profile(here, here_id, here_dir),
            profile(there, "repo-b", "dir-a"),
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>m1</module><module>m2</module></modules></project>"
                .to_string(),
        ),
        ("m1/pom.xml".to_string(), module("m1", "repo-a", "dir-a")),
        ("m2/pom.xml".to_string(), module("m2", "repo-b", "dir-b")),
    ];
    files.extend(release_in("dir-a", "pick", "2.0"));
    files.extend(release_in("dir-b", "pick", "1.0"));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let platforms = format!("{},{}", host(), other());
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", &platforms]),
        "sync of both platforms",
    );
    let m2 = project.m2();
    let export = project.raeva(&["export-m2", "--offline", "--m2-path", m2.to_str().unwrap()]);
    assert_success(&export, "export of this machine's section");
    let markers = fs::read_to_string(m2.join("org/test/pick/2.0/_remote.repositories")).unwrap();
    assert!(!markers.contains("repo-b"), "{markers}");
    let list = fs::read_to_string(m2.join("org/test/pick/maven-metadata-repo-b.xml")).unwrap();
    assert!(!list.contains("<version>2.0</version>"), "{list}");
}

/// A section added after a newer release keeps the `RELEASE` it read:
/// this machine's section takes `lib` `1.0` and the other platform's,
/// locked once `2.0` is the release, takes `2.0`. The export for this
/// machine writes its own `<release>`, and a plan of both is refused,
/// naming the two sections, as one list is written for the repository.
#[test]
fn export_writes_the_release_of_this_machines_section() {
    let metadata = |release: &str| {
        (
            "repository/org/test/lib/maven-metadata.xml".to_string(),
            format!(
                "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId>\
                 <versioning><release>{release}</release><versions><version>1.0</version>\
                 <version>2.0</version></versions></versioning></metadata>"
            ),
        )
    };
    let mut files = plain_reactor(&[("a", dependency("lib", "RELEASE"))]);
    files.extend(release("lib", "2.0", ""));
    files.push(metadata("1.0"));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    publish_files(&project, vec![metadata("2.0")]);
    let other = other();
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", other]),
        "lock the other platform after the release moved",
    );
    let mut both = vec![host(), other.to_string()];
    both.sort();
    assert_eq!(locked_platforms(&project), both);

    let output = project.raeva(&["export-m2", "--m2-path", project.m2().to_str().unwrap()]);
    assert_success(&output, "export-m2 for this machine");
    let list = project
        .m2()
        .join("org/test/lib/maven-metadata-project-local.xml");
    let list = fs::read_to_string(list).unwrap();
    assert!(list.contains("<release>1.0</release>"), "{list}");

    let output = project.raeva(&["--json", "export-m2", "--offline", "--plan-json"]);
    assert_status(&output, 2, "a plan of both sections");
    let error = envelope(&output)["error"].as_str().unwrap().to_string();
    assert!(
        error.contains(&format!(
            "the sections for {} and {} of raeva.lock list other versions under \
             repository id 'project-local' in org/test/lib/maven-metadata-project-local.xml",
            both[0], both[1]
        )),
        "{error}"
    );
}

/// An unchanged lock passes `--frozen` after `<release>` moved: the replay
/// caps `a`'s RELEASE at the `1.0` the lock records, not at the `2.0` `b`
/// locks.
#[test]
fn frozen_caps_a_moved_release_at_the_recorded_marker() {
    let metadata = |release: &str, versions: &[&str]| {
        let versions: String = (versions.iter())
            .map(|version| format!("<version>{version}</version>"))
            .collect();
        (
            "repository/org/test/lib/maven-metadata.xml".to_string(),
            format!(
                "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId><versioning>\
                 <release>{release}</release><versions>{versions}</versions>\
                 <lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
            ),
        )
    };
    let mut files = plain_reactor(&[
        ("a", dependency("lib", "RELEASE")),
        ("b", dependency("lib", "2.0")),
    ]);
    files.extend(release("lib", "1.0", ""));
    files.extend(release("lib", "2.0", ""));
    files.push(metadata("1.0", &["1.0", "2.0"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert!(
        written.contains("org.test:lib\\trelease\\t1.0"),
        "{written}"
    );

    let mut newer = release("lib", "3.0", "");
    newer.push(metadata("3.0", &["1.0", "2.0", "3.0"]));
    for (path, text) in newer {
        let path = project.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let output = project.raeva(&["sync", "--frozen"]);
    assert_success(&output, "frozen after the release moved");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

/// `a` and `b` read RELEASE in two repositories, `1.0` and `2.0`. After
/// `a`'s moves, `--frozen` caps it at the `1.0` its repository still lists,
/// not at `b`'s `2.0`, which it does not.
#[test]
fn frozen_caps_a_moved_release_at_the_marker_its_repository_lists() {
    let metadata = |release: &str, versions: &[&str]| {
        let versions: String = (versions.iter())
            .map(|version| format!("<version>{version}</version>"))
            .collect();
        format!(
            "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId><versioning>\
             <release>{release}</release><versions>{versions}</versions>\
             <lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
        )
    };
    let mut files = plain_reactor(&[
        ("a", dependency("lib", "RELEASE")),
        ("b", dependency("lib", "RELEASE")),
    ]);
    for (path, text) in &mut files {
        if path == "b/pom.xml" {
            *text = text
                .replace("<id>project-local</id>", "<id>other</id>")
                .replace("../repository/", "../repository2/");
        }
    }
    files.extend(release("lib", "1.0", ""));
    files.push((
        "repository/org/test/lib/maven-metadata.xml".to_string(),
        metadata("1.0", &["1.0"]),
    ));
    for (path, text) in release("lib", "2.0", "") {
        files.push((path.replacen("repository/", "repository2/", 1), text));
    }
    files.push((
        "repository2/org/test/lib/maven-metadata.xml".to_string(),
        metadata("2.0", &["2.0"]),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();

    let mut newer = release("lib", "1.5", "");
    newer.push((
        "repository/org/test/lib/maven-metadata.xml".to_string(),
        metadata("1.5", &["1.0", "1.5"]),
    ));
    for (path, text) in newer {
        let path = project.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let output = project.raeva(&["sync", "--frozen"]);
    assert_success(&output, "frozen after a's release moved");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

/// Maven takes the `<release>` or `<latest>` it reads whether or not
/// `<versions>` lists it, so an unchanged lock passes `--frozen` when the
/// marker `a` took is unlisted, whether or not `b` locks a lower version.
#[test]
fn frozen_keeps_a_marker_versions_does_not_list() {
    let cases = [("RELEASE", "release"), ("LATEST", "latest")];
    for ((token, marker), lower) in cases
        .into_iter()
        .flat_map(|case| [(case, true), (case, false)])
    {
        let mut modules = vec![("a", dependency("lib", token))];
        if lower {
            modules.push(("b", dependency("lib", "0.9")));
        }
        let mut files = plain_reactor(&modules);
        files.extend(release("lib", "0.9", ""));
        files.extend(release("lib", "1.0", ""));
        files.push((
            "repository/org/test/lib/maven-metadata.xml".to_string(),
            format!(
                "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId><versioning>\
                 <{marker}>1.0</{marker}><versions><version>0.9</version></versions>\
                 <lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
            ),
        ));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        assert!(
            written.contains(&format!("org.test:lib\\t{marker}\\t1.0")),
            "{token} {lower}: {written}"
        );
        let output = project.raeva(&["sync", "--frozen"]);
        let action = format!("{token}, lower {lower}: frozen on the unchanged project");
        assert_success(&output, &action);
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{action}");
    }
}

/// A listing may name a SNAPSHOT by its timestamped build, which the graph
/// holds as `1.1-SNAPSHOT`. A range over it, winning, losing to a nearer
/// `lib:1.0`, in two modules, or taking a higher version above such a
/// build, passes `--frozen` unchanged and after a newer build is listed,
/// holding the build the lock pins.
#[test]
fn frozen_keeps_a_range_over_a_listed_snapshot_build() {
    let first = "1.1-20240101.120000-1";
    let second = "1.1-20240202.120000-2";
    for shape in ["won", "both", "lost", "two", "below"] {
        let range = dependency("lib", "[1,2)");
        let (modules, mut files) = match shape {
            "lost" => {
                let body = dependencies(&[range]);
                let modules = vec![("a", dependency("lib", "1.0") + &dependency("w", "1"))];
                (modules, release("w", "1", &body))
            }
            "two" => (vec![("a", range.clone()), ("b", range)], Vec::new()),
            "below" => (
                vec![("a", dependency("lib", "[1,3)"))],
                release("lib", "2.0", ""),
            ),
            _ => (vec![("a", range)], Vec::new()),
        };
        files.extend(plain_reactor(&modules));
        files.extend(release("lib", "1.0", ""));
        files.extend(snapshot_build("lib", "1.1", "20240101.120000-1", ""));
        let listed = |builds: &[&'static str]| {
            let mut versions = vec!["1.0"];
            if shape == "both" {
                versions.push("1.1-SNAPSHOT");
            }
            versions.extend(builds);
            if shape == "below" {
                versions.push("2.0");
            }
            listing("lib", &versions)
        };
        files.push(listed(&[first]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let output = project.raeva(&["sync", "--frozen"]);
        assert_success(
            &output,
            &format!("{shape}: frozen on the unchanged project"),
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{shape}");

        let mut newer = snapshot_build("lib", "1.1", "20240202.120000-2", "");
        newer.push(listed(&[first, second]));
        for (path, text) in newer {
            let path = project.root().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let output = project.raeva(&["sync", "--frozen"]);
        assert_success(&output, &format!("{shape}: frozen after a newer build"));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{shape}");
    }
}

/// RELEASE takes a `<release>` that names a SNAPSHOT, as Maven does, and
/// after `<release>` moves `--frozen` caps it at that recorded marker.
#[test]
fn frozen_caps_a_moved_release_at_a_recorded_snapshot_marker() {
    let metadata = |release: &str, versions: &str| {
        (
            "repository/org/test/lib/maven-metadata.xml".to_string(),
            format!(
                "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId><versioning>\
                 <release>{release}</release><versions>{versions}</versions>\
                 <lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
            ),
        )
    };
    let mut files = plain_reactor(&[("a", dependency("lib", "RELEASE"))]);
    files.extend(release("lib", "1.0-SNAPSHOT", ""));
    files.push(metadata("1.0-SNAPSHOT", "<version>1.0-SNAPSHOT</version>"));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert!(
        written.contains("org.test:lib\\trelease\\t1.0-SNAPSHOT"),
        "{written}"
    );

    let mut newer = release("lib", "2.0", "");
    newer.push(metadata(
        "2.0",
        "<version>1.0-SNAPSHOT</version><version>2.0</version>",
    ));
    for (path, text) in newer {
        let path = project.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let output = project.raeva(&["sync", "--frozen"]);
    assert_success(&output, "frozen after the release moved");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

/// `a`'s LATEST finds no `<latest>` in its repository and takes its
/// `<release>` `1.0`; `b`'s finds `<latest>2.0</latest>` in another. Each is
/// recorded as the `<latest>` `mvn -o` reads for LATEST, so the two
/// conflict and export-m2 refuses, where writing `<release>1.0</release>`
/// beside `<latest>2.0</latest>` would give `a` `2.0` offline.
#[test]
fn export_refuses_a_latest_that_fell_back_to_release_beside_another_latest() {
    let mut files = plain_reactor(&[
        ("a", dependency("lib", "LATEST")),
        ("b", dependency("lib", "LATEST")),
    ]);
    for (path, text) in &mut files {
        if path == "b/pom.xml" {
            *text = text
                .replace("<id>project-local</id>", "<id>other</id>")
                .replace("../repository/", "../repository2/");
        }
    }
    let metadata = |markers: &str, version: &str| {
        format!(
            "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId><versioning>\
             {markers}<versions><version>{version}</version></versions>\
             <lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
        )
    };
    files.extend(release("lib", "1.0", ""));
    files.push((
        "repository/org/test/lib/maven-metadata.xml".to_string(),
        metadata("<release>1.0</release>", "1.0"),
    ));
    for (path, text) in release("lib", "2.0", "") {
        files.push((path.replacen("repository/", "repository2/", 1), text));
    }
    files.push((
        "repository2/org/test/lib/maven-metadata.xml".to_string(),
        metadata("<latest>2.0</latest><release>2.0</release>", "2.0"),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let read: Vec<String> = (lock.platforms[0].modules.iter())
        .flat_map(|module| {
            (module.metadata_versions.iter())
                .map(|read| format!("{} {} {}", module.path, read.kind.as_str(), read.version))
        })
        .collect();
    assert_eq!(read, ["a/pom.xml latest 1.0", "b/pom.xml latest 2.0"]);

    let m2 = project.m2();
    let output = project.raeva(&["--json", "export-m2", "--m2-path", m2.to_str().unwrap()]);
    assert_status(&output, 3, "export-m2 over two LATEST markers");
    let envelope = envelope(&output);
    assert_eq!(envelope["code"], "LOCKFILE_INVALID", "{envelope}");
}

/// `a`'s range takes one of `1.0` and `1.0-ga`, which compare equal, in the
/// order of every version the repository lists, and `b` and `c` lock the
/// two exactly. raeva.lock does not record the listing that put them in
/// order, so `mvn -o` could take the other one for `a` from a list naming
/// both; the export lists only the one `a` took.
#[test]
fn export_lists_the_one_of_equal_spellings_a_range_took() {
    let mut files = plain_reactor(&[
        ("a", dependency("lib", "[1,2)")),
        ("b", dependency("lib", "1.0-ga")),
        ("c", dependency("lib", "1.0")),
    ]);
    files.extend(release("lib", "1.0-ga", ""));
    files.push(listing("lib", &["1.0", "1.0-ga"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let a = &lock.platforms[0].modules[0];
    assert_eq!(a.path, "a/pom.xml");
    assert!(
        (a.metadata_versions.iter())
            .any(|read| read.kind == rv_lock::MetadataVersionKind::Range && read.artifact == "lib"),
        "{:?}",
        a.metadata_versions
    );

    let took = (a.metadata_versions.iter())
        .find(|read| read.kind == rv_lock::MetadataVersionKind::Range)
        .map(|read| read.version.clone())
        .unwrap();
    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "lib"),
        [("project-local".to_string(), vec![took])].into()
    );
}

/// A reactor of `a` and `b` in `order`, resolved as Maven `maven`. `a`
/// reads `repo-a` and asks `s:2` and `w:1`, whose `s:1` loses; `repo-a`
/// serves `s:1` with a POM whose body is `s_body`. `b` reads `repo-b` and
/// asks `s:1`, whose jar `repo-b` serves with the POM `b_pom`, or without
/// one.
fn losing_pom_reactor(order: [&str; 2], maven: &str, s_body: &str, b_pom: Option<&str>) -> Project {
    let module = |name: &str, repo: &str, dependencies: &[String]| {
        (
            format!("{name}/pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version></parent>\
                 <artifactId>{name}</artifactId><repositories><repository><id>{repo}</id>\
                 <url>file://${{project.basedir}}/../{repo}/</url></repository></repositories>\
                 <dependencies>{}</dependencies></project>",
                dependencies.concat()
            ),
        )
    };
    let [first, second] = order;
    let mut files = vec![
        (
            "pom.xml".to_string(),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>{first}</module><module>{second}</module></modules></project>"
            ),
        ),
        (
            "raeva.toml".to_string(),
            format!("[lock]\nmaven = \"{maven}\"\n"),
        ),
        module("a", "repo-a", &[dependency("s", "2"), dependency("w", "1")]),
        module("b", "repo-b", &[dependency("s", "1")]),
    ];
    let in_repo = |repo: &str, published: Vec<(String, String)>| -> Vec<(String, String)> {
        let prefix = format!("{repo}/");
        (published.into_iter())
            .map(|(path, text)| (path.replacen("repository/", &prefix, 1), text))
            .collect()
    };
    let w = format!("<dependencies>{}</dependencies>", dependency("s", "1"));
    files.extend(in_repo("repo-a", release("s", "2", "")));
    files.extend(in_repo("repo-a", release("s", "1", s_body)));
    files.extend(in_repo("repo-a", release("w", "1", &w)));
    files.extend(in_repo("repo-a", release("x", "1", "")));
    files.extend(
        in_repo("repo-b", release("s", "1", b_pom.unwrap_or_default()))
            .into_iter()
            .filter(|(path, _)| b_pom.is_some() || !path.contains(".pom")),
    );
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::with(&files)
}

/// `s:1` loses in `a`, which reads its POM from `repo-a`, and `b` resolves
/// it from `repo-b`, which serves no POM. Maven 3.9.12 and 3.10.0 build
/// `a = s:2, w:1` and `b = s:1` in either order and with `-T 2`. In either
/// mode, the lock pins the POM `a` read as a support POM beside `b`'s row,
/// which pins none, `--frozen` holds it, and the export labels the jar with
/// `repo-b` and the POM with `repo-a` alone, so `mvn -o` reads the POM only
/// for `a`, as Maven does online.
#[test]
fn a_losing_pom_beside_a_row_without_one_is_locked() {
    for maven in ["3.9", "3.10"] {
        for order in [["a", "b"], ["b", "a"]] {
            let project = losing_pom_reactor(order, maven, "", None);
            let case = format!("Maven {maven}, modules {order:?}");
            assert_success(&project.raeva(&["sync"]), &case);
            let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
            let platform = &lock.platforms[0];
            let row = (platform.artifacts.iter())
                .find(|row| row.coordinate.gav.to_string() == "org.test:s:1")
                .expect("s:1 row");
            assert_eq!(row.pom_sha256, None, "{case}");
            assert!(
                (platform.support_poms).contains_key("org.test:s:1"),
                "{case}: {:?}",
                platform.support_poms
            );
            assert_success(
                &project.raeva(&["sync", "--frozen"]),
                &format!("{case}: --frozen"),
            );
            let m2 = export_to_m2(&project);
            let mut labels: Vec<String> =
                (fs::read_to_string(m2.join("org/test/s/1/_remote.repositories")).unwrap())
                    .lines()
                    .filter(|line| !line.starts_with('#'))
                    .map(str::to_string)
                    .collect();
            labels.sort();
            assert_eq!(labels, ["s-1.jar>repo-b=", "s-1.pom>repo-a="], "{case}");
        }
    }
}

/// The losing `s:1`'s POM declares `x:1`. Maven 3.9 reuses one reading of
/// it for both modules, so the order of the build decides whether `b`
/// gets `x:1`, and the 3.9 mode refuses with exit 5, naming both modules.
/// Maven 3.10.0 reads each module's own and builds `b = s:1` in either
/// order and with `-T 2`, and the 3.10 mode locks that.
#[test]
fn a_losing_pom_with_dependencies_beside_a_row_without_one() {
    let body = format!("<dependencies>{}</dependencies>", dependency("x", "1"));
    for order in [["a", "b"], ["b", "a"]] {
        let project = losing_pom_reactor(order, "3.9", &body, None);
        let output = project.raeva(&["--json", "sync"]);
        assert_status(&output, 5, "Maven 3.9");
        let envelope = envelope(&output);
        assert_eq!(envelope["code"], "RESOLUTION", "{envelope}");
        let error = envelope["error"].as_str().unwrap();
        for module in ["module a/pom.xml", "module b/pom.xml"] {
            assert!(error.contains(module), "{error}");
        }

        let project = losing_pom_reactor(order, "3.10", &body, None);
        assert_success(&project.raeva(&["sync"]), "Maven 3.10");
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let b = (lock.platforms[0].modules.iter())
            .find(|module| module.path == "b/pom.xml")
            .unwrap();
        let held: Vec<String> = (b.packages.iter())
            .map(|package| package.coordinate.to_string())
            .collect();
        assert_eq!(held, ["org.test:s:1:jar"], "{order:?}");
        assert_success(&project.raeva(&["sync", "--frozen"]), "Maven 3.10 --frozen");

        // The support POM moved to `repo-b` would be labeled for `b`, which
        // would read `x:1` offline: --frozen refuses the edit.
        let path = project.root().join("raeva.lock");
        let text = fs::read_to_string(&path).unwrap();
        let block = text.find("[[platforms.support_poms]]").unwrap();
        let (head, tail) = text.split_at(block);
        let moved = tail.replacen("repo_url = \"./repo-a/\"", "repo_url = \"./repo-b/\"", 1);
        assert_ne!(moved, tail);
        fs::write(&path, format!("{head}{moved}")).unwrap();
        assert_status(
            &project.raeva(&["sync", "--frozen"]),
            7,
            "Maven 3.10 --frozen, support POM moved",
        );
    }
}

/// `repo-b` serves `s:1` with another POM than the one `a` read for the
/// losing `s:1` from `repo-a`. Both are POM files at one local-repository
/// path, so one lockfile cannot pin both: either mode refuses with exit 5,
/// naming both modules and no repository URL.
#[test]
fn a_losing_pom_beside_a_row_with_other_bytes_is_refused() {
    for maven in ["3.9", "3.10"] {
        for order in [["a", "b"], ["b", "a"]] {
            let project =
                losing_pom_reactor(order, maven, "", Some("<description>b</description>"));
            let output = project.raeva(&["--json", "sync"]);
            let case = format!("Maven {maven}, modules {order:?}");
            assert_status(&output, 5, &case);
            let envelope = envelope(&output);
            assert_eq!(envelope["code"], "RESOLUTION", "{case}: {envelope}");
            let error = envelope["error"].as_str().unwrap();
            for module in ["module a/pom.xml", "module b/pom.xml"] {
                assert!(error.contains(module), "{case}: {error}");
            }
            assert!(!error.contains("file:"), "{case}: {error}");
        }
    }
}

/// Where `b`'s repository URL has userinfo, or reads a `-D` named like a
/// secret and points at the POM that conflicts with `a`'s, the sync
/// refuses that repository before any conflict, and shows neither the
/// password nor the value.
#[test]
fn a_pom_conflict_shows_no_secret_of_a_repository_url() {
    for (case, url, refusal) in [
        (
            "userinfo",
            "https://ci:s3cretpass@repo.example/repo-b/",
            "has userinfo, which raeva.lock would record",
        ),
        (
            "secret-named",
            "file://${project.basedir}/../${cs.token}/",
            "takes -Dcs.token",
        ),
    ] {
        let project =
            losing_pom_reactor(["a", "b"], "3.9", "", Some("<description>b</description>"));
        let root = project.root();
        let b = fs::read_to_string(root.join("b/pom.xml")).unwrap();
        let b = b.replace("file://${project.basedir}/../repo-b/", url);
        fs::write(root.join("b/pom.xml"), b).unwrap();
        fs::rename(root.join("repo-b"), root.join("tok4567x")).unwrap();
        if case == "userinfo" {
            fs::rename(root.join("tok4567x"), root.join("repo-b")).unwrap();
        }
        let output = project.raeva(&["--json", "sync", "-Dcs.token=tok4567x"]);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_status(&output, 3, case);
        assert!(text.contains(refusal), "{case}: {text}");
        assert!(
            !text.contains("different bytes") && !text.contains("has one POM for"),
            "{case}: {text}"
        );
        assert!(
            !text.contains("s3cretpass") && !text.contains("tok4567x"),
            "{case}: {text}"
        );
    }
}

/// Beside `a`'s losing `s:1` and `b`'s row without a POM, `c` resolves
/// `s:1`'s jar from `repo-c`, which serves an empty POM with other bytes.
/// The refusal names `a` and `c`, which read the two POMs, not `b`.
#[test]
fn a_refused_pom_conflict_names_the_modules_that_read_each_pom() {
    for maven in ["3.9", "3.10"] {
        let project = losing_pom_reactor(["a", "b"], maven, "", None);
        let root = project.root();
        let pom = fs::read_to_string(root.join("pom.xml")).unwrap();
        let pom = pom.replace("<module>b</module>", "<module>b</module><module>c</module>");
        fs::write(root.join("pom.xml"), pom).unwrap();
        let b = fs::read_to_string(root.join("b/pom.xml")).unwrap();
        fs::create_dir_all(root.join("c")).unwrap();
        let c = (b.replace("<artifactId>b</artifactId>", "<artifactId>c</artifactId>"))
            .replace("repo-b", "repo-c");
        fs::write(root.join("c/pom.xml"), c).unwrap();
        for (path, text) in release("s", "1", "<description>c</description>") {
            let path = root.join(path.replacen("repository/", "repo-c/", 1));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let output = project.raeva(&["--json", "sync"]);
        assert_status(&output, 5, maven);
        let envelope = envelope(&output);
        let error = envelope["error"].as_str().unwrap();
        assert!(
            error.contains("module a/pom.xml") && error.contains("module c/pom.xml"),
            "{maven}: {error}"
        );
        assert!(!error.contains("module b/pom.xml"), "{maven}: {error}");
    }
}

/// `repo-a` and `repo-b` serve other bytes for `parent:1`, the parent of
/// `api:1`, which manages `lib` at 1.0 and 2.0. `lib:1.0`'s own parent,
/// `lp:1`, differs too. Maven 3.9.12 and 3.10.0 read a parent or an
/// imported BOM once for the whole build: the first module to read it, a
/// project build before any graph and graphs in the sorted order, decides
/// the bytes every module gets, though another module reads only the other
/// repository. raeva locks the same, and the lock stays as it is on a sync,
/// `--frozen` and `--offline`.
#[test]
fn a_parent_two_repositories_serve_differently_comes_from_the_first_reader() {
    let module = |name: &str, repo: &str, head: &str, dependencies: &str| {
        let head = match head {
            "" => "<parent><groupId>org.test</groupId><artifactId>root</artifactId>\
                   <version>1</version></parent>"
                .to_string(),
            head => head.to_string(),
        };
        (
            format!("{name}/pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion>{head}<artifactId>{name}</artifactId>\
                 <repositories><repository><id>{repo}</id>\
                 <url>file://${{project.basedir}}/../{repo}/</url></repository></repositories>\
                 <dependencies>{dependencies}</dependencies></project>"
            ),
        )
    };
    let in_repo = |repo: &str, published: Vec<(String, String)>| -> Vec<(String, String)> {
        (published.into_iter())
            .map(|(path, text)| (path.replacen("repository/", &format!("{repo}/"), 1), text))
            .collect()
    };
    let parent = |repo: &str| {
        let version = if repo == "repo-a" { "1.0" } else { "2.0" };
        format!(
            "<packaging>pom</packaging><dependencyManagement><dependencies>{}\
             </dependencies></dependencyManagement>",
            dependency("lib", version)
        )
    };
    let reactor = |maven: &str, order: [&str; 2], a: (&str, &str), b: (&str, &str)| {
        let [first, second] = order;
        let mut files = vec![
            (
                "pom.xml".to_string(),
                format!(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                     <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                     <modules><module>{first}</module><module>{second}</module></modules></project>"
                ),
            ),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{maven}\"\n"),
            ),
            module("a", "repo-a", a.0, a.1),
            module("b", "repo-b", b.0, b.1),
        ];
        let api = "<parent><groupId>org.test</groupId><artifactId>parent</artifactId>\
                   <version>1</version></parent><dependencies><dependency>\
                   <groupId>org.test</groupId><artifactId>lib</artifactId></dependency>\
                   </dependencies>";
        let lp = "<parent><groupId>org.test</groupId><artifactId>lp</artifactId>\
                  <version>1</version></parent>";
        for repo in ["repo-a", "repo-b"] {
            let described = format!("<packaging>pom</packaging><description>{repo}</description>");
            files.extend(in_repo(repo, release("parent", "1", &parent(repo))));
            files.extend(in_repo(repo, release("lp", "1", &described)));
            files.extend(in_repo(repo, release("api", "1", api)));
            files.extend(in_repo(repo, release("lib", "1.0", lp)));
            files.extend(in_repo(repo, release("lib", "2.0", "")));
        }
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        Project::with(&files)
    };
    let api = dependency("api", "1");
    let on_a = format!(
        "{api}<dependency><groupId>org.test</groupId><artifactId>a</artifactId>\
         <version>1</version><type>pom</type></dependency>"
    );
    let own_parent = "<parent><groupId>org.test</groupId><artifactId>parent</artifactId>\
                      <version>1</version><relativePath/></parent><groupId>org.test</groupId>\
                      <version>1</version>";
    let a_pom = "<packaging>pom</packaging>";
    let import = "<parent><groupId>org.test</groupId><artifactId>root</artifactId>\
                  <version>1</version></parent><dependencyManagement><dependencies>\
                  <dependency><groupId>org.test</groupId><artifactId>parent</artifactId>\
                  <version>1</version><type>pom</type><scope>import</scope></dependency>\
                  </dependencies></dependencyManagement>";
    let lib = "<dependency><groupId>org.test</groupId><artifactId>lib</artifactId></dependency>";
    for maven in ["3.9", "3.10"] {
        for (case, order, a, b, winner) in [
            (
                "a first",
                ["a", "b"],
                ("", api.as_str()),
                ("", api.as_str()),
                "repo-a",
            ),
            (
                "b first",
                ["b", "a"],
                ("", api.as_str()),
                ("", api.as_str()),
                "repo-b",
            ),
            (
                "b on a",
                ["b", "a"],
                ("", api.as_str()),
                ("", on_a.as_str()),
                "repo-a",
            ),
            (
                "b's parent",
                ["a", "b"],
                ("", api.as_str()),
                (own_parent, api.as_str()),
                "repo-b",
            ),
            (
                "imports",
                ["a", "b"],
                (import, lib),
                (import, lib),
                "repo-a",
            ),
        ] {
            let case = format!("Maven {maven}, {case}");
            let project = reactor(maven, order, a, b);
            let edit = |module: &str, from: &str, to: &str| {
                let path = project.root().join(module).join("pom.xml");
                let pom = fs::read_to_string(&path).unwrap();
                fs::write(&path, pom.replace(from, to)).unwrap();
            };
            if case.ends_with("b on a") {
                let packaged = format!("<artifactId>a</artifactId>{a_pom}");
                edit("a", "<artifactId>a</artifactId>", &packaged);
            }
            // Maven looks a project's parent up in its repositories as
            // written, before `${project.basedir}` is set.
            if case.ends_with("b's parent") {
                let url = format!("file://{}/repo-b/", project.root().display());
                edit("b", "file://${project.basedir}/../repo-b/", &url);
            }
            assert_success(&project.raeva(&["sync"]), &case);
            let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
            let platform = &lock.platforms[0];
            let lib = if winner == "repo-a" { "1.0" } else { "2.0" };
            for module in &platform.modules {
                if module.path == "pom.xml" {
                    continue;
                }
                let held: Vec<String> = (module.packages.iter())
                    .map(|package| package.coordinate.gav.to_string())
                    .filter(|gav| gav.starts_with("org.test:lib:"))
                    .collect();
                assert_eq!(
                    held,
                    [format!("org.test:lib:{lib}")],
                    "{case}: {}",
                    module.path
                );
            }
            let read = |artifact: &str| {
                let path = project
                    .root()
                    .join(format!("{winner}/org/test/{artifact}/1/{artifact}-1.pom"));
                crate::common::sha256_hex(&fs::read(path).unwrap())
            };
            let pinned = |coordinate: &str| {
                (platform.support_poms.get(coordinate)).map(|pom| pom.sha256.to_string())
            };
            assert_eq!(pinned("org.test:parent:1"), Some(read("parent")), "{case}");
            if winner == "repo-a" {
                assert_eq!(pinned("org.test:lp:1"), Some(read("lp")), "{case}");
            }
            let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
            for args in [&["sync"][..], &["sync", "--frozen"], &["sync", "--offline"]] {
                assert_success(&project.raeva(args), &format!("{case}: {args:?}"));
                let again = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
                assert_eq!(again, written, "{case}: {args:?}");
            }
            let m2 = export_to_m2(&project);
            let labels =
                fs::read_to_string(m2.join("org/test/parent/1/_remote.repositories")).unwrap();
            assert!(
                labels.contains(&format!("parent-1.pom>{winner}=")),
                "{case}: {labels}"
            );
        }
    }
}

/// Maven can use a losing POM to mediate another dependency even when
/// no package in this module survives the range.
#[test]
fn export_keeps_the_poms_below_a_range_with_no_winner() {
    let files = nearer_loser_files("3.9", "[1.0,3.0)");
    let project = Project::synced_with(
        &files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect::<Vec<_>>(),
    );
    let m2 = export_to_m2(&project);
    assert_eq!(export_listings(&m2, "z")["project-local"], ["1.0", "2.0"]);
    for v in ["1.0", "2.0"] {
        let base = m2.join(format!("org/test/z/{v}"));
        assert!(base.join(format!("z-{v}.pom")).exists());
        assert!(!base.join(format!("z-{v}.jar")).exists());
    }
}

/// The breadth-first collector can mediate dependencies from the middle
/// descriptor even when both it and the top version lose to a constraint.
#[test]
fn export_keeps_intermediate_poms_of_a_losing_range() {
    let mut files = plain_reactor(&[(
        "app",
        [dependency("x", "[1,3]"), dependency("a", "[1,3]")].concat(),
    )]);
    files.push(("raeva.toml".into(), "[lock]\nmaven = \"3.10\"\n".into()));
    for (artifact, dependencies) in [("a", dependency("x", "[1]")), ("x", dependency("a", "1"))] {
        files.extend(release(artifact, "1", ""));
        files.extend(release(
            artifact,
            "2",
            &format!("<dependencies>{dependencies}</dependencies>"),
        ));
        files.extend(release(artifact, "3", ""));
        files.push(listing(artifact, &["1", "2", "3"]));
    }
    let project = Project::synced_with(
        &files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect::<Vec<_>>(),
    );
    let m2 = export_to_m2(&project);
    assert!(m2.join("org/test/x/1/x-1.jar").exists());
    assert!(m2.join("org/test/x/2/x-2.pom").exists());
    assert!(!m2.join("org/test/x/2/x-2.jar").exists());
    assert_eq!(export_listings(&m2, "x")["project-local"], ["1", "2", "3"]);
    let xml = fs::read_to_string(m2.join("org/test/x/maven-metadata-project-local.xml")).unwrap();
    assert!(xml.contains("<latest>1</latest>") && xml.contains("<release>1</release>"));
}

/// Maven 3.10 caches both versions of x before a:3 loses. When d asks
/// for x:2 it inherits [2,4), which rules out x:1. With only x:2 in the
/// exported listing Maven skips the cache and asks for the missing x:1 jar.
#[test]
fn export_keeps_a_losing_range_that_constrains_a_later_exact_version() {
    let mut files = plain_reactor(&[(
        "app",
        [
            dependency("a", "3"),
            dependency("b", "1"),
            dependency("x", "1"),
        ]
        .concat(),
    )]);
    files.push(("raeva.toml".into(), "[lock]\nmaven = \"3.10\"\n".into()));
    files.extend(release(
        "a",
        "3",
        &dependencies(&[dependency("x", "[2,4)")]),
    ));
    files.extend(release("b", "1", &dependencies(&[dependency("c", "1")])));
    files.extend(release(
        "c",
        "1",
        &dependencies(&[dependency("a", "[1,2]"), dependency("d", "1")]),
    ));
    files.extend(release("d", "1", &dependencies(&[dependency("x", "2")])));
    for (artifact, versions) in [("a", &["1", "2"][..]), ("x", &["1", "2", "3"][..])] {
        for version in versions {
            files.extend(release(artifact, version, ""));
        }
        files.push(listing(artifact, versions));
    }
    let mut files: Vec<_> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let check = |project: &Project| {
        let m2 = export_to_m2(project);
        assert!(m2.join("org/test/x/2/x-2.jar").exists());
        assert!(!m2.join("org/test/x/1/x-1.jar").exists());
        assert!(!m2.join("org/test/x/3/x-3.jar").exists());
        assert_eq!(export_listings(&m2, "x")["project-local"], ["2", "3"]);
        let xml =
            fs::read_to_string(m2.join("org/test/x/maven-metadata-project-local.xml")).unwrap();
        assert!(!xml.contains("<latest>3</latest>") && !xml.contains("<release>3</release>"));
    };
    check(&Project::synced_with(&files));

    // In 3.9 the collector can be selected explicitly. Even with no
    // POM for x:3 its listing is enough for Maven to cache the range.
    files.retain(|(path, _)| !path.contains("x-3.pom"));
    files.push((
        ".mvn/maven.config",
        "-Daether.dependencyCollector.impl=bf\n",
    ));
    let project = synced_with_an_empty_central(&files);
    check(&project);
    assert!(!project.m2().join("org/test/x/3/x-3.pom").exists());
}

/// `a` asks `pick` `[1.0-alpha-1,3.0)`, and `other:1.0` pins
/// `[1.0-alpha-1]`. The repository lists `1.0-alpha-1`, `1.0-a1` and `2.0`,
/// and the first two compare equal. Maven 3.9.12 takes `1.0-a1` for `a`'s
/// range, which loses its highest version, and reads the POMs of
/// `1.0-alpha-1` and `2.0` on the way, so the lock pins all three POMs. The
/// export lists the held spelling alongside `2.0`. Maven offline takes
/// `1.0-a1` from it, and fails on the missing jar of `1.0-alpha-1` from a
/// list that names only that.
#[test]
fn export_lists_the_locked_spelling_for_a_losing_range() {
    let mut files = plain_reactor(&[(
        "a",
        [
            dependency("pick", "[1.0-alpha-1,3.0)"),
            dependency("other", "1.0"),
        ]
        .concat(),
    )]);
    let pin = format!(
        "<dependencies>{}</dependencies>",
        dependency("pick", "[1.0-alpha-1]")
    );
    files.extend(release("other", "1.0", &pin));
    for version in ["1.0-alpha-1", "1.0-a1", "2.0"] {
        files.extend(release("pick", version, ""));
    }
    files.push(listing("pick", &["1.0-alpha-1", "1.0-a1", "2.0"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let a = &lock.platforms[0].modules[0];
    assert_eq!(a.path, "a/pom.xml");
    let held: Vec<&str> = (a.packages.iter())
        .filter(|package| package.coordinate.artifact_id() == "pick")
        .map(|package| package.coordinate.version())
        .collect();
    assert_eq!(held, ["1.0-a1"]);
    assert_eq!(
        a.support_poms,
        ["org.test:pick:1.0-alpha-1", "org.test:pick:2.0"]
    );

    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "pick"),
        [(
            "project-local".to_string(),
            vec!["1.0-a1".to_string(), "2.0".to_string()]
        )]
        .into()
    );
}

/// The losing range of [`export_lists_the_locked_spelling_for_a_losing_range`]
/// beside a module `b` that pins `pick:1.0-alpha-1` exactly, and with
/// `1.0-a1` published without a POM. In both, Maven 3.9.12 gives `a`
/// `1.0-a1` online, and `b` `1.0-alpha-1`. The export lists the spelling
/// `a`, which recorded the range, holds, whether or not it has a POM.
#[test]
fn export_lists_the_spelling_the_range_module_holds() {
    for (two, pom) in [(true, true), (false, false)] {
        let mut modules = vec![(
            "a",
            [
                dependency("pick", "[1.0-alpha-1,3.0)"),
                dependency("other", "1.0"),
            ]
            .concat(),
        )];
        if two {
            modules.push(("b", dependency("pick", "1.0-alpha-1")));
        }
        let mut files = plain_reactor(&modules);
        let pin = format!(
            "<dependencies>{}</dependencies>",
            dependency("pick", "[1.0-alpha-1]")
        );
        files.extend(release("other", "1.0", &pin));
        for version in ["1.0-alpha-1", "1.0-a1", "2.0"] {
            files.extend(
                (release("pick", version, "").into_iter())
                    .filter(|(path, _)| pom || !path.contains("pick-1.0-a1.pom")),
            );
        }
        files.push(listing("pick", &["1.0-alpha-1", "1.0-a1", "2.0"]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::with(&files);
        assert_success(&project.raeva(&["sync"]), "sync");
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let held = |path: &str| -> Vec<String> {
            let module = (lock.platforms[0].modules.iter())
                .find(|module| module.path == path)
                .unwrap();
            (module.packages.iter())
                .filter(|package| package.coordinate.artifact_id() == "pick")
                .map(|package| package.coordinate.version().to_string())
                .collect()
        };
        assert_eq!(held("a/pom.xml"), ["1.0-a1"], "two={two} pom={pom}");
        if two {
            assert_eq!(held("b/pom.xml"), ["1.0-alpha-1"]);
        }
        let m2 = export_to_m2(&project);
        assert_eq!(
            export_listings(&m2, "pick"),
            [(
                "project-local".to_string(),
                vec!["1.0-a1".to_string(), "2.0".to_string()]
            )]
            .into(),
            "two={two} pom={pom}"
        );
    }
}

/// On linux a profile adds `repo-a`, which serves
/// `s:1`'s jar and no POM; on windows `repo-b` serves the same jar and a
/// POM, whose `<project>` holds `s_body`. Both serve `extra:1`.
fn split_pom_project_with(s_body: &str) -> Project {
    let profile = |id: &str, family: &str, repo: &str| {
        format!(
            "<profile><id>{id}</id><activation><os><family>{family}</family></os></activation>\
             <repositories><repository><id>{repo}</id>\
             <url>file://${{project.basedir}}/{repo}/</url></repository></repositories></profile>"
        )
    };
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><dependencies>{}</dependencies>\
         <profiles>{}{}</profiles></project>",
        dependency("s", "1"),
        profile("unix", "unix", "repo-a"),
        profile("win", "windows", "repo-b"),
    );
    let in_repo = |repo: &str, published: Vec<(String, String)>| -> Vec<(String, String)> {
        let prefix = format!("{repo}/");
        (published.into_iter())
            .map(|(path, text)| (path.replacen("repository/", &prefix, 1), text))
            .collect()
    };
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(in_repo("repo-b", release("s", "1", s_body)));
    files.extend(
        (in_repo("repo-a", release("s", "1", s_body)).into_iter())
            .filter(|(path, _)| !path.contains(".pom")),
    );
    for repo in ["repo-a", "repo-b"] {
        files.extend(in_repo(repo, release("extra", "1", "")));
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    Project::with(&files)
}

/// A CI job that checks linux alone on a clean runner: `--frozen
/// --platforms linux-x86_64` on a fresh home fetches the POM the linux row
/// took from windows' read through `repo-b`, which only windows declares,
/// as a check of both platforms does. The files it stores save to a seed,
/// which restores into another fresh home for an offline check. A plain
/// sync of linux alone on a fresh home stores that POM too.
#[test]
fn a_platform_subset_check_on_a_fresh_home_fetches_the_pom_another_platform_read() {
    let project = split_pom_project_with("");
    // A seed key names the host's platform, so the lock records it too.
    let host = rv_lock::Platform::current().unwrap().to_string();
    let mut platforms = vec!["linux-x86_64", "windows-x86_64"];
    if !platforms.contains(&host.as_str()) {
        platforms.push(&host);
    }
    let platforms = platforms.join(",");
    let both = ["sync", "--platforms", &platforms];
    assert_success(&project.raeva(&both), "sync the platforms");
    let lock_path = project.root().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).unwrap();
    let plain = tempfile::TempDir::new().unwrap();
    assert_success(
        &run_raeva(
            &project.root(),
            plain.path(),
            &["sync", "--platforms", "linux-x86_64"],
        ),
        "plain sync of linux on a fresh home",
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked);
    let offline = [
        "--offline",
        "sync",
        "--frozen",
        "--platforms",
        "linux-x86_64",
    ];
    assert_success(
        &run_raeva(&project.root(), plain.path(), &offline),
        "offline frozen linux after the plain sync",
    );
    let linux = ["sync", "--frozen", "--platforms", "linux-x86_64"];
    let clean = tempfile::TempDir::new().unwrap();
    assert_success(
        &run_raeva(&project.root(), clean.path(), &linux),
        "frozen linux on a fresh home",
    );
    let seed = tempfile::TempDir::new().unwrap();
    let seed_dir = seed.path().join("seed");
    let seed_arg = seed_dir.to_str().unwrap();
    assert_success(
        &run_raeva(&project.root(), clean.path(), &["seed", "save", seed_arg]),
        "seed save",
    );
    let restored = tempfile::TempDir::new().unwrap();
    assert_success(
        &run_raeva(
            &project.root(),
            restored.path(),
            &["seed", "restore", seed_arg],
        ),
        "seed restore",
    );
    assert_success(
        &run_raeva(&project.root(), restored.path(), &offline),
        "offline frozen linux on the restored home",
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked);
}

/// The same when only a remote parent's windows profile declares `repo-b`:
/// a check of both platforms learns it from windows' resolution, which a
/// check of linux alone does not run, so on a fresh home it stops (exit 3)
/// and names the full check, as a plain sync of linux alone does.
#[test]
fn a_platform_subset_check_stops_at_a_repository_only_a_remote_parent_declares() {
    let files = tempfile::TempDir::new().unwrap();
    let root = files.path().to_path_buf();
    let server = rv_test_support::http::StubServer::start(move |request| {
        crate::common::serve_sha256(&request.path, |path| {
            fs::read(root.join(path.trim_start_matches('/'))).ok()
        })
    });
    let url = |repo: &str| format!("http://{}/{repo}/", server.addr());
    let parent = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>\
         <profiles><profile><id>win</id><activation><os><family>windows</family></os>\
         </activation><repositories><repository><id>repo-b</id><url>{}</url>\
         </repository></repositories></profile></profiles></project>",
        url("repo-b")
    );
    let write = |path: String, text: &str| {
        let path = files.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    write("parents/org/test/parent/1/parent-1.pom".into(), &parent);
    for (path, text) in release("s", "1", "") {
        if path.ends_with(".sha256") {
            continue;
        }
        write(path.replacen("repository/", "repo-b/", 1), &text);
        if !path.contains(".pom") {
            write(path.replacen("repository/", "repo-a/", 1), &text);
        }
    }
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
         <artifactId>parent</artifactId><version>1</version><relativePath/></parent>\
         <artifactId>root</artifactId><dependencies>{}</dependencies><profiles><profile>\
         <id>unix</id><activation><os><family>unix</family></os></activation>\
         <repositories><repository><id>repo-a</id><url>{}</url></repository>\
         </repositories></profile></profiles></project>",
        dependency("s", "1"),
        url("repo-a"),
    );
    let project = Project::with(&[("pom.xml", &pom)]);
    crate::common::write_repo_toml(&project.root(), "parents", &url("parents"));
    let both = ["sync", "--platforms", "linux-x86_64,windows-x86_64"];
    assert_success(&project.raeva(&both), "sync both platforms");
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    for platform in &lock.platforms {
        let row = (platform.artifacts.iter())
            .find(|row| row.coordinate.gav.to_string() == "org.test:s:1")
            .unwrap();
        assert!(row.pom_sha256.is_some(), "{}", platform.platform);
    }
    let all = tempfile::TempDir::new().unwrap();
    assert_success(
        &run_raeva(
            &project.root(),
            all.path(),
            &[
                "sync",
                "--frozen",
                "--platforms",
                "linux-x86_64,windows-x86_64",
            ],
        ),
        "frozen check of both platforms on a fresh home",
    );
    let linux = ["sync", "--frozen", "--platforms", "linux-x86_64"];
    let clean = tempfile::TempDir::new().unwrap();
    let output = run_raeva(&project.root(), clean.path(), &linux);
    assert_status(&output, 3, "frozen linux on a fresh home");
    let stderr = crate::common::stderr(&output);
    assert!(
        stderr.contains("pins a file of org.test:s:1")
            && stderr.contains("only the build of windows-x86_64 declares")
            && stderr.contains("without --platforms")
            && !stderr.contains("not in the current raeva.toml"),
        "{stderr}"
    );
    let lock_path = project.root().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).unwrap();
    for args in [
        &["--json", "sync", "--frozen", "--platforms", "linux-x86_64"][..],
        &["--json", "sync", "--platforms", "linux-x86_64"],
    ] {
        let fresh = tempfile::TempDir::new().unwrap();
        let output = run_raeva(&project.root(), fresh.path(), args);
        assert_status(&output, 3, &format!("{args:?} on a fresh home"));
        let failed = envelope(&output);
        assert_eq!(failed["code"], "OTHER_PLATFORM_ORIGIN", "{failed}");
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked, "{args:?}");
    }
}

/// After a check of linux alone, a seed, which holds every platform's
/// files, lacks `extra:1`, which only windows' graph takes, through the POM
/// of `s:1` from `repo-b`. Its hint names the check without `--platforms`
/// and the platform it restores.
#[test]
fn a_seed_after_a_platform_subset_check_names_the_platforms_it_lacks() {
    let project = split_pom_project_with(&format!(
        "<dependencies>{}</dependencies>",
        dependency("extra", "1")
    ));
    // A seed key names the host's platform, so the lock records it too.
    let host = rv_lock::Platform::current().unwrap().to_string();
    let mut platforms = vec!["linux-x86_64", "windows-x86_64"];
    if !platforms.contains(&host.as_str()) {
        platforms.push(&host);
    }
    let platforms = platforms.join(",");
    assert_success(
        &project.raeva(&["sync", "--platforms", &platforms]),
        "sync the platforms",
    );
    let clean = tempfile::TempDir::new().unwrap();
    let linux = ["sync", "--frozen", "--platforms", "linux-x86_64"];
    assert_success(
        &run_raeva(&project.root(), clean.path(), &linux),
        "frozen linux on a fresh home",
    );
    let seed = tempfile::TempDir::new().unwrap();
    let seed_dir = seed.path().join("seed");
    let save = ["--json", "seed", "save", seed_dir.to_str().unwrap()];
    let output = run_raeva(&project.root(), clean.path(), &save);
    assert_status(&output, 7, "seed save after the linux check");
    let failed = envelope(&output);
    let (message, hints) = (failed["error"].to_string(), failed["hints"].to_string());
    assert!(message.contains("org.test:extra:1:jar"), "{failed}");
    assert!(
        hints.contains("without --platforms")
            && hints.contains("windows-x86_64")
            && !hints.contains("linux-x86_64"),
        "{failed}"
    );
    assert_success(
        &run_raeva(
            &project.root(),
            clean.path(),
            &["sync", "--frozen", "--platforms", &platforms],
        ),
        "frozen check of every platform",
    );
    assert_success(
        &run_raeva(&project.root(), clean.path(), &save[1..]),
        "seed save after it",
    );
}

/// The fetch through the other platform's repository is held to the pin:
/// once `repo-b` serves other bytes for the POM, the linux check and the
/// plain sync of linux on a fresh home refuse it (exit 7).
#[test]
fn a_platform_subset_check_refuses_other_bytes_from_another_platforms_repository() {
    let project = split_pom_project_with("");
    let both = ["sync", "--platforms", "linux-x86_64,windows-x86_64"];
    assert_success(&project.raeva(&both), "sync both platforms");
    let pom = project.root().join("repo-b/org/test/s/1/s-1.pom");
    let other = "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>s</artifactId><version>1</version><name>other</name></project>";
    fs::write(&pom, other).unwrap();
    fs::write(
        pom.with_extension("pom.sha256"),
        crate::common::sha256_hex(other.as_bytes()),
    )
    .unwrap();
    let lock_path = project.root().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).unwrap();
    for args in [
        &["sync", "--frozen", "--platforms", "linux-x86_64"][..],
        &["sync", "--platforms", "linux-x86_64"],
    ] {
        let clean = tempfile::TempDir::new().unwrap();
        let output = run_raeva(&project.root(), clean.path(), args);
        assert_status(&output, 7, &format!("{args:?} on a fresh home"));
        let stderr = crate::common::stderr(&output);
        assert!(
            stderr.contains("org.test:s:1:pom: expected sha256")
                && stderr.contains("from the repository 'repo-b' (file://"),
            "{stderr}"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked, "{args:?}");
    }
}

/// The other platform's repositories serve a linux check only the files
/// raeva.lock pins: a plain sync of linux alone that must resolve a new
/// dependency, which only `repo-b` serves, does not find it there, also in
/// a home whose linux check fetched the pinned POM from `repo-b`.
#[test]
fn a_platform_subset_sync_resolves_nothing_through_another_platforms_repository() {
    let project = split_pom_project_with("");
    let both = ["sync", "--platforms", "linux-x86_64,windows-x86_64"];
    assert_success(&project.raeva(&both), "sync both platforms");
    let fresh = tempfile::TempDir::new().unwrap();
    let frozen = ["sync", "--frozen", "--platforms", "linux-x86_64"];
    assert_success(
        &run_raeva(&project.root(), fresh.path(), &frozen),
        "frozen linux on a fresh home",
    );
    // A resolution after it reads s:1 from repo-a as before, not the POM
    // that check stored from repo-b.
    let lock_path = project.root().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).unwrap();
    let update = ["sync", "--update", "--platforms", "linux-x86_64"];
    assert_success(
        &run_raeva(&project.root(), fresh.path(), &update),
        "update of linux after it",
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked);
    for (path, text) in release("only", "1", "") {
        let path = project
            .root()
            .join(path.replacen("repository/", "repo-b/", 1));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let pom = project.root().join("pom.xml");
    let text = fs::read_to_string(&pom).unwrap();
    let dependencies = dependency("only", "1") + "</dependencies>";
    fs::write(&pom, text.replacen("</dependencies>", &dependencies, 1)).unwrap();
    let linux = ["sync", "--platforms", "linux-x86_64"];
    for home in [project.home().to_path_buf(), fresh.path().to_path_buf()] {
        let output = run_raeva(&project.root(), &home, &linux);
        assert_status(&output, 5, "plain sync of linux");
        assert!(
            crate::common::stderr(&output).contains("org.test:only"),
            "{}",
            crate::common::stderr(&output)
        );
    }
}

/// On linux a profile adds `repo-a`, which serves `s:1`'s jar
/// and no POM; on windows `repo-b` serves the same jar and a POM. One sync
/// of both pins the POM windows read on the linux row too, labelled with
/// `repo-b`. A sync or `--frozen` check of linux alone resolves linux
/// without the POM and must agree with that: the lock stays unchanged and
/// keeps windows.
#[test]
fn a_platform_subset_agrees_with_a_pom_another_platform_read() {
    let project = split_pom_project_with("");
    let both = ["sync", "--platforms", "linux-x86_64,windows-x86_64"];
    assert_success(&project.raeva(&both), "sync both platforms");
    let lock_path = project.root().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    assert_eq!(lock.platforms.len(), 2);
    for platform in &lock.platforms {
        let row = (platform.artifacts.iter())
            .find(|row| row.coordinate.gav.to_string() == "org.test:s:1")
            .unwrap();
        assert!(row.pom_sha256.is_some(), "{}", platform.platform);
    }
    for args in [
        &[
            "sync",
            "--frozen",
            "--platforms",
            "linux-x86_64,windows-x86_64",
        ][..],
        &["sync", "--frozen", "--platforms", "linux-x86_64"],
        &["sync", "--frozen", "--platforms", "windows-x86_64"],
        &["sync", "--platforms", "linux-x86_64"],
        &["sync", "--platforms", "windows-x86_64"],
    ] {
        assert_success(&project.raeva(args), &format!("{args:?}"));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked, "{args:?}");
    }
}

/// The support-POM form of [`a_platform_subset_agrees_with_a_pom_another_platform_read`]:
/// on windows `s:1` loses to `s:2`, and its POM, from `repo-b`, is a support
/// POM; on linux the row `s:1` comes from `repo-a`, which serves no POM.
#[test]
fn a_platform_subset_agrees_with_a_losing_pom_another_platform_read() {
    let profile = |id: &str, family: &str, repos: &[&str], dependencies: &str| {
        let repos: String = (repos.iter())
            .map(|repo| {
                format!(
                    "<repository><id>{repo}</id>\
                     <url>file://${{project.basedir}}/{repo}/</url></repository>"
                )
            })
            .collect();
        format!(
            "<profile><id>{id}</id><activation><os><family>{family}</family></os></activation>\
             <repositories>{repos}</repositories>\
             <dependencies>{dependencies}</dependencies></profile>"
        )
    };
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><profiles>{}{}</profiles></project>",
        profile("unix", "unix", &["repo-a"], &dependency("s", "1")),
        profile(
            "win",
            "windows",
            &["repo-b", "repo-a"],
            &[dependency("s", "2"), dependency("w", "1")].concat()
        ),
    );
    let in_repo = |repo: &str, published: Vec<(String, String)>| -> Vec<(String, String)> {
        let prefix = format!("{repo}/");
        (published.into_iter())
            .map(|(path, text)| (path.replacen("repository/", &prefix, 1), text))
            .collect()
    };
    let w = format!("<dependencies>{}</dependencies>", dependency("s", "1"));
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(in_repo("repo-b", release("s", "1", "")));
    files.extend(in_repo("repo-b", release("s", "2", "")));
    files.extend(in_repo("repo-b", release("w", "1", &w)));
    files.extend(
        (in_repo("repo-a", release("s", "1", "")).into_iter())
            .filter(|(path, _)| !path.contains(".pom")),
    );
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let both = ["sync", "--platforms", "linux-x86_64,windows-x86_64"];
    assert_success(&project.raeva(&both), "sync both platforms");
    let lock_path = project.root().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    assert_eq!(lock.platforms.len(), 2);
    assert!(lock.support_poms().contains_key("org.test:s:1"), "{locked}");
    for args in [
        &[
            "sync",
            "--frozen",
            "--platforms",
            "linux-x86_64,windows-x86_64",
        ][..],
        &["sync", "--frozen", "--platforms", "linux-x86_64"],
        &["sync", "--frozen", "--platforms", "windows-x86_64"],
        &["sync", "--platforms", "linux-x86_64"],
        &["sync", "--platforms", "windows-x86_64"],
    ] {
        assert_success(&project.raeva(args), &format!("{args:?}"));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked, "{args:?}");
    }
    // Moving windows' support POM to `repo-a`, which windows also declares,
    // would give linux's module the POM offline: drift.
    let moved = locked.replacen(
        "coordinate = \"org.test:s:1\"\nrepo_url = \"./repo-b/\"",
        "coordinate = \"org.test:s:1\"\nrepo_url = \"./repo-a/\"",
        1,
    );
    assert_ne!(moved, locked, "{locked}");
    fs::write(&lock_path, moved).unwrap();
    assert_status(
        &project.raeva(&[
            "sync",
            "--frozen",
            "--platforms",
            "linux-x86_64,windows-x86_64",
        ]),
        7,
        "moved support POM",
    );
}

/// `r` lists `pick` `1.0-alpha-1` and `2.0`, `r2` lists
/// `1.0-a1`. `a` reads both and takes `[1.0-alpha-1,3.0)` beside `other:1.0`,
/// which pins `[1.0-alpha-1]`; `b` reads `r2` alone and takes
/// `[1.0-a1,2.0)`. Maven 3.9.12 and 3.10.0 online give `a` `1.0-alpha-1`
/// in its graph but look for that jar in `r2` alone, and `mvn -o` on an
/// export that lists both spellings gives `a` `1.0-a1`. The export refuses
/// it (exit 3) in either mode.
#[test]
fn export_refuses_equal_spellings_a_module_reads_from_two_repositories() {
    for maven in ["3.9", "3.10"] {
        let module = |name: &str, repos: &[&str], dependencies: &[String]| {
            let repos: String = (repos.iter())
                .map(|repo| {
                    format!(
                        "<repository><id>{repo}</id>\
                         <url>file://${{project.basedir}}/../{repo}/</url></repository>"
                    )
                })
                .collect();
            (
                format!("{name}/pom.xml"),
                format!(
                    "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test\
                     </groupId><artifactId>root</artifactId><version>1</version></parent>\
                     <artifactId>{name}</artifactId><repositories>{repos}</repositories>\
                     <dependencies>{}</dependencies></project>",
                    dependencies.concat()
                ),
            )
        };
        let in_repo = |repo: &str, published: Vec<(String, String)>| -> Vec<(String, String)> {
            let prefix = format!("{repo}/");
            (published.into_iter())
                .map(|(path, text)| (path.replacen("repository/", &prefix, 1), text))
                .collect()
        };
        let mut files = vec![
            (
                "pom.xml".to_string(),
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>a</module><module>b</module></modules></project>"
                    .to_string(),
            ),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{maven}\"\n"),
            ),
            module(
                "a",
                &["r", "r2"],
                &[
                    dependency("pick", "[1.0-alpha-1,3.0)"),
                    dependency("other", "1.0"),
                ],
            ),
            module("b", &["r2"], &[dependency("pick", "[1.0-a1,2.0)")]),
        ];
        let pin = format!(
            "<dependencies>{}</dependencies>",
            dependency("pick", "[1.0-alpha-1]")
        );
        files.extend(in_repo("r", release("other", "1.0", &pin)));
        files.extend(in_repo("r", release("pick", "1.0-alpha-1", "")));
        files.extend(in_repo("r", release("pick", "2.0", "")));
        files.extend(in_repo("r", vec![listing("pick", &["1.0-alpha-1", "2.0"])]));
        files.extend(in_repo("r2", release("pick", "1.0-a1", "")));
        files.extend(in_repo("r2", vec![listing("pick", &["1.0-a1"])]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::with(&files);
        assert_success(&project.raeva(&["sync"]), maven);
        let m2 = project.m2();
        let output = project.raeva(&["--json", "export-m2", "--m2-path", m2.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(3), "{maven}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("LOCKFILE_INVALID") && stdout.contains("org.test:pick"),
            "{maven}: {stdout}"
        );
    }
}

/// `c:2`, which `w`'s `[1]` evicts, declares a range on `lib` that no
/// locked version satisfies, as the repository serves no POM of a version
/// in it to pin. `mvn -o` reads that range before it mediates
/// and fails on "No versions available" unless a list of the repository
/// that listed it names a version inside it, so export-m2 lists the lowest
/// version the lock saw in that repository's list, as neither latest nor
/// release, and warns. Every range on `lib` there reads that list, so it
/// holds no more. Into the shared repository it lists nothing and says so.
#[test]
fn export_lists_the_versions_of_a_range_that_loses_mediation() {
    let root = format!(
        r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.test</groupId><artifactId>app</artifactId><version>1</version>
  <repositories>
    <repository><id>project-local</id><url>file://${{project.basedir}}/repository/</url></repository>
  </repositories>
  <dependencies>{}</dependencies>
</project>
"#,
        [
            dependency("lib", "1.0"),
            dependency("x", "1"),
            dependency("y", "1"),
        ]
        .concat()
    );
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release("x", "1", &deps(&[dependency("c", "2")])));
    files.extend(release("y", "1", &deps(&[dependency("w", "1")])));
    files.extend(release("w", "1", &deps(&[dependency("c", "[1]")])));
    files.extend(release("c", "1", ""));
    files.extend(release("c", "2", &deps(&[dependency("lib", "[2,3)")])));
    for version in ["2.0", "2.5"] {
        files.extend(
            (release("lib", version, "").into_iter()).filter(|(path, _)| !path.contains(".pom")),
        );
    }
    files.push(listing("lib", &["1.0", "2.0", "2.5"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let evicted: Vec<_> = (lock.platforms[0].modules[0].evicted_ranges.iter())
        .map(|range| {
            format!(
                "{}:{} {} {}",
                range.artifact,
                range.range,
                range.versions.join(" "),
                range.origin
            )
        })
        .collect();
    assert_eq!(evicted, ["lib:[2,3) 2.0 2.5 ./repository/"]);

    let export = |m2: &std::path::Path| {
        let output = project.raeva(&["--json", "export-m2", "--m2-path", m2.to_str().unwrap()]);
        assert_success(&output, "export-m2");
        let warnings = envelope(&output)["data"]["warnings"].clone();
        (warnings.as_array().unwrap().iter())
            .find(|warning| warning["code"] == "EXPORT_LOSING_RANGE_VERSIONS")
            .unwrap_or_else(|| panic!("{warnings}"))
            .clone()
    };
    let warning = export(&project.m2());
    assert_eq!(warning["context"]["coordinates"], "org.test:lib:2.0");
    assert_eq!(warning["context"]["listed"], true);
    let listed = |path: std::path::PathBuf| {
        let text = fs::read_to_string(path).unwrap();
        let versions: Vec<String> = (text.split("<version>").skip(1))
            .map(|rest| rest.split('<').next().unwrap().to_string())
            .collect();
        (text, versions)
    };
    let lib = project.m2().join("org/test/lib");
    let (list, versions) = listed(lib.join("maven-metadata-project-local.xml"));
    assert_eq!(versions, ["2.0"], "{list}");
    assert!(
        !list.contains("<latest>") && !list.contains("<release>"),
        "{list}"
    );
    assert!(listed(lib.join("maven-metadata-local.xml")).1.is_empty());
    assert!(!lib.join("2.0").exists());

    let shared = project.raeva_home().join("shared");
    fs::write(
        project.m2_settings(),
        format!(
            "<settings><localRepository>{}</localRepository></settings>",
            shared.display()
        ),
    )
    .unwrap();
    let warning = export(&shared);
    assert_eq!(warning["context"]["listed"], false);
    assert!(
        !shared
            .join("org/test/lib/maven-metadata-local.xml")
            .exists()
    );
}

/// A range below a version that lost, `lib [2,3)` below the `c:2` that
/// `w`'s `[1]` evicts, is listed at the highest version whose POM
/// raeva.lock pins, `lib:2.0`, when the modules hold none in it, and
/// `lib:2.5`, which no repository serves a POM for, is left out: `mvn -o`
/// reads `lib:2.0`'s POM, as Maven reads it online, and needs no jar of it.
/// Nothing is warned.
#[test]
fn export_lists_the_highest_pinned_version_of_a_range_no_module_holds() {
    let root = range_root(&[
        dependency("lib", "1.0"),
        dependency("x", "1"),
        dependency("y", "1"),
    ]);
    let deps = |list: &[String]| format!("<dependencies>{}</dependencies>", list.concat());
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release("x", "1", &deps(&[dependency("c", "2")])));
    files.extend(release("y", "1", &deps(&[dependency("w", "1")])));
    files.extend(release("w", "1", &deps(&[dependency("c", "[1]")])));
    files.extend(release("c", "1", ""));
    files.extend(release("c", "2", &deps(&[dependency("lib", "[2,3)")])));
    files.extend(release("lib", "1.0", ""));
    files.extend(release("lib", "2.0", ""));
    files
        .extend((release("lib", "2.5", "").into_iter()).filter(|(path, _)| !path.contains(".pom")));
    files.push(listing("lib", &["1.0", "2.0", "2.5"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    assert!(
        written.contains("org.test:lib\\t[2,3)\\t./repository/\\t2.0 2.5"),
        "{written}"
    );
    assert!(
        written.contains("coordinate = \"org.test:lib:2.0\""),
        "{written}"
    );

    let m2 = project.m2();
    let output = project.raeva(&["--json", "export-m2", "--m2-path", m2.to_str().unwrap()]);
    assert_success(&output, "export-m2");
    let warnings = envelope(&output)["data"]["warnings"].clone();
    assert_eq!(warnings, serde_json::json!([]), "{warnings}");
    let lib = m2.join("org/test/lib");
    let list = fs::read_to_string(lib.join("maven-metadata-project-local.xml")).unwrap();
    let versions: Vec<&str> = (list.split("<version>").skip(1))
        .map(|rest| rest.split('<').next().unwrap())
        .collect();
    assert_eq!(versions, ["2.0"], "{list}");
    assert!(lib.join("2.0/lib-2.0.pom").exists());
    assert!(!lib.join("2.0/lib-2.0.jar").exists());
}

/// A dependency on a classified POM, `lib:2.0:pom:tests`, reads the plain
/// `lib-2.0.pom` too, for `lib`'s dependencies, so export-m2 writes both, and
/// `mvn -o` reads `lib`'s dependencies as Maven does online. The classified
/// file is a file to Maven, whose `<parent>` it never reads, and neither
/// sync nor export-m2 does.
#[test]
fn export_writes_the_pom_of_a_classified_pom_dependency() {
    let classified = "<dependency><groupId>org.test</groupId><artifactId>lib</artifactId>\
                      <version>2.0</version><type>pom</type><classifier>tests</classifier>\
                      </dependency>";
    let mut files = vec![("pom.xml".to_string(), range_root(&[classified.to_string()]))];
    files.extend(release(
        "lib",
        "2.0",
        &dependencies(&[dependency("y", "1")]),
    ));
    files.extend(release("y", "1", ""));
    files.extend(release("other-parent", "1.0", "<packaging>pom</packaging>"));
    let tests = "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
                 <artifactId>other-parent</artifactId><version>1.0</version></parent>\
                 <artifactId>lib-tests</artifactId><version>2.0</version></project>";
    let path = "repository/org/test/lib/2.0/lib-2.0-tests.pom";
    files.push((
        format!("{path}.sha256"),
        crate::common::sha256_hex(tests.as_bytes()),
    ));
    files.push((path.to_string(), tests.to_string()));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    assert!(written.contains("org.test:y:1\\t"), "{written}");
    let m2 = project.m2();
    let output = project.raeva(&["export-m2", "--m2-path", m2.to_str().unwrap()]);
    assert_success(&output, "export-m2");
    let dir = m2.join("org/test/lib/2.0");
    let plain = fs::read_to_string(dir.join("lib-2.0.pom")).unwrap();
    assert!(plain.contains("<artifactId>y</artifactId>"), "{plain}");
    assert_eq!(
        fs::read_to_string(dir.join("lib-2.0-tests.pom")).unwrap(),
        tests
    );
    assert!(!m2.join("org/test/other-parent").exists());
}

/// A conflicted lock regenerated for the platforms `--platforms` names
/// keeps the other platforms it names too, as the warning says: none of
/// them can be carried forward from a lock that does not read.
#[test]
fn a_conflicted_lock_regenerated_for_one_platform_keeps_the_others() {
    let (host, other) = (host(), other());
    let project = Project::synced();
    let root = project.root();
    let lock_path = root.join("raeva.lock");
    let both = format!("{host},{other}");
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", &both]),
        "lock two platforms",
    );
    let locked = fs::read_to_string(&lock_path).unwrap();
    let edited = locked.replace("config_hash = ", "config_hash = \"x\"\n#");
    fs::write(
        &lock_path,
        format!("<<<<<<< HEAD\n{locked}=======\n{edited}>>>>>>> theirs\n"),
    )
    .unwrap();
    let output = project.raeva(&["sync", "--offline", "--platforms", &host]);
    assert_success(&output, "regenerate for one platform");
    let mut expected = [host.clone(), other.to_string()];
    expected.sort();
    assert!(
        text(&output).contains(&format!(
            "keeping its platforms {} and {}",
            expected[0], expected[1]
        )),
        "{}",
        text(&output)
    );
    let mut platforms = locked_platforms(&project);
    platforms.sort();
    assert_eq!(platforms, expected);
}

/// The versions each `maven-metadata-<id>.xml` of `org.test:<artifact>`
/// under `m2` lists, by id.
fn export_listings(
    m2: &std::path::Path,
    artifact: &str,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let dir = m2.join(format!("org/test/{artifact}"));
    let mut listed = std::collections::BTreeMap::new();
    for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = (name.strip_prefix("maven-metadata-")).and_then(|n| n.strip_suffix(".xml"))
        else {
            continue;
        };
        let text = fs::read_to_string(entry.path()).unwrap();
        let versions: Vec<String> = (text.split("<version>").skip(1))
            .map(|rest| rest.split('<').next().unwrap().to_string())
            .collect();
        if !versions.is_empty() {
            listed.insert(id.to_string(), versions);
        }
    }
    listed
}

/// Each module's `range_versions` lines of `project`'s lock.
fn range_versions(root: &std::path::Path) -> Vec<String> {
    let lock = rv_lock::Lockfile::read(&root.join("raeva.lock")).unwrap();
    (lock.platforms[0].modules.iter())
        .flat_map(|module| {
            (module.range_versions.iter()).map(|read| {
                let (group, artifact) = (&read.group, &read.artifact);
                format!(
                    "{} {group}:{artifact} {} {}",
                    module.path, read.version, read.origin
                )
            })
        })
        .collect()
}

fn export_to_m2(project: &Project) -> std::path::PathBuf {
    let m2 = project.m2();
    let output = project.raeva(&["export-m2", "--m2-path", m2.to_str().unwrap()]);
    assert_success(&output, "export-m2");
    m2
}

/// Under `[lock] jdks = ["17", "21"]` a `<jdk>` profile for each JDK
/// declares the repository `corp` at its own directory, which lists `pick`
/// `1` for JDK 17 and `1` and `2` for JDK 21, and the root takes `pick`
/// `[1,3)`, at `1` and `2`. An export writes one list under `corp`, so it is made for one
/// section: by default the one of the JDK it runs on, as `raeva mvn` reads
/// it, or the one `--jdk` names. A plan of every section, or `--platform`
/// alone, is refused, naming the two sections and the options that select
/// each, and an export that writes stops before it writes anything.
#[test]
fn export_writes_the_section_of_the_jdk_it_runs_on() {
    let profile = |jdk: &str| {
        format!(
            "<profile><id>j{jdk}</id><activation><jdk>{jdk}</jdk></activation><repositories>\
             <repository><id>corp</id><url>file://${{project.basedir}}/corp{jdk}/</url>\
             </repository></repositories></profile>"
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version>{}<profiles>{}{}</profiles>\
                 </project>",
                dependencies(&[dependency("pick", "[1,3)")]),
                profile("17"),
                profile("21")
            ),
        ),
        (
            "raeva.toml".to_string(),
            "[lock]\njdks = [\"17\", \"21\"]\n".to_string(),
        ),
    ];
    for (dir, versions) in [("corp17", &["1"][..]), ("corp21", &["1", "2"][..])] {
        let published = (versions.iter())
            .flat_map(|version| release("pick", version, ""))
            .chain([listing("pick", versions)]);
        files.extend(
            published
                .map(|(path, text)| (path.replacen("repository/", &format!("{dir}/"), 1), text)),
        );
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let no_java = project.root().join("no-java-home");
    let on_jdk = |jdk: &str, args: &[&str]| {
        let env = [
            ("JAVA_VERSION", jdk),
            ("JAVA_HOME", no_java.to_str().unwrap()),
        ];
        project.raeva_with(&env, args)
    };
    let corp = |m2: &std::path::Path| export_listings(m2, "pick").remove("corp");
    for (jdk, args, listed) in [
        ("17", &[][..], &["1"][..]),
        ("21", &[][..], &["2"][..]),
        ("17", &["--jdk", "21"][..], &["2"][..]),
    ] {
        let m2 = tempfile::TempDir::new().unwrap();
        let mut export = vec!["export-m2", "--offline", "--m2-path"];
        export.push(m2.path().to_str().unwrap());
        export.extend(args);
        assert_success(&on_jdk(jdk, &export), &format!("JDK {jdk} {args:?}"));
        let listed: Vec<String> = listed.iter().map(|version| version.to_string()).collect();
        assert_eq!(corp(m2.path()), Some(listed), "JDK {jdk} {args:?}");
    }

    let platform = rv_lock::Platform::current().unwrap().os_arch();
    for args in [
        &["--json", "export-m2", "--offline", "--plan-json"][..],
        &[
            "--json",
            "export-m2",
            "--offline",
            "--dry-run",
            "--platform",
            &platform,
        ][..],
    ] {
        let output = on_jdk("17", args);
        assert_status(&output, 2, &format!("{args:?}"));
        let error = envelope(&output)["error"].as_str().unwrap().to_string();
        assert!(
            error.contains(&format!(
                "the sections for {platform} (JDK 17) and {platform} (JDK 21) of raeva.lock \
                 list other versions under repository id 'corp' in \
                 org/test/pick/maven-metadata-corp.xml"
            )),
            "{error}"
        );
        assert!(
            error.ends_with(&format!(
                "pass --platforms {platform} --jdk 17 or --platforms {platform} --jdk 21 to \
                 export one section"
            )),
            "{error}"
        );
    }
    let m2 = tempfile::TempDir::new().unwrap();
    let written = m2.path().join("written");
    let args = [
        "export-m2",
        "--offline",
        "--platforms",
        &platform,
        "--m2-path",
    ];
    let output = on_jdk("17", &[&args[..], &[written.to_str().unwrap()]].concat());
    assert_status(&output, 2, "an export of both sections");
    assert!(
        !written.exists(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let hinted = [&args[..], &[written.to_str().unwrap(), "--jdk", "21"]].concat();
    assert_success(&on_jdk("17", &hinted), "the export the refusal names");
    assert_eq!(corp(&written), Some(vec!["2".to_string()]));
}

/// Sections of two operating systems, with no `[lock] jdks`, list other
/// versions under one repository id. The refusal of an export of both
/// names only `--platforms`, with each section's platform, and following
/// it exports that section.
#[test]
fn the_refusal_of_sections_names_only_the_options_the_lock_takes() {
    let profile = |family: &str| {
        format!(
            "<profile><id>{family}</id><activation><os><family>{family}</family></os>\
             </activation><repositories><repository><id>corp</id>\
             <url>file://${{project.basedir}}/corp-{family}/</url></repository></repositories>\
             </profile>"
        )
    };
    let mut files = vec![(
        "pom.xml".to_string(),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version>{}<profiles>{}{}</profiles>\
             </project>",
            dependencies(&[dependency("pick", "[1,3)")]),
            profile("unix"),
            profile("windows")
        ),
    )];
    for (dir, versions) in [("corp-unix", &["1"][..]), ("corp-windows", &["1", "2"][..])] {
        let published = (versions.iter())
            .flat_map(|version| release("pick", version, ""))
            .chain([listing("pick", versions)]);
        files.extend(
            published
                .map(|(path, text)| (path.replacen("repository/", &format!("{dir}/"), 1), text)),
        );
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let both = "linux-x86_64,windows-x86_64";
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", both]),
        "sync",
    );
    let m2 = tempfile::TempDir::new().unwrap();
    let m2 = m2.path().to_str().unwrap();
    let output = project.raeva(&[
        "--json",
        "export-m2",
        "--offline",
        "--plan-json",
        "--platforms",
        both,
    ]);
    assert_status(&output, 2, "a plan of both sections");
    let error = envelope(&output)["error"].as_str().unwrap().to_string();
    assert!(
        error.ends_with(
            "pass --platforms linux-x86_64 or --platforms windows-x86_64 to export one section"
        ),
        "{error}"
    );
    let one = project.raeva(&[
        "export-m2",
        "--offline",
        "--platforms",
        "windows-x86_64",
        "--m2-path",
        m2,
    ]);
    assert_success(&one, "the export the refusal names");
}

/// `a` takes `pick` `[1,3)` at `1`, all its repository's list names, while
/// `b` asks `2` exactly. Maven 3.9.12 and 3.10.0 resolve `a` to `1` online,
/// and `mvn -o` on an export that also lists `2` gives `a` `2`. raeva.lock
/// records the version `a`'s range took and the repository that listed it,
/// the export lists that alone, and `--frozen` refuses an edit of the
/// record: one that names a version `a` does not hold does not read, and
/// one that drops the record is out of date.
#[test]
fn export_lists_a_range_version_and_not_an_exact_pin() {
    let mut files = plain_reactor(&[
        ("a", dependency("pick", "[1,3)")),
        ("b", dependency("pick", "2")),
    ]);
    files.extend(release("pick", "1", ""));
    files.extend(release("pick", "2", ""));
    files.push(listing("pick", &["1"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        ["a/pom.xml org.test:pick 1 ./repository/"]
    );
    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "pick"),
        [("project-local".to_string(), vec!["1".to_string()])].into()
    );
    assert!(m2.join("org/test/pick/2/pick-2.jar").exists());

    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let line = "range_versions = \"org.test:pick\\t1\\t./repository/\"";
    assert!(written.contains(line), "{written}");
    let to_two = "range_versions = \"org.test:pick\\t2\\t./repository/\"";
    for (edited, status, code) in [
        (written.replace(line, to_two), 3, "LOCKFILE_INVALID"),
        (
            written.replace(&format!("{line}\n"), ""),
            7,
            "LOCKFILE_MISMATCH",
        ),
    ] {
        fs::write(&lock_path, &edited).unwrap();
        let output = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
        assert_status(&output, status, "an edited range version");
        assert_eq!(envelope(&output)["code"], code);
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), edited);
    }
    fs::write(&lock_path, written.replace(line, to_two)).unwrap();
    let output = project.raeva(&["--json", "sync", "--frozen", "--offline"]);
    let expected = format!(
        "range version org.test:pick 2 of module 'a/pom.xml' on platform '{}' \
         is the highest it records under a repository, and neither a version its \
         packages hold (1)",
        host()
    );
    assert!(
        envelope(&output)["error"]
            .as_str()
            .unwrap()
            .contains(&expected),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// A range of one version, `[1]`, takes it without a list, but Maven's
/// legacy resolver, with which maven-remote-resources-plugin 1.5 resolves
/// a project's dependencies, reads the list: raeva.lock records that the
/// repository's list names the version, the export lists it alone, and
/// `--frozen` holds it, in either Maven line. Without a list the range
/// still resolves, as Maven's resolver reads none.
#[test]
fn a_range_of_one_version_is_listed_for_the_legacy_resolver() {
    for (mode, listed) in [("3.9", true), ("3.10", true), ("3.9", false)] {
        let mut files = plain_reactor(&[("a", dependency("lib", "1"))]);
        files.push((
            "raeva.toml".to_string(),
            format!("[lock]\nmaven = \"{mode}\"\n"),
        ));
        let core = "<dependencies><dependency><groupId>org.test</groupId>\
                    <artifactId>core</artifactId><version>[1]</version></dependency>\
                    </dependencies>";
        files.extend(release("lib", "1", core));
        files.extend(release("core", "1", ""));
        files.extend(release("core", "2", ""));
        if listed {
            files.push(listing("core", &["1", "2"]));
        }
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let expected: &[&str] = match listed {
            true => &["a/pom.xml org.test:core 1 ./repository/"],
            false => &[],
        };
        assert_eq!(range_versions(&project.root()), expected, "{mode}");
        let m2 = export_to_m2(&project);
        let lists: std::collections::BTreeMap<String, Vec<String>> = match listed {
            true => [("project-local".to_string(), vec!["1".to_string()])].into(),
            false => Default::default(),
        };
        assert_eq!(export_listings(&m2, "core"), lists, "{mode}");
        let output = project.raeva(&["sync", "--frozen", "--offline"]);
        assert_success(&output, "frozen");
    }
}

/// A range of one `SNAPSHOT` version, `[1-SNAPSHOT]`, that the repository's
/// list names is recorded as the `SNAPSHOT`, not as the build it resolves
/// to, as for a release.
#[test]
fn a_range_of_one_snapshot_version_is_listed_as_the_snapshot() {
    let build = "1-20260101.010101-1";
    let mut files = plain_reactor(&[("a", dependency("lib", "1"))]);
    let core = "<dependencies><dependency><groupId>org.test</groupId>\
                <artifactId>core</artifactId><version>[1-SNAPSHOT]</version></dependency>\
                </dependencies>";
    files.extend(release("lib", "1", core));
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
               <artifactId>core</artifactId><version>1-SNAPSHOT</version></project>";
    let dir = "repository/org/test/core/1-SNAPSHOT";
    files.push((format!("{dir}/core-{build}.pom"), pom.to_string()));
    files.push((format!("{dir}/core-{build}.jar"), "jar".to_string()));
    files.push((
        format!("{dir}/maven-metadata.xml"),
        "<metadata><groupId>org.test</groupId><artifactId>core</artifactId>\
         <version>1-SNAPSHOT</version><versioning><snapshot><timestamp>20260101.010101\
         </timestamp><buildNumber>1</buildNumber></snapshot></versioning></metadata>"
            .to_string(),
    ));
    files.push(listing("core", &["1-SNAPSHOT", "2-SNAPSHOT"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        ["a/pom.xml org.test:core 1-SNAPSHOT ./repository/"]
    );
    assert_success(&project.raeva(&["sync", "--frozen", "--offline"]), "frozen");
}

/// A range of one version over an artifact the reactor builds at another
/// version takes the repository's, and is listed as one the reactor does
/// not build.
#[test]
fn a_range_of_one_version_past_the_reactor_s_is_listed() {
    let mut files = plain_reactor(&[("a", dependency("lib", "1")), ("core", String::new())]);
    let core = "<dependencies><dependency><groupId>org.test</groupId>\
                <artifactId>core</artifactId><version>[2]</version></dependency>\
                </dependencies>";
    files.extend(release("lib", "1", core));
    files.extend(release("core", "2", ""));
    files.push(listing("core", &["2", "3"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        ["a/pom.xml org.test:core 2 ./repository/"]
    );
}

/// `a` takes `pick` `[1,4)` at `2`, the highest its list names, while `c`
/// holds `3` directly and loses `mid`'s `[1,4)`. Maven lists `2` for `a`
/// online. The export keeps both listed POMs and excludes the exact
/// pin `3`, so the range takes `2` again offline.
#[test]
fn export_lists_a_range_version_beside_a_range_that_lost() {
    let mut files = plain_reactor(&[
        ("a", dependency("pick", "[1,4)")),
        ("c", dependency("pick", "3") + &dependency("mid", "1")),
    ]);
    for version in ["1", "2", "3"] {
        files.extend(release("pick", version, ""));
    }
    files.extend(release(
        "mid",
        "1",
        &format!(
            "<dependencies>{}</dependencies>",
            dependency("pick", "[1,4)")
        ),
    ));
    files.push(listing("pick", &["1", "2"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        [
            "a/pom.xml org.test:pick 1 ./repository/",
            "a/pom.xml org.test:pick 2 ./repository/"
        ]
    );
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let c = (lock.platforms[0].modules.iter())
        .find(|module| module.path == "c/pom.xml")
        .unwrap();
    assert_eq!(c.evicted_ranges.len(), 1, "{:?}", c.evicted_ranges);
    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "pick"),
        [(
            "project-local".to_string(),
            vec!["1".to_string(), "2".to_string()]
        )]
        .into()
    );
}

/// `RELEASE` takes `1` and `LATEST` `2` from markers that lag the `3` that
/// `c` pins, and `d`'s `[1,4)` takes `2` from the list. Maven resolves the
/// same online and `mvn -o` on the export: the export lists the version the
/// range took, with the markers, and neither `3` nor the `1` the lock pins
/// for `a`. A marker reads no list.
#[test]
fn export_lists_the_versions_markers_and_ranges_took() {
    let mut files = plain_reactor(&[
        ("a", dependency("pick", "RELEASE")),
        ("b", dependency("pick", "LATEST")),
        ("c", dependency("pick", "3")),
        ("d", dependency("pick", "[1,4)")),
    ]);
    for version in ["1", "2", "3"] {
        files.extend(release("pick", version, ""));
    }
    files.push((
        "repository/org/test/pick/maven-metadata.xml".to_string(),
        "<metadata><groupId>org.test</groupId><artifactId>pick</artifactId><versioning>\
         <latest>2</latest><release>1</release><versions><version>1</version>\
         <version>2</version></versions><lastUpdated>20240101000000</lastUpdated>\
         </versioning></metadata>"
            .to_string(),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        ["d/pom.xml org.test:pick 2 ./repository/"]
    );
    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "pick"),
        [("project-local".to_string(), vec!["2".to_string()])].into()
    );
    let list =
        fs::read_to_string(m2.join("org/test/pick/maven-metadata-project-local.xml")).unwrap();
    assert!(
        list.contains("<release>1</release>") && list.contains("<latest>2</latest>"),
        "{list}"
    );
}

/// A SNAPSHOT range: `a`'s `(0,3)` takes `1-SNAPSHOT`, all the list names,
/// while `b` asks `2-SNAPSHOT` exactly. The export lists `1-SNAPSHOT`
/// alone, as Maven 3.9.12 and 3.10.0 read the list online.
#[test]
fn export_lists_a_snapshot_range_version_and_not_an_exact_snapshot() {
    let mut files = plain_reactor(&[
        ("a", dependency("pick", "(0,3)")),
        ("b", dependency("pick", "2-SNAPSHOT")),
    ]);
    files.extend(release("pick", "1-SNAPSHOT", ""));
    files.extend(release("pick", "2-SNAPSHOT", ""));
    files.push(listing("pick", &["1-SNAPSHOT"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        ["a/pom.xml org.test:pick 1-SNAPSHOT ./repository/"]
    );
    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "pick"),
        [("project-local".to_string(), vec!["1-SNAPSHOT".to_string()])].into()
    );
}

/// `c`'s parent is `par:2` from the repository, named exactly, and `a`
/// asks `par` `[1,3)` as a POM, which takes `1`, all the list names. The
/// export lists `1` alone: a parent named exactly reads no list.
#[test]
fn export_lists_no_parent_named_exactly() {
    let mut files = plain_reactor(&[(
        "a",
        "<dependency><groupId>org.test</groupId><artifactId>par</artifactId>\
         <version>[1,3)</version><type>pom</type></dependency>"
            .to_string(),
    )]);
    files[0].1 = files[0]
        .1
        .replace("<module>a</module>", "<module>a</module><module>c</module>");
    files.extend(release("par", "1", "<packaging>pom</packaging>"));
    files.extend(release("par", "2", "<packaging>pom</packaging>"));
    files.push(listing("par", &["1"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    // A remote parent is looked up before `${project.basedir}` is known.
    fs::create_dir_all(project.root().join("c")).unwrap();
    fs::write(
        project.root().join("c/pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>par</artifactId><version>2</version><relativePath/></parent>\
             <artifactId>c</artifactId><repositories><repository><id>project-local</id>\
             <url>file://{}/repository/</url></repository></repositories></project>",
            project.root().display()
        ),
    )
    .unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "offline sync");
    let m2 = export_to_m2(&project);
    assert!(m2.join("org/test/par/2/par-2.pom").exists());
    assert_eq!(
        export_listings(&m2, "par"),
        [("project-local".to_string(), vec!["1".to_string()])].into()
    );
}

/// A list raeva cached within its update interval: `a` takes `pick`
/// `[1,3)` at `1`; then the repository publishes `2` and lists it, and `b`
/// asks `2` exactly. Maven, again with its local repository, keeps `a` at
/// `1`, and so does raeva with its home. The export lists `1` alone, which
/// `mvn -o` keeps `a` at.
#[test]
fn export_lists_a_cached_range_version_and_not_a_later_exact_pin() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use rv_test_support::http::{Response, StubServer};

    let served: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
    let publish = |served: &Mutex<HashMap<String, Vec<u8>>>, versions: &[&str]| {
        let mut served = served.lock().unwrap();
        for version in versions {
            let dir = format!("org/test/pick/{version}");
            served.insert(
                format!("{dir}/pick-{version}.pom"),
                format!(
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                     <artifactId>pick</artifactId><version>{version}</version></project>"
                )
                .into_bytes(),
            );
            served.insert(
                format!("{dir}/pick-{version}.jar"),
                format!("pick {version}").into_bytes(),
            );
        }
        let listed: String = (versions.iter())
            .map(|version| format!("<version>{version}</version>"))
            .collect();
        served.insert(
            "org/test/pick/maven-metadata.xml".to_string(),
            format!(
                "<metadata><groupId>org.test</groupId><artifactId>pick</artifactId>\
                 <versioning><versions>{listed}</versions></versioning></metadata>"
            )
            .into_bytes(),
        );
    };
    publish(&served, &["1"]);
    let files = Arc::clone(&served);
    let server = StubServer::start(move |request| {
        let path = request.path.trim_start_matches('/');
        let (file, sidecar) = match path.strip_suffix(".sha256") {
            Some(file) => (file, true),
            None => (path, false),
        };
        match files.lock().unwrap().get(file) {
            Some(body) if sidecar => Response::new(200, crate::common::sha256_hex(body)),
            Some(body) => Response::new(200, body.clone()),
            None => Response::new(404, ""),
        }
    });
    let url = format!("http://{}/", server.addr());
    let project = tempfile::TempDir::new().unwrap();
    let home = tempfile::TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>stub</id><url>{url}</url>\
             <mirrorOf>*</mirrorOf></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
    let write = |modules: &[(&str, String)]| {
        for (path, text) in plain_reactor(modules) {
            let path = project.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
    };
    let run = |args: &[&str]| crate::common::run_raeva(project.path(), home.path(), args);
    write(&[("a", dependency("pick", "[1,3)"))]);
    assert_success(&run(&["sync"]), "first sync");
    publish(&served, &["1", "2"]);
    write(&[
        ("a", dependency("pick", "[1,3)")),
        ("b", dependency("pick", "2")),
    ]);
    assert_success(&run(&["sync"]), "sync with b");
    // The stub mirrors both repositories `a` reads, each by its own URL.
    assert_eq!(
        range_versions(project.path()),
        [
            "a/pom.xml org.test:pick 1 ./repository/",
            "a/pom.xml org.test:pick 1 https://repo1.maven.org/maven2/"
        ]
    );
    let m2 = home.path().join("m2");
    assert_success(
        &run(&["export-m2", "--m2-path", m2.to_str().unwrap()]),
        "export-m2",
    );
    assert!(m2.join("org/test/pick/2/pick-2.jar").exists());
    let listed = export_listings(&m2, "pick");
    assert!(
        listed.values().all(|versions| versions == &["1"]) && !listed.is_empty(),
        "{listed:?}"
    );
}

/// The reactor builds `pick:1`, and the repository lists `pick:2`: Maven
/// takes `a`'s `[1,3)` from both, so `2`. The export lists `2`, without
/// which `mvn -o` takes the reactor's `1`.
#[test]
fn export_lists_a_range_version_beside_a_reactor_version() {
    let mut files = plain_reactor(&[("pick", String::new()), ("a", dependency("pick", "[1,3)"))]);
    files.extend(release("pick", "2", ""));
    files.push(listing("pick", &["2"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    assert_eq!(
        range_versions(&project.root()),
        ["a/pom.xml org.test:pick 2 ./repository/"]
    );
    let m2 = export_to_m2(&project);
    assert_eq!(
        export_listings(&m2, "pick"),
        [("project-local".to_string(), vec!["2".to_string()])].into()
    );
}

/// `a` imports `bom:1`, whose parent `par` `[1,3)` takes `1`; `c`'s parent
/// is `par:1`, named exactly, which reads no list. `c` records no range,
/// whichever module reads the list first. `c` spells the project's
/// repository other ways too, with two slashes or an escaped letter: one
/// directory is one origin, and the lock written reads back.
#[test]
fn a_parent_named_exactly_records_no_range_another_module_read() {
    let mut files = plain_reactor(&[(
        "a",
        "<dependency><groupId>org.test</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency>"
            .to_string(),
    )]);
    files[0].1 = files[0]
        .1
        .replace("<module>a</module>", "<module>a</module><module>c</module>");
    files[1].1 = files[1].1.replace(
        "<dependencies>",
        "<dependencyManagement><dependencies><dependency><groupId>org.test</groupId>\
         <artifactId>bom</artifactId><version>1</version><type>pom</type>\
         <scope>import</scope></dependency></dependencies></dependencyManagement>\
         <dependencies>",
    );
    files.extend(release("par", "1", "<packaging>pom</packaging>"));
    files.push(listing("par", &["1"]));
    files.extend(release(
        "bom",
        "1",
        "<parent><groupId>org.test</groupId><artifactId>par</artifactId>\
         <version>[1,3)</version><relativePath/></parent><packaging>pom</packaging>",
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    fs::create_dir_all(project.root().join("c")).unwrap();
    for spelling in ["/repository/", "//repository/", "/repositor%79/"] {
        fs::write(
            project.root().join("c/pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
                 <artifactId>par</artifactId><version>1</version><relativePath/></parent>\
                 <artifactId>c</artifactId><repositories><repository><id>project-local</id>\
                 <url>file://{}{spelling}</url></repository></repositories></project>",
                project.root().display()
            ),
        )
        .unwrap();
        for _ in 0..5 {
            fs::remove_file(project.root().join("raeva.lock")).ok();
            assert_success(&project.raeva(&["sync", "--offline"]), spelling);
            assert_eq!(
                range_versions(&project.root()),
                ["a/pom.xml org.test:par 1 ./repository/"],
                "{spelling}"
            );
        }
    }
}

/// `a` imports `bom:1`, whose parent is `par` `[1,3)`, which takes `1`, all
/// the list names; `c`'s parent is `par:2`, named exactly. Maven resolves
/// the BOM's parent range from the list offline too, so the export lists
/// `1` alone.
#[test]
fn export_lists_the_parent_range_of_an_imported_bom() {
    let mut files = plain_reactor(&[(
        "a",
        "<dependency><groupId>org.test</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency>"
            .to_string(),
    )]);
    files[0].1 = files[0]
        .1
        .replace("<module>a</module>", "<module>a</module><module>c</module>");
    files[1].1 = files[1].1.replace(
        "<dependencies>",
        "<dependencyManagement><dependencies><dependency><groupId>org.test</groupId>\
         <artifactId>bom</artifactId><version>1</version><type>pom</type>\
         <scope>import</scope></dependency></dependencies></dependencyManagement>\
         <dependencies>",
    );
    files.extend(release("par", "1", "<packaging>pom</packaging>"));
    files.extend(release("par", "2", "<packaging>pom</packaging>"));
    files.push(listing("par", &["1"]));
    files.extend(release(
        "bom",
        "1",
        "<parent><groupId>org.test</groupId><artifactId>par</artifactId>\
         <version>[1,3)</version><relativePath/></parent><packaging>pom</packaging>",
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    fs::create_dir_all(project.root().join("c")).unwrap();
    fs::write(
        project.root().join("c/pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>par</artifactId><version>2</version><relativePath/></parent>\
             <artifactId>c</artifactId><repositories><repository><id>project-local</id>\
             <url>file://{}/repository/</url></repository></repositories></project>",
            project.root().display()
        ),
    )
    .unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "offline sync");
    assert_eq!(
        range_versions(&project.root()),
        ["a/pom.xml org.test:par 1 ./repository/"]
    );
    let m2 = export_to_m2(&project);
    assert!(m2.join("org/test/par/2/par-2.pom").exists());
    assert_eq!(
        export_listings(&m2, "par"),
        [("project-local".to_string(), vec!["1".to_string()])].into()
    );
}

/// `--frozen` replays a range at the very spelling the lock took when
/// versions are published since: `1.0-ga`, which compares equal to the
/// locked `1.0`, and more versions in a list where `1.0-alpha-1` and
/// `1.0-a1` tie, whose order in Maven's hash map a larger table changes.
#[test]
fn frozen_replays_a_range_at_the_spelling_it_took() {
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories><dependencies>{}</dependencies></project>",
        dependency("lib", "[1.0-alpha-1,2.0)")
    );
    let fillers: Vec<String> = (1..=9).map(|minor| format!("0.{minor}")).collect();
    let fillers: Vec<&str> = fillers.iter().map(String::as_str).collect();
    let tied = [&["1.0-alpha-1", "1.0-a1"][..], &fillers].concat();
    for mode in ["3.9", "3.10"] {
        for (listed, newer) in [
            (&["1.0"][..], &["1.0-ga"][..]),
            (&tied[..], &["3.1", "3.2"][..]),
        ] {
            let mut files = vec![
                ("pom.xml".to_string(), root.clone()),
                (
                    "raeva.toml".to_string(),
                    format!("[lock]\nmaven = \"{mode}\"\n"),
                ),
            ];
            for version in listed.iter().chain(newer) {
                files.extend(release("lib", version, ""));
            }
            files.push(listing("lib", listed));
            let files: Vec<_> = (files.iter())
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect();
            let project = Project::synced_with(&files);
            let lock_path = project.root().join("raeva.lock");
            let written = fs::read_to_string(&lock_path).unwrap();
            let (path, text) = listing("lib", &[listed, newer].concat());
            fs::write(project.root().join(path), text).unwrap();
            let output = project.raeva(&["sync", "--frozen"]);
            let case = format!("{mode} {newer:?}");
            assert_success(&output, &case);
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
        }
    }
}

/// `--frozen` refuses a property name in `[resolution] ambient_inputs`
/// that no target lists as read, which no run records, and a plain sync
/// writes the lock again rather than keep it.
#[test]
fn frozen_refuses_an_ambient_property_no_target_read() {
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories><dependencies>{}</dependencies></project>",
        dependency("lib", "1.0")
    );
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release("lib", "1.0", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert!(!written.contains("[resolution]"), "{written}");
    let at = written.find("\n\n[[platforms]]").unwrap();
    for name in ["user-property:zzz", "settings-property:zzz", "env.ZZZ"] {
        let edited = format!(
            "{}\n\n[resolution]\nambient_inputs = [\"{name}\"]{}",
            &written[..at],
            &written[at..]
        );
        fs::write(&lock_path, edited).unwrap();
        let output = project.raeva(&["sync", "--frozen"]);
        assert_status(&output, 7, &format!("frozen with an added {name}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&format!("lists {name} under")), "{stderr}");
        assert_success(
            &project.raeva(&["sync"]),
            &format!("sync with an added {name}"),
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{name}");
    }
}

/// `--frozen` refuses a `[resolution] command_line` the run would not
/// record, as it does other edits of what the resolution read, and a plain
/// sync writes it again. A `-P` from `.mvn/maven.config` counts as the
/// command line's.
#[test]
fn frozen_refuses_a_command_line_name_the_run_does_not_set() {
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories><dependencies>{}</dependencies></project>",
        dependency("lib", "1.0")
    );
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release("lib", "1.0", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert!(!written.contains("[resolution]"), "{written}");
    let at = written.find("\n\n[[platforms]]").unwrap();
    {
        let name = "-Dfake";
        let edited = format!(
            "{}\n\n[resolution]\ncommand_line = [\"{name}\"]{}",
            &written[..at],
            &written[at..]
        );
        fs::write(&lock_path, edited).unwrap();
        let output = project.raeva(&["sync", "--frozen"]);
        assert_status(&output, 7, &format!("frozen with an added {name}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("not the text raeva writes"), "{stderr}");
        // A plain sync writes the lock again rather than keep it.
        assert_success(
            &project.raeva(&["sync"]),
            &format!("sync with an added {name}"),
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{name}");
    }
    fs::write(&lock_path, &written).unwrap();
    assert_success(&project.raeva(&["sync", "-Pci"]), "sync -Pci");
    let locked = fs::read_to_string(&lock_path).unwrap();
    assert_eq!(locked, written, "a -P of no profile is not recorded");
    let reused = |output: &std::process::Output| {
        !String::from_utf8_lossy(&output.stderr).contains("Resolving dependencies")
    };
    let again = project.raeva(&["sync", "-Pci"]);
    assert!(reused(&again), "{}", String::from_utf8_lossy(&again.stderr));
    fs::create_dir_all(project.root().join(".mvn")).unwrap();
    fs::write(project.root().join(".mvn/maven.config"), "-Pci\n").unwrap();
    assert_success(
        &project.raeva(&["sync", "--frozen"]),
        "frozen with maven.config -Pci",
    );
    let again = project.raeva(&["sync"]);
    assert_success(&again, "sync with maven.config -Pci");
    assert!(reused(&again), "{}", String::from_utf8_lossy(&again.stderr));
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), locked);
}

/// `--frozen` keeps the spelling a `RELEASE` or `LATEST` took when the
/// marker moves since to another that compares equal.
#[test]
fn frozen_keeps_the_spelling_a_marker_took() {
    let marked = |listed: &[&str], marker: &str| {
        let versions: String = (listed.iter())
            .map(|version| format!("<version>{version}</version>"))
            .collect();
        (
            "repository/org/test/lib/maven-metadata.xml".to_string(),
            format!(
                "<metadata><groupId>org.test</groupId><artifactId>lib</artifactId>\
                 <versioning><latest>{marker}</latest><release>{marker}</release>\
                 <versions>{versions}</versions></versioning></metadata>"
            ),
        )
    };
    for token in ["RELEASE", "LATEST"] {
        for mode in ["3.9", "3.10"] {
            let root = format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>app</artifactId><version>1</version><repositories><repository>\
                 <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
                 </repository></repositories><dependencies>{}</dependencies></project>",
                dependency("lib", token)
            );
            let mut files = vec![
                ("pom.xml".to_string(), root),
                (
                    "raeva.toml".to_string(),
                    format!("[lock]\nmaven = \"{mode}\"\n"),
                ),
            ];
            for version in ["1.0", "1.0-ga"] {
                files.extend(release("lib", version, ""));
            }
            files.push(marked(&["1.0"], "1.0"));
            let files: Vec<_> = (files.iter())
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect();
            let project = Project::synced_with(&files);
            let lock_path = project.root().join("raeva.lock");
            let written = fs::read_to_string(&lock_path).unwrap();
            let (path, text) = marked(&["1.0", "1.0-ga"], "1.0-ga");
            fs::write(project.root().join(path), text).unwrap();
            let output = project.raeva(&["sync", "--frozen"]);
            let case = format!("{token} {mode}");
            assert_success(&output, &case);
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
        }
    }
}

/// A range of one artifact used as a parent and as a dependency takes, of
/// equal spellings, the last as a parent and, depth first, the first as a
/// dependency: `--frozen` replays each use at its own spelling, also once
/// another range has a version published since.
#[test]
fn frozen_replays_a_parent_and_a_dependency_range_at_their_own_spellings() {
    for mode in ["3.9", "3.10"] {
        let module = format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>par</artifactId><version>[1.0,2.0)</version><relativePath/>\
             </parent><groupId>org.test</groupId><artifactId>app</artifactId>\
             <version>1</version><repositories><repository><id>project-local</id>\
             <url>file://${{project.basedir}}/repository/</url></repository></repositories>\
             <dependencies><dependency><groupId>org.test</groupId><artifactId>par</artifactId>\
             <version>[1.0,2.0)</version><type>pom</type></dependency>{}</dependencies>\
             </project>",
            dependency("lib", "[1,3)")
        );
        let mut files = vec![("pom.xml".to_string(), module)];
        for version in ["1.0", "1.0-ga"] {
            files.extend(release("par", version, "<packaging>pom</packaging>"));
        }
        files.push(listing("par", &["1.0", "1.0-ga"]));
        for version in ["1", "2"] {
            files.extend(release("lib", version, ""));
        }
        files.push(listing("lib", &["1"]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::with(&files);
        fs::write(
            project.root().join("raeva.toml"),
            format!(
                "[lock]\nmaven = \"{mode}\"\n\n[[repositories]]\nid = \"central\"\n\
                 url = \"{}\"\n",
                url::Url::from_directory_path(project.root().join("repository")).unwrap()
            ),
        )
        .unwrap();
        assert_success(&project.raeva(&["sync", "--offline"]), "sync");
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let (path, text) = listing("lib", &["1", "2"]);
        fs::write(project.root().join(path), text).unwrap();
        assert_success(
            &project.raeva(&["sync", "--frozen"]),
            &format!("{mode} frozen"),
        );
        assert_success(&project.raeva(&["sync"]), &format!("{mode} sync"));
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            written,
            "{mode}\n{written}"
        );
    }
}

/// `--frozen` replays a parent range at the spelling it took among equal
/// ones, `1.0-alpha-1` and `1.0-a1`, which another module names exactly,
/// when more versions listed since change their order in Maven's hash map.
#[test]
fn frozen_replays_a_parent_range_at_the_spelling_it_took() {
    let repos = "<repositories><repository><id>project-local</id>\
                 <url>file://${project.basedir}/../repository/</url></repository></repositories>";
    let child = |name: &str, version: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>par</artifactId><version>{version}</version><relativePath/>\
             </parent><groupId>org.test</groupId><artifactId>{name}</artifactId>\
             <version>1</version>{repos}</project>"
        )
    };
    let fillers: Vec<String> = (1..=9).map(|minor| format!("0.{minor}")).collect();
    let fillers: Vec<&str> = fillers.iter().map(String::as_str).collect();
    let tied = [&["1.0-alpha-1", "1.0-a1"][..], &fillers].concat();
    let more = [&tied[..], &["3.1", "3.2"]].concat();
    for mode in ["3.9", "3.10"] {
        for exact in ["1.0-alpha-1", "1.0-a1"] {
            let mut files = vec![
                (
                    "pom.xml".to_string(),
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                     <artifactId>root</artifactId><version>1</version>\
                     <packaging>pom</packaging><modules><module>a</module>\
                     <module>b</module></modules></project>"
                        .to_string(),
                ),
                ("a/pom.xml".to_string(), child("a", "[1.0-alpha-1,2.0)")),
                ("b/pom.xml".to_string(), child("b", exact)),
            ];
            for version in &more {
                files.extend(release("par", version, "<packaging>pom</packaging>"));
            }
            files.push(listing("par", &tied));
            let files: Vec<_> = (files.iter())
                .map(|(path, text)| (path.as_str(), text.as_str()))
                .collect();
            let project = Project::with(&files);
            // The parent's versions are listed where Maven lists them.
            fs::write(
                project.root().join("raeva.toml"),
                format!(
                    "[lock]\nmaven = \"{mode}\"\n\n[[repositories]]\nid = \"central\"\n\
                     url = \"{}\"\n",
                    url::Url::from_directory_path(project.root().join("repository")).unwrap()
                ),
            )
            .unwrap();
            assert_success(&project.raeva(&["sync", "--offline"]), "sync");
            let lock_path = project.root().join("raeva.lock");
            let written = fs::read_to_string(&lock_path).unwrap();
            let (path, text) = listing("par", &more);
            fs::write(project.root().join(path), text).unwrap();
            let output = project.raeva(&["sync", "--frozen"]);
            let case = format!("{mode} b at {exact}");
            assert_success(&output, &case);
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
        }
    }
}

/// A row holds the one SHA-256 a resolution records: `--frozen` refuses a
/// SHA-1 added beside it, and a plain sync writes the lock again rather
/// than keep it, so the next frozen check passes.
#[test]
fn a_plain_sync_writes_again_a_checksum_added_to_a_row() {
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories><dependencies>{}</dependencies></project>",
        dependency("lib", "1.0")
    );
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release("lib", "1.0", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let at = written.find("[[platforms.artifacts.checksums]]").unwrap();
    let sha1 = format!(
        "[[platforms.artifacts.checksums]]\nalgorithm = \"sha1\"\ndigest = \"{}\"\n\n",
        "0".repeat(40)
    );
    fs::write(
        &lock_path,
        format!("{}{sha1}{}", &written[..at], &written[at..]),
    )
    .unwrap();
    assert_status(
        &project.raeva(&["sync", "--frozen"]),
        7,
        "frozen with an added SHA-1",
    );
    assert_success(&project.raeva(&["sync"]), "plain sync");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
    assert_success(&project.raeva(&["sync", "--frozen"]), "frozen");
}

/// A range of one version keeps the version and the list raeva.lock
/// records after the repository's list stops naming it, as a wider range
/// does: a frozen check reads no list for it, from a warm home or an
/// empty one.
#[test]
fn frozen_holds_a_range_of_one_version_its_repository_no_longer_lists() {
    for (mode, range) in [
        ("3.9", "[1]"),
        ("3.10", "[1]"),
        ("3.9", "[1,1]"),
        ("3.9", "[1,1.0]"),
    ] {
        let case = format!("{mode} {range}");
        let mut files = vec![
            (
                "pom.xml".to_string(),
                range_root(&[dependency("core", range)]),
            ),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{mode}\"\n"),
            ),
        ];
        files.extend(release("core", "1", ""));
        files.extend(release("core", "2", ""));
        files.push(listing("core", &["1", "2"]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        assert_eq!(
            range_versions(&project.root()),
            ["pom.xml org.test:core 1 ./repository/"],
            "{case}"
        );
        publish_files(&project, vec![listing("core", &["2"])]);
        let empty = tempfile::TempDir::new().unwrap();
        for home in [project.home(), empty.path()] {
            let frozen = crate::common::raeva_command(&project.root(), home)
                .args(["sync", "--frozen", "--offline"])
                .output()
                .unwrap();
            assert_success(&frozen, &format!("{case}, home {}", home.display()));
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
        }
    }
}

/// `b:1`, which loses to the root's `b:2`, names its parent by a range.
/// export-m2 writes a POM only a losing node read when the lock pins every
/// parent of it, the one a parent range took among them, and leaves it out
/// otherwise, as where the range took a SNAPSHOT, which is not pinned for
/// such a POM: `mvn -o` warns of the missing POM and takes the same
/// versions. It never refuses for one.
#[test]
fn export_writes_a_lost_pom_only_with_the_parent_its_range_took() {
    for (parent, whole) in [("1.5", true), ("1.5-SNAPSHOT", false)] {
        let root = range_root(&[dependency("a", "1"), dependency("b", "2")]);
        let mut files = vec![("pom.xml".to_string(), root)];
        let deps = format!("<dependencies>{}</dependencies>", dependency("b", "1"));
        files.extend(release("a", "1", &deps));
        files.extend(release("b", "1", &parent_of("p", "[1,2)")));
        files.extend(release("b", "2", ""));
        files.extend(release("p", parent, POM_PACKAGING));
        files.push(listing("p", &[parent]));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::synced_with(&files);
        let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
        let pins = &lock.platforms[0].support_poms;
        assert!(pins["org.test:b:1"].lost, "{parent}");
        let m2 = export_to_m2(&project);
        let exported = |artifact: &str, version: &str| {
            m2.join(format!(
                "org/test/{artifact}/{version}/{artifact}-{version}.pom"
            ))
            .exists()
        };
        assert_eq!(exported("b", "1"), whole, "{parent}");
        assert_eq!(exported("p", parent), whole, "{parent}");
        assert!(exported("b", "2"), "{parent}");
    }
}

/// A lower version that decides the graph is pinned strictly with the
/// parent its range took, a release or a SNAPSHOT, and the export writes
/// both: `mvn -o` fails on a POM whose parent is missing.
#[test]
fn a_lower_version_that_decides_is_pinned_with_the_parent_its_range_took() {
    for parent in ["1.5", "1.5-SNAPSHOT"] {
        let relocated = format!(
            "{}<distributionManagement><relocation><artifactId>other</artifactId>\
             </relocation></distributionManagement>",
            parent_of("wp", "[1,2)")
        );
        let mut published = release("w", "1", &relocated);
        published.extend(release("w", "2", ""));
        published.push(listing("w", &["1", "2"]));
        published.extend(release("other", "1", ""));
        published.extend(release("other", "2", ""));
        published.extend(release("wp", parent, POM_PACKAGING));
        published.push(listing("wp", &[parent]));
        let wp = format!("wp:{parent}");
        lower_version_decides(
            &[dependency("w", "[1,3)"), dependency("other", "2")],
            &published,
            &[Decided {
                mode: "3.9",
                packages: &["other:2"],
                pinned: &["w:1", &wp],
                lost: &["other:1"],
                listed: &["1"],
            }],
        );
    }
}

/// The POM a relocation's target comes from, a parent whose property names
/// it, decides what the build takes as the relocating POM does, so it is
/// pinned as strictly.
#[test]
fn the_parent_a_relocation_reads_its_target_from_is_pinned_strictly() {
    let relocating = format!(
        "{}{POM_PACKAGING}<distributionManagement><relocation>\
         <artifactId>${{target}}</artifactId></relocation></distributionManagement>",
        parent_of("rp", "1")
    );
    let mut files = vec![("pom.xml".to_string(), range_root(&[dependency("old", "1")]))];
    files.extend(release("old", "1", &relocating));
    let target = format!("{POM_PACKAGING}<properties><target>new</target></properties>");
    files.extend(release("rp", "1", &target));
    files.extend(release("new", "1", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    let platform = &lock.platforms[0];
    assert!(written.contains("org.test:new:1"), "{written}");
    for coordinate in ["org.test:old:1", "org.test:rp:1"] {
        assert!(!platform.support_poms[coordinate].lost, "{written}");
    }
}

/// `old:RELEASE` takes `old:1`, whose POM relocates to `new`, so the lock
/// has a POM and no artifact row at `old`. `mvn -o` resolves the `RELEASE`
/// from the metadata at `old` before it reads that POM, so export-m2 writes
/// the marker there, under the repository that served the POM.
#[test]
fn export_marks_the_release_of_a_coordinate_that_relocates() {
    let relocating = format!(
        "{POM_PACKAGING}<distributionManagement><relocation><artifactId>new</artifactId>\
         </relocation></distributionManagement>"
    );
    let mut files = vec![(
        "pom.xml".to_string(),
        range_root(&[dependency("old", "RELEASE")]),
    )];
    files.extend(release("old", "1", &relocating));
    files.extend(release("new", "1", ""));
    files.push((
        "repository/org/test/old/maven-metadata.xml".to_string(),
        "<metadata><groupId>org.test</groupId><artifactId>old</artifactId><versioning>\
         <release>1</release><versions><version>1</version></versions>\
         <lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
            .to_string(),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    assert!(written.contains("org.test:new:1"), "{written}");
    let m2 = export_to_m2(&project);
    assert!(m2.join("org/test/old/1/old-1.pom").exists());
    let marked = fs::read_to_string(m2.join("org/test/old/maven-metadata-project-local.xml"));
    let marked = marked.unwrap_or_else(|error| panic!("{error}: {written}"));
    assert!(marked.contains("<release>1</release>"), "{marked}");
}

/// `foo:1` is taken on Linux, from one repository, and on macOS only read
/// below `mid:1`, where the root's `foo:2` wins, from another repository
/// that serves other bytes for its POM. raeva.lock pins one POM for the
/// coordinate, which a frozen check on macOS would read with the other
/// bytes, so the sync refuses as it does for two modules of one platform,
/// and names both platforms.
#[test]
fn a_pom_one_platform_takes_and_another_reads_with_other_bytes_is_refused() {
    let profile = |id: &str, os: &str, repository: &str, deps: &[String]| {
        format!(
            "<profile><id>{id}</id><activation><os>{os}</os></activation><repositories>\
             <repository><id>{id}</id><url>file://${{project.basedir}}/{repository}/</url>\
             </repository></repositories><dependencies>{}</dependencies></profile>",
            deps.concat()
        )
    };
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><profiles>{}{}</profiles></project>",
        profile(
            "linux",
            "<name>linux</name>",
            "repository",
            &[dependency("foo", "1")]
        ),
        profile(
            "mac",
            "<family>mac</family>",
            "repository2",
            &[dependency("mid", "1"), dependency("foo", "2")]
        ),
    );
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release("foo", "1", ""));
    let deps = format!("<dependencies>{}</dependencies>", dependency("foo", "1"));
    let other = (release("foo", "1", "<description>other bytes</description>").into_iter())
        .chain(release("foo", "2", ""))
        .chain(release("mid", "1", &deps));
    files.extend(other.map(|(path, text)| (path.replacen("repository/", "repository2/", 1), text)));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let platforms = "linux-x86_64,macos-aarch64";
    let sync = project.raeva(&["sync", "--offline", "--platforms", platforms]);
    assert_eq!(sync.status.code(), Some(5), "{sync:?}");
    let stderr = String::from_utf8_lossy(&sync.stderr);
    for named in [
        "org.test:foo:1 has one POM",
        "macos-aarch64",
        "linux-x86_64",
    ] {
        assert!(stderr.contains(named), "{stderr}");
    }
    assert!(!project.root().join("raeva.lock").exists());
}

/// `b:1` loses to the root's `b:2` on both platforms, and its POM changes
/// upstream before an update of one of them. The build takes that POM on
/// neither, so the update keeps the platform it did not resolve, and the
/// lock pins the POM once, as the update read it.
#[test]
fn an_update_of_one_platform_keeps_another_whose_lost_pom_changed() {
    let root = range_root(&[dependency("a", "1"), dependency("b", "2")]);
    let mut files = vec![("pom.xml".to_string(), root)];
    let deps = format!("<dependencies>{}</dependencies>", dependency("b", "1"));
    files.extend(release("a", "1", &deps));
    files.extend(release("b", "1", ""));
    files.extend(release("b", "2", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let platforms = "linux-x86_64,macos-aarch64";
    let sync = project.raeva(&["sync", "--offline", "--platforms", platforms]);
    assert_success(&sync, "sync");
    let lock_path = project.root().join("raeva.lock");
    let lost = |lock: &rv_lock::Lockfile| -> Vec<bool> {
        (lock.platforms.iter())
            .map(|platform| platform.support_poms.contains_key("org.test:b:1"))
            .collect()
    };
    assert_eq!(
        lost(&rv_lock::Lockfile::read(&lock_path).unwrap()),
        [true, true]
    );
    publish_files(
        &project,
        release("b", "1", "<description>changed</description>"),
    );
    let update = project.raeva(&[
        "sync",
        "--update",
        "--offline",
        "--platforms",
        "linux-x86_64",
    ]);
    assert_success(&update, "update");
    let stderr = String::from_utf8_lossy(&update.stderr);
    assert!(!stderr.contains("PLATFORM_DROPPED"), "{stderr}");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert_eq!(
        lost(&rv_lock::Lockfile::read(&lock_path).unwrap()),
        [true, false],
        "{written}"
    );
    assert_success(
        &project.raeva(&["sync", "--frozen", "--offline", "--platforms", platforms]),
        "frozen",
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

/// Maven asks the files of a version a range took of the first repository
/// whose list names it, and its POM of the repositories in order, so two
/// repositories that serve other jars for one version give the build the
/// listing repository's (Maven 3.9.16 and 3.10.2). Each shape gives, for
/// `one` and `two`, whether it serves the POM, serves the jar and lists
/// the version, and the repository whose jar the lock pins, `None` where
/// Maven fails: the repository that lists serves no jar.
#[test]
fn a_range_takes_its_jar_from_the_repository_that_listed_the_version() {
    type Serves = (bool, bool, bool);
    let shapes: [(Serves, Serves, Option<&str>); 4] = [
        ((false, true, false), (true, true, true), Some("two")),
        ((true, true, true), (true, true, true), Some("one")),
        ((true, true, false), (true, true, true), Some("two")),
        ((false, false, true), (true, true, false), None),
    ];
    for (mode, (one, two, taken)) in ["3.9", "3.10"]
        .into_iter()
        .flat_map(|mode| shapes.iter().map(move |shape| (mode, *shape)))
    {
        let case = format!("{mode} {one:?} {two:?}");
        let repositories: String = ["one", "two"]
            .map(|id| {
                format!(
                    "<repository><id>{id}</id><url>file://${{project.basedir}}/{id}/</url>\
                     </repository>"
                )
            })
            .concat();
        let root = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>app</artifactId><version>1</version><repositories>{repositories}\
             </repositories><dependencies>{}</dependencies></project>",
            dependency("lib", "[2,3)")
        );
        let mut files = vec![
            ("pom.xml".to_string(), root),
            (
                "raeva.toml".to_string(),
                format!("[lock]\nmaven = \"{mode}\"\n"),
            ),
        ];
        let jar = |id: &str| format!("lib 2 from {id}");
        for (id, (pom, with_jar, lists)) in [("one", one), ("two", two)] {
            let description = format!("<description>{id}</description>");
            let published = (release("lib", "2", &description).into_iter())
                .chain([listing("lib", &["2"])])
                .filter(|(path, _)| match path {
                    path if path.contains(".pom") => pom,
                    path if path.contains(".jar") => with_jar,
                    _ => lists,
                })
                .map(|(path, text)| match path {
                    path if path.ends_with(".jar") => (path, jar(id)),
                    path if path.ends_with(".jar.sha256") => {
                        (path, crate::common::sha256_hex(jar(id).as_bytes()))
                    }
                    path => (path, text),
                });
            files
                .extend(published.map(|(path, text)| {
                    (path.replacen("repository/", &format!("{id}/"), 1), text)
                }));
        }
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::with(&files);
        let sync = project.raeva(&["sync", "--offline"]);
        let Some(taken) = taken else {
            assert!(!sync.status.success(), "{case}");
            continue;
        };
        assert_success(&sync, &case);
        let lock_path = project.root().join("raeva.lock");
        let written = fs::read_to_string(&lock_path).unwrap();
        let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
        let row = &lock.platforms[0].artifacts[0];
        let pinned = rv_maven_types::Sha256::from_bytes(jar(taken).as_bytes());
        assert_eq!(row.sha256(), Some(&pinned), "{case}: {written}");
        let empty = tempfile::TempDir::new().unwrap();
        for home in [project.home(), empty.path()] {
            let frozen = crate::common::raeva_command(&project.root(), home)
                .args(["sync", "--frozen", "--offline"])
                .output()
                .unwrap();
            assert_success(&frozen, &format!("{case}, home {}", home.display()));
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{case}");
        }
    }
}

/// A module of a reactor that reads `repositories`, each beside the root,
/// with `dependencies`.
fn listing_module(name: &str, repositories: &[&str], dependencies: &str) -> String {
    let repositories: String = (repositories.iter())
        .map(|id| {
            format!(
                "<repository><id>{id}</id><url>file://${{project.basedir}}/../{id}/</url>\
                 </repository>"
            )
        })
        .collect();
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>{name}</artifactId><version>1</version><repositories>{repositories}\
         </repositories><dependencies>{dependencies}</dependencies></project>"
    )
}

const LISTING_ROOT: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
     <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
     <modules><module>a</module><module>b</module></modules></project>";

fn frozen_from(project: &Project, home: &std::path::Path) -> std::process::Output {
    crate::common::raeva_command(&project.root(), home)
        .args(["sync", "--frozen", "--offline"])
        .output()
        .unwrap()
}

/// The exported repository holds one list per repository id, which every
/// module that reads the repository reads. `a` reads `r1`, which lists
/// `lib` 1, and `b` reads `r2`, which lists 2. Once `a` reads `r2` too,
/// `mvn -o` gives it `lib:2` from the list `b` recorded, so the lock,
/// which records 1 for `a`, no longer says what the build takes.
#[test]
fn a_range_is_offered_what_any_module_lists_in_a_repository_it_reads() {
    let range = dependency("lib", "[1,3)");
    let mut files = vec![
        ("pom.xml".to_string(), LISTING_ROOT.to_string()),
        (
            "a/pom.xml".to_string(),
            listing_module("a", &["r1"], &range),
        ),
        (
            "b/pom.xml".to_string(),
            listing_module("b", &["r2"], &range),
        ),
    ];
    for (id, version) in [("r1", "1"), ("r2", "2")] {
        let published =
            (release("lib", version, "").into_iter()).chain([listing("lib", &[version])]);
        files.extend(
            published
                .map(|(path, text)| (path.replacen("repository/", &format!("{id}/"), 1), text)),
        );
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        assert_success(&frozen_from(&project, home), "unchanged");
    }
    let both = listing_module("a", &["r1", "r2"], &range);
    fs::write(project.root().join("a/pom.xml"), both).unwrap();
    for home in [project.home(), empty.path()] {
        let frozen = frozen_from(&project, home);
        assert_status(&frozen, 7, "a reads r2 too");
        assert!(text(&frozen).contains("1 -> 2 (in a)"), "{}", text(&frozen));
    }
}

/// For a range that lost, the exported repository lists one version under
/// the repository that named it. `b` takes `lib:2` over the `[1,4)` of
/// `mid`, which `r2` lists 1, 2 and 3 for, so the export lists 2 there. Once
/// `a`, whose `[1,3)` took 1 from `r1`, reads `r2` too, `mvn -o` gives it
/// `lib:2`.
#[test]
fn a_range_is_offered_what_a_range_that_lost_leaves_listed_in_a_repository_it_reads() {
    let range = dependency("lib", "[1,3)");
    let on_mid = [dependency("lib", "2"), dependency("mid", "1")].concat();
    let mut files = vec![
        ("pom.xml".to_string(), LISTING_ROOT.to_string()),
        (
            "a/pom.xml".to_string(),
            listing_module("a", &["r1"], &range),
        ),
        (
            "b/pom.xml".to_string(),
            listing_module("b", &["r2"], &on_mid),
        ),
    ];
    let mut r2 = vec![listing("lib", &["1", "2", "3"])];
    for version in ["1", "2", "3"] {
        r2.extend(release("lib", version, ""));
    }
    r2.extend(release(
        "mid",
        "1",
        &dependencies(&[dependency("lib", "[1,4)")]),
    ));
    let r1 = (release("lib", "1", "").into_iter()).chain([listing("lib", &["1"])]);
    for (id, published) in [("r1", r1.collect::<Vec<_>>()), ("r2", r2)] {
        files.extend(
            (published.into_iter())
                .map(|(path, text)| (path.replacen("repository/", &format!("{id}/"), 1), text)),
        );
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        assert_success(&frozen_from(&project, home), "unchanged");
    }
    let both = listing_module("a", &["r1", "r2"], &range);
    fs::write(project.root().join("a/pom.xml"), both).unwrap();
    for home in [project.home(), empty.path()] {
        let frozen = frozen_from(&project, home);
        assert_status(&frozen, 7, "a reads r2 too");
        assert!(text(&frozen).contains("1 -> 2 (in a)"), "{}", text(&frozen));
    }
}

/// `a` takes `x:1` for `[1,2)` and `b` takes `x:2` for `[2,3)`, so the
/// export lists both. A test-jar of `x` that `a` then declares as `[1,3)`
/// takes 2 from that list, as `mvn -o` does, and not the 1 `a` recorded
/// for its other range.
#[test]
fn a_new_range_takes_no_version_another_use_of_the_module_recorded() {
    let tests = |version: &str| {
        dependency("x", version).replace(
            "</version>",
            "</version><type>test-jar</type><scope>test</scope>",
        )
    };
    let module =
        |name: &str, dependencies: &str| listing_module(name, &["repository"], dependencies);
    let a = |test_jar: &str| {
        module(
            "a",
            &format!("{}{}", dependency("x", "[1,2)"), tests(test_jar)),
        )
    };
    let mut files = vec![
        ("pom.xml".to_string(), LISTING_ROOT.to_string()),
        ("a/pom.xml".to_string(), a("1")),
        (
            "b/pom.xml".to_string(),
            module("b", &dependency("x", "[2,3)")),
        ),
        listing("x", &["1", "2"]),
    ];
    for version in ["1", "2"] {
        files.extend(release("x", version, ""));
        let jar = format!("x {version} tests");
        let path = format!("repository/org/test/x/{version}/x-{version}-tests.jar");
        files.push((
            format!("{path}.sha256"),
            crate::common::sha256_hex(jar.as_bytes()),
        ));
        files.push((path, jar));
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    assert_success(&frozen_from(&project, project.home()), "unchanged");
    fs::write(project.root().join("a/pom.xml"), a("[1,3)")).unwrap();
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        let frozen = frozen_from(&project, home);
        assert_status(&frozen, 7, "the test-jar is a range");
        assert!(text(&frozen).contains("1 -> 2 (in a)"), "{}", text(&frozen));
    }
}

/// A repository manager declared under two ids, one for snapshots and one
/// for releases, lists a range's version once, at its URL, for both.
#[test]
fn a_range_is_replayed_for_each_id_of_one_repository_url() {
    for ids in [["snaps", "rels"], ["rels", "snaps"]] {
        let repositories: String = ids
            .map(|id| {
                let (releases, snapshots) = (id == "rels", id == "snaps");
                format!(
                    "<repository><id>{id}</id><url>file://${{project.basedir}}/repository/</url>\
                     <releases><enabled>{releases}</enabled></releases>\
                     <snapshots><enabled>{snapshots}</enabled></snapshots></repository>"
                )
            })
            .concat();
        let root = format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>app</artifactId><version>1</version><repositories>{repositories}\
             </repositories><dependencies>{}</dependencies></project>",
            dependency("x", "[1,2)")
        );
        let listed = listing("x", &["1", "1.5-SNAPSHOT"]);
        let mut files = vec![("pom.xml".to_string(), root), listed];
        files.extend(release("x", "1", ""));
        files.extend(snapshot_build("x", "1.5", "20260101.000000-1", ""));
        let files: Vec<_> = (files.iter())
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let project = Project::with(&files);
        assert_success(&project.raeva(&["sync", "--offline"]), &format!("{ids:?}"));
        // Only `snaps` offers the snapshot, which the range takes.
        let lock = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
        assert!(
            lock.contains("timestamp = \"20260101.000000\""),
            "{ids:?}: {lock}"
        );
        let empty = tempfile::TempDir::new().unwrap();
        for home in [project.home(), empty.path()] {
            assert_success(&frozen_from(&project, home), &format!("{ids:?}"));
        }
    }
}

/// `core` takes its parent `base` from the repository for `[1,3)`, and
/// `app` depends on `core`. The model of `core` that `app` builds takes
/// the parent `core` recorded, as `core`'s own does, and reads no list:
/// the check passes once the repository lists 2 no more.
#[test]
fn a_reactor_dependency_s_parent_range_is_replayed() {
    let repository = "<repositories><repository><id>project-local</id>\
                      <url>file://${project.basedir}/../repository/</url></repository>\
                      </repositories>";
    let core = format!(
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
         <artifactId>base</artifactId><version>[1,3)</version><relativePath/></parent>\
         <artifactId>core</artifactId><version>1</version>{repository}</project>"
    );
    let app = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version>{repository}\
         <dependencies>{}</dependencies></project>",
        dependency("core", "1")
    );
    let root = LISTING_ROOT.replace(
        "<module>a</module><module>b</module>",
        "<module>core</module><module>app</module>",
    );
    let mut files = vec![
        ("pom.xml".to_string(), root),
        ("core/pom.xml".to_string(), core),
        ("app/pom.xml".to_string(), app),
        listing("base", &["1", "2"]),
    ];
    for version in ["1", "2"] {
        files.extend(release("base", version, POM_PACKAGING));
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    // The parent's versions are listed where Maven lists them.
    fs::write(
        project.root().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"central\"\nurl = \"{}\"\n",
            url::Url::from_directory_path(project.root().join("repository")).unwrap()
        ),
    )
    .unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    publish_files(&project, vec![listing("base", &["1"])]);
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        assert_success(&frozen_from(&project, home), "2 no longer listed");
    }
}

const RELOCATED_TO_NEW: &str = "<distributionManagement><relocation><artifactId>new</artifactId>\
     </relocation></distributionManagement>";

fn project_local(body: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories>{body}</project>"
    )
}

fn exported_list(project: &Project, artifact: &str) -> String {
    let m2 = tempfile::tempdir().expect("m2");
    let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
    assert_status(&output, 0, "export");
    let list = format!("org/test/{artifact}/maven-metadata-project-local.xml");
    fs::read_to_string(m2.path().join(list)).unwrap_or_default()
}

/// The repository lists `old` 2 alone, and `bridge` depends on `old:1`,
/// which relocates and loses to `old:2`. The lock pins the POM of `old:1`
/// for `bridge`, not for the range, so neither a replay nor the export
/// lists it: a list that named 1 would give the range a version to read
/// that the repository never offered it.
#[test]
fn a_range_is_not_offered_a_version_pinned_for_another_dependency() {
    let dependencies = format!(
        "<dependencies>{}{}</dependencies>",
        dependency("old", "[1,3)"),
        dependency("bridge", "1")
    );
    let mut files = vec![
        ("pom.xml".to_string(), project_local(&dependencies)),
        listing("old", &["2"]),
    ];
    files.extend(release("old", "1", RELOCATED_TO_NEW));
    files.extend(release("old", "2", ""));
    files.extend(release("new", "1", ""));
    let on_old = format!("<dependencies>{}</dependencies>", dependency("old", "1"));
    files.extend(release("bridge", "1", &on_old));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        assert_success(&frozen_from(&project, home), "unchanged");
    }
    let list = exported_list(&project, "old");
    assert!(list.contains("<version>2</version>"), "{list}");
    assert!(!list.contains("<version>1</version>"), "{list}");
}

/// A range takes `old:2` from the repository over the reactor's `old:1`,
/// and `old:2` relocates to `new:3`. The lock records that the list named
/// 2, so a frozen check takes it again and not the reactor's module.
#[test]
fn a_range_that_takes_a_relocating_version_over_a_reactor_module_is_replayed() {
    let relocated = RELOCATED_TO_NEW.replace("</artifactId>", "</artifactId><version>3</version>");
    let mut files = plain_reactor(&[("old", String::new()), ("app", dependency("old", "[1,4)"))]);
    files.push(listing("old", &["2"]));
    files.extend(release("old", "2", &relocated));
    files.extend(release("new", "3", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    let lock = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    assert!(lock.contains("org.test:new:3\\tjar"), "{lock}");
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        assert_success(&frozen_from(&project, home), "unchanged");
    }
}

/// `old:[1,3)` takes `old:2`, which relocates to `new:2`, beside the
/// `tests` jar of `old:1`. The export lists the 2 the range took, whose
/// POM it writes, and not the 1 the classified jar holds, whose plain jar
/// no build takes.
#[test]
fn export_lists_the_relocating_version_a_range_took_beside_a_classified_jar() {
    let classified =
        dependency("old", "1").replace("</version>", "</version><classifier>tests</classifier>");
    let dependencies = format!(
        "<dependencies>{classified}{}</dependencies>",
        dependency("old", "[1,3)")
    );
    let mut files = vec![
        ("pom.xml".to_string(), project_local(&dependencies)),
        listing("old", &["1", "2"]),
    ];
    files.extend(release("old", "1", ""));
    let jar = "old 1 tests".to_string();
    let path = "repository/org/test/old/1/old-1-tests.jar".to_string();
    files.push((
        format!("{path}.sha256"),
        crate::common::sha256_hex(jar.as_bytes()),
    ));
    files.push((path, jar));
    files.extend(release("old", "2", RELOCATED_TO_NEW));
    files.extend(release("new", "2", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    assert_success(&frozen_from(&project, project.home()), "unchanged");
    let list = exported_list(&project, "old");
    assert!(list.contains("<version>2</version>"), "{list}");
}

/// `lib:1` loses to `lib:2` and imports the BOM `rules:1-SNAPSHOT`, whose
/// build the lock does not pin. `mvn -o` fails on a POM whose BOM is
/// missing and only warns of a missing POM, so the export leaves out
/// `lib:1`'s.
#[test]
fn export_writes_a_lost_pom_only_with_the_boms_it_imports() {
    let import = dependency("rules", "1-SNAPSHOT").replace(
        "</version>",
        "</version><type>pom</type><scope>import</scope>",
    );
    let managed = format!(
        "<dependencyManagement><dependencies>{import}</dependencies></dependencyManagement>"
    );
    let dependencies = format!(
        "<dependencies>{}{}</dependencies>",
        dependency("lib", "2"),
        dependency("bridge", "1")
    );
    let mut files = vec![("pom.xml".to_string(), project_local(&dependencies))];
    files.extend(release("lib", "2", ""));
    files.extend(release("lib", "1", &managed));
    let on_lib = format!("<dependencies>{}</dependencies>", dependency("lib", "1"));
    files.extend(release("bridge", "1", &on_lib));
    files.extend(snapshot_build(
        "rules",
        "1",
        "20240101.000000-1",
        POM_PACKAGING,
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    assert_success(&project.raeva(&["sync", "--offline"]), "sync");
    let m2 = tempfile::tempdir().expect("m2");
    let output = project.raeva(&["export-m2", "--m2-path", m2.path().to_str().unwrap()]);
    assert_status(&output, 0, "export");
    assert!(m2.path().join("org/test/lib/2/lib-2.pom").exists());
    let rules = m2.path().join("org/test/rules/1-SNAPSHOT");
    let bom = rules.exists() && fs::read_dir(&rules).unwrap().count() > 0;
    assert!(bom || !m2.path().join("org/test/lib/1/lib-1.pom").exists());
}

/// A sync that cannot write a lock its own frozen check would pass says so.
/// Where its replay of the versions the ranges took gives another result,
/// or fails, it names the module, the versions held and what differs,
/// exits 5 and leaves raeva.lock as it was. The test hook holds `w`, whose
/// range took `2`, at `1`, and then at `2.5`, which no repository has.
#[test]
fn a_sync_whose_replay_gives_another_result_says_so_and_writes_nothing() {
    let files = lower_version_files("3.9", &[], "", "");
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    for (held, differs) in [("1", "2 -> 1"), ("2.5", "org.test:w:2.5")] {
        let project = Project::with(&files);
        let hook = format!("org.test:w={held}");
        let env = [(rv_config::REPLAYED_RANGE_TEST_ENV, hook.as_str())];
        let lock_path = project.root().join("raeva.lock");
        let refused = |case: &str| {
            let output = project.raeva_with(&env, &["sync", "--offline"]);
            let text = text(&output);
            assert_status(&output, 5, &format!("{case}, held at {held}"));
            assert!(!text.contains("internal error"), "{case}: {text}");
            for part in ["pom.xml", "org.test:w 2", "raeva sync --frozen", differs] {
                assert!(
                    text.contains(part),
                    "{case}, held at {held}: {part} in {text}"
                );
            }
            let output = project.raeva_with(&env, &["--json", "sync", "--offline"]);
            assert_status(&output, 5, &format!("{case}, held at {held}, --json"));
            let json: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["code"], "UNREPLAYED_LOCK", "{case}, held at {held}");
        };
        refused("no lock");
        assert!(!lock_path.exists(), "held at {held}");
        assert_success(&project.raeva(&["sync", "--offline"]), "sync");
        let written = fs::read_to_string(&lock_path).unwrap();
        let deps = [dependency("lib", "1.0"), dependency("w", "[1,3)")];
        publish_files(&project, vec![("pom.xml".to_string(), range_root(&deps))]);
        refused("a lock and an edited POM");
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
    }
}

/// A BOM raeva.lock marks lost, as only `lib:1`, which lost mediation,
/// imports it, is pinned all the same. Once the root imports it too and a
/// repository serves it with other bytes, a frozen check reports the
/// mismatch with the pin, in this home and in an empty one, and not a BOM
/// no repository has.
#[test]
fn a_lost_bom_the_root_imports_since_with_other_bytes_is_a_pin_mismatch() {
    let managed = |dependency: &str| {
        format!(
            "<dependencyManagement><dependencies>{dependency}</dependencies>\
             </dependencyManagement>"
        )
    };
    let import = managed(&dependency("rules", "1").replace(
        "</version>",
        "</version><type>pom</type><scope>import</scope>",
    ));
    let root = range_root(&[dependency("lib", "2"), dependency("bridge", "1")]);
    let mut files = vec![("pom.xml".to_string(), root.clone())];
    files.extend(release("lib", "2", ""));
    files.extend(release(
        "bridge",
        "1",
        &dependencies(&[dependency("lib", "1")]),
    ));
    files.extend(release("lib", "1", &import));
    files.extend(release(
        "rules",
        "1",
        &format!("{POM_PACKAGING}{}", managed(&dependency("unused", "1"))),
    ));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock = rv_lock::Lockfile::read(&project.root().join("raeva.lock")).unwrap();
    assert!(lock.platforms[0].support_poms["org.test:rules:1"].lost);

    let imports = root.replacen("<dependencies>", &format!("{import}<dependencies>"), 1);
    publish_files(&project, vec![("pom.xml".to_string(), imports)]);
    assert_success(&project.raeva(&["sync", "--frozen"]), "the root imports");
    publish_files(
        &project,
        release(
            "rules",
            "1",
            &format!("{POM_PACKAGING}{}", managed(&dependency("lib", "1"))),
        ),
    );
    let empty = tempfile::TempDir::new().unwrap();
    for home in [project.home(), empty.path()] {
        let frozen = crate::common::raeva_command(&project.root(), home)
            .args(["sync", "--frozen"])
            .output()
            .unwrap();
        let case = format!("home {}", home.display());
        assert_status(&frozen, 7, &case);
        let text = text(&frozen);
        assert!(text.contains("checksum mismatch"), "{case}: {text}");
        assert!(text.contains("the raeva.lock pin"), "{case}: {text}");
    }
}

/// A plain sync reuses only the check of the same raeva build: another
/// build of the same version checks once, which then counts for it.
#[test]
fn a_plain_sync_checks_again_under_another_build_of_raeva() {
    let project = ranged_project();
    let copied = (project.home()).join(format!("raeva copy{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_raeva"), &copied).unwrap();
    let written = fs::read_to_string(project.root().join("raeva.lock")).unwrap();
    for (run, resolves) in [
        ("this build", false),
        ("the copy", true),
        ("the copy again", false),
    ] {
        let base = crate::common::raeva_command(&project.root(), project.home());
        let mut command = std::process::Command::new(match run {
            "this build" => base.get_program(),
            _ => copied.as_os_str(),
        });
        for (name, value) in base.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command.current_dir(project.root());
        let sync = (command.args(base.get_args()).args(["sync", "--offline"]))
            .output()
            .unwrap();
        assert_success(&sync, run);
        assert_eq!(
            text(&sync).contains("Resolving"),
            resolves,
            "{run}: {}",
            text(&sync)
        );
        assert_eq!(
            fs::read_to_string(project.root().join("raeva.lock")).unwrap(),
            written,
            "{run}"
        );
    }
}

/// A plain sync that keeps a lock leaves one a frozen check passes. A lock
/// edited alone, which that check refuses, is written again from the
/// choices it records: the range stays at the version it took though a
/// newer one is listed, the sync names what it changed, and the frozen
/// check then passes. A second sync finds it checked and writes nothing.
#[test]
fn a_plain_sync_writes_again_a_lock_a_frozen_check_refuses() {
    use rv_lock::{LockPlatform, Lockfile};

    let project = ranged_project();
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    publish_files(&project, ext_releases(&["1.1"]));
    publish_files(&project, vec![ext_listing(&["1.0", "1.1"])]);
    let lock = Lockfile::read(&lock_path).unwrap();
    type Edit = fn(&mut LockPlatform);
    let edits: [(&str, Edit); 2] = [
        ("a dropped dependency", |platform| {
            platform.artifacts.retain(|row| !is_lib(&row.coordinate));
            (platform.modules[0].packages).retain(|package| !is_lib(&package.coordinate));
        }),
        ("another scope", |platform| {
            for package in &mut platform.modules[0].packages {
                if is_lib(&package.coordinate) {
                    package.scope = rv_lock::Scope::Test;
                    package.direct_scope = package.direct_scope.map(|_| rv_lock::Scope::Test);
                }
            }
        }),
    ];
    for (edit, change) in edits {
        let mut edited = lock.clone();
        change(&mut edited.platforms[0]);
        edited.write_atomic(&lock_path).unwrap();
        assert_status(&project.raeva(&["sync", "--frozen"]), 7, edit);
        let sync = project.raeva(&["sync"]);
        assert_success(&sync, edit);
        assert!(text(&sync).contains("lib"), "{edit}: {}", text(&sync));
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{edit}");
        // The repairing sync recorded its check, which the next one reuses.
        let again = project.raeva(&["sync"]);
        assert_success(&again, edit);
        assert!(
            text(&again).contains("up to date") && !text(&again).contains("Resolving"),
            "{edit}: {}",
            text(&again)
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), written, "{edit}");
        assert_success(&project.raeva(&["sync", "--frozen"]), edit);
    }
}

/// A lock that pins, unmarked, the POM of a version below the one a
/// managed range took, as an earlier raeva wrote it, is one the reader
/// accepts and a frozen check refuses. A plain sync writes it without the
/// row, as its own choices resolve, and the frozen check then passes.
#[test]
fn a_plain_sync_drops_a_lower_version_pin_an_earlier_lock_kept() {
    let managed = |dependency: &str| {
        format!(
            "<dependencyManagement><dependencies>{dependency}</dependencies>\
             </dependencyManagement>"
        )
    };
    let import = managed(&dependency("bom", "1").replace(
        "</version>",
        "</version><type>pom</type><scope>import</scope>",
    ));
    let lib2 = "<dependency><groupId>org.test</groupId><artifactId>lib2</artifactId></dependency>";
    let root = range_root(&[lib2.to_string()]).replacen(
        "<dependencies>",
        &format!("{import}<dependencies>"),
        1,
    );
    let mut files = vec![("pom.xml".to_string(), root)];
    files.extend(release(
        "bom",
        "1",
        &format!("{POM_PACKAGING}{}", managed(&dependency("lib2", "[1,2)"))),
    ));
    files.extend(release("lib2", "1", ""));
    files.extend(release("lib2", "1.5", ""));
    files.push(listing("lib2", &["1", "1.5"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    assert!(!written.contains("org.test:lib2:1\n"), "{written}");

    let mut lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    let platform = &mut lock.platforms[0];
    let origin = platform.support_poms["org.test:bom:1"].repo_url.clone();
    let pom = fs::read(project.root().join("repository/org/test/lib2/1/lib2-1.pom")).unwrap();
    let pin = rv_lock::SupportPom::new(origin, rv_maven_types::Sha256::from_bytes(&pom));
    (platform.support_poms).insert("org.test:lib2:1".to_string(), pin);
    (platform.modules[0].support_poms).push("org.test:lib2:1".to_string());
    lock.write_atomic(&lock_path).unwrap();
    assert_ne!(fs::read_to_string(&lock_path).unwrap(), written);

    let frozen = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_status(&frozen, 7, "the earlier lock");
    let refused = text(&frozen);
    assert!(refused.contains("org.test:lib2:1"), "{refused}");
    assert!(refused.contains("Run 'raeva sync' and"), "{refused}");
    let sync = project.raeva(&["sync", "--offline"]);
    assert_success(&sync, "a plain sync");
    assert!(
        text(&sync).contains("updated raeva.lock"),
        "{}",
        text(&sync)
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
    assert_success(&project.raeva(&["sync", "--frozen", "--offline"]), "frozen");
}

/// An export of several sections into a volume that keeps names apart
/// writes two artifacts whose names differ only in letter case: only the
/// plan of a repository, which may be rebuilt anywhere, refuses them.
#[cfg(target_os = "linux")]
#[test]
fn an_export_of_sections_keeps_names_that_differ_in_case_where_the_volume_does() {
    let pom = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>project-local</id><url>file://${{project.basedir}}/repository/</url>\
         </repository></repositories><dependencies>{}{}</dependencies></project>",
        dependency("Foo", "1.0"),
        dependency("foo", "1.0")
    );
    let mut files = vec![("pom.xml".to_string(), pom)];
    files.extend(release("Foo", "1.0", ""));
    files.extend(release("foo", "1.0", ""));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::with(&files);
    let both = "linux-x86_64,windows-x86_64";
    assert_success(
        &project.raeva(&["sync", "--offline", "--platforms", both]),
        "sync of two platforms",
    );
    let m2 = project.root().join("m2");
    let m2 = m2.to_str().unwrap();
    let export = project.raeva(&["export-m2", "--platforms", both, "--m2-path", m2]);
    assert_success(&export, "export of both sections");
    for artifact in ["Foo", "foo"] {
        let jar = format!("{m2}/org/test/{artifact}/1.0/{artifact}-1.0.jar");
        assert!(std::path::Path::new(&jar).is_file(), "{jar}");
    }
    let plan = project.raeva(&["export-m2", "--platforms", both, "--plan-json"]);
    assert_status(&plan, 3, "a plan of both");
    let said = crate::common::stderr(&plan);
    assert!(said.contains("--m2-path in place of --plan-json"), "{said}");
}

/// A row's recorded origin moved to a repository only another module
/// declares is drift: Maven builds the module that reads the file offline
/// only from a repository it searches, and the export labels the file with
/// the other one's id.
#[test]
fn a_row_moved_to_a_repository_its_module_does_not_search_is_drift() {
    let module = |name: &str, repository: &str, dependencies: &str| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version></parent>\
             <artifactId>{name}</artifactId><repositories><repository><id>{repository}</id>\
             <url>file://${{project.basedir}}/../{repository}/</url></repository>\
             </repositories><dependencies>{dependencies}</dependencies></project>"
        )
    };
    let mut files = vec![
        (
            "pom.xml".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules><module>mod-a</module><module>mod-b</module></modules></project>"
                .to_string(),
        ),
        (
            "mod-a/pom.xml".to_string(),
            module("mod-a", "repo-a", &dependency("dep", "1.0")),
        ),
        ("mod-b/pom.xml".to_string(), module("mod-b", "repo-b", "")),
        ("repo-b/.keep".to_string(), String::new()),
    ];
    for (path, text) in release("dep", "1.0", "") {
        files.push((path.replacen("repository/", "repo-a/", 1), text));
    }
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = synced_with_an_empty_central(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let moved = written.replace("repo_url = \"./repo-a/\"", "repo_url = \"./repo-b/\"");
    assert_ne!(moved, written);
    fs::write(&lock_path, moved).unwrap();
    let frozen = project.raeva(&["sync", "--frozen", "--offline"]);
    assert_status(&frozen, 7, "frozen with the origin moved");
    let said = crate::common::stderr(&frozen);
    assert!(said.contains("org.test:dep:1.0"), "{said}");
    let empty = tempfile::TempDir::new().unwrap();
    let frozen = run_raeva(
        &project.root(),
        empty.path(),
        &["sync", "--frozen", "--offline"],
    );
    assert_status(
        &frozen,
        7,
        "frozen with the origin moved, from an empty home",
    );
    fs::write(&lock_path, written).unwrap();
    assert_success(
        &project.raeva(&["sync", "--frozen", "--offline"]),
        "frozen as written",
    );
}

/// A command that reads the lock as written, where the POMs and
/// configuration match it, does not call its pins up to date.
#[test]
fn a_report_of_a_hand_edited_lock_does_not_call_it_up_to_date() {
    let project = ranged_project();
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let lock = rv_lock::Lockfile::read(&lock_path).unwrap();
    let digest = lock.platforms[0].artifacts[0].checksums[0]
        .hex()
        .to_string();
    fs::write(&lock_path, written.replace(&digest, &"0".repeat(64))).unwrap();
    for args in [
        &["export-checksums", "--offline"][..],
        &["sbom", "--offline"],
    ] {
        let output = project.raeva(args);
        assert_success(&output, &format!("{args:?}"));
        let said = text(&output);
        assert!(
            !said.contains("up to date") && said.contains("not resolved again"),
            "{args:?}: {said}"
        );
    }
    assert_status(
        &project.raeva(&["sync", "--frozen", "--offline"]),
        7,
        "frozen",
    );
}

/// A range version spelled otherwise by hand in one module gives the
/// export two spellings of one version, which a repository's lists can
/// give too; the refusal also says that `sync --update` rewrites an edited
/// lock.
#[test]
fn an_export_of_a_range_version_respelled_by_hand_offers_a_sync() {
    let mut files = plain_reactor(&[
        ("a", dependency("lib", "[1,2)")),
        ("b", dependency("lib", "[1,2)")),
    ]);
    files.extend(release("lib", "1.5", ""));
    files.push(listing("lib", &["1.5"]));
    let files: Vec<_> = (files.iter())
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let project = Project::synced_with(&files);
    let lock_path = project.root().join("raeva.lock");
    let written = fs::read_to_string(&lock_path).unwrap();
    let recorded = "org.test:lib\\t1.5\\t";
    assert_eq!(written.matches(recorded).count(), 2, "{written}");
    let edited = written.replacen(recorded, "org.test:lib\\t1.5.0\\t", 1);
    fs::write(&lock_path, edited).unwrap();
    let m2 = tempfile::TempDir::new().unwrap();
    let m2 = m2.path().to_str().unwrap();
    let output = project.raeva(&["--json", "export-m2", "--offline", "--m2-path", m2]);
    assert_status(&output, 3, "export-m2 of a respelled range version");
    let failed = envelope(&output);
    assert!(
        failed["error"].to_string().contains("compare equal"),
        "{failed}"
    );
    let hints = failed["hints"].to_string();
    assert!(
        hints.contains("edited by hand, run 'raeva sync --update' to rewrite it"),
        "{failed}"
    );
    assert_success(
        &project.raeva(&["sync", "--update", "--offline"]),
        "sync --update",
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), written);
}

#[test]
fn try_previews_ci_platforms_and_repeats_maven_options_in_both_suggestions() {
    let project = Project::synced();
    let flags = [
        "try",
        "--offline",
        "--platforms",
        "linux-x86_64,macos-aarch64",
    ];
    let output = project.raeva(&[&flags[..], &["--json"]].concat());
    assert_success(&output, "CI platform preview");
    assert_eq!(
        envelope(&output)["data"]["targets"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let output = project.raeva(&[&flags[..], &["-Ddemo=private-value"]].concat());
    assert_success(&output, "preview with properties");
    let advice = text(&output);
    assert!(!advice.contains("private-value"));
    assert_eq!(
        advice
            .matches("-Ddemo=<value> --platforms linux-x86_64,macos-aarch64")
            .count(),
        2,
        "{advice}"
    );
}

#[test]
fn try_previews_the_pom_without_creating_or_replacing_project_files() {
    let project = Project::synced();
    let root = project.root();
    let pom = fs::read(root.join("pom.xml")).unwrap();
    let lock = root.join("raeva.lock");
    fs::remove_file(&lock).unwrap();
    let preview = project.raeva(&["try", "--offline", "--json"]);
    assert_success(&preview, "preview");
    let reply = envelope(&preview);
    assert_eq!(reply["success"], true);
    assert_eq!(reply["data"]["targets"][0]["modules"], 1);
    assert_eq!(reply["data"]["targets"][0]["packages"], 1);
    assert_eq!(reply["data"]["targets"][0]["direct"], 1);
    assert!(!lock.exists());
    assert!(!root.join("raeva.toml").exists());

    fs::write(&lock, "unfinished lock").unwrap();
    let preview = project.raeva(&["--offline", "try"]);
    assert_success(&preview, "preview with an existing lock");
    assert!(text(&preview).contains("raeva sync"));
    assert_eq!(fs::read(&lock).unwrap(), b"unfinished lock");
    assert_eq!(fs::read(root.join("pom.xml")).unwrap(), pom);
    assert!(!root.join("raeva.toml").exists());
}
