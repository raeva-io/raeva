//! `raeva lock diff --check`: a pull request's lock against the base
//! branch's, under the base branch's policy, with nothing on the network.

use std::fs;
use std::path::Path;
use std::process::Output;

use serde_json::Value;
use tempfile::TempDir;

use crate::common::{
    assert_status, assert_success, envelope, pom, raeva_command, run_raeva, sha256_hex,
    write_with_sha256,
};
use crate::offline_project::Project;

/// A port nothing listens on, which no server takes while it lives.
fn dead_address() -> rv_test_support::net::RefusingPort {
    rv_test_support::net::RefusingPort::bind()
}

/// `raeva lock diff --check` in `root` with `args`, where every repository,
/// Maven Central and any proxy are an address nothing listens on.
fn check(root: &Path, home: &Path, args: &[&str]) -> Output {
    let (proxy, central) = (dead_address(), dead_address());
    let dead = format!("http://{}", proxy.addr());
    let mut command = raeva_command(root, home);
    command
        .current_dir(root)
        .env(rv_repo::CENTRAL_TEST_ENV, central.addr().to_string())
        .env("HTTP_PROXY", &dead)
        .env("HTTPS_PROXY", &dead)
        .env("ALL_PROXY", &dead)
        .args(["lock", "diff", "--check"])
        .args(args);
    command.output().expect("run raeva")
}

fn check_json(root: &Path, home: &Path, args: &[&str]) -> (Output, Value) {
    let (proxy, central) = (dead_address(), dead_address());
    let dead = format!("http://{}", proxy.addr());
    let output = raeva_command(root, home)
        .current_dir(root)
        .env(rv_repo::CENTRAL_TEST_ENV, central.addr().to_string())
        .env("HTTP_PROXY", &dead)
        .env("HTTPS_PROXY", &dead)
        .args(["--json", "lock", "diff", "--check"])
        .args(args)
        .output()
        .expect("run raeva");
    let envelope = envelope(&output);
    (output, envelope)
}

/// The violations of `rule` in a check's envelope.
fn violations<'a>(envelope: &'a Value, rule: &str) -> Vec<&'a Value> {
    (envelope["data"]["check"]["violations"]
        .as_array()
        .unwrap()
        .iter())
    .filter(|violation| violation["rule"] == rule)
    .collect()
}

fn coordinates(found: &[&Value]) -> Vec<String> {
    let mut coordinates: Vec<String> = (found.iter())
        .map(|violation| violation["coordinate"].as_str().unwrap().to_string())
        .collect();
    coordinates.sort();
    coordinates.dedup();
    coordinates
}

/// `repository/` and `extra/` of the project, by absolute path, which
/// every module of the reactor reads.
fn repositories(project: &Project) -> String {
    let root = project.root();
    format!(
        "<repositories>\
         <repository><id>project-repo</id><url>file://{0}/repository/</url></repository>\
         <repository><id>extra-repo</id><url>file://{0}/extra/</url></repository>\
         </repositories>",
        root.display()
    )
}

fn dependency(artifact: &str, version: Option<&str>) -> String {
    let version = version.map_or(String::new(), |v| format!("<version>{v}</version>"));
    format!(
        "<dependency><groupId>org.test</groupId><artifactId>{artifact}</artifactId>{version}</dependency>"
    )
}

/// A reactor: the root imports `org.test:bom` at `bom`; `lib` takes `a`'s
/// version from it, `app` depends on `lib`, on `b`, whose POM depends on
/// `t:1`, and on `c` at `c`.
fn reactor(project: &Project, bom: &str, c: &str) {
    let root = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
         <modules><module>lib</module><module>app</module></modules>{}\
         <dependencyManagement><dependencies><dependency><groupId>org.test</groupId>\
         <artifactId>bom</artifactId><version>{bom}</version><type>pom</type>\
         <scope>import</scope></dependency></dependencies></dependencyManagement></project>",
        repositories(project)
    );
    let module = |artifact: &str, deps: &[String]| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion>\
             <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>1</version></parent>\
             <artifactId>{artifact}</artifactId><dependencies>{}</dependencies></project>",
            deps.concat()
        )
    };
    let files = [
        ("pom.xml", root),
        ("lib/pom.xml", module("lib", &[dependency("a", None)])),
        (
            "app/pom.xml",
            module(
                "app",
                &[
                    dependency("lib", Some("1")),
                    dependency("b", Some("1")),
                    dependency("c", Some(c)),
                ],
            ),
        ),
    ];
    for (path, text) in files {
        let path = project.root().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

/// The reactor's project with its libraries published in `repository/`,
/// synced at BOM 1 and `c:1`, its raeva.lock and raeva.toml kept as
/// `base.lock` and `base.toml`, as CI takes them from the base revision.
fn base_project(policy: &str) -> Project {
    let project = Project::with(&[]);
    let publish = |coordinate: &str, body: &str| project.publish(coordinate, body);
    publish("org.test:a:1", "");
    publish(
        "org.test:b:1",
        &format!(
            "<dependencies>{}</dependencies>",
            dependency("t", Some("1"))
        ),
    );
    publish("org.test:t:1", "");
    publish("org.test:c:1", "");
    publish("org.test:c:2", "");
    let managing = |entries: &[String]| {
        format!(
            "<packaging>pom</packaging><dependencyManagement><dependencies>{}\
             </dependencies></dependencyManagement>",
            entries.concat()
        )
    };
    publish("org.test:bom:1", &managing(&[dependency("a", Some("1"))]));
    publish(
        "org.test:bom:2",
        &managing(&[dependency("a", Some("1")), dependency("t", Some("2"))]),
    );
    reactor(&project, "1", "1");
    fs::write(project.root().join("raeva.toml"), policy).unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "base sync");
    let root = project.root();
    fs::copy(root.join("raeva.lock"), root.join("base.lock")).unwrap();
    fs::copy(root.join("raeva.toml"), root.join("base.toml")).unwrap();
    project
}

/// Sync again from scratch, as a pull request that regenerates its lock.
fn resync(project: &Project) {
    fs::remove_file(project.root().join("raeva.lock")).unwrap();
    assert_success(&project.raeva(&["sync", "--offline"]), "pull request sync");
}

/// `a:1` now comes from `extra/` with other bytes.
fn move_and_republish_a(project: &Project) {
    let root = project.root();
    fs::remove_dir_all(root.join("repository/org/test/a/1")).unwrap();
    let dir = root.join("extra/org/test/a/1");
    write_with_sha256(
        &dir.join("a-1.pom"),
        b"<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
          <artifactId>a</artifactId><version>1</version></project>",
    );
    write_with_sha256(&dir.join("a-1.jar"), b"other bytes under the same name");
}

#[test]
fn a_release_file_with_other_bytes_from_another_origin_breaks_both_rules() {
    let project = base_project("");
    move_and_republish_a(&project);
    resync(&project);
    let root = project.root();
    let (output, envelope) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 1, "check");
    assert_eq!(envelope["code"], "LOCK_CHECK_FAILED", "{envelope}");

    let bytes = violations(&envelope, "changed-release-bytes");
    let jar: Vec<_> = (bytes.iter())
        .filter(|violation| violation["coordinate"] == "org.test:a:1:jar")
        .collect();
    assert_eq!(jar.len(), 1, "{envelope}");
    assert_eq!(jar[0]["outcome"], "failed");
    assert_eq!(jar[0]["path"], "org/test/a/1/a-1.jar");
    let new_jar = format!("sha256:{}", sha256_hex(b"other bytes under the same name"));
    assert_eq!(jar[0]["new"], serde_json::json!([new_jar]));
    assert_ne!(jar[0]["old"], jar[0]["new"]);
    let places = jar[0]["places"].as_array().unwrap();
    assert!(
        places.iter().any(|place| place["module"] == "lib/pom.xml"),
        "{places:?}"
    );

    let moved = violations(&envelope, "changed-origin");
    let jar: Vec<_> = (moved.iter())
        .filter(|violation| violation["coordinate"] == "org.test:a:1:jar")
        .collect();
    assert_eq!(jar.len(), 1, "{envelope}");
    assert_eq!(jar[0]["old"], serde_json::json!(["./repository/"]));
    assert_eq!(jar[0]["new"], serde_json::json!(["./extra/"]));
    // The locks are of the host's platform.
    let host = jar[0]["places"][0]["platform"]
        .as_str()
        .unwrap()
        .to_string();
    // `extra/` served no file of the base lock.
    assert!(
        coordinates(&violations(&envelope, "new-origin")).contains(&"org.test:a:1:jar".to_string()),
        "{envelope}"
    );

    let text = check(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&text, 1, "text check");
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(stdout.contains("  a  1, checksum changed\n"), "{stdout}");
    assert!(
        stdout
            .contains("  changed-release-bytes: org.test:a:1:jar\n    file org/test/a/1/a-1.jar\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "  changed-origin: org.test:a:1:jar\n    file org/test/a/1/a-1.jar\n    \
             sha256 {}\n    on {host}: app/pom.xml; lib/pom.xml\n    \
             old ./repository/ (id project-repo)\n    new ./extra/ (id extra-repo)\n",
            sha256_hex(b"other bytes under the same name")
        )),
        "{stdout}"
    );
    // Each heading goes with its body on stdout; stderr has the error and
    // its suggestions alone.
    assert!(stdout.starts_with("Lockfile diff\n"), "{stdout}");
    assert!(stdout.contains("\nLock check\n"), "{stdout}");
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(
        stderr.starts_with("error: lock check failed: 5 violations"),
        "{stderr}"
    );
    assert!(!stderr.contains("Lock check\n"), "{stderr}");

    // With both streams on one pipe, as a CI log has them, the report
    // reads in order: each heading, its body, then the error and its
    // suggestions.
    let log = tempfile::NamedTempFile::new().unwrap();
    // One open file for both, so the two streams share its offset.
    let out = log.reopen().unwrap();
    let err = out.try_clone().unwrap();
    let (proxy, central) = (dead_address(), dead_address());
    let dead = format!("http://{}", proxy.addr());
    let status = raeva_command(&root, project.home())
        .current_dir(&root)
        .env(rv_repo::CENTRAL_TEST_ENV, central.addr().to_string())
        .env("HTTP_PROXY", &dead)
        .env("HTTPS_PROXY", &dead)
        .env("ALL_PROXY", &dead)
        .args(["lock", "diff", "--check", "base.lock", "raeva.lock"])
        .stdout(out)
        .stderr(err)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    let log = fs::read_to_string(log.path()).unwrap();
    let at = |text: &str| {
        (log.find(text)).unwrap_or_else(|| panic!("{text:?} is not in the log: {log}"))
    };
    let order = [
        at("Lockfile diff\n"),
        at("  a  1, checksum changed\n"),
        at("\nLock check\n"),
        at("  changed-release-bytes: org.test:a:1:jar\n"),
        at("violations\n"),
        at("error: lock check failed"),
        at("Suggestions:"),
    ];
    assert!(order.is_sorted(), "{order:?}: {log}");
}

/// The pull request also switches every rule off in its own raeva.toml;
/// the check reads the policy CI took from the base revision, and without
/// `--policy` no raeva.toml at all.
#[test]
fn a_policy_in_the_working_tree_changes_nothing() {
    let project = base_project("[policy]\nallow_origins = ['https://repo.example/maven/']\n");
    move_and_republish_a(&project);
    resync(&project);
    let root = project.root();
    let args = ["--policy", "base.toml", "base.lock", "raeva.lock"];
    let (_, before) = check_json(&root, project.home(), &args);
    fs::write(
        root.join("raeva.toml"),
        "[policy]\noff = ['changed-release-bytes', 'new-origin', 'changed-origin']\n\
         allow_origins = ['./extra/']\n",
    )
    .unwrap();
    // `[policy]` is no input of the lock.
    assert_success(
        &project.raeva(&["sync", "--offline", "--frozen"]),
        "frozen sync with a policy",
    );
    let (output, after) = check_json(&root, project.home(), &args);
    assert_status(&output, 1, "check");
    assert_eq!(before["data"]["check"], after["data"]["check"]);
    assert_eq!(after["data"]["check"]["policy"], "base.toml");
    let (output, default) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 1, "check without a policy");
    assert_eq!(
        default["data"]["check"]["violations"],
        after["data"]["check"]["violations"]
    );
    assert_eq!(default["data"]["check"]["policy"], Value::Null);

    // The same keys in the base's raeva.toml do switch the rules off.
    fs::copy(root.join("raeva.toml"), root.join("base.toml")).unwrap();
    let (output, off) = check_json(&root, project.home(), &args);
    assert_success(&output, "check with the rules off");
    assert_eq!(off["data"]["check"]["rules"], serde_json::json!([]));
}

/// A BOM bump moves a transitive dependency to a version only a new
/// repository has: the violation names the BOM.
#[test]
fn a_transitive_dependency_from_a_new_repository_names_the_bom() {
    let project = base_project("");
    let root = project.root();
    crate::common::publish(&root.join("extra"), "org.test:t:2", "");
    reactor(&project, "2", "1");
    assert_success(&project.raeva(&["sync", "--offline"]), "pull request sync");
    let (output, envelope) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 1, "check");
    let new = violations(&envelope, "new-origin");
    assert_eq!(
        coordinates(&new),
        ["org.test:t:2:jar", "org.test:t:2:pom"],
        "{envelope}"
    );
    for violation in &new {
        assert_eq!(violation["new"], serde_json::json!(["./extra/"]));
        assert_eq!(
            violation["causes"],
            serde_json::json!([{
                "kind": "import", "pom": "org.test:bom",
                "old_versions": ["1"], "new_versions": ["2"],
            }]),
            "{violation}"
        );
        assert!(
            (violation["places"].as_array().unwrap().iter())
                .any(|place| place["module"] == "app/pom.xml"),
            "{violation}"
        );
    }
    assert!(
        violations(&envelope, "changed-release-bytes").is_empty(),
        "{envelope}"
    );
    let text = check(&root, project.home(), &["base.lock", "raeva.lock"]);
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(
        stdout.contains("    via BOM org.test:bom 1 -> 2\n"),
        "{stdout}"
    );
}

/// A version bump to a file of an origin the base lock already reads.
#[test]
fn a_clean_version_bump_passes_and_prints_the_diff() {
    let project = base_project("");
    let root = project.root();
    reactor(&project, "1", "2");
    assert_success(&project.raeva(&["sync", "--offline"]), "pull request sync");
    let text = check(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_success(&text, "check");
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert_eq!(
        stdout,
        "Lockfile diff\n  c  1 -> 2 (in app)\nLock check\n  \
         passed: checked changed-release-bytes, new-origin and changed-origin against the base \
         lock, and found no violation\n"
    );
    let (output, envelope) = check_json(&root, project.home(), &["base.lock"]);
    assert_success(&output, "check against the project lock");
    assert_eq!(
        envelope["data"]["check"]["violations"],
        serde_json::json!([])
    );
    assert_eq!(envelope["data"]["changed"], true);
}

/// A plugin resolved from a stub server on a platform only the new lock
/// records is a new origin there, and the check runs once the server is
/// gone.
#[test]
fn a_plugin_on_a_new_platform_from_a_new_origin_is_reported() {
    let server = rv_test_support::http::StubServer::start(|request| {
        use rv_test_support::http::Response;
        let path = request.path.trim_start_matches('/');
        let (path, sidecar) = match path.strip_suffix(".sha256") {
            Some(path) => (path, true),
            None => (path, false),
        };
        let parts: Vec<&str> = path.split('/').collect();
        let [group @ .., artifact, version, file] = parts.as_slice() else {
            return Response::new(404, "");
        };
        let body: Vec<u8> = if *file == format!("{artifact}-{version}.pom") {
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>{}</groupId>\
                 <artifactId>{artifact}</artifactId><version>{version}</version>\
                 <packaging>maven-plugin</packaging></project>",
                group.join(".")
            )
            .into_bytes()
        } else if *file == format!("{artifact}-{version}.jar") {
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec()
        } else {
            return Response::new(404, "");
        };
        match sidecar {
            true => Response::new(200, sha256_hex(&body)),
            false => Response::new(200, body),
        }
    });
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let root = project.path();
    let url = format!("http://{}/", server.addr());
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>stub</id><url>{url}</url>\
             <mirrorOf>*</mirrorOf></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
    fs::write(
        root.join("pom.xml"),
        pom(
            "app",
            "<packaging>pom</packaging><build><plugins><plugin><groupId>t</groupId>\
             <artifactId>demo-maven-plugin</artifactId><version>1</version><executions>\
             <execution><phase>validate</phase><goals><goal>run</goal></goals></execution>\
             </executions></plugin></plugins></build>",
        ),
    )
    .unwrap();
    let raeva = |args: &[&str]| run_raeva(root, home.path(), args);
    assert_success(
        &raeva(&["sync", "--platforms", "linux-x86_64"]),
        "base sync",
    );
    fs::copy(root.join("raeva.lock"), root.join("base.lock")).unwrap();
    fs::write(root.join("raeva.toml"), "[plugins]\nlock = true\n").unwrap();
    assert_success(
        &raeva(&["sync", "--platforms", "linux-x86_64,macos-aarch64"]),
        "pull request sync",
    );
    let _closed = server.close();
    let (output, envelope) = check_json(root, home.path(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 1, "check");
    assert_eq!(
        envelope["data"]["platforms_added"],
        serde_json::json!(["macos-aarch64"])
    );
    let new = violations(&envelope, "new-origin");
    let jar: Vec<_> = (new.iter())
        .filter(|violation| violation["coordinate"] == "t:demo-maven-plugin:1:jar")
        .collect();
    assert_eq!(jar.len(), 1, "{envelope}");
    // The mirror serves Central, which the lock records.
    assert_eq!(
        jar[0]["new"],
        serde_json::json!(["https://repo.maven.apache.org/maven2/"])
    );
    let places = jar[0]["places"].as_array().unwrap();
    assert!(
        places
            .iter()
            .any(|place| place["platform"] == "macos-aarch64"
                && place["plugin"] == "plugin t:demo-maven-plugin:1"),
        "{places:?}"
    );
}

#[test]
fn schema_11_is_a_baseline_only_and_still_enforces_release_pins() {
    let project = base_project("");
    let root = project.root();
    let path = root.join("base.lock");
    let old = fs::read_to_string(&path).unwrap().replacen(
        "schema_version = 12",
        "schema_version = 11",
        1,
    );
    fs::write(&path, &old).unwrap();
    let check = || check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    let (output, envelope) = check();
    assert_success(&output, "compare to the previous release");
    assert_eq!(envelope["data"]["changed"], false);
    assert_eq!(envelope["data"]["not_written"], serde_json::json!([]));
    assert!(
        envelope["data"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "OLDER_LOCK_BASELINE"),
        "{envelope}"
    );
    let plain = raeva_command(&root, project.home())
        .current_dir(&root)
        .args(["lock", "diff", "base.lock"])
        .output()
        .unwrap();
    assert_success(&plain, "show the migration diff");
    assert!(String::from_utf8_lossy(&plain.stderr).contains("schema 11"));
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("hand edit"));
    let reversed = raeva_command(&root, project.home())
        .current_dir(&root)
        .args(["lock", "diff", "raeva.lock", "base.lock"])
        .output()
        .unwrap();
    assert_status(&reversed, 3, "the new lock must use the current schema");
    move_and_republish_a(&project);
    resync(&project);
    let (output, envelope) = check();
    assert_status(&output, 1, "changed bytes and origin against schema 11");
    for rule in ["changed-release-bytes", "changed-origin"] {
        assert!(
            !violations(&envelope, rule).is_empty(),
            "{rule}: {envelope}"
        );
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), old);
}

#[test]
fn errors_are_not_a_pass() {
    let project = base_project("");
    let root = project.root();
    let home = project.home();
    let code = |args: &[&str]| {
        let (output, envelope) = check_json(&root, home, args);
        (
            output.status.code(),
            envelope["code"].as_str().map(str::to_string),
        )
    };
    let pair = |status: i32, code: &str| (Some(status), Some(code.to_string()));
    assert_eq!(
        code(&["missing.lock", "raeva.lock"]),
        pair(3, "LOCKFILE_MISSING")
    );
    fs::write(root.join("empty.lock"), "").unwrap();
    assert_eq!(
        code(&["empty.lock", "raeva.lock"]),
        pair(3, "LOCKFILE_INVALID")
    );
    let base = fs::read_to_string(root.join("base.lock")).unwrap();
    let schema = format!("schema_version = {}", rv_lock::LOCKFILE_SCHEMA_VERSION);
    assert!(base.contains(&schema));
    // A lock that records no platform pins nothing: every sync records one,
    // with its modules, for a project without dependencies too.
    fs::write(root.join("header.lock"), format!("{schema}\n")).unwrap();
    for args in [["base.lock", "header.lock"], ["header.lock", "base.lock"]] {
        assert_eq!(code(&args), pair(3, "LOCKFILE_INVALID"), "{args:?}");
    }
    // The base lock is not the user's to rewrite: the error names it as
    // the base and says what to compare against instead.
    let (_, envelope) = check_json(&root, home, &["header.lock", "base.lock"]);
    let error = envelope["error"].as_str().unwrap();
    assert!(
        error.contains("the base lock header.lock records no platform"),
        "{envelope}"
    );
    assert_eq!(
        envelope["hints"],
        serde_json::json!([
            "Compare against a base revision or path whose raeva.lock records the project's \
             platforms"
        ]),
        "{envelope}"
    );
    assert!(!error.contains("sync"), "{envelope}");
    let (_, envelope) = check_json(&root, home, &["base.lock", "header.lock"]);
    let error = envelope["error"].as_str().unwrap();
    assert!(
        error.contains("header.lock records no platform"),
        "{envelope}"
    );
    assert!(!error.contains("base lock"), "{envelope}");
    assert_eq!(
        envelope["hints"],
        serde_json::json!([
            "Name as NEW a lock that records the project's platforms, such as the raeva.lock \
             a sync of the project writes"
        ]),
        "{envelope}"
    );
    // The project's own raeva.lock, named as NEW, is the one a sync rewrites.
    let kept = fs::read(root.join("raeva.lock")).unwrap();
    fs::write(root.join("raeva.lock"), format!("{schema}\n")).unwrap();
    let (_, envelope) = check_json(&root, home, &["base.lock", "raeva.lock"]);
    assert_eq!(
        envelope["hints"],
        serde_json::json!(["Run 'raeva sync' and commit raeva.lock"]),
        "{envelope}"
    );
    fs::write(root.join("raeva.lock"), kept).unwrap();
    for version in [
        10, // 11 is readable as a baseline only.
        rv_lock::LOCKFILE_SCHEMA_VERSION + 1,
    ] {
        fs::write(
            root.join("other.lock"),
            base.replace(&schema, &format!("schema_version = {version}")),
        )
        .unwrap();
        let (output, envelope) = check_json(&root, home, &["other.lock", "raeva.lock"]);
        assert_eq!(
            (output.status.code(), envelope["code"].as_str()),
            (Some(3), Some("LOCK_CHECK_SCHEMA")),
            "schema {version}"
        );
        let error = envelope["error"].as_str().unwrap();
        assert!(
            error.starts_with(&format!(
                "the base lock other.lock has schema version {version}"
            )),
            "{envelope}"
        );
    }
    let args = ["--policy", "missing.toml", "base.lock", "raeva.lock"];
    assert_eq!(code(&args).0, Some(3));
    fs::write(root.join("bad.toml"), "[policy]\noff = ['minimum-age']\n").unwrap();
    let args = ["--policy", "bad.toml", "base.lock", "raeva.lock"];
    assert_eq!(code(&args), pair(3, "CONFIG"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = root.join("unreadable.lock");
        fs::copy(root.join("base.lock"), &locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&locked).is_err() {
            // 1 means violations, so an IO error exits 2.
            assert_eq!(code(&["unreadable.lock", "raeva.lock"]), pair(2, "IO"));
        }
    }
    let usage = run_raeva(
        &root,
        home,
        &["lock", "diff", "--policy", "base.toml", "base.lock"],
    );
    assert_status(&usage, 2, "--policy without --check");
}

/// A check that fails for a cause other than a violation, such as a base
/// lock it cannot read, exits 2, which no finding uses, with the cause's
/// code.
#[cfg(unix)]
#[test]
fn a_check_that_cannot_read_its_base_exits_2() {
    use std::os::unix::fs::PermissionsExt;
    let project = Project::synced();
    let root = project.root();
    fs::copy(root.join("raeva.lock"), root.join("base.lock")).unwrap();
    fs::set_permissions(root.join("base.lock"), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(root.join("base.lock")).is_ok() {
        eprintln!("skipped: this user reads a file of mode 000");
        return;
    }
    let (output, envelope) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 2, "a base lock that is a directory");
    assert_eq!(envelope["code"], "IO", "{envelope}");
    assert_eq!(envelope["exit_code"], 2, "{envelope}");
}

/// `[policy]` is checked where raeva.toml is loaded, and only a project's
/// raeva.toml may hold it.
#[test]
fn a_policy_is_refused_where_it_does_not_hold() {
    let project = Project::synced();
    let root = project.root();
    fs::write(root.join("raeva.toml"), "[policy]\noff = ['minimum-age']\n").unwrap();
    let sync = project.raeva(&["--json", "sync", "--offline"]);
    assert_status(&sync, 3, "sync with an invalid policy");
    assert_eq!(envelope(&sync)["code"], "CONFIG");
    fs::remove_file(root.join("raeva.toml")).unwrap();
    fs::write(project.raeva_home().join("config.toml"), "[policy]\n").unwrap();
    let sync = project.raeva(&["--json", "sync", "--offline"]);
    assert_status(&sync, 3, "sync with a user policy");
    assert!(
        envelope(&sync)["error"]
            .as_str()
            .unwrap()
            .contains("[policy] belongs in"),
        "{}",
        envelope(&sync)
    );
}

/// A reactor whose root declares `repository/` and `second/` in `order`:
/// `lib` reads `a`, which both serve with the same bytes, and `e`, which
/// only `second/` has; `web` reads what `reads` lists, from its own
/// repositories first when `own` names some.
fn two_repository_reactor(project: &Project, order: [&str; 2], reads: &[&str], own: &[&str]) {
    let root = project.root();
    let repositories = |names: &[&str]| {
        let entries: String = (names.iter())
            .map(|name| {
                format!(
                    "<repository><id>{name}-repo</id><url>file://{}/{name}/</url></repository>",
                    root.display()
                )
            })
            .collect();
        format!("<repositories>{entries}</repositories>")
    };
    let module = |artifact: &str, repositories: String, deps: &[String]| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion>\
             <parent><groupId>org.test</groupId><artifactId>root</artifactId><version>1</version></parent>\
             <artifactId>{artifact}</artifactId>{repositories}<dependencies>{}</dependencies></project>",
            deps.concat()
        )
    };
    let own = match own {
        [] => String::new(),
        names => repositories(names),
    };
    let reads: Vec<String> = reads.iter().map(|a| dependency(a, Some("1"))).collect();
    let files = [
        (
            "pom.xml",
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                 <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
                 <modules><module>lib</module><module>web</module></modules>{}</project>",
                repositories(&order)
            ),
        ),
        (
            "lib/pom.xml",
            module(
                "lib",
                String::new(),
                &[dependency("a", Some("1")), dependency("e", Some("1"))],
            ),
        ),
        ("web/pom.xml", module("web", own, &reads)),
    ];
    for (path, text) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

/// [`two_repository_reactor`] with `repository/` first and nothing in
/// `web`, synced, its lock kept as `base.lock`.
fn two_repository_base(second: &str) -> Project {
    let project = Project::with(&[]);
    let root = project.root();
    for repository in ["repository", second] {
        crate::common::publish(&root.join(repository), "org.test:a:1", "");
    }
    crate::common::publish(&root.join(second), "org.test:e:1", "");
    two_repository_reactor(&project, ["repository", second], &[], &[]);
    assert_success(&project.raeva(&["sync", "--offline"]), "base sync");
    fs::copy(root.join("raeva.lock"), root.join("base.lock")).unwrap();
    project
}

/// The recorded origins of `artifact`'s row in the lock at `path`.
fn row_origins(path: &Path, artifact: &str) -> (String, Vec<String>) {
    let lock: toml::Value = toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let rows = lock["platforms"][0]["artifacts"].as_array().unwrap();
    let row = (rows.iter())
        .find(|row| row["coordinate"]["artifact"].as_str() == Some(artifact))
        .unwrap();
    let others = row.get("other_repo_urls").map(crate::common::toml_strings);
    (
        row["repo_url"].as_str().unwrap().to_string(),
        others.unwrap_or_default(),
    )
}

/// `web` now reads `a` from `zextra/`, which served `e` to the base lock,
/// while `lib` keeps reading it from `repository/`: the row keeps its
/// `repo_url` and gains an origin the base lock knows, which passes.
#[test]
fn a_known_repository_that_also_serves_a_file_passes() {
    let project = two_repository_base("zextra");
    let root = project.root();
    assert_eq!(
        row_origins(&root.join("base.lock"), "a"),
        ("./repository/".to_string(), vec![])
    );
    two_repository_reactor(&project, ["repository", "zextra"], &["a"], &["zextra"]);
    assert_success(&project.raeva(&["sync", "--offline"]), "pull request sync");
    assert_eq!(
        row_origins(&root.join("raeva.lock"), "a"),
        ("./repository/".to_string(), vec!["./zextra/".to_string()])
    );
    let (output, envelope) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_success(&output, "check");
    assert_eq!(envelope["data"]["changed"], true);
    assert_eq!(
        envelope["data"]["check"]["violations"],
        serde_json::json!([])
    );
}

/// The same change with `extra/`, whose name sorts before `repository/`:
/// the row now names `extra/` as its `repo_url`, and the lock cannot tell
/// that from a switch, so it fails although `lib` still reads
/// `repository/`.
#[test]
fn a_known_repository_that_becomes_the_first_origin_fails() {
    let project = two_repository_base("extra");
    let root = project.root();
    two_repository_reactor(&project, ["repository", "extra"], &["a"], &["extra"]);
    assert_success(&project.raeva(&["sync", "--offline"]), "pull request sync");
    assert_eq!(
        row_origins(&root.join("raeva.lock"), "a"),
        ("./extra/".to_string(), vec!["./repository/".to_string()])
    );
    let (output, envelope) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 1, "check");
    let moved = violations(&envelope, "changed-origin");
    assert_eq!(
        coordinates(&moved),
        ["org.test:a:1:jar", "org.test:a:1:pom"],
        "{envelope}"
    );
    assert_eq!(moved[0]["old"], serde_json::json!(["./repository/"]));
    assert_eq!(
        moved[0]["new"],
        serde_json::json!(["./extra/", "./repository/"])
    );
    assert!(violations(&envelope, "new-origin").is_empty(), "{envelope}");
}

/// The root now lists `extra/` first, so every module reads `a` from it
/// and none from `repository/`: a move to an origin the base lock knows
/// still fails.
#[test]
fn a_file_moved_to_a_known_repository_fails() {
    let project = two_repository_base("zextra");
    let root = project.root();
    two_repository_reactor(&project, ["zextra", "repository"], &[], &[]);
    resync(&project);
    assert_eq!(
        row_origins(&root.join("raeva.lock"), "a"),
        ("./zextra/".to_string(), vec![])
    );
    let (output, envelope) = check_json(&root, project.home(), &["base.lock", "raeva.lock"]);
    assert_status(&output, 1, "check");
    assert_eq!(
        coordinates(&violations(&envelope, "changed-origin")),
        ["org.test:a:1:jar", "org.test:a:1:pom"],
        "{envelope}"
    );
    for violation in violations(&envelope, "changed-origin") {
        assert_eq!(violation["old"], serde_json::json!(["./repository/"]));
        assert_eq!(violation["new"], serde_json::json!(["./zextra/"]));
    }
    assert!(violations(&envelope, "new-origin").is_empty(), "{envelope}");
    assert!(
        violations(&envelope, "changed-release-bytes").is_empty(),
        "{envelope}"
    );
}

/// The gs-maven bump: the module now reads a parent through Maven
/// Central's one name and the plugins through the other, which is no
/// change of origin, and the check says it took the two names as one.
#[test]
fn a_bump_that_reads_a_parent_under_central_s_other_name_passes() {
    let root = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    for (fixture, name) in [
        ("lock-check/gs-maven-base.lock", "base.lock"),
        ("lock-check/gs-maven-bump.lock", "raeva.lock"),
    ] {
        fs::copy(
            rv_test_support::fixtures::path(fixture),
            root.path().join(name),
        )
        .unwrap();
    }
    let text = check(root.path(), home.path(), &["base.lock", "raeva.lock"]);
    assert_success(&text, "check");
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(
        stdout.ends_with(
            "  passed: checked changed-release-bytes, new-origin and changed-origin against the \
             base lock, and found no violation\n  \
             Maven Central's names https://repo1.maven.org/maven2/ and \
             https://repo.maven.apache.org/maven2/ count as one origin\n"
        ),
        "{stdout}"
    );
    let (output, envelope) = check_json(root.path(), home.path(), &["base.lock", "raeva.lock"]);
    assert_success(&output, "check");
    assert_eq!(
        envelope["data"]["check"],
        serde_json::json!({
            "policy": null,
            "rules": ["changed-release-bytes", "new-origin", "changed-origin"],
            "violations": [],
            "central_names": [
                "https://repo1.maven.org/maven2/",
                "https://repo.maven.apache.org/maven2/"
            ],
        })
    );
}

/// A project with the lock-check fixtures `base` as base.lock and `new` as
/// raeva.lock, and the base branch's raeva.toml of the trial as base.toml.
fn fixture_pair(base: &str, new: &str) -> (TempDir, TempDir) {
    let root = TempDir::new().unwrap();
    for (fixture, name) in [(base, "base.lock"), (new, "raeva.lock")] {
        fs::copy(
            rv_test_support::fixtures::path(&format!("lock-check/{fixture}")),
            root.path().join(name),
        )
        .unwrap();
    }
    fs::write(
        root.path().join("base.toml"),
        "[plugins]\nlock = true\n\n[lock]\nmaven = \"3.9.16\"\n",
    )
    .unwrap();
    (root, TempDir::new().unwrap())
}

const CENTRAL_NOTE: &str = "  Maven Central's names https://repo1.maven.org/maven2/ and \
                            https://repo.maven.apache.org/maven2/ count as one origin\n";

const POLICY_SUGGESTION: &str = "The check reads [policy] from base.toml alone, which CI takes \
                                 from the base branch, never from the pull request: an entry \
                                 takes effect once it is merged there";

const ARGS: [&str; 4] = ["--policy", "base.toml", "base.lock", "raeva.lock"];

/// The trial's pull request, which took hiccup from Clojars: each
/// violation names the new file's SHA-256 and the repository id, and the
/// check names the `allow_origins` entry that accepts the origin and where
/// the policy is read from.
#[test]
fn the_clojars_pull_request_names_the_origin_to_allow() {
    let (root, home) = fixture_pair("clojars-base.lock", "clojars-pr.lock");
    let text = check(root.path(), home.path(), &ARGS);
    assert_status(&text, 1, "check");
    let places = "    on linux-x86_64: pom.xml\n    on macos-aarch64: pom.xml\n    \
                  on windows-x86_64: pom.xml\n";
    let support = |name: &str| {
        format!(
            "      {name} (POM), origins https://repo.maven.apache.org/maven2/ -> \
             https://repo.maven.apache.org/maven2/, https://repo1.maven.org/maven2/\n"
        )
    };
    assert_eq!(
        String::from_utf8(text.stdout).unwrap(),
        [
            "Lockfile diff\n",
            "  commons-collections  3.2.1 (added)\n",
            "  hiccup               1.0.5 (added)\n",
            "  clojure              1.2.1 (added)\n",
            "      via hiccup\n",
            "  plugin org.apache.maven.plugins:maven-site-plugin:3.12.1: 2 files changed\n",
            &support("org.apache.commons:commons-parent:9"),
            &support("org.apache:apache:4"),
            "  support POMs (parents, BOMs and versions not taken): 2 added; -v lists them\n",
            "  repository id clojars added for https://repo.clojars.org/\n",
            "Lock check\n",
            "  new-origin: hiccup:hiccup:1.0.5:jar\n",
            "    file hiccup/hiccup/1.0.5/hiccup-1.0.5.jar\n",
            "    sha256 0fd4a7e47461dbdae720b684b197164ebb693bb6358c8e1467ffa787076c07fc\n",
            places,
            "    old none\n",
            "    new https://repo.clojars.org/ (id clojars)\n",
            "  new-origin: hiccup:hiccup:1.0.5:pom\n",
            "    pom hiccup/hiccup/1.0.5/hiccup-1.0.5.pom\n",
            "    sha256 386059d4fe2b5f2297ea9791c2596718333a79000882c39fc99a974843c0e552\n",
            places,
            "    old none\n",
            "    new https://repo.clojars.org/ (id clojars)\n",
            "  2 violations\n",
            "  To accept them, merge this into the base branch's raeva.toml:\n",
            "    [policy]\n",
            "    allow_origins = [\"https://repo.clojars.org/\"]\n",
            "  new-origin: allow_origins admits every file from https://repo.clojars.org/, not \
             only this one\n",
            CENTRAL_NOTE,
        ]
        .concat()
    );
    let stderr = String::from_utf8(text.stderr).unwrap();
    assert!(
        stderr.trim_end().ends_with(&format!(
            "error: lock check failed: 2 violations of the policy\n\n  Suggestions:\n    - \
             {POLICY_SUGGESTION}"
        )),
        "{stderr}"
    );

    let (output, envelope) = check_json(root.path(), home.path(), &ARGS);
    assert_status(&output, 1, "check");
    assert_eq!(envelope["hints"], serde_json::json!([POLICY_SUGGESTION]));
    let place = |platform: &str| serde_json::json!({"platform": platform, "module": "pom.xml", "plugin": null});
    assert_eq!(
        envelope["data"]["check"]["violations"][0],
        serde_json::json!({
            "rule": "new-origin",
            "outcome": "failed",
            "coordinate": "hiccup:hiccup:1.0.5:jar",
            "purl": "pkg:maven/hiccup/hiccup@1.0.5",
            "sha256": "0fd4a7e47461dbdae720b684b197164ebb693bb6358c8e1467ffa787076c07fc",
            "path": "hiccup/hiccup/1.0.5/hiccup-1.0.5.jar",
            "file": "file",
            "old": [],
            "new": ["https://repo.clojars.org/"],
            "places": [place("linux-x86_64"), place("macos-aarch64"), place("windows-x86_64")],
            "causes": [],
            "unshown_difference": false,
            "old_origins": [],
            "new_origins": [{"origin": "https://repo.clojars.org/", "ids": ["clojars"]}],
            "hint": {
                "key": "allow_origins",
                "toml": "[policy]\nallow_origins = [\"https://repo.clojars.org/\"]\n",
                "text": "allow_origins admits every file from https://repo.clojars.org/, not \
                         only this one",
            },
        })
    );
    // One key joins the violations, the diff's changes and the scan.
    let pom = &envelope["data"]["check"]["violations"][1];
    assert_eq!(pom["coordinate"], "hiccup:hiccup:1.0.5:pom");
    assert_eq!(pom["purl"], "pkg:maven/hiccup/hiccup@1.0.5");
    let changes = envelope["data"]["changes"].as_array().unwrap();
    let hiccup: Vec<&Value> = (changes.iter())
        .filter(|change| change["coordinate"] == "hiccup:hiccup:jar")
        .collect();
    assert_eq!(hiccup.len(), 3, "{envelope}");
    assert!(hiccup.iter().all(|change| change["purl"] == pom["purl"]));
    let plugins = &envelope["data"]["plugin_changes"][0];
    assert_eq!(
        plugins["files"][1],
        serde_json::json!({
            "coordinate": "org.apache:apache:pom", "file": "support_pom", "change": "origins",
            "old_version": "4", "new_version": "4",
            "old": "https://repo.maven.apache.org/maven2/",
            "new": "https://repo.maven.apache.org/maven2/, https://repo1.maven.org/maven2/",
        })
    );

    // Without --policy, the footer says what the check applied instead.
    let text = check(root.path(), home.path(), &["base.lock", "raeva.lock"]);
    assert!(
        String::from_utf8_lossy(&text.stderr).trim_end().ends_with(
            "    - No --policy was given, so every rule is on with no exception; pass the base \
             branch's raeva.toml with --policy to apply its [policy]"
        ),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
}

/// The trial's hand-edited digest: both origins are named, and the hint
/// is the `repinned` entry for these bytes.
#[test]
fn changed_bytes_name_both_origins_and_the_entry_that_accepts_them() {
    let (root, home) = fixture_pair("clojars-base.lock", "clojars-base-bytes.lock");
    let text = check(root.path(), home.path(), &ARGS);
    assert_status(&text, 1, "check");
    let old = "0812f284ac5dd0d617461d9a2ab6ac6811137f25122dfffd4788a4871e732d00";
    let new = "0812f284ac5dd0d617461d9a2ab6ac6811137f25122dfffd4788a4871e732d01";
    assert_eq!(
        String::from_utf8(text.stdout).unwrap(),
        [
            "Lockfile diff\n",
            "  commons-text  1.9, checksum changed\n",
            "Lock check\n",
            "  changed-release-bytes: org.apache.commons:commons-text:1.9:jar\n",
            "    file org/apache/commons/commons-text/1.9/commons-text-1.9.jar\n",
            "    on linux-x86_64: pom.xml\n    on macos-aarch64: pom.xml\n    \
             on windows-x86_64: pom.xml\n",
            &format!("    old sha256:{old} from https://repo1.maven.org/maven2/ (id central)\n"),
            &format!("    new sha256:{new} from https://repo1.maven.org/maven2/ (id central)\n"),
            "  1 violation\n",
            "  To accept it, merge this into the base branch's raeva.toml:\n",
            "    [[policy.repinned]]\n",
            "    coordinate = \"org.apache.commons:commons-text:1.9:jar\"\n",
            &format!("    sha256 = \"{new}\"\n"),
            "    reason = \"<why these bytes are accepted>\"\n",
            "  changed-release-bytes: repinned accepts these bytes of \
             org.apache.commons:commons-text:1.9:jar and no others; say in reason why\n",
            CENTRAL_NOTE,
        ]
        .concat()
    );
    let (_, envelope) = check_json(root.path(), home.path(), &ARGS);
    let violation = &envelope["data"]["check"]["violations"][0];
    let central =
        serde_json::json!([{"origin": "https://repo1.maven.org/maven2/", "ids": ["central"]}]);
    assert_eq!(violation["old_origins"], central);
    assert_eq!(violation["new_origins"], central);
    assert_eq!(violation["sha256"], new);
    assert_eq!(
        violation["purl"],
        "pkg:maven/org.apache.commons/commons-text@1.9"
    );
    assert_eq!(violation["hint"]["key"], "repinned");
}

/// A file moved to another known origin: no entry accepts one file's
/// move, and the hint says the only switch turns the rule off for all.
#[test]
fn a_moved_file_names_the_switch_that_turns_the_rule_off() {
    let (root, home) = fixture_pair("clojars-pr.lock", "clojars-pr-moved.lock");
    let text = check(root.path(), home.path(), &ARGS);
    assert_status(&text, 1, "check");
    let places = "    on linux-x86_64: pom.xml\n    on macos-aarch64: pom.xml\n    \
                  on windows-x86_64: pom.xml\n";
    let moved = "    old https://repo1.maven.org/maven2/ (id central)\n    \
                 new https://repo.clojars.org/ (id clojars)\n";
    let hint = "no entry accepts one file's move: take the file from \
                https://repo1.maven.org/maven2/ again, or switch changed-origin off for every \
                file";
    let jar = "0812f284ac5dd0d617461d9a2ab6ac6811137f25122dfffd4788a4871e732d00";
    let pom = "9f9216cfc944dca782e6311d62757fd77164fe67da29b58f015687fa09f44050";
    assert_eq!(
        String::from_utf8(text.stdout).unwrap(),
        [
            "Lockfile diff\n",
            "  commons-text  1.9, origin https://repo1.maven.org/maven2/ -> \
             https://repo.clojars.org/\n",
            "Lock check\n",
            "  changed-origin: org.apache.commons:commons-text:1.9:jar\n",
            "    file org/apache/commons/commons-text/1.9/commons-text-1.9.jar\n",
            &format!("    sha256 {jar}\n"),
            places,
            moved,
            "  changed-origin: org.apache.commons:commons-text:1.9:pom\n",
            "    pom org/apache/commons/commons-text/1.9/commons-text-1.9.pom\n",
            &format!("    sha256 {pom}\n"),
            places,
            moved,
            "  2 violations\n",
            "  To accept them, merge this into the base branch's raeva.toml:\n",
            "    [policy]\n",
            "    off = [\"changed-origin\"]\n",
            &format!("  changed-origin: {hint}\n"),
            CENTRAL_NOTE,
        ]
        .concat()
    );
    let (output, envelope) = check_json(root.path(), home.path(), &ARGS);
    assert_status(&output, 1, "check");
    let place = |platform: &str| serde_json::json!({"platform": platform, "module": "pom.xml", "plugin": null});
    let violation = |coordinate: &str, path: &str, file: &str, sha256: &str| {
        serde_json::json!({
            "rule": "changed-origin",
            "outcome": "failed",
            "coordinate": coordinate,
            "purl": "pkg:maven/org.apache.commons/commons-text@1.9",
            "sha256": sha256,
            "path": path,
            "file": file,
            "old": ["https://repo1.maven.org/maven2/"],
            "new": ["https://repo.clojars.org/"],
            "places": [place("linux-x86_64"), place("macos-aarch64"), place("windows-x86_64")],
            "causes": [],
            "unshown_difference": false,
            "old_origins": [{"origin": "https://repo1.maven.org/maven2/", "ids": ["central"]}],
            "new_origins": [{"origin": "https://repo.clojars.org/", "ids": ["clojars"]}],
            "hint": {"key": "off", "toml": "[policy]\noff = [\"changed-origin\"]\n", "text": hint},
        })
    };
    assert_eq!(
        envelope["data"]["check"]["violations"],
        serde_json::json!([
            violation(
                "org.apache.commons:commons-text:1.9:jar",
                "org/apache/commons/commons-text/1.9/commons-text-1.9.jar",
                "file",
                jar,
            ),
            violation(
                "org.apache.commons:commons-text:1.9:pom",
                "org/apache/commons/commons-text/1.9/commons-text-1.9.pom",
                "pom",
                pom,
            ),
        ])
    );
}

/// The violations of a check as `(rule, coordinate)`.
fn found(envelope: &Value) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = (envelope["data"]["check"]["violations"]
        .as_array()
        .unwrap()
        .iter())
    .map(|v| {
        (
            v["rule"].as_str().unwrap().into(),
            v["coordinate"].as_str().unwrap().into(),
        )
    })
    .collect();
    found.sort();
    found
}

/// Each hint, as the base's policy, accepts its violation and leaves every
/// violation of another rule, and of the same rule another file's bytes.
/// `allow_origins` admits the origin for every file and leaves the
/// `changed-origin` of a file that moved there.
#[test]
fn each_hint_accepts_its_violation_and_no_other() {
    let fixture = |name: &str| {
        // A Windows checkout may hold the fixture with CRLF line endings.
        fs::read_to_string(rv_test_support::fixtures::path(&format!(
            "lock-check/{name}"
        )))
        .unwrap()
        .replace("\r\n", "\n")
    };
    let pr = fixture("clojars-pr.lock");
    // Other bytes for commons-text and commons-lang3, beside hiccup's origin.
    let bytes = pr
        .replace(
            "0812f284ac5dd0d617461d9a2ab6ac6811137f25122dfffd4788a4871e732d00",
            "0812f284ac5dd0d617461d9a2ab6ac6811137f25122dfffd4788a4871e732d01",
        )
        .replace(
            "69e5c9fa35da7a51a5fd2099dfe56a2d8d32cf233e2f6d770e796146440263f4",
            "69e5c9fa35da7a51a5fd2099dfe56a2d8d32cf233e2f6d770e796146440263f5",
        );
    // commons-text moved to an origin no file came from.
    let moved = fixture("clojars-pr-moved.lock").replace(
        "repo_url = \"https://repo.clojars.org/\"\npom_sha256 = \"9f92",
        "repo_url = \"https://repo.example/m2/\"\npom_sha256 = \"9f92",
    );
    assert_ne!(moved, fixture("clojars-pr-moved.lock"));
    for (base, new) in [(fixture("clojars-base.lock"), bytes), (pr, moved)] {
        let (root, home) = fixture_pair("clojars-base.lock", "clojars-pr.lock");
        fs::write(root.path().join("base.lock"), base).unwrap();
        fs::write(root.path().join("raeva.lock"), new).unwrap();
        fs::write(root.path().join("base.toml"), "").unwrap();
        let (_, envelope) = check_json(root.path(), home.path(), &ARGS);
        let all = found(&envelope);
        assert!(all.len() >= 4, "{envelope}");
        for violation in envelope["data"]["check"]["violations"].as_array().unwrap() {
            let toml = violation["hint"]["toml"].as_str().unwrap();
            fs::write(root.path().join("base.toml"), toml).unwrap();
            let (_, after) = check_json(root.path(), home.path(), &ARGS);
            let left = found(&after);
            let rule = violation["rule"].as_str().unwrap();
            let this = (
                rule.to_string(),
                violation["coordinate"].as_str().unwrap().to_string(),
            );
            assert!(!left.contains(&this), "{toml}: {left:?}");
            let kept: Vec<&(String, String)> = (all.iter())
                .filter(|(other, coordinate)| match rule {
                    // Every file from the origin, or every move.
                    "new-origin" | "changed-origin" => other != rule,
                    _ => other != rule || *coordinate != this.1,
                })
                .collect();
            assert_eq!(left.iter().collect::<Vec<_>>(), kept, "{toml}");
        }
    }
}
