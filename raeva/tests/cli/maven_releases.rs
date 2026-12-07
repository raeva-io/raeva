//! The plugin tables follow the exact Maven release the project selects:
//! its default lifecycle bindings come from that release's maven-core jar,
//! which raeva fetches as an artifact, and raeva.lock records the release
//! and the jars' SHA-256.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rv_test_support::http::{Request, Response, StubServer};
use tempfile::TempDir;

use crate::common::{assert_status, assert_success, pom, run_raeva, sha256_hex, stderr};

const CENTRAL: &str = "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven";

/// The data files of the Maven releases raeva carries or tests with.
const RELEASE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../rv-maven-model/maven-releases/"
);

/// A jar of stored `entries`.
fn jar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for (name, contents) in entries {
        let offset = out.len() as u32;
        let sizes = [contents.len() as u32; 2].map(u32::to_le_bytes).concat();
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&sizes);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(contents);
        directory.extend_from_slice(b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        directory.extend_from_slice(&sizes);
        directory.extend_from_slice(&(name.len() as u16).to_le_bytes());
        directory.extend_from_slice(&[0; 12]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    let count = (entries.len() as u16).to_le_bytes();
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&[count, count].concat());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn fixture(version: &str, file: &str) -> Vec<u8> {
    fs::read(format!("{RELEASE}{version}/{file}")).unwrap()
}

/// maven-core and maven-model-builder of 3.9.12 with the files raeva reads,
/// `edit` applied to default-bindings.xml.
fn maven_jars(edit: impl Fn(Vec<u8>) -> Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let core = jar(&[
        (
            "org/apache/maven/messages/build.properties",
            &fixture("3.9.12", "build.properties"),
        ),
        (
            "META-INF/plexus/default-bindings.xml",
            &edit(fixture("3.9.12", "default-bindings.xml")),
        ),
        (
            "META-INF/plexus/components.xml",
            &fixture("3.9.12", "components.xml"),
        ),
    ]);
    let model_builder = jar(&[(
        "org/apache/maven/model/pom-4.0.0.xml",
        &fixture("3.9.12", "pom-4.0.0.xml"),
    )]);
    (core, model_builder)
}

/// The maven-core or maven-model-builder jar of a 3.9.x or 3.10.x release
/// that a repository serves at `path`, with the data files of 3.9.12 or
/// 3.10.0 under that release's version.
pub(crate) fn maven_release_jar(path: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = path.split('/').collect();
    let ["org", "apache", "maven", artifact, version, file] = parts[..] else {
        return None;
    };
    let data = match version {
        _ if version.starts_with("3.9.") => "3.9.12",
        _ if version.starts_with("3.10.") => "3.10.0",
        _ => return None,
    };
    if file != format!("{artifact}-{version}.jar") {
        return None;
    }
    let properties = String::from_utf8(fixture(data, "build.properties")).unwrap();
    let properties = properties.replace(&format!("version={data}"), &format!("version={version}"));
    let mut core = vec![(BUILD_PROPERTIES, properties.into_bytes())];
    match data {
        "3.10.0" => core.push((
            "org/apache/maven/lifecycle/providers/plugin-versions.properties",
            fixture(data, "plugin-versions.properties"),
        )),
        _ => core.extend([
            (
                "META-INF/plexus/default-bindings.xml",
                fixture(data, "default-bindings.xml"),
            ),
            (
                "META-INF/plexus/components.xml",
                fixture(data, "components.xml"),
            ),
        ]),
    }
    let entries = |files: &[(&str, Vec<u8>)]| {
        jar(&(files.iter())
            .map(|(name, bytes)| (*name, bytes.as_slice()))
            .collect::<Vec<_>>())
    };
    match artifact {
        "maven-core" => Some(entries(&core)),
        "maven-model-builder" => Some(entries(&[(
            "org/apache/maven/model/pom-4.0.0.xml",
            fixture(data, "pom-4.0.0.xml"),
        )])),
        _ => None,
    }
}

const BUILD_PROPERTIES: &str = "org/apache/maven/messages/build.properties";

/// A Maven home at `home` whose `lib` holds maven-core and
/// maven-model-builder of `version`, with the data files of the checked-in
/// release `data` (3.9.12, 3.9.16 or 3.10.0); a non-empty `salt` gives
/// maven-core other bytes.
pub(crate) fn write_maven_home(home: &Path, version: &str, data: &str, salt: &[u8]) {
    let mut core = vec![(
        "org/apache/maven/messages/build.properties",
        fixture(data, "build.properties"),
    )];
    if data.starts_with("3.10") {
        core.push((
            "org/apache/maven/lifecycle/providers/plugin-versions.properties",
            fixture(data, "plugin-versions.properties"),
        ));
    } else {
        core.push((
            "META-INF/plexus/default-bindings.xml",
            fixture(data, "default-bindings.xml"),
        ));
        core.push((
            "META-INF/plexus/components.xml",
            fixture(data, "components.xml"),
        ));
    }
    if !salt.is_empty() {
        core.push(("META-INF/salt", salt.to_vec()));
    }
    let entries = |files: &[(&str, Vec<u8>)]| {
        jar(&(files.iter())
            .map(|(name, bytes)| (*name, bytes.as_slice()))
            .collect::<Vec<_>>())
    };
    let lib = home.join("lib");
    fs::create_dir_all(&lib).unwrap();
    fs::write(
        lib.join(format!("maven-core-{version}.jar")),
        entries(&core),
    )
    .unwrap();
    fs::write(
        lib.join(format!("maven-model-builder-{version}.jar")),
        entries(&[(
            "org/apache/maven/model/pom-4.0.0.xml",
            fixture(data, "pom-4.0.0.xml"),
        )]),
    )
    .unwrap();
}

/// A repository that serves the jars of `maven` for Maven 3.9.12, an
/// empty jar and a POM for every other artifact, and SHA-256 sidecars.
fn repository(maven: (Vec<u8>, Vec<u8>)) -> StubServer {
    let maven = Arc::new(maven);
    StubServer::start(move |request: &Request| {
        let path = request.path.trim_start_matches('/');
        let (path, sidecar) = match path.strip_suffix(".sha256") {
            Some(path) => (path, true),
            None => (path, false),
        };
        let parts: Vec<&str> = path.split('/').collect();
        let [group @ .., artifact, version, file] = parts.as_slice() else {
            return Response::new(404, "");
        };
        let body = if *file == format!("{artifact}-{version}.pom") {
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>{}</groupId>\
                 <artifactId>{artifact}</artifactId><version>{version}</version>\
                 <packaging>maven-plugin</packaging></project>",
                group.join(".")
            )
            .into_bytes()
        } else if *file == format!("{artifact}-{version}.jar") {
            match (path.strip_prefix("org/apache/maven/"), *version) {
                (Some(rest), "3.9.12") if rest.starts_with("maven-core/") => maven.0.clone(),
                (Some(rest), "3.9.12") if rest.starts_with("maven-model-builder/") => {
                    maven.1.clone()
                }
                (Some(_), _) if group.join(".") == "org.apache.maven" => {
                    return Response::new(404, "");
                }
                _ => b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec(),
            }
        } else {
            return Response::new(404, "");
        };
        match sidecar {
            true => Response::new(200, sha256_hex(&body)),
            false => Response::new(200, body),
        }
    })
}

/// A jar project that declares no plugin, which locks its plugins, with a
/// home whose settings.xml mirrors everything to `server`.
fn project(server: &StubServer) -> (TempDir, TempDir) {
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>stub</id><url>http://{}/</url>\
             <mirrorOf>*</mirrorOf></mirror></mirrors></settings>",
            server.addr()
        ),
    )
    .unwrap();
    fs::write(project.path().join("pom.xml"), pom("app", "")).unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        "[plugins]\nlock = true\n",
    )
    .unwrap();
    (project, home)
}

fn write_wrapper(root: &Path, version: &str) {
    let dir = root.join(".mvn/wrapper");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("maven-wrapper.properties"),
        format!("distributionUrl={CENTRAL}/{version}/apache-maven-{version}-bin.zip\n"),
    )
    .unwrap();
}

/// Remove each file below `dir` whose SHA-256 is `sha256`; how many.
fn remove_files_of(dir: &Path, sha256: &str) -> usize {
    let mut removed = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let kind = fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_dir() {
            removed += remove_files_of(&path, sha256);
        } else if kind.is_file() && sha256_hex(&fs::read(&path).unwrap()) == sha256 {
            fs::remove_file(&path).unwrap();
            removed += 1;
        }
    }
    removed
}

/// The `[maven_release]` table of the lock at `root`.
fn recorded(root: &Path) -> (String, toml::Value) {
    let text = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let document: toml::Value = toml::from_str(&text).unwrap();
    let release = document
        .get("maven_release")
        .cloned()
        .unwrap_or(toml::Value::Boolean(false));
    (text, release)
}

/// A bare `[plugins] mvn` name is a command on PATH: where the project
/// holds a file of that name, the error says to write `./` before it.
#[test]
fn a_bare_launcher_name_the_project_holds_says_to_write_its_path() {
    let server = repository(maven_jars(|bytes| bytes));
    let (project, home) = project(&server);
    let root = project.path();
    fs::write(
        root.join("raeva.toml"),
        "[plugins]\nlock = true\nmvn = \"raeva-test-wrapper\"\n",
    )
    .unwrap();
    // Windows runs the name with `.cmd` added.
    let name = format!(
        "raeva-test-wrapper{}",
        if cfg!(windows) { ".cmd" } else { "" }
    );
    fs::write(root.join(&name), "").unwrap();
    let failed = run_raeva(root, home.path(), &["sync", "--build", "verify"]);
    assert!(!failed.status.success(), "{}", stderr(&failed));
    assert!(
        stderr(&failed).contains(&format!(
            "it is not found on PATH, where a bare name is looked up; write \
             './{name}' in [plugins] mvn of raeva.toml"
        )),
        "{}",
        stderr(&failed)
    );
}

/// A bare `[plugins] mvn` name whose file in the project is a link out of
/// it is no launcher raeva runs, so the error does not offer its path.
#[cfg(unix)]
#[test]
fn a_bare_launcher_name_linked_out_of_the_project_is_not_offered() {
    let server = repository(maven_jars(|bytes| bytes));
    let (project, home) = project(&server);
    let root = project.path();
    fs::write(
        root.join("raeva.toml"),
        "[plugins]\nlock = true\nmvn = \"raeva-test-wrapper\"\n",
    )
    .unwrap();
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("mvn"), "").unwrap();
    std::os::unix::fs::symlink(outside.path().join("mvn"), root.join("raeva-test-wrapper"))
        .unwrap();
    let failed = run_raeva(root, home.path(), &["sync", "--build", "verify"]);
    assert!(!failed.status.success(), "{}", stderr(&failed));
    assert!(
        !stderr(&failed).contains("'./raeva-test-wrapper'")
            && stderr(&failed).contains("it is not found; install Maven"),
        "{}",
        stderr(&failed)
    );
}

/// A plain sync keeps the release `[lock] maven` selects, and warns where
/// the Maven Wrapper that runs the build downloads another, which `raeva
/// mvn` would refuse, with the command that locks the build for it. A line
/// in `[lock] maven` keeps the release the lock records. Nothing is said
/// without the wrapper's script, or once the two agree.
#[test]
fn a_plain_sync_warns_when_the_wrapper_runs_another_maven() {
    let server = repository(maven_jars(|bytes| bytes));
    let (project, home) = project(&server);
    let root = project.path();
    let raeva = |args: &[&str]| run_raeva(root, home.path(), args);
    let config = |maven: &str| {
        fs::write(
            root.join("raeva.toml"),
            format!("[plugins]\nlock = true\n\n[lock]\nmaven = \"{maven}\"\n"),
        )
        .unwrap()
    };
    config("3.9.16");
    write_wrapper(root, "3.10.2");
    let quiet = raeva(&["sync"]);
    assert_success(&quiet, "sync where mvn on PATH runs the build");
    assert!(
        !stderr(&quiet).contains("WRAPPER_MAVEN_NOT_LOCKED"),
        "{}",
        stderr(&quiet)
    );

    for script in ["mvnw", "mvnw.cmd"] {
        fs::write(root.join(script), "").unwrap();
    }
    for maven in ["3.9.16", "3.9"] {
        config(maven);
        let warned = raeva(&["sync"]);
        assert_success(&warned, &format!("sync under {maven}"));
        let message = stderr(&warned);
        assert!(
            message.contains("WRAPPER_MAVEN_NOT_LOCKED")
                && message.contains(
                    "maven-wrapper.properties names Maven 3.10.2, but this sync locked the \
                     plugins for Maven 3.9.16"
                )
                && message.contains("raeva sync --build <phase>"),
            "{maven}: {message}"
        );
    }

    fs::write(
        root.join("raeva.toml"),
        "[plugins]\nlock = true\nmvn = \"./mvnw\"\n\n[lock]\nmaven = \"3.9.16\"\n",
    )
    .unwrap();
    let named = raeva(&["sync"]);
    assert_success(&named, "sync where [plugins] mvn names the wrapper");
    assert!(
        stderr(&named).contains("WRAPPER_MAVEN_NOT_LOCKED"),
        "{}",
        stderr(&named)
    );

    config("3.9.16");
    write_wrapper(root, "3.9.0");
    let unlockable = raeva(&["sync"]);
    assert_success(
        &unlockable,
        "sync where the wrapper runs a Maven raeva cannot lock",
    );
    assert!(
        !stderr(&unlockable).contains("WRAPPER_MAVEN_NOT_LOCKED"),
        "{}",
        stderr(&unlockable)
    );

    write_wrapper(root, "3.9.16");
    let agreed = raeva(&["sync"]);
    assert_success(&agreed, "sync where the wrapper runs the locked release");
    assert!(
        !stderr(&agreed).contains("WRAPPER_MAVEN_NOT_LOCKED"),
        "{}",
        stderr(&agreed)
    );
}

/// A POM without a pinned maven-resources-plugin locks the version the
/// selected release binds: 3.4.0 under 3.9.16, the default, and 3.3.1
/// under the 3.9.12 a wrapper names, whose data comes from the maven-core
/// jar the repository serves. `--frozen` refuses the tables when the
/// selected release changes; a sync that names only the line keeps the
/// release the lock records.
#[test]
fn the_plugin_tables_follow_the_selected_release() {
    let maven = maven_jars(|bytes| bytes);
    let core_sha256 = sha256_hex(&maven.0);
    let server = repository(maven);
    let (project, home) = project(&server);
    let root = project.path();
    let raeva = |args: &[&str]| run_raeva(root, home.path(), args);

    assert_success(&raeva(&["sync"]), "sync for the default release");
    let (text, release) = recorded(root);
    assert!(text.contains("maven-resources-plugin:3.4.0"), "{text}");
    assert_eq!(release["version"].as_str(), Some("3.9.16"), "{text}");
    assert_eq!(
        release["maven_core_sha256"].as_str(),
        Some("5d45c72e3dbfab8b68d15ad4f12777b7d9b5fe4d4adc99c3bd51fb9641fab009")
    );
    let document: toml::Value = toml::from_str(&text).unwrap();
    crate::schemas::assert_schema_valid(
        &crate::schemas::validator(crate::schemas::RAEVA_LOCK_SCHEMA),
        &serde_json::to_value(document).unwrap(),
    );
    assert_success(
        &raeva(&["sync", "--frozen"]),
        "frozen for the default release",
    );

    write_wrapper(root, "3.9.12");
    let frozen = raeva(&["sync", "--frozen"]);
    assert_status(&frozen, 7, "frozen 3.9.16 tables under a 3.9.12 wrapper");
    let message = stderr(&frozen);
    assert!(
        message.contains("resolved for Maven 3.9.16, but ")
            && message.contains("maven-wrapper.properties (Maven \"3.9.12\") selects Maven 3.9.12"),
        "{message}"
    );
    assert_success(&raeva(&["sync"]), "sync for the wrapper's release");
    let (text, release) = recorded(root);
    assert!(text.contains("maven-resources-plugin:3.3.1"), "{text}");
    assert!(!text.contains("maven-resources-plugin:3.4.0"), "{text}");
    assert!(text.contains("maven-compiler-plugin:3.13.0"), "{text}");
    assert_eq!(release["version"].as_str(), Some("3.9.12"), "{text}");
    assert_eq!(
        release["maven_core_sha256"].as_str(),
        Some(core_sha256.as_str())
    );
    assert_success(
        &raeva(&["sync", "--frozen"]),
        "frozen for the wrapper's release",
    );
    assert_success(
        &raeva(&["lock", "verify"]),
        "verify for the wrapper's release",
    );
    // The jars are in the store, so the check needs no repository.
    assert_success(
        &raeva(&["--offline", "sync", "--frozen"]),
        "offline frozen for the wrapper's release",
    );
    // A lock without its record is refused, and a sync gives it back.
    let without: String = (text.lines())
        .filter(|line| {
            !line.starts_with("[maven_release]")
                && !line.starts_with("maven_core_sha256")
                && !line.starts_with("maven_model_builder_sha256")
                && !line.starts_with("version = \"3.9.12\"")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert!(!without.contains("maven_release"), "{without}");
    fs::write(root.join("raeva.lock"), &without).unwrap();
    let frozen = raeva(&["--offline", "sync", "--frozen"]);
    assert_status(&frozen, 7, "frozen without the record");
    assert!(
        stderr(&frozen).contains("record no Maven release"),
        "{}",
        stderr(&frozen)
    );
    let resolved = raeva(&["sync"]);
    assert_success(&resolved, "sync without the record");
    assert!(
        stderr(&resolved).contains("Resolving plugins"),
        "tables without a record are resolved again: {}",
        stderr(&resolved)
    );
    assert_eq!(recorded(root).0, text);
    // Without the release's jars in the store the tables cannot be
    // checked offline; online they are fetched again.
    let removed = remove_files_of(home.path(), &core_sha256);
    assert_eq!(removed, 1, "the store holds maven-core once");
    let verify = raeva(&["lock", "verify"]);
    assert_status(&verify, 7, "verify without the release's maven-core");
    assert!(
        stderr(&verify).contains("org.apache.maven:maven-core:3.9.12:jar"),
        "{}",
        stderr(&verify)
    );
    let frozen = raeva(&["--offline", "sync", "--frozen"]);
    assert!(!frozen.status.success());
    assert!(
        stderr(&frozen).contains("org.apache.maven:maven-core:3.9.12:jar"),
        "{}",
        stderr(&frozen)
    );
    assert_success(
        &raeva(&["sync", "--frozen"]),
        "frozen fetches the jar again",
    );
    assert_success(
        &raeva(&["--offline", "sync", "--frozen"]),
        "offline frozen once the jar is back",
    );
    assert_success(&raeva(&["lock", "verify"]), "verify once the jar is back");

    // Without the wrapper the project names only the line, and the lock's
    // release stays: what a build with a Maven of that line recorded.
    fs::remove_dir_all(root.join(".mvn")).unwrap();
    assert_success(&raeva(&["sync", "--frozen"]), "frozen without the wrapper");
    assert_success(&raeva(&["lock", "verify"]), "verify without the wrapper");
    let doctor = raeva(&["--json", "doctor"]);
    let report = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        report.contains("\"plugins\"") && !report.contains("PLUGIN_TABLES_STALE"),
        "{report}"
    );
    let again = raeva(&["sync"]);
    assert_success(&again, "sync without the wrapper");
    assert_eq!(recorded(root).0, text);

    // An exact release in raeva.toml wins, and frozen names both.
    fs::write(
        root.join("raeva.toml"),
        "[plugins]\nlock = true\n\n[lock]\nmaven = \"3.9.16\"\n",
    )
    .unwrap();
    let frozen = raeva(&["sync", "--frozen"]);
    assert_status(
        &frozen,
        7,
        "frozen 3.9.12 tables under [lock] maven = 3.9.16",
    );
    let message = stderr(&frozen);
    assert!(
        message.contains("resolved for Maven 3.9.12, but [lock] maven in ")
            && message.contains("selects Maven 3.9.16"),
        "{message}"
    );
    assert_success(&raeva(&["sync"]), "sync for 3.9.16");
    assert!(recorded(root).0.contains("maven-resources-plugin:3.4.0"));
}

/// The record is one for the lock: after the release changes, a sync
/// that names one platform resolves the tables of every platform the lock
/// holds for the new release.
#[test]
fn every_platform_follows_the_release_the_lock_records() {
    let server = repository(maven_jars(|bytes| bytes));
    let (project, home) = project(&server);
    let root = project.path();
    let raeva = |args: &[&str]| run_raeva(root, home.path(), args);
    let other = if cfg!(windows) {
        "linux-x86_64"
    } else {
        "windows-x86_64"
    };
    assert_success(
        &raeva(&["sync", "--platforms", other]),
        "sync of two platforms",
    );
    assert_eq!(
        recorded(root)
            .0
            .matches("maven-resources-plugin:3.4.0")
            .count(),
        2
    );
    write_wrapper(root, "3.9.12");
    let host = rv_lock::Platform::current().unwrap().to_string();
    assert_success(
        &raeva(&["sync", "--platforms", &host]),
        "sync of this platform",
    );
    let (text, release) = recorded(root);
    assert_eq!(release["version"].as_str(), Some("3.9.12"), "{text}");
    assert_eq!(
        text.matches("maven-resources-plugin:3.3.1").count(),
        2,
        "{text}"
    );
    assert!(!text.contains("maven-resources-plugin:3.4.0"), "{text}");
    assert_success(&raeva(&["sync", "--frozen"]), "frozen for both platforms");
}

/// A release whose bindings file is cut short, or that no repository
/// holds, fails the sync with a diagnostic that names it.
#[test]
fn a_release_raeva_cannot_read_fails_naming_it() {
    let server = repository(maven_jars(|mut bytes| {
        bytes.truncate(bytes.len() / 2);
        bytes
    }));
    let (project, home) = project(&server);
    write_wrapper(project.path(), "3.9.12");
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    let message = stderr(&output);
    assert!(!output.status.success(), "{message}");
    assert!(
        message.contains("raeva cannot read the data of Maven 3.9.12")
            && message.contains("default-bindings.xml of maven-core-3.9.12.jar"),
        "{message}"
    );
    assert!(!message.contains("panicked"), "{message}");

    write_wrapper(project.path(), "3.9.15");
    let output = run_raeva(project.path(), home.path(), &["sync"]);
    let message = stderr(&output);
    assert!(!output.status.success(), "{message}");
    assert!(message.contains("Maven 3.9.15"), "{message}");
    assert!(!project.path().join("raeva.lock").exists());
}
