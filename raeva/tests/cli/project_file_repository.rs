//! A `file:` repository that a project POM declares inside the project is
//! recorded in raeva.lock as a project-relative origin, so the lock stays valid
//! when the checkout moves, and the origin grants nothing that no current
//! declaration grants.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

use crate::common::{
    assert_status, assert_success, run_raeva, stderr, with_sha256, write_repo_toml,
};

const LIB_POM: &[u8] = br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version>
</project>"#;
const LIB_JAR: &[u8] = b"lib artifact bytes";
const LIB_SOURCES: &[u8] = b"lib sources bytes";

/// A repository that serves `org.test:lib:1.0` sources and records every
/// request, standing in for an origin the project never declared.
fn spawn_sources_server() -> (String, StubServer) {
    let server = StubServer::start(|request| {
        with_sha256(
            &request.path,
            [("/org/test/lib/1.0/lib-1.0-sources.jar", LIB_SOURCES)],
        )
    });
    (format!("http://{}/", server.addr()), server)
}

const NATIVE_POM: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
<artifactId>native</artifactId><version>1.0</version></project>";
const NATIVE_DEPENDENCY: &str = "<dependency><groupId>org.test</groupId>\
<artifactId>native</artifactId><version>1.0</version></dependency>";

/// A loopback HTTP repository serving `org.test:native:1.0`, which raeva
/// reaches only when configuration or the project's own POM declares it.
fn spawn_native_repository() -> (String, StubServer) {
    let server = StubServer::start(|request| {
        with_sha256(
            &request.path,
            [
                ("/org/test/native/1.0/native-1.0.pom", NATIVE_POM),
                (
                    "/org/test/native/1.0/native-1.0.jar",
                    b"native jar".as_slice(),
                ),
            ],
        )
    });
    (format!("http://{}/", server.addr()), server)
}

fn publish_lib(repository: &Path) {
    let dir = repository.join("org/test/lib/1.0");
    fs::create_dir_all(&dir).expect("create repository");
    fs::write(dir.join("lib-1.0.pom"), LIB_POM).expect("write pom");
    fs::write(dir.join("lib-1.0.jar"), LIB_JAR).expect("write jar");
    fs::write(dir.join("lib-1.0-sources.jar"), LIB_SOURCES).expect("write sources");
}

fn pom(extra_repositories: &str, profiles: &str) -> String {
    format!(
        r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.test</groupId><artifactId>root</artifactId><version>1</version>
  <repositories>
    <repository><id>project-local</id><url>file://${{project.basedir}}/repository/</url></repository>{extra_repositories}
  </repositories>
  <dependencies><dependency>
    <groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version>
  </dependency></dependencies>{profiles}
</project>
"#
    )
}

/// A project whose only declared repositories are an empty HTTP repository in
/// raeva.toml (so resolution never reaches the network) and its own
/// `repository/` directory.
fn write_project(project: &Path, config_repo: &str, pom_text: &str) {
    fs::create_dir_all(project).expect("create project");
    publish_lib(&project.join("repository"));
    write_repo_toml(project, "stub", config_repo);
    fs::write(project.join("pom.xml"), pom_text).expect("write pom.xml");
}

fn empty_repository() -> (String, StubServer) {
    let server = StubServer::start(|_| Response::new(404, ""));
    (format!("http://{}/", server.addr()), server)
}

fn lib_dir(m2: &Path) -> PathBuf {
    m2.join("org/test/lib/1.0")
}

/// Fresh and `--frozen` reject a lock whose row points at an origin no
/// current declaration names. Once the POM declares that origin, export-m2
/// may fetch classifier jars from it.
#[test]
fn classifier_export_refuses_origins_no_declaration_names() {
    let base = TempDir::new().expect("base");
    let home = TempDir::new().expect("home");
    let (stub, _server) = empty_repository();
    let project = base.path().join("project");
    write_project(&project, &stub, &pom("", ""));
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "initial sync");
    let lock_path = project.join("raeva.lock");
    let original = fs::read_to_string(&lock_path).expect("read lock");

    let (elsewhere, server) = spawn_sources_server();
    let outside = base.path().join("outside");
    publish_lib(&outside);
    let outside_url = url::Url::from_directory_path(&outside).unwrap().to_string();
    let mut origins = vec![elsewhere.clone(), outside_url];
    if cfg!(unix) {
        #[cfg(unix)]
        std::os::unix::fs::symlink("repository", project.join("link")).expect("symlink");
        origins.push("./link/".to_string());
    }

    for origin in origins {
        let edited = original.replace(
            "repo_url = \"./repository/\"",
            &format!("repo_url = \"{origin}\""),
        );
        assert_ne!(edited, original);
        fs::write(&lock_path, &edited).expect("write edited lock");
        let m2 = TempDir::new().expect("m2");
        let frozen = run_raeva(&project, home.path(), &["sync", "--frozen"]);
        let export = run_raeva(
            &project,
            home.path(),
            &[
                "export-m2",
                "--with-sources",
                "--m2-path",
                m2.path().to_str().unwrap(),
            ],
        );
        for (label, output) in [("frozen", &frozen), ("export-m2", &export)] {
            assert_status(
                output,
                7,
                &format!("{origin}: {label} must reject an undeclared origin"),
            );
            assert!(
                stderr(output).contains("raeva.lock is out of date"),
                "{origin}: {label}: {}",
                stderr(output)
            );
        }
        assert!(
            !lib_dir(m2.path()).join("lib-1.0-sources.jar").exists(),
            "{origin}: sources exported from an undeclared origin"
        );
        assert!(
            server.requests().is_empty(),
            "{origin}: export-m2 contacted an undeclared origin"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), edited);
    }

    // Once the root POM declares the HTTP origin, the same row is authorized.
    // The lock is synced again for the new POM first, since export-m2 needs
    // a current lock.
    fs::write(&lock_path, &original).expect("restore the lock");
    fs::write(
        project.join("pom.xml"),
        pom(
            &format!("\n    <repository><id>pom-http</id><url>{elsewhere}</url></repository>"),
            "",
        ),
    )
    .expect("declare the HTTP origin");
    assert_success(
        &run_raeva(&project, home.path(), &["sync", "--offline"]),
        "sync with the declared origin",
    );
    let edited = fs::read_to_string(&lock_path).expect("read lock").replace(
        "repo_url = \"./repository/\"",
        &format!("repo_url = \"{elsewhere}\""),
    );
    fs::write(&lock_path, &edited).expect("write edited lock");
    let m2 = TempDir::new().expect("m2");
    let export = run_raeva(
        &project,
        home.path(),
        &[
            "export-m2",
            "--with-sources",
            "--m2-path",
            m2.path().to_str().unwrap(),
        ],
    );
    assert_success(&export, "export with a root-declared HTTP origin");
    assert_eq!(
        fs::read(lib_dir(m2.path()).join("lib-1.0-sources.jar")).expect("read sources"),
        LIB_SOURCES
    );
    assert!(
        server
            .requests()
            .iter()
            .any(|request| request.path.ends_with("lib-1.0-sources.jar"))
    );
}

/// A lock whose only other origins are ones the project's POM declares is
/// reused as written: a sync into an empty home checks it once and restores
/// the jars from those origins, a loopback one keeping the grant the
/// declaration gives it. That check fetches the pinned files from the
/// origins the lock records and then resolves in repository order, as
/// `--frozen` does, so the configured repository, which comes first, is
/// asked for each pinned POM and jar and for nothing else. The next sync
/// there does not resolve and asks it nothing.
#[test]
fn a_lock_with_a_pom_declared_origin_is_reused() {
    let base = TempDir::new().expect("base");
    let home = TempDir::new().expect("home");
    let (stub, server) = empty_repository();
    let (native, _native_server) = spawn_native_repository();
    let project = base.path().join("project");
    let pom_text = pom(
        &format!("\n    <repository><id>pom-http</id><url>{native}</url></repository>"),
        "",
    )
    .replace(
        "</dependency></dependencies>",
        &format!("</dependency>{NATIVE_DEPENDENCY}</dependencies>"),
    );
    write_project(&project, &stub, &pom_text);
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "initial sync");
    let lock = fs::read(project.join("raeva.lock")).expect("read lock");

    let cold = TempDir::new().expect("cold home");
    let pinned: BTreeSet<String> = ["lib/1.0/lib-1.0", "native/1.0/native-1.0"]
        .iter()
        .flat_map(|file| ["pom", "jar"].map(|kind| format!("/org/test/{file}.{kind}")))
        .collect();
    for asked in [pinned, BTreeSet::new()] {
        let before = server.requests().len();
        let sync = run_raeva(&project, cold.path(), &["sync"]);
        assert_success(&sync, "sync from the lock");
        assert!(stderr(&sync).contains("Checked"), "{}", stderr(&sync));
        assert_eq!(fs::read(project.join("raeva.lock")).unwrap(), lock);
        let paths: BTreeSet<String> = (server.requests()[before..].iter())
            .map(|request| request.path.clone())
            .collect();
        assert_eq!(paths, asked);
    }
}

/// A row that also names an origin nothing declares fails `--frozen`, so a
/// plain sync with the files in the store resolves again and drops it
/// rather than call the lock up to date.
#[test]
fn a_sync_drops_a_row_origin_nothing_declares() {
    let base = TempDir::new().expect("base");
    let home = TempDir::new().expect("home");
    let (stub, _server) = empty_repository();
    let project = base.path().join("project");
    write_project(&project, &stub, &pom("", ""));
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "initial sync");
    let lock_path = project.join("raeva.lock");
    let lock = fs::read_to_string(&lock_path).expect("read lock");
    let row = lock.find("[[platforms.artifacts]]").expect("a row");
    let line = row + lock[row..].find("\nrepo_url = ").expect("repo_url") + 1;
    let end = line + lock[line..].find('\n').expect("line end") + 1;
    let edited = format!(
        "{}other_repo_urls = [\"https://undeclared.example/\"]\n{}",
        &lock[..end],
        &lock[end..]
    );
    fs::write(&lock_path, &edited).expect("write lock");
    assert!(
        !run_raeva(&project, home.path(), &["sync", "--frozen"])
            .status
            .success()
    );
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "sync");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), lock);
    assert_success(
        &run_raeva(&project, home.path(), &["sync", "--frozen"]),
        "frozen",
    );
}

/// Index bytes can match after a no-op upsert, so this reads `PRAGMA
/// data_version` on a connection held open across the sync. SQLite advances
/// that value when another connection commits.
#[test]
fn an_up_to_date_sync_leaves_the_store_index_alone() {
    let base = TempDir::new().expect("base");
    let home = TempDir::new().expect("home");
    let empty = base.path().join("empty");
    fs::create_dir(&empty).expect("empty repository");
    let stub = url::Url::from_directory_path(&empty).expect("repository URL");
    let project = base.path().join("project");
    write_project(&project, stub.as_str(), &pom("", ""));
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "initial sync");

    let index = store_index(home.path());
    let before = data_version(&index);
    let sync = run_raeva(&project, home.path(), &["sync"]);
    assert_success(&sync, "second sync");
    assert!(stderr(&sync).contains("Checked"), "{}", stderr(&sync));
    assert_eq!(
        data_version(&index),
        before,
        "an up-to-date sync wrote the store index"
    );
}

fn store_index(home: &Path) -> rusqlite::Connection {
    let path = home.join("store").join("index.sqlite");
    rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open store index")
}

fn data_version(index: &rusqlite::Connection) -> i64 {
    index
        .pragma_query_value(None, "data_version", |row| row.get(0))
        .expect("read data_version")
}

/// A project repository that links to a directory elsewhere is recorded by
/// its place in the project, so the lock stays the same in a checkout whose
/// link points somewhere else. Windows needs a privilege to create links.
#[cfg(unix)]
#[test]
fn a_linked_project_repository_is_recorded_in_the_project() {
    let base = TempDir::new().expect("base");
    let project = base.path().join("project");
    let elsewhere = base.path().join("elsewhere");
    fs::create_dir_all(&project).expect("create project");
    fs::create_dir(&elsewhere).expect("create target");
    std::os::unix::fs::symlink(&elsewhere, project.join("repository")).expect("link");
    let (stub, _server) = empty_repository();
    write_project(&project, &stub, &pom("", ""));
    let home = TempDir::new().expect("home");
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "sync");
    let lock = rv_lock::Lockfile::read(&project.join("raeva.lock")).expect("lock");
    assert_eq!(lock.platforms[0].artifacts[0].repo_url, "./repository/");
}

/// A link inside a `file:` repository to another of its files is followed,
/// as Maven follows it. One that leads out of the repository fails the sync
/// as a repository failure, not a store error.
#[cfg(unix)]
#[test]
fn a_link_inside_a_file_repository_is_followed() {
    let base = TempDir::new().expect("base");
    let project = base.path().join("project");
    let (stub, _server) = empty_repository();
    write_project(&project, &stub, &pom("", ""));
    let dir = project.join("repository/org/test/lib/1.0");
    fs::create_dir(dir.join("real")).expect("create real");
    fs::rename(dir.join("lib-1.0.jar"), dir.join("real/lib.jar")).expect("move jar");
    std::os::unix::fs::symlink("real/lib.jar", dir.join("lib-1.0.jar")).expect("link");
    let home = TempDir::new().expect("home");
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "sync");
    let lock = fs::read_to_string(project.join("raeva.lock")).expect("lock");
    let digest = rv_maven_types::Digest::of_bytes(rv_maven_types::HashAlgorithm::Sha256, LIB_JAR);
    assert!(lock.contains(digest.hex()), "{lock}");

    fs::remove_file(project.join("raeva.lock")).expect("remove lock");
    fs::write(project.join("outside.jar"), LIB_JAR).expect("write outside");
    fs::remove_file(dir.join("lib-1.0.jar")).expect("remove link");
    std::os::unix::fs::symlink("../../../../../outside.jar", dir.join("lib-1.0.jar"))
        .expect("link out");
    let home = TempDir::new().expect("home");
    let output = run_raeva(&project, home.path(), &["sync"]);
    assert_status(&output, 5, "a link out of the repository");
    assert!(
        stderr(&output).contains("leads out of the repository"),
        "{}",
        stderr(&output)
    );
}

/// A repository only the POM declares, beside the project and spelled with
/// a `localhost` host, is recorded relative to the project and keeps its id:
/// a frozen sync accepts the lock after a harmless edit, and export labels
/// its files with that id.
#[test]
fn a_pom_file_repository_keeps_its_id_however_it_is_spelled() {
    let base = TempDir::new().expect("base");
    // A temporary directory on macOS is spelled through a link, which a
    // literal URL would keep: it shares no named directory with the real
    // path raeva reads the project at.
    let base_path = dunce::canonicalize(base.path()).expect("canonical base");
    let outside = base_path.join("corp");
    publish_lib(&outside);
    let corp = url::Url::from_directory_path(&outside)
        .unwrap()
        .to_string()
        .replacen("file:///", "file://localhost/", 1);
    let project = base_path.join("project");
    let (stub, _server) = empty_repository();
    let pom_text = format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><repositories><repository>\
         <id>corp</id><url>{corp}</url></repository></repositories><dependencies>\
         <dependency><groupId>org.test</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency></dependencies></project>"
    );
    write_project(&project, &stub, &pom_text);
    let home = TempDir::new().expect("home");
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "sync");

    let lock_path = project.join("raeva.lock");
    let lock = rv_lock::Lockfile::read(&lock_path).expect("lock");
    assert_eq!(lock.repo_ids["../corp/"], ["corp".to_string()].into());
    let m2 = base_path.join("m2");
    let export = run_raeva(
        &project,
        home.path(),
        &["export-m2", "--m2-path", m2.to_str().unwrap()],
    );
    assert_success(&export, "export");
    let markers =
        fs::read_to_string(lib_dir(&m2).join("_remote.repositories")).expect("read markers");
    assert!(markers.contains("lib-1.0.jar>corp="), "{markers}");

    fs::write(
        project.join("pom.xml"),
        pom_text.replace("</project>", "<!-- edit --></project>"),
    )
    .expect("edit pom");
    let frozen = run_raeva(&project, home.path(), &["sync", "--frozen"]);
    assert_success(&frozen, "frozen sync after a harmless edit");
}

/// An export of every platform raeva.lock records needs their files, so on
/// an empty home `sync --frozen`, or `lock verify --download` after a sync
/// of the current platform only, fetches the files of the others too, POMs
/// included.
#[test]
fn a_cold_home_gets_every_locked_platform_for_export() {
    let base = TempDir::new().expect("base");
    let project = base.path().join("project");
    // Configured, so verify needs no resolution to trust the origin, and
    // spelled as `${project.basedir}` spells the directory: canonical, as a
    // temporary directory on macOS is not.
    let canonical = dunce::canonicalize(base.path()).expect("canonical base");
    let repository = url::Url::from_directory_path(canonical.join("project/repository")).unwrap();
    let (family, other) = if cfg!(windows) {
        ("unix", "linux-x86_64")
    } else {
        ("windows", "windows-x86_64")
    };
    let profile = format!(
        "\n  <profiles><profile><id>native</id><activation><os><family>{family}</family></os>\
         </activation><dependencies><dependency><groupId>org.test</groupId>\
         <artifactId>native</artifactId><version>1.0</version></dependency></dependencies>\
         </profile></profiles>"
    );
    write_project(&project, repository.as_str(), &pom("", &profile));
    let native = project.join("repository/org/test/native/1.0");
    fs::create_dir_all(&native).expect("create native dir");
    fs::write(
        native.join("native-1.0.pom"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>native</artifactId><version>1.0</version></project>",
    )
    .expect("write native pom");
    fs::write(native.join("native-1.0.jar"), b"native jar").expect("write native jar");
    let current = rv_lock::Platform::current().expect("platform").to_string();
    let platforms = format!("{current},{other}");
    let home = TempDir::new().expect("home");
    let sync = run_raeva(&project, home.path(), &["sync", "--platforms", &platforms]);
    assert_success(&sync, "sync of two platforms");

    let export = |home: &Path, name: &str| {
        let m2 = base.path().join(name);
        let output = run_raeva(
            &project,
            home,
            &[
                "export-m2",
                "--platform",
                &platforms,
                "--m2-path",
                m2.to_str().unwrap(),
            ],
        );
        (
            output,
            m2.join("org/test/native/1.0/native-1.0.pom").is_file(),
        )
    };
    let cold = TempDir::new().expect("cold home");
    let frozen = run_raeva(&project, cold.path(), &["sync", "--frozen"]);
    assert_success(&frozen, "frozen sync");
    let (output, exported) = export(cold.path(), "m2-frozen");
    assert_success(&output, "export after a frozen sync");
    assert!(exported);

    let cold = TempDir::new().expect("cold home");
    let frozen = run_raeva(
        &project,
        cold.path(),
        &["sync", "--frozen", "--platforms", &current],
    );
    assert_success(&frozen, "frozen sync of the current platform");
    let (output, _) = export(cold.path(), "m2-partial");
    assert_status(&output, 7, "export of a partial frozen home");
    let verify = run_raeva(&project, cold.path(), &["lock", "verify", "--download"]);
    assert_success(&verify, "verify --download");
    let (output, exported) = export(cold.path(), "m2-verified");
    assert_success(&output, "export after verify --download");
    assert!(exported);
}

/// `sync --frozen` downloads a platform it does not check from the
/// repositories that platform's own model declares: here a loopback one
/// only an OS-activated profile names, which keeps its grant too.
#[test]
fn a_frozen_sync_trusts_what_each_downloaded_platform_declares() {
    let base = TempDir::new().expect("base");
    let (stub, _server) = empty_repository();
    let (native, _native_server) = spawn_native_repository();
    let (family, other) = if cfg!(windows) {
        ("unix", "linux-x86_64")
    } else {
        ("windows", "windows-x86_64")
    };
    let profile = format!(
        "\n  <profiles><profile><id>native</id><activation><os><family>{family}</family></os>\
         </activation><repositories><repository><id>native-http</id><url>{native}</url>\
         </repository></repositories><dependencies>{NATIVE_DEPENDENCY}</dependencies>\
         </profile></profiles>"
    );
    let project = base.path().join("project");
    write_project(&project, &stub, &pom("", &profile));
    let current = rv_lock::Platform::current().expect("platform").to_string();
    let home = TempDir::new().expect("home");
    let sync = run_raeva(
        &project,
        home.path(),
        &["sync", "--platforms", &format!("{current},{other}")],
    );
    assert_success(&sync, "sync of two platforms");

    let cold = TempDir::new().expect("cold home");
    let frozen = run_raeva(&project, cold.path(), &["sync", "--frozen"]);
    assert_success(&frozen, "frozen sync");
}

/// A token that names an in-project directory through a symlink no current
/// declaration uses is undeclared: `--frozen --offline` resolves afresh and
/// reports the drift, and `lock verify --download` will not fetch from it.
#[cfg(unix)]
#[test]
fn an_undeclared_symlink_token_grants_nothing() {
    let base = TempDir::new().expect("base");
    let home = TempDir::new().expect("home");
    let (stub, _server) = empty_repository();
    let project = base.path().join("project");
    write_project(&project, &stub, &pom("", ""));
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "initial sync");
    std::os::unix::fs::symlink("repository", project.join("link")).expect("symlink");
    let lock_path = project.join("raeva.lock");
    let edited = fs::read_to_string(&lock_path)
        .expect("read lock")
        .replace("repo_url = \"./repository/\"", "repo_url = \"./link/\"");
    fs::write(&lock_path, &edited).expect("write edited lock");

    let frozen = run_raeva(&project, home.path(), &["sync", "--frozen", "--offline"]);
    assert_status(&frozen, 7, "frozen sync of undeclared symlink token");
    assert!(
        stderr(&frozen).contains("origin ./link/ -> ./repository/"),
        "{}",
        stderr(&frozen)
    );

    // Verify resolves the project to learn what its POMs declare, which
    // fetches the jar from `./repository/` as sync would, but downloads
    // nothing for the row that names `./link/`.
    let cold = TempDir::new().expect("cold home");
    let verify = run_raeva(&project, cold.path(), &["lock", "verify", "--download"]);
    assert_status(&verify, 7, "verify --download of undeclared symlink token");
    let verify_output = format!(
        "{}{}",
        String::from_utf8_lossy(&verify.stdout),
        stderr(&verify)
    );
    assert!(
        verify_output.contains("untrusted origin ./link/"),
        "{verify_output}"
    );
    assert!(
        verify_output.contains("FROZEN_RESOLUTION_FAILED"),
        "{verify_output}"
    );
    let cold = TempDir::new().expect("cold home");
    let verify = run_raeva(
        &project,
        cold.path(),
        &["--json", "lock", "verify", "--download"],
    );
    let envelope: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("verify JSON");
    assert_eq!(envelope["data"]["downloaded"], 0, "{envelope}");
    assert_eq!(envelope["data"]["untrusted_origin"], 2, "{envelope}");
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), edited);
}

/// A malformed origin is reported without its text, both by a reader that
/// refuses the lock and by the plain sync that regenerates it, because the
/// text may be a URL with credentials.
#[test]
fn a_malformed_origin_is_not_repeated_in_errors() {
    let base = TempDir::new().expect("base");
    let home = TempDir::new().expect("home");
    let (stub, _server) = empty_repository();
    let project = base.path().join("project");
    write_project(&project, &stub, &pom("", ""));
    assert_success(&run_raeva(&project, home.path(), &["sync"]), "initial sync");
    let lock_path = project.join("raeva.lock");
    let original = fs::read_to_string(&lock_path).expect("read lock");
    let secret = ".https://user:s3cret@repo.example/";

    for (label, edited) in [
        (
            "artifact row",
            original.replace(
                "repo_url = \"./repository/\"",
                &format!("repo_url = \"{secret}\""),
            ),
        ),
        (
            "repo_ids key",
            original.replace("./repository/\\t", &format!("{secret}\\t")),
        ),
    ] {
        assert_ne!(edited, original, "{label}");
        fs::write(&lock_path, &edited).expect("write edited lock");
        let tree = run_raeva(&project, home.path(), &["tree"]);
        assert_status(&tree, 3, &format!("{label}: tree of malformed origin"));
        assert!(
            !stderr(&tree).contains("s3cret"),
            "{label}: {}",
            stderr(&tree)
        );

        let sync = run_raeva(&project, home.path(), &["sync"]);
        assert_success(&sync, &format!("{label}: regenerating sync"));
        assert!(
            stderr(&sync).contains("regenerating raeva.lock") && !stderr(&sync).contains("s3cret"),
            "{label}: {}",
            stderr(&sync)
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), original, "{label}");
    }
}

fn lib_pom_with(repository: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><repositories><repository>\
         <id>shared</id><url>{repository}</url></repository></repositories><dependencies>\
         <dependency><groupId>org.test</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency></dependencies></project>"
    )
}

fn copy_dir(source: &Path, target: &Path) {
    rv_test_support::fixtures::copy_tree_skipping(source, target, |_| false);
}

/// A `file:` repository outside the project that shares a directory with it
/// is recorded relative to the project, with `../` segments, so the same
/// tree moved deeper passes `--frozen`, restores a seed saved before the
/// move, and exports. A directory name holding `\` or `%` is escaped.
#[test]
fn a_repository_beside_the_project_moves_with_the_tree() {
    let mut cases = vec![
        (
            "proj",
            "shared",
            "file://${project.basedir}/../shared/",
            "../shared/",
            false,
        ),
        ("proj", "shared", "file:../shared/", "../shared/", false),
        (
            "proj",
            "shared",
            "file://${maven.multiModuleProjectDirectory}/shared/",
            "../shared/",
            true,
        ),
        (
            "apps/web",
            "libs/shared",
            "file://${project.basedir}/../../libs/shared/",
            "../../libs/shared/",
            false,
        ),
        (
            "proj",
            "a%b",
            "file://${project.basedir}/../a%25b/",
            "../a%25b/",
            false,
        ),
        (
            "proj",
            "my repo#1",
            "file://${project.basedir}/../my%20repo%231/",
            "../my%20repo%231/",
            false,
        ),
        (
            "proj",
            "proj/in%b",
            "file://${project.basedir}/in%25b/",
            "./in%25b/",
            false,
        ),
    ];
    if cfg!(unix) {
        cases.push((
            "proj",
            "a\\b?",
            "file://${project.basedir}/../a%5Cb%3F/",
            "../a%5Cb%3F/",
            false,
        ));
    }
    let (stub, _server) = empty_repository();
    for (project_dir, repository_dir, url, token, launcher) in cases {
        let case = format!("{url} from {project_dir}");
        let base = TempDir::new().expect("base");
        let tree = base.path().join("tree");
        let project = tree.join(project_dir);
        fs::create_dir_all(&project).expect("create project");
        if launcher {
            fs::create_dir(tree.join(".mvn")).expect("create .mvn");
        }
        publish_lib(&tree.join(repository_dir));
        write_repo_toml(&project, "stub", &stub);
        fs::write(project.join("pom.xml"), lib_pom_with(url)).expect("write pom.xml");
        let home = TempDir::new().expect("home");
        assert_success(&run_raeva(&project, home.path(), &["sync"]), &case);
        let lock = rv_lock::Lockfile::read(&project.join("raeva.lock")).expect("lock");
        assert_eq!(lock.platforms[0].artifacts[0].repo_url, token, "{case}");
        let seed = base.path().join("seed");
        let seed = seed.to_str().unwrap();
        assert_success(
            &run_raeva(&project, home.path(), &["seed", "save", seed]),
            &format!("{case} seed save"),
        );

        let moved = base.path().join("moved/deeper/tree");
        copy_dir(&tree, &moved);
        let project = moved.join(project_dir);
        let fresh = TempDir::new().expect("home");
        let output = run_raeva(&project, fresh.path(), &["sync", "--frozen"]);
        assert_success(&output, &format!("{case} frozen after the move"));
        let restored = TempDir::new().expect("home");
        let output = run_raeva(&project, restored.path(), &["seed", "restore", seed]);
        assert_success(&output, &format!("{case} seed restore after the move"));
        let output = run_raeva(
            &project,
            restored.path(),
            &["--offline", "sync", "--frozen"],
        );
        assert_success(&output, &format!("{case} offline frozen from the seed"));
        let m2 = base.path().join("m2");
        let output = run_raeva(
            &project,
            fresh.path(),
            &["export-m2", "--m2-path", m2.to_str().unwrap()],
        );
        assert_success(&output, &format!("{case} export"));
        assert_eq!(
            fs::read(lib_dir(&m2).join("lib-1.0.jar")).expect("exported jar"),
            LIB_JAR,
            "{case}"
        );
        // Each plan URL is relative to the directory of raeva.lock.
        let output = run_raeva(&project, fresh.path(), &["export-m2", "--plan-json"]);
        assert_success(&output, &format!("{case} plan"));
        let plan: serde_json::Value = serde_json::from_slice(&output.stdout).expect("plan");
        let base = url::Url::from_directory_path(&project).unwrap();
        for file in plan["files"].as_array().expect("files") {
            let url = base.join(file["url"].as_str().expect("url")).unwrap();
            let bytes = fs::read(url.to_file_path().unwrap()).expect("the file the url names");
            assert_eq!(
                crate::common::sha256_hex(&bytes),
                file["sha256"],
                "{case}: {url}"
            );
        }
    }
}

/// A seed restored through a symbolic link to the project serves an
/// offline export from the same home: the restore takes the routes of the
/// repository beside the project that the lock records, through whichever
/// path names it.
#[cfg(unix)]
#[test]
fn a_seed_restored_through_a_link_exports_offline_from_the_same_home() {
    let (stub, _server) = empty_repository();
    let base = TempDir::new().expect("base");
    let base = dunce::canonicalize(base.path()).expect("canonical base");
    let tree = base.join("real/tree");
    let project = tree.join("proj");
    fs::create_dir_all(tree.join(".mvn")).expect("create .mvn");
    fs::create_dir_all(&project).expect("create project");
    publish_lib(&tree.join("shared"));
    write_repo_toml(&project, "stub", &stub);
    let url = "file://${maven.multiModuleProjectDirectory}/shared/";
    fs::write(project.join("pom.xml"), lib_pom_with(url)).expect("write pom.xml");
    std::os::unix::fs::symlink("real", base.join("via")).expect("link");
    let linked = base.join("via/tree/proj");
    let home = TempDir::new().expect("home");
    assert_success(&run_raeva(&linked, home.path(), &["sync"]), "sync");
    let seed = base.join("seed");
    let seed = seed.to_str().unwrap();
    let saved = run_raeva(&linked, home.path(), &["seed", "save", seed]);
    assert_success(&saved, "seed save");

    let restored = TempDir::new().expect("home");
    let output = run_raeva(&linked, restored.path(), &["seed", "restore", seed]);
    assert_success(&output, "seed restore");
    let m2 = base.join("m2");
    let output = run_raeva(
        &linked,
        restored.path(),
        &["--offline", "export-m2", "--m2-path", m2.to_str().unwrap()],
    );
    assert_success(&output, "offline export-m2 after the restore");
    assert_eq!(
        fs::read(lib_dir(&m2).join("lib-1.0.jar")).expect("exported jar"),
        LIB_JAR
    );
    let again = base.join("seed again");
    let output = run_raeva(
        &linked,
        restored.path(),
        &["seed", "save", again.to_str().unwrap()],
    );
    assert_success(&output, "seed save from the restored home");
}

/// A project reached through a symbolic link and by the path it leads to is
/// one project, and the repository beside it one repository, declared as
/// the path the run reached the project by: what a run through one path
/// stored, `sync --frozen`, `raeva mvn` and `export-m2` through the other
/// take offline from the same home.
#[cfg(unix)]
#[test]
fn a_project_through_a_link_and_by_its_own_path_reads_one_store() {
    let server = crate::plugin_lock::repository();
    let url = format!("http://{}/", server.addr());
    let (template, _) = crate::plugin_lock::plugin_project(&url);
    let base = TempDir::new().expect("base");
    let base = dunce::canonicalize(base.path()).expect("canonical base");
    let real = base.join("real/proj");
    copy_dir(template.path(), &real);
    publish_lib(&base.join("real/shared"));
    let pom = fs::read_to_string(real.join("pom.xml")).expect("pom.xml");
    let pom = pom.replacen(
        "</project>",
        "<repositories><repository><id>shared</id>\
         <url>file://${maven.multiModuleProjectDirectory}/../shared/</url></repository>\
         </repositories>\
         <dependencies><dependency><groupId>org.test</groupId><artifactId>lib</artifactId>\
         <version>1.0</version></dependency></dependencies></project>",
        1,
    );
    fs::write(real.join("pom.xml"), pom).expect("write pom.xml");
    crate::maven_build::fake_launcher(&real.join("mvnw"), "3.9.12", "mvnw");
    std::os::unix::fs::symlink("real", base.join("via")).expect("link");
    let linked = base.join("via/proj");
    for (first, then) in [(&linked, &real), (&real, &linked)] {
        let case = format!("synced in {}, run in {}", first.display(), then.display());
        for written in ["raeva.lock", "raeva.toml", "mvnw.args"] {
            let _ = fs::remove_file(real.join(written));
        }
        let home = TempDir::new().expect("home");
        fs::create_dir_all(home.path().join(".m2")).expect("create .m2");
        // The mirror leaves the repository beside the project to itself.
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>stub</id><url>{url}</url>\
                 <mirrorOf>external:*</mirrorOf></mirror></mirrors></settings>"
            ),
        )
        .expect("write settings.xml");
        let sync = run_raeva(first, home.path(), &["sync", "--build", "test"]);
        assert_success(&sync, &format!("{case}: sync --build"));
        let frozen = run_raeva(then, home.path(), &["--offline", "sync", "--frozen"]);
        assert_success(&frozen, &format!("{case}: sync --frozen"));
        let mvn = run_raeva(then, home.path(), &["mvn", "test"]);
        assert_success(&mvn, &format!("{case}: raeva mvn"));
        assert!(real.join("mvnw.args").exists(), "{case}: Maven did not run");
        let m2 = base.join("m2");
        let _ = fs::remove_dir_all(&m2);
        let args = ["--offline", "export-m2", "--m2-path", m2.to_str().unwrap()];
        assert_success(
            &run_raeva(then, home.path(), &args),
            &format!("{case}: export-m2"),
        );
        assert_eq!(
            fs::read(lib_dir(&m2).join("lib-1.0.jar")).expect("exported jar"),
            LIB_JAR,
            "{case}"
        );
    }
}

/// A plugin and a build extension from a plugin repository beside the
/// project, which the POM names as the path the run reached the project
/// by, through a symbolic link, and also declares under another id as a
/// repository: a seed saved there restores into a fresh home through the
/// plugin repository's route, by either path, and with the repository gone
/// the store stands for its jars: a sync checks and keeps the lock that the
/// extension's handler types a dependency in, and `raeva mvn` and `sync
/// --frozen` run. Central serves the same POMs, as the store keeps no POM a
/// file: repository serves.
#[cfg(unix)]
#[test]
fn a_plugin_from_a_repository_beside_a_linked_project_restores_from_a_seed() {
    // Central serves Maven's own plugins, the POMs of these two with other
    // jars, and `t:web`, a war the build extension types.
    let server = StubServer::start(|request| {
        let jar = |artifact: &str| match artifact {
            "demo-maven-plugin" | "bext" => (crate::plugin_lock::OTHER_JAR, true),
            _ => (crate::plugin_lock::JAR, true),
        };
        let path = request.path.trim_start_matches('/');
        match path.starts_with("t/web/1/web-1.war") {
            true => crate::common::with_sha256(path, [("t/web/1/web-1.war", b"web")]),
            false => crate::plugin_lock::serve(request, None, jar, |_| false),
        }
    });
    let stub = format!("http://{}/", server.addr());
    let base = TempDir::new().expect("base");
    let base = dunce::canonicalize(base.path()).expect("canonical base");
    let real = base.join("real/proj");
    let shared = base.join("real/shared");
    for artifact in ["demo-maven-plugin", "bext"] {
        let dir = shared.join(format!("t/{artifact}/1"));
        fs::create_dir_all(&dir).expect("create repository");
        let pom = crate::common::pom(artifact, "<packaging>maven-plugin</packaging>");
        fs::write(dir.join(format!("{artifact}-1.pom")), pom).expect("write pom");
        let jar = match artifact {
            "bext" => crate::artifact_types::extension_jar(b"bext"),
            _ => crate::plugin_lock::JAR.to_vec(),
        };
        fs::write(dir.join(format!("{artifact}-1.jar")), jar).expect("write jar");
    }
    fs::create_dir_all(real.join(".mvn")).expect("create .mvn");
    fs::write(
        real.join("pom.xml"),
        crate::common::pom(
            "app",
            "<packaging>pom</packaging><repositories><repository><id>deps</id>\
             <url>file://${maven.multiModuleProjectDirectory}/../shared/</url></repository>\
             </repositories><dependencies><dependency><groupId>t</groupId>\
             <artifactId>web</artifactId><version>1</version><type>executable-war</type>\
             </dependency></dependencies><pluginRepositories><pluginRepository><id>shared</id>\
             <url>file://${maven.multiModuleProjectDirectory}/../shared/</url>\
             </pluginRepository></pluginRepositories><build><extensions><extension>\
             <groupId>t</groupId><artifactId>bext</artifactId><version>1</version>\
             </extension></extensions><plugins><plugin><groupId>t</groupId>\
             <artifactId>demo-maven-plugin</artifactId><version>1</version><executions>\
             <execution><phase>validate</phase><goals><goal>run</goal></goals></execution>\
             </executions></plugin></plugins></build>",
        ),
    )
    .expect("write pom.xml");
    crate::maven_build::fake_launcher(&real.join("mvnw"), "3.9.12", "mvnw");
    std::os::unix::fs::symlink("real", base.join("via")).expect("link");
    let linked = base.join("via/proj");
    let settings = |home: &Path| {
        fs::create_dir_all(home.join(".m2")).expect("create .m2");
        fs::write(
            home.join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>stub</id><url>{stub}</url>\
                 <mirrorOf>external:*</mirrorOf></mirror></mirrors></settings>"
            ),
        )
        .expect("write settings.xml");
    };
    let home = TempDir::new().expect("home");
    settings(home.path());
    let sync = run_raeva(&linked, home.path(), &["sync", "--build", "test"]);
    assert_success(&sync, "sync --build");
    let seed = base.join("seed");
    let seed = seed.to_str().unwrap();
    assert_success(
        &run_raeva(&linked, home.path(), &["seed", "save", seed]),
        "seed save",
    );

    // With the repository gone, the store alone holds the two jars.
    fs::rename(&shared, base.join("away")).expect("move the repository away");
    for project in [&linked, &real] {
        let case = format!("run in {}", project.display());
        let restored = TempDir::new().expect("home");
        settings(restored.path());
        let output = run_raeva(project, restored.path(), &["seed", "restore", seed]);
        assert_success(&output, &format!("{case}: seed restore"));
        // The stored jars stand for the extension that types `t:web`, so
        // the sync's check of the lock resolves without the repository
        // and keeps it.
        let output = run_raeva(project, restored.path(), &["sync", "--build", "test"]);
        assert_success(&output, &format!("{case}: sync"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("raeva.lock is up to date"),
            "{case}: {stderr}"
        );
        let _ = fs::remove_file(real.join("mvnw.args"));
        let output = run_raeva(project, restored.path(), &["mvn", "test"]);
        assert_success(&output, &format!("{case}: raeva mvn"));
        assert!(real.join("mvnw.args").exists(), "{case}: Maven did not run");
        let frozen = ["--offline", "sync", "--frozen"];
        let output = run_raeva(project, restored.path(), &frozen);
        assert_success(&output, &format!("{case}: sync --frozen"));
    }
}

/// A repository beside the project written with
/// `${maven.multiModuleProjectDirectory}`, which a mirror serves, is not
/// reported as ignored: the declaration as written, a file: URL whose host
/// is the expression, waits for the interpolated one, which the mirror
/// serves.
#[test]
fn a_mirrored_repository_named_by_the_project_directory_is_not_reported_ignored() {
    let mirror = StubServer::start(|request| {
        let files = [
            ("org/test/lib/1.0/lib-1.0.pom", LIB_POM),
            ("org/test/lib/1.0/lib-1.0.jar", LIB_JAR),
        ];
        crate::common::with_sha1(request.path.trim_start_matches('/'), files)
    });
    let url = format!("http://{}/", mirror.addr());
    let base = TempDir::new().expect("base");
    let project = base.path().join("proj");
    fs::create_dir_all(project.join(".mvn")).expect("create .mvn");
    publish_lib(&base.path().join("shared"));
    fs::write(
        project.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>app</artifactId><version>1</version><repositories><repository>\
         <id>shared</id><url>file://${maven.multiModuleProjectDirectory}/../shared/</url>\
         </repository></repositories><dependencies><dependency><groupId>org.test\
         </groupId><artifactId>lib</artifactId><version>1.0</version></dependency>\
         </dependencies></project>",
    )
    .expect("write pom.xml");
    let home = TempDir::new().expect("home");
    fs::create_dir_all(home.path().join(".m2")).expect("create .m2");
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>m</id><url>{url}</url><mirrorOf>shared</mirrorOf>\
             </mirror><mirror><id>c</id><url>{url}</url><mirrorOf>external:*</mirrorOf>\
             </mirror></mirrors></settings>"
        ),
    )
    .expect("write settings.xml");
    for args in [&["sync"][..], &["--offline", "sync", "--frozen"]] {
        let output = run_raeva(&project, home.path(), args);
        assert_success(&output, &args.join(" "));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("REPOSITORY_IGNORED"), "{args:?}: {stderr}");
    }
    let lock = fs::read_to_string(project.join("raeva.lock")).expect("raeva.lock");
    assert!(lock.contains("repo_url = \"../shared/\""), "{lock}");
}

/// A plugin from a plugin repository beside the project, which a mirror
/// serves: with the metadata cache gone, `sync --frozen` offline takes its
/// POM from the store, as it does a plugin's from Central, through the
/// repository at the directory raeva.lock records relative to the project,
/// under the spelling the POM gives it there, here through a link.
#[cfg(unix)]
#[test]
fn an_offline_check_takes_a_mirrored_plugin_pom_beside_the_project_from_the_store() {
    let server = StubServer::start(|request| {
        crate::plugin_lock::serve(
            request,
            None,
            |_| (crate::plugin_lock::JAR, true),
            |_| false,
        )
    });
    let mirror = format!("http://{}/", server.addr());
    let base = TempDir::new().expect("base");
    let real = base.path().join("real");
    fs::create_dir_all(real.join("shared")).expect("create repository");
    std::os::unix::fs::symlink(&real, base.path().join("via")).expect("link");
    for (dir, url) in [
        (
            "real/proj",
            "file://${maven.multiModuleProjectDirectory}/../shared/",
        ),
        (
            "via/proj",
            "file://${maven.multiModuleProjectDirectory}/../shared/",
        ),
        ("via/proj", "file://${project.basedir}/../shared/"),
    ] {
        let project = base.path().join(dir);
        fs::create_dir_all(project.join(".mvn")).expect("create .mvn");
        fs::write(
            project.join("pom.xml"),
            crate::common::pom(
                "app",
                &format!("<packaging>pom</packaging><pluginRepositories><pluginRepository><id>shared</id>\
                 <url>{url}</url></pluginRepository>\
                 </pluginRepositories><build><plugins><plugin><groupId>t</groupId>\
                 <artifactId>demo-maven-plugin</artifactId><version>1</version><executions>\
                 <execution><phase>validate</phase><goals><goal>run</goal></goals></execution>\
                 </executions></plugin></plugins></build>"),
            ),
        )
        .expect("write pom.xml");
        crate::maven_build::fake_launcher(&project.join("mvnw"), "3.9.12", "mvnw");
        let home = TempDir::new().expect("home");
        fs::create_dir_all(home.path().join(".m2")).expect("create .m2");
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>m</id><url>{mirror}</url><mirrorOf>shared</mirrorOf>\
                 </mirror><mirror><id>c</id><url>{mirror}</url><mirrorOf>external:*</mirrorOf>\
                 </mirror></mirrors></settings>"
            ),
        )
        .expect("write settings.xml");
        let sync = run_raeva(&project, home.path(), &["sync", "--build", "test"]);
        assert_success(&sync, &format!("sync --build in {dir} with {url}"));
        let lock = fs::read_to_string(project.join("raeva.lock")).expect("raeva.lock");
        assert!(lock.contains("repo_url = \"../shared/\""), "{lock}");
        fs::remove_file(home.path().join("metadata.db")).expect("remove metadata.db");
        for file in ["metadata.db-wal", "metadata.db-shm"] {
            let _ = fs::remove_file(home.path().join(file));
        }
        let frozen = run_raeva(&project, home.path(), &["--offline", "sync", "--frozen"]);
        assert_success(&frozen, &format!("sync --frozen in {dir} with {url}"));
        fs::remove_dir_all(&project).expect("remove the project");
    }
}

/// A project moved without the repository beside it does not pass
/// `--frozen`: a URL that still names the repository where it was records
/// another relative origin from the new place, and one written relative to
/// the project names a directory there that is missing or holds other files.
#[test]
fn a_project_moved_without_the_repository_beside_it_does_not_pass() {
    let (stub, _server) = empty_repository();
    let base = TempDir::new().expect("base");
    let base = dunce::canonicalize(base.path()).expect("canonical base");
    let tree = base.join("tree");
    publish_lib(&tree.join("shared"));
    let absolute = url::Url::from_directory_path(tree.join("shared"))
        .unwrap()
        .to_string();
    let other = base.join("other");
    for (url, elsewhere, code) in [
        (absolute.as_str(), None, 7),
        ("file://${project.basedir}/../shared/", None, 5),
        (
            "file://${project.basedir}/../shared/",
            Some(b"other bytes".as_slice()),
            7,
        ),
    ] {
        let case = format!("{url} with {elsewhere:?} beside the moved project");
        let project = tree.join("proj");
        fs::create_dir_all(&project).expect("create project");
        write_repo_toml(&project, "stub", &stub);
        fs::write(project.join("pom.xml"), lib_pom_with(url)).expect("write pom.xml");
        let _ = fs::remove_file(project.join("raeva.lock"));
        let home = TempDir::new().expect("home");
        assert_success(&run_raeva(&project, home.path(), &["sync"]), &case);
        let lock = rv_lock::Lockfile::read(&project.join("raeva.lock")).expect("lock");
        assert_eq!(
            lock.platforms[0].artifacts[0].repo_url, "../shared/",
            "{case}"
        );

        if other.exists() {
            fs::remove_dir_all(&other).expect("clear the other place");
        }
        let moved = other.join("proj");
        copy_dir(&project, &moved);
        if let Some(bytes) = elsewhere {
            publish_lib(&other.join("shared"));
            fs::write(other.join("shared/org/test/lib/1.0/lib-1.0.jar"), bytes).expect("jar");
        }
        let fresh = TempDir::new().expect("home");
        for (what, home) in [("fresh", fresh.path()), ("warm", home.path())] {
            let output = run_raeva(&moved, home, &["sync", "--frozen"]);
            assert_status(&output, code, &format!("{case}, {what} home"));
        }
    }
}

/// A jar from a `file:` repository outside the project, searched first, and
/// its POM from a later HTTP repository. Once the repository's directory is
/// gone, as an unmounted share's is, the jar raeva.lock pins, intact in the
/// store, satisfies an offline sync and a frozen check, offline or not. A
/// directory that is there but no longer holds the jar is read as it is.
#[test]
fn a_gone_file_repository_leaves_the_pinned_jar_to_the_store() {
    let (project, home, mount) = (
        TempDir::new().expect("project"),
        TempDir::new().expect("home"),
        TempDir::new().expect("mount"),
    );
    let share = mount.path().join("share");
    crate::common::write_with_sha256(&share.join("org/test/lib/1.0/lib-1.0.jar"), LIB_JAR);
    let server = StubServer::start(|request| {
        with_sha256(&request.path, [("/org/test/lib/1.0/lib-1.0.pom", LIB_POM)])
    });
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"share\"\nurl = \"{}\"\n\n\
             [[repositories]]\nid = \"remote\"\nurl = \"http://{}/\"\n",
            url::Url::from_directory_path(&share).unwrap(),
            server.addr()
        ),
    )
    .expect("write raeva.toml");
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version>\
         </dependency></dependencies></project>",
    )
    .expect("write pom.xml");
    assert_success(&run_raeva(project.path(), home.path(), &["sync"]), "sync");

    fs::remove_dir_all(&share).expect("unmount the share");
    let mut refused = Vec::new();
    for args in [
        &["sync", "--offline"][..],
        &["sync", "--offline", "--frozen"],
        &["sync", "--frozen"],
    ] {
        let output = run_raeva(project.path(), home.path(), args);
        if !output.status.success() {
            refused.push(format!("{args:?}: {}", stderr(&output)));
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");

    fs::create_dir_all(&share).expect("an empty share");
    let output = run_raeva(
        project.path(),
        home.path(),
        &["sync", "--offline", "--frozen"],
    );
    assert!(
        !output.status.success(),
        "an empty share: {}",
        stderr(&output)
    );
}

/// Two `file:` repositories outside the project: the first holds the jar,
/// the second its POM. Once the first's directory is gone and the second
/// publishes other bytes for the jar, a run that keeps the lock's choices
/// takes the pinned jar from the store, but a sync without the pin and
/// `sync --update`, offline or not, read the second.
#[test]
fn a_gone_file_repository_does_not_hide_a_replacement_from_an_update() {
    let (project, home, mount) = (
        TempDir::new().expect("project"),
        TempDir::new().expect("home"),
        TempDir::new().expect("mount"),
    );
    let (share, later) = (mount.path().join("share"), mount.path().join("later"));
    let jar = "org/test/lib/1.0/lib-1.0.jar";
    crate::common::write_with_sha256(&share.join(jar), LIB_JAR);
    crate::common::write_with_sha256(&later.join("org/test/lib/1.0/lib-1.0.pom"), LIB_POM);
    let url = |dir: &Path| url::Url::from_directory_path(dir).unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"share\"\nurl = \"{}\"\n\n\
             [[repositories]]\nid = \"later\"\nurl = \"{}\"\n",
            url(&share),
            url(&later)
        ),
    )
    .expect("write raeva.toml");
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
         <artifactId>root</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.test</groupId><artifactId>lib</artifactId><version>1.0</version>\
         </dependency></dependencies></project>",
    )
    .expect("write pom.xml");
    assert_success(&run_raeva(project.path(), home.path(), &["sync"]), "sync");
    let lock_path = project.path().join("raeva.lock");
    let locked = fs::read_to_string(&lock_path).expect("read raeva.lock");
    let pinned = |bytes: &[u8]| {
        fs::read_to_string(&lock_path)
            .expect("read raeva.lock")
            .contains(&crate::common::sha256_hex(bytes))
    };
    assert!(pinned(LIB_JAR), "{locked}");

    fs::remove_dir_all(&share).expect("unmount the share");
    let replaced: &[u8] = b"lib artifact bytes, published again";
    crate::common::write_with_sha256(&later.join(jar), replaced);
    let mut refused = Vec::new();
    for args in [
        &["sync"][..],
        &["sync", "--offline"],
        &["sync", "--offline", "--frozen"],
        &["sync", "--frozen"],
    ] {
        let output = run_raeva(project.path(), home.path(), args);
        if !output.status.success() {
            refused.push(format!("{args:?}: {}", stderr(&output)));
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
    assert_eq!(
        fs::read_to_string(&lock_path).expect("read raeva.lock"),
        locked
    );

    fs::remove_file(&lock_path).expect("remove raeva.lock");
    assert_success(
        &run_raeva(project.path(), home.path(), &["sync", "--offline"]),
        "sync --offline without a lock",
    );
    assert!(pinned(replaced), "without a pin");

    for args in [
        &["sync", "--update", "--offline"][..],
        &["sync", "--update"],
    ] {
        fs::write(&lock_path, &locked).expect("restore raeva.lock");
        assert_success(
            &run_raeva(project.path(), home.path(), args),
            &format!("{args:?}"),
        );
        assert!(pinned(replaced), "after {args:?}");
    }
}
