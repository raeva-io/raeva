use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rv_lock::Lockfile;
use rv_maven_types::BlobId;
use rv_test_support::http::{Response, StubServer};
use tempfile::TempDir;

use crate::common::{
    assert_status, assert_success, local_central, raeva_command, run_raeva, serve_sha256, sha1_hex,
    stderr, with_sha1, write_repo_toml,
};

const POM: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
<artifactId>lib</artifactId><version>1</version></project>";
const JAR_PATH: &str = "/test/lib/1/lib-1.jar";
const SNAPSHOT_POM: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
<artifactId>lib</artifactId><version>1-SNAPSHOT</version></project>";

/// A repository serving `jar` and a POM. The jars here are zip archives
/// without entries, their comment naming them: a jar raeva takes without a
/// checksum file.
fn repository(jar: &'static [u8], checksum: bool) -> (String, StubServer) {
    let server = StubServer::start(move |request| serve(&request.path, jar, checksum));
    (format!("http://{}/", server.addr()), server)
}

fn serve(request: &str, jar: &'static [u8], checksum: bool) -> Response {
    let metadata =
        b"<metadata><versioning><versions><version>1</version></versions></versioning></metadata>";
    let snapshot = b"<metadata><groupId>test</groupId><artifactId>lib</artifactId>\
        <version>1-SNAPSHOT</version><versioning><snapshot><timestamp>20260101.010101</timestamp>\
        <buildNumber>1</buildNumber></snapshot><lastUpdated>20260101010101</lastUpdated>\
        </versioning></metadata>";
    let build = "/test/lib/1-SNAPSHOT/lib-1-20260101.010101-1";
    for (path, bytes) in [
        ("/test/lib/1/lib-1.pom", POM),
        (JAR_PATH, jar),
        ("/test/lib/maven-metadata.xml", metadata),
        ("/test/lib/1-SNAPSHOT/maven-metadata.xml", snapshot),
        (&format!("{build}.pom"), SNAPSHOT_POM),
        (&format!("{build}.jar"), jar),
    ] {
        if request == path {
            return Response::new(200, bytes);
        }
        if request == format!("{path}.sha256") && (checksum || bytes != jar) {
            return Response::new(200, BlobId::from_bytes(bytes).to_string());
        }
    }
    Response::new(404, "")
}

fn project(path: &Path, url: &str) {
    fs::create_dir_all(path).unwrap();
    write_repo_toml(path, "repo", url);
    fs::write(
        path.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
}

fn assert_jar(project: &Path, jar: &[u8], url: &str) {
    let lock = Lockfile::read(&project.join("raeva.lock")).unwrap();
    let row = &lock.platforms[0].artifacts[0];
    assert_eq!(row.sha256(), Some(&BlobId::from_bytes(jar)));
    assert_eq!(row.repo_url, url);
}

#[test]
fn an_alternate_repository_cannot_replace_a_pinned_dependency_pom() {
    alternate_repository_pom_pin("", "lib");
}

#[test]
fn an_alternate_repository_cannot_replace_pinned_support_poms() {
    for (body, pinned) in [
        (
            "<parent><groupId>test</groupId><artifactId>parent</artifactId>\
             <version>1</version><relativePath/></parent>",
            "parent",
        ),
        (
            "<dependencyManagement><dependencies><dependency><groupId>test</groupId>\
             <artifactId>bom</artifactId><version>1</version><type>pom</type>\
             <scope>import</scope></dependency></dependencies></dependencyManagement>",
            "bom",
        ),
        (
            "<distributionManagement><relocation><artifactId>target</artifactId>\
             </relocation></distributionManagement>",
            "lib",
        ),
    ] {
        alternate_repository_pom_pin(body, pinned);
    }
}

fn alternate_repository_pom_pin(body: &str, pinned: &str) {
    let base = TempDir::new().unwrap();
    let first = base.path().join("first");
    let second = base.path().join("second");
    fs::create_dir_all(&first).unwrap();
    let publish = |repo: &Path, artifact: &str, bytes: &[u8]| {
        let dir = repo.join(format!("test/{artifact}/1"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{artifact}-1.pom")), bytes).unwrap();
        fs::write(
            dir.join(format!("{artifact}-1.pom.sha256")),
            BlobId::from_bytes(bytes).as_str(),
        )
        .unwrap();
        fs::write(
            dir.join(format!("{artifact}-1.jar")),
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
        )
        .unwrap();
    };
    let files: Vec<_> = ["lib", "parent", "bom", "target"]
        .into_iter()
        .map(|artifact| {
            let body = if artifact == "lib" {
                body
            } else {
                "<packaging>pom</packaging>"
            };
            let pom = format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
                 <artifactId>{artifact}</artifactId><version>1</version>{body}</project>"
            );
            publish(&second, artifact, pom.as_bytes());
            (artifact, pom)
        })
        .collect();
    let first_url = url::Url::from_directory_path(&first).unwrap().to_string();
    let second_url = url::Url::from_directory_path(&second).unwrap().to_string();
    let app = base.path().join("app");
    project(&app, &second_url);
    fs::write(
        app.join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"first\"\nurl = \"{first_url}\"\n\
             [[repositories]]\nid = \"central\"\nurl = \"{second_url}\"\n"
        ),
    )
    .unwrap();
    assert_success(
        &run_raeva(&app, TempDir::new().unwrap().path(), &["sync"]),
        "initial lock from the second repository",
    );
    let lock_path = app.join("raeva.lock");
    let lock = fs::read(&lock_path).unwrap();
    let original = &files
        .iter()
        .find(|(artifact, _)| *artifact == pinned)
        .unwrap()
        .1;
    let original_pin = BlobId::from_bytes(original.as_bytes());
    let locked = Lockfile::read(&lock_path).unwrap();
    if body.is_empty() {
        assert_eq!(
            locked.platforms[0].artifacts[0].pom_sha256,
            Some(original_pin.clone())
        );
    } else {
        assert!(
            locked.platforms[0]
                .support_poms
                .values()
                .any(|pom| pom.sha256 == original_pin)
        );
    }
    for (artifact, pom) in &files {
        publish(&first, artifact, pom.as_bytes());
    }
    let modified = format!("{original}<!-- republished -->");
    publish(&first, pinned, modified.as_bytes());
    let pom = fs::read_to_string(app.join("pom.xml")).unwrap();
    fs::write(
        app.join("pom.xml"),
        pom.replacen("</modelVersion>", "</modelVersion><name>edited</name>", 1),
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    let output = run_raeva(&app, home.path(), &["sync"]);
    let modified_pin = BlobId::from_bytes(modified.as_bytes());
    let hash = modified_pin.as_str();
    assert!(
        !home
            .path()
            .join("store/blobs")
            .join(&hash[..2])
            .join(&hash[2..4])
            .join(hash)
            .exists()
    );
    let conn = rusqlite::Connection::open(home.path().join("store/index.sqlite")).unwrap();
    for table in ["artifacts", "served_files_v2"] {
        let count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                [hash],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table} contains the refused POM");
    }
    assert_status(&output, 7, "sync refuses the alternate repository's POM");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("checksum mismatch") && stderr.contains(&first_url),
        "{stderr}"
    );
    assert_eq!(fs::read(&lock_path).unwrap(), lock);
    publish(&first, pinned, original.as_bytes());
    assert_success(
        &run_raeva(&app, home.path(), &["sync", "--update"]),
        "update after repairing the repository",
    );
    let updated = fs::read_to_string(&lock_path).unwrap();
    assert!(updated.contains(original_pin.as_str()));
    assert!(!updated.contains(hash));

    publish(&first, pinned, modified.as_bytes());
    assert_success(
        &run_raeva(&app, TempDir::new().unwrap().path(), &["sync", "--update"]),
        "update locks republished POM bytes",
    );
    assert!(fs::read_to_string(&lock_path).unwrap().contains(hash));
}

#[test]
fn mirror_evidence_is_reused_only_for_the_same_endpoint() {
    let base = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let (origin, origin_server) = repository(b"origin jar", true);
    let (mirror, mirror_server) = repository(b"mirror jar", true);
    let a = base.path().join("a");
    let b = base.path().join("b");
    project(&a, &origin);
    project(&b, &origin);
    // Only the runs in `a` see a settings.xml with the mirror; all share
    // one store.
    let maven_home = TempDir::new().unwrap();
    fs::create_dir_all(maven_home.path().join(".m2")).unwrap();
    fs::write(
        maven_home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>mirror</id><mirrorOf>*</mirrorOf>\
             <url>{mirror}</url></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
    let mirrored = |args: &[&str]| {
        let mut command = raeva_command(&a, home.path());
        crate::common::isolate_maven_user_home(&mut command, maven_home.path(), "");
        command.args(args).output().unwrap()
    };
    assert_success(&mirrored(&["sync"]), "mirror sync");
    assert_jar(&a, b"mirror jar", &origin);
    assert_success(&run_raeva(&b, home.path(), &["sync"]), "direct sync");
    assert_jar(&b, b"origin jar", &origin);
    assert!(origin_server.requests().iter().any(|r| r.path == JAR_PATH));
    assert_success(&mirrored(&["sync", "--update"]), "mirror reuse");
    assert_jar(&a, b"mirror jar", &origin);
    assert_eq!(
        mirror_server
            .requests()
            .iter()
            .filter(|r| r.path == JAR_PATH)
            .count(),
        1
    );
}

#[test]
fn lock_only_acceptance_does_not_become_repository_checksum_evidence() {
    let base = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let (url, server) = repository(
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x13\0jar without sidecar",
        false,
    );
    let a = base.path().join("a");
    let b = base.path().join("b");
    project(&a, &url);
    project(&b, &url);
    assert_success(
        &run_raeva(&a, home.path(), &["sync", "--allow-missing-checksums"]),
        "permissive sync",
    );
    assert_success(
        &run_raeva(&a, home.path(), &["sync", "--update"]),
        "pinned sync",
    );
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|r| r.path == JAR_PATH)
            .count(),
        2
    );
    let strict = run_raeva(&b, home.path(), &["sync"]);
    assert_status(&strict, 5, "fresh strict sync of lock-only evidence");
    let err = String::from_utf8_lossy(&strict.stderr);
    assert!(err.contains("checksum"), "{err}");
}

#[test]
fn shared_store_a_b_a_sync_and_export_follow_the_lock_pin() {
    let base = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let (repo_a, _a_server) = repository(
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0jar a",
        true,
    );
    let (repo_b, _b_server) = repository(
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0jar b",
        true,
    );
    let a = base.path().join("a");
    let b = base.path().join("b");
    project(&a, &repo_a);
    project(&b, &repo_b);
    assert_success(&run_raeva(&a, home.path(), &["sync"]), "sync a");
    let lock = fs::read(a.join("raeva.lock")).unwrap();
    assert_success(&run_raeva(&b, home.path(), &["sync"]), "sync b");
    let m2 = base.path().join("m2");
    let export = || {
        assert_success(
            &run_raeva(
                &a,
                home.path(),
                &["export-m2", "--m2-path", m2.to_str().unwrap()],
            ),
            "export a after b",
        );
        assert_eq!(
            fs::read(m2.join("test/lib/1/lib-1.jar")).unwrap(),
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0jar a"
        );
    };
    export();
    assert_success(
        &run_raeva(&a, home.path(), &["sync", "--update"]),
        "sync a again",
    );
    assert_eq!(fs::read(a.join("raeva.lock")).unwrap(), lock);
    assert_jar(
        &a,
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0jar a",
        &repo_a,
    );
    export();
}

/// A repository that answers 429 is not passed over for the next one, which
/// serves the same files: the lock would name whichever repository answered
/// that day. The sync fails with a network error and writes no lock, for a
/// version, a version range and a SNAPSHOT alike, and once the repository answers again
/// the lock names it. Meanwhile `--frozen` from an empty home restores the
/// pinned files from the next repository, and one that resolves again fails
/// with the network error, not as drift.
#[test]
fn a_rate_limited_repository_is_not_passed_over() {
    for version in ["1", "[1,2)", "1-SNAPSHOT"] {
        rate_limited_first_repository(version);
    }
}

fn rate_limited_first_repository(version: &str) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let jar: &'static [u8] = b"jar";
    let down = Arc::new(AtomicBool::new(true));
    let limited = {
        let down = Arc::clone(&down);
        StubServer::start(move |request| match down.load(Ordering::SeqCst) {
            true => Response::new(429, ""),
            false => serve(&request.path, jar, true),
        })
    };
    let first = format!("http://{}/", limited.addr());
    let second = repository(jar, true);
    let (_central, central) = local_central();
    let base = TempDir::new().unwrap();
    let dir = base.path().join("app");
    project(&dir, &first);
    let pom = fs::read_to_string(dir.join("pom.xml")).unwrap();
    let pom = pom.replace(
        "<version>1</version></dependency>",
        &format!("<version>{version}</version></dependency>"),
    );
    fs::write(dir.join("pom.xml"), pom).unwrap();
    fs::write(
        dir.join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"first\"\nurl = \"{first}\"\nsnapshots = true\n\
             [[repositories]]\nid = \"second\"\nurl = \"{}\"\nsnapshots = true\n{central}",
            second.0
        ),
    )
    .unwrap();
    let sync = |home: &Path, args: &[&str]| {
        raeva_command(&dir, home)
            .env("RAEVA_RETRIES", "0")
            .args(args)
            .output()
            .unwrap()
    };
    let home = TempDir::new().unwrap();
    let failed = sync(home.path(), &["sync"]);
    assert_status(&failed, 4, "sync while the first repository is limited");
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("429")
            && stderr.contains(&first)
            && stderr.contains("does not fall back to another repository"),
        "{stderr}"
    );
    assert!(!dir.join("raeva.lock").exists());
    assert!(
        second
            .1
            .requests()
            .iter()
            .all(|r| !r.path.ends_with(".jar"))
    );

    down.store(false, Ordering::SeqCst);
    assert_success(&sync(home.path(), &["sync"]), "sync once it answers");
    assert_jar(&dir, jar, &first);
    let written = fs::read(dir.join("raeva.lock")).unwrap();

    down.store(true, Ordering::SeqCst);
    let empty = TempDir::new().unwrap();
    assert_status(
        &sync(empty.path(), &["sync", "--frozen"]),
        4,
        "frozen restore stops after rate limiting",
    );
    // A POM edit makes --frozen resolve again, which from another empty
    // home meets the 429.
    let pom = fs::read_to_string(dir.join("pom.xml")).unwrap();
    let edited = pom.replace(
        "<dependencies>",
        "<properties><x>y</x></properties><dependencies>",
    );
    fs::write(dir.join("pom.xml"), edited).unwrap();
    let frozen = sync(TempDir::new().unwrap().path(), &["sync", "--frozen"]);
    assert_status(
        &frozen,
        4,
        "frozen resolution while the first repository is limited",
    );
    assert_eq!(fs::read(dir.join("raeva.lock")).unwrap(), written);
}

/// A repository that answers 429 for a few seconds is waited for, as
/// Maven waits, and the file comes from it rather than the next repository.
#[test]
fn a_short_burst_of_429s_is_waited_out() {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    let jar: &'static [u8] = b"jar";
    let burst = OnceLock::new();
    let limited = StubServer::start(move |request| {
        if burst.get_or_init(Instant::now).elapsed() < Duration::from_secs(4) {
            return Response::new(429, "");
        }
        serve(&request.path, jar, true)
    });
    let first = format!("http://{}/", limited.addr());
    let second = repository(jar, true);
    let dir = TempDir::new().unwrap();
    project(dir.path(), &first);
    fs::write(
        dir.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"first\"\nurl = \"{first}\"\n\
             [[repositories]]\nid = \"second\"\nurl = \"{}\"\n",
            second.0
        ),
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    let start = Instant::now();
    assert_success(
        &raeva_command(dir.path(), home.path())
            .arg("sync")
            .output()
            .unwrap(),
        "sync through a burst of 429s",
    );
    assert!(start.elapsed() >= Duration::from_secs(5));
    assert_jar(dir.path(), jar, &first);
    assert!(second.1.requests().is_empty());
}

/// A SNAPSHOT parent is the newest build across the repositories, so a
/// repository that answers 429 for its metadata fails the sync rather than
/// leave the build to the one that answered.
#[test]
fn a_rate_limited_repository_fails_a_snapshot_parent() {
    const PARENT: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
<artifactId>parent</artifactId><version>1-SNAPSHOT</version><packaging>pom</packaging></project>";
    const METADATA: &[u8] = b"<metadata><groupId>test</groupId><artifactId>parent</artifactId>\
<version>1-SNAPSHOT</version><versioning><snapshot><timestamp>20260101.010101</timestamp>\
<buildNumber>1</buildNumber></snapshot><lastUpdated>20260101010101</lastUpdated></versioning></metadata>";
    let healthy = StubServer::start(|request| {
        for (path, bytes) in [
            ("/test/parent/1-SNAPSHOT/maven-metadata.xml", METADATA),
            (
                "/test/parent/1-SNAPSHOT/parent-1-20260101.010101-1.pom",
                PARENT,
            ),
        ] {
            if request.path == path {
                return Response::new(200, bytes);
            }
            if request.path == format!("{path}.sha256") {
                return Response::new(200, BlobId::from_bytes(bytes).to_string());
            }
        }
        Response::new(404, "")
    });
    let limited = StubServer::start(|_| Response::new(429, ""));
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>test</groupId>\
         <artifactId>parent</artifactId><version>1-SNAPSHOT</version><relativePath/></parent>\
         <artifactId>app</artifactId></project>",
    )
    .unwrap();
    let repositories = [("first", healthy.addr()), ("second", limited.addr())]
        .map(|(id, addr)| {
            format!("[[repositories]]\nid = \"{id}\"\nurl = \"http://{addr}/\"\nsnapshots = true\n")
        })
        .concat();
    fs::write(dir.path().join("raeva.toml"), repositories).unwrap();
    let home = TempDir::new().unwrap();
    let output = raeva_command(dir.path(), home.path())
        .env("RAEVA_RETRIES", "0")
        .arg("sync")
        .output()
        .unwrap();
    assert_status(&output, 4, "sync while the second repository is limited");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("429"), "{stderr}");
}

/// A repository that serves other bytes for a release file raeva.lock pins,
/// with a checksum file that matches them, leaves them neither in the store
/// nor in the metadata cache: once it serves the pinned bytes again, neither
/// an update nor another project locks the other ones.
#[test]
fn other_bytes_for_a_pinned_release_file_are_not_kept() {
    const OTHER_POM: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
<artifactId>lib</artifactId><version>1</version><!-- other --></project>";
    for (replaced, other) in [
        (
            JAR_PATH,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x0a\0 other jar".as_slice(),
        ),
        ("/test/lib/1/lib-1.pom", OTHER_POM),
    ] {
        let tampered = Arc::new(AtomicBool::new(false));
        let serving = Arc::clone(&tampered);
        let server = StubServer::start(move |request| {
            if serving.load(Ordering::SeqCst) {
                let path = request.path.as_str();
                if path == replaced {
                    return Response::new(200, other);
                }
                if path.strip_suffix(".sha256") == Some(replaced) {
                    return Response::new(200, BlobId::from_bytes(other).to_string());
                }
            }
            serve(
                &request.path,
                b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
                true,
            )
        });
        let url = format!("http://{}/", server.addr());
        let base = TempDir::new().unwrap();
        let (a, b) = (base.path().join("a"), base.path().join("b"));
        project(&a, &url);
        project(&b, &url);
        assert_success(
            &run_raeva(&a, TempDir::new().unwrap().path(), &["sync"]),
            "sync",
        );

        let home = TempDir::new().unwrap();
        tampered.store(true, Ordering::SeqCst);
        let frozen = run_raeva(&a, home.path(), &["sync", "--frozen"]);
        assert_status(&frozen, 7, "frozen sync of other bytes");
        let stderr = String::from_utf8_lossy(&frozen.stderr);
        assert!(
            stderr.contains(&format!("repository 'repo' ({url})"))
                && stderr.contains("'raeva sync --update'")
                && !stderr.contains("login page"),
            "{stderr}"
        );
        let pom = fs::read_to_string(a.join("pom.xml")).unwrap();
        let edited = pom.replacen("</modelVersion>", "</modelVersion><name>e</name>", 1);
        fs::write(a.join("pom.xml"), edited).unwrap();
        assert_status(
            &run_raeva(&a, home.path(), &["sync"]),
            7,
            "sync of other bytes",
        );

        tampered.store(false, Ordering::SeqCst);
        assert_success(&run_raeva(&b, home.path(), &["sync"]), "other project");
        assert_success(&run_raeva(&a, home.path(), &["sync", "--update"]), "update");
        for project in [&a, &b] {
            assert_jar(
                project,
                b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
                &url,
            );
            let lock = Lockfile::read(&project.join("raeva.lock")).unwrap();
            let row = &lock.platforms[0].artifacts[0];
            assert_eq!(row.pom_sha256, Some(BlobId::from_bytes(POM)), "{replaced}");
        }
    }
}

const PAGE: &[u8] = b"<!DOCTYPE html>\n<html><head><title>Just a moment...</title></head></html>";

/// A repository that answers a pinned file with a page, as a login page or
/// a bot wall does, a POM with a body that is no XML, or an empty body, is
/// named as having done so, without the advice about changed bytes, by a
/// restore, by a sync that resolves again and by `lock verify --download`,
/// and the body is refused as other bytes are. Digests are given unless the
/// body was empty.
#[test]
fn a_page_in_place_of_a_pinned_file_is_named_as_one() {
    let not_xml: &[u8] = b"{\"error\": \"forbidden\"}";
    for (replaced, body, says) in [
        (JAR_PATH, PAGE, "an HTML page, not a jar"),
        ("/test/lib/1/lib-1.pom", PAGE, "an HTML page, not a POM"),
        (
            "/test/lib/1/lib-1.pom",
            not_xml,
            "a body that is not XML, not a POM",
        ),
        ("/test/lib/1/lib-1.pom", b"", "an empty body, not a POM"),
        (JAR_PATH, b"", "an empty body, not a jar"),
    ] {
        let walled = Arc::new(AtomicBool::new(false));
        let serving = Arc::clone(&walled);
        let server = StubServer::start(move |request| {
            if serving.load(Ordering::SeqCst) && request.path == replaced {
                return Response::new(200, body);
            }
            serve(
                &request.path,
                b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
                true,
            )
        });
        let url = format!("http://{}/", server.addr());
        let project_dir = TempDir::new().unwrap();
        project(project_dir.path(), &url);
        let sync = run_raeva(
            project_dir.path(),
            TempDir::new().unwrap().path(),
            &["sync"],
        );
        assert_success(&sync, "sync");

        walled.store(true, Ordering::SeqCst);
        for args in [&["sync", "--frozen"][..], &["sync"]] {
            if args == ["sync"] {
                let pom = fs::read_to_string(project_dir.path().join("pom.xml")).unwrap();
                let edited = pom.replacen("</modelVersion>", "</modelVersion><name>e</name>", 1);
                fs::write(project_dir.path().join("pom.xml"), edited).unwrap();
            }
            let output = run_raeva(project_dir.path(), TempDir::new().unwrap().path(), args);
            assert_status(&output, 7, &format!("{args:?} of {says}"));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(&format!("repository 'repo' ({url}) answered with {says}"))
                    && stderr.contains("login page")
                    && !stderr.contains("--update")
                    && !stderr.contains("tampering")
                    && stderr.contains("expected") != body.is_empty()
                    && stderr.contains("checksum mismatch for") == (args == ["sync"]),
                "{args:?}: {stderr}"
            );
        }
        let verify = run_raeva(
            project_dir.path(),
            TempDir::new().unwrap().path(),
            &["lock", "verify", "--download"],
        );
        assert_status(&verify, 7, "lock verify of a page");
        let stderr = String::from_utf8_lossy(&verify.stderr);
        assert!(
            stderr.contains(&format!("repository 'repo' ({url}) answered test:lib:1:"))
                && stderr.contains(&format!("with {says}"))
                && stderr.contains("login page")
                && !stderr.contains("--update")
                && stderr.contains("(got") != body.is_empty(),
            "{stderr}"
        );
    }
}

/// A repository that answers a dependency POM, a parent POM or a jar with a
/// page or an empty body and no checksum file has it refused, flag or no
/// flag that accepts a missing checksum file, and the run says what came
/// back without pointing to that flag: the flag accepts only the file.
#[test]
fn a_page_without_a_checksum_file_is_refused_even_with_the_flag() {
    const LIB_POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
        <artifactId>lib</artifactId><version>1</version>\
        <parent><groupId>test</groupId><artifactId>parent</artifactId><version>1</version></parent>\
        </project>";
    const PARENT_POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
        <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging></project>";
    let jar = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    for (page, answer, says) in [
        ("/test/lib/1/lib-1.pom", PAGE, "an HTML page, not a POM"),
        (
            "/test/parent/1/parent-1.pom",
            PAGE,
            "an HTML page, not a POM",
        ),
        (JAR_PATH, PAGE, "an HTML page, not a jar"),
        ("/test/lib/1/lib-1.pom", b"", "an empty body, not a POM"),
        (
            "/test/parent/1/parent-1.pom",
            b"",
            "an empty body, not a POM",
        ),
        (JAR_PATH, b"", "an empty body, not a jar"),
    ] {
        let server = StubServer::start(move |request| {
            let path = request.path.as_str();
            if path == page {
                return Response::new(200, answer);
            }
            let body: &[u8] = match path.strip_suffix(".sha256").unwrap_or(path) {
                "/test/lib/1/lib-1.pom" => LIB_POM.as_bytes(),
                "/test/parent/1/parent-1.pom" => PARENT_POM.as_bytes(),
                JAR_PATH => jar,
                _ => return Response::new(404, ""),
            };
            match path.ends_with(".sha256") {
                true if path.strip_suffix(".sha256") == Some(page) => Response::new(404, ""),
                true => Response::new(200, BlobId::from_bytes(body).to_string()),
                false => Response::new(200, body),
            }
        });
        let url = format!("http://{}/", server.addr());
        for args in [&["sync", "--allow-missing-checksums"][..], &["sync"]] {
            let project_dir = TempDir::new().unwrap();
            project(project_dir.path(), &url);
            let output = run_raeva(project_dir.path(), TempDir::new().unwrap().path(), args);
            let context = format!("{page} {args:?}");
            assert_status(&output, 5, &context);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(&format!(
                    "the repository 'repo' ({url}) answered with {says}"
                )) && stderr.contains("login page")
                    && !stderr.contains("--allow-missing-checksums")
                    && !stderr.contains("--update"),
                "{context}: {stderr}"
            );
            assert!(!project_dir.path().join("raeva.lock").exists(), "{context}");
        }
    }
}

/// A sources jar the repository publishes no checksum file for is skipped
/// by `export-m2`, but a page in its place stops the export and is named.
#[test]
fn a_page_in_place_of_a_sources_jar_stops_the_export() {
    const SOURCES: &str = "/test/lib/1/lib-1-sources.jar";
    for (body, refused) in [
        (PAGE, true),
        (
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0sources".as_slice(),
            false,
        ),
    ] {
        let server = StubServer::start(move |request| match request.path.as_str() {
            SOURCES => Response::new(200, body),
            path => serve(
                path,
                b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
                true,
            ),
        });
        let url = format!("http://{}/", server.addr());
        let project_dir = TempDir::new().unwrap();
        project(project_dir.path(), &url);
        let home = TempDir::new().unwrap();
        assert_success(
            &run_raeva(project_dir.path(), home.path(), &["sync"]),
            "sync",
        );
        let m2 = TempDir::new().unwrap();
        let export = [
            "export-m2",
            "--with-sources",
            "--m2-path",
            m2.path().to_str().unwrap(),
        ];
        let output = run_raeva(project_dir.path(), home.path(), &export);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let named = stderr.contains(&format!(
            "the repository 'repo' ({url}) answered with an HTML page, not a jar"
        ));
        match refused {
            true => assert_status(&output, 5, "export of a page"),
            false => assert_success(&output, "export without a checksum file"),
        }
        assert_eq!(named, refused, "{stderr}");
        assert!(
            !m2.path().join("test/lib/1/lib-1-sources.jar").exists(),
            "{stderr}"
        );
    }
}

/// An empty jar its checksum file vouches for is the file published: it is
/// taken, flag or no flag, and so is an empty POM, which then reads as a
/// POM with a problem.
#[test]
fn an_empty_file_with_its_checksum_file_is_taken() {
    let (url, _server) = repository(b"", true);
    let pom = StubServer::start(|request| match request.path.as_str() {
        "/test/lib/1/lib-1.pom" => Response::new(200, ""),
        "/test/lib/1/lib-1.pom.sha256" => Response::new(200, BlobId::from_bytes(b"").to_string()),
        path => serve(
            path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
            true,
        ),
    });
    let empty_pom = format!("http://{}/", pom.addr());
    for url in [&url, &empty_pom] {
        for args in [&["sync"][..], &["sync", "--allow-missing-checksums"]] {
            let project_dir = TempDir::new().unwrap();
            project(project_dir.path(), url);
            let output = run_raeva(project_dir.path(), TempDir::new().unwrap().path(), args);
            assert_success(&output, &format!("{url} {args:?}"));
            let lock = Lockfile::read(&project_dir.path().join("raeva.lock")).unwrap();
            let row = &lock.platforms[0].artifacts[0];
            let empty = Some(BlobId::from_bytes(b""));
            match *url == empty_pom {
                true => assert_eq!(row.pom_sha256, empty, "{args:?}"),
                false => assert_eq!(row.sha256(), empty.as_ref(), "{args:?}"),
            }
        }
    }
}

/// A POM answer cut off before the name of its root element ends is
/// refused without a checksum file, flag or no flag, and taken as a POM
/// with a problem when its checksum file vouches for it. A POM whose root
/// comes after a prolog longer than the part that is judged is taken whole.
#[test]
fn a_pom_cut_off_before_its_root_is_refused_without_a_checksum_file() {
    let long: &'static [u8] = format!(
        "<?xml version=\"1.0\"?><!--{}--><project><modelVersion>4.0.0</modelVersion>\
         <groupId>test</groupId><artifactId>lib</artifactId><version>1</version></project>",
        " ".repeat(70 * 1024)
    )
    .into_bytes()
    .leak();
    for (body, checksum) in [
        (&b"<"[..], false),
        (b"<?xml", false),
        (b"<?xml version=\"1.0\"?>", false),
        (b"<proj", false),
        (b"<", true),
        (b"<?xml", true),
        (b"<?xml version=\"1.0\"?>", true),
        (b"<proj", true),
        (long, false),
    ] {
        let server = StubServer::start(move |request| match request.path.as_str() {
            "/test/lib/1/lib-1.pom" => Response::new(200, body),
            "/test/lib/1/lib-1.pom.sha256" if checksum => {
                Response::new(200, BlobId::from_bytes(body).to_string())
            }
            path if path.starts_with("/test/lib/1/lib-1.pom.") => Response::new(404, ""),
            path => serve(
                path,
                b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
                true,
            ),
        });
        let url = format!("http://{}/", server.addr());
        let shape = String::from_utf8_lossy(&body[..body.len().min(24)]).into_owned();
        let flags: &[&[&str]] = match body == long {
            true => &[&["sync", "--allow-missing-checksums"]],
            false => &[&["sync", "--allow-missing-checksums"], &["sync"]],
        };
        for args in flags {
            let project_dir = TempDir::new().unwrap();
            project(project_dir.path(), &url);
            let output = run_raeva(project_dir.path(), TempDir::new().unwrap().path(), args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let context = format!("{shape:?} checksum={checksum} {args:?}: {stderr}");
            if checksum || body == long {
                assert_success(&output, &context);
                let lock = Lockfile::read(&project_dir.path().join("raeva.lock")).unwrap();
                let row = &lock.platforms[0].artifacts[0];
                assert_eq!(row.pom_sha256, Some(BlobId::from_bytes(body)), "{context}");
                assert_eq!(stderr.contains("POM_PROBLEM"), body != long, "{context}");
                continue;
            }
            assert_status(&output, 5, &context);
            assert!(
                stderr.contains(&format!(
                    "the repository 'repo' ({url}) answered with a body that ends before any \
                     POM content"
                )) && stderr.contains("login page")
                    && !stderr.contains("--allow-missing-checksums")
                    && !stderr.contains("--update"),
                "{context}"
            );
        }
    }
}

/// Without a checksum file the flag takes only a POM the POM reader takes
/// and a jar Java opens as a zip archive: a two-byte `PK` jar, a POM cut
/// off past its root and a page in UTF-16 are refused.
#[test]
fn a_body_that_reads_as_no_pom_or_zip_is_refused_without_a_checksum_file() {
    const BODY: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
        <artifactId>lib</artifactId><version>1</version></project>";
    const JAR: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar";
    let mut page = vec![0xff, 0xfe];
    page.extend(
        "<html><body>Sign in</body></html>"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    let page: &'static [u8] = page.leak();
    for (pom, jar, refused) in [
        (
            BODY,
            &b"PK"[..],
            "a body that is not a zip archive, not a jar",
        ),
        (&BODY[..60], JAR, "a body the POM reader refuses, not a POM"),
        (page, JAR, "a body the POM reader refuses, not a POM"),
    ] {
        let server = StubServer::start(move |request| match request.path.as_str() {
            "/test/lib/1/lib-1.pom" => Response::new(200, pom),
            JAR_PATH => Response::new(200, jar),
            _ => Response::new(404, ""),
        });
        let url = format!("http://{}/", server.addr());
        let project_dir = TempDir::new().unwrap();
        project(project_dir.path(), &url);
        let output = run_raeva(
            project_dir.path(),
            TempDir::new().unwrap().path(),
            &["sync", "--allow-missing-checksums"],
        );
        assert_status(&output, 5, refused);
        assert!(stderr(&output).contains(refused), "{}", stderr(&output));
        assert!(!project_dir.path().join("raeva.lock").exists(), "{refused}");
    }
}

/// A POM with a byte order mark, a comment, a doctype or a declared
/// encoding other than UTF-8 before its root, and a jar behind a launcher
/// script, are the files asked for: without a checksum file, the flag takes
/// them.
#[test]
fn an_unusual_pom_or_jar_without_a_checksum_file_is_taken_with_the_flag() {
    const BODY: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
        <artifactId>lib</artifactId><version>1</version></project>";
    let mut jar = b"#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n".to_vec();
    jar.extend(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    let jar: &'static [u8] = jar.leak();
    for prolog in [
        "\u{feff}<!-- licensed under the Apache License -->\n",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<!DOCTYPE project>\n",
    ] {
        let pom: &'static [u8] = format!("{prolog}{BODY}").into_bytes().leak();
        let server = StubServer::start(move |request| match request.path.as_str() {
            "/test/lib/1/lib-1.pom" => Response::new(200, pom),
            JAR_PATH => Response::new(200, jar),
            _ => Response::new(404, ""),
        });
        let url = format!("http://{}/", server.addr());
        let project_dir = TempDir::new().unwrap();
        project(project_dir.path(), &url);
        let output = run_raeva(
            project_dir.path(),
            TempDir::new().unwrap().path(),
            &["sync", "--allow-missing-checksums"],
        );
        assert_success(&output, prolog);
        let lock = Lockfile::read(&project_dir.path().join("raeva.lock")).unwrap();
        let row = &lock.platforms[0].artifacts[0];
        assert_eq!(row.sha256(), Some(&BlobId::from_bytes(jar)), "{prolog}");
        assert_eq!(row.pom_sha256, Some(BlobId::from_bytes(pom)), "{prolog}");
    }
}

#[test]
fn other_bytes_for_a_pinned_snapshot_dependency_pom_are_not_kept() {
    snapshot_pom_pin_is_not_kept(false);
}

#[test]
fn other_bytes_for_a_pinned_snapshot_bom_are_not_kept() {
    snapshot_pom_pin_is_not_kept(true);
}

fn snapshot_pom_pin_is_not_kept(bom: bool) {
    const BOM: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
<artifactId>bom</artifactId><version>1-SNAPSHOT</version><packaging>pom</packaging></project>";
    const BOM_METADATA: &[u8] = b"<metadata><groupId>test</groupId><artifactId>bom</artifactId>\
<version>1-SNAPSHOT</version><versioning><snapshot><timestamp>20260101.010101</timestamp>\
<buildNumber>1</buildNumber></snapshot></versioning></metadata>";
    let (artifact, genuine) = if bom {
        ("bom", BOM)
    } else {
        ("lib", SNAPSHOT_POM)
    };
    let replaced = format!("/test/{artifact}/1-SNAPSHOT/{artifact}-1-20260101.010101-1.pom");
    let target = replaced.clone();
    let other = [genuine, b"<!-- changed -->"].concat();
    let tampered = Arc::new(AtomicBool::new(false));
    let serving = Arc::clone(&tampered);
    let server = StubServer::start(move |request| {
        let bytes = if serving.load(Ordering::SeqCst) {
            other.as_slice()
        } else {
            genuine
        };
        if request.path == target {
            return Response::new(200, bytes);
        }
        if request.path.strip_suffix(".sha256") == Some(target.as_str()) {
            return Response::new(200, BlobId::from_bytes(bytes).to_string());
        }
        if request.path == "/test/bom/1-SNAPSHOT/maven-metadata.xml" {
            return Response::new(200, BOM_METADATA);
        }
        if request.path == "/test/bom/1-SNAPSHOT/maven-metadata.xml.sha256" {
            return Response::new(200, BlobId::from_bytes(BOM_METADATA).to_string());
        }
        serve(
            &request.path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
            true,
        )
    });
    let url = format!("http://{}/", server.addr());
    let base = TempDir::new().unwrap();
    let (a, b) = (base.path().join("a"), base.path().join("b"));
    for path in [&a, &b] {
        project(path, &url);
        fs::write(
            path.join("raeva.toml"),
            format!("[[repositories]]\nid = \"central\"\nurl = \"{url}\"\nsnapshots = true\n"),
        )
        .unwrap();
        let pom = fs::read_to_string(path.join("pom.xml")).unwrap();
        let pom = if bom {
            pom.replace(
                "<dependencies>",
                "<dependencyManagement><dependencies><dependency>\
                <groupId>test</groupId><artifactId>bom</artifactId><version>1-SNAPSHOT</version>\
                <type>pom</type><scope>import</scope></dependency></dependencies>\
                </dependencyManagement><dependencies>",
            )
        } else {
            pom.replace(
                "<artifactId>lib</artifactId><version>1</version>",
                "<artifactId>lib</artifactId><version>1-SNAPSHOT</version>",
            )
        };
        fs::write(path.join("pom.xml"), pom).unwrap();
    }
    assert_success(
        &run_raeva(&a, TempDir::new().unwrap().path(), &["sync"]),
        "initial sync",
    );
    let home = TempDir::new().unwrap();
    tampered.store(true, Ordering::SeqCst);
    let frozen = run_raeva(&a, home.path(), &["sync", "--frozen"]);
    assert_status(&frozen, 7, "frozen sync of other snapshot POM bytes");
    let stderr = String::from_utf8_lossy(&frozen.stderr);
    assert!(
        stderr.contains("do not match their checksums in raeva.lock")
            && stderr.contains(&format!("test:{artifact}:")),
        "{stderr}"
    );
    tampered.store(false, Ordering::SeqCst);
    let before = server
        .requests()
        .iter()
        .filter(|r| r.path == replaced)
        .count();
    assert_success(&run_raeva(&b, home.path(), &["sync"]), "other project");
    assert!(
        server
            .requests()
            .iter()
            .filter(|r| r.path == replaced)
            .count()
            > before
    );
    let lock = Lockfile::read(&b.join("raeva.lock")).unwrap();
    let pinned = BlobId::from_bytes(genuine);
    if bom {
        assert!(
            lock.platforms[0]
                .support_poms
                .values()
                .any(|pom| pom.sha256 == pinned)
        );
    } else {
        assert_eq!(lock.platforms[0].artifacts[0].pom_sha256, Some(pinned));
    }
}

/// A copy the store holds from an earlier run, verified by its checksum file
/// but other than the bytes the lock pins, does not stand in for the pinned
/// file, under `--update` too: the resolution asks the repository again.
#[test]
fn a_stored_copy_other_than_the_pin_is_not_reused() {
    for args in [&["sync"][..], &["sync", "--update"]] {
        let replaced = Arc::new(AtomicBool::new(false));
        let serving = Arc::clone(&replaced);
        let server = StubServer::start(move |request| {
            let jar: &'static [u8] = if serving.load(Ordering::SeqCst) {
                b"other jar"
            } else {
                b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar"
            };
            serve(&request.path, jar, true)
        });
        let url = format!("http://{}/", server.addr());
        let base = TempDir::new().unwrap();
        let home = TempDir::new().unwrap();
        let a = base.path().join("a");
        project(&a, &url);
        let elsewhere = TempDir::new().unwrap();
        assert_success(&run_raeva(&a, elsewhere.path(), &["sync"]), "sync");
        let lock = fs::read_to_string(a.join("raeva.lock")).unwrap();
        replaced.store(true, Ordering::SeqCst);
        fs::remove_file(a.join("raeva.lock")).unwrap();
        assert_success(&run_raeva(&a, home.path(), &["sync"]), "other bytes");
        assert_jar(&a, b"other jar", &url);
        replaced.store(false, Ordering::SeqCst);
        fs::write(a.join("raeva.lock"), lock).unwrap();
        let pom = fs::read_to_string(a.join("pom.xml")).unwrap();
        let edited = pom.replacen("</modelVersion>", "</modelVersion><name>e</name>", 1);
        fs::write(a.join("pom.xml"), edited).unwrap();
        assert_success(&run_raeva(&a, home.path(), args), "sync");
        assert_jar(
            &a,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x07\0lib jar",
            &url,
        );
    }
}

fn warning_codes(output: &std::process::Output) -> Vec<String> {
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    (envelope["data"]["warnings"]
        .as_array()
        .into_iter()
        .flatten())
    .map(|warning| warning["code"].as_str().unwrap_or_default().to_string())
    .collect()
}

/// A jar its repository publishes no checksum file for fails the sync, and
/// the JSON error carries the flag that accepts it as a hint, not only in
/// the message.
#[test]
fn a_missing_checksum_names_the_flag_in_the_json_hints() {
    let (url, _server) = repository(
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
        false,
    );
    let base = TempDir::new().unwrap();
    let app = base.path().join("app");
    project(&app, &url);
    let home = TempDir::new().unwrap();
    let output = run_raeva(&app, home.path(), &["--json", "sync"]);
    assert_status(&output, 5, "missing checksum");
    let envelope = crate::common::envelope(&output);
    let error = envelope["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("missing checksum for test/lib/1/lib-1.jar"),
        "{envelope}"
    );
    let hints = envelope["hints"].as_array().expect("hints");
    assert!(
        (hints.iter()).any(|hint| hint
            .as_str()
            .is_some_and(|hint| hint.contains("sync --allow-missing-checksums"))),
        "{envelope}"
    );
    let text = run_raeva(&app, home.path(), &["sync"]);
    assert_status(&text, 5, "missing checksum, text");
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert_eq!(
        stderr.matches("--allow-missing-checksums").count(),
        1,
        "{stderr}"
    );
    // A repository still publishing a release may serve the file soon.
    assert!(stderr.contains("run the command again later"), "{stderr}");
}

/// A jar accepted without a checksum file is marked on its row. A sync that
/// admits it by its pin keeps the marker, `--frozen` warns about it unless
/// the flag is passed again, a checksum file published later that disagrees
/// with the pin fails a restore, and a download one verifies clears the
/// marker, on a platform the sync keeps too.
#[test]
fn a_file_accepted_without_a_checksum_file_stays_marked_until_one_verifies_it() {
    // No checksum file, then a wrong one, then the right one.
    let state = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let published = state.clone();
    let server = StubServer::start(move |request| {
        if request.path == format!("{JAR_PATH}.sha256") {
            return match published.load(Ordering::SeqCst) {
                0 => Response::new(404, ""),
                1 => Response::new(200, BlobId::from_bytes(b"other").to_string()),
                _ => Response::new(
                    200,
                    BlobId::from_bytes(
                        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
                    )
                    .to_string(),
                ),
            };
        }
        serve(
            &request.path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
            true,
        )
    });
    let url = format!("http://{}/", server.addr());
    let base = TempDir::new().unwrap();
    let app = base.path().join("app");
    project(&app, &url);
    let lock_path = app.join("raeva.lock");
    let marked = || {
        let lock = Lockfile::read(&lock_path).unwrap();
        (lock.platforms.iter())
            .map(|platform| {
                let row = &platform.artifacts[0];
                (row.missing_checksum, row.pom_missing_checksum)
            })
            .collect::<Vec<_>>()
    };
    let host = rv_lock::Platform::current().unwrap().to_string();
    let other = if host == "linux-x86_64" {
        "windows-x86_64"
    } else {
        "linux-x86_64"
    };
    let both = format!("{host},{other}");
    // One home, so later runs find the files in the store.
    let home = TempDir::new().unwrap();
    let sync = |args: &[&str]| run_raeva(&app, home.path(), args);
    assert_status(&sync(&["sync"]), 5, "missing checksum refused");
    let allowed = sync(&["sync", "--allow-missing-checksums", "--platforms", &both]);
    assert_success(&allowed, "allowed");
    assert_eq!(marked(), [(true, false); 2]);
    assert!(
        fs::read_to_string(&lock_path)
            .unwrap()
            .contains("\nmissing_checksum = true\n")
    );

    let frozen = sync(&["--json", "sync", "--frozen"]);
    assert_success(&frozen, "frozen");
    assert!(warning_codes(&frozen).contains(&"CHECKSUM_MISSING_LOCKED".to_string()));
    let frozen = sync(&["--json", "sync", "--frozen", "--allow-missing-checksums"]);
    assert_success(&frozen, "frozen with the flag");
    assert!(!warning_codes(&frozen).contains(&"CHECKSUM_MISSING_LOCKED".to_string()));

    // Resolving again under the pin needs no flag and keeps the marker.
    let pom = app.join("pom.xml");
    let text = fs::read_to_string(&pom).unwrap();
    fs::write(
        &pom,
        text.replacen(
            "</modelVersion>",
            "</modelVersion><description>x</description>",
            1,
        ),
    )
    .unwrap();
    assert_success(&sync(&["sync"]), "resolve under the pin");
    assert_eq!(marked(), [(true, false); 2]);

    // A restore into an empty store asks for the checksum file again.
    state.store(1, Ordering::SeqCst);
    let restore = run_raeva(&app, TempDir::new().unwrap().path(), &["sync", "--frozen"]);
    assert_status(&restore, 9, "a disagreeing checksum file");

    state.store(2, Ordering::SeqCst);
    assert_success(&sync(&["sync"]), "stored bytes");
    assert_eq!(marked(), [(true, false); 2]);
    // The flag lets a run take unverified stored bytes; `--update` asks
    // for the checksum file of a marked one again. The platform this sync
    // keeps pins the same file.
    let update = sync(&[
        "sync",
        "--update",
        "--allow-missing-checksums",
        "--platforms",
        &host,
    ]);
    assert_success(&update, "verified download");
    assert_eq!(marked(), [(false, false); 2]);
    assert!(
        !fs::read_to_string(&lock_path)
            .unwrap()
            .contains("missing_checksum")
    );
}

/// A stub where `x` and `m` serve the jar and POM of `test:lib:1` without
/// checksum files and `y` the same bytes with them.
fn unverified_and_verified() -> StubServer {
    let jar: &'static [u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
    StubServer::start(move |request| {
        let (repo, path) = request.path[1..].split_once('/').unwrap_or_default();
        let sidecar = path.ends_with(".sha256") || path.ends_with(".sha1");
        match repo {
            "x" | "m" if sidecar => Response::new(404, ""),
            "x" | "m" | "y" => serve(&format!("/{path}"), jar, true),
            _ => Response::new(404, ""),
        }
    })
}

/// A reactor in `app` of the modules `order` names: `a` declares the
/// repository `x` and `b` the repository `y`, each depending on
/// `test:lib:1`.
fn two_repository_project(app: &Path, url: &dyn Fn(&str) -> String, order: &[&str]) {
    fs::create_dir_all(app).unwrap();
    write_repo_toml(app, "central", &url("c"));
    let modules: String = (order.iter())
        .map(|m| format!("<module>{m}</module>"))
        .collect();
    fs::write(
        app.join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
             <artifactId>root</artifactId><version>1</version><packaging>pom</packaging>\
             <modules>{modules}</modules></project>"
        ),
    )
    .unwrap();
    for (module, repo) in [("a", "x"), ("b", "y")] {
        fs::create_dir_all(app.join(module)).unwrap();
        fs::write(
            app.join(module).join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>g</groupId>\
                 <artifactId>root</artifactId><version>1</version></parent>\
                 <artifactId>{module}</artifactId><repositories><repository>\
                 <id>{repo}</id><url>{}</url></repository></repositories>\
                 <dependencies><dependency><groupId>test</groupId>\
                 <artifactId>lib</artifactId><version>1</version></dependency>\
                 </dependencies></project>",
                url(repo)
            ),
        )
        .unwrap();
    }
}

/// The markers of the row of `test:lib:1` in `app`'s lock, after it
/// records `x` and `y`.
fn lib_markers(app: &Path, url: &dyn Fn(&str) -> String) -> (bool, bool) {
    let lock = Lockfile::read(&app.join("raeva.lock")).unwrap();
    let row = (lock.platforms[0].artifacts.iter())
        .find(|row| row.coordinate.artifact_id() == "lib")
        .unwrap();
    let origins: Vec<&str> = row.file_origins().collect();
    assert_eq!(origins, [url("x"), url("y")]);
    (row.missing_checksum, row.pom_missing_checksum)
}

/// Two modules take one file from two repositories: `x` serves it without
/// checksum files, `y` the same bytes with them. The row records both, and
/// the marker follows `x`, which supplied the file unverified: `y`
/// verifying the same bytes does not clear it, in either module order, and
/// `--frozen` warns about it.
#[test]
fn a_marker_follows_the_repository_that_supplied_the_file_unverified() {
    let server = unverified_and_verified();
    let url = |repo: &str| format!("http://{}/{repo}/", server.addr());
    for order in [["a", "b"], ["b", "a"]] {
        let base = TempDir::new().unwrap();
        let app = base.path().join("app");
        two_repository_project(&app, &url, &order);
        let home = TempDir::new().unwrap();
        let sync = |args: &[&str]| run_raeva(&app, home.path(), args);
        assert_success(&sync(&["sync", "--allow-missing-checksums"]), "allowed");
        assert_eq!(lib_markers(&app, &url), (true, true), "{order:?}");
        let frozen = sync(&["--json", "sync", "--frozen"]);
        assert_success(&frozen, "frozen");
        assert!(
            warning_codes(&frozen).contains(&"CHECKSUM_MISSING_LOCKED".to_string()),
            "{order:?}"
        );
    }
}

/// The marker follows the repository the lock records, not the mirror the
/// request went through: `m` mirrors `x` without checksum files.
#[test]
fn a_marker_follows_the_mirrored_repository() {
    let server = unverified_and_verified();
    let url = |repo: &str| format!("http://{}/{repo}/", server.addr());
    let base = TempDir::new().unwrap();
    let app = base.path().join("app");
    two_repository_project(&app, &url, &["a", "b"]);
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    fs::write(
        home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>m</id><mirrorOf>x</mirrorOf><url>{}</url>\
             </mirror></mirrors></settings>",
            url("m")
        ),
    )
    .unwrap();
    let synced = run_raeva(&app, home.path(), &["sync", "--allow-missing-checksums"]);
    assert_success(&synced, "allowed");
    assert!(
        (server.requests().iter()).any(|request| request.path.starts_with("/m/test/lib/1/")),
        "the mirror was not asked"
    );
    assert_eq!(lib_markers(&app, &url), (true, true));
}

/// A stored copy `y`'s checksum file verified does not vouch for `x`: a
/// later sync that takes the file from `x` too marks it.
#[test]
fn a_stored_copy_another_repository_verified_does_not_vouch() {
    let server = unverified_and_verified();
    let url = |repo: &str| format!("http://{}/{repo}/", server.addr());
    let base = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let first = base.path().join("first");
    two_repository_project(&first, &url, &["b"]);
    assert_success(&run_raeva(&first, home.path(), &["sync"]), "verified by y");
    let app = base.path().join("app");
    two_repository_project(&app, &url, &["b", "a"]);
    let synced = run_raeva(&app, home.path(), &["sync", "--allow-missing-checksums"]);
    assert_success(&synced, "allowed");
    assert_eq!(lib_markers(&app, &url), (true, true));
}

/// A plain sync that keeps the lock as written and downloads a marked file
/// again, into an empty store, drops the marker a checksum file published
/// since then verifies, and says so.
#[test]
fn a_plain_sync_that_downloads_a_marked_file_a_checksum_file_verifies_clears_it() {
    let published = Arc::new(AtomicBool::new(false));
    let sidecar = published.clone();
    let server = StubServer::start(move |request| {
        if request.path == format!("{JAR_PATH}.sha256") && !sidecar.load(Ordering::SeqCst) {
            return Response::new(404, "");
        }
        serve(
            &request.path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
            true,
        )
    });
    let url = format!("http://{}/", server.addr());
    let base = TempDir::new().unwrap();
    let app = base.path().join("app");
    project(&app, &url);
    let lock_path = app.join("raeva.lock");
    let marked = || Lockfile::read(&lock_path).unwrap().platforms[0].artifacts[0].missing_checksum;
    let home = TempDir::new().unwrap();
    let allowed = run_raeva(&app, home.path(), &["sync", "--allow-missing-checksums"]);
    assert_success(&allowed, "allowed");
    assert!(marked());

    published.store(true, Ordering::SeqCst);
    let fresh = TempDir::new().unwrap();
    let downloaded = run_raeva(&app, fresh.path(), &["sync"]);
    assert_success(&downloaded, "downloaded again");
    let said = String::from_utf8_lossy(&downloaded.stderr);
    assert!(
        said.contains("no longer marked as accepted without a checksum file"),
        "{said}"
    );
    assert!(!marked());
    assert_success(&run_raeva(&app, fresh.path(), &["sync"]), "stored");
    assert!(!marked());
}

/// A POM marker clears as the jar's does, and a checksum file published
/// later that disagrees with the pinned bytes is refused.
#[test]
fn a_pom_accepted_without_a_checksum_file_is_checked_by_one_published_later() {
    let state = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let published = state.clone();
    let server = StubServer::start(move |request| {
        if request.path == "/test/lib/1/lib-1.pom.sha256" {
            return match published.load(Ordering::SeqCst) {
                0 => Response::new(404, ""),
                1 => Response::new(200, BlobId::from_bytes(b"other").to_string()),
                _ => Response::new(200, BlobId::from_bytes(POM).to_string()),
            };
        }
        serve(
            &request.path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
            true,
        )
    });
    let url = format!("http://{}/", server.addr());
    let base = TempDir::new().unwrap();
    let app = base.path().join("app");
    project(&app, &url);
    let lock_path = app.join("raeva.lock");
    let marked = || {
        let lock = Lockfile::read(&lock_path).unwrap();
        let row = &lock.platforms[0].artifacts[0];
        (row.missing_checksum, row.pom_missing_checksum)
    };
    let home = TempDir::new().unwrap();
    let sync = |args: &[&str]| run_raeva(&app, home.path(), args);
    assert_success(&sync(&["sync", "--allow-missing-checksums"]), "allowed");
    assert_eq!(marked(), (false, true));
    assert!(
        fs::read_to_string(&lock_path)
            .unwrap()
            .contains("\npom_missing_checksum = true\n")
    );

    state.store(1, Ordering::SeqCst);
    assert_status(
        &sync(&["sync", "--update"]),
        9,
        "a disagreeing checksum file",
    );
    assert_eq!(marked(), (false, true));

    state.store(2, Ordering::SeqCst);
    assert_success(&sync(&["sync", "--update"]), "verified download");
    assert_eq!(marked(), (false, false));

    // The cache keeps the POM as verified, so a lock written without the
    // pin from that copy does not mark it.
    fs::remove_file(&lock_path).unwrap();
    let again = sync(&["sync", "--allow-missing-checksums", "--offline"]);
    assert_success(&again, "from the cache");
    assert_eq!(marked(), (false, false));
}

/// Two repositories, `first` serving what `first` names and `second`
/// what `second` names of `org.example:a:1`'s POM and jar, with their
/// `.sha256` files, and a project in front of them declaring `first`
/// before `second`.
fn first_and_second(
    first: &'static [(&'static str, &'static str)],
    second: &'static [(&'static str, &'static str)],
) -> (TempDir, [StubServer; 3]) {
    let serve = |files: &'static [(&'static str, &'static str)]| {
        StubServer::start(move |request| {
            serve_sha256(&request.path, |path| {
                (files.iter())
                    .find(|(name, _)| *name == path)
                    .map(|(_, body)| *body)
            })
        })
    };
    let (first, second) = (serve(first), serve(second));
    let (central_server, central) = local_central();
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"first\"\nurl = \"http://{}/\"\n\
             [[repositories]]\nid = \"second\"\nurl = \"http://{}/\"\n{central}",
            first.addr(),
            second.addr()
        ),
    )
    .unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.example</groupId><artifactId>a</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    (project, [first, second, central_server])
}

const A_POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
                     <artifactId>a</artifactId><version>1</version></project>";

/// A jar is asked of the declared repositories in order, as Maven asks it,
/// not of the one that served its POM first: `first` holds a jar and no
/// POM, `second` both, with another jar. The lock records `first`'s jar
/// and `second` as its POM's origin, and a fresh home restores and checks
/// it as written.
#[test]
fn a_jar_is_asked_in_declared_repository_order() {
    let (project, [first, second, _central]) = first_and_second(
        &[("/org/example/a/1/a-1.jar", "first jar")],
        &[
            ("/org/example/a/1/a-1.pom", A_POM),
            ("/org/example/a/1/a-1.jar", "second jar"),
        ],
    );
    let home = TempDir::new().unwrap();
    assert_success(&run_raeva(project.path(), home.path(), &["sync"]), "sync");
    let lock = Lockfile::read(&project.path().join("raeva.lock")).unwrap();
    let row = (lock.platforms[0].artifacts.iter())
        .find(|row| row.coordinate.artifact_id() == "a")
        .unwrap();
    assert_eq!(row.sha256(), Some(&BlobId::from_bytes(b"first jar")));
    assert_eq!(row.repo_url, format!("http://{}/", first.addr()));
    assert_eq!(row.pom_repo_urls, [format!("http://{}/", second.addr())]);
    let written = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    for args in [&["sync", "--frozen"][..], &["sync"]] {
        let home = TempDir::new().unwrap();
        assert_success(&run_raeva(project.path(), home.path(), args), "fresh home");
        let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
        assert_eq!(lock, written, "{args:?}");
    }
}

/// The lock records `a:1`'s jar from `first`, which has no POM, and its
/// POM from `second`; then `second` drops the POM and `third`, declared
/// after it, serves the same bytes. On a fresh home the frozen sync,
/// `lock verify --download` and `export-m2` after the frozen sync each
/// pass or each refuse.
#[test]
fn a_pinned_pom_another_declared_repository_now_serves_restores_alike() {
    let dropped = Arc::new(AtomicBool::new(false));
    let first = StubServer::start(|request| {
        serve_sha256(&request.path, |path| {
            (path == "/org/example/a/1/a-1.jar").then_some("first jar")
        })
    });
    let second = StubServer::start({
        let dropped = Arc::clone(&dropped);
        move |request| {
            serve_sha256(&request.path, |path| match path {
                "/org/example/a/1/a-1.pom" if !dropped.load(Ordering::SeqCst) => Some(A_POM),
                _ => None,
            })
        }
    });
    let third = StubServer::start(|request| {
        serve_sha256(&request.path, |path| {
            (path == "/org/example/a/1/a-1.pom").then_some(A_POM)
        })
    });
    let (_central, central) = local_central();
    let project = TempDir::new().unwrap();
    let root = project.path();
    let repositories = [("first", &first), ("second", &second), ("third", &third)]
        .map(|(id, server)| {
            format!(
                "[[repositories]]\nid = \"{id}\"\nurl = \"http://{}/\"\n",
                server.addr()
            )
        })
        .concat();
    fs::write(root.join("raeva.toml"), format!("{repositories}{central}")).unwrap();
    fs::write(
        root.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.example</groupId><artifactId>a</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
    let written = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let lock = Lockfile::read(&root.join("raeva.lock")).unwrap();
    let row = (lock.platforms[0].artifacts.iter())
        .find(|row| row.coordinate.artifact_id() == "a")
        .unwrap();
    assert_eq!(row.repo_url, format!("http://{}/", first.addr()));
    assert_eq!(row.pom_repo_urls, [format!("http://{}/", second.addr())]);
    dropped.store(true, Ordering::SeqCst);
    let fresh = TempDir::new().unwrap();
    let frozen = run_raeva(root, fresh.path(), &["sync", "--frozen"]);
    let m2 = TempDir::new().unwrap();
    let export = ["export-m2", "--m2-path", m2.path().to_str().unwrap()];
    let exported = run_raeva(root, fresh.path(), &export);
    let verify = TempDir::new().unwrap();
    let verified = run_raeva(root, verify.path(), &["lock", "verify", "--download"]);
    let codes = [&frozen, &exported, &verified].map(|output| output.status.code());
    assert!(
        codes == [Some(0); 3],
        "frozen, export-m2, lock verify --download: {codes:?}\n{}\n{}",
        stderr(&frozen),
        stderr(&verified)
    );
    assert_eq!(
        fs::read_to_string(root.join("raeva.lock")).unwrap(),
        written
    );
}

/// Where one repository holds both files, the lock is the same whether the
/// jar is asked first of the repository that served the POM or of every
/// repository in order: `first`'s miss leaves no trace in it.
#[test]
fn a_miss_of_an_earlier_repository_leaves_the_lock_as_it_was() {
    let (project, [first, second, central]) = first_and_second(
        &[],
        &[
            ("/org/example/a/1/a-1.pom", A_POM),
            ("/org/example/a/1/a-1.jar", "second jar"),
        ],
    );
    let home = TempDir::new().unwrap();
    let synced = run_raeva(
        project.path(),
        home.path(),
        &["sync", "--platforms", "linux-x86_64"],
    );
    assert_success(&synced, "sync");
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    let lock = (lock.replace(&first.addr().to_string(), "FIRST"))
        .replace(&second.addr().to_string(), "SECOND")
        .replace(&central.addr().to_string(), "CENTRAL");
    // The stubs' ports change the configuration's and the graph's hashes
    // and the order the ids list in.
    let lock = (lock.lines())
        .filter(|line| !line.starts_with("config_hash = ") && !line.starts_with("graph = "))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    let (lock, ids) = lock.split_once("repo_ids = \"\"\"\n").unwrap();
    let mut ids: Vec<&str> = ids.trim_end().trim_end_matches("\"\"\"").lines().collect();
    ids.sort_unstable();
    let lock = format!("{lock}{}", ids.join("\n"));
    assert_eq!(lock, ONE_REPOSITORY_HOLDS_BOTH, "{lock}");
}

/// The lock of [`a_miss_of_an_earlier_repository_leaves_the_lock_as_it_was`]
/// as the sync that asks the POM's repository first writes it.
const ONE_REPOSITORY_HOLDS_BOTH: &str = r#"# This file is automatically @generated by raeva.
# It is not intended for manual editing.
schema_version = 12

[[platforms]]
targets = ["linux-x86_64"]

[[platforms.artifacts]]
repo_url = "http://SECOND/"
pom_sha256 = "5d2a126bcf83be2211c2f3a99ebaf434e34c6b1398bdd46cdbfc9728bc25fc72"

[platforms.artifacts.coordinate]
group = "org.example"
artifact = "a"
version = "1"
packaging = "jar"

[[platforms.artifacts.checksums]]
algorithm = "sha256"
digest = "1b8912aa2a9bd45b6391f1f8aee09171b0d254174b51ccc33e96bbd29e4ae735"

[[platforms.modules]]
path = "pom.xml"
gav = "test:app:1"
packaging = "jar"
packages = "org.example:a:1\tjar\tcompile"
edges = ""

[[inputs]]
target = "linux-x86_64"
profiles = []

[[inputs.poms]]
path = "pom.xml"
sha256 = "f2e36fae289affd3a224e0a3bcac3921fc79ee8f04d71d2b12f731df2bf4bc41"

[metadata]
http://CENTRAL/\tcentral
http://FIRST/\tfirst
http://SECOND/\tsecond"#;

/// A jar only the second repository serves, restored on a fresh home by
/// `sync --frozen` or `sync` with the lock, is found offline: the lock pin
/// admits it there as it does in the first repository.
#[test]
fn a_restored_jar_of_a_later_repository_resolves_offline() {
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
               <artifactId>a</artifactId><version>1</version></project>";
    let serve = |jar: bool| {
        StubServer::start(move |request| {
            serve_sha256(&request.path, |path| match path {
                "/org/example/a/1/a-1.pom" => Some(pom),
                "/org/example/a/1/a-1.jar" if jar => Some("a jar"),
                _ => None,
            })
        })
    };
    let first = serve(false);
    let second = serve(true);
    let (_central, central) = local_central();
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"first\"\nurl = \"http://{}/\"\n\
             [[repositories]]\nid = \"second\"\nurl = \"http://{}/\"\n{central}",
            first.addr(),
            second.addr()
        ),
    )
    .unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.example</groupId><artifactId>a</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    let sync = |home: &TempDir, args: &[&str]| run_raeva(project.path(), home.path(), args);
    assert_success(&sync(&TempDir::new().unwrap(), &["sync"]), "sync");
    for restore in [&["sync", "--frozen"][..], &["sync"]] {
        let home = TempDir::new().unwrap();
        assert_success(&sync(&home, restore), "restore");
        assert_success(
            &sync(&home, &["--offline", "sync", "--frozen"]),
            &format!("offline frozen after {restore:?}"),
        );
        fs::write(
            project.path().join("pom.xml"),
            fs::read_to_string(project.path().join("pom.xml"))
                .unwrap()
                .replace("<project>", "<project><!-- edit -->"),
        )
        .unwrap();
        assert_success(
            &sync(&home, &["--offline", "sync"]),
            &format!("offline sync after an edit, {restore:?}"),
        );
    }
}

/// A jar whose `.sha256` and `.sha1` both disagree with its bytes: the
/// sync fails on the `.sha256`, naming the jar's URL and the repository's
/// id, and says how to tell a wrong checksum file from wrong bytes and how
/// to get past it.
#[test]
fn a_wrong_sha256_file_is_named_with_what_to_do() {
    let jar: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
    let server = StubServer::start(move |request| match request.path.as_str() {
        "/test/lib/1/lib-1.pom" => Response::new(200, POM),
        "/test/lib/1/lib-1.pom.sha1" => Response::new(200, sha1_hex(POM)),
        "/test/lib/1/lib-1.jar" => Response::new(200, jar),
        "/test/lib/1/lib-1.jar.sha1" => Response::new(200, sha1_hex(b"other")),
        "/test/lib/1/lib-1.jar.sha256" => Response::new(200, "0".repeat(64)),
        _ => Response::new(404, ""),
    });
    let url = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    write_repo_toml(project.path(), "central", &url);
    let output = run_raeva(project.path(), TempDir::new().unwrap().path(), &["sync"]);
    assert_status(&output, 9, "a wrong .sha256");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for text in [
        &format!("checksum mismatch for {url}test/lib/1/lib-1.jar: expected sha256:"),
        "(the repository's .sha256 file)",
        "The repository 'central' served bytes that do not match the .sha256 file",
        "when they match, the repository's .sha256 file is wrong",
        "mirror the repository id 'central' in settings.xml",
        "No .sha1 or .md5 file of the repository, which Maven checks by default, vouches",
    ] {
        assert!(stderr.contains(text), "{text}\n{stderr}");
    }
}

/// A jar whose `.sha1` has disagreed with its bytes for years and that has
/// no `.sha256`, as repo.osgeo.org serves opendap 2.1: the hint does not
/// send the user to run the command again later, but says what a second
/// run tells and what to do when the checksum file is wrong.
#[test]
fn a_stale_sha1_file_is_not_blamed_on_the_transfer() {
    let jar: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
    let server = StubServer::start(move |request| match request.path.as_str() {
        "/test/lib/1/lib-1.pom" => Response::new(200, POM),
        "/test/lib/1/lib-1.pom.sha1" => Response::new(200, sha1_hex(POM)),
        "/test/lib/1/lib-1.jar" => Response::new(200, jar),
        "/test/lib/1/lib-1.jar.sha1" => Response::new(200, sha1_hex(b"an older jar")),
        _ => Response::new(404, ""),
    });
    let url = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    write_repo_toml(project.path(), "osgeo", &url);
    let output = run_raeva(project.path(), TempDir::new().unwrap().path(), &["sync"]);
    assert_status(&output, 9, "a stale .sha1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for text in [
        &format!("checksum mismatch for {url}test/lib/1/lib-1.jar: expected sha1:"),
        "(the repository's .sha1 file)",
        "The repository 'osgeo' served bytes that do not match the .sha1 file",
        "If a second run gets the same checksum, the transfer is not at fault",
        "when they match, the repository's .sha1 file is wrong",
        "mirror the repository id 'osgeo' in settings.xml",
    ] {
        assert!(stderr.contains(text), "{text}\n{stderr}");
    }
    assert!(!stderr.contains("again later"), "{stderr}");
}

/// A POM whose `.sha256` and `.sha1` are wrong, served by a settings.xml
/// mirror of Central: the error names the mirror and the id of the
/// repository it stands in for, the id a `<mirrorOf>` takes.
#[test]
fn a_wrong_sha256_file_of_a_mirror_names_the_mirrored_id() {
    let server = StubServer::start(move |request| match request.path.as_str() {
        "/test/lib/1/lib-1.pom" => Response::new(200, POM),
        "/test/lib/1/lib-1.pom.sha1" => Response::new(200, sha1_hex(b"other")),
        "/test/lib/1/lib-1.pom.sha256" => Response::new(200, "0".repeat(64)),
        _ => Response::new(404, ""),
    });
    let mirror = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();
    let maven_home = TempDir::new().unwrap();
    fs::create_dir_all(maven_home.path().join(".m2")).unwrap();
    fs::write(
        maven_home.path().join(".m2/settings.xml"),
        format!(
            "<settings><mirrors><mirror><id>stand-in</id><mirrorOf>*</mirrorOf>\
             <url>{mirror}</url></mirror></mirrors></settings>"
        ),
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    let mut command = raeva_command(project.path(), home.path());
    crate::common::isolate_maven_user_home(&mut command, maven_home.path(), "");
    let output = command.arg("sync").output().unwrap();
    assert_status(&output, 9, "a wrong .sha256 of a mirror");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for text in [
        "(the repository's .sha256 file)",
        &format!(
            "The mirror {mirror} of the repository 'central' served bytes that do not match \
             the .sha256 file"
        ),
        "mirror the repository id 'central' in settings.xml",
    ] {
        assert!(stderr.contains(text), "{text}\n{stderr}");
    }
}

/// A POM and a jar whose `.sha256` disagrees with their bytes while their
/// `.sha1` agrees, as some mirrors serve them: Maven checks only the
/// `.sha1` and builds, and raeva locks the SHA-256 of the bytes with a
/// warning that names the repository, the file and both checksum files.
/// raeva.lock then decides, frozen and in `lock verify`, whatever the
/// checksum files say.
#[test]
fn a_wrong_sha256_file_with_a_matching_sha1_locks_with_a_warning() {
    let jar: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
    let server = StubServer::start(move |request| match request.path.as_str() {
        "/test/lib/1/lib-1.pom" => Response::new(200, POM),
        "/test/lib/1/lib-1.pom.sha1" => Response::new(200, sha1_hex(POM)),
        "/test/lib/1/lib-1.pom.sha256" => Response::new(200, "0".repeat(64)),
        "/test/lib/1/lib-1.jar" => Response::new(200, jar),
        "/test/lib/1/lib-1.jar.sha1" => Response::new(200, sha1_hex(jar)),
        "/test/lib/1/lib-1.jar.sha256" => Response::new(200, "1".repeat(64)),
        _ => Response::new(404, ""),
    });
    let url = format!("http://{}/", server.addr());
    let dir = TempDir::new().unwrap();
    project(dir.path(), &url);
    let home = TempDir::new().unwrap();
    let output = run_raeva(dir.path(), home.path(), &["--json", "sync"]);
    assert_success(&output, "a wrong .sha256 and a matching .sha1");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let warned: Vec<String> = (envelope["data"]["warnings"]
        .as_array()
        .into_iter()
        .flatten())
    .filter(|warning| warning["code"] == "SHA256_FILE_MISMATCH")
    .map(|warning| warning["message"].as_str().unwrap_or_default().to_string())
    .collect();
    assert_eq!(warned.len(), 2, "{envelope}");
    for file in ["lib-1.pom", "lib-1.jar"] {
        assert!(
            warned
                .iter()
                .any(|message| message.contains(&format!("test/lib/1/{file}"))
                    && message.contains(&format!("the repository 'repo' ({url})"))
                    && message.contains("does not match the .sha256 file")
                    && message.contains("matches its .sha1 file")),
            "{file}: {warned:?}"
        );
    }
    assert_jar(dir.path(), jar, &url);
    let lock = Lockfile::read(&dir.path().join("raeva.lock")).unwrap();
    assert_eq!(
        lock.platforms[0].artifacts[0].pom_sha256,
        Some(BlobId::from_bytes(POM))
    );
    for args in [
        &["sync", "--frozen"][..],
        &["--offline", "sync", "--frozen"],
        &["lock", "verify", "--download"],
    ] {
        assert_success(&run_raeva(dir.path(), home.path(), args), &args.join(" "));
    }
    // The pins decide a frozen sync into an empty store, which reads no
    // checksum file.
    let frozen = run_raeva(
        dir.path(),
        TempDir::new().unwrap().path(),
        &["sync", "--frozen"],
    );
    assert_success(&frozen, "frozen into an empty store");
    assert!(
        !String::from_utf8_lossy(&frozen.stderr).contains("SHA256_FILE_MISMATCH"),
        "{}",
        String::from_utf8_lossy(&frozen.stderr)
    );
    let other = TempDir::new().unwrap();
    project(other.path(), &url);
    let text = run_raeva(other.path(), TempDir::new().unwrap().path(), &["sync"]);
    assert_success(&text, "text output");
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(
        stderr.contains("warning: SHA256_FILE_MISMATCH:") && stderr.contains("and 1 more"),
        "{stderr}"
    );
}

/// SNAPSHOT metadata whose `.sha256` is stale while its `.sha1` matches, as
/// on Central's snapshot repository for a publisher that deploys only
/// Maven's default checksums, from a repository whose snapshots
/// `<checksumPolicy>` is `fail`: Maven checks the `.sha1` and builds, and
/// raeva locks the build with a warning, then checks it again, online and
/// offline.
#[test]
fn snapshot_metadata_with_a_stale_sha256_and_a_matching_sha1_locks() {
    let snapshot = b"<metadata><groupId>test</groupId><artifactId>lib</artifactId>\
        <version>1-SNAPSHOT</version><versioning><snapshot><timestamp>20260101.010101</timestamp>\
        <buildNumber>1</buildNumber></snapshot><lastUpdated>20260101010101</lastUpdated>\
        </versioning></metadata>";
    let metadata = "/test/lib/1-SNAPSHOT/maven-metadata.xml";
    let server = StubServer::start(move |request| match request.path.strip_prefix(metadata) {
        Some(".sha256") => Response::new(200, "0".repeat(64)),
        Some(".sha1") => Response::new(200, sha1_hex(snapshot)),
        _ => serve(
            &request.path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
            true,
        ),
    });
    let url = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version><repositories><repository>\
             <id>snapshots</id><url>{url}</url><releases><enabled>false</enabled></releases>\
             <snapshots><checksumPolicy>fail</checksumPolicy></snapshots></repository>\
             </repositories><dependencies><dependency><groupId>test</groupId>\
             <artifactId>lib</artifactId><version>1-SNAPSHOT</version></dependency>\
             </dependencies></project>"
        ),
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    let output = run_raeva(project.path(), home.path(), &["--json", "sync"]);
    assert_success(&output, "a stale .sha256 of SNAPSHOT metadata");
    assert!(
        warning_codes(&output).contains(&"SHA256_FILE_MISMATCH".to_string()),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    assert!(lock.contains("timestamp = \"20260101.010101\""), "{lock}");
    assert_success(
        &run_raeva(project.path(), home.path(), &["sync", "--frozen"]),
        "frozen",
    );
    assert_success(
        &run_raeva(
            project.path(),
            home.path(),
            &["--offline", "sync", "--frozen"],
        ),
        "offline frozen",
    );
}

/// JitPack's `main-SNAPSHOT` of a branch: its metadata's `<snapshot>` has
/// a commit hash for a timestamp, and its `<version>` already names the
/// build. Maven 3.9.16 appends `<timestamp>-<buildNumber>` to the version
/// asked for, whatever its shape, and fetches `main-0d99b1a098-1`, a
/// version maven-resolver reads as a release, from its own directory; it
/// keeps the metadata under `main-SNAPSHOT/`, as `maven-metadata-<id>.xml`,
/// and makes no `-SNAPSHOT` copy. raeva locks the `SNAPSHOT` at that build
/// and exports it so. The same holds for a `-SNAPSHOT` with nothing before
/// it and for `1.0SNAPSHOT`, whose build `1.020240101.010101-1` maven-resolver
/// also reads as a release.
#[test]
fn a_snapshot_whose_build_maven_reads_as_a_release_is_locked_and_exported_as_maven_keeps_it() {
    for (requested, timestamp, next) in [
        ("main-SNAPSHOT", "0d99b1a098", "1a2b3c4d5e"),
        ("-SNAPSHOT", "0d99b1a098", "1a2b3c4d5e"),
        ("1.0SNAPSHOT", "20240101.010101", "20240202.020202"),
    ] {
        let base = requested.strip_suffix("SNAPSHOT").unwrap();
        let build = format!("{base}{timestamp}-1");
        let deployed = |timestamp: &str| {
            let build = format!("{base}{timestamp}-1");
            let metadata = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
                 <metadata modelVersion=\"1.0.0\"><groupId>com.github.test</groupId>\
                 <artifactId>lib</artifactId><version>{build}</version><versioning><snapshot>\
                 <timestamp>{timestamp}</timestamp><buildNumber>1</buildNumber></snapshot>\
                 </versioning></metadata>"
            );
            let pom = format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.github.test</groupId>\
                 <artifactId>lib</artifactId><version>{build}</version></project>"
            );
            [
                (
                    format!("/com/github/test/lib/{requested}/maven-metadata.xml"),
                    metadata.into_bytes(),
                ),
                (
                    format!("/com/github/test/lib/{build}/lib-{build}.pom"),
                    pom.into_bytes(),
                ),
                (
                    format!("/com/github/test/lib/{build}/lib-{build}.jar"),
                    format!("jar of {build}").into_bytes(),
                ),
            ]
        };
        let builds = [deployed(timestamp), deployed(next)];
        let redeployed = Arc::new(AtomicBool::new(false));
        let server = StubServer::start({
            let redeployed = Arc::clone(&redeployed);
            move |request| {
                let files = &builds[usize::from(redeployed.load(Ordering::SeqCst))];
                with_sha1(&request.path, files.clone())
            }
        });
        let url = format!("http://{}/", server.addr());
        let project = TempDir::new().unwrap();
        fs::write(
            project.path().join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
                 <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
                 <groupId>com.github.test</groupId><artifactId>lib</artifactId>\
                 <version>{requested}</version></dependency></dependencies></project>"
            ),
        )
        .unwrap();
        fs::write(
            project.path().join("raeva.toml"),
            format!("[[repositories]]\nid = \"jitpack.io\"\nurl = \"{url}\"\nsnapshots = true\n"),
        )
        .unwrap();
        let home = TempDir::new().unwrap();
        assert_success(
            &run_raeva(project.path(), home.path(), &["sync"]),
            requested,
        );
        let lock = Lockfile::read(&project.path().join("raeva.lock")).unwrap();
        let packages: Vec<String> = (lock.platforms[0].modules[0].packages.iter())
            .map(|package| package.coordinate.to_string())
            .collect();
        assert_eq!(packages, [format!("com.github.test:lib:{requested}:jar")]);
        let row = &lock.platforms[0].artifacts[0];
        assert_eq!(row.file_version(), build, "{requested}");
        assert_jar(project.path(), format!("jar of {build}").as_bytes(), &url);
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--offline", "--frozen"],
        ] {
            assert_success(
                &run_raeva(project.path(), home.path(), args),
                &format!("{requested}: {}", args.join(" ")),
            );
        }
        let m2 = TempDir::new().unwrap();
        let m2_path = m2.path().to_str().unwrap();
        assert_success(
            &run_raeva(
                project.path(),
                home.path(),
                &["export-m2", "--m2-path", m2_path],
            ),
            requested,
        );
        let lib = m2.path().join("com/github/test/lib");
        let files = fs::read_to_string(lib.join(&build).join("_remote.repositories")).unwrap();
        assert!(
            files.contains(&format!("lib-{build}.jar>jitpack.io=\n"))
                && files.contains(&format!("lib-{build}.pom>jitpack.io=\n")),
            "{requested}: {files}"
        );
        assert_eq!(
            fs::read(lib.join(&build).join(format!("lib-{build}.jar"))).unwrap(),
            format!("jar of {build}").as_bytes()
        );
        let metadata =
            fs::read_to_string(lib.join(requested).join("maven-metadata-jitpack.io.xml"))
                .unwrap_or_else(|err| panic!("{requested}: no snapshot metadata: {err}"));
        assert!(
            metadata.contains(&format!("<timestamp>{timestamp}</timestamp>"))
                && metadata.contains("<buildNumber>1</buildNumber>")
                && metadata.contains(&format!("<value>{build}</value>"))
                && !metadata.contains("<lastUpdated></lastUpdated>"),
            "{requested}: {metadata}"
        );
        let names: Vec<String> = files_below(m2.path())
            .into_iter()
            .filter(|name| name.contains("SNAPSHOT."))
            .collect();
        assert!(names.is_empty(), "{requested}: Maven makes no {names:?}");

        // A new build is a SNAPSHOT renewal: kept by a frozen check, taken
        // by --update, and shown by lock diff as another build of the same
        // `SNAPSHOT`.
        let sbom = run_raeva(project.path(), home.path(), &["sbom", "--offline"]);
        assert_success(&sbom, requested);
        let document: serde_json::Value = serde_json::from_slice(&sbom.stdout).unwrap();
        let versions: Vec<&serde_json::Value> = (document["components"].as_array().unwrap())
            .iter()
            .map(|component| &component["version"])
            .collect();
        assert_eq!(versions, [requested], "{requested}");
        fs::copy(
            project.path().join("raeva.lock"),
            project.path().join("old.lock"),
        )
        .unwrap();
        redeployed.store(true, Ordering::SeqCst);
        assert_success(
            &run_raeva(project.path(), home.path(), &["sync", "--frozen"]),
            requested,
        );
        assert_success(
            &run_raeva(project.path(), home.path(), &["sync", "--update"]),
            requested,
        );
        let lock = Lockfile::read(&project.path().join("raeva.lock")).unwrap();
        assert_eq!(
            lock.platforms[0].artifacts[0].file_version(),
            format!("{base}{next}-1")
        );
        let (old, new) = (
            project.path().join("old.lock"),
            project.path().join("raeva.lock"),
        );
        let diff = run_raeva(
            project.path(),
            home.path(),
            &["lock", "diff", old.to_str().unwrap(), new.to_str().unwrap()],
        );
        assert_success(&diff, requested);
        let stdout = String::from_utf8(diff.stdout).unwrap();
        assert!(
            stdout.contains(&format!("  lib  {build} -> {base}{next}-1\n"))
                && stdout.contains(&format!(
                    "POM changed for com.github.test:lib:{requested}:jar"
                )),
            "{requested}: {stdout}"
        );
    }
}

/// Every file below `root`, by its `/`-separated path relative to it.
fn files_below(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let relative = path.strip_prefix(root).unwrap().components();
                let names: Vec<_> = relative
                    .map(|name| name.as_os_str().to_string_lossy())
                    .collect();
                files.push(names.join("/"));
            }
        }
    }
    files
}

/// com.anji-plus:captcha:1.4.0 on Central: its `.sha1` and `.md5` are
/// stale, while the `X-Checksum-SHA1` header Central sends with the jar,
/// or the `x-goog-meta-checksum-sha1` its Google mirror sends, matches the
/// bytes. maven-resolver checks the header and reads no checksum file, so
/// Maven builds, even with `-C`; so does raeva, and raeva.lock pins the
/// bytes. Other bytes with a header that matches them still fail the pin.
#[test]
fn a_matching_checksum_header_outvotes_stale_checksum_files() {
    for header in ["X-Checksum-SHA1", "x-goog-meta-checksum-sha1"] {
        let replaced = Arc::new(AtomicBool::new(false));
        let server = StubServer::start({
            let replaced = Arc::clone(&replaced);
            move |request| {
                let jar: &[u8] = match replaced.load(Ordering::SeqCst) {
                    false => b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
                    true => b"other jar bytes",
                };
                match request.path.as_str() {
                    "/test/lib/1/lib-1.pom" => Response::new(200, POM),
                    "/test/lib/1/lib-1.pom.sha1" => Response::new(200, sha1_hex(POM)),
                    "/test/lib/1/lib-1.jar" => {
                        Response::new(200, jar.to_vec()).header(header, sha1_hex(jar))
                    }
                    "/test/lib/1/lib-1.jar.sha1" => Response::new(200, sha1_hex(b"an older jar")),
                    "/test/lib/1/lib-1.jar.md5" => Response::new(200, "0".repeat(32)),
                    _ => Response::new(404, ""),
                }
            }
        });
        let jar: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
        let url = format!("http://{}/", server.addr());
        let project = TempDir::new().unwrap();
        fs::write(
            project.path().join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
             <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
             </dependency></dependencies></project>",
        )
        .unwrap();
        write_repo_toml(project.path(), "central", &url);
        let home = TempDir::new().unwrap();
        assert_success(&run_raeva(project.path(), home.path(), &["sync"]), header);
        assert_jar(project.path(), jar, &url);
        assert_success(
            &run_raeva(project.path(), home.path(), &["sync", "--frozen"]),
            header,
        );
        replaced.store(true, Ordering::SeqCst);
        let restore = run_raeva(
            project.path(),
            TempDir::new().unwrap().path(),
            &["sync", "--frozen"],
        );
        assert_status(&restore, 7, header);
    }
}

/// A checksum header that does not match the bytes fails them as a broken
/// transfer, as in maven-resolver, even when the checksum files match:
/// raeva is never looser than Maven on integrity.
#[test]
fn a_checksum_header_that_does_not_match_fails_the_file() {
    let jar: &'static [u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
    for header in ["X-Checksum-SHA1", "x-goog-meta-checksum-sha1"] {
        let server = StubServer::start(move |request| match request.path.as_str() {
            "/test/lib/1/lib-1.pom" => Response::new(200, POM),
            "/test/lib/1/lib-1.pom.sha1" => Response::new(200, sha1_hex(POM)),
            "/test/lib/1/lib-1.jar" => {
                Response::new(200, jar).header(header, sha1_hex(b"other bytes"))
            }
            "/test/lib/1/lib-1.jar.sha1" => Response::new(200, sha1_hex(jar)),
            _ => Response::new(404, ""),
        });
        let project = TempDir::new().unwrap();
        fs::write(
            project.path().join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
             <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
             </dependency></dependencies></project>",
        )
        .unwrap();
        write_repo_toml(
            project.path(),
            "central",
            &format!("http://{}/", server.addr()),
        );
        let synced = run_raeva(project.path(), TempDir::new().unwrap().path(), &["sync"]);
        assert_status(&synced, 9, header);
        let stderr = String::from_utf8_lossy(&synced.stderr);
        assert!(stderr.contains("checksum header"), "{header}: {stderr}");
        assert!(
            stderr.contains("run the command again"),
            "{header}: {stderr}"
        );
        assert!(!project.path().join("raeva.lock").exists(), "{header}");
    }
}

/// repo.dotcms.com publishes no `.sha256` files and redirects every miss to
/// a busy server, so raeva's probes for them meet 429, where other hosts
/// answer 404. The `.sha256` is a checksum Maven never reads: whatever it
/// answers, raeva goes on to the `.sha1` and `.md5` as after a 404. With
/// neither, the file is as unchecked as with no `.sha256`, which
/// `--allow-missing-checksums` admits. A `.sha256` answered with a wait of
/// an hour holds back no `.sha1`.
#[test]
fn a_busy_answer_for_a_sha256_file_is_no_sha256_file() {
    let jar: &'static [u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes";
    for (sha1, args, retry_after) in [
        (true, &["sync"][..], None),
        (false, &["sync", "--allow-missing-checksums"], None),
        (true, &["sync"], Some("3600")),
    ] {
        let server = StubServer::start(move |request| {
            let path = request.path.as_str();
            if path.ends_with(".sha256") {
                return match retry_after {
                    Some(after) => Response::new(429, "").header("Retry-After", after),
                    None => Response::new(429, ""),
                };
            }
            match path {
                "/test/lib/1/lib-1.pom" => Response::new(200, POM),
                "/test/lib/1/lib-1.pom.sha1" if sha1 => Response::new(200, sha1_hex(POM)),
                "/test/lib/1/lib-1.jar" => Response::new(200, jar),
                "/test/lib/1/lib-1.jar.sha1" if sha1 => Response::new(200, sha1_hex(jar)),
                _ => Response::new(404, ""),
            }
        });
        let url = format!("http://{}/", server.addr());
        let project = TempDir::new().unwrap();
        fs::write(
            project.path().join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
             <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
             </dependency></dependencies></project>",
        )
        .unwrap();
        write_repo_toml(project.path(), "central", &url);
        let home = TempDir::new().unwrap();
        let mut command = raeva_command(project.path(), home.path());
        // An answer to come back after an hour refuses the server at once.
        if retry_after.is_none() {
            command.env("RAEVA_RETRIES", "0");
        }
        let output = command.args(args).output().unwrap();
        assert_success(&output, &args.join(" "));
        assert_jar(project.path(), jar, &url);
    }
}

/// The CHECKSUM_MISSING line names a command that lists every file taken
/// without a checksum file, and it does so on a later run too, when the
/// store already holds them and nothing is downloaded or warned again.
#[test]
fn the_missing_checksum_hint_names_a_command_that_still_lists_them() {
    let server = StubServer::start(|request| match request.path.as_str() {
        "/test/a/1/a-1.pom" => Response::new(200, pom_for("a")),
        "/test/b/1/b-1.pom" => Response::new(200, pom_for("b")),
        "/test/a/1/a-1.pom.sha1" => Response::new(200, sha1_hex(pom_for("a").as_bytes())),
        "/test/b/1/b-1.pom.sha1" => Response::new(200, sha1_hex(pom_for("b").as_bytes())),
        "/test/a/1/a-1.jar" | "/test/b/1/b-1.jar" => {
            Response::new(200, "PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x03\0jar")
        }
        _ => Response::new(404, ""),
    });
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies>\
         <dependency><groupId>test</groupId><artifactId>a</artifactId><version>1</version></dependency>\
         <dependency><groupId>test</groupId><artifactId>b</artifactId><version>1</version></dependency>\
         </dependencies></project>",
    )
    .unwrap();
    write_repo_toml(
        project.path(),
        "central",
        &format!("http://{}/", server.addr()),
    );
    let home = TempDir::new().unwrap();
    let synced = run_raeva(
        project.path(),
        home.path(),
        &["sync", "--allow-missing-checksums"],
    );
    assert_success(&synced, "sync");
    let stderr = String::from_utf8_lossy(&synced.stderr);
    let line = (stderr.lines())
        .find(|line| line.starts_with("warning: CHECKSUM_MISSING:"))
        .unwrap_or_else(|| panic!("{stderr}"));
    let hint = line.split('\'').nth(1).unwrap_or_else(|| panic!("{line}"));
    let args: Vec<&str> = hint.split_whitespace().skip(1).collect();
    let listed = run_raeva(project.path(), home.path(), &args);
    assert_success(&listed, hint);
    let listed = format!(
        "{}{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    for jar in ["test/a/1/a-1.jar", "test/b/1/b-1.jar"] {
        assert!(listed.contains(jar), "{hint}: {listed}");
    }
}

fn pom_for(artifact: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>{artifact}</artifactId><version>1</version></project>"
    )
}

/// A SNAPSHOT deployed Maven 2 style, `lib-1.0-SNAPSHOT.jar` with no
/// `maven-metadata.xml` in its version directory, as jpms.pkg.st serves
/// checker-qual 3.43.0-SNAPSHOT: Maven's request for the metadata gets a
/// 404, so it takes the version asked for and fetches the files under that
/// name. raeva locks them, and a frozen sync, online or offline, keeps
/// them. A later repository whose metadata names a build still wins over
/// the plain files of an earlier one, as in Maven 3.9.12 and 3.10.0.
/// Metadata that does not parse counts as none, with a warning, as both
/// read past it: the first repository in the declared order that serves
/// the plain files gives them, remote or local. Metadata with no checksum
/// file still fails the sync unless a local repository serves the plain
/// files.
#[test]
fn a_snapshot_without_version_metadata_resolves_to_its_plain_files() {
    const DIR: &str = "/org/test/lib/1.0-SNAPSHOT";
    const BUILD: &str = "1.0-20240101.010101-1";
    let pom = b"<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                <artifactId>lib</artifactId><version>1.0-SNAPSHOT</version></project>";
    let plain = [
        (format!("{DIR}/lib-1.0-SNAPSHOT.pom"), pom.to_vec()),
        (format!("{DIR}/lib-1.0-SNAPSHOT.jar"), b"plain jar".to_vec()),
    ];
    let listed = [
        (
            format!("{DIR}/maven-metadata.xml"),
            b"<metadata><groupId>org.test</groupId><artifactId>lib</artifactId>\
              <version>1.0-SNAPSHOT</version><versioning/></metadata>"
                .to_vec(),
        ),
        plain[0].clone(),
        plain[1].clone(),
    ];
    let plain = StubServer::start(move |request| with_sha1(&request.path, plain.clone()));
    let listed = StubServer::start(move |request| with_sha1(&request.path, listed.clone()));
    let stamped = [
        (
            format!("{DIR}/maven-metadata.xml"),
            b"<metadata><groupId>org.test</groupId><artifactId>lib</artifactId>\
              <version>1.0-SNAPSHOT</version><versioning><snapshot>\
              <timestamp>20240101.010101</timestamp><buildNumber>1</buildNumber></snapshot>\
              <lastUpdated>20240101010101</lastUpdated></versioning></metadata>"
                .to_vec(),
        ),
        (format!("{DIR}/lib-{BUILD}.pom"), pom.to_vec()),
        (format!("{DIR}/lib-{BUILD}.jar"), b"stamped jar".to_vec()),
    ];
    let stamped = StubServer::start(move |request| with_sha1(&request.path, stamped.clone()));
    let unreadable = [(
        format!("{DIR}/maven-metadata.xml"),
        b"<metadata><versioning>".to_vec(),
    )];
    let broken = StubServer::start(move |request| with_sha1(&request.path, unreadable.clone()));
    // Metadata with no checksum file fails raeva's checksum policy, where
    // Maven's default warns and reads it.
    let unchecked = StubServer::start(|request| match request.path.as_str() {
        "/org/test/lib/1.0-SNAPSHOT/maven-metadata.xml" => {
            Response::new(200, "<metadata><versioning>")
        }
        _ => Response::new(404, ""),
    });
    let plain = format!("http://{}/", plain.addr());
    let stamped = format!("http://{}/", stamped.addr());
    let broken = format!("http://{}/", broken.addr());
    let unchecked = format!("http://{}/", unchecked.addr());
    let listed = format!("http://{}/", listed.addr());
    let toml = |repositories: &[&String]| -> String {
        (repositories.iter().enumerate())
            .map(|(i, url)| {
                format!("[[repositories]]\nid = \"r{i}\"\nurl = \"{url}\"\nsnapshots = true\n")
            })
            .collect()
    };
    let dependent = "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.test</groupId><artifactId>lib</artifactId>\
         <version>1.0-SNAPSHOT</version></dependency></dependencies></project>";
    // Unreadable metadata before or after the plain files, and behind an
    // empty `file:` repository, as Maven 3.9.12 and 3.10.0 read them.
    let nothing = TempDir::new().unwrap();
    let nothing = url::Url::from_directory_path(nothing.path())
        .unwrap()
        .to_string();
    for repositories in [
        vec![&plain, &broken],
        vec![&broken, &plain],
        vec![&plain, &nothing, &broken],
    ] {
        let project = TempDir::new().unwrap();
        fs::write(project.path().join("pom.xml"), dependent).unwrap();
        fs::write(project.path().join("raeva.toml"), toml(&repositories)).unwrap();
        let home = TempDir::new().unwrap();
        let sync = run_raeva(project.path(), home.path(), &["sync"]);
        let case = format!("{repositories:?}");
        assert_success(&sync, &case);
        let stderr = String::from_utf8_lossy(&sync.stderr);
        assert!(stderr.contains("POM_PROBLEM"), "{case}: {stderr}");
        assert_jar(project.path(), b"plain jar", &plain);
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--offline", "--frozen"],
        ] {
            let replay = run_raeva(project.path(), home.path(), args);
            assert_success(&replay, &format!("{case} {}", args.join(" ")));
        }
    }
    // Plain files no metadata names may lose to a build the unchecked
    // metadata names, so the sync fails; metadata that names no build
    // keeps its plain files.
    for repositories in [vec![&plain, &unchecked], vec![&plain, &broken, &unchecked]] {
        let project = TempDir::new().unwrap();
        fs::write(project.path().join("pom.xml"), dependent).unwrap();
        fs::write(project.path().join("raeva.toml"), toml(&repositories)).unwrap();
        let home = TempDir::new().unwrap();
        let sync = run_raeva(project.path(), home.path(), &["sync"]);
        let stderr = String::from_utf8_lossy(&sync.stderr);
        assert!(!sync.status.success(), "{repositories:?}: {stderr}");
        assert!(stderr.contains(&unchecked), "{stderr}");
        assert!(!project.path().join("raeva.lock").exists());
    }
    {
        let project = TempDir::new().unwrap();
        fs::write(project.path().join("pom.xml"), dependent).unwrap();
        fs::write(
            project.path().join("raeva.toml"),
            toml(&[&listed, &unchecked]),
        )
        .unwrap();
        let home = TempDir::new().unwrap();
        assert_success(&run_raeva(project.path(), home.path(), &["sync"]), &listed);
        assert_jar(project.path(), b"plain jar", &listed);
    }
    // A local repository's plain files stand where it is declared, over
    // metadata that cannot be read or checked: first, after a remote that
    // has nothing, after the unreadable metadata, and as a remote one a
    // mirror serves from disk.
    let local_dir = TempDir::new().unwrap();
    let dir = local_dir.path().join(DIR.trim_start_matches('/'));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("lib-1.0-SNAPSHOT.pom"), pom).unwrap();
    fs::write(dir.join("lib-1.0-SNAPSHOT.jar"), b"local jar").unwrap();
    let local = url::Url::from_directory_path(local_dir.path())
        .unwrap()
        .to_string();
    let empty = StubServer::start(|_| Response::new(404, ""));
    let empty = format!("http://{}/", empty.addr());
    let mirrored = "https://mirrored.invalid/".to_string();
    let mirror = format!(
        "<settings><mirrors><mirror><id>disk</id><mirrorOf>r0</mirrorOf><url>{local}</url>\
         </mirror></mirrors></settings>"
    );
    let cases = [&broken, &unchecked].into_iter().flat_map(|failed| {
        [
            (vec![&local, failed], None),
            (vec![&empty, &local, failed], None),
            (vec![&mirrored, failed], Some(&mirror)),
        ]
    });
    let cases = cases.chain([(vec![&broken, &local], None)]);
    for (repositories, settings) in cases {
        let project = TempDir::new().unwrap();
        fs::write(project.path().join("pom.xml"), dependent).unwrap();
        fs::write(project.path().join("raeva.toml"), toml(&repositories)).unwrap();
        let home = TempDir::new().unwrap();
        if let Some(settings) = settings {
            fs::create_dir_all(home.path().join(".m2")).unwrap();
            fs::write(home.path().join(".m2/settings.xml"), settings).unwrap();
        }
        let case = format!("{repositories:?}");
        assert_success(&run_raeva(project.path(), home.path(), &["sync"]), &case);
        let lock = Lockfile::read(&project.path().join("raeva.lock")).unwrap();
        let pin = lock.platforms[0].artifacts[0].sha256();
        assert_eq!(pin, Some(&BlobId::from_bytes(b"local jar")), "{case}");
    }
    for (repositories, jar, url) in [
        (vec![&plain], &b"plain jar"[..], &plain),
        (vec![&plain, &stamped], b"stamped jar", &stamped),
    ] {
        let project = TempDir::new().unwrap();
        fs::write(project.path().join("pom.xml"), dependent).unwrap();
        fs::write(project.path().join("raeva.toml"), toml(&repositories)).unwrap();
        let home = TempDir::new().unwrap();
        let sync = run_raeva(project.path(), home.path(), &["sync"]);
        assert_success(&sync, url);
        let stderr = String::from_utf8_lossy(&sync.stderr);
        assert!(!stderr.contains("POM_PROBLEM"), "{stderr}");
        let lock = Lockfile::read(&project.path().join("raeva.lock")).unwrap();
        let packages: Vec<String> = (lock.platforms[0].modules[0].packages.iter())
            .map(|package| package.coordinate.to_string())
            .collect();
        assert_eq!(packages, ["org.test:lib:1.0-SNAPSHOT:jar"]);
        assert_jar(project.path(), jar, url);
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--offline", "--frozen"],
        ] {
            assert_success(
                &run_raeva(project.path(), home.path(), args),
                &args.join(" "),
            );
        }
    }
}

/// An imported BOM at a SNAPSHOT version reads past version metadata that
/// cannot be read to the plain files another repository serves, before or
/// after it, as a dependency does and Maven 3.9.12 and 3.10.0 do; one with
/// no checksum file fails the sync.
#[test]
fn a_snapshot_bom_behind_unreadable_metadata_resolves_to_its_plain_files() {
    const DIR: &str = "/org/test/bom/1.0-SNAPSHOT";
    let bom = b"<project><modelVersion>4.0.0</modelVersion><groupId>org.test</groupId>\
                <artifactId>bom</artifactId><version>1.0-SNAPSHOT</version>\
                <packaging>pom</packaging></project>";
    let plain = [(format!("{DIR}/bom-1.0-SNAPSHOT.pom"), bom.to_vec())];
    let plain = StubServer::start(move |request| with_sha1(&request.path, plain.clone()));
    let unreadable = [(
        format!("{DIR}/maven-metadata.xml"),
        b"<metadata><versioning>".to_vec(),
    )];
    let broken = StubServer::start(move |request| with_sha1(&request.path, unreadable.clone()));
    let unchecked = StubServer::start(|request| match request.path.as_str() {
        "/org/test/bom/1.0-SNAPSHOT/maven-metadata.xml" => {
            Response::new(200, "<metadata><versioning>")
        }
        _ => Response::new(404, ""),
    });
    let (plain, broken, unchecked) = (
        format!("http://{}/", plain.addr()),
        format!("http://{}/", broken.addr()),
        format!("http://{}/", unchecked.addr()),
    );
    for repositories in [[&plain, &broken], [&broken, &plain], [&plain, &unchecked]] {
        let project = TempDir::new().unwrap();
        fs::write(
            project.path().join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencyManagement>\
         <dependencies><dependency><groupId>org.test</groupId><artifactId>bom</artifactId>\
         <version>1.0-SNAPSHOT</version><type>pom</type><scope>import</scope></dependency>\
         </dependencies></dependencyManagement></project>",
        )
        .unwrap();
        let toml: String = (repositories.iter().enumerate())
            .map(|(i, url)| {
                format!("[[repositories]]\nid = \"r{i}\"\nurl = \"{url}\"\nsnapshots = true\n")
            })
            .collect();
        fs::write(project.path().join("raeva.toml"), toml).unwrap();
        let home = TempDir::new().unwrap();
        let case = format!("{repositories:?}");
        let sync = run_raeva(project.path(), home.path(), &["sync"]);
        // Metadata that fails the checksum policy fails the sync, as it
        // does a dependency's.
        if repositories[1] == &unchecked {
            let stderr = String::from_utf8_lossy(&sync.stderr);
            assert!(!sync.status.success(), "{stderr}");
            assert!(stderr.contains(&unchecked), "{stderr}");
            assert!(!project.path().join("raeva.lock").exists());
            continue;
        }
        assert_success(&sync, &case);
        let lock = Lockfile::read(&project.path().join("raeva.lock")).unwrap();
        let read = BlobId::from_bytes(bom);
        let row = &lock.platforms[0].support_poms["org.test:bom:1.0-SNAPSHOT"];
        assert_eq!((&row.sha256, &row.repo_url), (&read, &plain), "{case}");
        for args in [
            &["sync", "--frozen"][..],
            &["sync", "--offline", "--frozen"],
        ] {
            let replay = run_raeva(project.path(), home.path(), args);
            assert_success(&replay, &format!("{case} {}", args.join(" ")));
        }
    }
}

/// A lock synced through one mirror, read offline under settings that name
/// another mirror, or the same mirror under another id, fails (exit 5), as
/// `mvn -o` refuses a file another repository downloaded: one message says
/// how many files raeva holds from which route, and to run once online or
/// restore the earlier mirror. Under the same settings it passes.
#[test]
fn an_offline_run_under_other_mirror_settings_says_the_file_came_another_way() {
    let (origin, _origin_server) = repository(b"jar", true);
    let (first, _first_server) = repository(b"jar", true);
    let (second, _second_server) = repository(b"jar", true);
    let project_dir = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    project(project_dir.path(), &origin);
    let settings = |id: &str, url: &str| {
        fs::create_dir_all(home.path().join(".m2")).unwrap();
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>{id}</id><mirrorOf>*</mirrorOf>\
                 <url>{url}</url></mirror></mirrors></settings>"
            ),
        )
        .unwrap();
    };
    settings("m1", &first);
    assert_success(
        &run_raeva(project_dir.path(), home.path(), &["sync"]),
        "sync",
    );
    let offline = ["--offline", "sync", "--frozen"];
    assert_success(
        &run_raeva(project_dir.path(), home.path(), &offline),
        "same",
    );
    for (id, url, earlier) in [("m1", &second, "mirror"), ("m2", &first, "mirror id")] {
        settings(id, url);
        let output = run_raeva(project_dir.path(), home.path(), &offline);
        assert_status(&output, 5, &format!("{id} {url}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.trim_end(),
            format!(
                "Resolving dependencies...\nerror: 2 pinned files are in the store but were \
                 fetched as m1 at {first}; these settings reach them as {id} at {url}. raeva \
                 uses a stored file only through the route that fetched it. Run once without \
                 --offline, or restore the earlier {earlier}."
            ),
            "{stderr}"
        );
    }
}

/// A repository URL spelled with another host case, without its trailing
/// slash or with the scheme's default port names the same repository: the
/// frozen check passes on the lock written before, and a plain sync writes
/// the same lock.
#[test]
fn a_repository_url_in_another_spelling_keeps_the_lock() {
    let (url, _server) = repository(b"jar", true);
    let port = url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .to_string();
    let project_dir = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    project(project_dir.path(), &format!("http://localhost:{port}/"));
    assert_success(
        &run_raeva(project_dir.path(), home.path(), &["sync"]),
        "sync",
    );
    let lock_path = project_dir.path().join("raeva.lock");
    let lock = fs::read_to_string(&lock_path).unwrap();
    for spelling in [
        format!("HTTP://LocalHost:{port}"),
        format!("http://LOCALHOST:{port}/"),
    ] {
        write_repo_toml(project_dir.path(), "repo", &spelling);
        let frozen = run_raeva(project_dir.path(), home.path(), &["sync", "--frozen"]);
        assert_success(&frozen, &spelling);
        assert_success(
            &run_raeva(project_dir.path(), home.path(), &["sync"]),
            &spelling,
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), lock, "{spelling}");
    }
}

/// The same, for a repository a POM declares and a mirror settings.xml
/// declares: neither spelling of the scheme and host is a new input.
#[test]
fn a_pom_or_settings_url_in_another_spelling_keeps_the_lock() {
    let (url, _server) = repository(b"jar", true);
    let port = url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .to_string();
    let project_dir = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".m2")).unwrap();
    let write = |pom_url: &str, mirror_url: &str| {
        fs::write(
            project_dir.path().join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
                 <artifactId>app</artifactId><version>1</version><repositories>\
                 <repository><id>repo</id><url>{pom_url}</url></repository></repositories>\
                 <dependencies><dependency><groupId>test</groupId><artifactId>lib</artifactId>\
                 <version>1</version></dependency></dependencies></project>"
            ),
        )
        .unwrap();
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>m</id><mirrorOf>central</mirrorOf>\
                 <url>{mirror_url}</url></mirror></mirrors></settings>"
            ),
        )
        .unwrap();
    };
    write(
        &format!("http://127.0.0.1:{port}/"),
        &format!("http://127.0.0.1:{port}/central/"),
    );
    assert_success(
        &run_raeva(project_dir.path(), home.path(), &["sync"]),
        "sync",
    );
    let lock_path = project_dir.path().join("raeva.lock");
    let lock = fs::read_to_string(&lock_path).unwrap();
    write(
        &format!("HTTP://127.0.0.1:{port}"),
        &format!("Http://127.0.0.1:{port}/central/"),
    );
    let frozen = run_raeva(project_dir.path(), home.path(), &["sync", "--frozen"]);
    assert_success(&frozen, "frozen under the other spelling");
    assert_success(
        &run_raeva(project_dir.path(), home.path(), &["sync"]),
        "sync under the other spelling",
    );
    // The POM's own hash records its edit; nothing else changes.
    let without_pom_inputs = |lock: &str| {
        let mut table = "";
        (lock.lines())
            .filter(|line| {
                if line.starts_with('[') {
                    table = line;
                }
                table != "[[inputs.poms]]"
                    || !line.starts_with("sha256 = ") && !line.starts_with("graph = ")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        without_pom_inputs(&fs::read_to_string(&lock_path).unwrap()),
        without_pom_inputs(&lock)
    );
}

/// A version list the run's own route read under another update policy is
/// not one another mirror or id fetched: the offline miss says only that
/// it is not held.
#[test]
fn an_offline_version_list_under_another_update_policy_blames_no_mirror() {
    let server = crate::common::sha256_repository([
        (
            "/t/lib/maven-metadata.xml",
            "<metadata><versioning><versions><version>1</version></versions></versioning>\
             </metadata>"
                .as_bytes()
                .to_vec(),
        ),
        (
            "/t/lib/1/lib-1.pom",
            crate::common::pom("lib", "").into_bytes(),
        ),
        ("/t/lib/1/lib-1.jar", b"jar".to_vec()),
    ]);
    let url = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let write = |policy: &str| {
        let body = format!(
            "<repositories><repository><id>repo</id><url>{url}</url><releases>\
             <updatePolicy>{policy}</updatePolicy></releases></repository></repositories>\
             <dependencies><dependency><groupId>t</groupId><artifactId>lib</artifactId>\
             <version>[1,2)</version></dependency></dependencies>"
        );
        fs::write(
            project.path().join("pom.xml"),
            crate::common::pom("app", &body),
        )
        .unwrap();
    };
    write("daily");
    assert_success(&run_raeva(project.path(), home.path(), &["sync"]), "sync");
    fs::remove_file(project.path().join("raeva.lock")).unwrap();
    write("always");
    let output = run_raeva(project.path(), home.path(), &["--offline", "sync"]);
    assert_status(&output, 5, "offline under another policy");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("maven-metadata.xml"), "{stderr}");
    assert!(
        !stderr.contains("another mirror or repository id"),
        "{stderr}"
    );
}

/// JitPack's `main-SNAPSHOT` at build `main-0d99b1a098-1`, which modules
/// ask for by `versions`, exported. Returns the export's
/// `com/github/test/lib` directory and the export.
fn jitpack_export(versions: &[&str], listed: bool) -> (TempDir, std::path::PathBuf) {
    let build = "main-0d99b1a098-1";
    let mut files = vec![
        (
            "/com/github/test/lib/main-SNAPSHOT/maven-metadata.xml".to_string(),
            format!(
                "<metadata modelVersion=\"1.1.0\"><groupId>com.github.test</groupId>\
                 <artifactId>lib</artifactId><version>{build}</version><versioning><snapshot>\
                 <timestamp>0d99b1a098</timestamp><buildNumber>1</buildNumber></snapshot>\
                 </versioning></metadata>"
            ),
        ),
        (
            format!("/com/github/test/lib/{build}/lib-{build}.pom"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.github.test</groupId>\
                 <artifactId>lib</artifactId><version>{build}</version></project>"
            ),
        ),
        (
            format!("/com/github/test/lib/{build}/lib-{build}.jar"),
            format!("jar of {build}"),
        ),
    ];
    if listed {
        files.push((
            "/com/github/test/lib/maven-metadata.xml".to_string(),
            "<metadata><groupId>com.github.test</groupId><artifactId>lib</artifactId>\
             <versioning><latest>main-SNAPSHOT</latest><versions><version>main-SNAPSHOT\
             </version></versions><lastUpdated>20260101010101</lastUpdated></versioning>\
             </metadata>"
                .to_string(),
        ));
    }
    let server = StubServer::start(move |request| with_sha1(&request.path, files.clone()));
    let url = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    let root = project.path();
    let modules: String = (0..versions.len())
        .map(|index| format!("<module>m{index}</module>"))
        .collect();
    fs::write(
        root.join("pom.xml"),
        format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
             <artifactId>app</artifactId><version>1</version><packaging>pom</packaging>\
             <modules>{modules}</modules></project>"
        ),
    )
    .unwrap();
    for (index, version) in versions.iter().enumerate() {
        fs::create_dir_all(root.join(format!("m{index}"))).unwrap();
        fs::write(
            root.join(format!("m{index}/pom.xml")),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>test</groupId>\
                 <artifactId>app</artifactId><version>1</version></parent>\
                 <artifactId>m{index}</artifactId><dependencies><dependency>\
                 <groupId>com.github.test</groupId><artifactId>lib</artifactId>\
                 <version>{version}</version></dependency></dependencies></project>"
            ),
        )
        .unwrap();
    }
    fs::write(
        root.join("raeva.toml"),
        format!("[[repositories]]\nid = \"jitpack.io\"\nurl = \"{url}\"\nsnapshots = true\n"),
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
    let m2 = TempDir::new().unwrap();
    let export = ["export-m2", "--m2-path", m2.path().to_str().unwrap()];
    assert_success(&run_raeva(root, home.path(), &export), "export-m2");
    let dir = m2.path().join("com/github/test/lib");
    (m2, dir)
}

/// One module asks for JitPack's build by its own version and another for
/// the `main-SNAPSHOT` that resolves to it, in either order: Maven 3.9.16
/// builds both, and `mvn -o` reads the SNAPSHOT's metadata for the second,
/// so the export writes it beside the one file.
#[test]
fn a_build_asked_for_by_its_version_and_as_its_snapshot_exports_the_snapshot_s_metadata() {
    for versions in [
        ["main-0d99b1a098-1", "main-SNAPSHOT"],
        ["main-SNAPSHOT", "main-0d99b1a098-1"],
    ] {
        let (_m2, dir) = jitpack_export(&versions, false);
        assert!(
            dir.join("main-SNAPSHOT/maven-metadata-jitpack.io.xml")
                .is_file(),
            "{versions:?}: {:?}",
            files_below(&dir)
        );
        assert!(
            dir.join("main-0d99b1a098-1/lib-main-0d99b1a098-1.jar")
                .is_file()
        );
    }
}

/// `LATEST` takes `main-SNAPSHOT` from the artifact's metadata, then its
/// build: `mvn -o` reads the artifact's metadata first, which the export
/// writes under the repository's id.
#[test]
fn a_latest_that_takes_a_jitpack_snapshot_exports_the_artifact_s_metadata() {
    let (_m2, dir) = jitpack_export(&["LATEST"], true);
    let listed = fs::read_to_string(dir.join("maven-metadata-jitpack.io.xml"));
    let listed = listed.unwrap_or_else(|_| panic!("{:?}", files_below(&dir)));
    assert!(
        listed.contains("<latest>main-SNAPSHOT</latest>"),
        "{listed}"
    );
    assert!(
        dir.join("main-SNAPSHOT/maven-metadata-jitpack.io.xml")
            .is_file()
    );
}

/// A `LATEST` or `RELEASE` whose marker names a build of a SNAPSHOT, as a
/// repository that deploys only SNAPSHOTs may write it: `mvn -o` reads the
/// marker in the artifact's metadata, which the export writes though the
/// lock's row names the `-SNAPSHOT`.
#[test]
fn a_marker_that_names_a_snapshot_build_exports_the_artifact_s_metadata() {
    let build = "1.1-20240101.120000-1";
    for marker in ["LATEST", "RELEASE"] {
        let files = vec![
            (
                "/t/lib/maven-metadata.xml".to_string(),
                format!(
                    "<metadata><groupId>t</groupId><artifactId>lib</artifactId><versioning>\
                     <latest>{build}</latest><release>{build}</release><versions>\
                     <version>{build}</version></versions></versioning></metadata>"
                ),
            ),
            (
                "/t/lib/1.1-SNAPSHOT/maven-metadata.xml".to_string(),
                format!(
                    "<metadata modelVersion=\"1.1.0\"><groupId>t</groupId>\
                     <artifactId>lib</artifactId><version>1.1-SNAPSHOT</version><versioning>\
                     <snapshot><timestamp>20240101.120000</timestamp><buildNumber>1\
                     </buildNumber></snapshot><snapshotVersions><snapshotVersion>\
                     <extension>jar</extension><value>{build}</value></snapshotVersion>\
                     <snapshotVersion><extension>pom</extension><value>{build}</value>\
                     </snapshotVersion></snapshotVersions></versioning></metadata>"
                ),
            ),
            (
                format!("/t/lib/1.1-SNAPSHOT/lib-{build}.pom"),
                "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
                 <artifactId>lib</artifactId><version>1.1-SNAPSHOT</version></project>"
                    .to_string(),
            ),
            (
                format!("/t/lib/1.1-SNAPSHOT/lib-{build}.jar"),
                format!("jar of {build}"),
            ),
        ];
        let server = StubServer::start(move |request| with_sha1(&request.path, files.clone()));
        let url = format!("http://{}/", server.addr());
        let project = TempDir::new().unwrap();
        let root = project.path();
        fs::write(
            root.join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
                 <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
                 <groupId>t</groupId><artifactId>lib</artifactId><version>{marker}</version>\
                 </dependency></dependencies></project>"
            ),
        )
        .unwrap();
        fs::write(
            root.join("raeva.toml"),
            format!("[[repositories]]\nid = \"snaps\"\nurl = \"{url}\"\nsnapshots = true\n"),
        )
        .unwrap();
        let home = TempDir::new().unwrap();
        assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
        let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
        assert!(lock.contains("t:lib:1.1-SNAPSHOT"), "{marker}: {lock}");
        let frozen = run_raeva(root, home.path(), &["sync", "--frozen"]);
        assert_success(&frozen, "frozen");
        let m2 = TempDir::new().unwrap();
        let export = ["export-m2", "--m2-path", m2.path().to_str().unwrap()];
        assert_success(&run_raeva(root, home.path(), &export), "export-m2");
        let dir = m2.path().join("t/lib");
        let listed = fs::read_to_string(dir.join("maven-metadata-snaps.xml"));
        let listed = listed.unwrap_or_else(|_| panic!("{marker}: {:?}", files_below(&dir)));
        let named = format!("<{0}>{build}</{0}>", marker.to_lowercase());
        assert!(listed.contains(&named), "{marker}: {listed}");
        assert!(
            dir.join(format!("1.1-SNAPSHOT/lib-{build}.pom")).is_file(),
            "{marker}: {:?}",
            files_below(&dir)
        );
    }
}

/// A `1-SNAPSHOT` whose metadata names `1-20260101.010101-1` for the jar
/// and `1-abc-2` for the POM: Maven 3.9.16 reads the POM at `1-abc-2`, a
/// version maven-resolver reads as a release, from its own directory and
/// with no `-SNAPSHOT` copy. raeva locks that POM build and exports it so.
/// One whose number is padded, `1-abc-02`, which raeva.lock cannot record,
/// is refused (exit 5) and not taken for the plain `-SNAPSHOT` POM.
#[test]
fn a_pom_build_maven_reads_as_a_release_is_locked_at_that_build() {
    for pom_build in ["1-abc-2", "1-abc-02"] {
        let jar = "1-20260101.010101-1";
        let files = vec![
            (
                "/com/github/test/lib/1-SNAPSHOT/maven-metadata.xml".to_string(),
                format!(
                    "<metadata modelVersion=\"1.1.0\"><groupId>com.github.test</groupId>\
                 <artifactId>lib</artifactId><version>1-SNAPSHOT</version><versioning>\
                 <snapshot><timestamp>20260101.010101</timestamp><buildNumber>1</buildNumber>\
                 </snapshot><snapshotVersions><snapshotVersion><extension>jar</extension>\
                 <value>{jar}</value></snapshotVersion><snapshotVersion><extension>pom\
                 </extension><value>{pom_build}</value></snapshotVersion></snapshotVersions>\
                 </versioning></metadata>"
                ),
            ),
            (
                format!("/com/github/test/lib/{pom_build}/lib-{pom_build}.pom"),
                "<project><modelVersion>4.0.0</modelVersion><groupId>com.github.test</groupId>\
             <artifactId>lib</artifactId><version>1-SNAPSHOT</version></project>"
                    .to_string(),
            ),
            (
                format!("/com/github/test/lib/1-SNAPSHOT/lib-{jar}.jar"),
                format!("jar of {jar}"),
            ),
        ];
        let server = StubServer::start(move |request| with_sha1(&request.path, files.clone()));
        let url = format!("http://{}/", server.addr());
        let project = TempDir::new().unwrap();
        let root = project.path();
        fs::write(
            root.join("pom.xml"),
            "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>com.github.test</groupId><artifactId>lib</artifactId>\
         <version>1-SNAPSHOT</version></dependency></dependencies></project>",
        )
        .unwrap();
        fs::write(
            root.join("raeva.toml"),
            format!("[[repositories]]\nid = \"jitpack.io\"\nurl = \"{url}\"\nsnapshots = true\n"),
        )
        .unwrap();
        let home = TempDir::new().unwrap();
        let sync = run_raeva(root, home.path(), &["sync"]);
        if pom_build == "1-abc-02" {
            assert_eq!(sync.status.code(), Some(5), "{}", stderr(&sync));
            assert!(
                stderr(&sync).contains("names the POM build 1-abc-02"),
                "{}",
                stderr(&sync)
            );
            continue;
        }
        assert_success(&sync, "sync");
        let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
        let pom = "[platforms.artifacts.pom_snapshot]\ntimestamp = \"abc\"\nbuild_number = 2\n";
        assert!(lock.contains(pom), "{lock}");
        let offline = ["sync", "--offline", "--frozen"];
        assert_success(&run_raeva(root, home.path(), &offline), "offline frozen");
        let m2 = TempDir::new().unwrap();
        let export = ["export-m2", "--m2-path", m2.path().to_str().unwrap()];
        assert_success(&run_raeva(root, home.path(), &export), "export-m2");
        let dir = m2.path().join("com/github/test/lib");
        let poms: Vec<String> = (files_below(&dir).into_iter())
            .filter(|file| file.ends_with(".pom"))
            .collect();
        assert_eq!(poms, ["1-abc-2/lib-1-abc-2.pom"]);
    }
}

/// A dependency's parent `main-SNAPSHOT` that JitPack's metadata resolves
/// to `main-abc-1`, a version maven-resolver reads as a release: Maven
/// 3.9.16 keeps the POM in that build's directory and makes no
/// `parent-main-SNAPSHOT.pom` copy, and neither does the export.
#[test]
fn a_parent_build_maven_reads_as_a_release_gets_no_snapshot_copy() {
    let files = vec![
        (
            "/com/github/test/parent/main-SNAPSHOT/maven-metadata.xml".to_string(),
            "<metadata modelVersion=\"1.1.0\"><groupId>com.github.test</groupId>\
             <artifactId>parent</artifactId><version>main-abc-1</version><versioning>\
             <snapshot><timestamp>abc</timestamp><buildNumber>1</buildNumber></snapshot>\
             </versioning></metadata>"
                .to_string(),
        ),
        (
            "/com/github/test/parent/main-abc-1/parent-main-abc-1.pom".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><groupId>com.github.test</groupId>\
             <artifactId>parent</artifactId><version>main-SNAPSHOT</version>\
             <packaging>pom</packaging></project>"
                .to_string(),
        ),
        (
            "/com/github/test/lib/1/lib-1.pom".to_string(),
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.github.test\
             </groupId><artifactId>parent</artifactId><version>main-SNAPSHOT</version>\
             </parent><artifactId>lib</artifactId><version>1</version></project>"
                .to_string(),
        ),
        (
            "/com/github/test/lib/1/lib-1.jar".to_string(),
            "jar".to_string(),
        ),
    ];
    let server = StubServer::start(move |request| with_sha1(&request.path, files.clone()));
    let url = format!("http://{}/", server.addr());
    let project = TempDir::new().unwrap();
    let root = project.path();
    fs::write(
        root.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>com.github.test</groupId><artifactId>lib</artifactId>\
         <version>1</version></dependency></dependencies></project>",
    )
    .unwrap();
    fs::write(
        root.join("raeva.toml"),
        format!("[[repositories]]\nid = \"jitpack.io\"\nurl = \"{url}\"\nsnapshots = true\n"),
    )
    .unwrap();
    let home = TempDir::new().unwrap();
    assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
    let m2 = TempDir::new().unwrap();
    let export = ["export-m2", "--m2-path", m2.path().to_str().unwrap()];
    assert_success(&run_raeva(root, home.path(), &export), "export-m2");
    let dir = m2.path().join("com/github/test/parent");
    let poms: Vec<String> = (files_below(&dir).into_iter())
        .filter(|file| file.ends_with(".pom"))
        .collect();
    assert_eq!(poms, ["main-abc-1/parent-main-abc-1.pom"]);
    assert!(
        dir.join("main-SNAPSHOT/maven-metadata-jitpack.io.xml")
            .is_file()
    );
}

/// export-m2 under settings that name another mirror than the sync took, or
/// the same mirror under another id, refuses the stored POMs and jars as
/// the offline check does, and says the store holds them as fetched another
/// way, not that it lacks them. A sync with these settings lets it export.
#[test]
fn an_export_under_other_mirror_settings_says_the_files_came_another_way() {
    const PARENT: &[u8] = b"<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
        <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging></project>";
    let repository = || {
        let server = StubServer::start(|request| match request.path.as_str() {
            "/test/parent/1/parent-1.pom" => Response::new(200, PARENT),
            "/test/parent/1/parent-1.pom.sha256" => {
                Response::new(200, BlobId::from_bytes(PARENT).to_string())
            }
            path => serve(path, b"jar", true),
        });
        (format!("http://{}/", server.addr()), server)
    };
    let (origin, _origin_server) = repository();
    let (first, _first_server) = repository();
    let (second, _second_server) = repository();
    for (case, parent) in [("parent", true), ("lib", false)] {
        let project_dir = TempDir::new().unwrap();
        let home = TempDir::new().unwrap();
        project(project_dir.path(), &origin);
        if parent {
            fs::write(
                project_dir.path().join("pom.xml"),
                "<project><modelVersion>4.0.0</modelVersion><parent><groupId>test</groupId>\
                 <artifactId>parent</artifactId><version>1</version><relativePath/></parent>\
                 <artifactId>app</artifactId><dependencies><dependency>\
                 <groupId>test</groupId><artifactId>lib</artifactId><version>1</version>\
                 </dependency></dependencies></project>",
            )
            .unwrap();
        }
        let settings = |id: &str, url: &str| {
            fs::create_dir_all(home.path().join(".m2")).unwrap();
            fs::write(
                home.path().join(".m2/settings.xml"),
                format!(
                    "<settings><mirrors><mirror><id>{id}</id><mirrorOf>*</mirrorOf>\
                     <url>{url}</url></mirror></mirrors></settings>"
                ),
            )
            .unwrap();
        };
        let export = |name: &str| {
            let m2 = home.path().join(name);
            let m2 = m2.to_str().unwrap().to_string();
            run_raeva(
                project_dir.path(),
                home.path(),
                &["export-m2", "--m2-path", &m2],
            )
        };
        settings("m1", &first);
        assert_success(&run_raeva(project_dir.path(), home.path(), &["sync"]), case);
        assert_success(&export("same"), case);
        for (id, url) in [("m1", &second), ("m2", &first)] {
            settings(id, url);
            let output = export(&format!("{id}-{}", url.len()));
            let case = format!("{case} {id} {url}");
            assert_status(&output, 7, &case);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(
                    "only as fetched through a repository, mirror or repository id that neither \
                     raeva.lock nor these settings name for it"
                ) && stderr.contains("once with these settings")
                    && !stderr.contains("holds no copy"),
                "{case}: {stderr}"
            );
            assert!(
                !parent || stderr.contains("test:parent:1"),
                "{case}: {stderr}"
            );
        }
        assert_success(&run_raeva(project_dir.path(), home.path(), &["sync"]), case);
        assert_success(&export("synced"), case);
    }
}

/// A mirror that serves a repository without checksum files marks the row
/// under the origin raeva.lock records for that repository: `./repo/` for
/// one beside the project, no origin for one whose URL does not parse.
#[test]
fn a_marker_follows_a_mirrored_repository_under_the_origin_the_lock_records() {
    let server = unverified_and_verified();
    let url = |repo: &str| format!("http://{}/{repo}/", server.addr());
    for (declared, recorded) in [
        ("file://${project.basedir}/repo/", "./repo/"),
        ("http://[::1", ""),
    ] {
        let base = TempDir::new().unwrap();
        let app = base.path().join("app");
        fs::create_dir_all(app.join("repo")).unwrap();
        write_repo_toml(&app, "central", &url("c"));
        fs::write(
            app.join("pom.xml"),
            format!(
                "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId>\
                 <artifactId>app</artifactId><version>1</version><repositories><repository>\
                 <id>r</id><url>{declared}</url></repository></repositories>\
                 <dependencies><dependency><groupId>test</groupId>\
                 <artifactId>lib</artifactId><version>1</version></dependency>\
                 </dependencies></project>"
            ),
        )
        .unwrap();
        let home = TempDir::new().unwrap();
        fs::create_dir_all(home.path().join(".m2")).unwrap();
        fs::write(
            home.path().join(".m2/settings.xml"),
            format!(
                "<settings><mirrors><mirror><id>m</id><mirrorOf>r</mirrorOf><url>{}</url>\
                 </mirror></mirrors></settings>",
                url("m")
            ),
        )
        .unwrap();
        let synced = run_raeva(&app, home.path(), &["sync", "--allow-missing-checksums"]);
        assert_success(&synced, declared);
        let lock = Lockfile::read(&app.join("raeva.lock")).unwrap();
        let row = (lock.platforms[0].artifacts.iter())
            .find(|row| row.coordinate.artifact_id() == "lib")
            .unwrap();
        assert_eq!(row.repo_url, recorded);
        assert_eq!(
            (row.missing_checksum, row.pom_missing_checksum),
            (true, true),
            "{declared}"
        );
    }
}

/// `sync --update` clears the markers of a jar and POM whose bytes a
/// checksum file of the same repository verified since, for another
/// project in the same home, whether it downloads them again or takes the
/// verified copies.
#[test]
fn an_update_clears_a_marker_a_stored_verification_of_the_same_repository_answers() {
    let published = Arc::new(AtomicBool::new(false));
    let sidecar = published.clone();
    let server = StubServer::start(move |request| {
        let unpublished = [
            format!("{JAR_PATH}.sha256"),
            "/test/lib/1/lib-1.pom.sha256".to_string(),
        ];
        if unpublished.contains(&request.path) && !sidecar.load(Ordering::SeqCst) {
            return Response::new(404, "");
        }
        serve(
            &request.path,
            b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x09\0jar bytes",
            true,
        )
    });
    let url = format!("http://{}/", server.addr());
    let base = TempDir::new().unwrap();
    let (app, other) = (base.path().join("app"), base.path().join("other"));
    project(&app, &url);
    project(&other, &url);
    let marked = || {
        let lock = Lockfile::read(&app.join("raeva.lock")).unwrap();
        let row = &lock.platforms[0].artifacts[0];
        (row.missing_checksum, row.pom_missing_checksum)
    };
    let allowed = run_raeva(
        &app,
        TempDir::new().unwrap().path(),
        &["sync", "--allow-missing-checksums"],
    );
    assert_success(&allowed, "allowed");
    assert_eq!(marked(), (true, true));

    // A home whose store and cache hold only the copies the checksum files
    // verified for `other`.
    published.store(true, Ordering::SeqCst);
    let home = TempDir::new().unwrap();
    assert_success(
        &run_raeva(&other, home.path(), &["sync"]),
        "verified for another project",
    );
    assert_success(
        &run_raeva(&app, home.path(), &["sync", "--update"]),
        "update",
    );
    assert_eq!(marked(), (false, false));
}

/// The frozen warning about a marked row says a repository the lock
/// records had no checksum file, not that none verified the file: `y`
/// verified the same bytes.
#[test]
fn the_frozen_warning_says_a_recorded_repository_lacked_the_checksum_file() {
    let server = unverified_and_verified();
    let url = |repo: &str| format!("http://{}/{repo}/", server.addr());
    let base = TempDir::new().unwrap();
    let app = base.path().join("app");
    two_repository_project(&app, &url, &["a", "b"]);
    let home = TempDir::new().unwrap();
    let sync = |args: &[&str]| run_raeva(&app, home.path(), args);
    assert_success(&sync(&["sync", "--allow-missing-checksums"]), "allowed");
    let frozen = sync(&["--json", "sync", "--frozen"]);
    assert_success(&frozen, "frozen");
    let envelope: serde_json::Value = serde_json::from_slice(&frozen.stdout).unwrap();
    let message = (envelope["data"]["warnings"]
        .as_array()
        .into_iter()
        .flatten())
    .find(|warning| warning["code"] == "CHECKSUM_MISSING_LOCKED")
    .and_then(|warning| warning["message"].as_str())
    .unwrap()
    .to_string();
    assert!(
        message.contains("as missing a checksum file at a repository it records"),
        "{message}"
    );
}
