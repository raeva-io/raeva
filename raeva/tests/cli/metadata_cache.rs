use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rv_config::{Config, RepoConfig, ResolvedPaths, UpdatePolicy};
use rv_maven_types::Coord;
use rv_repo::{RepoClient, Repository};
use rv_test_support::http::StubServer;
use tempfile::TempDir;

use crate::common::{assert_success, pom, run_raeva, with_sha1, with_sha256};

#[tokio::test]
async fn a_parent_range_refreshes_metadata_after_a_cached_release_lookup() {
    let updated = Arc::new(AtomicBool::new(false));
    let remote = Arc::clone(&updated);
    let server = StubServer::start(move |request| {
        let (release, newer) = if remote.load(Ordering::SeqCst) {
            ("1.1", "<version>1.1</version>")
        } else {
            ("1.0", "")
        };
        let metadata = format!(
            "<metadata><groupId>org.example</groupId><artifactId>lib</artifactId>\
             <versioning><release>{release}</release><versions><version>1.0</version>\
             {newer}</versions></versioning></metadata>"
        );
        with_sha1(
            &request.path,
            [
                ("/org/example/lib/maven-metadata.xml", metadata.as_str()),
                (
                    "/org/example/lib/1.0/lib-1.0.pom",
                    "<project><modelVersion>4.0.0</modelVersion><parent>\
                     <groupId>org.example</groupId><artifactId>lib</artifactId>\
                     <version>[1.1,2.0)</version><relativePath/></parent>\
                     <artifactId>lib</artifactId><version>1.0</version></project>",
                ),
                ("/org/example/lib/1.0/lib-1.0.jar", "lib jar"),
                (
                    "/org/example/lib/1.1/lib-1.1.pom",
                    "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>\
                     <artifactId>lib</artifactId><version>1.1</version><packaging>pom</packaging>\
                     </project>",
                ),
            ],
        )
    });
    let project = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let url = format!("http://{}/", server.addr());
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[[repositories]]\nid = \"central\"\nurl = \"{url}\"\nsnapshots = true\n\
             releases-update-policy = \"never\"\nsnapshots-update-policy = \"always\"\n"
        ),
    )
    .unwrap();
    fs::write(
        project.path().join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId>\
         <artifactId>app</artifactId><version>1</version><dependencies><dependency>\
         <groupId>org.example</groupId><artifactId>lib</artifactId><version>RELEASE</version>\
         </dependency></dependencies></project>",
    )
    .unwrap();

    let config = Config::for_testing_with_repos(
        project.path().to_owned(),
        ResolvedPaths::from_raeva_home(home.path()),
        vec![RepoConfig::new(Some("central"), &url)],
    );
    let mut repo = Repository::new(Some("central".into()), &url, true, true);
    repo.releases_update_policy = UpdatePolicy::Never;
    repo.snapshots_update_policy = UpdatePolicy::Always;
    let client = RepoClient::new(&config).await.unwrap();
    let cached = client
        .fetch_metadata(&repo, &Coord::parse("org.example:lib:1.0").unwrap())
        .await
        .unwrap();
    assert_eq!(cached.versions, ["1.0"]);
    drop(client);
    updated.store(true, Ordering::SeqCst);

    assert_success(
        &run_raeva(project.path(), home.path(), &["sync"]),
        "resolve RELEASE and its parent range",
    );
    let lock = rv_lock::Lockfile::read(&project.path().join("raeva.lock")).unwrap();
    assert_eq!(lock.platforms[0].artifacts[0].coordinate.version(), "1.0");
    assert!(lock.support_poms().contains_key("org.example:lib:1.1"));
}

/// A repository that serves `t:s:1.0-SNAPSHOT` at build `build`, with a
/// jar of its own bytes for each build.
fn snapshot_repository(build: Arc<AtomicUsize>) -> StubServer {
    StubServer::start(move |request| {
        let n = build.load(Ordering::SeqCst);
        let value = snapshot_build(n);
        let metadata = format!(
            "<metadata><groupId>t</groupId><artifactId>s</artifactId>\
             <version>1.0-SNAPSHOT</version><versioning><snapshot>\
             <timestamp>20260101.12000{n}</timestamp><buildNumber>{n}</buildNumber>\
             </snapshot><lastUpdated>2026010112000{n}</lastUpdated><snapshotVersions>\
             <snapshotVersion><extension>jar</extension><value>{value}</value>\
             </snapshotVersion><snapshotVersion><extension>pom</extension>\
             <value>{value}</value></snapshotVersion></snapshotVersions></versioning>\
             </metadata>"
        );
        let dir = "/t/s/1.0-SNAPSHOT";
        with_sha256(
            &request.path,
            [
                (format!("{dir}/maven-metadata.xml"), metadata),
                (
                    format!("{dir}/s-{value}.pom"),
                    "<project><modelVersion>4.0.0</modelVersion><groupId>t</groupId>\
                     <artifactId>s</artifactId><version>1.0-SNAPSHOT</version></project>"
                        .to_string(),
                ),
                (format!("{dir}/s-{value}.jar"), format!("snapshot jar {n}")),
            ],
        )
    })
}

fn snapshot_build(n: usize) -> String {
    format!("1.0-20260101.12000{n}-{n}")
}

/// A project of Maven `maven` that depends on `t:s:1.0-SNAPSHOT` from
/// `server`.
fn snapshot_project(server: &StubServer, maven: &str) -> TempDir {
    let project = TempDir::new().unwrap();
    fs::write(
        project.path().join("raeva.toml"),
        format!(
            "[lock]\nmaven = \"{maven}\"\n\n[[repositories]]\nid = \"central\"\n\
             url = \"http://{}/\"\nsnapshots = true\n",
            server.addr()
        ),
    )
    .unwrap();
    fs::write(
        project.path().join("pom.xml"),
        pom(
            "app",
            "<dependencies><dependency><groupId>t</groupId><artifactId>s</artifactId>\
             <version>1.0-SNAPSHOT</version></dependency></dependencies>",
        ),
    )
    .unwrap();
    project
}

/// Wait for the start of the next wall-clock second, so the commands that
/// follow run within one second, as `fetched_at` counts them.
fn at_the_next_second() {
    let into = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    std::thread::sleep(
        Duration::from_millis(1010) - Duration::from_nanos(into.subsec_nanos().into()),
    );
}

fn locks_build(project: &TempDir, n: usize) -> bool {
    let lock = fs::read_to_string(project.path().join("raeva.lock")).unwrap();
    lock.contains(&format!("timestamp = \"20260101.12000{n}\""))
}

/// `sync --update` run at once after a sync, in the same second, still asks
/// for the SNAPSHOT's metadata and locks the build deployed since, in both
/// Maven modes.
#[test]
fn an_update_in_the_second_of_the_last_sync_finds_a_new_snapshot_build() {
    for maven in ["3.9", "3.10"] {
        let build = Arc::new(AtomicUsize::new(1));
        let server = snapshot_repository(Arc::clone(&build));
        let project = snapshot_project(&server, maven);
        let home = TempDir::new().unwrap();
        at_the_next_second();
        assert_success(&run_raeva(project.path(), home.path(), &["sync"]), "sync");
        assert!(locks_build(&project, 1), "Maven {maven}");
        build.store(2, Ordering::SeqCst);
        let update = run_raeva(project.path(), home.path(), &["sync", "--update"]);
        assert_success(&update, "sync --update");
        assert!(
            locks_build(&project, 2) && !locks_build(&project, 1),
            "Maven {maven}: {}",
            String::from_utf8_lossy(&update.stderr)
        );
    }
}

/// `sync --update` run at once after `seed restore` asks for the metadata the
/// seed restored and locks the build deployed since, in both Maven modes.
#[test]
fn an_update_at_once_after_a_seed_restore_finds_a_new_snapshot_build() {
    for maven in ["3.9", "3.10"] {
        let build = Arc::new(AtomicUsize::new(1));
        let server = snapshot_repository(Arc::clone(&build));
        let project = snapshot_project(&server, maven);
        let (saved, restored) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let seed = saved.path().join("seed");
        let seed = seed.to_str().unwrap();
        assert_success(&run_raeva(project.path(), saved.path(), &["sync"]), "sync");
        assert_success(
            &run_raeva(project.path(), saved.path(), &["seed", "save", seed]),
            "seed save",
        );
        build.store(2, Ordering::SeqCst);
        at_the_next_second();
        assert_success(
            &run_raeva(project.path(), restored.path(), &["seed", "restore", seed]),
            "seed restore",
        );
        let update = run_raeva(project.path(), restored.path(), &["sync", "--update"]);
        assert_success(&update, "sync --update");
        assert!(
            locks_build(&project, 2) && !locks_build(&project, 1),
            "Maven {maven}: {}",
            String::from_utf8_lossy(&update.stderr)
        );
    }
}

/// A project of `home` that depends on `t:lib:1` through the repositories
/// first and second, where first answered 404 for the jar (and for the POM
/// too unless `pom_first`) until `serving` flips, then serves `jar`.
fn served_since(
    home: &std::path::Path,
    pom_first: bool,
    jar: &'static [u8],
) -> (TempDir, Arc<AtomicBool>, [StubServer; 2]) {
    use crate::plugin_lock::{repository, serve};
    use rv_test_support::http::Response;
    let serving = Arc::new(AtomicBool::new(false));
    let first = StubServer::start({
        let serving = Arc::clone(&serving);
        move |request| {
            let pom = pom_first && request.path.contains(".pom");
            match serving.load(Ordering::SeqCst) || pom {
                true => serve(request, None, |_| (jar, true), |_| false),
                false => Response::new(404, ""),
            }
        }
    });
    let project = TempDir::new().unwrap();
    let servers = [first, repository()];
    let declared: String = (servers.iter())
        .map(|server| {
            let addr = server.addr();
            format!(
                "<repository><id>r{}</id><url>http://{addr}/</url></repository>",
                addr.port()
            )
        })
        .collect();
    fs::write(
        project.path().join("pom.xml"),
        pom(
            "app",
            &format!(
                "<repositories>{declared}</repositories><dependencies><dependency>\
                 <groupId>t</groupId><artifactId>lib</artifactId><version>1</version>\
                 </dependency></dependencies>"
            ),
        ),
    )
    .unwrap();
    assert_success(&run_raeva(project.path(), home, &["sync"]), "sync");
    crate::reactor_sync::age_snapshot_checks(
        home,
        &project.path().join("raeva.lock"),
        crate::reactor_sync::TWO_DAYS,
    );
    serving.store(true, Ordering::SeqCst);
    (project, serving, servers)
}

/// The jar row of `t:lib` in the lock at `root`: its origin, and its POM's
/// where that differs.
fn lib_origin(root: &std::path::Path) -> (String, Vec<String>, String) {
    let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
    let lock = rv_lock::Lockfile::from_toml(&lock).unwrap();
    let row = (lock.platforms[0].artifacts.iter())
        .find(|row| row.coordinate.artifact_id() == "lib")
        .expect("the dependency's row");
    let pin = row.sha256().map(ToString::to_string).unwrap_or_default();
    (row.repo_url.clone(), row.pom_repo_urls.clone(), pin)
}

/// The first repository answered 404 for a dependency's jar and POM when
/// this home synced, so the lock records the second; the first serves the
/// same bytes since. A fresh home resolves them from the first and passes
/// too: a release recorded under another declared repository with the
/// pinned SHA-256 is no drift.
#[test]
fn a_dependency_a_repository_serves_since_with_the_same_bytes_passes_anywhere() {
    let home = TempDir::new().unwrap();
    let (project, _serving, servers) = served_since(home.path(), false, crate::plugin_lock::JAR);
    let root = project.path();
    let second = format!("http://{}/", servers[1].addr());
    assert_eq!(lib_origin(root).0, second);
    for home in [home.path(), TempDir::new().unwrap().path()] {
        assert_success(&run_raeva(root, home, &["sync", "--frozen"]), "frozen");
    }
}

/// The first repository answered 404 for a dependency's jar, not its POM,
/// when this home synced, so the lock records the second for the jar and
/// the first for the POM apart; the first serves the same jar since. A
/// fresh home resolves both from the first, with no list for the POM, and
/// passes: the POM comes from the first either way.
#[test]
fn a_dependency_whose_pom_the_lock_lists_apart_passes_anywhere() {
    let home = TempDir::new().unwrap();
    let (project, _serving, servers) = served_since(home.path(), true, crate::plugin_lock::JAR);
    let root = project.path();
    let urls = servers
        .each_ref()
        .map(|server| format!("http://{}/", server.addr()));
    let held = lib_origin(root);
    assert_eq!((&held.0, &held.1), (&urls[1], &vec![urls[0].clone()]));
    let written = fs::read_to_string(root.join("raeva.lock")).unwrap();
    for home in [home.path(), TempDir::new().unwrap().path()] {
        assert_success(&run_raeva(root, home, &["sync", "--frozen"]), "frozen");
    }
    assert_eq!(
        fs::read_to_string(root.join("raeva.lock")).unwrap(),
        written
    );
}

/// The first repository answered 404 for a dependency's jar, not its POM,
/// when this home synced, so the lock pins the second's jar; the first
/// serves other bytes for it since. This home's kept 404, two days old,
/// passes the frozen check. A fresh home downloads the first's jar, which
/// does not match the pin (exit 7), and names `raeva sync --update`, which
/// moves the lock here: a plain sync keeps it in this home, since its
/// inputs match, and in a new one makes the frozen check and fails as it
/// does.
#[test]
fn a_dependency_a_repository_serves_since_with_other_bytes_names_the_command_that_moves_it() {
    let home = TempDir::new().unwrap();
    let (project, _serving, servers) = served_since(home.path(), true, b"PK another jar");
    let root = project.path();
    let urls = servers
        .each_ref()
        .map(|server| format!("http://{}/", server.addr()));
    let held = lib_origin(root);
    assert_eq!((&held.0, &held.1), (&urls[1], &vec![urls[0].clone()]));
    assert_success(
        &run_raeva(root, home.path(), &["sync", "--frozen"]),
        "frozen",
    );
    let fresh = TempDir::new().unwrap();
    let cold = run_raeva(root, fresh.path(), &["sync", "--frozen"]);
    assert_eq!(cold.status.code(), Some(7));
    let told = String::from_utf8_lossy(&cold.stderr);
    assert!(told.contains("(the raeva.lock pin)"), "{told}");
    assert!(told.contains("run 'raeva sync --update'"), "{told}");
    assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
    let cold = run_raeva(root, fresh.path(), &["sync"]);
    assert_eq!(cold.status.code(), Some(7));
    let told = String::from_utf8_lossy(&cold.stderr);
    assert!(told.contains("(the raeva.lock pin)"), "{told}");
    assert!(told.contains("run 'raeva sync --update'"), "{told}");
    assert_eq!(lib_origin(root), held, "a plain sync keeps the lock");
    assert_success(
        &run_raeva(root, fresh.path(), &["sync", "--update"]),
        "sync --update",
    );
    let moved = lib_origin(root);
    assert_eq!((&moved.0, &moved.1), (&urls[0], &Vec::new()));
    assert_ne!(moved.2, held.2);
    assert_success(
        &run_raeva(root, fresh.path(), &["sync", "--frozen"]),
        "frozen after the update",
    );
}

/// A range locked at 2, which the repository's listing then drops, while
/// it still serves 2's files. The frozen check reads no listing, so this
/// home and a fresh one both pass; a plain sync keeps the lock in either,
/// since its inputs match, and only `raeva sync --update` moves it to 1.
#[test]
fn a_range_version_the_listing_drops_passes_in_a_warm_and_a_fresh_home() {
    use crate::plugin_lock::{JAR, serve};
    use rv_test_support::http::Response;
    let dropped = Arc::new(AtomicBool::new(false));
    let server = StubServer::start({
        let dropped = Arc::clone(&dropped);
        move |request| {
            let path = request.path.as_str();
            let (path, sidecar) = match path.strip_suffix(".sha256") {
                Some(path) => (path, true),
                None => (path, false),
            };
            if !path.ends_with("/maven-metadata.xml") {
                return serve(request, None, |_| (JAR, true), |_| false);
            }
            let versions = match dropped.load(Ordering::SeqCst) {
                true => "<version>1</version>",
                false => "<version>1</version><version>2</version>",
            };
            let body = format!(
                "<metadata><groupId>t</groupId><artifactId>lib</artifactId><versioning>\
                 <versions>{versions}</versions></versioning></metadata>"
            );
            match sidecar {
                true => Response::new(200, crate::common::sha256_hex(body.as_bytes())),
                false => Response::new(200, body),
            }
        }
    });
    let (home, project) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let root = project.path();
    fs::write(
        root.join("pom.xml"),
        pom(
            "app",
            &format!(
                "<repositories><repository><id>r</id><url>http://{}/</url></repository>\
                 </repositories><dependencies><dependency><groupId>t</groupId>\
                 <artifactId>lib</artifactId><version>[1,3)</version></dependency>\
                 </dependencies>",
                server.addr()
            ),
        ),
    )
    .unwrap();
    assert_success(&run_raeva(root, home.path(), &["sync"]), "sync");
    let version = || {
        let lock = fs::read_to_string(root.join("raeva.lock")).unwrap();
        let lock = rv_lock::Lockfile::from_toml(&lock).unwrap();
        let row = (lock.platforms[0].artifacts.iter())
            .find(|row| row.coordinate.artifact_id() == "lib")
            .expect("the dependency's row");
        row.coordinate.version().to_string()
    };
    assert_eq!(version(), "2");
    crate::reactor_sync::age_snapshot_checks(
        home.path(),
        &root.join("raeva.lock"),
        crate::reactor_sync::TWO_DAYS,
    );
    dropped.store(true, Ordering::SeqCst);
    assert_success(
        &run_raeva(root, home.path(), &["sync", "--frozen"]),
        "frozen",
    );
    let fresh = TempDir::new().unwrap();
    assert_success(
        &run_raeva(root, fresh.path(), &["sync", "--frozen"]),
        "frozen in a fresh home",
    );
    for home in [home.path(), fresh.path()] {
        assert_success(&run_raeva(root, home, &["sync"]), "sync");
        assert_eq!(version(), "2", "a plain sync keeps the lock");
    }
    assert_success(
        &run_raeva(root, home.path(), &["sync", "--update"]),
        "sync --update",
    );
    assert_eq!(version(), "1");
}

/// A 404 an earlier run kept for a version published since, or for its jar
/// where the POM was up first, is reported as that run's answer, with the
/// command that asks again, and no request goes to the repository for it
/// until then.
#[test]
fn a_kept_404_is_named_as_remembered_with_the_command_that_asks_again() {
    use crate::plugin_lock::serve;
    use rv_test_support::http::Response;
    for pom_first in [false, true] {
        let published = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let server = StubServer::start({
            let (published, requests) = (Arc::clone(&published), Arc::clone(&requests));
            move |request| {
                requests.fetch_add(1, Ordering::SeqCst);
                let pom = pom_first && request.path.contains(".pom");
                match published.load(Ordering::SeqCst) || pom {
                    true => serve(request, None, |_| (b"jar", true), |_| false),
                    false => Response::new(404, ""),
                }
            }
        });
        let project = TempDir::new().unwrap();
        let home = TempDir::new().unwrap();
        fs::write(
            project.path().join("raeva.toml"),
            format!(
                "[[repositories]]\nid = \"central\"\nurl = \"http://{}/\"\n",
                server.addr()
            ),
        )
        .unwrap();
        fs::write(
            project.path().join("pom.xml"),
            pom(
                "app",
                "<dependencies><dependency><groupId>t</groupId><artifactId>lib</artifactId>\
                 <version>1.1</version></dependency></dependencies>",
            ),
        )
        .unwrap();
        let sync = |args: &[&str]| run_raeva(project.path(), home.path(), args);
        let first = sync(&["sync"]);
        assert!(!first.status.success(), "sync before the release");
        let said = String::from_utf8_lossy(&first.stderr).into_owned();
        assert!(said.contains("404"), "{said}");
        assert!(!said.contains("remembered"), "{said}");

        published.store(true, Ordering::SeqCst);
        requests.store(0, Ordering::SeqCst);
        let kept = sync(&["sync"]);
        assert_eq!(kept.status.code(), first.status.code(), "{pom_first}");
        let said = String::from_utf8_lossy(&kept.stderr).into_owned();
        assert_eq!(requests.load(Ordering::SeqCst), 0, "{said}");
        assert!(
            said.contains("404, remembered from an earlier run)"),
            "{said}"
        );
        assert!(
            said.contains(
                "- raeva did not ask again for what a repository answered 404 for in an \
                 earlier run, until its update policy expires: run 'raeva sync --update' to \
                 ask now\n"
            ),
            "{said}"
        );
        assert_success(&sync(&["sync", "--update"]), "sync --update");
    }
}
